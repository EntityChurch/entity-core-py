"""Reverse write — tree changes under a root-mapping prefix project to
disk. The §5 mechanism that makes sync produce actual files.

Per DOMAIN-LOCAL-FILES v1.2 §5.1 Amendment 1 F-4, implementations MAY
satisfy the §10.1 MUST ("Reverse write via subscription on configured
root mapping prefixes") via either (a) per-root subscribe + inbox
delivery or (b) a single global tree-change stream filtered by
configured root prefixes. The Python impl takes shape (b): an
:class:`InternalHook` on the EmitPathway sees every emit, and the hook
filters by root prefix in process. Same observable behavior; simpler
wiring; conformant per F-4.

The hook is *synchronous and fast*: it filters, looks up the matching
root, checks the recent-write tracker (loop-prevention circuit breaker),
and either schedules the disk write through an executor or skips. The
actual disk I/O happens inline because the local in-process write path
is short — atomic write of reassembled bytes — and the EmitPathway
internal-hook contract demands fast hooks. For large blob writes we
could push the heavy work onto an executor; that's a follow-up
optimization, not a conformance requirement.
"""

from __future__ import annotations

import asyncio
import errno
import logging
import os
import posixpath
import secrets
import stat
import threading
import time
from typing import TYPE_CHECKING

from entity_core.storage.emit import (
    AsyncChangeListener,
    ChangeEvent,
    ChangeKind,
)

from entity_handlers.content.chunking import (
    blob_defect,
    build_blob,
    reassemble_content,
    recompute_blob,
    stream_reassemble,
)
from entity_handlers.host_filesystem.bundle import entry_executable, keeps_modes
from entity_handlers.host_filesystem.config import (
    TRASH_DIR_NAME,
    RootMapping,
    find_root_mapping,
    resolve_fs_path,
    resolve_no_follow,
)
from entity_handlers.host_filesystem.disk_state import PendingWrite
from entity_handlers.host_filesystem.operations import (
    _STREAMING_THRESHOLD,
    _make_temp_path,
    _open_read_nofollow,
    atomic_write_file,
    atomic_write_file_stream,
    file_mode,
)
from entity_handlers.host_filesystem.types import (
    BUNDLE_ENTRY_TYPES,
    TYPE_BUNDLE_DIRECTORY,
    TYPE_BUNDLE_FILE,
    TYPE_BUNDLE_LINK,
)

if TYPE_CHECKING:
    from entity_handlers.host_filesystem.extension import HostFilesystemExtension

#: §4.0's refusals: permission denied, operation not permitted, read-only fs.
_REFUSED_ERRNOS = frozenset({errno.EACCES, errno.EPERM, errno.EROFS})

logger = logging.getLogger(__name__)


_RECENT_WRITE_WINDOW_SECONDS: float = 5.0


class RecentWriteTracker:
    """Tracks this peer's own recent binds, for loop prevention.

    The blob-hash circuit breaker in :func:`reverse_write` is the
    primary defense — when both sides chunk the same bytes with the
    same FastCDC params, on-disk hash == incoming hash and the write
    is skipped. The tracker is a performance optimization that lets us
    skip the read-and-rechunk work entirely on the loop-back path
    (spec §5.5 MAY).

    ⛔ **Keyed on the entry bound, not the path alone.** It skipped
    every change at a path for five seconds after this peer's own
    `read` or `write` there, so a remote write landing in that window —
    a sync arriving just after a local save, or while a reader polls the
    file — was dropped, with no refire (go's CS-3 row, the first time it
    could be read at py). An echo of our own bind carries the entry we
    bound; anything else is someone else's write. The key is the entry's own
    hash, so its content and its flag are both in it: keyed on ``content``
    alone, an entry whose only change was the flag read as this peer's echo
    and never reached the disk (FILES A14-3). ``None`` for a delete.
    """

    def __init__(self, window_seconds: float = _RECENT_WRITE_WINDOW_SECONDS) -> None:
        self._window = window_seconds
        self._lock = threading.Lock()
        self._written: dict[str, tuple[float, bytes | None]] = {}

    def mark_written(self, tree_path: str, content: bytes | None = None) -> None:
        with self._lock:
            self._written[tree_path] = (
                time.monotonic(), bytes(content) if content is not None else None,
            )

    def is_recently_written(self, tree_path: str, content: bytes | None = None) -> bool:
        with self._lock:
            entry = self._written.get(tree_path)
            if entry is None:
                return False
            t, marked = entry
            if time.monotonic() - t > self._window:
                del self._written[tree_path]
                return False
            return marked == (bytes(content) if content is not None else None)


class _ReverseWriteHook:
    """Async change listener that drives reverse-write off the EmitPathway.

    Implements the :class:`AsyncChangeListener` protocol — the listener
    is fired via ``loop.create_task`` after the cascade completes
    (`storage/emit.py:Phase 2 Subscriptions`), so the FS work doesn't
    block the producing write. Inside ``on_change`` we additionally
    push the disk I/O + FastCDC rechunk onto the default thread-pool
    executor (`loop.run_in_executor(None, ...)`) so we don't stall the
    event loop with blocking syscalls — same pattern the asyncio docs
    recommend for any operation that does sync FS I/O.

    Why not an ``InternalHook`` (the prior shape)? Internal hooks fire
    inline during emit and **must be fast** — they block all writes
    while executing. The reverse-write does a full file rechunk via
    pure-Python FastCDC for the circuit-breaker compare; at the
    measured ~10 MiB/s that's seconds-to-minutes of cascade block for
    files ≥ a few MiB. Async listener + executor moves that off the
    hot path entirely. (Review finding F-1.)
    """

    def __init__(self, extension: "HostFilesystemExtension") -> None:
        self._ext = extension

    async def on_change(self, event: ChangeEvent) -> None:
        # A10-4: a binding at system/content/{hex} is one of the two signals
        # that bytes arrived; the pending writes it may admit run now.
        if event.kind != ChangeKind.DELETED and self._is_content_binding(event):
            if any(r.state.pending for r in self._ext.roots.values()):
                await asyncio.get_running_loop().run_in_executor(None, run_pending, self._ext)
            return
        # Cheap filters run on the event loop — they only touch
        # in-memory state and the recent-write tracker.
        if not self._should_handle(event):
            return
        # Heavy work (disk read + FastCDC + atomic write) goes to the
        # default thread-pool executor so we don't stall the loop.
        try:
            loop = asyncio.get_running_loop()
            await loop.run_in_executor(None, self._handle, event)
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "host/filesystem reverse-write error at %s: %s", event.uri, exc
            )

    def _is_content_binding(self, event: ChangeEvent) -> bool:
        bare = _strip_local_peer(event.uri, self._ext.local_peer_id)
        return bare is not None and bare.startswith("system/content/")

    def _should_handle(self, event: ChangeEvent) -> bool:
        bare_path = _strip_local_peer(event.uri, self._ext.local_peer_id)
        if bare_path is None:
            return False
        if bare_path.startswith("system/"):
            return False
        root = find_root_mapping(self._ext.roots, bare_path, self._ext.local_peer_id or "")
        if root is None or root.read_only:
            return False
        if self._ext.reverse_tracker.is_recently_written(bare_path, _event_content(event)):
            return False
        if event.kind != ChangeKind.DELETED:
            if event.entity is None or event.entity.type not in BUNDLE_ENTRY_TYPES:
                return False
        return True

    def _handle(self, event: ChangeEvent) -> None:
        bare_path = _strip_local_peer(event.uri, self._ext.local_peer_id)
        if bare_path is None:
            return  # cross-peer change; reverse-write only applies locally

        # system/* is never a file path; skip cheaply before scanning roots.
        if bare_path.startswith("system/"):
            return

        root = find_root_mapping(self._ext.roots, bare_path, self._ext.local_peer_id or "")
        if root is None:
            return
        if root.read_only:
            return
        if self._ext.reverse_tracker.is_recently_written(bare_path, _event_content(event)):
            return

        if event.kind == ChangeKind.DELETED:
            root.state.clear_pending(bare_path)  # §5.6: unbound clears it
            root.state.forget(bare_path)
            _reverse_delete(root, bare_path, self._ext, event.previous_hash)
            return

        # The bundle's three entries are materialized (FILES A14-4: *"a reverse
        # write that applies the flag and writes links"*; the bundle's §5): a
        # file with its flag, a link as written, an empty directory. Any other
        # entity rides in the tree without touching disk (§5.2's guard).
        entity = event.entity
        if entity is None or entity.type not in BUNDLE_ENTRY_TYPES:
            return
        if entity.type == TYPE_BUNDLE_LINK:
            _reverse_link(root, bare_path, entity, self._ext)
            return
        if entity.type == TYPE_BUNDLE_DIRECTORY:
            _reverse_directory(root, bare_path, entity)
            return
        _reverse_write(
            root, bare_path, entity, self._ext,
            admit=getattr(event.context, "admit", None),
        )


def _event_content(event: ChangeEvent) -> bytes | None:
    """The entry an event binds, by its hash; ``None`` for a delete."""
    if event.kind == ChangeKind.DELETED or event.hash is None:
        return None
    return bytes(event.hash)


def install_reverse_write_hook(extension: "HostFilesystemExtension") -> _ReverseWriteHook:
    """Attach the reverse-write listener to the EmitPathway.

    Returns the listener so the extension can detach it during
    shutdown. Registered via ``emit.subscribe`` (the Phase-2 async
    path), not ``_add_internal_hook`` (the Phase-1 sync path), so the
    FS work runs off the producing write's cascade — see
    :class:`_ReverseWriteHook` for the rationale.
    """
    listener = _ReverseWriteHook(extension)
    emit = extension.emit_pathway
    if emit is None:
        raise RuntimeError(
            "HostFilesystemExtension: emit_pathway not bound — cannot install "
            "reverse-write listener"
        )
    # Pattern "*" = listen to all changes; we filter per-root inside the
    # listener (one root-table lookup per event is cheap, and lets us
    # add / remove root mappings at runtime without rewiring listeners).
    emit.subscribe("*", listener)
    return listener


def _strip_local_peer(uri: str, local_peer_id: str | None) -> str | None:
    """Strip the ``/{local_peer_id}/`` prefix off a normalized URI.

    Returns the bare entity path if the URI is in the local namespace,
    else None. URIs without a peer prefix (already bare) pass through.
    """
    if not uri.startswith("/"):
        return uri
    rest = uri[1:]
    slash = rest.find("/")
    if slash == -1:
        return None
    peer = rest[:slash]
    bare = rest[slash + 1:]
    if local_peer_id and peer != local_peer_id:
        return None
    return bare


class _AdmittedStore:
    """A read-only view of what one writer may have placed: ``get`` answers
    through ``admit``, memoised so a chunk is admitted once."""

    def __init__(self, admit) -> None:
        self._admit = admit
        self._seen: dict[bytes, object] = {}

    def get(self, h):
        h = bytes(h)
        if h not in self._seen:
            self._seen[h] = self._admit(h)
        return self._seen[h]


def _admitted_store(admit) -> _AdmittedStore | None:
    return None if admit is None else _AdmittedStore(admit)


def _reverse_write(
    root: RootMapping,
    tree_path: str,
    file_entity,
    extension: "HostFilesystemExtension",
    admit=None,
) -> None:
    """Project a tree-bound file entry to disk per §5.3, with its flag
    (FILES A14-4: *"a reverse write that applies the flag"*)."""
    blob_hash = file_entity.data.get("content")
    if not isinstance(blob_hash, (bytes, bytearray)) or not blob_hash:
        return
    blob_hash = bytes(blob_hash)
    executable = entry_executable(file_entity)

    try:
        fs_path, _ = resolve_fs_path(root, tree_path)
    except PermissionError as exc:
        logger.warning("host/filesystem reverse-write path traversal: %s", exc)
        return

    # v1.3 Amendment 3 §5.5 (normative MUST): the circuit-breaker
    # recompute MUST use the *incoming* blob's chunk_size field, not
    # this peer's own CHUNK_SIZE. Otherwise a peer
    # running a different default re-chunks the on-disk file at the
    # wrong size, hashes diverge, the circuit-breaker spuriously
    # decides "differs," and we rewrite identical content (which
    # loops back to the sender). Under CONTENT v3.5 (all impls at 4
    # MiB) this was latent; under CONTENT v3.6's A2 1 MiB recommended
    # default it becomes acute. Fetch the blob entity early so we
    # have chunk_size in scope for the rechunk path. The cost on the
    # cache-hit path is one content-store dict lookup (negligible).
    # ⛔ binding-admission Amendment 4 (§16.1): the blob and every chunk it
    # lists are read ONLY as admitted for the writer whose tree write placed
    # the binding — supplied in that write, or bound and readable by it —
    # and all of them before the file is touched. This read the store, so a
    # `tree:put` under a mapped prefix naming any held blob was a read of
    # this peer's store onto a disk path the writer holds.
    store = _admitted_store(admit)
    if store is None:
        return
    blob_entity = store.get(blob_hash)
    if blob_entity is not None and blob_defect(blob_entity.data) is not None:
        # CONTENT 3.9 §2.1: a malformed blob is never reassembled onto disk.
        return
    if blob_entity is None or not all(
        store.get(c) is not None for c in blob_entity.data.get("chunks") or []
    ):
        # §5.3 `[MUST]`: a reverse write waiting for its bytes is pending,
        # and runs when they are admitted for its writer (Am. 10 A10-4) —
        # never on a held hash alone, and never by polling. A file whose
        # bytes this peer does not keep is never written, and no placeholder.
        # It never covers a write the disk already holds.
        if not _disk_holds_blob(fs_path, blob_hash, extension):
            root.state.record_pending(PendingWrite(
                path=tree_path, entity_hash=file_entity.compute_hash(),
                disk_held=_disk_content(fs_path), reason="bytes",
                admit=admit, entity=file_entity,
            ))
        return
    # Loop-prevention §5.3: if the on-disk content would hash to the
    # same blob (chunked at the incoming blob's OWN `chunking` and
    # `chunk_size`, LOCAL-FILES 1.6 §5.5), the write is a no-op.
    # Equal chunk hashes are equal bytes, so *equal* certifies itself.
    #
    # ⛔ LOCAL-FILES 1.6 §5.3 and CONTENT 3.9 §3.3: both values are the
    # sender's claim, and a recompute that cannot
    # chunk at them answers *differs* — the write goes ahead. This caught
    # OSError alone, so a `chunk_size: 0` blob raised ValueError out of
    # `build_fastcdc`, the listener logged it, and the person's file never
    # received the synced bytes (CS-3). And it chunked with FastCDC whatever
    # `chunking` said, so a fixed-size blob of the file's own bytes was
    # rewritten every time (CS-6).
    incoming_chunk_size = blob_entity.data.get("chunk_size")
    incoming_chunking = blob_entity.data.get("chunking")
    if os.path.lexists(fs_path):
        try:
            st = os.stat(fs_path, follow_symlinks=False)
        except OSError:
            st = None

        # v1.3 §10.2 L7 stat-cache fast path. If our cache says the
        # on-disk file's blob-hash hasn't changed since we last saw it,
        # we skip the rechunk entirely. The cache's racy-clean rule
        # makes this safe: an mtime ≥ cache_write_ns forces a miss
        # (Git's discipline), so we only get hits when we can prove
        # the file hasn't been touched after the cache write.
        if st is not None:
            cached = extension.stat_cache.lookup(
                fs_path, st, chunking=incoming_chunking, chunk_size=incoming_chunk_size,
            )
            if cached is not None:
                if cached == blob_hash:
                    _apply_flag(root, fs_path, executable)
                    _landed(root, tree_path, file_entity)
                    return
                # Cache says disk differs from blob_hash; we still
                # have to write the new content. Fall through.
            else:
                # Cache miss — pay the rechunk cost and warm the cache.
                # §5.5 normative MUST: the incoming blob's parameters, not
                # the local defaults. The ELOOP/symlink-rejection logic from
                # F-4 still applies via _open_read_nofollow.
                try:
                    current_bytes = _open_read_nofollow(fs_path)
                except OSError:
                    # ELOOP (leaf symlink) or other read failure. Fall
                    # through — atomic-write's rename(2) replaces the
                    # entry safely. Don't cache: the read didn't
                    # produce a hash we trust for this path.
                    current_bytes = None
                if current_bytes is not None:
                    try:
                        current = recompute_blob(
                            current_bytes,
                            chunk_size=incoming_chunk_size,
                            chunking=incoming_chunking,
                        )
                    except (ValueError, TypeError):
                        # §5.3: cannot chunk at the claim → *differs*. Not
                        # cached: the cache holds a hash at the local
                        # default parameters only by coincidence.
                        current = None
                    if current is not None:
                        extension.stat_cache.store(
                            fs_path, st, current.blob_hash,
                            chunking=incoming_chunking, chunk_size=incoming_chunk_size,
                        )
                        if current.blob_hash == blob_hash:
                            _apply_flag(root, fs_path, executable)
                            _landed(root, tree_path, file_entity)
                            return

    try:
        os.makedirs(os.path.dirname(fs_path) or ".", exist_ok=True)
    except OSError as exc:
        _refused(root, tree_path, file_entity, fs_path, exc, admit)
        return

    # v1.3 §5.3 L4 SHOULD: streaming reassembly for blob sizes ≥ 64 MiB.
    # The reverse-write path is the more critical streaming site (input
    # is incoming sync payload — could be arbitrarily large per Stage 3
    # use case). Below the threshold we buffer; above, we stream chunk
    # payloads from the content store directly into the atomic-write
    # pipeline so peak memory stays ~max_chunk_size regardless of blob.
    total_size = int(blob_entity.data.get("total_size", 0) or 0)
    extension.reverse_tracker.mark_written(tree_path, file_entity.compute_hash())
    try:
        if total_size >= _STREAMING_THRESHOLD:
            stream = stream_reassemble(blob_hash, store)
            atomic_write_file_stream(fs_path, stream, executable=_flag(root, executable))
        else:
            try:
                raw_bytes = reassemble_content(blob_hash, store)
            except Exception:
                # Chunks missing from the local store — see Amendment 1
                # F-3: this is a partial-sync state, not an error.
                return
            atomic_write_file(fs_path, raw_bytes, executable=_flag(root, executable))
    except Exception as exc:
        # Streaming reassembly raises ContentReassemblyError lazily on
        # missing chunks (a partial-sync state, already pending above). §5.3
        # `[MUST]`: a write the filesystem refuses is never silent — it is
        # pending and recorded, and retried on the next notification for the
        # path, never in a loop.
        if isinstance(exc, OSError):
            _refused(root, tree_path, file_entity, fs_path, exc, admit)
        return
    _landed(root, tree_path, file_entity)

    # v1.3 §10.2 L7 cache the post-write stat → blob hash mapping so
    # the next reverse-write event short-circuits. The cache's Git
    # smudge-to-zero discipline handles the within-same-ns write race
    # automatically — if mtime_ns races with our cache-write time, the
    # stored size is zeroed and the next lookup is a forced miss.
    try:
        new_st = os.stat(fs_path, follow_symlinks=False)
        extension.stat_cache.store(
            fs_path, new_st, blob_hash,
            chunking=incoming_chunking, chunk_size=incoming_chunk_size,
        )
    except OSError:
        # Stat failed (race with delete?) — don't cache. Next event
        # pays a rechunk; correctness intact.
        pass


def _landed(root: RootMapping, tree_path: str, file_entity) -> None:
    """The disk holds the entry: its pending write, if any, is done (§5.6),
    and this peer saw it on its disk — the evidence an unbind needs (§6.4)."""
    root.state.clear_pending(tree_path)
    root.state.saw(tree_path, file_entity.compute_hash())


def _flag(root: RootMapping, executable: bool) -> bool | None:
    """The flag to write: the entry's, on a disk that keeps modes; ``None``
    (keep whatever mode the file has) on one that does not."""
    return executable if keeps_modes(root) else None


def _apply_flag(root: RootMapping, fs_path: str, executable: bool) -> None:
    """The bytes already match: a flag the entry changed is still a write,
    to the mode alone (A14-3: *"a change to the executable flag alone IS a
    write"*)."""
    if not keeps_modes(root):
        return
    try:
        st = os.stat(fs_path, follow_symlinks=False)
        mode = file_mode(st.st_mode, executable)
        if mode != st.st_mode & 0o7777:
            os.chmod(fs_path, mode)
    except OSError as exc:
        logger.warning("host/filesystem reverse-write mode for %s: %s", fs_path, exc)


def _disk_content(fs_path: str) -> bytes | None:
    """What the disk holds at ``fs_path`` for the record: its canonical
    blob hash, or ``None`` when absent or unreadable."""
    try:
        return bytes(build_blob(_open_read_nofollow(fs_path)).blob_hash)
    except (OSError, ValueError, TypeError):
        return None


def _disk_holds_blob(
    fs_path: str, blob_hash: bytes, extension: HostFilesystemExtension,
) -> bool:
    """Whether the disk already holds ``blob_hash`` at ``fs_path``, at this
    peer's chunking (A10-4: *"the disk's bytes are its blob at this peer's
    chunking"*)."""
    return _disk_content(fs_path) == bytes(blob_hash)


def _refused(root, tree_path, file_entity, fs_path, exc: OSError, admit) -> None:
    code = "filesystem_refused" if exc.errno in _REFUSED_ERRNOS else "io_error"
    logger.warning("host/filesystem reverse write refused at %s: %s", fs_path, exc)
    root.state.record_refusal(tree_path, code)
    root.state.record_pending(PendingWrite(
        path=tree_path, entity_hash=file_entity.compute_hash(),
        disk_held=_disk_content(fs_path), reason="refused",
        admit=admit, entity=file_entity,
    ))


def _deleted_entry_on_disk(store, fs_path: str, previous_hash: bytes | None) -> bool | None:
    """§5.4: does the disk at ``fs_path`` hold what the tree deleted — the
    entry at ``previous_hash``, compared as §5.3's loop prevention compares,
    under that entry's own chunking? ``None`` when the comparison cannot be
    made (no ``previous_hash``, the entity not held, its content not
    readable): a comparison that does not happen is never read as a match."""
    if not previous_hash:
        return None
    deleted = store.get(bytes(previous_hash))
    if deleted is not None and deleted.type == TYPE_BUNDLE_LINK:
        # A link is what it says: the same target, read, never followed.
        target = (deleted.data or {}).get("target")
        try:
            return os.path.islink(fs_path) and os.readlink(os.fsencode(fs_path)) == bytes(target)
        except (OSError, TypeError):
            return None
    if deleted is None or deleted.type != TYPE_BUNDLE_FILE:
        return None
    content = (deleted.data or {}).get("content")
    blob = store.get(bytes(content)) if isinstance(content, (bytes, bytearray)) else None
    if blob is None or blob.type != "system/content/blob":
        return None
    try:
        current = recompute_blob(
            _open_read_nofollow(fs_path),
            chunk_size=blob.data.get("chunk_size"), chunking=blob.data.get("chunking"),
        )
    except (OSError, ValueError, TypeError):
        return None
    return bytes(current.blob_hash) == bytes(content)


def _reverse_delete(
    root: RootMapping,
    tree_path: str,
    extension: HostFilesystemExtension,
    previous_hash: bytes | None,
) -> None:
    """§5.4 `[MUST]`: *a deletion that arrives from elsewhere never unlinks.*

    The file moves to the root's trash, and only when the disk holds what
    the tree deleted. A disk file that differs is a local change that raced
    the deletion, and a comparison that cannot be made keeps the file too:
    either way it stays, and is surfaced as a conflict on that path (§5.6).

    ⛔ It unlinked whatever was at the path: a sync deleting a path removed
    a person's file whose bytes may be held nowhere else, including one
    edited on this disk after the version that deleted it."""
    try:
        fs_path, relative_path = resolve_no_follow(root, tree_path)
    except PermissionError as exc:
        logger.warning("host/filesystem reverse-delete path traversal: %s", exc)
        return
    try:
        st = os.lstat(fs_path)
    except OSError:
        return
    if stat.S_ISDIR(st.st_mode):
        # A directory holds no bytes of its own: removed only while empty. One
        # a path was bound below is no longer empty, and stays.
        try:
            os.rmdir(fs_path)
        except OSError:
            pass
        return
    store = extension.emit_pathway.content_store if extension.emit_pathway else None
    holds = _deleted_entry_on_disk(store, fs_path, previous_hash) if store is not None else None
    if not holds:
        root.state.record_conflict(
            tree_path,
            "the disk holds something else" if holds is False
            else "the deletion could not be compared",
        )
        # §5.4: *a file that stays is surfaced as a conflict, and the watcher
        # binds it again.*
        watcher = extension.watchers.get(root.name)
        if watcher is not None:
            watcher.requeue(tree_path[len(root.prefix):])
        return
    try:
        move_to_trash(root, relative_path, fs_path)
    except OSError as exc:
        code = "filesystem_refused" if exc.errno in _REFUSED_ERRNOS else "io_error"
        root.state.record_refusal(tree_path, code)
        return
    extension.stat_cache.invalidate(fs_path)


def _leaves_root(relative_path: str, target: bytes) -> bool:
    """Whether a link at ``relative_path`` with ``target`` names anything
    outside the root, read lexically — a link is never resolved."""
    if target.startswith(b"/"):
        return True
    here = posixpath.dirname(os.fsencode(relative_path))
    joined = posixpath.normpath(posixpath.join(here, target))
    return joined == b".." or joined.startswith(b"../")


def _reverse_link(
    root: RootMapping, tree_path: str, entity, extension: HostFilesystemExtension,
) -> None:
    """The bundle's §5: a link is written as a link, its target as written,
    never followed — made beside the path and renamed over it, so the path is
    never half-written. A link whose target leaves the root is declined (the
    §5 MAY) and recorded; it stays bound, so the bundle does not move."""
    target = (entity.data or {}).get("target")
    if not isinstance(target, (bytes, bytearray)) or not target:
        return
    target = bytes(target)
    try:
        fs_path, relative_path = resolve_no_follow(root, tree_path)
    except PermissionError as exc:
        logger.warning("host/filesystem reverse link path traversal: %s", exc)
        return
    if _leaves_root(relative_path, target):
        root.state.record_refusal(tree_path, "link_leaves_root")
        return
    try:
        if os.path.islink(fs_path) and os.readlink(os.fsencode(fs_path)) == target:
            _landed(root, tree_path, entity)
            return
        if os.path.isdir(fs_path) and not os.path.islink(fs_path):
            root.state.record_conflict(tree_path, "a directory holds the path of a link")
            return
        os.makedirs(os.path.dirname(fs_path) or ".", exist_ok=True)
        tmp = _make_temp_path(os.path.dirname(fs_path), os.path.basename(fs_path))
        extension.reverse_tracker.mark_written(tree_path, entity.compute_hash())
        os.symlink(target, os.fsencode(tmp))
        try:
            os.replace(tmp, fs_path)
        except OSError:
            os.unlink(tmp)
            raise
    except OSError as exc:
        code = "filesystem_refused" if exc.errno in _REFUSED_ERRNOS else "io_error"
        root.state.record_refusal(tree_path, code)
        return
    extension.stat_cache.invalidate(fs_path)
    _landed(root, tree_path, entity)


def _reverse_directory(root: RootMapping, tree_path: str, entity) -> None:
    """The bundle's §5: an empty directory, made — never through a link. A
    link a later version replaced with a directory is removed first (a link
    holds no bytes); a file at the path is a conflict and stays."""
    try:
        fs_path, _ = resolve_no_follow(root, tree_path)
    except PermissionError as exc:
        logger.warning("host/filesystem reverse directory path traversal: %s", exc)
        return
    try:
        if os.path.islink(fs_path):
            os.unlink(fs_path)
        elif os.path.isdir(fs_path):
            _landed(root, tree_path, entity)
            return
        elif os.path.lexists(fs_path):
            root.state.record_conflict(tree_path, "a file holds the path of a directory")
            return
        os.makedirs(fs_path, exist_ok=True)
    except OSError as exc:
        code = "filesystem_refused" if exc.errno in _REFUSED_ERRNOS else "io_error"
        root.state.record_refusal(tree_path, code)
        return
    _landed(root, tree_path, entity)


#: §5.4: how long a trashed file is kept (bounded; the owner's to set).
TRASH_RETENTION_SECONDS = 30 * 24 * 3600


def move_to_trash(root: RootMapping, relative_path: str, fs_path: str) -> str:
    """Move ``fs_path`` into the root's trash, never unlinking it:
    ``.entity-trash/{unix ms}-{random}/{relative_path}``. Entries older than
    the retention are removed first."""
    trash = os.path.join(root.filesystem_root, TRASH_DIR_NAME)
    _prune_trash(trash)
    dest = os.path.join(
        trash, f"{int(time.time() * 1000)}-{secrets.token_hex(4)}", relative_path,
    )
    os.makedirs(os.path.dirname(dest), mode=0o700, exist_ok=True)
    os.rename(fs_path, dest)
    return dest


def _prune_trash(trash: str) -> None:
    import shutil

    cutoff = time.time() - TRASH_RETENTION_SECONDS
    try:
        entries = os.listdir(trash)
    except OSError:
        return
    for entry in entries:
        stamp = entry.split("-", 1)[0]
        if stamp.isdigit() and int(stamp) / 1000 < cutoff:
            shutil.rmtree(os.path.join(trash, entry), ignore_errors=True)


def run_pending(
    extension: HostFilesystemExtension, *,
    refused: bool = False, root: RootMapping | None = None,
) -> None:
    """A10-4's signal: bytes arrived (a content-store put, or a binding at
    ``system/content/{hex}``). Each write waiting for its bytes whose path
    still holds the entity it recorded, and whose writer is known, is tried
    again — an event, never a poll. One the writer cannot read stays pending.

    ``refused`` also retries the writes the filesystem refused — §5.3: *when
    the root's watcher starts*, never on bytes arriving, which would retry in
    a loop. ``root`` limits it to one root."""
    tree = extension.emit_pathway.entity_tree if extension.emit_pathway else None
    if tree is None:
        return
    roots = [root] if root is not None else list(extension.roots.values())
    for r in roots:
        for entry in r.state.pending_entries():
            if tree.get(tree.normalize_uri(entry.path)) != entry.entity_hash:
                r.state.clear_pending(entry.path)  # §5.6: the path changed again
                continue
            if entry.reason == "refused" and not refused:
                continue
            if entry.admit is None or entry.entity is None:
                continue  # fails closed: no writer after a restart (A10-4)
            _reverse_write(r, entry.path, entry.entity, extension, admit=entry.admit)


__all__ = [
    "RecentWriteTracker",
    "install_reverse_write_hook",
    "move_to_trash",
    "run_pending",
]
