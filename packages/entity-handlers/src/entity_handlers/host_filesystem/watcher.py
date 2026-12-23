"""The file watcher (EXTENSION-HOST-FILESYSTEM 0.5 §6) and ``watch`` (§4.5).

Disk → tree. A root's watcher holds one inotify instance with a watch on
every directory under the root (§6.2, Linux; :mod:`.inotify`), a debounce
buffer coalescing events per tree path (§6.3), and the hold (§6.4).

**Where the work runs.** The walk and the read-and-chunk of a file run on the
default executor; every tree write runs on the event loop. That split is not
taste: the emit pathway schedules its subscribers on the running loop and
drops them off it, so a bind made from a worker thread would reach no
follower, no sync and no revision tracker.

**What an unbind needs (§6.4 `[MUST]`).** Positive evidence: an enumeration
the handler actually obtained, of the root whose identity was recorded (§2.5),
complete — a walk that fails anywhere unbinds nothing, and an absent or
unreadable root is not an empty one. And, as go reads §5.6: the entity bound
at the path is the one this peer saw on its own disk
(:attr:`DiskState.seen`), so a delivery that has not reached the disk is never
read as a deletion, and a startup scan, with nothing seen yet, unbinds
nothing. An enumeration that would unbind every bound file of a root that has
any, or more than ``max_unbind_fraction`` of them, is held for the owner, who
releases it by writing ``confirm_hold`` equal to ``hold``. A deletion the
watcher observed as an event is its own evidence and is not held.

**Names (§8.5a).** A disk name binds NFC-normalized; one that is not UTF-8 is
recorded and bound under none. Two disk names with one NFC form are a
collision: the name is bound for the first in bytes order, the record's entry
deciding across restarts, and neither file is touched.

**Links and empty directories** are bound as the bundle's other two entries
(FILES A14-1, A14-4: *"links walked and bound as written"*): a link's target
as its bytes, never followed; a directory entry only where the directory is
empty, never at the root, unbound once a path is bound below it and bound
again when its last path leaves. Devices, FIFOs and sockets are skipped
(§1.1).
"""

from __future__ import annotations

import asyncio
import errno
import hashlib
import logging
import os
import re
import secrets
import stat as stat_mod
import threading
import unicodedata
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from entity_core.handlers.context import HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import ChangeEvent, EmitContext
from entity_handlers._common import error_response, require_single_resource_target
from entity_handlers.content.chunking import (
    CHUNK_SIZE,
    CHUNKING_FASTCDC_NC2,
    build_blob,
    build_blob_streaming,
)
from entity_handlers.host_filesystem.bundle import (
    bound_bundle_entry,
    bound_entry,
    bundle_directory_entity,
    bundle_link_entity,
)
from entity_handlers.host_filesystem.config import (
    NAMESPACE_PREFIX,
    WATCH_CONFIG_PREFIX,
    RootMapping,
    file_admitted,
    matches_exclude,
)
from entity_handlers.host_filesystem.disk_state import identity_changed
from entity_handlers.host_filesystem.inotify import (
    IN_CREATE,
    IN_DELETE,
    IN_DELETE_SELF,
    IN_IGNORED,
    IN_ISDIR,
    IN_MOVE_SELF,
    IN_MOVED_FROM,
    IN_MOVED_TO,
    IN_Q_OVERFLOW,
    IN_UNMOUNT,
    Inotify,
    InotifyEvent,
)
from entity_handlers.host_filesystem.operations import (
    _STREAMING_THRESHOLD,
    _open_read_nofollow,
    _open_read_nofollow_streaming,
    bind_file_entry,
    no_root_mapping,
)
from entity_handlers.host_filesystem.reverse import _disk_content, run_pending
from entity_handlers.host_filesystem.types import (
    BUNDLE_ENTRY_TYPES,
    TYPE_BUNDLE_DIRECTORY,
    TYPE_WATCHER_CONFIG,
)

if TYPE_CHECKING:
    from entity_core.storage.emit import EmitPathway
    from entity_handlers.host_filesystem.extension import HostFilesystemExtension

logger = logging.getLogger(__name__)

#: §6.3's default window.
DEFAULT_DEBOUNCE_MS = 2000
#: §2.6's default ``max_unbind_fraction``.
DEFAULT_MAX_UNBIND_FRACTION = 0.5

CREATED, UPDATED, DELETED = "created", "updated", "deleted"

#: §4.0: a refusal of an access the grant covered.
_REFUSED = frozenset({errno.EACCES, errno.EPERM, errno.EROFS})
#: §4.0: *absent means no such file (ENOENT, ENOTDIR) and nothing else.*
_ABSENT = frozenset({errno.ENOENT, errno.ENOTDIR})

#: This handler's own transient files: the atomic write's sibling temp
#: (``operations._make_temp_path``) and the mode probe (``bundle.keeps_modes``).
_TEMP_NAME = re.compile(r"^\..+\.[0-9a-f]{12}\.tmp$")
_PROBE_PREFIX = ".entity-mode-probe-"

#: Fields the owner writes on the watcher's state, which the handler's own
#: writes keep (§2.6).
_STATE_FIELDS = (
    "root_name", "status", "debounce_ms", "error_message", "hold",
    "held_unbinds", "confirm_hold", "max_unbind_fraction",
)


def coalesce(prev: str, nxt: str) -> str | None:
    """§6.3's table, for two changes to one path in one window; ``None`` is
    the no-op (created → deleted)."""
    if prev == CREATED:
        return None if nxt == DELETED else CREATED
    if prev == DELETED:
        return DELETED if nxt == DELETED else UPDATED
    return DELETED if nxt == DELETED else UPDATED


@dataclass(frozen=True)
class WatchError:
    status: int
    code: str
    reason: str
    #: The walk went on past something it could not read: what it found is
    #: bound and the watcher keeps watching, but nothing was unbound.
    partial: bool = False


class _RootUnreadableError(Exception):
    """A deletion met a root that cannot be enumerated: the flush stops, and
    nothing after it is unbound."""


@dataclass
class _Hold:
    id: str
    key: str
    entries: list[tuple[str, bytes]]


@dataclass
class _Walk:
    #: tree-relative path → the disk directory holding it: every file, link
    #: and empty directory the walk found (A14-1's three entries)
    files: dict[str, bytes] = field(default_factory=dict)
    #: The root itself could not be listed: nothing counts.
    root_error: OSError | None = None
    #: Where the walk went on past something it could not read.
    incomplete: str | None = None
    #: The first thing it could not read.
    incomplete_error: OSError | None = None


def _hold_key(entries: list[tuple[str, bytes]]) -> str:
    lines = sorted(f"{p}\0{bytes(h).hex()}" for p, h in entries)
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()


def _refusal_code(exc: OSError) -> tuple[int, str]:
    return (403, "filesystem_refused") if exc.errno in _REFUSED else (500, "io_error")


# -----------------------------------------------------------------------------
# The watcher's state (§2.6), at system/config/host/filesystem/watch/{root}
# -----------------------------------------------------------------------------


def watch_state_path(root_name: str) -> str:
    return f"{WATCH_CONFIG_PREFIX}{root_name}"


def read_watch_state(pathway: EmitPathway, root_name: str) -> dict[str, Any] | None:
    tree = pathway.entity_tree
    h = tree.get(tree.normalize_uri(watch_state_path(root_name)))
    entity = pathway.content_store.get(h) if h is not None else None
    if entity is None or entity.type != TYPE_WATCHER_CONFIG or not isinstance(entity.data, dict):
        return None
    return dict(entity.data)


def _state_context(author: str | None) -> EmitContext:
    return EmitContext(
        author=author, source="handler",
        handler_pattern="host/filesystem", operation="watch",
    )


def write_watch_state(pathway: EmitPathway, root_name: str, **fields: Any) -> Entity:
    """Rewrite the watcher's state, keeping what the caller does not name —
    the owner's ``confirm_hold``, ``max_unbind_fraction`` and
    ``debounce_ms`` above all (§2.6). ``None`` removes a field. Unchanged
    state is not written again. On the event loop only."""
    current = read_watch_state(pathway, root_name) or {}
    data = {k: v for k, v in current.items() if k in _STATE_FIELDS}
    data["root_name"] = root_name
    for k, v in fields.items():
        if v is None:
            data.pop(k, None)
        else:
            data[k] = v
    if data.get("status") != "error":
        data.pop("error_message", None)
    entity = Entity(type=TYPE_WATCHER_CONFIG, data=data)
    if data != current:
        pathway.emit(
            watch_state_path(root_name), entity,
            _state_context(pathway.entity_tree.local_peer_id),
        )
    return entity


def _fraction(state: dict[str, Any] | None) -> float:
    f = (state or {}).get("max_unbind_fraction")
    if isinstance(f, (int, float)) and not isinstance(f, bool) and 0 < f <= 1:
        return float(f)
    return DEFAULT_MAX_UNBIND_FRACTION


# -----------------------------------------------------------------------------
# One root's watcher
# -----------------------------------------------------------------------------


class RootWatcher:
    """§6 for one root: started by :func:`start_watcher`."""

    def __init__(
        self, ext: HostFilesystemExtension, root: RootMapping, debounce_ms: int,
    ) -> None:
        self._ext = ext
        self.root = root
        self.debounce_ms = debounce_ms
        self._ino: Inotify | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        #: Guards the watch maps: a walk adds watches from a worker thread.
        self._lock = threading.Lock()
        self._wds: dict[int, tuple[bytes, str]] = {}
        self._dirs: dict[bytes, int] = {}
        #: tree-relative path → (kind, the disk directory, if known)
        self._queue: dict[str, tuple[str, bytes | None]] = {}
        self._timer: asyncio.TimerHandle | None = None
        self._flush_lock = asyncio.Lock()
        self._rescan_lock = asyncio.Lock()
        self._tasks: set[asyncio.Task] = set()
        self._held: _Hold | None = None
        #: §6.4: the directory at the root's path is not the one recorded.
        self.halted = False
        self.stopped = False
        self._root_b = os.fsencode(root.filesystem_root)
        try:
            self._canonical_root = os.path.realpath(root.filesystem_root)
        except OSError:
            self._canonical_root = os.path.abspath(root.filesystem_root)

    @property
    def _pathway(self) -> EmitPathway:
        pathway = self._ext.emit_pathway
        assert pathway is not None
        return pathway

    # -- lifecycle -------------------------------------------------------

    async def start(self) -> WatchError | None:
        """Start the platform watcher, then the initial scan (§4.5: the root
        is checked before any walk). An error leaves a root that could not be
        enumerated unwatched; a scan that went on past an unreadable
        directory keeps watching, and reports it."""
        self._loop = asyncio.get_running_loop()
        try:
            self._ino = Inotify()
        except OSError as exc:
            # Not one of §3.3's six `io_error` syscalls: the host could not
            # give this process a watcher (EMFILE, ENOMEM).
            return WatchError(500, "internal_error", f"inotify_init: {exc}")
        self._loop.add_reader(self._ino.fd, self._on_readable)
        err = await self.rescan()
        if err is not None and not err.partial:
            self.close()
        return err

    async def stop(self) -> None:
        """Stop, after the changes already observed are flushed."""
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        if not self.stopped:
            await self.flush()
        self.close()

    def close(self) -> None:
        self.stopped = True
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        if self._ino is not None:
            try:
                if self._loop is not None and not self._loop.is_closed():
                    self._loop.remove_reader(self._ino.fd)
            except (RuntimeError, ValueError):
                pass
            self._ino.close()
            self._ino = None
        for task in list(self._tasks):
            task.cancel()

    def _spawn(self, coro) -> None:
        if self._loop is None or self.stopped:
            coro.close()
            return
        task = self._loop.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    # -- state -----------------------------------------------------------

    def _write(self, **fields: Any) -> Entity:
        return write_watch_state(
            self._pathway, self.root.name, debounce_ms=self.debounce_ms, **fields,
        )

    def _set_error(self, message: str) -> None:
        logger.warning("host/filesystem: watcher %s: %s", self.root.name, message)
        self._write(status="error", error_message=message)

    def _set_active(self) -> None:
        self._write(status="active")

    def _halt(self) -> None:
        """§6.4: a directory of another identity binds and unbinds nothing
        until the owner writes the root's configuration again."""
        self.halted = True
        self._queue.clear()
        self._set_error("root_identity_changed")

    # -- events ----------------------------------------------------------

    def _on_readable(self) -> None:
        if self._ino is None:
            return
        try:
            events = self._ino.read()
        except OSError as exc:
            logger.warning("host/filesystem: watcher %s: read: %s", self.root.name, exc)
            return
        for event in events:
            try:
                self._dispatch(event)
            except Exception:  # noqa: BLE001 — one event never stops the watcher
                logger.exception("host/filesystem: watcher %s: event", self.root.name)

    def _dispatch(self, ev: InotifyEvent) -> None:
        if ev.mask & IN_Q_OVERFLOW:
            # §10.2 `[MUST]`: the kernel discarded events it will not send
            # again; only a full rescan recovers, both ways (§6.4).
            logger.warning(
                "host/filesystem: watcher %s: event queue overflow, rescanning",
                self.root.name,
            )
            self._spawn(self.rescan())
            return
        with self._lock:
            if ev.mask & IN_IGNORED:
                entry = self._wds.pop(ev.wd, None)
                if entry is not None and self._dirs.get(entry[0]) == ev.wd:
                    del self._dirs[entry[0]]
                return
            entry = self._wds.get(ev.wd)
        if entry is None:
            return
        directory, prefix = entry
        if ev.mask & (IN_DELETE_SELF | IN_MOVE_SELF | IN_UNMOUNT) and prefix == "":
            # The root itself went: a rescan finds it absent and reports it.
            self._spawn(self.rescan())
            return
        if not ev.name or self.halted or self.stopped:
            return
        full = os.path.join(directory, ev.name)
        try:
            text = ev.name.decode("utf-8", "strict")
        except UnicodeDecodeError:
            self.root.state.record_not_utf8(full)  # §8.5a: bound under none
            return
        leaf = unicodedata.normalize("NFC", text)
        is_dir = bool(ev.mask & IN_ISDIR)
        if self._excluded(full, leaf):
            return
        rel = prefix + leaf
        if is_dir:
            if ev.mask & (IN_CREATE | IN_MOVED_TO):
                # A directory created or moved in arrives as one event; what
                # it already holds is in no event (§6.2).
                self._spawn(self._seed(full, rel + "/"))
            elif ev.mask & (IN_DELETE | IN_MOVED_FROM):
                # A directory moved away reports nothing about its files; its
                # own entry, if it was empty, goes with them.
                for path in self._bound_paths(rel + "/"):
                    self._queue_event(path[len(self.root.prefix):], DELETED, None)
                self._queue_event(rel, DELETED, directory)
            return
        if not file_admitted(leaf, self.root.exclude, self.root.include):
            return
        if ev.mask & (IN_CREATE | IN_MOVED_TO):
            kind = CREATED
        elif ev.mask & (IN_DELETE | IN_MOVED_FROM):
            kind = DELETED
        else:
            kind = UPDATED
        self._queue_event(rel, kind, directory)

    def _queue_event(self, rel: str, kind: str, directory: bytes | None, *, arm: bool = True) -> None:
        prev = self._queue.get(rel)
        if prev is not None:
            merged = coalesce(prev[0], kind)
            if merged is None:
                del self._queue[rel]
                return
            kind = merged
            directory = directory if directory is not None else prev[1]
        self._queue[rel] = (kind, directory)
        if arm:
            self._arm()

    def requeue(self, rel: str) -> None:
        """Bind ``rel`` again from the disk: a file a deletion from elsewhere
        left in place (§5.4). Callable from any thread."""
        if self._loop is None or self.stopped:
            return
        self._loop.call_soon_threadsafe(self._queue_event, rel, UPDATED, None)

    def _arm(self) -> None:
        if self._loop is None or self.stopped:
            return
        if self._timer is not None:
            self._timer.cancel()
        self._timer = self._loop.call_later(
            self.debounce_ms / 1000, lambda: self._spawn(self.flush()),
        )

    async def _seed(self, directory: bytes, prefix: str) -> None:
        assert self._loop is not None
        walk = await self._loop.run_in_executor(None, self._walk, directory, prefix, False)
        for rel, parent in walk.files.items():
            self._queue_event(rel, CREATED, parent, arm=False)
        if walk.files:
            self._arm()

    # -- the walk (a worker thread) ---------------------------------------

    def _add_watch(self, directory: bytes, prefix: str) -> None:
        if self._ino is None:
            raise OSError(errno.EBADF, "the watcher is closed")
        wd = self._ino.add(directory)
        with self._lock:
            old = self._wds.get(wd)
            if old is not None and self._dirs.get(old[0]) == wd:
                del self._dirs[old[0]]  # the same directory, renamed
            self._wds[wd] = (directory, prefix)
            self._dirs[directory] = wd

    def _excluded(self, full: bytes, leaf: str) -> bool:
        """Never watched, never bound: this handler's own transient files,
        the root's ``exclude`` (files and directories, §2.5), and §8.4's
        exclusion list (the root's trash with it)."""
        if leaf.startswith(_PROBE_PREFIX) or _TEMP_NAME.match(leaf):
            return True
        if matches_exclude(leaf, self.root.exclude):
            return True
        try:
            resolved = os.path.realpath(os.fsdecode(full))
        except OSError:
            resolved = os.path.abspath(os.fsdecode(full))
        return self.root.exclusions.excludes(self._canonical_root, resolved)

    def _walk(self, top: bytes, prefix: str, whole_root: bool = True) -> _Walk:
        """List ``top`` and every directory beneath it, each watched BEFORE it
        is read, so a file created between is in the listing or reported by
        the watch (go -13-n §3a: listing first lost ~3 in 1000 under a
        burst). Entries are ``lstat``'d, never followed: a link is found as a
        link (A14-1), and a directory holding nothing admitted is found as an
        empty directory — never the root."""
        result = _Walk()
        stack: list[tuple[bytes, str]] = [(top, prefix)]
        while stack:
            directory, dprefix = stack.pop()
            at_root = whole_root and directory == top
            try:
                self._add_watch(directory, dprefix)
                names = sorted(os.listdir(directory))
            except OSError as exc:
                if at_root:
                    result.root_error = exc
                    return result
                if exc.errno in _ABSENT:
                    continue  # gone between its listing and its visit
                self._walk_refused(result, directory, exc)
                continue
            admitted = 0
            for leaf, disk_name in self._names(directory, dprefix, names):
                full = os.path.join(directory, disk_name)
                if self._excluded(full, leaf):
                    continue
                try:
                    st = os.lstat(full)
                except OSError as exc:
                    if exc.errno not in _ABSENT:
                        self._walk_refused(result, full, exc)
                        admitted += 1  # unread is never read as empty
                    continue
                if stat_mod.S_ISDIR(st.st_mode):
                    stack.append((full, dprefix + leaf + "/"))
                    admitted += 1
                elif stat_mod.S_ISREG(st.st_mode) or stat_mod.S_ISLNK(st.st_mode):
                    if file_admitted(leaf, self.root.exclude, self.root.include):
                        result.files[dprefix + leaf] = directory
                        admitted += 1
            if not admitted and dprefix and not at_root:
                result.files[dprefix[:-1]] = os.path.dirname(directory)
        return result

    def _walk_refused(self, result: _Walk, path: bytes, exc: OSError) -> None:
        """§6.2: a directory the walk cannot enter is recorded, never skipped
        as if empty; the walk is then no evidence of absence (§6.4)."""
        rel = os.path.relpath(os.fsdecode(path), self.root.filesystem_root)
        code = _refusal_code(exc)[1]
        self.root.state.record_refusal(self.root.prefix + rel, code)
        if result.incomplete is None:
            result.incomplete = f"{rel}: {exc.strerror or exc}"
            result.incomplete_error = exc

    def _names(self, directory: bytes, prefix: str, names: list[bytes]) -> list[tuple[str, bytes]]:
        """§8.5a over one directory's names (bytes order): ``(bound name, the
        disk name it is bound for)``."""
        groups: dict[str, list[bytes]] = {}
        for raw in names:
            try:
                text = raw.decode("utf-8", "strict")
            except UnicodeDecodeError:
                self.root.state.record_not_utf8(os.path.join(directory, raw))
                continue
            groups.setdefault(unicodedata.normalize("NFC", text), []).append(raw)
        out = []
        for leaf, forms in groups.items():
            out.append((leaf, self._winner(self.root.prefix + prefix + leaf, forms)))
        return out

    def _winner(self, tree_path: str, forms: list[bytes]) -> bytes:
        """The disk name a bound name is bound for: the only one, or, for a
        collision, the record's choice, else the first in bytes order — and
        the collision is recorded (§8.5a)."""
        if len(forms) == 1:
            return forms[0]
        recorded = self.root.state.collisions.get(tree_path)
        winner = forms[0]
        if recorded:
            chosen = os.fsencode(recorded[0])
            if chosen in forms:
                winner = chosen
        others = [f for f in forms if f != winner]
        self.root.state.record_collision(
            tree_path, [os.fsdecode(winner)] + [os.fsdecode(f) for f in others],
        )
        return winner

    def _forms(self, directory: bytes, leaf: str) -> list[bytes]:
        """The disk names in ``directory`` that are ``leaf`` once NFC-
        normalized, bytes order. ``OSError`` when it cannot be listed."""
        forms = []
        for raw in sorted(os.listdir(directory)):
            try:
                text = raw.decode("utf-8", "strict")
            except UnicodeDecodeError:
                continue
            if unicodedata.normalize("NFC", text) == leaf:
                forms.append(raw)
        return forms

    def _locate(self, rel: str, directory: bytes | None) -> tuple[str, bytes | None]:
        """Where the bound path ``rel`` is on the disk: ``("present", path)``,
        ``("absent", None)`` — the operating system said so — or
        ``("unknown", None)``, which is never evidence."""
        parts = rel.split("/")
        tree_path = self.root.prefix + rel
        try:
            if directory is None:
                directory = self._root_b
                for comp in parts[:-1]:
                    forms = self._forms(directory, comp)
                    if not forms:
                        return "absent", None
                    directory = os.path.join(directory, forms[0])
            forms = self._forms(directory, parts[-1])
        except OSError as exc:
            return ("absent", None) if exc.errno in _ABSENT else ("unknown", None)
        if not forms:
            return "absent", None
        return "present", os.path.join(directory, self._winner(tree_path, forms))

    # -- flush (§6.2) ------------------------------------------------------

    async def flush(self) -> None:
        """The debounce window closed: apply what it coalesced."""
        async with self._flush_lock:
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None
            batch, self._queue = self._queue, {}
            if self.halted or not batch:
                return
            if self.root.state.full:
                # §5.6: at the bound the root stops reconciling.
                self._set_error("the disk-state record is full")
                return
            for rel in sorted(batch):
                kind, directory = batch[rel]
                try:
                    await self._apply(rel, directory)
                except _RootUnreadableError:
                    return
                except Exception:  # noqa: BLE001 — a background task: log, go on
                    logger.exception("host/filesystem: watcher %s: %s", self.root.name, rel)

    async def _apply(self, rel: str, directory: bytes | None) -> None:
        """Bring ``rel`` into agreement with the disk. Whatever the event
        said, the disk is read again: a coalesced event is a hint."""
        assert self._loop is not None
        root = self.root
        tree_path = root.prefix + rel
        where, fs_path = self._locate(rel, directory)
        if where == "unknown":
            return
        pending = root.state.pending.get(tree_path)
        if pending is not None:
            # §5.6: a refused delivery is not a local change, in either
            # direction; a disk that changed since raced it, and is a
            # conflict, both versions kept.
            held = (
                await self._loop.run_in_executor(None, _disk_content, os.fsdecode(fs_path))
                if fs_path is not None else None
            )
            if held != pending.disk_held:
                root.state.record_conflict(
                    tree_path, "the disk changed while a delivery was pending",
                )
            return
        if fs_path is None:
            self._unbind_observed(tree_path)
            return
        try:
            st = os.lstat(fs_path)
        except OSError as exc:
            if exc.errno in _ABSENT:
                self._unbind_observed(tree_path)
            else:
                root.state.record_refusal(tree_path, _refusal_code(exc)[1])
            return
        if not self._contained(fs_path):
            logger.warning("host/filesystem: watcher %s: refusing %r (§8.3)", root.name, fs_path)
            return
        if stat_mod.S_ISLNK(st.st_mode):
            # A14-1: a link as written — its target's bytes, never followed.
            try:
                target = os.readlink(fs_path)
            except OSError as exc:
                if exc.errno not in _ABSENT:
                    root.state.record_refusal(tree_path, _refusal_code(exc)[1])
                return
            self._bind_entry(tree_path, bundle_link_entity(target))
            return
        if stat_mod.S_ISDIR(st.st_mode):
            # A14-1: a directory entry only where the directory is empty; any
            # other directory is inferred from the paths below it.
            empty = self._dir_empty(fs_path)
            bound = bound_bundle_entry(self._pathway.entity_tree, self._pathway.content_store, tree_path)
            if empty:
                self._bind_entry(tree_path, bundle_directory_entity())
            elif empty is False and bound is not None and bound.type == TYPE_BUNDLE_DIRECTORY:
                self._unbind(tree_path)
            return
        if not stat_mod.S_ISREG(st.st_mode):
            return  # a device, a FIFO, a socket: §1.1
        result = await self._loop.run_in_executor(None, self._chunk, tree_path, os.fsdecode(fs_path), st)
        if isinstance(result, OSError):
            if result.errno in _ABSENT:
                self._unbind_observed(tree_path)
            else:
                # §6.2 `[MUST]`: never bind a file it could not read.
                root.state.record_refusal(tree_path, _refusal_code(result)[1])
            return
        raw, built, blob_hash = result
        store = self._pathway.content_store
        if built is not None:
            for chunk in built.chunks:
                store.put(chunk)
            store.put(built.blob)
        bind_file_entry(
            self._pathway, root, tree_path, os.fsdecode(fs_path),
            self._ext.reverse_tracker, raw_bytes=raw, blob_hash=blob_hash,
            emit_ctx=_state_context(self._pathway.entity_tree.local_peer_id),
        )
        self._unbind_filled_dirs(tree_path)

    def _bind_entry(self, tree_path: str, entity: Entity) -> None:
        """Bind a link or a directory entry, unless it is bound already (an
        unchanged entry is not a write)."""
        tree = self._pathway.entity_tree
        h = entity.compute_hash()
        if tree.get(tree.normalize_uri(tree_path)) != h:
            self._ext.reverse_tracker.mark_written(tree_path, h)
            self._pathway.emit(
                tree_path, entity, _state_context(tree.local_peer_id),
            )
        self.root.state.saw(tree_path, h)
        self._unbind_filled_dirs(tree_path)

    def _unbind_filled_dirs(self, tree_path: str) -> None:
        """A directory with a path bound below it is not empty: the directory
        entry at any ancestor inside the root goes (the bundle's §2)."""
        tree = self._pathway.entity_tree
        store = self._pathway.content_store
        parent = tree_path.rsplit("/", 1)[0]
        while len(parent) + 1 > len(self.root.prefix):
            bound = bound_bundle_entry(tree, store, parent)
            if bound is not None and bound.type == TYPE_BUNDLE_DIRECTORY:
                self._unbind(parent, refill=False)
            parent = parent.rsplit("/", 1)[0]

    def _dir_empty(self, fs_path: bytes) -> bool | None:
        """Whether a directory holds nothing this root would bind (``None``:
        it cannot be read, which is never empty)."""
        try:
            names = os.listdir(fs_path)
        except OSError:
            return None
        for raw in names:
            try:
                leaf = unicodedata.normalize("NFC", raw.decode("utf-8", "strict"))
            except UnicodeDecodeError:
                continue
            full = os.path.join(fs_path, raw)
            if self._excluded(full, leaf):
                continue
            try:
                st = os.lstat(full)
            except OSError:
                continue
            if stat_mod.S_ISDIR(st.st_mode):
                return False
            if (stat_mod.S_ISREG(st.st_mode) or stat_mod.S_ISLNK(st.st_mode)) and file_admitted(
                leaf, self.root.exclude, self.root.include,
            ):
                return False
        return True

    def _chunk(self, tree_path: str, fs_path: str, st: os.stat_result):
        """Read and chunk (a worker thread): ``(raw, built, blob_hash)``, or
        the ``OSError`` that stopped the read. The stat cache first (§10.1):
        a file whose stat is unchanged, bound to the blob it caches, is not
        read."""
        cache = self._ext.stat_cache
        store = self._pathway.content_store
        cached = cache.lookup(fs_path, st, chunking=CHUNKING_FASTCDC_NC2, chunk_size=CHUNK_SIZE)
        if cached is not None and store.get(cached) is not None:
            bound = bound_entry(self._pathway.entity_tree, store, tree_path)
            content = (bound.data or {}).get("content") if bound is not None else None
            if isinstance(content, (bytes, bytearray)) and bytes(content) == bytes(cached):
                return None, None, bytes(cached)
        try:
            if st.st_size >= _STREAMING_THRESHOLD:
                _, blob_hash, _ = build_blob_streaming(
                    _open_read_nofollow_streaming(fs_path), store,
                )
                raw, built = None, None
            else:
                raw = _open_read_nofollow(fs_path)
                built = build_blob(raw)
                blob_hash = built.blob_hash
        except OSError as exc:
            return exc
        cache.store(fs_path, st, blob_hash, chunking=CHUNKING_FASTCDC_NC2, chunk_size=CHUNK_SIZE)
        return raw, built, bytes(blob_hash)

    def _contained(self, fs_path: bytes) -> bool:
        """§8.3 for a path the watcher reached: its parent, resolved, is the
        root or beneath it, and it is not on the exclusion list (§8.4)."""
        parent = os.path.realpath(os.fsdecode(os.path.dirname(fs_path)))
        root = self._canonical_root
        if not (parent == root or parent.startswith(root.rstrip(os.sep) + os.sep)):
            return False
        resolved = os.path.join(parent, os.fsdecode(os.path.basename(fs_path)))
        return not self.root.exclusions.excludes(root, resolved)

    # -- unbinds (§6.4) ----------------------------------------------------

    def _root_enumerable(self) -> bool:
        if identity_changed(self.root.state, self.root.filesystem_root):
            self._halt()
            return False
        try:
            os.listdir(self._root_b)
        except OSError:
            return False
        return True

    def _unbind_observed(self, tree_path: str) -> None:
        """A deletion the watcher observed: its own evidence, never held —
        but only from a root that is there to be read (§6.4)."""
        tree = self._pathway.entity_tree
        if tree.get(tree.normalize_uri(tree_path)) is None:
            return
        if not self._root_enumerable():
            if not self.halted:
                self._set_error("the root cannot be enumerated: nothing unbound")
            raise _RootUnreadableError
        self._unbind(tree_path)

    def _unbind(self, tree_path: str, *, refill: bool = True) -> None:
        self._ext.reverse_tracker.mark_written(tree_path)
        self.root.state.forget(tree_path)
        self._pathway.delete(tree_path, _state_context(self._pathway.entity_tree.local_peer_id))
        if refill:
            self._refill_parent(tree_path)

    def _refill_parent(self, tree_path: str) -> None:
        """The directory a path left may now be empty: bind its entry
        (A14-1) — never at the root."""
        parent = tree_path.rsplit("/", 1)[0]
        if len(parent) + 1 <= len(self.root.prefix):
            return
        where, fs_path = self._locate(parent[len(self.root.prefix):], None)
        if where != "present" or fs_path is None:
            return
        try:
            if not stat_mod.S_ISDIR(os.lstat(fs_path).st_mode):
                return
        except OSError:
            return
        if self._dir_empty(fs_path):
            self._bind_entry(parent, bundle_directory_entity())

    def _bound_paths(self, under: str = "") -> list[str]:
        """Every peer-relative path bound beneath the root (and ``under``)."""
        tree = self._pathway.entity_tree
        base = tree.normalize_uri(self.root.prefix)
        own = tree.normalize_uri(self.root.prefix + under)
        return [self.root.prefix + uri[len(base):] for uri in tree.list_prefix(own)]

    def _bound_entries(self) -> list[tuple[str, bytes]]:
        """Every entry bound under the root (file, link, empty directory),
        with its hash."""
        tree = self._pathway.entity_tree
        store = self._pathway.content_store
        out = []
        for path in self._bound_paths():
            h = tree.get(tree.normalize_uri(path))
            entity = store.get(h) if h is not None else None
            if entity is not None and entity.type in BUNDLE_ENTRY_TYPES:
                out.append((path, bytes(h)))
        return out

    def _gone(self, tree_path: str, h: bytes) -> bool:
        """Positively gone: the operating system says the path is absent, the
        entity bound there is the one this peer saw on its disk, and no
        delivery is pending for it (§5.6)."""
        if tree_path in self.root.state.pending:
            return False
        if self.root.state.seen_as(tree_path) != bytes(h):
            return False
        return self._locate(tree_path[len(self.root.prefix):], None)[0] == "absent"

    async def rescan(self) -> WatchError | None:
        """§10.2's recovery, and the initial scan: walk the root, bind what
        is there, and — when the walk is complete and of the recorded root —
        unbind what is gone, under the hold (§6.4)."""
        async with self._rescan_lock:
            return await self._rescan()

    async def _rescan(self) -> WatchError | None:
        assert self._loop is not None
        if self.stopped:
            return None
        if identity_changed(self.root.state, self.root.filesystem_root):
            self._halt()
            return WatchError(409, "conflict", "root_identity_changed")
        if self.halted:
            logger.info("host/filesystem: watcher %s: the recorded root is back", self.root.name)
            self.halted = False
        self.check_confirm()
        walk = await self._loop.run_in_executor(None, self._walk, self._root_b, "")
        if walk.root_error is not None:
            exc = walk.root_error
            reason = f"readdir: the root cannot be enumerated: {exc.strerror or exc}"
            self._set_error(reason)
            status, code = _refusal_code(exc)
            return WatchError(status, code, reason)
        for rel, directory in walk.files.items():
            self._queue_event(rel, UPDATED, directory, arm=False)
        await self.flush()
        if self.halted:
            return WatchError(409, "conflict", "root_identity_changed")
        if walk.incomplete is not None:
            reason = f"walk incomplete, nothing unbound: {walk.incomplete}"
            self._set_error(reason)
            assert walk.incomplete_error is not None
            status, code = _refusal_code(walk.incomplete_error)
            return WatchError(status, code, reason, partial=True)
        self._reconcile(set(walk.files))
        return None

    def _reconcile(self, found: set[str]) -> None:
        bound = self._bound_entries()
        gone = [
            (p, h) for p, h in bound
            if p[len(self.root.prefix):] not in found and self._gone(p, h)
        ]
        if not gone:
            self._clear_hold()
            self._set_active()
            return
        state = read_watch_state(self._pathway, self.root.name)
        if len(gone) == len(bound) or len(gone) > _fraction(state) * len(bound):
            self._hold(gone, state)
            return
        self._clear_hold()
        for path, _ in gone:
            self._unbind(path)
        self._set_active()

    def _hold(self, gone: list[tuple[str, bytes]], state: dict[str, Any] | None) -> None:
        """Hold a mass unbind for the owner. The same set is the same hold,
        keeping ``hold`` and any ``confirm_hold``; another set is a new hold
        that clears ``confirm_hold``."""
        key = _hold_key(gone)
        state = state or {}
        if (
            self._held is not None and self._held.key == key
            and state.get("hold") == self._held.id and state.get("status") == "held"
        ):
            return
        self._held = _Hold(id=secrets.token_hex(16), key=key, entries=list(gone))
        logger.warning(
            "host/filesystem: watcher %s: holding %d unbinds for the owner (hold %s)",
            self.root.name, len(gone), self._held.id,
        )
        self._write(
            status="held", hold=self._held.id, held_unbinds=len(gone), confirm_hold=None,
        )

    def _clear_hold(self) -> None:
        if self._held is None:
            return
        self._held = None
        self._write(hold=None, held_unbinds=None, confirm_hold=None)

    def check_confirm(self) -> None:
        """The owner wrote ``confirm_hold``: release the hold it names, if it
        is still the current one, of the recorded root, and every held path
        is still bound to the entity it was held with and still gone."""
        held = self._held
        if held is None or self.stopped:
            return
        state = read_watch_state(self._pathway, self.root.name) or {}
        if state.get("confirm_hold") != held.id:
            return
        if identity_changed(self.root.state, self.root.filesystem_root):
            self._halt()
            return
        tree = self._pathway.entity_tree
        still = [
            (p, h) for p, h in held.entries
            if tree.get(tree.normalize_uri(p)) == h and self._gone(p, h)
        ]
        if len(still) != len(held.entries):
            logger.warning(
                "host/filesystem: watcher %s: hold %s confirmed after its set "
                "changed: nothing released", self.root.name, held.id,
            )
            return
        self._held = None
        for path, _ in still:
            self._unbind(path)
        self._write(
            status="active", hold=None, held_unbinds=None, confirm_hold=None,
        )


# -----------------------------------------------------------------------------
# Starting, and the operation (§4.5)
# -----------------------------------------------------------------------------


def _valid_debounce(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


async def start_watcher(
    ext: HostFilesystemExtension, root: RootMapping, debounce_ms: int | None = None,
) -> tuple[Entity | None, WatchError | None]:
    """Start (or restart) ``root``'s watcher. The state it reports is what it
    observed (§4.5): ``"active"`` only after the platform watcher started and
    the initial scan succeeded."""
    pathway = ext.emit_pathway
    assert pathway is not None
    existing = ext.watchers.pop(root.name, None)
    if existing is not None:
        await existing.stop()
    if debounce_ms is None:
        stored = (read_watch_state(pathway, root.name) or {}).get("debounce_ms")
        debounce_ms = stored if _valid_debounce(stored) else DEFAULT_DEBOUNCE_MS
    if identity_changed(root.state, root.filesystem_root):
        write_watch_state(
            pathway, root.name, status="error", error_message="root_identity_changed",
            debounce_ms=debounce_ms,
        )
        return None, WatchError(409, "conflict", "root_identity_changed")
    watcher = RootWatcher(ext, root, debounce_ms)
    err = await watcher.start()
    if not watcher.stopped:
        ext.watchers[root.name] = watcher
    if err is not None:
        if watcher.stopped and err.code != "conflict":
            write_watch_state(
                pathway, root.name, status="error", error_message=err.reason,
                debounce_ms=debounce_ms,
            )
        return None, err
    # §5.3: a write the filesystem refused is retried when the watcher starts.
    loop = asyncio.get_running_loop()
    await loop.run_in_executor(None, lambda: run_pending(ext, refused=True, root=root))
    return watcher._write(), None


async def handle_watch(
    ext: HostFilesystemExtension, params: dict[str, Any], ctx: HandlerContext,
) -> dict[str, Any]:
    """§4.5: start or stop the watcher of the root the resource names."""
    target, err = require_single_resource_target(
        ctx, "host/filesystem:watch requires a resource target (§4.0)",
    )
    if err is not None:
        return err
    assert target is not None
    own = f"/{ctx.local_peer_id}/"
    rel = target[len(own):] if target.startswith(own) else target.lstrip("/")
    rest = rel[len(NAMESPACE_PREFIX):] if rel.startswith(NAMESPACE_PREFIX) else None
    if not rest or "/" in rest:
        return error_response(400, "invalid_request", "watch names exactly one root")
    root = ext.roots.get(rest)
    if root is None:
        return no_root_mapping(target)
    params = params if isinstance(params, dict) else {}
    action = params.get("action", "start")
    if action not in ("start", "stop"):
        return error_response(400, "invalid_params", "action is \"start\" or \"stop\" (§3.3)")
    debounce = params.get("debounce_ms")
    if debounce is not None and not _valid_debounce(debounce):
        return error_response(400, "invalid_params", "debounce_ms is a uint (§3.3)")
    pathway = ctx.emit_pathway

    if action == "stop":
        if read_watch_state(pathway, root.name) is None:
            return error_response(404, "watcher_not_found", f"no watcher for root: {root.name}")
        watcher = ext.watchers.pop(root.name, None)
        if watcher is not None:
            await watcher.stop()
        entity = write_watch_state(
            pathway, root.name, status="stopped", hold=None, held_unbinds=None,
        )
        return {"status": 200, "result": entity.to_dict()}

    entity, failure = await start_watcher(ext, root, debounce)
    if failure is not None:
        return error_response(failure.status, failure.code, failure.reason)
    assert entity is not None
    return {"status": 200, "result": entity.to_dict()}


class WatchStateListener:
    """The owner writing ``confirm_hold`` releases the hold it names when it
    is written (§6.4), not at the next rescan."""

    def __init__(self, ext: HostFilesystemExtension) -> None:
        self._ext = ext

    async def on_change(self, event: ChangeEvent) -> None:
        local = self._ext.local_peer_id or ""
        own = f"/{local}/{WATCH_CONFIG_PREFIX}"
        if not event.uri.startswith(own):
            return
        name = event.uri[len(own):]
        watcher = self._ext.watchers.get(name) if "/" not in name else None
        if watcher is not None:
            watcher.check_confirm()


__all__ = [
    "DEFAULT_DEBOUNCE_MS",
    "DEFAULT_MAX_UNBIND_FRACTION",
    "RootWatcher",
    "WatchError",
    "WatchStateListener",
    "coalesce",
    "handle_watch",
    "read_watch_state",
    "start_watcher",
    "watch_state_path",
    "write_watch_state",
]
