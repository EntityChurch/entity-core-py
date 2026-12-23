"""``read`` / ``write`` / ``list`` / ``delete`` (EXTENSION-HOST-FILESYSTEM 0.4 §4).

Every operation resolves its target in one step (:func:`_resolve`, §4.0) and
answers the operating system the same way (:func:`_os_refusal`). A ``read``
or ``write`` RESULT is the file entity with its blob (and its chunks, at or
below the inline threshold) on the wire envelope's ``included`` (CONTENT
§4.3, §5.2; §10.1 makes both MUST); what it BINDS is the file-bundle entry
(:mod:`entity_handlers.host_filesystem.bundle`).

What lives outside this module:

* The extension shell (root mappings, internal hooks, type
  registration) lives in :mod:`entity_handlers.host_filesystem.extension`.
* The dispatcher (operation switch) lives in
  :mod:`entity_handlers.host_filesystem.handler`.
* The reverse-write subscription loop lives in
  :mod:`entity_handlers.host_filesystem.reverse`.
"""

from __future__ import annotations

import errno
import logging
import mimetypes
import os
import stat as stat_mod
import unicodedata
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from entity_core.handlers.context import HandlerContext, peer_own_act
from entity_core.protocol.entity import Entity
from entity_core.protocol.framing import MAX_MESSAGE_SIZE
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitContext
from entity_core.utils.ecf import HASH_MALFORMED, Hash, hash_form

from entity_handlers._common import error_response, require_single_resource_target
from entity_handlers.content.chunking import (
    CHUNK_SIZE,
    CHUNK_TYPE,
    CHUNKING_FASTCDC_NC2,
    INLINE_THRESHOLD,
    blob_defect,
    build_blob,
    build_blob_streaming,
    reassemble_content,
    recompute_blob,
)
from entity_handlers.host_filesystem.bundle import (
    bound_entry,
    bundle_file_entity,
    entry_executable,
    executable_for,
)
from entity_handlers.host_filesystem.config import (
    RootMapping,
    find_root_mapping,
    matches_exclude,
    matches_include,
    resolve_fs_path,
)
from entity_handlers.host_filesystem.types import (
    TYPE_DELETED,
    TYPE_DIRECTORY,
    TYPE_FILE,
)

if TYPE_CHECKING:
    from entity_core.storage.emit import EmitPathway
    from entity_handlers.host_filesystem.extension import HostFilesystemExtension

logger = logging.getLogger(__name__)

# §3.2's bytes-mode ceiling. Tracks the framing layer's negotiated frame max
# so the constraint stays consistent if the wire limit ever moves; the
# framing layer is the authoritative gate, this is the in-handler net.
_BYTES_MODE_MAX_SIZE: int = MAX_MESSAGE_SIZE


# -----------------------------------------------------------------------------
# Media-type derivation (§4.1, §4.3 — guess via the standard mime registry)
# -----------------------------------------------------------------------------

def _guess_media_type(path: str) -> str | None:
    """Mirror Go's ``mime.TypeByExtension`` via Python's stdlib.

    Returns None when the extension is unknown — the ``media_type``
    field stays absent rather than carrying a guessed-wrong value
    (v1.2 §2.1 prefers absence over guess).
    """
    mt, _ = mimetypes.guess_type(path, strict=False)
    return mt


def _pick_media_type(supplied: Any, path: str) -> str | None:
    """Caller-supplied wins; fall back to the path-extension guess."""
    if isinstance(supplied, str) and supplied:
        return supplied
    return _guess_media_type(path)


# -----------------------------------------------------------------------------
# Atomic FS write (§4.3 SHOULD; §5.3 same SHOULD on reverse-write)
# -----------------------------------------------------------------------------

#: The mode of a file this handler creates; a replaced file keeps its own.
_NEW_FILE_MODE = 0o644


def file_mode(base: int, executable: bool | None) -> int:
    """The mode a write leaves a file with: ``base`` (the replaced file's, or
    the default), with the entry's flag applied when it has one. Setting the
    flag adds execute wherever read is set; clearing it removes every execute
    bit; every other bit stays the bridge's (FILES A14-4: *"a write that
    replaces a file keeps its mode"*)."""
    base &= 0o7777
    if executable is None:
        return base
    if executable:
        return base | 0o100 | ((base & 0o044) >> 2)
    return base & ~0o111


def _target_mode(fs_path: str, executable: bool | None) -> int:
    try:
        base = os.stat(fs_path, follow_symlinks=False).st_mode
    except OSError:
        base = _NEW_FILE_MODE
    return file_mode(base, executable)


def atomic_write_file(fs_path: str, data: bytes, *, executable: bool | None = None) -> None:
    """Sibling-temp + fsync(file) + rename + fsync(dir): a power loss
    leaves either the prior content intact or the new content fully
    committed, and the rename itself is durable.

    The full POSIX recipe (PostgreSQL ``durable_rename``, SQLite
    ``unixSync``, LWN "Ensuring data reaches disk"):

    1. Open a sibling temp file in the same directory.
    2. Write all bytes; ``fsync(tmp_fd)``; close.
    3. ``rename(tmp, final)`` — atomic on POSIX within one directory.
    4. ``fsync(parent_dir_fd)`` — POSIX does NOT promise the rename
       is durable until the directory inode is sync'd, so portable
       code MUST sync the parent dir after a rename. This is not an
       ext4-specific quirk; it applies to every POSIX filesystem.

    Security hardening (F-4): the temp file is opened with
    ``O_NOFOLLOW`` so a leaf-symlink at the temp path itself can't
    escape the directory. The final rename target is checked by the
    caller-side ``resolve_fs_path`` for path traversal but a symlink
    *at the leaf* needs the read-side ``O_NOFOLLOW`` in
    :func:`_open_read_nofollow` to be defeated end-to-end. Atomic
    write itself only writes to the temp path then renames over the
    target, so a leaf symlink at the target wouldn't be followed —
    ``rename`` doesn't traverse symlinks, it replaces the target name.
    """
    dir_name = os.path.dirname(fs_path) or "."
    base = os.path.basename(fs_path)
    mode = _target_mode(fs_path, executable)
    # tempfile.mkstemp doesn't expose O_NOFOLLOW or let us tune the
    # umask precisely. We build the temp open ourselves so the flags
    # are explicit and a leaf-symlink at the temp path can't escape.
    tmp_path = _make_temp_path(dir_name, base)
    fd = os.open(
        tmp_path,
        os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
        0o600,
    )
    try:
        with os.fdopen(fd, "wb") as fp:
            fp.write(data)
            fp.flush()
            os.fchmod(fp.fileno(), mode)
            os.fsync(fp.fileno())
        os.replace(tmp_path, fs_path)
        # POSIX rename persistence: fsync the parent dir so the rename
        # itself survives a power loss (file data was already fsync'd
        # above). Mirrors PostgreSQL's `durable_rename`.
        try:
            dirfd = os.open(dir_name, os.O_RDONLY | os.O_DIRECTORY)
        except OSError:
            # Some POSIX-y filesystems (FUSE, network mounts) refuse
            # O_DIRECTORY open of a path. Fall back to a plain open;
            # if the FS refuses fsync too, we've done what we can.
            dirfd = os.open(dir_name, os.O_RDONLY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _make_temp_path(dir_name: str, base: str) -> str:
    """Build a unique sibling-temp path inside ``dir_name``.

    Mirrors ``tempfile.mkstemp``'s name shape but lets us own the
    ``os.open`` call (so we can pass ``O_NOFOLLOW``). The name is
    dot-prefixed so default ``ls`` hides it during the rename window.
    """
    import secrets

    while True:
        candidate = os.path.join(
            dir_name, f".{base}.{secrets.token_hex(6)}.tmp"
        )
        if not os.path.lexists(candidate):
            return candidate


def _open_read_nofollow(fs_path: str) -> bytes:
    """Read ``fs_path`` with ``O_NOFOLLOW`` on the leaf.

    Defeats the F-4 leaf-symlink hole: if the path resolved by the
    caller-side ``resolve_fs_path`` turns out to be a symlink at the
    leaf (either because the validation only canonicalized the parent
    dir, or because of TOCTOU between validation and open), the open
    fails with ``OSError(ELOOP)`` instead of escaping the root.

    Intermediate-component symlink swaps still slip through this
    defense — closing them requires ``openat2(RESOLVE_BENEATH)`` on
    Linux ≥5.6 or the userspace openat-walk on older / non-Linux.
    Tracked as a Phase-5 follow-up; ``O_NOFOLLOW`` is the cheap and
    correct-for-the-leaf-case fix that lands now.
    """
    fd = os.open(fs_path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as fp:
        return fp.read()


# v1.3 §4.3 + §5.3 L4 SHOULD: stream reassembly + streaming ingest for
# blob sizes ≥ 64 MiB. Threshold is RECOMMENDED, not normative — we
# MAY stream at any size. Python's pure-Python FastCDC throughput
# (~10 MiB/s measured) makes "stream everything ≥ a few MiB" a real
# benefit; we keep the 64 MiB threshold to match the spec's
# coordination value, with stream-at-any-size MAY-justification
# tracked for a follow-up impl decision.
_STREAMING_THRESHOLD: int = 64 * 1024 * 1024
_STREAM_READ_BLOCK: int = 4 * 1024 * 1024  # 4 MiB read granularity


def _open_read_nofollow_streaming(fs_path: str):
    """Open ``fs_path`` with ``O_NOFOLLOW`` and yield it in chunks.

    Pairs with :func:`stream_chunks` for streaming ingest. Returns the
    file object (so the caller controls close) and an iterator that
    yields ``_STREAM_READ_BLOCK``-sized blocks. The chunker buffers
    internally; this just controls how aggressively we pull bytes off
    disk.
    """
    fd = os.open(fs_path, os.O_RDONLY | os.O_NOFOLLOW)
    fp = os.fdopen(fd, "rb")

    def _stream():
        try:
            while True:
                block = fp.read(_STREAM_READ_BLOCK)
                if not block:
                    return
                yield block
        finally:
            fp.close()

    return _stream()


def atomic_write_file_stream(fs_path: str, blocks, *, executable: bool | None = None) -> int:
    """Streaming variant of :func:`atomic_write_file`.

    Same fsync(file) + rename + fsync(dir) recipe as the non-streaming
    version. Accepts an iterator of byte blocks instead of a single
    bytes; useful for blob sizes ≥ 64 MiB where buffering the full
    payload in memory is wasteful. Returns the total bytes written
    so the caller can stat-cache against the right size without an
    extra syscall.

    The temp open still uses ``O_NOFOLLOW`` per F-4. The rename(2)
    semantics that make leaf symlinks at the *target* safe also apply
    here — rename replaces the directory entry without following.
    """
    dir_name = os.path.dirname(fs_path) or "."
    base = os.path.basename(fs_path)
    mode = _target_mode(fs_path, executable)
    tmp_path = _make_temp_path(dir_name, base)
    fd = os.open(
        tmp_path,
        os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
        0o600,
    )
    written = 0
    try:
        with os.fdopen(fd, "wb") as fp:
            for block in blocks:
                if not block:
                    continue
                fp.write(block)
                written += len(block)
            fp.flush()
            os.fchmod(fp.fileno(), mode)
            os.fsync(fp.fileno())
        os.replace(tmp_path, fs_path)
        # POSIX dir-fsync per §10.2 L3 — same as atomic_write_file.
        try:
            dirfd = os.open(dir_name, os.O_RDONLY | os.O_DIRECTORY)
        except OSError:
            dirfd = os.open(dir_name, os.O_RDONLY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return written


# -----------------------------------------------------------------------------
# §4.0: one resolution for every operation, and what the OS says
# -----------------------------------------------------------------------------


@dataclass
class _Resolved:
    root: RootMapping
    tree_path: str
    fs_path: str
    relative_path: str


def _resolve(
    ext: HostFilesystemExtension, ctx: HandlerContext, operation: str, *,
    writing: bool = False,
) -> tuple[_Resolved | None, dict[str, Any] | None]:
    """§4.0 ``resolve_target`` and §8.1 ``find_root_mapping``, once, for
    every operation: the effective target (absent ``400 path_required``,
    more than one ``400 ambiguous_resource``, a pattern ``400
    malformed_resource``), a path that is not NFC ``400 malformed_resource``
    (Am. 10 A10-1: the handler never normalizes the caller's path — the answer
    would name a path the caller did not send), the root (``404
    root_mapping_not_found``), ``read_only`` for a write (``403
    read_only_root``), and §8.3/§8.4's containment (``403
    path_traversal_rejected``)."""
    tree_path, err = require_single_resource_target(
        ctx, f"host/filesystem:{operation} requires a resource target (§4.0)",
        listing=operation == "list",
    )
    if err is not None:
        return None, err
    assert tree_path is not None
    try:
        tree_path.encode("utf-8", "strict")
    except UnicodeEncodeError:
        # §8.5a: a name that is not valid UTF-8 is never bound (ECF requires
        # strict UTF-8), so no request names one.
        return None, error_response(
            400, "malformed_resource", "the path is not valid UTF-8 (§8.5a)",
        )
    if unicodedata.normalize("NFC", tree_path) != tree_path:
        return None, error_response(
            400, "malformed_resource",
            "the path is not NFC; a name is bound NFC-normalized (§8.5a)",
        )
    root = find_root_mapping(ext.roots, tree_path, ext.local_peer_id or "")
    if root is None:
        return None, no_root_mapping(tree_path)
    if writing and root.read_only:
        return None, error_response(403, "read_only_root", "root mapping is read-only")
    try:
        fs_path, relative_path = resolve_fs_path(root, _peer_relative(tree_path, ext))
    except PermissionError as exc:
        return None, error_response(403, "path_traversal_rejected", str(exc))
    return _Resolved(root, tree_path, fs_path, relative_path), None


def no_root_mapping(tree_path: str) -> dict[str, Any]:
    """§8.1 / Appendix A: the one answer for a path under no configured root,
    for every operation (``watch`` included)."""
    return error_response(
        404, "root_mapping_not_found", f"no root mapping for path: {tree_path}"
    )


def _peer_relative(tree_path: str, ext: HostFilesystemExtension) -> str:
    own = f"/{ext.local_peer_id}/"
    return tree_path[len(own):] if ext.local_peer_id and tree_path.startswith(own) else tree_path


def disk_forms(parent: str, leaf: str) -> list[str]:
    """§8.5a: the names in ``parent`` that are ``leaf`` once NFC-normalized,
    in the bytes order of their disk names (A10-2). A name that is not valid
    UTF-8 is no name here (it is not bound)."""
    try:
        raw = os.listdir(os.fsencode(parent))
    except OSError:
        return []
    forms: list[bytes] = []
    for name in raw:
        try:
            text = name.decode("utf-8", "strict")
        except UnicodeDecodeError:
            continue
        if unicodedata.normalize("NFC", text) == leaf:
            forms.append(name)
    return [n.decode("utf-8") for n in sorted(forms)]


def _disk_path(
    resolved: _Resolved, *, writing: bool = False,
) -> tuple[str | dict[str, Any], str]:
    """§8.5a: the disk file a request's NFC name addresses, or an error.

    No disk name is that name: the literal path (a create writes the NFC
    name). One is, in another form (a disk that normalizes on write): that
    file — it is the bound one, not a new file. Two or more are a
    **collision**: a read is served the first in the bytes order of the disk
    names, the one bound (A10-2); a write or a delete is ``409 conflict``
    (A10-1), so neither file is overwritten or unlinked. A mapped name is
    checked for containment again (§8.3), as any path is."""
    fs_path = resolved.fs_path
    parent, leaf = os.path.split(fs_path)
    if not leaf:
        return fs_path, resolved.relative_path
    forms = disk_forms(parent, leaf)
    if len(forms) > 1 and writing:
        return error_response(
            409, "conflict",
            "the disk holds more than one name for this path (§8.5a)",
        ), resolved.relative_path
    if not forms or forms[0] == leaf:
        return fs_path, resolved.relative_path
    tree_parent = resolved.tree_path.rsplit("/", 1)[0]
    try:
        mapped, rel = resolve_fs_path(
            resolved.root, "/".join((_strip_peer(tree_parent), forms[0])),
        )
    except PermissionError as exc:
        return error_response(403, "path_traversal_rejected", str(exc)), resolved.relative_path
    return mapped, rel


def _strip_peer(path: str) -> str:
    if path.startswith("/"):
        parts = path.split("/", 2)
        return parts[2] if len(parts) == 3 else ""
    return path


#: §4.0: *"absent means the operating system said no such file (ENOENT,
#: ENOTDIR) and nothing else."*
_ABSENT = frozenset({errno.ENOENT, errno.ENOTDIR})
#: §4.0: a refusal of an access the grant covered — permission denied,
#: operation not permitted, a read-only filesystem.
_REFUSED = frozenset({errno.EACCES, errno.EPERM, errno.EROFS})


def _absent(exc: OSError) -> bool:
    return exc.errno in _ABSENT


#: ``500 io_error``, one emit per §3.3-enumerated syscall, each message led
#: by it (the 500 census reads the verb off the literal).
_IO_ERROR = {
    "stat": lambda e: error_response(500, "io_error", f"stat: {e.strerror or e}"),
    "read": lambda e: error_response(500, "io_error", f"read: {e.strerror or e}"),
    "write": lambda e: error_response(500, "io_error", f"write: {e.strerror or e}"),
    "mkdir": lambda e: error_response(500, "io_error", f"mkdir: {e.strerror or e}"),
    "readdir": lambda e: error_response(500, "io_error", f"readdir: {e.strerror or e}"),
    "delete": lambda e: error_response(500, "io_error", f"delete: {e.strerror or e}"),
}


def _os_refusal(exc: OSError, syscall: str) -> dict[str, Any]:
    """§4.0 `[MUST]` for a failure that is not *absent* (the caller answers
    ENOENT/ENOTDIR with its own ``404``, see :func:`_absent`): the OS
    refusing an access the grant covered is ``403 filesystem_refused`` —
    never ``404``, never silent; a leaf symlink (``ELOOP`` under
    ``O_NOFOLLOW``) is §8.3's ``403 path_traversal_rejected``; anything else
    is ``500 io_error`` naming ``syscall``.

    ⛔ Every OS failure here was ``500 io_error``, and existence was asked of
    ``os.path.exists``, which answers *false* on a permission failure — so a
    file the process may not read was ``404 file_not_found`` (HFS-12)."""
    if exc.errno == errno.ELOOP:
        return error_response(
            403, "path_traversal_rejected", "the target is a symlink (§8.3)",
        )
    if exc.errno in _REFUSED:
        return error_response(
            403, "filesystem_refused", "the operating system refused the access (§4.0)",
        )
    return _IO_ERROR[syscall](exc)


# -----------------------------------------------------------------------------
# Helpers: chunk + persist via the CONTENT v3.5 substrate
# -----------------------------------------------------------------------------

#: The namespace a content-mode `write` admits a blob in: the one LOCAL-FILES'
#: own grant names (A-67 §15.5, G-22a-4 as go reads it).
_CONTENT_NAMESPACE = "system/content"


def _admit_by_hash(ctx: HandlerContext, h: Hash) -> Entity | None:
    """⛔ A-67 §15.5 / `-L` Amendment 5 item 3: the entity a content-mode
    `write` may read for ``h``, or ``None`` (answered as not held).

    Supplied in ``included`` (validated against the key it arrived under),
    or bound at ``system/content/{hex(H)}`` with a `get` of that leaf passing
    in ``system/content``'s frame under the principal's own capability. A
    store hit is neither: a caller holding `write` could otherwise put any
    blob this peer holds into a file it can read. Only the peer's own act
    (core -C Amendment 1: no capability AND the dispatch marked ``PEER``) reads
    the store unjudged, as at CONTENT `get`; an absent capability alone did
    until 2026-11-23.
    """
    from entity_core.capability.checking import check_path_permission
    from entity_core.handlers.context import constraint_keys_declared
    from entity_core.protocol.framing import HashValidationError, validate_entity_hash
    from entity_core.utils.ecf import hash_equals

    for key, d in (ctx.included or {}).items():
        if not (isinstance(d, dict) and hash_equals(key, h)):
            continue
        keyed = {**d, "content_hash": bytes(key)}
        try:
            validate_entity_hash(keyed)
        except HashValidationError:
            return None
        return Entity.from_wire_dict(keyed)[0]
    store = ctx.emit_pathway.content_store
    if peer_own_act(ctx):
        return store.get(h)
    leaf = f"{_CONTENT_NAMESPACE}/{bytes(h).hex()}"
    tree = ctx.emit_pathway.entity_tree
    if tree.get(tree.normalize_uri(leaf)) != h:
        return None
    if not check_path_permission(
        ctx.caller_capability, "get", leaf, ctx.local_peer_id,
        handler_pattern=_CONTENT_NAMESPACE,
        granter_peer_id=ctx.caller_capability_granter_peer_id,
        # §5.6: the skip, for `system/content` — the handler that owns the
        # leaf, not LOCAL-FILES. Omitted, `None` read every entry.
        declared_constraint_keys=constraint_keys_declared(ctx, _CONTENT_NAMESPACE),
    ):
        return None
    return store.get(h)


def _chunk_and_persist(
    raw_bytes: bytes, ctx: HandlerContext
) -> tuple[Hash, Entity, list[Entity]]:
    """Make ``raw_bytes``' canonical blob, persist blob + chunks via the
    content store, and return (blob_hash, blob_entity, chunk_entities).

    The one producer (CONTENT v3.9 §1.3): the same bytes through any
    handler are the same blob and the same chunks.
    """
    result = build_blob(raw_bytes)
    store = ctx.emit_pathway.content_store
    for chunk in result.chunks:
        store.put(chunk)
    store.put(result.blob)
    return result.blob_hash, result.blob, result.chunks


def _build_included(
    blob_hash: Hash,
    blob: Entity,
    chunks: list[Entity] | None,
    *,
    ctx: HandlerContext,
) -> dict[bytes, dict[str, Any]]:
    """Build the response envelope's ``included`` map.

    CONTENT v3.5 §5.2 / v1.2 §10.1 MUST: the blob entity is always
    included. CONTENT v3.5 §4.3 / v1.2 §10.1 MUST: chunks are also
    included iff ``blob.total_size <= INLINE_THRESHOLD`` (64 KiB).

    When ``chunks`` is None (the dedup-write branch, where we don't
    have the freshly-built chunks in scope), the small-blob branch
    looks them up from the content store by hash. Missing chunks at
    this point would be a system invariant violation — for the dedup-
    write path we just wrote them, and for the read path we just
    chunked them — so absence here is a quiet skip rather than an
    error, mirroring CONTENT §6.2 "best-effort SHOULD inline".
    """
    included: dict[bytes, dict[str, Any]] = {blob_hash: blob.to_dict()}
    total_size = int(blob.data.get("total_size", 0))
    if total_size > INLINE_THRESHOLD:
        return included

    if chunks is not None:
        for c in chunks:
            included[c.compute_hash()] = c.to_dict()
        return included

    # Dedup-write branch: enumerate from the blob's chunk-hash list.
    store = ctx.emit_pathway.content_store
    for ch in blob.data.get("chunks", []):
        if not isinstance(ch, (bytes, bytearray)):
            continue
        key = bytes(ch)
        if key in included:
            continue
        ent = store.get(key)
        if ent is not None:
            included[key] = ent.to_dict()
    return included


def _envelope_response(
    file_entity: Entity, included: dict[bytes, dict[str, Any]]
) -> dict[str, Any]:
    """Return the file entity as ``result`` + the inline bundle in
    ``envelope_included`` for the outer wire envelope.

    DOMAIN-LOCAL-FILES v1.2 §4.1 uses ``result: file_entity`` +
    ``ctx.include(blob_hash, blob)`` — the bundle rides on the wire
    envelope's outer ``included``, not inside a ``system/envelope``
    wrapper. The peer dispatch consumes ``envelope_included`` at
    wire-send time (see :func:`entity_core.peer.peer._collect_wire_included`)
    and merges it into the outgoing wire envelope.

    Returning the file entity directly as ``result`` also matches the
    validate-peer's expectation that ``respData.Result`` decodes as a
    ``host/filesystem/file`` entity (not a ``system/envelope``).
    """
    return {
        "status": 200,
        "result": file_entity.to_dict(),
        "envelope_included": included,
    }


# -----------------------------------------------------------------------------
# The bound entry (FILES A14-1, A14-3; HOST-FILESYSTEM §6.2)
# -----------------------------------------------------------------------------


def unchanged_entry(
    pathway: EmitPathway, tree_path: str, raw_bytes: bytes | None, blob_hash: Hash,
    executable: bool,
) -> bool:
    """§6.2 / F-3 as A14-3 restates it: *an unchanged entry is not a write.*
    The comparison is over the entry, content and flag. The bytes hash, under
    the bound blob's OWN ``chunking`` and ``chunk_size`` (never a local
    default), to the ``content`` already bound at ``tree_path``, and the flag
    is the same. A change to the flag alone IS a write.

    ``blob_hash`` is the bytes' blob at the local default. The bound blob's
    own parameters are tried only when they differ from it, and only when
    this peer holds that blob; a recompute that cannot run answers *changed*
    (CONTENT 3.9 §3.3), so the bind goes ahead.
    """
    store = pathway.content_store
    bound = bound_entry(pathway.entity_tree, store, tree_path)
    if bound is None or entry_executable(bound) != executable:
        return False
    content = (bound.data or {}).get("content")
    if not isinstance(content, (bytes, bytearray)):
        return False
    if bytes(content) == bytes(blob_hash):
        return True
    if raw_bytes is None:
        return False
    blob = store.get(bytes(content))
    if blob is None or blob.type != "system/content/blob":
        return False
    chunk_size = blob.data.get("chunk_size")
    chunking = blob.data.get("chunking")
    if chunk_size == CHUNK_SIZE and chunking == CHUNKING_FASTCDC_NC2:
        return False
    try:
        rebuilt = recompute_blob(raw_bytes, chunk_size=chunk_size, chunking=chunking)
    except (ValueError, TypeError):
        return False
    return bytes(rebuilt.blob_hash) == bytes(content)


def bind_file_entry(
    pathway: EmitPathway,
    root: RootMapping,
    tree_path: str,
    fs_path: str,
    tracker: Any,
    *,
    raw_bytes: bytes | None,
    blob_hash: Hash,
    emit_ctx: EmitContext,
) -> bool:
    """A14-1: bind the file-bundle entry ``{content, ? executable: true}`` at
    ``tree_path`` — unless §6.2 says this entry is already bound there.
    The flag is the convention's §3.1 (:func:`executable_for`). Whether it
    bound. Either way this peer saw the entry on its disk (§6.4's
    evidence)."""
    store = pathway.content_store
    tree = pathway.entity_tree
    executable = executable_for(root, fs_path, bound_entry(tree, store, tree_path))
    key = _peer_relative_to(tree_path, tree.local_peer_id)
    if unchanged_entry(pathway, tree_path, raw_bytes, blob_hash, executable):
        h = tree.get(tree.normalize_uri(tree_path))
        if h is not None:
            root.state.saw(key, h)
        return False
    entry = bundle_file_entity(blob_hash, executable)
    # Marked before the emit: the reverse-write listener reads it as this
    # peer's own bind and skips it (§5.5).
    entry_hash = entry.compute_hash()
    tracker.mark_written(key, entry_hash)
    pathway.emit(tree_path, entry, emit_ctx)
    root.state.saw(key, entry_hash)
    return True


def _peer_relative_to(tree_path: str, local_peer_id: str) -> str:
    own = f"/{local_peer_id}/"
    return tree_path[len(own):] if tree_path.startswith(own) else tree_path.lstrip("/")


# -----------------------------------------------------------------------------
# read (§4.1)
# -----------------------------------------------------------------------------


async def handle_read(
    ext: "HostFilesystemExtension", ctx: HandlerContext
) -> dict[str, Any]:
    """Read a file from disk, chunk via FastCDC, persist into the
    content store, bind the file entity into the tree, and return the
    file entity with the blob (and chunks when small) inline-included.
    """
    resolved, err = _resolve(ext, ctx, "read")
    if err is not None:
        return err
    assert resolved is not None
    root, tree_path = resolved.root, resolved.tree_path
    fs_path, relative_path = _disk_path(resolved)
    if isinstance(fs_path, dict):
        return fs_path

    try:
        st0 = os.stat(fs_path, follow_symlinks=False)
    except OSError as exc:
        if _absent(exc):
            return error_response(404, "file_not_found", f"file not found: {resolved.relative_path}")
        return _os_refusal(exc, "stat")
    if stat_mod.S_ISDIR(st0.st_mode):
        return error_response(
            400,
            "use_list_for_directories",
            "use list operation for directories",
        )

    # v1.3 §4.3 L4 SHOULD: streaming ingest for files ≥ 64 MiB. Below
    # the threshold we keep the in-memory chunker (fewer syscalls,
    # simpler error surface). Above, we read in 4 MiB blocks straight
    # into the FastCDC stream chunker so peak memory stays bounded
    # regardless of file size. Boundaries are byte-identical to the
    # in-memory chunker per CONTENT v3.5 §3.6.5.
    size_hint = st0.st_size

    if size_hint >= _STREAMING_THRESHOLD:
        try:
            block_iter = _open_read_nofollow_streaming(fs_path)
            blob, blob_hash, _ = build_blob_streaming(
                block_iter, ctx.emit_pathway.content_store
            )
        except OSError as exc:
            if _absent(exc):
                return error_response(404, "file_not_found", f"file not found: {resolved.relative_path}")
            return _os_refusal(exc, "read")
        # Streaming ingest doesn't keep the chunk entity list around —
        # we pass None to _build_included; it'll enumerate from the
        # blob (which only matters when total_size ≤ INLINE_THRESHOLD,
        # i.e. small files; ≥64 MiB files are far above that boundary).
        chunks = None
        raw_bytes: bytes | None = None
    else:
        try:
            raw_bytes = _open_read_nofollow(fs_path)
        except OSError as exc:
            if _absent(exc):
                return error_response(404, "file_not_found", f"file not found: {resolved.relative_path}")
            return _os_refusal(exc, "read")
        blob_hash, blob, chunks = _chunk_and_persist(raw_bytes, ctx)

    stat = os.stat(fs_path, follow_symlinks=False)
    # v1.3 §10.2 L7: warm the stat-cache on read so a subsequent
    # reverse-write event for this path short-circuits the rechunk.
    # The cache's smudge-to-zero discipline handles the within-same-ns
    # race (file modified within the same nanosecond window we cache).
    ext.stat_cache.store(
        fs_path, stat, blob_hash,
        chunking=CHUNKING_FASTCDC_NC2, chunk_size=CHUNK_SIZE,
    )

    file_data: dict[str, Any] = {
        "path": resolved.relative_path,
        "size": int(stat.st_size),
        "modified_at": int(stat.st_mtime * 1000),
        "content": blob_hash,
    }
    media_type = _guess_media_type(resolved.relative_path)
    if media_type is not None:
        file_data["media_type"] = media_type

    file_entity = Entity(type=TYPE_FILE, data=file_data)

    # Index the read in the tree (§4.1). The RESULT above is
    # `host/filesystem/file`; the path binds the file-bundle entry (A14-1),
    # and a read of an entry already bound there binds nothing (§6.2).
    bind_file_entry(
        ctx.emit_pathway, root, tree_path, fs_path, ext.reverse_tracker,
        raw_bytes=raw_bytes, blob_hash=blob_hash,
        emit_ctx=EmitContext.from_handler_grant(ctx, "read"),
    )

    included = _build_included(blob_hash, blob, chunks, ctx=ctx)

    if root.publish_descriptors and media_type is not None:
        _publish_descriptor(ctx, blob_hash, media_type)

    return _envelope_response(file_entity, included)


def _publish_descriptor(
    ctx: HandlerContext, blob_hash: Hash, media_type: str
) -> None:
    """Bind a ``system/content/descriptor`` at the §5.3 canonical path
    when the root has ``publish_descriptors`` enabled.

    The path embeds both ``B_hex`` (blob hash) and ``D_hex`` (descriptor
    hash) so the CONTENT v3.5 §5.3 MUST integrity check on the consumer
    side gates against any path-corruption mismatch (a descriptor at
    the wrong B_hex is rejected on receipt).
    """
    descriptor = Entity(
        type="system/content/descriptor",
        data={"content": blob_hash, "media_type": media_type},
    )
    descriptor_hash = descriptor.compute_hash()
    path = (
        f"system/content/descriptor/{blob_hash.hex()}/{descriptor_hash.hex()}"
    )
    try:
        ctx.emit_pathway.emit(
            path, descriptor, EmitContext.from_handler_grant(ctx, "read")
        )
    except Exception as exc:  # noqa: BLE001 — descriptor publish is best-effort
        logger.warning("host/filesystem: descriptor publish failed: %s", exc)


# -----------------------------------------------------------------------------
# write (§4.3)
# -----------------------------------------------------------------------------


async def handle_write(
    ext: "HostFilesystemExtension",
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Write content to the filesystem and bind the file entity into
    the tree. Two-mode input: ``bytes`` (raw payload — handler chunks
    via FastCDC) XOR ``content`` (existing blob hash — first-class dedup
    write; reassemble bytes from chunks already in the store).
    """
    resolved, err = _resolve(ext, ctx, "write", writing=True)
    if err is not None:
        return err
    assert resolved is not None
    root, tree_path = resolved.root, resolved.tree_path
    fs_path, _disk_relative = _disk_path(resolved, writing=True)
    if isinstance(fs_path, dict):
        return fs_path
    relative_path = resolved.relative_path

    raw_bytes_in = params.get("bytes")
    content_ref = params.get("content")
    # §4.3: presence, not non-emptiness, for BOTH members. A zero value is a
    # present value (core §1.3), and null is absent: a zero-byte write is an
    # empty file, whose blob is the one with no chunks (CONTENT 3.9 §3.6), and
    # an empty `content` is present — then judged, below, as the `system/hash`
    # it is not. `len > 0` on either member read a present value as absent.
    has_bytes = raw_bytes_in is not None
    has_content = content_ref is not None

    # §3.2 presence rule and Appendix A (v1.4): the condition is the code,
    # never a label inside an `invalid_params` message.
    if has_bytes and has_content:
        return error_response(
            400, "ambiguous_input", "specify bytes or content, not both",
        )
    if not has_bytes and not has_content:
        return error_response(400, "missing_input", "specify bytes or content")

    # Present, then judged by its type (§3.2): `params.data` is the handler's
    # to judge (core §5.2), so a member of the wrong type is `invalid_params`.
    # A `content` that does not decode as a hash names nothing to be held or
    # not, so it is never answered `404 content_not_found`.
    if has_bytes and not isinstance(raw_bytes_in, (bytes, bytearray)):
        return error_response(400, "invalid_params", "`bytes` is not a byte string")
    if has_content and hash_form(content_ref) == HASH_MALFORMED:
        return error_response(400, "invalid_params", "`content` is not a system/hash")

    # v1.3 §3.2 L1: bytes-mode is bounded by the negotiated frame
    # max (~16 MiB on TCP). Transport already rejects oversized
    # frames; this in-handler ceiling catches any code path that
    # bypasses framing (internal dispatch, future transports) and
    # surfaces V1 behavioral-gate-compliant error rather than a
    # hung connection or OOM. For payloads exceeding the wire frame,
    # the spec's principled path is content-mode (the SDK wrapper
    # routes between modes per §3.2 L1).
    if has_bytes and len(raw_bytes_in) > _BYTES_MODE_MAX_SIZE:
        return error_response(
            400,
            "invalid_params",
            f"bytes-mode payload ({len(raw_bytes_in)} bytes) exceeds "
            f"the frame ceiling ({_BYTES_MODE_MAX_SIZE} bytes); use "
            f"content-mode for larger payloads (v1.3 §3.2 L1)",
        )

    chunks: list[Entity] | None = None
    store = ctx.emit_pathway.content_store
    if has_bytes:
        raw_bytes = bytes(raw_bytes_in)
        blob_hash, blob, chunks = _chunk_and_persist(raw_bytes, ctx)
    else:
        # Dedup write — the bytes already live in the content store as
        # a blob + chunks; reassemble for the disk write but don't
        # re-chunk (the input blob hash is preserved verbatim).
        # The blob and every chunk it lists are admitted, and reassembly
        # reads only what was admitted (A-67 §15.5). Every refusal is the
        # not-held answer; a listed entity of the wrong type is the caller's
        # malformed request, refused before anything is written.
        blob_hash = bytes(content_ref)
        blob_entity = _admit_by_hash(ctx, blob_hash)
        if blob_entity is None:
            return error_response(
                404, "content_not_found", "blob not found in content store"
            )
        if blob_entity.type != "system/content/blob" or not isinstance(
            blob_entity.data.get("chunks"), list,
        ):
            return error_response(400, "invalid_params", "`content` does not name a blob")
        # CONTENT 3.9 §2.1: a malformed blob is never reassembled — no
        # `sizes`, a size missing or zero, a wrong sum. Refused before
        # anything persists or lands (CT-SIZES).
        defect = blob_defect(blob_entity.data)
        if defect is not None:
            return error_response(
                400, "invalid_params", f"the blob is malformed (CONTENT §2.1): {defect}"
            )
        admitted = ContentStore()
        admitted.put(blob_entity)
        for chunk_hash, size in zip(blob_entity.data["chunks"], blob_entity.data["sizes"], strict=True):
            chunk = _admit_by_hash(ctx, bytes(chunk_hash)) if isinstance(chunk_hash, bytes) else None
            if chunk is None:
                return error_response(
                    404, "content_not_found", "a chunk the blob lists is not held"
                )
            if chunk.type != CHUNK_TYPE:
                return error_response(400, "invalid_params", "the blob lists a non-chunk")
            payload = chunk.data.get("payload")
            if not isinstance(payload, (bytes, bytearray)) or len(payload) != size:
                # §2.1: every chunk is the length `sizes` names.
                return error_response(
                    400, "invalid_params",
                    "a chunk is not the length the blob's `sizes` names (CONTENT §2.1)",
                )
            admitted.put(chunk)
        try:
            raw_bytes = reassemble_content(blob_hash, admitted)
        except Exception as exc:  # noqa: BLE001
            return error_response(
                500, "internal_error", f"reassemble blob: {exc}"
            )
        # Supplied entities are kept, as a supplied blob always was: the
        # file entity names it, and a `read` reassembles from the store.
        for h in [blob_hash, *blob_entity.data["chunks"]]:
            if not store.has(h):
                store.put(admitted.get(h))
        blob = blob_entity

    if params.get("create_dirs"):
        try:
            os.makedirs(os.path.dirname(fs_path) or ".", exist_ok=True)
        except OSError as exc:
            return _os_refusal(exc, "mkdir")

    try:
        atomic_write_file(fs_path, raw_bytes)
    except OSError as exc:
        return _os_refusal(exc, "write")

    stat = os.stat(fs_path, follow_symlinks=False)
    # v1.3 §10.2 L7: warm the stat-cache on write so a reverse-write
    # event triggered by *our own* tree emit (the loop-back) doesn't
    # rechunk. The recent-write tracker also covers this within its
    # 5s window; the stat-cache covers it indefinitely.
    ext.stat_cache.store(
        fs_path, stat, blob_hash,
        chunking=blob.data.get("chunking"), chunk_size=blob.data.get("chunk_size"),
    )

    file_data: dict[str, Any] = {
        "path": relative_path,
        "size": int(stat.st_size),
        "modified_at": int(stat.st_mtime * 1000),
        "content": blob_hash,
        "written": True,
    }
    media_type = _pick_media_type(params.get("media_type"), relative_path)
    if media_type is not None:
        file_data["media_type"] = media_type

    file_entity = Entity(type=TYPE_FILE, data=file_data)

    # The disk write above always runs (the disk may differ from the bound
    # entry); only the REBIND of an unchanged entry is skipped (§6.2). A
    # media_type the caller declared is the RESULT's; the entry carries none
    # (A14-1).
    bind_file_entry(
        ctx.emit_pathway, root, tree_path, fs_path, ext.reverse_tracker,
        raw_bytes=raw_bytes, blob_hash=blob_hash,
        emit_ctx=EmitContext.from_handler_context(ctx, "write"),
    )

    included = _build_included(blob_hash, blob, chunks, ctx=ctx)
    return _envelope_response(file_entity, included)


# -----------------------------------------------------------------------------
# list (§4.2)
# -----------------------------------------------------------------------------


#: §4.2's constants.
LIST_DEFAULT_LIMIT = 256
LIST_MAX_LIMIT = 1000


async def handle_list(
    ext: "HostFilesystemExtension", params: dict[str, Any], ctx: HandlerContext,
) -> dict[str, Any]:
    """§4.2: one page of a directory, in the normative order.

    Entries are ascending by the bytes of their name's UTF-8 encoding, as
    bound (NFC, §8.5a); the cursor is the name of the last entry returned,
    compared and never resolved, so a cursor naming an entry since gone still
    works and any implementation given another's cursor returns the same next
    page. ``total`` is the count of admitted entries when the page was read.

    Admission: ``exclude`` (files and directories) and ``include`` (files
    only) filter (§2.5); the exclusion list omits and does not count (§8.4).
    A name that is not valid UTF-8 is not bound (§8.5a), and a collision —
    two disk names with one NFC form — lists once, for the first disk name
    in bytes order (A10-2).
    """
    resolved, err = _resolve(ext, ctx, "list")
    if err is not None:
        return err
    assert resolved is not None
    root, tree_path, fs_path = resolved.root, resolved.tree_path, resolved.fs_path

    limit = params.get("limit") if isinstance(params, dict) else None
    cursor = params.get("cursor") if isinstance(params, dict) else None
    if limit is None:
        limit = LIST_DEFAULT_LIMIT
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        return error_response(400, "invalid_params", "limit is a uint (§3.4)")
    if limit == 0:
        return error_response(400, "invalid_params", "limit must be at least 1")
    limit = min(limit, LIST_MAX_LIMIT)
    if cursor is not None and not isinstance(cursor, str):
        return error_response(400, "invalid_params", "cursor is a string (§3.4)")

    try:
        st = os.stat(fs_path)
    except OSError as exc:
        if _absent(exc):
            return error_response(404, "directory_not_found", f"directory not found: {resolved.relative_path}")
        return _os_refusal(exc, "stat")
    if not stat_mod.S_ISDIR(st.st_mode):
        return error_response(404, "directory_not_found", "not a directory (§4.2)")
    try:
        raw_names = sorted(os.listdir(os.fsencode(fs_path)))
    except OSError as exc:
        if _absent(exc):
            return error_response(404, "directory_not_found", f"directory not found: {resolved.relative_path}")
        return _os_refusal(exc, "readdir")

    canonical_root = os.path.realpath(root.filesystem_root)
    by_name: dict[str, dict[str, Any]] = {}
    for raw in raw_names:  # bytes order of the disk names (A10-2)
        try:
            disk_name = raw.decode("utf-8", "strict")
        except UnicodeDecodeError:
            logger.warning("host/filesystem list: a name in %s is not UTF-8 (§8.5a)", fs_path)
            continue
        name = unicodedata.normalize("NFC", disk_name)
        if name in by_name:
            continue  # a collision: the first disk name is the bound one
        if matches_exclude(name, root.exclude):
            continue
        full = os.path.join(fs_path, disk_name)
        if root.exclusions.excludes(canonical_root, os.path.realpath(full)):
            continue  # §8.4: omitted, and not counted
        try:
            entry_st = os.stat(full)
        except OSError:
            continue
        is_dir = stat_mod.S_ISDIR(entry_st.st_mode)
        if not is_dir and not matches_include(name, root.include):
            continue
        child: dict[str, Any] = {
            "name": name,
            "entity_path": _join_tree_path(tree_path, name),
            "entry_type": "directory" if is_dir else "file",
            "modified_at": int(entry_st.st_mtime * 1000),
        }
        if not is_dir:
            child["size"] = int(entry_st.st_size)
        by_name[name] = child

    admitted = sorted(by_name.values(), key=lambda c: c["name"].encode("utf-8"))
    after = (
        admitted if cursor is None
        else [c for c in admitted if c["name"].encode("utf-8") > cursor.encode("utf-8")]
    )
    children = after[:limit]
    dir_data: dict[str, Any] = {
        "path": resolved.relative_path,
        "children": children,
        "total": len(admitted),
    }
    if len(after) > len(children):
        dir_data["cursor"] = children[-1]["name"]
    return {
        "status": 200,
        "result": {"type": TYPE_DIRECTORY, "data": dir_data},
    }


def _join_tree_path(tree_path: str, name: str) -> str:
    """Concatenate ``tree_path`` + ``name`` with a single ``/`` separator."""
    if tree_path.endswith("/"):
        return tree_path + name
    return tree_path + "/" + name


# -----------------------------------------------------------------------------
# delete (§4.4)
# -----------------------------------------------------------------------------


async def handle_delete(
    ext: "HostFilesystemExtension", ctx: HandlerContext
) -> dict[str, Any]:
    """Remove a file from disk and unbind its tree path. Blob + chunks
    in the content store are NOT removed (CONTENT v3.5 §6.6 persistence-
    by-default; EXTENSION-GC will eventually define reachability).
    """
    resolved, err = _resolve(ext, ctx, "delete", writing=True)
    if err is not None:
        return err
    assert resolved is not None
    tree_path, relative_path = resolved.tree_path, resolved.relative_path
    fs_path, _disk_relative = _disk_path(resolved, writing=True)
    if isinstance(fs_path, dict):
        return fs_path

    try:
        os.remove(fs_path)
        existed = True
    except OSError as exc:
        if exc.errno not in _ABSENT:
            return _os_refusal(exc, "delete")
        existed = False

    # v1.3 §10.2 L7 — invalidate the stat-cache so a future recreate
    # at this path doesn't get a stale-hash hit.
    ext.stat_cache.invalidate(fs_path)
    key = _peer_relative_to(tree_path, ctx.emit_pathway.entity_tree.local_peer_id)
    ext.reverse_tracker.mark_written(key)
    resolved.root.state.forget(key)
    # ⛔ Unbound through the pathway, so the deletion is an event: it removed
    # the binding from the tree directly, and no subscriber — a following
    # revision, a sync — was ever told the file was deleted.
    tree = ctx.emit_pathway.entity_tree
    if tree.get(tree.normalize_uri(tree_path)) is not None:
        ctx.emit_pathway.delete(tree_path, EmitContext.from_handler_grant(ctx, "delete"))

    return {
        "status": 200,
        "result": {
            "type": TYPE_DELETED,
            "data": {"path": relative_path, "existed": existed},
        },
    }


# `watch` (§4.5) is :func:`entity_handlers.host_filesystem.watcher.handle_watch`.


__all__ = [
    "atomic_write_file",
    "bind_file_entry",
    "unchanged_entry",
    "handle_delete",
    "handle_list",
    "handle_read",
    "handle_write",
]
