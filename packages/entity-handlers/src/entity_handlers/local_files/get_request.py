"""``local/files:get-request`` — a mounted file's bytes, read through its path.

`EXTENSION-CONTENT` §4.2's handler convention, as `DOMAIN-LOCAL-FILES` v1.6
DRAFT 4 §3.2 adopts it (items 1-3) and §3.5 writes it out, with step 1 of
§4.4 as `PROPOSAL-THE-BLOB-CARRIES-ITS-CHUNK-SIZES-…` DRAFT 2 R2 (§2.2) rules it:

* **The resource is the file's tree path**, and dispatch has already checked
  the caller's capability on it with operation ``get-request``.
* ⛔ **Step 1 is answered by THIS HANDLER's record for that path, and by
  nothing wider.** The record is the stat-cache entry — the blob the handler
  itself last computed from the disk, wrote, or reverse-wrote there — or, on a
  miss, the blob it computes from the disk now. **Never the ``content`` of the
  entity bound at the path**: a binding under a mapped prefix is writable by
  anyone holding ``system/tree:put`` on it, so a caller could bind at a path it
  holds a record naming another folder's blob (go's row CT-SCOPE, its
  after-bind arm). And never *"some file this handler manages references the
  blob"*: a caller granted one folder could name another folder's blob and
  pass (CT-SCOPE, its before-bind arm).
* **Step 2**: every requested hash is in that blob's ``chunks``.
* The response is ``system/content/content-response`` under the frame budget
  every other content responder here uses (:mod:`entity_handlers._frame_budget`).

Indexing on a miss persists the blob and its chunks, as this peer's ``read``
does today (v1.5), and **binds nothing**: an index that bound the path would
overwrite whatever is bound there, which is not this operation's to change.

Not built here, and why, is listed in :func:`handle_get_request`'s docstring.
"""

from __future__ import annotations

import errno
import os
import stat as stat_mod
from typing import TYPE_CHECKING, Any

from entity_core.handlers.context import HandlerContext
from entity_core.protocol.entity import Entity
from entity_handlers import _frame_budget
from entity_handlers._common import error_response, require_single_resource_target
from entity_handlers.content.chunking import (
    BLOB_TYPE,
    CHUNK_SIZE,
    CHUNKING_FASTCDC_NC2,
    build_blob,
    recompute_blob,
)
from entity_handlers.local_files.config import find_root_mapping, resolve_fs_path
from entity_handlers.local_files.types import TYPE_GET_REQUEST

if TYPE_CHECKING:
    from entity_handlers.local_files.extension import LocalFilesExtension


class _RefusalError(Exception):
    """An answer that ends the operation, raised from the index helpers."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.response = error_response(status, code, message)


def _named_params(ctx: HandlerContext, blob_hash: bytes) -> tuple[Any, Any]:
    """The ``(chunking, chunk_size)`` the record is computed at.

    The named blob's own pair when this peer holds that blob — a file a
    content-mode ``write`` landed from a blob of another pair is recorded at
    that pair (chunk-size proposal C4) — and the producer's otherwise. Only the
    PAIR is read from the named blob; whether the path holds it is still
    decided against the disk.
    """
    blob = ctx.emit_pathway.content_store.get(blob_hash)
    if blob is not None and blob.type == BLOB_TYPE:
        data = blob.data or {}
        if data.get("chunk_size"):
            return data.get("chunking"), data.get("chunk_size")
    return CHUNKING_FASTCDC_NC2, CHUNK_SIZE


def _index(
    ext: LocalFilesExtension, ctx: HandlerContext, fs_path: str,
    chunking: Any, chunk_size: Any,
) -> bytes | None:
    """Read and chunk the file at ``(chunking, chunk_size)``, persist the blob
    and its chunks, record it, and return its hash. Binds nothing.

    ``None`` when the file cannot be chunked at that pair (C3): then no record
    at that pair can name the blob the caller asked for.
    """
    try:
        fd = os.open(fs_path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as fp:
            st = os.fstat(fp.fileno())
            raw = fp.read()
    except FileNotFoundError as exc:
        raise _RefusalError(404, "file_not_found", "file not found") from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise _RefusalError(
                403, "path_traversal_rejected",
                "get-request: target is a symlink (leaf-symlink rejected)",
            ) from exc
        raise _RefusalError(500, "io_error", f"read: {exc}") from exc
    try:
        if (chunking, chunk_size) == (CHUNKING_FASTCDC_NC2, CHUNK_SIZE):
            result = build_blob(raw)
        else:
            result = recompute_blob(raw, chunking=chunking, chunk_size=chunk_size)
    except (ValueError, TypeError):
        return None
    store = ctx.emit_pathway.content_store
    for chunk in result.chunks:
        store.put(chunk)
    store.put(result.blob)
    ext.stat_cache.store(fs_path, st, result.blob_hash, chunking=chunking, chunk_size=chunk_size)
    return bytes(result.blob_hash)


def _reindexed(
    ext: LocalFilesExtension, ctx: HandlerContext, fs_path: str,
    record: bytes, chunking: Any, chunk_size: Any,
) -> None:
    """Re-cut the recorded blob's entities from the disk. Serves nothing unless
    the disk still holds the recorded blob: a moved file drops the record and
    answers ``409``, whose remedy is the caller's re-``read`` (§3.5)."""
    again = _index(ext, ctx, fs_path, chunking, chunk_size)
    if again != record:
        ext.stat_cache.invalidate(fs_path)
        raise _RefusalError(409, "hash_mismatch", "the file changed on disk")


async def handle_get_request(
    ext: LocalFilesExtension, params: dict[str, Any], ctx: HandlerContext,
) -> dict[str, Any]:
    """Serve chunks of the blob THIS PATH holds, by the handler's own record.

    Not built here (v1.6 DRAFT 4, beyond what `get-request` itself needs):

    * §3.5's ``503 blob_pending_sync`` arm. It needs §8's disk-state record of
      pending reverse writes, which this peer does not keep; a pending new file
      answers ``404 file_not_found``, as go's does.
    * §2.1's non-retaining index and §4.6's ``cut_chunk``. This peer's ``read``
      still persists every chunk (v1.5), so a chunk is served from the store,
      and one gone from it is re-cut by re-indexing the whole file, never by a
      ranged read of its byte range.
    * The ``source`` member of a content-mode ``write`` (§3.2 item 6), the
      reverse write fetching through the author's ``get-request`` (§3.2 item 5,
      §7.3), ``retain_content`` and ``publish_namespace`` (§2.2, §3.4).
    * §9's ``403 filesystem_refused``. The code is the draft's and in no landed
      table (the 403 census refuses an undefined spelling), and this handler's
      other operations answer an OS refusal ``500 io_error`` too; the arm moves
      with §9, for every operation at once.
    """
    tree_path, err = require_single_resource_target(
        ctx, "local/files:get-request requires a resource target (LOCAL-FILES v1.6 §3.2 item 2)",
    )
    if err is not None:
        return err
    assert tree_path is not None

    blob_hash = params.get("blob_hash")
    hashes = params.get("hashes")
    if (
        not isinstance(blob_hash, (bytes, bytearray)) or not blob_hash
        or not isinstance(hashes, list) or not hashes
        or not all(isinstance(h, (bytes, bytearray)) and h for h in hashes)
    ):
        return error_response(
            400, "invalid_params",
            f"{TYPE_GET_REQUEST} names a blob_hash and at least one hash",
        )
    blob_hash = bytes(blob_hash)
    wanted = [bytes(h) for h in hashes]

    root = find_root_mapping(ext.roots, tree_path)
    if root is None:
        return error_response(404, "no_root_mapping", f"no root mapping for path: {tree_path}")
    try:
        fs_path, relative_path = resolve_fs_path(root, tree_path)
    except PermissionError as exc:
        return error_response(403, "path_traversal_rejected", str(exc))

    try:
        st = os.stat(fs_path, follow_symlinks=False)
    except FileNotFoundError:
        return error_response(404, "file_not_found", f"file not found: {relative_path}")
    except OSError as exc:
        return error_response(500, "io_error", f"stat: {exc}")
    if stat_mod.S_ISDIR(st.st_mode):
        return error_response(400, "use_list_for_directories", "use list operation for directories")
    if stat_mod.S_ISLNK(st.st_mode):
        return error_response(
            403, "path_traversal_rejected",
            f"get-request: target is a symlink (leaf-symlink rejected): {relative_path}",
        )

    # §4.4 step 1, R2: the HANDLER's record for this path — never the binding.
    chunking, chunk_size = _named_params(ctx, blob_hash)
    store = ctx.emit_pathway.content_store
    try:
        record = ext.stat_cache.lookup(fs_path, st, chunking=chunking, chunk_size=chunk_size)
        if record is None:
            record = _index(ext, ctx, fs_path, chunking, chunk_size)
        if record is None or bytes(record) != blob_hash:
            return error_response(409, "hash_mismatch", "this path's content is not that blob")
        blob = store.get(blob_hash)
        if blob is None:
            _reindexed(ext, ctx, fs_path, blob_hash, chunking, chunk_size)
            blob = store.get(blob_hash)
        if blob is None or blob.type != BLOB_TYPE:
            return error_response(500, "storage_error", "the record names an entity that is not a blob")

        # Step 2: every requested hash is in the blob's list.
        listed = {bytes(c) for c in (blob.data or {}).get("chunks") or [] if isinstance(c, (bytes, bytearray))}
        for h in wanted:
            if h not in listed:
                return error_response(
                    400, "invalid_params", f"a requested chunk is not in the blob: {h.hex()}",
                )

        found: list[bytes] = []
        missing: list[bytes] = []
        included: dict[bytes, dict[str, Any]] = {}
        fill = _frame_budget.BudgetFill(found, missing, included)
        for h in wanted:
            if h in included:
                found.append(h)
                continue
            chunk: Entity | None = store.get(h)
            if chunk is None:
                _reindexed(ext, ctx, fs_path, blob_hash, chunking, chunk_size)
                chunk = store.get(h)
                if chunk is None:
                    return error_response(500, "storage_error", f"an indexed chunk is not in the store: {h.hex()}")
            fill.offer(h, chunk.to_dict())
    except _RefusalError as refusal:
        return refusal.response

    return {
        "status": 200,
        "result": {
            "type": "system/content/content-response",
            "data": {"found": found, "missing": missing, **fill.sidecars()},
        },
        "envelope_included": included,
    }


__all__ = ["handle_get_request"]
