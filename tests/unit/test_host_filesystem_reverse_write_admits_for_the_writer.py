"""⛔ binding-admission Amendment 4 (§16.1): the reverse write projects a blob
to disk only as admitted for the writer whose tree write placed it.

`_reverse_write` read the blob and its chunks from the store, so a
`system/tree:put` under a mapped prefix that named any blob this peer holds
put its bytes on disk at a path the writer holds: a read of the store by a
writer who could not read it. arch `ROUTING-2026-11-23-a-entity-core-go-PASS-9-IS-IN-THE-FORMAT-QUESTIONS-ARE-ONE-RULE-IN-CORE-O-AND-TWO-HOLES-OUR-RELEASE-LINE-LEFT-OUT-CLOSE-BEFORE-THE-TAG`
§2.1, §4; go's rows `TestReverseWrite_ABlobTheWriterCannotReadLeavesTheDiskUnchanged`.

The write runs after the request has returned, in an emit listener, so the
writer travels on the event: `EmitContext.admit`, captured by
`from_handler_context` when the write is made. These rows build that context
the way `tree:put` does, then wait for the listener.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

from entity_core.handlers.context import HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_handlers.content.chunking import build_blob
from entity_handlers.host_filesystem.types import TYPE_BUNDLE_FILE
from tests.unit.test_host_filesystem_content_mode_admits_by_l import (
    _bind,
    _cap,
    _held_blob,
    _supplied,
)
from tests.unit.test_host_filesystem_handler import _Env, _make_env


def _put(env: _Env, name: str, blob_hash: bytes, size: int, *, cap: dict | None,
         included: dict | None = None, origin=None, record_type: str = TYPE_BUNDLE_FILE,
         executable: bool = False) -> Path:
    """A tree write of a file entity at a mapped path, as `tree:put` makes it."""
    ctx = HandlerContext(
        local_peer_id=env.keypair.peer_id,
        remote_peer_id="writer",
        handler_grant={},
        caller_capability=cap or {},
        caller_capability_granter_peer_id=env.keypair.peer_id,
        emit_pathway=env.pathway,
        handler_pattern="system/tree",
        keypair=env.keypair,
        included=included,
        **({"origin": origin} if origin is not None else {}),
    )
    data: dict = {"content": blob_hash}
    if executable:
        data["executable"] = True
    file_entity = Entity(type=record_type, data=data)
    env.pathway.emit(f"{env.prefix}{name}", file_entity, EmitContext.from_handler_context(ctx, "put"))
    return Path(env.fs_root) / name


async def _settle(path: Path, *, expect: bool) -> bool:
    """Yield to the listener. A refusal is a non-event, so wait it out."""
    for _ in range(50 if expect else 20):
        await asyncio.sleep(0.01)
        if path.exists():
            return True
    return path.exists()


def _run(coro):
    return asyncio.run(coro)


def test_a_held_blob_the_writer_neither_supplied_nor_can_read_leaves_the_disk_unchanged(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        body = b"someone else's bytes\n"
        h, _chunks, _blob = _held_blob(env, body)
        out = _put(env, "x.txt", h, len(body), cap=_cap(env))
        assert not await _settle(out, expect=False), "a store hit admits nothing"
    _run(go())


def test_bound_with_the_leaf_excluded_leaves_the_disk_unchanged(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        body = b"bound, not mine to read\n"
        h, chunks, blob = _held_blob(env, body)
        _bind(env, blob, *chunks)
        cap = _cap(env, content_exclude=[f"system/content/{bytes(h).hex()}"])
        out = _put(env, "x.txt", h, len(body), cap=cap)
        assert not await _settle(out, expect=False)
    _run(go())


def test_a_readable_blob_with_one_chunk_excluded_leaves_the_disk_unchanged(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        body = os.urandom(3_000_000)  # several chunks
        h, chunks, blob = _held_blob(env, body)
        assert len(chunks) > 1
        _bind(env, blob, *chunks)
        cap = _cap(env, content_exclude=[f"system/content/{bytes(chunks[-1].compute_hash()).hex()}"])
        out = _put(env, "x.txt", h, len(body), cap=cap)
        assert not await _settle(out, expect=False), "a chunk admits nothing by riding in a blob"
    _run(go())


def test_a_write_with_no_writer_leaves_the_disk_unchanged(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        body = b"nobody wrote this\n"
        h, chunks, blob = _held_blob(env, body)
        _bind(env, blob, *chunks)
        out = _put(env, "x.txt", h, len(body), cap=None)
        assert not await _settle(out, expect=False)
    _run(go())


def test_control_supplied_by_the_writer_is_written(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        body = b"mine to send\n"
        result = build_blob(body)  # NOT in the store: only the write carries it
        out = _put(env, "x.txt", result.blob_hash, len(body), cap=_cap(env),
                   included=_supplied(result.blob, *result.chunks))
        assert await _settle(out, expect=True)
        assert out.read_bytes() == body
    _run(go())


def test_control_bound_and_readable_by_the_writer_is_written(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        body = b"ingested where I can read\n"
        h, chunks, blob = _held_blob(env, body)
        _bind(env, blob, *chunks)
        out = _put(env, "x.txt", h, len(body), cap=_cap(env))
        assert await _settle(out, expect=True)
        assert out.read_bytes() == body
    _run(go())


def test_the_peers_own_write_admits_what_the_peer_holds(tmp_path):
    """-C Am. 1: the peer's own act is a property of the dispatch's origin;
    it admits what the peer holds. The same write marked a caller's request
    and presenting no capability is the `no writer` row above."""
    from entity_core.handlers.context import DispatchOrigin

    async def go():
        env = _make_env(tmp_path)
        body = b"the operator's own\n"
        h, _chunks, _blob = _held_blob(env, body)
        out = _put(env, "x.txt", h, len(body), cap=None, origin=DispatchOrigin.PEER)
        assert await _settle(out, expect=True)
        assert out.read_bytes() == body
    _run(go())
