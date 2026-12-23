"""⛔ A chunk-size pair is the sender's claim, at the reverse write (CS-3, CS-4, CS-6).

`DOMAIN-LOCAL-FILES` 1.6 §5.3 (a recompute that cannot run answers *differs*,
and the write goes ahead) and §5.5 (the recompute uses the incoming blob's
pair), with `EXTENSION-CONTENT` 3.9 §3.3 (the pair is the author's claim); go
`ROUTING-2026-11-25-o-entity-core-rust-entity-core-py-what-m-i-a-and-the-chunk-size-ruling-ask-of-each-kernel`
§2, *"py: CS-3 first"*.

The circuit-breaker recompute chunks the on-disk file at the incoming blob's
parameters (LOCAL-FILES §5.5). Both are the sender's claim. It caught only
`OSError`, so a `chunk_size: 0` blob raised `ValueError` out of the listener
and **the person's file never received the synced bytes** (CS-3) — the peer
stayed up, so nothing looked wrong. And it chunked with FastCDC whatever the
blob's `chunking` said, so a fixed-size blob of the file's own bytes was
rewritten on every event (CS-6).
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

from entity_handlers.content import chunking
from entity_handlers.content.chunking import (
    CHUNK_SIZE,
    CHUNKING_FASTCDC_NC2,
    CHUNKING_FIXED_SIZE,
    build_blob,
    recompute_blob,
)
from tests.unit.test_host_filesystem_content_mode_admits_by_l import _cap, _supplied
from tests.unit.test_host_filesystem_handler import _make_env
from tests.unit.test_host_filesystem_reverse_write_admits_for_the_writer import _put


def _claiming(body: bytes, *, chunk_size: int, chunking_id: int = CHUNKING_FASTCDC_NC2):
    """A blob of ``body`` whose chunk list is real and whose ``chunk_size`` /
    ``chunking`` say whatever the row needs. Returns ``(blob, chunks)``."""
    built = build_blob(body)
    blob = chunking._blob_entity(
        total_size=len(body), chunk_size=chunk_size, chunking=chunking_id,
        chunk_hashes=[c.compute_hash() for c in built.chunks],
        sizes=built.blob.data["sizes"],
    )
    return blob, list(built.chunks)


def _fixed(body: bytes, chunk_size: int):
    """A sender's fixed-size blob of ``body``: what another peer may claim.
    No producer here writes one (CONTENT 3.9 §1.3, §3.2); a reader meets it."""
    return recompute_blob(body, chunking=CHUNKING_FIXED_SIZE, chunk_size=chunk_size)


async def _wait_for(pred, *, ticks: int) -> bool:
    for _ in range(ticks):
        await asyncio.sleep(0.01)
        if pred():
            return True
    return pred()


def _seed(env, name: str, body: bytes) -> Path:
    path = Path(env.fs_root) / name
    path.write_bytes(body)
    return path


def test_cs_3_a_chunk_size_0_blob_of_different_bytes_is_written(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        path = _seed(env, "x.txt", b"B: what the person had\n")
        new = b"B-prime: what the sync brings\n"
        blob, chunks = _claiming(new, chunk_size=0)
        _put(env, "x.txt", blob.compute_hash(), len(new), cap=_cap(env),
             included=_supplied(blob, *chunks))
        assert await _wait_for(lambda: path.read_bytes() == new, ticks=50), (
            "the reverse write was dropped: a recompute that cannot chunk "
            "must answer differs (LOCAL-FILES 1.6 §5.3)"
        )
    asyncio.run(go())


def test_cs_3_also_for_an_unknown_chunking(tmp_path):
    """Guards the §5.5 path, not the old defect: before it the recompute ignored
    `chunking`, so this row was green by accident. Under §5.5, `chunking: 256`
    reaches `recompute_blob`, which cannot chunk, and §5.3 must answer differs."""
    async def go():
        env = _make_env(tmp_path)
        path = _seed(env, "x.txt", b"old\n")
        new = b"new, from a chunker this peer does not have\n"
        blob, chunks = _claiming(new, chunk_size=4096, chunking_id=256)
        _put(env, "x.txt", blob.compute_hash(), len(new), cap=_cap(env),
             included=_supplied(blob, *chunks))
        assert await _wait_for(lambda: path.read_bytes() == new, ticks=50)
    asyncio.run(go())


def test_cs_4_control_a_chunk_size_0_blob_of_the_same_bytes_leaves_them(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        body = b"B, already on disk\n"
        path = _seed(env, "x.txt", body)
        blob, chunks = _claiming(body, chunk_size=0)
        _put(env, "x.txt", blob.compute_hash(), len(body), cap=_cap(env),
             included=_supplied(blob, *chunks))
        await _wait_for(lambda: False, ticks=20)
        assert path.read_bytes() == body
    asyncio.run(go())


def test_cs_6_a_fixed_size_blob_of_the_files_bytes_is_skipped(tmp_path):
    """§5.5: recompute with the blob's `chunking`. Under FastCDC the blob
    entity differs (its `chunking` field does) and the file was rewritten."""
    async def go():
        env = _make_env(tmp_path)
        body = b"identical bytes, fixed-size blob\n" * 4
        path = _seed(env, "x.txt", body)
        inode = os.stat(path).st_ino
        built = _fixed(body, 64)
        _put(env, "x.txt", built.blob_hash, len(body), cap=_cap(env),
             included=_supplied(built.blob, *built.chunks))
        await _wait_for(lambda: os.stat(path).st_ino != inode, ticks=20)
        assert os.stat(path).st_ino == inode, "rewritten: the recompute ignored `chunking`"
    asyncio.run(go())


def test_cs_6_control_a_fixed_size_blob_of_other_bytes_is_written(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        path = _seed(env, "x.txt", b"old bytes\n")
        new = b"new bytes, fixed-size blob\n" * 4
        built = _fixed(new, 64)
        _put(env, "x.txt", built.blob_hash, len(new), cap=_cap(env),
             included=_supplied(built.blob, *built.chunks))
        assert await _wait_for(lambda: path.read_bytes() == new, ticks=50)
    asyncio.run(go())


def test_cs_3_as_the_wire_row_drives_it_a_remote_write_just_after_a_local_save_lands(tmp_path):
    """go's CS-3 seeds B with the handler's own `write` and polls with `read`,
    then binds B′. The recent-write tracker skipped EVERY change at a path for
    five seconds after this peer's own bind there, so B′ was dropped with no
    refire: live at py, *"after 10.077s the file still holds B"*. The rows
    above seed the disk directly and never reached the tracker."""
    from tests.unit.test_host_filesystem_handler import _exec

    async def go():
        env = _make_env(tmp_path)
        target = f"{env.prefix}x.txt"
        resp = await _exec(env, "write", target=target, params={"bytes": b"B: the local save\n"})
        assert resp["status"] == 200, resp
        await _exec(env, "read", target=target)
        new = b"B-prime: the sync that arrives within the window\n"
        blob, chunks = _claiming(new, chunk_size=0)
        path = _put(env, "x.txt", blob.compute_hash(), len(new), cap=_cap(env),
                    included=_supplied(blob, *chunks))
        assert await _wait_for(lambda: path.read_bytes() == new, ticks=100), (
            "a remote write inside the tracker's window was dropped"
        )
    asyncio.run(go())


def test_cs_6_as_the_wire_row_drives_it_a_cache_warmed_by_a_local_save_is_not_read_across_cuts(tmp_path):
    """go's CS-6 seeds B with the handler's `write`, which warms the stat cache
    with B's FastCDC hash. The cache held a bare hash, so the incoming
    fixed-size blob of B hit it, compared unequal, and the file was rewritten:
    live at py, *"modified_at … → …"*. The row above seeds the disk directly,
    so its cache is cold and the recompute ran at the blob's own chunking."""
    from tests.unit.test_host_filesystem_handler import _exec

    async def go():
        env = _make_env(tmp_path)
        body = b"CS-6: the file's bytes, and the remote write's, under fixed chunking"
        resp = await _exec(env, "write", target=f"{env.prefix}x.txt", params={"bytes": body})
        assert resp["status"] == 200, resp
        path = Path(env.fs_root) / "x.txt"
        inode = os.stat(path).st_ino
        built = _fixed(body, CHUNK_SIZE)
        _put(env, "x.txt", built.blob_hash, len(body), cap=_cap(env),
             included=_supplied(built.blob, *built.chunks))
        await _wait_for(lambda: os.stat(path).st_ino != inode, ticks=30)
        assert os.stat(path).st_ino == inode, "rewritten: the cache answered across cuts"
    asyncio.run(go())
