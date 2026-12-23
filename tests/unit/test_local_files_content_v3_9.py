"""CONTENT v3.9 at the file bridge, the rows go drives over the wire.

* **OC-2's road** (`PROPOSAL-ONE-CHUNKER-…` OC4): a zero-byte bytes-mode
  `write` is an empty file whose blob has no chunks. LOCAL-FILES §4.3 tests
  `bytes` for presence, not non-emptiness; py tested `len > 0` and answered
  `400 missing_input`, so go's OC-2 could never reach py's producer.
* **CT-SIZES** (`PROPOSAL-THE-BLOB-CARRIES-ITS-CHUNK-SIZES-…` R1, §4): a
  content-mode `write` carrying a blob with no sizes, a size missing, a wrong
  sum, a zero size, or a chunk of another length than its size is refused and
  lands no file; the same chunks under a well-formed blob land. go's row:
  `local_files.content_mode_write_refuses_a_malformed_blob`.
* **The reverse write** reassembles a blob a remote `tree:put` binds: a
  malformed one is never written to disk.
* **CS-5** over the content-mode write: a well-formed blob declaring
  `chunk_size: 0` reassembles, because reassembly never reads the pair.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from entity_core.protocol.entity import Entity
from entity_handlers.content.chunking import CHUNK_SIZE, CHUNKING_FASTCDC_NC2
from tests.unit.test_local_files_content_mode_admits_by_l import _cap, _supplied, _write
from tests.unit.test_local_files_handler import _exec, _make_env
from tests.unit.test_local_files_reverse_write_admits_for_the_writer import _put

FIRST, SECOND = b"CT-SIZES: the first chunk, 34 b", b"and a second"


def _chunks() -> list[Entity]:
    return [Entity(type="system/content/chunk", data={"payload": p}) for p in (FIRST, SECOND)]


def _blob(chunks: list[Entity], **members) -> Entity:
    data = {
        "total_size": len(FIRST) + len(SECOND),
        "chunk_size": CHUNK_SIZE,
        "chunking": CHUNKING_FASTCDC_NC2,
        "chunks": [c.compute_hash() for c in chunks],
        "sizes": [len(FIRST), len(SECOND)],
    }
    for k, v in members.items():
        if v is None:
            data.pop(k)
        else:
            data[k] = v
    return Entity(type="system/content/blob", data=data)


MALFORMED = [
    pytest.param({"sizes": None}, id="no sizes"),
    pytest.param({"sizes": [len(FIRST) + len(SECOND)]}, id="a size missing"),
    pytest.param({"sizes": [len(FIRST), len(SECOND) + 1]}, id="a wrong sum"),
    pytest.param({"sizes": [len(FIRST) + len(SECOND), 0]}, id="a size of zero"),
    pytest.param({"sizes": [len(SECOND), len(FIRST)]}, id="a chunk of another length"),
]


# -----------------------------------------------------------------------------
# OC-2's road: an empty write
# -----------------------------------------------------------------------------


def test_a_zero_byte_write_is_an_empty_file_whose_blob_has_no_chunks(tmp_path):
    env = _make_env(tmp_path)
    target = f"{env.prefix}empty.bin"
    r = asyncio.run(_exec(env, "write", target=target, params={"bytes": b""}))
    assert r["status"] == 200, r
    h = bytes(r["result"]["data"]["content"])
    assert r["envelope_included"][h]["data"] == {
        "total_size": 0, "chunk_size": CHUNK_SIZE, "chunking": CHUNKING_FASTCDC_NC2,
        "chunks": [], "sizes": [],
    }
    assert (Path(env.fs_root) / "empty.bin").read_bytes() == b""


def test_neither_member_is_still_missing_input(tmp_path):
    env = _make_env(tmp_path)
    r = asyncio.run(_exec(env, "write", target=f"{env.prefix}x.bin", params={}))
    assert (r["status"], r["result"]["data"]["code"]) == (400, "invalid_params")
    assert "missing_input" in r["result"]["data"]["message"]


# -----------------------------------------------------------------------------
# CT-SIZES at the content-mode write
# -----------------------------------------------------------------------------


@pytest.mark.parametrize("members", MALFORMED)
def test_ct_sizes_a_malformed_blob_is_refused_and_lands_no_file(tmp_path, members):
    env = _make_env(tmp_path)
    chunks = _chunks()
    blob = _blob(chunks, **members)
    r = _write(env, "x.txt", {"content": blob.compute_hash()}, cap=_cap(env),
               included=_supplied(blob, *chunks))
    assert (r["status"], r["result"]["data"]["code"]) == (400, "invalid_params"), r
    assert not (Path(env.fs_root) / "x.txt").exists()
    assert not env.pathway.content_store.has(blob.compute_hash())


def test_ct_sizes_control_the_same_chunks_under_a_well_formed_blob_land(tmp_path):
    env = _make_env(tmp_path)
    chunks = _chunks()
    blob = _blob(chunks)
    r = _write(env, "x.txt", {"content": blob.compute_hash()}, cap=_cap(env),
               included=_supplied(blob, *chunks))
    assert r["status"] == 200, r
    assert (Path(env.fs_root) / "x.txt").read_bytes() == FIRST + SECOND


def test_cs_5_a_blob_declaring_chunk_size_0_lands(tmp_path):
    env = _make_env(tmp_path)
    chunks = _chunks()
    blob = _blob(chunks, chunk_size=0)
    r = _write(env, "x.txt", {"content": blob.compute_hash()}, cap=_cap(env),
               included=_supplied(blob, *chunks))
    assert r["status"] == 200, r
    assert (Path(env.fs_root) / "x.txt").read_bytes() == FIRST + SECOND


# -----------------------------------------------------------------------------
# The reverse write
# -----------------------------------------------------------------------------


async def _settled(path: Path, want: bytes, *, ticks: int) -> bool:
    for _ in range(ticks):
        await asyncio.sleep(0.01)
        if path.exists() and path.read_bytes() == want:
            return True
    return path.exists() and path.read_bytes() == want


@pytest.mark.parametrize("members", MALFORMED)
def test_a_remote_bind_of_a_malformed_blob_writes_nothing_to_disk(tmp_path, members):
    async def go():
        env = _make_env(tmp_path)
        chunks = _chunks()
        blob = _blob(chunks, **members)
        path = _put(env, "x.txt", blob.compute_hash(), len(FIRST) + len(SECOND),
                    cap=_cap(env), included=_supplied(blob, *chunks))
        assert not await _settled(path, FIRST + SECOND, ticks=20)
        assert not path.exists()
    asyncio.run(go())


def test_control_a_remote_bind_of_a_well_formed_blob_is_written(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        chunks = _chunks()
        blob = _blob(chunks)
        path = _put(env, "x.txt", blob.compute_hash(), len(FIRST) + len(SECOND),
                    cap=_cap(env), included=_supplied(blob, *chunks))
        assert await _settled(path, FIRST + SECOND, ticks=50)
    asyncio.run(go())
