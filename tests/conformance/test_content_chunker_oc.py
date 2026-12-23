"""The chunker check set, OC-1…OC-8, driven through py's PRODUCER.

`EXTENSION-CONTENT` 3.9 §1.3 (one producer, FastCDC at 1 MiB), §2.1 (`sizes`)
and §3.6.5 (the conformance surfaces), folded as one cutover. The pins are
go's case table (`cmd/internal/validate/content_chunker_oc.go`, relayed in go
`ROUTING-2026-12-09-g` §2.1), copied here as literals: **the fold waits on two
code bases that share no chunker source agreeing on OC-6 and OC-7 byte offset
by byte offset**, so py's numbers come from py's code and are compared with
go's, never derived from them.

* **The bytes go through the road a peer chunks a client's bytes on**:
  `host/filesystem write` in bytes mode, the blob read off the response's
  `included`, exactly as go's rows drive a peer. OC-8 adds the read road
  (the handler chunks the file on disk), the streaming producer (the ≥ 64 MiB
  read road), and a content-mode write of the peer's own blob.
* **The expected blob is rebuilt with no chunker**: each chunk is the slice of
  the input the pinned sizes name, and every hash is
  ``0x00 ‖ SHA-256(cbor2-canonical({type, data}))`` computed here, so a
  regression in py's Entity hashing cannot hide a regression in its chunker.

The inputs are generated from their stated definitions (`sha256-ctr`,
`zeros`, `insert`), with go's known answer for the generator checked first.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
from types import SimpleNamespace

import cbor2
import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import DispatchOrigin, HandlerContext
from entity_core.peer.extensions import ExtensionContext
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_handlers import HostFilesystemExtension
from entity_handlers.content import fastcdc
from entity_handlers.content.chunking import (
    CHUNK_SIZE,
    CHUNKING_FASTCDC_NC2,
    build_blob,
    build_blob_streaming,
)
from entity_handlers.host_filesystem import HOST_FILESYSTEM_HANDLER_PATTERN

# -----------------------------------------------------------------------------
# The inputs, by their stated definitions
# -----------------------------------------------------------------------------


def sha256_ctr(seed: str, n: int) -> bytes:
    """The first ``n`` bytes of ``SHA-256(S ‖ be64(0)) ‖ SHA-256(S ‖ be64(1)) ‖ …``."""
    s = seed.encode("utf-8")
    out = bytearray()
    i = 0
    while len(out) < n:
        out += hashlib.sha256(s + i.to_bytes(8, "big")).digest()
        i += 1
    return bytes(out[:n])


def zeros(n: int) -> bytes:
    return bytes(n)


def insert(base: bytes, at: int, b: int) -> bytes:
    """``base`` with the byte ``b`` inserted before ``base[at]``."""
    return base[:at] + bytes([b]) + base[at:]


GENERATOR_KAT = (
    "76eb6fe7499b4abac536a1f85eb8030862838c23be06a4812533d9e2a1cd7de8"
    "509a029be158052c"
)

# OC-1: gear_table[0..15] (§3.6.1).
GEAR_FIRST_16 = [
    0x0EB75F31AAAD7868, 0x71410E2DF6814B56, 0x34170B2C7CB60D4A, 0x9AFBCE467B41173C,
    0xCD83144E8DB6CFE2, 0x28CF4868507DB6FA, 0x883404C7B5D3AD7C, 0x08B39C177BD727DB,
    0xA70D6831D632A901, 0xBAC39EADCE528EC5, 0xFF877BD7EA6FBF8B, 0x4131F4FB0FE3EF5D,
    0xC3B479EC69CC7DAF, 0x0CCC0EED773239B7, 0xD12BD920A20B3831, 0x2AD457FDC7A92BAA,
]

# (id, input recipe, pinned sizes, pinned SHA-256 blob hash) — go's table.
_OC6 = ("sha256-ctr", "OC-6", 10485760)
CASES: list[tuple[str, tuple, list[int], str]] = [
    ("OC-2", ("zeros", 0), [],
     "00be3c1af8f91cd4dfed3c44eb86d4f5247194090c81fa4dbce5febfe8897f431e"),
    ("OC-3/a", ("sha256-ctr", "OC-3/a/14", 262144), [262144],
     "00e70a8a1d138b6cf1f36ecbbb0f83b9dfbf611cd352014e2998a94fb12b23bd62"),
    ("OC-3/b", ("sha256-ctr", "OC-3/b/10", 262145), [262145],
     "00ce738a6501cd96b2c98acbc4d078c1de62dde92f837f99d7629b98048d6734fc"),
    ("OC-4/a", ("sha256-ctr", "OC-4/a/436876", 1048575), [1048575],
     "00eb8a930e9835b9d2a6059e94209659f1a744d3f3aec0e23dc3a2de1bfe2a2185"),
    ("OC-4/b", ("sha256-ctr", "OC-4/b/268103", 1048576), [1048576],
     "00cc1e4f76e30568d037edab0276337057b254232bb7f59c558ec16faa06420f29"),
    ("OC-4/c", ("sha256-ctr", "OC-4/c/947419", 1048577), [1048577],
     "0017c7aa1327965a57633dc7e1eae44267250639fd5b7a2e69dfea22bec10cae9e"),
    ("OC-4/d", ("sha256-ctr", "OC-4/d/713332", 1048578), [1048577, 1],
     "00c375008606a32f356e84e927154051c44512055af8d0b8023bc957c55a886e87"),
    ("OC-5/a", ("zeros", 2097152), [2097152],
     "00904c6015f85386076399835adfbc15e894f0e181e79c1d4cab4f0ab2aa1c706b"),
    ("OC-5/b", ("zeros", 2097153), [2097152, 1],
     "00b50a1889e381466c98a8368dc74fb8be7f1bb9f3e044358e04fa727f9f0a3992"),
    ("OC-5/c", ("zeros", 5242880), [2097152, 2097152, 1048576],
     "003d304c1a082880d0d2afb0f335dfb6b75e133f0085d285e268aec16306f1a1a7"),
    ("OC-6", _OC6,
     [1060074, 2097152, 2097152, 1137212, 1312765, 824309, 1521540, 435556],
     "00650d79e668b7b54c13af124ff8fd96c2b9764bcf6f884b9443194c3fe630a07f"),
    ("OC-7", ("insert", _OC6, 4000000, 0x5A),
     [1060074, 2097152, 2097152, 1137213, 1312765, 824309, 1521540, 435556],
     "007743d84a7351774744920eeed008d4b8c74f8a612dae0bab06a1f3eb30dc9fa9"),
    ("OC-8", ("sha256-ctr", "OC-8", 3145735), [1297460, 1097464, 750811],
     "0089763705bb98a716fee3e3ea338f492ebd9fa7e0fe1801674c963ff5d02656d4"),
]
_BY_ID = {c[0]: c for c in CASES}


def _bytes_of(recipe: tuple) -> bytes:
    kind = recipe[0]
    if kind == "zeros":
        return zeros(recipe[1])
    if kind == "sha256-ctr":
        return sha256_ctr(recipe[1], recipe[2])
    if kind == "insert":
        return insert(_bytes_of(recipe[1]), recipe[2], recipe[3])
    raise AssertionError(recipe)


# -----------------------------------------------------------------------------
# The expected blob, with no chunker and no Entity
# -----------------------------------------------------------------------------


def _home_hash(type_: str, data: dict) -> bytes:
    """``0x00 ‖ SHA-256(ECF({type, data}))``: ECFv1-SHA256, written out."""
    ecf = cbor2.dumps({"type": type_, "data": data}, canonical=True)
    return b"\x00" + hashlib.sha256(ecf).digest()


def expected_blob(data: bytes, sizes: list[int]) -> tuple[bytes, dict]:
    """The v3.9 blob the pinned ``sizes`` describe: hash and data."""
    assert sum(sizes) == len(data)
    chunks, off = [], 0
    for s in sizes:
        chunks.append(_home_hash("system/content/chunk", {"payload": data[off:off + s]}))
        off += s
    blob = {
        "total_size": len(data),
        "chunk_size": 1048576,
        "chunking": 1,
        "chunks": chunks,
        "sizes": list(sizes),
    }
    return _home_hash("system/content/blob", blob), blob


def first_boundary_diff(got: list[int], want: list[int]) -> str | None:
    """Where two size lists first part, as go's row reports it."""
    g, w, acc = [], [], 0
    for s in got:
        acc += s
        g.append(acc)
    acc = 0
    for s in want:
        acc += s
        w.append(acc)
    for i, (a, b) in enumerate(zip(g, w, strict=False)):
        if a != b:
            return f"boundary {i} is at byte {a}, pinned at {b} ({len(g)} chunks, pinned {len(w)})"
    if len(g) != len(w):
        return f"{len(g)} chunks, pinned {len(w)}"
    return None


# -----------------------------------------------------------------------------
# The producer, over host/filesystem write
# -----------------------------------------------------------------------------


def _path(env, case_id: str, suffix: str = "") -> str:
    return f"{env.prefix}validate-oc/{case_id.replace('/', '-')}{suffix}.bin"


def _blob_of(env, response: dict) -> tuple[bytes, dict]:
    """The blob a read/write answered with: its hash and data, off `included`."""
    assert response["status"] == 200, response
    h = bytes(response["result"]["data"]["content"])
    blob = response["envelope_included"][h]
    assert blob["type"] == "system/content/blob"
    return h, blob["data"]


def _write(env, path: str, data: bytes) -> tuple[bytes, dict]:
    r = asyncio.run(_exec(env, "write", target=path, params={"bytes": data, "create_dirs": True}))
    return _blob_of(env, r)


def _make_env(fs_root: str):
    """A peer's `host/filesystem` handler over one writable root, as a peer runs it."""
    kp = Keypair.generate()
    pathway = EmitPathway(ContentStore(), EntityTree(kp.peer_id))
    ext = HostFilesystemExtension()
    ext.initialize(ExtensionContext(keypair=kp, emit_pathway=pathway))
    os.makedirs(fs_root, exist_ok=True)
    prefix = "host/filesystem/shared/"
    ext.declare_own_state([])  # L-10: an in-memory peer keeps nothing on disk
    ext.add_root("shared", filesystem_root=fs_root)
    return SimpleNamespace(keypair=kp, pathway=pathway, handler_fn=ext.handler(), prefix=prefix)


async def _exec(env, operation: str, *, target: str, params: dict | None = None) -> dict:
    ctx = HandlerContext(
        local_peer_id=env.keypair.peer_id,
        remote_peer_id=env.keypair.peer_id,
        handler_grant={},
        caller_capability={},
        origin=DispatchOrigin.PEER,
        emit_pathway=env.pathway,
        handler_pattern=HOST_FILESYSTEM_HANDLER_PATTERN,
        resource_targets=[target],
        keypair=env.keypair,
    )
    return await env.handler_fn(target, operation, params or {}, ctx)


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    return _make_env(str(tmp_path_factory.mktemp("oc") / "fs-root"))


@pytest.fixture(scope="module")
def inputs() -> dict[str, bytes]:
    return {cid: _bytes_of(recipe) for cid, recipe, _, _ in CASES}


@pytest.fixture(scope="module")
def produced(env, inputs) -> dict[str, tuple[bytes, dict]]:
    """Every case written once through `host/filesystem write`."""
    return {cid: _write(env, _path(env, cid), inputs[cid]) for cid, *_ in CASES}


# -----------------------------------------------------------------------------
# The rows
# -----------------------------------------------------------------------------


def test_the_generator_known_answer():
    assert sha256_ctr("OC-6", 40).hex() == GENERATOR_KAT


def test_insert_puts_the_byte_before_base_at():
    assert insert(b"abc", 1, 0x5A) == b"aZbc"


def test_oc_1_gear_table_first_16_entries():
    assert list(fastcdc.GEAR_TABLE[:16]) == GEAR_FIRST_16
    # And §3.6.1's formula, computed here rather than read from the module.
    assert GEAR_FIRST_16 == [
        int.from_bytes(hashlib.sha256(b"FastCDC" + bytes([i])).digest()[:8], "little")
        for i in range(16)
    ]


@pytest.mark.parametrize("case_id", [c[0] for c in CASES])
def test_oc_rows_the_producers_blob_is_the_pinned_one(case_id, produced, inputs):
    """OC-2…OC-8: py's sizes are go's, byte offset by byte offset, and py's
    blob hash is both the hash rebuilt from the pinned sizes and go's pin."""
    _, _, sizes, pinned = _BY_ID[case_id]
    got_hash, blob = produced[case_id]
    assert blob["chunking"] == CHUNKING_FASTCDC_NC2 and blob["chunk_size"] == CHUNK_SIZE
    assert blob["total_size"] == len(inputs[case_id])
    assert first_boundary_diff(blob["sizes"], sizes) is None, first_boundary_diff(blob["sizes"], sizes)
    want_hash, want_blob = expected_blob(inputs[case_id], sizes)
    assert blob == want_blob
    assert got_hash == want_hash
    assert got_hash.hex() == pinned


def test_oc_2_empty_content_is_a_blob_with_no_chunks(produced):
    _, blob = produced["OC-2"]
    assert blob == {"total_size": 0, "chunk_size": 1048576, "chunking": 1, "chunks": [], "sizes": []}


def test_oc_7_only_the_chunks_around_the_insertion_change(produced):
    """The byte lands in chunk 2, a forced `max_size` cut, so chunk 3's start
    moves; chunks 0, 1 and 4…7 are OC-6's own."""
    oc6, oc7 = produced["OC-6"][1]["chunks"], produced["OC-7"][1]["chunks"]
    assert len(oc6) == len(oc7) == 8
    assert [a == b for a, b in zip(oc6, oc7, strict=True)] == [True, True, False, False, True, True, True, True]


def test_oc_8_the_same_bytes_are_one_blob_through_every_road_of_one_peer(env, produced, inputs):
    """A second path, the read road (the handler chunks the disk file), the
    streaming producer, and a content-mode write of the peer's own blob."""
    data = inputs["OC-8"]
    h1, blob = produced["OC-8"]
    h2, _ = _write(env, _path(env, "OC-8", "-write-b"), data)
    assert h2 == h1

    read = asyncio.run(_exec(env, "read", target=_path(env, "OC-8")))
    assert _blob_of(env, read)[0] == h1

    streamed, streamed_hash, total = build_blob_streaming(
        (data[i:i + 4 * 1024 * 1024 // 3] for i in range(0, len(data), 4 * 1024 * 1024 // 3)),
        ContentStore(),
    )
    assert streamed_hash == h1 and total == len(data)
    assert build_blob(data).blob_hash == h1

    landed = _path(env, "OC-8", "-content-mode")
    r = asyncio.run(_exec(env, "write", target=landed, params={"content": h1, "create_dirs": True}))
    assert _blob_of(env, r)[0] == h1
    again = asyncio.run(_exec(env, "read", target=landed))
    assert _blob_of(env, again)[0] == h1
    # Each chunk the blob names is the length `sizes` says (§2.1).
    store = env.pathway.content_store
    assert [len(store.get(c).data["payload"]) for c in blob["chunks"]] == blob["sizes"]


# -----------------------------------------------------------------------------
# OC-8's get-request road (§4.2), as go's row drives it
# -----------------------------------------------------------------------------

#: A principal granted the whole root, and nothing in `system/content`: what a
#: content-mode write then admits is exactly what the request carries.
_PRINCIPAL = {"grants": [{
    "handlers": {"include": [HOST_FILESYSTEM_HANDLER_PATTERN]},
    "resources": {"include": ["host/filesystem/shared/", "host/filesystem/shared/*"]},
    "operations": {"include": ["*"]},
}]}


async def _as_principal(env, operation: str, *, target: str, params: dict, included=None) -> dict:
    ctx = HandlerContext(
        local_peer_id=env.keypair.peer_id,
        remote_peer_id="validator",
        handler_grant={},
        caller_capability=_PRINCIPAL,
        caller_capability_granter_peer_id=env.keypair.peer_id,
        emit_pathway=env.pathway,
        handler_pattern=HOST_FILESYSTEM_HANDLER_PATTERN,
        resource_targets=[target],
        keypair=env.keypair,
        included=included,
    )
    return await env.handler_fn(target, operation, params, ctx)


def _fetch_chunks(env, path: str, blob_hash: bytes, blob: dict) -> dict[bytes, dict]:
    """go's `ocFetchChunks`: ask `get-request` at ``path`` for every chunk,
    re-asking for what was `deferred` until the set is whole."""
    out: dict[bytes, dict] = {}
    pending = [bytes(c) for c in blob["chunks"]]
    for _round in range(len(pending) + 1):
        if not pending:
            return out
        r = asyncio.run(_as_principal(env, "get-request", target=path, params={
            "type": "host/filesystem/get-request",
            "data": {"blob_hash": blob_hash, "hashes": pending},
        }))
        assert r["status"] == 200, r
        data = r["result"]["data"]
        assert r["result"]["type"] == "system/content/content-response"
        assert data["missing"] == [], "chunks of the peer's own blob are missing"
        assert data["found"], "no progress: nothing found"
        for h in data["found"]:
            out[bytes(h)] = r["envelope_included"][bytes(h)]
        pending = [bytes(h) for h in data.get("deferred", [])]
    raise AssertionError("re-asking for deferred chunks did not finish")


def test_oc_8_get_request_serves_each_chunk_at_its_size_and_they_reassemble(env, produced, inputs):
    """go `content_chunker_oc.go` row OC-8, its get-request half: the chunks of
    the blob the write road made, fetched through `host/filesystem:get-request` at
    that path, are each the length `sizes` names (§2.1) and reassemble to the
    input; carried in a content-mode write, they land the same bytes."""
    data = inputs["OC-8"]
    h1, blob = produced["OC-8"]
    chunks = _fetch_chunks(env, _path(env, "OC-8"), h1, blob)

    got = b""
    for i, c in enumerate(blob["chunks"]):
        payload = chunks[bytes(c)]["data"]["payload"]
        assert len(payload) == blob["sizes"][i], f"chunk {i} is not its sizes[i] long"
        got += payload
    assert got == data

    # A content-mode write carrying the fetched entities, as a principal that
    # can read nothing in `system/content`: admitted only because carried.
    carried = {h1: {"type": "system/content/blob", "data": blob}, **chunks}
    carried = {h: {"type": e["type"], "data": e["data"], "content_hash": h} for h, e in carried.items()}
    landed = _path(env, "OC-8", "-get-request-carried")
    r = asyncio.run(_as_principal(
        env, "write", target=landed, params={"content": h1, "create_dirs": True}, included=carried,
    ))
    assert _blob_of(env, r)[0] == h1
    assert _blob_of(env, asyncio.run(_exec(env, "read", target=landed)))[0] == h1
