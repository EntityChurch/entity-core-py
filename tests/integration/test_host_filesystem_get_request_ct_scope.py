"""CT-SCOPE across a socket, the way go's row drives a peer.

go `cmd/internal/validate/local_files_content_v39.go`, row
`get_request_serves_only_what_the_resource_references`
(`EXTENSION-CONTENT` 3.9 §4.4 step 1). The unit rows in
`tests/unit/test_local_files_get_request.py` call the handler with a context
built by hand, so they cannot see two things only the wire shows:

* **The session grant reaches `get-request`.** A connecting peer's grant is
  filtered by what the handler ADVERTISES (`advertised_served_scope`, from the
  manifest's `operations`), so an undeclared operation is dropped from it and
  the control arm answers `403` — before the handler is ever asked.
* **The bind is a real `system/tree:put`** by the remote principal, so the
  reverse write runs with that writer's admission, as it does under go's row.

The grant is narrow on purpose: `host/filesystem` and `system/tree` by name, never
`handlers: ["*"]`, which the advertisement filter carves out and so would pass
whatever the manifest says.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from entity_core.capability.token import Grant
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.entity import Entity
from tests.dial import accept_any_peer

PREFIX = "host/filesystem/shared/"
BODY_A = b"CT-SCOPE: the bytes at resource A"
BODY_B = b"CT-SCOPE: resource B's bytes, which a caller at A is not served"


@pytest.fixture
async def served(tmp_path):
    from entity_handlers import HostFilesystemExtension

    peer = (
        PeerBuilder()
        .with_keypair(Keypair.generate())
        .with_all_handlers()
        .with_default_grants([
            Grant.create(
                handlers=["host/filesystem"],
                resources=[PREFIX, f"{PREFIX}*"],
                operations=["read", "write", "delete", "get-request"],
            ),
            Grant.create(
                handlers=["system/tree"],
                resources=[PREFIX, f"{PREFIX}*"],
                operations=["get", "put"],
            ),
        ])
        .debug_mode(True)  # what makes the default grants a connecting peer's
        .build()
    )
    (ext,) = [e for e in peer._extensions if isinstance(e, HostFilesystemExtension)]
    fs_root = tmp_path / "fs-root"
    fs_root.mkdir()
    ext.declare_own_state([])  # L-10: an in-memory peer keeps nothing on disk
    ext.add_root("shared", filesystem_root=str(fs_root))
    await peer.start("127.0.0.1", 0)
    port = peer._server.sockets[0].getsockname()[1]
    conn = await Connection.connect("127.0.0.1", port, Keypair.generate(), accept_identity=accept_any_peer)
    try:
        yield peer, conn, fs_root
    finally:
        conn.close()
        await conn.wait_closed()
        await peer.stop()


async def _lf(peer, conn, operation: str, path: str, type_: str, data: dict):
    return await conn.execute(
        f"entity://{peer.peer_id}/host/filesystem", operation,
        {"type": type_, "data": data}, resource={"targets": [path]},
    )


async def _write(peer, conn, name: str, body: bytes) -> tuple[bytes, list[bytes]]:
    r = await _lf(peer, conn, "write", f"{PREFIX}{name}", "host/filesystem/write-request", {"bytes": body})
    assert int(r.status) == 200, r.result
    h = bytes(r.result["data"]["content"])
    blob = r.envelope_included[h]
    return h, [bytes(c) for c in blob["data"]["chunks"]]


async def _serves(peer, conn, name: str, blob: bytes, chunks: list[bytes]) -> tuple[bool, int, str]:
    """go's `servesB`: does a get-request at ``name`` carry any of ``chunks``?"""
    r = await _lf(peer, conn, "get-request", f"{PREFIX}{name}", "host/filesystem/get-request",
                  {"blob_hash": blob, "hashes": chunks})
    included = r.envelope_included or {}
    code = (r.result.get("data") or {}).get("code", "") if isinstance(r.result, dict) else ""
    return any(c in included for c in chunks), int(r.status), code


@pytest.mark.asyncio
async def test_ct_scope_over_the_wire(served):
    peer, conn, fs_root = served
    await _write(peer, conn, "a.txt", BODY_A)
    hb, chunks_b = await _write(peer, conn, "b.txt", BODY_B)

    # The control: at B, B's blob is served.
    assert await _serves(peer, conn, "b.txt", hb, chunks_b) == (True, 200, "")

    # Before the bind: at A, none of B.
    assert await _serves(peer, conn, "a.txt", hb, chunks_b) == (False, 409, "hash_mismatch")

    # The caller binds at A a record naming B's blob, carrying none of B.
    record = Entity(type="app/file-bundle/file", data={"content": hb})
    put = await conn.execute(
        f"entity://{peer.peer_id}/system/tree", "put",
        {"type": "system/tree/put-request", "data": {"entity": record.to_dict()}},
        resource={"targets": [f"{PREFIX}a.txt"]},
    )
    assert int(put.status) == 200, put.result
    await asyncio.sleep(0.2)  # the reverse-write listener's turn

    # After the bind: still none of B — and the binding under test still held.
    assert await _serves(peer, conn, "a.txt", hb, chunks_b) == (False, 409, "hash_mismatch")
    tree = peer.emit_pathway.entity_tree
    assert tree.get(tree.normalize_uri(f"{PREFIX}a.txt")) == record.compute_hash()
    assert Path(fs_root, "a.txt").read_bytes() == BODY_A, "the binding was taken to disk"
