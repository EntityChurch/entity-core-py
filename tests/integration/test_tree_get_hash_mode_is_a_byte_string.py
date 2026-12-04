"""`tree:get` with `mode: "hash"` answers a `system/hash` whose `data` is the bstr.

A result is an entity of its declared type (§3.3), §6.3 declares `system/hash`,
and `ENTITY-NATIVE-TYPE-SYSTEM` §4.5 makes a `system/hash` a CBOR byte string.
`-41-B` R28 says so where a reader of `get` looks.

⛔ **What py did** (go `ROUTING-2026-12-01-b-entity-system-architecture-entity-core-py-g12-b-passes-at-three-seats-r28-a-fails-only-at-py-the-map-shape`,
G-01b-1): `data` was `{"hash": <33 bytes>}`, a one-key map, initial byte
`0xa1`. go's `get_hash_mode_result_is_system_hash_byte_string` was the one
scored failure in the release-prep gate, at both formats.
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.protocol.entity import Entity
from entity_core.utils.ecf import ecf_encode

ENTITY = Entity(type="primitive/any", data={"v": "r28-a"})
GRANT = {"grants": [{
    "handlers": {"include": ["*"]},
    "operations": {"include": ["*"]},
    "resources": {"include": ["/*/*"]},
}]}


@pytest.fixture
def peer():
    return PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()


async def _tree(peer, operation: str, data: dict, path: str):
    return await peer._dispatch_local_execute(
        "system/tree", operation, {"data": data}, GRANT,
        None, None, resource_targets=[path],
    )


@pytest.mark.asyncio
async def test_hash_mode_data_is_the_bound_hash_as_a_byte_string(peer) -> None:
    path = "app/r28/e"
    put = await _tree(peer, "put", {"entity": ENTITY.to_dict()}, path)
    assert int(put.status) == 200, put.result

    got = await _tree(peer, "get", {"mode": "hash"}, path)
    assert int(got.status) == 200, got.result
    assert got.result["type"] == "system/hash"
    data = got.result["data"]
    assert isinstance(data, bytes), f"data is {type(data).__name__}, not a bstr"
    assert data == ENTITY.compute_hash()
    # On the wire: CBOR major type 2 (a byte string), never 5 (a map).
    assert ecf_encode(data)[0] >> 5 == 2


@pytest.mark.asyncio
async def test_entity_mode_still_answers_the_entity(peer) -> None:
    """The control: only the hash arm changed shape."""
    path = "app/r28/control"
    await _tree(peer, "put", {"entity": ENTITY.to_dict()}, path)
    got = await _tree(peer, "get", {}, path)
    assert int(got.status) == 200, got.result
    assert got.result["type"] == "primitive/any"
    assert got.result["data"] == {"v": "r28-a"}
