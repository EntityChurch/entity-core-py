"""binding-admits Am. 11 §24.1 and Am. 12 §25.1: a proof ends with its record, whoever ends it.

> *"Every committed write or removal at the record's path ends its proof,
> whoever writes it"* — the handler's own consume and replace, its own replacing
> write, a sweep, a bind over a bound record, and any other writer's write.

⛔ py ended a proof only at its end events (abandon, exhaustion, uninstall). Its
proof is a *generation* that leaves out the members a record's own life
rewrites, so the bytes of a continuation that had since decremented, or that
another writer had replaced or removed, armed again once bound back: go's
ARM-REPLAY-1 and -2 at `a8ab365f` (four continuation rows and one compute row).
The tree now ends every proof at a path on any change there
(:meth:`EntityTree.add_change_listener`), and a validating operation arms again
after each write it makes.
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer.extensions import ExtensionContext
from entity_core.protocol.entity import Entity
from entity_core.storage.armed import ArmedRecords
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_handlers.compute import ComputeExtension
from entity_handlers.continuation import CONTINUATION_TYPE
from tests.integration.test_binding_admits_22_planted_records import (
    TestComputePlant1 as _ComputePlant,
)
from tests.integration.test_binding_admits_22_planted_records import (
    _installed,
    _tree_put,
    _tree_put_ep,
)
from tests.integration.test_compute_result_path_error_code_only import _read as _compute_read
from tests.integration.test_continuation_stored_authority_t8 import (
    _advance,
    _installer_cap,
    _landed,
    _peer,
)

OUT = "data/t8/out"


async def _rig(path: str, remaining: int):
    peer, host = _peer()
    installer = Keypair.generate()
    cont = await _installed(peer, host, installer, path, remaining_executions=remaining)
    return peer, _installer_cap(host, installer), cont


async def _advanced(peer, cap, path: str) -> bool:
    peer.entity_tree.remove(peer.entity_tree.normalize_uri(OUT))
    adv = await _advance(peer, cap, path)
    assert adv.status == 200, (adv.status, adv.code)
    return adv.result["data"]["advanced"] is True and _landed(peer, OUT)


def _bind(peer, path: str, data: dict) -> None:
    peer.emit_pathway.emit(
        peer.entity_tree.normalize_uri(path), Entity(type=CONTINUATION_TYPE, data=data),
        _tree_put(peer),
    )


class TestAContinuationsProofEndsWithItsRecord:
    @pytest.mark.asyncio
    async def test_arm_replay_1_its_decrement_ended_and_the_old_bytes_bound_back(self):
        path = "system/continuation/t8/decrement"
        peer, cap, cont = await _rig(path, 3)
        assert await _advanced(peer, cap, path)
        _bind(peer, path, cont)
        assert not await _advanced(peer, cap, path), (
            "the record its own decrement replaced armed again once bound back (§24.1)"
        )

    @pytest.mark.asyncio
    async def test_arm_replay_2_another_writers_put_ended_it(self):
        path = "system/continuation/t8/foreign-put"
        peer, cap, cont = await _rig(path, 3)
        _bind(peer, path, {**cont, "params": {"chosen": True}})
        _bind(peer, path, cont)
        assert not await _advanced(peer, cap, path), (
            "another writer's put did not end the proof (§25.1)"
        )

    @pytest.mark.asyncio
    async def test_arm_replay_2_another_writers_removal_ended_it(self):
        path = "system/continuation/t8/foreign-remove"
        peer, cap, cont = await _rig(path, 3)
        peer.entity_tree.remove(peer.entity_tree.normalize_uri(path))
        _bind(peer, path, cont)
        assert not await _advanced(peer, cap, path)

    @pytest.mark.asyncio
    async def test_control_left_in_place_it_advances_every_time(self):
        path = "system/continuation/t8/in-place"
        peer, cap, _ = await _rig(path, 3)
        assert await _advanced(peer, cap, path)
        assert await _advanced(peer, cap, path), (
            "the advance's own decrement ended its proof and did not arm the "
            "record it wrote"
        )


@pytest.fixture
def subgraph_rig():
    """`test_binding_admits_22_planted_records`' compute rig."""
    keypair = Keypair.generate()
    ep = EmitPathway(ContentStore(), EntityTree(keypair.peer_id))
    ext = ComputeExtension()
    ext.initialize(ExtensionContext(keypair=keypair, emit_pathway=ep))
    return ext, ep.content_store, ep.entity_tree, ep, keypair


class TestASubgraphsProofEndsWithItsRecord:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("ender", ["put", "remove"])
    async def test_arm_replay_2_another_writer_ended_it(self, subgraph_rig, ender):
        ext, content_store, entity_tree, ep, keypair = subgraph_rig
        data = await _ComputePlant._installed(subgraph_rig)
        sg_path = entity_tree.normalize_uri(data["subgraph_path"])
        subgraph = content_store.get(entity_tree.get(sg_path))
        if ender == "put":
            ep.emit(sg_path, Entity(type=subgraph.type, data={**subgraph.data, "x": 1}),
                    _tree_put_ep(ep))
        else:
            entity_tree.remove(sg_path)
        ep.emit(sg_path, subgraph, _tree_put_ep(ep))
        ep.emit("app/data", Entity(type="compute/literal", data={"value": 21}))
        written = _compute_read(content_store, entity_tree, data["result_path"])
        assert written is None or written.data["value"] != 21, (
            f"a subgraph record another writer's {ender} ended re-evaluated once "
            "its old bytes were bound back (§25.1)"
        )


class TestTheTreeEndsTheProof:
    def test_a_change_or_a_removal_ends_it_and_an_identical_write_does_not(self):
        tree = EntityTree("peer")
        proofs = ArmedRecords()
        tree.add_change_listener(proofs.end_at)
        path = tree.normalize_uri("system/x")
        tree.set(path, b"\x00a")
        proofs.arm("k", path, b"g")
        tree.set(path, b"\x00a")
        assert proofs.is_armed("k", path, b"g"), "an identical write ended the proof"
        tree.set(path, b"\x00b")
        assert not proofs.is_armed("k", path, b"g")
        proofs.arm("k", path, b"g")
        tree.remove(path)
        assert not proofs.is_armed("k", path, b"g")
