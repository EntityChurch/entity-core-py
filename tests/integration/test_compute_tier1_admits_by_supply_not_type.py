"""⛔ A-67 §15.4: COMPUTE Tier 1 — being a compute type admits nothing by itself.

`resolve`'s tree tier admitted any hash bound at ANY path, and the type check
then passed anything compute-typed, so *"Tier 1 is a by-hash read of every
compute-typed entity this peer holds"* (`compute/literal` carries arbitrary
data, `compute/result` another principal's result). A compute-typed entity now
resolves when supplied, created by this evaluation, sealed, or bound at a path
the evaluating grant may `get`; otherwise `compute/error{not_found}`.

Two consequences, one row each, after go's:

- ``compute.tier1_held_literal_bound_only_where_excluded_is_not_found`` — a
  caller's least grant excludes where the literal is bound.
- ``entity_native.handler_grant_must_cover_its_program`` (G-22a-5, go
  `-22-b`) — a handler evaluates under its grant (§7.2), and registration
  admits nothing, so a program node outside that grant does not resolve.
"""

from __future__ import annotations

import pytest

from entity_core.capability.token import Grant
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from tests.entity_native_helpers import register_bound_body


def _g(handlers, ops, resources, exclude=None) -> dict:
    res: dict = {"include": resources}
    if exclude:
        res["exclude"] = exclude
    return {"handlers": {"include": handlers}, "operations": {"include": ops}, "resources": res}


WIDE = {"grants": [_g(["*"], ["*"], ["*"])]}


def _emit(peer, path: str, ent: Entity) -> bytes:
    peer.emit_pathway.emit(path, ent, EmitContext.bootstrap())
    return peer.emit_pathway.entity_tree.get(path)


async def _eval(peer, path: str, cap: dict):
    return await peer._dispatch_local_execute(
        f"entity://{peer.peer_id}/system/compute", "eval", {"data": {}},
        cap, None, None, resource_targets=[path],
    )


class TestALeastGrantReadsOnlyWhatItCovers:

    @pytest.fixture
    def peer(self):
        peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
        secret = _emit(peer, "t1/secret/lit", Entity(type="compute/literal", data={"value": 4242}))
        opened = _emit(peer, "t1/open/lit", Entity(type="compute/literal", data={"value": 4343}))
        _emit(peer, "t1/open/look-secret", Entity(type="compute/lookup/hash", data={"hash": secret}))
        _emit(peer, "t1/open/look-open", Entity(type="compute/lookup/hash", data={"hash": opened}))
        return peer

    LEAST = {"grants": [
        _g(["system/compute"], ["eval"], ["*"]),
        _g(["system/tree"], ["get"], ["*"], exclude=["t1/secret/*"]),
    ]}

    @pytest.mark.asyncio
    async def test_control_a_literal_bound_where_the_grant_reads_resolves(self, peer):
        r = await _eval(peer, "t1/open/look-open", self.LEAST)
        assert r.status == 200 and r.result["data"]["value"] == 4343, r.result

    @pytest.mark.asyncio
    async def test_a_held_literal_bound_only_where_excluded_is_not_found(self, peer):
        r = await _eval(peer, "t1/open/look-secret", self.LEAST)
        assert r.result["type"] == "compute/error", (
            f"a literal bound only where the grant excludes resolved: {r.result}"
        )
        assert r.result["data"]["code"] == "not_found"

    @pytest.mark.asyncio
    async def test_control_a_grant_that_reaches_it_resolves_it(self, peer):
        r = await _eval(peer, "t1/open/look-secret", WIDE)
        assert r.status == 200 and r.result["data"]["value"] == 4242, r.result


class TestAHandlersGrantCoversItsProgram:
    """go `-22-b` §2's row: the same `add(1, 2)` program twice."""

    @staticmethod
    def _peer(grant_resources: list[str]):
        peer = (
            PeerBuilder()
            .with_keypair(Keypair.generate())
            .with_all_handlers()
            .with_entity_native_handler(
                "app/h", "app/h/expr",
                {"compute": {"input_type": "primitive/any", "output_type": "primitive/any"}},
                internal_scope=[Grant.create(
                    handlers=["system/tree"], operations=["get"], resources=grant_resources,
                )],
            )
            .build()
        )
        a = _emit(peer, "app/h/a", Entity(type="compute/literal", data={"value": 1}))
        b = _emit(peer, "app/h/b", Entity(type="compute/literal", data={"value": 2}))
        _emit(peer, "app/h/expr", Entity(type="compute/arithmetic", data={"op": "add", "left": a, "right": b}))
        # core -J J1: bound after `build()` registered the handler, so re-register.
        register_bound_body(peer, "app/h")
        return peer

    @staticmethod
    async def _call(peer):
        return await peer._dispatch_local_execute(
            f"entity://{peer.peer_id}/app/h", "compute", {"data": {}}, WIDE, None, None,
        )

    @pytest.mark.asyncio
    async def test_control_a_grant_naming_every_node_evaluates(self):
        r = await self._call(self._peer(["app/h/expr", "app/h/a", "app/h/b"]))
        assert r.status == 200 and r.result["data"] == 3, r.result

    @pytest.mark.asyncio
    async def test_a_grant_naming_only_the_root_leaves_its_operands_unresolved(self):
        r = await self._call(self._peer(["app/h/expr"]))
        assert r.result["type"] == "compute/error", (
            f"operands outside the handler's grant resolved: {r.result}"
        )
        assert r.result["data"]["code"] == "not_found"
