"""`put` answers the hash bound at the path — core post-0.8.4 `-M` M4 (§6.3).

*"A `put` that succeeds answers `200` with an entity of type `system/hash` whose
`data` is the hash bound at the path after the `put`: the written entity's
`content_hash`, or `ZERO_HASH` (§1.2) after a removal. It is a byte string
(`ENTITY-NATIVE-TYPE-SYSTEM` §4.5), never a map that carries it, and it is the
value a following conditional `put` names in `expected_hash` (§3.9)."*

py answered ``system/tree/put-result {path, hash, uri}`` for a write and
``{path, removed: true}`` for a removal — a map under a type no document
defines, and a removal answer carrying no hash at all. go's rows
(`tree_operations.put_answers_the_bound_hash_as_a_system_hash`,
`tree_operations.put_removal_answers_zero_hash`; G-09e-5) are the proposal's
§6 PUT-RESULT-1 and PUT-RESULT-2, and each has a control that USES the answer:
it is handed straight back as the next `put`'s `expected_hash`. That control is
the point of M4 — *"a result is what the caller does next"* (§2 item 5) — so
every row here feeds the answer forward rather than only reading it.

Two layers: the handler called directly, and a live peer driven over a socket,
which runs the peer's own dispatch (§5.2) and the wire codec on the way out.
"""

from __future__ import annotations

from typing import Any

import pytest

from entity_core.capability.grant import Grant
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.tree_registry import TreeRegistry
from entity_handlers.tree import tree_handler
from tests.dial import accept_any_peer

#: §1.2, spelled out here rather than imported: the row asserts the value the
#: text names, not whatever constant the implementation happens to export.
ZERO_HASH = b"\x00" * 33

PERMISSIVE = {
    "grants": [
        {
            "handlers": {"include": ["*"]},
            "resources": {"include": ["*"]},
            "operations": {"include": ["*"]},
        }
    ]
}


def _entity(value: str) -> dict[str, Any]:
    """A submittable entity: all three ``core/entity`` fields (§6.3 admission)."""
    return Entity(type="test/blob", data={"value": value}).to_dict()


# ---------------------------------------------------------------------------
# At the handler
# ---------------------------------------------------------------------------


class TestAtTheHandler:
    @pytest.fixture
    def emit_pathway(self) -> EmitPathway:
        return EmitPathway(ContentStore(), EntityTree("test-peer"))

    def _ctx(self, emit_pathway: EmitPathway, path: str) -> HandlerContext:
        return HandlerContext(
            local_peer_id="test-peer",
            remote_peer_id="remote-peer",
            handler_grant=PERMISSIVE,
            caller_capability=PERMISSIVE,
            emit_pathway=emit_pathway,
            tree_registry=TreeRegistry(emit_pathway.entity_tree, emit_pathway.content_store),
            handler_pattern="system/tree",
            resource_targets=[path],
        )

    async def _put(self, ep: EmitPathway, path: str, **data: Any) -> dict[str, Any]:
        return await tree_handler("system/tree", "put", {"data": data}, self._ctx(ep, path))

    async def test_put_result_1_a_write_answers_its_content_hash_as_a_system_hash(
        self, emit_pathway
    ):
        """PUT-RESULT-1: `result` is a `system/hash` whose `data` IS the hash."""
        e = _entity("v1")
        result = await self._put(emit_pathway, "app/m4/one", entity=e)

        assert result["status"] == 200, result
        assert result["result"] == {"type": "system/hash", "data": e["content_hash"]}
        assert isinstance(result["result"]["data"], bytes), (
            "a byte string, never a map that carries it (§6.3)"
        )

    async def test_put_result_1_is_the_shape_get_mode_hash_answers(self, emit_pathway):
        """§6.3 `get` `mode: "hash"` already answers this shape; `put` answers the
        same entity for the same binding, so a caller reads one shape."""
        written = await self._put(emit_pathway, "app/m4/same", entity=_entity("v"))
        read = await tree_handler(
            "system/tree", "get", {"data": {"mode": "hash"}},
            self._ctx(emit_pathway, "app/m4/same"),
        )
        assert read["status"] == 200, read
        assert written["result"] == read["result"]

    async def test_put_result_1_control_the_answer_is_the_next_expected_hash(
        self, emit_pathway
    ):
        """Control: a following `put` naming that value in `expected_hash` → 200."""
        first = await self._put(emit_pathway, "app/m4/cas", entity=_entity("v1"))
        h = first["result"]["data"]

        e2 = _entity("v2")
        second = await self._put(emit_pathway, "app/m4/cas", entity=e2, expected_hash=h)

        assert second["status"] == 200, second
        # And the second answer is the hash bound AFTER it — the new one.
        assert second["result"] == {"type": "system/hash", "data": e2["content_hash"]}

    async def test_put_result_2_a_removal_answers_zero_hash(self, emit_pathway):
        """PUT-RESULT-2: after a removal nothing is bound, which §3.9 names ZERO_HASH."""
        await self._put(emit_pathway, "app/m4/gone", entity=_entity("v1"))

        result = await self._put(emit_pathway, "app/m4/gone")

        assert result["status"] == 200, result
        assert result["result"] == {"type": "system/hash", "data": ZERO_HASH}

    async def test_put_result_2_control_zero_hash_is_the_next_cas_create(
        self, emit_pathway
    ):
        """Control: a following `put` with `expected_hash: ZERO_HASH` → 200, CAS-create."""
        await self._put(emit_pathway, "app/m4/recreate", entity=_entity("v1"))
        removed = await self._put(emit_pathway, "app/m4/recreate")

        e2 = _entity("v2")
        created = await self._put(
            emit_pathway, "app/m4/recreate",
            entity=e2, expected_hash=removed["result"]["data"],
        )

        assert created["status"] == 200, created
        assert created["result"] == {"type": "system/hash", "data": e2["content_hash"]}


# ---------------------------------------------------------------------------
# On the wire — a live peer, its own dispatch, the codec both ways
# ---------------------------------------------------------------------------


class TestOnTheWire:
    PORT = 19141

    @pytest.fixture
    async def server(self):
        peer = (
            PeerBuilder()
            .with_keypair(Keypair.generate())
            .with_all_handlers()
            .with_default_grants([Grant.create(
                handlers=["*"], operations=["*"], resources=["*"],
            )])
            .debug_mode(True)
            .build()
        )
        await peer.start("127.0.0.1", self.PORT)
        yield peer
        await peer.stop()

    async def _put(self, server, path: str, **data: Any) -> tuple[int, Any]:
        """Drive one `system/tree:put`; return ``(status, result)``."""
        from entity_core.peer.connection import Connection

        conn = await Connection.connect("127.0.0.1", self.PORT, Keypair.generate(), accept_identity=accept_any_peer)
        try:
            result = await conn.execute(
                f"entity://{server.peer_id}/system/tree",
                "put",
                {"type": "system/tree/put-request", "data": {"path": path, **data}},
                resource={"targets": [path]},
            )
            return int(result.status), result.result
        finally:
            conn.close()
            await conn.wait_closed()

    async def test_put_result_1_and_its_control(self, server):
        e1 = _entity("w1")
        status, result = await self._put(server, "app/m4/wire", entity=e1)
        assert status == 200, result
        assert result["type"] == "system/hash", result
        assert result["data"] == e1["content_hash"]

        # Control: the answer, as received, is the next `expected_hash`.
        e2 = _entity("w2")
        status, result = await self._put(
            server, "app/m4/wire", entity=e2, expected_hash=result["data"]
        )
        assert status == 200, result
        assert result["type"] == "system/hash", result
        assert result["data"] == e2["content_hash"]

    async def test_put_result_2_and_its_control(self, server):
        status, _ = await self._put(server, "app/m4/wire-gone", entity=_entity("w1"))
        assert status == 200

        status, result = await self._put(server, "app/m4/wire-gone")
        assert status == 200, result
        assert result["type"] == "system/hash", result
        assert result["data"] == ZERO_HASH

        # Control: ZERO_HASH as received is a CAS-create on the now-unbound path.
        e2 = _entity("w2")
        status, result = await self._put(
            server, "app/m4/wire-gone", entity=e2, expected_hash=result["data"]
        )
        assert status == 200, result
        assert result["data"] == e2["content_hash"]
