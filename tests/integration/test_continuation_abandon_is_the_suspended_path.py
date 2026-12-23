"""`EXTENSION-CONTINUATION` §3.8 — `abandon` deletes the suspended entity at
its ONE effective resource target and answers ``{abandoned: true, path}``.

§3.8::

    effective = effective_targets(ctx.resource, ctx.local_peer_id)
    if len(effective) == 0:   return error(400, "path_required", …)
    if len(effective) != 1:   return error(400, "ambiguous_resource", …)
    if is_pattern(effective[0]): return error(400, "malformed_resource", …)
    suspended = entity_tree.get(effective[0])
    if suspended is null:     return error(404, "not_found")
    if suspended.type != "system/continuation/suspended":
                              return error(400, "not_suspended")
    entity_tree.put(suspended_path, null)
    return {status: 200, result: {abandoned: true, path: suspended_path}}

This read ``resource.targets[0]``, fell back to ``params.suspended_path`` and
``params.suspension_id``, answered ``missing_path`` and ``invalid_type``, and
typed its result ``system/continuation/abandon-result``, which no
specification defines.

Driven over a socket, so the answer read here is the one a remote caller
receives. §3.1's manifest declarations are checked at the end.
"""

from __future__ import annotations

import time
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_handlers.continuation import (
    CONTINUATION_HANDLER_PATTERN,
    CONTINUATION_SUSPENDED_TYPE,
    continuation_handler,
)
from entity_handlers.manifest import CONTINUATION_HANDLER_MANIFEST
from tests.dial import accept_any_peer


@pytest.fixture
async def wire():
    peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
    await peer.start("127.0.0.1", 0)
    port = peer._server.sockets[0].getsockname()[1]
    conn = await Connection.connect("127.0.0.1", port, peer.keypair, accept_identity=accept_any_peer)
    try:
        yield peer, conn
    finally:
        conn.close()
        await conn.wait_closed()
        await peer.stop()


def _bind(peer, path: str, entity: Entity) -> None:
    ep = peer.emit_pathway
    ep.emit(ep.entity_tree.normalize_uri(path), entity, EmitContext.bootstrap())


def _bound(peer, path: str) -> bool:
    tree = peer.emit_pathway.entity_tree
    return tree.get(tree.normalize_uri(path)) is not None


def _suspend(peer, arm: str) -> str:
    path = f"system/continuation/suspended/abandon-{arm}"
    _bind(peer, path, Entity(type=CONTINUATION_SUSPENDED_TYPE, data={
        "target": f"entity://{peer.peer_id}/system/tree",
        "operation": "put",
        "reason": "validation_test",
        "chain_id": f"abandon-{arm}",
        "original_author": create_identity_entity(peer.keypair).compute_hash(),
        "suspended_at": int(time.time() * 1000),
    }))
    return path


async def _abandon(peer, conn, resource: dict | None, request: dict[str, Any] | None = None):
    return await conn.execute(
        f"entity://{peer.peer_id}/system/continuation", "abandon",
        {"type": "system/continuation/abandon-request", "data": request or {}},
        resource=resource,
    )


def _code(resp) -> str:
    return resp.result["data"]["code"]


class TestAbandonDeletesTheSuspendedEntity:
    @pytest.mark.asyncio
    async def test_it_is_deleted_and_the_answer_is_abandoned_and_its_path(self, wire):
        """§3.8 `{abandoned: true, path: suspended_path}`, carried as
        `primitive/any` (core §3.3: `result` is an entity of the declared
        `output_type`, and §3.1 declares none). Red with the old type."""
        peer, conn = wire
        path = _suspend(peer, "done")
        resp = await _abandon(peer, conn, {"targets": [path]})

        assert int(resp.status) == 200, resp.result
        assert resp.result["type"] == "primitive/any", resp.result
        assert resp.result["data"] == {"abandoned": True, "path": path}, resp.result
        assert not _bound(peer, path)


class TestTheSuspendedPathIsTheOneEffectiveTarget:
    @pytest.mark.asyncio
    async def test_no_resource_is_path_required_and_params_name_nothing(self, wire):
        """§2.6's `abandon-request` has no fields. Red with the params
        fallback: `suspension_id` named the entity and it was abandoned."""
        peer, conn = wire
        path = _suspend(peer, "no-resource")
        resp = await _abandon(
            peer, conn, None,
            {"suspended_path": path, "suspension_id": "abandon-no-resource"},
        )

        assert int(resp.status) == 400, resp.result
        assert _code(resp) == "path_required", resp.result
        assert _bound(peer, path)

    @pytest.mark.asyncio
    async def test_two_targets_are_ambiguous_and_neither_is_deleted(self, wire):
        peer, conn = wire
        first, second = _suspend(peer, "two-a"), _suspend(peer, "two-b")
        resp = await _abandon(peer, conn, {"targets": [first, second]})

        assert int(resp.status) == 400, resp.result
        assert _code(resp) == "ambiguous_resource", resp.result
        assert _bound(peer, first) and _bound(peer, second)

    @pytest.mark.asyncio
    async def test_a_pattern_is_malformed_resource(self, wire):
        peer, conn = wire
        path = _suspend(peer, "pattern")
        resp = await _abandon(peer, conn, {"targets": ["system/continuation/suspended/*"]})

        assert int(resp.status) == 400, resp.result
        assert _code(resp) == "malformed_resource", resp.result
        assert _bound(peer, path)

    @pytest.mark.asyncio
    async def test_the_effective_target_is_abandoned_not_targets_0(self, wire):
        """v1.25's case: `targets:[P,Q] exclude:[P]` — `Q` is the subject."""
        peer, conn = wire
        p, q = _suspend(peer, "excluded-p"), _suspend(peer, "effective-q")
        resp = await _abandon(peer, conn, {"targets": [p, q], "exclude": [p]})

        assert int(resp.status) == 200, resp.result
        assert resp.result["data"]["path"] == q, resp.result
        assert _bound(peer, p), "the excluded target was abandoned"
        assert not _bound(peer, q)


class TestWhatIsAtThePath:
    @pytest.mark.asyncio
    async def test_nothing_bound_is_not_found(self, wire):
        peer, conn = wire
        resp = await _abandon(peer, conn, {"targets": ["system/continuation/suspended/never"]})

        assert int(resp.status) == 404, resp.result
        assert _code(resp) == "not_found", resp.result

    @pytest.mark.asyncio
    async def test_another_type_is_not_suspended_and_is_left_bound(self, wire):
        """§8.1: *"Type verification on abandon — reject if entity is not
        `system/continuation/suspended`"*, with §3.8's code. Red with
        `invalid_type`."""
        peer, conn = wire
        path = "system/continuation/suspended/abandon-not-one"
        _bind(peer, path, Entity(type="app/other", data={"v": 1}))
        resp = await _abandon(peer, conn, {"targets": [path]})

        assert int(resp.status) == 400, resp.result
        assert _code(resp) == "not_suspended", resp.result
        assert _bound(peer, path)


class TestTheManifestIsSection31s:
    """§3.1 names each operation's `*-request` input type, and an
    `output_type` for `install` alone."""

    def test_the_request_operations_declare_their_request_types(self):
        ops = CONTINUATION_HANDLER_MANIFEST.data["operations"]
        assert ops["advance"]["input_type"] == "system/continuation/advance-request"
        assert ops["resume"]["input_type"] == "system/continuation/resume-request"
        assert ops["abandon"]["input_type"] == "system/continuation/abandon-request"

    def test_resume_and_abandon_declare_no_output_type(self):
        """`system/continuation/abandon-result` was declared here and is
        defined by no specification."""
        ops = CONTINUATION_HANDLER_MANIFEST.data["operations"]
        assert "output_type" not in ops["resume"]
        assert "output_type" not in ops["abandon"]


class TestAnAbandonWithNoAuthorityIsRefused:
    @pytest.mark.asyncio
    async def test_no_capability_and_not_the_peers_own_act_deletes_nothing(self, wire):
        """The delete runs under the continuation handler's grant; a dispatch
        presenting no capability that is not the peer's own act has no
        authority (core -C Amendment 1). Red without the guard: the suspended
        entity is deleted."""
        peer, _ = wire
        path = _suspend(peer, "no-authority")
        ctx = HandlerContext(
            local_peer_id=peer.peer_id,
            remote_peer_id=peer.peer_id,
            handler_grant={"grants": [{
                "handlers": {"include": ["*"]},
                "resources": {"include": ["*"]},
                "operations": {"include": ["*"]},
            }]},
            caller_capability=None,
            emit_pathway=peer.emit_pathway,
            keypair=peer.keypair,
            resource_targets=[path],
        )
        resp = await continuation_handler(
            CONTINUATION_HANDLER_PATTERN, "abandon",
            {"type": "system/continuation/abandon-request", "data": {}}, ctx,
        )

        assert resp["status"] == 403, resp
        assert resp["result"]["data"]["code"] == "capability_denied", resp
        assert _bound(peer, path)
