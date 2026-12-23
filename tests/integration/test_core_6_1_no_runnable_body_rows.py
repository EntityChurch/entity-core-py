"""Core §6.1 *No runnable body*: three shapes, ``501 unsupported_operation``.

§6.1: *"A handler that resolves but cannot be executed here — no
language-native body is bound to it and it has no `expression_path`; its
`expression_path` names no entity; or its expression is of a kind this peer
cannot evaluate — answers 501 `unsupported_operation` (§3.3), after
`check_permission` and the handler-grant validation (§6.5) — so a handler with
neither a body nor a valid grant answers `403 permission_denied`, except one
with no `expression_path`, whose `requested_scope` and `internal_scope` are
each absent or empty, and no grant at all, whose absent grant admits nothing
(§6.8) and which answers `501` (the grant-scope condition). A compiled handler
with any grant scope whose grant is absent is `403 permission_denied`"*.

go's rows (``entity_native``): ``no_body_handler_written_into_tree_501`` and
``expression_of_a_kind_not_evaluated_501``, both driven here over the wire on
a peer with every standard handler, as the validator's peer is built. The
compute handler's own ``eval`` keeps ``400 invalid_expression`` for a
non-expression: the caller sent it.

⚠ go's first row has a control — the path answers ``404 handler_not_found``
before the write — that this peer cannot give: it registers the storage
handler at ``*``, so no unregistered path exists (§3.3's total-handler
exception, SA-PY-36). The control is driven on a peer without the catch-all.
"""

from __future__ import annotations

import asyncio
import secrets
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext

ROOT = "app/validate/entity-native"
WIDE = {"grants": [{
    "handlers": {"include": ["*"]},
    "operations": {"include": ["*"]},
    "resources": {"include": ["*", "/*/*"]},
}]}


@pytest.fixture
async def wire():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers()
        .debug_mode(True).build()
    )
    await peer.start("127.0.0.1", 0)
    port = peer._server.sockets[0].getsockname()[1]
    conn = await Connection.connect("127.0.0.1", port, Keypair.generate())
    try:
        yield peer, conn
    finally:
        conn.close()
        await conn.wait_closed()
        await peer.stop()


async def _execute(conn, peer, path: str, op: str, data: dict[str, Any] | None = None,
                   resource: dict[str, Any] | None = None):
    return await asyncio.wait_for(conn.execute(
        uri=f"entity://{peer.peer_id}/{path}", operation=op,
        params={"type": "primitive/any", "data": data or {}}, resource=resource,
    ), timeout=5.0)


def _status_code(resp) -> tuple[int, str | None]:
    data = resp.result.get("data") if isinstance(resp.result, dict) else None
    return int(resp.status), (data or {}).get("code") if isinstance(data, dict) else None


async def _tree_put(conn, peer, path: str, entity: Entity):
    resp = await _execute(conn, peer, "system/tree", "put",
                          {"path": path, "entity": entity.to_dict()}, {"targets": [path]})
    assert resp.status == 200, resp.result


async def _register(conn, peer, slot: str, expression_path: str) -> None:
    scope = [{"handlers": {"include": ["*"]}, "operations": {"include": ["*"]},
              "resources": {"include": ["*"]}}]
    resp = await _execute(conn, peer, "system/handler", "register", {
        "manifest": {
            "name": slot, "pattern": slot,
            "operations": {"compute": {"input_type": "primitive/any",
                                       "output_type": "primitive/any"}},
            "expression_path": expression_path,
            "internal_scope": scope,
        },
        "requested_scope": scope,
    }, {"targets": [f"system/handler/{slot}"]})
    assert resp.status == 200, resp.result


# ---------------------------------------------------------------------------
# no_body_handler_written_into_tree_501
# ---------------------------------------------------------------------------


class TestNoBodyWrittenIntoTheTree:
    @pytest.mark.asyncio
    async def test_no_body_no_scope_no_grant_is_501(self, wire):
        peer, conn = wire
        slot = f"{ROOT}/no-body-{secrets.token_hex(8)}"
        await _tree_put(conn, peer, slot, Entity(
            type="system/handler", data={"interface": f"system/handler/{slot}"},
        ))
        got = _status_code(await _execute(conn, peer, slot, "compute"))
        assert got == (501, "unsupported_operation"), got

    @pytest.mark.asyncio
    @pytest.mark.xfail(strict=True, reason=(
        "py's catch-all at `*` still serves a stored handler that declares a "
        "grant scope and holds no grant, so its 501 answers where §6.8 item 1 "
        "says 403. Closing it changes what this peer answers at "
        "system/signaling, whose manifest it writes without running the node "
        "(Peer._handler_is_installed); open, not settled here. Without the "
        "catch-all the 403 holds: test_no_runnable_body_is_answered_after_"
        "the_handler_grant.py"
    ))
    @pytest.mark.parametrize("member", ["requested_scope", "internal_scope"])
    async def test_with_a_grant_scope_and_no_grant_it_is_403(self, wire, member):
        """§6.1/§6.8 item 1: *"A compiled handler with any grant scope whose
        grant is absent is `403 permission_denied`"*."""
        peer, conn = wire
        slot = f"{ROOT}/no-body-{secrets.token_hex(8)}"
        await _tree_put(conn, peer, slot, Entity(type="system/handler", data={
            "interface": f"system/handler/{slot}",
            member: [{"handlers": {"include": ["system/tree"]},
                      "operations": {"include": ["get"]},
                      "resources": {"include": ["app/*"]}}],
        }))
        got = _status_code(await _execute(conn, peer, slot, "compute"))
        assert got == (403, "permission_denied"), got

    @pytest.mark.asyncio
    async def test_control_without_the_catch_all_the_path_is_handler_not_found_first(self):
        """go's control, on a peer with no handler at ``*`` (in process,
        the same resolution as the wire's)."""
        peer = PeerBuilder().with_keypair(Keypair.generate()).with_capability_handler().build()
        slot = f"{ROOT}/no-body-{secrets.token_hex(8)}"
        uri = f"entity://{peer.peer_id}/{slot}"
        before = await peer._dispatch_local_execute(uri, "compute", {"data": {}}, WIDE, None, None)
        assert (before.status, before.code) == (404, "handler_not_found"), before
        peer.emit_pathway.emit(slot, Entity(
            type="system/handler", data={"interface": f"system/handler/{slot}"},
        ), EmitContext.bootstrap())
        after = await peer._dispatch_local_execute(uri, "compute", {"data": {}}, WIDE, None, None)
        assert (after.status, after.code) == (501, "unsupported_operation"), after


# ---------------------------------------------------------------------------
# expression_of_a_kind_not_evaluated_501
# ---------------------------------------------------------------------------


class TestAnExpressionOfAKindNotEvaluated:
    @pytest.mark.asyncio
    async def test_a_recorded_non_expression_is_501_never_400(self, wire):
        peer, conn = wire
        slot = f"{ROOT}/kind-{secrets.token_hex(4)}"
        expr = f"{slot}/expr"
        await _tree_put(conn, peer, expr, Entity(
            type="primitive/any", data={"note": "not an expression"},
        ))
        await _register(conn, peer, slot, expr)
        got = _status_code(await _execute(conn, peer, slot, "compute"))
        assert got == (501, "unsupported_operation"), (
            f"{got}: the caller sent no expression; the handler's recorded body "
            "is of a kind this peer cannot evaluate (core §6.1 No runnable body)"
        )

    @pytest.mark.asyncio
    async def test_control_re_registered_over_a_literal_it_evaluates(self, wire):
        peer, conn = wire
        slot = f"{ROOT}/kind-{secrets.token_hex(4)}"
        expr = f"{slot}/expr"
        await _tree_put(conn, peer, expr, Entity(
            type="primitive/any", data={"note": "not an expression"},
        ))
        await _register(conn, peer, slot, expr)
        await _tree_put(conn, peer, expr, Entity(type="compute/literal", data={"value": 5}))
        await _register(conn, peer, slot, expr)
        resp = await _execute(conn, peer, slot, "compute")
        assert resp.status == 200, resp.result
        assert resp.result == 5 or (resp.result or {}).get("data") == 5, resp.result

    @pytest.mark.asyncio
    async def test_eval_of_a_non_expression_keeps_400_invalid_expression(self, wire):
        """At ``eval`` the caller sent the non-expression: ``400``, as before."""
        peer, conn = wire
        path = f"{ROOT}/eval-{secrets.token_hex(4)}"
        await _tree_put(conn, peer, path, Entity(
            type="primitive/any", data={"note": "not an expression"},
        ))
        resp = await _execute(conn, peer, "system/compute", "eval", {}, {"targets": [path]})
        assert _status_code(resp) == (400, "invalid_expression"), resp.result
