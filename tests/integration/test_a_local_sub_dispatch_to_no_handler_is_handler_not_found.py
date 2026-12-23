"""Core §3.3: a LOCAL sub-dispatch to a path with no handler answers ``404
handler_not_found``, never ``404 not_found``, and from the resolution helper
the wire road shares (go ``-09-j`` section 3.1 item 3 found its own local road
answered ``not_found``).

§3.3's 404 row is *"no handler is registered at the resolved path, on a path
targeting the local peer"*, and §5.2's order puts resolution first, so it
precedes every scope check. Three roads reach ``Peer._resolve_for_dispatch``:

- the wire (``_handle_execute``);
- a handler's in-process sub-dispatch (``ctx.execute`` →
  ``_dispatch_local_execute``);
- a dispatch presenting a principal's credential under a deliverer's ceiling
  (``_dispatch_presenting``), which ran the ceiling's check on the resolution
  and answered its ``404`` as ``403 capability_denied``.

Driven on a peer with no catch-all at ``*``: a default peer has none of this
input (§3.3's total-handler exception, SA-PY-36).
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.capability.token import CapabilityScope, Grant
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from tests.dial import accept_any_peer

NOWHERE = "app/nothing/here"
WIDE = {"grants": [{
    "handlers": {"include": ["*"]},
    "operations": {"include": ["*"]},
    "resources": {"include": ["*", "/*/*"]},
}]}


async def _relay(path, operation, params, ctx):  # noqa: ARG001
    r = await ctx.execute(f"entity://{ctx.local_peer_id}/{NOWHERE}", "get", {})
    return {"status": 200, "result": {"type": "primitive/any",
                                      "data": {"status": r.status, "code": r.code}}}


def _peer():
    grant = Grant(
        handlers=CapabilityScope(include=["*"]),
        resources=CapabilityScope(include=["*"]),
        operations=CapabilityScope(include=["*"]),
    )
    peer = (
        PeerBuilder().with_keypair(Keypair.generate()).with_capability_handler()
        .with_handler("app/relay", _relay, name="relay", internal_scope=[grant])
        .debug_mode(True).build()
    )
    assert "*" not in [h.pattern for h in peer.handlers.list_handlers()]
    return peer


@pytest.mark.asyncio
async def test_a_handlers_sub_dispatch_is_handler_not_found():
    peer = _peer()
    r = await peer._dispatch_local_execute(
        f"entity://{peer.peer_id}/app/relay", "go", {"data": {}}, WIDE, None, None,
    )
    assert r.status == 200, r
    assert (r.result["data"]["status"], r.result["data"]["code"]) == (404, "handler_not_found")


@pytest.mark.asyncio
async def test_a_presented_dispatch_under_a_ceiling_is_handler_not_found():
    """Resolution precedes the ceiling's scope check (§5.2's order)."""
    peer = _peer()
    presenting = {
        "type": "system/capability/token",
        "data": WIDE,
        "content_hash": b"\x00" + b"\x33" * 32,
    }
    r = await peer._dispatch_local_execute(
        f"entity://{peer.peer_id}/{NOWHERE}", "get", {"data": {}}, WIDE, None, None,
        presenting=presenting,
    )
    assert (r.status, r.code) == (404, "handler_not_found"), r


@pytest.mark.asyncio
async def test_the_wire_road_is_handler_not_found():
    peer = _peer()
    await peer.start("127.0.0.1", 0)
    port = peer._server.sockets[0].getsockname()[1]
    try:
        conn = await Connection.connect("127.0.0.1", port, Keypair.generate(), accept_identity=accept_any_peer)
        try:
            resp = await asyncio.wait_for(conn.execute(
                uri=f"entity://{peer.peer_id}/{NOWHERE}", operation="get",
                params={"type": "primitive/any", "data": {}},
            ), timeout=5.0)
        finally:
            conn.close()
            await conn.wait_closed()
    finally:
        await peer.stop()
    code = (resp.result.get("data") or {}).get("code") if isinstance(resp.result, dict) else None
    assert (resp.status, code) == (404, "handler_not_found"), resp.result


def test_the_code_comes_from_the_resolution_helper():
    """One spelling, at the helper every road calls."""
    peer = _peer()
    denied = peer._resolve_for_dispatch(NOWHERE, "get", WIDE, target_peer=peer.peer_id)
    assert (denied.status, denied.code) == (404, "handler_not_found")
