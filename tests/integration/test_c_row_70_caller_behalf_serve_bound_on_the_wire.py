"""Core `-C` rows 65 and 70 on the wire: an entity-native handler registered by
``system/handler:register`` is ceilinged, on its caller's behalf, by the
``max_scope`` its manifest declared — not by its grant.

go ``-21-q`` G-21q-1 (row ``entity_native.caller_behalf_ceiling_is_the_serve_bound``,
go ``47e20106``): arm 1 was refused here, ``compute/error{permission_denied}``.
The in-process row (``test_c_row_70_entity_native_caller_behalf_serve_bound.py``)
sets ``ctx.serve_bound_grants`` by hand, so it never reached the road a wire
``EXECUTE`` takes: ``_resolve_handler`` synthesizes a ``RegisteredHandler`` for
a tree-walked handler, and that one carried no ``max_scope`` — so
``serve_bound`` resolved to the grant whatever the manifest declared.

Same four arms as go's: grant G = tree ``get`` on ``ceiling/g/*`` (plus its own
program), ``max_scope`` M = tree ``get`` on ``ceiling/m/*``; the caller covers
everything, and reads both targets itself first.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.entity import Entity
from tests.dial import accept_any_peer

_PORT = 19476
_BASE = "app/ceiling"


@pytest.fixture
async def peer():
    p = (
        PeerBuilder()
        .with_keypair(Keypair.generate())
        .with_all_handlers()
        .debug_mode(True)
        .build()
    )
    await p.start("127.0.0.1", _PORT)
    try:
        yield p
    finally:
        await p.stop()


@pytest.fixture
async def conn(peer):
    c = await Connection.connect("127.0.0.1", _PORT, Keypair.generate(), accept_identity=accept_any_peer)
    try:
        yield c
    finally:
        c.close()
        await c.wait_closed()


def _lit(v: Any) -> Entity:
    return Entity(type="compute/literal", data={"value": v})


def _tree_get(peer, *resources: str) -> dict[str, Any]:
    return {
        "handlers": {"include": ["system/tree"]},
        "operations": {"include": ["get"]},
        "resources": {"include": [f"/{peer.keypair.peer_id}/{r}" for r in resources]},
    }


async def _execute(conn, peer, uri_path: str, operation: str, params: dict, resource: dict | None = None):
    return await asyncio.wait_for(
        conn.execute(
            uri=f"entity://{peer.keypair.peer_id}/{uri_path}",
            operation=operation, params=params, resource=resource,
        ),
        timeout=5.0,
    )


async def _tree_put(conn, peer, path: str, entity: Entity) -> bytes:
    resp = await _execute(
        conn, peer, "system/tree", "put",
        {"type": "primitive/any", "data": {"path": path, "entity": entity.to_dict()}},
        {"targets": [path]},
    )
    assert resp.status == 200, resp.result
    return entity.compute_hash()


async def _arm(conn, peer, name: str, target: str, max_scope: list[dict] | None):
    slot = f"{_BASE}/{name}"
    qualified = f"/{peer.keypair.peer_id}/{target}"
    res_h = await _tree_put(conn, peer, f"{slot}/res-lit", _lit(qualified))
    apply_res_h = await _tree_put(conn, peer, f"{slot}/apply-res-lit", _lit({"targets": [qualified]}))
    cap_h = await _tree_put(conn, peer, f"{slot}/cap-lookup", Entity(
        type="compute/lookup/scope", data={"name": "caller_capability"},
    ))
    await _tree_put(conn, peer, f"{slot}/expr", Entity(type="compute/apply", data={
        "path": "system/tree",
        "operation": "get",
        "resource": apply_res_h,
        "args": {"resource": res_h},
        "capability": cap_h,
    }))

    grant = [_tree_get(peer, f"{slot}/*", f"{_BASE}/g/*")]
    manifest: dict[str, Any] = {
        "name": slot,
        "pattern": slot,
        "operations": {"compute": {"input_type": "primitive/any", "output_type": "primitive/any"}},
        "expression_path": f"{slot}/expr",
        "internal_scope": grant,
    }
    if max_scope is not None:
        manifest["max_scope"] = max_scope
    reg = await _execute(
        conn, peer, "system/handler", "register",
        {"type": "primitive/any", "data": {"manifest": manifest, "requested_scope": grant}},
        {"targets": [f"system/handler/{slot}"]},
    )
    assert reg.status == 200, reg.result

    return await _execute(conn, peer, slot, "compute", {"type": "primitive/any", "data": {}})


def _admitted(resp) -> None:
    assert resp.status == 200, resp.result
    assert resp.result.get("type") != "compute/error", resp.result


def _refused_in_evaluation(resp) -> None:
    assert resp.status == 200, resp.result
    assert resp.result.get("type") == "compute/error", resp.result
    assert resp.result["data"]["code"] == "permission_denied", resp.result


async def _seed(conn, peer) -> None:
    for p in (f"{_BASE}/g/x", f"{_BASE}/m/x"):
        await _tree_put(conn, peer, p, _lit(65))
        # Positive control: the caller reads it itself, so a refusal is the ceiling's.
        got = await _execute(conn, peer, "system/tree", "get",
                             {"type": "primitive/any", "data": {"path": p}}, {"targets": [p]})
        assert got.status == 200, got.result


@pytest.mark.asyncio
async def test_arm_1_declared_max_scope_admits_what_the_grant_does_not(peer, conn):
    """Red before the fix: ``compute/error{permission_denied}``."""
    await _seed(conn, peer)
    _admitted(await _arm(conn, peer, "max-in-m", f"{_BASE}/m/x", [_tree_get(peer, f"{_BASE}/m/*")]))


@pytest.mark.asyncio
async def test_arm_2_declared_max_scope_refuses_what_the_grant_would_admit(peer, conn):
    await _seed(conn, peer)
    _refused_in_evaluation(await _arm(conn, peer, "max-in-g", f"{_BASE}/g/x", [_tree_get(peer, f"{_BASE}/m/*")]))


@pytest.mark.asyncio
async def test_arm_3_no_max_scope_the_ceiling_is_the_grant_outside_it_refused(peer, conn):
    await _seed(conn, peer)
    _refused_in_evaluation(await _arm(conn, peer, "none-in-m", f"{_BASE}/m/x", None))


@pytest.mark.asyncio
async def test_arm_4_no_max_scope_the_ceiling_is_the_grant_inside_it_admitted(peer, conn):
    await _seed(conn, peer)
    _admitted(await _arm(conn, peer, "none-in-g", f"{_BASE}/g/x", None))
