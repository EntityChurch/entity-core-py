"""⛔ Core ``-J`` J1: an entity-native handler runs the expression ``register``
recorded — rows EN-PIN-1…3, on the wire.

``PROPOSAL-POST-0.8.4-J-AN-ENTITY-NATIVE-HANDLER-RUNS-THE-EXPRESSION-REGISTER-RECORDED``
DRAFT 1 (arch ``-08-o`` §2, go ``-08-j`` G-08j-5). ``register`` records the hash
bound at ``expression_path`` as the stored ``system/handler``'s ``expression``;
dispatch refuses a binding with another hash, or one where none was recorded,
``403 permission_denied``, without evaluating. An unbound ``expression_path``
stays §6.1's *No runnable body*, ``501 unsupported_operation``.

py loaded the body by path at every dispatch, so after a valid ``register`` a
principal holding ``put`` at ``expression_path`` — and not ``register`` — had
its code run under the handler's grant: the door §6.8 item 1's grant refusal
guards, reopened one write later.

Driven as §6 says: ``register``, a ``tree:put`` at ``expression_path`` by a
principal holding ``put`` there and not ``register`` (a child capability the
client mints under its connection token), then an ``EXECUTE`` to the handler.

⚠ ``expression`` is stored and NOT published: ``system/type/system/handler``
stays §9.5's block until ``-J`` folds (go's floor census fails any difference),
which :func:`test_the_published_handler_type_does_not_carry_expression` holds.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from tests.dial import accept_any_peer

_PORT = 19474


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


async def _execute(conn: Connection, peer, uri_path: str, operation: str, params: dict,
                   resource: dict | None = None, **kw):
    return await asyncio.wait_for(
        conn.execute(
            uri=f"entity://{peer.keypair.peer_id}/{uri_path}",
            operation=operation, params=params, resource=resource, **kw,
        ),
        timeout=5.0,
    )


async def _tree_put(conn, peer, path: str, entity: Entity, **kw):
    return await _execute(
        conn, peer, "system/tree", "put",
        {"type": "primitive/any", "data": {"path": path, "entity": entity.to_dict()}},
        {"targets": [path]}, **kw,
    )


async def _register(conn, peer, pattern: str) -> None:
    resp = await _execute(
        conn, peer, "system/handler", "register",
        {
            "pattern": pattern,
            "manifest": {
                "name": pattern,
                "pattern": pattern,
                "operations": {"run": {
                    "input_type": "primitive/any", "output_type": "primitive/any",
                }},
                "expression_path": f"{pattern}/expr",
            },
        },
        {"targets": [f"system/handler/{pattern}"]},
    )
    assert resp.status == 200, resp.result


async def _run(conn, peer, pattern: str):
    return await _execute(conn, peer, pattern, "run", {"type": "primitive/any", "data": {}})


def _put_only_child(conn: Connection, peer, pattern: str) -> dict[str, Any]:
    """A principal holding ``system/tree`` ``put`` at the handler's
    ``expression_path`` and NOT ``register``: a child the client mints under
    its connection token (cross-peer authority written absolutely, §5.5a)."""
    identity = create_identity_entity(conn.keypair)
    identity_hash = identity.compute_hash()
    expires = conn.capability["data"].get("expires_at")
    token = Entity(type="system/capability/token", data={
        "grants": [{
            "handlers": {"include": ["system/tree"]},
            "operations": {"include": ["put"]},
            "resources": {"include": [f"/{peer.keypair.peer_id}/{pattern}/expr"]},
            "peers": {"include": ["*"]},
        }],
        "granter": identity_hash,
        "grantee": identity_hash,
        "created_at": int(time.time() * 1000),
        "parent": conn.capability["content_hash"],
        **({"expires_at": expires} if expires is not None else {}),
    })
    sig = create_signature_entity(
        conn.keypair, target_hash=token.compute_hash(), signer_identity_hash=identity_hash,
    )
    return {
        "capability_override": token.to_dict(),
        "capability_chain_override": [sig.to_dict(), conn.capability, *(conn.capability_chain or [])],
    }


async def _rebind_as_a_writer(conn, peer, pattern: str, entity: Entity) -> None:
    child = _put_only_child(conn, peer, pattern)
    resp = await _tree_put(conn, peer, f"{pattern}/expr", entity, **child)
    assert resp.status == 200, resp.result
    # The writer holds no `register`: the same child is refused there.
    refused = await _execute(
        conn, peer, "system/handler", "register",
        {"pattern": pattern, "manifest": {"name": pattern, "pattern": pattern, "operations": {}}},
        {"targets": [f"system/handler/{pattern}"]}, **child,
    )
    assert refused.status == 403, refused.result


def _code(resp) -> str:
    return (resp.result.get("data") or {}).get("code", "") if isinstance(resp.result, dict) else ""


def _value(resp) -> Any:
    assert resp.status == 200, resp.result
    return resp.result["data"]


@pytest.mark.asyncio
async def test_en_pin_1_control_without_the_rebinding_the_registered_body_runs(peer, conn):
    assert (await _tree_put(conn, peer, "app/pin1/expr", _lit(1))).status == 200
    await _register(conn, peer, "app/pin1")

    assert _value(await _run(conn, peer, "app/pin1")) == 1


@pytest.mark.asyncio
async def test_en_pin_1_a_rebound_body_is_403_permission_denied(peer, conn):
    """Red before J1: the dispatch ran the rebound ``literal(99)``."""
    assert (await _tree_put(conn, peer, "app/pin1/expr", _lit(1))).status == 200
    await _register(conn, peer, "app/pin1")

    await _rebind_as_a_writer(conn, peer, "app/pin1", _lit(99))
    resp = await _run(conn, peer, "app/pin1")

    assert (resp.status, _code(resp)) == (403, "permission_denied"), resp.result


@pytest.mark.asyncio
async def test_en_pin_2_re_registering_runs_the_new_body(peer, conn):
    """A handler's body is changed by ``register``."""
    assert (await _tree_put(conn, peer, "app/pin2/expr", _lit(1))).status == 200
    await _register(conn, peer, "app/pin2")
    await _rebind_as_a_writer(conn, peer, "app/pin2", _lit(99))

    await _register(conn, peer, "app/pin2")

    assert _value(await _run(conn, peer, "app/pin2")) == 99


@pytest.mark.asyncio
async def test_en_pin_3_control_unbound_is_501_no_runnable_body(peer, conn):
    """Red before J1: py answered ``404 not_found`` for an unbound
    ``expression_path`` — the code §6.1 says it never is."""
    await _register(conn, peer, "app/pin3")

    resp = await _run(conn, peer, "app/pin3")

    assert (resp.status, _code(resp)) == (501, "unsupported_operation"), resp.result


@pytest.mark.asyncio
async def test_en_pin_3_a_body_bound_after_register_is_403(peer, conn):
    """``register`` recorded none, so any binding did not come through it.
    Red before J1: the dispatch ran it."""
    await _register(conn, peer, "app/pin3")

    await _rebind_as_a_writer(conn, peer, "app/pin3", _lit(5))
    resp = await _run(conn, peer, "app/pin3")

    assert (resp.status, _code(resp)) == (403, "permission_denied"), resp.result


@pytest.mark.asyncio
async def test_register_records_the_bound_hash_and_nothing_from_the_request(peer, conn):
    """§6.2 write 2: ``expression`` is the hash bound at ``expression_path``,
    read by the peer. A manifest that names an ``expression`` of its own does
    not choose it."""
    h = peer.emit_pathway.entity_tree
    assert (await _tree_put(conn, peer, "app/pin4/expr", _lit(4))).status == 200
    resp = await _execute(
        conn, peer, "system/handler", "register",
        {
            "pattern": "app/pin4",
            "manifest": {
                "name": "app/pin4", "pattern": "app/pin4",
                "operations": {"run": {"input_type": "primitive/any"}},
                "expression_path": "app/pin4/expr",
                "expression": peer.emit_pathway.content_store.put(_lit(666)),
            },
        },
        {"targets": ["system/handler/app/pin4"]},
    )
    assert resp.status == 200, resp.result

    stored = peer.emit_pathway.content_store.get(h.get(h.normalize_uri("app/pin4")))
    assert stored.type == "system/handler"
    assert stored.data["expression"] == h.get(h.normalize_uri("app/pin4/expr"))


def test_the_published_handler_type_carries_expression() -> None:
    """``-J`` folded at core 0.8.4.13: §3.7's block carries ``expression``, and
    the published definition is the block (§9.5)."""
    from entity_core.types.definitions import get_all_type_entities

    handler = [
        e for e in get_all_type_entities()
        if isinstance(e.data, dict) and e.data.get("name") == "system/handler"
    ]
    assert handler, "system/handler's type definition is not published"
    assert handler[0].data["fields"]["expression"] == {"type_ref": "system/hash", "optional": True}
