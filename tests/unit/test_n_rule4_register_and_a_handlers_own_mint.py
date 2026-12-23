"""Core post-0.8.4 ``-N`` rule 4 at ``register``, and at a mint a handler makes
under the grant ``register`` gave it.

``-N`` DRAFT 1 §4, ``register``'s pseudocode::

    if not own_act:
      carried = mint_caveats(chain_of(presented), now())      ; rule 4 (§5.7)
      if carried is DENY and grant_scope is not empty:
        return error(403, "capability_denied")
      ...
      expires = MIN_DEFINED(presented.expires_at, now() + carried.ttl)

*"The grant carries no ``delegation_caveats`` of its own: a later mint by the
handler reads them through its ``minted_under`` (rule 4)."* So a handler that
asks ``capability:request`` under its own grant is bounded by the registrant's
leaf: its grant stands where a child of that leaf would, and its mint where a
grandchild would (``delegation.chain_of``).
"""

from __future__ import annotations

import time

import pytest

from entity_core.capability.grant import Grant
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_handlers.capability import CAPABILITY_HANDLER_PATTERN, capability_handler
from entity_handlers.handlers import HANDLERS_HANDLER_PATTERN, handlers_handler

_NARROW = [Grant.create(
    handlers=["system/tree"], operations=["get"], resources=["app/foo/*"],
)]
_REQUEST = [Grant.create(
    handlers=["system/capability"], operations=["request"], resources=["*"],
)]


def _world():
    kp = Keypair.generate()
    store = ContentStore()
    tree = EntityTree(kp.peer_id)
    return kp, store, tree, EmitPathway(store, tree)


def _caller_token(kp, store, grants, **extra) -> Entity:
    identity = create_identity_entity(kp)
    store.put(identity)
    data = {
        "grants": [g.to_dict() for g in grants],
        "granter": identity.compute_hash(),
        "grantee": identity.compute_hash(),
        "created_at": int(time.time() * 1000) - 1_000,
        **extra,
    }
    token = Entity(type="system/capability/token", data=data)
    store.put(token)
    return token


def _ctx(ep, kp, token: Entity, *, targets=None, pattern=HANDLERS_HANDLER_PATTERN):
    identity = create_identity_entity(kp)
    return HandlerContext(
        emit_pathway=ep,
        local_peer_id=kp.peer_id,
        remote_peer_id=kp.peer_id,
        caller_capability=token.to_dict()["data"],
        handler_grant={"grants": []},
        keypair=kp,
        resource_targets=targets,
        handler_pattern=pattern,
        caller_capability_hash=token.compute_hash(),
        author_identity_hash=identity.compute_hash(),
        remote_identity_hash=identity.compute_hash(),
    )


def _manifest(pattern: str, scope: list[Grant] | None) -> dict:
    m: dict = {
        "pattern": pattern,
        "name": pattern.replace("/", "-"),
        "operations": {"do": {"input_type": "primitive/any",
                              "output_type": "primitive/any"}},
    }
    if scope is not None:
        m["internal_scope"] = [g.to_dict() for g in scope]
    return m


async def _register(ep, kp, token, scope, pattern="app/foo"):
    return await handlers_handler(
        HANDLERS_HANDLER_PATTERN, "register",
        {"data": {"manifest": _manifest(pattern, scope)}},
        _ctx(ep, kp, token, targets=[f"system/handler/{pattern}"]),
    )


def _grant_at(store, tree, pattern="app/foo") -> Entity | None:
    bound = tree.get(f"system/capability/grants/{pattern}")
    return store.get(bound) if bound is not None else None


@pytest.mark.asyncio
async def test_register_under_no_delegation_is_refused() -> None:
    kp, store, tree, ep = _world()
    caller = _caller_token(kp, store, _NARROW,
                           delegation_caveats={"no_delegation": True})
    resp = await _register(ep, kp, caller, _NARROW)
    assert resp["status"] == 403, resp
    assert resp["result"]["data"]["code"] == "capability_denied", resp
    assert _grant_at(store, tree) is None, "the grant was written anyway"


@pytest.mark.asyncio
async def test_an_empty_grant_scope_is_never_refused_for_a_caveat() -> None:
    """N-e: an empty grant passes nothing on."""
    kp, store, tree, ep = _world()
    caller = _caller_token(kp, store, _NARROW,
                           delegation_caveats={"no_delegation": True})
    resp = await _register(ep, kp, caller, None, pattern="app/bare")
    assert resp["status"] == 200, resp
    grant = _grant_at(store, tree, "app/bare")
    assert grant is not None and grant.data["grants"] == []


@pytest.mark.asyncio
async def test_the_grant_lives_within_the_least_ttl_and_carries_no_caveat() -> None:
    kp, store, tree, ep = _world()
    caller = _caller_token(
        kp, store, _NARROW,
        delegation_caveats={"max_delegation_ttl": 60_000, "max_delegation_depth": 4},
        expires_at=int(time.time() * 1000) + 3_600_000,
    )
    resp = await _register(ep, kp, caller, _NARROW)
    assert resp["status"] == 200, resp
    grant = _grant_at(store, tree)
    assert grant.data["expires_at"] == grant.data["created_at"] + 60_000
    assert "delegation_caveats" not in grant.data, (
        "-N: the grant carries no delegation_caveats of its own"
    )


@pytest.mark.asyncio
async def test_control_an_uncaveated_caller_keeps_its_expiry() -> None:
    kp, store, tree, ep = _world()
    expiry = int(time.time() * 1000) + 3_600_000
    caller = _caller_token(kp, store, _NARROW, expires_at=expiry)
    resp = await _register(ep, kp, caller, _NARROW)
    assert resp["status"] == 200, resp
    assert _grant_at(store, tree).data["expires_at"] == expiry


async def _request_under_grant(ep, kp, grant: Entity) -> dict:
    """``capability:request`` with the handler's grant as the authority, as a
    sub-dispatch the handler makes on its own behalf presents it."""
    return await capability_handler(
        CAPABILITY_HANDLER_PATTERN, "request",
        {"data": {"grants": [g.to_dict() for g in _NARROW]}},
        _ctx(ep, kp, grant, pattern=CAPABILITY_HANDLER_PATTERN),
    )


@pytest.mark.asyncio
async def test_a_handlers_own_mint_reads_the_registrants_chain() -> None:
    """Leaf ``{max_delegation_depth: 3}``: the grant is one hop below it, the
    handler's mint two — so the mint carries ``3 − 2 = 1``."""
    kp, store, tree, ep = _world()
    caller = _caller_token(kp, store, _NARROW + _REQUEST,
                           delegation_caveats={"max_delegation_depth": 3})
    assert (await _register(ep, kp, caller, _NARROW + _REQUEST))["status"] == 200
    grant = _grant_at(store, tree)
    resp = await _request_under_grant(ep, kp, grant)
    assert resp["status"] == 200, resp
    token_hash = resp["result"]["data"]["token"]
    token = resp["envelope_included"][token_hash]
    assert token["data"]["delegation_caveats"] == {"max_delegation_depth": 1}


@pytest.mark.asyncio
async def test_a_handlers_own_mint_under_an_exhausted_registrant_is_refused() -> None:
    """Leaf ``{max_delegation_depth: 1}``: the grant may exist (one hop), the
    handler's mint may not (two)."""
    kp, store, tree, ep = _world()
    caller = _caller_token(kp, store, _NARROW + _REQUEST,
                           delegation_caveats={"max_delegation_depth": 1})
    assert (await _register(ep, kp, caller, _NARROW + _REQUEST))["status"] == 200
    resp = await _request_under_grant(ep, kp, _grant_at(store, tree))
    assert resp["status"] == 403, resp
    assert resp["result"]["data"]["code"] == "capability_denied", resp
