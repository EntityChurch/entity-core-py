"""X-2 — a remote `keep`'s reach check is `get P`'s own, serve bound included.

``POST-0.8.3.31-A`` DRAFT 2 §2.4: *"a `system/tree:get` of P by this caller
would pass `check_caller_path` (§6.3) — the presented capability, its
resources read in its granter's frame … and `system/tree`'s serve bound →
`403 capability_denied`."*

⚠ **DRAFT 1's sentence named the capability alone**, and go built it that way
and was wrong wherever the tree's bound is narrower than the caller's grant
(go ``ROUTING-2026-11-07-a`` §1). **And whose bound** is the second trap:
`system/tree`'s, not the executing handler's — so this seat's
``check_caller_permission``, which reads the executing handler's
``serve_bound``, is the wrong instrument here. The rows below hold both, and
three of them are go's red-first arms.

No wire row drives a narrowed tree bound — it needs a peer started with one —
so these in-process rows are this seat's evidence for that point.
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_handlers.signature import SIGNATURE_HANDLER_PATTERN, signature_handler

PEER = Keypair.generate()
CALLER = Keypair.generate()
PATH = "app/doc"


def _grant(handlers: list[str], ops: list[str], resources: list[str]) -> dict:
    return {
        "handlers": {"include": handlers},
        "operations": {"include": ops},
        "resources": {"include": resources},
    }


_KEEP = _grant(["system/signature"], ["keep"], ["app/*"])
_GET_APP = _grant(["system/tree"], ["get"], ["app/*"])
_WIDE_TREE = {"grants": [_grant(["*"], ["*"], ["/*/*"])]}


def _world():
    store = ContentStore()
    tree = EntityTree(PEER.peer_id)
    ep = EmitPathway(store, tree)
    thing = Entity(type="primitive/any", data={"x": 1})
    store.put(thing)
    tree.set(PATH, thing.compute_hash())
    return ep, thing


def _params(target: Entity, signer: Keypair) -> dict:
    identity = create_identity_entity(signer)
    sig = create_signature_entity(signer, target.compute_hash(), identity.compute_hash())
    return {"data": {"signature": dict(sig.data), "identity": dict(identity.data)}}


def _ctx(ep, grants, *, bound=_WIDE_TREE, resolver=True, author=CALLER):
    return HandlerContext(
        emit_pathway=ep,
        local_peer_id=PEER.peer_id,
        remote_peer_id=author.peer_id,
        caller_capability={"grants": grants},
        caller_capability_granter_peer_id=PEER.peer_id,
        handler_grant=_WIDE_TREE,
        keypair=PEER,
        resource_targets=[PATH],
        handler_pattern=SIGNATURE_HANDLER_PATTERN,
        author_identity_hash=create_identity_entity(author).compute_hash(),
        serve_bound_for=(lambda pattern: bound) if resolver else None,
    )


async def _keep(ctx, target, signer=CALLER) -> tuple[int, str | None]:
    resp = await signature_handler("system/signature", "keep", _params(target, signer), ctx)
    data = resp["result"]["data"]
    return resp["status"], data.get("code")


@pytest.mark.asyncio
async def test_the_control_keep_and_get_on_p_under_a_wide_tree_bound_is_200() -> None:
    ep, thing = _world()
    assert await _keep(_ctx(ep, [_KEEP, _GET_APP]), thing) == (200, None)


@pytest.mark.asyncio
async def test_keep_without_get_on_p_is_403_and_binds_nothing() -> None:
    ep, thing = _world()
    assert await _keep(_ctx(ep, [_KEEP]), thing) == (403, "capability_denied")
    assert ep.entity_tree.list_prefix(f"/{CALLER.peer_id}/system/signature/") in ([], {}, None)


@pytest.mark.asyncio
async def test_a_tree_bound_narrower_than_the_grant_is_403() -> None:
    """go's first arm: a `public/*` tree bound, caller holding `get app/*`."""
    ep, thing = _world()
    narrow = {"grants": [_grant(["*"], ["*"], ["public/*"])]}
    assert await _keep(_ctx(ep, [_KEEP, _GET_APP], bound=narrow), thing) == (
        403, "capability_denied",
    )


@pytest.mark.asyncio
async def test_an_empty_tree_bound_is_403_not_no_ceiling() -> None:
    ep, thing = _world()
    assert await _keep(_ctx(ep, [_KEEP, _GET_APP], bound={"grants": []}), thing) == (
        403, "capability_denied",
    )


@pytest.mark.asyncio
async def test_an_unreadable_tree_bound_is_403() -> None:
    """No tree handler / a tree grant that does not validate: ``None``."""
    ep, thing = _world()
    assert await _keep(_ctx(ep, [_KEEP, _GET_APP], bound=None), thing) == (
        403, "capability_denied",
    )


@pytest.mark.asyncio
async def test_no_resolver_is_403() -> None:
    ep, thing = _world()
    assert await _keep(_ctx(ep, [_KEEP, _GET_APP], resolver=False), thing) == (
        403, "capability_denied",
    )


@pytest.mark.asyncio
async def test_the_bound_is_system_trees_not_the_executing_handlers() -> None:
    """The executing (signature) handler's own grant is wide here; only the
    tree's bound is narrow. A seat reusing ``serve_bound`` answers 200."""
    ep, thing = _world()
    seen: list[str] = []
    narrow = {"grants": [_grant(["*"], ["*"], ["public/*"])]}

    def resolver(pattern: str):
        seen.append(pattern)
        return narrow

    ctx = _ctx(ep, [_KEEP, _GET_APP])
    ctx.serve_bound_for = resolver
    assert await _keep(ctx, thing) == (403, "capability_denied")
    assert seen == ["system/tree"]


@pytest.mark.asyncio
async def test_verification_precedes_the_reach_check() -> None:
    """A junk signature from a caller with no `get` is `400 signature_unverified`,
    not 403: §2.4's order puts the bytes before the reach check."""
    ep, thing = _world()
    identity = create_identity_entity(CALLER)
    params = {"data": {
        "signature": {"target": thing.compute_hash(), "signer": identity.compute_hash(),
                      "signature": b"\x00" * 64},
        "identity": dict(identity.data),
    }}
    resp = await signature_handler("system/signature", "keep", params, _ctx(ep, [_KEEP]))
    assert (resp["status"], resp["result"]["data"]["code"]) == (400, "signature_unverified")


@pytest.mark.asyncio
async def test_the_peers_own_keep_is_unchanged() -> None:
    """§2.3: *"This road is unchanged"* — any signer, no resource, held anywhere.

    ⚠ **The peer's own act is the dispatch's state, not its author** (B-466).
    This row built the own road as *"the author is this peer"* with a
    capability presented, which is the F17 shape: that now takes the caller's
    road (the next row). The own road is no capability and ``origin=PEER``.
    """
    from entity_core.handlers.context import DispatchOrigin

    ep, thing = _world()
    ctx = _ctx(ep, [], author=PEER)
    ctx.caller_capability = None
    ctx.origin = DispatchOrigin.PEER
    ctx.resource_targets = []
    assert await _keep(ctx, thing, signer=Keypair.generate()) == (200, None)


@pytest.mark.asyncio
async def test_this_peers_author_under_a_capability_takes_the_callers_road() -> None:
    """B-466 / F17: authored by this peer, presenting a capability, is a
    caller's request. With no resource it is the caller's ``path_required``."""
    ep, thing = _world()
    ctx = _ctx(ep, [_KEEP, _GET_APP], author=PEER)
    ctx.resource_targets = []
    assert await _keep(ctx, thing, signer=Keypair.generate()) == (400, "path_required")


def test_keep_is_not_in_the_discovery_floor() -> None:
    """DRAFT 2 §2.4: *"`system/signature:keep` is not in the floor."*"""
    from entity_core.capability.grant import create_connect_grants

    for g in create_connect_grants():
        d = g.to_dict()
        handlers = d["handlers"]["include"]
        assert not any(h in ("*", "/*/*") or "system/signature" in h for h in handlers), d
