"""`system/validate/dispatch-outbound` accepts `reentry_ancestors`, the carrier for
core -A's rows A-b and A-d over the wire.

`GUIDE-CONFORMANCE` §7a.1; core
`PROPOSAL-POST-0.8.3.37-A-AT-THE-SENDER-A-CHAIN-CHECK-THAT-READS-THE-CLOCK-IS-THE-TARGET-S`
Amendment 1 item 1; arch `-26-i` G-26i-2, relayed by go `-26-c` §3 (G-26c-3) and
`-27-a` §4 (G-27a-2).

A-b and A-d are rules about a *delegated* link, so they need a chain of two, and the
scaffold's carrier could express only a root. The rule itself is built and held
in-process by `test_outbound_sub_dispatch_authorization_pd2.py`'s
`TestAtTheSenderAChainCheckThatReadsTheClockIsTheTargets`; this file drives the same
two links **through the scaffold handler**, the way the validator will.

No target is listening: `502` is *sent*, `403` is *refused at this peer*.
"""

from __future__ import annotations

import time

import pytest

from entity_core.capability.grant import Grant
from entity_core.crypto.identity import Keypair, peer_id_from_identity_entity
from entity_core.peer import PeerBuilder
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity

TARGET_KEYPAIR = Keypair.generate()
TARGET_IDENTITY = create_identity_entity(TARGET_KEYPAIR)
TARGET_PEER = peer_id_from_identity_entity({"data": TARGET_IDENTITY.data})

OPEN = {"grants": [Grant.create(handlers=["*"], operations=["*"], resources=["*"]).to_dict()]}


@pytest.fixture
def peer():
    return (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_all_handlers().with_conformance_handlers().build()
    )


def _two_links(peer, *, created_at: int, expires_at: int, max_ttl: int = 60_000) -> dict:
    """The target roots a credential under a `max_delegation_ttl` caveat to an
    intermediate, which delegates it to this peer. Returns the §7a.1 params."""
    inter = Keypair.generate()
    inter_identity = create_identity_entity(inter)
    root = Entity(type="system/capability/token", data={
        "grants": [Grant.create(handlers=["*"], operations=["*"], resources=["/*/*"]).to_dict()],
        "granter": TARGET_IDENTITY.compute_hash(),
        "grantee": inter_identity.compute_hash(),
        "created_at": int(time.time() * 1000) - 60_000,
        "delegation_caveats": {"max_delegation_ttl": max_ttl},
    })
    root_sig = create_signature_entity(
        TARGET_KEYPAIR, root.compute_hash(), TARGET_IDENTITY.compute_hash(),
    )
    leaf = Entity(type="system/capability/token", data={
        "grants": [Grant.create(handlers=["*"], operations=["*"], resources=["/*/*"]).to_dict()],
        "granter": inter_identity.compute_hash(),
        "grantee": create_identity_entity(peer.keypair).compute_hash(),
        "created_at": created_at,
        "expires_at": expires_at,
        "parent": root.compute_hash(),
    })
    leaf_sig = create_signature_entity(inter, leaf.compute_hash(), inter_identity.compute_hash())
    d = lambda e: e.to_dict(include_hash=True)  # noqa: E731
    return {
        "target": f"entity://{TARGET_PEER}/system/validate/echo",
        "operation": "echo",
        "value": {"ping": 1},
        "reentry_capability": d(leaf),
        "reentry_granters": [d(inter_identity), d(TARGET_IDENTITY)],
        "reentry_cap_signatures": [d(leaf_sig), d(root_sig)],
        "reentry_ancestors": [d(root)],
    }


async def _dispatch(peer, params: dict):
    return await peer._dispatch_local_execute(
        f"entity://{peer.peer_id}/system/validate/dispatch-outbound", "dispatch",
        {"type": "primitive/any", "data": params}, OPEN, None, None,
    )


def _answer(r) -> tuple[int, str | None]:
    """Status and code; the scaffold answers its code in `result`."""
    body = r.result if isinstance(r.result, dict) else {}
    body = body.get("data", body) if isinstance(body.get("data"), dict) else body
    return r.status, r.code or body.get("code")


def _refused_at_the_sender(r) -> bool:
    body = r.result if isinstance(r.result, dict) else {}
    body = body.get("data", body) if isinstance(body.get("data"), dict) else body
    return _answer(r) == (403, "capability_denied") and "refused before leaving" in str(
        body.get("message", ""),
    )


def _forward_dated(peer, ttl: int) -> dict:
    created = int(time.time() * 1000) + 600_000  # far past now + S
    return _two_links(peer, created_at=created, expires_at=created + ttl)


@pytest.mark.asyncio
async def test_a_b_a_forward_dated_link_within_its_own_ttl_is_sent(peer):
    r = await _dispatch(peer, _forward_dated(peer, 30_000))
    assert r.status == 502, (
        f"{r.status} {r.code}: the forward-dated link was refused at the sender; "
        "-A A2 leaves the clock to the target"
    )


@pytest.mark.asyncio
async def test_a_b_without_its_ancestors_the_root_is_unresolvable_and_nothing_is_relaxed(peer):
    """The carrier's teeth: the same leaf, its parent left out, relaxes nothing,
    and the narrow handler grant does not reach the target."""
    params = _forward_dated(peer, 30_000)
    del params["reentry_ancestors"]
    r = await _dispatch(peer, params)
    assert _refused_at_the_sender(r), (_answer(r), r.result)


@pytest.mark.asyncio
async def test_a_d_a_link_whose_own_bytes_exceed_the_ttl_is_refused_at_the_sender(peer):
    r = await _dispatch(peer, _forward_dated(peer, 120_000))
    assert _refused_at_the_sender(r), (_answer(r), r.result)


@pytest.mark.asyncio
async def test_ancestors_without_the_triple_are_invalid_params(peer):
    params = _forward_dated(peer, 30_000)
    for k in ("reentry_capability", "reentry_granters", "reentry_cap_signatures"):
        del params[k]
    r = await _dispatch(peer, params)
    assert _answer(r) == (400, "invalid_params"), (_answer(r), r.result)


@pytest.mark.asyncio
async def test_ancestors_that_are_not_an_array_are_invalid_params(peer):
    params = _forward_dated(peer, 30_000)
    params["reentry_ancestors"] = params["reentry_ancestors"][0]
    r = await _dispatch(peer, params)
    assert _answer(r) == (400, "invalid_params"), (_answer(r), r.result)
