"""Core `-M` Amendment 1 §9.4 — RENEW-EMPTY-1, and RENEW-DIALER-1's source.

> **§9.4, M1's `renew` paragraph as amended:** *"A peer whose floor and policy
> give the other end nothing returns `200` with a grant whose token covers
> nothing (`grants: []`), recorded as any root is (§5.1), as its
> `authenticate` response does; never a refusal, and never no grant. At the
> initiator's `authenticate`, `grant` stays optional for a peer that serves
> nothing."* And §4.10(h)'s per-source limb gains *"; at the dialing end, the
> per-source limb's source is the session's peer"*.

⛔ **py answered `403`** to an empty assembly's `renew`, at both ends, while
the acceptor's `authenticate` minted `grants: []` for the same assembly (our
SA-PY-159). And **every session py dialed shared ONE §4.10(h) bucket**: a
dialed connection observes no address, the host of no address is `""`, so the
renewals of every peer this one had dialed were counted as one source's.

Rows:

* RENEW-EMPTY-1 at the dialing end — `connect:renew` down the session a peer
  whose policy gives the other end nothing dialed → `200`, a grant whose
  token's `grants` is `[]`, signed by the dialer, verifiable from `included`,
  and recorded. Control: the policy grants one path → renew carries it.
* RENEW-EMPTY-1 at the accepting end — the same, on a session it accepted.
* RENEW-DIALER-1's source — a dialer holding sessions with two peers counts
  each against its own per-source limb; control: one peer past it is `429`.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.capability.grant import Grant
from entity_core.capability.issuance import holds_issuance_record
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import ExecuteResponse
from entity_core.utils.ecf import normalize_hash
from tests.dial import accept_any_peer
from tests.integration.test_m1_the_dialers_grant_travels_with_its_signature_and_renews_at_the_dialer import (  # noqa: E501
    _port,
    _renew_at_the_dialer,
    _verifies,
)

#: One path, as the control's policy grants it.
ONE_PATH = Grant.create(
    handlers=["system/tree"], operations=["get"], resources=["/*/system/type/*"],
)


def _nothing(_peer_id, _identity_hash):
    """A policy that gives the other end nothing: the assembly is empty."""
    return []


def _one_path(_peer_id, _identity_hash):
    return [ONE_PATH]


def _renewed_token(answered: Envelope, granter_kp: Keypair) -> dict:
    """The token a `200` renew delivers, checked as §4.4's response bullet
    has it: carried, granted by ``granter_kp``, signed by it, verifiable."""
    response = ExecuteResponse.from_entity(answered.root)
    assert int(response.status) == 200, (
        f"`connect:renew` of an empty assembly answered {response.status}: "
        f"{response.result} — -M Am. 1 §9.4: 200 and a grant whose token "
        f"covers nothing, never a refusal"
    )
    assert response.result.get("type") == "system/capability/grant", response.result
    token_hash = normalize_hash((response.result.get("data") or {}).get("token"))
    by_hash = {normalize_hash(e.get("content_hash")): e for e in answered.included}
    token = by_hash.get(token_hash)
    assert token is not None and token["type"] == "system/capability/token", (
        "the renew's grant names a token its `included` does not carry"
    )
    granter = create_identity_entity(granter_kp).to_dict(include_hash=True)
    assert normalize_hash(token["data"]["granter"]) == normalize_hash(granter["content_hash"])
    signatures = [e for e in answered.included if e.get("type") == "system/signature"]
    assert any(_verifies(s, bytes(token_hash), granter) for s in signatures), (
        "the renewed token is not verifiable from the response's `included`"
    )
    return token


def _grants_of(token: dict) -> list:
    grants = (token.get("data") or {}).get("grants")
    assert isinstance(grants, list), f"the token carries no `grants` list: {token}"
    return grants


# ---------------------------------------------------------------------------
# RENEW-EMPTY-1 at the dialing end
# ---------------------------------------------------------------------------


async def _dialed_pair(resolver):
    dialer_kp, acceptor_kp = Keypair.generate(), Keypair.generate()
    dialer = (
        PeerBuilder().with_keypair(dialer_kp).with_all_handlers()
        .with_grant_resolver(resolver).build()
    )
    acceptor = PeerBuilder().with_keypair(acceptor_kp).with_all_handlers().build()
    await dialer.start("127.0.0.1", 0)
    await acceptor.start("127.0.0.1", 0)
    dialer.register_remote(acceptor_kp.peer_id, f"127.0.0.1:{_port(acceptor)}")
    await dialer._remote_pool.get_connection(acceptor_kp.peer_id)
    return dialer_kp, dialer, acceptor


@pytest.mark.asyncio
async def test_renew_empty_1_at_the_dialer_is_200_and_grants_nothing() -> None:
    dialer_kp, dialer, acceptor = await _dialed_pair(_nothing)
    try:
        answered = await _renew_at_the_dialer(acceptor, dialer_kp.peer_id)
        token = _renewed_token(answered, dialer_kp)
        assert _grants_of(token) == [], (
            f"the dialer's floor and policy give the acceptor nothing, and its "
            f"renewed token grants {_grants_of(token)}"
        )
        # §5.1: recorded as any root is, before the response was sent.
        assert holds_issuance_record(
            dialer.entity_tree, normalize_hash(token["content_hash"]),
        ), "the empty grant's token was delivered without an issuance record"
    finally:
        await dialer.stop()
        await acceptor.stop()


@pytest.mark.asyncio
async def test_renew_empty_1_control_a_policy_granting_one_path_renews_it() -> None:
    dialer_kp, dialer, acceptor = await _dialed_pair(_one_path)
    try:
        answered = await _renew_at_the_dialer(acceptor, dialer_kp.peer_id)
        grants = _grants_of(_renewed_token(answered, dialer_kp))
        assert grants == [ONE_PATH.to_dict()], grants
    finally:
        await dialer.stop()
        await acceptor.stop()


# ---------------------------------------------------------------------------
# RENEW-EMPTY-1 at the accepting end
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_renew_empty_1_at_the_acceptor_is_200_as_its_authenticate_is() -> None:
    acceptor_kp = Keypair.generate()
    acceptor = (
        PeerBuilder().with_keypair(acceptor_kp).with_all_handlers()
        .with_grant_resolver(_nothing).build()
    )
    await acceptor.start("127.0.0.1", 0)
    conn = await Connection.connect("127.0.0.1", _port(acceptor), Keypair.generate(), accept_identity=accept_any_peer)
    try:
        response = await asyncio.wait_for(
            conn.execute(
                uri=f"entity://{acceptor_kp.peer_id}/system/protocol/connect",
                operation="renew",
                params={"type": "primitive/any", "data": {}},
                authenticated=False,
            ),
            timeout=5.0,
        )
        included = [
            {**e, "content_hash": bytes(h)}
            for h, e in (response.envelope_included or {}).items()
        ]
        answered = Envelope(root=response.to_entity(), included=included)
        assert _grants_of(_renewed_token(answered, acceptor_kp)) == []
    finally:
        conn.close()
        await acceptor.stop()


# ---------------------------------------------------------------------------
# RENEW-DIALER-1 — at the dialing end, the source is the session's peer
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_renew_dialer_1_each_dialed_peer_is_its_own_source(monkeypatch) -> None:
    from entity_core.peer import peer as peer_module

    dialer_kp = Keypair.generate()
    dialer = PeerBuilder().with_keypair(dialer_kp).with_all_handlers().build()
    acceptors = [
        PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
        for _ in range(2)
    ]
    await dialer.start("127.0.0.1", 0)
    for acceptor in acceptors:
        await acceptor.start("127.0.0.1", 0)
        dialer.register_remote(acceptor.peer_id, f"127.0.0.1:{_port(acceptor)}")
        await dialer._remote_pool.get_connection(acceptor.peer_id)
    # One renewal per source per window; the global limb stays out of reach.
    monkeypatch.setattr(peer_module, "HANDSHAKES_PER_SECOND_PER_SOURCE", 1)
    try:
        answers = []
        for acceptor in acceptors:
            answered = await _renew_at_the_dialer(acceptor, dialer_kp.peer_id)
            answers.append(int(ExecuteResponse.from_entity(answered.root).status))
        assert answers == [200, 200], (
            f"the dialer answered two different peers' first renewals {answers}: "
            f"at the dialing end the per-source limb's source is the session's "
            f"peer (-M Am. 1 §9.4), so one peer's renewal spends nothing of "
            f"another's"
        )
        # Control: the same peer again, inside the window, is past its limb.
        again = await _renew_at_the_dialer(acceptors[0], dialer_kp.peer_id)
        response = ExecuteResponse.from_entity(again.root)
        assert (int(response.status), (response.result.get("data") or {}).get("code")) == (
            429, "rate_limited",
        ), response.result
    finally:
        await dialer.stop()
        for acceptor in acceptors:
            await acceptor.stop()
