"""Core `-M` M1 — AUTH-GRANT-1 and RENEW-DIALER-1, between two py peers.

> **§4.4, as `PROPOSAL-POST-0.8.4-M` DRAFT 1 M1 adds to it:** *"An
> `authenticate` that carries `grant` carries what verifies it `[MUST]`: its
> `included` holds the token `grant.token` names, the signature over that
> token, and the initiator's `system/peer` … The responder presents the grant
> from what it was given, as any holder does (§6.5)."* And: *"**Either end
> serves `renew` for the grant it issued.** … at the initiator, the grant its
> `authenticate` would carry now. Each counts against that end's §4.10(h)
> bound."*

go owes both rows on the wire (`-M` §6); until then they are driven here with
a py dialer and a py acceptor, the acceptor standing in for the harness. The
dialer serves nothing beyond the §4.4 floor (no debug grants), so "admitted per
its scope" has a scope to be refused outside of.

* **AUTH-GRANT-1** — what arrives at the acceptor's `authenticate`: the token
  `grant.token` names, a signature over it by the initiator that verifies, and
  the initiator's `system/peer`. Control: the acceptor presents that grant
  back down the dialed session → admitted inside its scope, refused outside.
* **RENEW-DIALER-1** — `connect:renew` sent down the dialed session to the
  dialer → `200`, a `system/capability/grant` verifiable from the response's
  `included`, naming the token the dialer's `authenticate` carried (the reuse
  rule: what it would carry now). Past the dialer's §4.10(h) bound → `429
  rate_limited`.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.crypto.signing import verify_for_key_type
from entity_core.handlers.connect import CONNECT_URI
from entity_core.peer import PeerBuilder
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import Execute, ExecuteResponse
from entity_core.protocol.signed_response import PendingCall
from entity_core.utils.ecf import normalize_hash

#: Inside the §4.4 floor's `system/tree` `get` on `system/type/*`.
IN_SCOPE = "system/type/system/peer"
#: Outside it.
OUT_OF_SCOPE = "data/not-in-the-floor"


def _port(peer) -> int:
    return peer._server.sockets[0].getsockname()[1]


@pytest.fixture
async def pair(monkeypatch):
    """A floor-serving dialer, and an acceptor that records the
    `authenticate` the dialer's grant arrived on."""
    dialer_kp, acceptor_kp = Keypair.generate(), Keypair.generate()
    dialer = PeerBuilder().with_keypair(dialer_kp).with_all_handlers().build()
    acceptor = PeerBuilder().with_keypair(acceptor_kp).with_all_handlers().build()
    arrived: list[tuple[dict, Envelope]] = []
    accept_grant = acceptor._accept_authenticate_grant

    def _recording(conn_state, params, envelope, remote_identity_hash):
        arrived.append((params, envelope))
        return accept_grant(conn_state, params, envelope, remote_identity_hash)

    monkeypatch.setattr(acceptor, "_accept_authenticate_grant", _recording)
    await dialer.start("127.0.0.1", 0)
    await acceptor.start("127.0.0.1", 0)
    dialer.register_remote(acceptor_kp.peer_id, f"127.0.0.1:{_port(acceptor)}")
    try:
        await dialer._remote_pool.get_connection(acceptor_kp.peer_id)
        yield dialer_kp, dialer, acceptor_kp, acceptor, arrived
    finally:
        await dialer.stop()
        await acceptor.stop()


async def _channel(
    acceptor, dialer_peer_id: str, *, granted: bool, timeout: float = 2.0,
):
    """The acceptor's side of the dialed session — once the dialer's grant is
    installed on it, when ``granted``. `renew` is the session's own operation
    and needs no grant, so its rows do not wait on one."""
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        channel = acceptor._inbound_for_reentry(dialer_peer_id)
        if channel is not None and (
            not granted or channel.conn_state.originating_capability
        ):
            return channel
        await asyncio.sleep(0.01)
    raise AssertionError(
        "the acceptor holds no grant from the dialer" if granted
        else "the acceptor has no live session with the dialer",
    )


def _verifies(signature: dict, target: bytes, identity: dict) -> bool:
    data = signature.get("data") or {}
    key = (identity.get("data") or {}).get("public_key")
    return (
        normalize_hash(data.get("target")) == target
        and normalize_hash(data.get("signer")) == normalize_hash(identity["content_hash"])
        and verify_for_key_type(0x01, bytes(key), target, bytes(data["signature"]))
    )


@pytest.mark.asyncio
async def test_auth_grant_1_authenticate_carries_the_token_its_signature_and_the_initiator(
    pair,
) -> None:
    dialer_kp, _dialer, _acceptor_kp, _acceptor, arrived = pair
    assert arrived, "the dialer's `authenticate` never reached the acceptor"
    params, envelope = arrived[0]
    grant = (params.get("data") or {}).get("grant")
    assert isinstance(grant, dict), (
        "a serving dialer's `authenticate` carries no `grant` (§4.4)"
    )
    token = normalize_hash(grant.get("token"))
    by_hash = {normalize_hash(e.get("content_hash")): e for e in envelope.included}
    assert token in by_hash and by_hash[token]["type"] == "system/capability/token", (
        "`included` does not hold the token `grant.token` names (-M M1)"
    )
    initiator = create_identity_entity(dialer_kp).to_dict(include_hash=True)
    assert normalize_hash(initiator["content_hash"]) in by_hash, (
        "`included` does not hold the initiator's `system/peer` (-M M1, §4.6)"
    )
    signatures = [e for e in envelope.included if e.get("type") == "system/signature"]
    assert any(_verifies(s, bytes(token), initiator) for s in signatures), (
        "`included` holds no signature over the grant's token by the initiator "
        "that verifies (-M M1): the responder holds a grant it cannot present"
    )


@pytest.mark.asyncio
async def test_auth_grant_1_a_held_token_redialed_still_travels_with_its_signature(
    pair,
) -> None:
    """The second dial reuses the token in the remote's slot (§4.2), and a
    reused token is re-signed rather than sent bare: the grant its
    `authenticate` carries now is as verifiable as the first."""
    dialer_kp, dialer, acceptor_kp, _acceptor, arrived = pair
    first = normalize_hash(((arrived[0][0].get("data") or {}).get("grant") or {}).get("token"))
    assert dialer._remote_pool.remove_connection(acceptor_kp.peer_id)
    await dialer._remote_pool.get_connection(acceptor_kp.peer_id)
    assert len(arrived) == 2, "the second dial's `authenticate` did not arrive"
    params, envelope = arrived[1]
    token = normalize_hash(((params.get("data") or {}).get("grant") or {}).get("token"))
    assert token == first, "the re-dial minted a second token for one remote"
    initiator = create_identity_entity(dialer_kp).to_dict(include_hash=True)
    signatures = [e for e in envelope.included if e.get("type") == "system/signature"]
    assert any(_verifies(s, bytes(token), initiator) for s in signatures), (
        "a re-dial carried its held grant token without the signature over it"
    )


@pytest.mark.asyncio
async def test_auth_grant_1_control_the_responder_presents_it_back_admitted_per_scope(
    pair,
) -> None:
    dialer_kp, _dialer, _acceptor_kp, acceptor, _arrived = pair
    channel = await _channel(acceptor, dialer_kp.peer_id, granted=True)
    uri = f"entity://{dialer_kp.peer_id}/system/tree"
    inside = await channel.execute(
        uri, "get", None, capability=None, resource_targets=[IN_SCOPE],
    )
    assert int(inside.status) == 200, (
        f"the dialer's own grant, presented back from what its `authenticate` "
        f"carried, answered {inside.status} inside its scope: {inside.result}"
    )
    outside = await channel.execute(
        uri, "get", None, capability=None, resource_targets=[OUT_OF_SCOPE],
    )
    assert int(outside.status) == 403, (
        f"outside the grant's scope answered {outside.status}; the control "
        f"would pass on a dialer that admits anything"
    )


async def _renew_at_the_dialer(acceptor, dialer_peer_id: str) -> Envelope:
    """`connect:renew` down the dialed session, bare (§4.2a), as the
    acceptor's keepalive sends `ping`."""
    channel = await _channel(acceptor, dialer_peer_id, granted=False)
    conn_state, writer = channel.conn_state, channel.writer
    execute = Execute.create(
        uri=f"entity://{dialer_peer_id}/{CONNECT_URI}",
        operation="renew",
        params={"type": "primitive/any", "data": {}},
    )
    envelope = Envelope(root=execute.to_entity(conn_state.connect.active_hash_format))
    future = asyncio.get_running_loop().create_future()
    conn_state.pending_reentry[execute.request_id] = PendingCall.sent(future, envelope)
    try:
        await acceptor._send_locked(writer, conn_state, envelope)
        return await asyncio.wait_for(future, timeout=5)
    finally:
        conn_state.pending_reentry.pop(execute.request_id, None)


@pytest.mark.asyncio
async def test_renew_dialer_1_the_dialer_renews_the_grant_it_issued(pair) -> None:
    dialer_kp, _dialer, _acceptor_kp, acceptor, arrived = pair
    dialed_token = normalize_hash(((arrived[0][0].get("data") or {}).get("grant") or {}).get("token"))
    answered = await _renew_at_the_dialer(acceptor, dialer_kp.peer_id)
    response = ExecuteResponse.from_entity(answered.root)
    assert int(response.status) == 200, (
        f"`connect:renew` at the dialer answered {response.status}: "
        f"{response.result} (-M M1: either end serves `renew` for the grant "
        f"it issued)"
    )
    assert response.result.get("type") == "system/capability/grant"
    token = normalize_hash((response.result.get("data") or {}).get("token"))
    by_hash = {normalize_hash(e.get("content_hash")): e for e in answered.included}
    capability = by_hash.get(token)
    assert capability is not None and capability["type"] == "system/capability/token"
    granter = by_hash.get(normalize_hash(capability["data"]["granter"]))
    assert granter is not None, "the granter's identity is not in `included`"
    assert granter["content_hash"] == create_identity_entity(dialer_kp).compute_hash()
    signatures = [e for e in answered.included if e.get("type") == "system/signature"]
    assert any(_verifies(s, bytes(token), granter) for s in signatures), (
        "the renewed grant is not verifiable from the response's `included`"
    )
    assert token == dialed_token, (
        "renew at the dialer returned a token other than the one its "
        "`authenticate` carried, under unchanged policy: renew returns what "
        "`authenticate` would carry now (§4.4), and §4.2's reuse rule makes "
        "that the held token"
    )


@pytest.mark.asyncio
async def test_renew_dialer_1_control_past_the_dialers_bound_is_429(pair, monkeypatch) -> None:
    from entity_core.peer import peer as peer_module

    dialer_kp, _dialer, _acceptor_kp, acceptor, _arrived = pair
    monkeypatch.setattr(peer_module, "HANDSHAKES_PER_SECOND", 2)
    codes = []
    for _ in range(4):
        answered = await _renew_at_the_dialer(acceptor, dialer_kp.peer_id)
        response = ExecuteResponse.from_entity(answered.root)
        codes.append((int(response.status), (response.result.get("data") or {}).get("code")))
        if response.status == 429:
            break
    assert (429, "rate_limited") in codes, (
        f"renewals at the dialer past its §4.10(h) bound were all admitted: "
        f"{codes}"
    )
