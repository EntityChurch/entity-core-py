"""Core `-M` M2, the responder half — RESP-IDENT-1, over a socket.

> **§3.3 *The responder's identity*, as `PROPOSAL-POST-0.8.4-M` DRAFT 1 M2
> adds to it:** *"A response whose responder is not the session's peer carries
> the responder's `system/peer` in `included` `[MUST]` — when the request's
> `author` is not the session's peer, or `deliver_to` is present. The
> responder decides this from its own state."*

go measured this peer FAILING it (`security.response_to_another_author_
carries_the_responders_identity`): `sign_response_envelope` added no identity
to any response, by a docstring that read the session's handshake as the only
way a caller learns a responder's key. That holds on a session and nowhere
else. For a SHA-256-form identity (§1.5: Ed448) the key is not in the
`peer_id`, so an author who has not met this peer had nothing to verify the
answer under — which is why the rows are parametrized over the responder's
key type.

Rows (`-M` §6 RESP-IDENT-1):

* a request authored by an identity other than the session's peer, `audience`
  the peer under test → the response's `included` holds a `system/peer` whose
  derived `peer_id` is `audience`, and the response verifies under it;
* control: the same request authored by the session's peer → admitted. The
  proposal puts no requirement on `included` there; this peer carries none
  (`-M` §3 M2-c, *every response carries it*, rejected), and the row pins that
  so the condition cannot quietly become *always*;
* `deliver_to` present on the session peer's own request → carried, whatever
  the answer.
"""

from __future__ import annotations

import asyncio
import time

import pytest

from entity_core.crypto.ed448 import Ed448Keypair
from entity_core.crypto.identity import Keypair, peer_id_from_identity_entity
from entity_core.peer.builder import PeerBuilder
from entity_core.protocol.auth import create_authenticated_request
from entity_core.protocol.delivery import DeliverySpec
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import Execute, ExecuteResponse
from entity_core.protocol.request_name import request_name
from entity_core.protocol.signed_response import (
    PendingCall,
    accept_response,
    verify_response,
)
from tests.session_helpers import SessionUnderTest, open_established

#: Past S-8's skew, so a carried request's deadline is comfortably live.
DEADLINE_MS = 120_000


def _port(peer) -> int:
    return peer._server.sockets[0].getsockname()[1]


@pytest.fixture(params=["ed25519", "ed448"])
async def server_peer(request):
    keypair = Ed448Keypair.generate() if request.param == "ed448" else Keypair.generate()
    peer = (
        PeerBuilder().with_keypair(keypair)
        .with_default_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", 0)
    yield peer
    await peer.stop()


async def _established(peer, keypair: Keypair) -> tuple[SessionUnderTest, dict, list[dict]]:
    """An established session and the capability its `authenticate` granted."""
    session, response_env = await open_established("127.0.0.1", _port(peer), keypair)
    response = ExecuteResponse.from_entity(response_env.root)
    assert int(response.status) == 200, response.result
    token = (response.result.get("data") or {}).get("token")
    capability = response_env.find_included(token)
    assert capability is not None
    chain: list[dict] = []
    signature = response_env.find_signature_for_target(capability["content_hash"])
    if signature:
        chain.append(signature)
    granter = response_env.find_included((capability.get("data") or {}).get("granter"))
    if granter:
        chain.append(granter)
    return session, capability, chain


def _authored(
    peer, author: Keypair, capability: dict, chain: list[dict],
    *, deliver_to: DeliverySpec | None = None,
) -> Envelope:
    execute = Execute.create(
        uri=f"entity://{peer.peer_id}/system/tree",
        operation="get",
        params={"data": {"path": "data/probe"}},
        deliver_to=deliver_to,
    )
    execute.expires_at = int(time.time() * 1000) + DEADLINE_MS
    return create_authenticated_request(
        author, execute, capability, chain, audience=peer.peer_id,
    ).to_envelope()


async def _exchange(session: SessionUnderTest, envelope: Envelope) -> tuple[int, Envelope]:
    await session.send(envelope)
    answered = await asyncio.wait_for(session.recv(), timeout=5)
    return int(ExecuteResponse.from_entity(answered.root).status), answered


def _carried_identities(answered: Envelope) -> list[dict]:
    return [
        e for e in answered.included or []
        if isinstance(e, dict) and e.get("type") == "system/peer"
    ]


@pytest.mark.asyncio
async def test_resp_ident_1_a_response_to_another_author_carries_the_responders_identity(
    server_peer,
) -> None:
    session_a, _cap_a, _chain_a = await _established(server_peer, Keypair.generate())
    kp_b = Keypair.generate()
    session_b, cap_b, chain_b = await _established(server_peer, kp_b)
    try:
        sent = _authored(server_peer, kp_b, cap_b, chain_b)
        status, answered = await _exchange(session_a, sent)
        assert 200 <= status < 300, (
            f"a request of another author on this session answered {status}; "
            f"the row is not driven"
        )
        audience = server_peer.peer_id
        matching = [
            e for e in _carried_identities(answered)
            if peer_id_from_identity_entity(e) == audience
        ]
        assert matching, (
            "the response to a request authored by an identity other than the "
            "session's peer carries no `system/peer` whose derived peer_id is "
            "`audience` (core §3.3, -M M2, RESP-IDENT-1)"
        )
        assert verify_response(
            answered,
            responder_identity=matching[0],
            request_hash=request_name(sent.to_dict()),
        ) is None, "the response does not verify under the identity it carries"
    finally:
        await session_a.aclose()
        await session_b.aclose()


@pytest.mark.asyncio
async def test_the_author_accepts_the_carried_answer_with_no_session_of_its_own(
    server_peer,
) -> None:
    """The two halves of M2 together, over the wire: the second author holds
    no session with the responder on this path, so it has no key but the one
    the response carries — and `accept_response`, the one function that ends a
    wait, accepts under it (for an Ed448 responder, the only key there is)."""
    session_a, _cap_a, _chain_a = await _established(server_peer, Keypair.generate())
    kp_b = Keypair.generate()
    session_b, cap_b, chain_b = await _established(server_peer, kp_b)
    try:
        sent = _authored(server_peer, kp_b, cap_b, chain_b)
        _status, answered = await _exchange(session_a, sent)
        future = asyncio.get_running_loop().create_future()
        rid = sent.root["data"]["request_id"]
        pending = {rid: PendingCall.sent(future, sent)}
        assert accept_response(pending, answered, responder_identity=None) is None
        assert future.done()
    finally:
        await session_a.aclose()
        await session_b.aclose()


@pytest.mark.asyncio
async def test_resp_ident_1_control_the_session_peers_own_request_carries_none(
    server_peer,
) -> None:
    kp_a = Keypair.generate()
    session_a, cap_a, chain_a = await _established(server_peer, kp_a)
    try:
        status, answered = await _exchange(
            session_a, _authored(server_peer, kp_a, cap_a, chain_a),
        )
        assert 200 <= status < 300, status
        assert _carried_identities(answered) == [], (
            "a response on a session to its own peer's request carries an "
            "identity: the caller verified this key at `authenticate` "
            "(-M §3 M2-c, every response carries it, is rejected)"
        )
    finally:
        await session_a.aclose()


@pytest.mark.asyncio
async def test_deliver_to_present_carries_the_responders_identity(server_peer) -> None:
    """*"…or `deliver_to` is present."* The session's own peer authored it, so
    only `deliver_to` can be what makes the identity travel; whatever the
    answer (this one names no `deliver_token`), it carries it."""
    kp_a = Keypair.generate()
    session_a, cap_a, chain_a = await _established(server_peer, kp_a)
    try:
        sent = _authored(
            server_peer, kp_a, cap_a, chain_a,
            deliver_to=DeliverySpec(
                uri=f"entity://{kp_a.peer_id}/system/inbox/results",
            ),
        )
        _status, answered = await _exchange(session_a, sent)
        assert [
            e for e in _carried_identities(answered)
            if peer_id_from_identity_entity(e) == server_peer.peer_id
        ], "a response to a request naming `deliver_to` carries no responder identity"
    finally:
        await session_a.aclose()
