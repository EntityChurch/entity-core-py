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
* `deliver_to` on the session peer's own request → none carried (`-M` Am. 1
  §9.2 drops DRAFT 1's `deliver_to` condition); RESP-IDENT-2, below.
"""

from __future__ import annotations

import asyncio
import time

import pytest

from entity_core.crypto.ed448 import Ed448Keypair
from entity_core.crypto.identity import Keypair, peer_id_from_identity_entity
from entity_core.peer.builder import PeerBuilder
from entity_core.protocol.auth import (
    create_authenticated_request,
    create_identity_entity,
    create_signature_entity,
)
from entity_core.protocol.delivery import DeliverySpec
from entity_core.protocol.entity import Entity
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
async def test_deliver_to_alone_does_not_make_the_identity_travel(server_peer) -> None:
    """`-M` Am. 1 §9.2 drops DRAFT 1's *"or `deliver_to` is present"*: *"A
    delivery to `deliver_to` is not a response … A request the session's peer
    authored that names `deliver_to` gets its synchronous answer on that
    session, under the session's key."* So the rule is `author` alone, and
    this answer is the session's own — carried as the M2-c control is.

    ⛔ This row asserted the opposite: the DRAFT 1 condition, which §9.2
    removes as an answer to the wrong question (a delivery is verified as a
    request, §5.2, never by §3.3's acceptance rule)."""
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
        assert _carried_identities(answered) == [], (
            "a response to the session peer's own request carries an identity "
            "because the request names `deliver_to` (-M Am. 1 §9.2)"
        )
    finally:
        await session_a.aclose()


# ---------------------------------------------------------------------------
# RESP-IDENT-2 (`-M` Am. 1 §9.2, §9.7) — every refusal that names its envelope
# ---------------------------------------------------------------------------
#
# > *"M2 binds every signed EXECUTE_RESPONSE that carries `request` and answers
# > a request whose `author` is not the session's peer: the `202`, and every
# > refusal from member types on (§5.2)."*
#
# go's row (`security_resp_ident2.go`) drives two refusals of a request a
# second identity authored on the harness's one session: arm a at the chain,
# arm b at member types — the earliest refusal M2 binds. go's own peer failed
# arm b. py routes every reply that names an envelope through one signing
# function (`Peer._send_locked`), and these rows hold it there.


def _carries_the_responder(answered: Envelope, sent: Envelope, audience: str) -> None:
    """The response names ``sent`` and carries the identity entity that derives
    to ``audience``, is the response signature's signer, and verifies it —
    all three of one candidate (-M Am. 1 §9.3)."""
    name = request_name(sent.to_dict())
    assert answered.root["data"].get("request") == name, (
        "the refusal does not carry `request`, the name of the envelope it answers"
    )
    signers = {
        bytes(e["data"]["signer"]) for e in answered.included or []
        if e.get("type") == "system/signature"
        and bytes(e["data"].get("target") or b"") == bytes(answered.root["content_hash"])
    }
    candidates = [
        e for e in _carried_identities(answered)
        if peer_id_from_identity_entity(e) == audience
        and bytes(e["content_hash"]) in signers
    ]
    assert candidates, (
        "the refusal to a second author carries no identity entity that derives "
        "to `audience` and signed it (core §3.3, -M Am. 1 §9.2, RESP-IDENT-2)"
    )
    assert verify_response(
        answered, responder_identity=candidates[0], request_hash=name,
    ) is None, "the refusal does not verify under the identity it carries"


def _signed_by(author, root_data: dict, carried: list[dict]) -> Envelope:
    """An EXECUTE whose `data` is built by hand, signed by ``author``."""
    identity = create_identity_entity(author)
    identity_hash = identity.compute_hash()
    root = Entity(type=Execute.TYPE, data={**root_data, "author": identity_hash})
    signature = create_signature_entity(
        author, root.compute_hash(), identity_hash,
    )
    return Envelope(
        root=root.to_dict(include_hash=True),
        included=[
            identity.to_dict(include_hash=True),
            signature.to_dict(include_hash=True),
            *carried,
        ],
    )


def _tree_get(peer, capability_hash: bytes, **overrides) -> dict:
    return {
        "request_id": f"resp-ident-2-{time.time_ns()}",
        "uri": f"entity://{peer.peer_id}/system/tree",
        "operation": "get",
        "params": Entity(
            type="system/protocol/params", data={"path": "data/probe"},
        ).to_dict(include_hash=True),
        "capability": capability_hash,
        "audience": peer.peer_id,
        "expires_at": int(time.time() * 1000) + DEADLINE_MS,
        **overrides,
    }


@pytest.mark.asyncio
async def test_resp_ident_2_arm_a_a_chain_refusal_carries_the_responders_identity(
    server_peer,
) -> None:
    """go's input: the session's peer delegates its connection grant to a
    second identity, and the link's signature has one byte flipped."""
    kp_a = Keypair.generate()
    session_a, cap_a, chain_a = await _established(server_peer, kp_a)
    kp_b = Keypair.generate()
    try:
        identity_a = create_identity_entity(kp_a)
        link = Entity(type="system/capability/token", data={
            "grants": cap_a["data"]["grants"],
            "granter": identity_a.compute_hash(),
            "grantee": create_identity_entity(kp_b).compute_hash(),
            "parent": cap_a["content_hash"],
            "created_at": int(time.time() * 1000),
            "expires_at": int(time.time() * 1000) + DEADLINE_MS,
        })
        link_sig = create_signature_entity(
            kp_a, link.compute_hash(), identity_a.compute_hash(),
        ).to_dict(include_hash=True)
        tampered = Entity(type="system/signature", data={
            **link_sig["data"],
            "signature": bytes([link_sig["data"]["signature"][0] ^ 0xFF])
            + bytes(link_sig["data"]["signature"][1:]),
        }).to_dict(include_hash=True)
        carried = [
            identity_a.to_dict(include_hash=True),
            link.to_dict(include_hash=True),
            cap_a,
            *chain_a,
        ]

        # Control: the link intact → admitted (the row is driven). The path
        # holds nothing, so admission reads as the tree's own `404`.
        intact = _signed_by(
            kp_b, _tree_get(server_peer, link.compute_hash()), [*carried, link_sig],
        )
        status, answered = await _exchange(session_a, intact)
        result = ExecuteResponse.from_entity(answered.root).result
        assert status == 200 or (
            status == 404 and (result.get("data") or {}).get("code") == "not_found"
        ), f"the intact delegation answered {status}: {result}; arm a is not driven"

        sent = _signed_by(
            kp_b, _tree_get(server_peer, link.compute_hash()), [*carried, tampered],
        )
        status, answered = await _exchange(session_a, sent)
        response = ExecuteResponse.from_entity(answered.root)
        assert (status, (response.result.get("data") or {}).get("code")) == (
            403, "capability_denied",
        ), response.result
        _carries_the_responder(answered, sent, server_peer.peer_id)
    finally:
        await session_a.aclose()


@pytest.mark.asyncio
async def test_resp_ident_2_arm_b_a_member_types_refusal_carries_the_responders_identity(
    server_peer,
) -> None:
    """go's arm b: `params` a text string, no entity (§3.2 declares it
    `core/entity`) — refused at member types, §5.2's first step and the
    earliest refusal that names its envelope."""
    session_a, _cap_a, _chain_a = await _established(server_peer, Keypair.generate())
    kp_b = Keypair.generate()
    session_b, cap_b, chain_b = await _established(server_peer, kp_b)
    try:
        sent = _signed_by(
            kp_b, _tree_get(server_peer, cap_b["content_hash"], params="x"),
            [cap_b, *chain_b],
        )
        status, answered = await _exchange(session_a, sent)
        response = ExecuteResponse.from_entity(answered.root)
        assert (status, (response.result.get("data") or {}).get("code")) == (
            400, "invalid_request",
        ), response.result
        _carries_the_responder(answered, sent, server_peer.peer_id)
    finally:
        await session_a.aclose()
        await session_b.aclose()


@pytest.mark.asyncio
async def test_resp_ident_2_control_the_same_refusal_to_the_session_peer_carries_none(
    server_peer,
) -> None:
    kp_a = Keypair.generate()
    session_a, cap_a, chain_a = await _established(server_peer, kp_a)
    try:
        sent = _signed_by(
            kp_a, _tree_get(server_peer, cap_a["content_hash"], params="x"),
            [cap_a, *chain_a],
        )
        status, answered = await _exchange(session_a, sent)
        assert status == 400, answered.root
        assert answered.root["data"].get("request") == request_name(sent.to_dict())
        assert _carried_identities(answered) == []
    finally:
        await session_a.aclose()
