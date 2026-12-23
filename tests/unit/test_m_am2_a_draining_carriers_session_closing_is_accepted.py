"""Core `-M` Amendment 2 §10.1 (R-M1), the caller half: a draining carrier's
`503 session_closing` is accepted under the session's key.

> *"A refusal judged before member types, the drain's `503 session_closing`
> among them, is the session's peer's own, and M2 does not bind it."*

Core §4.0's drain: a peer that intends to close refuses every later EXECUTE
`503 session_closing`, *"before anything in it is read"* (§5.2), and it names
the request (§3.3). On a session to a carrier, a request whose `audience` is
another peer is refused by the CARRIER: no peer `audience` names judged
anything, so there is no responder's identity to verify under.

⛔ **`accept_response` verified every response to such a request under a
carried identity deriving to `audience`, and only that** — go's defect 4
(go `-10-b` §2 item 2, `VerifyResponseForAudience`), here too. The drain's
refusal was discarded and the caller waited out its deadline, for an answer
that said *not admitted, send it again* (§4.2a).

The cast and helpers are `test_m2_a_forwarded_response_verifies_under_the_
carried_identity.py`'s: caller C, the session's peer R (the carrier), the
request's audience X (Ed448), and Z.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.crypto.ed448 import Ed448Keypair
from entity_core.crypto.identity import Keypair
from entity_core.primitives import Uint
from entity_core.protocol.auth import create_authenticated_request, create_identity_entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import Execute, ExecuteResponse
from entity_core.protocol.request_name import request_name
from entity_core.protocol.signed_response import (
    PendingCall,
    ResponseVerdict,
    accept_response,
    sign_response_envelope,
)

REQUEST_ID = "m-am2-drain-1"


def _identity(keypair) -> dict:
    return create_identity_entity(keypair).to_dict(include_hash=True)


def _request(caller: Keypair, audience) -> Envelope:
    execute = Execute.create(
        uri=f"entity://{audience.peer_id}/system/tree",
        operation="get",
        params={"data": {"path": "data/probe"}},
    )
    execute.request_id = REQUEST_ID
    capability = {
        "type": "system/capability/token",
        "data": {"grants": [], "granter": b"\x00" * 33, "grantee": b"\x00" * 33},
        "content_hash": b"\x00" + b"\x11" * 32,
    }
    return create_authenticated_request(
        caller, execute, capability, [], audience=audience.peer_id,
    ).to_envelope()


def _refusal(status: int, code: str) -> ExecuteResponse:
    return ExecuteResponse(
        request_id=REQUEST_ID, status=Uint(status),
        result={"code": code, "message": "this session is closing"},
    )


def _signed(signer, response: ExecuteResponse, names: bytes | None, *, carries=None) -> Envelope:
    unsigned = Envelope(root=response.to_entity(), included=list(carries or []))
    return sign_response_envelope(
        signer, create_identity_entity(signer).compute_hash(), unsigned, names,
    )


def _pending(sent: Envelope) -> tuple[dict, asyncio.Future]:
    future = asyncio.get_running_loop().create_future()
    return {REQUEST_ID: PendingCall.sent(future, sent)}, future


@pytest.fixture
def cast():
    return Keypair.generate(), Keypair.generate(), Ed448Keypair.generate(), Ed448Keypair.generate()


@pytest.mark.asyncio
async def test_the_carriers_session_closing_is_accepted_under_the_sessions_key(cast) -> None:
    caller, r, x, _z = cast
    sent = _request(caller, x)
    pending, future = _pending(sent)
    verdict = accept_response(
        pending, _signed(r, _refusal(503, "session_closing"), request_name(sent.to_dict())),
        responder_identity=_identity(r),
    )
    assert verdict is None, (
        f"the carrier's 503 session_closing, signed under the session's key and "
        f"naming the request, was discarded ({verdict}): -M Am. 2 §10.1, M2 does "
        f"not bind it, so the caller waits out a deadline for a refusal it holds"
    )
    assert future.done() and REQUEST_ID not in pending


@pytest.mark.asyncio
async def test_carrying_the_carriers_own_identity_changes_nothing(cast) -> None:
    """*"Carrying it stays harmless (§9.2's disclosure)."*"""
    caller, r, x, _z = cast
    sent = _request(caller, x)
    pending, future = _pending(sent)
    assert accept_response(
        pending,
        _signed(r, _refusal(503, "session_closing"), request_name(sent.to_dict()),
                carries=[_identity(r)]),
        responder_identity=_identity(r),
    ) is None
    assert future.done()


@pytest.mark.asyncio
async def test_it_must_still_name_the_request(cast) -> None:
    """The exemption is from M2's identity, not from §3.3's `request` test: a
    `session_closing` naming another request, or none, ends no wait."""
    caller, r, x, _z = cast
    sent = _request(caller, x)
    pending, future = _pending(sent)
    assert accept_response(
        pending, _signed(r, _refusal(503, "session_closing"), b"\x00" + b"\x22" * 32),
        responder_identity=_identity(r),
    ) == ResponseVerdict.REQUEST
    assert accept_response(
        pending, _signed(r, _refusal(503, "session_closing"), None),
        responder_identity=_identity(r),
    ) == ResponseVerdict.UNNAMED
    assert not future.done() and REQUEST_ID in pending


@pytest.mark.asyncio
async def test_it_must_still_be_signed_by_the_session(cast) -> None:
    """Z is not the session's peer: its `session_closing` verifies under
    nobody the caller may accept, carried identity or not."""
    caller, r, x, z = cast
    sent = _request(caller, x)
    pending, future = _pending(sent)
    assert accept_response(
        pending,
        _signed(z, _refusal(503, "session_closing"), request_name(sent.to_dict()),
                carries=[_identity(z)]),
        responder_identity=_identity(r),
    ) == ResponseVerdict.SIGNATURE
    assert not future.done()


@pytest.mark.asyncio
@pytest.mark.parametrize(("status", "code"), [
    (503, "service_unavailable"),
    (403, "capability_denied"),
    (400, "invalid_request"),
], ids=["another 503", "a refusal M2 binds (403)", "a refusal at member types (400)"])
async def test_control_no_other_answer_the_carrier_signs_is_accepted(cast, status, code) -> None:
    """Only the drain's refusal is the session's peer's own: every other
    answer to a request for X is X's, and the session's key decides nothing
    about it (M2, §9.1)."""
    caller, r, x, _z = cast
    sent = _request(caller, x)
    pending, future = _pending(sent)
    assert accept_response(
        pending, _signed(r, _refusal(status, code), request_name(sent.to_dict())),
        responder_identity=_identity(r),
    ) == ResponseVerdict.SIGNATURE
    assert not future.done()
