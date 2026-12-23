"""Core `-M` M2, the caller half — §3.3's acceptance rule names whose key.

> **§3.3, as `PROPOSAL-POST-0.8.4-M` DRAFT 1 M2 amends it:** a caller accepts
> a response only when its signature verifies *"under the identity key of the
> peer the request was sent to — on a session, the key the session
> established; otherwise the key of a carried `system/peer` whose derived
> `peer_id` (§7.4) is the request's `audience`"*.

Before this, `accept_response` verified every response under the session's
key, so a response forwarded from the request's `audience` — the one peer
whose answer it is — could never be accepted, and for a SHA-256-form
`audience` (§1.5: Ed448) the caller had no key to try at all.

These rows drive `accept_response`, the one function that ends a response
wait (`test_one_function_ends_a_response_wait.py`), with the session's
identity as its two callers pass it, and a pending call registered by
`PendingCall.sent` as its three registrations do. The audience is an Ed448
peer throughout, because that is the case where the carried entity is the
only route to the key.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.crypto.ed448 import Ed448Keypair
from entity_core.crypto.identity import Keypair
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

REQUEST_ID = "m2-forwarded-1"


def _identity(keypair) -> dict:
    return create_identity_entity(keypair).to_dict(include_hash=True)


def _request(caller: Keypair, audience) -> Envelope:
    """An EXECUTE ``caller`` authored for ``audience``."""
    execute = Execute.create(
        uri=f"entity://{audience.peer_id}/system/tree",
        operation="get",
        params={"data": {"path": "data/probe"}},
    )
    execute.request_id = REQUEST_ID
    # A self-granted token stands in for the chain: acceptance reads the
    # envelope's name and its `audience`, never its authority.
    capability = {
        "type": "system/capability/token",
        "data": {"grants": [], "granter": b"\x00" * 33, "grantee": b"\x00" * 33},
        "content_hash": b"\x00" + b"\x11" * 32,
    }
    return create_authenticated_request(
        caller, execute, capability, [], audience=audience.peer_id,
    ).to_envelope()


def _response(signer, sent: Envelope, *, carries: list | None = None) -> Envelope:
    """A 200 signed by ``signer``, naming ``sent``, carrying ``carries``."""
    response = ExecuteResponse.success(REQUEST_ID, {"type": "primitive/any", "data": {}})
    unsigned = Envelope(root=response.to_entity(), included=list(carries or []))
    return sign_response_envelope(
        signer,
        create_identity_entity(signer).compute_hash(),
        unsigned,
        request_name(sent.to_dict()),
    )


def _pending(sent: Envelope) -> tuple[dict, asyncio.Future]:
    future = asyncio.get_running_loop().create_future()
    return {REQUEST_ID: PendingCall.sent(future, sent)}, future


@pytest.fixture
def cast():
    """caller C, the session's peer R, the request's audience X (Ed448), and Z."""
    return Keypair.generate(), Keypair.generate(), Ed448Keypair.generate(), Ed448Keypair.generate()


@pytest.mark.asyncio
async def test_pending_call_reads_the_audience_off_the_envelope_it_sent(cast) -> None:
    caller, _r, x, _z = cast
    sent = _request(caller, x)
    pending, _future = _pending(sent)
    call = pending[REQUEST_ID]
    assert call.audience == x.peer_id
    assert call.request_hash == request_name(sent.to_dict())


@pytest.mark.asyncio
async def test_a_forwarded_response_is_accepted_under_the_carried_identity(cast) -> None:
    caller, r, x, _z = cast
    sent = _request(caller, x)
    pending, future = _pending(sent)
    verdict = accept_response(
        pending, _response(x, sent, carries=[_identity(x)]),
        responder_identity=_identity(r),
    )
    assert verdict is None, (
        f"a response from the request's audience, carrying its system/peer, "
        f"was discarded ({verdict}): -M M2's acceptance rule verifies it under "
        f"the carried identity whose derived peer_id is `audience`"
    )
    assert future.done() and REQUEST_ID not in pending


@pytest.mark.asyncio
async def test_a_forwarded_response_carrying_no_identity_is_discarded(cast) -> None:
    """A SHA-256-form `audience` names no key; nothing carried, nothing to
    verify under, and the wait stays outstanding."""
    caller, r, x, _z = cast
    sent = _request(caller, x)
    pending, future = _pending(sent)
    verdict = accept_response(
        pending, _response(x, sent), responder_identity=_identity(r),
    )
    assert verdict == ResponseVerdict.SIGNATURE
    assert not future.done() and REQUEST_ID in pending


@pytest.mark.asyncio
async def test_a_carried_identity_that_is_not_the_audience_decides_nothing(cast) -> None:
    """Z signs, and carries Z's own `system/peer`: it verifies under Z, and Z
    is not the peer the request was sent to."""
    caller, r, x, z = cast
    sent = _request(caller, x)
    pending, future = _pending(sent)
    verdict = accept_response(
        pending, _response(z, sent, carries=[_identity(z)]),
        responder_identity=_identity(r),
    )
    assert verdict == ResponseVerdict.SIGNATURE
    assert not future.done() and REQUEST_ID in pending


@pytest.mark.asyncio
async def test_carrying_the_audiences_identity_does_not_make_another_signer_its(cast) -> None:
    """Z signs and carries X's identity beside its own: the entity that derives
    to `audience` does not verify the response, and the one that verifies it
    is not `audience` — an extra entry decides nothing."""
    caller, r, x, z = cast
    sent = _request(caller, x)
    pending, future = _pending(sent)
    verdict = accept_response(
        pending, _response(z, sent, carries=[_identity(x), _identity(z)]),
        responder_identity=_identity(r),
    )
    assert verdict == ResponseVerdict.SIGNATURE
    assert not future.done()


@pytest.mark.asyncio
async def test_a_decoy_carried_first_does_not_choose_the_candidate(cast) -> None:
    caller, r, x, z = cast
    sent = _request(caller, x)
    pending, future = _pending(sent)
    verdict = accept_response(
        pending, _response(x, sent, carries=[_identity(z), _identity(x)]),
        responder_identity=_identity(r),
    )
    assert verdict is None and future.done()


@pytest.mark.asyncio
async def test_the_session_key_decides_nothing_about_a_forwarded_request(cast) -> None:
    """R, the session's peer, answers a request sent to X: its signature is
    the session's key, and the request was not sent to R."""
    caller, r, x, _z = cast
    sent = _request(caller, x)
    pending, future = _pending(sent)
    verdict = accept_response(
        pending, _response(r, sent, carries=[_identity(r)]),
        responder_identity=_identity(r),
    )
    assert verdict == ResponseVerdict.SIGNATURE
    assert not future.done()


@pytest.mark.asyncio
async def test_control_on_a_session_only_the_sessions_key_decides(cast) -> None:
    """A request sent to the session's peer: X's response carrying X's own
    identity is discarded however well it verifies, and R's is accepted with
    nothing carried."""
    caller, r, x, _z = cast
    sent = _request(caller, r)
    pending, future = _pending(sent)
    assert accept_response(
        pending, _response(x, sent, carries=[_identity(x)]),
        responder_identity=_identity(r),
    ) == ResponseVerdict.SIGNATURE
    assert not future.done()
    assert accept_response(
        pending, _response(r, sent), responder_identity=_identity(r),
    ) is None
    assert future.done()
