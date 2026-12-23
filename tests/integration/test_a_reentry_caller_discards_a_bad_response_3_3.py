"""§3.3's caller test on the SERVING side: a reentry request's response.

> *"A caller accepts a response only when its wrapper is closed, its signature
> verifies under the identity key of the peer the request was sent to, and its
> `request` names an envelope the caller sent and has not had answered. [...] A
> response that fails any of these tests is discarded, on every binding — an
> unsigned response and one with no `request` included — and the request it
> claims to answer stays outstanding."*

py is a caller in two places. The dialer's reader loop (`Connection`) ran the
test; the serving loop, which receives the responses to requests py sends back
over a session the OTHER end opened (`pending_reentry`), popped the slot by
`request_id` and tested nothing. go's oracle row
`security.caller_discards_a_response_that_fails_acceptance` reaches exactly that
path through `dispatch-outbound` and measured py accepting an unsigned forgery
(go `-09-b` G-09b-4).

Each row here opens a reentry slot on a real accepted session and has the
dialer write a forgery and then the honest answer, over the wire, in that
order: go's six arms. The wait must end with the honest one.

.. rubric:: Mutation-checked

Restore the old demux (pop by `request_id`, resolve) and every arm fails: the
Future resolves with the forgery's `forged` marker.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer.builder import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.primitives import Uint
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import ExecuteResponse
from entity_core.protocol.signed_response import PendingCall, sign_response_envelope
from tests.dial import accept_any_peer

PORT = 19531

REQUEST_ID = "rid-reentry-acceptance"
REQUEST_NAME = b"\x00" + b"\x6b" * 32


@pytest.fixture
async def server_peer():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().build()
    )
    await peer.start("127.0.0.1", PORT)
    yield peer
    await peer.stop()


def _root(value: str, *, status: int = 200, request: bytes | None = None) -> Envelope:
    result = (
        {"type": "primitive/any", "data": {"value": value}} if status == 200
        else {"code": "capability_denied", "message": value}
    )
    response = ExecuteResponse(
        request_id=REQUEST_ID, status=Uint(status), result=result, request=request,
    )
    return Envelope(root=response.to_entity())


def _signed(kp: Keypair, env: Envelope, request: bytes | None) -> Envelope:
    return sign_response_envelope(
        kp, create_identity_entity(kp).compute_hash(), env, request,
    )


def _altered(kp: Keypair) -> Envelope:
    """The signature's bytes flipped, and its entity re-keyed.

    Re-keyed because a signature entity whose `content_hash` no longer binds
    is refused at the receive boundary, before the caller's test is reached,
    and the arm would pass for a reason that is not the one it names (go's
    `cReplaceSignature` re-keys too).
    """
    out = _signed(kp, _root("forged"), REQUEST_NAME)
    included = []
    for entity in out.included:
        if entity.get("type") == "system/signature":
            data = dict(entity["data"])
            sig = bytearray(data["signature"])
            sig[0] ^= 0x01
            data["signature"] = bytes(sig)
            entity = Entity(type="system/signature", data=data).to_dict(
                include_hash=True,
            )
        included.append(entity)
    return Envelope(root=out.root, included=included)


#: go's arms (`callerAcceptanceArms`, oracle `d5f4d5cb`), each a function of
#: the dialer's keypair, which is the identity the session proved.
ARMS: list[tuple[str, Callable[[Keypair], Envelope]]] = [
    ("unsigned, naming the request",
     lambda kp: _root("forged", request=REQUEST_NAME)),
    ("signed by another key, naming the request",
     lambda kp: _signed(Keypair.generate(), _root("forged"), REQUEST_NAME)),
    ("its signature altered, naming the request", _altered),
    ("validly signed, naming a request never sent",
     lambda kp: _signed(kp, _root("forged"), b"\x00" + b"\x01" * 32)),
    ("validly signed 200 with no request",
     lambda kp: _signed(kp, _root("forged"), None)),
    ("a validly signed refusal with the request_id and no request",
     lambda kp: _signed(kp, _root("forged", status=403), None)),
]


async def _accepted_state(server_peer):
    """The serving side's state for the one session a dialer opened."""
    for _ in range(500):
        channels = list(server_peer._inbound_reentry.values())
        if channels:
            return channels[0].conn_state
        await asyncio.sleep(0.01)
    raise AssertionError("the accepted session never registered for reentry")


@pytest.mark.asyncio
@pytest.mark.parametrize(("arm", "forge"), ARMS, ids=[a for a, _ in ARMS])
async def test_a_forgery_ahead_of_the_honest_answer_is_discarded(
    server_peer, arm, forge,
) -> None:
    dialer = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", PORT, dialer, accept_identity=accept_any_peer)
    try:
        conn_state = await _accepted_state(server_peer)
        future: asyncio.Future[Envelope] = asyncio.get_running_loop().create_future()
        conn_state.pending_reentry[REQUEST_ID] = PendingCall(future, REQUEST_NAME)
        before = conn_state.discarded_response_frames

        await conn.send(forge(dialer))
        await conn.send(_signed(dialer, _root("honest"), REQUEST_NAME))
        answered = await asyncio.wait_for(future, timeout=5.0)

        result = answered.root["data"].get("result")
        assert isinstance(result, dict) and result.get("data", {}).get("value") == "honest", (
            f"{arm}: the serving loop accepted the forgery for a request py sent "
            "back over a session the other end opened. §3.3: a response that "
            "fails the caller's test is discarded, on every binding, and the "
            f"request stays outstanding (go -09-b G-09b-4). Resolved with {result!r}"
        )
        assert conn_state.discarded_response_frames == before + 1, (
            f"{arm}: the discard was not counted (§3.3: discarded and counted)"
        )
        assert REQUEST_ID not in conn_state.pending_reentry
    finally:
        conn.close()
        await conn.wait_closed()
