"""§3a's caller test — discard, do not fail, and count what you discarded.

> *"A caller accepts a response only when its signature verifies under the
> identity key of the peer the request was sent to, and its `request` is the
> content hash of a request the caller sent and has not had answered. A
> response that fails either test is **discarded**, and the request it claims
> to answer **stays outstanding**; at the request's deadline it fails as
> §6.12's `recv_timeout`. **A forged response must not be able to end a wait
> it could not answer.**"*

.. rubric:: Why *discard* and not *fail* is the whole design

A caller that surfaced a bad response as an error would let anyone on the path
end **any** request with one frame — a one-frame denial of service. That is the
attack §3a exists to close, and failing loudly would relocate it rather than
remove it. So the test's observable is a **non-event**: the Future stays
unresolved.

.. rubric:: And a non-event needs a counter

> *"A caller SHOULD count the responses it discards. **It is the only sign
> that someone on the path is writing them.**"*

Without `discarded_responses` a forged-response campaign is indistinguishable
from a slow network: every request ends `recv_timeout` either way. The counter
is the difference between *"the far side is quiet"* and *"someone is answering
for it."*

.. rubric:: Mutation-checked

* make the demux pop before verifying → :func:`test_a_forged_response_does_not_end_the_wait`
  fails: the Future resolves with the forgery;
* drop the counter → :func:`test_a_discarded_response_is_counted` fails, and
  the campaign becomes invisible.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer.builder import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import ExecuteResponse
from entity_core.protocol.signed_response import sign_response_envelope

PORT = 19518


@pytest.fixture
async def server_peer():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT)
    yield peer
    await peer.stop()


def _outstanding(conn: Connection, request_hash: bytes | None):
    """Register a pending call by hand and return `(request_id, future)`.

    Driving `Connection.execute` would mean racing a real response; what these
    rows need is a request the caller is **waiting on** and a frame of our own
    choosing arriving for it.
    """
    loop = asyncio.get_running_loop()
    future: asyncio.Future[Envelope] = loop.create_future()
    from entity_core.peer.connection import _PendingCall

    request_id = "rid-forgery"
    conn._pending[request_id] = _PendingCall(future, request_hash)
    return request_id, future


def _response(request_id: str, request_hash: bytes | None) -> Envelope:
    return Envelope(
        root=ExecuteResponse(
            request_id=request_id,
            status=ExecuteResponse.success(request_id, {}).status,
            result={"type": "primitive/any", "data": {"forged": True}},
            request=request_hash,
        ).to_entity(),
    )


@pytest.mark.asyncio
async def test_a_sound_response_resolves_the_wait(server_peer) -> None:
    """The control: a response the SESSION'S PEER signed, naming our request.

    Signed here with the server's own keypair, which is the identity the
    handshake proved — so this is the exact shape the peer emits, and every
    refusal below is attributable to the one thing each row changes.
    """
    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate())
    try:
        request_hash = b"\x00" + b"\x5a" * 32
        request_id, future = _outstanding(conn, request_hash)
        signed = sign_response_envelope(
            server_peer.keypair,
            server_peer._get_local_identity_hash(),
            _response(request_id, None),
            request_hash,
        )
        conn.demux_response(signed)
        assert future.done(), (
            "a sound response did not resolve its caller's wait — every row "
            "below would then pass against a caller that accepts nothing"
        )
        assert conn.discarded_responses == 0
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_a_forged_response_does_not_end_the_wait(server_peer) -> None:
    """⭐ **Signed by a stranger — the one-frame denial §3a closes.**

    The frame names our request correctly and verifies under *its own* key.
    What it is not is signed by the peer we asked, and that is the only test
    that can tell the two apart: `request_id` and `request` are both values
    the attacker can read off the wire.
    """
    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate())
    try:
        request_hash = b"\x00" + b"\x5a" * 32
        request_id, future = _outstanding(conn, request_hash)
        stranger = Keypair.generate()
        from entity_core.protocol.auth import create_identity_entity

        forged = sign_response_envelope(
            stranger,
            create_identity_entity(stranger).compute_hash(),
            _response(request_id, None),
            request_hash,
        )
        conn.demux_response(forged)
        assert not future.done(), (
            "a response signed by a stranger ended the caller's wait: anyone "
            "on the path can then answer any request with one frame (§3a)"
        )
        assert request_id in conn._pending, (
            "the request was dropped from the pending map, so a later VALID "
            "answer has nowhere to land — the forgery denied the request "
            "without answering it"
        )
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_a_response_naming_another_request_is_discarded(
    server_peer,
) -> None:
    """Correlation, not just integrity.

    The session's peer really did sign this, and its `request_id` really is
    ours — but its `request` names other bytes. §4.2a lets two authors share
    one session and choose the same `request_id`, so this is a reachable
    *honest* state as well as an attack, and either way it is not our answer.
    """
    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate())
    try:
        request_id, future = _outstanding(conn, b"\x00" + b"\x5a" * 32)
        signed = sign_response_envelope(
            server_peer.keypair,
            server_peer._get_local_identity_hash(),
            _response(request_id, None),
            b"\x00" + b"\xa5" * 32,       # another request's bytes
        )
        conn.demux_response(signed)
        assert not future.done()
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_a_discarded_response_is_counted(server_peer) -> None:
    """§3a's SHOULD, and the only instrument the caller has.

    A discarded response is otherwise a non-event: the request ends
    `recv_timeout`, exactly as it would behind a quiet peer. The counter is
    what makes *"someone on the path is writing responses"* a thing an
    operator can see.
    """
    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate())
    try:
        stranger = Keypair.generate()
        from entity_core.protocol.auth import create_identity_entity

        before = conn.discarded_responses
        for _ in range(3):
            request_id, _future = _outstanding(conn, b"\x00" + b"\x5a" * 32)
            conn.demux_response(sign_response_envelope(
                stranger,
                create_identity_entity(stranger).compute_hash(),
                _response(request_id, None),
                b"\x00" + b"\x5a" * 32,
            ))
        assert conn.discarded_responses == before + 3, (
            f"{conn.discarded_responses - before} of 3 forged responses were "
            f"counted; an uncounted discard is indistinguishable from a slow "
            f"network"
        )
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_an_unsigned_response_is_heard_over_a_secure_binding(
    server_peer,
) -> None:
    """The transition arm, and the trigger it reads.

    > *"On a secure binding, a caller discards an unsigned response **from
    > the fold** that lands §3a, and hears it until then, since the channel
    > protects it and the seats that have not built §3a are still conformant
    > to the landed text."*

    `ecs` is secure and the fold has not landed, so a response carrying
    **neither** a signature nor `request` is still an answer. ⚠ **Only
    neither** — a response carrying either field is held to both, always,
    which is what the rows above drive.
    """
    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate())
    try:
        request_id, future = _outstanding(conn, b"\x00" + b"\x5a" * 32)
        conn.demux_response(_response(request_id, None))
        assert future.done(), (
            "an unsigned response was discarded over `ecs` before the fold; "
            "that refuses every peer built to the landed §3.3"
        )
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_the_fold_makes_an_unsigned_response_a_discard(
    server_peer, monkeypatch,
) -> None:
    """And the flip is one flag, driven rather than asserted in prose."""
    import entity_core.channel as channel

    monkeypatch.setattr(channel, "OBJECT_PROTECTION_FOLD_LANDED", True)
    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate())
    try:
        request_id, future = _outstanding(conn, b"\x00" + b"\x5a" * 32)
        conn.demux_response(_response(request_id, None))
        assert not future.done(), (
            "with the fold landed an unsigned response still ended the wait"
        )
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_an_id_only_refusal_ends_the_wait_on_a_session(
    server_peer,
) -> None:
    """F114's match, from the caller's side.

    A signed refusal with `request_id` and no `request` means *not admitted*
    on a session from the session's peer. Without this arm the caller waits
    out its deadline behind a refusal that was actually sent — §4.11's *"a
    drop blocks the caller"* failure wearing the costume of a coded refusal.
    """
    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate())
    try:
        request_id, future = _outstanding(conn, b"\x00" + b"\x5a" * 32)
        refusal = Envelope(
            root=ExecuteResponse.bad_request(
                request_id=request_id, message="root did not decode",
            ).to_entity(),
        )
        signed = sign_response_envelope(
            server_peer.keypair,
            server_peer._get_local_identity_hash(),
            refusal,
            None,                          # F114: no `request` to name
        )
        conn.demux_response(signed)
        assert future.done(), (
            "an id-only refusal from the session's peer did not end the "
            "wait, so the caller blocks to its deadline behind a refusal "
            "that was sent (F114)"
        )
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_an_id_only_refusal_claiming_success_is_discarded(
    server_peer,
) -> None:
    """The id-only match means *not admitted*, so only a refusal matches.

    A `200` naming no request is not a refusal and not an answer: it is a
    frame claiming to have done something while naming nothing it did.
    """
    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate())
    try:
        request_id, future = _outstanding(conn, b"\x00" + b"\x5a" * 32)
        signed = sign_response_envelope(
            server_peer.keypair,
            server_peer._get_local_identity_hash(),
            Envelope(root=ExecuteResponse.success(
                request_id, {"type": "primitive/any", "data": {}},
            ).to_entity()),
            None,
        )
        conn.demux_response(signed)
        assert not future.done()
    finally:
        conn.close()
        await conn.wait_closed()
