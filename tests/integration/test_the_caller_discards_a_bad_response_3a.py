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
from tests.dial import accept_any_peer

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
    from entity_core.protocol.signed_response import PendingCall

    request_id = "rid-forgery"
    conn._pending[request_id] = PendingCall(future, request_hash)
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
    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer)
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
    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer)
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
    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer)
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
    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer)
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
async def test_an_unsigned_response_is_discarded_on_every_binding(
    server_peer,
) -> None:
    """⭐ **THE SWITCH. These two rows asserted the opposite, and were right.**

    They were `test_an_unsigned_response_is_heard_over_a_secure_binding` and
    `test_the_fold_makes_an_unsigned_response_a_discard`, and they drove the
    two arms of channel DRAFT 4's trigger:

    > *"On a secure binding, a caller discards an unsigned response **from
    > the fold** that lands §3a, and hears it until then, since the channel
    > protects it and the seats that have not built §3a are still conformant
    > to the landed text."*

    `0.8.3.27` folds §3a and is a declared wire break with `0.8.3.26`, so a
    response carrying **neither** a signature nor `request` is no longer an
    answer anywhere. The request stays outstanding and ends as §6.12's
    `recv_timeout`; the discard is counted, because it is the only sign that
    someone on the path is writing them.

    ⚠ **Nothing is monkeypatched now**, and that is the point: the flag the
    second row flipped does not exist. `enforce_object_protection` is gone
    from `entity_core.channel` and `verify_response` has no `require_signed`
    parameter, so there is no off arm for a later session to leave set.
    """
    import entity_core.channel as channel

    assert not hasattr(channel, "OBJECT_PROTECTION_FOLD_LANDED"), (
        "the transitional flag is still present; the fold removes the off "
        "arm rather than setting it"
    )

    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer)
    try:
        before = conn.discarded_responses
        request_id, future = _outstanding(conn, b"\x00" + b"\x5a" * 32)
        conn.demux_response(_response(request_id, None))
        assert not future.done(), (
            "an unsigned response ended a wait after the fold"
        )
        assert conn.discarded_responses == before + 1, (
            "the discard was not counted"
        )
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_an_unnamed_refusal_does_not_end_the_wait_even_on_a_session(
    server_peer,
) -> None:
    """⛔ **F114's match, WITHDRAWN — and this row asserted it the other way.**

    > **DRAFT 6 §1.** *"A signed response with no `request` is discarded, on
    > every binding. **Nothing is matched by `request_id` alone.**"*

    The old rule let a caller accept a signed, request-less refusal on a session
    when exactly one outstanding request carried its `request_id`; it then meant
    *not admitted*. Its justification was §4.11's *"a drop blocks the caller"* —
    better to end the wait than to hang.

    **F120 is why it is gone.** The `request_id` is a sender-chosen string
    covered by no hash, so a party on the path who can read one frame can write
    a signed-looking refusal — or, over a secure binding, a compromised
    counterpart can end the wrong wait — and the *"exactly one outstanding"* test
    does not help, because the attacker read the id off the frame it is
    answering. The id-only arm was the last place a wait could be ended by
    something no hash covered.

    ⚠ **The cost is real and is accepted upstream** (§12c, *What is given up*):
    this caller now waits to its deadline and fails as §6.12's `recv_timeout`.
    *"Only a broken sender, or someone on the path, makes one. DRAFT 4's quick
    answer to them was exactly what an attacker could reuse."*

    ⚠ **And the discard is counted**, which is the half that keeps this
    distinguishable from the peer having sent nothing at all.
    """
    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer)
    try:
        request_id, future = _outstanding(conn, b"\x00" + b"\x5a" * 32)
        refusal = Envelope(
            root=ExecuteResponse.bad_request(
                request_id=request_id, message="the frame did not establish",
            ).to_entity(),
        )
        signed = sign_response_envelope(
            server_peer.keypair,
            server_peer._get_local_identity_hash(),
            refusal,
            None,                       # DRAFT 6: nothing established, no name
        )
        before = conn.discarded_responses
        conn.demux_response(signed)
        assert not future.done(), (
            "a validly-signed refusal naming NOTHING ended the wait. That is "
            "the id-only match, withdrawn at DRAFT 5 and kept withdrawn at "
            "DRAFT 6: the `request_id` is covered by no hash, so anyone who "
            "can read one frame can end the wait for the request it names"
        )
        assert conn.discarded_responses == before + 1, (
            "the response was neither accepted nor counted as discarded, so "
            "§3a's *'a caller SHOULD count the responses it discards — it is "
            "the only sign that someone on the path is writing them'* has "
            "nothing to report"
        )
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_an_unnamed_response_claiming_success_is_discarded_too(
    server_peer,
) -> None:
    """The same verdict for a `200`, and it used to be the only one.

    Under F114 a refusal matched by id and a `200` did not — *"a `200` with no
    `request` claims an outcome nothing binds to a request"* (DRAFT 4, go's
    reading 2). DRAFT 6 collapses the pair: **neither** is matched, so the
    status is no longer a discriminator. This row stays because the collapse is
    the thing to notice — if someone restores the id-only arm, the row above
    fails and this one does not, which says which half came back.
    """
    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer)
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
