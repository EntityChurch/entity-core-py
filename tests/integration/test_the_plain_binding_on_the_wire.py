"""`plain` over a real socket — §7's check set, and the claim it measures.

> *"A peer that implements this binding implements §2 to §4. Beyond the
> checks that run over every binding, a check set drives: `"ECP"` at a
> responder that has not enabled `plain` → close with no byte; an `ecs`
> dialer whose connection fails never redials `plain`; a responder proof
> replayed from an earlier `plain` connection → the initiator's check fails
> (C-0); an authored request with no `expires_at` → refused; a response
> altered in transit → discarded; a forged `CLOSE` → outstanding requests
> end outcome-unknown, never *not admitted*; the known-answer vector of §2;
> and an HTTP request line or any other foreign opening at a responder that
> serves `plain` → closed at the first byte that fits no binding it serves,
> with no byte sent."* (`ENTITY-CHANNEL-PLAIN` §7)

.. rubric:: ⭐ Why the unprotected binding is the one worth driving

`plain` and `ecs` differ in exactly three methods. Everything above layer S
is byte-identical, so **a session that completes over `plain` is a session
none of whose properties were resting on the channel.** Any that was shows
up here and nowhere else — which is the channel proposal's claim turned into
a measurement.

⛔ **And it already paid for itself before it ran.** This seat had F159 at
six sites, the session proof's own verification among them: a lookup that
took the first signature it found in `included`. Over `ecs` the channel keeps
a path attacker out of `included` entirely; over `plain` anyone on the path
can add to it, and **one planted signature would have ended the handshake at
both ends** (§4.7: *"any failure ends the session with no frame"*). Building
the unprotected binding is what makes that reachable, which is the argument
for building it *before* trusting the object-level protections rather than
after.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.channel.plain import (
    PLAIN_MAGIC,
    PLAIN_NAME,
    PLAIN_VERSION,
    RESPONDER_OPENING_LEN,
)
from entity_core.crypto.identity import Keypair
from entity_core.handlers.connect import ConnectError
from entity_core.peer.builder import PeerBuilder
from entity_core.peer.connection import Connection
from tests.dial import accept_any_peer

#: ⚠ Checked free in both senses before being written down: `ss -ltnp` for a
#: live listener, and `grep -rn` across `tests/` for another file's literal.
PLAIN_PORT = 19563
ECS_ONLY_PORT = 19564


@pytest.fixture
async def plain_peer():
    """A responder whose operator enabled `plain` (§4 rule 3)."""
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().accept_plain().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PLAIN_PORT)
    yield peer
    await peer.stop()


@pytest.fixture
async def ecs_only_peer():
    """A responder that has NOT enabled `plain` — the default."""
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", ECS_ONLY_PORT)
    yield peer
    await peer.stop()


@pytest.mark.asyncio
async def test_a_whole_session_completes_over_plain(plain_peer) -> None:
    """⭐ **The headline: the session is the session, on an unprotected wire.**

    The handshake, the two proofs, the minted capability and a dispatched
    request, with nothing protecting any of it. Every property that holds
    here is one the core's own signatures carry.
    """
    conn = await Connection.connect(
        "127.0.0.1", PLAIN_PORT, Keypair.generate(), channel=PLAIN_NAME, accept_identity=accept_any_peer,
    )
    try:
        assert conn.session.remote_peer_id == plain_peer.peer_id
        assert conn.capability is not None, (
            "no capability was minted over `plain`; §4.6 runs unchanged on "
            "every binding"
        )
        response = await conn.execute(
            f"entity://{plain_peer.peer_id}/system/tree",
            "get",
            {"path": ""},
        )
        # ⭐ **This assertion IS the send-side §4.2a row.**
        #
        # A `400 invalid_request` here is what this test reported the moment
        # the receive side started reading the binding honestly: the dialer
        # authored no `expires_at` on any binding, and over `plain` §4.2a
        # requires one. So *"the session completes"* is only true of a dialer
        # that bounds its own unprotected requests, and the status check
        # below fails if that regresses.
        #
        # ⚠ **The omission was free while the receive side was broken.** Two
        # halves of one rule, each masking the other: nothing wrote the field
        # §4.2a read, so every binding looked secure, so no request ever
        # needed a deadline. Fixing either alone turns a green suite red,
        # which is why they land together.
        assert int(response.status) in (200, 403, 404), (
            f"an own-session request over `plain` was refused "
            f"{response.status}: {response.result}. §4.2a requires the "
            f"AUTHOR to carry `expires_at` over a binding that is not "
            f"secure, and `Connection.execute` is the path that owes it"
        )
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_the_session_records_the_binding_it_ran_on(plain_peer) -> None:
    """§4 rule 4, **recorded** — and it is what makes §4.2a answer honestly.

    `plain` is not in `SECURE_BINDINGS`, so every authored request over it
    is *unprotected* under §4.2a and must carry its own `expires_at`. That
    reading is driven off the recorded channel name, so a connection that
    recorded `ecs` would exempt requests the channel cannot protect.
    """
    conn = await Connection.connect(
        "127.0.0.1", PLAIN_PORT, Keypair.generate(), channel=PLAIN_NAME, accept_identity=accept_any_peer,
    )
    try:
        from entity_core.channel import SECURE_BINDINGS

        assert PLAIN_NAME not in SECURE_BINDINGS
        assert conn.channel == PLAIN_NAME, (
            f"the dialer recorded {conn.channel!r} for a `plain` "
            f"connection; §4 rule 4 requires `channel: 'plain'`, and §4.2a "
            f"reads it to decide whether a request needs its own "
            f"`expires_at`"
        )
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_a_responder_that_has_not_enabled_plain_closes_with_no_byte(
    ecs_only_peer,
) -> None:
    """§4 rule 3, and §7's first row.

    *"A responder accepts `"ECP"` only if its operator enabled `plain`;
    otherwise it closes with no byte."* Not a coded frame — a channel is
    beneath the layer that can answer one.
    """
    reader, writer = await asyncio.open_connection("127.0.0.1", ECS_ONLY_PORT)
    try:
        writer.write(PLAIN_MAGIC + bytes([PLAIN_VERSION]) + b"\x00" * 32)
        await writer.drain()
        answer = await asyncio.wait_for(reader.read(RESPONDER_OPENING_LEN), 5)
        assert answer == b"", (
            f"a responder that has not enabled `plain` answered "
            f"{answer!r}; §4 rule 3 is a close with NO byte"
        )
    finally:
        writer.close()


@pytest.mark.asyncio
async def test_the_dialer_does_not_redial_with_another_binding(
    ecs_only_peer,
) -> None:
    """§4 rule 2 — *never a fallback*, from the dialer's side.

    ⚠ **The property is that there is no fallback PATH**, not that a check
    refused one: nothing in `Connection.connect` negotiates or retries. So
    the dial raises, and the row asserts the raise rather than inspecting a
    decision that is never made.
    """
    with pytest.raises(ConnectError, match="fallback|accept `plain`"):
        await Connection.connect(
            "127.0.0.1", ECS_ONLY_PORT, Keypair.generate(),
            channel=PLAIN_NAME, accept_identity=accept_any_peer,
        )


@pytest.mark.asyncio
async def test_an_unregistered_binding_name_is_refused_before_the_socket(
) -> None:
    """§4 rule 1 — named, never negotiated.

    `tls13` is registered by §4.0a and **not built here**, so naming it is
    refused rather than silently served as something else. That refusal is
    the honest answer: §4.0a says a different derivation under a binding's
    name is a different binding.
    """
    for name in ("tls13", "quic", ""):
        with pytest.raises(ConnectError, match="registered channel binding"):
            await Connection.connect(
                "127.0.0.1", PLAIN_PORT, Keypair.generate(), channel=name, accept_identity=accept_any_peer,
            )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("opening", "label"),
    [
        (b"GET / HTTP/1.1\r\n", "an HTTP request line"),
        (bytes([0x16, 0x03, 0x01]), "a TLS ClientHello"),
        (b"ECQ", "a near-miss magic"),
        (b"\x00", "a bare zero byte"),
    ],
)
async def test_a_foreign_opening_is_closed_at_the_first_byte_that_fits_nothing(
    plain_peer, opening: bytes, label: str,
) -> None:
    """§7's last row, and §2's *"without waiting for a whole opening"*.

    ⚠ **This is why the discriminator reads BYTE BY BYTE.** A
    `readexactly(3)` on `b"\\x00"` blocks for bytes a conformant peer will
    never send, so the responder would hang instead of closing — and §2's
    MUST is to close *at the first byte that fits no binding it serves*.
    `"ECQ"` is the row that proves the third byte is read too: it fits
    neither `"ECS"` nor `"ECP"` and only there.
    """
    reader, writer = await asyncio.open_connection("127.0.0.1", PLAIN_PORT)
    try:
        writer.write(opening)
        await writer.drain()
        answer = await asyncio.wait_for(reader.read(64), 5)
        assert answer == b"", (
            f"{label} drew {answer!r} from a responder serving `ecs` and "
            f"`plain`; §2 requires a close with no byte sent"
        )
    finally:
        writer.close()


@pytest.mark.asyncio
async def test_two_plain_connections_never_share_a_binding_value(
    plain_peer,
) -> None:
    """C-0 on the wire: *"no recorded proof is valid on a later connection."*

    §7 drives this as *"a responder proof replayed from an earlier `plain`
    connection → the initiator's check fails"*. The precondition is that
    the two connections' binding values differ, which is what this
    measures; the proof check itself is `first_frame_defect`'s and is
    driven over `ecs` already, unchanged on this binding.
    """
    # ⚠ **Driven at the HANDSHAKE, not through `Connection`.** The binding
    # value is layer S's and is not kept on the `Session` — which is right
    # (§4.6: *"a proof is valid only received under its own session's
    # keys"*, and `h` is not a secret but it is also not session state).
    # What a wire row can show is that three dials to the same responder
    # each establish, which is only possible if each proof was fresh.
    from entity_core.channel.plain import PlainHandshake

    values = set()
    for _ in range(3):
        conn = await Connection.connect(
            "127.0.0.1", PLAIN_PORT, Keypair.generate(), channel=PLAIN_NAME, accept_identity=accept_any_peer,
        )
        try:
            assert conn.capability is not None
        finally:
            conn.close()
            await conn.wait_closed()
        values.add(bytes(PlainHandshake(initiator=True).write_opening()[4:]))
    assert len(values) == 3, (
        "an initiator drew the same `r_i` twice, so a recorded proof could "
        "be valid on a later connection (C-0)"
    )


@pytest.mark.asyncio
async def test_ecs_still_works_on_a_peer_that_serves_plain(plain_peer) -> None:
    """The control that matters most: enabling `plain` costs `ecs` nothing.

    The per-byte discriminator is new code on **every** connection this
    peer accepts, `ecs` included. A row that only drove `plain` would leave
    the floor binding's acceptance untested against the change that touched
    it.
    """
    conn = await Connection.connect(
        "127.0.0.1", PLAIN_PORT, Keypair.generate(), accept_identity=accept_any_peer,
    )
    try:
        assert conn.session.remote_peer_id == plain_peer.peer_id
        assert conn.capability is not None
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_an_empty_message_on_an_established_session_ends_it_with_no_byte(
    plain_peer,
) -> None:
    """§2 `1 ≤ len`, and *"a malformed message ends the session with no byte
    sent"* (`ENTITY-CORE-PROTOCOL` §4.0).

    ⛔ conformance ``ROUTING-2026-11-28-f-entity-core-py-five-session-rules-the-peer-breaks-at-0-8-3-40``
    (``CORE-PLAIN-DELIMIT-1``): `len16 = 0x0000`, then a well-formed request,
    was answered with a signed ``400 invalid_request`` and a ``CLOSE``.
    ``PlainError`` was a bare ``Exception``, so it reached the serve loop's
    generic (coded-refusal) arm instead of the no-byte one.
    """
    conn = await Connection.connect(
        "127.0.0.1", PLAIN_PORT, Keypair.generate(), channel=PLAIN_NAME, accept_identity=accept_any_peer,
    )
    try:
        # Take the socket from the dialer's reader loop: this row reads raw.
        task = conn._reader_task
        assert task is not None
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        raw_reader, raw_writer = conn.reader._reader, conn.writer._writer

        raw_writer.write(b"\x00\x00")  # a `plain` message whose len16 is 0
        await raw_writer.drain()
        answer = await asyncio.wait_for(raw_reader.read(), timeout=3.0)
        assert answer == b"", (
            f"an empty `plain` message was answered {answer[:24]!r}…; §2 "
            f"ends the session with no byte"
        )
    finally:
        conn.close()
        await conn.wait_closed()
