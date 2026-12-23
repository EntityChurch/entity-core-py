"""Layer S — transport messages, the frame-boundary rule, and truncation.

Core `0.8.3.26` §4.0 *Transport messages* and *Close*, which the channel
proposal (DRAFT 2, go CH-1) keeps **in the core on every binding**: a binding
supplies only the protection and delimiting of each message.

.. rubric:: What each rule is for, in one line each

* **an unknown type, or a `CLOSE` with a body** — ends the session with no
  byte, because *"nothing the receiver could send would be authenticated as
  an answer"*;
* **a `CLOSE` not on a frame boundary** — the frame stream it ends is
  incomplete, so accepting it would surface the truncation one layer up as a
  decode error naming the wrong cause;
* **anything after `CLOSE` in that direction** — the direction is over;
* **a `DATA` with an empty body is well-formed**, which is the one shape
  that looks like a defect and is not;
* **an end of stream with no received `CLOSE` is a truncation**, and
  `connection_broken`'s *"outcome unknown"* is a different answer from
  *"not admitted"* — a caller that collapses them resends a request whose
  first attempt may have run.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.channel.ecs import LARGEST_DATA_BODY, protect, unprotect
from entity_core.channel.noise import CipherState
from entity_core.protocol.session_transport import (
    CLOSE,
    DATA,
    FrameStreamCursor,
    PreEstablishmentBoundError,
    SessionStream,
    SessionTransportError,
    TruncatedSessionError,
    decode_message,
    encode_message,
)


class _Binding:
    """A binding with a fixed key — the two methods layer S is allowed.

    Deliberately not an `EcsHandshake`: if layer S can be driven by anything
    with `protect`/`unprotect`, then nothing in it depends on which channel
    is underneath, which is the claim the channel proposal makes and this
    fixture is the proof of it.
    """

    def __init__(self, send_key: bytes, recv_key: bytes) -> None:
        self._send = CipherState(key=send_key)
        self._recv = CipherState(key=recv_key)

    def protect(self, plaintext: bytes) -> bytes:
        return protect(self._send, plaintext)

    def unprotect(self, ciphertext: bytes) -> bytes:
        return unprotect(self._recv, ciphertext)

    @property
    def largest_data_body(self) -> int:
        """`ecs`'s own number, because this fixture delimits the `ecs` way.

        It is the binding's to declare (channel proposal §3), and layer S
        reads it to split the frame stream across `DATA` messages.
        """
        return LARGEST_DATA_BODY


def _pair() -> tuple[_Binding, _Binding]:
    a, b = b"\xa1" * 32, b"\xb2" * 32
    return _Binding(a, b), _Binding(b, a)


async def _streams() -> tuple[SessionStream, SessionStream]:
    """Two `SessionStream`s over a real socket pair.

    A socket rather than a mock: the rules under test are about what arrives
    and when the stream ends, and an in-memory double would let a reader
    observe an end of stream that no transport produced.
    """
    left_b, right_b = _pair()
    server_ready: asyncio.Future = asyncio.get_running_loop().create_future()

    async def _handle(reader, writer):
        server_ready.set_result(SessionStream(reader, writer, right_b))

    server = await asyncio.start_server(_handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    client = SessionStream(reader, writer, left_b)
    other = await server_ready
    server.close()
    return client, other


# ---------------------------------------------------------------------------
# The message shapes
# ---------------------------------------------------------------------------


def test_a_data_message_is_type_then_body() -> None:
    assert encode_message(DATA, b"abc") == b"\x01abc"
    assert decode_message(b"\x01abc") == (DATA, b"abc")


def test_a_close_carries_no_body() -> None:
    assert encode_message(CLOSE) == b"\x02"
    with pytest.raises(SessionTransportError):
        encode_message(CLOSE, b"x")
    with pytest.raises(SessionTransportError):
        decode_message(b"\x02x")


def test_an_unknown_type_is_malformed() -> None:
    with pytest.raises(SessionTransportError):
        decode_message(b"\x03anything")


def test_an_empty_data_body_is_well_formed() -> None:
    """Stated separately in §4.0, because it is the shape that looks wrong."""
    assert decode_message(b"\x01") == (DATA, b"")


def test_a_message_with_no_type_byte_is_malformed() -> None:
    with pytest.raises(SessionTransportError):
        decode_message(b"")


# ---------------------------------------------------------------------------
# The frame-boundary cursor
# ---------------------------------------------------------------------------


def test_the_cursor_starts_at_a_boundary() -> None:
    assert FrameStreamCursor().at_boundary is True


def test_the_cursor_is_mid_frame_inside_a_prefix_and_a_payload() -> None:
    cursor = FrameStreamCursor()
    cursor.advance(b"\x00\x00")           # half a length prefix
    assert cursor.at_boundary is False
    cursor.advance(b"\x00\x05")           # prefix complete: 5 bytes owed
    assert cursor.at_boundary is False
    cursor.advance(b"abcd")
    assert cursor.at_boundary is False
    cursor.advance(b"e")
    assert cursor.at_boundary is True


def test_the_cursor_tracks_several_frames_in_one_write() -> None:
    cursor = FrameStreamCursor()
    cursor.advance(b"\x00\x00\x00\x02ab" + b"\x00\x00\x00\x03cde")
    assert cursor.at_boundary is True


# ---------------------------------------------------------------------------
# The stream
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_frame_stream_bytes_round_trip_through_data_messages() -> None:
    """The property the whole adapter exists for: §1.6 bytes, unchanged."""
    client, server = await _streams()
    try:
        frame = b"\x00\x00\x00\x04wxyz"
        client.write(frame)
        await client.drain()
        assert await server.readexactly(len(frame)) == frame
    finally:
        client.close()
        server.close()


@pytest.mark.asyncio
async def test_a_frame_larger_than_the_largest_data_body_spans_messages() -> None:
    """⛔ **The defect the cohort gate found, and it cost 494 checks.**

    `write` put the caller's bytes in **one** `DATA` message and the binding
    refused anything over `len16` — so the first response larger than
    65,518 bytes (a chunked `host/filesystem` write, 66,285 bytes on the wire)
    raised inside the handler task and took the session with it. ~450 of the
    failures that followed read *"use of closed network connection"* and
    named checks that had nothing to do with it.

    §4.0 settles it: a `DATA` body is *"bytes of the §1.6 frame stream"*, a
    **stream** whose frames run to ~4 GiB on a 4-byte prefix, and the
    *"`CLOSE` not on a frame boundary"* rule only means anything because
    message boundaries and frame boundaries do not line up. So the sender
    splits, and the split is invisible above the channel — which is what
    this row asserts: the reader gets the frame back byte for byte, and the
    receiver's cursor agrees it is at a boundary.
    """
    client, server = await _streams()
    try:
        payload = bytes((i * 7) % 251 for i in range(LARGEST_DATA_BODY * 2 + 9))
        frame = len(payload).to_bytes(4, "big") + payload
        assert len(frame) > LARGEST_DATA_BODY, "the row is not over the bound"
        client.write(frame)
        await client.drain()
        assert await server.readexactly(len(frame)) == frame
        # And the direction is at a frame boundary, so a `CLOSE` is legal
        # here — the property a split that lost a byte would break.
        await server.send_close()
    finally:
        client.close()
        server.close()


@pytest.mark.asyncio
async def test_a_received_close_is_a_clean_end_of_stream() -> None:
    """`IncompleteReadError` with no partial — what `recv_envelope` already
    reads as *"the peer hung up cleanly between frames"*.

    The existing pre-admission accounting turns on exactly that
    discriminator (`e.partial`), so a session that reported a clean close any
    other way would make every clean disconnect look like a truncated frame
    owing a coded response.
    """
    client, server = await _streams()
    try:
        await client.send_close()
        with pytest.raises(asyncio.IncompleteReadError) as caught:
            await server.readexactly(4)
        assert caught.value.partial == b""
        assert server.close_received is True
    finally:
        client.close()
        server.close()


@pytest.mark.asyncio
async def test_an_end_of_stream_without_a_close_is_a_truncation() -> None:
    """The distinction `connection_broken` rests on.

    > *"The transport ends after a peer has sent and received `CLOSE`; ended
    > otherwise, it was truncated, and outstanding requests fail as
    > `connection_broken`, outcome unknown."*
    """
    client, server = await _streams()
    try:
        client.close()
        await client.wait_closed()
        with pytest.raises(TruncatedSessionError):
            await server.readexactly(4)
        assert server.close_received is False
    finally:
        server.close()


@pytest.mark.asyncio
async def test_a_transport_end_mid_frame_is_a_truncated_frame() -> None:
    """a2-end: half a frame, then the transport ends with no `CLOSE`.

    §4.11's framing row: *"A truncated frame is one the transport ended
    mid-frame"*, a pre-admission refusal owed a best-effort coded
    `400 invalid_request`, unlike a frame cut by a `CLOSE` (the next row),
    which ends the session with no byte. The reader reports a short read, which
    `recv_envelope` makes a `FrameTruncatedError`, rather than a session
    truncation, which the serve loop ends with no byte. py closed bare here
    (arch `-08-r` §3).
    """
    client, server = await _streams()
    try:
        client.write(b"\x00\x00\x00\x08only-fo")
        await client.drain()
        client._writer.write_eof()

        with pytest.raises(asyncio.IncompleteReadError) as caught:
            await server.readexactly(4)
            await server.readexactly(8)
        assert not isinstance(caught.value, TruncatedSessionError)
        assert server.close_received is False
    finally:
        client.close()
        server.close()


@pytest.mark.asyncio
async def test_a_transport_end_at_a_frame_boundary_is_a_session_truncation() -> None:
    """The control: a whole frame, then the transport ends. Nothing is owed."""
    client, server = await _streams()
    try:
        client.write(b"\x00\x00\x00\x02ok")
        await client.drain()
        client._writer.write_eof()

        assert await server.readexactly(6) == b"\x00\x00\x00\x02ok"
        with pytest.raises(TruncatedSessionError):
            await server.readexactly(4)
    finally:
        client.close()
        server.close()


@pytest.mark.asyncio
async def test_a_close_mid_frame_is_malformed() -> None:
    """The rule that needs the cursor.

    The sender puts **half a frame** in a `DATA` message and then a `CLOSE`.
    Both messages are individually well-formed and authenticate correctly —
    the only thing wrong is the frame stream they end, which is why a
    receiver without a boundary predicate accepts this and reports the
    damage later as a decode failure.
    """
    client, server = await _streams()
    try:
        # Write through the binding directly: `SessionStream.send_close`
        # refuses this on the sending side, which is the sender's half of the
        # same rule, and here we need the hostile peer.
        client._writer.write(
            client._binding.protect(
                encode_message(DATA, b"\x00\x00\x00\x08only-fo"),
            ),
        )
        client._writer.write(client._binding.protect(encode_message(CLOSE)))
        await client.drain()

        with pytest.raises(SessionTransportError, match="frame boundary"):
            await server.readexactly(64)
    finally:
        client.close()
        server.close()


@pytest.mark.asyncio
async def test_the_sender_refuses_to_close_mid_frame() -> None:
    """The sender's half: a half-written frame cannot be closed over."""
    client, server = await _streams()
    try:
        client.write(b"\x00\x00\x00\x08only-fo")
        await client.drain()
        with pytest.raises(SessionTransportError, match="frame boundary"):
            await client.send_close()
    finally:
        client.close()
        server.close()


@pytest.mark.asyncio
async def test_nothing_is_written_after_close_in_that_direction() -> None:
    client, server = await _streams()
    try:
        await client.send_close()
        with pytest.raises(SessionTransportError):
            client.write(b"\x00\x00\x00\x01x")
    finally:
        client.close()
        server.close()


@pytest.mark.asyncio
async def test_a_second_close_is_not_put_on_the_wire() -> None:
    """Idempotent, because a second `CLOSE` ends the session at the far end.

    A close path that can run twice — a `finally` plus an explicit shutdown,
    which is the ordinary shape — would otherwise turn an orderly close into
    *"anything after `CLOSE` in that direction"*.
    """
    client, server = await _streams()
    try:
        await client.send_close()
        await client.send_close()
        with pytest.raises(asyncio.IncompleteReadError):
            await server.readexactly(1)
        assert server.close_received is True
        # The second `CLOSE` would be the next message; there is none.
        assert server._reader.at_eof() or not server._buffer
    finally:
        client.close()
        server.close()


@pytest.mark.asyncio
async def test_an_empty_data_message_is_invisible_to_the_reader() -> None:
    """Well-formed, carries nothing, and must not look like end-of-stream.

    A reader that returned from `readexactly` on an empty `DATA` would hand
    its caller fewer bytes than it asked for, which every caller above reads
    as a truncated frame.
    """
    client, server = await _streams()
    try:
        client._writer.write(client._binding.protect(encode_message(DATA)))
        client.write(b"\x00\x00\x00\x02hi")
        await client.drain()
        assert await server.readexactly(6) == b"\x00\x00\x00\x02hi"
    finally:
        client.close()
        server.close()


@pytest.mark.asyncio
async def test_both_ends_closing_is_fully_closed() -> None:
    client, server = await _streams()
    try:
        await client.send_close()
        with pytest.raises(asyncio.IncompleteReadError):
            await server.readexactly(1)
        await server.send_close()
        with pytest.raises(asyncio.IncompleteReadError):
            await client.readexactly(1)
        assert client.fully_closed is True
        assert server.fully_closed is True
    finally:
        client.close()
        server.close()


# ---------------------------------------------------------------------------
# §4.10 (g) through the first frame, and §4.2's drain (`-42-A` DRAFT 6)
# ---------------------------------------------------------------------------

#: One `ecs` transport message's bytes around its body: `len16`, the type
#: byte and the 16-byte tag.
_ECS_MESSAGE_OVERHEAD = 2 + 1 + 16


def _frame(payload_len: int) -> bytes:
    return payload_len.to_bytes(4, "big") + b"x" * payload_len


@pytest.mark.asyncio
async def test_g_counts_the_first_frames_message_through_its_tag() -> None:
    """*"counting through the last byte of the session's first
    `authenticate` and the protection that follows it in the unit its
    binding reads whole"*: a message ending exactly at the bound passes,
    one byte more is past it. The tag is protection, so it counts
    (`-42-A` P4-c: the frame's last byte is inside (g), its message ends
    outside it)."""
    frame = _frame(100)
    message = len(frame) + _ECS_MESSAGE_OVERHEAD
    for budget, past in ((message, False), (message - 1, True)):
        client, server = await _streams()
        try:
            server.arm_pre_establishment_bound(budget)
            client.write(frame)
            await client.drain()
            assert await server.readexactly(len(frame)) == frame
            assert server.first_frame_past_bound() is past
            # Judged once: the session's first frame only.
            assert server.first_frame_past_bound() is False
        finally:
            client.close()
            server.close()


@pytest.mark.asyncio
async def test_g_counts_none_of_the_bytes_carried_after_the_first_frame() -> None:
    """*"… and none of the bytes that unit carries after it"*: a frame
    pipelined in the same message does not push the first one past (g)
    (`-42-A` P4-a: an accepted `authenticate` with 192 KiB behind it is
    answered)."""
    first, behind = _frame(100), _frame(5000)
    client, server = await _streams()
    try:
        server.arm_pre_establishment_bound(len(first) + _ECS_MESSAGE_OVERHEAD)
        client.write(first + behind)
        await client.drain()
        await server.readexactly(len(first))
        assert server.first_frame_past_bound() is False
    finally:
        client.close()
        server.close()


@pytest.mark.asyncio
async def test_g_reads_no_message_past_the_bound_while_the_frame_is_open() -> None:
    """A first frame still incomplete once the input is past (g) is ended
    before the next message is read, so the bound holds to (g) plus one
    transport message whatever length the frame declares (keystone
    K-02b-6: an `authenticate` carrying 96 KiB ends with no byte)."""
    client, server = await _streams()
    try:
        server.arm_pre_establishment_bound(1000)
        client.write(_frame(3 * LARGEST_DATA_BODY))
        await client.drain()
        with pytest.raises(PreEstablishmentBoundError):
            await server.readexactly(4 + 3 * LARGEST_DATA_BODY)
        assert server._raw_read <= 1000 + 2 + LARGEST_DATA_BODY + 1 + 16
    finally:
        client.close()
        server.close()


@pytest.mark.asyncio
async def test_the_drain_ends_at_the_initiators_close_assembling_no_frame() -> None:
    """§4.2's drain discards each transport message and assembles no frame,
    so a frame that declares 16 MiB and never finishes does not stop it;
    the initiator's `CLOSE` does — even mid-frame, which would otherwise be
    malformed (`-42-A` P4-b: the drain is not ended early)."""
    client, server = await _streams()
    try:
        client.write(_frame(16 * 1024 * 1024)[:3 * LARGEST_DATA_BODY])
        await client.drain()
        client._writer.write(client._binding.protect(encode_message(CLOSE)))
        await client._writer.drain()
        ended = await asyncio.wait_for(server.discard_until_end(), 5)
        assert ended == "the initiator's CLOSE"
        assert server.close_received is True
    finally:
        client.close()
        server.close()


@pytest.mark.asyncio
async def test_the_drain_ends_at_the_transport_end_and_at_a_malformed_message() -> None:
    client, server = await _streams()
    try:
        client.write(b"ab")
        await client.drain()
        client.close()
        assert await server.discard_until_end() == "transport end"
    finally:
        server.close()

    client, server = await _streams()
    try:
        client._writer.write(client._binding.protect(b"\x07"))
        await client._writer.drain()
        assert (
            await asyncio.wait_for(server.discard_until_end(), 5)
            == "a message §4.0 ends a session on"
        )
    finally:
        client.close()
        server.close()
