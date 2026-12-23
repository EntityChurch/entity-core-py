"""Layer S — the session's own transport messages, on every binding.

> ```
> plaintext = type (1 byte) ‖ body
> type      = 0x01 DATA   body = bytes of the §1.6 frame stream
>             0x02 CLOSE  body empty
> ```
> — core `0.8.3.26` §4.0 *Transport messages*

**This is the core's, not the binding's** (channel proposal §3, DRAFT 2, go
CH-1). A binding supplies only the *protection and delimiting* of each
message: `ecs` does it with `len16 ‖ ciphertext`, `tls13` with
`len16 ‖ plaintext` inside TLS application data. Everything in this module is
identical under both.

.. rubric:: Why the close moved into the core, which is the load-bearing part

> *"The authenticated end of a direction is the core's `CLOSE` message,
> never the binding's own close signal. A direction that ends without a
> received `CLOSE` was truncated, whatever the binding reports."*

go's TLS stack reports a TCP end at a record boundary with no `close_notify`
as the same clean end of stream it reports after one, so **a Go peer cannot
tell truncation from a clean close** — and *a contract property that a major
stack cannot observe is not a property*. Putting the end-marker in the core
makes truncation one rule over every binding and needs nothing from a binding
beyond confidentiality, integrity and order. For `ecs` this is a move, not a
change: the bytes are identical.

.. rubric:: The frame-boundary rule needs a parser, and that is deliberate

*"a `CLOSE` … not on a frame boundary"* is malformed. Deciding that needs to
know whether the frame stream is mid-frame, which needs the 4-byte length
prefixes — so :class:`FrameStreamCursor` tracks exactly those and nothing
else. It is the one piece of §1.6 this layer knows, and it is here because
the alternative is a receiver that accepts a `CLOSE` splitting a frame in
half and then reports the truncation as a decode error one layer up, naming
the wrong cause.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Protocol

__all__ = [
    "CLOSE",
    "DATA",
    "FrameStreamCursor",
    "PreEstablishmentBoundError",
    "SESSION_DRAIN_DEADLINE_S",
    "SessionStream",
    "SessionTransportError",
    "TruncatedSessionError",
    "decode_message",
    "encode_message",
]

DATA = 0x01
CLOSE = 0x02

#: §4.0 *Close*: *"A drain MAY be cut off after a declared deadline
#: (RECOMMENDED 30 s)"*. The one deadline for the drain of an established
#: session at either end — `Peer.drain` at the end that accepted it,
#: `Connection.drain` at the end that dialed it — which may still owe answers
#: to admitted requests. go's `drainDeadline` is the same.
SESSION_DRAIN_DEADLINE_S = 30.0

#: §1.6: `Frame := [4 bytes: length (big-endian)] [length bytes: payload]`.
_LENGTH_PREFIX = 4


class SessionTransportError(Exception):
    """A malformed transport message.

    > *"A message that fails to decrypt or is malformed — an unknown type, a
    > `CLOSE` with a body or not on a frame boundary, anything after `CLOSE`
    > in that direction — **ends the session with no byte sent**: nothing
    > the receiver could send would be authenticated as an answer."*

    The disposition is the same for every member, which is why one exception
    type is right here: a caller that had to tell them apart would be
    choosing between answers it is not allowed to send.
    """


class TruncatedSessionError(SessionTransportError):
    """The transport ended without a received `CLOSE` in this direction.

    Outstanding requests fail as `connection_broken` (§6.12) with their
    **outcome unknown** — which is a different thing from
    `503 session_closing` or from being outstanding at a received `CLOSE`,
    both of which mean *not admitted*. A caller that collapses the two
    resends a request whose first attempt may have run.
    """


class PreEstablishmentBoundError(SessionTransportError):
    """§4.10 (g): the session's first frame is still incomplete and the
    input is already past the bytes allowed before establishment.

    A :class:`SessionTransportError`, because the disposition is the same:
    the session ends with no byte.
    """


class ChannelBinding(Protocol):
    """What layer S needs of a binding, and nothing more.

    Two methods and **one declared number**. That this interface is this
    small is the whole claim of the channel proposal: *"the inner protocol
    does not depend on the technology of the secure channel."* A binding that
    needed a third *method* here would be one that had leaked upward — the
    number is different in kind, and the proposal names it in the binding's
    own declaration list (§3: *"the largest `DATA` body that leaves"*),
    because `ecs` declares 65,518 and `tls13` declares 65,534.
    """

    def protect(self, plaintext: bytes) -> bytes:
        """One transport message out, delimited and protected."""
        ...

    def unprotect(self, ciphertext: bytes) -> bytes:
        """The plaintext of one received, delimited message body."""
        ...

    @property
    def largest_data_body(self) -> int:
        """The most frame-stream bytes this binding puts in one `DATA`."""
        ...


def encode_message(message_type: int, body: bytes = b"") -> bytes:
    """`type ‖ body`."""
    if message_type not in (DATA, CLOSE):
        raise SessionTransportError(f"unknown message type {message_type:#04x}")
    if message_type == CLOSE and body:
        raise SessionTransportError("a `CLOSE` carries no body")
    return bytes([message_type]) + body


def decode_message(plaintext: bytes) -> tuple[int, bytes]:
    """`(type, body)`, with §4.0's malformed-message rules except the
    frame-boundary one — that needs the direction's cursor, so
    :class:`SessionStream` applies it.

    **A `DATA` message with an empty body is well-formed** and is stated
    separately in §4.0 because it is the one shape that looks like a defect
    and is not: a sender may legitimately have nothing to add to the frame
    stream yet.
    """
    if not plaintext:
        raise SessionTransportError("a transport message carries no type byte")
    message_type = plaintext[0]
    body = bytes(plaintext[1:])
    if message_type not in (DATA, CLOSE):
        raise SessionTransportError(f"unknown message type {message_type:#04x}")
    if message_type == CLOSE and body:
        raise SessionTransportError("a `CLOSE` carries no body")
    return message_type, body


@dataclass
class FrameStreamCursor:
    """Whether the §1.6 frame stream is at a frame boundary.

    Counts the 4-byte length prefixes and the payloads they declare, and
    nothing else — it never decodes a frame. A boundary is *"the last byte
    delivered completed a frame"*, which is the state a `CLOSE` is allowed to
    arrive in.
    """

    #: Bytes still owed to complete the current element.
    _need: int = _LENGTH_PREFIX
    #: True while `_need` counts a length prefix rather than a payload.
    _in_prefix: bool = True
    _prefix: bytearray = field(default_factory=bytearray)

    @property
    def at_boundary(self) -> bool:
        return self._in_prefix and self._need == _LENGTH_PREFIX

    def advance(self, data: bytes) -> None:
        """Account for `data` arriving in the frame stream."""
        for byte in data:
            if self._in_prefix:
                self._prefix.append(byte)
                self._need -= 1
                if self._need == 0:
                    length = int.from_bytes(self._prefix, "big")
                    self._prefix.clear()
                    if length == 0:
                        # §1.6 admits no empty frame; the framing layer
                        # refuses it. The cursor stays at a boundary so the
                        # refusal is reported there rather than as a
                        # phantom mid-frame `CLOSE`.
                        self._need = _LENGTH_PREFIX
                    else:
                        self._in_prefix = False
                        self._need = length
            else:
                self._need -= 1
                if self._need == 0:
                    self._in_prefix = True
                    self._need = _LENGTH_PREFIX


class SessionStream:
    """A `StreamReader`/`StreamWriter` pair over a channel binding.

    **The point of this class is what it does NOT change.** `send_envelope`
    and `recv_envelope` take a reader and a writer and know nothing about the
    session; handed one of these they carry the §1.6 frame stream inside
    `DATA` messages without a line of their own changing, which is what
    *"keep everything above the channel ignorant of which channel it is"*
    means in practice.

    It also owns the close/drain state for its direction, because that is
    where the information is: the reader sees the `CLOSE` and the end of
    stream, and only here can the two be told apart.
    """

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        binding: ChannelBinding,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._binding = binding
        self._buffer = bytearray()
        self._inbound = FrameStreamCursor()
        self._outbound = FrameStreamCursor()
        self._close_received = False
        self._close_sent = False
        self._eof = False
        self._write_lock = asyncio.Lock()
        #: Transport bytes this stream has read: each message's `len16` and
        #: its protected body. §4.10 (g)'s accountant past the handshake.
        self._raw_read = 0
        #: What is left of (g) once the channel's handshake is spent, while
        #: the session's first frame is being read; ``None`` otherwise.
        self._pre_establishment_budget: int | None = None

    # -- state -------------------------------------------------------------

    @property
    def close_received(self) -> bool:
        return self._close_received

    @property
    def close_sent(self) -> bool:
        return self._close_sent

    @property
    def fully_closed(self) -> bool:
        """*"The transport ends after a peer has sent and received `CLOSE`."*"""
        return self._close_sent and self._close_received

    # -- §4.10 (g) ---------------------------------------------------------

    def arm_pre_establishment_bound(self, remaining: int) -> None:
        """Count the session's first frame toward §4.10 (g).

        ``remaining`` is the bound less the channel handshake's bytes, which
        the handshake reader has already charged.
        """
        self._pre_establishment_budget = remaining

    def first_frame_past_bound(self) -> bool:
        """Judge (g) on the first frame just read, and stop counting.

        > *"counting through the last byte of the session's first
        > `authenticate` and the protection that follows it in the unit its
        > binding reads whole (§4.0), and none of the bytes that unit carries
        > after it"* — core §4.10 (g), `-42-A` DRAFT 6.

        The unit here is the transport message (`ecs`: `len16`, ciphertext
        and tag; `plain`: `len16` and message). Every transport byte read so
        far, less the plaintext still buffered past the frame, is exactly
        that count: the frame's own message is read whole and nothing past
        it is, because :meth:`_fill` reads one message at a time and only
        while the frame is incomplete.
        """
        budget, self._pre_establishment_budget = self._pre_establishment_budget, None
        if budget is None:
            return False
        return self._raw_read - len(self._buffer) > budget

    def get_extra_info(self, name: str, default=None):
        """Pass-through, so a caller can still read the peer's address.

        The transport is the binding's business, not the session's — but
        `_peername_of(writer)` is EXTENSION-NETWORK §6.7.1's observed source
        and it is read at accept, before any of this exists in the inbound
        direction. Forwarding it keeps that one fact reachable without
        handing anything above the channel a transport handle.
        """
        return self._writer.get_extra_info(name, default)

    # -- the writer surface ------------------------------------------------

    def write(self, data: bytes) -> None:
        """Frame-stream bytes out, split across as many `DATA` messages as
        the binding's largest body needs.

        ⛔ **This wrote ONE `DATA` per call and refused anything larger, and
        that was wrong in a way only a big response finds.** §4.0 says a
        `DATA` body is *"bytes of the §1.6 frame stream"* — a **stream**,
        whose frames run to ~4 GiB on a 4-byte prefix — while `ecs` can carry
        65,518 of them per message. So a frame **must** be allowed to span
        messages, and §4.0's own *"a `CLOSE` … not on a frame boundary"* rule
        only has meaning because they do not line up.
        The old docstring argued that a silent split is
        *"indistinguishable from a sender that lost interest halfway"*; §4.0
        answers exactly that, and names the remedy: a direction that ends
        with no `CLOSE` was **truncated**.
        **Measured cost of the refusal**: against go's validator the first
        chunked `host/filesystem` write produced a 66,285-byte message, the
        binding raised, the handler task died, and the main session went with
        it — 494 checks failed, ~450 of them cascades reading *"use of closed
        network connection"*.
        """
        if self._close_sent:
            raise SessionTransportError(
                "nothing is written after `CLOSE` in this direction (§4.0)",
            )
        self._outbound.advance(data)
        body_max = self._binding.largest_data_body
        if not data:
            # *"A `DATA` message with an empty body is well-formed"* — and a
            # `range` over an empty slice would write nothing at all, which
            # is a different thing on the wire from an empty message.
            self._writer.write(self._binding.protect(encode_message(DATA, b"")))
            return
        for start in range(0, len(data), body_max):
            self._writer.write(
                self._binding.protect(
                    encode_message(DATA, data[start:start + body_max]),
                ),
            )

    async def drain(self) -> None:
        await self._writer.drain()

    async def send_close(self) -> None:
        """`CLOSE` — this direction only.

        > *"(2) When it holds no admitted, unanswered request, it sends
        > `CLOSE`, which closes its direction only; afterwards it reads and
        > discards every EXECUTE without admitting it."*

        Idempotent: a second `CLOSE` would be *"anything after `CLOSE` in
        that direction"* at the far end, which ends the session — so a
        close path that can run twice must not put two on the wire.
        """
        if self._close_sent:
            return
        if not self._outbound.at_boundary:
            raise SessionTransportError(
                "a `CLOSE` must sit on a frame boundary, and this direction "
                "is mid-frame (§4.0)",
            )
        self._close_sent = True
        async with self._write_lock:
            self._writer.write(self._binding.protect(encode_message(CLOSE)))
            await self._writer.drain()

    # -- the reader surface ------------------------------------------------

    async def readexactly(self, count: int) -> bytes:
        """`count` frame-stream bytes, reading `DATA` messages as needed.

        Raises:
            asyncio.IncompleteReadError: on a **clean** end of the frame
                stream — a received `CLOSE` with nothing buffered. That is
                the signature `recv_envelope` already treats as *"the peer
                hung up cleanly between frames"*, so the existing
                pre-admission accounting is unchanged.
            TruncatedSessionError: on an end of stream with no `CLOSE`, **at a
                frame boundary**. Mid-frame the same end is §4.11's *truncated
                frame* (*"one the transport ended mid-frame"*), owed a
                best-effort coded `400 invalid_request`, so it is reported as
                a short read, which `recv_envelope` makes a
                `FrameTruncatedError`. A frame cut by a `CLOSE` is §4.0's
                malformed message instead (`_fill`). This raised
                `TruncatedSessionError` mid-frame too until 2026-12-08, and the
                serve loop closed bare (arch `-08-r` §3, a2-end).
        """
        while len(self._buffer) < count:
            try:
                filled = await self._fill()
            except TruncatedSessionError as exc:
                if self._inbound.at_boundary:
                    raise
                partial = bytes(self._buffer)
                self._buffer.clear()
                raise asyncio.IncompleteReadError(partial, count) from exc
            if not filled:
                if len(self._buffer) == 0:
                    raise asyncio.IncompleteReadError(b"", count)
                partial = bytes(self._buffer)
                self._buffer.clear()
                raise asyncio.IncompleteReadError(partial, count)
        out = bytes(self._buffer[:count])
        del self._buffer[:count]
        return out

    async def read(self, count: int = -1) -> bytes:
        """Best-effort read, for callers that tolerate a short result."""
        if count < 0:
            while await self._fill():
                pass
            out = bytes(self._buffer)
            self._buffer.clear()
            return out
        if not self._buffer and not await self._fill():
            return b""
        take = min(count, len(self._buffer))
        out = bytes(self._buffer[:take])
        del self._buffer[:take]
        return out

    async def _fill(self) -> bool:
        """Read one transport message into the buffer. False at end of data.

        This is where every §4.0 malformed-message rule lands, and where
        `CLOSE` and truncation are told apart.
        """
        while True:
            if self._close_received:
                return False
            if (
                self._pre_establishment_budget is not None
                and self._raw_read > self._pre_establishment_budget
            ):
                # The first frame needs another message, so its last byte
                # lies past everything read so far — already past (g).
                # Raised BEFORE the read, so the bound holds to (g) plus
                # one transport message.
                raise PreEstablishmentBoundError(
                    "the session's first frame runs past the bytes allowed "
                    "before establishment (§4.10 (g)); closing with no byte",
                )
            try:
                header = await self._reader.readexactly(2)
            except asyncio.IncompleteReadError as exc:
                self._eof = True
                if exc.partial:
                    raise TruncatedSessionError(
                        "the transport ended inside a transport message's "
                        "length prefix",
                    ) from exc
                raise TruncatedSessionError(
                    "the transport ended without a received `CLOSE`, so this "
                    "direction was truncated (§4.0 *Close* (4)); outstanding "
                    "requests fail as `connection_broken` with their outcome "
                    "unknown",
                ) from exc
            length = int.from_bytes(header, "big")
            try:
                ciphertext = await self._reader.readexactly(length)
            except asyncio.IncompleteReadError as exc:
                self._eof = True
                raise TruncatedSessionError(
                    f"the transport ended {length - len(exc.partial)} bytes "
                    f"into a transport message",
                ) from exc
            self._raw_read += 2 + length

            plaintext = self._binding.unprotect(ciphertext)
            message_type, body = decode_message(plaintext)

            if message_type == CLOSE:
                if not self._inbound.at_boundary:
                    raise SessionTransportError(
                        "a received `CLOSE` was not on a frame boundary, so "
                        "the frame stream it ends is incomplete (§4.0)",
                    )
                self._close_received = True
                return False

            self._inbound.advance(body)
            if body:
                self._buffer += body
                return True
            # A `DATA` with an empty body is well-formed and carries nothing.
            # Looping rather than returning keeps it invisible to the caller,
            # which is the only behaviour that cannot be used as a
            # readexactly-returns-nothing surprise.

    async def discard_until_end(self) -> str:
        """§4.2's drain after a refused `authenticate`; returns why it ended.

        > *"it sends `CLOSE`, then drains, discarding each transport message
        > as it reads it and assembling no frame. … it ends at the
        > initiator's `CLOSE`, at the transport's end, at a message §4.0
        > ends a session on, at the drain deadline (§4.0), or when §4.10(e)
        > drops the session, and at nothing else."* — `-42-A` DRAFT 6 §4.2

        The deadline and (e) are the caller's (a cancellation). No frame is
        assembled, so neither (g) nor the frame-size bound ends it, and a
        `CLOSE` ends it whether or not it sits on a frame boundary: both
        readings are an end here.
        """
        self._buffer.clear()
        self._pre_establishment_budget = None
        while not self._close_received:
            try:
                header = await self._reader.readexactly(2)
                ciphertext = await self._reader.readexactly(
                    int.from_bytes(header, "big"),
                )
            except asyncio.IncompleteReadError:
                self._eof = True
                return "transport end"
            try:
                message_type, _ = decode_message(
                    self._binding.unprotect(ciphertext),
                )
            except Exception:  # noqa: BLE001 — undecryptable or malformed
                return "a message §4.0 ends a session on"
            if message_type == CLOSE:
                self._close_received = True
        return "the initiator's CLOSE"

    # -- shutdown ----------------------------------------------------------

    def is_closing(self) -> bool:
        """`StreamWriter.is_closing`, forwarded.

        ⚠ **A transport that is closing is NOT a closed session**, and the
        two are deliberately separate predicates here: `fully_closed` is
        §4.0's *"sent and received `CLOSE`"*, and this is the socket. A close
        path that read this as the session's state would treat a truncation
        as an orderly close, which is the one distinction §4.0 moved into the
        core to protect.
        """
        return self._writer.is_closing()

    def close(self) -> None:
        self._writer.close()

    def end_now(self) -> None:
        """End the transport now, whether or not the far end reads.

        ⛔ **`close()` cannot end a session whose counterparty stops
        reading.** asyncio's close FLUSHES: with bytes still unsent it waits
        for them, so a `drain()` blocked on an initiator that never reads
        stays blocked, and the deadline that called `close()` ended nothing
        (go `ROUTING-2026-12-03-a-…` P-03a-1). So: close, and abort if
        anything is still unsent — an orderly end when the bytes are out, a
        reset when they never will be.
        """
        self._writer.close()
        transport = self._writer.transport
        if transport is not None and transport.get_write_buffer_size():
            transport.abort()

    async def wait_closed(self) -> None:
        try:
            await self._writer.wait_closed()
        except Exception:  # noqa: BLE001 — a close races a reset by nature
            pass
