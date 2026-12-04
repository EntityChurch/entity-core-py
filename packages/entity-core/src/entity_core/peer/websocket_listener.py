"""A WebSocket listener carrying `ecs` — `EXTENSION-NETWORK` §6.5.2b.

Post-`0.8.3.30` B §3 item 2, **a SHOULD**: *"A peer that wants browser dialers
SHOULD accept `ecs` over a WebSocket. A browser on a secure page reaches it
only over `wss://`, with a certificate the browser trusts. That certificate is
a deployment property this document cannot require."*

⚠ **It was a MUST in DRAFT 1 and 2 and is not one now**, and the reason is
worth carrying because it is about what a MUST buys: *"a MUST does not deliver
what it was for. The reference build's floor listener publishes `ws://`, and a
browser on an `https` page refuses it as mixed content."* So the listener here
is built and on by default — the row exists in the cohort's oracle and the
cost is a day — but a peer without it is **conformant**, and this file is not a
floor obligation.

.. rubric:: Why it is written by hand

DRAFT 3 prices this at *"a second listener, an HTTP upgrade parser in front of
the stream (more attack surface), and a certificate"*, and names the stacks:
*"go and rust already ship one, and py has none."* This repo takes no
dependency it does not need, so the server half of RFC 6455 is here: the
upgrade handshake and binary frames, server and dialer. **No extensions, no
permessage-deflate, no text frames, no subprotocol negotiation.** What a dialer
may send is bounded by §6.5.2b, and everything outside it is refused rather
than tolerated.

.. rubric:: §3a's three sentences, which the reference build found missing

1. **This is NOT the stream-transport listener.** A byte stream on the stream
   port that does not open with a Flight 1 — *"an HTTP request line
   included"* — is still closed with no byte (S-1/K-1). The reference build
   tried the same port and its own gate refused it. So this binds its own
   port.
2. **Where the address goes:** a `websocket` profile at
   `system/peer/transport/{peer_id_hex}/{profile-id}`, where `{peer_id_hex}`
   is the hex of the identity entity's content hash.
3. **No unspecified host.** *"A published address names a host a dialer can
   reach. An unspecified address (`0.0.0.0`, `::`) is never published."*

.. rubric:: What is inside the frames

> *"`websocket` … **does** reuse the `ENTITY-CORE-PROTOCOL` §1.6 prefix per its
> explicit v7.13 blessing — that reuse is stated, not a default."*

So the payloads concatenate into **the same byte stream a TCP connection
carries**: the `ecs` flights, then the session's transport messages, each with
§1.6's length prefix where §1.6 applies. A reader therefore cannot treat one
WebSocket message as one protocol message on receipt — it feeds the bytes to
the ordinary stream reader. ⚠ **On the SEND side one message per flight
element or transport message**, which is what a browser implementation expects
and what the cohort's oracle writes; the asymmetry is deliberate and is the
same shape as reading a TCP stream while writing whole frames.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import struct
from collections.abc import Awaitable, Callable
from typing import Any

logger = logging.getLogger(__name__)

__all__ = ["WebSocketListener", "WS_READ_LIMIT", "open_websocket_stream"]

#: RFC 6455 §1.3's handshake constant.
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

#: The read limit `EXTENSION-NETWORK` §6.5.2b carries: 65,537 bytes. One more
#: than the `ecs` binding's own message ceiling, which is what makes an
#: over-length frame a refusal rather than a truncation.
WS_READ_LIMIT = 65_537

#: RFC 6455 opcodes. Only three are accepted: a binary frame carries the
#: stream, and ping/close keep the socket honest. **A TEXT frame is refused** —
#: §6.5.2b carries ECF bytes, and a text frame would mean a dialer had encoded
#: them some other way.
_OP_CONTINUATION = 0x0
_OP_TEXT = 0x1
_OP_BINARY = 0x2
_OP_CLOSE = 0x8
_OP_PING = 0x9
_OP_PONG = 0xA


class _ProtocolError(Exception):
    """A frame outside what §6.5.2b admits. The socket closes."""


class WebSocketStreamReader:
    """An `asyncio.StreamReader`-shaped view of a WebSocket's binary payloads.

    The peer's accept path takes a reader and a writer and does not care what
    is underneath, which is the whole reason this adapter exists rather than a
    second copy of the serve loop: *"the same stream inside it as TCP."*

    ⚠ **Only the three methods the accept path uses are implemented**
    (`readexactly`, `read`, `at_eof`), and an unimplemented one raises rather
    than returning something plausible. A partial duck-type that silently
    answers the wrong thing is worse than a missing attribute.
    """

    def __init__(self, conn: _WebSocketConnection) -> None:
        self._conn = conn
        self._buffer = bytearray()
        self._eof = False

    async def _fill(self) -> None:
        payload = await self._conn.read_message()
        if payload is None:
            self._eof = True
            return
        self._buffer.extend(payload)

    async def readexactly(self, n: int) -> bytes:
        while len(self._buffer) < n:
            if self._eof:
                raise asyncio.IncompleteReadError(bytes(self._buffer), n)
            await self._fill()
            if self._eof and len(self._buffer) < n:
                raise asyncio.IncompleteReadError(bytes(self._buffer), n)
        out = bytes(self._buffer[:n])
        del self._buffer[:n]
        return out

    async def read(self, n: int = -1) -> bytes:
        if not self._buffer and not self._eof:
            await self._fill()
        if n < 0 or n >= len(self._buffer):
            out = bytes(self._buffer)
            self._buffer.clear()
            return out
        out = bytes(self._buffer[:n])
        del self._buffer[:n]
        return out

    def at_eof(self) -> bool:
        return self._eof and not self._buffer


class WebSocketStreamWriter:
    """An `asyncio.StreamWriter`-shaped view that emits one binary frame per
    :meth:`write`.

    ⭐ **One frame per write is what makes *"one binary WebSocket message per
    flight element or transport message"* true**, and it is true only because
    every caller in this tree writes a whole element in one `write()`. That is
    an invariant of the senders, not of this class, so it is asserted where it
    can be: `tests/integration/test_websocket_listener.py` reads the frames a
    real handshake produces and counts them.
    """

    def __init__(self, conn: _WebSocketConnection) -> None:
        self._conn = conn
        self._closing = False

    def write(self, data: bytes) -> None:
        if not data or self._closing:
            return
        self._conn.queue_binary(bytes(data))

    async def drain(self) -> None:
        await self._conn.flush()

    def close(self) -> None:
        self._closing = True
        self._conn.close()

    async def wait_closed(self) -> None:
        await self._conn.wait_closed()

    def is_closing(self) -> bool:
        return self._closing or self._conn.is_closing()

    def get_extra_info(self, name: str, default: Any = None) -> Any:
        return self._conn.get_extra_info(name, default)


class _WebSocketConnection:
    """One accepted WebSocket: the handshake, then frames in both directions."""

    def __init__(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._closed = False

    # -- handshake ------------------------------------------------------

    async def handshake(self) -> bool:
        """RFC 6455 §4.2.2's server handshake. ``False`` closes the socket.

        ⚠ **Refused rather than tolerated:** a request line that is not `GET`,
        a missing or non-16-byte `Sec-WebSocket-Key`, a `Sec-WebSocket-Version`
        that is not 13, or headers over the cap. Each would be a dialer this
        listener cannot speak to, and answering it anyway is how an upgrade
        parser becomes the attack surface DRAFT 3 priced.
        """
        try:
            request_line = await asyncio.wait_for(
                self._reader.readline(), timeout=10.0,
            )
        except TimeoutError:
            return False
        if not request_line.startswith(b"GET "):
            return False

        headers: dict[str, str] = {}
        for _ in range(64):  # a bounded header block; 64 is well past any dialer
            line = await asyncio.wait_for(self._reader.readline(), timeout=10.0)
            if line in (b"\r\n", b"\n", b""):
                break
            name, _, value = line.decode("latin-1").partition(":")
            headers[name.strip().lower()] = value.strip()
        else:
            return False

        if "websocket" not in headers.get("upgrade", "").lower():
            return False
        if "upgrade" not in headers.get("connection", "").lower():
            return False
        if headers.get("sec-websocket-version") != "13":
            return False
        key = headers.get("sec-websocket-key", "")
        try:
            if len(base64.b64decode(key, validate=True)) != 16:
                return False
        except Exception:
            return False

        accept = base64.b64encode(
            hashlib.sha1((key + _WS_GUID).encode("ascii")).digest(),
        ).decode("ascii")
        self._writer.write(
            b"HTTP/1.1 101 Switching Protocols\r\n"
            b"Upgrade: websocket\r\n"
            b"Connection: Upgrade\r\n"
            b"Sec-WebSocket-Accept: " + accept.encode("ascii") + b"\r\n\r\n"
        )
        await self._writer.drain()
        return True

    # -- frames ---------------------------------------------------------

    async def read_message(self) -> bytes | None:
        """The next binary message's payload, or ``None`` at close.

        Handles fragmentation (a binary frame followed by continuations) and
        answers a ping. ⚠ **A TEXT frame is a protocol error**: §6.5.2b
        carries ECF bytes, so text means the dialer encoded them some other
        way and the stream underneath would not parse.
        """
        payload = bytearray()
        expecting_continuation = False
        while True:
            try:
                frame = await self._read_frame()
            except (_ProtocolError, asyncio.IncompleteReadError, ConnectionError):
                self.close()
                return None
            if frame is None:
                return None
            fin, opcode, data = frame

            if opcode == _OP_CLOSE:
                self.close()
                return None
            if opcode == _OP_PING:
                self._write_frame(_OP_PONG, data)
                await self.flush()
                continue
            if opcode == _OP_PONG:
                continue
            if opcode == _OP_TEXT:
                logger.debug("websocket: a TEXT frame is not an ECF stream")
                self.close()
                return None
            if opcode == _OP_CONTINUATION and not expecting_continuation:
                self.close()
                return None
            if opcode == _OP_BINARY and expecting_continuation:
                self.close()
                return None

            payload.extend(data)
            if len(payload) > WS_READ_LIMIT:
                logger.debug(
                    "websocket: message over the §6.5.2b read limit (%d)",
                    WS_READ_LIMIT,
                )
                self.close()
                return None
            if fin:
                return bytes(payload)
            expecting_continuation = True

    async def _read_frame(self) -> tuple[bool, int, bytes] | None:
        header = await self._reader.readexactly(2)
        fin = bool(header[0] & 0x80)
        if header[0] & 0x70:
            raise _ProtocolError("RSV bits set; no extension is negotiated")
        opcode = header[0] & 0x0F
        masked = bool(header[1] & 0x80)
        length = header[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", await self._reader.readexactly(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", await self._reader.readexactly(8))[0]
        if length > WS_READ_LIMIT:
            raise _ProtocolError(f"frame of {length} bytes over the read limit")
        if not masked:
            # RFC 6455 §5.1: a client-to-server frame MUST be masked. An
            # unmasked one is a dialer that is not a WebSocket client.
            raise _ProtocolError("a client frame must be masked")
        mask = await self._reader.readexactly(4)
        data = bytearray(await self._reader.readexactly(length))
        for i in range(length):
            data[i] ^= mask[i & 3]
        return fin, opcode, bytes(data)

    def queue_binary(self, data: bytes) -> None:
        self._write_frame(_OP_BINARY, data)

    def _write_frame(self, opcode: int, data: bytes) -> None:
        if self._closed:
            return
        header = bytearray([0x80 | opcode])
        length = len(data)
        # Server-to-client frames are never masked (RFC 6455 §5.1).
        if length < 126:
            header.append(length)
        elif length < (1 << 16):
            header.append(126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(127)
            header.extend(struct.pack("!Q", length))
        self._writer.write(bytes(header) + data)

    async def flush(self) -> None:
        if self._closed:
            return
        try:
            await self._writer.drain()
        except (ConnectionError, RuntimeError):
            self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._writer.close()
        except Exception:  # pragma: no cover
            pass

    async def wait_closed(self) -> None:
        try:
            await self._writer.wait_closed()
        except Exception:  # pragma: no cover
            pass

    def is_closing(self) -> bool:
        return self._closed

    def get_extra_info(self, name: str, default: Any = None) -> Any:
        return self._writer.get_extra_info(name, default)


class WebSocketListener:
    """A second listener that hands accepted sockets to the peer's accept path.

    ⛔ **Its own port, by §3a item 1.** A byte stream on the stream port that
    does not open with a Flight 1 — an HTTP request line included — is closed
    with no byte, so the upgrade could never complete there. The reference
    build tried one port and its own gate refused it; binding separately is
    one way of several, and it is the one with no new rule in it.
    """

    def __init__(
        self,
        peer: Any,
        *,
        advertised_url: str | None = None,
        profile_id: str = "primary-websocket",
        url_path: str = "/ws",
    ) -> None:
        self.peer = peer
        self.advertised_url = advertised_url
        self.profile_id = profile_id
        self.url_path = url_path
        self.host: str | None = None
        self.port: int | None = None
        self._server: asyncio.AbstractServer | None = None

    async def start(self, host: str = "127.0.0.1", port: int = 0) -> None:
        """Bind, then publish the profile.

        ``port=0`` takes an ephemeral port, which is the default: a second
        fixed port is a deployment decision and a collision this peer cannot
        resolve, and the published profile carries whatever was bound.
        """
        self._server = await asyncio.start_server(self._accept, host, port)
        sockets = self._server.sockets or []
        bound = sockets[0].getsockname() if sockets else (host, port)
        self.host, self.port = bound[0], bound[1]
        self._publish()
        logger.info(
            "WebSocket listener on ws://%s:%s%s (ecs)",
            self.host, self.port, self.url_path,
        )

    def _publish(self) -> None:
        """§3a item 2, and item 3's refusal.

        ⛔ **An unspecified bind address is NOT published.** *"A published
        address names a host a dialer can reach. An unspecified address
        (`0.0.0.0`, `::`) is never published."* A profile naming `0.0.0.0` is
        worse than no profile: a dialer reads it, tries it, and fails, having
        been told where to go.
        """
        url = self.advertised_url
        if url is None:
            host = self.host or ""
            if host in ("0.0.0.0", "::", "", "[::]"):  # noqa: S104 — the refusal
                logger.info(
                    "WebSocket listener bound to the unspecified address %r, so "
                    "no `websocket` profile is published (post-0.8.3.30 B §3a "
                    "item 3). Pass `advertised_url` to publish a reachable one.",
                    host,
                )
                return
            if ":" in host:  # an IPv6 literal needs brackets in a URL
                host = f"[{host}]"
            url = f"ws://{host}:{self.port}{self.url_path}"
        self.peer._publish_websocket_profile(
            self.peer.peer_id,
            url,
            public_key=self.peer.keypair.public_key_bytes(),
            profile_id=self.profile_id,
        )

    async def _accept(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
    ) -> None:
        conn = _WebSocketConnection(reader, writer)
        try:
            if not await conn.handshake():
                conn.close()
                await conn.wait_closed()
                return
        except (ConnectionError, asyncio.IncompleteReadError, TimeoutError):
            conn.close()
            return

        # ⭐ **The peer's own accept path, unchanged.** Everything above the
        # transport — the `ecs` flights, the connect handshake, the session,
        # dispatch — is the same code the TCP listener runs, which is what
        # *"the same stream inside it as TCP"* means operationally. A second
        # serve loop here would be a second place for the handshake to drift.
        handle: Callable[..., Awaitable[None]] = self.peer._handle_connection
        try:
            await handle(
                WebSocketStreamReader(conn), WebSocketStreamWriter(conn),
            )
        finally:
            conn.close()

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:  # pragma: no cover
                pass
            self._server = None


# ---------------------------------------------------------------------------
# The dialer half
# ---------------------------------------------------------------------------


class _ClientConnection(_WebSocketConnection):
    """The same frame codec, with the two RFC 6455 asymmetries reversed.

    A client **masks** what it sends and receives **unmasked** frames. Written
    as a subclass of the server connection rather than a second codec, because
    the parts that would drift are the length encoding and the fragmentation
    rules, and those are identical in both directions.
    """

    def _write_frame(self, opcode: int, data: bytes) -> None:
        if self._closed:
            return
        import os

        header = bytearray([0x80 | opcode, 0x80])
        length = len(data)
        if length < 126:
            header[1] |= length
        elif length < (1 << 16):
            header[1] |= 126
            header.extend(struct.pack("!H", length))
        else:
            header[1] |= 127
            header.extend(struct.pack("!Q", length))
        mask = os.urandom(4)
        header.extend(mask)
        masked = bytearray(data)
        for i in range(length):
            masked[i] ^= mask[i & 3]
        self._writer.write(bytes(header) + bytes(masked))

    async def _read_frame(self) -> tuple[bool, int, bytes] | None:
        header = await self._reader.readexactly(2)
        fin = bool(header[0] & 0x80)
        if header[0] & 0x70:
            raise _ProtocolError("RSV bits set; no extension is negotiated")
        opcode = header[0] & 0x0F
        if header[1] & 0x80:
            raise _ProtocolError("a server frame must not be masked")
        length = header[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", await self._reader.readexactly(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", await self._reader.readexactly(8))[0]
        if length > WS_READ_LIMIT:
            raise _ProtocolError(f"frame of {length} bytes over the read limit")
        return fin, opcode, await self._reader.readexactly(length)

    async def client_handshake(self, host: str, port: int, path: str) -> None:
        import os

        key = base64.b64encode(os.urandom(16)).decode("ascii")
        self._writer.write(
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n".encode("latin-1")
        )
        await self._writer.drain()
        status = await self._reader.readline()
        if b"101" not in status:
            raise ConnectionError(
                f"the WebSocket upgrade was refused: {status!r}"
            )
        expected = base64.b64encode(
            hashlib.sha1((key + _WS_GUID).encode("ascii")).digest(),
        ).decode("ascii")
        accept = None
        for _ in range(64):
            line = await self._reader.readline()
            if line in (b"\r\n", b"\n", b""):
                break
            name, _, value = line.decode("latin-1").partition(":")
            if name.strip().lower() == "sec-websocket-accept":
                accept = value.strip()
        # ⚠ **The accept value IS checked.** RFC 6455 §4.1 makes it the one
        # thing proving the responder understood the upgrade rather than
        # echoing a 101 from a cache or a proxy; skipping it is how a dialer
        # ends up feeding ECF bytes to something that is not a peer.
        if accept != expected:
            raise ConnectionError(
                "the WebSocket upgrade's `Sec-WebSocket-Accept` does not "
                "match the key offered"
            )


async def open_websocket_stream(
    host: str, port: int, path: str = "/ws",
) -> tuple[WebSocketStreamReader, WebSocketStreamWriter]:
    """Dial a §6.5.2b WebSocket and return the stream pair the protocol takes.

    Hand it to `Connection.connect(..., open_stream=...)`: everything above
    the transport is unchanged, which is what *"the same stream inside it as
    TCP"* means for a dialer as well as for a listener.
    """
    reader, writer = await asyncio.open_connection(host, port)
    conn = _ClientConnection(reader, writer)
    try:
        await conn.client_handshake(host, port, path)
    except Exception:
        conn.close()
        raise
    return WebSocketStreamReader(conn), WebSocketStreamWriter(conn)
