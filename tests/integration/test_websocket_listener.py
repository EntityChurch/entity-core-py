"""`ecs` over a WebSocket — `EXTENSION-NETWORK` §6.5.2b, post-`0.8.3.30` B §3.

⚠ **A SHOULD, not a MUST, and the demotion is recent.** DRAFTs 1 and 2 made
the WebSocket listener a reach MUST; DRAFT 3 (2026-10-23) demoted it, because
*"a MUST does not deliver what it was for"* — a listener publishing `ws://` is
refused as mixed content by a browser on an `https` page, so reaching a browser
is a deployment with a certificate in it either way. The transport **floor**
is TCP, which this peer already met.

So these rows are a profile row, not a floor row: a peer without the listener
is conformant. It is built because the cohort's oracle drives it and the cost
was a day.

.. rubric:: Why every row drives a real socket

The whole claim is *"the same stream inside it as TCP"*: the `ecs` flights and
the session's transport messages, with §1.6's length prefix, carried in binary
WebSocket messages. **Nothing about that is observable from a unit test** —
the point is that the peer's own accept path runs unchanged above a different
transport, and the only way to establish it is to complete a session and
dispatch through it.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.peer.websocket_listener import (
    WS_READ_LIMIT,
    open_websocket_stream,
)
from tests.dial import accept_any_peer

_STREAM_PORT = 19481


@pytest.fixture
async def peer():
    p = (
        PeerBuilder()
        .with_keypair(Keypair.generate())
        .with_all_handlers()
        .debug_mode(True)
        .build()
    )
    await p.start("127.0.0.1", _STREAM_PORT)
    try:
        yield p
    finally:
        await p.stop()


@pytest.fixture
async def listener(peer):
    ws = await peer.start_websocket("127.0.0.1", 0)
    yield ws


def _profile(peer, profile_id: str = "primary-websocket"):
    path = f"system/peer/transport/{peer.peer_id_hex}/{profile_id}"
    bound = peer.entity_tree.get(peer.entity_tree.normalize_uri(path))
    return peer.content_store.get(bound) if bound else None


# ---------------------------------------------------------------------------
# §3a item 2 — where the address goes
# ---------------------------------------------------------------------------


async def test_the_listener_publishes_a_websocket_profile(peer, listener) -> None:
    """At `system/peer/transport/{peer_id_hex}/{profile-id}`, where
    `{peer_id_hex}` is **the hex of the identity entity's content hash** —
    §3a item 2, which corrects §6.5.1a's `{peer_id}` as wording.
    """
    entity = _profile(peer)
    assert entity is not None, "no `websocket` profile was published"
    assert entity.type == "system/peer/transport/websocket"
    data = entity.data
    assert data["transport_type"] == "websocket"
    assert data["endpoint"]["url"] == f"ws://127.0.0.1:{listener.port}/ws"
    assert data["freshness"] == "live"
    assert data["cap_flow"] == "both"
    assert data["nonce_required"] is True


async def test_the_profile_omits_channel_because_absent_means_ecs(
    peer, listener,
) -> None:
    """⚠ **Omitted, not written.** §6.5.1 makes `channel` OPTIONAL with
    *"absent means `ecs`"*, so writing it would be a member the floor does not
    need and a second place for the binding to drift from what the listener
    actually speaks."""
    assert "channel" not in _profile(peer).data


# ---------------------------------------------------------------------------
# The session
# ---------------------------------------------------------------------------


async def test_an_ecs_session_completes_over_the_websocket(peer, listener) -> None:
    """The oracle's row, locally: *"a WebSocket dial to the declared address,
    under `ecs`, completes the session, and the session's peer is the
    target."*

    ⭐ **And the dial reads the address out of the published profile** rather
    than out of the fixture, which is what the row actually asserts: a dialer
    holding only this peer's tree can reach it.
    """
    url = _profile(peer).data["endpoint"]["url"]
    host_port = url.removeprefix("ws://").split("/", 1)[0]
    host, port = host_port.rsplit(":", 1)

    conn = await Connection.connect(
        host, int(port), Keypair.generate(),
        open_stream=lambda: open_websocket_stream(host, int(port), "/ws"), accept_identity=accept_any_peer,
    )
    try:
        assert conn.remote_peer_id == peer.keypair.peer_id

        response = await asyncio.wait_for(
            conn.execute(
                uri=f"entity://{peer.keypair.peer_id}/system/tree",
                operation="get",
                params={
                    "type": "primitive/any",
                    "data": {"path": "system/type/system/peer"},
                },
                resource={"targets": ["system/type/system/peer"]},
            ),
            timeout=5.0,
        )
        assert response.status == 200, response.result
    finally:
        conn.close()
        await conn.wait_closed()


async def test_the_listener_is_not_the_stream_transport_listener(peer, listener) -> None:
    """⛔ **§3a item 1, and the reference build learned it the hard way.**

    *"A byte stream on the stream transport that does not open with a
    Flight 1, **an HTTP request line included**, is still closed with no byte.
    The reference build tried the same port and its own gate refused it."*

    So an upgrade offered on the stream port cannot complete, and the two
    listeners are on different ports — asserted, because *"use a different
    port"* is the whole of the remedy and a future refactor sharing one would
    break the session rather than the upgrade.
    """
    assert listener.port != _STREAM_PORT

    reader, writer = await asyncio.open_connection("127.0.0.1", _STREAM_PORT)
    try:
        writer.write(
            b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n"
            b"Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
            b"Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n"
        )
        await writer.drain()
        # Closed with NO BYTE: not a 400, not an error frame.
        assert await asyncio.wait_for(reader.read(1), timeout=5.0) == b""
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# §3a item 3 — no unspecified host
# ---------------------------------------------------------------------------


async def test_an_unspecified_bind_address_publishes_nothing(peer) -> None:
    """*"A published address names a host a dialer can reach. An unspecified
    address (`0.0.0.0`, `::`) is never published."*

    ⭐ **And nothing is worse than no profile here.** A profile naming
    `0.0.0.0` is read by a dialer, tried, and fails — having been told where
    to go. Silence leaves §6.5.1a's two conformant continuations open.
    """
    ws = await peer.start_websocket("0.0.0.0", 0, profile_id="wildcard-ws")  # noqa: S104
    try:
        assert ws.port
        assert _profile(peer, "wildcard-ws") is None
    finally:
        await ws.stop()


async def test_an_explicit_advertised_url_publishes_a_reachable_one(peer) -> None:
    """The escape the row above leaves: an operator that knows the reachable
    name passes it, and the wildcard bind then publishes."""
    ws = await peer.start_websocket(
        "0.0.0.0", 0,  # noqa: S104
        advertised_url="wss://peer.example.test/ws",
        profile_id="declared-ws",
    )
    try:
        entity = _profile(peer, "declared-ws")
        assert entity is not None
        assert entity.data["endpoint"]["url"] == "wss://peer.example.test/ws"
    finally:
        await ws.stop()


async def test_a_profile_url_must_be_a_websocket_scheme(peer) -> None:
    with pytest.raises(ValueError, match="ws:// or wss://"):
        peer._publish_websocket_profile(
            peer.peer_id, "http://nope.test/ws",
            public_key=peer.keypair.public_key_bytes(),
            profile_id="bad-ws",
        )


# ---------------------------------------------------------------------------
# The frame layer, and what it refuses
# ---------------------------------------------------------------------------


async def _raw_upgrade(port: int):
    """An upgraded socket with no framing helper, for driving bad frames."""
    import base64
    import hashlib
    import os

    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    writer.write(
        f"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n"
        f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n".encode("latin-1")
    )
    await writer.drain()
    status = await reader.readline()
    assert b"101" in status, status
    expected = base64.b64encode(
        hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest(),
    ).decode("ascii")
    saw_accept = False
    while True:
        line = await reader.readline()
        if line in (b"\r\n", b"\n", b""):
            break
        name, _, value = line.decode("latin-1").partition(":")
        if name.strip().lower() == "sec-websocket-accept":
            assert value.strip() == expected
            saw_accept = True
    assert saw_accept, "the 101 carried no `Sec-WebSocket-Accept`"
    return reader, writer


def _client_frame(opcode: int, payload: bytes, *, masked: bool = True) -> bytes:
    import os
    import struct

    header = bytearray([0x80 | opcode])
    flag = 0x80 if masked else 0x00
    if len(payload) < 126:
        header.append(flag | len(payload))
    elif len(payload) < (1 << 16):
        header.append(flag | 126)
        header.extend(struct.pack("!H", len(payload)))
    else:
        header.append(flag | 127)
        header.extend(struct.pack("!Q", len(payload)))
    if not masked:
        return bytes(header) + payload
    mask = os.urandom(4)
    header.extend(mask)
    body = bytearray(payload)
    for i in range(len(body)):
        body[i] ^= mask[i & 3]
    return bytes(header) + bytes(body)


#: ⚠ **Built lazily and keyed by NAME.** An eagerly-built frame as a
#: parametrize value puts 65 KB of masked bytes into the test id, which turns
#: one assertion failure into a screenful and buries the one that matters.
_BAD_FRAMES = {
    # §6.5.2b carries ECF bytes, so a text frame means the dialer encoded
    # them some other way and the stream underneath would not parse.
    "text": lambda: _client_frame(0x1, b"not ecf"),
    # RFC 6455 §5.1: a client-to-server frame MUST be masked. An unmasked one
    # is a dialer that is not a WebSocket client.
    "unmasked": lambda: _client_frame(0x2, b"\x00" * 8, masked=False),
    # The §6.5.2b read limit. Refused, not truncated — a truncated frame would
    # desynchronize the stream inside it.
    "over-the-read-limit": lambda: _client_frame(
        0x2, b"\x00" * (WS_READ_LIMIT + 1),
    ),
}


@pytest.mark.parametrize("name", sorted(_BAD_FRAMES))
async def test_a_frame_outside_section_6_5_2b_closes_the_socket(
    peer, listener, name,
) -> None:
    """Refused rather than tolerated.

    ⚠ **An upgrade parser in front of the stream is the attack surface
    DRAFT 3 priced**, so every frame shape outside what §6.5.2b admits ends
    the socket instead of being skipped. A skipped frame leaves a dialer
    believing it sent something.
    """
    reader, writer = await _raw_upgrade(listener.port)
    try:
        writer.write(_BAD_FRAMES[name]())
        await writer.drain()
        # ⚠ **A reset counts as closed, and that is TCP rather than a
        # loophole.** Closing a socket with unread bytes still in the receive
        # buffer sends an RST, so the over-the-limit frame — 65 KB the server
        # deliberately never drains — surfaces here as `ECONNRESET` instead of
        # a clean EOF. Both say *the listener refused and stopped reading*,
        # which is the assertion; accepting only EOF would make this row a
        # test of how much the attacker sent.
        try:
            assert await asyncio.wait_for(reader.read(1), timeout=5.0) == b"", name
        except ConnectionResetError:
            pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def test_a_ping_is_answered_with_a_pong(peer, listener) -> None:
    """The one control-frame shape the listener answers rather than closing on:
    without it a browser's keepalive ends every session."""
    reader, writer = await _raw_upgrade(listener.port)
    try:
        writer.write(_client_frame(0x9, b"hb"))
        await writer.drain()
        header = await asyncio.wait_for(reader.readexactly(2), timeout=5.0)
        assert header[0] & 0x0F == 0xA, "expected a PONG"
        assert header[1] & 0x80 == 0, "a server frame must not be masked"
        assert await reader.readexactly(header[1] & 0x7F) == b"hb"
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def test_one_binary_message_per_write(peer, listener) -> None:
    """⭐ **The send-side half of §6.5.2b's framing**, and it is an invariant
    of the SENDERS rather than of the writer adapter.

    go's relay: *"one binary WebSocket message per flight element or transport
    message."* The adapter emits one frame per `write()`, which only produces
    that if every caller writes a whole element in one call — so this reads
    the frames a real `ecs` flight 2 produces and counts them, rather than
    asserting the adapter's own behaviour on a synthetic buffer.
    """
    import struct

    from entity_core.channel.ecs import EcsHandshake, build_offer

    reader, writer = await _raw_upgrade(listener.port)
    try:
        # Flight 1, exactly as `Connection.connect` writes it: the offer, the
        # 16-bit length, and M1 — **in one `write()`**, which is what makes
        # it one WebSocket message.
        offer = build_offer()
        handshake = EcsHandshake(initiator=True, offer=offer)
        m1 = handshake.write_m1()
        writer.write(
            _client_frame(0x2, offer + len(m1).to_bytes(2, "big") + m1),
        )
        await writer.drain()

        # Flight 2 comes back as ONE unmasked, unfragmented binary frame.
        header = await asyncio.wait_for(reader.readexactly(2), timeout=5.0)
        assert header[0] & 0x80, "flight 2 must not be fragmented"
        assert header[0] & 0x0F == 0x2, "flight 2 must be a BINARY frame"
        assert header[1] & 0x80 == 0, "a server frame must not be masked"
        length = header[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", await reader.readexactly(2))[0]
        assert 0 < length <= WS_READ_LIMIT
        body = await asyncio.wait_for(reader.readexactly(length), timeout=5.0)

        # ⭐ **And it is a WHOLE flight 2**, which is the claim: the
        # discriminating byte, the 16-bit length, and all of M2 — so the
        # dialer's own handshake completes on this one payload.
        assert body[0] == 0x00, "flight 2's discriminator"
        m2_len = struct.unpack("!H", body[1:3])[0]
        assert len(body) == 3 + m2_len, (
            "flight 2 arrived split across messages: a reader that treated "
            "one message as one protocol element would have stalled"
        )
        handshake.read_m2(body[3:])
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
