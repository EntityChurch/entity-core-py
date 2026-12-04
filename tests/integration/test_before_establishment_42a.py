"""`-42-A` DRAFT 6 at a real peer: before establishment the responder answers
one frame, the session's first `authenticate`.

The three things go's oracle found here (`ROUTING-2026-12-02-f-…`, at py
`4153d84`), each a row:

* **P-02f-1** — a refused `authenticate` is answered, then the responder
  sends `CLOSE` and drains. Py ended the transport with no `CLOSE`.
* **P-02d-2 (P3-a)** — a `renew` with a mistyped member before establishment
  ends with no byte. Py answered `400 invalid_request`.
* **P-02d-1** — §4.10 (g) counts through the `authenticate`'s transport
  message. Py counted only the channel handshake, so an `authenticate`
  carrying 96 KiB was answered `200`.

The cohort's rows are go's `session_42a_*`; these hold py's side between
runs of it.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.connect import (
    CONNECT_URI,
    create_connect_authenticate_execute,
)
from entity_core.peer import PeerBuilder
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.framing import send_envelope
from entity_core.protocol.messages import Execute
from entity_core.protocol.session_transport import TruncatedSessionError
from entity_core.utils.ecf import ALG_ECFV1_SHA256
from tests.session_helpers import open_channel


@pytest.fixture
async def listening_peer():
    peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
    await peer.start("127.0.0.1", 0)
    port = peer._server.sockets[0].getsockname()[1]
    try:
        yield port
    finally:
        await peer.stop()


def _status(response: Envelope) -> tuple[int, str]:
    body = response.root["data"]
    code = ((body.get("result") or {}).get("data") or {}).get("code", "")
    return int(body["status"]), code


async def _ends_how(session) -> str:
    """``"CLOSE"``, ``"no byte"`` (the transport ended with no `CLOSE`), or
    ``"frame"`` if anything else arrived."""
    try:
        await asyncio.wait_for(session.stream.readexactly(1), timeout=5.0)
    except asyncio.IncompleteReadError:
        return "CLOSE" if session.stream.close_received else "no byte"
    except (TruncatedSessionError, ConnectionResetError):
        # A reset is a transport end that carries no message, so no byte:
        # *"what a binding sends of its own as its transport ends is the
        # binding's"* (§4.0 *No byte*, DRAFT 6).
        return "no byte"
    return "frame"


def _rehashed(root: dict, **members) -> dict:
    """``root`` with ``members`` set in its `data`, hashed again, so the
    frame passes the receive boundary and reaches the rule under test.

    ⛔ Dropping `content_hash` instead made both rows that use this pass at
    a peer with the fix removed: the frame was refused at decode, for a
    cause no row was about.
    """
    return Entity(
        type=root["type"], data={**root["data"], **members},
        hash_algorithm=ALG_ECFV1_SHA256,
    ).to_dict()


def _authenticate(session, *, binding: bytes | None = None, pad: int = 0) -> Envelope:
    kp = Keypair.generate()
    execute, included = create_connect_authenticate_execute(
        kp, session.binding if binding is None else binding,
    )
    if pad:
        included = [
            *included,
            Entity(type="test/pad", data={"pad": b"x" * pad}).to_dict(),
        ]
    return Envelope(root=execute.to_entity(), included=included)


@pytest.mark.asyncio
async def test_a_refused_authenticate_is_answered_then_closed(listening_peer) -> None:
    """P-02f-1, P6-a: the coded refusal, **then the responder's `CLOSE`**.
    The `CLOSE` went out only on an established session, so every refusal
    ended as a truncation."""
    session = await open_channel("127.0.0.1", listening_peer)
    try:
        await session.send(_authenticate(session, binding=b"\x00" * 32))
        assert _status(await session.recv())[0] == 401
        assert await _ends_how(session) == "CLOSE"
    finally:
        await session.aclose()


@pytest.mark.asyncio
async def test_a_refusal_at_step_1a_closes_and_the_second_authenticate_is_unanswered(
    listening_peer,
) -> None:
    """§4.2 answers the session's first `authenticate` only. A step 1a
    refusal returned with the session still reading, so an honest
    `authenticate` pipelined behind it was answered and established."""
    session = await open_channel("127.0.0.1", listening_peer)
    try:
        bad = _authenticate(session)
        bad = Envelope(
            root=_rehashed(bad.root, audience=1), included=bad.included,
        )
        await send_envelope(session.stream, bad)
        await send_envelope(session.stream, _authenticate(session))
        await session.stream.drain()
        assert _status(await session.recv()) == (400, "invalid_request")
        assert await _ends_how(session) == "CLOSE"
    finally:
        await session.aclose()


@pytest.mark.asyncio
async def test_a_renew_with_a_mistyped_member_ends_with_no_byte(listening_peer) -> None:
    """P3-a: before establishment a frame is an `authenticate` by its `uri`
    and `operation`, and only that frame has its members judged."""
    session = await open_channel("127.0.0.1", listening_peer)
    try:
        renew = Execute.create(
            uri=CONNECT_URI, operation="renew", params={},
        ).to_entity(ALG_ECFV1_SHA256)
        await session.send(Envelope(root=_rehashed(renew, expires_at="soon")))
        assert await _ends_how(session) == "no byte"
    finally:
        await session.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize(("pad", "answered"), [(1024, True), (96 * 1024, False)])
async def test_g_counts_the_authenticate(listening_peer, pad: int, answered: bool) -> None:
    """P-02d-1, keystone K-02b-6: an honest `authenticate` that itself
    carries 96 KiB ends past (g)'s 64 KiB, so the session ends with no
    byte — no `200`, no refusal, no `CLOSE`. The 1 KiB control is answered,
    so the pad is not what refuses it."""
    session = await open_channel("127.0.0.1", listening_peer)
    try:
        await session.send(_authenticate(session, pad=pad))
        if answered:
            assert _status(await session.recv())[0] == 200
        else:
            assert await _ends_how(session) == "no byte"
    finally:
        # Past (g) the peer ends with the rest of the input unread, which
        # can reset the socket: still no byte (§4.0 *No byte*).
        session.close()


class _AcceptsNoBytes:
    """The responder's socket, as an initiator that never reads leaves it:
    every send would block. Everything else is the real socket, so the
    real asyncio transport runs on top — its flushing ``close()`` waits for
    bytes that never leave, and only an abort ends it.

    ⚠ **This is why the row cannot use plain loopback**: a refusal and a
    `CLOSE` are a few hundred bytes, and a loopback send buffer takes them
    whether or not the initiator reads, so the row passed with the defect in
    place (go `ROUTING-2026-12-03-a-…` §1, go's own row uses `net.Pipe`)."""

    def __init__(self, sock) -> None:
        self._sock = sock

    def send(self, *_a, **_k):
        raise BlockingIOError

    sendmsg = send

    def __getattr__(self, name):
        return getattr(self._sock, name)


@pytest.fixture
async def listening_peer_object():
    peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
    await peer.start("127.0.0.1", 0)
    try:
        yield peer
    finally:
        await peer.stop()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "write_blocks", [True, False], ids=["the-write-blocks", "the-write-is-buffered"],
)
async def test_a_refused_session_ends_when_the_initiator_never_reads(
    listening_peer_object, monkeypatch, write_blocks: bool,
) -> None:
    """P-03a-1, 0.8.4 §4.2: *"the responder MUST end the refused session
    within a finite time it declares, the refusal's write and the `CLOSE`'s
    included"*. Ours is `REFUSED_SESSION_BOUND_S` from accept.

    ⛔ **Py ended neither**: (f) was cancelled before the `CLOSE`, and its
    end was a flushing ``close()``, so with bytes unsent the session stayed
    open — blocked in the refusal's ``drain()`` when the buffer limit is
    reached (``the-write-blocks``), and in teardown's ``wait_closed()``
    when it is not (``the-write-is-buffered``).
    """
    import entity_core.peer.peer as peer_module
    from entity_core.protocol.session_transport import SessionStream

    monkeypatch.setattr(peer_module, "PRE_AUTHENTICATION_DEADLINE_S", 0.5)
    monkeypatch.setattr(peer_module, "REFUSED_DRAIN_S", 0.3)
    bound = 0.5 + 0.3
    peer = listening_peer_object
    port = peer._server.sockets[0].getsockname()[1]
    accepted_by = asyncio.get_running_loop().time()

    session = await open_channel("127.0.0.1", port)
    transport = None
    try:
        for _ in range(100):
            streams = [
                s for _, s in peer._live_sessions.values()
                if isinstance(s, SessionStream)
            ]
            if streams:
                break
            await asyncio.sleep(0.01)
        assert len(streams) == 1
        transport = streams[0]._writer.transport
        transport._sock = _AcceptsNoBytes(transport._sock)
        if write_blocks:
            transport.set_write_buffer_limits(high=0)

        await session.send(_authenticate(session, binding=b"\x00" * 32))
        # Nothing the responder writes can arrive, so reading here is not
        # reading its refusal: the only thing this can observe is the end.
        try:
            await asyncio.wait_for(session.stream.readexactly(1), timeout=bound + 2.0)
        except (asyncio.IncompleteReadError, TruncatedSessionError, ConnectionResetError):
            pass
        ended_after = asyncio.get_running_loop().time() - accepted_by
        assert ended_after < bound + 2.0
    finally:
        session.close()
        # With the defect the responder's handler never returns, and
        # `peer.stop()` would wait on it: end it here so the row FAILS
        # rather than hanging the suite.
        if transport is not None:
            transport.abort()
