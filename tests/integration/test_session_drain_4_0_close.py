"""§4.0 *Close*, the closing side: `503 session_closing`, then `CLOSE`.

> *"(1) A peer that intends to close stops admitting: a later EXECUTE is
> refused **`503 session_closing`** (not admitted; the caller MAY send it
> again, as a new request — §4.2a). (2) When it holds no admitted, unanswered
> request, it sends `CLOSE`, which closes its direction only; afterwards it
> reads and discards every EXECUTE without admitting it."* — core §4.0

⛔ **py never wrote that refusal.** `Peer.stop()` cancelled every serving
loop, so an EXECUTE that arrived while admitted ones were being answered was
never read: over `plain` its caller learns *not admitted* only from a signed
`503` naming its request (§4.0 (3)), and got nothing. `Peer.drain()` is the
closing side; `entity-core start` runs it on a stop signal, as go's
`entity-peer` runs `Drain`. No validator row drives it — the suite calls a
closing peer a host-seam drive — so these rows are the only check.

Each row holds the drain open with one admitted request parked in a handler,
which is what puts the session between (1) and (2).
"""

from __future__ import annotations

import asyncio
import time

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_authenticated_request
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import Execute, ExecuteResponse
from tests.dial import accept_any_peer
from tests.session_helpers import open_established


class _Gate:
    """A handler that parks every call until released."""

    def __init__(self) -> None:
        self.entered = asyncio.Event()
        self.release = asyncio.Event()

    async def __call__(
        self, path: str, operation: str, params: dict, ctx: HandlerContext,
    ) -> dict:
        self.entered.set()
        await self.release.wait()
        return {"status": 200, "result": Entity(type="test/gate", data={"ok": True}).to_dict()}


@pytest.fixture
async def gated():
    gate = _Gate()
    peer = (
        PeerBuilder()
        .with_keypair(Keypair.generate())
        .with_default_handlers()
        .with_handler("test/gate", gate, priority=200, name="test/gate")
        .debug_mode(True)
        .build()
    )
    await peer.start("127.0.0.1", 0)
    host, port = peer._server.sockets[0].getsockname()[:2]
    try:
        yield peer, gate, host, port
    finally:
        gate.release.set()
        await peer.stop()


def _authored(response: Envelope, keypair: Keypair, execute: Execute) -> Envelope:
    """``execute``, signed under the grant the handshake answered with."""
    token_hash = bytes(response.root["data"]["result"]["data"]["token"])
    included = list(response.included or [])
    token = next(e for e in included if Entity.from_dict(e).compute_hash() == token_hash)
    chain = [e for e in included if e is not token]
    return create_authenticated_request(
        keypair, execute, token, chain, audience=execute.uri.split("/")[2],
    ).to_envelope()


async def _hold(session, response, keypair, peer, gate) -> Execute:
    """One admitted request, parked in the gate."""
    hold = Execute.create(uri=f"entity://{peer.peer_id}/test/gate", operation="get")
    await session.send(_authored(response, keypair, hold))
    await asyncio.wait_for(gate.entered.wait(), 5)
    return hold


def _served_states(peer):
    return [state for state, _ in peer._live_sessions.values() if state.is_connected]


async def _until(predicate, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < deadline, "the condition never held"
        await asyncio.sleep(0.01)


def _status_code(response: ExecuteResponse) -> tuple[int, str]:
    result = response.result if isinstance(response.result, dict) else {}
    data = result.get("data", result) if isinstance(result, dict) else {}
    return int(response.status), (data or {}).get("code", "")


@pytest.mark.asyncio
async def test_a_draining_session_refuses_a_new_execute_503_session_closing(gated):
    """(1): the refusal, signed and naming its request — `Connection.execute`
    resolves only a response that passes §3.3's caller test, so a `503` that
    reaches the assertion was accepted under the session's key."""
    peer, gate, host, port = gated
    conn = await Connection.connect(host, port, Keypair.generate(), accept_identity=accept_any_peer)
    try:
        admitted = asyncio.create_task(conn.execute(
            f"/{peer.peer_id}/test/gate", "get", {}, resource={"targets": ["test/gate"]},
        ))
        await asyncio.wait_for(gate.entered.wait(), 5)
        drain = asyncio.create_task(peer.drain(deadline_s=10))
        await _until(lambda: all(s.draining for s in _served_states(peer)))

        late = await asyncio.wait_for(
            conn.execute(f"/{peer.peer_id}/system/status", "get", {}), 5,
        )
        assert _status_code(late) == (503, "session_closing"), (
            f"a draining session admitted a new EXECUTE: {_status_code(late)}"
        )

        # (2): what was admitted is still answered — and only then `CLOSE`.
        gate.release.set()
        first = await asyncio.wait_for(admitted, 5)
        assert int(first.status) == 200
        started = time.monotonic()
        await asyncio.wait_for(drain, 5)
        assert time.monotonic() - started < 5, "the drain waited out its deadline"
    finally:
        conn.close()


@pytest.mark.asyncio
async def test_control_the_same_execute_is_admitted_on_a_session_not_draining(gated):
    peer, _gate, host, port = gated
    conn = await Connection.connect(host, port, Keypair.generate(), accept_identity=accept_any_peer)
    try:
        response = await asyncio.wait_for(
            conn.execute(f"/{peer.peer_id}/system/status", "get", {}), 5,
        )
        assert int(response.status) == 200
    finally:
        conn.close()


@pytest.mark.asyncio
async def test_the_drain_is_judged_before_member_types(gated):
    """§5.2: *"On a session that is closing, `503 session_closing` refuses every
    request that passed the boundary, before anything in it is read."* An
    EXECUTE whose `uri` is not text is `400` on an open session and `503` on a
    closing one (`ENTITY-CORE-CONFORMANCE-SUITE`, the request order)."""
    peer, gate, host, port = gated
    keypair = Keypair.generate()
    session, response = await open_established(host, port, keypair)
    try:
        hold = await _hold(session, response, keypair, peer, gate)
        drain = asyncio.create_task(peer.drain(deadline_s=10))
        await _until(lambda: all(s.draining for s in _served_states(peer)))

        # Hand-built: `Execute` would refuse to carry a `uri` that is not text.
        bad = Entity(type=Execute.TYPE, data={
            "request_id": "drain-uri-not-text", "uri": 5, "operation": "get",
        }).to_dict(include_hash=True)
        await session.send(Envelope(root=bad))
        refused = ExecuteResponse.from_entity((await asyncio.wait_for(session.recv(), 5)).root)
        assert refused.request_id == "drain-uri-not-text"
        assert _status_code(refused) == (503, "session_closing")

        gate.release.set()
        answered = ExecuteResponse.from_entity((await asyncio.wait_for(session.recv(), 5)).root)
        assert answered.request_id == hold.request_id
        # Then `CLOSE`: the stream's clean end, which a truncation is not.
        assert await session.read_raw_frame(timeout=5) is None
        assert session.stream.close_received, "the session ended without a `CLOSE`"

        # (2): after its `CLOSE` a draining peer discards an EXECUTE unanswered.
        late = Execute.create(uri=f"entity://{peer.peer_id}/system/status", operation="get")
        await session.send(Envelope(root=late.to_entity()))
        await session.stream.send_close()
        await asyncio.wait_for(drain, 5)
    finally:
        await session.aclose()


@pytest.mark.asyncio
async def test_no_close_is_sent_over_a_request_still_unanswered_at_the_deadline(gated):
    """`CLOSE` states *"I hold no admitted, unanswered request"*: a drain cut
    off at its deadline with one still parked ends the session without one."""
    peer, gate, host, port = gated
    keypair = Keypair.generate()
    session, response = await open_established(host, port, keypair)
    try:
        await _hold(session, response, keypair, peer, gate)
        await asyncio.wait_for(peer.drain(deadline_s=0.5), 5)
        assert await session.read_raw_frame(timeout=5) is None
        assert not session.stream.close_received, (
            "a `CLOSE` was sent with an admitted request unanswered"
        )
    finally:
        await session.aclose()


@pytest.mark.asyncio
async def test_a_peer_with_no_session_drains_at_once(gated):
    peer, *_ = gated
    started = time.monotonic()
    await peer.drain(deadline_s=10)
    assert time.monotonic() - started < 1
