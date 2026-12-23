"""NETWORK `close` at the end that DIALED: core §4.0's two-phase close (NET-CLOSE-1).

> *"(1) A peer that intends to close stops admitting: a later EXECUTE is
> refused `503 session_closing` … (2) When it holds no admitted, unanswered
> request, it sends `CLOSE` … (3) … On either, the receiver answers what it
> admitted and sends its own `CLOSE`."* — core §4.0 *Close*

EXTENSION-NETWORK §9 `close`, revision 4, row NET-CLOSE-1 at the dialing end
(arch `-11-p` §1.4; go's `network_close_on_the_dialing_end`).

⛔ **py cut the request it had admitted.** `close` sent the retired
`connect:close` EXECUTE and then evicted the pooled connection, whose teardown
cancelled every reach-back request the other end had sent back over that
session. Go's row read *"the request the target admitted before the close got
no answer: connection_broken"*. Py's own drain rows covered only sessions it
**accepted** (`test_session_drain_4_0_close.py`).

Both ends are py, in process, every listener on port 0. B is the subject and
dials A. A originates back over that session (§6.11(b), A holds no route of its
own) into a handler on B that parks the call.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.capability.grant import Grant
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.protocol.entity import Entity
from tests.frame_counting import bound_address

GATE = "test/gate"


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


def _grant(handler: str, operation: str) -> dict:
    return {"grants": [Grant.create(
        handlers=[handler], operations=[operation], resources=["/*/*"], peers=["*"],
    ).to_dict()]}


class _Pair:
    def __init__(self, a, a_kp, b, b_kp, gate):
        self.a, self.a_kp, self.b, self.b_kp, self.gate = a, a_kp, b, b_kp, gate
        self.connection = None
        #: Every operation B's dialed connection was asked to send.
        self.sent: list[tuple[str, str]] = []

    async def a_to_b(self, handler: str, operation: str):
        """A's dispatch at B: over the session B dialed, the only route."""
        return await self.a._dispatch_local_execute(
            f"entity://{self.b_kp.peer_id}/{handler}", operation,
            {"type": "primitive/any", "data": "net-close-1"},
            _grant(handler, operation), None, None,
        )

    async def b_closes(self):
        """B's NETWORK `close` of the session it dialed to A."""
        return await self.b._dispatch_local_execute(
            f"entity://{self.b_kp.peer_id}/system/network", "close",
            {"type": "system/network/close-request",
             "data": {"peer_id": self.a_kp.peer_id, "reason": "idle"}},
            _grant("system/network", "close"), None, None,
            resource_targets=["system/network"],
        )


async def _open() -> _Pair:
    a_kp, b_kp = Keypair.generate(), Keypair.generate()
    gate = _Gate()
    a = PeerBuilder().with_keypair(a_kp).with_all_handlers().debug_mode(True).build()
    b = (
        PeerBuilder().with_keypair(b_kp).with_all_handlers()
        .with_handler(GATE, gate, priority=200, name=GATE)
        .debug_mode(True).build()
    )
    pair = _Pair(a, a_kp, b, b_kp, gate)
    await a.start("127.0.0.1", 0)
    b.register_remote(a_kp.peer_id, bound_address(a), public_key=a_kp.public_key_bytes())
    pair.connection = await b._remote_pool.get_connection(a_kp.peer_id)
    send = pair.connection.execute

    async def recording(uri, operation, *args, **kwargs):
        pair.sent.append((uri, operation))
        return await send(uri, operation, *args, **kwargs)

    pair.connection.execute = recording
    loop = asyncio.get_running_loop()
    deadline = loop.time() + 2.0
    while loop.time() < deadline:
        reentry = a._inbound_for_reentry(b_kp.peer_id)
        if reentry is not None and reentry.conn_state.originating_capability:
            break
        await asyncio.sleep(0.01)
    else:
        raise AssertionError("harness: A never held B's dial grant")
    assert a._remote_pool.open_connection(b_kp.peer_id) is None, (
        "harness: A holds its own route to B, so the reentry road is not driven"
    )
    return pair


async def _close(pair: _Pair) -> None:
    pair.gate.release.set()
    await pair.b.stop()
    await pair.a.stop()


def _code(result) -> str:
    body = result.result if isinstance(result.result, dict) else {}
    data = body.get("data", body) if isinstance(body, dict) else {}
    return (data or {}).get("code", "")


async def _until(predicate, timeout: float = 5.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate():
        assert loop.time() < deadline, "the condition never held"
        await asyncio.sleep(0.01)


@pytest.mark.asyncio
async def test_close_answers_what_the_dialing_end_admitted_then_closes_both_directions():
    pair = await _open()
    try:
        held = asyncio.create_task(pair.a_to_b(GATE, "get"))
        await asyncio.wait_for(pair.gate.entered.wait(), 5)

        closed = await asyncio.wait_for(pair.b_closes(), 5)
        assert closed.status == 200, closed

        # (1): a request after the close began is not admitted.
        late = await asyncio.wait_for(pair.a_to_b("system/status", "get"), 5)
        assert (late.status, _code(late)) == (503, "session_closing"), (
            f"the dialing end admitted a request after its close began: "
            f"{late.status} {_code(late)}"
        )

        # (2): what it admitted before the close is answered.
        pair.gate.release.set()
        answer = await asyncio.wait_for(held, 5)
        assert answer.status == 200, (
            f"the request B admitted before its close was not answered: "
            f"{answer.status} {_code(answer)} — the session ended over it"
        )

        # Then `CLOSE` from B, and A's in answer: both directions end clean.
        stream = pair.connection.writer
        await _until(lambda: stream.fully_closed)
        assert pair.connection.is_closed
    finally:
        await _close(pair)

    # ⛔ Revision 4: the end of a session is §4.0's `CLOSE`, never an EXECUTE.
    assert not [op for uri, op in pair.sent if op == "close"], pair.sent


@pytest.mark.asyncio
async def test_control_the_same_request_is_admitted_while_the_session_is_open():
    pair = await _open()
    try:
        answer = await asyncio.wait_for(pair.a_to_b("system/status", "get"), 5)
        assert answer.status == 200, (answer.status, _code(answer))
    finally:
        await _close(pair)


@pytest.mark.asyncio
async def test_a_close_from_the_accepting_end_is_answered_with_the_dialers_own():
    """§4.0 (3) at the end that dialed: *"the receiver answers what it admitted
    and sends its own `CLOSE`"*. B's connection closed its socket on A's
    `CLOSE`, so A's direction-reader saw a truncation, and a request A had sent
    and B had admitted was cut."""
    pair = await _open()
    try:
        held = asyncio.create_task(pair.a_to_b(GATE, "get"))
        await asyncio.wait_for(pair.gate.entered.wait(), 5)

        drain = asyncio.create_task(pair.a.drain(deadline_s=10))
        stream = pair.connection.writer
        await _until(lambda: stream.close_received)

        pair.gate.release.set()
        answer = await asyncio.wait_for(held, 5)
        assert answer.status == 200, (answer.status, _code(answer))
        await _until(lambda: stream.fully_closed)
        await asyncio.wait_for(drain, 5)
    finally:
        await _close(pair)
