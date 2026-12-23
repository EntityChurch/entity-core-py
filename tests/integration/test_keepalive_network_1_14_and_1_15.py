"""`EXTENSION-NETWORK` 1.14 and 1.15 — what counts as an answer, and who may ask.

Three rules, and each one was wrong here in a way **no counterpart in this
cohort could expose**. That is the thread worth pulling: all three are defects
whose only witness is an end that behaves differently from us, and every peer
we test against is one of us.

**1.14 — any correlated response is an answer, `501` included.** Both loops
read `status == 200`. §5.4's loop *"counted any error result as a miss, so it
demoted every core-only dialer after the detection bound and closed a healthy
connection."* ⚠ Every peer in this cohort implements `ping` and answers `200`,
so `== 200` and the correct predicate **agree on every counterpart we have**.
The bug bites exactly on the core-only end the extension exists to tolerate.

**1.15 ① — the accepting end does not ping a client-style initiator.** py
built the acceptor loop at 1.12 and started it unconditionally. A ping is a
request, and core §4.1 forbids an unsolicited request to an initiator that has
not indicated it accepts inbound dispatch — *"such a client-style initiator
does not read inbound EXECUTEs, and the request corrupts its next read."* The
damage is not a failed ping; it is the **initiator's next read**, which now
begins mid-frame. Against another peer this is invisible: a peer reads inbound
EXECUTEs, so the unsolicited ping is simply answered.

**1.15 ③ — the detection bound is 150 s, not ≈ 100 s.** `KeepaliveConfig`
carried the spec's own arithmetic error through four revisions.
"""

from __future__ import annotations

import asyncio
import contextlib

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.liveness import KeepaliveConfig, detection_bound_ms
from entity_core.peer.peer import PeerConnectionState
from entity_core.protocol.framing import recv_envelope
from tests.dial import accept_any_peer


async def _become_client_style(client) -> None:
    """Stop this `Connection` serving inbound requests — i.e. make it a
    **client-style initiator**, which is the subject of 1.15 ①.

    ⚠ **A py `Connection` is NOT a client-style initiator and that is why this
    is needed.** `Connection.connect` starts a demuxer reader loop at its tail
    which reads and answers inbound EXECUTEs, so an unsolicited ping to one is
    simply served and the defect 1.15 ① describes is invisible. §5.0's
    client-style initiator is defined by *not* reading inbound EXECUTEs — *"such
    a client-style initiator does not read inbound EXECUTEs, and the request
    corrupts its next read"* — so a faithful test has to stop reading and then
    look at what is waiting in the socket.

    Reaches into the reader task on purpose: there is no public way to be a
    worse citizen than this library's client, and modelling the counterpart the
    MUST protects is the only way to observe the MUST.
    """
    task = client._reader_task
    if task is not None:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await task
        client._reader_task = None


class TestTheDetectionBoundFormula:
    """1.15 ③ — `(max_missed + 1) × interval + max_missed × timeout`."""

    def test_the_default_bound_is_150_seconds(self):
        assert detection_bound_ms(KeepaliveConfig()) == 150_000, (
            "the §5.4.1 bound at defaults is 4 × 30 000 + 3 × 10 000 = "
            "150 000 ms. 1.11 through 1.14 stated ≈ 100 s, which is "
            "`max_missed × interval + timeout` — the off-by-one is that the "
            "loop sleeps BEFORE its first ping, so N misses take N+1 sleeps"
        )

    def test_the_old_formula_is_not_what_we_compute(self):
        """A regression guard aimed at the exact wrong answer.

        `max_missed × interval_ms + timeout_ms` is the formula this repo
        carried. It is not merely a different number — it is a *plausible*
        transcription, which is why it survived four revisions of review at
        three seats. Naming it here means a future edit back to it fails
        rather than reads fine.
        """
        cfg = KeepaliveConfig()
        stale = cfg.max_missed * cfg.interval_ms + cfg.timeout_ms
        assert stale == 100_000, "precondition: the stale formula gave ≈ 100 s"
        assert detection_bound_ms(cfg) != stale

    @pytest.mark.parametrize(
        "cfg,expected",
        [
            (KeepaliveConfig(interval_ms=1000, timeout_ms=500, max_missed=1), 2_500),
            (KeepaliveConfig(interval_ms=1000, timeout_ms=500, max_missed=3), 5_500),
            (KeepaliveConfig(interval_ms=100, timeout_ms=100, max_missed=2), 500),
        ],
    )
    def test_the_formula_holds_under_overridden_parameters(self, cfg, expected):
        """The CLI's keepalive overrides exist to compress this envelope for
        the validator, so the formula has to be right off the defaults too."""
        assert detection_bound_ms(cfg) == expected


class TestAnyCorrelatedResponseIsAnAnswer:
    """1.14 — and the test has to BE a core-only end, not simulate one.

    A peer of this implementation always answers `200`, so a counterpart that
    answers `501` cannot be obtained by configuring one. These rows drive the
    loop's predicate directly against each status an end may legitimately
    return, which is the only way to observe the rule from this seat.
    """

    @pytest.mark.parametrize(
        "status,who",
        [
            pytest.param(200, "a peer implementing EXTENSION-NETWORK", id="200-pong"),
            pytest.param(
                501, "a CORE-ONLY end: core does not define `ping`", id="501-core-only",
            ),
            pytest.param(
                429, "an end bounding the pings it serves (§5.0 MAY)", id="429-bounded",
            ),
            pytest.param(
                403, "an end refusing for its own reasons", id="403-coded-refusal",
            ),
        ],
    )
    async def test_every_status_counts_as_an_answer(self, status, who):
        """`_accepted_ping` returns True for any correlated frame.

        It is driven through the real `pending_reentry` demux rather than by
        stubbing the return value, because the thing under test is precisely
        *"a correlated frame arrived"* — a stub would assert the predicate
        against itself.
        """
        from entity_core.primitives import Uint
        from entity_core.protocol.messages import ExecuteResponse

        peer = (
            PeerBuilder().with_keypair(Keypair.generate())
            .with_default_handlers().build()
        )
        conn_state = PeerConnectionState()
        conn_state.write_lock = asyncio.Lock()

        sent: list[object] = []

        class _Writer:
            def write(self, data):  # noqa: D102
                sent.append(data)

            async def drain(self):  # noqa: D102
                return None

            def is_closing(self):  # noqa: D102
                return False

        async def _answer_once():
            """Resolve whichever request_id the loop registered, with `status`."""
            for _ in range(200):
                if conn_state.pending_reentry:
                    request_id = next(iter(conn_state.pending_reentry))
                    future = conn_state.pending_reentry[request_id].future
                    if status == 200:
                        response = ExecuteResponse.success(
                            request_id,
                            {"type": "system/network/pong", "data": {}},
                        )
                    else:
                        # Built directly: the named constructors each pin one
                        # status, and the point of this row is to vary it.
                        response = ExecuteResponse(
                            request_id=request_id,
                            status=Uint(status),
                            result={
                                "code": "driven",
                                "message": f"a correlated {status}",
                            },
                        )
                    from entity_core.protocol.envelope import Envelope

                    if not future.done():
                        future.set_result(Envelope(root=response.to_entity()))
                    return
                await asyncio.sleep(0.001)

        answerer = asyncio.create_task(_answer_once())
        ok = await peer._accepted_ping(conn_state, _Writer(), 1, timeout_s=5.0)
        await answerer

        assert ok is True, (
            f"status {status} from {who} was counted as a MISS. 1.14: the loop "
            "counts any correlated EXECUTE_RESPONSE as an answer, whatever its "
            "status — it arrived on the connection, correlated to the ping, "
            "from an end whose dispatch is running, which is everything a "
            "keepalive exists to learn"
        )

    async def test_a_timeout_is_still_a_miss(self):
        """The other half, and without it 1.14 reads as "never miss".

        A miss is *"a timeout or a connection failure"*. If this returned True
        the loop would never demote anything and the keepalive would be
        decoration.
        """
        peer = (
            PeerBuilder().with_keypair(Keypair.generate())
            .with_default_handlers().build()
        )
        conn_state = PeerConnectionState()
        conn_state.write_lock = asyncio.Lock()

        class _Writer:
            def write(self, data):  # noqa: D102
                pass

            async def drain(self):  # noqa: D102
                return None

            def is_closing(self):  # noqa: D102
                return False

        with pytest.raises(TimeoutError):
            await peer._accepted_ping(conn_state, _Writer(), 1, timeout_s=0.05)


class TestTheAcceptingEndWaitsForTheInitiator:
    """1.15 ① — a client-style initiator is never sent an unsolicited request.

    §5.0 offers two qualifying signals and **only one is implementable**: core
    §4.1 **defers** the inbound-dispatch mechanism (*"a `hello`
    "accepts-inbound" capability, or initiator-requested reverse capability, is
    deferred — no reference impl currently sends leg 3"*), so there is no field
    to read. Routed as `SA-PY-68`. The signal is the initiator's own
    `connect:ping`, which is sound because every end implementing this
    extension serves pings.

    ⛔ The first draft of this gate read py's §6.11 reentry binding as core's
    signal, following go's reasoning for its own gate. At this seat that
    binding is registered for **every** accepted connection, so the gate was
    **vacuous** — and `test_an_idle_client_is_never_sent_an_unsolicited_ping`
    caught it, which is the reason that test drives a real socket instead of
    asserting on the predicate.
    """

    def _state(self) -> PeerConnectionState:
        return PeerConnectionState()

    def test_a_fresh_connection_is_not_probeable(self):
        peer = (
            PeerBuilder().with_keypair(Keypair.generate())
            .with_default_handlers().build()
        )
        conn_state = self._state()
        assert peer._initiator_serves_inbound(conn_state) is False, (
            "a freshly established connection is probeable, which is the "
            "1.12 defect: the acceptor's loop started at establishment and "
            "sent a dial-only client an EXECUTE it never reads, corrupting "
            "its next read (core §4.1)"
        )

    def test_an_inbound_ping_unlocks_probing(self):
        """Signal 1 — sufficient because every end implementing this
        extension serves pings, so an end that pings reads inbound requests."""
        peer = (
            PeerBuilder().with_keypair(Keypair.generate())
            .with_default_handlers().build()
        )
        conn_state = self._state()
        conn_state.initiator_serves_inbound = True
        assert peer._initiator_serves_inbound(conn_state) is True

    def test_the_signal_is_sticky(self):
        """Having served one inbound request, nothing later un-proves it.

        A gate that re-armed itself after an idle period would silence the
        loop exactly when it is most needed — on an idle connection.
        """
        peer = (
            PeerBuilder().with_keypair(Keypair.generate())
            .with_default_handlers().build()
        )
        conn_state = self._state()
        conn_state.initiator_serves_inbound = True
        for _ in range(3):
            assert peer._initiator_serves_inbound(conn_state) is True

    async def test_an_idle_client_is_never_sent_an_unsolicited_ping(self):
        """⭐ The MUST, end to end: silence toward a client-style initiator.

        The acceptor's keepalive is compressed to a 50 ms interval, so the
        wait below spans ~20 intervals — a loop that pings unconditionally
        (py's 1.12 behaviour) sends many in that window. The client reads
        **manually**, so an inbound EXECUTE sits in the socket and is
        observable; nothing answers it on its behalf.

        ⚠ What makes this the right instrument: the damage 1.15 ① prevents is
        not a failed ping, it is the initiator's **next read** beginning
        mid-frame. A client-style initiator's defining property is that it does
        not read inbound EXECUTEs — so the only faithful test is one that
        doesn't either, and then looks at what is waiting.
        """
        from entity_core.peer.connection import Connection

        server = (
            PeerBuilder().with_keypair(Keypair.generate())
            .with_all_handlers()
            # `max_missed` high so a gated loop cannot demote us mid-test and
            # confuse "no ping" with "already given up".
            .with_keepalive_config(interval_ms=50, timeout_ms=50, max_missed=999)
            .build()
        )
        await server.start("127.0.0.1", 0)
        host, port = server._server.sockets[0].getsockname()[:2]
        client = await Connection.connect(host, port, Keypair.generate(), accept_identity=accept_any_peer)
        await _become_client_style(client)
        try:
            # ~20 keepalive intervals of doing absolutely nothing.
            await asyncio.sleep(1.0)
            try:
                frame = await asyncio.wait_for(
                    recv_envelope(client.reader), timeout=0.3,
                )
            except TimeoutError:
                frame = None
            assert frame is None, (
                "the accepting end sent an unsolicited request to a "
                "client-style initiator (EXTENSION-NETWORK 1.15 ①, core "
                f"§4.1): {frame.root.get('type')!r} — this corrupts the "
                "initiator's next read, and it is what py did from 1.12"
            )
        finally:
            client.close()
            await client.wait_closed()
            await server.stop()

    async def test_a_client_that_pings_is_then_probed(self):
        """The other half — without it, "never ping" would also pass.

        One `connect:ping` from the client is §5.0's second qualifying signal.
        After it, the acceptor's loop is unlocked and its next ping arrives
        within an interval. This is the row that proves the gate opens, and
        together with the one above it proves the gate is a gate rather than
        an off switch.
        """
        from entity_core.peer.connection import Connection
        from entity_core.protocol.entity import Entity
        from entity_core.protocol.envelope import Envelope
        from entity_core.protocol.messages import Execute, ExecuteResponse

        server = (
            PeerBuilder().with_keypair(Keypair.generate())
            .with_all_handlers()
            .with_keepalive_config(interval_ms=50, timeout_ms=50, max_missed=999)
            .build()
        )
        await server.start("127.0.0.1", 0)
        host, port = server._server.sockets[0].getsockname()[:2]
        client = await Connection.connect(host, port, Keypair.generate(), accept_identity=accept_any_peer)
        await _become_client_style(client)
        try:
            ping = Execute.create(
                uri=f"entity://{server.peer_id}/system/protocol/connect",
                operation="ping",
                params=Entity(
                    type="system/network/ping",
                    data={"timestamp": 1, "sequence": 1},
                ).to_dict(),
            )
            await client.send(Envelope(root=ping.to_entity()))
            pong = ExecuteResponse.from_entity(
                (await asyncio.wait_for(recv_envelope(client.reader), 5.0)).root
            )
            assert int(pong.status) == 200, repr(pong.result)

            # Now the acceptor may probe us. Read until an inbound EXECUTE
            # arrives — the connection is otherwise idle, so the only frames
            # are the server's pings.
            inbound = None
            deadline = asyncio.get_running_loop().time() + 3.0
            while asyncio.get_running_loop().time() < deadline:
                try:
                    frame = await asyncio.wait_for(
                        recv_envelope(client.reader), timeout=0.5,
                    )
                except TimeoutError:
                    continue
                if frame.root.get("type") == Execute.TYPE:
                    inbound = frame
                    break
            assert inbound is not None, (
                "the client pinged, which is §5.0's `has shown it serves` "
                "signal, and the accepting end still never probed it — the "
                "1.15 ① gate is stuck closed and this connection is watched "
                "by transport failure alone"
            )
            data = inbound.root.get("data", {})
            assert data.get("operation") == "ping", (
                f"the acceptor's unsolicited request was {data.get('operation')!r}, "
                "not a keepalive ping"
            )
        finally:
            client.close()
            await client.wait_closed()
            await server.stop()


def _all_conn_states(peer) -> list[PeerConnectionState]:
    """Every `PeerConnectionState` the peer is holding, however it stores them.

    Deliberately structural rather than reaching for one attribute: this test
    is about the keepalive gate, and it should not redden because the peer
    renamed a private container.
    """
    found: list[PeerConnectionState] = []
    for value in vars(peer).values():
        if isinstance(value, PeerConnectionState):
            found.append(value)
        elif isinstance(value, dict):
            found.extend(
                v for v in value.values() if isinstance(v, PeerConnectionState)
            )
        elif isinstance(value, (list, set, tuple)):
            found.extend(v for v in value if isinstance(v, PeerConnectionState))
    return found
