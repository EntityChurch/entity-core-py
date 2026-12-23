"""`EXTENSION-NETWORK` 1.12 — both ends run the keepalive, not just the dialer.

    Every established full-duplex connection runs the keepalive at both ends,
    inbound or outbound, for as long as it is held (`tcp`, `websocket`,
    `webrtc`, `quic`). On `http` the originating end runs it; `http-poll`
    carries no EXECUTE, so neither does. Duplicate pings are conformant; sleeps
    SHOULD be jittered within `[0.75 × interval, interval]`; **an answered
    inbound ping is activity, a loop's own ping is not**.

.. rubric:: Why the old scoping looked defensible

`EXTENSION-NETWORK` **1.11** — the revision before the correction — scoped the
keepalive to *"the pool"* and said it cost nothing, and this peer implemented
exactly that: `RemotePeerPool._start_keepalive`, one call site, on the dial
path. The argument was that the serve loop sees an inbound connection die as a
read error, so the acceptor needs no prober.

**1.12 rules that reasoning wrong, and the counter-example is the point:** a
counterpart that stops *without closing* — a dropped NAT mapping, a frozen
host, a stalled event loop — produces **no read error at all** on an idle
connection. There is nothing to read. The acceptor holds a dead socket
indefinitely, believing it has a live peer, and the §5.4 demotion that should
fire never does. A read error only reports a counterpart that *managed to
close*, which is the failure mode that needs no detector.

.. rubric:: The plumbing was already here

`entity-core-keystone` reviewed the sibling implementation and concluded the
accepted side *"has no way to send a request and match its reply"*; arch
checked that and corrected it (packet `2026-10-01-d` §3.2). The same holds
here: `PeerConnectionState.pending_reentry` already demuxes
`EXECUTE_RESPONSE` by `request_id` on this exact wire, for §6.11(b) reentry.
**It was a missing loop, not missing plumbing** — which is why this lands as
one function and a stamp rather than a transport change.

.. rubric:: How these rows are driven

With a `KeepaliveConfig` of tens of milliseconds, so they are fast and
deterministic rather than sleeping out the 30 s default. What they assert is
the *mechanism* — that a loop exists on the accepted side, that it suppresses
under inbound traffic, and that it does not suppress itself — not the default
timings, which are impl-defined (§12.4).
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import Peer, PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.peer.liveness import KeepaliveConfig
from tests.dial import accept_any_peer

PORT = 19096

#: Short enough to drive, long enough that a single `await asyncio.sleep`
#: in a row below spans several loop ticks.
FAST = KeepaliveConfig(interval_ms=40, timeout_ms=60, max_missed=3)


@pytest.fixture
async def server_peer():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers()
        .with_keepalive_config(
            interval_ms=FAST.interval_ms,
            timeout_ms=FAST.timeout_ms,
            max_missed=FAST.max_missed,
        )
        .debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT)
    yield peer
    await peer.stop()


def _accepted_states(peer: Peer) -> list:
    """The live accepted-connection states, by way of the §6.11(b) seams."""
    return [ch.conn_state for ch in peer._inbound_reentry.values()]


@pytest.mark.asyncio
async def test_an_accepted_connection_runs_a_keepalive_loop(
    server_peer: Peer,
) -> None:
    """The row. An accepted connection has a live loop of its own.

    This is the whole of 1.12's change for this peer, and asserting the
    *existence* of the task is deliberate: the observable the spec cares
    about (a silent counterpart gets detected) cannot be produced without
    simulating a host that stops without closing, and the loop's presence is
    the necessary condition for it. The two rows after this one assert the
    loop's behaviour.
    """
    keypair = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", PORT, keypair, accept_identity=accept_any_peer)
    try:
        states = _accepted_states(server_peer)
        assert len(states) == 1, (
            f"expected one accepted connection, found {len(states)}"
        )
        task = states[0].keepalive_task
        assert task is not None and not task.done(), (
            "the accepted connection has no running keepalive loop; 1.12 "
            "requires the loop at BOTH ends, and a read error only reports a "
            "counterpart that managed to close"
        )
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_the_loop_ends_with_its_connection(
    server_peer: Peer,
) -> None:
    """*"for as long as it is held"* — and no longer.

    A loop that outlived its connection would hold the writer open and ping
    into a closed socket forever, which is a leak rather than a detector.
    """
    keypair = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", PORT, keypair, accept_identity=accept_any_peer)
    states = _accepted_states(server_peer)
    task = states[0].keepalive_task
    assert task is not None

    conn.close()
    await conn.wait_closed()
    # Let the serve loop's `finally` run.
    for _ in range(50):
        if task.done() or task.cancelled():
            break
        await asyncio.sleep(0.02)

    assert task.done() or task.cancelled(), (
        "the keepalive loop outlived its accepted connection; it holds the "
        "writer, so it must be scoped to the connection"
    )


@pytest.mark.asyncio
async def test_inbound_traffic_suppresses_the_loops_ping(
    server_peer: Peer,
) -> None:
    """§5.4 adaptive suppression, and the half that was easy to get wrong.

    *"An answered inbound ping is activity"* — so a connection carrying real
    traffic should not also carry prober pings. The stamp is taken on
    **inbound** frames only; a loop that also stamped its own ping would
    suppress itself forever on an idle connection and detect nothing, which
    is the inverse bug and the one worth a row.

    Asserted on the stamp rather than on a ping count because the ping is
    answered by the counterpart's own serve loop and is not separately
    observable from here; the stamp is what the suppression actually reads.
    """
    keypair = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", PORT, keypair, accept_identity=accept_any_peer)
    try:
        state = _accepted_states(server_peer)[0]
        before = state.last_activity
        response = await conn.execute(
            uri=f"entity://{server_peer.peer_id}/system/status",
            operation="get",
        )
        assert int(response.status) == 200
        after = state.last_activity
    finally:
        conn.close()
        await conn.wait_closed()

    assert after > before, (
        "an answered inbound EXECUTE did not count as activity, so the "
        "acceptor will ping a connection that is demonstrably alive"
    )


@pytest.mark.asyncio
async def test_an_idle_connection_is_not_suppressed_into_silence(
    server_peer: Peer,
) -> None:
    """The inverse row, and the reason the stamp is inbound-only.

    An idle connection's only traffic is the two loops pinging each other.
    If a successful pong stamped `last_activity`, every subsequent tick
    would find recent "activity" and skip its ping — the loop would silence
    itself after exactly one probe and the detector would be decorative.

    Driven by letting several intervals pass with no application traffic and
    asserting the stamp has NOT moved: the loop is running (previous rows),
    the connection is alive, and nothing it did counts as activity.
    """
    keypair = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", PORT, keypair, accept_identity=accept_any_peer)
    try:
        state = _accepted_states(server_peer)[0]
        # One inbound frame to establish a baseline the loop could wrongly
        # refresh, then go quiet for several intervals.
        await conn.execute(
            uri=f"entity://{server_peer.peer_id}/system/status",
            operation="get",
        )
        baseline = state.last_activity
        await asyncio.sleep(FAST.interval_ms / 1000.0 * 6)
        assert state.keepalive_task is not None
        assert not state.keepalive_task.done(), (
            "the loop exited during an idle period — it must keep watching "
            "for as long as the connection is held"
        )
        drifted = state.last_activity
    finally:
        conn.close()
        await conn.wait_closed()

    assert drifted == baseline, (
        f"`last_activity` moved from {baseline} to {drifted} with no inbound "
        f"application traffic. A loop's own ping is NOT activity; counting it "
        f"suppresses the next probe and the detector stops after one"
    )


@pytest.mark.asyncio
async def test_a_dialed_client_answers_an_inbound_keepalive_ping(
    server_peer: Peer,
) -> None:
    """The second defect this unit found, and the more serious one.

    A `Connection` with no `inbound_dispatcher` — **every plain SDK client,
    i.e. every `Connection` not owned by a `Peer`** — logged and dropped
    inbound EXECUTEs, so it answered no ping at all.

    That was survivable only while the cohort ran the keepalive on dial
    paths alone, which is what `EXTENSION-NETWORK` 1.11 scoped it to. Under
    **1.12 both ends probe**: a conformant `entity-core-go` or
    `entity-core-rust` peer now pings every connection we dial to it, gets
    nothing back, and demotes us to `suspect` and then closes — on a
    connection that was never broken. From our side that arrives as an
    unexplained disconnect after `interval × max_missed` of idleness, with
    nothing in our logs and nothing wrong with the socket.

    So this row is not about our acceptor loop; it is about **being a
    conformant counterpart to somebody else's**. It is driven here because
    our own acceptor loop is the only prober available to drive it with, and
    it is the reason `test_an_idle_connection_is_not_suppressed_into_silence`
    above can discriminate at all: before this, the acceptor's pings went
    unanswered and that row passed for the wrong reason (measured — the
    mutation that counts a loop's own pong as activity did not fail it).

    ⭐ **And this is now `EXTENSION-NETWORK` 1.13's vector, which is this
    peer's own ask landing.** We routed the gap as an ask rather than an FYI
    (`ROUTING-2026-10-01-a` §3): the obligation to *answer* `connect:ping`
    attaches to any end of a full-duplex connection, and §12.1 addressed it to
    a role that has a handler stack. 1.13 §5.0 generalizes it — *"every end of
    an established full-duplex connection MUST answer each `connect:ping`,
    including an end that serves no handlers and runs no loop"* — and names
    exactly this fixture: a dialing client that serves nothing answers, and is
    not demoted. Running the loop stays a peer's obligation, which is the half
    this row deliberately does not assert of the client.
    """
    keypair = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", PORT, keypair, accept_identity=accept_any_peer)
    try:
        state = _accepted_states(server_peer)[0]
        task = state.keepalive_task
        assert task is not None

        # Idle for well past the time a non-answering client would be torn
        # down. The budget has to count the per-ping TIMEOUT, not just the
        # interval: each miss costs `interval × jitter + timeout`, so
        # `interval × (max_missed + 3)` is short of three misses and the row
        # passed under a mutation that stopped the client answering —
        # measured. `(interval + timeout) × (max_missed + 2)` clears it.
        budget_s = (FAST.interval_ms + FAST.timeout_ms) / 1000.0
        await asyncio.sleep(budget_s * (FAST.max_missed + 2))

        assert not task.done(), (
            "the acceptor's keepalive loop exited during an idle period — it "
            "exhausted max_missed and closed a healthy connection, because "
            "the dialed client answered no pings"
        )
        # And the connection is still usable, which is the property a
        # task-liveness assertion alone would not establish.
        response = await conn.execute(
            uri=f"entity://{server_peer.peer_id}/system/status",
            operation="get",
        )
        assert int(response.status) == 200, (
            f"the connection answered {int(response.status)} after an idle "
            f"period longer than interval x max_missed; the keepalive tore "
            f"down a live connection"
        )
    finally:
        conn.close()
        await conn.wait_closed()
