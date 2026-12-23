"""C-2's session-lived connection entity, and §4.10's pre-auth bounds.

Two rules that arrived together with the session and have the same shape: a
peer must hold **finite, declared** state about parties it has not
authenticated, and must hold **no** durable state about them at all.

.. rubric:: C-2 — `system/connection/{peer_id}/{session}`

> *"The entity lives as long as its session. It is written at establishment
> and removed at close or failure, and it is **never persisted: a peer holds
> no `system/connection` entry at boot**. No closed entries are kept."*
> (proposal B C-2, ruled; DRAFT 3 adds the two homes below)

* `status` loses `"closed"`, because no closed entry exists to carry it;
* `system/peer/status.connection` names the **live** session and is absent
  when none is live, *"so it never points at a removed entry"*.

The reasoning is *"state follows the authority that caused it, and a
stranger's handshake causes none that outlives the handshake"* — the write is
caused by any stranger's `authenticate`, so a kept entry is a durable record
of every stranger that ever connected.

.. rubric:: §4.10 (e)/(f)/(h) — and what each one actually protects

Each is *"finite and declared; past each, close with no byte"*:

* **(e)** concurrent sessions whose initiator is not yet authenticated.
  ⚠ *"SHOULD drop the oldest or a random one"* — this peer drops the
  **oldest**, which is the arm an attacker cannot steer: with random
  eviction, opening more of your own connections raises the chance of
  evicting a specific honest handshake.
* **(f)** time from accept to a verified `authenticate`. ⚠ **It bounds a
  session nobody authenticates, not the number of proof attempts** — those
  are bounded by §4.2's *"a refused `authenticate` is answered, then the
  responder drains and closes"* (one attempt per channel) and then by (h)
  on the channels. This note read *"a caller may now retry a proof as often
  as it likes"*, which is the §4.2 close missing.
* **(h)** handshakes begun per second, *"SHOULD also per source"*. Both
  limbs, because the global limb alone makes one noisy source a denial of
  service against every other.

⚠ **(g) is driven by the channel's own rows** (`_establish_channel`'s byte
budget), and (a)/(b)/(d) by their own files; this module is the three the
session added.
"""

from __future__ import annotations

import asyncio
import contextlib
import time

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import Peer, PeerBuilder, liveness
from entity_core.peer.connection import Connection
from entity_core.peer.peer import (
    HANDSHAKES_PER_SECOND_PER_SOURCE,
    PRE_AUTHENTICATION_DEADLINE_S,
    UNAUTHENTICATED_SESSION_BOUND,
)
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.session_transport import (
    SessionTransportError,
    TruncatedSessionError,
)
from entity_core.storage.emit import EmitContext
from tests.dial import accept_any_peer
from tests.session_helpers import open_channel, open_established

PORT = 19410


@pytest.fixture
async def server_peer():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT)
    yield peer
    await peer.stop()


def _connection_entries(peer: Peer) -> list[str]:
    return list(
        peer.entity_tree.list_prefix(
            peer.entity_tree.normalize_uri(liveness.CONNECTION_PATH_PREFIX),
        ),
    )


# ---------------------------------------------------------------------------
# C-2
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_entry_is_written_at_establishment_and_keyed_by_session(
    server_peer: Peer,
) -> None:
    """One session, one entry, under a path with a session segment."""
    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer)
    try:
        for _ in range(100):
            if _connection_entries(server_peer):
                break
            await asyncio.sleep(0.01)
        entries = _connection_entries(server_peer)
        assert len(entries) == 1, entries
        # `…/{peer_id_hex}/{session}` — four segments past the peer prefix.
        tail = entries[0].split("system/connection/", 1)[1]
        assert tail.count("/") == 1, (
            f"the path is {tail!r}; §3.13 keys it by session, so a second "
            f"session to the same peer does not overwrite the first"
        )
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_two_sessions_to_one_peer_keep_two_entries(
    server_peer: Peer,
) -> None:
    """⭐ **The defect the session key removes.**

    Keyed by peer alone, the second session **overwrote** the first's
    record — and then either session's close flipped the survivor's status,
    so one live connection could be described as closed. §4.2 permits more
    than one session between two peers, so this is a reachable state and not
    a hypothetical.
    """
    first = await Connection.connect("127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer)
    second = await Connection.connect("127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer)
    try:
        for _ in range(100):
            if len(_connection_entries(server_peer)) >= 2:
                break
            await asyncio.sleep(0.01)
        assert len(_connection_entries(server_peer)) == 2, (
            "two live sessions share one `system/connection` entry; keyed by "
            "peer the second overwrote the first"
        )
    finally:
        for conn in (first, second):
            conn.close()
            await conn.wait_closed()


@pytest.mark.asyncio
async def test_the_entry_is_removed_at_close_and_none_says_closed(
    server_peer: Peer,
) -> None:
    """Removed, not flipped — and `status` has no `"closed"` value to flip to."""
    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer)
    for _ in range(100):
        if _connection_entries(server_peer):
            break
        await asyncio.sleep(0.01)
    assert _connection_entries(server_peer)

    conn.close()
    await conn.wait_closed()

    for _ in range(200):
        if not _connection_entries(server_peer):
            break
        await asyncio.sleep(0.01)
    assert not _connection_entries(server_peer), (
        "a `system/connection` entry survived its session; C-2 removes it at "
        "close or failure and keeps no closed entries"
    )


def test_writing_a_closed_status_is_refused_by_the_writer() -> None:
    """The value is gone, and the writer says so rather than accepting it.

    A `ValueError` rather than a silent coercion: a caller passing
    `status="closed"` holds the pre-C-2 model, and the fix is at that call
    site. Accepting it and writing `"active"` instead would be the worst of
    the three options — the caller's intent lost, with no signal.
    """
    kp = Keypair.generate()
    peer = PeerBuilder().with_keypair(kp).build()
    with pytest.raises(ValueError, match="no `closed` value"):
        liveness.write_connection_status(
            peer.emit_pathway,
            remote_peer_id=kp.peer_id,
            remote_identity_hash=b"\x00" + b"\x11" * 32,
            transport="tcp",
            address="",
            status="closed",
            established_at=1,
            session="deadbeef",
        )


def test_no_entry_survives_a_boot() -> None:
    """⭐ **C-2's crash case, and the parenthesis is the whole reason.**

    *"It is never persisted: a peer holds no `system/connection` entry at
    boot (**a crash is a failure no close runs for**)."* Removal at close
    covers an orderly shutdown; a crash runs no close, so a peer restarting
    from a durable tree would come up claiming live sessions it does not
    have — and §3.13's consumers read this entity as active session state.

    The fixture plants an entry the way a crash would leave one: written,
    with no close. Construction is the only moment a peer knows it holds no
    sessions at all, so it is the only place this can be answered.
    """
    kp = Keypair.generate()
    first = PeerBuilder().with_keypair(kp).build()
    first.emit_pathway.emit(
        liveness.connection_path(b"\x00" + b"\x22" * 32, "stalesession"),
        Entity(
            type="system/connection",
            data={
                "peer_id": "2KZFstale",
                "transport": "tcp",
                "address": "",
                "status": "active",
                "established_at": 1,
            },
        ),
        EmitContext.bootstrap(),
    )
    assert _connection_entries(first), "the fixture planted nothing"

    # A restart over the same durable state. `PeerBuilder` takes no store,
    # so the second peer is built and then handed the first's tree — which
    # is the same ordering a real restart has (the state predates the
    # construction), and the sweep is re-run against it explicitly so the
    # row measures the sweep rather than the builder's defaults.
    second = PeerBuilder().with_keypair(kp).build()
    # ⚠ **The emit pathway holds its own references**, so swapping the
    # peer's `entity_tree` alone leaves every write going to the old one —
    # which is how the first version of this row "passed the sweep" while
    # deleting from a tree nobody was reading.
    from entity_core.storage.emit import EmitPathway

    second.content_store = first.content_store
    second.entity_tree = first.entity_tree
    second.emit_pathway = EmitPathway(first.content_store, first.entity_tree)
    assert _connection_entries(second), "the planted entry is not visible"

    second._sweep_stale_connection_entries()
    assert not _connection_entries(second), (
        "a `system/connection` entry survived the boot sweep; C-2 says a "
        "peer holds none at boot, and a crash is a failure no close runs for"
    )


# ---------------------------------------------------------------------------
# §4.10 (e), (f), (h)
# ---------------------------------------------------------------------------


def test_each_bound_is_finite_and_declared() -> None:
    """§4.10's contract is *"enforce a finite declared bound"*, not a value.

    *"Values are informative recommended defaults, not normative
    constants … a deployment MAY raise, lower, or widen the bounds and stay
    conformant."* So the row asserts finiteness and the declaration, and
    checks (f) against §4.10's own recommendation only to catch a typo'd
    order of magnitude.
    """
    assert 0 < UNAUTHENTICATED_SESSION_BOUND < float("inf")
    assert 0 < PRE_AUTHENTICATION_DEADLINE_S < float("inf")
    assert PRE_AUTHENTICATION_DEADLINE_S == 10.0, (
        "§4.10 (f) recommends 10 s; a deployment may change it, but a "
        "change here should be deliberate"
    )
    assert 0 < HANDSHAKES_PER_SECOND_PER_SOURCE < float("inf")


@pytest.mark.asyncio
async def test_a_refused_channel_leaves_no_entry_in_the_bound(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """⛔ **The leak the cohort gate found, and the shape to remember.**

    (e)'s set was appended at accept and discharged on exactly two paths —
    a verified `authenticate`, and the message loop's `finally`. **A refused
    channel reaches neither**: it logs, pops `_live_sessions`, and returns
    before the loop's `try` begins. So every hostile or probing caller left
    one entry behind permanently, `len > bound` became permanently true, and
    from then on every accepted connection evicted the oldest **live** one.
    Against go's validator: 133 channel refusals and 199 live connections
    dropped.

    ⭐ **A bound whose bookkeeping leaks refuses honest callers at a rate set
    by how often it is attacked** — and it does it while reporting the
    bound's own, conformant-looking reason.

    The row drives more refusals than the bound so a leak cannot hide under
    the ceiling, and then asserts an honest session still establishes.
    """
    from entity_core.peer import peer as peer_module

    monkeypatch.setattr(peer_module, "UNAUTHENTICATED_SESSION_BOUND", 2)
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT + 6)
    try:
        for _ in range(6):
            # An invalid flight 1: the offer is unreadable, so §4.0 refuses
            # the channel and closes with no byte.
            _reader, writer = await asyncio.open_connection(
                "127.0.0.1", PORT + 6,
            )
            writer.write(b"\xff" * 16)
            await writer.drain()
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

        for _ in range(200):
            if not peer._unauthenticated:
                break
            await asyncio.sleep(0.01)
        assert peer._unauthenticated == [], (
            f"{len(peer._unauthenticated)} refused channels are still "
            f"counted against §4.10 (e); the set only drains on a verified "
            f"`authenticate` or the message loop's finally, and a refused "
            f"channel reaches neither"
        )

        # And the bound still admits an honest caller, which is the half a
        # leak takes away.
        established, response = await open_established("127.0.0.1", PORT + 6)
        try:
            assert int(response.root["data"]["status"]) == 200, response.root
        finally:
            await established.aclose()
    finally:
        await peer.stop()


@pytest.mark.asyncio
async def test_the_handshake_rate_bound_closes_with_no_byte(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """§4.10 (h), per source — and **no byte**, which is the half to check.

    `429 rate_limited` is the code for a `renew` on an **established**
    session (§4.4). Before establishment nothing can be authenticated, so
    there is nothing an answer could be authenticated as: *"past each, close
    with no byte."* A peer that answered here would be emitting a frame to a
    party it has not authenticated, on a connection it is refusing.

    ⚠ **The constant is lowered for the row, and the reason is worth
    recording.** The shipped per-source bound is sized so that legitimate use
    is never what it refuses — a conformance harness opens one connection per
    check from one address — so reaching it by *opening connections* takes
    longer than the one-second window: each handshake is an ML-KEM
    encapsulation, so a sequential loop can never fill the window and the row
    measured nothing while passing. Lowering the bound makes the row drive
    the rule instead of the hardware.
    """
    from entity_core.peer import peer as peer_module

    monkeypatch.setattr(peer_module, "HANDSHAKES_PER_SECOND_PER_SOURCE", 2)
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT + 2)
    try:
        refused = 0
        opened = []
        try:
            for _ in range(6):
                try:
                    opened.append(await open_channel("127.0.0.1", PORT + 2))
                except Exception:
                    # Either the channel never completed or the first frame
                    # never arrived: both are the close-with-no-byte.
                    refused += 1
            assert refused > 0, (
                "six handshakes from one source were all accepted with the "
                "per-source bound at 2; §4.10 (h) bounds them per second and "
                "SHOULD bound them per source"
            )
        finally:
            for session in opened:
                await session.aclose()
    finally:
        await peer.stop()


def test_the_rate_window_expires_and_counts_per_source(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The window arithmetic, driven on the predicate both doors share.

    Two properties the behavioural row cannot see: entries older than a
    second are **dropped** (so the bound is a rate and not a lifetime cap),
    and the per-source count is taken over that window rather than over all
    history. A peer that never expired entries would refuse every honest
    caller after its first busy second — a failure that looks like the
    network.

    ⚠ **This row read `inspect.getsource(Peer._handle_connection)` for two
    substrings** while the window was inline there. It is a predicate now
    (`renew` counts against the same one), so the arithmetic can be driven
    instead of grepped — and a grep for `"now - t < 1.0"` would have gone
    green on the comment that explains it.
    """
    from entity_core.peer import peer as peer_module

    monkeypatch.setattr(peer_module, "HANDSHAKES_PER_SECOND_PER_SOURCE", 2)
    peer = PeerBuilder().with_keypair(Keypair.generate()).build()

    assert peer._handshake_rate_admit("10.0.0.1")
    assert peer._handshake_rate_admit("10.0.0.1")
    assert not peer._handshake_rate_admit("10.0.0.1"), (
        "the per-source limb did not fire at its bound"
    )
    # A different source is unaffected — the limb is per source, not a
    # global budget one source can consume.
    assert peer._handshake_rate_admit("10.0.0.2"), (
        "one source past its limb refused another source's handshake"
    )

    time.sleep(1.05)
    assert peer._handshake_rate_admit("10.0.0.1"), (
        "the window did not expire; §4.10 (h) is a rate, so a bound that "
        "never forgets is a lifetime cap and refuses honest callers forever"
    )


@pytest.mark.asyncio
async def test_connect_renew_counts_against_the_rate_bound(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """⭐ **§4.10 (h) names `renew`, and renewal is the door that is open.**

    *"`connect:renew` counts against it and is refused **429
    `rate_limited`** past it."* The bound built at the accept path alone is
    the one an **authenticated** caller walks around: renewal needs neither
    `author` nor `capability` (§4.2a), so it is the one connect operation a
    live session can repeat without limit, and each one costs a policy
    assembly and a mint.

    ⚠ **The disposition differs from the accept path's and that is the
    spec's own asymmetry**: here there *is* an established session to answer
    on, so the refusal is a coded frame rather than a close with no byte.
    """
    from entity_core.peer import peer as peer_module

    monkeypatch.setattr(peer_module, "HANDSHAKES_PER_SECOND_PER_SOURCE", 2)
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_all_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT + 5)
    try:
        conn = await Connection.connect(
            "127.0.0.1", PORT + 5, Keypair.generate(), accept_identity=accept_any_peer,
        )
        try:
            codes = []
            for _ in range(4):
                response = await asyncio.wait_for(
                    conn.execute(
                        uri=(
                            f"entity://{peer.keypair.peer_id}/system/protocol/"
                            f"connect"
                        ),
                        operation="renew",
                        params={"type": "primitive/any", "data": {}},
                        authenticated=False,
                    ),
                    timeout=5.0,
                )
                # ⚠ **The code is at `result.data.code`, not `result.code`.**
                # `ExecuteResponse` is constructed with a flat
                # `{code, message}` and `to_entity()` wraps it as a
                # `system/protocol/error` entity — so a row reading
                # `result["code"]` sees `None` and would have been satisfied
                # by a 429 carrying any code at all, or none.
                result = response.result or {}
                codes.append(
                    (response.status, (result.get("data") or {}).get("code")),
                )
                if response.status == 429:
                    break
            assert (429, "rate_limited") in codes, (
                f"four renewals from one source under a per-source bound of "
                f"2 were all admitted: {codes}"
            )
        finally:
            conn.close()
            await conn.wait_closed()
    finally:
        await peer.stop()


async def _is_alive(session) -> bool:
    """Probe a session by asking for something it must answer.

    A second `authenticate` on an established session is §4.7 step 3's named
    example and is answered `409 connection_already_established` — so an
    answer at all is the liveness signal, and the code tells a live
    established session from a peer that re-ran the handshake.
    """
    from entity_core.handlers.connect import create_connect_authenticate_execute

    execute, included = create_connect_authenticate_execute(
        Keypair.generate(), session.binding,
    )
    try:
        await session.send(
            Envelope(root=execute.to_entity(), included=included),
        )
        response = await asyncio.wait_for(session.recv(), timeout=3.0)
    except (TimeoutError, ConnectionError, asyncio.IncompleteReadError):
        # ⚠ **Only the transport's own failures are read as "closed".** A
        # bare `except Exception` here read a `NameError` in this helper as a
        # dead session, so the row failed with the message it would have
        # printed for the defect it was written to catch — the exact shape
        # `tests/session_helpers.py` exists to prevent.
        return False
    return int(response.root["data"]["status"]) == 409


@pytest.mark.asyncio
async def test_an_established_session_is_not_evictable_by_the_bound(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """⭐ **(e) counts the UNAUTHENTICATED, and the discharge is the rule.**

    The first build appended every accepted connection to the bound's list
    and removed it only at **close**, so an established session stayed in it
    for its whole life. Eviction drops the oldest, so the longest-lived
    *authenticated* session was the first thing the next stranger's handshake
    tore down — §4.10 (e) inverted into a lever for closing established
    sessions, driven entirely by unauthenticated input.

    The bound is lowered to 1 so one further handshake is over it.
    """
    from entity_core.peer import peer as peer_module

    monkeypatch.setattr(peer_module, "UNAUTHENTICATED_SESSION_BOUND", 1)
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT + 3)
    try:
        established, response = await open_established("127.0.0.1", PORT + 3)
        try:
            assert int(response.root["data"]["status"]) == 200, response.root
            assert peer._unauthenticated == [], (
                "an established session is still counted among the "
                "unauthenticated; §4.10 (e) bounds sessions whose initiator "
                "is NOT YET authenticated"
            )
            stranger = await open_channel("127.0.0.1", PORT + 3)
            try:
                await asyncio.sleep(0.2)
                assert await _is_alive(established), (
                    "an established session was closed by a stranger's "
                    "handshake under §4.10 (e)'s bound"
                )
            finally:
                await stranger.aclose()
        finally:
            await established.aclose()
    finally:
        await peer.stop()


@pytest.mark.asyncio
async def test_an_established_session_outlives_the_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """(f) is *"accept to a verified `authenticate`"*, and it stops there.

    The deadline task re-reads the phase when it fires, so this row holds the
    arm a cancellation bug cannot reach: a session that authenticated inside
    the window must still be open well past it.
    """
    from entity_core.peer import peer as peer_module

    monkeypatch.setattr(peer_module, "PRE_AUTHENTICATION_DEADLINE_S", 0.3)
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT + 4)
    try:
        established, response = await open_established("127.0.0.1", PORT + 4)
        try:
            assert int(response.root["data"]["status"]) == 200, response.root
            await asyncio.sleep(0.6)
            assert await _is_alive(established), (
                "an established session was closed by §4.10 (f)'s deadline; "
                "the bound is on the time to a verified `authenticate`"
            )
        finally:
            await established.aclose()
    finally:
        await peer.stop()


@pytest.mark.asyncio
async def test_an_unauthenticated_session_is_closed_past_the_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """§4.10 (f): accept, say nothing, and be closed.

    ⚠ **The deadline is on the whole pre-authentication period, not on any
    one read**, which is why the implementation is a task rather than a read
    timeout: a caller that sent a byte every nine seconds would defeat a
    per-read timeout, and that is precisely the shape this bounds. The row
    holds the deadline's *existence*; the shortened value keeps it fast.
    """
    from entity_core.peer import peer as peer_module

    monkeypatch.setattr(peer_module, "PRE_AUTHENTICATION_DEADLINE_S", 0.3)
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT + 1)
    try:
        session = await open_channel("127.0.0.1", PORT + 1)
        try:
            # The channel is up and the first frame has arrived; this caller
            # simply never authenticates.
            #
            # ⚠ **The expected set is the transport's end-of-direction
            # errors, not bare `Exception`.** A close *with no byte* reaches
            # a reader as a dead direction — a truncation (`§4.0`: a
            # direction that ends without a received `CLOSE` was truncated),
            # an incomplete read, or a reset — and naming them is what stops
            # this row passing on a `TimeoutError` from a peer that kept the
            # session open, which is the exact failure it exists to catch.
            with pytest.raises(
                (
                    TruncatedSessionError,
                    SessionTransportError,
                    asyncio.IncompleteReadError,
                    ConnectionError,
                    EOFError,
                ),
            ):
                await asyncio.wait_for(session.recv(), timeout=3.0)
        finally:
            await session.aclose()
    finally:
        await peer.stop()
