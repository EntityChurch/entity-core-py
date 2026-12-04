"""Connection wrapper with EXECUTE-based connect handshake.

Uses EXECUTE messages with target-matching for signatures.
The Connection.connect() API remains the same - it returns a ready-to-use Connection.

Class G / F-WB28 — Transport-level multiplexing.

The post-handshake :meth:`Connection.execute` path multiplexes concurrent
callers over one wire by demultiplexing inbound ``EXECUTE_RESPONSE`` frames
on ``request_id`` into per-request ``asyncio.Future`` slots. Pre-fix shape
(``send`` then ``recv`` with no lock) had undefined behavior under
concurrent callers: bytes-write races (frame corruption) AND recv races
(responses delivered to the wrong caller's await). Same Class G root cause
that core-go fixed in ``6ebdd78`` Option A; different failure mode (Go
deadlocked on a per-connection mutex held across send+recv; Python had
no mutex at all and races opaquely).

Mechanism:

* A background reader task per :class:`Connection` reads frames and
  dispatches each ``EXECUTE_RESPONSE`` by ``request_id`` into the matching
  pending ``Future``. An inbound ``EXECUTE`` is **not** a response — it is
  the counterpart originating to us over the connection we dialed — and is
  handed to :attr:`Connection.inbound_dispatcher` (V7 §6.11(b) dialer-side
  reentry; see "Reach-back serving" below). Any other frame type is logged
  and dropped.
* :meth:`execute` registers a ``Future`` keyed by ``request_id`` *before*
  sending the wire bytes, acquires the per-connection write lock so frame
  bytes don't interleave under concurrent writers, releases the lock, and
  awaits the ``Future`` with a per-request deadline (independent of any
  other inflight request on the same connection — no shared
  ``net.Conn.SetDeadline``-style cross-talk).
* :meth:`close` cancels the reader and fails every pending ``Future`` so
  callers don't hang on a closed connection.

The handshake itself stays serial (uses ``recv_envelope(reader)`` directly,
not the reader task); the reader is started at the end of :meth:`connect`
once handshake-time recv() calls are done.

Reach-back serving — EXTENSION-SIGNALING §6.5 (b) `[MUST]`
----------------------------------------------------------

A dialer that only demuxes responses has built **half** of a symmetric
establishment. After a §6.5 (b) trigger-(b) establishment the acceptor holds
a reciprocal grant and may originate to us spontaneously; if this reader
treats every inbound frame as "a response awaiting a local waiter" that
origination is dropped as an orphan and *nothing reports a failure* — the
mint succeeds, the grant verifies, and no handler is ever reached. It is
loopback-invisible in the same way ``fire_at`` is (§11.5.1): every
individual step succeeds. Minting authority is the visible half; serving
the reach-back is the invisible one.

So an inbound ``EXECUTE`` on a connection we dialed is dispatched through
:attr:`inbound_dispatcher`, which :class:`~entity_core.peer.peer.Peer` wires
to the same handler path (and the same per-peer concurrency bound) that
serves *accepted* connections. Responses go out under the **same**
``_write_lock`` our own outbound EXECUTEs take, so the two interleave
safely; ``request_id`` correlates each. A :class:`Connection` built without
a peer (a bare test client, the CLI) leaves the hook unset and keeps the
old log-and-drop behaviour — there is no handler stack to serve with.

*(Found by entity-core-go 2026-08-05 building the §8.1 vector: authority was
real and the dispatch still timed out. Go had server-side reentry since
always and no dialer-side; so did we.)*
"""

from __future__ import annotations

import asyncio
import inspect
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from entity_core.crypto.identity import Keypair, is_canonical_peer_id
from entity_core.handlers.connect import (
    ConnectError,
    DiscoveryDialRefusedError,
    connect_refusal,
    create_connect_authenticate_execute,
    create_connect_hello_execute,
    hello_membership_defect,
    verify_connect_authenticate_response,
)
from entity_core.peer.session import Session
from entity_core.protocol.auth import create_authenticated_request
from entity_core.protocol.bounds import Bounds
from entity_core.protocol.envelope import Envelope
from entity_core.utils.ecf import (
    ALG_ECFV1_SHA256,
    default_advertised_hash_formats,
    negotiate_active_hash_format,
)
from entity_core.protocol.framing import (
    recv_envelope,
    send_envelope,
    send_raw_frame,
)
from entity_core.protocol.messages import Execute, ExecuteResponse

logger = logging.getLogger(__name__)


# Default per-request deadline. Chosen to exceed the 15s connection-level
# i/o timeout that Class G's failure mode previously surfaced as, so a
# legitimately-slow handler doesn't false-positive as a timeout while a
# truly-stuck connection still surfaces within a bounded window.
DEFAULT_REQUEST_TIMEOUT_SECONDS: float = 60.0


def _ingest_handshake_envelope(
    sink: "Callable[[Envelope], None] | None", envelope: Envelope,
) -> None:
    """§6.5 ingestion for the two envelopes :meth:`Connection.connect` receives
    **before a Connection exists** (the hello response and the
    connect/authenticate response).

    Same semantics as :meth:`Connection._ingest`; it is a free function only
    because the handshake is serial and instance-less at that point. Kept
    beside the class rather than inlined twice so a third handshake receipt
    cannot pick up a different rule — the two-hand-rolled-copies shape, which
    is exactly how ingestion came to be defined per-surface in the first place.
    """
    if sink is None or not envelope.included:
        return
    try:
        sink(envelope)
    except Exception as e:  # noqa: BLE001 — inert ingestion, never fatal
        logger.warning("envelope ingestion failed during handshake: %s", e)


@dataclass
class Connection:
    """Wrapper around an authenticated connection.

    Attributes:
        reader: AsyncIO stream reader.
        writer: AsyncIO stream writer.
        session: The authenticated session info.
        keypair: This peer's keypair (for signing requests).
        capability: Capability dict granted by the remote peer (preserves content_hash).
        capability_chain: All supporting entities for the capability (signature, granter identity).
    """

    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    session: Session
    keypair: Keypair
    capability: dict[str, Any] | None = None
    capability_chain: list[dict[str, Any]] | None = None
    # V7 v7.69 §4.5a — the connection's negotiated active content_hash_format.
    # Every authenticated request on this connection is authored under it so
    # ``execute.author`` matches the cap grantee issued during the handshake.
    # Defaults to SHA-256 (§4.5 floor); `connect` overwrites it after hello.
    active_hash_format: int = ALG_ECFV1_SHA256
    # Class G / F-WB28 multiplexing state. Created lazily on first send
    # (must be inside the running event loop). Initialized by
    # :meth:`_ensure_reader_started`, which is called at the tail of
    # :meth:`connect` after the handshake-time recv() calls complete.
    _pending: dict[str, asyncio.Future[Envelope]] = field(default_factory=dict)
    _reader_task: asyncio.Task[None] | None = None
    _write_lock: asyncio.Lock | None = None
    _closed: bool = False  # signature, granter identity, etc.
    # V7 §6.11(b) dialer-side reentry / EXTENSION-SIGNALING §6.5 (b)
    # "Reach-back serving" [MUST] — see the module docstring. Set by the
    # owning Peer when it dials; ``None`` on a bare Connection, which then
    # logs and drops an inbound EXECUTE as before (nothing to serve with).
    inbound_dispatcher: "Callable[[Envelope], Awaitable[None]] | None" = None
    #: In-flight reach-back handler tasks, tracked so close() can cancel
    #: them and the GC cannot reap one mid-dispatch.
    _inbound_tasks: set[asyncio.Task[None]] = field(default_factory=set)
    # EXTENSION-SIGNALING §6.5 (b) "The discriminator is the rendezvous key,
    # locally-derived, never wire-carried" [MUST]: was this establishment
    # reached by meeting at a §3 rendezvous key? Set by whoever drove the
    # establishment BEFORE the handshake runs; read at the handshake's tail
    # to decide whether to mint the reciprocal grant. Never read from the
    # wire — a field the counterpart sets is the §7.4.1 one-sided-claim
    # failure shape. Defaults False: a dial to a resolved transport endpoint
    # is asymmetric and mints nothing.
    established_via_rendezvous_key: bool = False
    #: The ``PeerConnectionState`` the owning peer serves reach-back frames
    #: under. Set by ``Peer._attach_dialed_connection``; ``None`` on a bare
    #: Connection. Also the slot the reciprocal grant would live in were this
    #: side the acceptor (it is not — a dialer mints, it does not receive).
    serving_state: Any | None = None
    #: The remote's identity entity exactly as it authored it (the §6.6 cap's
    #: granter identity, lifted from the authenticate response). The §6.5 (b)
    #: mint names the grantee by ITS content hash — never the §3.2 peer-id.
    remote_identity: dict[str, Any] | None = None
    #: §6.5 envelope-`included` signature ingestion, generalized at 0.8.2.19
    #: (E4 / keystone F64): *"Ingestion binds ANY received envelope carrying an
    #: `included` map — it is a property of the envelope, not of a surface."*
    #: Set by the owning ``Peer`` when it dials (and passed to :meth:`connect`
    #: so the handshake's own two responses are covered); ``None`` on a bare
    #: ``Connection``, which has no store to bind into.
    envelope_ingest: "Callable[[Envelope], None] | None" = None

    def _ingest(self, envelope: Envelope) -> None:
        """Run §6.5 ingestion over a **received** envelope, if the owner
        supplied a sink.

        Called at every point this class takes an envelope off the wire. That
        is deliberate and is the whole shape of the fix: the rule is stated as
        an invariant over envelopes precisely because enumerating surfaces is
        what left `EXECUTE_RESPONSE` unbound after connect/authenticate was
        enumerated — *"two surfaces were enumerated one at a time, each after
        a failure."*

        Best-effort, on the same terms as ingestion itself (§1.5): a malformed
        `included` map must not kill the reader loop and orphan every pending
        caller. The frame it rode with is still validated downstream.
        """
        if self.envelope_ingest is None or not envelope.included:
            return
        try:
            self.envelope_ingest(envelope)
        except Exception as e:  # noqa: BLE001 — inert ingestion, never fatal
            logger.warning("envelope ingestion failed on a received frame: %s", e)

    async def send(self, envelope: Envelope) -> None:
        """Send an envelope.

        Args:
            envelope: The envelope to send.
        """
        await send_envelope(self.writer, envelope)

    async def send_raw_frame(self, payload: bytes) -> None:
        """Write pre-encoded envelope bytes verbatim as one length-prefixed
        frame (EXTENSION-RELAY §3.1.1 / §10.4 terminal-hop raw-frame delivery).

        No decode, re-encode, or re-sign — the relay forwards the source's
        original inner-envelope bytes unchanged so the destination verifies the
        source's signature + capability chain exactly as on a direct connection
        (§9). Takes the per-connection write lock so the bytes don't interleave
        with concurrent :meth:`execute` writers on the same wire.
        """
        if self._write_lock is not None:
            async with self._write_lock:
                await send_raw_frame(self.writer, payload)
        else:
            await send_raw_frame(self.writer, payload)

    async def recv(self) -> Envelope:
        """Receive an envelope.

        Returns:
            The received envelope.
        """
        envelope = await recv_envelope(self.reader)
        self._ingest(envelope)
        return envelope

    async def execute(
        self,
        uri: str,
        operation: str,
        params: dict[str, Any] | None = None,
        authenticated: bool = True,
        resource: dict[str, Any] | None = None,
        deliver_to: dict[str, Any] | None = None,
        deliver_token_entity: dict[str, Any] | None = None,
        deliver_token_chain: list[dict[str, Any]] | None = None,
        capability_override: dict[str, Any] | None = None,
        capability_chain_override: list[dict[str, Any]] | None = None,
        durability_request: dict[str, Any] | None = None,
        bounds: "Bounds | None" = None,
        included: list[dict[str, Any]] | None = None,
    ) -> ExecuteResponse:
        """Send an EXECUTE request and wait for response.

        Args:
            uri: Target URI.
            operation: Operation to perform.
            params: Operation parameters.
            authenticated: Whether to send authenticated request.
            resource: Resource targets dict ({"targets": [...]}).
            deliver_to: Delivery spec dict ({"uri": ..., "operation": ...}).
            deliver_token_entity: Capability token entity for inbox delivery.
            deliver_token_chain: Chain entities for the deliver token.
            durability_request: Optional EXTENSION-DURABILITY §2 marker
                dict ({"level": ..., "must_have": bool}). Additive; unset
                = prior behavior unchanged. The extension is exploratory
                and optional; peers that don't install it are unaffected.
            capability_override: When set, the EXECUTE is authorized by THIS
                capability entity instead of the connection (session) cap —
                signed with our keypair so the EXECUTE author is this peer.
                This is the EXTENSION-CONTINUATION §4.2 case 3 cross-peer
                dispatch path: the scoped, B-rooted `dispatch_capability`
                whose grantee is this (the dispatching host) peer. NOT a
                silent fallback to the broad connection cap (V7 §6.8).
            capability_chain_override: The full authority chain for
                `capability_override` (leaf → B-recognized root: caps +
                granter identities + bound signatures, from
                collect_chain_bundle) — bundled into the dispatched
                envelope's `included` per §4.3. Ignored unless
                `capability_override` is set.

        Returns:
            The ExecuteResponse.

        Raises:
            RuntimeError: If no capability available for authenticated request.
        """
        from entity_core.protocol.messages import ResourceTarget

        # Build Execute with optional fields
        resource_target = ResourceTarget.from_dict(resource) if resource else None

        deliver_to_spec = None
        deliver_token_hash = None
        if deliver_to:
            from entity_core.protocol.delivery import DeliverySpec
            deliver_to_spec = DeliverySpec.from_dict(deliver_to)
            if deliver_token_entity:
                deliver_token_hash = deliver_token_entity.get("content_hash")

        durability_request_obj = None
        if durability_request:
            from entity_core.protocol.durability import DurabilityRequest
            durability_request_obj = DurabilityRequest.from_dict(durability_request)

        execute = Execute.create(
            uri, operation, params,
            resource=resource_target,
            deliver_to=deliver_to_spec,
            deliver_token=deliver_token_hash,
            durability_request=durability_request_obj,
            # PROPOSAL-CONTINUATION-BOUNDS-PROPAGATION Delta 1: a continuation
            # advancement's cross-peer EXECUTE carries system/bounds so
            # chain_depth (and chain_id/ttl/budget) ride the wire and are
            # inherited at ingress. None for ordinary dispatch (unchanged).
            bounds=bounds,
        )

        if authenticated:
            # §4.2 case 3: a continuation cross-peer dispatch authorizes the
            # EXECUTE with its scoped dispatch_capability (override), NOT the
            # connection cap. Signed with our keypair either way, so the
            # EXECUTE author is this peer — which is exactly the grantee the
            # minted dispatch_capability requires (v1.11 §4.2 case 3 (iii)).
            if capability_override is not None:
                wire_capability = capability_override
                wire_capability_chain = capability_chain_override
            else:
                wire_capability = self.capability
                wire_capability_chain = self.capability_chain
            if wire_capability is None:
                raise RuntimeError("No capability available for authenticated request")
            # Include capability chain (signature, granter identity)
            auth_request = create_authenticated_request(
                self.keypair,
                execute,
                wire_capability,
                wire_capability_chain,
                algorithm=self.active_hash_format,
            )
            envelope = auth_request.to_envelope()

            # Include deliver token and its chain in the envelope
            if deliver_token_entity:
                envelope.included.append(deliver_token_entity)
            if deliver_token_chain:
                for chain_ent in deliver_token_chain:
                    envelope.included.append(chain_ent)
            # V7 §3.3 v7.51: forward the request envelope's included entities
            # (e.g. an include_payload-bundled entity) so they survive to the
            # remote handler + its continuations.
            if included:
                envelope.included.extend(included)

            wire_envelope = envelope
        else:
            wire_envelope = Envelope(root=execute.to_entity())
            if included:
                wire_envelope.included.extend(included)

        # Class G / F-WB28: register the pending Future BEFORE sending, so a
        # racing-fast remote can't deliver the response between send() and
        # the future registration. Demux by request_id; serialize only the
        # wire bytes write, not the await on the response.
        self._ensure_reader_started()
        loop = asyncio.get_running_loop()
        future: asyncio.Future[Envelope] = loop.create_future()
        request_id = execute.request_id
        if request_id in self._pending:
            # Hash collision on request_id (UUID4 — astronomically unlikely)
            # or a caller reusing an in-flight ID. Surface explicitly rather
            # than silently overwriting the prior caller's future.
            raise RuntimeError(
                f"F-WB28: duplicate request_id {request_id!r} on this "
                f"Connection — refusing to clobber pending Future"
            )
        self._pending[request_id] = future

        try:
            # Per-connection write serialization so frame bytes from
            # concurrent callers don't interleave. The lock guards the
            # writer only (the read side is serial-by-construction via the
            # single reader task — there is no other reader to contend
            # with). Mirrors V7 v7.48 §4.8 (A.2) discipline on the
            # server-side write lock in PeerConnectionState.
            assert self._write_lock is not None
            async with self._write_lock:
                if self._closed:
                    raise ConnectionError("Connection is closed")
                await self.send(wire_envelope)

            response_env = await asyncio.wait_for(
                future, timeout=DEFAULT_REQUEST_TIMEOUT_SECONDS,
            )
        except (asyncio.TimeoutError, asyncio.CancelledError):
            # Pop the pending entry so a late-arriving response is logged
            # as unmatched rather than silently fulfilling a cancelled
            # caller's future.
            self._pending.pop(request_id, None)
            raise
        except Exception:
            self._pending.pop(request_id, None)
            raise

        response = ExecuteResponse.from_entity(response_env.root)
        # v3.6 F4-cycle: surface the wire envelope's `included` map on
        # the response object so consumers (validate-peer, wire-level
        # tests) can read the bundle the handler delivered via the
        # envelope_included hoist. Mirrors ExecuteResult.envelope_included
        # on the in-process dispatch side; the receiver convention is
        # uniform across in-process and wire paths.
        if response_env.included:
            included_map: dict[bytes, dict[str, Any]] = {}
            for ent_dict in response_env.included:
                if not isinstance(ent_dict, dict):
                    continue
                h = ent_dict.get("content_hash")
                if isinstance(h, (bytes, bytearray)) and h:
                    included_map[bytes(h)] = ent_dict
            response.envelope_included = included_map or None
        return response

    # ---------------------------------------------------------------------
    # Class G / F-WB28 — reader task + Future demux
    # ---------------------------------------------------------------------

    def _ensure_reader_started(self) -> None:
        """Start the demuxer reader task. Idempotent.

        Called at the tail of :meth:`connect` (so it runs after the inline
        handshake recv()s) and again from :meth:`execute` as a defensive
        no-op for the back-compat case where a caller constructed a
        :class:`Connection` directly without going through :meth:`connect`.
        """
        if self._reader_task is not None:
            return
        if self._closed:
            raise ConnectionError("Connection is closed")
        self.get_write_lock()
        self._reader_task = asyncio.create_task(
            self._reader_loop(),
            name=f"connection-reader-{id(self):x}",
        )

    def get_write_lock(self) -> asyncio.Lock:
        """The one per-connection write lock, created lazily in-loop.

        Shared, deliberately: the peer's reach-back serving path takes this
        same lock when it writes a response, so a reply to the counterpart's
        origination cannot interleave bytes with an outbound EXECUTE of our
        own on the same wire.
        """
        if self._write_lock is None:
            self._write_lock = asyncio.Lock()
        return self._write_lock

    def _dispatch_inbound_execute(self, env: Envelope) -> None:
        """Serve one inbound EXECUTE on the connection we dialed.

        V7 §6.11(b) / EXTENSION-SIGNALING §6.5 (b) "Reach-back serving".
        Spawned rather than awaited so the reader stays free to demux our
        own in-flight responses — a handler that itself dispatches would
        otherwise deadlock against the reply it is waiting for. The
        dispatcher applies the peer's inbound concurrency bound and writes
        the response itself.
        """
        if self.inbound_dispatcher is None:
            request_id = env.root.get("data", {}).get("request_id", "")
            logger.warning(
                "§6.11(b): inbound EXECUTE (request_id=%r) on a dialed "
                "connection with no serving hook — dropped. The counterpart "
                "is originating to us; a Connection built without a Peer has "
                "no handler stack to serve it with.",
                request_id,
            )
            return
        task = asyncio.create_task(
            self.inbound_dispatcher(env),
            name=f"reach-back-{id(self):x}",
        )
        self._inbound_tasks.add(task)
        task.add_done_callback(self._inbound_tasks.discard)

    async def _maybe_serve_keepalive_ping(self, env: Envelope) -> bool:
        """Answer an inbound §5.1 connect `ping`; return whether we did.

        The dialer-side twin of `Peer._handle_execute`'s ping arm, and the
        two are deliberately the same shape: echo the ping's `timestamp` and
        `sequence`, add `server_time`, answer `200` with a
        `system/network/pong`.

        Scoped to `system/protocol/connect` op `ping` and nothing else. A
        `Connection` is not a peer and must not grow a serving surface; this
        one operation is here because it is pre-authorized in every
        connection state, carries no capability to check, and is the one
        frame a conformant counterpart will send us unprompted under
        `EXTENSION-NETWORK` 1.12.

        **1.13 §5.0 makes that explicit and makes this unconditional arm the
        conformant shape**: *"every end of an established full-duplex
        connection MUST answer each `connect:ping`, including an end that
        serves no handlers and runs no loop."* So the answer deliberately
        runs ahead of `_dispatch_inbound_execute` and consults no capability
        and no serving gate — a `Connection` that serves nothing is precisely
        the end 1.13 is about, and gating the pong on having a handler stack
        is the defect it names.
        """
        import time as _time

        from entity_core.handlers.connect import CONNECT_URI
        from entity_core.utils.path import extract_handler_path

        data = env.root.get("data", {})
        if data.get("operation") != "ping":
            return False
        if extract_handler_path(data.get("uri", "")) != CONNECT_URI:
            return False

        params = data.get("params") or {}
        payload = params.get("data", params) if isinstance(params, dict) else {}
        response = ExecuteResponse.success(
            data.get("request_id", ""),
            {
                "type": "system/network/pong",
                "data": {
                    "timestamp": int(payload.get("timestamp", 0) or 0),
                    "sequence": int(payload.get("sequence", 0) or 0),
                    "server_time": int(_time.time() * 1000),
                },
            },
        )
        # Under the write lock: this pong is written from the reader task
        # while `execute` writers may be mid-frame on the same wire, which is
        # the interleaving the lock exists for.
        try:
            envelope = Envelope(root=response.to_entity())
            if self._write_lock is not None:
                async with self._write_lock:
                    await send_envelope(self.writer, envelope)
            else:
                await send_envelope(self.writer, envelope)
        except Exception as e:  # pragma: no cover - writer already gone
            logger.debug("failed to answer inbound keepalive ping: %s", e)
        return True

    async def _reader_loop(self) -> None:
        """Read frames; demux ``EXECUTE_RESPONSE`` by request_id.

        On clean EOF, cancel, or read error: fail every pending Future
        with a :class:`ConnectionError` so awaiters wake up immediately
        rather than waiting for their own per-request deadlines.
        """
        try:
            while True:
                env = await recv_envelope(self.reader)
                # §6.5 (0.8.2.19): ingest BEFORE the demux, because the rule
                # is a property of the envelope and not of what we do with it
                # next. An `EXECUTE_RESPONSE` nobody is waiting for still
                # carried entities we received; an inbound EXECUTE is ingested
                # again by the serving path, which is idempotent by design.
                self._ingest(env)
                msg_type = env.root.get("type", "")
                if msg_type == Execute.TYPE:
                    # `EXTENSION-NETWORK` 1.12 — an inbound connect `ping` is
                    # answered HERE, ahead of the dispatcher, and that is a
                    # requirement rather than a convenience.
                    #
                    # ⚠ **This client answered nothing.** Without an
                    # `inbound_dispatcher` — which is the state of every
                    # `Connection` not owned by a `Peer`, i.e. every plain SDK
                    # client — `_dispatch_inbound_execute` logs and drops.
                    # That was survivable only while the cohort ran the
                    # keepalive on dial paths alone (1.11's "the pool"
                    # scoping). **Under 1.12 both ends probe, so a conformant
                    # go or rust peer now pings every connection we dial to
                    # it, gets no pong, and demotes us to `suspect` and then
                    # closes** — on a connection that was never broken. We
                    # would have met that as an unexplained disconnect after
                    # `interval × max_missed` of idleness, from the far side.
                    #
                    # Served inline and unconditionally because §5.1 liveness
                    # is a property of the established connection, not of any
                    # granted resource: connect is **pre-authorized in every
                    # state** (§4.2; §6.5's chart said "AND not established"
                    # until 0.8.3.14 corrected it), so the frame carries no
                    # `author` and no `capability` and there is nothing for a
                    # dispatcher to authorize. It also does not depend on the
                    # §6.5 (b) reciprocal grant, which exists on rendezvous
                    # establishments only — the subset that least needs
                    # liveness.
                    if await self._maybe_serve_keepalive_ping(env):
                        continue
                    # V7 §6.11(b) dialer-side reentry / EXTENSION-SIGNALING
                    # §6.5 (b) reach-back serving [MUST]. Not every inbound
                    # frame is a reply to something we sent: the counterpart
                    # may ORIGINATE to us on this same wire, which is exactly
                    # what the reciprocal grant exists to authorize. Falling
                    # through to the response demux would drop it as an
                    # orphan — silently, with every step reporting success.
                    self._dispatch_inbound_execute(env)
                    continue
                if msg_type != ExecuteResponse.TYPE:
                    # Neither a response nor an origination. Log and drop
                    # (rather than crash the reader and orphan every
                    # pending caller).
                    logger.warning(
                        "F-WB28: unexpected frame type %r on outbound "
                        "connection; discarding",
                        msg_type,
                    )
                    continue
                rid = env.root.get("data", {}).get("request_id", "")
                fut = self._pending.pop(rid, None)
                if fut is None:
                    # Unmatched response — caller may have timed out and
                    # cleaned up its pending entry, or the request_id is
                    # corrupted. Log; don't crash.
                    logger.warning(
                        "F-WB28: unmatched EXECUTE_RESPONSE request_id=%r "
                        "(no pending caller; likely timed out)", rid,
                    )
                    continue
                if not fut.done():
                    fut.set_result(env)
        except asyncio.IncompleteReadError:
            # Remote-initiated drop (EOF mid-frame or between frames): the
            # connection is dead. Mark it closed so the next execute()
            # fails fast at the write-lock check instead of waiting out
            # its full request timeout on a Future nothing will ever
            # complete — the failure the Amendment 12 §A1 dispatch seam
            # then demotes reactively. Release the socket without waiting
            # for the local caller's close().
            self._closed = True
            if not self.writer.is_closing():
                self.writer.close()
        except asyncio.CancelledError:
            # Explicit cancel — close() owns the writer/flag transitions.
            pass
        except Exception as exc:  # noqa: BLE001
            # Reader error with the transport possibly still alive (e.g.
            # the F-WB28 concurrent-raw-read pattern wire tests use). The
            # demuxer is dead but the socket is not provably so: fail the
            # pending callers below, leave the writer to close().
            logger.warning("F-WB28: reader loop error: %s", exc)
        finally:
            # Wake every pending caller so they don't hang on a closed
            # connection. Use ConnectionError so the failure mode is
            # uniform across "remote disconnected" and "we closed".
            for rid, fut in list(self._pending.items()):
                if not fut.done():
                    fut.set_exception(
                        ConnectionError(
                            "F-WB28: connection reader closed before "
                            f"response for request_id={rid!r}"
                        )
                    )
            self._pending.clear()

    def close(self) -> None:
        """Close the connection.

        Cancels the demuxer reader task (its ``finally`` block fails any
        pending Futures with :class:`ConnectionError`) and closes the
        underlying writer. Safe to call multiple times.
        """
        self._closed = True
        if self._reader_task is not None and not self._reader_task.done():
            self._reader_task.cancel()
        # Reach-back handlers still running have nowhere to write their
        # response once the writer goes; cancel rather than leave them to
        # fail on a closed transport.
        for inbound in list(self._inbound_tasks):
            if not inbound.done():
                inbound.cancel()
        # Idempotence rides the writer state, not the _closed flag: the
        # reader loop's finally also sets _closed (remote-initiated drop),
        # and close() must still release the writer in that case.
        if not self.writer.is_closing():
            self.writer.close()

    async def wait_closed(self) -> None:
        """Wait for the connection to fully close."""
        await self.writer.wait_closed()
        if self._reader_task is not None:
            try:
                await self._reader_task
            except (asyncio.CancelledError, Exception):
                # Reader exit is best-effort drain; any leftover exception
                # has already been logged inside the reader loop's finally.
                pass

    async def aclose(self) -> None:
        """RemoteEndpoint protocol: close + wait. Used by RemoteConnectionPool."""
        self.close()
        await self.wait_closed()

    @property
    def is_closed(self) -> bool:
        """RemoteEndpoint protocol: has close() been called."""
        return self._closed

    @property
    def remote_peer_id(self) -> str:
        """RemoteEndpoint protocol: the peer this connection authenticated against."""
        return self.session.remote_peer_id

    @classmethod
    async def connect(
        cls,
        host: str,
        port: int,
        keypair: Keypair,
        expected_peer_id: str | None = None,
        wait_for_capability: bool = True,
        *,
        established_via_rendezvous_key: bool = False,
        envelope_ingest: "Callable[[Envelope], None] | None" = None,
        accept_identity: Callable[[str], Any] | None = None,
    ) -> Connection:
        """Connect to a peer and complete EXECUTE-based connect handshake.

        V7 connect flow:
        1. Send EXECUTE hello (with our nonce)
        2. Recv EXECUTE hello (their nonce, peer_id)
        3. Send EXECUTE authenticate (sign their nonce, signature via target-matching)
        4. Recv EXECUTE_RESPONSE (their authenticate data + capability via token in data)

        Args:
            host: Host to connect to.
            port: Port to connect to.
            keypair: This peer's keypair.
            expected_peer_id: Optional expected remote peer ID.
            wait_for_capability: Whether to expect capability in connect response.
            established_via_rendezvous_key: EXTENSION-SIGNALING §6.5 (b) — was
                this establishment reached by meeting at a §3 rendezvous key?
                The caller that drove the establishment classifies; it is never
                read from the wire. True makes this a *symmetric* establishment
                and the handshake's tail mints the acceptor's reciprocal grant.
            accept_identity: **A discovery dial's decision** (S-2, rev 6 #6).
                A predicate over the responder's `peer_id`, evaluated
                **after** the hello's own checks pass and **before**
                `authenticate` is sent. ``None`` means this is not a
                discovery dial — the caller named its peer, by
                ``expected_peer_id`` or by knowing the address — and no
                decision is owed. A predicate that accepts every identity is
                the caller's choice and is permitted; its cost is that the
                initiator's identity goes to any active party that terminates
                the exchange, which is what trust on first use costs.
            envelope_ingest: §6.5 ingestion sink (0.8.2.19) for every envelope
                received here, **including the handshake's own two responses**.
                It is a parameter rather than a post-construction assignment
                because the connect/authenticate response is received *before*
                a ``Connection`` exists — which is exactly why that surface
                was the one D7 had to enumerate separately, and why leaving it
                to the caller would rebuild the gap this closes.

        Returns:
            An authenticated Connection.

        Raises:
            ConnectError: If connect fails.
            OSError: If connection fails.
        """
        reader, writer = await asyncio.open_connection(host, port)
        try:
            # Step 1: Send our hello
            hello_execute, our_nonce = create_connect_hello_execute(keypair)
            await send_envelope(writer, Envelope(root=hello_execute.to_entity()))

            # Step 2: Receive their hello response
            # Hello receives EXECUTE_RESPONSE with hello data as result
            their_hello_env = await recv_envelope(reader)
            _ingest_handshake_envelope(envelope_ingest, their_hello_env)
            their_hello_root = their_hello_env.root
            if their_hello_root.get("type") != ExecuteResponse.TYPE:
                raise ConnectError(
                    f"Expected EXECUTE_RESPONSE hello, got {their_hello_root.get('type')}"
                )

            # A refusal AT HELLO is a §4.7 row too, and this seam was reading
            # the response as though it could only ever be a hello. Four of the
            # table's rows refuse here — 1 `incompatible_protocol`,
            # 2 `incompatible_hash_format`, 4 `unsupported_key_type`,
            # 10's re-hello — and every one of them arrived as the structural
            # complaint below, because a refusal carries no `peer_id`. So the
            # dialer reported "Missing peer_id or nonce", which describes the
            # response shape correctly and says nothing about the refusal, and
            # dropped the remote's code and status on the floor.
            #
            # The authenticate seam forty lines down has run the extractor
            # since the audit that added it; `connect_refusal`'s own docstring
            # says both transports route their refusals through here. That was
            # true of the seam the audit was looking at. This is the same
            # concern with a second site, and the second site is the earlier
            # one — measured by dialing an `entity-core-go` peer that refuses
            # at hello, which reported `bad_request` for a refusal go had
            # correctly coded `incompatible_protocol`.
            their_hello_response = ExecuteResponse.from_entity(their_hello_root)
            if their_hello_response.status != 200:
                raise connect_refusal("Connect hello failed", their_hello_response)

            their_hello_data = their_hello_root.get("data", {})
            their_hello_result = their_hello_data.get("result", {})
            # Result is a full entity (system/protocol/connect/hello) - data contains the actual fields
            their_hello_result_data = their_hello_result.get("data", {})
            their_peer_id = their_hello_result_data.get("peer_id", "")
            their_nonce = their_hello_result_data.get("nonce", "")

            # ⭐ **P-4 (0.8.3.24) — the INITIATOR checks the response `hello`
            # against §3.8 too.**
            #
            #   *"Both legs of `hello` are `hello` entities and §3.8 binds
            #   each, so the responder's `hello` carries every member §3.8
            #   declares without `optional: true`, `timestamp` included. An
            #   initiator that receives a `hello` response failing §3.8's
            #   declarations MUST treat the handshake as failed and close."*
            #
            # ⛔ **The reason this is a rule at all is in its last sentence:**
            # *"A rule only one end of a handshake checks lets two permissive
            # peers agree on a defect."* This initiator checked `peer_id` and
            # `nonce` — the two values it needed for its own next step — and
            # nothing else. `timestamp` in particular: `0.8.3.22` found the
            # **responder** defaulting an absent `timestamp` to `0`, fixed that
            # leg, and the initiator leg had no check of any kind, so a
            # responder omitting it was still never told by us.
            #
            # ⚠ **No coded frame is owed and none is sent** — §4.7: *"it is
            # answering no request."* The initiator raises and the `finally`
            # below closes the socket. Emitting an EXECUTE_RESPONSE here would
            # be a response to a response.
            #
            # Membership lives in `connect.hello_membership_defect`, shared
            # with the responder's step-4 arms, so the two legs cannot drift on
            # *which* members §3.8 requires.
            defect = hello_membership_defect(their_hello_result_data)
            if defect is not None:
                raise ConnectError(
                    f"responder's hello fails §3.8: {defect} — the handshake "
                    "is failed and the connection closed, with no coded frame "
                    "(§4.7, 0.8.3.24: a rule only one end checks lets two "
                    "permissive peers agree on a defect)",
                )

            # ⭐ **X-4 (proposal POST-0.8.3.24) — and the response `peer_id`
            # must be a peer-id, not merely present and a string.**
            #
            # §1.5: a value in any other form *"is **not a peer-id**.
            # Implementations … MUST refuse one **wherever a peer-id is
            # presented**: in a `peer_id` field (§4.6, §4.7 step 7)"*. The
            # response `hello`'s `peer_id` is a `peer_id` field. P-4 above
            # brought this leg under §3.8's **membership** rules and left its
            # **form** unchecked, so a responder could hand us a 33-byte
            # "Ed25519" digest, or a SHA-256-form spelling, and we would
            # record it as the connection's remote identity — after which
            # every byte-equality comparison against it is undefined.
            #
            # ⚠ **No probe in this cohort can see this and that is structural,
            # not an oversight in the check set**: every prober dials, so our
            # initiator is never the thing under test. C-8 is the vector and
            # it needs a responder-side harness nobody has built; the
            # proposal marks it *authored, not yet exercised*. This is
            # therefore held by a local socket test and nothing else, which
            # is worth knowing when reading a green gate.
            #
            # No coded frame, same as the membership arm: §4.7 — *"it is
            # answering no request."*
            if not is_canonical_peer_id(their_peer_id):
                raise ConnectError(
                    f"responder's hello `peer_id` {their_peer_id!r} is not a "
                    "peer-id in the one form §1.5 admits — the handshake is "
                    "failed and the connection closed, with no coded frame "
                    "(§1.5, §4.7, X-4). A rule only one end of a handshake "
                    "checks lets two permissive peers agree on a defect.",
                )

            # Verify expected peer ID if provided
            if expected_peer_id and their_peer_id != expected_peer_id:
                raise ConnectError(
                    f"Expected peer {expected_peer_id}, got {their_peer_id}"
                )

            # ⭐ **A DISCOVERY DIAL decides here, on the `peer_id` it
            # received** (S-2, rev 6 #6 — arch's ruling on `SA-PY-76`).
            #
            # > *"The decision is made on the `peer_id` received, after the
            # > checks above pass `[MUST]`: a discovery dial carries a
            # > decision the caller supplies — a callback, or a predicate
            # > over `peer_id` — and an implementation evaluates it then,
            # > never before the hello arrives. A refusal ends the session
            # > with no frame."*
            #
            # We filed the two readings as `SA-PY-76` and argued that go's —
            # acceptance given up front, as `AllowDiscovery` — makes the
            # final MUST **vacuous**: *"MUST NOT send `authenticate` until
            # the caller has accepted that identity"* constrains nothing if
            # acceptance preceded the identity. Arch took the sequential
            # reading and kept the MUST, so there is now a state in which it
            # can be violated, and K-17 drives both branches.
            #
            # ⚠ **The decision sits here and not one line earlier.** Every
            # check above is about whether the responder's hello is
            # *well-formed* — §3.8 membership, §1.5's peer-id form, the hash
            # format — and a caller asked to trust a malformed hello's
            # `peer_id` is being asked about a value no conformant peer
            # produced. *"After the checks above pass"* is the ruling's own
            # ordering.
            #
            # A refusal raises and the `finally` closes the socket: **no
            # frame**, which is exactly what K-17 observes at the responder
            # (the absence of `authenticate` within a declared bound).
            if accept_identity is not None:
                decision = accept_identity(their_peer_id)
                if inspect.isawaitable(decision):
                    decision = await decision
                if not decision:
                    raise DiscoveryDialRefusedError(their_peer_id)

            # V7 v7.69 §4.5 — compute the connection's active content_hash_format
            # from the responder's advertised hello sets. We run the same
            # first-match-in-initiator-order intersection the responder ran, so
            # both converge on one active value (§4.5a) and author uniformly.
            our_hash_formats = default_advertised_hash_formats()
            their_hash_formats = (
                their_hello_result_data.get("hash_formats") or ["ecfv1-sha256"]
            )
            active_format = negotiate_active_hash_format(
                our_hash_formats, their_hash_formats,
            )
            if active_format is None:
                raise ConnectError(
                    f"no common hash format: ours {our_hash_formats}, "
                    f"theirs {their_hash_formats}",
                    code="incompatible_hash_format",
                )

            # Step 3: Send our authenticate (sign their nonce)
            # Signature found via target-matching, not refs
            # signer is identity hash, so identity entity must be included
            authenticate_execute, signature_entity, identity_entity = create_connect_authenticate_execute(
                keypair, their_nonce, algorithm=active_format,
            )

            # Send with signature and identity in included (found via target-matching)
            await send_envelope(
                writer,
                Envelope(
                    root=authenticate_execute.to_entity(),
                    included=[
                        signature_entity.to_dict(),
                        identity_entity.to_dict(),
                    ],
                ),
            )

            # Step 4: Receive their authenticate response
            authenticate_response_env = await recv_envelope(reader)
            # D7 (0.8.2.18) — THE surface the ruling was written for: the
            # capability the acceptor mints here rides with its signature in
            # `included`, and a signature only held in memory leaves every
            # chain rooted at that grant unverifiable locally. Ingested before
            # the status check, because the entities arrived either way.
            _ingest_handshake_envelope(envelope_ingest, authenticate_response_env)
            authenticate_root = authenticate_response_env.root

            if authenticate_root.get("type") != ExecuteResponse.TYPE:
                raise ConnectError(
                    f"Expected EXECUTE_RESPONSE, got {authenticate_root.get('type')}"
                )

            response = ExecuteResponse.from_entity(authenticate_root)

            if response.status != 200:
                # Carry the remote's code, not just its prose: a refusal whose
                # code is dropped here is a row that can only ever assert its
                # status. The code goes in the message too, so a `match=`
                # assertion sees it without reaching for the attribute.
                raise connect_refusal("Connect authenticate failed", response)

            # Verify their authenticate data (signature over AUTHENTICATE hash)
            # Token hash is returned from verify function
            remote_peer_id, remote_public_key_bytes, token_hash = verify_connect_authenticate_response(
                response.result,
                authenticate_response_env,
                our_nonce,
                expected_peer_id,
            )

            # Extract capability from included entities via token hash
            # Also extract capability chain (signature, granter identity)
            capability: dict[str, Any] | None = None
            capability_chain: list[dict[str, Any]] | None = None
            # The acceptor authored the §6.6 cap, so the cap's granter identity
            # IS the acceptor's identity entity in its authored form. Keeping
            # it verbatim (§1.8, never recomputed) is what lets the §6.5 (b)
            # mint name the grantee the way the far side's verify contract
            # compares it — the #67 hazard is one field over.
            remote_identity: dict[str, Any] | None = None
            if token_hash and wait_for_capability:
                cap_dict = authenticate_response_env.find_included(token_hash)
                if cap_dict:
                    capability = cap_dict
                    # Extract capability chain: signature for capability, granter identity
                    cap_data = cap_dict.get("data", {})
                    granter_hash = cap_data.get("granter")
                    cap_content_hash = cap_dict.get("content_hash")

                    chain_entities = []
                    # Find capability signature (signature with target == capability hash)
                    cap_sig = authenticate_response_env.find_signature_for_target(cap_content_hash)
                    if cap_sig:
                        chain_entities.append(cap_sig)
                    # Find granter identity
                    if granter_hash:
                        granter_identity = authenticate_response_env.find_included(granter_hash)
                        if granter_identity:
                            chain_entities.append(granter_identity)
                            remote_identity = granter_identity
                    if chain_entities:
                        capability_chain = chain_entities

            session = Session(
                local_peer_id=keypair.peer_id,
                remote_peer_id=remote_peer_id,
                remote_public_key=remote_public_key_bytes,
            )

            conn = cls(
                reader, writer, session, keypair, capability, capability_chain,
                active_hash_format=active_format,
                established_via_rendezvous_key=established_via_rendezvous_key,
                remote_identity=remote_identity,
                envelope_ingest=envelope_ingest,
            )
            # Class G / F-WB28: bring up the demuxer reader task NOW that
            # the inline handshake recv()s are done. From this point on,
            # every inbound frame is read by `_reader_loop` and dispatched
            # via the pending-Future map; any other caller awaiting
            # `reader.read*()` directly would race the reader task.
            conn._ensure_reader_started()
            return conn

        except Exception:
            writer.close()
            await writer.wait_closed()
            raise
