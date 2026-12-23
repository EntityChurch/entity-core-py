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
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from entity_core.channel import DEFAULT_CHANNEL, REGISTERED_BINDINGS
from entity_core.channel.ecs import EcsHandshake, build_offer
from entity_core.channel.plain import (
    PLAIN_NAME,
    RESPONDER_OPENING_LEN,
    PlainHandshake,
)
from entity_core.crypto.identity import Keypair
from entity_core.handlers.connect import (
    ConnectError,
    DiscoveryDialRefusedError,
    connect_refusal,
    create_connect_authenticate_execute,
    verify_connect_authenticate_response,
)
from entity_core.peer.session import Session
from entity_core.protocol.auth import create_authenticated_request
from entity_core.protocol.bounds import Bounds
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.first_frame import verified_first_frame_identity
from entity_core.protocol.framing import (
    recv_envelope,
    send_envelope,
    send_raw_frame,
)
from entity_core.protocol.messages import Execute, ExecuteResponse
from entity_core.protocol.request_name import request_name
from entity_core.protocol.session_transport import (
    SESSION_DRAIN_DEADLINE_S,
    SessionStream,
    TruncatedSessionError,
)
from entity_core.protocol.signed_response import (
    PendingCall,
    ResponseVerdict,
    accept_response,
    verify_response,
)
from entity_core.utils.ecf import (
    ALG_ECFV1_SHA256,
    default_advertised_hash_formats,
    negotiate_active_hash_format,
)

logger = logging.getLogger(__name__)


# Default per-request deadline. Chosen to exceed the 15s connection-level
# i/o timeout that Class G's failure mode previously surfaced as, so a
# legitimately-slow handler doesn't false-positive as a timeout while a
# truly-stuck connection still surfaces within a bounded window.
DEFAULT_REQUEST_TIMEOUT_SECONDS: float = 60.0

#: §4.2a's author deadline for an **unprotected** request, in milliseconds.
#:
#: An authored request on a binding that is not secure MUST carry
#: `expires_at` (§4.2a), and the spec leaves the window to the author: it is
#: the replay horizon this peer is willing to accept for a request the
#: channel cannot protect.
#:
#: ⚠ **Deliberately larger than `DEFAULT_REQUEST_TIMEOUT_SECONDS` above.**
#: These bound different things — that one is how long this caller waits for
#: an answer, this one is how long the request stays valid at the receiver —
#: and setting the deadline *below* the wait would expire a request still
#: legitimately in flight, turning a slow handler into `403
#: request_expired`. The receiver adds its own skew allowance `S` on top, so
#: this is a plain deadline and not a deadline minus a guess about the peer.
_UNPROTECTED_TTL_MS: int = 120_000


def unprotected_request_deadline(channel: str) -> int | None:
    """The `expires_at` this peer signs on a request it authors over ``channel``.

    Core §4.2a: *"A request whose `author` is the session's peer, on a session
    whose binding is secure [...] needs no `expires_at`. Every other authored
    request is *unprotected* [...] An unprotected request MUST carry
    `expires_at`, and is refused without one, `400 invalid_request`."* A
    request this peer authors and sends on its own session is the session
    peer's at the receiver, so only the binding decides: ``None`` over a
    secure binding, else a deadline `_UNPROTECTED_TTL_MS` from now.

    ⭐ **One function for every road that authors on a session**, the dialed
    one (:meth:`Connection.execute`) and the accepted one
    (``ReentryChannel.execute``, core §6.11(b)). The accepted road authored
    no `expires_at` on any binding until keystone's K-09c-3 asked for a row
    that reads it: the dialed road had been fixed alone, and nothing shared
    the rule between the two.
    """
    from entity_core.channel import SECURE_BINDINGS

    if channel in SECURE_BINDINGS:
        return None
    # §4.2a leaves the window to the author. `S` is the receiver's skew
    # allowance and is added on its side, so this is a plain deadline, not a
    # deadline minus a guess about the peer.
    return int(time.time() * 1000) + _UNPROTECTED_TTL_MS


def _ingest_handshake_envelope(
    sink: Callable[[Envelope], None] | None, envelope: Envelope,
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


#: How long teardown waits for its `CLOSE` to drain, and for the transport to
#: close, before it closes regardless (rust `-30-b` P-30b-2).
CLOSE_DRAIN_TIMEOUT_S: float = 2.0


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
    _pending: dict[str, PendingCall] = field(default_factory=dict)
    _reader_task: asyncio.Task[None] | None = None
    _write_lock: asyncio.Lock | None = None
    _closed: bool = False  # signature, granter identity, etc.
    #: The channel binding this connection runs over (§4.3). Read by §3a's
    #: caller test to decide the one transitional case — an unsigned response
    #: is discarded from the first build over a binding that is not secure,
    #: and from the fold over a secure one — **and by §4.2a on the send
    #: side**, to decide whether a request this connection authors has to
    #: carry its own `expires_at` (see :meth:`execute`).
    channel: str = DEFAULT_CHANNEL
    #: ⭐ **§3a: *"A caller SHOULD count the responses it discards. It is the
    #: only sign that someone on the path is writing them."***
    #:
    #: A discarded response is otherwise **invisible**: the request stays
    #: outstanding and fails as `recv_timeout`, which is indistinguishable
    #: from a peer that never answered. The counter is the difference between
    #: *"the network is slow"* and *"someone is forging responses at us."*
    discarded_responses: int = 0
    # V7 §6.11(b) dialer-side reentry / EXTENSION-SIGNALING §6.5 (b)
    # "Reach-back serving" [MUST] — see the module docstring. Set by the
    # owning Peer when it dials; ``None`` on a bare Connection, which then
    # logs and drops an inbound EXECUTE as before (nothing to serve with).
    inbound_dispatcher: Callable[[Envelope], Awaitable[None]] | None = None
    #: In-flight reach-back handler tasks, tracked so close() can cancel
    #: them and the GC cannot reap one mid-dispatch.
    _inbound_tasks: set[asyncio.Task[None]] = field(default_factory=set)
    #: §4.0 *Close* (1) at the end that dialed: set by the owning ``Peer``
    #: beside ``inbound_dispatcher``, and handed every EXECUTE read once this
    #: connection stops admitting, to refuse it `503 session_closing` signed
    #: as every response is. ``None`` on a bare Connection, which drops it.
    closing_refuser: Callable[[Envelope], Awaitable[None]] | None = None
    #: Refusals in flight; never admitted, so never waited on as answers.
    _refusal_tasks: set[asyncio.Task[None]] = field(default_factory=set)
    #: This end stopped admitting (:meth:`drain`, or a received `CLOSE`).
    _draining: bool = False
    #: The answer to a `CLOSE` the other end sent: what was admitted is
    #: answered, then our own `CLOSE` (:meth:`_answer_close`).
    _close_answer: asyncio.Task[None] | None = None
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
    envelope_ingest: Callable[[Envelope], None] | None = None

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
        bounds: Bounds | None = None,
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

        # ⭐ **§4.2a / D-6 — A CONNECT EXECUTE IS SENT BARE FROM EVERY PATH.**
        #
        # > *"§4.2a says a connect EXECUTE is sent with none of the four."*
        # > *"Send them bare from every path. go's general `Execute` authored
        # > a connect operation sent through it, and its keepalive did not."*
        # > (go `ROUTING-2026-10-18-c` §1 item 8)
        #
        # ⚠ **The keepalive and the reciprocal-grant frame were always bare
        # here, and that is exactly why this guard is needed.** Both build
        # their `Execute` directly and never reach this function, so a census
        # of *"does this peer send a bare ping"* answers yes and says nothing
        # about the general path — which is `Connection.execute`, defaulting
        # to `authenticated=True`, reachable with any `uri` an SDK caller
        # chooses. go checked its keepalive, found it clean, and had the
        # defect in `Execute`; its relay says *"check your own general
        # execute path for the same, not only your keepalive."*
        #
        # Forcing it here rather than refusing: a caller asking for a connect
        # operation has asked for something well-formed, and §4.2a names the
        # shape it is sent in. An authored one would now draw `400
        # invalid_request` from any peer at 0.8.3.29 — including this one.
        from entity_core.handlers.connect import CONNECT_URI
        from entity_core.utils.path import extract_handler_path

        if authenticated and extract_handler_path(uri) == CONNECT_URI:
            authenticated = False

        # Build Execute with optional fields
        resource_target = ResourceTarget.from_dict(resource) if resource else None

        deliver_to_spec = None
        deliver_token_hash = None
        if deliver_to:
            from entity_core.protocol.delivery import DeliverySpec
            deliver_to_spec = DeliverySpec.from_dict(deliver_to)
            if deliver_token_entity:
                deliver_token_hash = deliver_token_entity.get("content_hash")

        # ⭐ **§4.2a ON THE SEND SIDE — an unprotected request bounds itself.**
        #
        # > *"An unprotected request MUST carry `expires_at`, and is refused
        # > without one, `400 invalid_request`. The receiver knows its own
        # > binding, so this needs no field: a request the channel cannot
        # > protect protects itself."*
        #
        # ⛔ **This path authored NO `expires_at` on any binding, and fixing
        # the receive side is what exposed it.** Over `plain` this peer's own
        # dialer emitted requests its own responder then refused `400` — and
        # so would go's and rust's. The receive-side defect masked it
        # perfectly: while §4.2a read a field nothing wrote, every binding
        # looked secure, so nothing ever needed a deadline and the omission
        # was free.
        #
        # ⚠ **go's gate measures our RESPONDER, so it cannot see this.** Pass
        # 6 drives requests go authors at a py peer; our dialer is exercised
        # only by our own suite and by a py-A multi-peer pass. *"Our own
        # writer's behaviour under a counterparty's load"* is the seam the
        # session round named, and this is another member of it.
        unprotected_deadline: int | None = (
            unprotected_request_deadline(self.channel) if authenticated else None
        )

        execute = Execute.create(
            uri, operation, params,
            resource=resource_target,
            deliver_to=deliver_to_spec,
            deliver_token=deliver_token_hash,
            # PROPOSAL-CONTINUATION-BOUNDS-PROPAGATION Delta 1: a continuation
            # advancement's cross-peer EXECUTE carries system/bounds so
            # chain_depth (and chain_id/ttl/budget) ride the wire and are
            # inherited at ingress. None for ordinary dispatch (unchanged).
            bounds=bounds,
            expires_at=unprotected_deadline,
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
                # §3.2: `audience` is required with `author`, and for a
                # peer-relative uri it is the RECEIVING peer (§4.3) — a fact
                # only this side holds.
                audience=self.session.remote_peer_id,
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
            # §4.5a item 1: framing under the connection's active format,
            # not the home. (`authenticate` pins its own floor.)
            wire_envelope = Envelope(
                root=execute.to_entity(self.active_hash_format),
            )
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
        # §3a / DRAFT 6: **the name of the envelope we are about to send**,
        # kept beside the Future because the caller's test is *"`request` equals
        # that name"* — and, for `-M` M2, the `audience` the response is
        # verified under, read off the same envelope (`PendingCall.sent`).
        self._pending[request_id] = PendingCall.sent(future, wire_envelope)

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
        from entity_core.protocol.messages import readable_request_id

        response = ExecuteResponse.success(
            readable_request_id(data),  # G2: text, or `""`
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
            envelope = Envelope(
                root=response.to_entity(self.active_hash_format),
            )
            if self._write_lock is not None:
                async with self._write_lock:
                    await send_envelope(self.writer, envelope)
            else:
                await send_envelope(self.writer, envelope)
        except Exception as e:  # pragma: no cover - writer already gone
            logger.debug("failed to answer inbound keepalive ping: %s", e)
        return True

    def demux_response(self, env: Envelope) -> None:
        """Route one EXECUTE_RESPONSE to its waiting caller, or discard it.

        **§3a's caller test, and the reason it is a named method.** The
        reader loop called this inline, and a row that wanted to drive a
        forged response had no way in short of standing up a hostile
        responder. go has the same seam (`handleResponse`) for the same
        reason. It is public because a test is a legitimate caller: the
        behaviour it holds — *discard, do not fail* — is not observable from
        outside the connection, since a discarded response looks exactly like
        a peer that never answered.

        > *"A caller accepts a response only when its signature verifies
        > under the identity key of the peer the request was sent to, and its
        > `request` is the content hash of a request the caller sent and has
        > not had answered. A response that fails either test is **discarded**,
        > and the request it claims to answer **stays outstanding**; at the
        > request's deadline it fails as §6.12's `recv_timeout`. **A forged
        > response must not be able to end a wait it could not answer.**"*
        """
        verdict = accept_response(
            self._pending, env,
            responder_identity=self.session.remote_identity_entity(),
        )
        if verdict is None:
            return
        rid = env.root.get("data", {}).get("request_id", "")
        if verdict == ResponseVerdict.UNMATCHED:
            # Unmatched response — the caller may have timed out and cleaned
            # up its pending entry, or the request_id is corrupted. Log;
            # don't crash.
            logger.warning(
                "F-WB28: unmatched EXECUTE_RESPONSE request_id=%r "
                "(no pending caller; likely timed out)", rid,
            )
            return
        # §3a: *"A caller SHOULD count the responses it discards. It is
        # the only sign that someone on the path is writing them."* The
        # request stays outstanding and ends as §6.12's `recv_timeout` if
        # nothing valid arrives.
        self.discarded_responses += 1
        logger.warning(
            "§3a: response to request_id=%r discarded (%s); the request "
            "stays outstanding and will end as `recv_timeout` unless a "
            "valid answer arrives", rid, verdict,
        )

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
                if msg_type == Execute.TYPE and self._draining:
                    # §4.0 *Close* (1)-(2): a closing end admits nothing,
                    # and §5.2 places that *"before anything in it is read"*
                    # — so ahead of the ping arm below too.
                    self._refuse_while_closing(env)
                    continue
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
                self.demux_response(env)
        except (asyncio.IncompleteReadError, TruncatedSessionError):
            # ⚠ **A TRUNCATION belongs here, with the remote-initiated
            # drop, and not with the reader errors below** (0.8.3.26).
            #
            # §4.0 *Close* (4): a transport that ends without a received
            # `CLOSE` *"was truncated, and outstanding requests fail as
            # `connection_broken`, outcome unknown"* — which is this arm's
            # subject exactly. Before the session, an abrupt remote stop
            # arrived as `IncompleteReadError`; it now arrives as
            # `TruncatedSessionError`, and falling to the generic handler
            # below left `self._closed` unset.
            #
            # ⛔ **The cost was observable and it was not the exception
            # type**: the connection stayed nominally open, so the
            # lifecycle demoted the peer straight to `disconnected` instead
            # of `suspect`-with-an-escalation — a status a consumer acts on,
            # read from a classification this layer got wrong.
            #
            # Remote-initiated drop (EOF mid-frame or between frames): the
            # connection is dead. Mark it closed so the next execute()
            # fails fast at the write-lock check instead of waiting out
            # its full request timeout on a Future nothing will ever
            # complete — the failure the Amendment 12 §A1 dispatch seam
            # then demotes reactively. Release the socket without waiting
            # for the local caller's close().
            self._closed = True
            if self._owes_close_answer():
                # §4.0 *Close* (3): *"the receiver answers what it admitted
                # and sends its own `CLOSE`"*. Closing the writer here instead
                # cut every reach-back request the other end was owed, and
                # its direction then ended as a truncation.
                self._close_answer = asyncio.create_task(
                    self._answer_close(),
                    name=f"connection-close-answer-{id(self):x}",
                )
            elif not self.writer.is_closing():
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
            # §4.0: a message that failed protection or was malformed ends the
            # session with no byte, so teardown then sends no `CLOSE` (the
            # responder's half is `PeerConnectionState.end_without_byte`).
            from entity_core.channel.noise import NoiseError
            from entity_core.protocol.session_transport import SessionTransportError

            if isinstance(exc, (NoiseError, SessionTransportError)):
                self._end_without_byte = True
        finally:
            # Wake every pending caller so they don't hang on a closed
            # connection. Use ConnectionError so the failure mode is
            # uniform across "remote disconnected" and "we closed".
            for rid, call in list(self._pending.items()):
                fut = call.future
                if not fut.done():
                    fut.set_exception(
                        ConnectionError(
                            "F-WB28: connection reader closed before "
                            f"response for request_id={rid!r}"
                        )
                    )
            self._pending.clear()

    def _refuse_while_closing(self, env: Envelope) -> None:
        """One EXECUTE read after this end stopped admitting (§4.0 *Close*).

        Refused `503 session_closing` until our `CLOSE` is out, then read and
        discarded. The refusal is written by the owning peer, which signs it
        (§3a) under the one write lock; it is not an admitted request, so a
        drain does not wait on it as one.
        """
        if getattr(self.writer, "close_sent", False) or self.closing_refuser is None:
            return
        task = asyncio.create_task(
            self.closing_refuser(env), name=f"session-closing-{id(self):x}",
        )
        self._refusal_tasks.add(task)
        task.add_done_callback(self._refusal_tasks.discard)

    def _owes_close_answer(self) -> bool:
        """Did the other end send `CLOSE` on a session we have not closed?"""
        writer = self.writer
        return (
            isinstance(writer, SessionStream)
            and writer.close_received
            and not writer.close_sent
            and not getattr(self, "_end_without_byte", False)
        )

    async def _send_close_now(self, timeout: float) -> None:
        """Our `CLOSE`, on a frame boundary under the one write lock."""
        writer = self.writer
        if not isinstance(writer, SessionStream) or writer.close_sent:
            return
        if getattr(self, "_end_without_byte", False):
            return
        try:
            async with self.get_write_lock():
                await asyncio.wait_for(writer.send_close(), max(0.0, timeout))
        except Exception as exc:  # noqa: BLE001 — the transport went
            logger.debug(
                "no `CLOSE` sent (%s): this direction ends as a truncation "
                "(§4.0)", exc,
            )

    async def _settle_admitted(self, deadline: float) -> bool:
        """Wait, to ``deadline``, for every request this end admitted.

        Returns whether none is left unanswered. A refusal still being written
        is waited on too, so it is not cut by the `CLOSE` that follows it.
        """
        loop = asyncio.get_running_loop()
        admitted = {t for t in self._inbound_tasks if not t.done()}
        waiting = admitted | {t for t in self._refusal_tasks if not t.done()}
        if waiting:
            await asyncio.wait(waiting, timeout=max(0.0, deadline - loop.time()))
        return all(t.done() for t in admitted)

    async def _answer_close(self) -> None:
        """§4.0 *Close* (3): answer what was admitted, then our `CLOSE`."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + SESSION_DRAIN_DEADLINE_S
        self._draining = True
        if await self._settle_admitted(deadline):
            await self._send_close_now(deadline - loop.time())
        self.close()

    async def drain(self, deadline_s: float = SESSION_DRAIN_DEADLINE_S) -> None:
        """§4.0 *Close*, both halves, on this session — the end that DIALED.

        > *"(1) A peer that intends to close stops admitting: a later EXECUTE
        > is refused `503 session_closing` … (2) When it holds no admitted,
        > unanswered request, it sends `CLOSE` … afterwards it reads and
        > discards every EXECUTE without admitting it, and still delivers to
        > its caller a response that arrives for a request of its own."*

        `Peer.drain` is the same rule for a session the peer accepted. This
        is NETWORK `close`'s road (EXTENSION-NETWORK §9, NET-CLOSE-1 at the
        dialing end): ⛔ **it called** :meth:`aclose`, which sent `CLOSE` and
        then :meth:`close`, and that cancels every reach-back request the
        other end had sent us and we had admitted — so a request admitted
        before the close got no answer and failed `connection_broken`.

        The reader stays up throughout, so a response to one of our own
        requests is still delivered — which is what lets an admitted handler
        that is itself waiting on the other end finish. The session ends at
        the other end's `CLOSE`, or at ``deadline_s`` with what is left cut.
        """
        loop = asyncio.get_running_loop()
        deadline = loop.time() + deadline_s
        self._draining = True
        if self.serving_state is not None:
            self.serving_state.draining = True
        if await self._settle_admitted(deadline):
            await self._send_close_now(deadline - loop.time())
            reader = self._reader_task
            if reader is not None and not reader.done():
                await asyncio.wait({reader}, timeout=max(0.0, deadline - loop.time()))
        self.close()
        try:
            await asyncio.wait_for(self.wait_closed(), CLOSE_DRAIN_TIMEOUT_S)
        except Exception:  # noqa: BLE001
            pass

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
        """RemoteEndpoint protocol: `CLOSE`, then close + wait.

        ⭐ **§4.0 *Close* (4): a direction that ends without a `CLOSE` was
        TRUNCATED**, and the counterparty's outstanding requests then fail
        `connection_broken` *"outcome unknown"* rather than the *"not
        admitted"* a clean close states. This is the dialer's half of the
        rule; the responder's is in `Peer._handle_connection`'s `finally`.

        ⚠ **It lives on `aclose` and not on `close`, and the split is the
        point.** Sending `CLOSE` is a write and needs an await, so the
        synchronous `close()` cannot do it — and should not: an abrupt
        `close()` is how a caller *aborts*, which §4.0 already has a name
        for. Every pooled teardown goes through here.
        """
        from entity_core.protocol.session_transport import SessionStream

        answering = self._close_answer
        if answering is not None and not answering.done():
            # The other end closed first and we are answering it: a teardown
            # now would cut what we admitted, which is the answer.
            try:
                await asyncio.wait_for(
                    asyncio.shield(answering), SESSION_DRAIN_DEADLINE_S,
                )
            except Exception:  # noqa: BLE001
                pass
        writer = self.writer
        if (
            isinstance(writer, SessionStream)
            and not writer.close_sent
            and not getattr(self, "_end_without_byte", False)
        ):
            try:
                # ⛔ **Bounded** (rust `-30-b` P-30b-2): `send_close` drains
                # under the write lock, and against a counterpart that stopped
                # reading the drain never returned — so `close()` was never
                # reached and the socket leaked (K-75's leak by another road).
                await asyncio.wait_for(writer.send_close(), CLOSE_DRAIN_TIMEOUT_S)
            except Exception as exc:  # noqa: BLE001
                logger.debug(
                    "no `CLOSE` sent on teardown (%s): this direction ends "
                    "as a truncation (§4.0)", exc,
                )
        self.close()
        try:
            await asyncio.wait_for(self.wait_closed(), CLOSE_DRAIN_TIMEOUT_S)
        except Exception:  # noqa: BLE001
            pass

    @property
    def is_closed(self) -> bool:
        """RemoteEndpoint protocol: has close() been called."""
        return self._closed

    @property
    def remote_peer_id(self) -> str:
        """RemoteEndpoint protocol: the peer this connection authenticated against."""
        return self.session.remote_peer_id

    @staticmethod
    async def _read_ecs_flight_two(
        reader: asyncio.StreamReader, handshake: EcsHandshake,
    ) -> None:
        """`ecs`'s flight 2: one discriminating byte, then `len16(M2) ‖ M2`.

        Extracted when `plain` arrived, so the two bindings' establishments
        sit side by side in :meth:`connect` and everything after them is
        shared. **The body is unchanged.**

        ⚠ **A retry `k` is refused here, and that is conformant rather than
        lazy.** This peer offers exactly one suite, so every `k` in
        `0x01`-`0x0F` names an `offer[k]` that does not exist — and ECS §2
        says *"the initiator … aborts on a `k` it did not offer"*. go's
        vector file makes the same point about its own `retry_k1` row: *"at
        this one-suite offer, `k = 1` names an `offer[1]` that does not
        exist, so an initiator MUST abort on it."* The prologue derivation
        is still exercised, by the vectors.
        """
        lead = await reader.readexactly(1)
        if lead[0] == 0xFF:
            raise ConnectError(
                "the responder supports no suite this peer offered "
                "(ECS §2, `0xFF` then close)",
                code="incompatible_protocol",
            )
        if lead[0] != 0x00:
            raise ConnectError(
                f"the responder answered flight 2 with {lead[0]:#04x}; "
                f"this peer offered one suite, so every retry index "
                f"names an offer it did not make (ECS §2)",
            )
        m2_len = int.from_bytes(await reader.readexactly(2), "big")
        handshake.read_m2(await reader.readexactly(m2_len))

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
        envelope_ingest: Callable[[Envelope], None] | None = None,
        accept_identity: Callable[[str], Any] | None = None,
        channel: str = DEFAULT_CHANNEL,
        open_stream: Callable[[], Any] | None = None,
        grant_for: Callable[
            [str, dict[str, Any] | None, int],
            tuple[bytes, list[dict[str, Any]]] | None,
        ] | None = None,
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
            ValueError: If the dial names no peer and makes no discovery
                decision.
        """
        # ⛔ **A dial names its peer, or decides as a discovery dial — never
        # neither** (core §4.7: *"A dial by address alone is a discovery dial
        # … An implementation never makes one implicitly"*; go `-13-e` §2
        # item 1). With neither, the session's remote was authenticated
        # against no expectation: whoever answered the address became the
        # peer, and `authenticate` went to them. Every caller here already
        # passed one (the SDK refuses the same way); this made it the API's.
        if expected_peer_id is None and accept_identity is None:
            raise ValueError(
                "Connection.connect needs expected_peer_id (a named dial) or "
                "accept_identity (a discovery dial's decision): a dial by "
                "address alone is a discovery dial, never made implicitly "
                "(core §4.7)"
            )

        # ⭐ **`ENTITY-CHANNEL-PLAIN` §4 rules 1 and 2 — NAMED, NEVER
        # NEGOTIATED, AND NEVER A FALLBACK.**
        #
        # > *"A dialer speaks `plain` only to an address whose `channel` is
        # > `"plain"`."* *"A dialer whose `ecs` or `tls13` connection fails
        # > never redials with `plain`."*
        #
        # ⚠ **The parameter has `ecs` as its default and there is no
        # negotiation and no retry anywhere below**, which is how rule 2 is
        # satisfied — by there being no fallback path to take, rather than by
        # a check that one was not taken. An address carries its binding in
        # `system/transport.channel` (§3.13, absent meaning `ecs`), and the
        # caller passes what the address named.
        if channel not in REGISTERED_BINDINGS:
            raise ConnectError(
                f"{channel!r} is not a registered channel binding "
                f"({', '.join(REGISTERED_BINDINGS)}); nothing is negotiated "
                f"and a dial speaks what its address names (§4.0a)",
                code="incompatible_protocol",
            )

        # ⭐ **The one seam a non-TCP transport needs, and the reason it is a
        # factory rather than a pair.** Everything below this line is the
        # protocol — the channel, the connect handshake, the session — and
        # none of it knows what carries the bytes. §1.6: *"framing is
        # per-transport; other transports define their own."*
        #
        # `EXTENSION-NETWORK` §6.5.2b's WebSocket is the case that forced it:
        # the stream is *"the same stream inside it as TCP"*, so a dialer needs
        # to substitute the socket and change nothing else. Taking a factory
        # rather than an open pair keeps the connect attempt's lifetime here,
        # where the retry and the error mapping already live.
        if open_stream is not None:
            reader, writer = await open_stream()
        else:
            reader, writer = await asyncio.open_connection(host, port)
        try:
            # ------------------------------------------------------------
            # §4.0 — the channel, FIRST. *"Every connection begins with a
            # key exchange, and nothing crosses it in the clear"* — which is
            # `ecs`'s and `tls13`'s promise. Over `plain` nothing is
            # protected at all, and the session's own signatures are what
            # carry it (`ENTITY-CHANNEL-PLAIN` §4 rule 5).
            # ------------------------------------------------------------
            if channel == PLAIN_NAME:
                # `ENTITY-CHANNEL-PLAIN` §2's one round trip: 36 bytes out,
                # 33 back. *"A responder that does not accept plain closes
                # with no byte"* — which arrives here as the `readexactly`
                # below raising `IncompleteReadError`, and that is the whole
                # of rule 3's initiator-side experience.
                handshake = PlainHandshake(initiator=True)
                writer.write(handshake.write_opening())
                await writer.drain()
                try:
                    handshake.read_opening(
                        await reader.readexactly(RESPONDER_OPENING_LEN),
                    )
                except asyncio.IncompleteReadError as exc:
                    raise ConnectError(
                        "the responder closed with no byte: it does not "
                        "accept `plain` (§4 rule 3 — publishing a `plain` "
                        "address is a responder's consent). **This peer "
                        "does not redial with another binding**: §4 rule 2, "
                        "*never a fallback*",
                        code="incompatible_protocol",
                    ) from exc
            else:
                offer = build_offer()
                handshake = EcsHandshake(initiator=True, offer=offer)
                m1 = handshake.write_m1()
                writer.write(offer + len(m1).to_bytes(2, "big") + m1)
                await writer.drain()
                await cls._read_ecs_flight_two(reader, handshake)

            # Everything above this line is bytes; everything below is the
            # §1.6 frame stream, carried in `DATA` messages. `send_envelope`
            # and `recv_envelope` do not know which — which is the channel
            # proposal's claim, and `plain` is the measurement of it.
            stream = SessionStream(reader, writer, handshake)
            binding = handshake.binding

            # ------------------------------------------------------------
            # §4.1 — the responder's first frame, and §4.7's checks on it.
            # ------------------------------------------------------------
            first = await recv_envelope(stream)
            _ingest_handshake_envelope(envelope_ingest, first)

            # ⚠ **A discovery dial names no peer**, so the "is this who I
            # dialed" check is not one anybody can make; the caller's
            # decision below replaces it (§4.7, S-2).
            dialed = expected_peer_id if accept_identity is None else None
            # ⚠ **The binding the proof must name is the one we DIALED**,
            # threaded rather than defaulted. This read
            # `channel=DEFAULT_CHANNEL` by omission, so the very first
            # `plain` dial refused the responder's honest proof — *"the
            # proof's `channel` is 'plain', not 'ecs'"* — at K-1's mismatch
            # arm, which is the arm that was never held and is right to
            # fire. A hard-coded `ecs` in the dialer's own check is exactly
            # the class a second binding exists to find, and nothing but a
            # second binding can find it.
            defect, first_frame_identity = verified_first_frame_identity(
                first, dialed_peer_id=dialed, our_binding=binding,
                channel=channel,
            )
            if defect is not None:
                # **No coded frame, and none is owed** — §4.7: *"any failure
                # ends the session with no frame: the initiator is answering
                # no request."* Emitting one here would be a response to
                # something that was not a request.
                raise ConnectError(
                    f"the responder's first frame was refused: {defect} "
                    f"(§4.7; the session ends with no frame)",
                )

            their_hello_result_data = first.root.get("data", {})
            their_peer_id = their_hello_result_data.get("peer_id", "")

            # §3a's responder identity — **returned by the check that verified
            # it**, not looked up again here.
            #
            # ⛔ **This WAS a re-scan, and the comment defending it was true
            # only by accident.** It read *"the `system/peer` in that frame is
            # the key `first_frame_defect` checked the proof's signature
            # against, so using it here is the same key by construction — not
            # a second lookup that could resolve to a different one."* The two
            # agreed because **both took the first `system/peer` in
            # `included`**, and F160 is the finding that the first one is the
            # attacker's choice. Making §4.7 any-candidate without changing
            # this line would have left the verified key and the *recorded*
            # key free to be two different entities — the same defect with the
            # decoy moved to the trusted side of the check.
            #
            # ⚠ **Two readers of one candidate set is the shape, not this
            # pair.** When a selection becomes a quantifier, every downstream
            # reader that re-derived the selection has to take the verified
            # value instead; a coupling held together by "we both happen to
            # pick the same one" is invisible until one side moves.
            # ⭐ **The binding this connection runs over — and it is now a
            # VARIABLE, which is what the comment here predicted.** It read
            # *"one registered binding today, so this is a constant — named
            # rather than inlined because a second binding makes it a
            # variable without making the readers wrong."* `plain` is that
            # second binding, and naming it is what made this a one-line
            # change instead of a sweep. Every downstream reader (the
            # initiator's own proof, `system/connection.parameters.channel`)
            # takes it from here.
            channel_name = channel

            if expected_peer_id and their_peer_id != expected_peer_id:
                raise ConnectError(
                    f"peer ID mismatch: expected {expected_peer_id}, "
                    f"got {their_peer_id}",
                )

            # ⭐ **A DISCOVERY DIAL decides HERE, on the `peer_id` it
            # received** (S-2, arch's ruling on `SA-PY-76`): *"the decision
            # is made on the `peer_id` received, after the checks above
            # pass; an implementation never makes one implicitly, and MUST
            # NOT send `authenticate` until the caller has accepted that
            # identity."* We argued go's reading — acceptance given up
            # front — makes that MUST vacuous; arch kept the sequential
            # reading, so there is a state in which it can be violated and
            # this is where it is not.
            if accept_identity is not None:
                decision = accept_identity(their_peer_id)
                if inspect.isawaitable(decision):
                    decision = await decision
                if not decision:
                    raise DiscoveryDialRefusedError(their_peer_id)

            # §4.5 — the initiator computes the single active format from
            # the two declarations, in ITS OWN preference order, and
            # authors everything after establishment under it.
            our_hash_formats = default_advertised_hash_formats()
            # Only ABSENT takes §4.5's default: a responder declaring `[]`
            # shares no format with us (post-`0.8.3.41` -A Z6, Z-j2).
            _their_hf = their_hello_result_data.get("hash_formats")
            their_hash_formats = (
                ["ecfv1-sha256"] if _their_hf is None else _their_hf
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

            # ------------------------------------------------------------
            # §4.6 — `authenticate`: the initiator's declaration, its
            # identity, and its proof over THIS channel's binding.
            # ------------------------------------------------------------
            # Core §4.4, *"Both ends grant by one rule"*: a serving peer that
            # dials sends `grant` with at least its floor (G-25m-1). The
            # grantee is the identity the first frame just proved, and the
            # grant rides the declaration, so the session proof covers it.
            dial_grant = (
                grant_for(their_peer_id, first_frame_identity, active_format)
                if grant_for is not None else None
            )
            authenticate_execute, proof_included = (
                create_connect_authenticate_execute(
                    keypair, binding, algorithm=active_format,
                    grant=dial_grant,
                    # K-1: the initiator's own proof names the binding it
                    # ran on. This defaulted to `ecs`, so the first `plain`
                    # dial sent a proof asserting a binding the session was
                    # not running — and the responder refused it, correctly,
                    # at the same mismatch arm that had just refused its
                    # own. **Two sites, one hard-coded constant, both found
                    # by the first connection over a second binding.**
                    channel=channel,
                )
            )
            # Encoded ONCE and kept: §3a compares the response's `request`
            # against the name of the envelope that actually crossed. A second
            # `to_entity()` call at the compare would re-encode under whatever
            # the default format is then, and the two values would differ for
            # a reason nothing on the wire explains.
            authenticate_sent = authenticate_execute.to_entity()
            authenticate_envelope = Envelope(
                root=authenticate_sent, included=proof_included,
            )
            # ⚠ **The name covers the PROOF, not just the root** (DRAFT 6).
            # `authenticate` is the one handshake frame that carries entities,
            # and naming it by its root alone was the F120 shape at the most
            # security-critical frame in the protocol: a copy with the session
            # proof stripped or altered had the honest frame's name.
            authenticate_name = request_name(authenticate_envelope.to_dict())
            await send_envelope(stream, authenticate_envelope)

            authenticate_response_env = await recv_envelope(stream)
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

            # ⭐ **§3a on the handshake's own response**
            # (`session_authenticate_response_signed_names_its_request`). The
            # responder whose proof just verified on the first frame is the
            # one that must have signed this, and the identity is the one that
            # proof carried — so this check has a key to verify against
            # *before* any capability is extracted below.
            #
            # ⚠ **Checked before the status**, because a refusal is a response:
            # a `401` nobody signed is a party on the path ending our
            # handshake, and treating it as the peer's answer is exactly the
            # confusion §3a removes.
            auth_verdict = verify_response(
                authenticate_response_env,
                responder_identity=first_frame_identity,
                request_hash=authenticate_name,
            )
            if auth_verdict is not None:
                raise ConnectError(
                    f"the authenticate response failed §3a's caller test "
                    f"({auth_verdict}): a response verifies by its own bytes, "
                    f"whatever carried it",
                    code="authentication_failed",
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
                stream, stream, session, keypair, capability, capability_chain,
                active_hash_format=active_format,
                channel=channel_name,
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

        except BaseException:
            # ⚠ `BaseException`, not `Exception` (rust `-30-b` §3): the dial is
            # bounded by a `wait_for` now, and the `CancelledError` it raises
            # here skipped this cleanup, leaking the socket mid-handshake.
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), CLOSE_DRAIN_TIMEOUT_S)
            except BaseException:  # noqa: BLE001 — the original error is the one raised
                pass
            raise
