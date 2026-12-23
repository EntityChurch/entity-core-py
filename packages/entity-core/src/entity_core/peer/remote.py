"""Outbound connection pool for remote peer dispatch.

Manages pooled connections to remote peers. Connections are created lazily
on first use and cached by peer_id. Broken connections are evicted so the
next call re-dials.

Address resolution scans ``system/peer/transport/`` profile entities and
matches on the entity's Base58 ``peer_id`` body field (V7 v7.64 §1.4:
the path key is now ``peer_id_hex`` — lowercase hex of the publisher's
``system/peer`` content_hash — and the dialer typically only has the
Base58 form, so we filter by body). Per EXTENSION-NETWORK §6.5.1 +
§6.5.1a D1 (v1.5 path-encoding alignment).

Selection order (Q1, PROPOSAL §8.9): sort candidates by
``(effective_priority asc, profile-id lex)``. ``priority`` is an
optional ``uint`` on the profile entity; lower = preferred (DNS-SRV
semantics). Defaults:

- ``priority`` explicit on the entity → use it
- ``priority`` absent AND profile-id is the reserved ``primary`` → 0
- ``priority`` absent for any other id → 100

So the legacy "primary first, then lex" behaviour is preserved verbatim
when no explicit priority is set. ``advertised_at`` is informational
(D-3); it is NOT a selection key. ``advertised_at`` is OPTIONAL (Q6).
Decoders MUST reject ``transport_type``/entity-type-suffix mismatch
(D5).

R1 (PROPOSAL §7.3, Round-2 LOCKED): the dialer walks both
``tcp`` and ``http`` live profiles and dispatches on ``transport_type``.
A single ``RemoteEndpoint`` protocol abstracts the outbound surface so
subscription / continuation / handler-initiated EXECUTE all ride either
transport transparently.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import TYPE_CHECKING, Any, NamedTuple, Protocol

from entity_core.channel import DEFAULT_CHANNEL
from entity_core.protocol.bounds import Bounds
from entity_core.protocol.messages import ExecuteResponse

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from entity_core.crypto.identity import Keypair
    from entity_core.peer.liveness import KeepaliveConfig
    from entity_core.storage.content_store import ContentStore
    from entity_core.storage.emit import EmitPathway
    from entity_core.storage.entity_tree import EntityTree

logger = logging.getLogger(__name__)

#: §4.1 / D-14: TCP endpoints are advertised as `tcp://host:port` URLs.
TCP_URL_SCHEME = "tcp://"


class _ProfileCandidate(NamedTuple):
    """One dialable transport profile, in D1 order.

    A ``NamedTuple`` rather than a bare tuple because ``channel`` was the
    fourth field added to a three-field tuple, and the field that goes
    unread is the one a positional tuple makes invisible — S-26 was exactly
    that: every other field of the profile entity reached the dial and this
    one had no slot to arrive in.
    """

    profile_id: str
    transport_type: str
    url: str
    #: §4.0a / §3.13 ``system/transport.channel`` — the binding this
    #: address names. Never ``None``: an absent field resolves to
    #: :data:`DEFAULT_CHANNEL` where the entity is read, so a consumer
    #: cannot re-decide the default.
    channel: str


def _parse_tcp_endpoint_url(url: str) -> tuple[str, int]:
    """Parse a TCP endpoint URL into (host, port).

    Per EXTENSION-NETWORK §4.1 + D-14 the URL form is `tcp://host:port`.
    """
    if not url.startswith(TCP_URL_SCHEME):
        raise ValueError(f"endpoint url must start with 'tcp://': {url}")
    authority = url[len(TCP_URL_SCHEME):]
    if ":" not in authority:
        raise ValueError(f"endpoint url missing port: {url}")
    host, port_str = authority.rsplit(":", 1)
    try:
        port = int(port_str)
    except ValueError:
        raise ValueError(f"endpoint url has non-integer port: {url}") from None
    return host, port


class RemoteEndpoint(Protocol):
    """Outbound surface common to TCP and HTTP transports.

    Concrete satisfiers: ``Connection`` (tcp), ``HttpConnection`` (http).
    The pool stores these polymorphically and the caller (peer-initiated
    EXECUTE, subscription delivery, continuation dispatch) talks to them
    through this protocol — transport choice is invisible above the pool.
    """

    @property
    def remote_peer_id(self) -> str: ...

    @property
    def is_closed(self) -> bool: ...

    async def execute(
        self,
        uri: str,
        operation: str,
        params: dict[str, Any] | None = None,
        *,
        resource: dict[str, Any] | None = None,
        deliver_to: dict[str, Any] | None = None,
        deliver_token_entity: dict[str, Any] | None = None,
        deliver_token_chain: list[dict[str, Any]] | None = None,
        capability_override: dict[str, Any] | None = None,
        capability_chain_override: list[dict[str, Any]] | None = None,
        bounds: "Bounds | None" = None,
        included: list[dict[str, Any]] | None = None,
    ) -> ExecuteResponse: ...

    async def aclose(self) -> None: ...


#: The dialer's establishment bound: from starting a dial to a verified
#: `authenticate` response — connect, the channel, the responder's first frame
#: and the `authenticate` exchange (rust `-30-b` §5, recommended 10 s, A-30b-1
#: asks arch to write it; mirrors §4.10(f)'s responder bound).
DIAL_ESTABLISH_TIMEOUT_S: float = 10.0


def _establishment_deadline() -> float:
    """When the establishment that starts now must have ended, in loop time."""
    return asyncio.get_running_loop().time() + DIAL_ESTABLISH_TIMEOUT_S


async def _bounded(attempt: Any, deadline: float) -> Any:
    """One profile's attempt, failed at the ESTABLISHMENT's ``deadline``.

    ⛔ **The bound is the walk's, not the attempt's** (`-41-B` G14 DRAFT 10,
    core §4.10(i): *"every transport profile it tries … included"*; go `-01-d`
    G-01d-3). Each attempt had its own ``wait_for(…, DIAL_ESTABLISH_TIMEOUT_S)``,
    so a counterpart publishing N silent profiles held the dialer N bounds —
    the counterpart's signed transport set chose the wait.
    """
    remaining = deadline - asyncio.get_running_loop().time()
    if remaining <= 0:
        attempt.close()  # never awaited; closing it silences the warning
        raise ConnectionError(_past_the_bound())
    try:
        return await asyncio.wait_for(attempt, remaining)
    except TimeoutError as exc:
        raise ConnectionError(_past_the_bound()) from exc


def _past_the_bound() -> str:
    return (
        f"the dial did not establish within {DIAL_ESTABLISH_TIMEOUT_S:g}s "
        "(every profile tried: connect, channel and authenticate)"
    )


class RemoteConnectionPool:
    """Manages outbound connections to remote peers.

    Connections are:
    - Created lazily on first use (connect + handshake)
    - Cached by peer_id for reuse (any transport)
    - Evicted on error so the next call re-dials
    - Closed on peer shutdown

    Address resolution scans ``system/peer/transport/`` and filters by
    the entity's Base58 ``peer_id`` body field (V7 v7.64 §1.4 — the path
    key is ``peer_id_hex``, but the dialer holds only the Base58 form).
    Selects per D1: ``primary`` first, then lex by profile-id. The dialer
    walks BOTH ``tcp`` and ``http`` profiles in D1 order and dials the
    first that connects (R1 — Round-2 LOCKED).
    """

    def __init__(
        self,
        keypair: Keypair,
        content_store: ContentStore,
        entity_tree: EntityTree,
        emit_pathway: "EmitPathway | None" = None,
        keepalive_config: "KeepaliveConfig | None" = None,
    ) -> None:
        from entity_core.peer.liveness import KeepaliveConfig

        self._keypair = keypair
        self._content_store = content_store
        self._entity_tree = entity_tree
        self._emit_pathway = emit_pathway
        self._connections: dict[str, RemoteEndpoint] = {}
        self._lock = asyncio.Lock()
        #: One in-flight dial per peer, its outcome shared (K-73).
        self._dials: dict[str, asyncio.Future] = {}
        #: Teardowns in flight, held so none is collected mid-close.
        self._closing: set[asyncio.Task] = set()
        # §5 keepalive: one loop task per pooled outbound connection
        # (outbound is what liveness tracks). MUST per §12.1 — app-level,
        # never disabled because a transport carries its own ping (§5.1).
        self._keepalive_config = keepalive_config or KeepaliveConfig()
        self._keepalive_tasks: dict[str, asyncio.Task] = {}
        # §5.4a: the `suspect → disconnected` escalation is owed by the
        # FAILURE EPISODE, not by the connection — so it is tracked in its
        # own map, deliberately NOT in `_keepalive_tasks`. `remove_connection`
        # cancels keepalive loops; if the escalator lived there, the §A1
        # eviction would destroy the escalation at the moment it became owed.
        # That is the defect the rule exists to forbid, and the separation of
        # these two maps is where this implementation forbids it.
        self._escalation_tasks: dict[str, asyncio.Task] = {}
        # §5.4 adaptive suppression: monotonic seconds of the last
        # successful exchange per peer; pings are skipped while the
        # connection is actively exchanging messages.
        self._last_activity: dict[str, float] = {}
        # §A4: per-tick freshness is impl-internal — the status entity is
        # transition-written only. Wall-clock ms of the last exchange per
        # peer, snapshotted into a demotion write as its `last_seen`
        # evidence ("when I last heard from this peer as of this
        # transition"). Peer-level fact, deliberately not popped on
        # eviction: the demotion write happens after the binding is gone.
        self._last_heard_ms: dict[str, int] = {}
        # EXTENSION-SIGNALING §6.5 (b): called once per freshly dialed
        # endpoint, before it is handed to the caller. The owning Peer
        # installs the reach-back serving path here (and, on a symmetric
        # establishment, mints the reciprocal grant). A pool built without
        # a peer — the plain transport case — leaves it unset.
        self.on_dialed: (
            "Callable[[RemoteEndpoint], Awaitable[None]] | None"
        ) = None
        # §6.5 envelope-`included` ingestion (0.8.2.19): the sink handed to
        # every connection this pool dials, so the handshake's two responses
        # and every EXECUTE_RESPONSE are bound into the owning peer's store.
        # Wired as a hook for the same reason `on_dialed` is — the pool keeps
        # no back-reference to the peer, and a pool built without one (the
        # plain transport case) has nowhere to bind and leaves it unset.
        self.envelope_ingest: "Callable[[Any], None] | None" = None
        # Core §4.4: what this peer grants the peer it dials, carried as
        # `authenticate.grant` (G-25m-1). Set by the owning Peer.
        self.grant_for: "Callable[[str, Any, int], Any] | None" = None

    async def get_connection(
        self,
        peer_id: str,
        *,
        established_via_rendezvous_key: bool = False,
    ) -> RemoteEndpoint:
        """Get or create a connection to a remote peer.

        Walks profile candidates in D1 order (primary first, then lex)
        across both `tcp` and `http` transport types; dials the first
        that connects. Returns a `RemoteEndpoint` (TCP `Connection` or
        `HttpConnection`) — callers do not branch on transport.

        ``established_via_rendezvous_key`` is the EXTENSION-SIGNALING
        §6.5 (b) discriminator, passed down to the dial: it says this
        establishment was reached by meeting at a §3 rendezvous key, which
        is what makes it symmetric and mints the acceptor's reciprocal
        grant. A cached connection keeps the classification it was dialed
        under — the classification is a property of the establishment, not
        of the request that reuses it.
        """
        if peer_id in self._connections:
            return self._connections[peer_id]
        # ⛔ **K-73 (rust `-30-b` §3, P-30b-1): one silent counterpart held
        # every new dial.** A pool-wide lock was held across the whole
        # candidate walk and handshake, none of which had a deadline, so a
        # counterpart that accepted and went silent blocked dials to EVERY
        # peer, forever, and each queued caller then redialed in turn. Now one
        # dial is in flight per peer, every caller waiting on it shares its
        # outcome, and the walk is bounded once (`DIAL_ESTABLISH_TIMEOUT_S`, G14).
        pending = self._dials.get(peer_id)
        if pending is None:
            pending = asyncio.ensure_future(
                self._dial(peer_id, established_via_rendezvous_key),
            )
            self._dials[peer_id] = pending

            def _done(fut: asyncio.Future, key: str = peer_id) -> None:
                if self._dials.get(key) is fut:
                    del self._dials[key]
                if not fut.cancelled():
                    fut.exception()  # retrieved here; every waiter re-raises it

            pending.add_done_callback(_done)
        return await asyncio.shield(pending)

    def open_connection(self, peer_id: str) -> RemoteEndpoint | None:
        """The pooled connection to ``peer_id`` if it is open; never dials.

        SDK open-only S1 (*"carried by a session the kernel already holds
        with the target, opened by either end"*): a dispatch marked
        ``open_connection_only`` is carried by a session already established,
        and does not await an establishment another dispatch started (§10.3
        obligation 5) — so an in-flight dial in ``_dials`` is not consulted. A
        binding whose transport has already ended (``is_closed``) is not open,
        and it is left where it is: the refusal evicts nothing.
        """
        endpoint = self._connections.get(peer_id)
        if endpoint is None or endpoint.is_closed:
            return None
        return endpoint

    async def _dial(
        self, peer_id: str, established_via_rendezvous_key: bool,
    ) -> RemoteEndpoint:
        """Walk ``peer_id``'s profile candidates once — the single flight."""
        if peer_id in self._connections:
            return self._connections[peer_id]

        candidates = self._list_profile_candidates(peer_id)
        if not candidates:
            raise ConnectionError(
                f"No live transport profile for peer {peer_id}. "
                f"Register a tcp or http profile under "
                f"system/peer/transport/<peer_id_hex>/<profile_id> "
                f"(V7 v7.64 §1.4 — hex of the peer's `system/peer` "
                f"content_hash)."
            )

        from entity_core.peer.connection import Connection
        from entity_core.peer.http_client import HttpConnection

        failures: list[str] = []
        deadline = _establishment_deadline()
        for profile_id, transport_type, url, channel in candidates:
            logger.debug(
                "Dialing remote peer %s via %s/%s at %s over %s",
                peer_id[:16], transport_type, profile_id, url, channel,
            )
            try:
                if transport_type == "tcp":
                    host, port = _parse_tcp_endpoint_url(url)
                    endpoint: RemoteEndpoint = await _bounded(Connection.connect(
                        host, port, self._keypair, expected_peer_id=peer_id,
                        established_via_rendezvous_key=(
                            established_via_rendezvous_key
                        ),
                        # §6.5 (0.8.2.19): every envelope this connection
                        # receives — the handshake's two responses and
                        # every EXECUTE_RESPONSE after them — is ingested
                        # into OUR store. The dialer is the side that has
                        # one; a bare Connection has nowhere to bind.
                        envelope_ingest=self.envelope_ingest,
                        grant_for=self.grant_for,
                        # §4.0a (S-26): the binding the ADDRESS names.
                        # Passing it is the whole of the fix; the value
                        # was already resolved where the profile was read.
                        channel=channel,
                    ), deadline)
                elif transport_type == "http":
                    endpoint = await _bounded(HttpConnection.connect(
                        url, self._keypair, expected_peer_id=peer_id,
                        envelope_ingest=self.envelope_ingest,
                    ), deadline)
                else:
                    failures.append(
                        f"{profile_id}({transport_type}): unsupported transport"
                    )
                    continue
            except Exception as e:
                failures.append(f"{profile_id}({transport_type} {url}): {e}")
                if asyncio.get_running_loop().time() >= deadline:
                    break  # the establishment's bound is spent; try no more
                continue

            if self.on_dialed is not None:
                try:
                    await self.on_dialed(endpoint)
                except BaseException:
                    # Not pooled, so nothing else would ever close it.
                    closing = endpoint.close()
                    if asyncio.iscoroutine(closing):
                        await closing
                    raise

            self._connections[peer_id] = endpoint
            logger.debug(
                "Connected to remote peer %s via %s/%s",
                peer_id[:16], transport_type, profile_id,
            )
            self._persist_session(endpoint)
            # Amendment 12 §A3: `connected` on establish (dialer end;
            # the responder end writes its own at authenticate-complete).
            self._write_connected(endpoint, transport_type, url)
            self._start_keepalive(peer_id, endpoint)
            return endpoint

        raise ConnectionError(
            f"Failed to connect to peer {peer_id} on any live profile: "
            + "; ".join(failures)
        )

    def _persist_session(self, endpoint: "RemoteEndpoint") -> None:
        """Write the per-peer session entity locally after a successful dial.

        Per PROPOSAL-TRANSPORT-FAMILY R6 §9.1 R6-a (grantee side): the cap
        the remote granted me is recorded at
        ``system/peer/session/{remote_peer_id}.held_capability``. §10
        dispatch will read this to authenticate outbound without
        re-handshaking.

        No-op when the pool has no ``emit_pathway`` (constructed bare in
        some unit tests), when the endpoint has no capability bound
        (degenerate ``wait_for_capability=False`` call), or when the
        endpoint is for our own peer (no self-session, §9.1 R6-f).
        """
        if self._emit_pathway is None:
            return
        capability = getattr(endpoint, "capability", None)
        if not capability:
            return
        session_obj = getattr(endpoint, "session", None)
        if session_obj is None:
            return
        # §9.1 R6-f — no self-session.
        if session_obj.remote_peer_id == self._keypair.peer_id:
            return

        from entity_core.peer.session_entity import write_session
        from entity_core.protocol.entity import Entity

        cap_entity = (
            capability if isinstance(capability, Entity)
            else Entity.from_dict(capability)
        )
        # §9.1 R6-d: chain is the cap delegation chain ONLY (leaf→root).
        # The connect cap is self-rooted; chain = [leaf] (no parents).
        # Supporting entities (granter identity, cap signature) are not
        # included in chain — they are reachable via cap.data.granter
        # (content store) and via ed25519 redetermination respectively.
        parent_chain: list[Entity] = []
        try:
            write_session(
                self._emit_pathway,
                self._content_store,
                self._entity_tree,
                remote_peer_id=session_obj.remote_peer_id,
                remote_identity_hash=session_obj.remote_identity_hash,
                remote_public_key=session_obj.remote_public_key,
                held_capability=(cap_entity, parent_chain),
            )
        except Exception as e:
            # Persisting the session entity is best-effort — failing here
            # MUST NOT cause an otherwise-successful dial to surface as an
            # error. R6 inspectability/reconnect-reuse is a property added
            # on top of the live connection, not a precondition for it.
            logger.warning(
                "Failed to persist client-side session entity for %s: %s",
                session_obj.remote_peer_id[:16], e,
            )

    def remove_connection(
        self,
        peer_id: str,
        expected: "RemoteEndpoint | None" = None,
        *,
        drain: bool = False,
    ) -> bool:
        """Evict a connection from the pool (e.g., on error).

        The connection's close is best-effort; the next get_connection()
        call will re-dial. For TCP the sync close() pre-empts in-flight
        writes; for HTTP each POST is its own socket so eviction is just
        a flag flip — the bg cleanup is scheduled if a running loop is
        available, else dropped (the next dial re-handshakes anyway).

        No-clobber guard (Amendment 12 §A1, behavioral): when ``expected``
        is given, evict only if it is still the currently-bound endpoint
        for this peer — object identity, the ``Arc::ptr_eq`` analog. A
        concurrent re-dial that already replaced the binding (and wrote
        its own ``connected``) is left untouched; a concurrent identical
        failure that already evicted makes this a no-op. Returns whether
        the eviction happened, so the caller can gate the liveness
        demotion on it.

        R6 §9.1 R6-c: the session entity is the durable AUTH record and
        is NOT touched here. Connection-lifecycle marker lives on
        ``system/peer/status``, not on the session entity. The held cap
        survives connection close — that persistence is the whole point
        (cap reuse across reconnect / restart).
        """
        bound = self._connections.get(peer_id)
        if bound is None:
            return False
        if expected is not None and bound is not expected:
            return False
        del self._connections[peer_id]
        self._cancel_keepalive(peer_id)
        self._last_activity.pop(peer_id, None)
        logger.debug("Evicting connection to peer %s", peer_id[:16])
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            # ⛔ No loop to send a `CLOSE` on — but the socket still closes
            # (rust `-30-b` §3: it returned here and leaked the endpoint).
            closing = bound.close()
            if asyncio.iscoroutine(closing):
                closing.close()  # an async close cannot run without a loop
            return True
        # ``drain``: §4.0's two-phase close, for an end that intends to
        # close a live session (NETWORK `close`) — what it admitted is
        # answered before its `CLOSE`. Otherwise the teardown of an endpoint
        # already judged gone, which owes nothing it can still deliver.
        draining = getattr(bound, "drain", None) if drain else None
        task = loop.create_task(
            draining() if draining is not None else bound.aclose(),
        )
        # Hold a reference until it finishes, or the task may be collected
        # mid-close.
        self._closing.add(task)
        task.add_done_callback(self._closing.discard)
        return True

    # --- Amendment 12 liveness slice (rungs 1-2) -------------------------

    def note_activity(self, peer_id: str) -> None:
        """Record a successful exchange for §5.4 adaptive suppression.

        Called by the dispatch seam on every successful remote EXECUTE so
        keepalive pings are suppressed (and the missed counter reset)
        while the connection is actively exchanging messages.
        """
        self._last_activity[peer_id] = time.monotonic()
        self._last_heard_ms[peer_id] = int(time.time() * 1000)

    def demote_on_transport_error(
        self, peer_id: str, failed: "RemoteEndpoint", cause: Exception
    ) -> None:
        """§A1 reactive demotion: a transport failure observed on a
        connection believed active MUST demote peer liveness by writing
        ``system/peer/status = suspect`` (reason ``transport-error``),
        firing the same subscription the keepalive path fires. Also
        evicts the dead connection so the next dispatch re-dials.

        Seam discipline (ruling E, normative): called from the
        direct-dispatch send site only — the caller that both observes
        the send error and holds ``peer_id``. The RELAY terminal-hop
        forward and the dispatch-fallback path MUST NOT demote (they use
        the bare guarded ``remove_connection``).

        No-clobber / idempotency (§A1): the demotion fires only if
        ``failed`` is still the currently-bound endpoint (identity guard
        in ``remove_connection``). A single transport error writes
        ``suspect``, not ``disconnected`` — one failure is not proof of a
        dead peer; the §5.4 grace period escalates.

        §5.4a: that escalation is scheduled HERE, on this path, and not
        left to the keepalive loop — ``remove_connection`` above just
        cancelled that loop as it evicted the binding, which is the same
        event as this demotion. A peer that stops at ``suspect`` stays
        ``suspect`` forever: the ``disconnected`` write is what fires the
        disconnect subscription, and §4.1 reconnect hangs off it, so
        reconnect would never trigger on any transport-error-first path —
        the way a dead peer is usually noticed first.
        """
        if not self.remove_connection(peer_id, expected=failed):
            # `failed` is no longer the bound endpoint — a concurrent
            # re-establishment owns liveness now, or a concurrent failure
            # already demoted. Do not clobber.
            return
        self._write_demotion(
            failed,
            status_reason=("suspect", "transport-error"),
            last_error=str(cause) if cause is not None else None,
        )
        self._schedule_escalation(
            peer_id, failed, originating_reason="transport-error",
        )

    def _write_connected(
        self, endpoint: "RemoteEndpoint", transport: str, address: str
    ) -> None:
        """Write `connected` + the §3.13 connection entity (dialer end).

        Soft-fail: liveness writes are observability-only and never turn
        a successful dial into an error (same contract as
        ``_persist_session``). Skipped for bare pools (no emit pathway),
        endpoints without a session, and self-dials.
        """
        if self._emit_pathway is None:
            return
        session_obj = getattr(endpoint, "session", None)
        if session_obj is None:
            return
        from entity_core.peer import liveness

        ts = liveness.now_ms()
        # Connection entity first (ruling C: write-on-transition, full-
        # conformance surface) so the status entity can carry the path ref.
        write_connection = liveness.write_connection_status(
            self._emit_pathway,
            remote_peer_id=session_obj.remote_peer_id,
            remote_identity_hash=session_obj.remote_identity_hash,
            transport=transport,
            address=address,
            status="active",
            established_at=ts,
            # §3.13: keyed by session, so a second session to the same peer
            # does not overwrite the first's record (C-2).
            session=session_obj.session_id,
        )
        liveness.write_peer_status(
            self._emit_pathway,
            local_peer_id=self._keypair.peer_id,
            remote_peer_id=session_obj.remote_peer_id,
            remote_identity_hash=session_obj.remote_identity_hash,
            status=liveness.STATUS_CONNECTED,
            connected_at=ts,
            # ⭐ **C-2's second home: the `connection` field names the LIVE
            # session** (*"its live session, absent when none is live, so it
            # never points at a removed entry"*) — so the path carries the
            # session segment, and the field is omitted when no entry was
            # written. It read *"its most recent session"*, which with the
            # entry now removed at close meant a reference to nothing.
            connection_ref=(
                liveness.connection_path(
                    session_obj.remote_identity_hash,
                    session_obj.session_id,
                )
                if write_connection is not None else None
            ),
        )

    def _write_demotion(
        self,
        endpoint: "RemoteEndpoint",
        *,
        status_reason: tuple[str, str],
        last_error: str | None = None,
    ) -> None:
        """Write the demotion status + flip ``system/connection`` to closed.

        §A4: the write carries a ``last_seen`` snapshot — the demotion's
        evidence ("when I last heard from this peer as of this
        transition"), taken from the impl-internal freshness map, never
        refreshed at cadence.
        """
        if self._emit_pathway is None:
            return
        session_obj = getattr(endpoint, "session", None)
        if session_obj is None:
            return
        from entity_core.peer import liveness

        status, reason = status_reason
        # §2 retry-state: stamp `failing_since` at the START of the failure
        # episode and carry it forward — a suspect→disconnected escalation (or
        # a redial that trips the transport seam again mid-episode) must NOT
        # re-stamp it, or the derived §2.2 backoff curve restarts at min_ms
        # every time the peer fails a little harder. Only the `connected` write
        # clears it (by omission). This preserve is the demotion writer's job:
        # only the caller knows the episode's history (same seam that owns the
        # §A1 no-clobber guard).
        failing_since = liveness.read_peer_status_failing_since(
            self._entity_tree,
            self._content_store,
            session_obj.remote_identity_hash,
        )
        if failing_since is None:
            failing_since = liveness.now_ms()
        liveness.write_peer_status(
            self._emit_pathway,
            local_peer_id=self._keypair.peer_id,
            remote_peer_id=session_obj.remote_peer_id,
            remote_identity_hash=session_obj.remote_identity_hash,
            status=status,
            reason=reason,
            last_error=last_error,
            last_seen=self._last_heard_ms.get(session_obj.remote_peer_id),
            failing_since=failing_since,
        )
        liveness.remove_connection_entry(
            self._emit_pathway,
            self._content_store,
            self._entity_tree,
            session_obj.remote_identity_hash,
            session=session_obj.session_id,
        )

    def _start_keepalive(self, peer_id: str, endpoint: "RemoteEndpoint") -> None:
        """Start the §5 keepalive loop for a freshly pooled connection."""
        self._cancel_keepalive(peer_id)
        self._last_activity[peer_id] = time.monotonic()
        self._last_heard_ms[peer_id] = int(time.time() * 1000)
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:  # pragma: no cover - pool used without a loop
            return
        self._keepalive_tasks[peer_id] = loop.create_task(
            self._keepalive_loop(peer_id, endpoint)
        )

    def _cancel_keepalive(self, peer_id: str) -> None:
        task = self._keepalive_tasks.pop(peer_id, None)
        if task is not None and not task.done():
            task.cancel()

    def _schedule_escalation(
        self, peer_id: str, endpoint: "RemoteEndpoint", *, originating_reason: str
    ) -> None:
        """Arm the §5.4a ``suspect → disconnected`` escalation for an open
        failure episode.

        Deliberately not a keepalive task: nothing on the eviction path may
        cancel this. ``originating_reason`` is only the fallback — the
        escalating write prefers the ``reason`` actually on the status
        entity, which is the episode's own (§5.4a `[MUST]`).

        Idempotent per peer: the §A1 seam and a keepalive loop that wakes to
        find its binding gone can both reach for the escalation on the same
        episode, and one episode owes exactly one ``disconnected`` write.
        """
        pending = self._escalation_tasks.get(peer_id)
        if pending is not None and not pending.done():
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:  # pragma: no cover - pool used without a loop
            return
        self._escalation_tasks[peer_id] = loop.create_task(
            self._escalate_after_grace(
                peer_id, endpoint, originating_reason=originating_reason
            )
        )

    async def _escalate_after_grace(
        self, peer_id: str, endpoint: "RemoteEndpoint", *, originating_reason: str
    ) -> None:
        """§5.4a — write ``disconnected`` when the grace period expires on a
        peer that is still ``suspect`` and still unbound.

        Three guards, all load-bearing, in this order:

        1. **The grace sleep comes first.** §5.4a pins the ordering because
           the eviction and the ``suspect`` write are not one atomic event:
           a status read taken at eviction time can still see ``connected``
           and wrongly conclude nothing is owed.
        2. **Reconnected → nothing owed.** A *different* endpoint bound to
           this peer wrote its own ``connected``; do not clobber it. The
           same endpoint still bound is the idle-miss path, where this
           escalator owns the eviction (below).
        3. **Still ``suspect`` → the scope pin.** Unbound is not the
           condition; an *open failure episode* is. §10.2 fallback and RELAY
           terminal-hop teardowns evict a ``connected`` peer without
           demoting it, and escalating those would manufacture a demotion
           that never happened.
        """
        from entity_core.peer import liveness

        try:
            await asyncio.sleep(self._keepalive_config.timeout_ms / 1000.0)

            bound = self._connections.get(peer_id)
            if bound is not None and bound is not endpoint:
                return

            session_obj = getattr(endpoint, "session", None)
            if session_obj is None:
                return
            status, reason = liveness.read_peer_status_episode(
                self._entity_tree,
                self._content_store,
                session_obj.remote_identity_hash,
            )
            if status != liveness.STATUS_SUSPECT:
                return

            if bound is endpoint:
                # The idle-miss path: this episode's connection is still the
                # binding. Evict WITHOUT the cancel-self path racing us — drop
                # the binding first, then write.
                self._keepalive_tasks.pop(peer_id, None)
                self._connections.pop(peer_id, None)
                self._last_activity.pop(peer_id, None)
                try:
                    asyncio.get_running_loop().create_task(endpoint.aclose())
                except RuntimeError:  # pragma: no cover
                    pass

            self._write_demotion(
                endpoint,
                status_reason=(
                    liveness.STATUS_DISCONNECTED, reason or originating_reason,
                ),
            )
        except asyncio.CancelledError:
            raise
        finally:
            if self._escalation_tasks.get(peer_id) is asyncio.current_task():
                self._escalation_tasks.pop(peer_id, None)

    async def _keepalive_loop(
        self, peer_id: str, endpoint: "RemoteEndpoint"
    ) -> None:
        """§5.4 failure detection for one pooled outbound connection.

        Idle-period app-level ping (EXECUTE ``system/protocol/connect``
        op ``ping``); any successful exchange resets the missed counter
        (adaptive suppression). On ``max_missed`` consecutive misses:
        write ``suspect`` (reason ``keepalive-miss``) and hand the
        escalation to ``_schedule_escalation``.

        **The loop does not own the escalation** (§5.4a). It arms it and
        returns, on both of its exits: the miss path, and the path where
        it wakes to find its endpoint is no longer the binding. Losing the
        connection does not end the failure episode — and this loop's own
        lifetime is scoped to the connection, which is exactly the scope
        §5.4a forbids the escalation from having. The scope pin lives in
        the escalator's status read, so the no-clobber discipline still
        holds for the replaced/evicted-while-``connected`` cases: they
        arm an escalation that reads ``connected`` and writes nothing.
        """
        from entity_core.peer import liveness

        cfg = self._keepalive_config
        interval_s = cfg.interval_ms / 1000.0
        timeout_s = cfg.timeout_ms / 1000.0
        missed = 0
        sequence = 0
        try:
            while True:
                await asyncio.sleep(interval_s)
                if self._connections.get(peer_id) is not endpoint:
                    # §5.4a: the connection this loop watched may have been
                    # evicted at the §A1 seam. That does NOT end the failure
                    # episode — the escalation is still owed, so arm it rather
                    # than returning into silence. `transport-error` is the
                    # fallback reason because the seam is the only way to
                    # reach unbound-and-`suspect`; if the eviction did not
                    # demote, the escalator's scope pin writes nothing.
                    self._schedule_escalation(
                        peer_id, endpoint, originating_reason="transport-error",
                    )
                    return
                # §5.4 adaptive suppression: skip the ping during active
                # message exchange; activity also resets the counter.
                last = self._last_activity.get(peer_id, 0.0)
                if time.monotonic() - last < interval_s:
                    missed = 0
                    continue

                sequence += 1
                ok = False
                try:
                    response = await asyncio.wait_for(
                        endpoint.execute(
                            "system/protocol/connect",
                            "ping",
                            {
                                "type": "system/network/ping",
                                "data": {
                                    "timestamp": liveness.now_ms(),
                                    "sequence": sequence,
                                },
                            },
                        ),
                        timeout=timeout_s,
                    )
                    # `EXTENSION-NETWORK` 1.14 — **ANY correlated response is
                    # an answer**, whatever its status. A miss is a timeout or
                    # a connection failure, which arrive as exceptions below.
                    #
                    # ⛔ This read `response.status == 200`. §5.4's loop
                    # *"counted any error result as a miss, so it demoted every
                    # core-only dialer after the detection bound and closed a
                    # healthy connection."* Core does not define `ping`: a
                    # core-only end answers `501 unsupported_operation`, and
                    # that `501` *"arrives on the connection, correlated to the
                    # ping, from an end whose dispatch is running — which is
                    # everything a keepalive exists to learn."* A `429
                    # rate_limited` (§5.0's permitted bound) is the same fact,
                    # so rate-limiting must never demote a live counterpart.
                    #
                    # ⚠ The bug this fixes is INVISIBLE against a conformant
                    # peer of the same implementation: every peer in this
                    # cohort implements `ping` and answers `200`, so the
                    # `== 200` form and the correct one agree on every
                    # counterpart we test against. It bites exactly on the
                    # core-only end the extension exists to tolerate.
                    ok = True
                    if response.status != 200:
                        logger.debug(
                            "keepalive ping %d to %s answered %d — a "
                            "correlated response is an answer (1.14), not a "
                            "miss", sequence, peer_id[:16], response.status,
                        )
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    logger.debug(
                        "keepalive ping %d to %s failed: %s",
                        sequence, peer_id[:16], e,
                    )

                if ok:
                    # §A4: pong freshness is impl-internal bookkeeping —
                    # no tree write. The status entity is transition-
                    # written only; `last_seen` is snapshotted into the
                    # demotion write when a transition happens.
                    missed = 0
                    self._last_activity[peer_id] = time.monotonic()
                    self._last_heard_ms[peer_id] = liveness.now_ms()
                    continue

                missed += 1
                if missed < cfg.max_missed:
                    continue

                # Connection failed (§5.4): suspect → grace → disconnected.
                # The grace half is the escalator's, not this loop's (§5.4a)
                # — otherwise a concurrent §A1 eviction, which cancels this
                # task, would take the pending escalation down with it.
                self._write_demotion(
                    endpoint, status_reason=("suspect", "keepalive-miss"),
                )
                self._schedule_escalation(
                    peer_id, endpoint, originating_reason="keepalive-miss",
                )
                return
        except asyncio.CancelledError:
            raise

    def _list_profile_candidates(
        self, peer_id: str
    ) -> list[_ProfileCandidate]:
        """List ordered `(profile_id, transport_type, url, channel)` per D1.

        Per V7 v7.64 §1.4 the profile path is
        ``system/peer/transport/{peer_id_hex}/{profile_id}``. For
        **identity-multihash form** PeerIDs (V7 v7.64 §1.5 ``hash_type
        = 0x00``), the dialer derives ``peer_id_hex`` locally from the
        Base58 PeerID and does an O(1) prefix lookup — no scan needed.
        For SHA-256-form PeerIDs (legacy/privacy choice), the dialer
        falls back to the O(N) scan-and-filter on the Base58 ``peer_id``
        body field (the hex form requires the peer's ``system/peer``
        entity, which may not be locally cached).

        Apply §6.5.1a D5 (transport_type MUST match entity-type suffix),
        and return candidates ordered per Q1 (PROPOSAL §8.9): sort by
        ``(effective_priority asc, profile-id lex)``. ``priority`` is an
        optional ``uint`` on the profile entity (lower = preferred);
        absence defaults to 0 for the reserved ``primary`` profile-id,
        else 100.

        Malformed profiles surface as ConnectionError rather than silently
        filtering out — operators see broken advertisements.
        """
        prefix = "system/peer/transport/"
        full_prefix = self._entity_tree.normalize_uri(prefix)

        # Fast path: identity-form PeerIDs let the dialer compute
        # peer_id_hex locally (V7 v7.64 §1.5 / §2.5 Python audit) — O(1)
        # prefix lookup instead of full-tree scan.
        from entity_core.crypto.identity import derive_peer_from_peer_id
        from entity_core.protocol.auth import compute_peer_identity_hash

        scan_uris: list[str]
        derived = derive_peer_from_peer_id(peer_id)
        if derived is not None:
            peer_hex = compute_peer_identity_hash(peer_id, derived[0]).hex()
            scan_uris = self._entity_tree.list_prefix(
                f"{prefix}{peer_hex}/"
            )
        else:
            # SHA-256-form: legacy scan-and-filter on the Base58 body field.
            scan_uris = self._entity_tree.list_prefix(prefix)

        # (effective_priority, profile_id, transport_type, url)
        profiles: list[tuple[int, str, str, str]] = []
        for uri in scan_uris:
            rest = uri[len(full_prefix):]
            # Expect `{peer_id_hex}/{profile_id}` — exactly one '/' separator.
            if "/" not in rest:
                continue
            peer_id_hex_seg, profile_id = rest.split("/", 1)
            if not peer_id_hex_seg or not profile_id or "/" in profile_id:
                continue
            hash_val = self._entity_tree.get(uri)
            if hash_val is None:
                continue
            entity = self._content_store.get(hash_val)
            if entity is None:
                continue
            entity_type = entity.type
            if entity_type not in (
                "system/peer/transport/tcp",
                "system/peer/transport/http",
            ):
                continue
            # SHA-256-form scan path needs the body-field filter; the
            # identity-form fast path already prefix-restricted, so the
            # check is a no-op there but harmless.
            if entity.data.get("peer_id") != peer_id:
                continue
            expected_suffix = entity_type.rsplit("/", 1)[1]
            declared = entity.data.get("transport_type")
            if declared != expected_suffix:
                raise ConnectionError(
                    f"transport profile at {uri} has type {entity_type} but "
                    f"transport_type={declared!r} (D5: MUST match suffix)"
                )
            endpoint = entity.data.get("endpoint")
            if not isinstance(endpoint, dict):
                raise ConnectionError(
                    f"transport profile at {uri} missing endpoint dict"
                )
            url = endpoint.get("url")
            if not isinstance(url, str) or not url:
                raise ConnectionError(
                    f"transport profile at {uri} missing endpoint.url"
                )

            # Q1 priority resolution: explicit > primary-default-0 > 100.
            raw_priority = entity.data.get("priority")
            if isinstance(raw_priority, int) and raw_priority >= 0:
                effective_priority = raw_priority
            elif profile_id == "primary":
                effective_priority = 0
            else:
                effective_priority = 100

            # ⛔ **§4.0a: THE ADDRESS NAMES THE BINDING, AND THIS LOOP DID NOT
            # READ IT** (S-26). *"`system/transport.channel` (§3.13) names the
            # binding its addresses use; **absent means `ecs`** … A dialer
            # speaks only the binding an address names."* This function built a
            # candidate out of `(profile_id, transport_type, url)` and dropped
            # every other field, so a profile published with `channel: "plain"`
            # was dialed over `ecs` — the dialer opened `"ECS"` at a listener
            # serving `"ECP"` and the handshake could not start.
            #
            # ⚠ **Nothing was mis-negotiated, because there is no negotiation
            # to get wrong** — §4.0a: *"No bytes are exchanged to choose a
            # binding."* That is exactly why a dropped field is fatal rather
            # than degrading: the binding is decided entirely before the first
            # byte, so a dialer that ignores `channel` has no later step at
            # which to discover it was wrong. `Connection.connect` has taken a
            # `channel` argument since `plain` landed; the defect is that its
            # one caller on this path never had a value to pass it.
            #
            # Absent is `ecs` **here**, not at the dial: the default lives on
            # `Connection.connect`'s signature, and re-spelling it would make
            # two homes for one default.
            channel = entity.data.get("channel")
            if channel is None:
                channel = DEFAULT_CHANNEL
            elif not isinstance(channel, str) or not channel:
                # ⛔ A present `""` names no binding (post-`0.8.3.41` -A Z6):
                # it is not absent, so it is not `ecs`, and no binding serves
                # it — this profile is not dialed. It read as `ecs`.
                continue

            profiles.append(
                (effective_priority, profile_id, expected_suffix, url, channel)
            )

        profiles.sort(key=lambda p: (p[0], p[1]))
        return [
            _ProfileCandidate(pid, t, url, ch)
            for _, pid, t, url, ch in profiles
        ]

    async def close_all(self) -> None:
        """Close all pooled connections. Called during peer shutdown.

        R6 §9.1 R6-c: session entities are NOT modified on close. The
        held cap survives shutdown for the next process's pool to reuse
        (R3a / TV-LT2).
        """
        # Stop keepalive loops first so no ping races the close below.
        # Pending §5.4a escalations go with them: a local shutdown is not a
        # peer failure, and a `disconnected` write landing after the tree is
        # torn down would be a demotion nobody observed.
        tasks = list(self._keepalive_tasks.values()) + list(
            self._escalation_tasks.values()
        )
        self._keepalive_tasks.clear()
        self._escalation_tasks.clear()
        for task in tasks:
            if not task.done():
                task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        async with self._lock:
            endpoints = list(self._connections.items())
            self._connections.clear()
        for peer_id, endpoint in endpoints:
            logger.debug("Closing connection to peer %s", peer_id[:16])
            try:
                await endpoint.aclose()
            except Exception:
                pass
