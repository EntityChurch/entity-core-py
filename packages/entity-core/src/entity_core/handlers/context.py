"""Handler execution context.

The HandlerContext provides handlers with access to:
- execute() for handler-to-handler dispatch
- deliver_async() for async result delivery (v7.8 inbox)
- Peer information (local and remote peer IDs)
- Handler grant and caller capability for authorization
- Request chain information for tracing
- Tree registry for non-default tree access (EXTENSION-TREE.md)
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any

from entity_core.protocol.bounds import Bounds
from entity_core.storage.emit import EmitPathway

if TYPE_CHECKING:
    from entity_core.crypto.identity import Keypair
    from entity_core.protocol.delivery import DeliverySpec
    from entity_core.storage.tree_registry import TreeRegistry

logger = logging.getLogger(__name__)


#: Sentinel for :py:meth:`HandlerContext.check_caller_permission`'s
#: ``handler_pattern`` — *"the handler currently dispatching"*, which is the
#: right frame only when the check is about this handler's own operation.
#:
#: It cannot be spelled ``None``: ``None`` is a **meaningful** value at
#: :py:func:`check_path_permission` — it disables grant filtering by handler
#: entirely — so a default of ``None`` would make *"I did not think about the
#: frame"* and *"I want no frame"* the same call, which is the shape that hid
#: the defect this sentinel exists to stop (see
#: ``tests/integration/test_handler_frame_of_the_6_3_check.py``).
_DISPATCHING_HANDLER = "\0dispatching-handler"


def supplied_entity(content_hash: Any, *carried: Any) -> Any:
    """The entity this operation carried under ``content_hash``, or ``None``.

    ``carried`` are hash-keyed maps of what arrived (``ctx.included``, a
    merge's staged envelope), holding wire dicts or :class:`Entity`
    objects. A member supplies ``content_hash`` only if ``content_hash`` is
    the hash this peer computes over its ``{type, data}`` (§1.8) — the key
    and any carried ``content_hash`` are the sender's claims, never the
    proof. **Nothing here reads the store.** See
    :meth:`HandlerContext.resolve_supplied`.
    """
    if not isinstance(content_hash, (bytes, bytearray)) or not content_hash:
        return None
    from entity_core.protocol.entity import Entity
    from entity_core.utils.ecf import compute_ecf_hash, get_hash_algorithm

    key = bytes(content_hash)
    for members in carried:
        if not members:
            continue
        member = members.get(key)
        if isinstance(member, Entity):
            type_, data = member.type, member.data
        elif isinstance(member, dict) and isinstance(member.get("type"), str):
            type_, data = member["type"], member.get("data")
        else:
            continue
        try:
            computed = compute_ecf_hash(
                {"type": type_, "data": data}, get_hash_algorithm(key),
            )
        except (TypeError, ValueError):
            continue
        if computed != key:
            continue
        if isinstance(member, Entity):
            return member
        try:
            return Entity.from_wire_dict({**member, "content_hash": key})[0]
        except (KeyError, TypeError, ValueError):
            continue
    return None


@dataclass
class ExecuteResult:
    """Result from ctx.execute() call.

    Attributes:
        status: HTTP-style status code (200=success, 404=not found, etc.)
        result: The result data if successful. Handlers MAY return:
            (1) a single entity dict — for the typed result-entity case
            (V3.6 F4 wire-shape pattern; the snapshot/content-response/
            file-entity shape), or
            (2) a ``system/envelope`` wrapper carrying the bundle in its
            own ``data.included`` (V7 §3.3 surface-equivalence pattern,
            kept for handlers that haven't migrated to envelope_included).
            For shape (1), bundled entities ride in :attr:`envelope_included`.
        envelope_included: Hash → entity-dict map of entities the handler
            wants to deliver as part of the response. Drained into the
            outer wire envelope's ``included`` at send time
            (peer.py::_collect_wire_included); preserved across internal
            dispatch so in-process consumers (compute expressions,
            continuations) can resolve hash references the result body
            points at. None when the handler returned the legacy
            system/envelope wrapper shape or no bundle is needed.
        error: Error message if failed.
        code: The §3.3 ``result.data.code`` this failure would carry on the
            wire. ``None`` for a success, and for the failures that have not
            been given one yet.

            **This field did not exist, and its absence was routed to us by
            `entity-system-architecture` (packet `2026-10-01-d` §4.3,
            relayed by `entity-core-go` as item 9).** An internal
            sub-dispatch refused at 403 carried a status and a prose message
            and nothing a caller could key on — so the in-process surface
            could not express the distinction §3.3's 403 row is built on
            (`capability_denied`, a coverage check that ran and denied, vs
            `permission_denied`, a handler with no credential to check).
            Two refusals that are *different failures on the wire* were the
            same object in process, and a handler deciding what to do about
            one had only the message string to go on.

            It is additive and optional on purpose: every existing
            construction site keeps working and reads ``None``, so this is
            not a flag day. Sites are given a code as the rows that need
            them are driven.
    """

    status: int
    result: dict[str, Any] | None = None
    envelope_included: dict[bytes, dict[str, Any]] | None = None
    error: str | None = None
    code: str | None = None
    #: The remote peer's own answer, received on the wire — set only where a
    #: response frame becomes a result (``peer._remote_execute_result``).
    #: ``False`` is this peer's: its transport, its handshake, its own gate.
    #: A caller that reports which party failed needs the difference
    #: (kept-version H-14: a remote's `403` is `remote_refused`, this peer's
    #: own is itself).
    remote: bool = False

    @property
    def ok(self) -> bool:
        """Whether the operation succeeded (status 2xx)."""
        return 200 <= self.status < 300

    def raise_for_status(self) -> None:
        """Raise RuntimeError if status indicates failure."""
        if not self.ok:
            raise RuntimeError(self.error or f"Execute failed with status {self.status}")


# Type for execute dispatcher callback.
# Required positional args: uri, operation, params, dispatch_capability, bounds,
# chain_id, resource_targets.
# Optional keyword args (V7 §6.8 propagation, opt-in): propagated_caller_capability,
# propagated_author_peer_id, propagated_author_identity_hash. When provided, the
# child handler's context ATTRIBUTES to these values instead of the calling
# handler's grant/peer identity. The propagated capability is never the child's
# authority (core -C Amendment 6 row 64): that is the positional capability.
ExecuteDispatcher = Callable[..., Awaitable[ExecuteResult]]


class DispatchOrigin(str, Enum):
    """Whose act a dispatch is — core ``-C`` Amendment 1 (§6) `[MUST]`.

    *"An act is the peer's own only when the peer itself started it — at
    startup, from local configuration, for a handler it registers itself, or
    to complete an act of its own. **That origin is a property the dispatch
    carries, never one inferred from a capability being absent.**"*

    ``REQUEST`` is the default, so a context nobody marked **fails closed**:
    with no capability it serves no principal and has no authority (§6.3 row
    1 with a null authority: DENY). Mirrors go ``handler.DispatchOrigin``,
    whose zero value is ``OriginRequest`` for the same reason.

    ⛔ Until this field existed every absent capability here read as the
    peer's own act — eleven sites (``ROUTING-2026-11-23-a-…`` §1.1). Nothing
    was wire-reachable only because the wire refuses an absent capability
    and every sub-dispatch propagated a non-empty one: luck, not a rule.
    """

    #: At a principal's request: the wire, an SDK entry, a delivery acting
    #: for a subscriber. The default.
    REQUEST = "request"
    #: The peer's own act: startup, local configuration, a handler it
    #: registers itself, or completing an act of its own.
    PEER = "peer"


def capability_absent(capability: Any) -> bool:
    """Is no capability presented? ``None`` or the empty mapping the
    dispatchers pass for *none*. **Anything else is presented** — including
    a value that does not decode, which is a caller's and refuses (``-C``
    Am. 1: *"it is never read as absent"*)."""
    return capability is None or (isinstance(capability, dict) and not capability)


def peer_own_act(ctx: Any) -> bool:
    """``-C`` Am. 1: no capability presented **and** the dispatch is marked
    the peer's own (go ``HandlerContext.PeerOwnAct``). A presented
    capability is always a caller's request, whatever the origin says.

    Module-level so a shim that is not a :class:`HandlerContext` answers the
    same way; an object with no ``origin`` is a caller's request."""
    return (
        capability_absent(getattr(ctx, "caller_capability", None))
        and getattr(ctx, "origin", DispatchOrigin.REQUEST) == DispatchOrigin.PEER
    )


def no_authority(ctx: Any) -> bool:
    """A dispatch that serves no principal and is not the peer's own act
    (go ``HandlerContext.NoAuthority``): §6.3 row 1 with a null authority,
    *"DENY — an absent authority has no grants."*"""
    return capability_absent(getattr(ctx, "caller_capability", None)) and not peer_own_act(ctx)


def constraint_keys_declared(ctx: Any, handler_pattern: str) -> frozenset[str]:
    """§5.6 `constraints_declared`: the keys ``handler_pattern`` declares.

    *"The skip is in every function that decides from a grant entry for a
    handler `[MUST]`"*, and the handler is the one ``handler_pattern`` names
    — the tree handler for a tree read, ``system/content`` for a content
    leaf — never the handler running the check. Resolved through the
    context's ``constraint_keys_for`` (the peer's reading of the stored
    ``system/handler``). A context with no resolver gets the empty set: the
    skip fails closed, because ``None`` — *do not skip* — is the fail-open
    this exists to close (arch ``-08-r`` §3, at ``revoke``).

    Module-level so a shim that is not a :class:`HandlerContext` (an
    :class:`~entity_core.peer.extensions.ExtensionContext`) answers the same
    way."""
    resolve = getattr(ctx, "constraint_keys_for", None)
    return resolve(handler_pattern) if resolve is not None else frozenset()


@dataclass
class HandlerContext:
    """Context provided to handlers during execution.

    Attributes:
        local_peer_id: This peer's ID.
        remote_peer_id: The requesting peer's ID.
        handler_grant: The handler's own capability grant (for internal operations).
        caller_capability: The authority every check this dispatch runs is
            judged under: at a wire or SDK entry, the caller's verified
            capability (§5.2 state (a)); at an in-process sub-dispatch, the
            sub-dispatch's authority (§5.2 state (b): the explicit capability
            the dispatching handler supplied, else its own grant) — **never
            the capability propagated from further up the chain** (core -C
            Amendment 6 row 64). Empty only on the peer's own act or at no
            authority. The handler-level path check it feeds is NOT optional
            and NOT secondary — §6.7 (0.8.2.20); see
            :meth:`check_caller_permission`.
        propagated_caller_capability_hash: The chain initiator's capability,
            at a sub-dispatch, for ATTRIBUTION only (§6.8 *Context
            propagation*: history's ``caller_capability``). It authorizes
            nothing; read it through :attr:`attribution_capability_hash`.
        emit_pathway: Storage access for the tree handler.
        bounds: Resource bounds for this request.
        chain_id: Request chain identifier for tracing.
        resource_targets: V7 resource targets from EXECUTE (paths for tree operations).
        handler_pattern: The handler's registered pattern (for path permission checks).
        tree_registry: Registry for non-default trees (EXTENSION-TREE.md §7).
        deliver_to: V7.8 inbox delivery spec (where to send async results).
        deliver_token: V7.8 capability token authorizing inbox delivery.
        _execute_dispatcher: Internal callback for handler-to-handler dispatch.
    """

    local_peer_id: str
    remote_peer_id: str
    handler_grant: dict[str, Any]
    caller_capability: dict[str, Any]
    emit_pathway: EmitPathway
    bounds: Bounds | None = None
    chain_id: str | None = None
    parent_chain_id: str | None = None
    # Per CONTINUATION v1.14 (and the general spec posture): handlers
    # that need to bind observability markers keyed by the original
    # request need access to the EXECUTE's request_id. Mirror Go's
    # `hctx.RequestID`. None for internally-synthesized contexts.
    request_id: str | None = None
    resource_targets: list[str] | None = None
    handler_pattern: str | None = None
    # Core -C Amendment 1: whose act this dispatch is. Default REQUEST, so an
    # unmarked context with no capability has no authority (fail closed).
    # `PEER` marks the ROOT only: the dispatcher marks every sub-dispatch
    # `REQUEST` (core -C Amendment 7 section 13.1, the peer's own act ends at
    # the root). A context built by hand states it
    # (`tests/unit/test_dispatch_origin.py` gates that).
    origin: DispatchOrigin = DispatchOrigin.REQUEST
    # ⚠ **Four fields stood here and are GONE** (revisions 12/13):
    # `case_b_kind` and `case_b_root_grantee` (S-7 case (b) — whether a
    # granter's revoke was authorized by having signed the chain rather than
    # by a capability, and which record it wrote), `revoke_lifetime_known`
    # (whether a marker's lifetime was established here, which decided the
    # grow-only subtree against a bounded cache and then against a `404
    # target_unresolved` refusal) and `revoke_target_chain` (the resolved
    # chain, carried so the marker's `expires_at` and the verdict could not
    # drift apart).
    #
    # Case (b), the cache, the refusal and the marker's `expires_at` are all
    # withdrawn. **A dataclass field is exactly where a withdrawn mechanism
    # survives its deletion** — a context still carrying one satisfies every
    # caller while nothing reads it — so they go rather than defaulting.
    # PROPOSAL-CONTINUATION-STANDING-MODEL §3 (arch ruling 2026-07-18, MUST) —
    # the explicit reactive-trigger marker. Set True by a *delivery mechanism*
    # (the inbox route, a subscription poke) on the ONE advance it initiates as
    # a consequence of a delivered event; a bare administrative `advance`
    # EXECUTE (operator/handler directly invoking advance) leaves it False.
    #
    # This is the standing-model O1 signal, pinned as an EXPLICIT per-dispatch
    # declaration — NOT inferred from caller identity, cap shape, or dispatch
    # surface (an inference is what "springs apart at the cross-peer seam").
    # It mirrors entity-core-go's `HandlerContext.ReactiveTrigger` /
    # `WithReactiveTrigger()`. Per-dispatch, NOT inherited: it tags only the
    # advance the delivery mechanism initiated, never the continuation's onward
    # chain dispatches (each sub-dispatch context is built fresh and defaults
    # False). It never serializes — the marker is set locally on B when B's
    # inbox re-dispatches advance, after the inbound `receive` already crossed
    # the wire. Read by the continuation advance to gate the authority split:
    # reactive → own `dispatch_capability`, delivery-reachability the gate;
    # administrative → the caller must hold `advance` on the path.
    reactive_trigger: bool = False
    #: The SDK open-only mode (arch's open-only SDK draft S1, to fold as
    #: `SDK-OPERATIONS` §4.1.4; it was core `-I` until 0.8.4.15 removed it):
    #: **a dispatch that may not begin a session.** While set,
    #: an outbound dispatch made under this context is carried by a session
    #: already established with its target, in either direction, or it fails
    #: ``503 no_open_connection`` (S2, `SDK-OPERATIONS` §12.6); it never
    #: dials. Set where a dispatch starts
    #: on this peer (:meth:`marked_open_connection_only`), or added to one
    #: sub-request (``execute(..., open_connection_only=True)``).
    #:
    #: ⛔ **Inherited by every sub-dispatch, and nothing removes it** `[MUST]`
    #: — *"a pass is many dispatches and a restriction one child could drop
    #: restricts none of them."* So it is ORed in twice: the dispatcher
    #: closure carries its context's mark, and every ``execute*`` passes this
    #: field, so a context copied and re-marked still marks its children.
    #:
    #: ⛔ **Never on the wire.** An inbound EXECUTE starts a context without
    #: it, so the sessions a remote peer opens to serve the request are its
    #: own. It is a context field like the handler grant, NOT a ``bounds``
    #: field like ``chain_id``, which travels. And unlike ``reactive_trigger``
    #: it is not per-dispatch: a continuation or subscription firing later is
    #: not a sub-request of the marked dispatch and starts its own context.
    open_connection_only: bool = False
    # V7 §3.3 (v7.51) request-side envelope-`included` preservation: the
    # request envelope's `included` map (hash -> entity dict) that arrived
    # with this EXECUTE, preserved across dispatch surfaces and propagated to
    # downstream sub-dispatches so a handler and its continuations can resolve
    # bundled hash-refs from the *map itself* (a pure transform like the
    # `deref_included` continuation op reads this map, not the content store).
    # Empty when the EXECUTE carried no included entities.
    included: dict[bytes, dict[str, Any]] = field(default_factory=dict)
    caller_capability_hash: bytes | None = None
    #: ⛔ **Attribution only — core -C Amendment 6 row 64.** The hash of the
    #: chain initiator's capability, set at an in-process sub-dispatch, where
    #: ``caller_capability`` is the sub-dispatch's authority instead. §6.8:
    #: *"The propagated `caller_capability` exists for exactly two purposes"*
    #: — the deputy's own row-1 check of ITS verified caller (which is that
    #: deputy's ``caller_capability``, not this) and history attribution
    #: (this). ``None`` at an entry, where ``caller_capability`` is the
    #: initiator. A reader outside the allowlist fails
    #: ``tests/unit/test_row64_no_check_reads_the_propagated_capability.py``.
    propagated_caller_capability_hash: bytes | None = None
    # V7 §PR-8: the granter frame for the caller capability's *own* resource
    # patterns — the granter's peer_id, resolved once at dispatch. Used by
    # check_caller_permission (and compute path checks) so the handler-level
    # defense-in-depth check canonicalizes a foreign-granter cap's bare
    # wildcard against the granter's namespace, not this verifier's. None
    # (-> falls back to local_peer_id, the self-issued frame) for
    # internally-synthesized contexts.
    caller_capability_granter_peer_id: str | None = None
    remote_identity_hash: bytes | None = None
    # The cryptographically-verified author of THIS EXECUTE
    # (`ctx.execute.data.author`, V7 §5.2 / EXTENSION-CONTINUATION §8.1) —
    # the signer of the request, which for a cross-peer install differs
    # from the connect-time session identity (`remote_identity_hash`).
    # None for internally-synthesized contexts; consumers needing the
    # per-EXECUTE writer (continuation install §3.1a) prefer this and fall
    # back to `remote_identity_hash`.
    author_identity_hash: bytes | None = None
    handler_grant_hash: bytes | None = None
    #: §6.3 `serve_bound` / §6.7 `ctx.serve_bound` (0.8.3.2, named 0.8.3.3) —
    #: **row 1's ceiling: how far a caller may direct this handler.**
    #:
    #: *"The manifest's `max_scope` when declared (§3.7), and the handler's own
    #: grant when it is not. Never absent. A bound is not an authority: it is
    #: only ever intersected with a principal's capability, so it is not
    #: signed and confers nothing."*
    #:
    #: ⚠ **This peer held ONE object in these two slots.** `max_scope` was
    #: read as the grant itself — `_create_handler_grants` did `if max_scope:
    #: grants = max_scope` — and `with_entity_native_handler` passed its
    #: `internal_scope` straight into the `max_scope` parameter. Under
    #: 0.8.3.2 they are different things with different lifetimes: the own
    #: grant is **signed**, is the sole authority for a row-2 access, and is
    #: built from `internal_scope`; the serve bound is **unsigned**, confers
    #: nothing, and only ever narrows a caller.
    #:
    #: ``None`` means *no `max_scope` declared*, and the property below
    #: resolves it to the own grant — which is `serve_bound`'s own default,
    #: not a permissive fallback.
    serve_bound_grants: list[dict[str, Any]] | None = None
    #: The request's `bounds` member exactly as it arrived — before this peer
    #: filled a default or decremented `ttl` (core §5.9) — or ``None`` when it
    #: carried none. Read by `system/validate/record` (core `-D` Am. 5 §10.3)
    #: and by nothing that decides: ``bounds`` is what this peer enforces.
    received_bounds: dict[str, Any] | None = None
    #: Another handler's §6.3 serve bound, as dispatch would compute it for
    #: that handler (`max_scope`, else its validated own grant), or ``None``
    #: when it cannot be read. Injected by the dispatcher. ``POST-0.8.3.31-A``
    #: DRAFT 2 §2.4: a remote `keep`'s reach check is `get P`'s, so it needs
    #: **`system/tree`'s** bound — not the executing handler's, which is the
    #: frame rule (*"the bound of the handler that owns `get`"*).
    serve_bound_for: Callable[[str], dict[str, Any] | None] | None = None
    #: The pattern of the handler that serves a path here (§6.6's
    #: longest-prefix resolution), or ``None`` when none does. Injected by the
    #: dispatcher. CONTINUATION §3.6a mints a result deliver_token naming
    #: ``handler_of(deliver_to.uri)``, and the handler dimension is checked
    #: against the RESOLVED pattern — a grant naming the request path instead
    #: (`system/inbox/x` where the check compares `system/inbox`) verifies
    #: nothing. ``None`` here means the mint cannot name its handler, and a
    #: reader of it refuses rather than guesses.
    handler_pattern_for: Callable[[str], str | None] | None = None
    #: The `constraints` keys a handler declares it enforces, by pattern
    #: (S-13; post-`0.8.3.41` -C F8). Every reader of a grant entry for a
    #: handler skips an entry carrying a key its target does not declare.
    #: ``None`` (a context built without a peer) leaves the test unresolved.
    constraint_keys_for: Callable[[str], frozenset[str]] | None = None
    tree_registry: TreeRegistry | None = None
    # V7.8 Inbox Extension fields
    deliver_to: DeliverySpec | None = None
    deliver_token: bytes | None = None
    # EXTENSION-NETWORK §6.7.1 — the accept-side transport source of the
    # connection THIS request arrived on. Deliberately the bare fact and not a
    # connection handle: §6.7.1 declines to widen the general handler context
    # and asks for "a narrow, NETWORK-scoped accept-side path from the
    # connection to this operation", and one immutable string is the narrowest
    # shape that carries it. Go's equivalent is `HandlerContext.ConnectionState`
    # (an opaque handle the network handler casts); we hand over only the field
    # that handler would read, so no other handler can reach connection
    # internals through it.
    #
    # Set ONLY on dispatch from an accepted connection. `None` for
    # in-process/self dispatch and for reentry over a dialed connection —
    # neither has an observed transport source, and §6.7's handlers answer 400
    # rather than substitute one.
    #
    # MUST NOT be persisted (§6.7.1 MUST 2). It is read from the live
    # connection and returned; it is not connection-state, not a transport
    # profile, and not a peer attribute.
    observed_source_address: str | None = None
    _execute_dispatcher: ExecuteDispatcher | None = None
    # EXTENSION-RELAY §3.1.1 terminal-hop hookpoint. A coroutine
    # ``(destination_peer_id: str, inner_entity) -> bool`` that delivers the
    # bare inner envelope to the destination, reusing the destination's inbound
    # EXECUTE entrypoint (the relay side only writes the raw frame / pushes the
    # held session — it does NOT re-author or re-sign, §5.1/§9). Returns True on
    # delivery to a live session, False when none exists (→ Mode-S fallback,
    # §6.2.1). None on peers without the relay handler wired.
    relay_send: Callable[..., Awaitable[bool]] | None = None
    # EXTENSION-INBOX §3.2a step 5 — carried admission's dispatch. Takes the
    # carried EXECUTE as an envelope (root + the entities it resolves in) and
    # runs it as its AUTHOR's request under full `verify_request`, never under
    # the depositor's session; a refusal is delivered by its `deliver_to`.
    # Returns the status the EXECUTE was answered with. Injected by the
    # dispatcher (the core owns verification; the inbox handler only admits).
    # None on a context built outside the peer's dispatch.
    admit_carried: Callable[..., Awaitable[int]] | None = None
    # Peer-internal: keypair for handlers that need to sign (e.g.,
    # system/handler:register signs handler grants per spec-gap §S1).
    # Exposed only to compiled handlers; entity-native compute expressions
    # cannot access it.
    keypair: Keypair | None = None

    #: §4.5a item 1 — the active `content_hash_format` of the connection this
    #: request arrived on, for a handler minting a capability or signature
    #: that rides back in the response. ``None`` is a local request with no
    #: connection: the home. ⛔ Absent until G-22d-3, so `capability:request`
    #: minted under the home and answered it at `0x01` on a `0x00` connection.
    active_hash_format: int | None = None

    async def execute(
        self,
        uri: str,
        operation: str,
        params: dict[str, Any] | None = None,
        resource_targets: list[str] | None = None,
        included: dict[bytes, dict[str, Any]] | None = None,
        *,
        reactive_trigger: bool = False,
        open_connection_only: bool = False,
    ) -> ExecuteResult:
        """Execute operation using handler's own grant.

        Uses the handler's grant (not the caller's capability) for authorization.
        The dispatch goes through the full capability checking system.

        Args:
            uri: Target URI (e.g., "system/tree", "local/data").
            operation: Operation to perform (e.g., "get", "put").
            params: Operation parameters.
            resource_targets: Resource paths for the target handler
                (passed as ctx.resource_targets to the called handler).
            included: Entities to carry in this sub-dispatch's request
                envelope `included` (V7 §3.3 v7.51), e.g. the subscription
                engine bundling an `include_payload` entity. When None, the
                dispatcher propagates this context's own `included` so a
                downstream continuation still resolves bundled hash-refs.
            open_connection_only: SDK open-only S1 — add the mark to this one
                sub-request. ``False`` does not clear a mark this context
                already carries; nothing can.

        Returns:
            ExecuteResult with status, result, and optional error.

        Raises:
            RuntimeError: If execute dispatcher is not configured.
        """
        if self._execute_dispatcher is None:
            raise RuntimeError(
                "execute() not available - handler context was created without dispatcher"
            )

        return await self._execute_dispatcher(
            uri,
            operation,
            params,
            self.handler_grant,
            self.bounds,
            self.chain_id,
            resource_targets,
            included=included,
            # STANDING-MODEL §3: a delivery mechanism (inbox route, subscription
            # poke) declares the advance it initiates is a reactive trigger, so
            # the continuation advances under its OWN dispatch_capability rather
            # than requiring the delivering caller to hold advance-cap on the
            # continuation's path. Explicit, per-dispatch, never inferred.
            reactive_trigger=reactive_trigger,
            **self._open_connection_only_kwarg(open_connection_only),
        )

    async def execute_with_capability(
        self,
        uri: str,
        operation: str,
        params: dict[str, Any] | None = None,
        capability_data: dict[str, Any] | None = None,
        resource_targets: list[str] | None = None,
        *,
        propagated_caller_capability: dict[str, Any] | None = None,
        propagated_author_peer_id: str | None = None,
        propagated_author_identity_hash: bytes | None = None,
        dispatch_capability_entity: dict[str, Any] | None = None,
        dispatch_capability_chain: list[dict[str, Any]] | None = None,
        result_delivery: dict[str, Any] | None = None,
        included: dict[bytes, dict[str, Any]] | None = None,
        open_connection_only: bool = False,
    ) -> ExecuteResult:
        """Execute operation using a specific stored capability.

        Used by continuation handler (W9) to dispatch with the continuation's
        stored dispatch_capability instead of the handler's own grant. Also
        used by the compute extension to dispatch sub-requests under a
        voluntary restriction (compute/apply.capability) or under the
        evaluator's authorizing capability.

        The propagated_* kwargs implement V7 §6.8 context propagation —
        when set, the child handler's writes are attributed to the original
        external caller's capability and identity instead of the calling
        handler's grant / local peer. ⛔ **Attribution only** (core -C
        Amendment 6 row 64): every check the child runs is judged under
        ``capability_data`` (else this handler's grant), never under
        ``propagated_caller_capability``.

        Args:
            uri: Target URI.
            operation: Operation to perform.
            params: Operation parameters.
            capability_data: The capability entity data to use for authorization.
            resource_targets: Resource paths for the target handler.
            propagated_caller_capability: Original caller's capability for
                history attribution (V7 §6.8), never authority (row 64).
                Defaults to this context's chain initiator when None.
            propagated_author_peer_id: Original caller's peer ID. Defaults to
                local peer when None.
            propagated_author_identity_hash: Original caller's identity hash.
                Defaults to local peer's identity hash when None.
            dispatch_capability_entity: EXTENSION-CONTINUATION §4.2 case 3 —
                for a cross-peer continuation dispatch, the scoped B-rooted
                `dispatch_capability` ENTITY (full dict w/ content_hash) that
                authorizes the remote EXECUTE, granted to this host peer.
                Threaded to the wire only for remote targets; ignored for
                local dispatch (which uses `capability_data`).
            dispatch_capability_chain: full authority chain for the above
                (collect_chain_bundle) → dispatched envelope `included`
                (§4.3). Ignored unless the entity is set / target is local.
            included: entities this sub-dispatch CARRIES, by content hash —
                the request's view at the target handler. A handler that
                embeds a capability in what it writes carries its chain here
                (post-`0.8.3.41` -B G7: the store admits nothing to a request).
        """
        if self._execute_dispatcher is None:
            raise RuntimeError(
                "execute_with_capability() not available - no dispatcher"
            )

        cap = capability_data if capability_data is not None else self.handler_grant
        return await self._execute_dispatcher(
            uri,
            operation,
            params,
            cap,
            self.bounds,
            self.chain_id,
            resource_targets,
            propagated_caller_capability=propagated_caller_capability,
            propagated_author_peer_id=propagated_author_peer_id,
            propagated_author_identity_hash=propagated_author_identity_hash,
            dispatch_capability_entity=dispatch_capability_entity,
            dispatch_capability_chain=dispatch_capability_chain,
            # Only when set: a dispatcher that predates it (test doubles
            # included) is called exactly as before.
            **({"result_delivery": result_delivery} if result_delivery else {}),
            **({"included": included} if included is not None else {}),
            **self._open_connection_only_kwarg(open_connection_only),
        )

    def _open_connection_only_kwarg(self, add: bool) -> dict[str, bool]:
        """SDK open-only S1: the mark this context passes to the dispatcher.

        This context's mark ORed with the one a handler adds; never cleared.
        Passed only when set, so a dispatcher that predates it (test doubles
        included) is called exactly as before.
        """
        return {"open_connection_only": True} if (
            self.open_connection_only or add
        ) else {}

    def marked_open_connection_only(self) -> HandlerContext:
        """This context, marked ``open_connection_only`` (SDK open-only S1).

        The entry point for whoever starts a dispatch on this peer — a host's
        timer-driven pass. Every dispatch made through the returned context,
        and every sub-dispatch those cause here, is carried by a session
        already open to its target or fails ``503 no_open_connection``
        (`SDK-OPERATIONS` §12.6). Marking only ever narrows: there is no inverse.
        """
        from dataclasses import replace

        return replace(self, open_connection_only=True)

    async def deliver_async(
        self,
        original_request_id: str,
        status: int,
        result: Any,
        deliver_to: DeliverySpec | None = None,
        *,
        delivery_capability: dict[str, Any] | None = None,
    ) -> ExecuteResult:
        """Deliver async result to an inbox (v7.8 inbox extension).

        Delivers the result to the specified inbox using the inbox handler's
        receive operation. If deliver_to is not specified, uses the deliver_to
        from this context (which came from the original EXECUTE request).

        Per EXTENSION-INBOX v5.0 §3.1:
        - Result is delivered as an InboxDelivery entity
        - Delivery uses fresh bounds (independent of original request)
        - If inbox has a continuation, it will be advanced

        Args:
            original_request_id: The request_id of the original EXECUTE request.
            status: HTTP-style status code (200=success, etc.).
            result: The operation result.
            deliver_to: Optional override for delivery destination.
            delivery_capability: The authority for THIS delivery, when the
                caller minted one for it (CONTINUATION §3.6a's result
                deliver_token). It wins over both arms below: a continuation's
                result delivery runs under the token minted for it, never
                under the token of the request that triggered the advance
                (§3.6b) and never under the serving handler's own grant.

        Returns:
            ExecuteResult from the inbox delivery.

        Raises:
            RuntimeError: If no deliver_to is configured.
        """
        from entity_core.protocol.delivery import InboxDelivery

        target = deliver_to or self.deliver_to
        if target is None:
            raise RuntimeError(
                "deliver_async() requires deliver_to - either pass it or "
                "ensure the original request had deliver_to"
            )

        if self._execute_dispatcher is None:
            raise RuntimeError(
                "deliver_async() not available - handler context was created without dispatcher"
            )

        # Create delivery entity
        delivery = InboxDelivery(
            original_request_id=original_request_id,
            status=status,
            result=result,
        )

        # ⭐ **The authority for this delivery is the caller's `deliver_token`,
        # not the serving handler's own grant** (S-15, revision 14).
        #
        # ⛔ **This read `self.handler_grant`, and it only ever worked because
        # of the default self-grant.** Any handler can be asked to deliver
        # asynchronously — the caller puts `deliver_to` on an ordinary EXECUTE
        # — so under the old default *every* handler happened to hold
        # `system/inbox:receive` on the whole store. With the default deleted
        # the serving handler holds whatever it declared, and
        # `system/tree`'s own grant is correctly **empty** (it serves
        # caller-named paths; it has no authority of its own). The symptom was
        # `convergence.async_delivered_A`: the peer answered `202` and then
        # silently delivered nothing.
        #
        # ⭐ **And the fix is not to widen a handler — it is to use the
        # authority the caller already supplied.** INBOX §4.1 has the caller
        # mint a `deliver_token` granting `receive` on its own inbox URI and
        # carry it with the request; go's harness builds exactly that
        # (`CreateDeliveryToken(deliverURI, "receive")`). That token *is* the
        # authority for this dispatch. Reading the handler's grant instead
        # asks the wrong principal: it makes a delivery to **the caller's**
        # inbox depend on what the *serving* handler may reach, which is why
        # go's equivalent finding was *"delivery presented the inbox's grant
        # as its caller capability — that only worked because the inbox held
        # the default."*
        #
        # ⚠ **Falls back to the handler's grant when no token was carried**,
        # which is the in-process case: `system/continuation` delivers its own
        # results and declares the authority to do it.
        delivery_authority = self.handler_grant
        presenting: dict[str, Any] | None = None
        if delivery_capability is not None:
            delivery_authority = delivery_capability
        elif self.deliver_token:
            carried = (self.included or {}).get(bytes(self.deliver_token))
            if carried is None:
                stored = self.emit_pathway.content_store.get(
                    bytes(self.deliver_token),
                )
                carried = (
                    stored.to_dict(include_hash=True) if stored is not None else None
                )
            if isinstance(carried, dict):
                # ⛔ **The token is PRESENTED, into a local inbox and a remote
                # one alike** — never handed over as bare `data`.
                #
                # Local (deliver-token DRAFT 2 §2.4; INBOX §4.3 as it amends
                # it): *"a delivery into a local inbox presents the deliver
                # token and is checked by the local dispatch chain"*. As bare
                # `data` a caller's token rooted at ITSELF, naming one of this
                # peer's inboxes by an absolute path, wrote into it.
                #
                # Remote (A-25q-2; CONTINUATION §3.6a, INBOX §2.3): *"a result
                # delivery under `deliver_to` is authorized at the recipient by
                # the `deliver_token` the recipient minted"* and spends no
                # handler grant. As bare `data` it was judged at PD-2 as though
                # it were a grant of ours: a §3.6a token names no `peers`, so
                # Dimension 4 bound it to this peer and py refused its own
                # delivery to the peer that minted it
                # (`convergence.bisync_a_to_b`, go `-25-z` §2).
                presenting = carried

        # Deliver to inbox with fresh bounds (per spec).
        logger.debug(
            f"deliver_async: delivering to {target.uri} "
            f"operation={target.operation} request_id={original_request_id}"
        )

        # Wrap as entity per spec — params must be {type, data} (V4 §3.4).
        delivery_params = {
            "type": InboxDelivery.TYPE,
            "data": delivery.to_dict(),
        }

        # Per INBOX §4.1: resource = {targets: [deliver_to.uri]}.
        # URI normalization is the dispatcher's responsibility, not ours.
        return await self._execute_dispatcher(
            target.uri,
            target.operation,
            delivery_params,
            # Presented, the token is the authority and no handler grant is a
            # ceiling between it and the requester it serves.
            {} if presenting is not None else delivery_authority,
            Bounds(),  # Fresh bounds for async delivery
            None,  # No chain_id for async delivery
            [target.uri],  # Per INBOX §4.1
            # STANDING-MODEL §3: deliver_async IS a delivery mechanism — any
            # continuation advance it drives (an inbox receive that re-advances,
            # or an on_error routed directly to an `advance`) is a REACTIVE
            # trigger, not an administrative invoke, so it runs under the
            # continuation's own dispatch_capability. Per-dispatch and not
            # inherited: it marks only this delivery dispatch's context.
            reactive_trigger=True,
            # Only when set: a dispatcher that predates it (test doubles
            # included) is called exactly as before.
            **({"presenting": presenting} if presenting is not None else {}),
            # SDK open-only S1: *"so does the delivery of the call's own
            # result to its `deliver_to`"* (draft §6 row SDK-OPEN-ONLY-4).
            **self._open_connection_only_kwarg(False),
        )

    @property
    def attribution_capability_hash(self) -> bytes | None:
        """The chain initiator's capability hash, for attribution only (§6.8
        *Context propagation*; history's ``caller_capability``): the
        propagated one at a sub-dispatch, ``caller_capability_hash`` at an
        entry. **It authorizes nothing** (core -C Amendment 6 row 64; go
        ``HandlerContext.AttributionCapability``)."""
        if self.propagated_caller_capability_hash is not None:
            return self.propagated_caller_capability_hash
        return self.caller_capability_hash

    def peer_own_act(self) -> bool:
        """See the module-level :func:`peer_own_act`."""
        return peer_own_act(self)

    def no_authority(self) -> bool:
        """See the module-level :func:`no_authority`."""
        return no_authority(self)

    @property
    def serve_bound(self) -> dict[str, Any]:
        """§6.3 `serve_bound(handler, handler_grant)` — row 1's ceiling
        (0.8.3.2; this name is §6.7's `ctx.serve_bound`, 0.8.3.3).

        ``{data: {grants: max_scope}}`` when the manifest declares
        `max_scope`, otherwise the handler's own grant. **Never absent** —
        §6.8's dispatch-time validation means a handler with no valid grant
        does not run, so the default is always there and *"Both MUST pass"*
        always binds.

        .. rubric:: An empty own grant admits nothing (rev 6, rust's RZ-J)

        Falling back to the own grant means a handler whose own grant is
        **empty** has an empty ceiling, and *"both MUST pass"* then refuses
        every caller-directed path. That is the conformant answer and it is
        this code's behaviour already, but §6.8's *"Empty grants are valid"*
        read alone suggests the opposite — so arch folded the sentence rust
        asked for: *"such a handler's serve bound admits nothing, so it
        serves no caller-directed path; a handler that must serve one
        declares `max_scope` (§6.3)."* The flip of a vector from served to
        refused is the conformant direction.

        It is a shape, not a credential, and the shape is deliberate: a
        serve bound is **only ever intersected with a principal's
        capability**, so it carries no `granter`, no `grantee` and no
        signature. :func:`check_path_permission` reads `grants` and nothing
        else, which is exactly the surface a bound is allowed to have — and
        a reader that went looking for a signature here would be asking the
        wrong question of it.

        ⚠ **`{"grants": …}`, not the spec pseudocode's literal
        `{data: {grants: …}}`.** §6.3 writes `serve_bound` as returning an
        entity-shaped value because its pseudocode threads entities; this
        peer's :func:`check_path_permission` takes the **grant body** —
        `handler_grant` here is already the entity's `data`, which is why the
        two are passed to the same function. Returning the spec's literal
        nesting made every ceiling check read an absent `grants` and DENY,
        i.e. a declared `max_scope` would have refused the caller it was
        meant to permit. Caught by the positive row in
        `test_serve_bound_is_not_the_grant_0_8_3_2.py`; a deny-only file
        would have shipped it.
        """
        if self.serve_bound_grants is None:
            return self.handler_grant
        return {"grants": self.serve_bound_grants}

    def caller_may_get(self, path: str) -> bool:
        """Would a `system/tree:get` of ``path`` by this caller pass §6.3?

        ``POST-0.8.3.31-A`` DRAFT 2 §2.4 (X-2): *"a `system/tree:get` of P by
        this caller would pass `check_caller_path` (§6.3) — the presented
        capability, its resources read in its granter's frame … and
        `system/tree`'s serve bound."* So this is
        :meth:`check_caller_permission` with two differences, both the point:
        the handler frame is the literal ``system/tree``, and the ceiling is
        **`system/tree`'s** serve bound rather than the executing handler's.

        ⛔ **A bound that cannot be read refuses.** No resolver, no tree
        handler, or a tree grant that does not validate is never *"no
        ceiling"* — go built it that way and its three red-first arms are this
        method's three ``False`` returns.
        """
        return self._caller_may_tree("get", path)

    def _caller_may_tree(self, operation: str, path: str) -> bool:
        from entity_core.capability.checking import check_path_permission

        # §5.6's skip binds at both calls — §6.3's `check_caller_path` is
        # two `check_path_permission`s, and each runs `constraints_declared`
        # for `system/tree`. ⛔ Neither passed the keys, so an entry carrying
        # a constraint the tree handler does not declare was read as
        # unconstrained by every `caller_may_get` (listings, merge, history).
        declared = constraint_keys_declared(self, "system/tree")
        if not check_path_permission(
            self.caller_capability,
            operation,
            path,
            self.local_peer_id,
            handler_pattern="system/tree",
            granter_peer_id=self.caller_capability_granter_peer_id,
            declared_constraint_keys=declared,
        ):
            return False
        if self.serve_bound_for is None:
            return False
        bound = self.serve_bound_for("system/tree")
        if not bound:
            return False
        return check_path_permission(
            bound, operation, path, self.local_peer_id,
            handler_pattern="system/tree",
            declared_constraint_keys=declared,
        )

    def keep_signature(self, signature: Any, identity: Any) -> Any:
        """`system/signature:keep`, reached through the execution context.

        Core §6.2 (C item 3c): *"A handler in the peer's own process MAY reach
        `keep` through its execution context (§6.8); **the contract is the
        same.**"* And companion item 6 `[MUST]`: *"an extension stores a
        signature at an invariant pointer only through
        `system/signature:keep`, **its own signatures included**, and declares
        no scope that writes under any `system/signature/` path."*

        ⛔ **Why a handler of the peer's own goes through it too.** A grant
        over `/*/system/signature/*` is a write into every namespace that
        verifies nothing, whoever holds it; held by a handler, it reaches
        whatever that handler is made to write. That is the same unbounded
        write C removed auto-binding for. The authority is on the operation,
        and reaching the operation through the context needs no grant over any
        path at all.

        ⚠ **The target must already be HELD.** `keep` answers `404
        target_not_held` otherwise, so a site that keeps a signature before
        binding the thing it signs stores nothing and reads as success. *"Bind
        what is referenced before the reference that makes it reachable, or a
        reader can see a head whose signature is not there yet."*

        Returns the :class:`~entity_core.protocol.signature_binding.KeepOutcome`,
        so a caller that must distinguish *stored*, *already there* and
        *refused* can; most callers only log a refusal.
        """
        from entity_core.protocol.signature_binding import keep_signature

        pathway = self.emit_pathway
        identity_data = identity
        if isinstance(identity, dict) and "data" in identity:
            identity_data = identity.get("data")
        if hasattr(identity_data, "data"):
            identity_data = identity_data.data
        return keep_signature(
            signature,
            dict(identity_data) if isinstance(identity_data, dict) else {},
            pathway.entity_tree,
            pathway.content_store,
            is_held=pathway.is_held,
        )

    def resolve_carried(self, content_hash: Any) -> Any:
        """Resolve a hash **the caller supplied** — request view, then store.

        > *"Every consumer resolves a request's entities through the request's
        > view `[MUST]`. The view (`ctx`) holds `included` by verified content
        > hash **beside** the store. A resolution that fails there is a
        > refusal, never a fallback."* (S-10, rev 8)

        ⛔ **This is the method whose absence revision 9 turned into four
        failing categories**, and the shape is worth naming because it is the
        second time this seam has bitten in opposite directions.

        Until revision 9, every entity any caller carried was written to the
        content store by ingestion, so a handler that read
        `content_store.get(a_hash_from_params)` found it. Revision 9 persists
        nothing that is merely carried — so those reads return `None`, and
        `tree:diff` answered `404 snapshot_not_found` for snapshots sitting
        in the very request that asked, `subscribe` answered `400
        deliver_token not found`, and the liveness category went with it.
        **Fail-closed, and invisible to a local suite** that builds handler
        contexts directly.

        ⚠ **The mirror of the same removal failed OPEN last round**: a
        granter that stopped resolving fell back to *this* peer, so a bare
        `*` on a foreign-granted capability authorized our whole namespace
        (go's `-08-a` §4.2). Same sentence, two directions, and the only
        reliable way to find either was a cross-implementation run.

        **Use this for a hash that arrived in `params`, a `resource` target,
        or any other caller-supplied field.** Do **not** use it to decide
        what this peer has already committed to — a question about durable
        state answered through the request's view reads the request's own
        request-scoped entities as committed, which is go's trap and cost
        them a run.
        """
        if not isinstance(content_hash, (bytes, bytearray)) or not content_hash:
            return None
        key = bytes(content_hash)

        stored = self.emit_pathway.content_store.get(key)
        if stored is not None:
            return stored

        carried = self.included.get(key)
        if not isinstance(carried, dict):
            return None
        from entity_core.protocol.entity import Entity

        try:
            # §1.8: the wire form carries its validated hash, and it is
            # trusted verbatim. `from_dict` would recompute it under the
            # process default and silently produce a different identity for
            # the same bytes on a non-floor home format.
            if "content_hash" in carried:
                entity, _h = Entity.from_wire_dict(carried)
                return entity
            return Entity.from_dict(carried)
        except (KeyError, TypeError, ValueError):
            return None

    def resolve_supplied(self, content_hash: Any) -> Any:
        """Resolve a hash among the entities this request **supplied** — its
        ``included`` alone, never the store.

        Core -L L1 (``PROPOSAL-POST-0.8.3.33-L-A-HASH-THE-CALLER-NAMES-IS-
        AUTHORITY-TO-NOTHING`` §3): an entity reached by a hash the request
        names is admitted when it was *supplied* — *"its bytes arrived in
        this operation … and the peer computed its hash"* — or is readable
        from an anchor the request names. **That the content store holds it
        admits it for no one.**

        ⛔ :meth:`resolve_carried` is not this, and reading it as *supplied*
        is the -L hole: it reads the **store first**, so a hash held for
        anyone resolves for every caller who names it. It is the right
        resolver for *"may this request's own entities be seen"*; it is the
        wrong one for *"may this caller have this entity"*.

        The match is on the hash this peer **computes** over ``{type,
        data}`` under the key's own format (§1.8), so a carried member
        filed under a key it does not hash to supplies nothing (go
        ``suppliedEntity``, keyed after ``VerifyIncludedKeyBinding``).
        """
        return supplied_entity(content_hash, self.included)

    def check_caller_permission(
        self,
        operation: str,
        path: str,
        handler_pattern: str | None = _DISPATCHING_HANDLER,
    ) -> bool:
        """Check if caller's capability grants permission for operation on path.

        .. rubric:: Not a secondary check `[MUST]` — §6.7 / §6.3 (0.8.2.20)

        This docstring read *"defense-in-depth check. Handlers **can** use
        this… beyond the dispatch-level check"*, which is the characterization
        0.8.2.20 **withdraws** at §6.3, §6.7, §9.1 and the §8 layer table. It
        rested on a premise the spec now states is false:

            *"The dispatch-level ``check_permission`` authorizes the request
            the caller MADE; the handler-level check authorizes the path the
            handler is ABOUT TO TOUCH. These differ whenever any part of the
            subject is derived after dispatch — a caller exclusion
            (``effective_targets``), a path resolved at handler time, a
            listing expanded per entry, a merge resolving snapshot content
            into individual writes. Where the dispatch-level check can be made
            vacuous by caller-controlled input it is not a primary check, and
            the handler-level check is the enforcement."*

        `F68` is the case where the premise is false: a caller supplying an
        ``exclude`` covering its own target reaches ALLOW having had nothing
        checked. And §6.8's *"caller-specified paths"* rule went **act-neutral**
        in the same revision — it was scoped to writes, and the measured harm
        was a ``get``, so *"reads or writes"*: the failure mode is disclosure
        rather than mutation and the cause is identical.

        A handler that derives every subject from ``effective_targets`` is
        conformant with one site; this is what makes the guarantee hold for a
        subject derived any other way, and the corpus does not mandate two.
        **Neither is made redundant by the other**, and "optional" was never
        the word for either of them.

        .. rubric:: The handler frame is an ARGUMENT, and it is not always ours

        §6.3's signature filters the caller's grants by ``handler_pattern``
        *before* their ``resources`` scope is read, so a grant scoped to a
        different handler is discarded without ever being consulted. This
        method defaulted that argument to ``self.handler_pattern`` — **the
        handler currently dispatching** — with no way to say otherwise, and
        four extensions write the argument as a literal at the call site:

        ===================  ==================  =============================
        site                 corpus writes       because
        ===================  ==================  =============================
        SUBSCRIPTION §2.3    ``"system/tree"``   the *read* being authorized is
                                                 a tree read; the ``subscribe``
                                                 grant does not carry it
        HISTORY §4.2         ``"system/tree"``   same — the target path
        COMPUTE §7.2         ``"system/tree"``   same — the impure read
        QUERY §5.2 step 6b   ``"system/tree"``   same — each result's read
                                                 (SA-PY-57, ruled)
        ===================  ==================  =============================

        Supplying the dispatching handler at any of the four refuses a caller
        holding exactly the capability the corpus describes — §2.3's own prose
        is *"a caller may legitimately hold `subscribe` without `get`"*, which
        only has content if the two live in separately scoped grants. Measured
        on the wire by ``entity-core-go``'s
        ``include_payload_overlapping_exclude`` arm (py 403/403 where go and
        rust answer 403/200).

        Args:
            operation: The operation to check (get, put, etc.).
            path: The data path being accessed.
            handler_pattern: The handler scope to filter grants by. Defaults to
                the dispatching handler, which is correct **only** when the
                check is about this handler's own operation; pass the literal
                the extension names when it is not.

        Returns:
            True if the caller's capability grants access.
        """
        from entity_core.capability.checking import check_path_permission

        frame = (
            self.handler_pattern
            if handler_pattern == _DISPATCHING_HANDLER
            else handler_pattern
        )
        # §6.3 (0.8.2.23) — REQUIRED and fail-closed. The dispatcher populates
        # `handler_pattern` on every context it builds, so in production this
        # resolves; it is `str | None` on the dataclass, and a context built
        # without it (a fixture, a hand-rolled sub-dispatch) previously reached
        # `check_path_permission(None)` and disabled the handlers filter
        # entirely — the widening direction, at the one check §6.3 promoted to
        # *the* enforcement for any subject derived after dispatch.
        #
        # Refusing here rather than defaulting is the point: "I did not think
        # about the frame" MUST NOT be spelled the same as "any handler".
        if not frame:
            return False
        if not check_path_permission(
            self.caller_capability,
            operation,
            path,
            self.local_peer_id,
            handler_pattern=frame,
            granter_peer_id=self.caller_capability_granter_peer_id,
            # F8 (post-`0.8.3.41` -C): the skip binds here too — every
            # listing reaches this check per entry, and an entry whose
            # constraint the target handler does not declare was read as
            # unconstrained (go `-30-d` F8-a: the listing showed P).
            # No resolver is the empty set, never `None` (do not skip).
            declared_constraint_keys=constraint_keys_declared(self, frame),
        ):
            return False

        # §6.8 row 1 — THE CEILING, and *"Both MUST pass [MUST]"* (0.8.2.24 N5).
        #
        #   *"the handler is about to touch a path IN SERVICE OF THE CALLER'S
        #   REQUEST … the authority is the caller's verified capability (§6.7)
        #   — AND the executing handler's own grant as an additional ceiling.
        #   Both MUST pass."*
        #
        # This method IS row 1's site: every caller of it is authorizing a path
        # touched in service of a live caller's request (that is what
        # distinguishes it from row 2, where the handler acts on its own behalf
        # and `handler_grant` is the SOLE authority — `execute_with_capability`).
        #
        # .. rubric:: Why all three ground-up seats concluded it was not owed
        #
        # 0.8.2.22 derived row 1 from `EXTENSION-TREE` §8.1/§8.5's dual-check
        # and generalized `max_scope` to *the executing handler's own grant*.
        # §8.5 carries a REDUCTION — absent `max_scope`, the dual check reduces
        # to the single request-capability check — and three independent
        # readers carried that qualifier across with the rest of the
        # derivation. 0.8.2.24 says what the generalization did to it: the
        # thing it generalized TO cannot be absent. §6.8's dispatch-time grant
        # validation requires the grant entity to exist at
        # `system/capability/grants/{pattern}`, treats a missing or invalid one
        # as `permission_denied`, and forbids falling back to the caller's
        # capability — **a handler with no valid grant does not run**. So the
        # ceiling is present at every dispatch and the conjunction always
        # binds. A view tree is one MECHANISM for enforcing the intersection
        # structurally; it is not the condition under which it applies.
        #
        # .. rubric:: Why nothing here could measure it
        #
        # Every handler this peer registers gets §6.2's default self-grant —
        # `handlers:["*"] operations:["*"] resources:["/*/*"]` — which is
        # wider than any caller capability, so the ceiling is satisfied
        # vacuously at every reachable site. That is keystone's finding
        # ("a core peer has one path-resource handler, so owner and runner
        # coincide") and it is why this rule is *"landed, binding, implemented
        # nowhere, observable by nothing"* across the cohort.
        #
        # ⭐ It is observable HERE: `PeerBuilder.with_handler(max_scope=…)`
        # mints a narrower grant, and this peer already ships one —
        # `system/validate/dispatch-outbound`, narrowed on all three of
        # handlers/operations/resources per GUIDE-CONFORMANCE §7a.1. The
        # fixture the cohort is blocked on for KB-16 exists at two seats.
        #
        # The frame is the SAME on both checks by construction: §6.3's
        # `handler_pattern` describes *the access being authorized* (a tree
        # read is a tree read whoever's grant is being consulted), and giving
        # the two checks different frames would be SA-PY-58's defect with the
        # ceiling as the victim.
        #
        # ⚠ **The ceiling is `serve_bound`, not `handler_grant` (0.8.3.2).**
        # They coincide whenever no `max_scope` is declared — which is why
        # this read the grant and nothing observed a difference — and they
        # are different objects the moment one is: *"the serve bound is the
        # manifest's `max_scope` when declared and the handler's own grant
        # when it is not."* Reading the grant here makes a declared
        # `max_scope` do nothing at row 1, which is the only place it has any
        # effect at all.
        #
        # ⚠ **The skip binds at the ceiling too.** §6.3's `check_caller_path`
        # is two `check_path_permission` calls, and the pseudocode runs
        # `constraints_declared` in each, for the same frame.
        return check_path_permission(
            self.serve_bound,
            operation,
            path,
            self.local_peer_id,
            handler_pattern=frame,
            declared_constraint_keys=constraint_keys_declared(self, frame),
        )
