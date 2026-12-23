"""Subscription Extension for entity change notifications.

The Subscription Extension enables clients to subscribe to entity tree changes
and receive notifications via callbacks. It depends on the Callback Extension.

Components:
- SubscriptionEntity: Stored at system/subscription/{id}
- SubscriptionLimits: Resource limits for subscriptions
- SubscribeRequest: Request to create a subscription
- UnsubscribeRequest: Request to cancel a subscription
- SubscriptionExtension: Manages subscription lifecycle and notifications
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any

from entity_core.capability.checking import NEVER_MATCH, canonicalize, matches_pattern
from entity_core.capability.delegation import (
    ChainCollectStatus,
    check_creator_authority,
    collect_authority_chain,
)
from entity_core.handlers.context import HandlerContext, peer_own_act
from entity_core.peer.extensions import Extension, ExtensionContext
from entity_core.protocol.delivery import DeliverySpec, InboxNotification
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import (
    AsyncChangeListener,
    ChangeEvent,
    ChangeKind,
    EmitContext,
    InternalHook,
)
from entity_core.storage.own_code import own_code_pathway
from entity_core.utils.ecf import Hash, hash_equals
from entity_handlers._chain_proof import (
    effect_at,
    persist_chain_proof,
    release_chain_proof,
    request_entity,
)
from entity_handlers._common import caller_authority_refusal
from entity_handlers.manifest import error_response as _error_response

if TYPE_CHECKING:
    from entity_core.storage.emit import EmitPathway

logger = logging.getLogger(__name__)


# =============================================================================
# Subscription Data Types
# =============================================================================

#: The disclosure levels (A-67 §14.1, replacing §13.1's three), decided at
#: subscribe over the pattern: ``hashes`` with ``get`` (uri, hash,
#: previous_hash, and an ``include_payload`` body), otherwise ``event``
#: (subscription_id and event only). There is no ``paths`` level: no
#: capability reveals a path without its hash, so it could not be reached,
#: and a stored ``paths`` record is not armed.
DISCLOSURE_HASHES = "hashes"
DISCLOSURE_EVENT = "event"
DISCLOSURE_LEVELS = (DISCLOSURE_HASHES, DISCLOSURE_EVENT)


@dataclass
class SubscriptionLimits:
    """Resource limits for a subscription.

    Attributes:
        max_events: Maximum notifications before subscription terminates.
        max_duration_ms: Maximum subscription lifetime in milliseconds.
        rate_limit: Maximum notifications per minute (excess dropped, not terminated).
        notification_budget: Budget for each notification EXECUTE (independent of writer).
    """

    max_events: int | None = None
    max_duration_ms: int | None = None
    rate_limit: int | None = None
    notification_budget: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert to wire format."""
        result: dict[str, Any] = {}
        if self.max_events is not None:
            result["max_events"] = self.max_events
        if self.max_duration_ms is not None:
            result["max_duration_ms"] = self.max_duration_ms
        if self.rate_limit is not None:
            result["rate_limit"] = self.rate_limit
        if self.notification_budget is not None:
            result["notification_budget"] = self.notification_budget
        return result

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> SubscriptionLimits | None:
        """Parse from wire format."""
        if data is None:
            return None
        return cls(
            max_events=data.get("max_events"),
            max_duration_ms=data.get("max_duration_ms"),
            rate_limit=data.get("rate_limit"),
            notification_budget=data.get("notification_budget"),
        )

    def merge_with_server_limits(
        self, server_limits: SubscriptionLimits | None
    ) -> SubscriptionLimits:
        """Merge with server limits, taking the more restrictive values.

        Server limits can only tighten, not loosen, client-requested limits.

        Args:
            server_limits: Server-enforced limits.

        Returns:
            Merged limits taking the more restrictive of each field.
        """
        if server_limits is None:
            return self

        def min_non_none(a: int | None, b: int | None) -> int | None:
            if a is None:
                return b
            if b is None:
                return a
            return min(a, b)

        return SubscriptionLimits(
            max_events=min_non_none(self.max_events, server_limits.max_events),
            max_duration_ms=min_non_none(
                self.max_duration_ms, server_limits.max_duration_ms
            ),
            rate_limit=min_non_none(self.rate_limit, server_limits.rate_limit),
            notification_budget=min_non_none(
                self.notification_budget, server_limits.notification_budget
            ),
        )


@dataclass
class SubscriptionEntity:
    """Subscription stored at system/subscription/{id}.

    Per SUBSCRIPTION v3.3:
    - deliver_uri: Where to deliver notifications (renamed from callback_uri).
    - deliver_operation: Operation to invoke ("notify" or "receive").
    - deliver_token: Hash of capability token authorizing inbox delivery.

    Attributes:
        subscription_id: Unique identifier for this subscription.
        pattern: URI pattern to match for notifications.
        events: Event types to notify on ("created", "updated", "deleted").
        deliver_uri: Where to deliver notifications.
        deliver_operation: Operation to invoke ("notify" or "receive").
        subscriber_identity: Hash of subscriber's identity entity.
        deliver_token: Hash of capability token authorizing inbox delivery.
        created_at: Unix timestamp (ms) when subscription was created.
        limits: Resource limits for this subscription.
    """

    TYPE = "system/subscription"

    subscription_id: str
    pattern: str
    events: list[str]
    deliver_uri: str
    deliver_operation: str
    subscriber_identity: Hash
    deliver_token: Hash
    created_at: int
    limits: SubscriptionLimits | None = None
    # EXTENSION-SUBSCRIPTION v3.14 §2.1: when set, the engine bundles the
    # changed entity into the delivery envelope's `included` (§4.2). Persisted
    # from the subscribe request only after the read-authorization check
    # (§2.3); default false keeps notifications lean (hashes only).
    include_payload: bool = False
    # ⛔ ext binding-admits §13.1 (L-5): *"`subscribe` stores the verdict on
    # the subscription entity, as `disclosure` (`hashes` or
    # `event`), with the hash of the capability the subscriber carried"*, and
    # *"a loading engine reads both, and arms no subscription without them."*
    # The text names no member for the hash; `subscriber_capability` is go's.
    disclosure: str | None = None
    subscriber_capability: Hash | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert to wire format."""
        result: dict[str, Any] = {
            "subscription_id": self.subscription_id,
            "pattern": self.pattern,
            "events": self.events,
            "deliver_uri": self.deliver_uri,
            "deliver_operation": self.deliver_operation,
            "subscriber_identity": self.subscriber_identity,
            "deliver_token": self.deliver_token,
            "created_at": self.created_at,
        }
        if self.limits is not None:
            result["limits"] = self.limits.to_dict()
        if self.include_payload:
            result["include_payload"] = True
        if self.disclosure is not None:
            result["disclosure"] = self.disclosure
        if self.subscriber_capability is not None:
            result["subscriber_capability"] = self.subscriber_capability
        return result

    def armable(self) -> bool:
        """Both halves of the stored verdict are there (§13.1)."""
        return (
            self.disclosure in DISCLOSURE_LEVELS
            and isinstance(self.subscriber_capability, (bytes, bytearray))
            and bool(self.subscriber_capability)
        )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SubscriptionEntity:
        """Parse from wire format."""
        return cls(
            subscription_id=data["subscription_id"],
            pattern=data["pattern"],
            events=data["events"],
            deliver_uri=data["deliver_uri"],
            deliver_operation=data["deliver_operation"],
            subscriber_identity=data["subscriber_identity"],
            deliver_token=data["deliver_token"],
            created_at=data["created_at"],
            limits=SubscriptionLimits.from_dict(data.get("limits")),
            include_payload=bool(data.get("include_payload", False)),
            disclosure=data.get("disclosure"),
            subscriber_capability=data.get("subscriber_capability"),
        )


@dataclass
class SubscribeRequest:
    """Request to create a subscription.

    Per SUBSCRIPTION v3.3:
    - deliver_to: Where and how to deliver notifications (DeliverySpec).
    - deliver_token: Hash of capability token authorizing inbox delivery.

    Attributes:
        events: Event types to subscribe to. Defaults to ["created", "updated", "deleted"].
        deliver_to: Where and how to deliver notifications (DeliverySpec).
        deliver_token: Hash of capability token authorizing inbox delivery.
        limits: Requested resource limits (may be tightened by server).
    """

    TYPE = "system/subscription/request"

    deliver_to: DeliverySpec
    deliver_token: Hash
    events: list[str] | None = None
    limits: SubscriptionLimits | None = None
    # EXTENSION-SUBSCRIPTION v3.14 §2.3: opt-in (default false). When set, the
    # subscribe handler requires the caller hold tree `get` on the resource
    # (read-authorization, §2.3 v3.13) and then bundles the changed entity into
    # each delivery's `included`.
    include_payload: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Convert to wire format."""
        result: dict[str, Any] = {
            "deliver_to": self.deliver_to.to_dict(),
            "deliver_token": self.deliver_token,
        }
        if self.events is not None:
            result["events"] = self.events
        if self.limits is not None:
            result["limits"] = self.limits.to_dict()
        if self.include_payload:
            result["include_payload"] = True
        return result

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SubscribeRequest:
        """Parse from wire format."""
        return cls(
            deliver_to=DeliverySpec.from_dict(data["deliver_to"]),
            deliver_token=data["deliver_token"],
            events=data.get("events"),
            limits=SubscriptionLimits.from_dict(data.get("limits")),
            include_payload=bool(data.get("include_payload", False)),
        )


@dataclass
class UnsubscribeRequest:
    """Request to cancel a subscription.

    Attributes:
        subscription_id: ID of subscription to cancel.
    """

    TYPE = "system/subscription/cancel"

    subscription_id: str

    def to_dict(self) -> dict[str, Any]:
        """Convert to wire format."""
        return {"subscription_id": self.subscription_id}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> UnsubscribeRequest:
        """Parse from wire format."""
        return cls(subscription_id=data["subscription_id"])


# =============================================================================
# Subscription Index Entry
# =============================================================================


@dataclass
class _SubscriptionEntry:
    """Internal entry in the subscription index."""

    subscription: SubscriptionEntity
    event_count: int = 0
    last_notification_times: list[int] = field(default_factory=list)

    def check_rate_limit(self, now_ms: int) -> bool:
        """Check if notification would exceed rate limit.

        Args:
            now_ms: Current time in milliseconds.

        Returns:
            True if notification is allowed, False if rate limited.
        """
        if self.subscription.limits is None:
            return True
        if self.subscription.limits.rate_limit is None:
            return True

        # Keep only notifications from the last minute
        one_minute_ago = now_ms - 60_000
        self.last_notification_times = [
            t for t in self.last_notification_times if t > one_minute_ago
        ]

        # Check if we're at the limit
        return len(self.last_notification_times) < self.subscription.limits.rate_limit

    def record_notification(self, now_ms: int) -> None:
        """Record that a notification was sent."""
        self.event_count += 1
        self.last_notification_times.append(now_ms)

    def limit_reached(self, now_ms: int) -> str | None:
        """The §4.7 ``{reason}`` of the limit that ends this subscription —
        ``max_events_reached`` or ``max_duration_reached`` — or ``None``."""
        limits = self.subscription.limits
        if limits is None:
            return None
        if limits.max_events is not None and self.event_count >= limits.max_events:
            return "max_events_reached"
        if limits.max_duration_ms is not None:
            expires_at = self.subscription.created_at + limits.max_duration_ms
            if now_ms >= expires_at:
                return "max_duration_reached"
        return None

    def is_expired(self, now_ms: int) -> bool:
        """Check if subscription has expired due to limits."""
        return self.limit_reached(now_ms) is not None


# =============================================================================
# Subscription Handler (EXTENSION-SUBSCRIPTION.md §3.1)
# =============================================================================

SUBSCRIPTION_HANDLER_PATTERN = "system/subscription"


def subscription_write_context(ctx: HandlerContext, operation: str) -> EmitContext:
    """The context the subscription handler writes its own records under.

    ⛔ **This is what the live index arms on (S-3).** A subscription-typed
    entity reaches ``system/subscription/{id}`` by any writer that may write
    there, and only one of them went through §3.1. The handler frame is named
    here rather than read from ``ctx.handler_pattern``, so the mark does not
    depend on how the context was built; nothing a caller sends can set it,
    because a caller's write carries the frame and operation of the handler
    that wrote it (``system/tree`` / ``put``).
    """
    return replace(
        EmitContext.from_handler_grant(ctx, operation),
        handler_pattern=SUBSCRIPTION_HANDLER_PATTERN,
    )


#: The operation tag of a §4.7 `lost` marker this engine binds.
_LOST_MARKER_OPERATION = "lost-marker"


def _engine_marker_write_context(author: str) -> EmitContext:
    """The context the delivery engine binds a §4.7 marker under. It is not a
    handler, so it says whose write this is rather than impersonating one."""
    return EmitContext(
        author=author, source="handler",
        handler_pattern=SUBSCRIPTION_HANDLER_PATTERN,
        operation=_LOST_MARKER_OPERATION,
    )


def _is_engine_marker_write(context: EmitContext | None) -> bool:
    return (
        context is not None
        and context.handler_pattern == SUBSCRIPTION_HANDLER_PATTERN
        and context.operation == _LOST_MARKER_OPERATION
    )


def _is_subscription_handler_write(context: EmitContext) -> bool:
    return (
        context.handler_pattern == SUBSCRIPTION_HANDLER_PATTERN
        and context.operation == "subscribe"
    )


async def subscription_handler(
    path: str,
    operation: str,
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Handle subscription operations (subscribe, unsubscribe).

    Per EXTENSION-SUBSCRIPTION.md §3.1, the subscription handler is at
    system/subscription with subscribe and unsubscribe operations.

    Args:
        path: The full path (should be "system/subscription").
        operation: The operation (subscribe or unsubscribe).
        params: Operation parameters.
        ctx: Handler context.

    Returns:
        Response dict with status and result.
    """
    # Extract params data (params is a full entity per spec)
    params_data = params.get("data", params) if isinstance(params, dict) else {}

    if operation == "subscribe":
        return await _handle_subscribe(params_data, ctx)
    elif operation == "unsubscribe":
        return await _handle_unsubscribe(params_data, ctx)
    else:
        return {
            "status": 501,
            "result": {
                "type": "system/protocol/error",
                "data": {
                    "code": "unsupported_operation",
                    "message": f"Subscription handler does not support operation: {operation}",
                },
            },
        }


def _get_prefix_capacity(emit_pathway: "EmitPathway", pattern: str) -> int | None:
    """Read max_subscribers_per_prefix from system/config/subscription.

    Per SUBSCRIPTION v3.5 §S1: capacity configuration.

    Returns:
        The capacity limit, or None if not configured (unlimited).
    """
    config_uri = emit_pathway.entity_tree.normalize_uri("system/config/subscription")
    config_hash = emit_pathway.entity_tree.get(config_uri)
    if config_hash is None:
        return None
    config = emit_pathway.content_store.get(config_hash)
    if config is None:
        return None
    return config.data.get("max_subscribers_per_prefix")


def _count_subscriptions_for_prefix(emit_pathway: "EmitPathway", pattern: str) -> int:
    """Count active subscriptions matching a pattern prefix.

    Per SUBSCRIPTION v3.5 §S1: subscriber count tracking per prefix.
    """
    count = 0
    prefix = emit_pathway.entity_tree.normalize_uri("system/subscription/")
    for uri in emit_pathway.entity_tree.list_prefix(prefix):
        content_hash = emit_pathway.entity_tree.get(uri)
        if content_hash is None:
            continue
        entity = emit_pathway.content_store.get(content_hash)
        if entity is None or entity.type != SubscriptionEntity.TYPE:
            continue
        try:
            sub = SubscriptionEntity.from_dict(entity.data)
            if sub.pattern == pattern:
                count += 1
        except (KeyError, TypeError):
            continue
    return count


def _find_existing_subscription(
    emit_pathway: "EmitPathway",
    subscriber_identity: Hash,
    pattern: str,
    deliver_uri: str,
) -> str | None:
    """Find existing subscription matching (subscriber, pattern, deliver_uri).

    Per SUBSCRIPTION §5.3: Subscription renewal detection by this triple
    prevents duplicates when re-subscribing.

    Args:
        emit_pathway: Emit pathway for tree access.
        subscriber_identity: Hash of subscriber's identity.
        pattern: Subscription pattern.
        deliver_uri: Delivery URI.

    Returns:
        The existing subscription_id if found, None otherwise.
    """
    # List all subscriptions under system/subscription/
    prefix = emit_pathway.entity_tree.normalize_uri("system/subscription/")
    for uri in emit_pathway.entity_tree.list_prefix(prefix):
        content_hash = emit_pathway.entity_tree.get(uri)
        if content_hash is None:
            continue

        entity = emit_pathway.content_store.get(content_hash)
        if entity is None or entity.type != SubscriptionEntity.TYPE:
            continue

        try:
            sub = SubscriptionEntity.from_dict(entity.data)

            # Normalize hashes to bytes for comparison (wire format may vary)
            stored_identity = sub.subscriber_identity
            if isinstance(stored_identity, list):
                stored_identity = bytes(stored_identity)
            caller_identity = subscriber_identity
            if isinstance(caller_identity, list):
                caller_identity = bytes(caller_identity)

            # Check for match on all three fields
            if (
                stored_identity == caller_identity
                and sub.pattern == pattern
                and sub.deliver_uri == deliver_uri
            ):
                return sub.subscription_id
        except (KeyError, TypeError):
            continue

    return None


async def _handle_subscribe(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Handle subscribe operation - create a subscription.

    Per EXTENSION-SUBSCRIPTION.md §3.1:
    - Pattern is the single effective resource target (§2.3, §3 step 3a)
    - Checks the deliver token's provenance, never its coverage (DRAFT 2 §2)
    - Applies server limits (can tighten, not loosen)
    - Creates SubscriptionEntity at system/subscription/{id}

    Args:
        params: Subscribe request parameters.
        ctx: Handler context.

    Returns:
        Response dict with subscription details.
    """
    # ⛔ Core -C Amendment 1 / A-67 Amendment 3 §15.6 (go `HandleSubscribe`):
    # a subscribe that serves no principal and is not the peer's own act has
    # no authority, and refuses before anything is read or stored. Until
    # 2026-11-23 `_subscriber_verdict` read an absent capability as the
    # peer's own act and answered the MOST-disclosing verdict.
    # A present capability that does not decode refuses with it: it is a
    # caller's, never read as absent.
    refusal = caller_authority_refusal(ctx, "a subscribe")
    if refusal is not None:
        return refusal

    # Parse request
    try:
        request = SubscribeRequest.from_dict(params)
    except (KeyError, TypeError) as e:
        return _error_response(400, "invalid_request", f"Invalid subscribe request: {e}")

    # ⛔ **The pattern is the EFFECTIVE resource target, never `params`** —
    # §2.3 / §3: *"the subscription pattern is carried in `resource` — the same
    # field that authorizes the operation at dispatch time"*, and step 3a reads
    # `effective_targets(ctx.resource, local_peer_id)`. This read
    # `params.pattern` first, which no authorization covered, so a caller
    # whose grant reached one path received lean notifications for any path
    # (go `-20-c` §2 item 1, G-20c-3). `params.pattern` is not a member of
    # `system/subscription/request` and is ignored like any unknown member.
    #
    # Not `require_single_resource_target`: that helper refuses a pattern
    # subject, and subscribe is the one operation whose subject is one (§2.1).
    effective = list(ctx.resource_targets or [])
    if not effective:
        return _error_response(
            400, "path_required",
            "subscribe requires a resource target (the subscription pattern)",
        )
    if len(effective) != 1:
        return _error_response(
            400, "ambiguous_resource",
            "subscribe requires exactly one resource target (the subscription pattern)",
        )
    # Stored absolute (A-67 §14.1: a re-armed record's pattern is absolute).
    # The target reaches the handler in the caller's spelling; every reader
    # here canonicalizes it in this peer's frame, so this changes no match,
    # and it lets load refuse a planted relative one by its shape.
    pattern = canonicalize(effective[0], ctx.local_peer_id)
    if pattern == NEVER_MATCH:
        return _error_response(400, "invalid_path", "subscription pattern is not a path")

    # include_payload read-authorization (EXTENSION-SUBSCRIPTION §2.3 v3.13):
    # subscribing is distinct from reading. A caller may hold `subscribe`
    # without tree `get`. When the subscription would push entity content
    # (include_payload), the caller MUST also be authorized to read it —
    # otherwise the option is a capability bypass. Enforce here, before the
    # content is ever attached at delivery (§4.2).
    #
    # The handler frame is `"system/tree"`, written as a literal in §2.3's own
    # signature — NOT the dispatching handler. §2.3's argument for the check is
    # that *"a caller may legitimately hold `subscribe` without `get`"*, which
    # only has content if the two are separately scoped grants; filtering by
    # `system/subscription` discards the `system/tree` grant before its
    # resources are read and refuses every conformant caller. Measured by
    # `entity-core-go`'s `include_payload_overlapping_exclude` (py 403/403 vs
    # go/rust 403/200) and routed there as a pattern-subject question — it was
    # this argument. See tests/integration/test_handler_frame_of_the_6_3_check.py.
    if request.include_payload and not ctx.check_caller_permission(
        "get", pattern, handler_pattern="system/tree",
    ):
        return _error_response(
            403,
            "payload_unauthorized",
            "include_payload requires tree:get on the subscribed resource",
        )

    # ⛔ **Resolved through the REQUEST'S VIEW, not the store** — S-10 rev
    # 8/9, and this one sentence is what took 34 cohort rows down.
    #
    # The deliver token is a capability **the subscriber mints and carries**:
    # its own statement about its own inbox. Until revision 9 it was in the
    # store by the time this ran, because ingestion wrote every carried
    # entity. With carriage persisting nothing, `content_store.has(...)` is
    # `False` and `subscribe` answers `400 missing_deliver_token` — and the
    # `subscriptions` category then reports 28 failures of which 27 are
    # *"blocked: depends on"*, plus 6 in `liveness`, whose harness subscribes.
    #
    # ⚠ **A `has()` check and a `get()` that follows it are one question
    # asked twice**, and the first one answering from a narrower source is
    # how a resolution fix misses half of itself. One resolve, one verdict.
    #
    # ⭐ **And from the request's view ALONE** (post-`0.8.3.41` -B G7 DRAFT 6;
    # the extension proposal's E3: `subscribe` reads its leaf from
    # `included`). This was `resolve_carried`, store first, so a token named
    # only by hash was admitted because this peer held it.
    deliver_token_hash = request.deliver_token
    token_entity = ctx.resolve_supplied(deliver_token_hash)
    if token_entity is None:
        return _error_response(
            400, "missing_deliver_token",
            "Deliver token is not carried in the request's included",
        )

    now_ms = int(time.time() * 1000)

    # ⛔ **Step 2 is PROVENANCE, never coverage** (deliver-token DRAFT 2 §2,
    # §3.1's MUST NOT; core §1.4 PD-2 as `-I` amends it). The peer the
    # delivery uri names minted this token for this peer: its chain verifies
    # to a single-signature root that peer granted, and the leaf `grantee` is
    # this peer. Whether it covers a delivery — handler, path, operation,
    # expiry, revocation — is that peer's to decide on each arrival, and for
    # a local uri that peer is this one, through its dispatch chain
    # (`_deliver_notification`).
    #
    # ⛔ **Until DRAFT 2 this read the token's own scopes and nothing else**,
    # and the delivery then ran under a full-access grant of this peer's
    # (SA-PY-142). So a remote subscriber minted a token rooted at ITSELF
    # naming an inbox on THIS peer, passed, and every notification was written
    # there under this peer's authority — with whatever operation it chose.
    # The coverage check also refused the token that ought to deliver: it
    # matched resources in this peer's frame, where §5.5a reads them in the
    # granter's.
    #
    # ⚠ **Before SB1**, as DRAFT 2 orders it: a token not minted for this
    # peer is `deliver_token_insufficient`, whoever is in its chain.
    provenance = _deliver_token_provenance_refusal(
        ctx, token_entity, request.deliver_to.uri,
    )
    if provenance is not None:
        return provenance

    # SB1 (EXTENSION-SUBSCRIPTION §3.1) — R1 creator-authorization on
    # deliver_token. Unified walker per PROPOSAL-UNIFIED-CHAIN-WALK-PRIMITIVE
    # §3.2: one call handles reachability + identity match + chain
    # collection. The subscriber must be in the token's authority chain —
    # otherwise an actor could embed someone else's deliver_token and force
    # unsolicited deliveries to that party's inbox. Distinct from the
    # dispatch-time integrity check at the receiving peer (V7 §5.2, unchanged).
    if ctx.remote_identity_hash is None:
        return _error_response(
            403, "no_identity", "Author identity not available for chain check"
        )

    def _chain_lookup(h: Hash) -> dict[str, Any] | None:
        # The token's chain is what the request carries (G7 DRAFT 6): a store
        # arm here told a subscriber whether this peer held a chain under a
        # `parent` it named (`403` held, `404` not; go `-30-d` G7-c).
        ent = ctx.resolve_supplied(h)
        return ent.to_dict() if ent is not None else None

    auth = check_creator_authority(
        token_entity.to_dict(), ctx.remote_identity_hash, _chain_lookup,
    )
    if auth.status != ChainCollectStatus.OK:
        return _error_response(
            404,
            "chain_unreachable",
            "Deliver token authority chain incomplete in the request's included",
        )
    if not auth.found:
        return _error_response(
            403,
            "embedded_cap_unauthorized",
            "Subscriber identity not in deliver_token authority chain",
        )

    # Persist deliver_token + full authority chain so future async
    # notification dispatch can resolve the cap by hash. Walker already
    # collected the chain; no re-walk. The signatures are kept below, once the
    # subscription is bound.
    for chain_dict in auth.chain:
        chain_entity = Entity.from_dict(chain_dict)
        if not ctx.emit_pathway.content_store.has(chain_entity.compute_hash()):
            ctx.emit_pathway.put_content_only(chain_entity)

    # ⛔ **The disclosure verdict, and the capability it was reached under**
    # (ext binding-admits §13.1, L-5). Decided here, over the pattern, as
    # include_payload's read is, and stored with the subscription: a
    # delivery carries only what this verdict allows, and only while that
    # capability is still live (`_subscriber_live`).
    disclosure, subscriber_cap_hash, subscriber_chain = _subscriber_verdict(ctx, pattern)
    if subscriber_cap_hash is None:
        return _error_response(
            500, "internal_error",
            "subscribe: no capability in the request context to store the "
            "disclosure verdict under",
        )
    for chain_dict in subscriber_chain:
        chain_entity = Entity.from_dict(chain_dict)
        if not ctx.emit_pathway.content_store.has(chain_entity.compute_hash()):
            ctx.emit_pathway.put_content_only(chain_entity)

    # Get caller identity hash from capability (grantee field per spec §3.1)
    # Note: caller_capability is already the .data of the capability entity
    caller_identity = ctx.caller_capability.get("grantee")
    if caller_identity is None:
        # Also check author field on execute
        caller_identity = params.get("author")
    if caller_identity is None:
        return _error_response(403, "no_identity", "Caller identity not available")

    # S1-S2: Check per-prefix capacity before accepting (SUBSCRIPTION v3.5)
    capacity = _get_prefix_capacity(ctx.emit_pathway, pattern)
    if capacity is not None:
        current_count = _count_subscriptions_for_prefix(ctx.emit_pathway, pattern)
        # Only check capacity for NEW subscriptions, not renewals
        existing_check = _find_existing_subscription(
            ctx.emit_pathway, caller_identity, pattern, request.deliver_to.uri,
        )
        if existing_check is None and current_count >= capacity:
            return {
                "status": 303,
                "result": {
                    "type": "system/subscription/redirect",
                    "data": {
                        "reason": "at_capacity",
                        "prefix": pattern,
                        "capacity": capacity,
                        "alternatives": [],
                    },
                },
            }

    # Per SUBSCRIPTION §5.3: Check for existing subscription to renew
    # Deduplication key: (subscriber_identity, pattern, deliver_uri)
    existing_subscription_id = _find_existing_subscription(
        ctx.emit_pathway,
        caller_identity,
        pattern,
        request.deliver_to.uri,
    )

    # Use existing subscription ID if renewing, otherwise generate new
    subscription_id = existing_subscription_id or str(uuid.uuid4())

    # Apply server limits (tighten client-requested limits). F-CIMP-6:
    # no hardcoded server cap — Python now matches Go/Rust (no implicit
    # ceiling). Operators who want a server-side cap supply one via
    # SubscriptionExtension(server_limits=...). EXTENSION-SUBSCRIPTION §2.4
    # permits but does not mandate server defaults.
    client_limits = request.limits or SubscriptionLimits()
    effective_limits = client_limits.merge_with_server_limits(None)

    # Default events if not specified
    events = request.events or ["created", "updated", "deleted"]

    # Create subscription entity
    subscription = SubscriptionEntity(
        subscription_id=subscription_id,
        pattern=pattern,
        events=events,
        deliver_uri=request.deliver_to.uri,
        deliver_operation=request.deliver_to.operation,
        subscriber_identity=caller_identity,
        deliver_token=deliver_token_hash,
        created_at=now_ms,
        limits=effective_limits,
        # Persisted only after the read-auth check above passed (§2.3).
        include_payload=request.include_payload,
        disclosure=disclosure,
        subscriber_capability=subscriber_cap_hash,
    )

    # Store at system/subscription/{id}
    storage_path = f"system/subscription/{subscription_id}"
    full_uri = ctx.emit_pathway.entity_tree.normalize_uri(storage_path)

    subscription_entity = Entity(
        type=SubscriptionEntity.TYPE,
        data=subscription.to_dict(),
    )

    emit_ctx = subscription_write_context(ctx, "subscribe")
    content_hash = ctx.emit_pathway.emit(full_uri, subscription_entity, emit_ctx).hash

    # ⭐ **§3.1 step 2b stores the chain; item 20 adds its SIGNATURES** — and
    # §4.2 then carries them in the delivery's `included`, which it can only do
    # if this peer kept them. The links are retained under this
    # subscription's effect, so **the authority ends when the subscription
    # does**: `unsubscribe`, or any end §3 gives it.
    #
    # ⚠ **After the bind**, because `keep` refuses a target that is not held.
    # The deliver token's chain is what a later delivery wields; the
    # subscriber's capability chain is what each delivery checks is still
    # live (§13.1: *"whose entity `subscribe` stores"*). Both are this
    # subscription's authority and end with it — in ONE call, because the
    # replacement clause resets the effect to exactly the set it is given.
    chain_effect = effect_at(ctx, "subscription", full_uri)
    kept: dict[bytes, dict[str, Any]] = {}
    for link in [*auth.chain, *subscriber_chain]:
        try:
            kept.setdefault(Entity.from_dict(link).compute_hash(), link)
        except (KeyError, TypeError, ValueError):
            continue
    persist_chain_proof(ctx, list(kept.values()), chain_effect)

    return {
        "status": 200,
        "result": {
            "type": "system/subscription/result",
            "data": {
                "subscription_id": subscription_id,
                "pattern": pattern,
                "events": events,
                "limits": effective_limits.to_dict() if effective_limits else None,
            },
        },
    }


def _subscriber_verdict(
    ctx: HandlerContext, pattern: str,
) -> tuple[str, Hash | None, list[dict[str, Any]]]:
    """``(disclosure, capability hash, its chain)`` for a subscribe (§13.1).

    A-67 §14.1 (replacing §13.1's three levels): *"two levels: `hashes`
    (the subscriber's capability covers `get` over the pattern) or
    `event`."*

    *Covers* is :meth:`HandlerContext.check_caller_permission` framed on
    ``system/tree``: the presented capability in its granter's frame, under
    **this handler's** serve bound (§996's declared `max_scope`, the bound
    `include_payload`'s read is checked under), with the pattern as §6.3's
    pattern subject (so a pattern only partly covered is not covered). A
    granter that did not resolve, or a chain that does not, is ``event``:
    the verdict fails closed.

    **The peer's own act** (core -C Amendment 1: no capability AND the
    dispatch marked ``PEER``, never absence alone) is answered ``hashes``,
    under the handler's own grant, which is then the capability stored and
    checked live at each delivery. A context with no capability that is
    *not* the peer's own act was refused at :func:`_handle_subscribe`; if one
    reaches here it is read as a caller presenting nothing, which covers
    nothing and is ``event``.
    """
    token_type = "system/capability/token"
    own_act = peer_own_act(ctx)
    if own_act:
        if not ctx.handler_grant_hash:
            return DISCLOSURE_HASHES, None, []
        cap_hash = bytes(ctx.handler_grant_hash)
        leaf = request_entity(ctx, cap_hash)
    else:
        presented = Entity(type=token_type, data=dict(ctx.caller_capability))
        cap_hash = bytes(ctx.caller_capability_hash or presented.compute_hash())
        leaf = request_entity(ctx, cap_hash)
        if leaf is None and hash_equals(presented.compute_hash(), cap_hash):
            leaf = presented
    if leaf is None:
        return DISCLOSURE_EVENT, cap_hash, []

    def _lookup(h: Hash) -> dict[str, Any] | None:
        ent = request_entity(ctx, h)
        return ent.to_dict(include_hash=True) if ent is not None else None

    try:
        collected = collect_authority_chain(leaf.to_dict(include_hash=True), _lookup)
    except Exception:  # noqa: BLE001 — a walk that fails resolves nothing
        collected = None
    if collected is None or collected.status != ChainCollectStatus.OK or not collected.chain:
        return DISCLOSURE_EVENT, cap_hash, [leaf.to_dict(include_hash=True)]
    chain = list(collected.chain)

    if own_act:
        return DISCLOSURE_HASHES, cap_hash, chain
    if ctx.caller_capability_granter_peer_id == NEVER_MATCH:
        return DISCLOSURE_EVENT, cap_hash, chain
    # §996's bound, the subscription handler's own serve bound: the same
    # ceiling `include_payload`'s read is checked under (SA-PY-136, `-21-l`).
    if ctx.check_caller_permission("get", pattern, handler_pattern="system/tree"):
        return DISCLOSURE_HASHES, cap_hash, chain
    return DISCLOSURE_EVENT, cap_hash, chain


def _deliver_token_provenance_refusal(
    ctx: HandlerContext, token_entity: Entity, deliver_uri: str,
) -> dict[str, Any] | None:
    """``403 deliver_token_insufficient`` unless the peer ``deliver_uri`` names
    minted ``token_entity`` for this peer (deliver-token DRAFT 2 §2), else
    ``None``.

    The chain and its signatures are read from the request's view alone
    (post-`0.8.3.41` -B G7): the subscriber carries the chain it presents.

    It judges no coverage, expiry or revocation (§3.1's MUST NOT); the
    predicate is the outbound gate's own (:func:`minted_for`).
    """
    from entity_core.capability.checking import NO_PEER, extract_peer
    from entity_core.capability.delegation import find_signatures_by_signer
    from entity_core.capability.provenance import minted_for
    from entity_core.utils.ecf import normalize_hash

    inbox_peer = extract_peer(deliver_uri, ctx.local_peer_id)
    if inbox_peer == NO_PEER:
        return _error_response(
            403, "deliver_token_insufficient",
            f"deliver_to {deliver_uri!r} names no peer, so no peer can have "
            f"minted the deliver token for it",
        )
    token = token_entity.to_dict(include_hash=True)
    view: dict[bytes, dict[str, Any]] = dict(ctx.included or {})
    view[bytes(token["content_hash"])] = token

    # ⛔ **The view alone** (G7 DRAFT 6). This read the store for links and
    # this peer's invariant pointer for signatures, so a held parent passed
    # provenance where an unheld one stopped — go's subscribe had the same
    # step, *"one step sooner"* than the creator-authority probe.
    #
    # ⚠ **One reading we name rather than assume** (go `-30-d` R-30d-2): the
    # leaf `grantee` of a deliver token is THIS peer, and its `system/peer` is
    # answered from this peer's own identity when the request does not carry
    # it. That is this peer's fact about itself, held by every peer from
    # start; it says nothing about what the store holds under a caller's name.
    def _lookup(h: bytes | str) -> dict[str, Any] | None:
        key = normalize_hash(h)
        if key is None:
            return None
        ent = ctx.resolve_supplied(bytes(key))
        if ent is None:
            ent = _own_identity(bytes(key))
        return ent.to_dict(include_hash=True) if ent is not None else None

    def _own_identity(key: bytes) -> Entity | None:
        from entity_core.crypto.identity import peer_id_from_identity_entity

        held = ctx.emit_pathway.content_store.get(key)
        if held is None or held.type != "system/peer":
            return None
        try:
            mine = peer_id_from_identity_entity(held.to_dict()) == ctx.local_peer_id
        except Exception:  # noqa: BLE001 — an identity that does not derive is not ours
            return None
        return held if mine else None

    def _signatures(target: bytes, signer: bytes) -> list[dict[str, Any]]:
        return find_signatures_by_signer(target, signer, view)

    if minted_for(
        token,
        lookup=_lookup,
        find_signatures_by_signer=_signatures,
        minting_peer=inbox_peer,
        local_peer_id=ctx.local_peer_id,
    ):
        return None
    return _error_response(
        403, "deliver_token_insufficient",
        f"the deliver token is not one the delivery uri's peer ({inbox_peer}) "
        f"minted for this peer: its chain must verify to a single-signature "
        f"root that peer granted, with this peer as leaf grantee "
        f"(deliver-token DRAFT 2 §2)",
    )


async def _handle_unsubscribe(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Handle unsubscribe operation - cancel a subscription.

    Per EXTENSION-SUBSCRIPTION.md §3.2:
    - Loads subscription from system/subscription/{id}
    - Verifies caller is the subscriber (or admin)
    - Deletes subscription entity

    Args:
        params: Unsubscribe request parameters.
        ctx: Handler context.

    Returns:
        Response dict with success status.
    """
    # Parse request
    try:
        request = UnsubscribeRequest.from_dict(params)
    except (KeyError, TypeError) as e:
        return _error_response(400, "invalid_request", f"Invalid unsubscribe request: {e}")

    subscription_id = request.subscription_id

    # Load subscription from tree
    storage_path = f"system/subscription/{subscription_id}"
    full_uri = ctx.emit_pathway.entity_tree.normalize_uri(storage_path)
    content_hash = ctx.emit_pathway.entity_tree.get(full_uri)

    if content_hash is None:
        return _error_response(404, "subscription_not_found", f"Subscription not found: {subscription_id}")

    subscription_entity = ctx.emit_pathway.content_store.get(content_hash)
    if subscription_entity is None:
        return _error_response(404, "subscription_not_found", f"Subscription entity missing: {subscription_id}")

    # Parse subscription
    try:
        subscription = SubscriptionEntity.from_dict(subscription_entity.data)
    except (KeyError, TypeError) as e:
        return _error_response(500, "invalid_subscription", f"Failed to parse subscription: {e}")

    # Verify caller is the subscriber
    # Note: caller_capability is already the .data of the capability entity
    caller_identity = ctx.caller_capability.get("grantee")
    if caller_identity is None:
        return _error_response(403, "no_identity", "Caller identity not available")

    if not hash_equals(subscription.subscriber_identity, caller_identity):
        return _error_response(403, "not_subscription_owner", "Only the subscriber can unsubscribe")

    # Delete subscription (put null per spec §3.2)
    emit_ctx = EmitContext.from_handler_grant(ctx, "unsubscribe")
    ctx.emit_pathway.delete(full_uri, emit_ctx)
    # `unsubscribe` is the end companion item 20 names for a subscription's
    # authority, so its retention of the deliver token's chain ends here.
    release_chain_proof(ctx, effect_at(ctx, "subscription", full_uri))

    return {
        "status": 200,
        "result": None,
    }


# =============================================================================
# Subscription Extension
# =============================================================================


# Per-subscription delivery queue size. When full, oldest pending notifications
# for that subscription are dropped (§5.5 gap detection covers gaps). Sized to
# absorb a few seconds of bursty publishing against a slow consumer at typical
# cross-peer delivery rates (~1000/sec) without dropping; tuneable per peer if
# saturation harnesses surface workloads that warrant a larger budget.
_DEFAULT_PER_SUBSCRIPTION_QUEUE_SIZE = 1024

# F-CIMP-2 / Class H F1b — per-subscription in-flight pipeline
# depth. With strict serial-await-per-delivery (pre-fix), throughput is bounded
# by 1/RPC_latency: at ~5ms cross-peer roundtrip, max ~200/sec per subscription.
# Workbench-go's perf-stress probe §2.2 observed Python
# delivering 6% of 1000 events in 3s under a 518/sec publish rate — the cliff
# this constant addresses. With pipelined deliveries (this default), the
# drainer dispatches up to K concurrent in-flight RPCs while preserving §5.2
# within-subscription ordering: the send order is enforced by the queue's FIFO
# drain + Connection._write_lock (single wire writer per connection); response
# order is irrelevant since responses are ack-only. The receiver observes
# deliveries in tree-change order regardless of response interleaving.
# K=16 yields ~16× the serial bound (~3200/sec at 5ms RPC) — comfortably above
# Go's 2274/sec single-spoke baseline. Tuneable per peer if a saturation
# harness surfaces a workload that warrants a different budget.
_DEFAULT_PER_SUBSCRIPTION_INFLIGHT = 16


class SubscriptionExtension(Extension):
    """Manages subscription notification delivery.

    The extension:
    1. Maintains an index of active subscriptions (internal hook on system/subscription/*)
    2. Listens to all tree changes (async subscription on *)
    3. Delivers notifications via per-subscription worker tasks (Class H F1 /
       EXTENSION-SUBSCRIPTION v3.15 §5.2): each subscription has its own
       asyncio.Queue + drainer Task. Within-subscription ordering is preserved
       (queue is FIFO; F-CIMP-2 / Class H F1b pipelines up to K deliveries
       in-flight per subscription — send order is still tree-change order
       because the drain is FIFO and Connection._write_lock serializes wire
       bytes per connection); cross-subscription parallelism is realized by
       concurrent drainer tasks whose cross-peer RPC awaits interleave on the
       event loop. This is the asyncio analog of the spec-recommended
       shard-by-subscription_id worker pool (§11.2 SHOULD) plus the per-shard
       pipelining that lifts single-sub throughput off the 1/RPC_latency
       cliff.

    Critical: Notifications use independent budget, NOT the writer's remaining budget.
    """

    def __init__(
        self,
        server_limits: SubscriptionLimits | None = None,
        *,
        per_subscription_queue_size: int = _DEFAULT_PER_SUBSCRIPTION_QUEUE_SIZE,
        per_subscription_inflight: int = _DEFAULT_PER_SUBSCRIPTION_INFLIGHT,
    ) -> None:
        """Initialize the subscription extension.

        Args:
            server_limits: Default limits applied to all subscriptions.
            per_subscription_queue_size: Max pending notifications per
                subscription before drops (§5.5 gap detection recovers).
            per_subscription_inflight: F-CIMP-2 / Class H F1b — max
                concurrent in-flight deliveries per subscription. Lifts the
                1/RPC_latency cliff while preserving §5.2 send-order via
                FIFO drain + connection write-lock.
        """
        self._index: dict[str, _SubscriptionEntry] = {}
        self._ctx: ExtensionContext | None = None
        self._server_limits = server_limits
        self._index_updater: _IndexUpdater | None = None
        self._notification_trigger: _NotificationTrigger | None = None
        # Class H F1: per-subscription delivery infrastructure. Lazily
        # populated on first matching event for a given subscription_id.
        self._delivery_queues: dict[str, asyncio.Queue[tuple[ChangeEvent, int]]] = {}
        self._delivery_workers: dict[str, asyncio.Task[None]] = {}
        self._queue_size = per_subscription_queue_size
        self._inflight = per_subscription_inflight

    @property
    def server_limits(self) -> SubscriptionLimits | None:
        """Server-enforced limits for subscriptions."""
        return self._server_limits

    def initialize(self, ctx: ExtensionContext) -> None:
        """Initialize the extension with peer context.

        Sets up:
        1. Internal hook to maintain subscription index
        2. Async listener to trigger notifications on tree changes

        Args:
            ctx: Extension context with emit_pathway.
        """
        self._ctx = ctx

        if ctx.emit_pathway is None:
            logger.warning(
                "SubscriptionExtension initialized without emit_pathway - "
                "subscriptions will not work"
            )
            return

        emit = ctx.emit_pathway

        # Load existing subscriptions from tree
        self._load_existing_subscriptions(emit)

        # Internal hook: update index on subscription changes (sync, fast)
        self._index_updater = _IndexUpdater(self)
        emit._add_internal_hook(self._index_updater, pattern="system/subscription/*", name="subscription/index-updater")

        # Async listener: trigger notifications on tree changes
        self._notification_trigger = _NotificationTrigger(self)
        emit.subscribe("*", self._notification_trigger)

    def _slot_of(self, uri: str) -> str | None:
        """The subscription id ``uri`` is the slot of, or ``None``.

        A slot is exactly one segment below ``system/subscription/`` in this
        peer's namespace (SUBSCRIPTION §1.1, §2.1). A record anywhere deeper
        was written by whoever could write that path and never went through
        §3.1.
        """
        if self._ctx is None or self._ctx.emit_pathway is None:
            return None
        prefix = self._ctx.emit_pathway.entity_tree.normalize_uri("system/subscription/")
        if not uri.startswith(prefix):
            return None
        slot = uri[len(prefix):]
        if not slot or "/" in slot:
            return None
        return slot

    @staticmethod
    def _record_at(slot: str, entity: Entity | None) -> SubscriptionEntity | None:
        """The subscription a slot's entity records, if it names that slot.

        ⛔ **The record must name its own slot** (as go built S-3): the index
        is keyed by ``data.subscription_id`` and torn down by slot, so a record
        at slot ``a`` naming ``b`` armed a second id that no delete of ``a``
        ever removed.
        """
        if entity is None or entity.type != SubscriptionEntity.TYPE:
            return None
        try:
            sub = SubscriptionEntity.from_dict(entity.data)
        except (KeyError, TypeError):
            return None
        if sub.subscription_id != slot:
            return None
        # ext binding-admits §13.1: *"A loading engine reads both, and arms no
        # subscription without them"* — no default is guessed for either, so a
        # record written before the pair existed does not re-arm; its
        # subscriber subscribes again.
        if not sub.armable():
            return None
        return sub

    def _load_existing_subscriptions(self, emit: EmitPathway) -> None:
        """Re-arm the subscriptions bound in the tree (S-3).

        Only a record at a slot (:meth:`_slot_of`) that names that slot
        (:meth:`_record_at`) is armed. Anything else under the prefix was not
        live before a restart, and arming it after one is an exfiltration
        plant by any caller who could write there.
        """
        prefix = emit.entity_tree.normalize_uri("system/subscription/")
        for uri in emit.entity_tree.list_prefix(prefix):
            slot = self._slot_of(uri)
            if slot is None:
                continue
            # R-28f-1, at load: a read that fails arms nothing and destroys
            # nothing, and it is one record's — it must not end the loop and
            # leave every later subscription unarmed with it.
            try:
                h = emit.entity_tree.get(uri)
                if h is None:
                    continue
                sub = self._record_at(slot, emit.content_store.get(h))
                refused = "not a record subscribe wrote" if sub is None else self._not_rearmable(sub)
            except Exception as exc:  # noqa: BLE001 — a failed read is no verdict
                logger.warning("Not arming the record at %s: read failed: %s", uri, exc)
                continue
            if refused is not None:
                logger.debug("Not arming the record at %s: %s", uri, refused)
                continue
            assert sub is not None
            self._index[slot] = _SubscriptionEntry(subscription=sub)
            logger.debug(f"Loaded subscription: {slot}")

    def _not_rearmable(self, sub: SubscriptionEntity) -> str | None:
        """Why a stored record may not be re-armed, or ``None`` — and on
        ``None``, ``sub.disclosure`` is the level to arm.

        ⛔ A-67 §14.1: *"the stored verdict is never authority."* A record is
        input a `put` could have written, so the engine **re-decides** from the
        stored capability, which must be held, decode, verify and be live;
        its leaf grantee equals ``subscriber_identity``; it grants
        ``subscribe`` over the stored pattern (§325's check asked again of the
        same immutable token, so true for any record `subscribe` wrote); and
        the pattern is absolute. Disclosure is re-derived under §996's bound,
        and the narrower of stored and re-derived is armed (SA-PY-136).

        Without this, a principal with `put` on a slot planted ``disclosure:
        hashes`` beside any capability hash it could name, and after a
        restart received every change under the pattern with its payload.
        """
        from entity_core.capability.builtin_scopes import subscription_serve_bound
        from entity_core.capability.checking import (
            check_path_permission,
            granter_frame_peer_id,
        )
        from entity_core.capability.standing import verify_standing_capability
        from entity_core.handlers.context import constraint_keys_declared

        if self._ctx is None or self._ctx.emit_pathway is None:
            return "no store to read it from"
        local = self._ctx.peer_id
        store = self._ctx.emit_pathway.content_store
        tree = self._ctx.emit_pathway.entity_tree

        # `subscribe` stores the effective resource target, which is
        # canonical; a peer-relative `*` would be read at load as this peer's
        # and armed as every peer's (go `1ba25560`).
        if not sub.pattern.startswith("/") or sub.pattern.startswith("//"):
            return "pattern is not absolute"
        cap = store.get(bytes(sub.subscriber_capability or b""))
        if cap is None:
            return "capability not held"
        if cap.type != "system/capability/token" or not isinstance(cap.data, dict):
            return "capability does not decode"
        refused = verify_standing_capability(
            cap.to_dict(include_hash=True),
            content_store=store, entity_tree=tree, local_peer_id=local,
        )
        if refused is not None:
            return f"capability {refused[0]}: {refused[1]}"
        if not hash_equals(cap.data.get("grantee"), sub.subscriber_identity):
            return "capability's grantee is not the subscriber"

        def _identity(h: bytes) -> dict[str, Any] | None:
            ent = store.get(bytes(h))
            return ent.to_dict() if ent is not None else None

        frame = granter_frame_peer_id(cap.data, local, _identity)
        if frame is None:
            return "capability's granter does not derive"
        # §5.6: every check below skips an entry carrying a constraint its
        # frame's handler does not declare, as `subscribe`'s own checks did.
        # ⛔ Omitted, `None` read every entry, so the re-decision admitted
        # (and disclosed at `hashes`) under an entry the dispatch skips.
        if not check_path_permission(
            cap.data, "subscribe", sub.pattern, local,
            handler_pattern="system/subscription", granter_peer_id=frame,
            declared_constraint_keys=constraint_keys_declared(
                self._ctx, "system/subscription",
            ),
        ):
            return "capability grants no subscribe over the pattern"
        tree_declared = constraint_keys_declared(self._ctx, "system/tree")
        may_get = check_path_permission(
            cap.data, "get", sub.pattern, local,
            handler_pattern="system/tree", granter_peer_id=frame,
            declared_constraint_keys=tree_declared,
        ) and check_path_permission(
            {"grants": [g.to_dict() for g in subscription_serve_bound()]},
            "get", sub.pattern, local, handler_pattern="system/tree",
            declared_constraint_keys=tree_declared,
        )
        if not may_get:
            sub.disclosure = DISCLOSURE_EVENT
        return None

    def shutdown(self) -> None:
        """Clean up extension resources."""
        if self._ctx is not None and self._ctx.emit_pathway is not None:
            emit = self._ctx.emit_pathway
            if self._index_updater is not None:
                emit._remove_internal_hook(self._index_updater)
            if self._notification_trigger is not None:
                emit.unsubscribe(self._notification_trigger)
        # Class H F1: cancel all per-subscription delivery workers. We
        # can't await here (sync method); cancellation is observed at the
        # next worker await — the event loop drains them on the next tick.
        for subscription_id in list(self._delivery_workers.keys()):
            self._drop_delivery_worker(subscription_id)
        self._index.clear()

    def get_subscription(self, subscription_id: str) -> SubscriptionEntity | None:
        """Get a subscription by ID.

        Args:
            subscription_id: The subscription ID.

        Returns:
            The subscription entity if found.
        """
        entry = self._index.get(subscription_id)
        return entry.subscription if entry else None

    def list_subscriptions(self) -> list[SubscriptionEntity]:
        """List all active subscriptions.

        Returns:
            List of subscription entities.
        """
        return [entry.subscription for entry in self._index.values()]

    def _on_subscription_change(self, event: ChangeEvent) -> None:
        """Keep the index in step with the slots (sync, must be fast).

        Called by _IndexUpdater for changes under system/subscription/*.

        ⛔ **Arms only what the subscription handler wrote** (S-3). This hook
        armed any subscription-typed entity written anywhere under the prefix
        by anyone, and mixed its keys: it deleted by slot and added by
        ``data.subscription_id``. A record is armed live only from the
        handler's own write (:func:`subscription_write_context`), at a slot,
        naming that slot; any other write to a slot **disarms** it, because
        the slot no longer holds what subscribe wrote.
        """
        slot = self._slot_of(event.uri)
        if slot is None:
            return

        sub = None
        if event.kind != ChangeKind.DELETED and _is_subscription_handler_write(event.context):
            sub = self._record_at(slot, event.entity)

        if sub is None:
            if self._index.pop(slot, None) is not None:
                logger.debug(f"Removed subscription: {slot}")
            # Class H F1: tear down the delivery worker so we don't leak a
            # task per ever-created subscription.
            self._drop_delivery_worker(slot)
            return

        self._index[slot] = _SubscriptionEntry(subscription=sub)
        logger.debug(f"Added/updated subscription: {slot}")

    async def _on_tree_change(self, event: ChangeEvent) -> None:
        """Fan tree changes out to per-subscription delivery queues.

        Called by ``_NotificationTrigger`` for every tree change. For each
        subscription whose pattern + event-type filter matches, the event is
        enqueued on the subscription's own delivery queue; a dedicated
        drainer task awaits each delivery serially (preserving §5.2
        within-subscription ordering MUST). The fan-out itself is
        non-blocking, so a slow consumer on one subscription does not back
        up deliveries to other subscriptions (Class H F1).

        Token/expiration/rate-limit checks happen in the drainer at
        delivery time so the snapshot reflects the moment of delivery, not
        the moment of fan-out — matters when queues sit briefly under burst.
        Subscription-self-change events are skipped to avoid loops with the
        internal index updater.
        """
        if "system/subscription/" in event.uri:
            return
        # ⛔ **This engine's own §4.7 markers are not deliveries.** A marker
        # is a tree write, so a subscription whose pattern covers it would be
        # notified of the failure it records — and if that delivery fails too,
        # it binds another: an unbounded loop of writes (measured on `*` with
        # a failing deliverer). go binds its markers into the location index,
        # which fires no event; this is the same property.
        if _is_engine_marker_write(event.context):
            return

        now_ms = int(time.time() * 1000)

        for subscription_id, entry in list(self._index.items()):
            # Cheap structural filters first (no I/O, no auth lookups) so
            # the drainer isn't woken for events it would never deliver.
            if not self._pattern_matches(entry.subscription.pattern, event.uri):
                continue
            if event.kind.value not in entry.subscription.events:
                continue

            queue = self._ensure_delivery_worker(subscription_id)
            if queue is None:
                continue
            try:
                queue.put_nowait((event, now_ms))
            except asyncio.QueueFull:
                # §5.5 gap detection covers this: subscribers reconcile via
                # `previous_hash` mismatch + GET. Log loud so operators can
                # diagnose chronic saturation; do not block fan-out.
                logger.warning(
                    "Class H F1: dropping notification for subscription %s "
                    "(queue full, size=%d) — gap detection (§5.5) recovers",
                    subscription_id, self._queue_size,
                )

    def _ensure_delivery_worker(
        self, subscription_id: str
    ) -> "asyncio.Queue[tuple[ChangeEvent, int]] | None":
        """Lazily spawn a per-subscription delivery worker.

        Returns the subscription's delivery queue, creating it + the drainer
        task on first call. Idempotent across calls. Returns ``None`` if the
        subscription is no longer indexed (race with deletion). The drainer
        is named so saturation probes / pprof traces can attribute work to a
        specific subscription_id.
        """
        if subscription_id not in self._index:
            return None
        queue = self._delivery_queues.get(subscription_id)
        if queue is not None:
            return queue
        queue = asyncio.Queue(maxsize=self._queue_size)
        self._delivery_queues[subscription_id] = queue
        task = asyncio.create_task(
            self._subscription_worker(subscription_id, queue),
            name=f"sub-deliver-{subscription_id}",
        )
        self._delivery_workers[subscription_id] = task
        return queue

    async def _subscription_worker(
        self,
        subscription_id: str,
        queue: "asyncio.Queue[tuple[ChangeEvent, int]]",
    ) -> None:
        """Drain one subscription's delivery queue in FIFO order with
        bounded in-flight pipelining (Class H F1 + F-CIMP-2 / F1b).

        §5.2 within-subscription ordering MUST: the drainer takes events
        off the FIFO queue in tree-change order, runs the cheap
        per-delivery preflight (expiry / rate-limit / token), then
        dispatches each delivery as an asyncio task gated by a
        per-subscription Semaphore. The semaphore is FIFO under asyncio
        (waiters wake in arrival order), so dispatch order = enqueue order
        = tree-change order. Each spawned task awaits
        ``self._deliver_notification`` which goes through
        ``Connection.execute`` — that path serializes wire bytes per
        connection via ``_write_lock``, so the bytes the receiver observes
        on the wire are in dispatch order (= tree-change order). Response
        order is irrelevant: responses are ack-only and the subscriber's
        view of "what was delivered" is fixed by what arrived on the wire.

        SYNC-CHAIN LOAD-BEARING PROPERTY (workbench-go substance-check).
        The above ordering claim is correct iff sibling
        delivery tasks reach ``Connection._write_lock.acquire()`` in
        creation order. ``asyncio.create_task`` schedules tasks FIFO on
        the ready deque, so they START running in creation order. They
        REACH the lock in creation order iff the path from task entry
        through to the lock is purely synchronous (no real-yield await).
        The current chain is sync in steady state:

          _deliver_one → _deliver_notification → await ctx.execute
            ctx.execute → await _dispatch_local_execute
              _dispatch_local_execute → if remote: await _remote_execute
                _remote_execute → await _remote_pool.get_connection
                  steady-state cache hit: returns sync (no yield)
                _remote_execute → await conn.execute
                  conn.execute → async with self._write_lock  ← FIRST YIELD

        Cold-start (first delivery to a peer) ordering is also preserved:
        the pool's ``async with self._lock`` (``remote.py:92``)
        serializes connection establishment FIFO. Tasks 2..N wait FIFO on
        the pool lock, then see the cache hit on retry. The pool's lock
        + connection's write_lock together cover establishment + steady
        state.

        ANY future refactor that introduces a real-yield await between
        ``_deliver_one`` entry and ``write_lock.acquire()`` (e.g.,
        per-call async cap resolution, async route lookup, async
        authorization side-effect, scheduling a coroutine via
        ``loop.run_in_executor``) BREAKS this ordering and MUST add an
        explicit per-subscription send-order serialization (the cleanest
        shape is a per-sub ``dispatch_lock`` held across the new yield
        and released after ``write_lock.acquire`` returns, so the in-flight
        pipeline only opens AFTER send order is committed). The
        ``test_dispatch_order_under_randomized_completion`` test in
        ``test_subscription_delivery_class_h.py`` is the regression
        backstop — it injects randomized completion latency so the chain
        is exercised under reorder pressure.

        Pre-F-CIMP-2 (Stage 5 F1) shape: the drainer awaited each
        ``_deliver_notification`` before pulling the next event, so
        throughput was bounded by 1/RPC_latency (~200/sec at 5ms cross-
        peer roundtrip). Workbench-go's perf-stress probe §2.2 observed
        Python delivering 6%/1000 events under a
        518/sec publish rate as a direct consequence. With pipelining,
        K=16 concurrent in-flight deliveries lift throughput to ~16× the
        serial bound (~3200/sec at 5ms RPC).

        The worker exits on terminal subscription state (expired /
        token-expired / removed); ``_drop_delivery_worker`` cleans the
        bookkeeping. Cancellation (shutdown) is observed at the next await.
        In-flight tasks are tracked in ``inflight`` so shutdown can drain
        cleanly without leaking pending RPCs.
        """
        inflight: set[asyncio.Task[None]] = set()
        sem = asyncio.Semaphore(self._inflight)

        async def _deliver_one(
            entry_snap: "_SubscriptionEntry",
            event_snap: ChangeEvent,
            now_ms_snap: int,
        ) -> None:
            """Run one delivery + release the inflight permit on completion.

            Exceptions are swallowed + logged here so one failed delivery
            (timeout, peer down, capability rejection) cannot kill the
            drainer or starve the pipeline.
            """
            try:
                await self._deliver_notification(entry_snap, event_snap, now_ms_snap)
            except Exception:  # noqa: BLE001
                logger.exception(
                    "Class H F1: delivery raised for subscription %s; "
                    "pipeline continues",
                    subscription_id,
                )
            finally:
                sem.release()

        try:
            while True:
                event, _observed_now_ms = await queue.get()
                entry = self._index.get(subscription_id)
                if entry is None:
                    break
                now_ms = int(time.time() * 1000)
                # ⚠ Every terminal failure below binds §4.7's `lost` marker:
                # *"limit-exceeded suppression, transport failure, or
                # capability rejection — the subscription engine MUST bind a
                # `lost` marker"*. It bound none of them until 2026-11-24.
                chain_id = event.context.chain_id
                limit = entry.limit_reached(now_ms)
                if limit is not None:
                    self._bind_delivery_lost_marker(
                        entry.subscription, event, limit, 429, chain_id,
                    )
                    await self._terminate_subscription(
                        subscription_id, "limits_exceeded"
                    )
                    break
                if not entry.check_rate_limit(now_ms):
                    logger.debug(
                        "Rate limited notification for subscription %s",
                        subscription_id,
                    )
                    self._bind_delivery_lost_marker(
                        entry.subscription, event, "rate_limited", 429, chain_id,
                    )
                    continue
                if not await self._validate_deliver_token(
                    entry.subscription.deliver_token
                ):
                    self._bind_delivery_lost_marker(
                        entry.subscription, event, "capability_expired", 403,
                        chain_id,
                    )
                    await self._terminate_subscription(
                        subscription_id, "token_expired"
                    )
                    break
                # ⛔ Delivery-time liveness (ext binding-admits §13.1): the
                # capability the disclosure verdict was reached under must
                # still be live when each notification — and any body with it
                # — leaves. One that is not ends the subscription, as
                # unsubscribe would. Synchronous, and before the task is
                # created, so the send-order chain `_deliver_one` documents
                # gains no yield.
                not_live = self._subscriber_not_live(entry.subscription)
                if not_live is not None and _liveness_unanswered(not_live):
                    # ⛔ R-28f-1 (arch `-30-n` §1 item 1; binding-admits §18,
                    # Amendment 5): **only a verdict ends a subscription.** A
                    # check that could not be completed is no answer about the
                    # capability — withhold THIS notification, payload
                    # included, bind `lost` with `storage_error`, and keep the
                    # subscription; the next delivery checks again. It ended
                    # the subscription here, which reads a store failure as a
                    # refusal (the mirror of core §5.1's *"never read as a
                    # marker that is absent"*).
                    logger.warning(
                        "Subscription %s: liveness not decided (%s); withheld",
                        subscription_id, not_live,
                    )
                    self._bind_delivery_lost_marker(
                        entry.subscription, event, "storage_error", 500, chain_id,
                    )
                    continue
                if not_live is not None:
                    logger.info(
                        "Subscription %s: subscriber capability not live (%s)",
                        subscription_id, not_live,
                    )
                    # A liveness end is a capability rejection (§4.7), its
                    # {reason} the code the failed check answers (A-67 §14.1,
                    # as go binds it).
                    self._bind_delivery_lost_marker(
                        entry.subscription, event, _liveness_code(not_live), 403,
                        chain_id,
                    )
                    await self._terminate_subscription(
                        subscription_id, "subscriber_capability_not_live"
                    )
                    break

                # F-CIMP-2 / F1b: bound the in-flight pipeline. Semaphore
                # acquire is FIFO; combined with the FIFO queue drain and
                # the connection's _write_lock, send order on the wire
                # matches tree-change order — §5.2 preserved.
                await sem.acquire()
                task = asyncio.create_task(
                    _deliver_one(entry, event, now_ms),
                    name=f"sub-deliver-task-{subscription_id}",
                )
                inflight.add(task)
                task.add_done_callback(inflight.discard)
        except asyncio.CancelledError:
            pass
        finally:
            # On exit (terminal state or shutdown), await any pending
            # in-flight tasks so the pipeline drains cleanly. Cancellation
            # of the worker propagates to in-flight only if the harness
            # cancels them externally — we don't cancel here because the
            # spec says deliveries already in-flight should complete.
            if inflight:
                await asyncio.gather(*inflight, return_exceptions=True)

    def _drop_delivery_worker(self, subscription_id: str) -> None:
        """Cancel + drop a subscription's delivery worker (best effort).

        Safe to call from sync contexts (internal hook, shutdown):
        ``task.cancel()`` only sets a flag — the worker observes it at its
        next await. No awaiting here.
        """
        task = self._delivery_workers.pop(subscription_id, None)
        if task is not None and not task.done():
            task.cancel()
        self._delivery_queues.pop(subscription_id, None)

    def _pattern_matches(self, pattern: str, uri: str) -> bool:
        """Does a subscription pattern match an absolute path? §5.4's matcher.

        ⛔ **SUBSCRIPTION §4.3: *"Subscription patterns use the same matching
        rules as capability patterns (ENTITY-CORE-PROTOCOL.md §5.4)"*** — so
        this is the core matcher over both sides canonicalized, not a copy of
        it (go's G-3). The copy that stood here differed three ways, and each
        was a delivery the authorization never decided:

        - no ``/*/`` arm — a ``/*/data/*`` subscription was admitted and
          matched nothing;
        - a **node arm** (``uri == prefix[:-1]``) — ``/{P}/secret/*`` also
          matched ``/{P}/secret``, which §5.4 keeps disjoint from it, so a
          grant excluding the node admitted the subscription (-M M3) and the
          node was delivered;
        - bare ``*`` matched every namespace, where authorization read it as
          ``/{local}/*``.

        ⚠ **Rides with -M, never alone** (-M §7): reading ``/*/`` here while
        ``patterns_overlap`` could not starts delivering through an exclude
        the subscribe-time check skipped.
        """
        if self._ctx is None:
            return False
        local = self._ctx.peer_id
        return matches_pattern(canonicalize(pattern, local), canonicalize(uri, local))

    def _subscriber_not_live(self, sub: SubscriptionEntity) -> str | None:
        """Why the subscription's stored capability is not live, or ``None``.

        §13.1: *"at each delivery the engine checks that the stored capability
        is still live (not revoked, not expired, its record held under -K)."*
        Read here as: held, its chain resolves from this peer's store, every
        link temporally valid now (S-8), no link revoked (S-7), and the
        chain's root bound in its issuance record (-K K2).

        ⛔ **A read that fails is not live** — never *"not revoked"* or
        *"held"* (core -K DRAFT 3 §3.3). **Nor is it a verdict**: the caller
        withholds on it and keeps the subscription (:func:`_liveness_unanswered`,
        R-28f-1). Every read below raises on a store failure rather than
        answering, so a failure reaches the ``read failed`` arm and never reads
        as *"not held"* or *"revoked"*.
        """
        from entity_core.capability.record_lifetime import stored_token_not_live

        if not sub.armable():
            return "no stored disclosure verdict or capability"
        if self._ctx is None or self._ctx.emit_pathway is None:
            return "no store to read it from"
        # ⛔ Core `-H` Amendment 2: every link a `system/capability/token`,
        # read here too — this read the chain by field and tested no type.
        try:
            return stored_token_not_live(
                bytes(sub.subscriber_capability),
                self._ctx.emit_pathway.entity_tree,
                self._ctx.emit_pathway.content_store,
                now_ms=int(time.time() * 1000),
            )
        except Exception as exc:  # noqa: BLE001 — a failed read is not live
            return f"read failed: {exc}"

    async def _validate_deliver_token(self, token_hash: Hash) -> bool:
        """Validate that a deliver token is still valid.

        Args:
            token_hash: Hash of the capability token.

        Returns:
            True if token exists and is not expired.
        """
        if self._ctx is None or self._ctx.emit_pathway is None:
            return False

        entity = self._ctx.emit_pathway.content_store.get(token_hash)
        if entity is None:
            return False

        # Check expiration
        expires_at = entity.data.get("expires_at")
        if expires_at is not None:
            now_ms = int(time.time() * 1000)
            if now_ms >= expires_at:
                return False

        return True

    async def _deliver_notification(
        self,
        entry: _SubscriptionEntry,
        event: ChangeEvent,
        now_ms: int,
    ) -> None:
        """Deliver a notification for a change event via inbox (v7.8).

        Per EXTENSION-SUBSCRIPTION v3.3:
        - Notifications delivered via inbox receive operation (not direct callback)
        - Uses independent notification budget (not writer's budget)
        - Constructs InboxNotification with subscription_id, event, uri, hash
        - Notification bounds inherit cascade_depth from emission context (G-3)

        Args:
            entry: Subscription entry.
            event: The change event.
            now_ms: Current time in milliseconds.
        """
        sub = entry.subscription

        # ⛔ Each field reaches only a subscriber whose capability would reveal
        # it, as decided at subscribe (ext binding-admits §13.1): the hashes
        # with `get`, the uri with `list` or `get`, otherwise subscription_id
        # and event alone. A level this engine does not know discloses
        # nothing beyond the event. A `uri` is a path name, and under a
        # content namespace or a signature slot the leaf IS a hash.
        notification = InboxNotification(
            subscription_id=sub.subscription_id,
            event=event.kind.value,
        )
        if sub.disclosure == DISCLOSURE_HASHES:
            notification.uri = event.uri
            notification.hash = event.hash
            notification.previous_hash = event.previous_hash

        # include_payload (EXTENSION-SUBSCRIPTION §2.2/§4.2): when the
        # subscription opted in (and passed the §2.3 read-auth check at
        # subscribe time), the changed entity rides with the notification so
        # the receiver applies it without a follow-up GET. Removed events
        # (hash absent) bundle nothing. Source-side resolution failure MUST be
        # hash-only + debug-log, never fail-stop.
        #
        # The bundled entity rides in the delivery's request-side `included`
        # map (V7 §3.3 v7.51), threaded through the dispatch surface so the
        # subscriber's continuation can `deref_included` it (a pure transform
        # reads the map, not the store). Removed events bundle nothing.
        #
        # The body names more than the hash does, so it rides only a
        # subscription that discloses hashes (§13.1).
        payload_included: dict[bytes, dict[str, Any]] | None = None
        if (
            sub.include_payload
            and sub.disclosure == DISCLOSURE_HASHES
            and event.hash is not None
        ):
            cs = self._ctx.emit_pathway.content_store if self._ctx else None
            changed = cs.get(event.hash) if cs is not None else None
            if changed is not None:
                payload_included = {event.hash: changed.to_dict()}
            else:
                logger.debug(
                    "[subscription] include_payload: changed entity %s "
                    "unresolved at delivery; falling back to hash-only "
                    "notification (sub=%s)",
                    event.hash.hex()[:16] if event.hash else "?",
                    sub.subscription_id,
                )

        # Record notification
        entry.record_notification(now_ms)

        # Dispatch notification via execute (if available)
        # V7.8: Uses inbox handler receive operation
        if self._ctx is not None and self._ctx.execute is not None:
            # ⛔ **Under the deliver token, wherever the inbox is**
            # (deliver-token DRAFT 2 §2.4, §4.2's one path). A local inbox is
            # judged by this peer's dispatch chain against the token — chain,
            # root, validity, revocation, and what it covers in its granter's
            # frame — and a remote one by its own peer. This handler's own
            # grant (`receive`, any handler) is only the ceiling on what may
            # be sent (§6.8).
            #
            # ⛔ **Until DRAFT 2 a delivery presented a full-access grant of
            # this peer's, with the operation the subscriber chose**
            # (SA-PY-142): a local `deliver_to` reached any handler on this
            # peer, and a remote one rode the connection's grant, so the token
            # was stored and never sent.
            token = (
                self._ctx.emit_pathway.content_store.get(bytes(sub.deliver_token))
                if self._ctx.emit_pathway is not None else None
            )
            if token is None:
                logger.warning(
                    "Subscription %s: deliver token not held; nothing is "
                    "delivered under another authority", sub.subscription_id,
                )
                self._bind_delivery_lost_marker(
                    sub, event, "capability_denied", 403, event.context.chain_id,
                )
                return
            try:
                # Create notification entity with v7.8 inbox type
                notification_entity = Entity(
                    type=InboxNotification.TYPE,
                    data=notification.to_dict(),
                )

                # G-3: Build notification bounds with cascade_depth from emission
                # context. Per EXTENSION-SUBSCRIPTION §4.5: notification bounds
                # inherit cascade_depth so receiving peers can continue tracking.
                from entity_core.protocol.bounds import Bounds
                notification_budget = sub.limits.notification_budget if sub.limits else None
                notification_bounds = Bounds(
                    budget=notification_budget,
                    chain_id=event.context.chain_id,
                    parent_chain_id=event.context.parent_chain_id,
                    cascade_depth=event.cascade_depth,
                )

                # V7.8: Deliver to inbox via receive operation
                # Uses independent budget per spec (not writer's budget)
                # Per EXTENSION-SUBSCRIPTION §4.2: resource target is deliver_uri
                # without suffix — inbox handler uses it to locate continuations
                result = await self._ctx.execute(
                    sub.deliver_uri,
                    sub.deliver_operation,
                    notification_entity.to_dict(),
                    resource_targets=[sub.deliver_uri],
                    bounds=notification_bounds,
                    included=payload_included,
                    presenting=token.to_dict(include_hash=True),
                    ceiling_pattern=SUBSCRIPTION_HANDLER_PATTERN,
                )
                if not result.ok:
                    # F-CIMP-2 regression diag — workbench-go
                    # round 2 observed wb-go-side returns 307-byte error
                    # responses on every K=16 concurrent dispatch under
                    # real cross-impl burst, but Python swallowed status.
                    # Status + result-shape are first-pass essentials for
                    # framework-vs-user-handler attribution; result body
                    # often carries the error code + detail.
                    result_payload = getattr(result, "result", None)
                    result_summary: str
                    if isinstance(result_payload, dict):
                        # Trim large bundles; just show shape + error code
                        # if the response is a `system/protocol/error`.
                        data = result_payload.get("data") if isinstance(
                            result_payload.get("data"), dict
                        ) else None
                        if isinstance(data, dict):
                            result_summary = (
                                f"type={result_payload.get('type')!r} "
                                f"code={data.get('code')!r} "
                                f"message={data.get('message')!r}"
                            )
                        else:
                            result_summary = (
                                f"type={result_payload.get('type')!r} "
                                f"data_keys={list(result_payload.get('data', {}).keys()) if isinstance(result_payload.get('data'), dict) else type(result_payload.get('data')).__name__}"
                            )
                    else:
                        result_summary = f"<no result body, type={type(result_payload).__name__}>"
                    logger.warning(
                        f"Notification delivery failed for subscription "
                        f"{sub.subscription_id}: status={getattr(result, 'status', '?')} "
                        f"error={result.error!r} {result_summary} "
                        f"deliver_uri={sub.deliver_uri!r} "
                        f"deliver_op={sub.deliver_operation!r}"
                    )
                    # WB-27 / v1.20 §3.10.2 sender-side mirror: when the
                    # cap-rejected response carries `rejected_marker` per
                    # §3.10.4, bind the matching `lost/capability_denied`
                    # marker so cross-peer audit walkers can follow the
                    # pair from either side. {reason} = `capability_denied`
                    # (same code both sides; kind tells you which side
                    # observed it). Best-effort: any failure to bind is
                    # logged via F11 surface, never affects subscription
                    # lifecycle.
                    # ⭐ **A refused delivery binds §4.7's `lost` marker**,
                    # its {reason} the refusal's code: a LOCAL arrival this
                    # peer refused (DRAFT 2 §4: *"refused on local arrival,
                    # and a `lost` marker"*), the outbound gate, transport,
                    # or the inbox's peer. When that peer's 403 names its
                    # `rejected_marker`, the marker mirrors it (§3.10.4).
                    self._bind_refused_delivery(sub, event, result, notification_bounds)
            except Exception as e:
                logger.error(
                    f"Error delivering notification for subscription "
                    f"{sub.subscription_id}: {e}"
                )
                # A delivery that raised did not happen: transport, §4.7.
                self._bind_delivery_lost_marker(
                    sub, event, "bad_gateway", 502, event.context.chain_id,
                )
        else:
            logger.debug(
                f"Notification not delivered (no execute): {sub.subscription_id}"
            )

    def _bind_refused_delivery(
        self,
        sub: SubscriptionEntity,
        event: ChangeEvent,
        result: Any,
        notification_bounds: Any,
    ) -> None:
        """Bind the §4.7 ``lost`` marker for a refused delivery.

        {reason} is the refusal's code, else ``bad_gateway`` for a 502 (Y-1's
        default) and ``capability_denied`` otherwise. A 403 carrying the
        receiver's ``rejected_marker`` (§3.10.4) is mirrored: the marker names
        it, so a walker follows the pair from either side.
        """
        status = getattr(result, "status", 0) or 0
        code = getattr(result, "code", None)
        result_payload = getattr(result, "result", None)
        rejected_marker_hash: bytes | None = None
        if isinstance(result_payload, dict):
            val = result_payload.get("rejected_marker")
            if isinstance(val, (bytes, bytearray)) and val:
                rejected_marker_hash = bytes(val)
            data = result_payload.get("data")
            if not code and isinstance(data, dict):
                code = data.get("code")
        if not code:
            code = "bad_gateway" if status == 502 else "capability_denied"
        self._bind_delivery_lost_marker(
            sub, event, str(code), status or 403,
            getattr(notification_bounds, "chain_id", None),
            rejected_marker_hash=rejected_marker_hash,
        )

    def _bind_delivery_lost_marker(
        self,
        sub: SubscriptionEntity,
        event: ChangeEvent,
        code: str,
        status: int,
        chain_id: str | None,
        *,
        rejected_marker_hash: bytes | None = None,
    ) -> None:
        """Bind §4.7's ``lost`` marker for one delivery that did not happen,
        its step the subscription id:
        ``system/runtime/chain-errors/lost/{chain_id}/{subscription_id}/{reason}/…``.
        Best-effort: a failure to bind is logged by the binder (F11) and never
        affects the subscription."""
        if self._ctx is None or self._ctx.emit_pathway is None:
            return
        # Defer import — subscription module loads before continuation
        # in package init order.
        from entity_handlers.continuation import _bind_lost_marker

        # Given an `emit_ctx`, `_bind_lost_marker` reads only emit_pathway,
        # chain_id and request_id from its context.
        request_id = sub.subscription_id  # the chain-step identity for delivery

        # The engine is SUBSCRIPTION's own code: the marker is written under
        # SUBSCRIPTION's grant (core -C Am. 8 §14), never as the peer.
        pathway = own_code_pathway(self._ctx.emit_pathway, SUBSCRIPTION_HANDLER_PATTERN)

        class _Shim:
            emit_pathway = pathway

        shim = _Shim()
        shim.chain_id = chain_id or "unknown"  # type: ignore[attr-defined]
        shim.request_id = request_id  # type: ignore[attr-defined]
        _bind_lost_marker(
            shim,  # type: ignore[arg-type]
            code=code,
            status=status,
            request_id=request_id,
            # ⛔ The engine is not a handler, so it says whose write this is.
            # Without it the binder built a handler context from the shim,
            # which raised, and every `lost` marker this engine ever bound —
            # the sender-side rejected mirror included — was logged and lost.
            emit_ctx=_engine_marker_write_context(self._ctx.peer_id),
            target_uri=sub.deliver_uri,
            target_peer_id=getattr(sub, "subscriber_peer_id", None),
            rejected_marker_hash=rejected_marker_hash,
            extra_body={
                "subscription_id": sub.subscription_id,
                "event_uri": event.uri,
            },
        )

    async def _terminate_subscription(
        self, subscription_id: str, reason: str
    ) -> None:
        """Terminate a subscription.

        Args:
            subscription_id: The subscription to terminate.
            reason: Why the subscription is being terminated.
        """
        logger.info(f"Terminating subscription {subscription_id}: {reason}")

        # Remove from index
        if subscription_id in self._index:
            del self._index[subscription_id]

        # Class H F1: drop the delivery worker (the caller is typically the
        # worker itself; ``cancel()`` after we return is observed as a no-op
        # because the worker has already ``return``ed).
        self._drop_delivery_worker(subscription_id)

        # Delete from tree
        if self._ctx is not None and self._ctx.emit_pathway is not None:
            uri = self._ctx.emit_pathway.entity_tree.normalize_uri(
                f"system/subscription/{subscription_id}"
            )
            ctx = EmitContext.protocol(author=self._ctx.peer_id)
            # SUBSCRIPTION's own code (core -C Am. 8 §14).
            own_code_pathway(
                self._ctx.emit_pathway, SUBSCRIPTION_HANDLER_PATTERN,
            ).delete(uri, ctx)


def _liveness_unanswered(not_live: str) -> bool:
    """The §13.1 check could not be completed: a read it needs failed, or
    there is no store to read. No answer about the capability, so it ends
    nothing (R-28f-1)."""
    return not_live.startswith("read failed") or not_live == "no store to read it from"


def _liveness_code(not_live: str) -> str:
    """The wire code of the §13.1 liveness check that failed, as the
    {reason} of the `lost` marker a liveness end binds (A-67 §14.1)."""
    if not_live == "revoked":
        return "capability_revoked"
    if not_live.startswith("a link is"):
        if "not yet" in not_live or "not_yet" in not_live:
            return "capability_not_yet_valid"
        # An empty interval never begins, so it is expired (go's
        # `validity_empty_interval_expired`).
        if "expired" in not_live or "empty_interval" in not_live:
            return "capability_expired"
    if not_live.startswith("read failed"):
        return "storage_error"
    return "capability_denied"


class _IndexUpdater(InternalHook):
    """Internal hook to maintain subscription index."""

    def __init__(self, extension: SubscriptionExtension) -> None:
        self._extension = extension

    def on_change_sync(self, event: ChangeEvent) -> None:
        """Handle subscription entity changes synchronously."""
        self._extension._on_subscription_change(event)


class _NotificationTrigger(AsyncChangeListener):
    """Async listener to trigger notifications on tree changes."""

    def __init__(self, extension: SubscriptionExtension) -> None:
        self._extension = extension

    async def on_change(self, event: ChangeEvent) -> None:
        """Handle tree changes and deliver notifications."""
        await self._extension._on_tree_change(event)
