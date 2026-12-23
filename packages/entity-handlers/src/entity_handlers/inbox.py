"""Inbox handler for async result delivery (v7.8).

The inbox handler receives async operation results and subscription
notifications at inbox URIs. Results are stored in the entity tree
for later retrieval. Supports continuation advancement when a
continuation entity exists at the inbox path.

Pattern: system/inbox/*
Operations: receive

The single `receive` operation accepts any entity type. The entity's
type carries semantic information:
- system/inbox/delivery: Async operation results
- system/subscription/notification: Subscription notifications (SUBSCRIPTION-owned)

Example inbox URI: entity://peer/system/inbox/my-request

V7.8 changes from callback handler:
- Renamed pattern: system/callback -> system/inbox
- Renamed operation: deliver -> receive
- Write-ahead processing: stores delivery before processing
- Continuation integration: checks for continuation at inbox path
"""

from __future__ import annotations

import logging
import time
import uuid
from typing import Any

from entity_core.capability.grant import Grant, create_capability_token
from entity_core.capability.token import DelegationCaveats
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_handlers._common import (
    refuse_an_emptied_resource as _refuse_an_emptied_resource,
)
from entity_core.protocol.delivery import InboxDelivery, InboxNotification, DeliverySpec
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext

logger = logging.getLogger(__name__)

INBOX_HANDLER_PATTERN = "system/inbox"

#: EXTENSION-INBOX §2.4 — a signed request delivered by a party other than its
#: author; executed only by carried admission (§3.2a).
CARRIED_TYPE = "system/inbox/carried"
#: EXTENSION-RELAY §3.1.1's terminal-hop form: the inner envelope, rooted at a
#: `system/inbox/carried`, deposited as the receive's content.
ENVELOPE_TYPE = "system/envelope"
#: What `receive` answers with. EXTENSION-INBOX §3.1 declares `receive` with
#: an `input_type` and no `output_type`, and §3.2 answers `{status: 200}`, so
#: there is no `-result` type to answer: the map rides untyped, as
#: CONTINUATION's `advance` does. This was `system/inbox/receive-result`,
#: which no spec defines.
RECEIVE_ANSWER_TYPE = "primitive/any"


async def _advance_continuation_if_present(
    continuation_path: str,
    advance_params: dict[str, Any],
    ctx: HandlerContext,
):
    """If a continuation is bound at ``continuation_path``, dispatch
    ``system/continuation/advance`` with ``advance_params`` and return
    the ExecuteResult. Returns ``None`` when no continuation exists or
    the entity at that path is the wrong type.

    Per EXTENSION-INBOX §3.2 continuation integration applies to every
    receive invocation, not only structured deliveries. Notifications
    that land on an inbox with a registered continuation MUST advance
    it (reference: the inbox notification-skips-advance regression).
    """
    tree = ctx.emit_pathway.entity_tree
    continuation_hash = tree.get(tree.normalize_uri(continuation_path))
    if not continuation_hash:
        return None

    continuation_entity = ctx.emit_pathway.content_store.get(continuation_hash)
    if continuation_entity is None or continuation_entity.type not in (
        "system/continuation",
        "system/continuation/join",
    ):
        return None

    try:
        return await ctx.execute(
            "system/continuation",
            "advance",
            advance_params,
            resource_targets=[continuation_path],
            # PROPOSAL-CONTINUATION-STANDING-MODEL §3 (arch ruling, MUST): this
            # advance is a REACTIVE trigger — the inbox delivery mechanism is
            # advancing the continuation as a consequence of a delivered event.
            # Declared explicitly (the standing-model O1 signal, mirroring Go's
            # WithReactiveTrigger) so the continuation advances under its OWN
            # dispatch_capability, gated by delivery-reachability (the inbound
            # `receive` already enforced its own path check to land here), and
            # MUST NOT require the delivering caller to hold advance-cap on the
            # continuation's path. Cross-peer this is what lets peer A trigger a
            # continuation resident on B without holding rights over B's own
            # continuation state (the Q2 return-leg defect).
            reactive_trigger=True,
        )
    except Exception as e:
        logger.warning(
            "Error advancing continuation at %s: %s", continuation_path, e
        )
        return None


def _resolve_inbox_target(path: str, ctx: HandlerContext) -> str:
    """Resolve the absolute (peer-relative) tree path where the delivery is
    stored / where the bound continuation is looked up.

    V7 §1.4/§5.2: ``resource_targets`` is authoritative for the resource
    path; the URI only identifies the handler. The resource target IS the
    storage location — `receive` stores at ``{target}/{id}`` (matching the
    Go reference). It is NOT re-nested under ``system/inbox/``; callers
    that want the mailbox simply target ``system/inbox/{sub}`` and get
    ``system/inbox/{sub}/{id}`` (identical to the prior behavior). An
    arbitrary resource (e.g. a path produced by transform_ops /
    resource_extract per EXTENSION-CONTINUATION §2.2) stores there
    directly, observable at that path — the prior code force-prefixed
    ``system/inbox/`` and double-nested it, which made it invisible to a
    readback at the resource path (cross-impl divergence vs Go).

    The URI-derived form remains a fallback for legacy callers that encode
    the subpath in the handler URI itself
    (``entity://{peer}/system/inbox/{sub}``).

    Reference: the inbox-path-from-resource-target regression;
    GoValidator continuations/transform_ops_apply.
    """
    # ⛔ **Normalize once, and keep a path outside this namespace ABSOLUTE.**
    # This stripped the leading `/` (`/{X}/…` → `{X}/…`, and the handler path
    # `/{self}/system/inbox/…` → `{self}/system/inbox/…`) and leaned on
    # `normalize_uri` decoding a peer-id-shaped first segment back into a
    # namespace. Cut D item D-5 removes that guess (a path is absolute iff it
    # begins with `/`), and the stripped forms then land under
    # `/{self}/{X}/…` and `/{self}/{self}/…` — not where the dispatcher
    # authorized the write.
    uri = ctx.resource_targets[0] if ctx.resource_targets else path
    full = ctx.emit_pathway.entity_tree.normalize_uri(uri)
    local_prefix = f"/{ctx.local_peer_id}/"
    if full.startswith(local_prefix):
        bare = full[len(local_prefix):].strip("/")
    else:
        bare = full.rstrip("/")
    # Preserve the legacy default-mailbox mapping: a bare `system/inbox`
    # (no subpath) historically stored under `system/inbox/default`.
    if bare in ("", "system/inbox"):
        bare = "system/inbox/default"
    return bare


async def inbox_handler(
    path: str,
    operation: str,
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Handle inbox receive operation.

    Inbox endpoints receive async results and subscription notifications,
    storing them in the tree for later retrieval.

    Per EXTENSION-INBOX v5.0:
    - Single `receive` operation accepts any entity type
    - Entity type carries semantics (delivery vs notification)
    - Write-ahead: Store in tree BEFORE processing
    - Continuation check: If continuation exists at inbox path, advance it
    - If no continuation: delivery persists in tree (mailbox)

    Args:
        path: The full path (including system/inbox/ prefix).
        operation: The operation (must be "receive").
        params: Operation parameters (any entity).
        ctx: Handler context.

    Returns:
        Response dict with status and result.
    """
    # §3.2a: a carried request is executed only by carried admission — it is
    # never filed as content. Judged on the params ENTITY's type, which the
    # `data` extraction below discards.
    if (
        operation == "receive"
        and isinstance(params, dict)
        and params.get("type") in (CARRIED_TYPE, ENVELOPE_TYPE)
    ):
        from entity_handlers.inbox_carried import admit_carried

        return await admit_carried(params, ctx)

    # Extract params data (params is a full entity per spec)
    params_data = params.get("data", params) if isinstance(params, dict) else {}

    # The message is stored as the entity it arrived as (§3.2 step 1): its
    # type carries its meaning (§3.1), so it is never re-wrapped.
    message_type = params.get("type") if isinstance(params, dict) else None

    # §3.1 / §7.2: `receive` is the one operation. `deliver`, its pre-v7.8
    # name, is not an alias: no spec defines it.
    if operation == "receive":
        return await _handle_receive(path, params_data, ctx, message_type)
    else:
        return {
            "status": 501,
            "result": {
                "type": "system/protocol/error",
                "data": {
                    "code": "unsupported_operation",
                    "message": f"Inbox handler does not support operation: {operation}",
                },
            },
        }


async def _handle_receive(
    path: str,
    params: dict[str, Any],
    ctx: HandlerContext,
    message_type: str | None = None,
) -> dict[str, Any]:
    """Handle receive operation - store async result with write-ahead.

    Write-ahead processing (EXTENSION-INBOX v5.0 §3):
    1. Store delivery in tree at system/inbox/{path}/{request_id}
    2. Check for continuation entity at inbox path
    3. If continuation exists: delegate to continuation advance operation
    4. If no continuation: delivery persists (mailbox mode)

    Per INBOX §3.1: The receive operation accepts ANY entity as params.
    If params match InboxDelivery format, extract fields. If params match
    InboxNotification format (subscription notification), delegate to notify.
    Otherwise treat the entire params as the message to store.

    Args:
        path: The inbox path (e.g., "system/inbox/my-request").
        params: Delivery parameters (any entity).
        ctx: Handler context.

    Returns:
        Response dict with status and result.
    """
    # Check if this is a subscription notification (has subscription_id field).
    # Notifications are stored as raw notification entities (not wrapped in
    # InboxDelivery) so the validator can read them back with the correct type.
    if "subscription_id" in params:
        return await _handle_notification(path, params, ctx)

    # §3.2: a `system/inbox/delivery` advances a continuation with its
    # `result` and `status`; any other message with its whole `data`, at 200.
    # An untyped message is read as a delivery when it has a delivery's shape.
    delivery = None
    if message_type in (None, InboxDelivery.TYPE):
        try:
            delivery = InboxDelivery.from_dict(params)
        except (KeyError, TypeError):
            delivery = None
    if delivery is not None:
        original_request_id = delivery.original_request_id
        delivery_status = delivery.status
        delivery_result = delivery.result
    else:
        original_request_id = str(uuid.uuid4())
        delivery_status = 200
        delivery_result = params

    # §3.3 (0.8.2.24 N6): a `resource` PRESENT whose effective list is empty
    # is not the absent case. `_resolve_inbox_target` falls back to the
    # handler-URI subpath, so an emptied resource would silently store the
    # delivery at the mailbox root the URI names rather than at the target
    # the caller asked for and then excluded.
    emptied = _refuse_an_emptied_resource(
        ctx, "this inbox operation takes the inbox path from the resource target",
    )
    if emptied is not None:
        return emptied

    inbox_target = _resolve_inbox_target(path, ctx)

    # G-3: Read cascade_depth from incoming bounds for cross-peer propagation.
    # Per SYSTEM-COMPOSITION §3.4: receiving peer uses bounds.cascade_depth
    # as initial cascade depth for resulting tree writes.
    if ctx.bounds and ctx.bounds.cascade_depth is not None:
        ctx.emit_pathway._cascade_depth = max(
            ctx.emit_pathway._cascade_depth, ctx.bounds.cascade_depth
        )

    # Step 1: Write-ahead - store delivery at the resource target itself
    # (NOT re-nested under system/inbox/; see _resolve_inbox_target).
    storage_path = f"{inbox_target}/{original_request_id}"
    full_uri = ctx.emit_pathway.entity_tree.normalize_uri(storage_path)

    # §3.2 step 1: store the message entity as it arrived. A delivery keeps
    # its own data, unknown members included; any other message keeps its
    # type and data. It was re-wrapped as a `system/inbox/delivery`, so a
    # message's reader found a delivery holding it instead of the message.
    if delivery is not None:
        delivery_entity = Entity(type=InboxDelivery.TYPE, data=params)
    else:
        delivery_entity = Entity(type=message_type or "primitive/any", data=params)

    # Store via emit pathway (handler-authorized: inbox manages system/inbox/*)
    emit_ctx = EmitContext.from_handler_grant(ctx, "receive")
    content_hash = ctx.emit_pathway.emit(full_uri, delivery_entity, emit_ctx).hash

    # Step 2-3: Per EXTENSION-INBOX §3.2, delegate to continuation advance
    # when one is registered at the (resource-target) inbox path.
    continuation_path = inbox_target
    advance_result = await _advance_continuation_if_present(
        continuation_path,
        {"result": delivery_result, "status": delivery_status or 200},
        ctx,
    )
    if advance_result is not None:
        if advance_result.ok:
            # Step 4: Clean up stored delivery on success (§3.2 step 5)
            ctx.emit_pathway.delete(full_uri, emit_ctx)
            return {
                "status": 200,
                "result": {
                    "type": RECEIVE_ANSWER_TYPE,
                    "data": {
                        "stored_at": storage_path,
                        "hash": content_hash,
                        "continuation_advanced": True,
                        "continuation_path": continuation_path,
                        "cleaned_up": True,
                    },
                },
            }
        logger.warning(
            "Continuation advance failed: %s", advance_result.error
        )

    # Step 3b: No continuation or continuation failed - mailbox mode
    return {
        "status": 200,
        "result": {
            "type": RECEIVE_ANSWER_TYPE,
            "data": {
                "stored_at": storage_path,
                "hash": content_hash,
            },
        },
    }


async def _handle_notification(
    path: str,
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Store a subscription notification.

    Called internally from _handle_receive when params contain subscription_id.
    Notifications are stored at a subscription-grouped path to enable
    listing all notifications for a subscription via prefix query.

    Storage path: system/inbox/{inbox_path}/{subscription_id}/{timestamp}

    Args:
        path: The inbox path (e.g., "system/inbox/my-subscription").
        params: Notification parameters (must include subscription_id).
        ctx: Handler context.

    Returns:
        Response dict with status and result.
    """
    try:
        notification = InboxNotification.from_dict(params)
    except (KeyError, TypeError) as e:
        return {
            "status": 400,
            "result": {
                "type": "system/protocol/error",
                "data": {
                    "code": "invalid_params",
                    "message": f"Invalid notification params: {e}",
                },
            },
        }

    # §3.3 (0.8.2.24 N6): a `resource` PRESENT whose effective list is empty
    # is not the absent case. `_resolve_inbox_target` falls back to the
    # handler-URI subpath, so an emptied resource would silently store the
    # delivery at the mailbox root the URI names rather than at the target
    # the caller asked for and then excluded.
    emptied = _refuse_an_emptied_resource(
        ctx, "this inbox operation takes the inbox path from the resource target",
    )
    if emptied is not None:
        return emptied

    inbox_target = _resolve_inbox_target(path, ctx)

    # Per EXTENSION-INBOX §3.2: store_path = {resource target} + "/" + id
    # (resource target as given; not re-nested under system/inbox/).
    storage_path = f"{inbox_target}/{uuid.uuid4()}"
    full_uri = ctx.emit_pathway.entity_tree.normalize_uri(storage_path)

    # Create notification entity
    notification_entity = Entity(
        type=InboxNotification.TYPE,
        data=notification.to_dict(),
    )

    # Store via emit pathway (handler-authorized: inbox manages system/inbox/*)
    emit_ctx = EmitContext.from_handler_grant(ctx, "notify")
    content_hash = ctx.emit_pathway.emit(full_uri, notification_entity, emit_ctx).hash

    # Per EXTENSION-INBOX §3.2: advance a continuation bound at the
    # inbox path if present. Notifications are valid continuation
    # triggers — this is what drives subscription-fired chains
    # (chain_sync, psync, filesync, bisync). Do not delete the stored
    # notification on success: mailbox listing MAY still need it.
    continuation_path = inbox_target
    advance_result = await _advance_continuation_if_present(
        continuation_path,
        {"result": params, "status": 200},
        ctx,
    )

    response_data: dict[str, Any] = {
        "stored_at": storage_path,
        "hash": content_hash,
    }
    if advance_result is not None and advance_result.ok:
        response_data["continuation_advanced"] = True
        response_data["continuation_path"] = continuation_path

    return {
        "status": 200,
        "result": {
            "type": RECEIVE_ANSWER_TYPE,
            "data": response_data,
        },
    }


def create_inbox_token(
    granter_keypair: Keypair,
    grantee_identity: Entity,
    inbox_uri: str,
    inbox_operation: str = "receive",
    ttl_ms: int | None = None,
) -> tuple[Entity, Entity, Entity]:
    """Create a capability token authorizing inbox delivery.

    **This is `EXTENSION-SUBSCRIPTION` §1.2's row-2 shape** — granter = the
    inbox owner, grantee = the peer that will deliver — so it is the same
    object as :func:`entity_core.capability.grant.mint_deliver_token`, which
    is where the implementation lives and where the two Phase 1 properties are
    stated and enforced. This name is kept because it is the exported one;
    it delegates rather than carrying a second copy of the construction,
    because one concept with two implementations is how the two drift.

    Args:
        granter_keypair: The granter's keypair (inbox receiver).
        grantee_identity: The grantee's identity entity (inbox sender).
        inbox_uri: The inbox URI to authorize (e.g., "entity://peer/system/inbox/path").
        inbox_operation: The operation to authorize (typically "receive").
        ttl_ms: Optional time-to-live in milliseconds.

    Returns:
        Tuple of (capability_entity, granter_identity, signature_entity).

    Example:
        # Create token allowing peer to deliver to my inbox
        cap, identity, sig = create_inbox_token(
            my_keypair,
            their_identity,
            f"entity://{my_peer_id}/system/inbox/my-request",
            "receive",
            ttl_ms=60000,  # 1 minute
        )
    """
    from entity_core.capability.grant import mint_deliver_token

    return mint_deliver_token(
        granter_keypair,
        grantee_identity,
        inbox_uri,
        inbox_operation,
        ttl_ms,
    )
