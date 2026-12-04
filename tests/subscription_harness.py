"""A subscription engine driven the way a verified request drives it.

The subscribe handler is called with the context the dispatcher builds for a
wire caller: the presented capability as bare ``data`` plus its hash, the
deliver token and its signature carried in ``included`` and persisted nowhere,
the subscriber's identity as ``remote_identity_hash``, and ``system/tree``'s
serve bound reachable through ``serve_bound_for``. The engine's outbound
``execute`` is a recorder, so a row reads exactly what each delivery carried.

The caller's capability is a **root this peer issued** (granter = the engine
peer, grantee = the subscriber) with its -K issuance record bound, which is
the shape a peer that admits a caller hands it. A row that needs it otherwise
(not recorded, expired, revoked) says so at the call.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field, replace
from typing import Any

from entity_core.capability.grant import create_capability_token
from entity_core.capability.issuance import issuance_record_path
from entity_core.capability.token import Grant
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import ExecuteResult, HandlerContext
from entity_core.peer.extensions import ExtensionContext
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitContext, EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_handlers.subscription import (
    DISCLOSURE_HASHES,
    SUBSCRIPTION_HANDLER_PATTERN,
    SubscriptionEntity,
    SubscriptionExtension,
    subscription_handler,
)

#: A serve bound that admits everything, so a row's verdict is the caller's
#: capability and nothing else.
OPEN = {"grants": [{
    "handlers": {"include": ["*"]},
    "resources": {"include": ["/*/*"]},
    "operations": {"include": ["*"]},
    "peers": {"include": ["*"]},
}]}


@dataclass
class Delivery:
    """One notification the engine sent."""

    data: dict[str, Any]
    included: dict[bytes, dict[str, Any]] | None


@dataclass
class Harness:
    engine: Keypair
    subscriber: Keypair
    emit: EmitPathway
    extension: SubscriptionExtension
    deliveries: list[Delivery] = field(default_factory=list)

    @property
    def peer(self) -> str:
        return self.engine.peer_id

    @property
    def store(self) -> ContentStore:
        return self.emit.content_store

    @property
    def tree(self) -> EntityTree:
        return self.emit.entity_tree


def build_harness() -> Harness:
    engine = Keypair.generate()
    emit = EmitPathway(ContentStore(), EntityTree(engine.peer_id))
    deliveries: list[Delivery] = []

    async def record(uri, operation, params, resource_targets=None, bounds=None,
                     included=None, **_kw) -> ExecuteResult:
        deliveries.append(Delivery(dict((params or {}).get("data") or {}), included))
        return ExecuteResult(status=200, result=None)

    extension = SubscriptionExtension()
    extension.initialize(ExtensionContext(keypair=engine, emit_pathway=emit, execute=record))
    return Harness(engine, Keypair.generate(), emit, extension, deliveries)


def grant(resources: list[str], *, exclude: list[str] | None = None,
          operations: list[str] | None = None,
          handlers: list[str] | None = None) -> Grant:
    return Grant.create(
        handlers=handlers or ["*"], resources=resources,
        operations=operations or ["*"], resource_exclude=exclude, peers=["*"],
    )


def mint_caller_cap(
    h: Harness, grants: list[Grant], *, expires_in_ms: int = 600_000,
    record: bool = True,
) -> Entity:
    """A root the engine peer issues to the subscriber, with its record bound.

    Not stored: the subscriber carries it, and the subscribe is what keeps it.
    """
    cap, _granter_identity, _sig = create_capability_token(
        h.engine, create_identity_entity(h.subscriber), grants,
        expires_in_ms=expires_in_ms,
    )
    if record:
        h.tree.set(
            h.tree.normalize_uri(issuance_record_path(cap.compute_hash())),
            cap.compute_hash(),
        )
    return cap


def caller_context(
    h: Harness, cap: Entity | None, pattern: str,
    included: dict[bytes, dict[str, Any]] | None = None,
    *, tree_bound: dict[str, Any] | None = None, granter_frame: str | None = None,
) -> HandlerContext:
    """``tree_bound`` is ``system/tree``'s serve bound (default: open);
    ``granter_frame`` overrides the resolved granter frame."""
    subscriber_identity = create_identity_entity(h.subscriber)
    carried = dict(included or {})
    if cap is not None:
        carried[cap.compute_hash()] = cap.to_dict(include_hash=True)
    return HandlerContext(
        local_peer_id=h.peer,
        remote_peer_id=h.subscriber.peer_id,
        handler_grant=OPEN,
        caller_capability=dict(cap.data) if cap is not None else {},
        caller_capability_hash=cap.compute_hash() if cap is not None else None,
        caller_capability_granter_peer_id=(
            granter_frame if granter_frame is not None
            else (h.peer if cap is not None else None)
        ),
        emit_pathway=h.emit,
        resource_targets=[pattern],
        handler_pattern=SUBSCRIPTION_HANDLER_PATTERN,
        remote_identity_hash=subscriber_identity.compute_hash(),
        author_identity_hash=subscriber_identity.compute_hash(),
        serve_bound_for=lambda _pattern: tree_bound if tree_bound is not None else OPEN,
        included=carried,
    )


async def subscribe(
    h: Harness, cap: Entity | None, pattern: str, *,
    include_payload: bool = False, events: list[str] | None = None,
    tree_bound: dict[str, Any] | None = None, granter_frame: str | None = None,
) -> dict[str, Any]:
    """`subscribe` on ``pattern`` under ``cap``, carrying a fresh deliver token."""
    inbox = f"/{h.subscriber.peer_id}/system/inbox/probe"
    # Minted here rather than by `mint_deliver_token`, whose handler pattern
    # is `system/inbox/*` — a subtree that, under §5.4, does not cover the
    # handler `system/inbox` the subscribe handler checks it against.
    token, token_granter, token_sig = create_capability_token(
        h.subscriber, create_identity_entity(h.engine),
        [Grant.create(handlers=["system/inbox"], resources=[inbox],
                      operations=["receive"], peers=["*"])],
        expires_in_ms=600_000,
    )
    included = {
        e.compute_hash(): e.to_dict(include_hash=True)
        for e in (token, token_granter, token_sig)
    }
    params: dict[str, Any] = {
        "deliver_to": {"uri": inbox, "operation": "receive"},
        "deliver_token": token.compute_hash(),
        "events": events or ["created", "updated", "deleted"],
    }
    if include_payload:
        params["include_payload"] = True
    return await subscription_handler(
        SUBSCRIPTION_HANDLER_PATTERN, "subscribe", {"data": params},
        caller_context(h, cap, pattern, included,
                       tree_bound=tree_bound, granter_frame=granter_frame),
    )


def bind(h: Harness, path: str, data: dict[str, Any] | None = None) -> bytes:
    """Bind an entity at ``path`` the way any writer does."""
    entity = Entity(type="test/datum", data=data or {"at": path})
    return h.emit.emit(
        h.tree.normalize_uri(path), entity, EmitContext.protocol(author=h.peer),
    ).hash


def with_live_verdict(
    sub: SubscriptionEntity, emit: EmitPathway, engine: Keypair,
    *, disclosure: str = DISCLOSURE_HASHES,
) -> SubscriptionEntity:
    """``sub`` carrying the stored verdict subscribe writes (ext §13.1).

    For a fixture that installs a record directly: a record without a
    ``disclosure`` and a live ``subscriber_capability`` is never armed, and a
    capability that is not live ends the subscription at its first delivery.
    The capability is a root ``engine`` issues to itself, stored, with its
    -K record bound.
    """
    engine_identity = create_identity_entity(engine)
    cap, _granter, _sig = create_capability_token(
        engine, engine_identity, [grant(["/*/*"])], expires_in_ms=600_000,
    )
    h = emit.content_store.put(cap)
    emit.entity_tree.set(
        emit.entity_tree.normalize_uri(issuance_record_path(h)), h,
    )
    return replace(sub, disclosure=disclosure, subscriber_capability=h)


def subscribe_write_context(author: str) -> EmitContext:
    """The context the subscription handler writes a record under.

    For a fixture that installs a subscription record directly: the live index
    arms only the handler's own write (S-3), so a record written under any
    other context is, correctly, not armed.
    """
    return EmitContext(
        author=author, source="handler",
        handler_pattern=SUBSCRIPTION_HANDLER_PATTERN, operation="subscribe",
    )


async def settle(rounds: int = 10) -> None:
    """Let the async fan-out and every delivery worker run."""
    for _ in range(rounds):
        await asyncio.sleep(0)
    await asyncio.sleep(0.02)
