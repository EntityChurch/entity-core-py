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

from entity_core.capability.builtin_scopes import subscription_serve_bound
from entity_core.capability.checking import canonicalize
from entity_core.capability.grant import create_capability_token
from entity_core.capability.issuance import issuance_record_path
from entity_core.capability.token import Grant
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import ExecuteResult, HandlerContext
from entity_core.peer.extensions import ExtensionContext
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_core.protocol.signature_binding import keep_signature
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
from tests.own_code_grants import grant_own_code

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
    #: What a wire caller carries beside each capability it presents: the
    #: granter's identity and the signature, keyed by the capability's hash.
    carried_with: dict[bytes, list[Entity]] = field(default_factory=dict)

    @property
    def peer(self) -> str:
        return self.engine.peer_id

    @property
    def store(self) -> ContentStore:
        return self.emit.content_store

    @property
    def tree(self) -> EntityTree:
        return self.emit.entity_tree


def build_harness(*, answer: ExecuteResult | None = None) -> Harness:
    """``answer`` is what every delivery is answered with (default ``200``)."""
    engine = Keypair.generate()
    emit = EmitPathway(ContentStore(), EntityTree(engine.peer_id))
    # A peer holds its own identity from start (`Peer`'s init does this), and
    # load verifies a stored chain against the store alone.
    emit.content_store.put(create_identity_entity(engine))
    # The engine is SUBSCRIPTION's own code: its markers and terminations are
    # written under SUBSCRIPTION's grant (core -C Am. 8 §14), minted at build.
    grant_own_code(emit, engine, "system/subscription")
    deliveries: list[Delivery] = []

    async def record(uri, operation, params, resource_targets=None, bounds=None,
                     included=None, **_kw) -> ExecuteResult:
        deliveries.append(Delivery(dict((params or {}).get("data") or {}), included))
        return answer if answer is not None else ExecuteResult(status=200, result=None)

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
    cap, granter_identity, sig = create_capability_token(
        h.engine, create_identity_entity(h.subscriber), grants,
        expires_in_ms=expires_in_ms,
    )
    h.carried_with[cap.compute_hash()] = [granter_identity, sig]
    if record:
        h.tree.set(
            h.tree.normalize_uri(issuance_record_path(cap.compute_hash())),
            cap.compute_hash(),
        )
    return cap


def caller_context(
    h: Harness, cap: Entity | None, pattern: str,
    included: dict[bytes, dict[str, Any]] | None = None,
    *, serve_bound: list[dict[str, Any]] | None = None, granter_frame: str | None = None,
) -> HandlerContext:
    """``serve_bound`` is the subscription handler's own serve bound (default:
    §996's declared `max_scope`, as the peer wires it); ``granter_frame``
    overrides the resolved granter frame."""
    subscriber_identity = create_identity_entity(h.subscriber)
    carried = dict(included or {})
    if cap is not None:
        carried[cap.compute_hash()] = cap.to_dict(include_hash=True)
        for e in h.carried_with.get(cap.compute_hash(), []):
            carried[e.compute_hash()] = e.to_dict(include_hash=True)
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
        serve_bound_for=lambda _pattern: OPEN,
        serve_bound_grants=(
            serve_bound if serve_bound is not None
            else [g.to_dict() for g in subscription_serve_bound()]
        ),
        included=carried,
    )


async def subscribe(
    h: Harness, cap: Entity | None, pattern: str, *,
    include_payload: bool = False, events: list[str] | None = None,
    serve_bound: list[dict[str, Any]] | None = None, granter_frame: str | None = None,
    limits: dict[str, Any] | None = None,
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
    if limits is not None:
        params["limits"] = limits
    return await subscription_handler(
        SUBSCRIPTION_HANDLER_PATTERN, "subscribe", {"data": params},
        caller_context(h, cap, pattern, included,
                       serve_bound=serve_bound, granter_frame=granter_frame),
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
    cap, granter, sig = create_capability_token(
        engine, engine_identity, [grant(["/*/*"])], expires_in_ms=600_000,
    )
    h = emit.content_store.put(cap)
    # Verifiable from the store alone, as load requires: the identity held
    # and the signature kept at its invariant pointer.
    emit.content_store.put(engine_identity)
    emit.content_store.put(granter)
    kept = keep_signature(
        sig, dict(granter.data), emit.entity_tree, emit.content_store,
        is_held=emit.content_store.has,
    )
    assert kept.ok, kept
    emit.entity_tree.set(
        emit.entity_tree.normalize_uri(issuance_record_path(h)), h,
    )
    # What `subscribe` writes: the subscriber is the capability's grantee,
    # and the pattern is canonical. Load re-decides from exactly these
    # (A-67 §14.1), so a fixture writing anything else plants a record.
    return replace(
        sub, disclosure=disclosure, subscriber_capability=h,
        subscriber_identity=cap.data["grantee"],
        pattern=canonicalize(sub.pattern, emit.entity_tree.local_peer_id),
    )


def kept_deliver_token(
    emit: EmitPathway, publisher: Keypair, inbox_peer: Keypair, deliver_uri: str,
    *, operations: list[str] | None = None, handlers: list[str] | None = None,
    resources: list[str] | None = None, inbox_emit: EmitPathway | None = None,
) -> bytes:
    """The hash of :func:`kept_deliver_token_bundle`'s token."""
    return kept_deliver_token_bundle(
        emit, publisher, inbox_peer, deliver_uri, operations=operations,
        handlers=handlers, resources=resources, inbox_emit=inbox_emit,
    )[0]


def kept_deliver_token_bundle(
    emit: EmitPathway, publisher: Keypair, inbox_peer: Keypair, deliver_uri: str,
    *, operations: list[str] | None = None, handlers: list[str] | None = None,
    resources: list[str] | None = None, inbox_emit: EmitPathway | None = None,
) -> tuple[bytes, list]:
    """A deliver token as ``subscribe`` keeps it, for a fixture that installs a
    record directly. Returns its hash.

    Minted by ``inbox_peer`` — the peer the delivery uri names — for
    ``publisher``, over ``deliver_uri`` in the inbox peer's own frame
    (deliver-token DRAFT 2 Amendment 1, row 2), and held the way §3.1 step 2b
    holds it: the token, its granter's and grantee's identities, and the
    signature at its invariant pointer.

    ⚠ **A fixture cannot hand the engine an empty token any more.** Until
    DRAFT 2 a delivery presented a grant of the engine's own, so a token with
    no grants delivered; the token is now what the delivery is judged by,
    wherever the inbox is.
    """
    token, granter, sig = create_capability_token(
        inbox_peer, create_identity_entity(publisher),
        [Grant.create(
            handlers=handlers or ["system/inbox", "system/inbox/*"],
            resources=resources or [canonicalize(deliver_uri, inbox_peer.peer_id)],
            operations=operations or ["receive"],
            peers=["*"],
        )],
        expires_in_ms=600_000,
    )
    h = emit.content_store.put(token)
    emit.content_store.put(granter)
    publisher_identity = create_identity_entity(publisher)
    emit.content_store.put(publisher_identity)
    kept = keep_signature(
        sig, dict(granter.data), emit.entity_tree, emit.content_store,
        is_held=emit.content_store.has,
    )
    assert kept.ok, kept
    # A root is honored only while its issuer holds its record (-K): bind it
    # at the inbox's peer — this one, or ``inbox_emit`` when it is another.
    issuer = inbox_emit or (
        emit if inbox_peer.peer_id == emit.entity_tree.local_peer_id else None
    )
    if issuer is not None:
        issuer.entity_tree.set(
            issuer.entity_tree.normalize_uri(issuance_record_path(h)), h,
        )
    # What a subscriber CARRIES (post-0.8.3.41 -B G7): `subscribe` reads the
    # token and its chain from `included` alone.
    return h, [token, granter, publisher_identity, sig]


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
