"""Capability revocation — S-7, proposal `POST-0.8.3.25` revision 5.

``is_revoked`` checks **every link** on the chain, and a **marker is the sole
revocation authority**.

.. rubric:: What this replaced, and why each half was a live fail-open

The landed §5.1 algorithm this file implemented walked the chain to the root
and then checked two things about the **root alone**:

1. **A marker at the root's hash.** So revoking a delegated token, or any
   intermediate link, *changed nothing*: the walk passed straight over the
   marker and read the root, which had none. `entity-core-go` measured it on
   the wire at three implementations and two of three admitted a revoked
   intermediate link and a revoked leaf
   (`security.revocation_intermediate_link_denied`, `_leaf_link_denied`).
   A delegation chain confers authority only if **every** link does — which is
   why X.509 path validation checks every certificate — so the walk now tests
   each link as it passes it.

2. **The root's storage-path binding.** Two defects in one check, and both
   run in the *dangerous* direction as well as the safe one:

   * a path that is **unbound** read as revoked, so *"revocation is a tree
     operation: `put(path, null)`"* worked — and was **undone by binding the
     path again**;
   * a path **rebound** to a different hash read as revoked, so an ordinary
     **renewal** that rebinds `system/capability/grants/{pattern}` revoked
     every delegation through the old token, silently, with no marker and no
     caller intent anywhere.

   S-7's rule is that *"a capability's storage path is an index: a missing or
   rebound path is not evidence either way"*. The path check is **deleted**,
   not softened — a second authority that can disagree with the markers is
   the problem, whichever way it points.

.. rubric:: `supports_revocation` is gone

§5.1 let a peer declare ``supports_revocation = false`` and skip the check
while `revoke` still answered `200`: a revocation accepted and never applied.
S-7 deletes the opt-out, so there is no flag, no ``false`` arm, and no
parameter for a caller to get wrong. ``is_revoked`` is unconditional.

.. rubric:: The negative-cache and ancestor short-circuit are gone too

§5.2's performance note let *"not revoked at T"* be cached for a TTL and let
the walk short-circuit at a cached ancestor — which skips every descendant's
marker, i.e. re-creates defect (1) as an optimisation. A negative cache is
permitted only when every marker write invalidates it **synchronously**; this
implementation keeps none, so there is nothing to invalidate.

.. rubric:: Revision 10 withdrew the bounded marker cache

Revisions 7 to 9 held a revoke whose target this peer could not resolve in a
bounded LRU (``MarkerCache``), answering ``200`` with ``cached: true``. **That
tier is gone** — this seat filed it as `SA-PY-82` and arch upheld the defect
and withdrew the mechanism rather than patching it (rev 10 §16.2): *"a bounded
store of records that may still matter is fail-open by construction, and a
`200` that may later be forgotten tells the revoker less than a refusal."*
Such a revoke is now **`404 target_unresolved`** and nothing is stored, so
there is no second place a marker can live and no promotion to get right. See
:func:`entity_handlers.capability` for the refusal.
"""

from __future__ import annotations

from dataclasses import dataclass, is_dataclass, replace
from typing import Any, Protocol, runtime_checkable

from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.errors import StorageError

REVOCATIONS_ROOT = "system/capability/revocations"


class RevocationMarkerError(StorageError):
    """The marker write did not land, so the revocation did not happen.

    The operation that revoked answers ``status``/``code`` (the dispatcher
    does, for a handler that lets it propagate) and reports nothing revoked.
    """
WITHDRAWALS_ROOT = "system/capability/withdrawals"
GRANTS_ROOT = "system/capability/grants"


@runtime_checkable
class RevocationContext(Protocol):
    """Minimum surface for ``is_revoked`` (S-7).

    The protocol is illustrative — any object exposing equivalent methods
    satisfies the algorithm. ``DefaultRevocationContext`` is the concrete impl
    used by core; ``HandlerContext`` plays this role when handlers call
    ``is_revoked`` explicitly.

    ⚠ **There is no ``supports_revocation`` member.** It was one, and a
    ``Protocol`` member is exactly where such a flag survives a deletion: a
    context object that still carries one satisfies this protocol and nothing
    reads it, which is the quiet half of the opt-out coming back.
    """

    included: dict[bytes, dict[str, Any]] | None

    @property
    def content_store(self) -> ContentStore: ...

    @property
    def entity_tree(self) -> EntityTree: ...


def capability_path_for(
    entity_tree: EntityTree, cap_hash: bytes,
) -> str | None:
    """Return the canonical storage path for ``cap_hash``, or None.

    ⚠ **No longer part of the revocation predicate** (S-7: *"a capability's
    storage path is an index"*). It is kept because `revoke` and the handler
    tier still need to **find** a stored token — to unbind a grant at
    `unregister`, or to read a bound capability rather than re-sign one
    (S-11). A caller that reaches for it to decide *revoked* has the deleted
    check back.
    """
    needle = GRANTS_ROOT + "/"
    for path in entity_tree.paths_for_hash(cap_hash):
        if needle in path:
            return path
    return None


# ⚠ **`KeyRevocationCheck` and its fail-open default are GONE** (revision
# 12). S-9 made a *key* a revocable thing, so the chain walk asked of every
# link whether its granter(s) or grantee had been revoked, through an
# injected predicate whose default answered "no" for any caller with no
# peer-key store. S-9 is withdrawn — *"a stolen identity key is that
# identity"* — and with it the only fail-open default in this module. S-7's
# algorithm now asks exactly one question per link, and markers are the only
# revocation authority.


@dataclass
class DefaultRevocationContext:
    """Concrete ``RevocationContext`` for callers without one.

    Used by ``verify_request`` at the wire boundary and by extensions doing a
    one-off revocation check outside a handler frame.
    """

    entity_tree: EntityTree
    content_store: ContentStore
    included: dict[bytes, dict[str, Any]] | None = None
    #: ⭐ **A request's chain is what it carries** (post-`0.8.3.41` -B G7
    #: DRAFT 6). Set at ``verify_request``: the link walk reads ``included``
    #: alone, and the store is read only for this peer's own facts about the
    #: chain — its revocation markers (``entity_tree``). Unset, the walk is
    #: over authority a handler persisted, which is the handler's to read.
    chain_from_request_only: bool = False
    #: ⚠ **There is no ``any_key_revoked``, no ``revoked_key_cache``, no
    #: ``marker_cache`` and no ``promote_cached_marker`` hook.** Revisions 7
    #: to 10 had each of them and the proposal withdrew each in turn, and **a
    #: dataclass field is exactly where a withdrawn mechanism survives its
    #: deletion** — a context still carrying one satisfies the protocol while
    #: nothing reads it. A marker lives in the grow-only subtree or nowhere,
    #: and a key is not a revocable thing.

    def capability_path_for(self, cap_hash: bytes) -> str | None:
        return capability_path_for(self.entity_tree, cap_hash)


def _resolve_parent(
    parent_hash: bytes,
    content_store: ContentStore | None,
    included: dict[bytes, dict[str, Any]] | None,
) -> dict[str, Any] | None:
    """Try the content store first, fall back to the envelope's ``included``.

    Persisted caps live in the store; freshly-wired caps may only exist in the
    envelope's included map until the receiver opts to persist them.

    ``None`` is *not held anywhere*, which the walk answers as an unresolvable
    link. A store read that FAILS is not that: it raises through (go's F-6,
    ``ROUTING-2026-11-20-c-…`` §3 item 1), and the request answers ``500
    storage_error``, never ``403 capability_revoked`` for a store fault.
    """
    if content_store is not None:
        stored = content_store.get(parent_hash)
        if stored is not None:
            return stored.to_dict()
    if included is not None:
        raw = included.get(parent_hash)
        if isinstance(raw, dict):
            return raw
    return None


def _link_store(ctx: Any) -> ContentStore | None:
    """The store a link walk may read: none for a request's chain (G7)."""
    if getattr(ctx, "chain_from_request_only", False):
        return None
    return ctx.content_store


def _as_entity_dict(cap: Any) -> dict[str, Any] | None:
    if isinstance(cap, dict):
        return cap
    if isinstance(cap, Entity):
        return cap.to_dict()
    return None


def _hash_of(link: dict[str, Any]) -> bytes | None:
    """The link's content hash, recomputed when the wire did not carry one.

    A wire-supplied ``content_hash`` is used as given here because the chain
    walk this runs inside has already rehashed each link
    (:func:`entity_core.capability.delegation.verify_capability_chain`, and
    S-7's case (b) explicitly). A marker lookup keyed on an *unverified* hash
    would let a forged ``content_hash`` field name a hash with no marker, so
    the rehash is a precondition of this function and not its job.
    """
    h = link.get("content_hash")
    if isinstance(h, bytes) and h:
        return h
    try:
        return Entity.from_dict(link).compute_hash()
    except Exception:
        return None


def marker_exists(entity_tree: EntityTree, link_hash: bytes) -> bool:
    """S-7 ``marker_exists``: is there a revocation marker for this hash?

    **One place to look, since revision 10.** Revisions 7 to 9 consulted a
    bounded cache beside the subtree, because a revoke whose lifetime was
    unknown here was held rather than bound. That revoke is now refused
    (`404 target_unresolved`), so the grow-only subtree is the whole answer
    and there is no second store a marker can hide in.

    ⛔ **A read that fails RAISES; it is never ``False``** (-K DRAFT 3
    Amendment 1 item 3: *"A store failure reading a marker fails the
    operation with `500 storage_error`; it is never read as a marker that is
    absent"*). The marker read is where that collapse fails OPEN. So there is
    no ``try`` here and none may wrap a call of this: a backend's
    :class:`~entity_core.storage.errors.StoreReadError` propagates to the
    dispatcher, which answers it. ``None`` from ``get`` means *not bound*.
    """
    return entity_tree.get(f"{REVOCATIONS_ROOT}/{link_hash.hex()}") is not None


def is_revoked(
    capability: dict[str, Any] | Entity,
    ctx: RevocationContext,
) -> bool:
    """S-7 ``is_revoked`` — a chain is revoked if **any** link is.

    Transcribed from the proposal's pseudocode, in its order:

    * a repeated hash is a cycle and returns true (defensive);
    * a marker at **this** link's hash returns true;
    * a null ``parent`` is the root with nothing revoked → false;
    * an **unresolvable** parent returns true.

    The last one is the only arm that is not plainly a revocation, and it is
    load-bearing: a chain whose ancestry cannot be read cannot be shown to be
    unrevoked, and admitting it would make *"hide the parent"* a way to skip
    every marker above the link you present.
    """
    current = _as_entity_dict(capability)
    if current is None:
        return True

    content_store = _link_store(ctx)
    entity_tree = ctx.entity_tree
    included = getattr(ctx, "included", None)
    visited: set[bytes] = set()

    while True:
        current_hash = _hash_of(current)
        if current_hash is None:
            # A link that cannot be hashed cannot be checked against the
            # marker set, so it cannot be shown unrevoked.
            return True
        if current_hash in visited:
            return True
        visited.add(current_hash)

        # ⭐ **ONE STORE, SINCE REVISION 10 — and this seat filed the reason.**
        #
        # Revisions 7 to 9 held a revoke whose target *the revoker* could not
        # resolve to a chain rooted here in a bounded LRU, and this walk
        # promoted such a record the moment it resolved the link it named.
        # That promotion was ours (`SA-PY-82`) and arch upheld the defect it
        # answered — then withdrew the tier instead of keeping the fix:
        # promotion closes the window only **after** the first use, and a
        # flood between the revoke and that use still evicts the record. The
        # revoke is now refused outright (`404 target_unresolved`), so the
        # subtree is the only place a marker lives and there is nothing left
        # to promote.
        if marker_exists(entity_tree, current_hash):
            return True

        data = current.get("data") or {}
        parent_hash = data.get("parent")
        if not isinstance(parent_hash, bytes) or not parent_hash:
            return False  # root reached, none revoked

        parent = _resolve_parent(parent_hash, content_store, included)
        if parent is None:
            return True  # unresolvable link
        current = parent


def resolve_chain_links(
    capability: dict[str, Any] | Entity,
    entity_tree: EntityTree,
    content_store: ContentStore,
    included: dict[bytes, dict[str, Any]] | None = None,
) -> list[dict[str, Any]] | None:
    """:func:`chain_links` for a caller that holds a tree and a store.

    The **only** reason this exists is that chain resolution and the
    revocation predicate are different questions, and a caller resolving
    links has no business constructing the predicate's context. Until
    revision 12 that context also carried an injected `any_key_revoked`
    whose default was fail-open, which made the separation a safety property
    and not just tidiness; S-9's withdrawal removes the hazard and leaves
    the distinction.
    """
    return chain_links(
        capability,
        DefaultRevocationContext(
            entity_tree=entity_tree,
            content_store=content_store,
            included=included,
        ),
    )


def chain_links(
    capability: dict[str, Any] | Entity,
    ctx: RevocationContext,
) -> list[dict[str, Any]] | None:
    """Every link from ``capability`` up to its root, leaf first.

    ``None`` when the chain cannot be resolved or contains a cycle — the two
    cases :func:`is_revoked` answers *revoked* for, kept distinguishable here
    because the callers that need the **list** (a marker's `expires_at`, the
    root grantee a quota is charged to, case (b)'s linkage check) each have
    their own refusal for an unresolvable chain and none of them is
    *"revoked"*.

    ⚠ **Chain resolution is not a revocation decision**, so a caller that
    only wants the links should use :func:`resolve_chain_links` and **not**
    build a `DefaultRevocationContext` for it. A context built for this has
    no `any_key_revoked` and no caches, and the gate in
    `tests/unit/test_s7_every_link.py` cannot tell it from one that is about
    to run the predicate with S-9 switched off — so it correctly fails the
    whole file. One function, one purpose.
    """
    current = _as_entity_dict(capability)
    if current is None:
        return None

    links: list[dict[str, Any]] = []
    seen: set[bytes] = set()
    while True:
        current_hash = _hash_of(current)
        if current_hash is None or current_hash in seen:
            return None
        seen.add(current_hash)
        links.append(current)

        data = current.get("data") or {}
        parent_hash = data.get("parent")
        if not isinstance(parent_hash, bytes) or not parent_hash:
            return links

        parent = _resolve_parent(parent_hash, _link_store(ctx), getattr(ctx, "included", None))
        if parent is None:
            return None
        current = parent


def write_revocation_marker(
    emit_pathway: Any,
    token_hash: bytes,
    *,
    emit_ctx: Any,
    revoked_at: int,
    reason: str | None = None,
) -> bytes | None:
    """Write the marker that **is** the revocation. Returns the marker's hash.

    ⭐ **Every operation that revokes calls this, and S-7's deletion of the
    path check is what makes that mandatory.** Before S-7, a revocation could
    be *"unbind the token's storage path"* and `is_revoked` would see it. With
    the path check deleted, an unbind with no marker write is a **silent
    no-op**: the token keeps working and the operation answers `200`.

    `entity-core-go` hit exactly this and routed the warning (`-06-g` §2.1):
    *"at go, role unassign, exclude and re-derive, and the identity cascade
    revoked **only by unbinding a path**. Deleting the path check first would
    have turned them into silent no-ops, and no existing test noticed."* The
    same four flows were unbind-only here. **Grep for an unbind with no
    marker write** is the check that finds the next one.

    **The marker is the landed `system/capability/revocation`: `token`,
    `revoked_at`, optional `reason`, and nothing else.** This wrote
    `revoked_by` (revision 12 deleted it with case (b)) and `expires_at`
    (revision 13 deleted it: *"a marker … is kept, as landed"*) for months
    after `system/capability:revoke` stopped writing either, so one peer
    stored two shapes of one type. Nothing read either field; they were
    authored, not consumed. One writer now, the revoke handler included.

    Idempotent: a marker already at the path is left alone, and a second
    revocation of the same token is not an error.

    ⛔ **A write that did not land RAISES** :class:`RevocationMarkerError`
    (``500 storage_error`` / ``507 storage_full``), the way
    :func:`entity_core.capability.issuance.record_issuance` does. ``emit``
    answers a refusal (cascade depth) as ``hash=None, status=503`` without
    binding, and this discarded it: `revoke` answered ``200`` and every sweep
    counted the token revoked while it stayed live. go had the same defect
    (``ROUTING-2026-11-20-c-entity-core-rust-entity-core-py-two-subscription-leaks-first-then-m-the-l-first-pass-and-the-k-nonce-as-go-built-them``
    §3 item 1: *"A sweep never reports a token revoked when its marker write
    failed"*). A caller that unbinds an index entry writes this FIRST, so a
    failure leaves the token both live and still findable.
    """
    from entity_core.protocol.entity import Entity as _Entity

    path = f"{REVOCATIONS_ROOT}/{token_hash.hex()}"
    if emit_pathway.entity_tree.get(path) is not None:
        return None

    marker_data: dict[str, Any] = {"token": token_hash, "revoked_at": revoked_at}
    if reason:
        marker_data["reason"] = reason

    marker = _Entity(type="system/capability/revocation", data=marker_data)
    # A marker write is a `revoke`: an extension's own code that only ever
    # adds markers holds `system/capability: revoke` over `revocations/*` and
    # never tree `put` there (core -C Am. 8 §14, ROLE R4;
    # :mod:`entity_core.storage.own_code`).
    # The act is a revoke whatever operation ran it (a sweep, an unassign),
    # so the tag is set, never only defaulted.
    if is_dataclass(emit_ctx) and getattr(emit_ctx, "operation", None) != "revoke":
        emit_ctx = replace(emit_ctx, operation="revoke")
    try:
        result = emit_pathway.emit(path, marker, emit_ctx)
    except MemoryError as exc:
        raise RevocationMarkerError(
            f"revocation marker not written: {exc}", status=507, code="storage_full",
        ) from exc
    except StorageError:
        raise
    except Exception as exc:  # noqa: BLE001 — any store failure fails the revocation
        raise RevocationMarkerError(f"revocation marker not written: {exc}") from exc
    if result.hash is None or result.status >= 500:
        raise RevocationMarkerError(
            f"revocation marker not written (emit status {result.status})",
        )
    return marker.compute_hash()


def earliest_expires_at(links: list[dict[str, Any]]) -> int | None:
    """The earliest ``expires_at`` on a chain, or ``None`` if no link has one.

    S-7: *"a marker's `expires_at` is the earliest `expires_at` on the
    target's chain … because the chain dies when its first link does."* A
    marker carrying the **target's** own expiry would outlive the chain
    whenever an ancestor expires sooner, and a marker that may be discarded
    while the authority it cancels is still presentable is the one shape a
    grow-only set must not have.
    """
    earliest: int | None = None
    for link in links:
        value = (link.get("data") or {}).get("expires_at")
        if isinstance(value, bool) or not isinstance(value, int):
            continue
        if earliest is None or value < earliest:
            earliest = value
    return earliest
