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
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.entity_tree import EntityTree

REVOCATIONS_ROOT = "system/capability/revocations"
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


#: The declared size of :class:`MarkerCache`. Declared and finite is the MUST
#: (S-7, rev 7 R-2); the number is ours.
DEFAULT_MARKER_CACHE_SIZE = 4096


class MarkerCache:
    """Case-(b) revokes on a **floor-rooted** chain — bounded, LRU (rev 7 R-2).

    > *"A chain whose root is floor-minted makes no durable write: a case-(b)
    > revoke on it is held in a bounded cache of declared size, consulted
    > wherever the marker subtree is, and answered `200` with a result that
    > says it was not bound."*

    Revision 5 bounded case-(b) growth by the root grantee's quota, on the
    premise that *"every chain rooted at this peer starts with a link this
    peer granted to a grantee it chose."* **For a floor-rooted chain that
    premise is false**: the floor and the `default` entry name no one, so the
    root grantee is whoever authenticated, and each fresh identity got its own
    fresh quota. Keystone found it as R-2.

    ⚠ Eviction is a real, stated loss, and the sentence that bounds it is the
    same one S-9 uses for its third tier: *"nothing is lost by that — a
    floor-rooted link confers only what any fresh identity gets by
    authenticating."* It is true **only** of this case, which is why the
    tiers above must not use this class.
    """

    def __init__(self, size: int = DEFAULT_MARKER_CACHE_SIZE) -> None:
        self._size = size
        self._entries: OrderedDict[bytes, dict[str, Any]] = OrderedDict()

    @property
    def declared_size(self) -> int:
        return self._size

    def add(self, link_hash: bytes, record: dict[str, Any]) -> None:
        key = bytes(link_hash)
        self._entries[key] = record
        self._entries.move_to_end(key)
        while len(self._entries) > self._size:
            self._entries.popitem(last=False)

    def get(self, link_hash: bytes) -> dict[str, Any] | None:
        key = bytes(link_hash)
        entry = self._entries.get(key)
        if entry is not None:
            self._entries.move_to_end(key)
        return entry

    def discard(self, link_hash: bytes) -> dict[str, Any] | None:
        """Drop an entry, because it has been **bound** (our rev-9 finding).

        The only caller is `Peer.promote_cached_marker`, and the ordering
        there matters: bind first, discard second. A discard-then-bind that
        failed between the two would drop the record entirely — which is the
        fail-open this whole promotion exists to close.
        """
        return self._entries.pop(bytes(link_hash), None)

    def __contains__(self, link_hash: object) -> bool:
        return (
            isinstance(link_hash, (bytes, bytearray))
            and bytes(link_hash) in self._entries
        )

    def __len__(self) -> int:
        return len(self._entries)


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


#: Decides whether any key on a link — its granter(s) or its grantee — is
#: revoked (S-9). Injected rather than imported so that `entity-core`'s
#: capability tier does not depend on the peer-key tier, and so a caller
#: holding only a content store and a tree can still run the chain walk.
KeyRevocationCheck = Callable[[dict[str, Any], "RevocationContext"], bool]


def _no_key_revocation(_link: dict[str, Any], _ctx: Any) -> bool:
    """The default ``any_key_revoked``: no key is known-revoked.

    ⚠ This default is **fail-open by construction**, and that is deliberate
    and bounded: a caller with no peer-key store cannot answer the question,
    and answering *"revoked"* instead would refuse every chain at every peer
    that has not built S-9. The real check is wired in by
    :func:`entity_core.capability.key_revocation.default_key_revocation_check`
    at every site that has a tree to read it from, and
    ``test_s7_every_link.py`` asserts the peer's own context carries it — the
    default must never be what a peer runs in production.
    """
    return False


@dataclass
class DefaultRevocationContext:
    """Concrete ``RevocationContext`` for callers without one.

    Used by ``verify_request`` at the wire boundary and by extensions doing a
    one-off revocation check outside a handler frame.
    """

    entity_tree: EntityTree
    content_store: ContentStore
    included: dict[bytes, dict[str, Any]] | None = None
    any_key_revoked: KeyRevocationCheck = field(default=_no_key_revocation)
    #: S-9's bounded cache (`RevokedKeyCache`), when the caller has one. Typed
    #: ``Any`` so this module does not import the peer-key tier — the
    #: dependency direction that keeps ``any_key_revoked`` injectable. A
    #: context without one reads only the grow-only subtree, which **misses a
    #: floor-only key's revocation**: that is the one tier that lives in the
    #: cache alone.
    revoked_key_cache: Any = None
    #: S-7's bounded `MarkerCache` (rev 7 R-2) — a floor-rooted chain's
    #: case-(b) revokes, which are held rather than bound. A context without
    #: one cannot see them, so a peer's own contexts MUST carry it: the
    #: alternative is a `revoke` that answers `200` and cancels nothing.
    marker_cache: Any = None
    #: ⭐ **Our finding against revision 9** — ``(link_hash, presented) ->
    #: bool``, called when the walk hits a **cached** record for a link whose
    #: chain it has just resolved. The chain resolving is the proof the
    #: record's lifetime is knowable, so the record stops needing to be
    #: evictable; without it, any authenticated identity floods the LRU and
    #: the revoked authority revives. See the call site in
    #: :func:`is_revoked`. ``None`` on a bare wire-shape verification, which
    #: has no peer behind it to bind anything.
    promote_cached_marker: Any = None

    def capability_path_for(self, cap_hash: bytes) -> str | None:
        return capability_path_for(self.entity_tree, cap_hash)


def _resolve_parent(
    parent_hash: bytes,
    content_store: ContentStore,
    included: dict[bytes, dict[str, Any]] | None,
) -> dict[str, Any] | None:
    """Try the content store first, fall back to the envelope's ``included``.

    Persisted caps live in the store; freshly-wired caps may only exist in the
    envelope's included map until the receiver opts to persist them.
    """
    stored = content_store.get(parent_hash)
    if stored is not None:
        return stored.to_dict()
    if included is not None:
        raw = included.get(parent_hash)
        if isinstance(raw, dict):
            return raw
    return None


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


def marker_exists(
    entity_tree: EntityTree,
    link_hash: bytes,
    marker_cache: Any = None,
) -> bool:
    """S-7 ``marker_exists``: is there a revocation marker for this hash?

    ⭐ **The bounded cache is consulted here, beside the subtree** (rev 7
    R-2). A floor-rooted chain's case-(b) revoke is cached rather than bound,
    and the sentence that authorizes the cache also obliges this: it is
    *"consulted wherever the marker subtree is."* A cache the write path
    fills and the read path ignores is a revoke that answers `200` and
    cancels nothing — which is the shape S-7 deletes
    ``supports_revocation`` for.
    """
    if entity_tree.get(f"{REVOCATIONS_ROOT}/{link_hash.hex()}") is not None:
        return True
    return marker_cache is not None and link_hash in marker_cache


def is_revoked(
    capability: dict[str, Any] | Entity,
    ctx: RevocationContext,
) -> bool:
    """S-7 ``is_revoked`` — a chain is revoked if **any** link is.

    Transcribed from the proposal's pseudocode, in its order:

    * a repeated hash is a cycle and returns true (defensive);
    * a marker at **this** link's hash returns true;
    * a revoked key on this link returns true (S-9 — every granter and the
      grantee; for a multi-granter root, fewer than ``threshold`` live,
      unwithdrawn signatures);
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

    content_store = ctx.content_store
    entity_tree = ctx.entity_tree
    included = getattr(ctx, "included", None)
    any_key_revoked: KeyRevocationCheck = getattr(
        ctx, "any_key_revoked", _no_key_revocation,
    )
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

        cache = getattr(ctx, "marker_cache", None)
        if marker_exists(entity_tree, current_hash, cache):
            # ⭐ **A CACHED RECORD IS PROMOTED THE MOMENT ITS TARGET'S CHAIN
            # RESOLVES HERE — and this is OUR finding against revision 9, not
            # something the text asks for.**
            #
            # S-7 sends a revoke whose target *the revoker* cannot resolve to
            # a chain rooted here into a bounded cache. The holder's view is
            # not the revoker's: a holder presents the whole chain, which is
            # how it gets authorized at all. So a token can be unresolvable
            # at revoke time and fully resolvable at use time, and the record
            # that cancels it sits in an **evictable LRU of declared size**
            # while the authority it cancels is live.
            #
            # ⛔ **That is defeasible by a third party, cheaply.** A revoke is
            # *"never refused for want of a budget"*, so any authenticated
            # identity can send `declared_size` revokes of hashes that
            # resolve to nothing, each answered `200 cached: true`, and evict
            # the operator's genuine record. The holder then presents its
            # chain, nothing names it, and **the revoked authority is
            # honoured again**. Arch flagged the cache tier as *"where
            # revision 9 could be wrong"* (§15.4) and described it as merely
            # *honest*; the flood makes it worse than honest.
            #
            # The remedy is already in revision 9's own vocabulary, one
            # section over: S-9 says a cached **key** revocation is *"bound
            # if the key gains authority while cached."* The same sentence is
            # missing for markers, and the asymmetry is the tell. Here the
            # triggering event is better than "gains authority": the chain
            # walk that just resolved this link **is** the proof its lifetime
            # is knowable, and it costs nothing extra to act on.
            if cache is not None and cache.get(current_hash) is not None:
                promote = getattr(ctx, "promote_cached_marker", None)
                if callable(promote):
                    promote(current_hash, capability)
            return True
        if any_key_revoked(current, ctx):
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
    revocation predicate are different questions with different safety
    properties, and the predicate's context carries an injected
    `any_key_revoked` whose default is fail-open. A caller resolving links
    for a marker's `expires_at` has no business constructing that object —
    and the gate that counts those constructions is right to refuse to tell
    the two apart.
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

        parent = _resolve_parent(parent_hash, ctx.content_store, getattr(ctx, "included", None))
        if parent is None:
            return None
        current = parent


def write_revocation_marker(
    emit_pathway: Any,
    token_hash: bytes,
    *,
    emit_ctx: Any,
    revoked_at: int,
    revoked_by: bytes,
    reason: str | None = None,
    content_store: ContentStore | None = None,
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

    ``expires_at`` is the chain's **earliest** (see
    :func:`earliest_expires_at`), resolved through ``content_store`` when one
    is given. With no content store the marker is written without it, which
    makes it **permanent** — the safe direction, since a marker that outlives
    its chain costs storage and one that dies early resurrects authority.

    Idempotent: a marker already at the path is left alone, because the
    grow-only reservation forbids overwriting it and a second revocation of
    the same token is not an error.
    """
    from entity_core.protocol.entity import Entity as _Entity

    path = f"{REVOCATIONS_ROOT}/{token_hash.hex()}"
    tree = emit_pathway.entity_tree
    if tree.get(path) is not None:
        return None

    marker_data: dict[str, Any] = {
        "token": token_hash,
        "revoked_at": revoked_at,
        # S-7 rev 8 (R-h): **required, with no default.** A keyword with no
        # default is the enforcement point: this seat's three internal
        # revocation flows — `EXTENSION-ROLE`'s unassign and re-derive sweeps
        # and `EXTENSION-IDENTITY`'s cascade — all wrote markers with the
        # field absent, and nothing could tell that from a marker whose
        # revoker was genuinely unknown. We argued the field should stay
        # optional for exactly those flows; arch answered by naming the peer
        # (*"this peer is the revoker of what it revokes on its own
        # decision"*), which is the better answer, and making the parameter
        # mandatory is how the next such flow is forced to answer too.
        "revoked_by": revoked_by,
    }
    if reason:
        marker_data["reason"] = reason

    if content_store is not None:
        stored = content_store.get(token_hash)
        if stored is not None:
            links = chain_links(
                stored.to_dict(),
                DefaultRevocationContext(
                    entity_tree=tree, content_store=content_store,
                ),
            )
            if links is not None:
                expires_at = earliest_expires_at(links)
                if expires_at is not None:
                    marker_data["expires_at"] = expires_at

    marker = _Entity(type="system/capability/revocation", data=marker_data)
    emit_pathway.emit(path, marker, emit_ctx)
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
