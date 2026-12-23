"""Stored authority keeps its chain — companion item 20, core §6.5.

> *"A handler that stores a capability to wield or present after the request
> binds, as its own effect, **every link**, and then keeps each link's
> signature with its granter's identity (`system/signature:keep`, which stores
> the identity). The links are retained for as long as the authority is, so
> their signatures last exactly that long, and **each site names the event that
> ends its authority**."*

.. rubric:: Three things changed under C, and the order between them is a rule

1. **A signature reaches a pointer only through `keep`** (companion item 6
   `[MUST]`). No handler writes one, the peer's own handlers included: a path
   grant broad enough to reach every signer's pointer is a caller-independent
   write into every namespace, which is exactly what C removed auto-binding
   for. `keep` puts the authority on the operation instead.
2. **`keep` refuses a target that is not held**, so the link is retained
   *before* its signature is kept. Content-store presence is **not** held
   (collection is implementation-defined, §6.3), which is the trap
   `EXTENSION-CONTINUATION` fell into: its §3.2 step 5 persisted links to the
   content store and called that keeping them.
3. **Every retention names its end, and the end releases it.** A retention
   with no end is a target held forever, and so is every signature over it.
   So every entry point here takes an :class:`Effect`, and the site's
   end event calls :func:`release_chain_proof` with the same one.

.. rubric:: ⭐ Two keepers, one signature

A COMPUTE install and a SUBSCRIPTION subscribe can rely on the **same**
delegated link. Both retain it; removing the installation must leave the
subscription's next delivery verifying. That is why retention is keyed by
effect rather than counted, and why no keeper can remove a kept signature:
two parties that keep one signature keep one entry, and neither can take it
from under the other.

.. rubric:: ⚠ The decision of what to keep reads the DURABLE store

The reference implementation's first fix bound nothing, because it asked
*"already bound?"* through the **request's own view**, where the request's
request-scoped signatures read as already bound. :func:`request_entity` is for
*resolving* what the caller supplied; `content_store.has` is for deciding what
we have already committed to. Confusing the two is silent.
"""

from __future__ import annotations

import logging
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any

from entity_core.handlers.context import HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.retention import Effect

if TYPE_CHECKING:
    from entity_core.capability.delegation import MintCarry

logger = logging.getLogger(__name__)

Hash = bytes

__all__ = [
    "Effect",
    "effect_at",
    "find_request_signature",
    "keep_callers_chain",
    "make_bound_authority_reliance",
    "mint_carry_under",
    "persist_chain_proof",
    "release_chain_proof",
    "request_entity",
    "retain_while_bound",
    "hold_until_bound",
    "is_pre_bind",
    "register_reliance_once",
]

#: Effect kinds whose reliance predicate is already installed on a pathway.
#: Held on the pathway, not here: two peers in one process have two pathways
#: and a module-level set would make the second one's predicate the first's.
_RELIANCE_INSTALLED = "_bound_authority_reliance_kinds"


def retain_while_bound(ctx: HandlerContext, kind: str) -> None:
    """Declare that *kind*'s retentions last exactly while their authority is
    **bound at the effect's path** — core C DRAFT 10 item 3c `[MUST]`.

    > *"A retention ends when the authority it serves is no longer bound,
    > however that happens: the operation that ends it (`unregister`, a policy
    > entry's removal), a plain removal of the binding, or a write that replaces
    > it (a `register` at the same pattern, a `configure` at the same key,
    > §6.9a.1's canonicalization). The release follows the write that ends the
    > binding, never precedes it."*

    ⛔ **The core's own two retentions had NO end, and F199 is the cost.**
    `register` and `configure` store the caller's chain (§6.5) and item 3c
    counted it as *held*; `unregister` released its effect, and a policy
    entry's removal released nothing at all. So *"every re-configure grew both
    what the peer holds and the set of signatures `keep` accepts over it"*, and
    a plain `tree:put` removal of a grant left the retention outliving its
    authority indefinitely.

    ⭐ **Three of item 3c's four endings are this one predicate**, because they
    all end with *no binding at the path* and it is read at `keep` time: the
    extension's own operation, a plain removal, and a `configure`-at-the-same-
    key that the §6.9a.1 canonicalization moves. The fourth — a **replacement**
    that keeps the binding and changes what it relies on — is
    :meth:`Retentions.reset`, which `persist_chain_proof` calls after its
    write, so *"a target that an authority still bound relies on stays held."*

    Idempotent per pathway.
    """
    pathway = ctx.emit_pathway
    installed = getattr(pathway, _RELIANCE_INSTALLED, None)
    if installed is None:
        installed = set()
        setattr(pathway, _RELIANCE_INSTALLED, installed)
    if kind in installed:
        return
    pathway.retentions.register_reliance(
        kind, make_bound_authority_reliance(pathway),
    )
    installed.add(kind)


def register_reliance_once(ctx: HandlerContext, kind: str, factory) -> None:
    """Install ``factory(pathway)`` as *kind*'s reliance predicate, once per
    pathway — :func:`retain_while_bound` for a predicate of the kind's own."""
    pathway = ctx.emit_pathway
    installed = getattr(pathway, _RELIANCE_INSTALLED, None)
    if installed is None:
        installed = set()
        setattr(pathway, _RELIANCE_INSTALLED, installed)
    if kind in installed:
        return
    pathway.retentions.register_reliance(kind, factory(pathway))
    installed.add(kind)


#: Effects whose operation has retained its chain and not yet committed its
#: bind. Held on the pathway for the same reason as `_RELIANCE_INSTALLED`.
_PRE_BIND = "_pre_bind_effects"


def is_pre_bind(pathway, effect: Effect) -> bool:
    """Is ``effect``'s operation between its retain and its bind?"""
    return effect in getattr(pathway, _PRE_BIND, ())


@contextmanager
def hold_until_bound(ctx: HandlerContext, effect: Effect):
    """The operation's hold, from its retain until its bind commits — E-14.

    > *"One hold, continuous across the bind. The operation's retention holds
    > the target until its bind commits, and from then the bound authority's
    > reliance holds it. An exit without the bind releases it."* (arch
    > `ROUTING-2026-11-07-b-…` §2 Q3)

    A reliance predicate that reads the binding answers *not held* before the
    bind exists, so `keep` inside the operation would refuse every chain
    signature (`404 target_not_held`). Inside this block a reliance predicate
    that consults :func:`is_pre_bind` answers *held*; after it, the binding
    decides.
    """
    pathway = ctx.emit_pathway
    pending = getattr(pathway, _PRE_BIND, None)
    if pending is None:
        pending = set()
        setattr(pathway, _PRE_BIND, pending)
    pending.add(effect)
    try:
        yield
    finally:
        pending.discard(effect)


def effect_at(ctx: HandlerContext, kind: str, path: str) -> Effect:
    """The effect a *kind* of retention declares **at a binding path**.

    ⚠ **The path is normalized**, and that is the whole reason this exists
    rather than `Effect(kind, path)` at each site. A retention is created and
    released at two different operations, which take their path from two
    different places — one from the install request's resource target, the
    other from the uninstall's — and a peer-relative spelling at one end with
    an absolute one at the other is a release that matches nothing and reads
    exactly like a release that worked.
    """
    return Effect(kind, ctx.emit_pathway.entity_tree.normalize_uri(path))


def request_entity(ctx: HandlerContext, h: Hash) -> Entity | None:
    """An entity by hash: this **request's view** first, then the store.

    An inbound EXECUTE's `included` is request-scoped — verified, resolvable
    for this dispatch, and persisted nowhere — so the content store alone no
    longer answers *"did the caller supply this"*. A store-only read reports a
    well-formed cross-peer install as *"capability not found"*, which reads as
    a caller error on a request nobody got wrong.
    """
    key = bytes(h)
    carried = (ctx.included or {}).get(key)
    if isinstance(carried, dict):
        try:
            return Entity.from_dict(carried)
        except Exception:
            pass
    return ctx.emit_pathway.content_store.get(key)


def mint_carry_under(
    ctx: HandlerContext, authority: dict[str, Any] | None, created_at: int,
) -> MintCarry:
    """Core ``-N`` rule 4 for a mint this dispatch makes under ``authority``.

    ``authority`` is the capability the mint is judged under, as dispatch
    hands it to a handler — bare ``data`` or ``{type, data}``; ``None`` is the
    presented capability (``ctx.caller_capability``). Its chain resolves
    through **this request's view** (:func:`request_entity`), where it was
    verified, then the store; where its root carries ``minted_under`` (a
    handler's grant), that chain follows, from wherever it is held
    (:func:`~entity_core.capability.delegation.chain_of`).

    Returns the :class:`~entity_core.capability.delegation.MintCarry`: a
    ``denied`` reason where a caveat of the chain forbids a child — the
    caller refuses ``403 capability_denied`` unless what it mints has empty
    ``grants`` (``-N`` N-e) — and otherwise the depth that remains and the
    ttl that clamps.
    """
    from entity_core.capability.delegation import mint_caveats_for

    cap = ctx.caller_capability if authority is None else authority
    data = cap.get("data") if isinstance(cap, dict) and isinstance(cap.get("data"), dict) else cap
    leaf = {"type": "system/capability/token", "data": data if isinstance(data, dict) else {}}

    def _lookup(h: bytes) -> dict[str, Any] | None:
        ent = request_entity(ctx, h)
        return ent.to_dict(include_hash=True) if ent is not None else None

    return mint_caveats_for(leaf, _lookup, created_at)


def keep_callers_chain(ctx: HandlerContext, effect: Effect) -> None:
    """Keep what a later read of the **caller's** capability will need.

    > *"The token's chain is persisted so the reader can answer after the
    > request (S-10)."* And companion item 20: a handler that stores a
    > capability to wield or present after the request binds every link, then
    > keeps each link's signature with its granter's identity.

    ⭐ **Without this, S-15 rule 3 is a bound that refuses everything.** Rule
    3 records the presented capability's hash as `parent`, and dispatch then
    reads that `parent` **from durable state** — deliberately, because a
    `parent` a caller could satisfy by carrying it is a parent that bounds
    nothing. But an inbound EXECUTE's `included` is request-scoped and persists
    nothing, so the token the caller presented is gone the moment the request
    ends: the next dispatch finds the `parent` unresolvable, treats it as
    revoked, and the handler never runs again.

    ⛔ **That is exactly how the cohort gate caught it.** Both K-38 rows failed
    on their **positive controls** — *"the handler answered
    403/permission_denied BEFORE its token was revoked, want 200"* — so the
    rule was enforcing, the mint was right, and the feature was inert. The
    local suite could not see it: its K-38 rows persist the caller token
    themselves to build the fixture, which is the one thing a wire caller does
    not do. **A fixture that sets up the durable state the behaviour depends on
    cannot test whether the behaviour establishes it.**

    ⚠ **One implementation, five callers.** `register`, `configure`, COMPUTE
    install, SUBSCRIPTION subscribe and INBOX accept all store authority for
    later, and the decision of *what* to keep has two traps that were paid for
    once each (below). A second copy is a second chance at either.
    """
    # ⚠ **Start from the HASH, not from `ctx.caller_capability`.** On the wire
    # the dispatcher sets that field to the capability entity's **bare `data`
    # dict**, not to `{type, data}`. Walking the bare dict finds no
    # `data.parent`, so the chain collapses to one link, and `Entity.from_dict`
    # on it builds an entity with **no type** — whose content hash is therefore
    # not the hash recorded as `parent`. The peer then persists a wrong-hash
    # entity and the real `parent` still resolves to nothing.
    #
    # ⛔ **That was the second time one cause reddened the same two gate
    # rows**, and the first fix (persisting the links at all) was necessary and
    # not sufficient. The local row meant to cover it built its fixture with
    # `token.to_dict(include_hash=True)` — the entity shape — so it exercised a
    # shape the dispatcher never produces. **A fixture that hands a handler a
    # better-formed value than the wire does is not a test of the wire path.**
    cap_hash = getattr(ctx, "caller_capability_hash", None)
    if not cap_hash:
        return
    from entity_core.capability.delegation import (
        ChainCollectStatus,
        collect_authority_chain,
    )

    def _lookup(h: bytes) -> dict[str, Any] | None:
        ent = request_entity(ctx, h)
        return ent.to_dict(include_hash=True) if ent is not None else None

    leaf = _lookup(bytes(cap_hash))
    if leaf is None:
        return

    try:
        collected = collect_authority_chain(leaf, _lookup)
    except Exception:  # noqa: BLE001 — a failed walk persists nothing
        return
    if collected.status != ChainCollectStatus.OK or not collected.chain:
        return

    persist_chain_proof(ctx, collected.chain, effect)


def persist_chain_proof(
    ctx: HandlerContext, chain: list[dict[str, Any]], effect: Effect,
    *, reset: bool = True,
) -> list[bytes]:
    """Keep what a **deferred** verification of ``chain`` will need, under
    ``effect``.

    For every link, in this order:

    1. the link itself into the content store and **retained** under
       ``effect`` — so it is *held*, which is both what makes the authority
       last and what lets step 3 run at all;
    2. the `system/peer` of each party it names (its granter or granters, and
       its grantee) — and `keep` stores the signer's identity itself, so this
       covers the grantee, whom nothing else would;
    3. the granter's signature over the link, through
       :func:`~entity_core.protocol.signature_binding.keep_signature`.

    ⚠ **Step 1 before step 3 is not an optimisation.** `keep` answers `404
    target_not_held` for a target the request merely carries, so a site that
    kept the signature first would store nothing and report success.
    """
    from entity_core.capability.token import get_multi_granter
    from entity_core.protocol.signature_binding import keep_signature

    pathway = ctx.emit_pathway
    store = pathway.content_store
    tree = pathway.entity_tree
    #: Every link this chain holds, for the `reset` below.
    held: list[bytes] = []

    for link_dict in chain:
        try:
            link = Entity.from_dict(link_dict)
        except Exception:
            continue
        link_hash = link.compute_hash()
        link_data = link.data or {}

        # (1) The link is the authority. Hold it for as long as the effect.
        if store.get(link_hash) is None:
            pathway.put_content_only(link)
        pathway.retentions.retain(link_hash, effect)
        held.append(link_hash)

        signers: list[bytes] = []
        granter = link_data.get("granter")
        multi = get_multi_granter(granter)
        if multi is not None:
            signers = [
                bytes(s) for s in multi.signers
                if isinstance(s, (bytes, bytearray)) and s
            ]
        elif isinstance(granter, (bytes, bytearray)) and granter:
            signers = [bytes(granter)]

        named = list(signers)
        grantee = link_data.get("grantee")
        if isinstance(grantee, (bytes, bytearray)) and grantee:
            named.append(bytes(grantee))

        # (2) Each party's identity. Durable store, deliberately: *"do we
        # already hold it"*, not *"did the request carry it"*.
        for party in named:
            if store.has(party):
                continue
            identity = request_entity(ctx, party)
            if identity is not None and identity.type == "system/peer":
                pathway.put_content_only(identity)

        # (3) The granter signature, through `keep` and nowhere else.
        for signer in signers:
            identity = request_entity(ctx, signer)
            if identity is None or identity.type != "system/peer":
                continue
            signature = find_request_signature(ctx, link_hash, signer)
            if signature is None:
                continue
            outcome = keep_signature(
                signature, dict(identity.data or {}), tree, store,
                is_held=pathway.is_held,
            )
            if not outcome.ok:
                logger.debug(
                    "%s did not keep a chain signature for link %s: %s (%s)",
                    effect, link_hash.hex()[:16], outcome.detail, outcome.code,
                )

    # ⭐ **THE REPLACEMENT CLAUSE, AND IT IS LAST ON PURPOSE** — DRAFT 9 item
    # 6: *"a retention ends … by a replacement"*, with *"the release follows
    # the write."* A re-install at the same path now retains exactly the chain
    # it presented, so a link the new chain does **not** hold is released and
    # *"a link the new chain also holds stays held."*
    #
    # ⛔ **Releasing first and retaining after would be the same two lines in
    # the wrong order, and it loses everything on a failed write** — which is
    # the case item 6 calls out by name: *"a failed replacing write leaves the
    # bound authority holding what it held."* Every retain above has already
    # happened, so this only ever drops.
    #
    # ⚠ Scoped to THIS effect. A link a second effect also retains — the
    # two-keeper case, a COMPUTE install and a SUBSCRIPTION relying on one
    # delegated link — is untouched.
    #
    # ``reset=False`` is for an operation that binds AFTER this call: it runs
    # the reset itself once its write has committed (E-14).
    if held and reset:
        pathway.retentions.reset(effect, held)
    return held


def make_bound_authority_reliance(pathway):
    """A DRAFT 9 item 6 reliance predicate for an effect whose authority is an
    entity **bound at `effect.path`**: the retention lasts while that binding
    does.

    > *"A retention ends when its authority is no longer bound — by its own
    > operation, by a plain `tree:put` removal of the binding, or by a
    > replacement."* (DRAFT 9 item 6)

    ⭐ **Two of those three are this predicate and the third is
    :meth:`Retentions.reset`**, and splitting them that way is what makes the
    pair implementable without chasing write paths:

    - *its own operation* and *a plain `tree:put` removal* both end with **no
      binding at the path**, which is what this answers — and it answers it at
      read time, so it does not matter that `:uninstall` calls
      `entity_tree.remove` directly and never reaches `emit`, nor that a plain
      `tree:put` removal is not the declaring extension's operation at all.
    - *a replacement* keeps the binding and changes what it relies on, so the
      writing operation re-establishes its own set with `reset` **after** the
      write, which is DRAFT 9's *"the release follows the write."*

    ⚠ **And a rebinding that changes only state must NOT release** (DRAFT 10
    item 6: a frozen subgraph, a decremented `remaining_executions`). It does
    not, because such a rebinding is a plain `tree:put` — the binding is still
    there, so this answers yes, and no handler ran to `reset` anything.
    """
    def relies(effect: Effect, _content_hash: bytes) -> bool:
        return pathway.entity_tree.get(effect.path) is not None

    return relies


def release_chain_proof(ctx: HandlerContext, effect: Effect) -> None:
    """The end event: ``effect`` retains nothing any more.

    What ``effect`` alone retained becomes unheld, and a kept signature whose
    target is no longer held becomes collectable — *"holding a signature is
    never a reason to hold its target"*. Anything a second effect also retains
    stays held, which is the two-keeper case.

    ⚠ **The kept signature is NOT removed here, and that is the rule, not an
    omission.** *"No operation removes a kept signature at a keeper's request:
    two parties that keep one signature keep one entry, and neither can remove
    it from under the other."* The lifetime is the target's.
    """
    ctx.emit_pathway.retentions.release(effect)


def find_request_signature(
    ctx: HandlerContext, target_hash: bytes, signer_hash: bytes,
) -> Entity | None:
    """A `system/signature` over ``target_hash`` by ``signer_hash``.

    The request's `included` first — located by `target` and `signer`, and
    nothing else carried is a candidate — then the signer's invariant pointer,
    where **no field is compared** (core §3.5, C item 2).

    This is a *locator*, so it returns a candidate rather than a verdict. The
    caller verifies: `keep` against the signer and target the fields name
    (which is `keep`'s ruled behaviour, since the caller is naming a
    signature), a reader against the key of the signer it expects.
    """
    from entity_core.crypto.identity import peer_id_from_identity_entity
    from entity_core.protocol.signature_binding import (
        pointer_candidate,
        signatures_over,
    )

    carried = signatures_over(target_hash, signer_hash, ctx.included or {})
    for candidate in carried:
        try:
            return Entity.from_dict(candidate)
        except Exception:
            continue

    identity = request_entity(ctx, signer_hash)
    if identity is None or identity.type != "system/peer":
        return None
    signer_peer_id = peer_id_from_identity_entity({"data": identity.data})
    bound = pointer_candidate(
        target_hash,
        signer_peer_id,
        ctx.emit_pathway.entity_tree,
        ctx.emit_pathway.content_store,
    )
    if bound is None:
        return None
    try:
        return Entity.from_dict(bound)
    except Exception:
        return None
