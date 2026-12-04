"""S-7's durable-write rule, stated once — and it is now **lifetime** (rev 9).

> *"A request causes a durable write only as (i) its operation's own
> authorized effect, or (ii) a record whose lifetime is bounded by the
> authority or request it records — a marker, a withdrawal, a peer revocation
> (S-9), an at-most-once record (S-5). **Carrying a thing persists nothing**
> (S-10). A specification that adds a store says which of the two it is."*

.. rubric:: What this module replaced, and why the replacement is smaller

This file was ``durable_write.py``, and it carried a **quota**: a declared
per-party count of durable writes, charged to *"a party the operator chose"*,
refusing past it with `429 rate_limited`. Revisions 4 to 8 grew that
mechanism one patch at a time — a per-revoker count, then charged to the
chain's root grantee, then durable across restarts with ``charged_to`` on the
records, then extended to every durable write, then a redefinition of
*chosen* by comparing a root's grants with the floor. **Revision 9 withdraws
all of it** (§15.1), and the reason is worth keeping: *"each step closed the
hole the previous one opened, and none asked whether a quota was the right
mechanism."* No reference system has one. X.509 keeps a CRL entry until the
certificate's validity has passed; UCAN keeps a revocation until the revoked
token would have expired; Kerberos tickets all expire. **The structural bound
every one of them uses is lifetime.**

The core already had half of it — a marker's `expires_at` is its chain's
earliest. The missing half was that the authority *anyone* can obtain without
an operator's act, what the handshake mints, did not have to expire. Revision
9 makes it expire (S-7), and then:

* a record's lifetime is known, so it can be discarded, so no count is needed;
* nothing needs to ask who was *chosen*, so the four leaks of that predicate
  (go's F-2…F-4, F-7, our `SA-PY-80`) dissolve rather than being patched.

.. rubric:: What is left here

Two questions, and both are about **lifetime**, never about identity:

* :func:`revocation_lifetime_known` — may this revoke be bound in the
  grow-only subtree at all? Yes when its target's chain resolves **and
  verifies here**, or when this peer authored the revoke. Otherwise the
  record's lifetime is unknown, which would make it a record that never
  expires, and it goes to the bounded cache with `cached: true`.
* :func:`policy_names_key` — does this peer's configuration name a key? S-9's
  configuration tier reads it, and it is a **lookup by key**, not a
  comparison of grants (rev 9: *"whether configuration names a key is a
  lookup by key"*).
"""

from __future__ import annotations

from typing import Any

from entity_core.storage.content_store import ContentStore
from entity_core.storage.entity_tree import EntityTree

__all__ = [
    "POLICY_ROOT",
    "handshake_lifetime_ms",
    "policy_names_key",
    "revocation_lifetime_known",
    "root_grant_names_the_seams",
    "without_seam_names",
]

POLICY_ROOT = "system/capability/policy"


def _entry_at(
    entity_tree: EntityTree, content_store: ContentStore, pattern: str,
) -> dict[str, Any] | None:
    """The policy entry bound at ``pattern``, if it has non-empty ``grants``.

    An entry whose ``grants`` are empty is a **withdrawal** of authority
    rather than a naming of a key, and both callers below want the same
    reading of *names* — so there is one function and not two.
    """
    bound = entity_tree.get(f"{POLICY_ROOT}/{pattern}")
    if not isinstance(bound, (bytes, bytearray)) or not bound:
        return None
    entry = content_store.get(bytes(bound))
    if entry is None:
        return None
    data = entry.data or {}
    grants = data.get("grants")
    if not isinstance(grants, list) or not grants:
        return None
    return data


def _exact_match_patterns(
    content_store: ContentStore,
    key_hash: bytes,
    included: dict[bytes, dict[str, Any]] | None = None,
) -> list[str]:
    """Both spellings of an exact match for ``key_hash``.

    The canonical hex of the identity hash, and the peer-id an operator may
    have configured before first contact (§3.6 rule 3). Reading only one of
    them is how a key the operator *did* name reads as a stranger.
    """
    patterns = [bytes(key_hash).hex()]

    identity = content_store.get(bytes(key_hash))
    identity_data: dict[str, Any] | None = None
    if identity is not None and identity.type == "system/peer":
        identity_data = identity.data
    elif included:
        carried = included.get(bytes(key_hash))
        if isinstance(carried, dict) and carried.get("type") == "system/peer":
            identity_data = carried.get("data")
    if isinstance(identity_data, dict):
        from entity_core.crypto.identity import peer_id_from_identity_entity

        peer_id = peer_id_from_identity_entity({"data": identity_data})
        if peer_id:
            patterns.append(peer_id)
    return patterns


def handshake_lifetime_ms(
    entity_tree: EntityTree,
    content_store: ContentStore,
    key_hash: bytes | None,
    *,
    peer_default_ms: int,
    peer_id: str | None = None,
    included: dict[bytes, dict[str, Any]] | None = None,
) -> int | None:
    """How long a capability minted **for this key** at the handshake lives.

    ``None`` means *no* ``expires_at``. S-7, rev 9 as **scoped by rev 10**:

    > *"Every capability the handshake or `connect:renew` mints for a key
    > **that no policy entry names** — from the floor and the `default` entry
    > alone — carries `expires_at`. … A policy entry that names a key sets
    > the lifetime of what the handshake and renewal mint for that key, by
    > its existing `ttl_ms` …; absent, the token has no `expires_at`. A key
    > matched only by `default` always gets one: the lesser of `default`'s
    > `ttl_ms` and the peer's own value."*

    .. rubric:: Why revision 9's unconditional MUST had to be scoped

    Revision 9 required `expires_at` on **every** handshake mint. Landed
    §6.9a.2 makes the policy grant at the handshake *"the path by which a
    remote peer receives authority over the local peer's namespace"* — so
    that MUST expired the operator's own remote authority, and with it every
    durable remote installation: a continuation's cross-peer dispatch chain,
    a compute subgraph's installation grant, a role derived by a remote
    administrator. **The threat it answered was a free identity's, and a key
    the operator named is not free** (rev 10 §16.1 (2)).

    ⚠ **This is a lookup by key, and it is deliberately NOT read off the
    grants the handshake is about to mint.** ``_get_grants_for_peer``
    short-circuits on ``debug_mode`` and ``admin_peer_ids`` before it ever
    consults the policy table, so a lifetime derived from the assembled
    grants would answer *"stranger"* for a key the operator plainly named —
    on exactly the peer a conformance run uses. The question *"does
    configuration name this key"* has one shape everywhere it is asked
    (S-9: *"a lookup by key, not a comparison of grants"*), and this is it.

    No new field: ``ttl_ms`` is landed §3.6's existing ceiling on tokens
    minted under the entry, which already reached the `request` path.
    """
    if not key_hash:
        return peer_default_ms

    patterns = _exact_match_patterns(content_store, key_hash, included)
    if peer_id and peer_id not in patterns:
        patterns.append(peer_id)

    for pattern in patterns:
        entry = _entry_at(entity_tree, content_store, pattern)
        if entry is None:
            continue
        # **A key this peer's configuration names.** Its lifetime is the
        # entry's, and none when the entry sets none: *"naming a key is the
        # operator's decision to give it durable authority here."*
        ttl = entry.get("ttl_ms")
        if isinstance(ttl, int) and not isinstance(ttl, bool) and ttl > 0:
            return ttl
        if isinstance(ttl, int) and not isinstance(ttl, bool):
            # A non-positive `ttl_ms` would mint a token that is not valid
            # now, which the same section forbids outright (*"a handshake
            # never returns a capability that is … not valid now on this
            # peer's clock"*). The lever for withdrawing authority is the
            # entry's `grants` or a deny entry (S-9), never a zero lifetime,
            # so this falls back to the peer's declared value rather than
            # handing back something dead.
            return peer_default_ms
        return None

    # **Matched only by `default`, or by nothing at all** — the floor. Either
    # way the key is a stranger and its authority expires; `default`'s own
    # `ttl_ms` can only shorten what the peer declares, never lengthen it.
    default_entry = _entry_at(entity_tree, content_store, "default")
    if default_entry is not None:
        ttl = default_entry.get("ttl_ms")
        if isinstance(ttl, int) and not isinstance(ttl, bool) and ttl > 0:
            return min(ttl, peer_default_ms)
    return peer_default_ms


def policy_names_key(
    entity_tree: EntityTree,
    content_store: ContentStore,
    key_hash: bytes,
    included: dict[bytes, dict[str, Any]] | None = None,
) -> bool:
    """Is ``key_hash`` named by an **exact-match** policy entry with grants?

    S-9's configuration tier, first limb. Two things it is deliberately
    **not**:

    * **the `default` entry**, which names no one — a floor every caller
      receives is not a choice of any caller;
    * **an entry whose `grants` are empty**, which is a withdrawal of
      authority rather than a choice.

    Both spellings of an exact match are read: the canonical hex of the
    identity hash, and the peer-id an operator may have configured before
    first contact (§3.6 rule 3).

    *(Named `policy_chosen` until revision 9. The word went with the chosen
    set; the lookup is the same one, and S-9 still needs it.)*
    """
    if not key_hash:
        return False
    return any(
        _entry_at(entity_tree, content_store, pattern) is not None
        for pattern in _exact_match_patterns(content_store, key_hash, included)
    )


#: The conformance surface (GUIDE-CONFORMANCE §7a; core §7). A handler
#: include **under** this prefix names the seams; `*` and `system/*` do not.
SEAMS_PREFIX = "system/validate/"


def root_grant_names_the_seams(target: Any, lookup: Any) -> bool:
    """Does this chain's **root** carry a grant entry naming the seams?

    §7, revision 10: a seam operation is authorized *"by a capability
    covering `system/validate/*`, which neither the floor (§4.4) nor the
    `default` entry may cover … The capability rule is the whole rule."*

    .. rubric:: Three readings existed, this is go's (c), and arch has not ruled

    The gate runs open-access peers, so the floor is effectively `*`, and `*`
    covers every handler — the seams included. So *"the floor may not cover
    it"* needs a mechanism, and the text names none:

    (a) **write an exclude into the floor's token.** Withdrawn at go: the
        subset relation requires a child to inherit every parent exclude, so
        **every delegator everywhere** must copy it. It broke go's own
        continuation dispatch chains and 19 check rows. This seat had
        already recorded the same shape as *"enforced at dispatch, never at
        the mint"* (go's `-08-b` §4.4).
    (b) **look up who the operator named** — the chain's root grantee
        against the policy table. **This is what this seat built**, as
        `chain_root_named_by_configuration`, and it is the private copy of
        *chosen* that revision 10 orders deleted (A-33): revision 9 withdrew
        the concept and revision 8's clause *"a caller the operator did not
        choose"* went with it.
    (c) **the root must name the seams** — this function. A seam call is
        refused unless the chain's **root** holds a grant entry whose
        handler include sits under `system/validate/`; a wildcard does not
        count. It reads the token alone, looks nothing up, and asks nothing
        of any delegator.

    **Why the root.** A child is a subset of its parent, so a holder of a `*`
    floor token can mint itself a child that names `system/validate/clock`.
    Only the root says what the operator issued.

    ⚠ **Pending arch's ruling (go's ask A-R10-1).** go built (c), measured
    it, and asked arch to put one sentence in §7 so three seats build the
    same thing. We build (c) too — not because it is ruled but because it is
    the only reading that costs a delegator nothing, and because a cohort
    split on an unruled reading is worse than a cohort wrong together: if
    arch rules otherwise, one function changes here.

    The mint-side half is :func:`without_seam_names`.
    """
    from entity_core.capability.delegation import (
        ChainCollectStatus,
        collect_authority_chain,
    )
    from entity_core.protocol.entity import Entity

    target_dict = target.to_dict() if isinstance(target, Entity) else target
    if not isinstance(target_dict, dict):
        return False

    collected = collect_authority_chain(target_dict, lookup)
    if collected.status != ChainCollectStatus.OK or not collected.chain:
        return False
    root_data = collected.chain[-1].get("data") or {}
    grants = root_data.get("grants")
    if not isinstance(grants, list):
        return False
    for entry in grants:
        if not isinstance(entry, dict):
            continue
        handlers = entry.get("handlers")
        includes = handlers.get("include") if isinstance(handlers, dict) else None
        if not isinstance(includes, list):
            continue
        for include in includes:
            if isinstance(include, str) and include.startswith(SEAMS_PREFIX):
                return True
    return False


def without_seam_names(grants: list[Any]) -> list[Any]:
    """``grants`` with every handler include under :data:`SEAMS_PREFIX` gone.

    The floor's and the `default` entry's grants, as a handshake mints them
    (§7, rev 10) — so *"neither the floor nor the `default` entry may cover
    `system/validate/*`"* is true of the **token**, which is what
    :func:`root_grant_names_the_seams` then reads.

    ⚠ **It narrows include lists and adds no exclude**, which is the whole
    difference from reading (a): nothing changes for a delegator, because a
    child derived from a parent that simply lacks an entry is still a subset.
    A grant set naming no seam is returned unchanged — including the
    identical object, so the common path allocates nothing and a `*` floor is
    untouched (a wildcard is not a seam name).
    """
    def _includes(entry: Any) -> list[Any]:
        handlers = getattr(entry, "handlers", None)
        if handlers is None and isinstance(entry, dict):
            handlers = entry.get("handlers")
        if isinstance(handlers, dict):
            found = handlers.get("include")
            return found if isinstance(found, list) else []
        found = getattr(handlers, "include", None)
        return found if isinstance(found, list) else []

    def _names_a_seam(entry: Any) -> bool:
        return any(
            isinstance(p, str) and p.startswith(SEAMS_PREFIX)
            for p in _includes(entry)
        )

    if not any(_names_a_seam(entry) for entry in grants):
        return grants

    import copy

    out: list[Any] = []
    for entry in grants:
        if not _names_a_seam(entry):
            out.append(entry)
            continue
        kept = [
            p for p in _includes(entry)
            if not (isinstance(p, str) and p.startswith(SEAMS_PREFIX))
        ]
        if not kept:
            # An entry left with no include at all grants nothing, and
            # keeping it would publish a grant that matches no handler.
            continue
        narrowed = copy.deepcopy(entry)
        handlers = (
            narrowed.get("handlers")
            if isinstance(narrowed, dict)
            else getattr(narrowed, "handlers", None)
        )
        if isinstance(handlers, dict):
            handlers["include"] = kept
        elif handlers is not None:
            handlers.include = kept
        out.append(narrowed)
    return out


def revocation_lifetime_known(
    target_hash: bytes,
    *,
    case_b: bool,
    authored_here: bool,
    lookup: Any,
    entity_tree: EntityTree | None,
    content_store: ContentStore | None,
    local_peer_id: str,
    local_identity_hash: bytes | None,
    included: dict[bytes, dict[str, Any]] | None = None,
) -> tuple[bool, list[dict[str, Any]] | None]:
    """Is this revoke's lifetime known here? ``(known, the chain)`` (rev 9).

    > *"A record is bound in the grow-only subtree **only when its lifetime is
    > known here**: the target's chain verifies to this peer by signature and
    > root — case (b) always presents it; case (a) presents it, or the store
    > holds it — or the revoke is authored by this peer itself."*

    The chain comes back with the verdict because the caller needs it for the
    very next question: the marker's `expires_at` is **that chain's earliest**
    (S-7), and resolving it twice is how the two answers drift apart.

    .. rubric:: Case (b) is always known, and it is not a shortcut

    `verify_request` admitted a case-(b) revoke only by resolving and
    rehashing the target's chain and verifying it to this peer — the three
    checks in :mod:`entity_core.capability.revoke_authority`. So by the time a
    handler asks, the answer is already yes, proven by a stricter predicate
    than this one re-runs. We still resolve the chain here, for the expiry.

    .. rubric:: Why `authored_here` is its own limb

    A revoke this peer authored on its own decision — `EXTENSION-ROLE`'s
    unassign, `EXTENSION-IDENTITY`'s cascade, an operator tool running
    in-process — is bound whatever its target resolves to. The peer is not
    going to flood itself, and a cascade whose markers went to an evictable
    cache would un-revoke an identity's whole delegation graph on a flood.
    """
    if entity_tree is None or content_store is None:
        # No peer state to read: nothing can be established, and the safe
        # direction for a *binding* decision is "not known". The caller
        # caches, which still refuses the link.
        return authored_here, None

    from entity_core.capability.revoke_authority import (
        chain_verifies_here,
        resolve_and_rehash_chain,
    )

    target = lookup(bytes(target_hash))
    if not isinstance(target, dict):
        # ⛔ **A bare hash with no chain reachable is the cache case** — K-23
        # rev 8/9: *"a case-(a) revoke of a hash with no chain carried →
        # `cached: true` unless authored by this peer."* An operator tool that
        # kept only the hash cannot present the chain and is told so, which is
        # honest; the remedy is to present it (arch's R9-6 note).
        return authored_here, None

    links = resolve_and_rehash_chain(target, lookup)
    if links is None:
        return authored_here, None

    if case_b:
        return True, links

    if chain_verifies_here(
        links,
        local_peer_id=local_peer_id,
        local_identity_hash=local_identity_hash,
        lookup=lookup,
        entity_tree=entity_tree,
        content_store=content_store,
        included=included,
    ):
        return True, links

    return authored_here, links
