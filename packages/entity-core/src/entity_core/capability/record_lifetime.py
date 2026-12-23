"""How long a capability the handshake or `connect:renew` mints lives — S-6.

> *"A handshake mint's lifetime is its policy entry's. A token the handshake
> or `renew` mints under a policy entry — `default` included — carries that
> entry's `ttl_ms` (landed §5.6's rules, `0` included); absent, no
> `expires_at`. What the floor alone grants is minted as landed §4.4 says."*

.. rubric:: What this module used to carry, and why almost all of it is gone

This file was ``durable_write.py``, then grew into the home of four separate
mechanisms. **Revisions 11 to 13 withdraw every one of them**, and the list
is worth keeping because each was built here, measured, and routed:

* **The quota** — a declared per-party count of durable writes, charged to
  *"a party the operator chose"*, refusing past it with `429 rate_limited`.
  Withdrawn at revision 9: *"each step closed the hole the previous one
  opened, and none asked whether a quota was the right mechanism."*
* **The seam rule** (``root_grant_names_the_seams``, ``without_seam_names``,
  ``SEAMS_PREFIX``) — go's reading (c) of the conformance-handler
  restriction, which all three seats built on 2026-10-10 and which
  **revision 11 withdrew the next morning** (protocol `42ee763`): *"a token
  grants what it grants."* The restriction decided by *who a party is*,
  which §0.2 now forbids outright.
* **``policy_names_key``** — S-9's configuration tier, a lookup by key.
  S-9 (peer-key revocation) is withdrawn from the proposal entirely
  (§0.4): *"a stolen identity key is that identity."*
* **``revocation_lifetime_known``** — the grow-only-vs-cache decision for a
  revocation marker, with case (b) and the bounded cache tier. Revision 12
  deletes case (b), the cache tier and the grow-only reservation; a marker
  is simply the write `revoke`'s authority caused, kept as landed.

⚠ **The stranger/named-key split went with them.** Revision 10 made a
handshake token's lifetime depend on whether a policy entry *named* the key —
a stranger's expired, a named key's was its entry's. Revision 12 deletes the
floor's forced `expires_at`, so there is no longer anything to distinguish:
the lifetime is the entry's `ttl_ms` whenever an entry applies, and no
`expires_at` otherwise. One lookup, no identity question.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from entity_core.capability.temporal import UINT64_MAX
from entity_core.storage.content_store import ContentStore
from entity_core.storage.entity_tree import EntityTree

if TYPE_CHECKING:
    from entity_core.capability.delegation import MintCarry

__all__ = [
    "POLICY_ROOT",
    "HandshakeTerms",
    "PolicyMatch",
    "handshake_lifetime_ms",
    "handshake_terms",
    "match_policy_entry",
    "minted_under_is_live",
    "policy_entry_is_live",
    "stored_token_not_live",
]

POLICY_ROOT = "system/capability/policy"
POLICY_ENTRY_TYPE = "system/capability/policy-entry"


def policy_entry_is_live(
    entry: dict[str, Any],
    entity_tree: EntityTree,
    content_store: ContentStore,
) -> bool:
    """Is this policy entry one a mint may read? (S-15 rules 2 and 3)

    > *"A mint under an entry (`request`, the handshake, `renew`) refuses an
    > expired or revoked entry as **no entry**, and its token's `expires_at`
    > is no later than the entry's."*

    Two questions, both about the entry's own liveness:

    * its `expires_at` has not passed (S-8's predicate, the verifier's clock);
    * its `minted_under` — the capability the configurer presented — still
      resolves, is unrevoked and is itself valid. *"Revoking the configurer's
      token revokes what it configured."*

    ⭐ **The field is `minted_under`, not `parent` — C-10's second reading
    (DRAFT 4).** This entry type never had §5.5's sense, so the rename here is
    total. **A reader left on `parent` reads an absent link and answers
    `True`**, which is rule 3 inverted: a configurer's revoked token would
    keep its policy entry alive.

    ⭐ **F98 is RULED (revision 15) and it changed this predicate's callers,
    exactly as the note here predicted.** The question was what an expired or
    parent-failed entry does next: the old text said it *"falls through to
    `default`"*, and keystone's F98 asked for the opposite. The ruling is
    F98's — *"it still matches and grants nothing"* — so **liveness is now
    reported rather than acted on**: see :func:`match_policy_entry`, which
    matches on whether an entry is *bound*, and :class:`PolicyMatch`, which
    decides what a dead one contributes.

    ⚠ **This predicate is unchanged, and that is the point.** Three callers
    each read *"not live"* as *"not there"*, and because they then fell
    through independently they disagreed about the consequence — the
    handshake lapsed into `default`'s grants while `request` refused. The
    repair belongs where the fall-through is, never here.
    """
    import time

    from entity_core.capability.temporal import temporal_validity

    # S-8: the verifier's clock, and one `now` for both checks below — two
    # reads of the wall clock inside one predicate is how the entry and its
    # parent get judged at different instants.
    now = int(time.time() * 1000)

    # ⛔ **An entry that does not decode is DEAD** (core `-F` F12, §12.3):
    # *"losing state never widens authority"* (§5.1, `-K`) and *"a grant the
    # verifier cannot read grants nothing"* (§3.6). Both fields below were
    # read only when well-typed and otherwise SKIPPED, so a `minted_under`
    # that is not a `system/hash` read as absent — the entry **live**, its
    # grants applied with the authority it rests on unread — and so did an
    # `expires_at` that is not a timestamp. Only a corrupted store reaches
    # either, since `configure` validates what it stores. A present null is
    # absent (§1.3), not undecodable.
    if entry.get("expires_at") is not None:
        ok, _reason = temporal_validity(entry, now)
        if not ok:
            return False
    # `ttl_ms` too: read only when an int, a malformed one supplied no
    # lifetime, so a live entry's grants were minted with **no** `expires_at`
    # — the widest token for the input the operator wrote least legibly.
    ttl_ms = entry.get("ttl_ms")
    if ttl_ms is not None and (not isinstance(ttl_ms, int) or isinstance(ttl_ms, bool)):
        return False

    parent = entry.get("minted_under")
    if parent is None:
        return True
    if not isinstance(parent, (bytes, bytearray)) or not parent:
        return False
    return minted_under_is_live(bytes(parent), entity_tree, content_store, now_ms=now)


def minted_under_is_live(
    link: bytes,
    entity_tree: EntityTree,
    content_store: ContentStore,
    *,
    now_ms: int,
) -> bool:
    """Does the chain a stored entry's `minted_under` names still stand?

    ⭐ **The one predicate every reader of `minted_under` calls** (core `-F`
    F6 and F8): handler-grant dispatch, a policy entry, and IDENTITY's
    `peer_config` through :func:`policy_entry_is_live`. Three copies had been
    two readings: dispatch re-read the root's issuance record and every
    link's interval, a policy entry neither (SA-PY-150).

    * **Every link's revocation** (§5.1 `is_revoked`), and an unresolvable
      chain is revoked: ancestry that cannot be read cannot be shown to be
      unrevoked (S-7, same arm).
    * **Every link's validity** (§5.5 *Validity*), not the named link's alone
      (`-F` §11.2: §5.6 bounds a child's expiry by its parent's and bounds no
      start).
    * **Every link a `system/capability/token`** (core `-H` H1).
    * **Not the root's issuance record** (§5.1: *"A stored entry carrying
      `minted_under` (§6.2) does not read its root's record"*; `-F` §10.1). A
      drop ends the root when presented; a `revoke` ends this too.
    * **Every `minted_under` hop** (rule 3; arch `-21-h` A-21h-1, keystone
      F371). Where a chain's root carries `minted_under` of its own — a grant
      a handler minted on its own behalf — the walk goes on through it and
      judges that chain the same way, as :func:`~entity_core.capability.
      delegation.chain_of` does for rule 4: *"Revoking the caller's token
      revokes what it minted"* holds only so. Fail-closed on a hop that does
      not resolve, a cycle, or a walk past the bound.

    ⛔ **This read stopped at the first chain's root**, so with C revoked, a
    grant two own-behalf hops under it (G2 ``minted_under`` G1 ``minted_under``
    C) stayed live: G1's own chain was read, and C, one ``minted_under``
    further up, never was. go's ``CheckParentLink`` had the same shape until
    ``658ddf1c``. No wire row reaches an own-behalf mint;
    ``tests/unit/test_a21h1_rule3_reads_every_minted_under_hop.py`` holds it.
    """
    from entity_core.capability.delegation import _MINT_CHAIN_MAX
    from entity_core.capability.revocation import (
        DefaultRevocationContext,
        is_revoked,
        resolve_chain_links,
    )
    from entity_core.capability.temporal import temporal_validity

    revocation_ctx = DefaultRevocationContext(
        entity_tree=entity_tree, content_store=content_store,
    )
    seen: set[bytes] = set()
    walked = 0
    hop: bytes = bytes(link)
    while True:
        if hop in seen:
            return False
        seen.add(hop)
        named = content_store.get(hop)
        if named is None:
            return False
        if is_revoked(named.to_dict(), revocation_ctx):
            return False
        links = resolve_chain_links(
            named.to_dict(include_hash=True), entity_tree, content_store,
        )
        if not links:
            return False
        walked += len(links)
        if walked > _MINT_CHAIN_MAX:
            return False
        # ⛔ **Core `-H` H1 at stored authority** (§6.5; row H-3): every link
        # is a `system/capability/token`, or the chain grants nothing. Read
        # without its type, an entity the granter signed for another purpose
        # stood in a stored chain as a delegation.
        if any(each.get("type") != "system/capability/token" for each in links):
            return False
        if not all(
            temporal_validity(each.get("data") or {}, now_ms)[0] for each in links
        ):
            return False
        under = (links[-1].get("data") or {}).get("minted_under")
        if under is None:
            return True
        if not isinstance(under, (bytes, bytearray)) or not under:
            return False
        hop = bytes(under)


def stored_token_not_live(
    token_hash: bytes,
    entity_tree: EntityTree,
    content_store: ContentStore,
    *,
    now_ms: int,
) -> str | None:
    """Why a token a handler stored for later use is not live, or ``None``.

    Core §6.5 *a handler that stores authority for later*, at its later use:
    the token is verified from what the handler persisted — **held**, its
    chain resolves from this peer's store, **every link a
    `system/capability/token`** (core `-H` H1, exact; Amendment 2 names this
    reader), every link temporally valid at ``now_ms``, no link revoked
    (§5.1 `is_revoked`), and the root's **issuance record** held (§5.5 *Root
    trust*). Unlike :func:`minted_under_is_live`, the record is read: this is
    the token itself presented later, not an entry minted under one.

    The one reader for subscription's delivery liveness and compute's
    reactive re-evaluation (`EXTENSION-COMPUTE` proposal *a reactive
    re-evaluation verifies the authority it runs under*, `stored_authority_valid`).

    Raises on a store failure rather than answering: a read that fails is
    neither *"live"* nor a verdict, and each caller decides what it does.
    """
    from entity_core.capability.issuance import holds_issuance_record
    from entity_core.capability.revocation import (
        DefaultRevocationContext,
        chain_links,
        is_revoked,
    )
    from entity_core.capability.temporal import temporal_validity
    from entity_core.protocol.entity import Entity

    token = content_store.get(bytes(token_hash))
    if token is None:
        return "not held"
    token_dict = token.to_dict(include_hash=True)
    revocation_ctx = DefaultRevocationContext(entity_tree=entity_tree, content_store=content_store)
    links = chain_links(token_dict, revocation_ctx)
    if not links:
        return "chain does not resolve"
    if any(link.get("type") != "system/capability/token" for link in links):
        return "a link is not a system/capability/token"
    for link in links:
        ok, reason = temporal_validity(link.get("data") or {}, now_ms)
        if not ok:
            return f"a link is {reason}"
    if is_revoked(token_dict, revocation_ctx):
        return "revoked"
    root = links[-1]
    root_hash = root.get("content_hash") or Entity.from_dict(root).compute_hash()
    if not holds_issuance_record(entity_tree, root_hash):
        return "no issuance record of its root"
    return None


@dataclass(frozen=True)
class PolicyMatch:
    """The policy entry a lookup **matched**, and whether it is live — F98.

    > *"An entry that is expired, or whose `parent` is expired or revoked,
    > still matches and grants nothing: it suppresses the fallback exactly as
    > an entry with empty `grants` does, so a restriction never lapses into
    > `default`."* (§6.2 `configure`, 0.8.3.26)

    **Matching and granting are two questions, and conflating them is the
    defect F98 names.** A dead entry is still the operator's statement about
    this identity: it matches, so the search stops; and it allows nothing, so
    its `grants` contribute nothing. What it keeps are its *restrictions* —
    the suppression of `default`, and its `ttl_ms`.

    ⛔ **Why DRAFT 1 of B's C-9 was wrong, in one sentence** (keystone F100):
    reading *"contributes nothing"* as dropping `ttl_ms` too leaves nothing to
    supply a lifetime once `default` is suppressed, so by §4.4 the token has
    **no** `expires_at` — the same entry alive gives a one-hour token and dead
    gives an unbounded one. **The dead entry's lifetime is the withdrawal
    latency the operator chose for that identity, so its death is when it
    matters most.** Taking `ttl_ms` can only shorten a token, so this never
    widens.

    ⚠ **And the other direction is just as wrong**: go's reading, where the
    past `expires_at` caps the token so it is born expired, makes a named
    identity's floor *worse than a stranger's*. §6.2 caps *"a mint under a
    **live** entry"*, and :attr:`expires_at_cap` is `None` for a dead one.
    """

    pattern: str
    data: dict[str, Any]
    live: bool

    @property
    def grants(self) -> list[Any]:
        """What the entry contributes. **A dead entry contributes nothing.**"""
        if not self.live:
            return []
        raw = self.data.get("grants")
        return raw if isinstance(raw, list) else []

    @property
    def grants_are_malformed(self) -> bool:
        """`grants` not an array on a LIVE entry.

        :func:`match_policy_entry` never returns one: since core `-F` F12 an
        entry whose `grants` is not an array does not decode and matches
        DEAD, so this is ``False`` for every match it makes. Kept for a
        :class:`PolicyMatch` built by hand.
        """
        return self.live and not isinstance(self.data.get("grants"), list)

    @property
    def ttl_ms(self) -> int | None:
        """The entry's `ttl_ms`, alive or dead — a restriction, so it holds."""
        ttl = self.data.get("ttl_ms")
        if isinstance(ttl, int) and not isinstance(ttl, bool):
            return ttl
        return None

    @property
    def expires_at_cap(self) -> int | None:
        """The `expires_at` a mint under this entry takes, or ``None``.

        §6.2: *"A mint under a **live** entry (`request`, the handshake,
        `renew`) gives its token an `expires_at` no later than the entry's."*
        A dead entry caps nothing, because it bounded what it granted and it
        now grants nothing.
        """
        if not self.live:
            return None
        cap = self.data.get("expires_at")
        if isinstance(cap, int) and not isinstance(cap, bool):
            return cap
        return None


def match_policy_entry(
    entity_tree: EntityTree,
    content_store: ContentStore,
    patterns: list[str],
    *,
    include_default: bool = True,
) -> PolicyMatch | None:
    """The entry that matches, searching ``patterns`` then `default` — F98.

    ``patterns`` are the spellings of one exact match, in precedence order
    (the identity hash's hex, then a Base58 peer-id an operator may have
    configured before first contact). The **first one bound to a readable
    entry wins**, and `default` is reached only when none of them is bound.

    ``None`` means *no entry covers this identity* — the floor alone.

    ``include_default=False`` asks the narrower question *"did the operator
    name this key"*, which `default` cannot answer because it names no one.

    ⚠ **Liveness is reported, never used to keep searching.** Every caller
    before F98 read a dead entry as absent and fell through, and the three
    that did so in this tree disagreed about what happened next. One
    derivation, three readers: a dead exact-match entry can no longer lapse
    into `default` at the handshake while refusing at `request`.
    """
    searched = [*patterns, "default"] if include_default else list(patterns)
    for pattern in searched:
        if not pattern:
            continue
        bound = entity_tree.get(f"{POLICY_ROOT}/{pattern}")
        if bound is None:
            continue
        # ⛔ **Bound and unreadable is DEAD, never absent** (core `-F` F12,
        # §12.3): *"an entry is found by its path, so one that is stored there
        # matches."* Each of these read as no entry and fell through to
        # `default`, so a corrupted entry that RESTRICTED an identity lapsed
        # into the wider baseline: a binding that is not a hash, an entity
        # this peer does not hold, one of another type, one whose `data` is
        # not a map. It now matches, grants nothing and supplies nothing.
        entry = (
            content_store.get(bytes(bound))
            if isinstance(bound, (bytes, bytearray)) and bound else None
        )
        data = getattr(entry, "data", None)
        if (
            entry is None
            or entry.type != POLICY_ENTRY_TYPE
            or not isinstance(data, dict)
        ):
            return PolicyMatch(pattern=pattern, data={}, live=False)
        # ⛔ **`grants` that is not an array does not decode as a policy
        # entry** (§6.2 `system/capability/policy-entry`: `grants` is a
        # required `array_of`), so F12 makes it DEAD too, at every reader.
        # It read LIVE, and the readers split: `request` answered `500`
        # while the handshake minted the floor capped by the live entry's
        # `expires_at`. Dead keeps the entry's restrictions (`ttl_ms`, the
        # suppression of `default`) and contributes no grants and no cap.
        if not isinstance(data.get("grants"), list):
            return PolicyMatch(pattern=pattern, data=data, live=False)
        return PolicyMatch(
            pattern=pattern,
            data=data,
            live=policy_entry_is_live(data, entity_tree, content_store),
        )
    return None


def _exact_match_patterns(
    content_store: ContentStore,
    key_hash: bytes,
    included: dict[bytes, dict[str, Any]] | None = None,
) -> list[str]:
    """Both spellings of an exact match for ``key_hash``.

    The canonical hex of the identity hash, and the peer-id an operator may
    have configured before first contact (§3.6 rule 3). Reading only one of
    them is how a key the operator *did* name reads as unnamed.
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
    peer_id: str | None = None,
    included: dict[bytes, dict[str, Any]] | None = None,
    now_ms: int | None = None,
) -> int | None:
    """The `ttl_ms` of the policy entry a handshake mint for ``key_hash``
    falls under, or ``None`` for no ``expires_at`` (S-6).

    > *"A token the handshake or `renew` mints under a policy entry —
    > `default` included — carries that entry's `ttl_ms`; absent, no
    > `expires_at`."*

    An exact-match entry is read first, then `default`. ``None`` comes back
    for a key no entry covers (the floor alone, minted as landed §4.4 says)
    and for an entry that sets no `ttl_ms`.

    .. rubric:: `ttl_ms: 0` is honoured, not replaced

    Revision 10's version fell back to a peer default on a non-positive
    `ttl_ms`, reasoning that a dead token is worse than a long one. K-24 now
    drives the opposite — *"`ttl_ms: 0` → `403 capability_expired`"* — so
    `0` is returned as `0` and §5.5's empty-interval arm refuses it. The
    lever for withdrawing authority is the entry's `grants`; a zero lifetime
    is the operator saying *mint nothing usable*, and inventing a lifetime
    they did not write is the fail-open.

    ⚠ **This is a lookup by key and is deliberately NOT read off the grants
    the handshake is about to mint.** ``_get_grants_for_peer``
    short-circuits on ``debug_mode`` and ``admin_peer_ids`` before it
    consults the policy table, so a lifetime derived from the assembled
    grants would miss an entry the operator plainly wrote — on exactly the
    peer a conformance run uses.

    .. rubric:: A DEAD entry still supplies its `ttl_ms` — F98, ruled

    Revision 15 settles what an expired entry (or one whose `parent` died)
    does: it **matches**, so it suppresses `default`, and it keeps its
    restrictions. ``ttl_ms`` is a restriction, so it still sets the lifetime
    — see :class:`PolicyMatch`, where the two wrong readings are recorded.

    .. rubric:: A LIVE entry's `expires_at` caps this mint too — §6.2

    > *"A mint under a **live** entry (`request`, **the handshake**,
    > `renew`) gives its token an `expires_at` no later than the entry's."*

    ⛔ **The cap was built at `request` and nowhere else.** An entry with
    `ttl_ms: 1 h` whose own authority expires in three minutes minted a
    one-hour handshake token — three minutes of it covered by the authority
    that configured the entry and fifty-seven not. §6.2 names all three
    mints in one sentence and exactly one of them had the rule; go's
    `c9_dead_entry_keeps_ttl_not_expiry` positive control is what reads it.

    ⚠ **A dead entry caps nothing** (C-9), which is why this reads
    :attr:`PolicyMatch.expires_at_cap` and not the field: capping on a past
    `expires_at` mints a token born expired and makes a named identity's
    floor worse than a stranger's.
    """
    return handshake_terms(
        entity_tree, content_store, key_hash,
        peer_id=peer_id, included=included,
        now_ms=int(time.time() * 1000) if now_ms is None else now_ms,
    ).lifetime_ms


@dataclass(frozen=True)
class HandshakeTerms:
    """What a handshake or `renew` mint for one key carries — S-6 and core
    ``-N``'s §4.4 sentence, read at ONE instant.

    ``lifetime_ms`` is relative to the mint's ``now_ms`` (``None``: no
    ``expires_at``); ``delegation_caveats`` is what the token carries
    (``None``: none).
    """

    lifetime_ms: int | None
    delegation_caveats: dict[str, Any] | None


def handshake_terms(
    entity_tree: EntityTree,
    content_store: ContentStore,
    key_hash: bytes | None,
    *,
    peer_id: str | None = None,
    included: dict[bytes, dict[str, Any]] | None = None,
    now_ms: int,
) -> HandshakeTerms:
    """:func:`handshake_lifetime_ms`'s lifetime and core ``-N``'s carry, both
    read against the mint's own ``now_ms``.

    ⭐ **Core `-N` DRAFT 1, §4.4: *"A handshake mint is bounded by the caveats
    of the chain its live policy entry was minted under `[MUST]`, `renew`
    included."*** The token carries the ``max_delegation_depth`` §5.7's
    ``mint_caveats`` gives that chain with the entry as its child, and its
    lifetime is clamped within the chain's least ``max_delegation_ttl``. So
    the token sits where the entry sits (CAVEAT-MINT-6: an entry configured
    under a leaf carrying ``max_delegation_depth: 2`` gives the token ``1``).
    The floor rides in the same token and is restricted with it. An entry
    with no ``minted_under`` (the peer's own configuration) imposes none; a
    dead entry, like its ``expires_at``, bounds nothing it no longer grants.

    ⚠ **Where the chain DENIES a child** — reachable for an entry written
    with empty ``grants``, which ``configure`` admits under any caveat (N-e)
    — or does not resolve, the token carries ``max_delegation_depth: 0`` and
    still takes the ttl clamp: used and not delegated. The draft does not say
    which; it is entity-core-go's reading, and the one that neither breaks the
    §4.4 floor nor passes authority on.

    ⛔ **``now_ms`` is required, and it is the MINT's.** The entry's
    ``expires_at`` cap is handed back as a lifetime the caller adds to its
    own clock; read on a clock earlier than the mint's, the token outlives
    its entry by the gap. entity-core-go hit exactly that once chain
    resolution sat between the two reads
    (``c9_dead_entry_keeps_ttl_not_expiry``, 2 of 4 passes); this seat's
    `renew` and dialer read the lifetime first and the mint's clock after.
    """
    empty = HandshakeTerms(lifetime_ms=None, delegation_caveats=None)
    if not key_hash:
        return empty

    patterns = _exact_match_patterns(content_store, key_hash, included)
    if peer_id and peer_id not in patterns:
        patterns.append(peer_id)

    match = match_policy_entry(entity_tree, content_store, patterns)
    if match is None:
        return empty
    ttl = match.ttl_ms
    cap = match.expires_at_cap
    lifetime = ttl
    if cap is not None:
        # The entry's own expiry, handed back as the **lifetime** this caller
        # adds to its own clock, because that is the shape all three call
        # sites consume. `max(0, …)` is unreachable under a live entry; if it
        # ever is reached, `0` is already this function's answer for *"mint
        # nothing usable"* and §5.5's empty-interval arm refuses it.
        remaining = max(0, cap - now_ms)
        lifetime = remaining if ttl is None else min(ttl, remaining)

    carry = _entry_carry(match, content_store, now_ms)
    if carry is None:
        return HandshakeTerms(
            lifetime_ms=_representable(now_ms, lifetime), delegation_caveats=None,
        )
    return HandshakeTerms(
        lifetime_ms=_representable(now_ms, carry.clamp_lifetime(lifetime)),
        delegation_caveats=carry.caveats(),
    )


def _representable(now_ms: int, lifetime_ms: int | None) -> int | None:
    """``lifetime_ms``, or ``None`` where ``now_ms + lifetime_ms`` is not a
    ``primitive/uint``.

    ⛔ **R-A5, core ``-N`` Amendment 1 §10.3: an unrepresentable bound DROPS
    OUT** (*"a term of §5.6's minimum, and drops out (§5.6 rule 3)"*). The
    lifetime here is the least of its terms, so it is unrepresentable only
    when every defined term is, and then none bounds the token: the answer
    is *no lifetime*. Handing the sum on instead left the mint to omit
    ``expires_at`` while the reuse rule still read a lifetime, so a token
    with none was never reused and every reconnect minted afresh and revoked
    the token the holder was using (B1). entity-core-go's own form of this
    defect (``-10-b`` §5 item 3) wrapped instead: ``max_delegation_ttl``
    2^64−1 minted a token expiring before its own ``created_at``.
    """
    if lifetime_ms is None or now_ms + lifetime_ms <= UINT64_MAX:
        return lifetime_ms
    return None


def _entry_carry(
    match: PolicyMatch, content_store: ContentStore, now_ms: int,
) -> MintCarry | None:
    """Core ``-N`` rule 4 for a mint under a LIVE entry: the
    :class:`~entity_core.capability.delegation.MintCarry` of the chain its
    ``minted_under`` names, or ``None`` when it imposes none (dead, or the
    peer's own entry)."""
    from entity_core.capability.delegation import MintCarry, mint_caveats_for

    if not match.live:
        return None
    under_hash = match.data.get("minted_under")
    if not isinstance(under_hash, (bytes, bytearray)) or not under_hash:
        return None

    def _lookup(h: bytes) -> dict[str, Any] | None:
        ent = content_store.get(bytes(h))
        return ent.to_dict(include_hash=True) if ent is not None else None

    under = _lookup(bytes(under_hash))
    if under is None:
        return MintCarry(depth=0)
    carry = mint_caveats_for(under, _lookup, now_ms)
    if carry.denied is not None:
        return MintCarry(depth=0, ttl=carry.ttl)
    return carry
