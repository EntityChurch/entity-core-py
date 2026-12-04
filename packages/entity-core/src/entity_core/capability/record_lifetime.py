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

from typing import Any

from entity_core.storage.content_store import ContentStore
from entity_core.storage.entity_tree import EntityTree

__all__ = [
    "POLICY_ROOT",
    "handshake_lifetime_ms",
    "policy_entry_is_live",
]

POLICY_ROOT = "system/capability/policy"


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
    * its `parent` — the capability the configurer presented — still resolves,
      is unrevoked and is itself valid. *"Revoking the configurer's token
      revokes what it configured."*

    ⚠ **The fall-through is to `default`, and go holds F98 open on it.** The
    text says an expired or failed entry *"falls through to `default`"*, and
    keystone's F98 asks for the opposite: that it match and grant **nothing**,
    so a restriction never lapses into the wider `default`. **go supports
    F98's ask and holds the text's behaviour meanwhile; so do we**, because a
    cohort split on an unruled point costs every seat a red row. If F98 is
    taken, this predicate's callers change, not this predicate.
    """
    import time

    from entity_core.capability.temporal import temporal_validity

    # S-8: the verifier's clock, and one `now` for both checks below — two
    # reads of the wall clock inside one predicate is how the entry and its
    # parent get judged at different instants.
    now = int(time.time() * 1000)

    expires_at = entry.get("expires_at")
    if isinstance(expires_at, int) and not isinstance(expires_at, bool):
        ok, _reason = temporal_validity(entry, now)
        if not ok:
            return False

    parent = entry.get("parent")
    if isinstance(parent, (bytes, bytearray)) and parent:
        from entity_core.capability.revocation import (
            DefaultRevocationContext,
            is_revoked,
        )

        parent_entity = content_store.get(bytes(parent))
        if parent_entity is None:
            # Unresolvable: a chain whose ancestry cannot be read cannot be
            # shown to be unrevoked (S-7's `is_revoked`, same arm).
            return False
        if is_revoked(
            parent_entity.to_dict(),
            DefaultRevocationContext(
                entity_tree=entity_tree, content_store=content_store,
            ),
        ):
            return False
        ok, _reason = temporal_validity(parent_entity.data, now)
        if not ok:
            return False
    return True


def _entry_at(
    entity_tree: EntityTree, content_store: ContentStore, pattern: str,
) -> dict[str, Any] | None:
    """The policy entry bound at ``pattern``, if a mint may read it.

    An entry whose ``grants`` are empty is a **withdrawal** of authority
    rather than a naming of a key, so it is not an entry a mint reads. Nor is
    one that is expired or whose `parent` has failed — see
    :func:`policy_entry_is_live`.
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
    if not policy_entry_is_live(data, entity_tree, content_store):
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
    """
    if not key_hash:
        return None

    patterns = _exact_match_patterns(content_store, key_hash, included)
    if peer_id and peer_id not in patterns:
        patterns.append(peer_id)

    for pattern in patterns:
        entry = _entry_at(entity_tree, content_store, pattern)
        if entry is None:
            continue
        ttl = entry.get("ttl_ms")
        if isinstance(ttl, int) and not isinstance(ttl, bool):
            return ttl
        return None

    default_entry = _entry_at(entity_tree, content_store, "default")
    if default_entry is not None:
        ttl = default_entry.get("ttl_ms")
        if isinstance(ttl, int) and not isinstance(ttl, bool):
            return ttl
    return None
