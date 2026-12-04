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
    "chain_root_named_by_configuration",
    "policy_names_key",
    "revocation_lifetime_known",
]

POLICY_ROOT = "system/capability/policy"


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
    paths = [f"{POLICY_ROOT}/{bytes(key_hash).hex()}"]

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
            paths.append(f"{POLICY_ROOT}/{peer_id}")

    for path in paths:
        bound = entity_tree.get(path)
        if not isinstance(bound, (bytes, bytearray)) or not bound:
            continue
        entry = content_store.get(bytes(bound))
        if entry is None:
            continue
        grants = (entry.data or {}).get("grants")
        if isinstance(grants, list) and grants:
            return True
    return False


def chain_root_named_by_configuration(
    target: Any,
    lookup: Any,
    *,
    entity_tree: EntityTree,
    content_store: ContentStore,
    local_identity_hash: bytes | None = None,
    included: dict[bytes, dict[str, Any]] | None = None,
) -> bool:
    """Is this chain's root grantee named by this peer's **configuration**?

    The **only** surviving caller is the declared-seams rule, K-35, which
    revision 9 keeps as revision 7 wrote it: *"a seam operation is authorized
    by a capability covering `system/validate/*`, which neither the floor
    (§4.4) nor the `default` entry may cover."*

    .. rubric:: Why this is not the chosen set coming back

    Revision 9 withdrew *chosen* and every rule conditioned on it. What it
    withdrew were the **provenance** limbs — *"a root bound by an act of its
    operator"* (rev 7), *"the grantee of a root this peer signed whose grants
    the floor and `default` do not cover"* (rev 8's subset test) — and the
    things they were read for: a payer, a quota, a retention tier. Each
    leaked, because each inferred an operator's intent from a **write** or
    from a **comparison of grants** (our `SA-PY-80`, go's F-2…F-4, F-7).

    What is left is a **lookup by key under the current configuration**,
    which is the shape revision 9 explicitly endorses for S-9: *"whether
    configuration names a key is a lookup by key, not a comparison of
    grants."* Three limbs, no provenance, no stored record of how anything
    was minted:

    1. **this peer itself** — it is its own operator;
    2. **an exact-match policy entry with non-empty `grants`** naming the
       root's grantee;
    3. **a multi-granter root valid here** — §5.5 M6 makes it valid only
       where this peer signed it, and S-11 (1) lets this peer sign only a
       group it **holds**, so the signature is a configuration fact.

    ⚠ **Enforced at dispatch, never at the mint.** Excluding the seam prefix
    from the floor's grants at the mint is the shape that broke every child
    delegated from a floor capability at go (`-08-b` §4.4), because a child
    must inherit every exclude its parent carries. The floor at this peer is
    narrow enough that the ordinary scope check already refuses a floor-only
    caller — but `debug_mode` and an `admin_peer_ids` entry both hand out
    `default_grants`, and a peer started for a conformance run is exactly the
    peer that has them, so the dispatch check is what actually binds.
    """
    from entity_core.capability.delegation import (
        ChainCollectStatus,
        collect_authority_chain,
    )
    from entity_core.capability.multi_granter import root_signature_count_is_met
    from entity_core.capability.revoke_authority import signed_by_local_peer
    from entity_core.capability.token import get_multi_granter
    from entity_core.protocol.entity import Entity

    target_dict = target.to_dict() if isinstance(target, Entity) else target
    if not isinstance(target_dict, dict):
        return False

    collected = collect_authority_chain(target_dict, lookup)
    if collected.status != ChainCollectStatus.OK or not collected.chain:
        return False
    root = collected.chain[-1]
    root_data = root.get("data") or {}

    multi = get_multi_granter(root_data.get("granter"))
    if multi is not None:
        from entity_core.capability.multi_granter import peer_holds_group

        if peer_holds_group(entity_tree, multi) or signed_by_local_peer(
            entity_tree, content_store, root, local_identity_hash,
        ):
            return True
        # A root that verifies **for this request** carries the choice too:
        # the only record of a signature this peer made on a root it has not
        # bound may be in the request that carried it, and reading the
        # durable state alone made the predicate circular — four
        # `multisig.withdrawal_*` rows went red on a root this peer had
        # signed and admitted (go's G-1, which arch ruled: *"its verified
        # signature is the choice. Located is not verified"*).
        return bool(
            local_identity_hash is not None
            and _signed_here_for_request(
                root, local_identity_hash, entity_tree, content_store, included,
            )
            and root_signature_count_is_met(
                root, entity_tree, content_store, None, included,
            ),
        )

    grantee = root_data.get("grantee")
    if not isinstance(grantee, (bytes, bytearray)) or not grantee:
        return False
    grantee = bytes(grantee)
    if local_identity_hash and grantee == bytes(local_identity_hash):
        return True
    return policy_names_key(entity_tree, content_store, grantee, included)


def _signed_here_for_request(
    root: dict[str, Any],
    local_identity_hash: bytes,
    entity_tree: EntityTree,
    content_store: ContentStore,
    included: dict[bytes, dict[str, Any]] | None,
) -> bool:
    """Does this peer's signature over ``root`` verify, **for this request**?

    ``included`` first, then the bound pointer. Safe to read from the
    request: only this peer's key can produce a signature over this root, and
    S-11 (1) lets a co-sign path produce one only for a group this peer
    **held** — so the signature's existence is itself the record that the
    operator chose that set, wherever it is read from.
    """
    from entity_core.capability.multi_granter import (
        _verify_signer_signature,
        included_index,
    )

    root_hash = root.get("content_hash")
    if not isinstance(root_hash, (bytes, bytearray)) or not root_hash:
        return False
    return _verify_signer_signature(
        bytes(root_hash),
        bytes(local_identity_hash),
        entity_tree,
        content_store,
        included_index(included),
    )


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
