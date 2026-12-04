"""S-7's **durable-write bound** — one rule, stated once (rev 7).

> *"Every durable write a request causes **beyond its operation's own
> authorized effect** — a signature bound by ingestion (S-10), a case-(b)
> marker, a withdrawal, a peer revocation bound because a chain names its key
> (S-9) — is made only **on behalf of a party the operator chose**, and is
> counted against that party's declared quota (past it, `429 rate_limited`).
> For anyone else the state is request-scoped or held in S-9's bounded cache,
> and never bound."*

.. rubric:: Why this is one module and not four checks

Revisions 4 to 6 each closed **one** durable store a fresh identity could
grow — the `(author, request_id)` records, peer revocations, case-(b)
markers, withdrawals — by naming the store. The rule underneath was never
written, so the stores no revision named stayed open:

* **signature ingestion**, landed since `0.8.3.18` and run for every caller
  (R-1). A fresh identity signs N targets of its choosing, carries them on a
  floor `type:get`, and N bindings are permanent, with no quota, and the
  published root moved N times. It also **undid revision 6's held group**:
  the attacker whose withdrawal revision 6 had just refused had its signature
  on its own root bound at unwrap anyway.
* **a chain rooted at the floor** (R-2), whose root grantee is whoever
  authenticated — so revision 5's *"every chain rooted at this peer starts
  with a link this peer granted to a grantee it chose"* was false, and S-9's
  second and third retention tiers overlapped.
* **the seams** (R-3), which named no capability.

Keystone found all three in an adversarial review of revision 6, and arch's
answer is to state the rule **once**, *"so that a store added later is
covered by it."* This module is that one statement: every site that is about
to make a durable write asks :func:`chain_payer` who pays, and
:func:`QuotaLedger.charge` whether they may.

.. rubric:: Who counts as chosen

Exactly one of:

1. **an operator-chosen grantee** — a key named by an **exact-match**
   ``system/capability/policy/{peer}`` entry whose ``grants`` are non-empty,
   or the grantee of a root link this peer bound by an act of its operator.
   **The floor (§4.4) and the `default` entry name no one**: a capability
   whose authority comes from them alone is *floor-minted*, and its grantee
   is not chosen **however the capability is stored**;
2. **a constituent of a multi-granter root whose group this peer holds, or
   whose root this peer has signed** — S-11 (1) lets this peer sign only a
   held group, so its signature is the record that the operator chose that
   set;
3. **this peer itself**, for the envelopes it solicited.
"""

from __future__ import annotations

from typing import Any

from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.entity_tree import EntityTree

__all__ = [
    "DEFAULT_DURABLE_WRITE_QUOTA",
    "POLICY_ROOT",
    "QuotaLedger",
    "chain_payer",
    "policy_chosen",
    "root_bound_by_operator",
]

POLICY_ROOT = "system/capability/policy"

#: This peer's **declared** quota, per chosen party, on the durable writes a
#: request causes beyond its operation's own effect. Declared and finite is
#: the MUST; the number is ours. 1,024 is far above any honest delegation
#: graph and far below a store a free identity could grow at will.
DEFAULT_DURABLE_WRITE_QUOTA = 1024


class QuotaLedger:
    """The per-chosen-party count of durable writes (S-7).

    **Durable private state** (rev 6 #3): the counts are never bound in the
    entity tree and no operation serves them. Bound there, every charged
    write would move the published root and the tree would publish who
    revoked what, and when (K-33).

    ⭐ **And the count survives a restart without being stored** (rev 6 #5).
    It is rebuilt from the subtree: a marker or withdrawal the quota charged
    records its payer in ``charged_to``, so a pass over
    ``system/capability/{revocations,withdrawals}/`` recovers each party's
    share. That field is the whole reason the rebuild is possible — a marker
    recording only ``revoked_by`` could not say which chain's root grantee
    paid for it, which is what this seat and go both reported as a limitation
    at revision 5.

    A signature binding and a peer revocation carry no ``charged_to`` (each is
    its signer's own statement, and a revocation cannot carry a field its
    signer did not sign), so their share lives in the in-process count alone
    and is lost on a restart — in the direction that **refuses later**, never
    earlier, which is the safe direction for a bound.
    """

    def __init__(self, limit: int = DEFAULT_DURABLE_WRITE_QUOTA) -> None:
        self.limit = limit
        self._counts: dict[bytes, int] = {}
        self._rebuilt = False

    def rebuild(
        self, entity_tree: EntityTree, content_store: ContentStore,
    ) -> None:
        """Recover each party's share from ``charged_to`` in the subtrees."""
        if self._rebuilt:
            return
        self._rebuilt = True
        from entity_core.capability.multi_granter import WITHDRAWALS_ROOT
        from entity_core.capability.revocation import REVOCATIONS_ROOT

        for root in (REVOCATIONS_ROOT, WITHDRAWALS_ROOT):
            for entry in _subtree_entities(entity_tree, content_store, root):
                charged = (entry.get("data") or {}).get("charged_to")
                if isinstance(charged, (bytes, bytearray)) and charged:
                    key = bytes(charged)
                    self._counts[key] = self._counts.get(key, 0) + 1

    def admits(self, payer: bytes, n: int = 1) -> bool:
        """Would ``n`` more writes fit inside ``payer``'s quota?"""
        if n <= 0:
            return True
        return self._counts.get(bytes(payer), 0) + n <= self.limit

    def charge(self, payer: bytes, n: int = 1) -> bool:
        """Count ``n`` writes against ``payer``; False when past the quota.

        Charged **before** the write it pays for, so a crash between the two
        over-counts — which can only refuse earlier, never later.
        """
        if n <= 0:
            return True
        key = bytes(payer)
        nxt = self._counts.get(key, 0) + n
        if nxt > self.limit:
            return False
        self._counts[key] = nxt
        return True

    def count_for(self, payer: bytes) -> int:
        return self._counts.get(bytes(payer), 0)


def _subtree_entities(
    entity_tree: EntityTree, content_store: ContentStore, root: str,
) -> list[dict[str, Any]]:
    """Every entity bound under ``root/``, as entity dicts.

    The tree maps a path to a **hash**, so the entity itself comes from the
    content store — the one place a path-to-entity read is two steps and
    assuming otherwise is a silent empty result.
    """
    out: list[dict[str, Any]] = []
    for path in entity_tree.list_prefix(root + "/"):
        bound = entity_tree.get(path)
        if not isinstance(bound, (bytes, bytearray)) or not bound:
            continue
        entity = content_store.get(bytes(bound))
        if entity is not None:
            out.append(entity.to_dict())
    return out


def policy_chosen(
    entity_tree: EntityTree,
    content_store: ContentStore,
    key_hash: bytes,
    included: dict[bytes, dict[str, Any]] | None = None,
) -> bool:
    """Is ``key_hash`` named by an **exact-match** policy entry with grants?

    S-7's first kind of operator-chosen grantee (rev 7). Two things it is
    deliberately **not**:

    * **the `default` entry**, which names no one — a floor every caller
      receives is not a choice of any caller;
    * **an entry whose `grants` are empty**, which is a withdrawal of
      authority rather than a choice.

    Both spellings of an exact match are read: the canonical hex of the
    identity hash, and the peer-id an operator may have configured before
    first contact (§3.6 rule 3).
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


def root_bound_by_operator(entity_tree: EntityTree, root_hash: bytes) -> bool:
    """Is ``root_hash`` a link this peer **bound** in its own tree?

    S-7's second kind of chosen grantee, read through rev 6 #4's definition
    of *"a stored capability link"*: bound in the peer's own tree, which
    §5.1's ``capability_path_for`` answers.

    ⚠ **Presence in the content store is not storage.** Every envelope's
    `included` lands there, so a caller could otherwise make its own fresh
    key look like the grantee of an operator-bound root just by carrying one.
    The floor's own mints are never bound: a session's capability lives in
    the session record, and `capability:request` returns its token without
    binding it.
    """
    from entity_core.capability.revocation import capability_path_for

    return capability_path_for(entity_tree, bytes(root_hash)) is not None


def chain_payer(
    target: dict[str, Any] | Entity,
    lookup: Any,
    *,
    entity_tree: EntityTree,
    content_store: ContentStore,
    local_peer_id: str = "",
    local_identity_hash: bytes | None = None,
    included: dict[bytes, dict[str, Any]] | None = None,
) -> tuple[bytes | None, bool]:
    """Who a durable write made possible by ``target``'s chain is charged to.

    Returns ``(payer, chosen)``. ``chosen=False`` means the chain is rooted
    at **no one the operator chose** — *floor-minted*, in revision 7's sense
    — and therefore **makes no durable write**: the write is request-scoped,
    or held in a bounded cache and answered `cached: true`.

    *"Nothing is lost by that: a floor-rooted link confers only what any
    fresh identity gets by authenticating."*

    .. rubric:: The multi-granter arm is a READING, and go takes it too

    A multi-granter root that verifies here has this peer's own signature on
    it (§5.5 M6), and S-11 (1) lets this peer sign only for a group it
    **holds** — so that signature *is* the operator's choice of the grant,
    which is the reason revision 7 gives for counting a constituent of such a
    root as chosen. Revision 7 does not say it of the root's **grantee**. go
    routed the same reading to arch (its G-1, *"the one most worth ruling"*)
    and we match it rather than manufacture a cross-impl divergence on an
    unruled point: if arch rules the other way, revoking a link under a real
    joint grant goes into a cache that can drop it.
    """
    from entity_core.capability.delegation import (
        ChainCollectStatus,
        collect_authority_chain,
    )
    from entity_core.capability.token import get_multi_granter

    target_dict = target.to_dict() if isinstance(target, Entity) else target
    if not isinstance(target_dict, dict):
        return None, False

    collected = collect_authority_chain(target_dict, lookup)
    if collected.status != ChainCollectStatus.OK or not collected.chain:
        return None, False
    root = collected.chain[-1]
    root_data = root.get("data") or {}
    grantee = root_data.get("grantee")
    if not isinstance(grantee, (bytes, bytearray)) or not grantee:
        return None, False
    grantee = bytes(grantee)

    # (3) this peer itself.
    if local_identity_hash and grantee == bytes(local_identity_hash):
        return grantee, True

    # (1a) an exact-match policy entry with non-empty grants.
    if policy_chosen(entity_tree, content_store, grantee, included):
        return grantee, True

    # (2) a constituent of a multi-granter root this peer holds or signed —
    #     see the reading note above.
    multi = get_multi_granter(root_data.get("granter"))
    if multi is not None:
        from entity_core.capability.multi_granter import (
            peer_holds_group,
            root_signature_count_is_met,
        )

        if peer_holds_group(entity_tree, multi) or _signed_by_local(
            entity_tree, content_store, root, local_identity_hash,
        ):
            return grantee, True
        # ⭐ **And a root that VERIFIES HERE, read from this request** — go's
        # reading, and without it the predicate is **circular**.
        #
        # §5.5 M6 makes a multi-granter root valid here only if this peer
        # signed it, and S-11 (1) lets this peer sign only a group it holds —
        # so a root that verifies here carries the operator's choice of the
        # grant. go routed that as its G-1 (*"the one most worth ruling"*)
        # and we match it.
        #
        # ⛔ **The circle, stated, because it cost a validator run.** Reading
        # *"has this peer signed the root"* from the durable tree alone and
        # nothing else means: not bound → not chosen → R-1 does not ingest →
        # never bound. Four `multisig.withdrawal_*` rows red on a root the
        # peer had signed and admitted, because the only record of the
        # signature was in the request that carried it.
        if local_identity_hash is not None and _signed_here_for_request(
            root, local_identity_hash, entity_tree, content_store, included,
        ) and root_signature_count_is_met(
            root, entity_tree, content_store, None, included,
        ):
            return grantee, True
        return None, False

    # (1b) the grantee of a root link this peer bound by an operator act.
    root_hash = root.get("content_hash")
    if isinstance(root_hash, (bytes, bytearray)) and root_hash:
        if root_bound_by_operator(entity_tree, bytes(root_hash)):
            return grantee, True

    return None, False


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

    Kept separate from :func:`_signed_by_local`, which is durable-only, so
    that the two questions stay apart: *"did we sign it"* (answerable from
    the request) and *"have we already committed to it"* (not).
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


def _signed_by_local(
    entity_tree: EntityTree,
    content_store: ContentStore,
    root: dict[str, Any],
    local_identity_hash: bytes | None,
) -> bool:
    """Has this peer signed ``root``, as its own tree records it?

    ⭐ **Read from the DURABLE state, never from the request's view.** This is
    go's second trap and it cost them a run (`-08-b` §4.1): a decision about
    what this peer has *already* committed to, taken through the request's own
    overlay, reads the request's own request-scoped entities as committed. The
    overlay is for resolving what the request carries; a question about what we
    have signed is answered by what we have bound.
    """
    if local_identity_hash is None:
        return False
    root_hash = root.get("content_hash")
    if not isinstance(root_hash, (bytes, bytearray)) or not root_hash:
        return False
    from entity_core.capability.multi_granter import _verify_signer_signature

    return _verify_signer_signature(
        bytes(root_hash), bytes(local_identity_hash), entity_tree, content_store,
    )
