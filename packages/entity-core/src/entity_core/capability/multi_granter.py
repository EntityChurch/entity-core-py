"""The multi-granter root's signature **count** — S-7 (rev 4/5), §5.5 M6.

> *"Revocation and key revocation are one count: a multi-granter root is valid
> while at least `threshold` of its constituent signatures verify, belong to
> keys that are not revoked (S-9), and have not been **withdrawn**."*

.. rubric:: Why a count and not "any revoked constituent kills the root"

Revision 3 had the simple rule, and `entity-core-go` built it. It is wrong for
the reason K-of-N exists: a root signed by `threshold + 1` constituents is
supposed to **survive** losing one key. Under *"any revoked kills it"*, losing
one key costs the whole grant and the slack buys nothing. Under the count,
losing one key costs **one signature**.

So the arithmetic is the security property:

* a root signed by exactly `threshold` constituents dies when one withdraws or
  one key is revoked;
* a root signed by more survives until the live count falls below `threshold`.

.. rubric:: Count VERIFIED signatures, never present ones

go's own note (`-07-c` §3.2), and it is the trap: *"a junk signature in a
signer's place must not count."* Counting bindings rather than verifications
lets anyone who learns the root's hash plant junk at an unsigned signer's slot
and push the count to `threshold`. The count here re-verifies each signature
against the signer's own resolved identity, which is also why S-10's
verify-before-bind is a *second* defence and not a substitute for this one.
"""

from __future__ import annotations

from typing import Any

from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.entity_tree import EntityTree
from entity_core.utils.path import invariant_signature_path

__all__ = [
    "WITHDRAWALS_ROOT",
    "MULTI_GRANTERS_ROOT",
    "MULTI_GRANTER_GROUP_TYPE",
    "included_index",
    "withdrawal_path",
    "group_path",
    "group_entity_for",
    "peer_holds_group",
    "is_signature_withdrawn",
    "live_signature_count",
    "root_signature_count_is_met",
]

WITHDRAWALS_ROOT = "system/capability/withdrawals"

#: Where a peer binds the multi-granter groups it **holds** (S-7, rev 6).
#:
#: It is the **only** referent of *"a group definition the local peer holds"*
#: (S-11 (1), (3)) — a clause revision 5 used in a MUST and never defined, so
#: two seats could not build it (`SA-PY-78`). Without it, any identity mints a
#: root that names itself a signer and this peer the `audience`, signs it, and
#: withdraws: **one durable write per fresh identity**, which is the bound
#: revision 5 thought it had.
MULTI_GRANTERS_ROOT = "system/capability/multi-granters"


def withdrawal_path(token_hash: bytes, signer_hash: bytes) -> str:
    """``system/capability/withdrawals/{hex(token)}/{hex(signer)}`` (S-7)."""
    return f"{WITHDRAWALS_ROOT}/{token_hash.hex()}/{signer_hash.hex()}"


def group_path(group_hash: bytes) -> str:
    """``system/capability/multi-granters/{hex(content_hash)}`` (S-7, rev 6)."""
    return f"{MULTI_GRANTERS_ROOT}/{bytes(group_hash).hex()}"


#: The held group's own type (S-7, rev 8 R-e). **Not**
#: `system/capability/multi-granter`, which is the granter carried inline in
#: a root's `granter` field.
MULTI_GRANTER_GROUP_TYPE = "system/capability/multi-granter-group"


def group_entity_for(multi: Any) -> Entity | None:
    """The held-group entity of ``multi``, or ``None`` if it has no group shape.

    A `system/capability/multi-granter-group` (rev 8) carrying
    `{signers sorted bytewise ascending, threshold}`. A root's group is found
    by sorting the root's `signers` the same way and hashing: **one lookup,
    no scan**.

    ⛔ **This was the multi-granter type itself, and that was two types under
    one name.** Revision 6 called the group *"the existing type"*, and
    revision 4 had made `audience` required on it — so a peer that validates
    a bound entity against its type refused the operator's own group, and a
    group carrying an `audience` hashed differently from the one a root's
    signers compute. All three seats worked around it identically: keep
    `audience` required on the type, add a predicate requiring it absent. We
    filed it as T-1/ARCH-A1's sibling and arch ruled a **new type** (R-e),
    for the reason the workaround could not reach: *"a type that is a granter
    in one place and a group in another can be presented as either."* The
    type string is inside the hashed bytes, so the confusion is now
    impossible rather than merely checked for.

    ⚠ **The hash changes with the type string**, so every group an operator
    bound under the old name is at the wrong path and is no longer held. That
    is a re-binding, not a migration — there is no back-compat path here by
    policy, and a group the operator must re-bind is the operator noticing
    that the referent moved.

    ⚠ **Hashed under the local peer's own content-hash format.** The group is
    local configuration, so the root issuer's format does not apply (rev 7,
    the minor ruling) — which is why this builds an `Entity` and lets the
    process's authoring format decide, rather than copying a format off the
    root.
    """
    from entity_core.capability.token import get_multi_granter

    parsed = get_multi_granter(multi)
    if parsed is None:
        return None
    group = parsed.group_form()
    if not group.is_valid_group():
        return None
    return Entity(type=MULTI_GRANTER_GROUP_TYPE, data=group.to_dict())


def peer_holds_group(entity_tree: EntityTree, multi: Any) -> bool:
    """Does this peer **hold** ``multi``'s group? (S-7, rev 6)

    The binding is the operator's, written by a caller holding a capability
    on the path, and may be removed by the operator.

    .. rubric:: The lookup re-checks what it found (rev 7)

    The path is hex of a content hash and nothing stops some *other* entity
    being bound there, so the entity found is the root's group only if its
    content hash **is** the path's, its `signers` are sorted and distinct, and
    it satisfies §5.5 M3. Anything else is no group — go's validator binds a
    different group at the right path for exactly this arm.
    """
    expected = group_entity_for(multi)
    if expected is None:
        return False
    expected_hash = expected.compute_hash()
    bound = entity_tree.get(group_path(expected_hash))
    if not isinstance(bound, (bytes, bytearray)) or not bound:
        return False
    # The whole of the re-check, in one comparison, and content-addressing is
    # what makes it one: a path that binds the hash we computed binds **the
    # entity we built**, so `signers` sorted and distinct, no `audience`, and
    # §5.5 M3 all come with it (`group_entity_for` refused otherwise). A path
    # binding anything else is no group, which is the arm go's validator
    # drives by putting a *different* group at the right path.
    return bytes(bound) == expected_hash


def is_signature_withdrawn(
    entity_tree: EntityTree, token_hash: bytes, signer_hash: bytes,
) -> bool:
    """Has this constituent withdrawn its signature from this root?"""
    return entity_tree.get(withdrawal_path(token_hash, signer_hash)) is not None


def included_index(included: Any) -> dict[bytes, dict[str, Any]]:
    """``included`` as a hash → entity-dict map, whatever shape it arrived in."""
    if isinstance(included, dict):
        out: dict[bytes, dict[str, Any]] = {}
        for key, value in included.items():
            if isinstance(value, dict) and isinstance(key, (bytes, bytearray)):
                out[bytes(key)] = value
        return out
    if isinstance(included, (list, tuple)):
        out = {}
        for value in included:
            if not isinstance(value, dict):
                continue
            h = value.get("content_hash")
            if isinstance(h, (bytes, bytearray)):
                out[bytes(h)] = value
        return out
    return {}


def _verify_signer_signature(
    root_hash: bytes,
    signer_hash: bytes,
    entity_tree: EntityTree,
    content_store: ContentStore,
    included: dict[bytes, dict[str, Any]] | None = None,
) -> bool:
    """Does a signature by ``signer_hash`` over ``root_hash`` verify?

    .. rubric:: Where the signature is looked for, and why that moved (rev 6)

    ``included`` **first**, then the signer's invariant pointer (§3.5). This
    read the pointer and nothing else, with a docstring arguing that reading
    a caller-supplied `included` *"would make the count depend on what the
    presenter chose to attach, which is the opposite of a stored fact."*

    That argument is wrong in both directions, and rust found the first half:
    **a count that reads only bound signatures refuses a valid root on its
    first use**, because an envelope's signatures are bound *after*
    `verify_request`, not before. Revision 6 rules the count to be over *"the
    signatures §5.5 M4 verified for this request"*, located as
    `find_signature_by_signer` locates them. And revision 7's R-1 settles the
    second half: on an inbound EXECUTE from a caller the operator did not
    choose, **nothing binds at all**, so a pointer-only count is permanently
    zero.

    Nothing is trusted on the presenter's word: each candidate is re-verified
    against the signer's own resolved identity below, and the *liveness*
    facts the presenter would never attach — withdrawals and key revocations
    — are still read from this peer's own tree by the caller.
    """
    from entity_core.crypto.identity import (
        key_type_byte_from_entity_data,
        peer_id_from_identity_entity,
    )
    from entity_core.crypto.signing import verify_for_key_type

    inc = included or {}

    identity = content_store.get(signer_hash)
    if identity is None or identity.type != "system/peer":
        carried = inc.get(bytes(signer_hash))
        if not isinstance(carried, dict) or carried.get("type") != "system/peer":
            return False
        identity = Entity.from_dict(carried)
    signer_peer_id = peer_id_from_identity_entity({"data": identity.data})
    if not signer_peer_id:
        return False

    signature: Entity | None = None
    bound = entity_tree.get(invariant_signature_path(signer_peer_id, root_hash))
    if isinstance(bound, (bytes, bytearray)) and bound:
        candidate = content_store.get(bytes(bound))
        if candidate is not None and candidate.type == "system/signature":
            signature = candidate
    if signature is None:
        from entity_core.capability.delegation import find_signature_by_signer

        carried_sig = find_signature_by_signer(root_hash, signer_hash, inc)
        if not isinstance(carried_sig, dict):
            return False
        signature = Entity.from_dict(carried_sig)

    sig_data = signature.data
    target = sig_data.get("target")
    signer = sig_data.get("signer")
    signature_bytes = sig_data.get("signature")
    if not isinstance(target, (bytes, bytearray)) or bytes(target) != root_hash:
        return False
    if not isinstance(signer, (bytes, bytearray)) or bytes(signer) != signer_hash:
        return False
    if not isinstance(signature_bytes, (bytes, bytearray)):
        return False

    public_key = identity.data.get("public_key")
    if not isinstance(public_key, (bytes, bytearray)):
        return False
    try:
        key_type_byte = key_type_byte_from_entity_data(
            identity.data.get("key_type", "ed25519"),
        )
    except ValueError:
        return False
    return verify_for_key_type(
        key_type_byte, bytes(public_key), root_hash, bytes(signature_bytes),
    )


def live_signature_count(
    root: dict[str, Any],
    entity_tree: EntityTree,
    content_store: ContentStore,
    cache: Any = None,
    included: Any = None,
) -> int:
    """How many of the root's constituent signatures still count.

    A signature counts when it **verifies**, its signer's key is **not
    revoked** (S-9), and it has **not been withdrawn** (S-7). The three are
    one count, as S-7 states — not three separate gates — so that a root with
    slack is not killed by one of them.
    """
    from entity_core.capability.key_revocation import key_revocation_state

    data = root.get("data") or {}
    granter = data.get("granter")
    if not isinstance(granter, dict):
        return 0
    signers = granter.get("signers")
    if not isinstance(signers, list):
        return 0

    root_hash = root.get("content_hash")
    if not isinstance(root_hash, (bytes, bytearray)) or not root_hash:
        try:
            root_hash = Entity.from_dict(root).compute_hash()
        except Exception:
            return 0
    root_hash = bytes(root_hash)

    created_at = data.get("created_at")
    created_at = (
        created_at
        if isinstance(created_at, int) and not isinstance(created_at, bool)
        else None
    )

    inc = included_index(included)
    counted = 0
    seen: set[bytes] = set()
    for signer in signers:
        if not isinstance(signer, (bytes, bytearray)) or not signer:
            continue
        signer_hash = bytes(signer)
        if signer_hash in seen:
            continue
        seen.add(signer_hash)
        if is_signature_withdrawn(entity_tree, root_hash, signer_hash):
            continue
        state = key_revocation_state(
            signer_hash, entity_tree, content_store, cache,
        )
        if state.refuses_statement_at(created_at):
            continue
        if _verify_signer_signature(
            root_hash, signer_hash, entity_tree, content_store, inc,
        ):
            counted += 1
    return counted


def root_signature_count_is_met(
    root: dict[str, Any],
    entity_tree: EntityTree,
    content_store: ContentStore,
    cache: Any = None,
    included: Any = None,
) -> bool:
    """Whether a multi-granter root still has ``threshold`` live signatures.

    ⚠ **This is the revocation-side count** and it is not the same question
    as the chain walk's *"did `threshold` signatures verify"*
    (`verify_capability_chain`'s M4 inner loop). Both must pass. The chain
    walk answers *"was this root properly issued"*; this answers *"is it
    still **live**"* — which is about withdrawals and key revocations, and
    those are read from **this peer's own tree**, never from `included`,
    because they are exactly the facts a presenter would omit.

    ⛔ **It used to read the signatures from the tree too, and that refused
    every valid root on its first use.** An envelope's signatures bind after
    `verify_request`, not before, so on the first presentation the pointer is
    empty and the count is zero — rust reported it, and revision 6 ruled the
    count to be over the signatures M4 verified **for this request** (S-7).
    Revision 7's R-1 makes it unconditional: for a caller the operator did
    not choose, nothing ever binds, so a pointer-only count never rises.
    """
    data = root.get("data") or {}
    granter = data.get("granter")
    if not isinstance(granter, dict):
        return True  # not a multi-granter root; this predicate does not apply
    threshold = granter.get("threshold")
    if isinstance(threshold, bool) or not isinstance(threshold, int):
        return False
    return live_signature_count(
        root, entity_tree, content_store, cache, included,
    ) >= threshold
