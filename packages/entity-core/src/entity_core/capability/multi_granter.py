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
    "included_index",
    "live_signature_count",
    "root_signature_count_is_met",
]

# ⚠ **Four mechanisms stood here and revision 12 deletes all of them.**
#
# * **Withdrawals** (`WITHDRAWALS_ROOT`, `withdrawal_path`,
#   `is_signature_withdrawn`) — a constituent removing its own signature from
#   a K-of-N root, which removed one signature from a count and never revoked
#   the root. A second cancellation channel beside markers.
# * **The held group** (`MULTI_GRANTERS_ROOT`, `MULTI_GRANTER_GROUP_TYPE`,
#   `group_path`, `group_entity_for`, `peer_holds_group`) — the operator
#   binding a constituent set it approved, found from a root by hashing
#   `{signers, threshold}`: one lookup, no scan. It was *"the only referent"*
#   of a clause revision 5 used in a MUST and never defined, which this seat
#   filed as `SA-PY-78`; arch then ruled it a new type (R-e) because the
#   group and the inline granter had been two types under one name.
# * **`audience`** on the granter itself — see `token.MultiGranter`.
#
# All of it existed to bound a durable write or to decide *where* a K-of-N
# root is valid. Markers and `expires_at` are the whole mechanism again, and
# **landed M6 stands**: a root is accepted at every constituent that signed
# it, which is the exposure the text carries and not a seat's to patch.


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

    # ⛔ **F159 (§5.2 `signature_verifies`, 0.8.3.29) — a constituent of a
    # multi-signature granter is a verification by a NAMED SIGNER**, so the
    # rule binds here too: *any* signature over the root by this signer
    # that verifies counts it. This read `find_signature_by_signer`, took
    # the single candidate it returned and verified only that one — so one
    # decoy naming this constituent held the withdrawal count down, and the
    # effect of an under-count on a threshold is that a withdrawal that
    # reached threshold reads as one that did not.
    #
    # The bound signature at the signer's invariant pointer is still
    # preferred: it is this peer's own stored fact and S-10 bound it only
    # after it verified. Only the CARRIED arm quantifies, because only
    # `included` is the presenter's to fill.
    candidates: list[dict[str, Any]] = []
    bound = entity_tree.get(invariant_signature_path(signer_peer_id, root_hash))
    if isinstance(bound, (bytes, bytearray)) and bound:
        stored = content_store.get(bytes(bound))
        if stored is not None and stored.type == "system/signature":
            candidates.append(stored.to_dict())
    if not candidates:
        from entity_core.capability.delegation import find_signatures_by_signer

        candidates = find_signatures_by_signer(root_hash, signer_hash, inc)
    if not candidates:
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

    for candidate in candidates:
        sig_data = candidate.get("data")
        if not isinstance(sig_data, dict):
            continue
        target = sig_data.get("target")
        signer = sig_data.get("signer")
        signature_bytes = sig_data.get("signature")
        if not isinstance(target, (bytes, bytearray)) or bytes(target) != root_hash:
            continue
        if not isinstance(signer, (bytes, bytearray)) or bytes(signer) != signer_hash:
            continue
        if not isinstance(signature_bytes, (bytes, bytearray)):
            continue
        if verify_for_key_type(
            key_type_byte, bytes(public_key), root_hash, bytes(signature_bytes),
        ):
            return True
    return False


def live_signature_count(
    root: dict[str, Any],
    entity_tree: EntityTree,
    content_store: ContentStore,
    cache: Any = None,
    included: Any = None,
) -> int:
    """How many of the root's constituent signatures still count.

    **A signature counts when it verifies.** That is the whole predicate
    again, as landed M6 has it.

    ⚠ **Two limbs stood here and revision 12 deletes both.** A signature
    also had to have a signer whose key was not revoked (S-9) and not have
    been **withdrawn** (S-7's withdrawal mechanism). S-9 is withdrawn from
    the proposal entirely, and so are withdrawals — a constituent that wants
    to stop vouching for a root has the root's own markers and `expires_at`,
    not a second cancellation channel. The three-into-one count the old
    docstring argued for (*"so that a root with slack is not killed by one
    of them"*) is moot once there is only one.
    """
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
