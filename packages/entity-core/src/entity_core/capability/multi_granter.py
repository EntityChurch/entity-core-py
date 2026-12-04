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
    "withdrawal_path",
    "is_signature_withdrawn",
    "live_signature_count",
    "root_signature_count_is_met",
]

WITHDRAWALS_ROOT = "system/capability/withdrawals"


def withdrawal_path(token_hash: bytes, signer_hash: bytes) -> str:
    """``system/capability/withdrawals/{hex(token)}/{hex(signer)}`` (S-7)."""
    return f"{WITHDRAWALS_ROOT}/{token_hash.hex()}/{signer_hash.hex()}"


def is_signature_withdrawn(
    entity_tree: EntityTree, token_hash: bytes, signer_hash: bytes,
) -> bool:
    """Has this constituent withdrawn its signature from this root?"""
    return entity_tree.get(withdrawal_path(token_hash, signer_hash)) is not None


def _verify_signer_signature(
    root_hash: bytes,
    signer_hash: bytes,
    entity_tree: EntityTree,
    content_store: ContentStore,
) -> bool:
    """Does a signature by ``signer_hash`` over ``root_hash`` verify?

    Read from the signer's **invariant pointer** (§3.5), which is where
    envelope ingest binds a carried signature and where S-10 guarantees the
    binding was verified before it landed. Reading it from a caller-supplied
    `included` here would make the count depend on what the presenter chose
    to attach, which is the opposite of a stored fact.
    """
    from entity_core.crypto.identity import (
        key_type_byte_from_entity_data,
        peer_id_from_identity_entity,
    )
    from entity_core.crypto.signing import verify_for_key_type

    identity = content_store.get(signer_hash)
    if identity is None or identity.type != "system/peer":
        return False
    signer_peer_id = peer_id_from_identity_entity({"data": identity.data})
    if not signer_peer_id:
        return False

    bound = entity_tree.get(invariant_signature_path(signer_peer_id, root_hash))
    if not isinstance(bound, (bytes, bytearray)) or not bound:
        return False
    signature = content_store.get(bytes(bound))
    if signature is None or signature.type != "system/signature":
        return False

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
            root_hash, signer_hash, entity_tree, content_store,
        ):
            counted += 1
    return counted


def root_signature_count_is_met(
    root: dict[str, Any],
    entity_tree: EntityTree,
    content_store: ContentStore,
    cache: Any = None,
) -> bool:
    """Whether a multi-granter root still has ``threshold`` live signatures.

    ⚠ **This is the revocation-side count, read from the TREE**, and it is
    not the same question as the chain walk's *"did `threshold` signatures
    verify"* (`verify_capability_chain`'s M4 inner loop, which reads the
    presented envelope). Both must pass. The chain walk answers *"was this
    root properly issued"* from what the presenter showed; this answers *"is
    it still live"* from what this peer has stored — withdrawals and key
    revocations the presenter would never attach.

    A root whose signatures this peer has not stored counts **zero** here, so
    a peer that has never ingested the root's signatures refuses it. That is
    fail-closed and deliberate: the alternative is trusting the presenter's
    attachments for a liveness question.
    """
    data = root.get("data") or {}
    granter = data.get("granter")
    if not isinstance(granter, dict):
        return True  # not a multi-granter root; this predicate does not apply
    threshold = granter.get("threshold")
    if isinstance(threshold, bool) or not isinstance(threshold, int):
        return False
    return live_signature_count(
        root, entity_tree, content_store, cache,
    ) >= threshold
