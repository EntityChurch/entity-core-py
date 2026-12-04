"""S-10 — a signature is bound only after it verifies. Proposal `POST-0.8.3.25`.

> **Edit, §3.5, *Signature storage*, add `[MUST]`:** *"A signature is bound at
> its invariant pointer only after it verifies. A slot holding a signature
> that does not verify is reclaimed by one that does; a verified binding is
> never displaced."*

.. rubric:: The defect, concretely

Landed §3.5 said **where** an `included` signature is stored and not that it
is verified first. This seat bound first-writer-wins: `_bind_envelope_signatures`
wrote whatever arrived to `/{signer}/system/signature/{target}` and, on a
conflict, logged `signature_path_conflict` and **kept the incumbent**. So any
peer that learns a target hash could:

1. plant junk at the genuine signer's slot — the signer's `system/peer` is
   public, so the path is constructible by anyone — and
2. **suppress the genuine signature delivered afterwards**, because
   first-writer-wins.

go measured it on the wire:
`security.signature_junk_does_not_suppress_genuine` — *"junk bound, genuine
bound, then junk displaced the verified one (`200`)"*.

And once statements count only when signed (S-10's other half), suppressing a
signed **revocation** revives what it revoked. That is why this is a
revocation-adjacent defect and not a storage-hygiene one.

.. rubric:: Why the conflict arm re-verifies the incumbent

S-10's two sentences are a pair, and the pair needs a decision procedure for
*"a signature is already here and a different one has arrived."* First-writer
cannot answer it (that is the defect) and last-writer cannot either (it hands
the slot to whoever speaks last). The rule is **verified beats unverified**, so
the incumbent's validity has to be known at conflict time. It is not recorded
anywhere, so it is recomputed: read the bound signature and verify it. A
verified incumbent stands; an unverified one is reclaimed.

That makes the slot's state a function of the signatures themselves rather
than of arrival order — which is the same property S-10's equivocation rule
buys for `seq` (*"the one with the bytewise-lower content hash is current"*,
because a first-seen rule leaves consumers that saw them in different orders
disagreeing).

.. rubric:: What go found when it built this, and what to expect

go's §2.2: putting verify-before-bind at its single tree-bind choke point
*"immediately refused four of go's own flows"*, each of which had filed a
signature under the **wrong signer's** invariant pointer. **A gate going red
on flows that passed is the check starting to work.** The equivalent sweep
here is :func:`bind_verified_signature`'s rejection log plus
`test_s10_verify_before_bind.py`'s census of every caller.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.entity_tree import EntityTree
from entity_core.utils.path import invariant_signature_path

logger = logging.getLogger(__name__)

__all__ = [
    "SignatureBindOutcome",
    "signature_entity_verifies",
    "signature_verifies",
    "signatures_over",
    "bind_verified_signature",
]


def signatures_over(
    target_hash: bytes,
    signer_hash: bytes,
    included: Any,
) -> list[dict[str, Any]]:
    """EVERY `system/signature` in *included* over *target_hash* by *signer_hash*.

    Plural, and that is the whole point: a locator that returns **one**
    candidate cannot be used correctly, because the first match may be the
    one that does not verify (§5.2 `find_signature_by_signer`, 0.8.3.29).

    *included* is a hash→entity mapping or an iterable of entity dicts —
    both shapes are in use, and the keys are not read here: a signature is
    located by its `data.target` and `data.signer`, never by the key that
    labels it. (Every key is bound at the receive boundary, §1.8 item 1, so
    nothing is gained by reading one and a site that did would not work for
    a content-store lookup.)
    """
    entries = included.values() if isinstance(included, dict) else (included or [])
    target = _as_hash(target_hash)
    signer = _as_hash(signer_hash)
    if target is None or signer is None:
        return []
    out: list[dict[str, Any]] = []
    for entity in entries:
        if not isinstance(entity, dict) or entity.get("type") != "system/signature":
            continue
        data = entity.get("data")
        if not isinstance(data, dict):
            continue
        if _as_hash(data.get("target")) != target:
            continue
        if _as_hash(data.get("signer")) != signer:
            continue
        out.append(entity)
    return out


def signature_verifies(
    target_hash: bytes,
    signer_hash: bytes,
    included: Any,
    identity_for: Any,
) -> bool:
    """§5.2 `signature_verifies` — **F159**, and it is a security rule.

    > *"True when ANY signature in `included` with this target AND this
    > signer verifies; signatures by other signers, and ones by this signer
    > that do not verify, are ignored."* (0.8.3.29)

    ⛔ **The defect this exists to make unrepresentable is a lookup that
    takes the first signature it finds and then verifies only that one.**
    `included` is outside the signed root, so anyone who can add to it — a
    carrier of a carried request, anyone on the path over a binding that is
    not secure — plants a signature that is found first. If it names
    another signer, a by-target lookup fails the signer test; if it names
    the right signer and does not verify, a by-signer lookup fails the
    verify. **Either way an honest request is denied.**

    ⚠ **At THIS seat the planted signature wins every time, not half the
    time.** go reads `included` in Go's randomized map order, so its decoys
    denied an honest chain about half the time and every honest test still
    passed (go `13352ad`). Python preserves the wire map's order, which is
    ECF §1.3 key order — so an attacker who grinds a decoy whose
    `content_hash` sorts below the real signature's is **deterministic**.
    A single decoy is a reliable remote denial, not a coin.

    Order-independent and fail-closed: no verifying signature is ``False``.
    """
    for signature in signatures_over(target_hash, signer_hash, included):
        if signature_entity_verifies(signature, identity_for):
            return True
    return False


def _as_hash(value: Any) -> bytes | None:
    """A hash-shaped value as bytes, or ``None`` — never raising."""
    from entity_core.utils.ecf import normalize_hash

    try:
        normalized = normalize_hash(value)
    except Exception:
        return None
    return bytes(normalized) if normalized else None


@dataclass(frozen=True)
class SignatureBindOutcome:
    """What happened to one bind attempt.

    Three outcomes rather than a boolean, because *"refused: it does not
    verify"* and *"refused: a verified signature is already here"* are
    different facts and only the first is a caller error.
    """

    bound: bool
    reason: str
    path: str | None = None


def signature_entity_verifies(
    signature: dict[str, Any] | Entity,
    identity_for: Any,
) -> bool:
    """Does this ONE `system/signature` verify against the key its `signer` names?

    ⚠ **Not the predicate a verification decision is made with** — that is
    :func:`signature_verifies`, which quantifies over `included`. This
    function judges a signature someone else selected, and selecting one is
    exactly what F159 forbids. It kept the name `signature_verifies` until
    0.8.3.29, which is the trap: a reader greps the spec's predicate name
    and lands on the single-signature test.

    The two honest callers are :func:`signature_verifies`, which calls it
    per candidate, and :func:`bind_verified_signature`, whose subject is
    one signature the caller named on purpose.

    ``identity_for`` resolves an identity hash to a `system/peer` entity dict
    (or ``None``). It is injected because the two call sites resolve
    differently — envelope ingest prefers the envelope's own `included`, the
    conflict arm reads the content store — and a function that picked one
    would be wrong at the other.

    Verification is dispatched on the **identity entity's** ``key_type``, not
    on a field of the signature: a signature's ``algorithm`` is the key type
    (`"ed25519"`), and writing the identity entity's *type* (`"system/peer"`)
    there is a mistake go made at seven sites including a fixture generator
    (go `-06-g` §2.4). Reading the key type from the key removes the field
    from the trust path entirely.
    """
    from entity_core.crypto.identity import key_type_byte_from_entity_data
    from entity_core.crypto.signing import verify_for_key_type

    sig_dict = signature.to_dict() if isinstance(signature, Entity) else signature
    if not isinstance(sig_dict, dict) or sig_dict.get("type") != "system/signature":
        return False
    sig_data = sig_dict.get("data") or {}

    target = sig_data.get("target")
    signer = sig_data.get("signer")
    signature_bytes = sig_data.get("signature")
    if not isinstance(target, (bytes, bytearray)) or not target:
        return False
    if not isinstance(signer, (bytes, bytearray)) or not signer:
        return False
    if not isinstance(signature_bytes, (bytes, bytearray)):
        return False

    identity = identity_for(bytes(signer))
    if not isinstance(identity, dict):
        return False
    identity_data = identity.get("data") if "data" in identity else identity
    if not isinstance(identity_data, dict):
        return False

    public_key = identity_data.get("public_key")
    if not isinstance(public_key, (bytes, bytearray)):
        return False

    try:
        key_type_byte = key_type_byte_from_entity_data(
            identity_data.get("key_type", "ed25519"),
        )
    except ValueError:
        return False

    return verify_for_key_type(
        key_type_byte, bytes(public_key), bytes(target), bytes(signature_bytes),
    )


def bind_verified_signature(
    signature: Entity,
    signer_peer_id: str,
    target_hash: bytes,
    entity_tree: EntityTree,
    content_store: ContentStore,
    identity_for: Any,
) -> SignatureBindOutcome:
    """Bind ``signature`` at its invariant pointer, if S-10 allows it.

    The order is the rule: **verify, then look at the slot.** Checking the
    slot first and verifying only on conflict would bind an unverified
    signature into an empty slot, which is the whole defect — the junk
    arrives first precisely because the attacker chooses when to send it.

    .. rubric:: A binding carries its signer with it (rev 7 R-1)

    On a successful bind the signature **and its signer's `system/peer`** go
    into the content store. Before R-1 that was redundant: envelope ingestion
    had stored every included entity a moment earlier. Now it is not — an
    inbound EXECUTE's `included` is request-scoped, so a handler that binds a
    signature as its own authorized effect is the only thing putting it
    anywhere, and **a bound signature whose signer cannot be resolved later
    verifies at nobody.** That is the second half of go's R-1 fix, and the
    reason it belongs here rather than at each handler is that the rule is
    *"any signature bound through a handler"*.
    """
    path = invariant_signature_path(signer_peer_id, target_hash)

    if not signature_entity_verifies(signature, identity_for):
        return SignatureBindOutcome(
            bound=False,
            reason="signature does not verify against its `signer`'s key",
            path=path,
        )

    sig_hash = signature.compute_hash()
    full = entity_tree.normalize_uri(path)
    existing = entity_tree.get(full)

    def _persist() -> None:
        if not content_store.has(sig_hash):
            content_store.put(signature)
        signer = (signature.data or {}).get("signer")
        if not isinstance(signer, (bytes, bytearray)) or not signer:
            return
        if content_store.has(bytes(signer)):
            return
        identity = identity_for(bytes(signer))
        if not isinstance(identity, dict):
            return
        identity_data = identity.get("data") if "data" in identity else identity
        if isinstance(identity_data, dict):
            content_store.put(Entity(type="system/peer", data=identity_data))

    if existing is None:
        entity_tree.set_reclaiming_reserved(full, sig_hash)
        _persist()
        return SignatureBindOutcome(bound=True, reason="first binding", path=path)

    if bytes(existing) == sig_hash:
        _persist()
        return SignatureBindOutcome(bound=True, reason="idempotent", path=path)

    # Conflict. S-10: verified beats unverified, and a verified binding is
    # never displaced.
    #
    # ⭐ **The occupant is judged by ITS OWN signer, and that is the half
    # `entity-core-rust` had wrong (go's R-1, 2026-10-21).** rust asked
    # whether `existing.signer == sig.signer` — the **carried** signature's
    # signer hash — so the same key under a second `system/peer` named a
    # different signer hash, derived the same slot, and the verified occupant
    # read as *unverified* and was reclaimed. **go had the same shape, found
    # by its own F167 row.** This seat resolves the incumbent's own signer,
    # which is why neither packet reported it here.
    #
    # ⚠ **go's P-3, and it is the line this seat was missing: verifying is
    # not occupying.** *"Your occupant judgment uses the occupant's own
    # signer (good), but never checks that signer derives the slot's
    # peer_id."* A signature that verifies under some key is a verified
    # signature **somewhere** — at the slot its own signer derives. One
    # sitting at another peer's slot verifies and belongs to no slot here, so
    # treating it as the protected incumbent gives *"a verified binding is
    # never displaced"* to a binding that was never valid at this path, and
    # the honest signature is then locked out for good. The same question
    # asked at bind time is `test_s10_verify_before_bind.py`'s stranger row;
    # this is it asked at **conflict** time, where only the store answers.
    incumbent = content_store.get(bytes(existing))

    def _resolve_identity(h: bytes) -> Any:
        stored = content_store.get(h)
        return stored.to_dict() if stored is not None else identity_for(h)

    incumbent_occupies_this_slot = False
    if incumbent is not None and signature_entity_verifies(
        incumbent.to_dict(), _resolve_identity,
    ):
        from entity_core.crypto.identity import peer_id_from_identity_entity

        incumbent_signer = (incumbent.data or {}).get("signer")
        incumbent_identity = (
            _resolve_identity(bytes(incumbent_signer))
            if isinstance(incumbent_signer, (bytes, bytearray))
            and incumbent_signer
            else None
        )
        if isinstance(incumbent_identity, dict):
            identity_data = (
                incumbent_identity.get("data")
                if "data" in incumbent_identity
                else incumbent_identity
            )
            if isinstance(identity_data, dict):
                incumbent_occupies_this_slot = (
                    peer_id_from_identity_entity({"data": identity_data})
                    == signer_peer_id
                )
    incumbent_verifies = incumbent_occupies_this_slot
    if incumbent_verifies:
        return SignatureBindOutcome(
            bound=False,
            reason=(
                "a verified signature by this slot's own peer is already "
                "bound here and is never displaced (S-10)"
            ),
            path=path,
        )

    logger.info(
        "S-10 reclaim: %s held a signature that does not verify, or whose "
        "own signer does not derive this slot's peer (%s), replaced by %s",
        path,
        bytes(existing).hex()[:16],
        sig_hash.hex()[:16],
    )
    entity_tree.set_reclaiming_reserved(full, sig_hash)
    _persist()
    return SignatureBindOutcome(
        bound=True, reason="reclaimed a slot holding an unverified signature",
        path=path,
    )
