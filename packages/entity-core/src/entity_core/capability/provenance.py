"""Was a presented credential minted by a given peer for this one?

Core §1.4 PD-2, as `PROPOSAL-POST-0.8.3.33-I-…` amends it: *the sender checks
that the target minted a presented credential, and the target decides what it
covers.* Two sites ask it, and they ask the same question:

- the outbound gate (``Peer._presented_credential_relaxes_peers``), before a
  sub-dispatch leaves this peer: did the **target** mint this for us?
- ``subscribe`` (deliver-token DRAFT 2 §2), before a deliver token is stored:
  did **the peer the delivery uri names** mint it for us?

**One definition**, because two copies of a provenance test drift into two
answers (go's ``capability.MintedFor`` is the same function called from both
of its sites).

It judges **provenance only**: the chain verifies (signatures, linkage,
attenuation) to a single-signature root whose granter is ``minting_peer``, and
the leaf's ``grantee`` is this peer. It reads no clock, no revocation marker and
no issuance record, and it judges no coverage — all of those are the minting
peer's to decide when the credential arrives there.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from entity_core.capability.delegation import EntityLookup


def _peer_of(lookup: EntityLookup, hash_value: Any) -> str | None:
    """The peer id of the `system/peer` ``hash_value`` names, or ``None``."""
    from entity_core.crypto.identity import peer_id_from_identity_entity
    from entity_core.utils.ecf import normalize_hash

    h = normalize_hash(hash_value)
    if h is None:
        return None
    ent = lookup(bytes(h))
    if not isinstance(ent, dict):
        return None
    try:
        return peer_id_from_identity_entity(ent)
    except Exception:  # noqa: BLE001 — an identity that does not derive names no one
        return None


def minted_for(
    capability: dict[str, Any],
    *,
    lookup: EntityLookup,
    find_signatures_by_signer: Callable[[bytes, bytes], list[dict[str, Any]]],
    minting_peer: str,
    local_peer_id: str,
) -> bool:
    """True when ``capability`` is a credential ``minting_peer`` minted for
    ``local_peer_id``.

    1. The **leaf** ``grantee`` resolves to ``local_peer_id``.
    2. The chain verifies in ``minting_peer``'s frame: every signature,
       linkage and attenuation, and *root granter == the frame peer*.
       ``defer_validity`` carries the expiry verdict out of the walk, and it
       is dropped here on purpose: validity is the minting peer's on arrival.
    3. The root is **single-signature**, or is the minting peer itself. A
       K-of-N root is a group's authority, and a constituent's signature does
       not make the group's grant the constituent's (0.8.2.19).

    Root, not leaf, for check 2: a credential the minting peer granted and its
    holder then re-attenuated has a leaf whose ``granter`` is the holder, and is
    still a credential the minting peer minted (``EXTENSION-CONTINUATION`` §4.2
    case 3; SA-PY-45).
    """
    # Through the module, so the walk is the kernel's at call time.
    from entity_core.capability import delegation
    from entity_core.capability.token import is_multi_granter

    data = capability.get("data")
    if not isinstance(data, dict):
        return False

    if _peer_of(lookup, data.get("grantee")) != local_peer_id:
        return False

    chain = delegation.verify_capability_chain(
        capability, lookup, find_signatures_by_signer, minting_peer,
        defer_validity=True,
        # -K §5.5: *"where root trust is relaxed, the record check goes with
        # it."* The record is the minting peer's, and so is the check.
        holds_issuance_record=None,
        # -A A2: no check that reads this peer's clock refuses here —
        # including the `now + S` bound on `max_delegation_ttl`'s origin.
        as_sender=True,
    )
    if not chain.valid:
        return False

    collected = delegation.collect_authority_chain(capability, lookup)
    root = collected.chain[-1] if collected.chain else capability
    root_granter = (root.get("data") or {}).get("granter")
    if is_multi_granter(root_granter) and _peer_of(lookup, root_granter) != minting_peer:
        return False
    return True
