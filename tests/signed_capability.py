"""A capability that verifies, for fixtures that spend one as authority.

Core §6.8 *Capability validity*: a standing capability is verified before it is
spent (``entity_core.capability.standing``), so a fixture that hands an unsigned
``{"grants": …}`` record to ``compute/apply.capability`` is refused — which is the
fix, not a fixture defect. This builds the smallest capability that verifies: a
root granted by the local peer to itself, signed, its identity in the store and
its signature in the evaluation's ``included``.
"""

from __future__ import annotations

import time
from typing import Any

from entity_core.capability.issuance import issuance_record_path
from entity_core.crypto.identity import Keypair
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity


def local_signed_capability(
    ctx: Any,
    cap_data: dict[str, Any],
    *,
    expires_at: int | None = None,
) -> tuple[bytes, Entity, Keypair]:
    """Store a signed root capability carrying ``cap_data``'s grants.

    **Re-points ``ctx.local_peer_id`` at a fresh keypair**, because a root
    verifies only when its granter is the local peer and the fixture peer ids
    here are not derived from a key. Returns ``(hash, entity, keypair)``.
    """
    kp = Keypair.generate()
    ctx.local_peer_id = kp.peer_id
    identity = create_identity_entity(kp)
    identity_hash = ctx.content_store.put(identity)
    data: dict[str, Any] = {
        **cap_data,
        "granter": identity_hash,
        "grantee": identity_hash,
        "created_at": int(time.time() * 1000) - 1000,
    }
    if expires_at is not None:
        data["expires_at"] = expires_at
    cap = Entity(type="system/capability/token", data=data)
    cap_hash = ctx.content_store.put(cap)
    sig = create_signature_entity(kp, cap_hash, identity_hash)
    ctx.included[sig.compute_hash()] = sig
    # -K §5.1: a root is honored only while its issuer holds its record, and
    # the operation that signs one writes it. This fixture is that operation.
    tree = ctx.entity_tree
    tree.set(tree.normalize_uri(issuance_record_path(cap_hash)), cap_hash)
    return cap_hash, cap, kp
