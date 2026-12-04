"""Verify a standing capability before a handler spends it as authority.

Core §6.8 *Capability validity*: *"Whenever a capability is checked — at
dispatch, at a handler-level permission check, at a sub-dispatch — it MUST be
valid (not expired, not revoked)."* A capability that arrived on an EXECUTE is
verified by ``verify_request`` before the handler runs. A capability a handler
**holds** — armed at install, named by an expression, carried in a dispatch
request — reaches ``HandlerContext.execute_with_capability`` with nothing having
verified it, and the local dispatcher checks **scope alone**. That is how a
revoked, expired, or unsigned capability kept authorizing local sub-dispatches.

One function, because there were three sites and one of them was verified:
continuation's ``dispatch_capability`` (T8), compute's ``apply.capability`` and
the SDK dispatcher's capability override (go ``ROUTING-2026-11-14-d`` item 5,
arch ``ROUTING-2026-11-15-a`` §4). **The checks are the kernel's, not a second
verifier**: chain, every link's signature, a root this peer recognizes and
attenuation are :func:`verify_capability_chain`; every link's revocation is
:func:`is_revoked`. The order is ``verify_request``'s: chain → validity →
revocation.

⚠ **Not for a remote target.** A capability rooted at peer B is B's to verify
(continuation §4.2 (i); core §6.8's presented-credential rule): verifying it in
our frame refuses every correct cross-peer dispatch. The outbound gate checks
it in B's frame and B runs ``verify_request`` on arrival.

⚠ **Not for the propagated ``caller_capability``.** That value is attribution,
never authority (§6.8), and the sites that gate on it by landed rule —
CONTINUATION's ``resume`` and REVISION's merge-handler dispatch — are verified
where it was presented.
"""

from __future__ import annotations

from typing import Any


def verify_standing_capability(
    capability: dict[str, Any],
    *,
    content_store: Any,
    entity_tree: Any,
    local_peer_id: str,
    view: dict[bytes, dict[str, Any]] | None = None,
    tolerate_not_yet_valid: bool = False,
) -> tuple[str, str] | None:
    """``(code, message)`` refusing ``capability`` as authority, or ``None``.

    ``capability`` is the full entity dict (``type``, ``data``,
    ``content_hash``); a bare ``data`` dict has no hash to verify a signature
    over and is refused. Links and identities are read from ``view`` first,
    then the store. Signatures are read from ``view`` and from the invariant
    pointer path (core §5.1), the latter being where a kept chain lives.

    ``tolerate_not_yet_valid`` lets a capability whose interval has not begun
    pass — continuation's install, which arms an authority to be spent later.
    An ended interval never heals and always refuses.
    """
    from entity_core.capability.delegation import verify_capability_chain
    from entity_core.capability.issuance import holds_issuance_record
    from entity_core.capability.revocation import (
        DefaultRevocationContext,
        is_revoked,
        marker_exists,
    )
    from entity_core.crypto.identity import peer_id_from_identity_entity
    from entity_core.protocol.signature_binding import (
        pointer_candidate,
        signatures_over,
    )
    from entity_core.utils.ecf import normalize_hash

    if not isinstance(capability, dict) or not isinstance(
        capability.get("data"), dict,
    ) or normalize_hash(capability.get("content_hash")) is None:
        return (
            "capability_denied",
            "the capability is not an entity with a content hash, so nothing "
            "can verify it (§6.8 Capability validity)",
        )

    carried = view or {}

    def _lookup(h: Any) -> dict[str, Any] | None:
        key = normalize_hash(h)
        if not key:
            return None
        found = carried.get(bytes(key))
        if isinstance(found, dict):
            return found
        ent = content_store.get(bytes(key))
        return ent.to_dict() if ent is not None else None

    def _peer_of(identity: dict[str, Any] | None) -> str:
        if not isinstance(identity, dict) or identity.get("type") != "system/peer":
            return ""
        try:
            return peer_id_from_identity_entity(identity) or ""
        except Exception:  # noqa: BLE001 — an identity that does not derive names no one
            return ""

    def _signatures(target: bytes, signer: bytes) -> list[dict[str, Any]]:
        found = list(signatures_over(target, signer, carried)) if carried else []
        signer_peer = _peer_of(_lookup(signer))
        if signer_peer:
            bound = pointer_candidate(target, signer_peer, entity_tree, content_store)
            if bound is not None:
                found.append(bound)
        return found

    chain = verify_capability_chain(
        capability, _lookup, _signatures, local_peer_id, defer_validity=True,
        # -K §5.5: a held capability is checked in this peer's frame, so its
        # root needs this peer's issuance record.
        holds_issuance_record=lambda h: holds_issuance_record(entity_tree, h),
        link_is_marked=lambda h: marker_exists(entity_tree, h),
    )
    if not chain.valid:
        # -K DRAFT 2 §3.3: the chain step's one revoked arm (a marked root
        # whose record is not held). Everything else in it is a denial.
        if chain.error_code == "revoked":
            return "capability_revoked", f"the capability is revoked: {chain.error}"
        return "capability_denied", f"the capability does not verify: {chain.error}"

    deferred = chain.deferred_error_code
    if deferred is not None and (
        not tolerate_not_yet_valid or deferred == "capability_expired"
    ):
        return deferred, f"the capability is not valid now: {chain.deferred_error}"

    if is_revoked(
        capability,
        DefaultRevocationContext(
            entity_tree=entity_tree, content_store=content_store,
            included=carried or None,
        ),
    ):
        return "capability_revoked", "the capability is revoked (§5.1: any link)"
    return None


def addresses_another_peer(uri: str, local_peer_id: str) -> bool:
    """True when ``uri`` names a peer other than this one — the target whose
    capability is that peer's to verify, not ours."""
    if uri.startswith("entity://"):
        peer = uri[len("entity://"):].split("/", 1)[0]
    elif uri.startswith("/"):
        peer = uri[1:].split("/", 1)[0]
    else:
        return False
    return bool(peer) and peer != local_peer_id
