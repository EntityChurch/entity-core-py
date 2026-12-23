"""Handler-grant signing and validation (spec-gap §S1, §S2).

Per V7 §6.2 and the spec-gap-handler-grant-authority document, handler
grants stored at `system/capability/grants/{pattern}` MUST be:
  - signed by the local peer (granter+grantee = local identity hash;
    a separate `system/signature` entity covers the grant's content hash,
    stored at the §3.5 invariant-pointer path `system/signature/{grant_hash}`
    per v7.74 v0.4 §3.4)
  - validated at dispatch read (granter must equal local identity;
    signature must verify; grant must not be expired)

The Go reference implementation lives at
`core/capability/grant_validity.go::VerifyHandlerGrant`.
"""

from __future__ import annotations

import time
from typing import Any

from entity_core.capability.temporal import temporal_validity
from entity_core.crypto.identity import (
    Keypair,
    UnsupportedKeyTypeError,
    key_type_byte_from_entity_data,
)
from entity_core.crypto.signing import verify_for_key_type
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity


def grant_signature_path(grant_hash: bytes) -> str:
    """Tree path for the signature entity covering a grant.

    V7 §3.5 invariant-pointer-by-hash (v7.74 v0.4 §3.4 CONVERGENT ruling):
    `system/signature/{grant_hash_hex}` — the same convention used
    everywhere else in the address space (`system/peer/{hash}`,
    `system/type/{name}`, `system/handler/{pattern}`). The dispatcher
    looks here at validation time, keyed by the grant entity's own
    content hash.

    Replaces the pre-v7.74 colocated `{grant_path}/signature` form (which
    was a 3-way cohort split — Go/Python colocated, Rust sibling-registry;
    keystone already at the invariant-pointer path). `grant_hash` is the
    grant entity's content_hash bytes; hex is lowercase and includes the
    format-code prefix.
    """
    return f"system/signature/{grant_hash.hex()}"


def build_signed_handler_grant(
    keypair: Keypair,
    grants: list[dict[str, Any]],
    *,
    expires_at: int | None = None,
    not_before: int | None = None,
    minted_under: bytes | None = None,
    created_at: int | None = None,
) -> tuple[Entity, Entity, Entity]:
    """Build (grant_entity, signature_entity, identity_entity) for a handler.

    ``created_at`` is the mint time; ``None`` reads the wall clock. A caller
    that bounds ``expires_at`` relative to the mint (core ``-N`` rule 4's ttl
    clamp) passes the instant it bounded on, so the two are one clock read.

    Per spec-gap §S1, sets granter = grantee = identity hash, populates
    `created_at`, and produces a separate `system/signature` entity over
    the grant's content hash. Caller emits the grant at
    `system/capability/grants/{pattern}` and the signature at
    `system/signature/{grant_hash}` (v7.74 v0.4 §3.4 invariant-pointer
    convergence — see ``grant_signature_path``). The identity entity
    should also be retained (in content store at minimum) so the granter
    hash resolves.

    .. rubric:: ``expires_at`` and ``minted_under`` are S-15 rules 2 and 3

    A grant the peer mints **because a caller asked** (``register``) carries
    `expires_at` no later than the presented capability's and records that
    capability's content hash as ``minted_under``. The peer sets both; the
    caller does not. Whatever reads the grant — dispatch reading a handler's
    grant — then checks that link's validity and revocation, so **revoking the
    caller's token revokes what it minted**.

    ⚠ **A grant the peer mints on its OWN act passes neither** — startup,
    local configuration, the handlers it registers itself. S-15: *"the peer's
    own acts are not at a caller's request, carry no `minted_under`, and are
    bounded by what they declare."*

    ⭐ **The field is ``minted_under`` and NOT ``parent`` — C-10, ruled.**
    `parent` is §5.5's chain link and nothing else. The two meanings shared
    one name until proposal B DRAFT 3, and the collision was observable: a
    stored grant presented as a `deliver_token` was chain-walked across
    `parent` and failed linkage. **The rename alone would be a fail-open** —
    the walker would see no link, and the grant, signed by this peer, would
    verify as a **root** token with the registering token never consulted. So
    the rename lands with its refusal (`delegation.py`), and the two are one
    change.
    """
    identity_entity = create_identity_entity(keypair)
    identity_hash = identity_entity.compute_hash()

    grant_data: dict[str, Any] = {
        "grants": grants,
        "granter": identity_hash,
        "grantee": identity_hash,
        "created_at": int(time.time() * 1000) if created_at is None else created_at,
    }
    if expires_at is not None:
        grant_data["expires_at"] = expires_at
    if not_before is not None:
        grant_data["not_before"] = not_before
    if minted_under is not None:
        grant_data["minted_under"] = bytes(minted_under)
        # -K §3.4 (Amendments 2–4): a grant minted at a caller's request is a
        # runtime mint and carries a nonce. The peer's own handler grants
        # (no `minted_under`) are configured — re-derived at every start —
        # and MAY omit it (Amendment 3).
        from entity_core.capability.nonce import draw_nonce

        grant_data["nonce"] = draw_nonce()

    grant_entity = Entity(type="system/capability/token", data=grant_data)

    signature_entity = create_signature_entity(
        keypair,
        target_hash=grant_entity.compute_hash(),
        signer_identity_hash=identity_hash,
    )
    return grant_entity, signature_entity, identity_entity


# ---------------------------------------------------------------------------
# Validation (spec-gap §S2)
# ---------------------------------------------------------------------------

class GrantValidationError(Exception):
    """Raised when handler grant validation fails. Treated as
    permission_denied at dispatch (same as §7.1 fail-closed)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def verify_handler_grant(
    grant_entity: Entity,
    signature_entity: Entity | None,
    granter_identity: Entity | None,
    local_identity_hash: bytes,
    *,
    now: int | None = None,
) -> None:
    """Validate a handler grant per V7 §6.2 / spec-gap §S2.

    Raises GrantValidationError on any failure; returns None on success.

    Checks (in order):
      1. granter is set (not None / not zero bytes)
      2. granter == local_identity_hash (handler grants must be locally issued)
      3. signature entity present, well-formed, and targets the grant's hash
      4. signature.signer == granter
      5. ed25519 signature verifies against granter identity's public key
      6. grant not expired (`expires_at` < now) or not-yet-valid
         (`now < not_before`)
    """
    if now is None:
        now = int(time.time() * 1000)

    # 0. Core `-H` H1: a grant is a capability, so it is a
    #    `system/capability/token`. The peer's signature over an entity of
    #    another type is never a grant (§7.3: separation is by type).
    if getattr(grant_entity, "type", None) != "system/capability/token":
        raise GrantValidationError(
            "permission_denied",
            f"Handler grant is a {getattr(grant_entity, 'type', None)!r}, not a "
            "system/capability/token (core -H H1)",
        )

    grant_data = grant_entity.data
    granter = grant_data.get("granter")

    # 1. granter must be set.
    if not granter:
        raise GrantValidationError(
            "permission_denied",
            "Handler grant has no granter (V7 §6.2)",
        )
    if not isinstance(granter, bytes):
        raise GrantValidationError(
            "permission_denied",
            "Handler grant granter is not a content hash",
        )

    # 2. granter must be the local peer.
    if granter != local_identity_hash:
        raise GrantValidationError(
            "permission_denied",
            "Handler grant granter does not match local peer identity "
            "(spec-gap §S2 — foreign-granter rejection)",
        )

    # 3. signature entity must be present and well-formed.
    if signature_entity is None:
        raise GrantValidationError(
            "permission_denied",
            "Handler grant signature missing",
        )
    if signature_entity.type != "system/signature":
        raise GrantValidationError(
            "permission_denied",
            f"Expected system/signature, got {signature_entity.type}",
        )
    sig_data = signature_entity.data
    sig_target = sig_data.get("target")
    sig_signer = sig_data.get("signer")
    sig_bytes = sig_data.get("signature")

    if sig_target != grant_entity.compute_hash():
        raise GrantValidationError(
            "permission_denied",
            "Signature target does not match grant content hash",
        )
    # 4. signer matches granter.
    if sig_signer != granter:
        raise GrantValidationError(
            "permission_denied",
            "Signature signer does not match grant granter",
        )
    if not isinstance(sig_bytes, bytes):
        raise GrantValidationError(
            "permission_denied",
            "Signature is not bytes",
        )

    # 5. resolve granter identity → public key → verify.
    if granter_identity is None:
        raise GrantValidationError(
            "permission_denied",
            "Granter identity entity not resolvable",
        )
    if granter_identity.type != "system/peer":
        raise GrantValidationError(
            "permission_denied",
            f"Granter is not a system/peer entity ({granter_identity.type})",
        )
    public_key_bytes = granter_identity.data.get("public_key")
    if not isinstance(public_key_bytes, bytes):
        raise GrantValidationError(
            "permission_denied",
            "Granter identity has no public key",
        )

    # ⛔ **The signature's `algorithm` is NOT compared against the granter's
    # `key_type`, because the field no longer exists** (C item 7a). The
    # verifier is dispatched from the granter's own `key_type` and from
    # nothing else — which is what this check was approximating, with an extra
    # refusal arm that a third party could trip: `algorithm` is outside the
    # signature bytes, so rewriting it on a genuine signature turned a valid
    # grant into `unsupported_signature_algorithm` (F174).
    granter_key_type = granter_identity.data.get("key_type", "ed25519")
    try:
        granter_key_type_byte = key_type_byte_from_entity_data(granter_key_type)
    except UnsupportedKeyTypeError as exc:
        raise GrantValidationError("permission_denied", str(exc))
    if not verify_for_key_type(
        granter_key_type_byte, public_key_bytes, sig_target, sig_bytes,
    ):
        raise GrantValidationError(
            "permission_denied",
            "Handler grant signature verification failed",
        )

    # 6. temporal validity: representability, then bounds.
    #
    # A handler grant is locally issued (check 2 above), so it cannot be the
    # hostile-token case §6.2 CAP-6a is about — but the same predicate applies
    # for the same reason: a grant read back off the tree with an
    # unrepresentable bound is malformed, and under Python a bignum compares
    # cleanly rather than failing to decode. Fail closed, like every other
    # branch of this function.
    ok, reason = temporal_validity(grant_data, now)
    if not ok:
        if reason and reason.startswith("malformed:"):
            raise GrantValidationError(
                "permission_denied",
                f"Handler grant {reason.split(':', 1)[1]} is not a uint64 "
                f"timestamp — malformed, not unbounded",
            )
        # S-8's predicate has **three** failure reasons, not two. The
        # two-way `expired`-or-else map reported an inverted interval
        # (`created_at` after `expires_at`) as *"not yet valid"*, which is
        # the one thing it is not: `start < end` fails, so the grant is
        # valid at **no** instant and waiting is not the remedy.
        raise GrantValidationError(
            "permission_denied",
            {
                "expired": "Handler grant expired",
                "not_yet_valid": "Handler grant not yet valid",
                "empty_interval": (
                    "Handler grant interval is empty — `created_at`/"
                    "`not_before` is at or after `expires_at`, so it is valid "
                    "at no instant (S-8 `start < end`, CAP-6 rule 2)"
                ),
            }.get(reason or "", "Handler grant is not valid at this time"),
        )
