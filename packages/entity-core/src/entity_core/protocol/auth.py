"""Authenticated request creation and verification.

This module handles creating signed EXECUTE requests and verifying them.
An authenticated request includes:
- The EXECUTE message with author/capability in data
- An identity entity (author)
- A signature entity (proof of authorship via target-matching)
- A capability token (authorization)

V4 Changes:
- Refless architecture: author and capability are in data, not refs
- Target-matching: signatures are found by scanning included for matching target
- Signatures sign full hash bytes (algorithm + digest), not strings
- Signature target is bytes, not string
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from entity_core.crypto.identity import Keypair
from entity_core.crypto.signing import verify_for_key_type
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import Execute
from entity_core.utils.ecf import (
    ALG_ECFV1_SHA256,
    Hash,
    hash_equals,
    hash_to_display,
    normalize_hash,
)

if TYPE_CHECKING:
    from entity_core.capability.revocation import RevocationContext

# Use shared normalize_hash from ecf module
_normalize_hash = normalize_hash


@dataclass
class AuthenticatedRequest:
    """An authenticated EXECUTE request with all supporting entities."""

    execute: Execute
    identity_entity: Entity
    signature_entity: Entity
    capability_dict: dict[str, Any]  # Keep as dict to preserve content_hash
    capability_chain: list[dict[str, Any]] | None = None  # Supporting entities (signature, granter identity)
    # V7 v7.69 §4.5a — the connection's active content_hash_format. The execute
    # root is re-serialized here for the wire, so it MUST hash under the same
    # format the signature targeted in create_authenticated_request.
    algorithm: int | None = None

    def to_envelope(self) -> Envelope:
        """Convert to wire envelope with included entities.

        V4 §5.8: Entire capability chain must be in included (capability, signature, granter identity).
        """
        included = [
            self.identity_entity.to_dict(),
            self.signature_entity.to_dict(),
            self.capability_dict,  # Already has content_hash from wire
        ]
        # Include capability chain entities (signature for capability, granter identity, etc.)
        if self.capability_chain:
            included.extend(self.capability_chain)
        return Envelope(
            root=self.execute.to_entity(self.algorithm),
            included=included,
        )


def _is_well_formed_hash(value: Any) -> bool:
    """Is ``value`` a syntactically valid `system/hash`? (§1.2's table)

    A format code the table knows, followed by **exactly** that code's digest
    length. `normalize_hash` deliberately does not check this — it normalizes
    a shape, it does not adjudicate one — so a three-byte blob reads as
    *"format 0x00, two-byte digest"* and compares unequal to every real hash.

    ⚠ **The distinction is load-bearing exactly once**, at rev 8's R-i: a
    malformed grantee is `401 unresolvable_grantee` and a well-formed one
    that is not the author is `403 capability_denied`. Without this
    predicate the malformed case falls into the mismatch arm and reports a
    caller presenting someone else's authority, when what actually arrived
    was a broken chain.
    """
    if not isinstance(value, (bytes, bytearray)) or len(value) < 1:
        return False
    from entity_core.utils.ecf import DIGEST_SIZES

    expected = DIGEST_SIZES.get(value[0])
    return expected is not None and len(value) == expected + 1


def create_peer_entity(public_key: bytes, key_type: str = "ed25519") -> Entity:
    """V7 v7.65 §2 — build a canonical system/peer entity from (pubkey, key_type).

    **The one function.** Every ``system/peer`` in this implementation is built
    here; §4.5a item 4 names *two derivation functions* as the defect item 1a
    exists to prevent, so there is deliberately no second constructor and no
    format parameter to pass one.

    **V7 v7.77 §4.5a item 1a — pinned to the floor.** The identity entity is
    authored under **ECFv1-SHA-256 (0x00) unconditionally**: on every
    connection, whatever the negotiated active format, and whatever this peer's
    home format. It is the single exception to §1.2's "a peer's persistent
    state is uniformly its home format". Its data is wholly recoverable from
    the public peer-id, so every consumer *derives* this hash rather than
    fetching it (`[derive-to-meet]`, SPECIFICATION-FORMAT §8.4.6) — pinning
    makes the derived form and the authored form one value network-wide rather
    than two that coincide only while the active format happens to be the floor.

    V7 v7.66 §2 errata — the ``key_type`` parameter here is the
    *entity-data field surface*: a ``primitive/string`` (canonical
    ``"ed25519"`` for Ed25519; ``"experimental-test"`` for the v7.66
    stub cryptosystem). It is NOT the binary peer_id wire-format prefix
    (``uint8`` varint, ``0x01`` / ``0xFE``); see
    ``entity_core.crypto.identity`` for the wire-form surface.
    """
    return Entity(
        type="system/peer",
        data={
            "public_key": public_key,
            "key_type": key_type,
        },
        hash_algorithm=ALG_ECFV1_SHA256,
    )


def create_identity_entity(keypair: Keypair) -> Entity:
    """V7 v7.65 §2 — our own system/peer entity (canonical-form, no peer_id in data).

    content_hash(system/peer) is a pure function of (public_key, key_type)
    per the F amendment: peer_id has exited the hashable basis. The wire
    peer_id is a presentation/routing handle (§1.5) and is carried at the
    transport layer, not inside the entity.

    Takes **no format parameter** — see :func:`create_peer_entity` for why
    (§4.5a item 1a; the parameter was deleted rather than defaulted so that
    every caller that used to thread an active format is a hard failure, not a
    silent no-op).
    """
    return create_peer_entity(keypair.public_key_bytes(), keypair.key_type)


def compute_peer_identity_hash(
    peer_id: str | None = None,
    public_key: bytes | None = None,
    key_type: str = "ed25519",
) -> bytes:
    """V7 v7.65 §2/§3 — return the peer's ``system/peer`` content hash
    bytes (33 bytes: algorithm byte + 32-byte digest).

    Pure function of (public_key, key_type) under v7.65. ``peer_id`` is
    accepted as a convenience for callers holding only the wire handle:
    when ``public_key`` is omitted, pubkey is derived from a canonical
    (identity-multihash) ``peer_id`` via ``derive_peer_from_peer_id``.

    Callers post-handshake should have ``public_key`` in hand and pass
    it directly. The ``peer_id`` parameter is no longer in the hashable
    basis — it is consulted only as a decode source when pubkey is missing.
    """
    if public_key is None:
        if peer_id is None:
            raise ValueError("compute_peer_identity_hash: provide public_key or peer_id")
        from entity_core.crypto.identity import derive_peer_from_peer_id
        derived = derive_peer_from_peer_id(peer_id)
        if derived is None:
            raise ValueError(
                "public_key required for non-canonical-form PeerID "
                f"{peer_id[:16]}...; identity-form PeerIDs derive locally"
            )
        public_key, _key_type = derived
    return create_peer_entity(public_key, key_type).compute_hash()


def create_signature_entity(
    keypair: Keypair,
    target_hash: Hash,
    signer_identity_hash: Hash | None = None,
    *,
    algorithm: int | None = None,
) -> Entity:
    """Create a signature entity for a target.

    V4: Signs the full hash bytes (algorithm + digest).
    Target and signer are stored as bytes (content hashes).

    Args:
        keypair: The signer's keypair.
        target_hash: Content hash of the entity being signed (bytes).
        signer_identity_hash: Content hash of signer's identity entity (bytes).
            If None, creates identity entity and computes hash.
        algorithm: V7 v7.69 §4.5a active content_hash_format. The signature
            entity is itself authored under it (it rides in ``included``).
            The internally-derived signer identity is **not** — under §4.5a
            item 1a a ``system/peer`` is floor-pinned whatever the active
            format. ``None`` → process-global default.

    Returns:
        A signature entity.
    """
    # V4: signer is the content hash of the signer's identity entity, not peer_id
    if signer_identity_hash is None:
        identity_entity = create_identity_entity(keypair)
        signer_identity_hash = identity_entity.compute_hash()

    # V4: Sign the full hash bytes (algorithm + digest)
    signature = keypair.sign(target_hash)

    return Entity(
        type="system/signature",
        data={
            "target": target_hash,  # V4: bytes
            # V7 v7.67 Phase 2 — algorithm tracks the signing keypair's actual
            # key_type, not a hardcoded "ed25519". The cap-chain verifier
            # cross-checks this against the granter's system/peer.key_type
            # (see capability/grant_signing.py); a stale literal here is what
            # makes an Ed448 peer's grants self-verify as
            # unsupported_signature_algorithm.
            "algorithm": keypair.key_type,
            "signature": signature,  # V4: raw bytes
            "signer": signer_identity_hash,  # V4: bytes - content hash of identity entity
        },
        hash_algorithm=algorithm,
    )


def create_authenticated_request(
    keypair: Keypair,
    execute: Execute,
    capability_dict: dict[str, Any],
    capability_chain: list[dict[str, Any]] | None = None,
    *,
    algorithm: int | None = None,
) -> AuthenticatedRequest:
    """Create a fully authenticated EXECUTE request.

    V4: author and capability are set in execute.data, signature is
    found via target-matching in the envelope's included map.

    V4 §5.8: The entire capability chain must be in the envelope's included.

    Args:
        keypair: The requester's keypair.
        execute: The EXECUTE message.
        capability_dict: The capability token dict (with content_hash from wire).
        capability_chain: Supporting entities for the capability (signature, granter identity).

    Returns:
        An AuthenticatedRequest with all supporting entities.
    """
    # Create identity entity. V7 v7.77 §4.5a item 1a — floor-pinned, so
    # execute.author matches the cap grantee on every connection rather than
    # only on those whose active format happens to be the floor.
    identity_entity = create_identity_entity(keypair)
    identity_hash = identity_entity.compute_hash()

    # Use capability hash from the received dict - don't recompute
    capability_hash = capability_dict.get("content_hash")
    if not capability_hash:
        # Fallback for locally created capabilities
        cap_entity = Entity.from_dict(capability_dict)
        capability_hash = cap_entity.compute_hash()
    capability_hash = _normalize_hash(capability_hash)

    # V4: Set author and capability in execute data (as bytes)
    execute.author = identity_hash
    execute.capability = capability_hash

    # Create a signable representation of the execute (with author/capability set)
    execute_wire = execute.to_entity(algorithm)
    # S-11: **recompute**, do not read `content_hash` off the dict.
    #
    # *"A signer is never handed a bare hash: it obtains the entity, decodes
    # it, **recomputes its content hash**, checks its type, and decides from
    # the decoded fields."* This read the field, and the dict is one this
    # function had just built — so the value was right. It was right
    # *incidentally*: the day `to_entity` returns a dict whose `content_hash`
    # came from anywhere but its own bytes, this line signs it, and nothing
    # here would notice. One line, and it makes the rule
    # `test_s11_no_signing_oracle.py` enforces true at every site rather than
    # true at every site but one.
    execute_hash = _normalize_hash(
        Entity.from_dict(execute_wire).compute_hash(),
    )

    # Create signature entity - signs hash bytes per V4
    # V4: Signature is found via target-matching, not refs
    # V4: signer is identity_hash (content hash of identity entity), not peer_id
    signature_entity = create_signature_entity(
        keypair, execute_hash, identity_hash, algorithm=algorithm,
    )

    return AuthenticatedRequest(
        execute=execute,
        identity_entity=identity_entity,
        signature_entity=signature_entity,
        capability_dict=capability_dict,
        capability_chain=capability_chain,
        algorithm=algorithm,
    )


@dataclass
class VerificationResult:
    """Result of verifying an authenticated request."""

    valid: bool
    error: str | None = None
    identity_entity: Entity | None = None
    capability_entity: Entity | None = None
    # PR-3 (V7 v7.39 §3.6): subcode propagated from chain validation so
    # the dispatcher can map to the right status code (e.g. 401
    # `unresolvable_grantee`). None falls back to the generic 403.
    error_code: str | None = None
    #: S-7 case (b): ``"marker"`` or ``"withdrawal"`` when this request was
    #: authorized as a granter's revoke rather than by a capability.
    #:
    #: ⚠ The handler **must** read this rather than re-deriving it. A
    #: withdrawal and a marker are different types at different paths, and
    #: a handler that wrote a `system/capability/revocation` at a withdrawal
    #: path would kill a K-of-N grant that still has slack — which is what go
    #: did at revision 4 and what Q-19 moved both seats off.
    case_b_kind: str | None = None
    #: S-7: the chain's root grantee, as case (b) resolved it. It no longer
    #: names a payer — the quota and every rule conditioned on *chosen* are
    #: withdrawn (rev 9, §15) — and what bounds the record store now is that
    #: a record lives only as long as what it cancels.
    case_b_root_grantee: bytes | None = None
    #: S-5's pinned order, rev 7 G-1: *chain → scope → validity →
    #: revocation*. Set only when the caller asked for the deferral, and then
    #: ``valid`` means **the chain is sound**, nothing more: the caller MUST
    #: apply this after its own scope check, and a refusal here is still a
    #: `403` with this code.
    deferred_error: str | None = None
    deferred_error_code: str | None = None


# Type alias for entity lookup function (for delegation chain verification)
EntityLookup = Callable[[bytes | str], dict[str, Any] | None]


def verify_request_integrity(
    envelope: Envelope,
    now: int | None = None,
    entity_lookup: EntityLookup | None = None,
    local_peer_id: str = "",
    revocation_ctx: RevocationContext | None = None,
    local_identity_hash: bytes | None = None,
    defer_validity_and_revocation: bool = False,
) -> VerificationResult:
    """Verify request integrity per V7 §5.2.

    First phase of two-level verification. Checks:
    1. Execute signature is valid (found via target-matching)
    2. sig.signer == execute.author
    3. Capability chain is valid (including root cap verification)
    4. Grantee matches author
    5. (S-7) Revocation of **every link**, whenever ``revocation_ctx`` is
       supplied. ``is_revoked`` is unconditional: landed §5.1's
       ``supports_revocation`` opt-out is deleted, and the walk checks a
       marker at each link rather than at the root alone.

    Does NOT check handler scope or path permission - those are separate.

    Args:
        envelope: The envelope containing the EXECUTE and included entities.
        now: Current timestamp in milliseconds.
        entity_lookup: Optional function to look up entities by hash (for delegation chains).
        local_peer_id: Local peer ID for root capability verification.
        revocation_ctx: Revocation context. When provided, ``is_revoked``
            runs on every link of the chain and its rejection is honored
            (S-7). ⚠ ``None`` is **not** *"this peer does not support
            revocation"* — S-7 deletes that posture. It means the caller has
            no tree, which is true only of wire-shape verification with no
            peer behind it; a peer that passes ``None`` has switched its
            revocation check off.
        local_identity_hash: This peer's own `system/peer` content hash —
            §5.5 M6's `audience` compare and case (b)'s *"rooted here"* test
            (rev 6: `audience` is a `system/hash`).
        defer_validity_and_revocation: **S-5's pinned order (rev 7 G-1):**
            *chain → scope → validity → revocation*, four steps, each with
            its own codes. Scope is the dispatcher's step, so with this set
            the chain's validity and revocation verdicts are carried out in
            ``deferred_error``/``deferred_error_code`` instead of returned,
            and the dispatcher applies them **after** its scope check.

            ⚠ **Default off, and the default is the safe one.** A caller
            that does not apply the deferred verdict would admit an expired
            or revoked chain, so the behaviour is opt-in and the one caller
            that opts in is covered by a test that an expired, out-of-scope
            capability answers `capability_denied`.

    Returns:
        VerificationResult indicating validity. Rejection by ``is_revoked``
        surfaces as ``error_code = "revoked"`` so the dispatcher can route
        it to the right response code.
    """
    if now is None:
        now = int(time.time() * 1000)

    execute_dict = envelope.root
    if execute_dict.get("type") != Execute.TYPE:
        return VerificationResult(valid=False, error="Not an EXECUTE message")

    execute = Execute.from_entity(execute_dict)

    # V4: Get author and capability from data (as bytes)
    #
    # V7 v7.71 §3.3 verdict-to-status: §5.2 step-1/step-2 failures (content
    # hash + signature/author/identity resolution — the wire-side
    # authentication half) carry error_code="authentication_failed" so the
    # dispatcher maps them to 401. The authorization half (missing/absent
    # capability, grantee mismatch, chain DENY — step-3+) stays on the 403
    # default. A failed signature is "we cannot authenticate this author",
    # not "you are not authorized".
    if not execute.author:
        return VerificationResult(
            valid=False, error="Missing author in data",
            error_code="authentication_failed",
        )
    if not execute.capability:
        return VerificationResult(valid=False, error="Missing capability in data")

    # Normalize to bytes
    author_hash = _normalize_hash(execute.author)
    capability_hash = _normalize_hash(execute.capability)

    # Find included entities by hash
    identity_dict = envelope.find_included(author_hash)
    if not identity_dict:
        return VerificationResult(
            valid=False, error="Identity entity not found in included",
            error_code="authentication_failed",
        )

    capability_dict = envelope.find_included(capability_hash)
    if not capability_dict:
        return VerificationResult(valid=False, error="Capability entity not found in included")

    # V4: Find signature via target-matching
    execute_hash = envelope.root.get("content_hash")
    if not execute_hash:
        return VerificationResult(
            valid=False, error="Execute missing content_hash",
            error_code="authentication_failed",
        )

    execute_hash = _normalize_hash(execute_hash)

    signature_dict = envelope.find_signature_for_target(execute_hash)
    if not signature_dict:
        return VerificationResult(
            valid=False, error="Signature for execute not found in included",
            error_code="authentication_failed",
        )

    identity_entity = Entity.from_dict(identity_dict)
    signature_entity = Entity.from_dict(signature_dict)
    capability_entity = Entity.from_dict(capability_dict)

    # Verify signature target matches execute's content_hash
    sig_target = signature_entity.data.get("target")
    sig_target = _normalize_hash(sig_target)
    if not hash_equals(sig_target, execute_hash):
        return VerificationResult(
            valid=False, error="Signature target mismatch",
            error_code="authentication_failed",
        )

    # V4 §5.2: Verify signature.data.signer == execute.data.author
    sig_signer = signature_entity.data.get("signer")
    sig_signer = _normalize_hash(sig_signer)
    if not hash_equals(sig_signer, author_hash):
        return VerificationResult(
            valid=False,
            error=f"Signature signer doesn't match author: signer={hash_to_display(sig_signer) if sig_signer else 'None'}, author={hash_to_display(author_hash) if author_hash else 'None'}",
            error_code="authentication_failed",
        )

    # V4: Verify signature over hash bytes
    try:
        public_key_raw = identity_entity.data.get("public_key")
        if not isinstance(public_key_raw, bytes):
            return VerificationResult(
                valid=False, error=f"Invalid public_key format: {type(public_key_raw)}",
                error_code="authentication_failed",
            )
        public_key_bytes = public_key_raw

        signature_raw = signature_entity.data.get("signature")
        if not isinstance(signature_raw, bytes):
            return VerificationResult(
                valid=False, error=f"Invalid signature format: {type(signature_raw)}",
                error_code="authentication_failed",
            )
        signature_bytes = signature_raw

        # V7 v7.67 Phase 2 — dispatch the verifier on the author's key_type
        # (entity-data string on the signer's system/peer entity), so an
        # Ed448 author's request verifies with Ed448.
        from entity_core.crypto.identity import key_type_byte_from_entity_data
        author_key_type = identity_entity.data.get("key_type", "ed25519")
        key_type_byte = key_type_byte_from_entity_data(author_key_type)

        # V4: Signed message is the hash bytes
        if not verify_for_key_type(
            key_type_byte, public_key_bytes, execute_hash, signature_bytes,
        ):
            return VerificationResult(
                valid=False, error="Invalid signature",
                error_code="authentication_failed",
            )
    except Exception as e:
        return VerificationResult(
            valid=False, error=f"Signature verification error: {e}",
            error_code="authentication_failed",
        )

    # S-9: **a request authored by a revoked key is `403 peer_revoked`.**
    #
    # Placed here — after the signature verified, before the chain is walked
    # — because the question *"is this key still trusted"* is about the
    # author, not about the chain, and asking it after the chain walk would
    # let a revoked key's request be refused for the wrong reason (and would
    # make the refusal depend on whether its capability also happened to be
    # bad). The chain's own links are separately checked by `is_revoked`'s
    # `any_key_revoked`.
    if revocation_ctx is not None:
        from entity_core.capability.key_revocation import key_revocation_state

        author_state = key_revocation_state(
            author_hash,
            revocation_ctx.entity_tree,
            revocation_ctx.content_store,
            getattr(revocation_ctx, "revoked_key_cache", None),
        )
        # A bounded deny entry (`before`) is judged on the request's own
        # `issued_at` — read from the raw dict, not from the decoded
        # `Execute`, so a field the decoder does not model yet is still seen.
        issued_at = (execute_dict.get("data") or {}).get("issued_at")
        if author_state.refuses_statement_at(
            issued_at
            if isinstance(issued_at, int) and not isinstance(issued_at, bool)
            else None,
        ):
            return VerificationResult(
                valid=False,
                error="Author's peer key is revoked or denied (S-9)",
                error_code="peer_revoked",
            )

    # ⭐ **S-7 case (b) — a granter revoking what it granted, decided HERE.**
    #
    # The branch has to be before `grantee == author` and before the chain
    # walk's expiry check, because *"the ordinary path checks `grantee ==
    # author` and the target's expiry, and either refuses a granter's revoke
    # before any case-(b) logic runs"* (go `-07-c` §3.1). A fallback after
    # case (a) fails is too late: the wrong code has already been chosen.
    #
    # The form is a `revoke` whose `capability` equals its `token`. If the
    # case-(b) predicate then **holds**, this is case (b); otherwise the
    # request falls through to case (a) and is authorized by the token's own
    # scope (rev 5, Q-31) — which is what a holder revoking its own token
    # needs, and landed §6.2 already allowed.
    from entity_core.capability.revoke_authority import (
        case_b_authority,
        has_case_b_form,
    )

    if has_case_b_form(execute_dict):
        _lookup = entity_lookup if entity_lookup else envelope.find_included
        verdict = case_b_authority(
            capability_dict,
            author_hash,
            local_peer_id,
            _lookup,
            envelope.find_signature_by_signer,
            local_identity_hash=local_identity_hash,
            entity_tree=(
                revocation_ctx.entity_tree if revocation_ctx is not None else None
            ),
            content_store=(
                revocation_ctx.content_store if revocation_ctx is not None else None
            ),
            included=envelope.included,
        )
        if verdict.authorized:
            return VerificationResult(
                valid=True,
                identity_entity=identity_entity,
                capability_entity=capability_entity,
                case_b_kind=verdict.kind,
                case_b_root_grantee=verdict.root_grantee,
            )
        # ⛔ **There is no longer a case-(b) failure that short-circuits.**
        # A constituent aiming below its group root used to be refused here,
        # on the argument that falling through would hand one of N the veto
        # the threshold denies. Arch did not take it (rev 6): case (a)
        # authorizes only the presented token's **grantee**, so the
        # fall-through confers nothing a constituent does not already hold,
        # and refusing it refused *"the one legitimate case, a constituent
        # that holds the link."*

    # Verify capability grantee matches author
    cap_data = capability_dict.get("data", {})
    grantee_hash = cap_data.get("grantee")
    grantee_hash = _normalize_hash(grantee_hash)

    # V7 §5.2 / PR-3 (v7.39 §3.6) single 401 carve-out: grantee RESOLUTION
    # precedes grantee/author matching. A leaf cap whose grantee does not
    # resolve to an identity entity (zero/malformed hash, or a hash absent
    # from the wire envelope and store) is `unresolvable_grantee` → 401, NOT
    # the 403 grantee-mismatch verdict. This mirrors the per-link resolution
    # check verify_capability_chain runs over interior links; the leaf cap's
    # grantee was previously only seen by the == author test below, which
    # collapsed an unresolvable grantee into a generic 403. (AUTHZ-GRANTEE-1.)
    #
    # ⭐ **THE LEAF'S GRANTEE IS MATCHED BEFORE IT IS RESOLVED** — rev 8
    # (R-i), which is **our own `SA-PY-81` ruled in our favour**.
    #
    # > *"At the chain step, the leaf link's `grantee` is compared with the
    # > request's `author` **by hash** before any resolution: a well-formed
    # > `grantee` that is not the author is **403 `capability_denied`**, and
    # > no resolution is attempted. **401 `unresolvable_grantee`** remains
    # > for a `grantee` that is absent, zero or not a well-formed hash, and
    # > for one that is the author's and does not resolve."*
    #
    # ⛔ **This order was the other way round, deliberately and on the
    # record.** Landed PR-3 resolves first, and the vector `AUTHZ-GRANTEE-1`
    # held it; S-7's prose named `403` for a constituent aiming below a group
    # root. Two rules collided, one was normative, and this comment used to
    # say *"the landed one wins here and the collision is routed"* — which
    # was the right call at the time and is the reason the filing exists.
    #
    # Arch's reasoning for moving is stronger than the symptom go measured
    # (a `401` where a `403` was named): **under request scoping,
    # resolution-first made the status code depend on what some other party
    # happened to carry.** A chain presented without the grantee's identity
    # is ordinary now, so the same refusal answered `401` or `403` according
    # to the contents of an unrelated field — and *"resolving a grantee that
    # is about to be refused for not being the author is work with no verdict
    # in it."*
    #
    # The three arms, in order, and each is a different question:
    from entity_core.capability.token import grantee_is_zero

    grantee_lookup = entity_lookup if entity_lookup else envelope.find_included
    if (
        grantee_hash is None
        or grantee_is_zero(grantee_hash)
        or not _is_well_formed_hash(grantee_hash)
    ):
        # Absent, **zero**, or not a well-formed hash — nothing to compare,
        # so the fault really is in the chain.
        #
        # ⚠ **Zero is spelled out, and it is the arm that is easy to lose.**
        # A zero hash is *well-formed* — right length, right format byte —
        # so it reaches the author comparison and is refused as a mismatch,
        # which is the wrong code and the wrong story: a bearer cap naming
        # nobody is a malformed chain, not a caller presenting someone
        # else's authority. R-i names all three of absent, zero and
        # malformed in one breath for that reason.
        return VerificationResult(
            valid=False,
            error="Capability grantee is absent, zero or malformed",
            error_code="unresolvable_grantee",
        )

    if not hash_equals(grantee_hash, author_hash):
        # Well-formed and not the author: **403, and no resolution.** The
        # answer does not depend on whether this peer can resolve a party
        # that is irrelevant to the verdict.
        return VerificationResult(
            valid=False,
            error=(
                f"Capability grantee doesn't match author: "
                f"grantee={hash_to_display(grantee_hash)}, "
                f"author={hash_to_display(author_hash) if author_hash else 'None'}"
            ),
            error_code="capability_denied",
        )

    if grantee_lookup(grantee_hash) is None:
        # The author's own grantee, and it does not resolve. This is the arm
        # `AUTHZ-GRANTEE-1` is re-read against, and it is still `401`.
        return VerificationResult(
            valid=False,
            error="Capability grantee unresolvable",
            error_code="unresolvable_grantee",
        )

    # V4 §5.2: Verify full capability chain (including root cap verification)
    # This verifies:
    # - Capability signatures at each level
    # - sig.signer == cap.granter at each level
    # - Temporal bounds at each level
    # - For root caps: granter.peer_id == local_peer_id
    # - For delegated caps: chain continuity, attenuation, caveats
    from entity_core.capability.delegation import verify_capability_chain

    # Use provided lookup or fall back to envelope lookup
    lookup = entity_lookup if entity_lookup else envelope.find_included

    # Create signature finders from envelope
    def find_signature(target_hash: bytes) -> dict[str, Any] | None:
        return envelope.find_signature_for_target(target_hash)

    def find_signature_by_signer(
        target_hash: bytes, signer_hash: bytes,
    ) -> dict[str, Any] | None:
        return envelope.find_signature_by_signer(target_hash, signer_hash)

    chain_result = verify_capability_chain(
        capability_dict,
        lookup,
        find_signature,
        local_peer_id,
        now,
        find_signature_by_signer=find_signature_by_signer,
        local_identity_hash=local_identity_hash,
        defer_validity=defer_validity_and_revocation,
    )
    if not chain_result.valid:
        return VerificationResult(
            valid=False,
            error=f"Capability chain invalid: {chain_result.error}",
            error_code=chain_result.error_code,
        )
    deferred_error = chain_result.deferred_error
    deferred_error_code = chain_result.deferred_error_code

    # S-7 (proposal POST-0.8.3.25): **every peer checks every link, and there
    # is no flag.** This was gated on `revocation_ctx.supports_revocation`,
    # per landed §5.1's opt-out — which S-7 deletes, because a peer could set
    # it false, skip the check, and still answer `200` to `revoke`: a
    # revocation accepted and never applied. The gate is now only *"did the
    # caller give us a tree to read markers from"*, and the one caller that
    # legitimately has none is a pure wire-shape verification with no peer
    # behind it.
    if revocation_ctx is not None:
        from entity_core.capability.revocation import is_revoked
        if is_revoked(capability_dict, revocation_ctx):
            # **Revocation is the LAST step** (rev 7 G-1), after validity, so
            # a chain that is both expired and revoked answers
            # `capability_expired` and the deferred validity verdict wins.
            if not defer_validity_and_revocation:
                return VerificationResult(
                    valid=False,
                    error="Capability revoked",
                    error_code="revoked",
                )
            if deferred_error is None:
                deferred_error = "Capability revoked"
                deferred_error_code = "revoked"

    return VerificationResult(
        valid=True,
        identity_entity=identity_entity,
        capability_entity=capability_entity,
        deferred_error=deferred_error,
        deferred_error_code=deferred_error_code,
    )


