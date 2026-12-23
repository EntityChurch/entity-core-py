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
            # ⛔ **`algorithm` is GONE from `system/signature`** (core §3.5,
            # post-`0.8.3.30` C item 7a). The verifier is the SIGNER'S
            # `key_type`, which the signer's identity binds — and the
            # signature does not cover this field, so anyone holding the
            # entity can rewrite it. Any behaviour keyed to it is behaviour a
            # third party controls (F174). It was kept as an ignored field for
            # one draft and a reference build acted on it anyway, which is why
            # the field is removed rather than deprecated: *"a field no reader
            # may act on is kept only as a trap."*
            #
            # A received `system/signature` that still carries the member is
            # decoded under the core's MUST-ignore rule for unknown members,
            # and nothing reads it.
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
    audience: str | None = None,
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
    # ⭐ **§3.2: `audience` is REQUIRED with `author`** (0.8.3.26), and it is
    # set **here**, beside `author`, for the reason the spec ties them
    # together: the field exists so *"a request taken off its session is
    # valid at no other peer"*, and a builder that set the author without the
    # audience would mint exactly the portable signed request the rule
    # removes. One site sets both, so they cannot drift apart.
    #
    # ⚠ **The caller names it, and a FULLY-QUALIFIED uri can supply it.**
    # The audience is the peer the request is *for*, and for a peer-relative
    # uri that peer is *"implicitly the receiving peer"* (§4.3) — a fact the
    # **sender** holds (it dialed them) and the entity cannot derive. So the
    # connection passes it; deriving from the uri is only sound when the uri
    # names a peer, and a derivation that silently produced `None` for the
    # peer-relative case would make every such request refusable at the
    # address gate (which is how this landed the first time).
    if audience is not None:
        execute.audience = audience
    elif execute.audience is None:
        from entity_core.capability.checking import extract_peer

        derived = extract_peer(execute.uri or "", "")
        if derived:
            execute.audience = derived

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
    #
    # ⛔ **Under the root's OWN format, which `from_dict` drops.** It
    # recomputed under the home, so a SHA-384 home on a SHA-256 connection
    # sent a `0x00` root carrying a signature over its `0x01` hash, and
    # every authenticated request it sent was `401` (found at G-22d-3 by a
    # spy, not by reading). The format byte locates the digest function;
    # the digest is still recomputed, never read.
    execute_hash = _normalize_hash(
        Entity(
            type=execute_wire["type"],
            data=execute_wire["data"],
            hash_algorithm=execute_wire["content_hash"][0],
        ).compute_hash(),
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
    # ⚠ **`case_b_kind` and `case_b_root_grantee` are GONE** (revision 12)
    # with S-7 case (b). They told a handler that this request was authorized
    # by its author having signed the target's chain rather than by a
    # presented capability, and which record that implied.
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
    author_deadline: Callable[[], str | None] | None = None,
    *,
    holds_issuance_record: Callable[[bytes], bool] | None,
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
        author_deadline: **§5.2 step 4, the author's `expires_at`**
            (carried-request proposal §3, DRAFT 3's F110). A predicate
            returning a refusal reason, invoked **between the signature step
            and the chain step** — which is where the order puts it and why
            it is a parameter here rather than a check at the call site:

            > *"The deadline comes after the signature, because `expires_at`
            > is the author's only once the signature says the author wrote
            > it. Judging it earlier judges a field anyone could have set. A
            > request that is both forged and expired is a forgery first."*

            ⛔ **Checking it after this whole function returns is WRONG and
            was measured so.** The chain step lives in here too, so a
            deadline applied to the result put `capability_denied` ahead of
            `request_expired` — the opposite of the order, caught by
            `test_expired_and_outside_its_capability_answers_request_expired`
            before it left this seat. **A step between two steps of this
            function has to be invoked by this function**; the alternative is
            a second copy of the signature check, which is how two verifiers
            come to disagree about which refusal wins.

            A refusal surfaces as ``error_code = "request_expired"``.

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

    from entity_core.utils.ecf import HASH_MALFORMED, HASH_UNSUPPORTED, hash_form

    # ⭐ **G4 (post-`0.8.3.41` -B DRAFT 6): an address under a format this
    # peer does not run is refused NAMED, at the step that resolves it** —
    # `author` here, at the signature step. It is never looked up, so never a
    # miss: this answered `401 authentication_failed` (go `-30-d` G4-a (a)).
    if hash_form(author_hash) == HASH_UNSUPPORTED:
        return VerificationResult(
            valid=False,
            error="`author` names a content_hash_format this peer does not run (§1.2)",
            error_code="unsupported_content_hash_format",
        )
    # `capability` is judged at the chain step, after the signature (below).
    capability_unrun = hash_form(capability_hash) == HASH_UNSUPPORTED

    # Find included entities by hash
    identity_dict = envelope.find_included(author_hash)
    if not identity_dict:
        return VerificationResult(
            valid=False, error="Identity entity not found in included",
            error_code="authentication_failed",
        )

    capability_dict = None if capability_unrun else envelope.find_included(capability_hash)
    if not capability_dict and not capability_unrun:
        return VerificationResult(valid=False, error="Capability entity not found in included")

    # V4: Find signature via target-matching
    execute_hash = envelope.root.get("content_hash")
    if not execute_hash:
        return VerificationResult(
            valid=False, error="Execute missing content_hash",
            error_code="authentication_failed",
        )

    execute_hash = _normalize_hash(execute_hash)

    identity_entity = Entity.from_dict(identity_dict)
    capability_entity = Entity.from_dict(capability_dict) if capability_dict else None

    # ------------------------------------------------------------------
    # ⛔ **§5.2 STEP 2 — THE REQUEST'S OWN SIGNATURE, UNDER F159**
    # (0.8.3.29, D-5). *"ANY signature over the root by the author that
    # verifies suffices; other signatures over the root are ignored."*
    #
    # This read `find_signature_for_target(execute_hash)` — the FIRST
    # signature over the root by target alone — and then refused it if its
    # `signer` was not the author, or if it did not verify. So **one extra
    # signature over an honest request's root, by anyone, denied it `401
    # authentication_failed`.** `included` is outside the signed root, so
    # the author's own signature cannot stop a second one being added: a
    # carrier of a carried request, or anyone on the path over a binding
    # that is not secure, writes it.
    #
    # ⚠ **And at this seat it was DETERMINISTIC, not a coin.** go's
    # equivalent denied an honest request about half the time (Go map
    # order) and every honest test still passed. `Envelope.included` here
    # is a list in the received map's order — ECF §1.3, length-then-bytes
    # on the key — so an attacker who grinds a decoy whose `content_hash`
    # sorts below the real signature's wins **every** time.
    #
    # Fail-closed is unchanged: no verifying signature by the author is
    # still `401`, and the three refusals this replaces (none found, wrong
    # signer, does not verify) were only ever distinguishable once a
    # lookup had committed to one candidate.
    # ------------------------------------------------------------------
    from entity_core.protocol.signature_binding import (
        key_type_unverifiable,
        signature_verifies,
    )

    # ⭐ **A key type this peer cannot verify is `400 unsupported_key_type`,
    # not a failed signature** (§7.3, §1.5; `0.8.4.3`'s `-C` row 21). ⛔ It
    # answered `401 authentication_failed`: no candidate verified, because
    # none could. The remedy differs — a key this peer verifies, not a fresh
    # signature — and the code is what tells the caller which.
    if key_type_unverifiable(identity_dict):
        return VerificationResult(
            valid=False,
            error=(
                "the request's `author` names a key type this peer does not "
                "verify (§7.3, §1.5)"
            ),
            error_code="unsupported_key_type",
        )

    def _identity_for(signer: bytes) -> dict[str, Any] | None:
        if hash_equals(signer, author_hash):
            return identity_dict
        found = envelope.find_included(signer)
        return found if isinstance(found, dict) else None

    if not signature_verifies(
        execute_hash, author_hash, envelope.included, _identity_for,
    ):
        return VerificationResult(
            valid=False,
            error=(
                "no signature over this request's root by its `author` "
                f"verifies (author={hash_to_display(author_hash) if author_hash else 'None'})"
            ),
            error_code="authentication_failed",
        )

    # ------------------------------------------------------------------
    # ⭐ **§5.2 STEP 4 — THE AUTHOR'S DEADLINE**, and this is the one place
    # in the order it can be (carried-request §3, DRAFT 3's F110).
    #
    # Above this line the signature has verified, so `expires_at` is now
    # **the author's** statement rather than a field anyone on the path could
    # have set. Below it the chain step begins. The deadline belongs between
    # the two, and both neighbours are inside this function — so the check is
    # invoked here, by the function that owns the order, rather than applied
    # to its result.
    # ------------------------------------------------------------------
    if author_deadline is not None:
        deadline_defect = author_deadline()
        if deadline_defect is not None:
            return VerificationResult(
                valid=False,
                error=deadline_defect,
                error_code="request_expired",
            )

    # G4 at the chain step: the presented `capability` under an unrun format
    # (go `-30-d` G4-a (b): this answered `403 capability_denied`).
    if capability_unrun:
        return VerificationResult(
            valid=False,
            error="`capability` names a content_hash_format this peer does not run (§1.2)",
            error_code="unsupported_content_hash_format",
        )

    # ⚠ **S-9's `403 peer_revoked` author check stood here and is GONE**
    # (revision 12). A request authored by a key whose peer-key revocation
    # this peer had bound was refused before the chain was ever walked. S-9
    # is withdrawn — *"a stolen identity key is that identity"* — so an
    # author's own key is never the reason a request is refused; what it may
    # reach is bounded by policy entries and tokens.

    # ⚠ **And S-7 case (b) is GONE with it** (revision 12). A granter could
    # revoke what it granted by presenting the target as its own capability,
    # authorized not by a token at this peer but by having signed the chain.
    # §0.4 withdraws it: *"a record at the root peer caused by a party
    # holding no token there is a record nothing bounds"* — a delegator can
    # mint any number of links offline and revoke each, and the root peer
    # cannot tell which will ever be presented. **A delegator protects
    # itself with `expires_at` (S-8) and renewal (S-6)**, or the root peer's
    # operator grants it revoke authority. Macaroons and Biscuit work the
    # same way: the revocation list is the verifier's, written by whom the
    # verifier authorizes.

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
    # The leaf's `grantee` tests, one order (-41-C G10/G11 DRAFT 4, -41-B G4):
    # absent or does not decode → 401; under an unrun format → the named 400;
    # otherwise not well-formed (a wrong width, ZERO_HASH) → 401; ≠ author →
    # 403. Malformed wins over the code (`h'02'` is 401 here).
    grantee_form = hash_form(grantee_hash) if grantee_hash is not None else HASH_MALFORMED
    if grantee_hash is not None and grantee_form == HASH_UNSUPPORTED:
        return VerificationResult(
            valid=False,
            error="the leaf `grantee` names a content_hash_format this peer does not run (§1.2)",
            error_code="unsupported_content_hash_format",
        )
    if (
        grantee_hash is None
        or grantee_form == HASH_MALFORMED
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

    # The one locator every chain arm quantifies over (§5.2
    # `signature_verifies`, F159). ⛔ **It read this peer's invariant pointer
    # for every ancestor** (C §3a), so that a client could present a child of
    # its connect grant without carrying the grant's signature. G7 withdraws
    # that: a signature the request does not carry is not presented, and
    # what the peer keeps answers only for the peer's own grants (§6.2).
    def find_signatures_by_signer(
        target_hash: bytes, signer_hash: bytes,
    ) -> list[dict[str, Any]]:
        # G7 (post-`0.8.3.41` -B DRAFT 5): a signature over a link is read
        # from what the request carries, for every link. The pointer to a
        # signature this peer keeps (§7.3 *Located by signer and target*) is
        # a stored fact, so it answers no request (go `-30-d` G7-a).
        return list(envelope.signatures_by_signer(target_hash, signer_hash))

    chain_result = verify_capability_chain(
        capability_dict,
        lookup,
        find_signatures_by_signer,
        local_peer_id,
        now,
        local_identity_hash=local_identity_hash,
        defer_validity=defer_validity_and_revocation,
        # -K §5.5: required at the chain walk, so required here — see
        # `verify_capability_chain`'s parameter. The wire path passes the
        # local tree's reader; `None` is relaxed root trust. The walk only
        # REPORTS a missing record; it is applied below, after revocation.
        holds_issuance_record=holds_issuance_record,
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

    # ⭐ **-K DRAFT 3 §3.3 / §5.5: the record is its own step, IMMEDIATELY
    # AFTER revocation.** chain → scope → validity → revocation → record, so
    # a revoked root answers `capability_revoked`, an expired one
    # `capability_expired` and an out-of-scope one scope's code whether or
    # not its record is held — no earlier step's code depends on record
    # state the caller cannot see (keystone F277, F278). Deferred like the
    # two before it, so the dispatcher applies it after scope.
    if chain_result.record_missing:
        record_error = (
            "Root capability has no issuance record at this peer (-K §5.1): "
            "it was issued before a restart, or its record was dropped. The "
            "holder re-establishes"
        )
        if not defer_validity_and_revocation:
            return VerificationResult(
                valid=False,
                error=f"Capability chain invalid: {record_error}",
            )
        if deferred_error is None:
            deferred_error = record_error
            deferred_error_code = "capability_denied"

    return VerificationResult(
        valid=True,
        identity_entity=identity_entity,
        capability_entity=capability_entity,
        deferred_error=deferred_error,
        deferred_error_code=deferred_error_code,
    )


