"""Delegation chain verification.

This module implements capability delegation chain verification per
the Core Protocol Spec.

V4 Delegation requirements:
1. Each capability references its parent via data.parent
2. Each granter must be the grantee of the parent capability
3. Delegated capabilities must be attenuated (equal or more restrictive)

V4 Changes:
- granter, grantee, parent are bytes (Hash), not strings

V6.0 Changes:
- handlers, resources, operations are now CapabilityScope objects
- Each scope has include/exclude arrays
- Added peers field for peer scope
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from typing import Any

from entity_core.capability.checking import matches_pattern, unmatchable_scope_pattern
from entity_core.capability.temporal import DEFAULT_SKEW_MS, temporal_validity
from entity_core.capability.token import (
    CapabilityScope,
    get_multi_granter,
    get_scope,
    is_multi_granter,
    validate_multi_granter,
)
from entity_core.protocol.entity import Entity
from entity_core.utils.ecf import hash_equals, hash_to_display, normalize_hash

# Use shared normalize_hash from ecf module
_normalize_hash = normalize_hash


from entity_core.crypto.identity import (
    peer_id_from_identity_entity as _peer_id_from_identity_entity,  # noqa: E402
)


@dataclass
class DelegationResult:
    """Result of delegation chain verification."""

    valid: bool
    error: str | None = None
    chain_depth: int = 0
    # PR-3 (V7 v7.39 §3.6): subcode for chain-validation failures that
    # need a specific status code at the dispatch layer (e.g. 401
    # `unresolvable_grantee`). None falls back to the generic 403.
    error_code: str | None = None
    # S-5's pinned order, rev 7 G-1: *chain → scope → validity → revocation*.
    # Set only under `defer_validity`, and then `valid` is the **chain's**
    # verdict alone: a validity refusal is carried here for the caller to
    # apply **after** its scope check. Revision 3 wrote *"chain, scope and
    # expiry"* as one step carrying three codes, so an expired capability
    # presented outside its scope got a different code at different seats.
    deferred_error: str | None = None
    deferred_error_code: str | None = None
    # -K DRAFT 3 §3.3 / §5.5: **the record is its own step, immediately after
    # revocation**, so the chain walk only REPORTS it. ``True`` when the
    # caller supplied a record reader and this peer holds no issuance record
    # of the root. ``valid`` stays the chain's verdict alone; every caller
    # that passes a reader applies this as ``capability_denied`` after its
    # revocation check (``tests/integration/test_k_draft3.py`` gates that).
    record_missing: bool = False


# Type alias for entity lookup function
EntityLookup = Callable[[bytes | str], dict[str, Any] | None]


class ChainCollectStatus(Enum):
    """Outcome of collect_authority_chain.

    OK: chain walked successfully from leaf to root (root has parent=null).
    UNREACHABLE: a `parent` reference could not be resolved via the lookup.
    TOO_DEEP: chain exceeded max_depth before reaching root. The default
        max_depth (64) is load-bearing for the collect-before-validate
        pattern in verify_capability_chain — without it an attacker could
        force unbounded resolution before validation rejects.
    """

    OK = "ok"
    UNREACHABLE = "unreachable"
    #: A `parent` under a format this peer does not run (post-`0.8.3.41` -B
    #: G4): refused named where collection reaches it, never looked up. A
    #: parent that does not decode stays UNREACHABLE.
    UNSUPPORTED_FORMAT = "unsupported_format"
    TOO_DEEP = "too_deep"


@dataclass
class ChainCollectResult:
    """Result of collect_authority_chain.

    chain: leaf-to-root list of capability entities. Empty on failure.
    status: see ChainCollectStatus.
    unreachable_parent: hash of the parent that could not be resolved
        (only set when status == UNREACHABLE).
    """

    chain: list[dict[str, Any]]
    status: ChainCollectStatus
    unreachable_parent: bytes | None = None

    @property
    def ok(self) -> bool:
        return self.status == ChainCollectStatus.OK


#: The one type a chain link may have (core `-H` H1).
CAPABILITY_TOKEN_TYPE = "system/capability/token"


def _address_refusal(h: Any, depth: int, member: str) -> DelegationResult | None:
    """G4 at an address the chain step resolves (post-`0.8.3.41` -B DRAFT 6).

    Malformed wins: a value that does not decode is the chain step's `403
    capability_denied`; one under a format this peer does not run is `400
    unsupported_content_hash_format`, never looked up or read as a miss.
    """
    from entity_core.utils.ecf import HASH_MALFORMED, HASH_UNSUPPORTED, hash_form

    form = hash_form(h)
    if form == HASH_UNSUPPORTED:
        return DelegationResult(
            valid=False,
            error=f"a {member} names a content_hash_format this peer does not run (depth {depth}, §1.2)",
            chain_depth=depth,
            error_code="unsupported_content_hash_format",
        )
    if form == HASH_MALFORMED:
        return DelegationResult(
            valid=False,
            error=f"a {member} is not a well-formed system/hash (depth {depth})",
            chain_depth=depth,
        )
    return None


def collect_authority_chain(
    capability: dict[str, Any],
    lookup: EntityLookup,
    max_depth: int = 64,
) -> ChainCollectResult:
    """Walk a capability's authority chain leaf-to-root.

    Per PROPOSAL-UNIFIED-CHAIN-WALK-PRIMITIVE (V7 §5.5): this is the SINGLE
    shared chain-walk primitive. All consumers (verify_capability_chain,
    check_creator_authority, is_revoked) use this walker — keeping the
    walking logic, max_depth, and reachability semantics in one place.

    The walker ALWAYS walks to root. It does not short-circuit on any
    condition other than reaching the root, hitting an unreachable parent,
    or exceeding max_depth. Consumers filter or validate the returned chain.

    Resolution is parameterized via `lookup`. Different consumers use
    different sources (envelope-only, envelope+content-store, store-first,
    etc.) — see proposal §8.3.

    Args:
        capability: The leaf capability entity to walk from.
        lookup: Resolves a parent hash to an entity (or None).
        max_depth: Safety bound. Default 64 per spec; required to bound
            collect-before-validate cost in verify_capability_chain.

    Returns:
        ChainCollectResult — chain (leaf-to-root) on OK; empty chain on
        UNREACHABLE/TOO_DEEP with diagnostics.
    """
    chain: list[dict[str, Any]] = []
    current: dict[str, Any] | None = capability
    depth = 0

    while current is not None:
        if depth > max_depth:
            return ChainCollectResult(
                chain=[],
                status=ChainCollectStatus.TOO_DEEP,
            )
        chain.append(current)

        parent_hash = current.get("data", {}).get("parent")
        if not parent_hash:
            return ChainCollectResult(
                chain=chain,
                status=ChainCollectStatus.OK,
            )

        parent_hash = _normalize_hash(parent_hash)
        from entity_core.utils.ecf import HASH_UNSUPPORTED, hash_form

        if hash_form(parent_hash) == HASH_UNSUPPORTED:
            return ChainCollectResult(
                chain=[],
                status=ChainCollectStatus.UNSUPPORTED_FORMAT,
                unreachable_parent=parent_hash,
            )
        parent = lookup(parent_hash)
        if parent is None:
            return ChainCollectResult(
                chain=[],
                status=ChainCollectStatus.UNREACHABLE,
                unreachable_parent=parent_hash,
            )

        current = parent
        depth += 1

    # Defensive — only reached if `capability` itself was None.
    return ChainCollectResult(
        chain=[],
        status=ChainCollectStatus.OK,
    )


# (signer_peer_id, target_hash_bytes) -> signature entity dict (or None).
# Resolves the signature bound at the V7 invariant pointer path
# `/{signer_peer_id}/system/signature/{target_hex}` that envelope ingest
# binds (peer._bind_envelope_signatures). Mirrors Go's findBoundSignature.
BoundSignatureLookup = Callable[[str, bytes], dict[str, Any] | None]


def collect_chain_bundle(
    leaf_cap: dict[str, Any],
    *,
    entity_lookup: EntityLookup,
    bound_signature_lookup: BoundSignatureLookup,
    max_depth: int = 64,
) -> list[dict[str, Any]]:
    """Gather every entity a remote verifier needs to validate `leaf_cap`'s
    authority chain: each capability from the leaf to its root, plus each
    link's granter identity entity and the granter's signature over that
    link (the bound signature at the V7 invariant pointer path).

    EXTENSION-CONTINUATION §4.3 / §8.2 dispatch chain-walk + bundle helper —
    the Python analog of Go `capability.CollectChainBundle`. The dispatching
    host peer MUST place this whole set in the cross-peer EXECUTE envelope's
    `included`: the general V7 §3.1/§3.2 rule carries only the leaf cap
    (referenced from EXECUTE data); the transitive chain is referenced from
    *within* the cap entities and must be bundled explicitly.

    Over-inclusion is intentional and free — content-addressing dedups any
    entity B already holds, eliminating the "B GC'd a parent → VerifyChain
    fails" mode at zero correctness cost (§4.2 "Chain transport"). Best
    effort per link: a link whose identity/signature is not locally
    resolvable is simply omitted; the verifier fails closed if it actually
    needed it. Returns a de-duplicated (by content hash) entity-dict list;
    empty if the leaf chain itself is unreachable.
    """
    from entity_core.protocol.entity import Entity

    result = collect_authority_chain(leaf_cap, entity_lookup, max_depth)
    if result.status != ChainCollectStatus.OK:
        return []

    bundle: dict[bytes, dict[str, Any]] = {}

    def _add(ent: dict[str, Any] | None) -> None:
        if not isinstance(ent, dict):
            return
        h = _normalize_hash(ent.get("content_hash"))
        if h is None:
            h = Entity.from_dict(ent).compute_hash()
        bundle[h] = ent

    for cap_ent in result.chain:
        _add(cap_ent)
        cap_hash = _normalize_hash(cap_ent.get("content_hash"))
        if cap_hash is None:
            cap_hash = Entity.from_dict(cap_ent).compute_hash()

        granter_value = cap_ent.get("data", {}).get("granter")
        if granter_value is None:
            continue
        # Single-sig: one granter identity. Multi-sig: every signer.
        multi = get_multi_granter(granter_value)
        if multi is not None:
            signer_hashes = [_normalize_hash(s) for s in multi.signers]
        else:
            signer_hashes = [_normalize_hash(granter_value)]

        for signer_hash in signer_hashes:
            if signer_hash is None:
                continue
            id_ent = entity_lookup(signer_hash)
            if not isinstance(id_ent, dict) or id_ent.get("type") != "system/peer":
                continue
            _add(id_ent)
            # v7.65 §2: peer_id no longer in entity data — derive from pubkey
            signer_peer_id = _peer_id_from_identity_entity(id_ent)
            if not signer_peer_id:
                continue
            sig_ent = bound_signature_lookup(signer_peer_id, cap_hash)
            if isinstance(sig_ent, dict) and sig_ent.get("type") == "system/signature":
                _add(sig_ent)

    return list(bundle.values())


@dataclass
class CreatorAuthorityResult:
    """Result of check_creator_authority.

    found: True if writer's identity appears as a granter in the chain.
    chain: collected chain (leaf-to-root). Empty on UNREACHABLE/TOO_DEEP.
    status: ChainCollectStatus from the underlying walker.
    unreachable_parent: set when status == UNREACHABLE.

    Caller maps statuses to HTTP-style errors:
      status != OK         → 404 chain_unreachable
      status == OK, !found → 403 embedded_cap_unauthorized
      status == OK, found  → proceed; persist chain
    """

    found: bool
    chain: list[dict[str, Any]]
    status: ChainCollectStatus
    unreachable_parent: bytes | None = None


def check_creator_authority(
    capability: dict[str, Any],
    identity_hash: bytes | str,
    lookup: EntityLookup,
    max_depth: int = 64,
    find_signatures_by_signer: SignaturesBySignerFinder | None = None,
    identity_lookup: EntityLookup | None = None,
) -> CreatorAuthorityResult:
    """R1 creator-authorization check.

    Per PROPOSAL-UNIFIED-CHAIN-WALK-PRIMITIVE §3.2: replaces the retired
    `identity_in_authority_chain`. Collects the full authority chain via
    `collect_authority_chain` (which handles reachability), then scans the
    chain for the writer's identity as a granter.

    The chain walk and the identity match are separate concerns. The
    walker returns a complete chain or an error; the identity scan is a
    pure function over the result. Reachability (§2 normative) is enforced
    by construction — the walker errors before identity-matching runs.

    The returned chain (when status == OK) is exactly what callers should
    persist to local content store after a successful check. No re-walk.

    Per §3.2: rejected requests (found=False) MUST NOT persist the chain.

    V7.35 (PROPOSAL-MULTISIG-CORE-PRIMITIVE M7) — strict-with-signature: a
    writer matches a multi-sig granter only when the writer is in `signers`
    AND has a verified signature on that link. A peer listed in `signers`
    but who never signed does not count. When `find_signatures_by_signer`
    is None, multi-sig links are skipped (no match) — a caller with no
    signature access cannot discharge the "and has signed" half.

    Args:
        capability: The embedded capability entity.
        identity_hash: Peer-identity hash of the writer (EXECUTE author).
        lookup: Resolves parent hashes — see collect_authority_chain.
        max_depth: Safety bound, default 64.
        find_signatures_by_signer: Locates EVERY signature over a target
            by a named signer (§5.2 `signature_verifies`, 0.8.3.29 / F159).
            When None, multi-sig links cannot match.
        identity_lookup: Resolves identity hashes to identity entities.
            Defaults to `lookup`. The proposal mirrors V7 §5.5 line 1986–1988
            with a dual-lookup pattern (`included` first, then content store);
            callers can pass a wrapped lookup that does both.

    Returns:
        CreatorAuthorityResult — see dataclass docstring for caller mapping.
    """
    collect_result = collect_authority_chain(capability, lookup, max_depth)
    if collect_result.status != ChainCollectStatus.OK:
        return CreatorAuthorityResult(
            found=False,
            chain=[],
            status=collect_result.status,
            unreachable_parent=collect_result.unreachable_parent,
        )

    # ⛔ **Core `-H` H1 here too** (Amendment 2, §11; row H-5): a chain with
    # a link of another type is no chain, so the writer is in none — the
    # second outcome (`403`), with NOTHING collected to persist. This walked
    # the chain without `verify_capability_chain` and counted a writer
    # present at an entity they signed for another purpose, so continuation
    # install, subscribe and compute's install audit persisted a chain every
    # verifier refuses. Exact, never is-a (`-H` §10).
    if any(each.get("type") != CAPABILITY_TOKEN_TYPE for each in collect_result.chain):
        return CreatorAuthorityResult(found=False, chain=[], status=ChainCollectStatus.OK)

    target_hash = _normalize_hash(identity_hash)
    found = False
    if target_hash is not None:
        id_lookup = identity_lookup if identity_lookup is not None else lookup
        for entity in collect_result.chain:
            data = entity.get("data", {})
            granter_value = data.get("granter")
            multi = get_multi_granter(granter_value)

            if multi is None:
                # Single-sig: literal identity match (today's behavior).
                granter = _normalize_hash(granter_value)
                if granter is not None and hash_equals(granter, target_hash):
                    found = True
                    break
                continue

            # Multi-sig: writer must be in `signers` AND have signed.
            in_signers = False
            for candidate in multi.signers:
                candidate_hash = _normalize_hash(candidate)
                if candidate_hash is not None and hash_equals(candidate_hash, target_hash):
                    in_signers = True
                    break
            if not in_signers:
                continue

            if find_signatures_by_signer is None:
                # No way to verify the writer signed; skip (don't count).
                continue

            cap_hash = _normalize_hash(entity.get("content_hash"))
            if cap_hash is None:
                continue
            writer_identity = id_lookup(target_hash)
            if writer_identity is None:
                continue
            # F159: any signature over this link by the writer that
            # verifies counts. First-match-then-verify let a decoy naming
            # the writer deny a writer who had genuinely signed.
            if _any_signature_verifies(
                cap_hash,
                target_hash,
                find_signatures_by_signer(cap_hash, target_hash),
                writer_identity,
            ):
                found = True
                break

    return CreatorAuthorityResult(
        found=found,
        chain=collect_result.chain,
        status=ChainCollectStatus.OK,
    )

# Type alias for signature finder function
SignatureFinder = Callable[[bytes], dict[str, Any] | None]

# By-signer signature finder (V7.35 §4.0). Returns a signature entity targeting
# `target_hash` whose `data.signer` equals `signer_hash`, or None.
SignatureBySignerFinder = Callable[[bytes, bytes], dict[str, Any] | None]

# ⛔ **The only finder a verification may be decided from** (§5.2
# `signature_verifies`, 0.8.3.29 / F159): EVERY signature over `target_hash`
# by `signer_hash`. The singular forms above locate; this one is what the
# chain arms quantify over. Returning a list is the enforcement point — a
# `| None` return is what let four arms here take a decoy as the candidate.
SignaturesBySignerFinder = Callable[[bytes, bytes], list[dict[str, Any]]]


def find_signature_by_signer(
    target_hash: bytes,
    signer_hash: bytes,
    included: dict[bytes, dict[str, Any]] | list[dict[str, Any]],
) -> dict[str, Any] | None:
    """Find a signature entity matching both target and signer.

    Per PROPOSAL-MULTISIG-CORE-PRIMITIVE §4.0. `find_signature(target, included)`
    returns the *first* signature targeting a given hash; multi-sig
    verification needs to locate signatures by *both* target and signer
    since multiple constituents sign the same target.

    Args:
        target_hash: Content hash being signed.
        signer_hash: Identity hash of the required signer.
        included: Either a hash→entity mapping or an iterable of entities.

    Returns:
        The matching signature entity dict, or None.
    """
    target = _normalize_hash(target_hash)
    signer = _normalize_hash(signer_hash)
    if target is None or signer is None:
        return None

    if isinstance(included, dict):
        entities: list[dict[str, Any]] = list(included.values())
    else:
        entities = list(included)

    for entity in entities:
        if not isinstance(entity, dict):
            continue
        if entity.get("type") != "system/signature":
            continue
        data = entity.get("data", {})
        sig_target = _normalize_hash(data.get("target"))
        sig_signer = _normalize_hash(data.get("signer"))
        if sig_target is None or sig_signer is None:
            continue
        if hash_equals(sig_target, target) and hash_equals(sig_signer, signer):
            return entity
    return None


def find_signatures_by_signer(
    target_hash: bytes,
    signer_hash: bytes,
    included: dict[bytes, dict[str, Any]] | list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """EVERY signature over *target_hash* by *signer_hash* — **F159**.

    The plural of :func:`find_signature_by_signer`, and the only one a
    verification may be decided from (§5.2 `signature_verifies`, 0.8.3.29):

    > *"It does not decide one: every verification uses `signature_verifies`,
    > because the first match by signer may be one that does not verify."*

    `included` is outside the signed root, so a party who can add to it
    plants a decoy that is located first and an honest chain is refused.
    See :func:`entity_core.protocol.signature_binding.signature_verifies`
    for why that is deterministic at this seat rather than a coin.
    """
    target = _normalize_hash(target_hash)
    signer = _normalize_hash(signer_hash)
    if target is None or signer is None:
        return []

    if isinstance(included, dict):
        entities: list[dict[str, Any]] = list(included.values())
    else:
        entities = list(included or [])

    out: list[dict[str, Any]] = []
    for entity in entities:
        if not isinstance(entity, dict) or entity.get("type") != "system/signature":
            continue
        data = entity.get("data", {})
        if not isinstance(data, dict):
            continue
        sig_target = _normalize_hash(data.get("target"))
        sig_signer = _normalize_hash(data.get("signer"))
        if sig_target is None or sig_signer is None:
            continue
        if hash_equals(sig_target, target) and hash_equals(sig_signer, signer):
            out.append(entity)
    return out


def _any_signature_verifies(
    target_hash: bytes,
    signer_hash: bytes,
    candidates: list[dict[str, Any]] | None,
    identity_entity: dict[str, Any] | None,
) -> bool:
    """§5.2 `signature_verifies`, over candidates the caller located.

    The chain sites resolve the signer's identity themselves (through the
    walker's ``lookup``), so the predicate takes the resolved identity and
    the candidate list rather than a second lookup.

    ⚠ **An empty list and a list of non-verifying decoys are the same
    answer**, which is what collapses *"no signature found"* and
    *"the signature found does not verify"* into one refusal. They were two
    distinct errors here, and the distinction was the defect: it is only
    observable when a lookup has already committed to one candidate.
    """
    for candidate in candidates or []:
        if _verify_signer_signed_target(
            target_hash, signer_hash, candidate, identity_entity,
        ):
            return True
    return False


def _decode_signature_bytes(sig_data: dict[str, Any]) -> bytes | None:
    """Decode a signature entity's signature bytes (raw bytes or base64 str)."""
    import base64

    raw = sig_data.get("signature")
    if isinstance(raw, bytes):
        return raw
    if isinstance(raw, str):
        try:
            return base64.b64decode(raw)
        except Exception:
            return None
    return None


def _decode_public_key_bytes(identity_data: dict[str, Any]) -> bytes | None:
    """Decode an identity entity's public_key bytes (raw bytes or base64 str)."""
    import base64

    raw = identity_data.get("public_key")
    if isinstance(raw, bytes):
        return raw
    if isinstance(raw, str):
        try:
            return base64.b64decode(raw)
        except Exception:
            return None
    return None


def _verify_signer_signed_target(
    target_hash: bytes,
    signer_hash: bytes,
    sig: dict[str, Any] | None,
    identity_entity: dict[str, Any] | None,
) -> bool:
    """Cryptographically verify `sig` was made by `signer_hash` over `target_hash`.

    Returns False on any decode failure or mismatch — fail-closed semantics.
    """
    from entity_core.crypto.identity import key_type_byte_from_entity_data
    from entity_core.crypto.signing import verify_for_key_type

    if sig is None or identity_entity is None:
        return False
    sig_data = sig.get("data", {})
    sig_target = _normalize_hash(sig_data.get("target"))
    sig_signer = _normalize_hash(sig_data.get("signer"))
    if sig_target is None or sig_signer is None:
        return False
    if not hash_equals(sig_target, target_hash):
        return False
    if not hash_equals(sig_signer, signer_hash):
        return False

    identity_data = identity_entity.get("data", {})
    pub_bytes = _decode_public_key_bytes(identity_data)
    sig_bytes = _decode_signature_bytes(sig_data)
    if pub_bytes is None or sig_bytes is None:
        return False
    try:
        # V7 v7.67 Phase 2 — dispatch on the signer's key_type so an Ed448
        # delegator's chain signature verifies with Ed448. Fail-closed on an
        # unknown key_type.
        key_type_byte = key_type_byte_from_entity_data(
            identity_data.get("key_type", "ed25519")
        )
        return verify_for_key_type(key_type_byte, pub_bytes, target_hash, sig_bytes)
    except Exception:
        return False


def _link_content_hash(cap_ent: dict[str, Any]) -> bytes | None:
    """V7 v7.66 §5.3 helper — return a chain link's own content_hash bytes.

    Reads ``content_hash`` from the entity dict if present and decodable
    as a flat bytestring; otherwise re-computes via
    :meth:`Entity.compute_hash`. Returns None for malformed links.
    """
    raw = cap_ent.get("content_hash")
    normalized = _normalize_hash(raw)
    if normalized is not None:
        return normalized
    try:
        return Entity.from_dict(cap_ent).compute_hash()
    except Exception:
        return None


def _check_chain_format_code_freeze(
    chain: list[dict[str, Any]],
) -> DelegationResult | None:
    """V7 v7.66 §5.3 / CAP-FREEZE-1 — verify chain-link format-code continuity.

    Returns ``None`` on success (all link content_hashes share the same
    leading format-code byte) or a :class:`DelegationResult` with
    ``error_code='cap_chain_format_code_freeze'`` describing the
    mismatch. Reading A — only the chain's own link hashes, not signed
    targets.
    """
    first_format: int | None = None
    for depth, link in enumerate(chain):
        h = _link_content_hash(link)
        if h is None or len(h) == 0:
            # Malformed link — let downstream validation surface the
            # specific reason; format-code check abstains.
            continue
        link_format = h[0]
        if first_format is None:
            first_format = link_format
            continue
        if link_format != first_format:
            return DelegationResult(
                valid=False,
                error=(
                    f"cap chain spans content_hash_format codes "
                    f"({first_format:#x} at root, {link_format:#x} at depth {depth}); "
                    "cross-format chains require continuous re-signing per v7.66 §5.3"
                ),
                error_code="cap_chain_format_code_freeze",
                chain_depth=len(chain),
            )
    return None


def verify_capability_chain(
    capability: dict[str, Any],
    lookup: EntityLookup,
    find_signatures_by_signer: SignaturesBySignerFinder,
    local_peer_id: str,
    now: int | None = None,
    local_identity_hash: bytes | None = None,
    defer_validity: bool = False,
    *,
    holds_issuance_record: Callable[[bytes], bool] | None,
    as_sender: bool = False,
) -> DelegationResult:
    """Verify a capability's full chain per V7 §5.5.

    Per PROPOSAL-UNIFIED-CHAIN-WALK-PRIMITIVE §3.1: collect-then-validate.
    The chain is fully resolved by `collect_authority_chain` first, then
    each level is validated. This means chain-reachability errors take
    precedence over per-level signature/temporal failures on compound
    failures — the walker errors before validation runs. The 64-link
    max_depth bound (enforced by collect_authority_chain) keeps the
    pre-validation cost bounded.

    Validations performed (preserved from V7 §5.5):
    - Every level: signature exists, sig.signer == cap.granter, signature
      cryptographically verifies, temporal bounds (not_before / expires_at).
    - Non-root levels: current.granter == parent.grantee, attenuation
      against parent, delegation caveats.
    - Root level: granter.peer_id == local_peer_id (local peer is the
      sole root authority).

    V7.35 (PROPOSAL-MULTISIG-CORE-PRIMITIVE):
    - M3 (chain-walk entry): every chain entry whose granter is a
      multi-granter struct must satisfy the validity constraints; rejected
      caps fail closed before any signature work.
    - M4 (Site 1): per-link signature check branches on granter shape.
      Multi-sig path verifies K signatures from `signers` (dedup, threshold
      short-circuit).
    - M6 (Site 3): root granter identity lookup branches on granter shape.
      Multi-sig roots require the local peer to be in `signers` AND have
      signed the cap.

    Args:
        capability: The leaf capability to verify.
        lookup: Resolves entity hashes to entities (envelope `included`).
        find_signatures_by_signer: Locates **every** signature over a
            content hash by a named signer (§5.2 `signature_verifies`,
            0.8.3.29 / F159). One locator for every arm — single-sig link,
            multi-sig constituent and root alike — because every one of
            them is a verification by a named signer, and a locator that
            returns one candidate cannot discharge any of them.
        local_peer_id: Local peer ID — must match root cap's granter.
        now: Current timestamp in ms (default: current time).
        local_identity_hash: This peer's own `system/peer` content hash —
            §5.5 M6's `audience` compare (rev 6). Derived from `signers` when
            absent, which works because M6 also requires this peer to have
            signed; passing it is what lets the compare refuse a root naming
            another constituent *without* resolving anyone's key.
        defer_validity: **Order, not policy (rev 7 G-1).** The pinned order
            is *chain → scope → validity → revocation*, and scope is checked
            by the dispatcher, outside this walk. With this set the walk runs
            every chain check and **carries the first validity verdict out**
            in ``deferred_error``/``deferred_error_code`` instead of
            returning it, so the caller can apply it after the scope check.
            Default off: a caller that does not know about the deferral must
            not be handed a chain whose validity was never judged.
        holds_issuance_record: **Required, and deliberately without a
            default** (core -K §5.5 *Root trust*). Answers whether this peer
            holds its issuance record of the root's content hash. ``None``
            means the record check is **relaxed with root trust**, which is
            legal only where the chain is checked in another peer's frame
            (§1.4's presented-authority arm, under -I): the record is the
            issuer's. Every other caller states its frame — a default would
            let the next caller skip the check by not knowing it exists.

            ⚠ **The walk does not refuse on it** (-K DRAFT 3): a missing
            record is carried out as ``record_missing`` and the caller
            applies it after revocation. DRAFT 2 refused here, inside the
            chain step, and needed a marker pin to keep a revoked root's
            code; with the record checked in the chain step, an expired root
            answered ``capability_denied`` once its record was dropped
            (keystone F277) and an out-of-scope revoked root's code depended
            on record state the caller cannot see (F278). The pin is gone.

        as_sender: **The sender's frame** (core -A A1/A2): this peer checks a
            credential another peer minted before presenting it there. Every
            check the credential's bytes fix is kept; the ``now + S`` bound on
            ``max_delegation_ttl``'s origin is not applied, because it reads
            this peer's clock and the target applies it on arrival. Pair it
            with ``defer_validity`` and drop the deferred verdict, as
            :func:`entity_core.capability.provenance.minted_for` does — those
            are the other clock checks A2 hands to the target.

    Returns:
        DelegationResult indicating chain validity.
    """
    import time

    if now is None:
        now = int(time.time() * 1000)

    deferred_error: str | None = None
    deferred_error_code: str | None = None
    record_missing = False

    # Phase 1: collect the full chain via the unified walker. Reachability
    # and max-depth are handled here — we never look at signatures or
    # validity until we know the chain structure is complete.
    collect_result = collect_authority_chain(capability, lookup, max_depth=64)
    if collect_result.status == ChainCollectStatus.TOO_DEEP:
        # V7 §4.10(b) (v7.75 resource-bounds floor): a chain deeper than the
        # peer's declared max_chain_depth is a client-correctable STRUCTURAL
        # excess, not an authorization verdict. Surface a distinct error_code
        # so the dispatcher returns 400 chain_depth_exceeded — NOT 403 (which
        # conflates "chain too deep" with "you lack the capability";
        # Keystone V7.75 ruling).
        return DelegationResult(
            valid=False,
            error="Delegation chain too deep (>64)",
            chain_depth=64,
            error_code="chain_depth_exceeded",
        )
    if collect_result.status == ChainCollectStatus.UNSUPPORTED_FORMAT:
        # G4 (post-`0.8.3.41` -B DRAFT 6): this answered `403` (go `-30-d`
        # G4-a (c)), reading a parent under an unrun format as a miss.
        return DelegationResult(
            valid=False,
            error="a `parent` names a content_hash_format this peer does not run (§1.2)",
            chain_depth=0,
            error_code="unsupported_content_hash_format",
        )
    if collect_result.status == ChainCollectStatus.UNREACHABLE:
        missing = collect_result.unreachable_parent
        return DelegationResult(
            valid=False,
            error=(
                f"Parent capability not found: "
                f"{hash_to_display(missing) if missing else 'None'}"
            ),
            chain_depth=len(collect_result.chain),
        )

    chain = collect_result.chain
    if not chain:
        return DelegationResult(valid=False, error="Empty chain", chain_depth=0)

    # ⛔ **Core `-H` H1: every entity a chain collects is a
    # `system/capability/token` `[MUST]`** — refused at the chain step, `403
    # capability_denied`, as the FIRST per-link test (with M3's structural
    # checks) and before any signature. §7.3 separates signed entities by
    # type, *"which is inside the hashed bytes"*, and nothing here read it:
    # anything a granter signed for another purpose whose `data` reads as a
    # token (an open-typed document, a message) verified as a delegation from
    # them (keystone F336). Every link, not the presented one alone: a parent
    # fetched by hash is as attacker-chosen as the leaf (-H §2 item 4). Every
    # caller inherits it — a request's chain, stored authority, and §1.4's
    # presented-authority arm.
    for depth, current in enumerate(chain):
        if current.get("type") != CAPABILITY_TOKEN_TYPE:
            return DelegationResult(
                valid=False,
                error=(
                    f"The entity at depth {depth} is a {current.get('type')!r}, "
                    f"not a system/capability/token: a signature over another "
                    f"type is never a delegation (core -H H1, §7.3)"
                ),
                chain_depth=depth,
                error_code="capability_denied",
            )

    # ⭐ **C-10's REFUSAL (proposal B DRAFT 3, ruled; §5.2 step 3, one new row
    # in §5.2a): a presented capability that carries `minted_under` is
    # `403 capability_denied`.**
    #
    # > *"Why the rename alone is unsafe: today a stored grant presented as a
    # > token is chain-walked across `parent` and fails linkage, so the path
    # > fails closed. Rename the field and the walker sees no link. The same
    # > grant, signed by the peer, then verifies as a **root** token, and the
    # > registering token is never consulted: the path fails **open**."*
    #
    # ⛔ **So this is not belt-and-braces beside the rename — it is the half
    # that makes the rename survivable.** A handler grant's granter and
    # grantee are both this peer, and this peer signs it; drop the accidental
    # linkage failure and the grant is a valid root credential naming us as
    # grantee. The refusal is what keeps *"a stored grant is never presented"*
    # (B-2's (b)) a property a verifier can **see from the field** rather than
    # a convention every caller is trusted to keep.
    #
    # ⚠ **Every LINK of the presented chain, not the leaf alone** — C-10's
    # first reading, confirmed at DRAFT 4: *"a stored grant reached as an
    # ancestor is still presented, and (b) says it never is."* A leaf-only
    # check leaves the same credential usable one delegation deeper.
    #
    # ⚠ **Not reached by a handler grant's own validation**, which is
    # `verify_handler_grant` plus the `minted_under` liveness read at dispatch
    # — a grant carrying the field is perfectly valid *as a grant*. What is
    # refused is **presenting** it, and the two paths are different functions
    # for exactly this reason.
    for depth, current in enumerate(chain):
        if (current.get("data") or {}).get("minted_under"):
            return DelegationResult(
                valid=False,
                error=(
                    f"Capability at depth {depth} carries `minted_under`: a "
                    f"grant minted at a caller's request is never presented "
                    f"(§5.2 step 3, proposal B C-10). Its grantee is the peer "
                    f"itself, so it names the wrong grantee remotely in any "
                    f"case"
                ),
                chain_depth=depth,
            )

    # V7 v7.66 §5.3 / CAP-FREEZE-1 — cap-chain format-code freeze (Reading A).
    # Every chain link's own content_hash MUST share the same format-code
    # byte. Cross-format chains require a continuous re-signing event by
    # the chain's effective signer set; absent that, refuse to verify.
    #
    # Reading A: the freeze applies to the chain's OWN link content_hashes,
    # not to signed targets referenced via system/hash fields. Signed-target
    # cross-format resolves via the V7 §1.2 format-code-in-hash interpretation
    # (v7.67 §2.4 errata rename of the prior "§5.2 prefix-routing dispatch"
    # framing — semantics unchanged; framing aligned to "system property" per
    # v7.67 §2.3).
    chain_format_check = _check_chain_format_code_freeze(chain)
    if chain_format_check is not None:
        return chain_format_check

    # §5.5 M6's `audience` compare needs this peer's own `system/peer` hash
    # (rev 6). A caller that knows it passes it; otherwise it is derived from
    # the root's `signers` by resolving each to a peer-id — which works
    # because M6 **also** requires this peer to have signed, so the local
    # signer's identity is resolvable whenever the root could be valid here.
    # The derivation is the last use of the resolve-to-peer-id pattern on this
    # path, and it is a fallback rather than the rule for the reason
    # `SA-PY-74` gives.
    local_system_peer_hash = _normalize_hash(local_identity_hash)
    if local_system_peer_hash is None:
        root_multi = get_multi_granter((chain[-1].get("data") or {}).get("granter"))
        if root_multi is not None:
            for candidate in root_multi.signers:
                candidate_hash = _normalize_hash(candidate)
                if candidate_hash is None:
                    continue
                candidate_identity = lookup(candidate_hash)
                if candidate_identity is None:
                    continue
                try:
                    if _peer_id_from_identity_entity(candidate_identity) == local_peer_id:
                        local_system_peer_hash = candidate_hash
                        break
                except Exception:
                    continue

    # §5.4 (0.8.2.21): a capability any of whose scope patterns canonicalizes
    # to NEVER_MATCH is INVALID — at mint, at delegation, AND here at chain
    # verification. Checked over EVERY link, not just the leaf: an unmatchable
    # `exclude` on an ancestor is an exclusion that carves out nothing, and the
    # widening it hides is inherited by every descendant.
    #
    # This is the third of the rule's three moments and the only one that binds
    # a capability minted by a peer that does not implement the other two — so
    # it is what makes the refusal hold against a FOREIGN granter rather than
    # only against our own authoring surface.
    for depth, current in enumerate(chain):
        found = unmatchable_scope_pattern(current.get("data", {}).get("grants"))
        if found is not None:
            dimension, side, pattern = found
            return DelegationResult(
                valid=False,
                error=(
                    f"Capability carries an unmatchable scope pattern "
                    f"(depth {depth}): `{dimension}.{side}` = {pattern!r} "
                    f"canonicalizes to NEVER_MATCH (§5.4)"
                ),
                chain_depth=depth,
                error_code="invalid_path",
            )

    # PR-3 (V7 v7.39 §3.6): per-link grantee resolution. Every cap in the
    # chain has its own `grantee`, and each MUST resolve to a `system/identity`
    # entity via the same lookup used for granter resolution. Caps whose
    # grantee is unresolvable (zero-hash bearer caps, malformed hashes,
    # references to absent identities) are rejected with `unresolvable_grantee`
    # — closes the bearer-cap surface SEC-18 surfaced. Self-caps
    # (grantee == granter) trivially pass because granter resolution at
    # M4/M6 below requires the same identity to be present.
    for depth, current in enumerate(chain):
        current_data = current.get("data", {})
        grantee_value = current_data.get("grantee")
        grantee_hash = _normalize_hash(grantee_value)
        if grantee_hash is None:
            return DelegationResult(
                valid=False,
                error=f"Capability grantee is missing or malformed (depth {depth})",
                chain_depth=depth,
                error_code="unresolvable_grantee",
            )
        # G4 (post-`0.8.3.41` -B DRAFT 6) for an address inside the chain:
        # malformed wins — one that does not decode is the chain step's
        # `403`; one under an unrun format is the named `400`, never a miss.
        # (The leaf's own grantee tests ran in `verify_request`.)
        if depth > 0:
            grantee_judged = _address_refusal(grantee_hash, depth, "grantee")
            if grantee_judged is not None:
                return grantee_judged
        if lookup(grantee_hash) is None:
            return DelegationResult(
                valid=False,
                error=(
                    f"Capability grantee does not resolve to a system/identity "
                    f"entity (depth {depth}, hash={hash_to_display(grantee_hash)})"
                ),
                chain_depth=depth,
                error_code="unresolvable_grantee",
            )

    # ⭐ **S-13 — the caveat container is read on EVERY link, including the
    # leaf.** Before any signature or temporal work, like M3 below and for
    # the same reason: a link carrying a restriction this verifier cannot
    # read confers nothing, so there is nothing to verify about it.
    #
    # ⚠ **Per-link, not per-pair.** The first build ran this inside
    # `check_caveats`, which the walk calls as `check_caveats(parent, child)`
    # — so it only examined links that HAVE a child, and a **leaf** carrying
    # an unknown caveat was never looked at. The leaf is the link a caller
    # presents. go measured it red against a build that had the whitelist
    # and ran it in the wrong place.
    for depth, current in enumerate(chain):
        unreadable = unreadable_caveat_container(current.get("data", {}))
        if unreadable is not None:
            return DelegationResult(
                valid=False,
                error=f"{unreadable} (depth {depth})",
                chain_depth=depth,
                error_code="capability_denied",
            )

    # M3 (PROPOSAL §3.3): MUST validate multi-granter constraints at chain-walk
    # entry, before any signature or temporal work. Multi-sig caps must also
    # have parent=null (root-only) and a single-hash grantee.
    for depth, current in enumerate(chain):
        current_data = current.get("data", {})
        granter_value = current_data.get("granter")
        if not is_multi_granter(granter_value):
            continue
        ok, err = validate_multi_granter(granter_value)
        if not ok:
            return DelegationResult(
                valid=False,
                error=f"Invalid multi-granter (depth {depth}): {err}",
                chain_depth=depth,
            )
        # M3 root-only: parent MUST be null.
        if current_data.get("parent"):
            return DelegationResult(
                valid=False,
                error=(
                    f"Multi-sig capability must be root (parent=null), "
                    f"got non-null parent (depth {depth})"
                ),
                chain_depth=depth,
            )
        # Grantee remains a single hash (M3); a non-bytes grantee here means a
        # malformed token slipped past schema — fail closed.
        grantee_value = current_data.get("grantee")
        if not isinstance(grantee_value, (bytes, bytearray)):
            return DelegationResult(
                valid=False,
                error=(
                    f"Multi-sig capability grantee must be a single hash "
                    f"(depth {depth})"
                ),
                chain_depth=depth,
            )

    # Phase 2: per-level validation. Index 0 is leaf, len-1 is root.
    last_index = len(chain) - 1
    for depth, current in enumerate(chain):
        current_data = current.get("data", {})
        current_hash = current.get("content_hash")
        if current_hash:
            current_hash = _normalize_hash(current_hash)

        granter_value = current_data.get("granter")
        multi = get_multi_granter(granter_value)

        # M4 (PROPOSAL §4.1) — Site 1: per-link signature verification.
        # Branch on granter shape; multi-sig path runs the K-of-N inner loop.
        if current_hash:
            if multi is not None:
                # ⛔ G4-a (h), `-41-B` G4 (arch `-30-n` §1 item 6): EVERY
                # listed signer is tested, threshold met or not, BEFORE any
                # count. The test sat inside the counting loop, which `break`s
                # at the threshold — so a root whose `0x02` signer was listed
                # first was `400` and the same root with it listed last was
                # admitted. One input, two answers, chosen by list order.
                for candidate in multi.signers:
                    candidate_hash = _normalize_hash(candidate)
                    if candidate_hash is None:
                        continue
                    signer_judged = _address_refusal(candidate_hash, depth, "signer")
                    if signer_judged is not None:
                        return signer_judged
                seen: set[bytes] = set()
                valid_count = 0
                for candidate in multi.signers:
                    candidate_hash = _normalize_hash(candidate)
                    if candidate_hash is None:
                        continue
                    if candidate_hash in seen:
                        continue  # defensive dedupe
                    seen.add(candidate_hash)
                    candidate_identity = lookup(candidate_hash)
                    if candidate_identity is None:
                        continue
                    # F159: ANY signature over this link by this constituent
                    # that verifies counts it. Taking the first match and
                    # verifying only that one let a decoy by a real
                    # constituent hold the threshold down.
                    if _any_signature_verifies(
                        current_hash,
                        candidate_hash,
                        find_signatures_by_signer(current_hash, candidate_hash),
                        candidate_identity,
                    ):
                        valid_count += 1
                        if valid_count >= multi.threshold:
                            break
                if valid_count < multi.threshold:
                    return DelegationResult(
                        valid=False,
                        error=(
                            f"Multi-sig threshold not met: "
                            f"{valid_count}/{multi.threshold} valid signatures "
                            f"(depth {depth})"
                        ),
                        chain_depth=depth,
                    )
            else:
                # ⛔ **F159 (§5.2 `signature_verifies`, 0.8.3.29) — a
                # single-signer link is verified by the QUANTIFIER, not by a
                # lookup.** This arm read `find_signature(current_hash)` —
                # the first signature over the link *by target alone* — and
                # then refused it if its signer was not the granter. So one
                # signature over this link by anybody, planted by anyone who
                # can add to `included`, refused an honest chain.
                #
                # ⚠ **Three refusals collapse into this one, and that is the
                # fix rather than a loss.** *"No signature found"*, *"the
                # signer is not the granter"* and *"the signature does not
                # verify"* were three distinct errors; all three are
                # observable only once a lookup has committed to one
                # candidate, and committing is the defect. The emitted
                # `(status, code)` is unchanged — `403 capability_denied`.
                granter_hash = _normalize_hash(granter_value)
                granter_judged = _address_refusal(granter_hash, depth, "granter")
                if granter_judged is not None:
                    return granter_judged
                granter_identity = lookup(granter_hash)
                if granter_identity is None:
                    return DelegationResult(
                        valid=False,
                        error=f"Granter identity not found (depth {depth})",
                        chain_depth=depth,
                    )

                # ⭐ `0.8.4.3`'s `-C` rows 4 and 21, as go relays them: a
                # granter key type this peer cannot verify is `400
                # unsupported_key_type` (§7.3, §1.5) — it folded into the
                # refusal below — and a granter signature that does not verify
                # is the walker's unannotated DENY, `403 capability_denied`,
                # which the refusal below already is.
                from entity_core.protocol.signature_binding import (
                    key_type_unverifiable,
                )

                if key_type_unverifiable(granter_identity):
                    return DelegationResult(
                        valid=False,
                        error=(
                            f"The granter's key type is one this peer does "
                            f"not verify (depth {depth}; §7.3, §1.5)"
                        ),
                        chain_depth=depth,
                        error_code="unsupported_key_type",
                    )
                if not _any_signature_verifies(
                    current_hash,
                    granter_hash,
                    find_signatures_by_signer(current_hash, granter_hash),
                    granter_identity,
                ):
                    return DelegationResult(
                        valid=False,
                        error=(
                            f"No signature over this capability by its "
                            f"granter verifies (depth {depth})"
                        ),
                        chain_depth=depth,
                    )

        # Temporal validity (every level): representability first, then bounds.
        #
        # §6.2 CAP-6a — a RECEIVED token whose expires_at / not_before /
        # created_at does not fit uint64 is malformed and MUST be refused via
        # the §5.2 capability_denied disposition. Under Python that check has
        # to be explicit: cbor2 decodes a bignum into an arbitrary-precision
        # int, so `2**64 + 1000 < now` is False and the token reads as
        # never-expiring rather than failing to decode the way it does in Go
        # and Rust. Left implicit, four of the six field×shape variants go's
        # probe sends were honored here.
        #
        # No error_code: the default is what the dispatcher maps to
        # 403 capability_denied. A subcode would move it to 401, which is the
        # authentication half and not what a malformed bound means.
        ok, reason = temporal_validity(current_data, now)
        if not ok and reason and reason.startswith("malformed:"):
            field = reason.split(":", 1)[1]
            # Malformed is **not** a validity verdict and is never
            # deferred: a token that cannot be decoded is a wire-shape
            # refusal, and deferring it would mean matching a scope
            # against fields no conformant peer could have encoded.
            return DelegationResult(
                valid=False,
                error=(
                    f"Capability {field} is not a uint64 timestamp "
                    f"(depth {depth}) — malformed per CAP-6a; a token that "
                    f"cannot be decoded is refused, not read as absent"
                ),
                chain_depth=depth,
            )
        # **A future-dated link is `403 capability_not_yet_valid`** (rev 7
        # G-2): `created_at` later than `F + S`. It is the predicate's own
        # not-yet-valid inequality applied to `created_at` — the same
        # comparison — and the link becomes acceptable as `F` advances, which
        # is what that code tells a caller and `capability_denied` does not.
        #
        # ⛔ **This check did not exist here at all**, and a comment two
        # hundred lines down in `check_caveats` asserted it did (*"the
        # separate future-dating refusal in `validate_delegation`"*). Nothing
        # refused a future-dated link outside a `max_delegation_ttl` caveat,
        # so go measured a link stamped ten minutes ahead admitted `200`
        # (`validity_future_dated_link_not_yet_valid`). The clamp in
        # `check_caveats` is the *other* half and neither alone is enough:
        # that one measures a slightly-future stamp correctly, this one
        # refuses it outright.
        #
        # ⭐ **And it is tested FIRST, before the interval** (core `-E` E6):
        # *"a `created_at` later than `now + S` is `capability_not_yet_valid`,
        # whatever its `not_before`; then an empty interval is
        # `capability_expired`; then below `start − S`; then at or past `end +
        # S`."* ⛔ It ran AFTER `temporal_validity`'s verdict, so a future-dated
        # link with an empty or expired interval answered `capability_expired`
        # — go's defect too (`CapabilityValidity`, fixed in its `841dd826`).
        created_at_value = current_data.get("created_at")
        if (
            isinstance(created_at_value, int)
            and not isinstance(created_at_value, bool)
            and created_at_value > now + DEFAULT_SKEW_MS
        ):
            future_error = (
                f"Capability is future-dated (depth {depth}): created_at "
                f"{created_at_value} is later than F + S = "
                f"{now + DEFAULT_SKEW_MS} (rev 7 G-2)"
            )
            if not defer_validity:
                return DelegationResult(
                    valid=False,
                    error=future_error,
                    chain_depth=depth,
                    error_code="capability_not_yet_valid",
                )
            if deferred_error is None:
                deferred_error = future_error
                deferred_error_code = "capability_not_yet_valid"
        elif not ok:
            # S-6/S-8: **expiry and not-yet-valid have their own codes.**
            #
            # Both answered `403 capability_denied`, which is the code of a
            # SCOPE denial — so a holder could not tell *renew* from *ask for
            # more*, and that is the whole defect S-6 names: *"an expired
            # capability is `403 capability_denied`, the code of a scope
            # denial, so a holder cannot tell renew from ask-for-more."* The
            # remedies differ and the caller must be able to pick one: renew
            # from whoever issued the expired link, or wait.
            #
            # go measured `authz.authz_expired_1` red here for exactly this
            # (*"unchanged: `capability_denied`"*).
            #
            # ⭐ **Every validity refusal has exactly one code (rev 7).**
            # Three arms, and two of them had no code of their own:
            #
            # * `expired` / `not_yet_valid` — as before (S-6/S-8).
            # * **an empty interval** (`ttl_ms: 0`, `start ≥ end`) is `403
            #   capability_expired` (G-6). This kept the generic denial on
            #   the argument that *"neither remedy applies"* — but the
            #   caller's remedy for a token valid at no instant is the same
            #   as for an expired one, a new token, so it takes the same
            #   code. go measured ours: `validity_empty_interval_expired`.
            # * **a future-dated link** (`created_at` later than `F + S`) is
            #   `403 capability_not_yet_valid` (G-2), and is checked above,
            #   first, because `temporal_validity` judges `not_before`, not
            #   `created_at`, and E6 puts the `created_at` test first.
            if reason == "expired":
                verdict_error = f"Capability expired (depth {depth})"
                verdict_code = "capability_expired"
            elif reason == "not_yet_valid":
                verdict_error = f"Capability not yet valid (depth {depth})"
                verdict_code = "capability_not_yet_valid"
            else:
                verdict_error = (
                    f"Capability interval is empty — `start < end` fails "
                    f"(depth {depth}); it is valid at no instant and never "
                    f"will be, so the remedy is a new one, as for an "
                    f"expired one (rev 7 G-6)"
                )
                verdict_code = "capability_expired"
            if not defer_validity:
                return DelegationResult(
                    valid=False,
                    error=verdict_error,
                    chain_depth=depth,
                    error_code=verdict_code,
                )
            if deferred_error is None:
                deferred_error, deferred_error_code = verdict_error, verdict_code


        if depth == last_index:
            # Root level. M6 — the root granter must "be" the local peer.
            # Single-sig: literal identity match. Multi-granter: S-7 / §5.5 M6
            # as revision 4 rewrites it — **`local_peer_id = audience`, and the
            # local peer has signed.**
            #
            # ⚠ **The `audience` checks are GONE and this is landed §5.5
            # again** (revision 12): *"the local peer is in `signers` AND has
            # signed."*
            #
            # Revision 4 rewrote M6 as **`local_peer_id = audience`, and the
            # local peer has signed**, to close a real exposure: under landed
            # text a K-of-N root minted for constituent A is honoured at
            # constituent B, which never agreed to serve it. go measured both
            # halves red here (`multisig.audience_other_constituent_rejected`,
            # `audience_absent_rejected`) and recorded that **neither was a
            # defect under landed text**. Revision 6 then typed the field a
            # `system/hash` so the membership test was a byte compare, which
            # was our `SA-PY-74` taken.
            #
            # Revision 12 withdraws the field. The exposure is the text's and
            # a seat must not patch it locally — a group that wants authority
            # at several peers issues one root per peer.
            #
            # ⭐ **Keystone's C-2 still binds, and it is the half that
            # survives.** *"And has signed"* is not redundant with membership:
            # a root naming the local peer in `signers` that the local peer
            # never signed must be `403`, or a coordinator mints authority at
            # a victim by naming it.
            if multi is not None:
                # (1) The local peer is a member of `signers`.
                local_identity_hash = local_system_peer_hash
                if local_identity_hash is None:
                    return DelegationResult(
                        valid=False,
                        error=(
                            "Multi-granter root does not name this peer in "
                            "`signers` (§5.5 M6)"
                        ),
                        chain_depth=depth,
                    )
                signer_hashes = [
                    h for h in (_normalize_hash(s) for s in multi.signers)
                    if h is not None
                ]
                if not any(
                    hash_equals(h, local_identity_hash) for h in signer_hashes
                ):
                    return DelegationResult(
                        valid=False,
                        error=(
                            f"Multi-granter root does not name this peer "
                            f"{hash_to_display(local_identity_hash)} in "
                            "`signers`; §5.5 M6 requires it"
                        ),
                        chain_depth=depth,
                    )

                # (2) And the local peer has signed — keystone's C-2.
                # F159: any signature over the root by this peer that
                # verifies discharges it. A first match by signer let a
                # decoy naming this peer — which anyone can write, since
                # the peer's `system/peer` is public — refuse a root this
                # peer really had signed.
                local_identity = lookup(local_identity_hash)
                if (
                    local_identity is None
                    or not current_hash
                    or not _any_signature_verifies(
                        current_hash,
                        local_identity_hash,
                        find_signatures_by_signer(
                            current_hash, local_identity_hash,
                        ),
                        local_identity,
                    )
                ):
                    return DelegationResult(
                        valid=False,
                        error=(
                            f"Multi-granter root names this peer in `signers` "
                            f"and this peer has not signed it "
                            f"(local={local_peer_id}); §5.5 M6"
                        ),
                        chain_depth=depth,
                    )
            else:
                granter_hash = _normalize_hash(granter_value)
                granter_identity = lookup(granter_hash)
                if granter_identity is None:
                    return DelegationResult(
                        valid=False,
                        error="Root capability granter identity not found",
                        chain_depth=depth,
                    )
                # v7.65 §2: peer_id no longer in entity data — derive
                granter_peer_id = _peer_id_from_identity_entity(granter_identity)
                if granter_peer_id != local_peer_id:
                    return DelegationResult(
                        valid=False,
                        error=(
                            f"Root capability not granted by local peer: "
                            f"granter={granter_peer_id}, local={local_peer_id}"
                        ),
                        chain_depth=depth,
                    )
            # -K §5.5 (both branches): **and the local peer holds its
            # issuance record of the root** — reported, not refused. DRAFT 3
            # makes the record its own step immediately after revocation, so
            # no earlier step's code depends on it; see `record_missing`.
            if holds_issuance_record is not None and (
                not current_hash or not holds_issuance_record(bytes(current_hash))
            ):
                record_missing = True
            continue

        # Non-root level — verify delegation against parent at chain[depth+1].
        # M5 (PROPOSAL §4.2): chain linkage is unchanged. M3 guarantees that
        # `current.granter` here is always a single hash (multi-sig caps are
        # root-only and were caught above), so `hash_equals` works directly.
        parent = chain[depth + 1]
        parent_data = parent.get("data", {})

        current_granter = _normalize_hash(granter_value)
        parent_grantee = _normalize_hash(parent_data.get("grantee"))
        if not hash_equals(parent_grantee, current_granter):
            return DelegationResult(
                valid=False,
                error=(
                    f"Granter/grantee chain broken: "
                    f"parent.grantee={hash_to_display(parent_grantee) if parent_grantee else 'None'}, "
                    f"current.granter={hash_to_display(current_granter) if current_granter else 'None'}"
                ),
                chain_depth=depth,
            )

        # V7 §5.5 / PR-8: derive each cap's granter peer_id so the chain-walk
        # subset-check on resources canonicalizes per-link against the link's
        # OWN granter, not against the verifier's local_peer_id. Foreign-granted
        # caps need their bare `*` resolved to the granter's namespace, not the
        # verifier's. `granter_identity` was already loaded above for the
        # current (child) link; load the parent's likewise from `lookup`.
        # Multi-sig parents (root-only per M3) and missing identities fall back
        # to local_peer_id to preserve the self-issued frame for those edges.
        child_granter_peer_id = local_peer_id
        if granter_identity is not None:
            try:
                child_granter_peer_id = _peer_id_from_identity_entity(granter_identity)
            except Exception:
                child_granter_peer_id = local_peer_id
        parent_granter_peer_id = local_peer_id
        # Single-sig granter: hash → identity → peer_id. Multi-sig granter
        # (root-only per M3) returns None from _normalize_hash and falls back
        # to local_peer_id.
        parent_granter_hash = _normalize_hash(parent_data.get("granter"))
        if parent_granter_hash is not None:
            parent_granter_identity = lookup(parent_granter_hash)
            if parent_granter_identity is not None:
                try:
                    parent_granter_peer_id = _peer_id_from_identity_entity(
                        parent_granter_identity
                    )
                except Exception:
                    parent_granter_peer_id = local_peer_id

        attenuation_result = is_attenuated(
            current,
            parent,
            local_peer_id,
            child_granter_peer_id=child_granter_peer_id,
            parent_granter_peer_id=parent_granter_peer_id,
        )
        if not attenuation_result.valid:
            return DelegationResult(
                valid=False,
                error=f"Attenuation check failed: {attenuation_result.error}",
                chain_depth=depth,
            )

        caveat_result = check_caveats(
            parent, current, depth, now, clamp_origin=not as_sender,
        )
        if not caveat_result.valid:
            return DelegationResult(
                valid=False,
                error=f"Caveat check failed: {caveat_result.error}",
                chain_depth=depth,
                error_code=caveat_result.error_code,
            )

    return DelegationResult(
        valid=True,
        chain_depth=last_index,
        deferred_error=deferred_error,
        deferred_error_code=deferred_error_code,
        record_missing=record_missing,
    )


@dataclass
class AttenuationResult:
    """Result of attenuation check."""

    valid: bool
    error: str | None = None


def is_attenuated(
    child: dict[str, Any],
    parent: dict[str, Any],
    local_peer_id: str = "",
    child_granter_peer_id: str | None = None,
    parent_granter_peer_id: str | None = None,
) -> AttenuationResult:
    """Check if child capability is properly attenuated from parent.

    V4 Per-grant exclude inheritance per spec ss5.6:
    - Child grants must inherit excludes from their covering parent grant
    - Child resources must be subset of parent resources
    - Child operations must be subset of parent operations
    - Child expires_at must be <= parent expires_at

    V7 §5.5 / PR-8: each cap's resource patterns canonicalize against ITS
    OWN granter's peer_id, not the verifier's. Pass `child_granter_peer_id`
    / `parent_granter_peer_id` for the chain-walk subset-check on a
    foreign-granted chain. Both default to `local_peer_id` (the
    self-issued frame), preserving existing behavior for callers that
    haven't been threaded through.

    Args:
        child: The child capability entity.
        parent: The parent capability entity.
        local_peer_id: Local peer ID — the canonicalization frame for the
            **handlers** dimension (no §PR-8 there), the value the absent
            `peers` scope defaults to on both sides (§5.5a), and the
            resource-frame fallback when granter peer_ids are not supplied.
            It is **not** a frame for `operations` or `peers`: both are
            id-scope and canonicalizing them is the 0.8.2.16 defect.
        child_granter_peer_id: Peer ID whose namespace the child cap's
            peer-relative resource patterns canonicalize against (§PR-8).
            Defaults to `local_peer_id`.
        parent_granter_peer_id: Same, for parent cap.

    Returns:
        AttenuationResult indicating if attenuation is valid.
    """
    if child_granter_peer_id is None:
        child_granter_peer_id = local_peer_id
    if parent_granter_peer_id is None:
        parent_granter_peer_id = local_peer_id

    child_data = child.get("data", {})
    parent_data = parent.get("data", {})

    child_grants = child_data.get("grants", [])
    parent_grants = parent_data.get("grants", [])

    # Check each grant in child is covered by parent (includes per-grant exclude check)
    for child_grant in child_grants:
        if not grant_covered_by(
            child_grant,
            parent_grants,
            local_peer_id,
            child_granter_peer_id,
            parent_granter_peer_id,
        ):
            return AttenuationResult(
                valid=False,
                error="Child grant not covered by parent grants",
            )

    # Check expiration: child.expires_at <= parent.expires_at
    child_expires = child_data.get("expires_at")
    parent_expires = parent_data.get("expires_at")

    if parent_expires is not None:
        if child_expires is None:
            return AttenuationResult(
                valid=False,
                error="Child has no expiration but parent does",
            )
        if child_expires > parent_expires:
            return AttenuationResult(
                valid=False,
                error="Child expires after parent",
            )

    return AttenuationResult(valid=True)


def mint_within_presented(
    minted_grants: list[dict[str, Any]],
    presented_grants: list[dict[str, Any]],
    local_peer_id: str,
    presented_frame: str | None,
) -> AttenuationResult:
    """§5.5a surface 4 (``POST-0.8.3.31-A`` X-12): a mint at a caller's request.

    ``canon(new, local_peer_id) ⊆ canon(presented, granter(presented))`` —
    **each side in the frame of the party that signs it.** What this peer is
    about to mint is read in this peer's frame; the presented capability's
    resources are read in its granter's. Handlers and the ``peers`` default
    stay local on both sides, which :func:`grant_subset` already does.

    ⛔ **Both single-frame readings escalate, and this seat had both.**
    ``request`` read both sides locally, so a foreign leaf ``data/*`` (X's
    namespace) covered a mint of ``data/*`` (ours) and refused the legitimate
    ``/{X}/data/sub/*``. ``configure`` and ``register`` read both sides in the
    caller's frame, so the same leaf covered a ``data/*`` entry that every
    later handshake re-mints in OUR frame. go measured the second one at this
    seat (``ROUTING-2026-11-06-d`` §2). One helper for every surface-4 site
    is the fix's point: the defect was six sites each choosing a frame.

    Args:
        minted_grants: The grants this peer will sign.
        presented_grants: The caller's presented capability's grants.
        local_peer_id: This peer — the frame of what is minted.
        presented_frame: The presented capability's granter frame
            (:func:`~entity_core.capability.checking.granter_frame_peer_id`;
            local for a multi-sig root or a capability this peer granted).
            ``None`` or ``NEVER_MATCH`` — the granter does not resolve — is a
            refusal, never a fallback to the local frame (A-41).
    """
    from entity_core.capability.checking import NEVER_MATCH

    if not presented_frame or presented_frame == NEVER_MATCH:
        return AttenuationResult(
            valid=False,
            error="the presented capability's granter frame does not resolve",
        )
    return is_attenuated(
        {"data": {"grants": minted_grants}},
        {"data": {"grants": presented_grants}},
        local_peer_id,
        child_granter_peer_id=local_peer_id,
        parent_granter_peer_id=presented_frame,
    )


def grant_covered_by(
    child_grant: dict[str, Any],
    parent_grants: list[dict[str, Any]],
    local_peer_id: str = "",
    child_granter_peer_id: str | None = None,
    parent_granter_peer_id: str | None = None,
) -> bool:
    """Check if a child grant is covered by at least one parent grant.

    V4 Per-grant checking per spec ss5.6:
    - Child resources are subset of parent resources
    - Child operations are subset of parent operations
    - Child inherits that parent grant's excludes

    Args:
        child_grant: The child grant to check.
        parent_grants: List of parent grants.
        local_peer_id: Local peer ID for path canonicalization.
        child_granter_peer_id: §PR-8 frame for the child's resources; defaults to local_peer_id.
        parent_granter_peer_id: §PR-8 frame for the parent's resources; defaults to local_peer_id.

    Returns:
        True if the child grant is covered.
    """
    if child_granter_peer_id is None:
        child_granter_peer_id = local_peer_id
    if parent_granter_peer_id is None:
        parent_granter_peer_id = local_peer_id
    for parent_grant in parent_grants:
        if grant_subset(
            child_grant,
            parent_grant,
            local_peer_id,
            child_granter_peer_id,
            parent_granter_peer_id,
        ):
            return True
    return False


def grant_subset(
    child_grant: dict[str, Any],
    parent_grant: dict[str, Any],
    local_peer_id: str = "",
    child_granter_peer_id: str | None = None,
    parent_granter_peer_id: str | None = None,
) -> bool:
    """Check if the child grant is a subset (**⊆**) of the parent grant.

    ⚠ **Not a PROPER subset, and this docstring said *proper* for a year
    while the code did the right thing** — revision 15 ruling 7 corrects the
    landed text the same way (*"`⊆`. Landed 'proper subset' is corrected
    editorially"*). A delegation that narrows nothing is valid: re-delegating
    the same scope to another grantee is the ordinary case, and a proper
    subset would refuse it. The behaviour here is unchanged, because the
    matcher tests coverage rather than strict inclusion — equality passes.
    **A comment that overstates a rule is how the next reader tightens
    working code**, which is why this is worth correcting rather than
    leaving.

    V4 Per-grant exclude inheritance per spec ss5.6:
    - Child handlers are subset of parent handlers
    - Child operations are subset of parent operations
    - Child resources are covered by parent resources
    - Child peers are covered by parent peers (0.8.2.16 — see below)
    - Child inherits THIS parent grant's excludes (per scope)

    V6.0: Updated to handle CapabilityScope structure.

    .. rubric:: 0.8.2.16 — this function dispatches on scope type

    §5.5a's ``scope_subset`` matches **by the dimension's §3.6 scope type**,
    exactly as §5.2's ``matches_scope`` does and for the same reason. Both
    normative code blocks canonicalized unconditionally until 0.8.2.16, and
    this implementation followed the pseudocode it was written from — the
    comment on the operations branch below used to cite §5.4 as authority for
    matching operations with the *path* matcher. That is the F40 defect, and
    on the delegation path it widens authority **down a chain nobody
    re-checks**: ``operations: {include: ["/*/*"]}`` is a universal wildcard
    to the path matcher and a literal that matches nothing to the id matcher,
    so a child operation the parent never granted was judged covered.

    ``peers`` was not checked here **at all**, in any dimension — a child
    grant could widen its peer scope past its parent's without refusal. That
    was latent while nothing enforced Dimension 4 on the outbound path and
    became reachable the moment 0.8.2.17's check landed. Reported
    independently by ``entity-core-go`` in their own ``grantCovers``; both
    findings are in both trees, which is what makes them a class rather than
    a bug.

    Args:
        child_grant: The child grant.
        parent_grant: The parent grant.
        local_peer_id: Local peer ID for path canonicalization.

    Returns:
        True if the child is covered by the parent (⊆, equality included).
    """
    from entity_core.capability.checking import (
        canonicalize,
        grant_readable,
    )

    # §5.6 `grant_subset` `[MUST]` (0.8.3.24) — readability is **PER GRANT
    # PAIR**, and it is the first thing checked:
    #
    #   *"An unreadable child grant is covered by nothing, so its link fails;
    #   an unreadable parent grant covers nothing, but a readable sibling
    #   parent grant may still cover the child — the dispatch rule, applied
    #   unchanged (§3.6)."*
    #
    # ⭐ **This is go's G-5, and the asymmetry is the whole point.** Refusing
    # the whole token on one ill-typed scope is fail-closed and still wrong: it
    # voids a readable sibling parent grant that really does cover the child.
    # go had exactly that — its decoder rejected the entire capability — and
    # reports that a seat which keeps it will fail `C-11`'s *"readable sibling
    # still covers the child"* arm (`ROUTING-2026-10-05-a` §3 item 2). Putting
    # the predicate **here**, at the pair, rather than in a validation pass
    # over the token, is what makes the sibling survive: `grant_covered_by`
    # loops the parents and only this pair returns False.
    if not grant_readable(child_grant) or not grant_readable(parent_grant):
        return False

    if child_granter_peer_id is None:
        child_granter_peer_id = local_peer_id
    if parent_granter_peer_id is None:
        parent_granter_peer_id = local_peer_id

    # V6.0: Get scopes
    child_handlers = get_scope(child_grant, "handlers")
    child_resources = get_scope(child_grant, "resources")
    child_operations = get_scope(child_grant, "operations")
    parent_handlers = get_scope(parent_grant, "handlers")
    parent_resources = get_scope(parent_grant, "resources")
    parent_operations = get_scope(parent_grant, "operations")

    # Handlers: child's include must be covered by parent's include, with
    # **both operands canonicalized against `local_peer_id`** (§3.6 types
    # `handlers` as `path-scope`; §5.6's `pattern_covers` is
    # ``matches_pattern(canonicalize(inner, local), canonicalize(outer,
    # local))``).
    #
    # ⛔ **This compared raw strings, and `entity-core-go` found it by code
    # read** (`ROUTING-2026-10-05-e` §2; arch's proposal §3 rules raw matching
    # non-conformant). go had the identical defect and fixed it at `142ac6b`.
    # Three shapes move, and the third is the one that matters:
    #
    #   | child | parent | §5.6 | raw |
    #   |---|---|---|---|
    #   | `/{local}/system/tree` | `system/tree` | covered | **not** covered |
    #   | `interior` | `/*/interior` | covered | **not** covered |
    #   | `/{P2}/system/tree` | `*` | **not** covered | **covered** |
    #
    # The first two are fail-closed — a delegation refused that the text
    # allows. The third is **wider than the text**: `pattern_covers` answers
    # `True` for a bare `*` parent before any canonicalization, so a parent
    # grant scoped to *this peer's* handlers was judged to cover a child
    # scoped to **another peer's**. go found no escalation at its own seat
    # because its dispatch matched raw too, so the two errors cancelled;
    # ours do not cancel — §5.2's `matches_scope` here canonicalizes
    # correctly, so the mint-time verdict and the dispatch-time verdict
    # disagreed, which is §5.10's split.
    #
    # The frame is `local_peer_id`, not the granter's: §5.6's pseudocode
    # passes `local_peer_id` to both sides on every dimension. (`resources`
    # below uses a per-granter frame under §PR-8, which is a separate reading
    # this repo holds and has routed; `handlers` has no such clause.)
    if local_peer_id:
        child_handlers_include = [
            canonicalize(h, local_peer_id) for h in child_handlers.include
        ]
        parent_handlers_include = [
            canonicalize(h, local_peer_id) for h in parent_handlers.include
        ]
    else:
        child_handlers_include = list(child_handlers.include)
        parent_handlers_include = list(parent_handlers.include)
    if not scope_includes_subset(child_handlers_include, parent_handlers_include):
        return False

    # Operations: `system/capability/id-scope` (§3.6), so the includes are
    # covered by the **literal** grammar — bare `*`, trailing `/*` as a
    # literal segment-prefix, otherwise string equality. `operations: ["*"]`
    # still covers any narrower child, which is what the earlier `set.issubset`
    # got wrong (SI-24); what the fix for *that* got wrong was reaching for the
    # path matcher, which reads `/*/*` and `entity://…` as addresses.
    if not id_scope_includes_subset(
        child_operations.include, parent_operations.include,
    ):
        return False

    # Resources: every child resource must be matched by some parent resource.
    # V7 §5.5 / PR-8: each side canonicalizes against its OWN granter's
    # peer_id. Doing this BEFORE scope_includes_subset means bare `*` in a
    # foreign-granted cap means `/{granter}/*` (its namespace), not a
    # universal-wildcard short-circuit. Conflating the two frames lets a
    # foreign-granted bare `*` falsely cover the verifier's namespace —
    # the V1' bug class arch named in the Go V7.73 Amendment 1 V1-prime
    # reconstruction.
    if child_granter_peer_id:
        child_resources_include = [
            canonicalize(r, child_granter_peer_id) for r in child_resources.include
        ]
    else:
        child_resources_include = list(child_resources.include)
    if parent_granter_peer_id:
        parent_resources_include = [
            canonicalize(r, parent_granter_peer_id) for r in parent_resources.include
        ]
    else:
        parent_resources_include = list(parent_resources.include)
    if not scope_includes_subset(child_resources_include, parent_resources_include):
        return False

    # Excludes: child must inherit all of parent's excludes for each scope
    # Per spec §5.6: Per-grant exclude inheritance

    # Handler excludes — the parent side canonicalizes too (the child side is
    # canonicalized inside `scope_exclude_inherited`). ⚠ **An exclude
    # comparison with one raw operand is the fail-OPEN half of the defect
    # above**: a parent exclude of `/{local}/system/tree` was never judged
    # inherited by a child excluding `system/tree`, which refuses a legal
    # delegation — and, in the mirror, `0.8.3.24`'s `handlers`-frame finding
    # at this seat showed the same one-sided canonicalization carving out
    # nothing at all when the sides were swapped.
    if parent_handlers.exclude:
        for parent_exclude in parent_handlers.exclude:
            canonical_parent_exclude = (
                canonicalize(parent_exclude, local_peer_id)
                if local_peer_id
                else parent_exclude
            )
            if not scope_exclude_inherited(
                canonical_parent_exclude, child_handlers, local_peer_id,
            ):
                return False

    # Resource excludes — parent canonicalizes against parent_granter_peer_id,
    # child excludes against child_granter_peer_id (§PR-8 per-side).
    if parent_resources.exclude:
        for parent_exclude in parent_resources.exclude:
            canonical_exclude = (
                canonicalize(parent_exclude, parent_granter_peer_id)
                if parent_granter_peer_id
                else parent_exclude
            )
            if not scope_exclude_inherited(
                canonical_exclude, child_resources, child_granter_peer_id
            ):
                return False

    # Operation excludes — id-scope, so NO canonicalization frame. This call
    # used to pass `local_peer_id`, which turned an operation exclude into
    # `/{local}/write` and then compared it against a bare `write`: the parent
    # exclude read as un-inherited for every child that did inherit it, so a
    # parent grant carrying operation excludes could not be delegated at all.
    # Fail-closed, and still the literal defect §5.2 names — an id dimension
    # canonicalized.
    if parent_operations.exclude:
        for parent_exclude in parent_operations.exclude:
            if not id_scope_exclude_inherited(parent_exclude, child_operations):
                return False

    # Peers: `system/capability/id-scope`, and absent means
    # `{include: [local_peer_id]}` **on both sides** (§5.5a). This dimension
    # was not checked here in any form before 0.8.2.16 — a child could name a
    # peer scope its parent never held. Ordering: after the three dimensions
    # above so a delegation that fails for a narrower reason still reports the
    # narrower reason.
    child_peers = _peers_scope_or_default(child_grant, local_peer_id)
    parent_peers = _peers_scope_or_default(parent_grant, local_peer_id)
    if not id_scope_includes_subset(child_peers.include, parent_peers.include):
        return False
    if parent_peers.exclude:
        for parent_exclude in parent_peers.exclude:
            if not id_scope_exclude_inherited(parent_exclude, child_peers):
                return False

    # V7.14: Constraint attenuation — key retention + byte equality
    parent_constraints = parent_grant.get("constraints") or {}
    child_constraints = child_grant.get("constraints") or {}

    # Reject non-map values defensively
    if not isinstance(parent_constraints, dict) or not isinstance(child_constraints, dict):
        return False

    # Constraint keys can't be dropped (dropping widens access)
    for key in parent_constraints:
        if key not in child_constraints:
            return False  # Key dropped — escalation
        if parent_constraints[key] != child_constraints[key]:
            return False  # Value changed — deny by default (byte equality)

    # V7.14: Allowance attenuation — key containment + byte equality
    child_allowances = child_grant.get("allowances") or {}
    parent_allowances = parent_grant.get("allowances") or {}

    if not isinstance(child_allowances, dict) or not isinstance(parent_allowances, dict):
        return False

    # Allowance keys can't be added (adding widens access)
    for key in child_allowances:
        if key not in parent_allowances:
            return False  # Key added — escalation
        if child_allowances[key] != parent_allowances[key]:
            return False  # Value changed — deny by default (byte equality)

    return True


def _peers_scope_or_default(
    grant: dict[str, Any], local_peer_id: str,
) -> CapabilityScope:
    """§5.5a: ``grant.peers or {include: [local_peer_id]}``.

    The default is constructed here rather than left absent because absent is
    a **default, not a skip** (§5.2 Dimension 4) — and because a subset check
    with no arm for the absent case is the shape that decides policy while
    reading as a null guard.
    """
    peers = grant.get("peers")
    if isinstance(peers, dict):
        return CapabilityScope.from_dict(peers)
    return CapabilityScope(include=[local_peer_id])


def id_scope_pattern_covers(outer: str, inner: str) -> bool:
    """§5.5a `pattern_covers`, the ``system/capability/id-scope`` arm.

    Does `outer` authorize at least everything `inner` does? Same type split
    as §5.2's `scope_value_matches`, applied to a pattern rather than a value:
    bare ``*`` covers everything, a trailing ``/*`` covers by literal
    segment-prefix, otherwise the two patterns must be identical.

    Deliberately **not** :func:`pattern_covers` — that one reads ``/*/*`` as a
    universal wildcard, rewrites an ``entity://`` prefix into a path, and
    recurses through a ``/*/`` peer position. All three are §5.4 path
    transforms, and all three over-grant when applied to an operation or a
    peer id.
    """
    if outer == "*":
        return True
    if outer.endswith("/*"):
        return inner.startswith(outer[:-1])
    return inner == outer


def id_scope_includes_subset(
    child_includes: list[str], parent_includes: list[str],
) -> bool:
    """Every child include pattern is covered by some parent include pattern,
    under the id-scope grammar (§5.5a `scope_subset`)."""
    return all(
        any(id_scope_pattern_covers(pp, cp) for pp in parent_includes)
        for cp in child_includes
    )


def id_scope_exclude_inherited(
    parent_exclude: str, child_scope: CapabilityScope,
) -> bool:
    """The child scope carries an exclude covering `parent_exclude` (§5.5a).

    The id-scope twin of :func:`scope_exclude_inherited`, and it takes no
    ``local_peer_id`` **on purpose**: there is no frame to canonicalize
    against, and a parameter that exists can be passed.
    """
    if not child_scope.exclude:
        return False
    return any(
        id_scope_pattern_covers(child_exclude, parent_exclude)
        for child_exclude in child_scope.exclude
    )


def scope_includes_subset(child_includes: list[str], parent_includes: list[str]) -> bool:
    """Check if child include patterns are a subset of parent include patterns.

    Each child pattern must be covered by at least one parent pattern.

    Args:
        child_includes: Child include patterns.
        parent_includes: Parent include patterns.

    Returns:
        True if all child patterns are covered by parent.
    """
    for child_pattern in child_includes:
        covered = False
        for parent_pattern in parent_includes:
            if pattern_covers(parent_pattern, child_pattern):
                covered = True
                break
        if not covered:
            return False
    return True


def scope_exclude_inherited(
    parent_exclude: str,
    child_scope: CapabilityScope,
    local_peer_id: str = "",
) -> bool:
    """Check that child scope's excludes cover the parent exclude.

    Per spec §5.6: The child exclude must match at least everything
    the parent exclude matches. A broader child exclude (e.g. B/*
    covering B/private/*) is acceptable; a narrower is not.

    Args:
        parent_exclude: Parent exclude pattern (canonical for resources).
        child_scope: The child CapabilityScope.
        local_peer_id: Local peer ID for path canonicalization.

    Returns:
        True if child scope inherits the parent exclude.
    """
    from entity_core.capability.checking import canonicalize

    if not child_scope.exclude:
        return False

    for child_exclude in child_scope.exclude:
        canonical_child_exclude = canonicalize(child_exclude, local_peer_id) if local_peer_id else child_exclude
        # Check if child exclude covers parent exclude
        # A broader child exclude covers a narrower parent exclude
        if matches_pattern(canonical_child_exclude, parent_exclude):
            return True

    return False


def pattern_covers(parent_pattern: str, child_pattern: str) -> bool:
    """Check if parent pattern covers (is equal to or more general than) child pattern.

    Per v7.18: patterns use leading / for absolute paths.
    Peer wildcard uses /*/ prefix instead of */.

    Args:
        parent_pattern: The parent pattern.
        child_pattern: The child pattern to check.

    Returns:
        True if parent covers child.
    """
    # Exact match
    if parent_pattern == child_pattern:
        return True

    # Universal wildcards cover everything
    if parent_pattern in ("*", "/*/*"):
        return True

    # Normalize entity:// prefix to absolute path
    if parent_pattern.startswith("entity://"):
        parent_pattern = "/" + parent_pattern[len("entity://"):]
    if child_pattern.startswith("entity://"):
        child_pattern = "/" + child_pattern[len("entity://"):]

    # For subtree patterns (ending in /*), check if child is under parent's subtree
    if parent_pattern.endswith("/*"):
        parent_prefix = parent_pattern[:-1]  # Remove trailing *
        # Child must start with parent prefix
        if child_pattern.startswith(parent_prefix):
            return True
        # Child subtree must be under parent subtree
        if child_pattern.endswith("/*"):
            child_prefix = child_pattern[:-1]
            if child_prefix.startswith(parent_prefix):
                return True

    # Handle wildcard in peer position: /*/path/* covers /specificpeer/path/*
    if parent_pattern.startswith("/*/"):
        parent_suffix = parent_pattern[3:]  # Remove /*/ prefix
        # Child: /peer/rest -> extract rest after peer segment
        if child_pattern.startswith("/"):
            child_parts = child_pattern[1:].split("/", 1)
            if len(child_parts) == 2:
                child_path = child_parts[1]
                if pattern_covers(parent_suffix, child_path):
                    return True

    return False


@dataclass
class CaveatResult:
    """Result of caveat check."""

    valid: bool
    error: str | None = None
    #: S-13: the code an unknown caveat key earns. `403 capability_denied` is
    #: the same code a caveat this verifier *does* understand and that fails
    #: produces, which is correct — from the caller's side both say *this
    #: link does not authorize you*, and the distinction (*we could not read
    #: your restriction*) is in the message, not in a new code the status set
    #: does not have.
    error_code: str | None = None


#: The `delegation_caveats` keys this verifier enforces (§5.7). **S-13 reads
#: this set as a whitelist**: a key inside the container that is not here is a
#: restriction we cannot apply, so the link is denied.
#:
#: ⚠ Adding a key here is a claim that this verifier **enforces** it. A key
#: added to stop a deny, without the check beside it, is the fail-open S-13
#: closes, re-created by hand — which is why the set lives next to the
#: function that reads it and not in a types module.
KNOWN_DELEGATION_CAVEATS: frozenset[str] = frozenset({
    "no_delegation",
    "max_delegation_depth",
    "max_delegation_ttl",
})


def _is_uint(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


#: §5.7's declared type per defined caveat (F1). A value failing its test is
#: not understood, so the link is denied (:func:`unreadable_caveat_container`).
_CAVEAT_TYPE_TESTS: dict[str, Any] = {
    "no_delegation": lambda v: isinstance(v, bool),
    "max_delegation_depth": _is_uint,
    "max_delegation_ttl": _is_uint,
}


def check_caveats(
    parent: dict[str, Any],
    child: dict[str, Any],
    depth: int,
    now: int,
    *,
    clamp_origin: bool = True,
) -> CaveatResult:
    """Check parent's delegation_caveats against the delegation.

    V4 §5.7: Delegation caveats is a flat struct with optional fields:
    - no_delegation: bool - if true, cannot delegate further
    - max_delegation_depth: uint - maximum chain depth from this capability
    - max_delegation_ttl: uint - maximum lifetime (ms) for delegated capabilities

    Args:
        parent: Parent capability entity.
        child: Child capability entity.
        depth: Current delegation depth.
        now: Current timestamp in milliseconds.
        clamp_origin: Measure ``max_delegation_ttl`` from
            ``min(created_at, now + S)`` (S-8). ``False`` only in the
            sender's frame (core -A): the bound reads the clock and is the
            target's, so the sender measures ``expires_at - created_at``.

    Returns:
        CaveatResult indicating if caveats are satisfied.
    """
    parent_data = parent.get("data", {})
    child_data = child.get("data", {})

    # V4 §3.6: Field is named "delegation_caveats", not "caveats"
    # V4: It's a flat struct, not an array
    caveats = parent_data.get("delegation_caveats")
    if caveats is None:
        # No caveats - delegation allowed
        return CaveatResult(valid=True)

    # V4 §5.7: no_delegation - if true, cannot delegate further
    if caveats.get("no_delegation") is True:
        return CaveatResult(
            valid=False,
            error="Capability has no_delegation caveat",
        )

    # V4 §5.7: max_delegation_depth - maximum chain depth from this capability
    max_depth = caveats.get("max_delegation_depth")
    if max_depth is not None:
        if depth >= max_depth:
            return CaveatResult(
                valid=False,
                error=f"Delegation depth {depth} exceeds limit {max_depth}",
            )

    # V4 §5.7: max_delegation_ttl - maximum lifetime for delegated capabilities
    max_ttl = caveats.get("max_delegation_ttl")
    if max_ttl is not None:
        child_created = child_data.get("created_at", now)
        child_expires = child_data.get("expires_at")

        if child_expires is None:
            # Under a `max_delegation_ttl` caveat specifically, a link with no
            # `expires_at` is refused (S-8). Outside the caveat it is
            # **accepted** — see the note at the end of this function.
            return CaveatResult(
                valid=False,
                error="Child has infinite TTL but parent limits delegation TTL",
            )

        # S-8: `child_ttl` is measured from `min(created_at, F + S)`, not from
        # the `created_at` the DELEGATOR wrote.
        #
        # ⛔ **This was the defect S-8 names, verbatim.** §5.7's `child_ttl =
        # expires_at − created_at` measures a delegated lifetime against a
        # timestamp the delegate chooses, and nothing refused a future-dated
        # one — so a delegate sets `created_at = expires_at −
        # max_delegation_ttl` and gets **any lifetime it likes**. *"A bound is
        # a bound only if the party it constrains cannot choose the clock it
        # is measured on."*
        #
        # Clamping the measurement origin to `F + S` is what closes it: a
        # future-dated `created_at` buys nothing, because the TTL is then
        # measured from now (plus skew) rather than from the claim. The
        # separate future-dating refusal in `validate_delegation` is the other
        # half, and either alone leaves a gap — this one still measures a
        # *slightly* future stamp correctly, and that one refuses it outright.
        from entity_core.capability.temporal import DEFAULT_SKEW_MS

        # ⚠ **Not at the sender (core -A, which corrects -I §7's table).** A
        # sender whose clock runs behind the target's clamped a forward-dated
        # link the target accepts. The target applies the clamp on arrival,
        # so nothing it refuses gets through by the sender skipping it.
        origin = (
            min(child_created, now + DEFAULT_SKEW_MS) if clamp_origin
            else child_created
        )
        child_ttl = child_expires - origin
        if child_ttl > max_ttl:
            return CaveatResult(
                valid=False,
                error=(
                    f"Child TTL {child_ttl}ms exceeds limit {max_ttl}ms "
                    f"(measured from min(created_at, F+S) = {origin}, S-8)"
                ),
            )

    # S-13's unknown-key check is **not here** — see
    # :func:`unreadable_caveat_container`. This function only runs on a link
    # that HAS a child, so a leaf carrying an unknown caveat would never
    # reach it.
    return CaveatResult(valid=True)


def unreadable_caveat_container(capability_data: dict[str, Any]) -> str | None:
    """S-13: the unknown `delegation_caveats` key(s) on **this** link, if any.

    ⭐ **Separate from `check_caveats`, and the separation is the defect this
    fixes.** The first build put the unknown-key test inside `check_caveats`,
    which the chain walk calls as `check_caveats(parent, child, …)` — so it
    only ever examines a link that **has a child**. A leaf carrying an
    unknown caveat was never looked at, and the leaf is the link a caller
    presents. go measured it: `restriction_unknown_caveat_denied` —
    *"ACCEPTED with status 200 — MUST be denied"*, against a build that had
    the whitelist and ran it in the wrong place.

    The distinction worth keeping: **enforcing** a known caveat is a
    parent→child question (`no_delegation`, `max_delegation_depth`,
    `max_delegation_ttl` all constrain what a parent permits below it), but
    **reading** the container is a property of one link on its own. Two
    questions, two call sites.

    Landed §5.7 said unknown caveat fields *"follow standard open type rules
    (§2.10): preserved on forwarding, **not enforced by peers that do not
    understand them**"* — so a delegator that wrote a restriction the root
    verifier does not implement had issued a link **wider than it wrote**,
    the narrowing collapsed silently at the verifier, and no test at the
    issuer could see it: the issuer's own peer understands the key.

    MUST-ignore is right for **extensibility** and wrong for
    **restriction**, where skipping is widening. The rule is keyed on the
    **container**, never on the field (L-17): a verifier cannot tell whether
    a field it does not know narrows authority, so every key inside
    `delegation_caveats` is a restriction. An allowance goes in a field of
    its own *outside* the container, where MUST-ignore still governs.

    Scope: an unknown caveat key denies the **whole link**, unlike an
    undeclared `constraints` key, which makes one grant entry unreadable and
    is skipped. A caveat binds the link; an entry is one term of a union.
    """
    if not isinstance(capability_data, dict):
        return None
    caveats = capability_data.get("delegation_caveats")
    if caveats is None:
        return None
    # ⛔ **F1 (post-`0.8.3.41` -C, §5.7): a container that is not a map, or a
    # defined caveat not of its declared type, is not understood, and denies
    # the link as an unknown key does.** `check_caveats` read
    # `no_delegation is True`, so `{no_delegation: 1}` delegated — the one
    # reading that widens (go `-30-d` F1-a, `200`). A non-map container was
    # passed over here and raised at `.get` there.
    if not isinstance(caveats, dict):
        return (
            f"delegation_caveats is {type(caveats).__name__}, not a map "
            "(§5.7): a restriction not understood fails closed (§2.10)"
        )
    mistyped = sorted(
        k for k, v in caveats.items()
        if v is not None and k in _CAVEAT_TYPE_TESTS and not _CAVEAT_TYPE_TESTS[k](v)
    )
    if mistyped:
        return (
            "delegation_caveats carries a defined caveat not of its declared "
            f"type: {', '.join(mistyped)} (§5.7: `no_delegation` a boolean, "
            "`max_delegation_depth`/`max_delegation_ttl` a `primitive/uint`)"
        )
    unknown = sorted(set(caveats) - KNOWN_DELEGATION_CAVEATS)
    if not unknown:
        return None
    return (
        f"delegation_caveats carries {len(unknown)} key(s) this verifier does "
        f"not understand: {', '.join(unknown)}. A restriction-bearing "
        "container is fail-closed when not understood (S-13) — ignoring it "
        "would issue a link wider than its delegator wrote"
    )


def validate_delegation(
    child: dict[str, Any],
    parent: dict[str, Any],
    now: int | None = None,
    local_peer_id: str = "",
) -> DelegationResult:
    """Validate a delegation at creation time.

    This is called when creating a delegated capability to ensure
    the delegation is valid before it's created.

    Args:
        child: The child capability being created.
        parent: The parent capability being delegated from.
        now: Current timestamp in milliseconds.
        local_peer_id: Local peer ID for path canonicalization.

    Returns:
        DelegationResult indicating if the delegation is valid.
    """
    import time

    if now is None:
        now = int(time.time() * 1000)

    # V4: Granter of child must be grantee of parent (bytes comparison)
    child_data = child.get("data", {})
    parent_data = parent.get("data", {})

    child_granter = _normalize_hash(child_data.get("granter"))
    parent_grantee = _normalize_hash(parent_data.get("grantee"))

    if not hash_equals(child_granter, parent_grantee):
        return DelegationResult(
            valid=False,
            error=f"Child granter must be parent grantee: child.granter={hash_to_display(child_granter) if child_granter else 'None'}, parent.grantee={hash_to_display(parent_grantee) if parent_grantee else 'None'}",
        )

    # Check attenuation (with per-grant exclude inheritance)
    attenuation_result = is_attenuated(child, parent, local_peer_id)
    if not attenuation_result.valid:
        return DelegationResult(
            valid=False,
            error=f"Attenuation failed: {attenuation_result.error}",
        )

    # Check caveats (depth 0 since this is a direct delegation)
    caveat_result = check_caveats(parent, child, 0, now)
    if not caveat_result.valid:
        return DelegationResult(
            valid=False,
            error=f"Caveat check failed: {caveat_result.error}",
            error_code=caveat_result.error_code,
        )

    return DelegationResult(valid=True)
