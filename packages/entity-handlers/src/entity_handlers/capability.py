"""Capability handler — V7 §6.2 system/capability (v7.62).

Operations:
  - request    : mint a peer-rooted token, validated as subset of BOTH the
                 caller's authenticated cap AND the matched policy entry.
  - delegate   : self-attenuate from a parent the caller directly holds.
                 Parent is identified by ``params.data.parent`` (hash),
                 NOT by the resource target — delegate-request shape.
  - revoke     : universal entry point. Writes a revocation marker at
                 ``system/capability/revocations/{cap_hash_hex}`` and unbinds
                 nothing (landed §6.2).
                 Caller authorization is the standard dispatch check
                 (cap covering ``system/capability:revoke`` on the target);
                 no granter-identity carve-out.
  - configure  : write a policy entry at ``system/capability/policy/{peer_pattern}``.
                 ``peer_pattern`` is one of §6.2's three forms — the canonical
                 peer identity hash hex (**66 chars**, the floor's width: the
                 identity entity is floor-authored unconditionally, §4.5a item
                 1a), a canonical Base58 peer-id, or the literal segment
                 ``default`` (default-for-unknown-peers, §6.2 v7.63 F8:
                 renamed from the prior ``*`` literal so it no longer collides
                 with the glob-pattern role of ``*`` elsewhere) — no
                 partial-prefix patterns. Refusals carry the ruled codes
                 (P-8, 0.8.3.24), never a minted synonym.

Cross-cutting timestamp convention (§6.2): ``expires_at``, ``revoked_at``,
``created_at`` and ttl_ms-derived expiries are wall-clock ms since Unix
epoch set by the handler. Caller-supplied ``revoked_at``/``created_at``
are ignored.

Result envelope shape (§6.2): the ``request`` and ``delegate`` ops carry the
issued token, its signature, and the granter identity entity in ``included``.
For ``delegate``, the full authority chain (parent token + its signature +
its granter identity, recursively to the root) SHOULD ride along to spare
cross-peer verifiers a round-trip GET.
"""

from __future__ import annotations

import time
from typing import Any

from entity_core.capability.checking import grant_readable, unmatchable_scope_pattern
from entity_core.capability.delegation import is_attenuated, mint_within_presented
from entity_core.capability.nonce import draw_nonce
from entity_core.capability.record_lifetime import (
    PolicyMatch,
    match_policy_entry,
)
from entity_core.capability.revocation import write_revocation_marker
from entity_core.crypto.identity import is_canonical_peer_id
from entity_core.handlers.context import HandlerContext, constraint_keys_declared
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_core.utils.ecf import (
    HASH_MALFORMED,
    HASH_UNSUPPORTED,
    hash_form,
    is_zero_hash,
    validate_hash,
)
from entity_handlers._chain_proof import (
    effect_at,
    keep_callers_chain,
    mint_carry_under,
    retain_while_bound,
)
from entity_handlers._common import at_a_callers_request as _at_a_callers_request
from entity_handlers._common import (
    caller_authority_refusal as _caller_authority_refusal,
)
from entity_handlers._common import caller_grants as _caller_grants
from entity_handlers._common import error_response as _error
from entity_handlers._common import params_data as _params_data

CAPABILITY_HANDLER_PATTERN = "system/capability"

REVOCATIONS_ROOT = "system/capability/revocations"
GRANTS_ROOT = "system/capability/grants"
POLICY_ROOT = "system/capability/policy"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _now_ms() -> int:
    return int(time.time() * 1000)


def _cap_hash_hex(cap_hash: bytes) -> str:
    """V7 §3.5 invariant-pointer hex form (66 chars for ECFv1-SHA-256)."""
    return cap_hash.hex()


def _revocation_path_for(cap_hash: bytes) -> str:
    return f"{REVOCATIONS_ROOT}/{_cap_hash_hex(cap_hash)}"


def _policy_path_for(peer_pattern: str) -> str:
    return f"{POLICY_ROOT}/{peer_pattern}"


def _caller_cap_data(ctx: HandlerContext) -> dict[str, Any] | None:
    """Return caller's authenticated cap data dict, or None if absent."""
    cap = ctx.caller_capability
    if not isinstance(cap, dict):
        return None
    if "data" in cap and isinstance(cap["data"], dict):
        return cap["data"]
    return cap


def _grants_subset(child_grants: list[dict[str, Any]],
                   parent_grants: list[dict[str, Any]],
                   local_peer_id: str) -> tuple[bool, str | None]:
    """True iff every child grant is covered by some parent grant.

    Reuses is_attenuated() by wrapping grants in cap-shaped dicts so the
    per-grant exclude-inheritance + scope-subset logic is shared with chain
    validation. Returns (ok, error_message).
    """
    hypothetical_child = {"data": {"grants": child_grants}}
    hypothetical_parent = {"data": {"grants": parent_grants}}
    result = is_attenuated(hypothetical_child, hypothetical_parent, local_peer_id)
    return result.valid, result.error


def presented_frame(ctx: HandlerContext) -> str | None:
    """The presented capability's granter frame (§5.5a), as dispatch resolved it.

    ``None`` from the dispatcher means no capability was presented; an
    in-process context that never ran dispatch has no frame either, and its
    capability is one this peer holds, so the local frame is the
    by-construction one. An unresolvable granter arrives as ``NEVER_MATCH``
    and :func:`mint_within_presented` refuses it.
    """
    return ctx.caller_capability_granter_peer_id or ctx.local_peer_id


def _mint_subset(minted: list[dict[str, Any]],
                 presented: list[dict[str, Any]],
                 ctx: HandlerContext) -> tuple[bool, str | None]:
    """§5.5a surface 4 for this handler's mints; see :func:`mint_within_presented`."""
    result = mint_within_presented(
        minted, presented, ctx.local_peer_id, presented_frame(ctx),
    )
    return result.valid, result.error


def _local_identity_hash(ctx: HandlerContext) -> tuple[bytes | None, Entity | None]:
    """Derive (identity_hash, identity_entity) for the local peer."""
    if ctx.keypair is None:
        return None, None
    identity_entity = create_identity_entity(ctx.keypair)
    return identity_entity.compute_hash(), identity_entity


def _caller_identity_hash(ctx: HandlerContext) -> bytes | None:
    """The cryptographically-verified author of THIS EXECUTE, falling back
    to the connection identity. Matches the writer-resolution pattern in
    continuation.py / role.py."""
    h = getattr(ctx, "author_identity_hash", None)
    if h is not None:
        return h
    return ctx.remote_identity_hash


def _resolve_token_entity(
    ctx: HandlerContext, cap_hash: bytes,
) -> Entity | None:
    """Look up a capability token entity by hash in `included` then content store."""
    included = ctx.included or {}
    raw = included.get(cap_hash)
    if isinstance(raw, dict):
        try:
            return Entity.from_dict(raw)
        except Exception:
            pass
    return ctx.emit_pathway.content_store.get(cap_hash)


def _parse_grants_payload(
    params: dict[str, Any],
) -> tuple[list[dict[str, Any]] | None, int | None, str | None]:
    """Extract (grants, ttl_ms, error) from a request/delegate-request body."""
    data = _params_data(params)
    grants = data.get("grants")
    if not isinstance(grants, list):
        return None, None, "missing or non-array `grants`"
    ttl_ms = data.get("ttl_ms")
    if ttl_ms is not None and (not isinstance(ttl_ms, int) or isinstance(ttl_ms, bool)):
        return None, None, "`ttl_ms` must be an integer when present"
    return grants, ttl_ms, None


def _reject_unmatchable_scope(grants: Any) -> dict[str, Any] | None:
    """§5.4 (0.8.2.21) — refuse a capability carrying an unmatchable pattern.

    **`400 invalid_path`, and a MUST rather than a MAY**, because the two
    readings diverge across a peer boundary: one conformant peer refusing the
    capability and another honouring a grant wider than written are *different
    authorization decisions on the same bytes*.

    This is the **authoring** half of a two-layer rule — the evaluation half
    (an unmatchable ``exclude`` excludes everything) lives in
    ``entity_core.capability.checking``. Two layers, because a single layer
    that author input can make vacuous is not a gate.
    """
    found = unmatchable_scope_pattern(grants)
    if found is None:
        return None
    dimension, side, pattern = found
    return _error(
        400, "invalid_path",
        f"grant `{dimension}.{side}` pattern {pattern!r} canonicalizes to "
        "NEVER_MATCH (§5.4). An unmatchable pattern in an `exclude` carves out "
        "nothing, leaving the grant silently wider than written; in an "
        "`include` it grants nothing. Refused at authoring, which is the only "
        "moment the granter can be told.",
    )


def _peers_form_defect(grant: dict[str, Any]) -> str | None:
    """The `peers` **value-form** defect in ``grant``, or ``None``.

    Narrower than *"`peers` is unreadable"* on purpose: a `peers` that is not a
    map, or whose `include` is not an array, is a **shape** defect and takes
    `invalid_request`. Only a *value* that **decodes** as a peer-id in a form
    §1.5 does not admit is the key-type fact §3.6 rule 1 singles out for
    `unsupported_key_type`.

    ⛔ **A value that does not decode at all is not that fact** (arch `-08-r`
    §3): not Base58, a truncated varint, an empty digest, not a string. §1.2
    keeps `invalid_request` for *"a `peer_id` that does not decode"*, and
    rule 1 gives it *"any other defect"*'s code. This answered
    `unsupported_key_type` for it, pointing the granter at its key type when
    what it sent named no key at all. So one undecodable value anywhere in
    `peers` returns ``None`` here, and the grant takes `invalid_request`.
    """
    from entity_core.crypto.identity import decode_peer_id

    peers_scope = grant.get("peers")
    if not isinstance(peers_scope, dict):
        return None
    found: str | None = None
    for position in ("include", "exclude"):
        entry = peers_scope.get(position)
        if not isinstance(entry, list):
            continue
        for value in entry:
            if value == "*":
                continue
            if isinstance(value, str) and is_canonical_peer_id(value):
                continue
            if not isinstance(value, str):
                return None
            try:
                decode_peer_id(value)
            except Exception:  # noqa: BLE001 — every decode failure is the same verdict
                return None
            if found is None:
                found = f"`peers.{position}` value {value!r}"
    return found


def _reject_unreadable_grants(grants: Any, operation: str) -> dict[str, Any] | None:
    """§3.6 item 1 / P-2 (0.8.3.24) — the MINT-side readability gate.

    *"At mint — `configure`, `request` and `delegate` MUST refuse a request
    whose `grants` is absent or not an array, or carries a grant that is not
    readable: `400 invalid_request`. The test runs **before** the subset bound,
    so `403 scope_exceeds_authority` is reserved for real excess."*

    .. rubric:: The code precedence, which is the subtle half

    *"A grant unreadable **only** because a `peers` value decodes as a peer-id
    in a form §1.5 does not admit is `400 unsupported_key_type`; with any other
    defect present, `400 invalid_request`."*

    So the `peers` value-form refusal keeps §1.5's key-type code **only when it
    is the sole cause**. A grant that is *also* missing `operations` answers
    `invalid_request` — the caller has a structural problem and telling them
    *"unsupported key type"* points at the wrong field.

    ⚠ **Ordering against the subset bound is normative and was free to get
    wrong**: an unreadable grant is trivially not a subset of anything, so a
    seat that bounds first answers `403 scope_exceeds_authority` to a caller
    whose grant was merely malformed, and the two remedies are different
    (*write less* vs *write it correctly*).
    """
    if not isinstance(grants, list):
        return _error(
            400, "invalid_request",
            f"{operation} requires `grants` as an array of grant entries "
            "(§3.6 item 1, 0.8.3.24): absent or non-array holds no grants.",
        )
    for index, grant in enumerate(grants):
        if grant_readable(grant):
            continue
        peers_defect = _peers_form_defect(grant) if isinstance(grant, dict) else None
        # "...only because": re-test the grant with `peers` removed. If it is
        # readable without it, the `peers` value really was the sole cause.
        sole_cause = False
        if peers_defect is not None:
            without_peers = {k: v for k, v in grant.items() if k != "peers"}
            sole_cause = grant_readable(without_peers)
        if sole_cause:
            return _error(
                400, "unsupported_key_type",
                f"grant[{index}] {peers_defect} is not a peer-id: §3.6 rule 2 "
                "admits `*` or a flat peer-id, and §1.5 admits exactly one "
                "`hash_type` per `key_type` with one digest length, so a value "
                "decoding with any other — the SHA-256 form of an Ed25519 key, "
                "for instance — is not a peer-id at all (0.8.3.21, 0.8.3.24). "
                "Refused at the mint, which is the only moment the granter can "
                "be told.",
            )
        return _error(
            400, "invalid_request",
            f"grant[{index}] is not readable (§3.6, §5.2 `grant_readable`, "
            "0.8.3.24): it must be a map with `handlers`, `resources` and "
            "`operations` each present and each a map whose `include` is an "
            "array of text strings; `peers`, if present and not null, likewise "
            "and holding only `*` and peer-ids; `constraints` and `allowances`, "
            "if present and not null, maps. A grant the verifier cannot read "
            "grants nothing, so it is refused here rather than signed — and "
            "this test runs BEFORE the subset bound, which keeps "
            "`403 scope_exceeds_authority` for real excess.",
        )
    return None


#: `expires_at` is a `primitive/uint` on the wire, and every other
#: implementation decodes it into a **64-bit unsigned integer**. Python's ints
#: are arbitrary-precision, so a sum that would overflow elsewhere silently
#: succeeds here and cbor2 encodes it as a **bignum** — a token a uint64 peer
#: cannot decode at all.
_UINT64_MAX = (1 << 64) - 1


def _bounded_expiry(created_at: int, ttl_ms: int) -> int | None:
    """``created_at + ttl_ms`` as a wire-representable expiry, or ``None``.

    **Returns ``None`` when the sum overflows uint64** — §5.6's *"overflow
    contributes no ceiling"*: a term whose ``created_at + ttl_ms`` is not
    representable is treated as **absent**, and MUST NOT wrap, and MUST NOT
    saturate to a representable maximum, because *saturation and absence differ
    in the encoded token*. Carrying the arbitrary-precision sum is a third
    non-conformant form the same rule covers, and it is the one this
    implementation had: `entity-core-go`'s wire probe caught us minting
    ``18446745860712217718`` where go and rust mint no expiry at all.

    The caller must treat ``None`` as *"this term contributes no ceiling"* —
    skip it entirely — rather than as *"expires_at is None"*, or an overflowing
    request would erase a finite ceiling the caller already had.

    .. rubric:: Underflow is deliberately NOT symmetric

    A large negative ``ttl_ms`` also makes the sum unrepresentable, but
    "absent" means **never expires**. Applying the overflow rule in both
    directions would turn a nonsense request into an immortal token — a
    strictly worse outcome than the bug being fixed. An underflowing sum
    therefore clamps to ``0``: representable, already expired, and the
    conservative direction. A ``ttl_ms`` may never widen authority.
    """
    total = created_at + ttl_ms
    if total > _UINT64_MAX:
        return None
    if total < 0:
        return 0
    return total


def _mint_token(
    *,
    keypair: Any,
    granter_hash: bytes,
    grantee_hash: bytes,
    grants: list[dict[str, Any]],
    parent: bytes | None,
    expires_at: int | None,
    now: int,
    algorithm: int | None,
    delegation_caveats: dict[str, Any] | None = None,
) -> tuple[Entity, Entity]:
    """Build and sign a capability token. Returns (token_entity, signature_entity).

    ``algorithm`` is the format the token and its signature are authored
    under (§4.5a item 1): the caller's connection for a root, the parent's
    for a link (§5.5: a chain is one format). ``None`` is the home.
    """
    cap_data: dict[str, Any] = {
        "grants": grants,
        "granter": granter_hash,
        "grantee": grantee_hash,
        "created_at": now,
        # -K §3.4 (Amendments 2–4): the minter chooses the nonce, never the
        # request — nothing below reads one from params.
        "nonce": draw_nonce(),
    }
    if expires_at is not None:
        cap_data["expires_at"] = expires_at
    if parent is not None:
        cap_data["parent"] = parent
    # Core -N rule 4: the depth that remains, when a chain caveat is in force.
    if delegation_caveats is not None:
        cap_data["delegation_caveats"] = delegation_caveats

    token_entity = Entity(
        type="system/capability/token", data=cap_data, hash_algorithm=algorithm,
    )
    sig_entity = create_signature_entity(
        keypair,
        target_hash=token_entity.compute_hash(),
        signer_identity_hash=granter_hash,
        algorithm=algorithm,
    )
    return token_entity, sig_entity


def _bundle_chain(
    ctx: HandlerContext, token_entity: Entity,
) -> dict[bytes, dict[str, Any]]:
    """Walk parent links from `token_entity`, gathering each parent + its
    signature + granter identity into a single envelope-included bundle.

    Per §6.2 result envelope shape: cross-peer dispatch SHOULD include the
    full chain so the verifier doesn't have to GET ancestors. We follow the
    chain through ``included`` then content store; missing links stop the
    walk silently — the response envelope contract is "what is locally
    resolvable", not "guaranteed complete".
    """
    bundle: dict[bytes, dict[str, Any]] = {}
    current = token_entity
    visited: set[bytes] = set()
    while True:
        parent_hash = current.data.get("parent")
        if not isinstance(parent_hash, bytes) or not parent_hash:
            return bundle
        if parent_hash in visited:
            return bundle
        visited.add(parent_hash)
        parent_entity = _resolve_token_entity(ctx, parent_hash)
        if parent_entity is None:
            return bundle
        parent_hash_bytes = parent_entity.compute_hash()
        bundle[parent_hash_bytes] = parent_entity.to_dict()
        # Find signature targeting the parent
        parent_granter = parent_entity.data.get("granter")
        if isinstance(parent_granter, bytes):
            for h, raw in (ctx.included or {}).items():
                if not isinstance(raw, dict):
                    continue
                if raw.get("type") != "system/signature":
                    continue
                rdata = raw.get("data") or {}
                if rdata.get("target") == parent_hash_bytes and rdata.get("signer") == parent_granter:
                    bundle[h] = raw
                    break
            # Find granter identity entity
            granter_identity = (ctx.included or {}).get(parent_granter)
            if isinstance(granter_identity, dict):
                bundle[parent_granter] = granter_identity
            else:
                stored = ctx.emit_pathway.content_store.get(parent_granter)
                if stored is not None:
                    bundle[parent_granter] = stored.to_dict()
        current = parent_entity


def _build_grant_result(
    ctx: HandlerContext,
    token_entity: Entity,
    signature_entity: Entity,
    identity_entity: Entity,
    *,
    bundle_chain: bool = False,
) -> dict[str, Any]:
    """Wrap a freshly minted token as a system/capability/grant response.

    Token + signature + granter identity ride in envelope_included. When
    ``bundle_chain`` is true (delegate path), the full authority chain
    rides along too (§6.2 SHOULD for cross-peer dispatch).
    """
    token_hash = token_entity.compute_hash()
    included: dict[bytes, dict[str, Any]] = {
        token_hash: token_entity.to_dict(),
        signature_entity.compute_hash(): signature_entity.to_dict(),
        identity_entity.compute_hash(): identity_entity.to_dict(),
    }
    if bundle_chain:
        included.update(_bundle_chain(ctx, token_entity))
    return {
        "status": 200,
        "result": {
            "type": "system/capability/grant",
            "data": {"token": token_hash},
        },
        "envelope_included": included,
    }


# ---------------------------------------------------------------------------
# Policy table
# ---------------------------------------------------------------------------

def _peer_hex_for(identity_hash: bytes | None) -> str | None:
    if not isinstance(identity_hash, bytes) or not identity_hash:
        return None
    return identity_hash.hex()


# ⚠ **`_read_policy_entry` is GONE** (F98, revision 15). It read one pattern
# and answered `None` for *absent* and for *dead* alike, which is the
# conflation F98 rules against: its caller then fell through to `default`, so
# a lapsed ceiling was replaced by the baseline's. Reading a policy entry is
# now one shared derivation — `record_lifetime.match_policy_entry` — because
# this tree had three copies of the fall-through and they disagreed about the
# consequence.


# ⚠ **`_exact_policy_entry_names_caller` is GONE** (revision 11). It answered
# *"does an exact-match entry with non-empty grants name this caller"*, which
# was the mint-side half of the seam rule — `default` names no one, and three
# rules turned on that distinction (S-9's retention tier, S-7 rev 10's
# named-key lifetime, §7's seams). All three are withdrawn, and with them the
# last caller of this predicate.


def _resolve_policy_for_caller(
    ctx: HandlerContext,
    caller_id: bytes | None,
    caller_peer_id_base58: str | None = None,
) -> PolicyMatch | None:
    """V7 §6.2 v7.64 dual-form policy resolution.

    Look up the policy entry in order:
      1. Hex form ``system/capability/policy/{caller_peer_hex}`` —
         canonical (V7 §3.5 / §3.6 grantee convention).
      2. Base58 form ``system/capability/policy/{caller_peer_id_base58}``
         — pre-configuration affordance per
         PROPOSAL-V7-POLICY-DUAL-FORM. The operator may have written the
         entry by Base58 PeerID before public_key handoff (typical for
         SHA-256-form peers, or any peer pasted by handle).
      3. Default ``system/capability/policy/default``.

    Hex precedence: if a hex-form entry exists, the Base58 entry is not
    consulted (§2.2). On Base58-form match, an optional SHOULD-tier
    canonicalization (§2.3) may upgrade the entry to hex; we do so when
    the public_key is locally derivable (identity-form PeerIDs) or
    cached in the local tree.

    ⭐ **F98 (revision 15): the result is a MATCH, not an entry.** A dead
    entry — expired, or `parent` revoked or expired — used to read as
    absent here and fall through to `default`, which at this trigger point
    means the operator's lapsed **ceiling** was replaced by the baseline's.
    It now matches and grants nothing, so every non-empty `request` under it
    fails subset-validation. `record_lifetime.match_policy_entry` is the one
    derivation; `PolicyMatch` decides what a dead entry contributes.
    """
    peer_hex = _peer_hex_for(caller_id)
    patterns = [p for p in (peer_hex, caller_peer_id_base58) if p]
    match = match_policy_entry(
        ctx.emit_pathway.entity_tree,
        ctx.emit_pathway.content_store,
        patterns,
    )
    if match is None:
        return None
    if match.pattern == caller_peer_id_base58 and match.pattern != peer_hex:
        _canonicalize_policy_entry(
            ctx,
            base58_pattern=match.pattern,
            hex_pattern=peer_hex,
            entry=match.data,
        )
    return match


def _canonicalize_policy_entry(
    ctx: HandlerContext,
    *,
    base58_pattern: str,
    hex_pattern: str | None,
    entry: dict[str, Any],
) -> None:
    """V7 §6.2 v7.64 §2.3 — SHOULD-tier canonicalization on Base58 match.

    Two independent idempotent operations: write hex (no-op if equal
    already exists), delete base58 (no-op if absent). Self-healing
    under crash / concurrent races.

    No-op when the hex form is unknown (e.g., couldn't be derived) —
    the Base58 entry stays and continues to match on future connects.
    """
    if hex_pattern is None:
        return
    if hex_pattern == base58_pattern:
        return
    try:
        tree = ctx.emit_pathway.entity_tree
        cs = ctx.emit_pathway.content_store
        if tree.get(_policy_path_for(hex_pattern)) is None:
            entry_entity = Entity(
                type="system/capability/policy-entry",
                data={**entry, "peer_pattern": hex_pattern},
            )
            ctx.emit_pathway.emit(
                _policy_path_for(hex_pattern), entry_entity, EmitContext.bootstrap(),
            )
        # ⭐ **The retention moves with the entry** — core C DRAFT 10 item 3c,
        # as go reads it. The configurer's chain is retained under
        # `("capability-policy", <base58 path>)`, and item 3c's ending
        # condition is *"the authority it serves is no longer bound"*: this
        # function is about to unbind the Base58 path, so without the move the
        # canonicalization silently drops the chain of an entry that is still
        # there and still relies on it. **After the hex write, before the
        # removal** — *"the release follows the write."*
        ctx.emit_pathway.retentions.rename(
            effect_at(ctx, "capability-policy", _policy_path_for(base58_pattern)),
            effect_at(ctx, "capability-policy", _policy_path_for(hex_pattern)),
        )
        # Through the pathway, as the hex form was written. ⛔ A bare
        # `entity_tree.remove`: a subscriber saw the hex entry arrive and the
        # Base58 one never leave.
        ctx.emit_pathway.delete(_policy_path_for(base58_pattern), EmitContext.bootstrap())
        _ = (tree, cs)  # storage retains content (deduplication); only tree binding removed
    except Exception:
        # Canonicalization is best-effort — match has already succeeded.
        pass


#: §6.2 / §4.5a item 1a — the hex `peer_pattern`'s width, in characters.
#:
#: ⭐ **This is the FLOOR's width, not the active format's, and go's `U-2` is
#: right about why** (`ROUTING-2026-10-05-a` §3 item 8, sent to arch as
#: *unsure*). §6.2 sizes the hex form to *"the active `content_hash_format`"*,
#: but the value is an **identity** hash, and §4.5a **item 1a** authors the
#: `system/peer` identity entity *"under ECFv1-SHA-256 (`0x00`)
#: unconditionally — on every connection, whatever the active format, and
#: whatever the peer's home format"*, calling itself *"the single exception to
#: §1.2's 'a peer's persistent state is uniformly its home format'"*. §1.2
#: names the same exception, and §6.9a stores the entry at
#: `policy/{self_identity_hash_hex}`. So the pattern is **always** 33 bytes of
#: floor hash = 66 characters, and §6.2's width clause is wrong on a non-floor
#: home rather than merely imprecise.
#:
#: ⛔ **This repo accepted ANY structurally valid content-hash width**, which is
#: wrong under *both* readings: on a SHA-256 home §6.2 wants only the active
#: width (66) and item 1a wants only the floor's (66), and we took 98 as well.
#: The old rationale — *"a SHA-384 home peer's canonical peer hash is 98 hex, so
#: a hardcoded 66 would reject it"* — is the premise item 1a deletes: that
#: peer's identity entity is at the floor too.
_POLICY_HEX_PATTERN_CHARS = 66


class _PatternVerdict:
    """How `configure` must answer a `peer_pattern` (P-8, 0.8.3.24).

    Three outcomes, because §6.2 and §1.5 give this surface **two** refusal
    codes and `invalid_peer_pattern` — which this repo minted — is in neither:

    * ``OK`` — one of the three §6.2 forms.
    * ``UNSUPPORTED_KEY_TYPE`` — it **decodes as a peer-id** in a form §1.5
      does not admit. §1.5: *"as the Base58 form of a policy `peer_pattern` at
      `configure` (§6.2) the refusal is `400 unsupported_key_type`."* A
      key-type fact; the caller's remedy is a different identity string.
    * ``INVALID_REQUEST`` — *"none of the three forms"*. §6.2: *"a partial
      prefix, a value carrying a `/`, the empty string, or a hex string of any
      length other than the active `content_hash_format`'s … **No other code is
      defined for these refusals; an implementation MUST NOT mint one.**"*
    """

    OK = "ok"
    UNSUPPORTED_KEY_TYPE = "unsupported_key_type"
    INVALID_REQUEST = "invalid_request"


#: §1.5's Base58 alphabet. A value carrying anything outside it was never an
#: attempt at the Base58 form, so it cannot be *"a peer-id in a form §1.5 does
#: not admit"* — it is §6.2's *"none of the three forms"*. This is the
#: discriminator between go's `garbage` / `wildcard` cells (`invalid_request`,
#: a `/` and a `*` respectively) and its `sha256_form` cell
#: (`unsupported_key_type`, a clean Base58 peer-id spelled wrong).
_BASE58_ALPHABET = frozenset(
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
)


def classify_peer_pattern(pattern: Any) -> str:
    """§6.2 `peer_pattern` → a :class:`_PatternVerdict` (P-8, 0.8.3.24).

    Resolution order is §6.2's own — *"hex, then Base58, then `default`"* — and
    the refusal **code** is chosen last, from what the value turned out to be.

    .. rubric:: ⛔ `invalid_peer_pattern` is a code in no specification

    It was this handler's answer to all three refusal classes, and P-8 names it
    a synonym of `invalid_request`, which §4.7 forbids minting. go emitted it
    too until `3422235` and tightened its own check to the ruled codes — which
    is why both rust and py saw **3 new reds against a `0F` baseline**: the
    check moved, not the peers (`ROUTING-2026-10-03-b` §2).
    """
    if not isinstance(pattern, str) or not pattern:
        # The empty string is named by §6.2 as a *"none of the three forms"*
        # input. A non-string never had a form at all.
        return _PatternVerdict.INVALID_REQUEST

    # ⭐ **X-7 (proposal POST-0.8.3.24) rules ONE classification order, and
    # these five steps are it, in its numbering:**
    #
    #   1. the literal `default`;
    #   2. `is_canonical_peer_id(p)` → the Base58 form;
    #   3. every character a lowercase hex digit → the hex form if it is `00`
    #      followed by 64 hex digits, otherwise `400 invalid_request`;
    #   4. `decode_peer_id(p)` decodes → `400 unsupported_key_type`;
    #   5. anything else → `400 invalid_request`.
    #
    # ⚠ **This is a re-ordering with no behavioural delta at this seat, and
    # saying so is the point.** We ran hex-then-Base58 (§6.2's old informal
    # *"hex, then Base58, then `default`"*); X-7 puts canonical-peer-id
    # first. The two cannot disagree — X-7's own argument is that no
    # canonical form in §1.5's table is 66 characters long, so step 3 can
    # never shadow step 2 — and every input in the C-17 row set already
    # answered the ruled code here (go measured four `poldf_c17_*` rows
    # against this peer: all PASS). The order is now a `[MUST]`, so the code
    # states the ruled order rather than an equivalent one: *an
    # implementation that agrees on every tested input and is arranged
    # differently is one allocation away from disagreeing.*
    if pattern == "default":
        return _PatternVerdict.OK

    # Step 2 — the Base58 form.
    if is_canonical_peer_id(pattern):
        return _PatternVerdict.OK

    # Step 3 — the hex form. X-1 / U-2: the width is **66, on every home**,
    # because the key is a `system/peer` identity hash and §4.5a item 1a
    # floor-authors identities unconditionally. `validate_hash` is what makes
    # *"`00` followed by 64 hex digits"* a content-hash check rather than a
    # character count.
    is_hex_shaped = all(c in "0123456789abcdef" for c in pattern)
    if is_hex_shaped:
        if len(pattern) != _POLICY_HEX_PATTERN_CHARS:
            return _PatternVerdict.INVALID_REQUEST
        try:
            validate_hash(bytes.fromhex(pattern))
        except ValueError:
            # The right width and not a valid content_hash: still a hex-form
            # attempt, so §6.2's hex clause governs.
            return _PatternVerdict.INVALID_REQUEST
        return _PatternVerdict.OK

    # Steps 4 and 5 — it is not `default`, not a peer-id, and not hex. Which
    # refusal depends on whether it decodes as a peer-id at all.
    if not set(pattern) <= _BASE58_ALPHABET:
        # A `/`, a `*`, an uppercase `O`/`I`, a space: never a Base58 attempt.
        return _PatternVerdict.INVALID_REQUEST
    try:
        import base58

        raw = base58.b58decode(pattern)
    except Exception:
        return _PatternVerdict.INVALID_REQUEST
    if len(raw) < 3:
        # §7.4 — *"if either varint is malformed, or digest is empty: return
        # does-not-decode."* Nothing decoded as a peer-id, so no key-type fact.
        return _PatternVerdict.INVALID_REQUEST
    # It decodes as a `(key_type, hash_type, digest)` triple and
    # `is_canonical_peer_id` has already refused it, so it is a peer-id in a
    # form §1.5 does not admit — go's `sha256_form` cell, and *"or an
    # unallocated key_type"*, which gets the same code because an unknown
    # algorithm is precisely what `unsupported_key_type` says.
    return _PatternVerdict.UNSUPPORTED_KEY_TYPE


def _valid_peer_pattern(pattern: str) -> bool:
    """§6.2 — is ``pattern`` one of the three forms? (the boolean view)

    ONE derivation with :func:`classify_peer_pattern`, which is the function
    `configure` calls: it needs the refusal **code**, and a second
    correct-looking copy of the form rules is how this file's `peer_pattern`
    surface drifted from §1.5 for a whole release line. Kept as a predicate
    because callers that only ask *"is this a pattern"* read better for it.
    """
    return classify_peer_pattern(pattern) == _PatternVerdict.OK


# ---------------------------------------------------------------------------
# request
# ---------------------------------------------------------------------------

async def _handle_request(
    params: dict[str, Any], ctx: HandlerContext,
) -> dict[str, Any]:
    """V7 §6.2 (v7.62): mint a peer-rooted token validated against BOTH
    ceilings — the caller's authenticated cap AND the matched policy entry.

    Pure-attenuation flow (no policy entry) works by skipping the policy
    ceiling. Failures from either bound surface as
    ``403 scope_exceeds_authority``.
    """
    grants, ttl_ms, err = _parse_grants_payload(params)
    if err is not None:
        return _error(400, "invalid_request", err)
    unmatchable = _reject_unmatchable_scope(grants)
    if unmatchable is not None:
        return unmatchable
    # §3.6 item 1 / P-2 (0.8.3.24) — readability BEFORE the subset bound
    # below, so `403 scope_exceeds_authority` stays reserved for real excess.
    # Subsumes the `.21` `peers`-only gate this call used to make: `peers` is
    # now one dimension of `grant_readable`, and P-2 adds the code precedence
    # (`unsupported_key_type` only when the `peers` value is the SOLE cause).
    unreadable = _reject_unreadable_grants(grants, "mint")
    if unreadable is not None:
        return unreadable

    caller_cap = _caller_cap_data(ctx)
    if caller_cap is None:
        return _error(403, "scope_exceeds_authority",
                      "request requires an authenticated caller capability")
    caller_grants = caller_cap.get("grants")
    if not isinstance(caller_grants, list):
        return _error(403, "scope_exceeds_authority",
                      "caller capability has no grants")

    # ⭐ **Core `-N` rule 4 (§6.2 `request` step 2a): the mint is judged as a
    # delegation from the presented capability, BEFORE scope.**
    # `check_delegation_caveats` runs for every link of the presented chain
    # with the minted token in the child's place: `no_delegation`, an
    # exhausted `max_delegation_depth` or a caveat not understood refuses it
    # `403 capability_denied`, and otherwise the token carries the depth that
    # remains and lives within the least `max_delegation_ttl` (below).
    #
    # ⛔ **Before this, `no_delegation` bound §5.5 links only.** The floor
    # grants `system/capability:request` to every connecting peer, so a
    # holder whose leaf forbade delegation asked the peer for a caveat-free
    # root and delegated from that (G-09g-3, arch G-09f2-3). `now` is read
    # here, once: it is the token's `created_at` and the origin of the ttl.
    now = _now_ms()
    carry = mint_carry_under(ctx, None, now)
    if carry.denied is not None and grants:
        return _error(403, "capability_denied", carry.denied)

    # Ceiling 1: caller's presented cap (attenuation floor), each side in its
    # own frame — §5.5a surface 4 (X-12, E5). This read both sides locally,
    # so a foreign leaf `data/*` (X's namespace) covered a mint of OUR
    # `data/*`, and the in-scope `/{X}/data/sub/*` was refused.
    ok, sub_err = _mint_subset(grants, caller_grants, ctx)
    if not ok:
        return _error(403, "scope_exceeds_authority",
                      f"request exceeds caller authority: {sub_err}")

    # Ceiling 2: policy entry (per-peer operator-set bound), if present.
    caller_id = _caller_identity_hash(ctx)
    policy_entry = _resolve_policy_for_caller(
        ctx, caller_id, caller_peer_id_base58=ctx.remote_peer_id,
    )
    if policy_entry is not None:
        # Core `-F` F12: an entry whose `grants` is not an array matches DEAD
        # (`match_policy_entry`), so it lands in the F98 arm below and is
        # refused as every other dead entry is — it answered `500` here.
        # F98: a dead entry's contribution is `[]`, so the subset check
        # below refuses every non-empty request under it. That is the
        # withdrawal form's behaviour at this trigger point, reached by the
        # entry *matching* rather than by falling through to `default`.
        ok, sub_err = _grants_subset(
            grants, policy_entry.grants, ctx.local_peer_id,
        )
        if not ok:
            return _error(403, "scope_exceeds_authority",
                          f"request exceeds policy entry: {sub_err}")

    # ⚠ **The mint-side seam clause that stood here is GONE** (revision 11).
    # `request` mints a root, so reading (c) needed a clause here as well as
    # at dispatch — a stranger could otherwise ask the peer for a root naming
    # `system/validate/clock` and be minted one, because on an open-access
    # posture that scope *is* an attenuation of `*`. rust found it, all three
    # seats built it, and the proposal withdrew the entire restriction the
    # next morning: *"a token grants what it grants."* The two ceilings above
    # — the caller's capability and the policy entry — are the whole bound on
    # what this operation mints.

    granter_hash, identity_entity = _local_identity_hash(ctx)
    if granter_hash is None or identity_entity is None:
        return _error(500, "internal_error",
                      "capability:request requires peer keypair")
    if caller_id is None:
        return _error(403, "scope_exceeds_authority",
                      "caller identity unavailable; cannot mint a token")

    caller_expires = caller_cap.get("expires_at")
    expires_at: int | None = None
    if isinstance(caller_expires, int):
        expires_at = caller_expires
    # Policy entry ttl_ms further constrains lifetime (if present).
    if policy_entry is not None:
        policy_ttl = policy_entry.ttl_ms
        if policy_ttl is not None:
            policy_expiry = _bounded_expiry(now, policy_ttl)
            if policy_expiry is not None:
                expires_at = policy_expiry if expires_at is None else min(expires_at, policy_expiry)
        # §6.2: *"A mint under a LIVE entry gives its token an `expires_at`
        # no later than the entry's."* `expires_at_cap` is `None` for a dead
        # entry, which is C-9's ruling and not an oversight: capping on a
        # past `expires_at` would mint a token born expired, making a named
        # identity's floor worse than a stranger's.
        entry_cap = policy_entry.expires_at_cap
        if entry_cap is not None:
            expires_at = entry_cap if expires_at is None else min(expires_at, entry_cap)
    if ttl_ms is not None:
        # None = unrepresentable = contributes no ceiling (§5.6). Skipping the
        # term is the whole rule: assigning it would either mint an
        # undecodable expiry or erase a finite ceiling the caller already had.
        req_expiry = _bounded_expiry(now, ttl_ms)
        if req_expiry is not None:
            expires_at = req_expiry if expires_at is None else min(expires_at, req_expiry)
    # -N rule 4, step 4's fourth `MIN_DEFINED` term: within the least
    # `max_delegation_ttl` in force — clamped, never refused (§2 item 5).
    expires_at = carry.clamp_expiry(now, expires_at)

    # ⭐ **Rule 2's born-empty refusal binds `request` too** (core `-A` R8):
    # *"`request` is a mint, and §6.2 rule 2 binds it too"* — `403
    # capability_expired`, nothing stored. *"A peer never stores a grant that
    # is already empty"*, and `request` mints a root this peer signs and keeps
    # the issuance record of, so an empty one is exactly a stored empty grant.
    #
    # ⛔ **This refusal was withdrawn from here once**, reading *Mints at a
    # caller's request*'s *"and this paragraph says it of every other mint"*
    # as exempting `request`, and four CAP-6 rows held the born-empty mint.
    # R8 rules that sentence the other way. §5.6's *"`ttl_ms == 0` means
    # expire immediately, not 'no bound'"* stands: `0` is a defined bound, and
    # the bound it defines is empty.
    if expires_at is not None and expires_at <= now:
        return _error(
            403, "capability_expired",
            f"the token would expire at {expires_at}, not later than its "
            f"created_at {now} — an empty interval (§6.2 Mints at a caller's "
            f"request, rule 2; core -A R8); nothing is stored",
        )

    token, signature = _mint_token(
        keypair=ctx.keypair,
        granter_hash=granter_hash,
        grantee_hash=caller_id,
        grants=grants,
        parent=None,
        expires_at=expires_at,
        now=now,
        # A root rides back to the caller: the connection's format.
        algorithm=ctx.active_hash_format,
        # -N rule 4: *"It carries the `delegation_caveats` rule 4 gives it."*
        delegation_caveats=carry.caveats(),
    )
    # -K §6.2 `request` step 4: *"The handler writes the token's issuance
    # record (§5.1) before it returns it."* A failed write delivers nothing.
    from entity_core.capability.issuance import IssuanceRecordError, record_issuance

    try:
        record_issuance(ctx.emit_pathway, token)
    except IssuanceRecordError as exc:
        return _error(exc.status, exc.code, str(exc))
    return _build_grant_result(ctx, token, signature, identity_entity)


# ---------------------------------------------------------------------------
# delegate
# ---------------------------------------------------------------------------

async def _handle_delegate(
    params: dict[str, Any], ctx: HandlerContext,
) -> dict[str, Any]:
    """V7 §6.2 (v7.63): self-attenuation only, same-peer-only for v1.

    Parent is identified by ``params.data.parent`` (hash). Grantee = caller's
    authenticated identity. Granter = local peer (peer-issued, same as
    ``request``); because v1 enforces ``caller == local_peer``, the local
    keypair IS the caller's keypair, so §5.5 chain verification passes.

    Cross-peer ``delegate`` is rejected with ``501 unsupported_operation``:
    no v1 wire shape encodes how the remote caller signs the minted child
    (V7 §3.6 ``grantee=caller`` + §5.5 ``granter signs``). Cross-peer
    self-attenuation is performed client-side instead.

    The result envelope SHOULD carry the full authority chain bundle so
    cross-peer verifiers don't have to GET ancestors.
    """
    # F1 (V7 §6.2 v7.63): same-peer-only. The EXECUTE author must be the
    # local peer; otherwise the v1 mint shape cannot produce a valid child.
    if ctx.remote_peer_id != ctx.local_peer_id:
        return _error(
            501, "unsupported_operation",
            "delegate is same-peer-only in v1; cross-peer self-attenuation "
            "is performed client-side (construct + sign child cap locally)",
        )

    grants, ttl_ms, err = _parse_grants_payload(params)
    if err is not None:
        return _error(400, "invalid_request", err)
    unmatchable = _reject_unmatchable_scope(grants)
    if unmatchable is not None:
        return unmatchable
    # §3.6 item 1 / P-2 (0.8.3.24) — readability BEFORE the subset bound
    # below, so `403 scope_exceeds_authority` stays reserved for real excess.
    # Subsumes the `.21` `peers`-only gate this call used to make: `peers` is
    # now one dimension of `grant_readable`, and P-2 adds the code precedence
    # (`unsupported_key_type` only when the `peers` value is the SOLE cause).
    unreadable = _reject_unreadable_grants(grants, "mint")
    if unreadable is not None:
        return unreadable

    data = _params_data(params)
    parent_hash = data.get("parent")
    if not isinstance(parent_hash, bytes) or not parent_hash:
        return _error(400, "invalid_request",
                      "delegate requires `parent` (hash bytes of the parent token)")

    parent_entity = _resolve_token_entity(ctx, parent_hash)
    if parent_entity is None:
        return _error(404, "parent_not_found",
                      "parent capability token entity not found in included or content store")
    if parent_entity.type != "system/capability/token":
        return _error(400, "parent_not_a_token",
                      f"resolved entity is not a capability token ({parent_entity.type})")

    parent_data = parent_entity.data
    parent_grants = parent_data.get("grants")
    if not isinstance(parent_grants, list):
        return _error(400, "parent_malformed", "parent token has no grants")

    caller_id = _caller_identity_hash(ctx)
    if caller_id is None:
        return _error(403, "scope_exceeds_authority",
                      "caller identity unavailable; cannot delegate")
    parent_grantee = parent_data.get("grantee")
    if parent_grantee != caller_id:
        return _error(403, "scope_exceeds_authority",
                      "caller is not the grantee of the parent capability")

    ok, sub_err = _grants_subset(grants, parent_grants, ctx.local_peer_id)
    if not ok:
        return _error(403, "scope_exceeds_authority",
                      f"requested grants exceed parent authority: {sub_err}")

    granter_hash, identity_entity = _local_identity_hash(ctx)
    if granter_hash is None or identity_entity is None:
        return _error(500, "internal_error",
                      "capability:delegate requires peer keypair")

    now = _now_ms()
    parent_expires = parent_data.get("expires_at")
    expires_at: int | None = parent_expires if isinstance(parent_expires, int) else None
    if ttl_ms is not None:
        # Same rule as mint (§5.6): unrepresentable contributes no ceiling, so
        # a delegate with an overflowing ttl inherits the parent's expiry
        # unchanged rather than widening past it.
        req_expiry = _bounded_expiry(now, ttl_ms)
        if req_expiry is not None:
            expires_at = req_expiry if expires_at is None else min(expires_at, req_expiry)

    # ⭐ **Rule 2 binds `delegate` as every other mint** (§6.2, confirmed in
    # arch `-06-q`): a child whose `expires_at` is not later than its
    # `created_at` — `ttl_ms: 0`, or a parent already past its end — is `403
    # capability_expired`, and no child is minted. ⛔ This minted it.
    if expires_at is not None and expires_at <= now:
        return _error(
            403, "capability_expired",
            f"the delegated token would expire at {expires_at}, not later "
            f"than its created_at {now} — an empty interval (§6.2 Mints at a "
            f"caller's request, rule 2; core -A R8); nothing is minted",
        )

    token, signature = _mint_token(
        keypair=ctx.keypair,
        granter_hash=granter_hash,
        grantee_hash=caller_id,
        grants=grants,
        parent=parent_hash,
        expires_at=expires_at,
        now=now,
        # A link takes its parent's format, so the chain stays one (§5.5).
        # A parent outside the connection's format is §4.5a item 5's case,
        # which this does not decide (G-22d-3, routed).
        algorithm=bytes(parent_hash)[0],
    )
    return _build_grant_result(
        ctx, token, signature, identity_entity, bundle_chain=True,
    )


# ---------------------------------------------------------------------------
# revoke (universal entry point)
# ---------------------------------------------------------------------------

async def _handle_revoke(
    params: dict[str, Any], ctx: HandlerContext,
) -> dict[str, Any]:
    """V7 §6.2 (v7.62): universal revoke.

    Writes the marker at ``system/capability/revocations/{hex(target)}``
    and unbinds nothing (landed §6.2): the marker is the only revocation
    authority, and a storage path is an index.

    Authorization is the standard dispatch check on
    ``system/capability:revoke`` — no granter-identity carve-out — **plus the
    resource check below**, which the dispatcher cannot run for us.
    """
    data = _params_data(params)
    token_hash = data.get("token")
    # ⭐ **G-09b-5: `token` is `params.data`, the handler's to judge, so its
    # faults are `400 invalid_params`** — §4.11 *How deep member types goes*:
    # member types *"stops at `params.data`, whose type is the operation's
    # `input_type` and is the handler's to judge (`400 invalid_params`)"*.
    # A hash that does not decode (an empty byte string, a format code with
    # no digest) or is the wrong width for a format this peer runs is
    # `invalid_params`; one under a format this peer does not run is `400
    # unsupported_content_hash_format`; malformed wins — the same judgement
    # `put`'s `expected_hash` grammar comment spells out (§4.11, §1.2).
    #
    # ⛔ This answered `400 invalid_request` for all of it, and read ANY run
    # of zero bytes as the zero hash — `h''`, `h'00'`, 32 and 34 zero bytes
    # (go `capability.revoke_token_other_zero_spellings_400_invalid_params`).
    # §1.2: *"No other byte string is the zero hash"*.
    #
    # ⚠ **`ZERO_HASH` itself is `400 invalid_params` too**, aligned with go's
    # `handleRevoke` (`rr.Token.IsZero()`). It is recognized by value before
    # any format test (§1.2). Whether §6.2 means it to be refused at `revoke`
    # at all is an open question at arch; nothing more is decided here.
    #
    # **Ahead of the path check below, which is the order §6.2 gives
    # `configure`** (*"A pattern that classification refuses names no path,
    # and it is the caller's own bytes, so §5.2 puts it before authority"*):
    # the marker path is `revocations/{hex(params.token)}`, so a token that
    # does not decode names no marker to authorize.
    if not isinstance(token_hash, (bytes, bytearray)):
        return _error(400, "invalid_params",
                      "revoke requires `token` (hash bytes of the target capability)")
    token_hash = bytes(token_hash)
    if is_zero_hash(token_hash):
        return _error(400, "invalid_params",
                      "revoke-request.token is ZERO_HASH (§1.2), which names no token")
    form = hash_form(token_hash)
    if form == HASH_MALFORMED:
        return _error(400, "invalid_params",
                      "revoke-request.token is not a well-formed system/hash: it "
                      "does not decode, or its length does not match its format")
    if form == HASH_UNSUPPORTED:
        return _error(400, "unsupported_content_hash_format",
                      "revoke-request.token is under a content-hash format this "
                      "peer does not run (§1.2)")

    # ⭐ **S-7 (revision 13), K-23 — `revoke`'s resource is the MARKER IT
    # WRITES**, so a grant's `resources` bound what it may revoke exactly as
    # they bound every other write.
    #
    # > *"**`revoke`'s resource is the marker it writes**,
    # > `system/capability/revocations/{hex(target)}`, so a grant's
    # > `resources` bound what it may revoke as they bound every other write.
    # > **The refusal code is `403 capability_denied`**, the dispatch check's,
    # > replacing `scope_exceeds_authority`, which is the code for a mint that
    # > exceeds its caller."*
    #
    # ⛔ **Checked HERE and not by the dispatcher, and that is the whole
    # reason this was missed.** The target is in `params`, so an EXECUTE
    # carrying no `resource` presents the dispatcher with nothing to check —
    # go hit the same thing and said so in one line: *"the target is in
    # `params`, so dispatch never saw a resource."* A reviewer reading the
    # dispatch path finds a resource check that looks complete and is simply
    # never reached for this operation.
    #
    # ⚠ **The local suite could not see this and the cohort gate could.**
    # `security.revocation_resource_not_covering_marker_denied` drives a
    # grant covering `system/capability:revoke` whose resources are
    # `app/only/*` and wants `403`; this peer answered **`200`** and bound
    # the marker. Our own revoke rows all grant `revoke` with resources that
    # happen to cover `system/capability/*`, so every one of them passed
    # through a check that did not exist.
    #
    # ⛔ **And it ran only `if caller_cap is not None`**, so a context with no
    # caller capability — an in-process caller that built its own — wrote the
    # marker unchecked. §6.2: *"The caller MUST hold a cap covering
    # `system/capability:revoke`"*; no capability covers nothing.
    #
    # ⚠ **Not `ctx.check_caller_permission`**, which would also apply §6.8
    # row 1's ceiling: this handler declares an empty own grant and no
    # `max_scope` (`builtin_scopes`), so its serve bound admits nothing and
    # every revoke would refuse — `system/identity`'s companion item 45 in
    # this handler. Declaring its serve bound is its own change.
    from entity_core.capability.checking import check_path_permission

    # ⭐ **The peer's own `revoke` passes** — core -C Amendment 6 row 63
    # (SA-PY-154, ruled): *"A dispatch that is the peer's own act (§5.2) is
    # not a null capability, and passes this check."* §6.2: the peer's own
    # acts *"are an explicit state of the dispatch, never a null capability"*;
    # §6.8 row 3: a peer-root dispatch is judged by *"no check"*. This refused
    # it `403` while `configure` admitted it — two readings of one sentence.
    # By ORIGIN, never by absence: an empty capability not marked the peer's
    # own still refuses `403 capability_denied` below (§5.2 (c)).
    marker_path = _revocation_path_for(token_hash)
    caller_cap = _caller_cap_data(ctx)
    if not ctx.peer_own_act() and (caller_cap is None or not check_path_permission(
        caller_cap,
        operation="revoke",
        path=marker_path,
        local_peer_id=ctx.local_peer_id,
        handler_pattern=CAPABILITY_HANDLER_PATTERN,
        granter_peer_id=ctx.caller_capability_granter_peer_id,
        # §5.6 `[MUST]`: *"the skip is in every function that decides from a
        # grant entry for a handler"*. ⛔ Omitted, `None` read every entry,
        # so one carrying a constraint `system/capability` does not declare
        # covered the marker and the revoke answered 200 (arch -08-r §3).
        declared_constraint_keys=constraint_keys_declared(ctx, CAPABILITY_HANDLER_PATTERN),
    )):
        return _error(
            403, "capability_denied",
            f"the caller's capability does not cover {marker_path}, the "
            "marker this revoke would write (S-7, K-23): a grant's "
            "`resources` bound what it may revoke as they bound every "
            "other write",
        )

    # The target SHOULD resolve so we can produce a sensible marker, but a
    # wire-only target hash with no resolvable entity is still legitimate
    # if the caller knows the hash — the marker functions as a tombstone
    # regardless.
    target_entity = _resolve_token_entity(ctx, token_hash)
    if target_entity is not None and target_entity.type != "system/capability/token":
        return _error(400, "target_not_a_token",
                      f"resolved entity is not a capability token ({target_entity.type})")

    ep = ctx.emit_pathway
    emit_ctx = EmitContext.bootstrap()
    now = _now_ms()
    reason = data.get("reason")

    # ⚠ **Three mechanisms stood here and revisions 12/13 delete all three.**
    #
    # * **`404 target_unresolved`** — a revoke whose target did not resolve
    #   here to a chain rooted at this peer was refused, so the revoker
    #   learned at once that nothing was recorded. Revision 9 had cached it
    #   and answered `200 cached: true`; we filed that as fail-open
    #   (`SA-PY-82`) and revision 10 withdrew the cache. **Revision 12
    #   withdraws the refusal too**: a bare-hash revoke of an unknown link is
    #   `200` with a marker that carries no `expires_at`.
    # * **The withdrawal branch** — a multi-granter constituent removing its
    #   own signature, written as its own type at its own path because a
    #   withdrawal takes one signature off a count and never revokes the
    #   token. Deleted with case (b) and withdrawals.
    # * **The marker's `expires_at`** (revision 13) — the earliest expiry on
    #   the target's chain, so a marker never outlived what it cancelled.
    #   §0.4: *"discarding a marker when the chain it cancels expires revives
    #   that chain if the clock is set back. A marker is a write `revoke`'s
    #   authority caused, and it is kept, as landed."* And with nothing
    #   discarded, nothing needs a lifetime.
    #
    # A revocation **is never refused for want of a budget.** There is no
    # `429` on this path and no counter to exceed; a revoke falls under
    # §4.10's ordinary bounds like any other write.

    # **A repeat answers the record already bound** (rev 7 G-3). A repeat is
    # idempotent rather than claiming to have written something it did not.
    #
    # ⚠ **Not "the subtree is grow-only" any more** — revisions 12/14 delete
    # that reservation and A-52 makes unbinding a marker a stated way to
    # restore what it revoked. A rebind is an ordinary write; this arm is
    # about not re-emitting an identical record, not about refusing one.
    if _bound_record(ctx, marker_path) is not None:
        return _revoked_status(token_hash)

    # ⛔ **Landed §6.2: "It unbinds nothing: a storage path is an index, and
    # a missing or rebound path is evidence of nothing."** This removed the
    # cap's storage path before writing the marker, "for defense in depth",
    # long after S-7 made the path revoke nothing by itself. What it did do
    # was destroy the index an operator lists to find what they issued, and
    # leave a marker unbind (A-52) restoring a token whose entry was gone.
    # Go `ROUTING-2026-11-14-d` item 1; no validator row witnesses it, so
    # `test_revoke_writes_the_marker_and_unbinds_nothing` is the evidence.

    # ⚠ **No `revoked_by`** (revision 12). S-7 rev 8 (R-h) made it required —
    # *"this peer is the revoker of what it revokes on its own decision"* —
    # because case (b) made *who wrote this marker* a real question: a marker
    # could be written by a granter upstream of the target and not only by
    # the root's own operator. Case (b) is gone, so `revoke` is authorized by
    # a capability at this peer like any other write and the field answers a
    # question nobody can now ask.
    write_revocation_marker(
        ep, token_hash, emit_ctx=emit_ctx, revoked_at=now,
        reason=reason if isinstance(reason, str) else None,
    )

    return _revoked_status(token_hash)


def _revoked_status(token_hash: bytes) -> dict[str, Any]:
    """``200`` with landed §6.2's `system/protocol/status`.

    ⚠ **This was a `system/capability/revoke-result`** carrying `{path,
    record}` plus the record itself in `envelope_included` (rev 7 G-3), so a
    caller could read *which* record a revoke wrote and when it could be
    discarded. It existed because the peer decided which record a revoke
    produced — a marker or a withdrawal, case (a) or case (b) — and *"the
    caller cannot otherwise learn either"*: a case-(b) revoker typically
    holds no read on `system/capability/`.

    **Revision 12 deletes the type with case (b) and withdrawals.** There is
    one record a revoke can write again, the caller is authorized at this
    peer and can read it, and landed §3.6 types `revoke`'s input and nothing
    it returns.
    """
    return {
        "status": 200,
        "result": {
            "type": "system/protocol/status",
            "data": {"status": "revoked", "token": token_hash},
        },
    }


def _bound_record(ctx: HandlerContext, path: str) -> Entity | None:
    """The entity bound at ``path``, or ``None``.

    Two steps, because the tree maps a path to a **hash** and the entity
    lives in the content store. A one-step read here returns a hash that is
    not an entity and reads as *"nothing bound"*.
    """
    bound = ctx.emit_pathway.entity_tree.get(path)
    if not isinstance(bound, (bytes, bytearray)) or not bound:
        return None
    return ctx.emit_pathway.content_store.get(bytes(bound))


# ⚠ **Three helpers stood here and are GONE** (revisions 12/13):
# `_refuse_unresolvable_revoke` (the `404 target_unresolved` body),
# `_write_withdrawal` (a constituent's withdrawal of its own signature, at
# `system/capability/withdrawals/{hex(token)}/{hex(signer)}`) and
# `_chain_expiry_for` (the earliest `expires_at` on a target's chain, which
# a marker copied so it never outlived what it cancelled). Each served a
# mechanism the proposal withdrew; see `revoke`'s body for which and why.


# ---------------------------------------------------------------------------
# configure
# ---------------------------------------------------------------------------

async def _handle_configure(
    params: dict[str, Any], ctx: HandlerContext,
) -> dict[str, Any]:
    """§6.2: write a policy entry at ``system/capability/policy/{peer_pattern}``.

    ``peer_pattern`` is one of §6.2's **three forms** — the canonical
    identity-hash hex (**66 characters**: the identity entity is floor-authored
    unconditionally, §4.5a item 1a), a canonical Base58 peer-id (the
    pre-contact affordance, §6.2 / CAP-7), or the literal segment ``default``.

    Two refusal codes, chosen by what the value turned out to be (P-8,
    0.8.3.24) — `400 unsupported_key_type` when it decodes as a peer-id in a
    form §1.5 does not admit, `400 invalid_request` when it is none of the
    three forms. See :func:`classify_peer_pattern`.

    Then §3.6 item 1: the `grants` must be readable, **before** any bound.
    """
    data = _params_data(params)
    peer_pattern = data.get("peer_pattern")

    # §6.2 / §1.5 P-8 (0.8.3.24) — the refusal CODE is chosen by what the value
    # turned out to be, and `invalid_peer_pattern` is in no specification.
    verdict = classify_peer_pattern(peer_pattern)
    if verdict == _PatternVerdict.UNSUPPORTED_KEY_TYPE:
        return _error(
            400, "unsupported_key_type",
            f"peer_pattern {peer_pattern!r} decodes as a peer-id in a form "
            "§1.5 does not admit — §1.5 allocates exactly one `hash_type` per "
            "`key_type` with one digest length, so the SHA-256 spelling of an "
            "Ed25519 key (or an unallocated `key_type`) names no peer "
            "(0.8.3.21, 0.8.3.24). The remedy is a different identity string, "
            "which is why this is a key-type refusal and not a shape one.",
        )
    if verdict == _PatternVerdict.INVALID_REQUEST:
        return _error(
            400, "invalid_request",
            "peer_pattern must be one of §6.2's three forms: the canonical "
            f"identity-hash hex ({_POLICY_HEX_PATTERN_CHARS} characters — the "
            "identity entity is floor-authored unconditionally, §4.5a item "
            "1a), a canonical Base58 peer-id, or the literal 'default'. A "
            "partial prefix, a value carrying a `/`, a wildcard, the empty "
            "string and a hex string of another length are none of them, and "
            "§6.2 defines no other code for these refusals (0.8.3.24).",
        )

    grants = data.get("grants")
    if not isinstance(grants, list):
        return _error(400, "invalid_request",
                      "configure requires `grants` (array of grant entries)")

    # §3.6 item 1 / P-2 (0.8.3.24) — **`configure` had no readability check at
    # all.** go reports its own `configure` the same way, and keystone's §5
    # found all five of their peers storing ill-typed grants
    # (`ROUTING-2026-10-05-a` §3 item 4). The cost is specific: *"an unreadable
    # stored policy is a ceiling every later mint is bounded by."* A policy
    # entry is consulted at every authenticate-response (§6.9a.2), so an
    # unreadable grant written here silently bounds the authority of every
    # connection that matches the pattern — and nothing on the wire says so.
    if (refusal := _reject_unreadable_grants(grants, "configure")) is not None:
        return refusal

    # ⭐ **S-15 (revision 14) — the entry is bounded by the caller, in scope,
    # time and revocation.**
    #
    # `configure` wrote a policy entry with **no bound at all**: a caller
    # holding `system/capability:configure` could write an entry granting
    # anything to anyone, and a policy entry is consulted at every
    # authenticate-response. That is the confused deputy with a longer reach
    # than `register`'s — *"write authority over
    # `system/capability/policy/` is authority over everything an entry
    # there can grant"*, which §6.2 now says in terms and asks operators to
    # *"grant as you would grant administration"*.
    #
    # ⚠ **Rule 1's subset is read in the GRANTER's frame** (§6.3, revision
    # 13), like `register`'s and `request`'s.
    # ⚠ **A configure with no presented capability is the peer's own act**,
    # which S-15 exempts — *"startup, local configuration … are not at a
    # caller's request"*, and seeding a `seed-policy` at bootstrap is exactly
    # local configuration. `system/capability` is not bootstrap-reachable, so
    # a wire caller always presented one; see the same note at
    # `handlers._handle_register`.
    # ⛔ **Absent, not undecodable** (go `-20-c` §3 item 4): a present
    # capability with no `grants` list refuses. It read as local
    # configuration, which wrote the entry with no bound at all.
    caller_cap = _caller_cap_data(ctx) or {}
    at_a_callers_request = _at_a_callers_request(ctx)
    caller_grants = _caller_grants(ctx)
    refusal = _caller_authority_refusal(ctx, "a `configure` at a caller's request")
    if refusal is not None:
        return refusal
    if at_a_callers_request:
        # ⛔ **F2 (post-`0.8.3.41` -C, §6.2 `[MUST]`): `configure` is
        # authorized on the path it writes**, `policy/{peer_pattern}` as
        # written, whatever `EXECUTE.resource` carries. Nothing tied a
        # configurer to an entry: a caller holding `configure` for `policy/X`
        # wrote `policy/Y` (go `-30-d` F2-b, `200`), `default` and the
        # owner's entry included, and `grants: []` withdrew that peer's
        # policy. After classification's 400s (a refused pattern names no
        # path), before rule 1's `scope_exceeds_authority`. The same test
        # `revoke` runs on its marker.
        from entity_core.capability.checking import check_path_permission

        policy_path = _policy_path_for(peer_pattern)
        if not check_path_permission(
            caller_cap,
            operation="configure",
            path=policy_path,
            local_peer_id=ctx.local_peer_id,
            handler_pattern=CAPABILITY_HANDLER_PATTERN,
            granter_peer_id=ctx.caller_capability_granter_peer_id,
            # §5.6's skip, as at `revoke` — the same omission.
            declared_constraint_keys=constraint_keys_declared(ctx, CAPABILITY_HANDLER_PATTERN),
        ):
            return _error(
                403, "capability_denied",
                f"the caller's capability does not cover {policy_path}, the "
                "policy entry this configure would write (§6.2)",
            )
        # ⭐ **Core `-N` rule 4 — `configure`'s Order: the path check's `403`,
        # then this one, then `scope_exceeds_authority`.** The entry is judged
        # as a delegation from the presented capability. It carries no caveat
        # of its own (no new field, `-N` N-g): every handshake and `renew`
        # under it reads the chain its `minted_under` names
        # (`record_lifetime.handshake_terms`). The withdrawal form
        # (`grants: []`) passes nothing on and is never refused (N-e).
        if grants:
            carry = mint_carry_under(ctx, None, _now_ms())
            if carry.denied is not None:
                return _error(403, "capability_denied", f"configure: {carry.denied}")
        # §5.5a surface 4 (X-12, E6): the entry in OUR frame — every later
        # handshake re-mints from it here — and the presented capability in
        # its granter's. Reading both in the granter's frame admitted a
        # `data/*` entry under X's leaf `data/*`, a standing escalation.
        ok, sub_err = _mint_subset(grants, caller_grants, ctx)
        if not ok:
            return _error(
                403, "scope_exceeds_authority",
                f"the entry's `grants` exceed the configurer's own authority "
                f"(S-15 rule 1): {sub_err}",
            )

    entry_data: dict[str, Any] = {
        "peer_pattern": peer_pattern,
        "grants": grants,
    }
    ttl_ms = data.get("ttl_ms")
    if isinstance(ttl_ms, int) and not isinstance(ttl_ms, bool):
        entry_data["ttl_ms"] = ttl_ms
    notes = data.get("notes")
    if isinstance(notes, str):
        entry_data["notes"] = notes

    # S-15 rules 2 and 3, on the entry itself. §3.6's
    # `system/capability/policy-entry` gains `expires_at` and
    # **`minted_under`** — C-10's second reading (DRAFT 4): *"the rename
    # reaches every field rule 3 stamps, the policy entry's (`configure`)
    # included. One meaning, one name."*
    #
    # ⚠ **The peer sets both and DROPS whatever the caller put there.** A
    # caller-chosen `expires_at` would let the configurer outlive its own
    # token, which is the whole point of rule 2; a caller-chosen
    # `minted_under` would let it name a capability that is never revoked.
    if at_a_callers_request:
        caller_expires = caller_cap.get("expires_at")
        if isinstance(caller_expires, int) and not isinstance(
            caller_expires, bool,
        ):
            entry_data["expires_at"] = caller_expires
        if ctx.caller_capability_hash:
            entry_data["minted_under"] = bytes(ctx.caller_capability_hash)

        # ⭐ **Rule 2's born-empty refusal — revision 15 ruling 5.**
        #
        # > *"A mint whose `expires_at` would not be later than its
        # > `created_at` (the mint time) is refused, **403
        # > `capability_expired`**; a peer never stores a grant that is
        # > already empty."*
        #
        # The configurer's token expiring this millisecond is the reachable
        # case: rule 2 copies its `expires_at` onto the entry, so the entry
        # would be written **dead on arrival** — and under F98 a dead entry
        # matches and grants nothing, which means the write would silently
        # withdraw the peer's `default` instead of configuring it. Refusing
        # is the only answer that tells the operator the token was too old.
        written_expiry = entry_data.get("expires_at")
        if isinstance(written_expiry, int) and written_expiry <= _now_ms():
            return _error(
                403, "capability_expired",
                f"the configuring capability expires at {written_expiry}, "
                f"which is not later than now — the entry would be written "
                f"dead (§6.2 Mints at a caller's request, rule 2); nothing "
                f"is stored",
            )

    entry_entity = Entity(type="system/capability/policy-entry", data=entry_data)
    ep = ctx.emit_pathway
    emit_ctx = EmitContext.bootstrap()
    ep.emit(_policy_path_for(peer_pattern), entry_entity, emit_ctx)

    if at_a_callers_request:
        # S-15, as at `register`: the configuring token's chain is persisted
        # so a later mint reading this entry's `minted_under` can answer. The
        # retention is named by the policy entry it is for (companion item 20).
        #
        # ⭐ **THIS RETENTION HAD NO END, which is half of F199** — core C
        # DRAFT 10 item 3c `[MUST]`. The comment here read *"the entry's
        # removal releases it"* and **nothing released it**: there is no
        # `release_chain_proof` for a policy entry anywhere in this tree, and
        # the entry's ending operation is a plain `tree:put` removal (CAP-3),
        # which is not this handler's operation at all and reaches no hook. So
        # *"every re-configure grew both what the peer holds and the set of
        # signatures `keep` accepts over it"*, indefinitely.
        #
        # ⭐ **`retain_while_bound` is the end, read at `keep` time**, so it
        # covers all three of item 3c's no-binding endings at once — the
        # entry's removal, a plain removal, and §6.9a.1's canonicalization
        # moving the entry — without this handler having to chase a write path
        # it does not own. A re-`configure` at the same key is the fourth,
        # **replacement**, and `persist_chain_proof`'s closing `reset` is that
        # one: a link the new chain also holds stays held.
        #
        # ⚠ **And it runs AFTER the entry is bound**, which item 3c requires in
        # terms: *"the release follows the write that ends the binding, never
        # precedes it."* Called before the emit — as it was — the keeper's own
        # link reads *not held* under the new predicate, `keep` answers `404
        # target_not_held`, and the chain is stored nowhere while the write
        # reports `200`. The old order also dropped the previous chain's links
        # before the replacing write had succeeded.
        retain_while_bound(ctx, "capability-policy")
        keep_callers_chain(
            ctx,
            effect_at(ctx, "capability-policy", _policy_path_for(peer_pattern)),
        )

    return {
        "status": 200,
        "result": {
            "type": "system/protocol/status",
            "data": {"status": "configured", "peer_pattern": peer_pattern},
        },
    }


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

async def capability_handler(
    path: str,
    operation: str,
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """V7 §6.2 (v7.62) system/capability handler.

    Status code discipline:
      - ``501 unsupported_operation`` for unknown operations (handler IS
        registered, op does not exist on it).
      - ``403 scope_exceeds_authority`` for authority failures.
    """
    if operation == "request":
        return await _handle_request(params, ctx)
    if operation == "delegate":
        return await _handle_delegate(params, ctx)
    if operation == "revoke":
        return await _handle_revoke(params, ctx)
    if operation == "configure":
        return await _handle_configure(params, ctx)
    return _error(
        501, "unsupported_operation",
        f"system/capability does not support operation: {operation}",
    )
