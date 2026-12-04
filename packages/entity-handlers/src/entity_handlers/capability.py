"""Capability handler — V7 §6.2 system/capability (v7.62).

Operations:
  - request    : mint a peer-rooted token, validated as subset of BOTH the
                 caller's authenticated cap AND the matched policy entry.
  - delegate   : self-attenuate from a parent the caller directly holds.
                 Parent is identified by ``params.data.parent`` (hash),
                 NOT by the resource target — delegate-request shape.
  - revoke     : universal entry point. Unbinds the cap's tree path (when
                 known via ``capability_path_for``) AND writes a revocation
                 marker at ``system/capability/revocations/{cap_hash_hex}``.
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
from entity_core.capability.delegation import is_attenuated
from entity_core.crypto.identity import is_canonical_peer_id
from entity_core.handlers.context import HandlerContext
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_core.utils.ecf import validate_hash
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


def _capability_path_for(
    ctx: HandlerContext, cap_hash: bytes,
) -> str | None:
    """Return the canonical storage path for `cap_hash`, or None for wire-only caps.

    Per V7 §5.1: handler grants are stored at ``system/capability/grants/{pattern}``.
    Other cap-storage conventions (role-derived grants, app-issued caps) live
    under deeper subtrees. We scan the binding map for any path bound to
    ``cap_hash`` whose suffix matches a known cap-storage prefix. The tree's
    bindings are stored normalized (peer-prefixed), so the suffix check
    catches both ``system/...`` and ``/{peer_id}/system/...`` shapes.
    """
    tree = ctx.emit_pathway.entity_tree
    needle = GRANTS_ROOT + "/"
    for path in tree.paths_for_hash(cap_hash):
        if needle in path:
            return path
    return None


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
    `invalid_request`. Only a *value* that fails the peer-id test is the
    key-type fact §3.6 item 1 singles out for `unsupported_key_type`.
    """
    peers_scope = grant.get("peers")
    if not isinstance(peers_scope, dict):
        return None
    for position in ("include", "exclude"):
        entry = peers_scope.get(position)
        if not isinstance(entry, list):
            continue
        for value in entry:
            if value == "*":
                continue
            if isinstance(value, str) and is_canonical_peer_id(value):
                continue
            return f"`peers.{position}` value {value!r}"
    return None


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
) -> tuple[Entity, Entity]:
    """Build and sign a capability token. Returns (token_entity, signature_entity)."""
    cap_data: dict[str, Any] = {
        "grants": grants,
        "granter": granter_hash,
        "grantee": grantee_hash,
        "created_at": now,
    }
    if expires_at is not None:
        cap_data["expires_at"] = expires_at
    if parent is not None:
        cap_data["parent"] = parent

    token_entity = Entity(type="system/capability/token", data=cap_data)
    sig_entity = create_signature_entity(
        keypair,
        target_hash=token_entity.compute_hash(),
        signer_identity_hash=granter_hash,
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


def _read_policy_entry(
    ctx: HandlerContext, peer_hex: str,
) -> dict[str, Any] | None:
    """Read a policy entry's data dict from ``system/capability/policy/{peer_hex}``,
    or None if absent."""
    tree = ctx.emit_pathway.entity_tree
    h = tree.get(_policy_path_for(peer_hex))
    if h is None:
        return None
    entity = ctx.emit_pathway.content_store.get(h)
    if entity is None:
        return None
    data = entity.data
    return data if isinstance(data, dict) else None


def _exact_policy_entry_names_caller(
    ctx: HandlerContext, caller_id: bytes | None,
) -> bool:
    """Does an **exact-match** entry with non-empty grants name this caller?

    Not :func:`_resolve_policy_for_caller`, which falls through to
    `default` — and `default` names no one, which is the whole distinction
    every rule that reads it turns on (S-9's retention tier, S-7 rev 10's
    lifetime, §7's seams). One reading of *names*, three rules, so this
    delegates to the predicate the other two use rather than spelling the
    lookup a second time.
    """
    if not caller_id:
        return False
    from entity_core.capability.record_lifetime import policy_names_key

    return policy_names_key(
        ctx.emit_pathway.entity_tree,
        ctx.emit_pathway.content_store,
        bytes(caller_id),
        ctx.included,
    )


def _resolve_policy_for_caller(
    ctx: HandlerContext,
    caller_id: bytes | None,
    caller_peer_id_base58: str | None = None,
) -> dict[str, Any] | None:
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
    """
    peer_hex = _peer_hex_for(caller_id)
    if peer_hex is not None:
        specific = _read_policy_entry(ctx, peer_hex)
        if specific is not None:
            return specific
    if caller_peer_id_base58:
        base58_entry = _read_policy_entry(ctx, caller_peer_id_base58)
        if base58_entry is not None:
            _canonicalize_policy_entry(
                ctx,
                base58_pattern=caller_peer_id_base58,
                hex_pattern=peer_hex,
                entry=base58_entry,
            )
            return base58_entry
    return _read_policy_entry(ctx, "default")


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
        tree.remove(_policy_path_for(base58_pattern))
        _ = cs  # storage retains content (deduplication); only tree binding removed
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

    # Ceiling 1: caller's authenticated cap (attenuation floor).
    ok, sub_err = _grants_subset(grants, caller_grants, ctx.local_peer_id)
    if not ok:
        return _error(403, "scope_exceeds_authority",
                      f"request exceeds caller authority: {sub_err}")

    # Ceiling 2: policy entry (per-peer operator-set bound), if present.
    caller_id = _caller_identity_hash(ctx)
    policy_entry = _resolve_policy_for_caller(
        ctx, caller_id, caller_peer_id_base58=ctx.remote_peer_id,
    )
    if policy_entry is not None:
        policy_grants = policy_entry.get("grants")
        if not isinstance(policy_grants, list):
            return _error(500, "internal_error",
                          "policy entry malformed: `grants` not an array")
        ok, sub_err = _grants_subset(grants, policy_grants, ctx.local_peer_id)
        if not ok:
            return _error(403, "scope_exceeds_authority",
                          f"request exceeds policy entry: {sub_err}")

    # ⛔ **§7 rev 10 — `request` MINTS A ROOT, so the seam rule has to hold
    # here, and this is the hole `entity-core-rust` found before we shipped
    # it** (its `ROUTING-2026-10-10-a` §3; live at go at `5bd856f`).
    #
    # Reading (c)'s argument is *"a child is a subset of its parent … only
    # the root says what the operator issued."* The step missing from it is
    # that this operation mints `parent: null` **from the caller's own
    # requested grants**, validated as an attenuation of the caller's
    # capability. On the posture the seams run in — conformance mode, open
    # access, floor effectively `*` — a requested scope of
    # `system/validate/clock` **is** an attenuation of `*`. So a stranger
    # handshakes, asks the peer to mint it a root naming the seam, and the
    # dispatch check admits it: `elapse` then `discard` raise `R` past every
    # deadline, after which the peer mints and signs nothing.
    #
    # The remedy is rust's and we build it verbatim, because a cohort split
    # on an unruled reading costs every seat a red row: **a root this peer
    # mints names a seam only for a key an exact-match policy entry names.**
    # The lookup is at the **mint**, where this handler already consults the
    # policy table twice — dispatch still reads the token alone and asks
    # nothing of any delegator, which is the property that made (c) better
    # than (b).
    #
    # ⚠ **`delegate-request` needs no such clause**: it mints with a
    # `parent`, so the chain walk reaches a root that does not name the
    # seams and the dispatch check refuses there.
    if not _exact_policy_entry_names_caller(ctx, caller_id):
        from entity_core.capability.record_lifetime import without_seam_names

        narrowed = without_seam_names(grants)
        if narrowed is not grants:
            if not narrowed:
                return _error(
                    403, "scope_exceeds_authority",
                    "a requested scope naming only the conformance seams "
                    "(`system/validate/`) is refused for a key no exact-match "
                    "policy entry names: neither the floor nor the `default` "
                    "entry may confer them, and `request` mints a root "
                    "(§7, rev 10)",
                )
            grants = narrowed

    granter_hash, identity_entity = _local_identity_hash(ctx)
    if granter_hash is None or identity_entity is None:
        return _error(500, "internal_error",
                      "capability:request requires peer keypair")
    if caller_id is None:
        return _error(403, "scope_exceeds_authority",
                      "caller identity unavailable; cannot mint a token")

    now = _now_ms()
    caller_expires = caller_cap.get("expires_at")
    expires_at: int | None = None
    if isinstance(caller_expires, int):
        expires_at = caller_expires
    # Policy entry ttl_ms further constrains lifetime (if present).
    if policy_entry is not None:
        policy_ttl = policy_entry.get("ttl_ms")
        if isinstance(policy_ttl, int):
            policy_expiry = _bounded_expiry(now, policy_ttl)
            if policy_expiry is not None:
                expires_at = policy_expiry if expires_at is None else min(expires_at, policy_expiry)
    if ttl_ms is not None:
        # None = unrepresentable = contributes no ceiling (§5.6). Skipping the
        # term is the whole rule: assigning it would either mint an
        # undecodable expiry or erase a finite ceiling the caller already had.
        req_expiry = _bounded_expiry(now, ttl_ms)
        if req_expiry is not None:
            expires_at = req_expiry if expires_at is None else min(expires_at, req_expiry)

    token, signature = _mint_token(
        keypair=ctx.keypair,
        granter_hash=granter_hash,
        grantee_hash=caller_id,
        grants=grants,
        parent=None,
        expires_at=expires_at,
        now=now,
    )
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

    token, signature = _mint_token(
        keypair=ctx.keypair,
        granter_hash=granter_hash,
        grantee_hash=caller_id,
        grants=grants,
        parent=parent_hash,
        expires_at=expires_at,
        now=now,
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

    If the token has a known storage path (``capability_path_for``), unbind
    the tree entry AND write the marker (defense in depth — both
    ``is_revoked`` checks fire). For wire-only caps (no storage path),
    write the marker only.

    Authorization is the standard dispatch check on
    ``system/capability:revoke`` — no granter-identity carve-out.
    """
    data = _params_data(params)
    token_hash = data.get("token")
    if not isinstance(token_hash, bytes) or len(token_hash) == 0:
        return _error(400, "invalid_request",
                      "revoke requires `token` (hash bytes of the target capability)")
    if all(b == 0 for b in token_hash):
        return _error(400, "invalid_request", "revoke target is the zero hash")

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

    # ⭐ **S-7 rev 9/10: a record is bound only when its LIFETIME is known
    # here. Otherwise the revoke is REFUSED `404 target_unresolved`.**
    #
    # > *"Any other revoke whose target does not resolve here to a chain
    # > rooted at this peer is refused `404 target_unresolved` (rev 10): the
    # > revoker learns at once that nothing was recorded, and its remedy is
    # > to present the chain."*
    #
    # Revision 9 cached it and answered `200 cached: true`; we filed that as
    # fail-open (`SA-PY-82`) and revision 10 withdrew the cache rather than
    # patching it — see :func:`_refuse_unresolvable_revoke`.
    #
    # ⛔ **Two things this replaced, and both were fail-opens in a direction
    # nobody expected.** Revisions 5 to 8 asked *who pays* instead of *when
    # does it die*: a case-(b) revoke on a floor-rooted chain was cached
    # because the floor names no one, and everything else was charged against
    # a declared quota. The quota **refused revocations** past the limit
    # (go's F-5), which is the fail-open direction — refusing to record a
    # revocation keeps the revoked authority alive — and the chosen set it
    # charged against leaked four ways. Both are withdrawn (§15.1).
    #
    # A revocation **is never refused for want of a budget.** There is no
    # `429` on this path and there is no counter to exceed; a revoke falls
    # under §4.10's ordinary bounds like any other write, and *"a peer that
    # must shed load SHOULD shed anything else first."*
    if not ctx.revoke_lifetime_known:
        return _refuse_unresolvable_revoke(token_hash)

    # **A constituent's withdrawal is its own type, at its own path.**
    #
    # A withdrawal removes **one signature from a count**; it never revokes
    # the token. A K-of-N root signed by `threshold + 1` constituents
    # survives one withdrawal — which is the whole point of K-of-N — so
    # writing a `system/capability/revocation` at a withdrawal path would
    # kill a grant that is still valid. go bound a revocation naming the root
    # with `revoked_by` the constituent, and revision 5 moved both seats onto
    # this type (Q-19).
    if ctx.case_b_kind == "withdrawal":
        return _write_withdrawal(ctx, token_hash, now=now)

    # **A repeat answers the record already bound** (rev 7 G-3). The record
    # is never overwritten — the subtree is grow-only — so a repeat is
    # idempotent and *says so*, instead of claiming to have written something
    # it did not.
    marker_path = _revocation_path_for(token_hash)
    existing = _bound_record(ctx, marker_path)
    if existing is not None:
        return _revoke_result(path=marker_path, record=existing)

    # Universal revoke: unbind the cap's path (an INDEX — S-7 deletes the
    # path check, so this no longer revokes anything by itself) and write the
    # marker, which does.
    storage_path = _capability_path_for(ctx, token_hash)
    if storage_path is not None:
        ep.entity_tree.remove(storage_path)

    marker_data: dict[str, Any] = {"token": token_hash, "revoked_at": now}
    if isinstance(reason, str) and reason:
        marker_data["reason"] = reason
    # S-7: `revoked_by` — who wrote it. Case (b) makes that a real question:
    # a marker can now be written by a granter upstream of the target and not
    # only by the root's own operator.
    # S-7 rev 8 (R-h): `revoked_by` is **required**, and the premise this
    # seat filed against it was answered by naming the peer — *"this peer is
    # the revoker of what it revokes on its own decision."* So a marker
    # written on this peer's own decision (`EXTENSION-ROLE`'s unassign,
    # `EXTENSION-IDENTITY`'s cascade) names this peer, and there is no marker
    # without the field.
    marker_data["revoked_by"] = (
        ctx.author_identity_hash
        if ctx.author_identity_hash is not None
        else _local_identity_hash(ctx)[0]
    )
    # S-7: `expires_at` is the **earliest** on the target's chain, because the
    # chain dies when its first link does. A marker carrying the target's own
    # expiry would outlive the chain whenever an ancestor expires sooner, and
    # a marker discardable while the authority it cancels is still
    # presentable is the one shape a grow-only set must not have.
    #
    # ⚠ **Read from the chain the authorizer resolved**, not re-resolved from
    # the store. Under rev 9 a case-(a) target may be presented in `included`
    # and stored nowhere, so a store-only read returns `None` and writes a
    # **permanent** marker for a chain that expires in 24 hours — the exact
    # shape S-7 is bounding. go's row reads the value off the wire
    # (`revocation_case_b_marker_lifetime_is_the_chain_s`).
    chain_expiry = _chain_expiry_for(ctx, token_hash)
    if chain_expiry is not None:
        marker_data["expires_at"] = chain_expiry

    marker_entity = Entity(type="system/capability/revocation", data=marker_data)
    ep.emit(marker_path, marker_entity, emit_ctx)

    return _revoke_result(path=marker_path, record=marker_entity)


def _revoke_result(*, path: str, record: Entity) -> dict[str, Any]:
    """``200`` with a ``system/capability/revoke-result`` (rev 7 G-3).

    ⭐ **Both fields are required, and a `200` always means a record is
    bound** (rev 10). They were optional, beside a `cached` flag, for the one
    case this handler no longer has: a revoke whose lifetime was unknown
    here, held in a bounded cache and answered `200` with nothing bound.
    That case is `404 target_unresolved` now, so there is no `200` left that
    names no record — and keeping the fields optional would leave the shape
    of the withdrawn answer reachable.

    Landed §3.6 types `revoke`'s **input** and nothing it returns, and the
    peer decides which record a revoke writes — case (a) or case (b), a
    marker or a withdrawal — and whom it charges. **The caller cannot
    otherwise learn either**: a case-(b) revoker typically holds no read on
    `system/capability/`, which is the whole point of case (b) needing no
    capability. go's rows read the record out of the response for exactly
    that reason.

    The record also goes in the response's ``included``, so the caller can
    read its ``expires_at`` and know when the record may be discarded.
    """
    data: dict[str, Any] = {"path": path, "record": record.compute_hash()}
    result: dict[str, Any] = {
        "type": "system/capability/revoke-result",
        "data": data,
    }
    included: list[dict[str, Any]] = [record.to_dict(include_hash=True)]
    out: dict[str, Any] = {"status": 200, "result": result}
    if included:
        # §3.3's cross-impl convention for a multi-entity result, and the
        # dispatcher's own key: `envelope_included`, not `included`. A handler
        # that writes `included` here is silently dropped — the entity never
        # reaches the wire and the result names a record the caller cannot
        # resolve.
        out["envelope_included"] = included
    return out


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


def _refuse_unresolvable_revoke(token_hash: bytes) -> dict[str, Any]:
    """A revoke whose lifetime is unknown here: **refused** (rev 10).

    > *"Any other revoke whose target does not resolve here to a chain rooted
    > at this peer is refused `404 target_unresolved`: the revoker learns at
    > once that nothing was recorded, and its remedy is to present the chain.
    > A token whose chain is not rooted here confers nothing here until it is
    > presented, and it cannot be presented without its chain."*

    .. rubric:: This seat filed the defect and lost the remedy, correctly

    Revision 9 held such a revoke in a bounded cache and answered `200` with
    `cached: true`. We filed `SA-PY-82` against it: a revoke is *"never
    refused for want of a budget"*, so any identity able to reach case (a)
    sends `declared_size` junk revokes and evicts the operator's genuine
    record, after which **the revoked authority is honoured again**. Our
    remedy was to bind the record the moment the walk resolved the link it
    named. Arch upheld the defect and withdrew the mechanism instead
    (rev 10 §16.1 (1)): promotion closes the window **after** the first use,
    and a flood between the revoke and that use still evicts it — *"a
    bounded store of records that may still matter cannot be made safe by
    promotion."* Our own end-to-end row drove *revoke, use, flood* and never
    *revoke, flood, use*, which is why we did not see it.

    ⚠ **A `404` here is not a refusal for budget.** Nothing was recorded
    because nothing could be bounded, and the revoker is told so at once —
    which is strictly more than a `200` it may later discover was forgotten.
    The remedy is to resend presenting the chain, and the SDK's `revoke`
    already holds the token entity wherever it held the hash, because it
    reads the hash *off* the entity.
    """
    return _error(
        404,
        "target_unresolved",
        f"revoke target {bytes(token_hash).hex()[:16]}… does not resolve "
        "here, from the store or this request's `included`, to a chain "
        "rooted at this peer, and this peer did not author the revoke: "
        "nothing is recorded, and the remedy is to present the target's "
        "chain (S-7, rev 10; §6.2 `target_unresolved`)",
    )


def _write_withdrawal(
    ctx: HandlerContext, token_hash: bytes, *, now: int,
) -> dict[str, Any]:
    """A constituent's withdrawal of its own signature (S-7, rev 5)."""
    from entity_core.capability.multi_granter import withdrawal_path

    signer = ctx.author_identity_hash
    if signer is None:
        return _error(
            400, "invalid_request",
            "a withdrawal needs an authenticated author to name as `signer`",
        )

    path = withdrawal_path(token_hash, signer)
    # A repeat answers the record already bound (rev 7 G-3): the subtree is
    # grow-only, so the record is never overwritten.
    existing = _bound_record(ctx, path)
    if existing is not None:
        return _revoke_result(path=path, record=existing)

    withdrawal_data: dict[str, Any] = {
        "token": token_hash,
        "signer": signer,
        "revoked_at": now,
    }
    # The root's `expires_at`, copied by the handler (S-7: *"a withdrawal's is
    # its root's"*). A withdrawal without one is permanent.
    #
    # Read from the resolved chain, not only from the store: a withdrawal's
    # target is a multi-granter **root**, so the chain is one link and its
    # earliest expiry *is* the root's — but under rev 9 that root may have
    # been presented rather than stored, and a store-only read then makes
    # every withdrawal permanent.
    expires_at = _chain_expiry_for(ctx, token_hash)
    if expires_at is None:
        target = _resolve_token_entity(ctx, token_hash)
        if target is not None:
            value = (target.data or {}).get("expires_at")
            if isinstance(value, int) and not isinstance(value, bool):
                expires_at = value
    if expires_at is not None:
        withdrawal_data["expires_at"] = expires_at

    entity = Entity(type="system/capability/withdrawal", data=withdrawal_data)
    ctx.emit_pathway.emit(path, entity, EmitContext.bootstrap())
    # ⚠ **The record is carried, and the RESULT is a `revoke-result`.**
    #
    # Two moves, one after the other. First this answered
    # `system/protocol/status` with the three values inside, and go's rows
    # read the *type*: a caller that needs the record's `expires_at` cannot
    # get it from a status. So it answered the record itself. Revision 7 then
    # typed `revoke`'s output for the whole operation (G-3) — because a
    # caller also cannot tell a marker from a withdrawal, or a bound record
    # from a cached one, from the record alone. The record is now in
    # `included` and the result says where it went.
    return _revoke_result(path=path, record=entity)


def _chain_expiry_for(
    ctx: HandlerContext, token_hash: bytes,
) -> int | None:
    """The earliest `expires_at` on the target's chain, or ``None`` (S-7).

    **The authorizer's chain first.** `ctx.revoke_target_chain` is the chain
    the dispatcher resolved and rehashed to decide whether this record's
    lifetime is known at all, so it is by construction the same chain the
    binding decision was made on. Re-resolving here would let the two drift —
    and under revision 9 it would drift in the one direction that matters: a
    presented-but-unstored chain resolves to nothing from the store, and a
    marker with no `expires_at` is **permanent**.

    The store walk remains as the fallback for an internally-synthesised
    context (`EXTENSION-ROLE`'s unassign, the identity cascade), which has no
    dispatcher behind it and whose targets are bound by definition.
    """
    from entity_core.capability.revocation import (
        DefaultRevocationContext,
        chain_links,
        earliest_expires_at,
    )

    if ctx.revoke_target_chain:
        return earliest_expires_at(ctx.revoke_target_chain)

    stored = ctx.emit_pathway.content_store.get(token_hash)
    if stored is None:
        return None
    links = chain_links(
        stored.to_dict(),
        DefaultRevocationContext(
            entity_tree=ctx.emit_pathway.entity_tree,
            content_store=ctx.emit_pathway.content_store,
        ),
    )
    if links is None:
        return None
    return earliest_expires_at(links)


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

    entry_entity = Entity(type="system/capability/policy-entry", data=entry_data)
    ep = ctx.emit_pathway
    emit_ctx = EmitContext.bootstrap()
    ep.emit(_policy_path_for(peer_pattern), entry_entity, emit_ctx)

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
