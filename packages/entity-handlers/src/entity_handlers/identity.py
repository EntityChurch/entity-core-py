"""EXTENSION-IDENTITY v3.3 — convention layer over ATTESTATION + QUORUM.

Identity is a cert-chain framework on top of the substrate primitives:
- A K-of-N `system/quorum` sits at the structural root.
- Controllers are certified by the quorum (top-level cert, K-of-N).
- Agents (and identifiers in 4-key advanced) are certified by a controller.
- Lifecycle events (`identity-rotation-handoff`, `identity-rotation-recovery`,
  `identity-retirement`) maintain the cert tree.

This module owns ONLY:
- `system/identity/peer-config` (per-agent local state)
- `system/identity/identity-binding` (helper inner type)
- The four identity-specific `properties.kind` values for `system/attestation`
- Identity-specific topology dispatch + chain-walk semantics
- Storage path conventions (per audience tier)
- Registration of `identity-resolved` resolver against EXTENSION-QUORUM

v3.3 absorbs cross-impl-feedback batch
(`PROPOSAL-IDENTITY-V3.2-MIGRATION-FIXES.md`):
- SI-5: `walk_cert_chain_to_current_controller` uses `find_attestations_by`.
- SI-9: self/authority-revocation overlap documented; both rules return
  the same outcome for quorum-issued certs.
- SI-10: `process_attestation` algorithm, deterministic side-effect dispatch
  per kind. **Its fail-closed unbind is gone** — companion item 59 scopes
  phase 2a to an arrival, and this seat has no arrival site (`SA-PY-114`).
- SI-11: `envelope.included` signature ingestion at handler entry, before
  validation runs.
- SI-13: `identity_confers_function` helper; lifecycle kinds inherit
  function from target_cert in chain walks.
- SI-14: app-defined function topology defaults to single-sig; "may
  override" removed from spec, future hook deferred.
- SI-23: `identity_verify_cert` topology-first dispatch (sig validation
  is per-topology, not pre-dispatch).

All mechanics (signature verify, liveness, supersedes walks, K-of-N) come
from the substrate primitives. Identity attestations are NEVER routed
through V7's `verify_capability_chain` (three-parallel-mechanisms invariant
per §12.3 v3.3 — cap-chain MAY read attestation state via the
IdentityBindingChecker hook for grantee-binding lookup, but MUST NOT
validate attestations as caps).
"""

from __future__ import annotations

import contextvars
import logging
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from entity_core.capability.delegation import MintCarry, mint_within_presented
from entity_core.capability.issuance import holds_issuance_record, record_issuance
from entity_core.capability.nonce import draw_nonce, terms_of
from entity_core.capability.revocation import (
    REVOCATIONS_ROOT,
    marker_exists,
    write_revocation_marker,
)
from entity_core.handlers.context import HandlerContext
from entity_core.peer.extensions import Extension, ExtensionContext
from entity_core.protocol.auth import (
    create_identity_entity,
    create_signature_entity,
)
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import ChangeEvent, ChangeKind, EmitContext, EmitPathway
from entity_core.storage.own_code import own_code_context, own_code_pathway
from entity_handlers._chain_proof import (
    Effect,
    effect_at,
    keep_callers_chain,
    mint_carry_under,
    release_chain_proof,
    request_entity,
    retain_while_bound,
)
from entity_handlers._common import (
    at_a_callers_request as _at_a_callers_request,
)
from entity_handlers._common import (
    caller_authority_refusal as _caller_authority_refusal,
)
from entity_handlers._common import (
    caller_capability_data as _caller_capability_data,
)
from entity_handlers._common import (
    check_caller_path_in as _check_caller_path_in,
)
from entity_handlers._common import (
    error_response as _error,
)
from entity_handlers._common import (
    normalize_hash as _normalize_hash,
)
from entity_handlers._common import (
    now_ms as _now_ms,
)
from entity_handlers._common import (
    ok_response as _ok,
)
from entity_handlers._common import (
    params_data as _params_data,
)
from entity_handlers._common import (
    resource_target as _resource_target,
)
from entity_handlers.attestation import (
    ATTESTATION_TYPE,
    DEFAULT_MAX_DEPTH,
    KIND_REVOCATION,
    default_admissible,
    find_attestations_by,
    find_attestations_targeting,
    find_attestations_with_kind,
    find_revocations_for,
    is_attestation_live,
    keep_entitled_signatures,
    make_attestation,
    verify_attestation_signature,
    verify_specific_signer,
    walk_attesting_chain,
)
from entity_handlers.quorum import (
    KIND_QUORUM_PUBLISH,
    QuorumChainForked,
    QuorumResolverUnavailable,
    current_signer_set,
    event_is_revoked_by_its_own_set,
    get_quorum_extension,
    is_quorum_id,
    process_quorum_attestation,
    publish_chain_head,
    publish_chain_links_back_to,
    verify_k_of_n_signatures,
)

# ---------------------------------------------------------------------------
# Constants (per §3, §4, §5)
# ---------------------------------------------------------------------------

IDENTITY_HANDLER_PATTERN = "system/identity"

# Identity-owned types
PEER_CONFIG_TYPE = "system/identity/peer-config"
IDENTITY_BINDING_TYPE = "system/identity/identity-binding"

# Path roots
IDENTITY_ROOT = "system/identity"
INTERNAL_ROOT = "system/identity/internal"
PUBLIC_ROOT = "system/identity/public"
RELATIONSHIPS_ROOT = "system/identity/relationships"
CONTACTS_ROOT = "system/identity/contacts"
PEER_CONFIG_PATH = "system/identity/peer-config"
CERT_SEGMENT = "cert"
QUORUM_PUBLISH_LEAF = "quorum-publish"

# Identity-specific properties.kind values (§3.3)
KIND_IDENTITY_CERT = "identity-cert"
KIND_ROTATION_HANDOFF = "identity-rotation-handoff"
KIND_ROTATION_RECOVERY = "identity-rotation-recovery"
KIND_RETIREMENT = "identity-retirement"
IDENTITY_LIFECYCLE_KINDS = frozenset({
    KIND_ROTATION_HANDOFF, KIND_ROTATION_RECOVERY, KIND_RETIREMENT,
})

# Per V7 PI-1: kinds where `:supersede_attestation` may legitimately rebind
# `attesting`/`attested` (rotation case — substrate `:create` is called
# directly with explicit `supersedes`). Other kinds follow substrate
# `:supersede` semantics (preserve predecessor attesting/attested). Future
# identity-context kinds requiring rotation behavior are added here via spec
# amendment.
REBIND_KINDS = frozenset({KIND_IDENTITY_CERT})

# Cert function values (§4.2)
FUNCTION_CONTROLLER = "controller"
FUNCTION_AGENT = "agent"
FUNCTION_IDENTIFIER = "identifier"
VALID_FUNCTIONS = frozenset({
    FUNCTION_CONTROLLER, FUNCTION_AGENT, FUNCTION_IDENTIFIER,
})

# Publication modes (§4.2a) — REQUIRED on all identity-certs
MODE_INTERNAL = "internal"
MODE_PUBLIC = "public"
MODE_PER_RELATIONSHIP = "per-relationship"
MODE_EMBEDDED = "embedded"
ALL_MODES = frozenset({
    MODE_INTERNAL, MODE_PUBLIC, MODE_PER_RELATIONSHIP, MODE_EMBEDDED,
})

# Identity-resolved signer-resolution mode (registered against QUORUM)
RESOLUTION_IDENTITY_RESOLVED = "identity-resolved"

# Per V7 PI-5 (controller-events stream, failure-subset for v2):
# `:process_attestation` phase-3 emits an event entity per failed phase-2
# handler. Recovery-signal events MUST NOT be pruned until cleared (the
# tombstone IS the recovery signal, per PI-3 / PI-13). Failure-observation
# events have implementation-defined retention.
EVENT_TYPE = "system/identity/event"
EVENT_SUBKIND_RECOVERY_SIGNAL = "recovery_signal"
EVENT_SUBKIND_FAILURE_OBSERVATION = "failure_observation"
EVENTS_ROOT = "system/identity/events"

# Phase-2 handler ids per the §6.3 dispatch table (Rev 3 PI-5). Stable
# strings: contracts naming them appear in the events stream and SHOULD
# survive across impls.
# ⛔ `maybe_issue_local_cap` — §6.3's `(identity-cert, agent)` row — is
# retired (repair set §7.13 item 2, cut G G-4): no text says what such a cap
# grants, to whom, or when, and nothing here ever issued one.
HANDLER_ID_MAYBE_ISSUE_LOCAL_CONTROLLER_CAP = "maybe_issue_local_controller_cap"
HANDLER_ID_MAYBE_UPDATE_IDENTIFIER_HANDLE = "maybe_update_identifier_handle"
HANDLER_ID_HANDLE_DUAL_SIG_HANDOFF = "handle_dual_sig_handoff"
HANDLER_ID_UPDATE_HANDLE_CACHE_TO = "update_handle_cache_to"
HANDLER_ID_REVOKE_LOCAL_CAPS_FOR_ATTESTED = "revoke_local_caps_for_attested"
HANDLER_ID_SEED_CONTACTS_CACHE = "seed_contacts_cache"
# Non-§6.3 handler ids (used by PI-3 publish-MOVE recovery + PI-13 cascade).
HANDLER_ID_PUBLISH_ATTESTATION = "publish_attestation"
HANDLER_ID_REVOKE_ATTESTATION_CASCADE = "revoke_attestation_cascade"

# Flat hash format: 1 algorithm byte + 32 digest bytes. ZERO_HASH (0x00 + 32
# zero bytes) is used as the "no-tree-write" sentinel in embedded-mode
# create/publish results per IDENTITY §4.2.
ZERO_HASH = b"\x00" * 33

# Topology dispatch results
TOPOLOGY_K_OF_N = "k-of-n"
TOPOLOGY_SINGLE = "single"
TOPOLOGY_DUAL = "dual"

logger = logging.getLogger(__name__)

# Operations
_OP_CONFIGURE = "configure"
_OP_CREATE_QUORUM = "create_quorum"
_OP_CREATE_ATTESTATION = "create_attestation"
_OP_SUPERSEDE_ATTESTATION = "supersede_attestation"
_OP_REVOKE_ATTESTATION = "revoke_attestation"
_OP_PUBLISH_ATTESTATION = "publish_attestation"
_OP_PROCESS_ATTESTATION = "process_attestation"

#: Companion item 52 `[MUST]` — **one code for every verification failure**,
#: at `create_attestation`, `supersede_attestation`, `revoke_attestation` and
#: `process_attestation`, whether the failure is `identity_verify_cert`, §9.4's
#: cached-anchor check or item 55's target binding.
#:
#: ⚠ **It is a 400 and the reason is the point.** `403 capability_denied` says
#: a coverage check ran and denied the caller, and none ran: the statement's own
#: signatures failed. This seat swept these sites **to** `capability_denied`
#: last round under item 47's slot rule, and filed the semantic loss as
#: `SA-PY-106` rather than holding out — *"a seat holding out for a better code
#: is non-conformant in the interim."* Arch ruled `SA-PY-106` = `A-G-04b-1`
#: this way, so the filing is what moved the text and the sweep is now reversed
#: by its own ruling. ⭐ **That is the whole argument for filing an objection
#: you are about to comply with.**
#:
#: ⛔ **No reason distinguishes the causes** (item 52): a separate *"no cached
#: publish"* answer would tell a caller which handles a contact holds an anchor
#: for, and nothing a caller does differs between the two.
_CODE_NOT_VERIFIED = "attestation_not_verified"


# ---------------------------------------------------------------------------
# Hash + path helpers
# ---------------------------------------------------------------------------


def encode_hash_segment(h: bytes) -> str:
    return h.hex()


def cert_internal_path(content_hash: bytes) -> str:
    return f"{INTERNAL_ROOT}/{CERT_SEGMENT}/{encode_hash_segment(content_hash)}"


def cert_public_path(content_hash: bytes) -> str:
    return f"{PUBLIC_ROOT}/{CERT_SEGMENT}/{encode_hash_segment(content_hash)}"


def cert_relationship_path(contact_id: bytes, content_hash: bytes) -> str:
    return (
        f"{RELATIONSHIPS_ROOT}/{encode_hash_segment(contact_id)}/"
        f"{CERT_SEGMENT}/{encode_hash_segment(content_hash)}"
    )


def contacts_quorum_publish_path(handle: bytes) -> str:
    """Cache path for a contact identity's quorum-publish, keyed by the
    contact's published handle (§5.1)."""
    return f"{CONTACTS_ROOT}/{encode_hash_segment(handle)}/{QUORUM_PUBLISH_LEAF}"


def controller_event_path(
    timestamp_ms: int,
    handler_id: str,
    attestation_hash: bytes,
    event_content_hash: bytes,
) -> str:
    """Per V7 PI-5: canonical path for a controller-events stream entry.

    Format:
        system/identity/events/{timestamp_ms}/{handler_id}/{attestation_hex}/{event_hex}

    The trailing event-content-hash segment makes the path unique by
    construction — identical events at the same instant collapse to the
    same path (idempotent).
    """
    return (
        f"{EVENTS_ROOT}/{timestamp_ms}/{handler_id}/"
        f"{encode_hash_segment(attestation_hash)}/"
        f"{encode_hash_segment(event_content_hash)}"
    )


def _emit_controller_event(
    ctx: HandlerContext,
    *,
    event_subkind: str,
    handler_id: str,
    attestation_hash: bytes,
    attestation_kind: str | None,
    error_code: str,
    error_detail: str,
    operation: str,
    timestamp_ms: int | None = None,
) -> bytes:
    """Construct + bind a `system/identity/event` entity per V7 PI-5.

    `event_subkind` MUST be EVENT_SUBKIND_RECOVERY_SIGNAL when the failed
    op left orphaned/inconsistent state requiring controller action (PI-3
    publish-MOVE rebind failure; PI-13 cap-cleanup partial failure), or
    EVENT_SUBKIND_FAILURE_OBSERVATION otherwise. Recovery-signal events
    MUST NOT be pruned until cleared (the tombstone IS the recovery signal).

    Returns the bound event entity's content hash.
    """
    if event_subkind not in (
        EVENT_SUBKIND_RECOVERY_SIGNAL, EVENT_SUBKIND_FAILURE_OBSERVATION,
    ):
        raise ValueError(f"invalid event_subkind: {event_subkind!r}")
    ts = timestamp_ms if timestamp_ms is not None else int(time.time() * 1000)
    event = Entity(
        type=EVENT_TYPE,
        data={
            "event_subkind": event_subkind,
            "handler_id": handler_id,
            "attestation_hash": attestation_hash,
            "attestation_kind": attestation_kind or "",
            "error_code": error_code,
            "error_detail": error_detail,
            "timestamp_ms": ts,
        },
    )
    event_hash = event.compute_hash()
    path = controller_event_path(ts, handler_id, attestation_hash, event_hash)
    emit_ctx = EmitContext.from_handler_grant(ctx, operation)
    ctx.emit_pathway.emit(path, event, emit_ctx)
    return event_hash


# ---------------------------------------------------------------------------
# Canonical storage path (§5.3)
# ---------------------------------------------------------------------------


def canonical_storage_path(
    att: Entity, ctx: HandlerContext,
) -> str | None:
    """Resolve the canonical storage path for an identity-context
    attestation. Path resolution is purely a function of the attestation's
    own `properties` (§5.3) — no runtime shape lookup.

    Per V7 PI-12 (mode normative-job pin): `properties.mode` is a
    storage-path selector. The (kind, function, mode, [contact_id]) tuple
    deterministically computes this path. Audience semantics, sync semantics,
    and handle-bearing semantics are derived from path namespace and
    (kind, function), NOT from `mode` independently:

    | Path namespace                       | Audience              | Sync      | Handle-bearing                                                              |
    |--------------------------------------|-----------------------|-----------|-----------------------------------------------------------------------------|
    | `system/identity/internal/cert/...`  | own agents only       | none      | iff function=identifier (4-key) OR sub-controller chain terminates here     |
    | `system/identity/public/cert/...`    | all contacts          | two-tier  | iff function=controller (3-key default)                                     |
    | `system/identity/relationships/.../` | named contact only    | three-tier| no (relationship-mode certs are not handles)                                |
    | `embedded` (no tree path)            | cap-envelope holders  | none      | no (embedded certs are ephemeral)                                           |
    """
    props = att.data.get("properties") or {}
    kind = props.get("kind")

    if kind == KIND_IDENTITY_CERT:
        return _canonical_cert_path(att)

    if kind in IDENTITY_LIFECYCLE_KINDS or kind == KIND_REVOCATION:
        target_hash = _normalize_hash(props.get("target_cert"))
        if target_hash is None and kind == KIND_REVOCATION:
            # Revocations targeting non-cert entities don't have target_cert;
            # use att.attested as the target.
            target_hash = _normalize_hash(att.data.get("attested"))
        if target_hash is None:
            return None
        target = ctx.emit_pathway.content_store.get(target_hash)
        if target is None or target.type != ATTESTATION_TYPE:
            return None
        # ⭐ **A rotation may target a rotation, and a rotation has no `mode`.**
        # §5.3 says a lifecycle event takes its target's tier, and
        # `_canonical_cert_path` reads `properties.mode` — which a handoff or
        # a recovery does not have. So *a recovery of a handoff* resolved to
        # no path and the create answered `400`, with nothing to say why.
        # go hit the same wall from the other side (`ROUTING-2026-11-05-d` §2,
        # shape 3: *"`same_tier_path` reads the target's `mode`, and a rotation
        # has none"*) and IDENTITY §5.3 is silent on it, so go is sending it to
        # arch as a reading. The tier is the one the **cert** at the end of the
        # rotation chain sits in; the walk is bounded because each hop must
        # name a distinct earlier statement.
        target = _follow_rotations_to_cert(target, ctx)
        if target is None:
            return None
        target_path = _canonical_cert_path(target)
        if target_path is None:
            return None
        # Inherit the target's audience tier; replace the trailing
        # `cert/{old_hex}` with `cert/{this_hex}`.
        prefix = target_path.rsplit(f"/{CERT_SEGMENT}/", 1)[0]
        return f"{prefix}/{CERT_SEGMENT}/{encode_hash_segment(att.compute_hash())}"

    return None


#: How many rotations one chain may be followed through when resolving a
#: lifecycle event's tier. A cycle cannot form (each hop names an existing
#: statement by content hash) but a long legitimate chain still should not
#: turn a path resolution into an unbounded walk.
_TIER_WALK_LIMIT = 16


def _follow_rotations_to_cert(
    att: Entity, ctx: HandlerContext,
) -> Entity | None:
    """``att`` itself, or the `identity-cert` at the end of its rotation
    chain — whichever carries the `mode` that decides a tier (§5.3)."""
    seen: set[bytes] = set()
    current = att
    for _ in range(_TIER_WALK_LIMIT):
        props = current.data.get("properties") or {}
        if props.get("kind") not in (
            KIND_ROTATION_HANDOFF, KIND_ROTATION_RECOVERY,
        ):
            return current
        h = current.compute_hash()
        if h in seen:
            return None
        seen.add(h)
        nxt_hash = _normalize_hash(props.get("target_cert"))
        if nxt_hash is None:
            return None
        nxt = ctx.emit_pathway.content_store.get(nxt_hash)
        if nxt is None or nxt.type != ATTESTATION_TYPE:
            return None
        current = nxt
    return None


def _canonical_cert_path(att: Entity) -> str | None:
    """Per-mode dispatch for `kind=identity-cert` and (recursively) for
    lifecycle events resolving their target's tier."""
    props = att.data.get("properties") or {}
    h = att.compute_hash()
    mode = props.get("mode")
    if mode == MODE_INTERNAL:
        return cert_internal_path(h)
    if mode == MODE_PUBLIC:
        return cert_public_path(h)
    if mode == MODE_PER_RELATIONSHIP:
        contact_id = _normalize_hash(props.get("contact_id"))
        if contact_id is None:
            return None
        return cert_relationship_path(contact_id, h)
    if mode == MODE_EMBEDDED:
        return None  # embedded in cap envelope; no tree path
    return None


# ---------------------------------------------------------------------------
# Identity-specific helpers (§3.6)
# ---------------------------------------------------------------------------


def _validate_function_mode(
    function: str,
    mode: str,
    attesting: bytes | None,
    ctx: HandlerContext,
) -> dict[str, Any] | None:
    """V7 PI-11 — per-function valid-modes enforcement (§4.2 table).

    Per the EXTENSION-IDENTITY §4.2 normative table:
      - controller (top-level, attesting = quorum_id):  {public, internal}
      - controller (sub-controller, attesting = peer):   {internal}
      - agent:                                           {internal, public,
                                                          per-relationship, embedded}
      - identifier (4-key advanced only):                {internal}
      - <app-defined>:                                   per app convention;
                                                          identity does not enforce here

    Top-level vs sub-controller is determined by whether `attesting` resolves
    to a quorum-id in the local tree. App-defined functions skip this check;
    apps that ship custom function values declare valid modes in their own
    validator extension.

    Returns an `_error(...)` payload on invalid combination, or None on pass.
    The error envelope carries `function`, `attempted_mode`, and
    `valid_modes_for_function` for diagnostic clarity.
    """
    if function == FUNCTION_CONTROLLER:
        is_top_level = attesting is not None and is_quorum_id(attesting, ctx)
        if is_top_level:
            valid = (MODE_PUBLIC, MODE_INTERNAL)
        else:
            valid = (MODE_INTERNAL,)
    elif function == FUNCTION_AGENT:
        valid = (MODE_INTERNAL, MODE_PUBLIC, MODE_PER_RELATIONSHIP, MODE_EMBEDDED)
    elif function == FUNCTION_IDENTIFIER:
        valid = (MODE_INTERNAL,)
    else:
        # App-defined function: identity does not enforce; apps validate.
        return None

    if mode not in valid:
        return _error(
            400, "invalid_mode_for_function",
            f"function={function!r} does not allow mode={mode!r}",
            function=function,
            attempted_mode=mode,
            valid_modes_for_function=list(valid),
        )
    return None


def valid_functions() -> frozenset[str]:
    """Standard cert function values (§3.6). App-defined functions pass
    through the `identity-cert` validator's any-string fallback."""
    return VALID_FUNCTIONS


def identity_lifecycle_kinds() -> frozenset[str]:
    """Identity-context attestation kinds that are NOT identity-cert."""
    return IDENTITY_LIFECYCLE_KINDS


def lookup_target_cert(
    target_ref: Entity | bytes,
    ctx: HandlerContext,
) -> Entity | None:
    """Resolve a `properties.target_cert` reference (or a lifecycle
    attestation carrying one) to the cert entity it targets."""
    if isinstance(target_ref, Entity):
        props = target_ref.data.get("properties") or {}
        target_hash = _normalize_hash(props.get("target_cert"))
    else:
        target_hash = _normalize_hash(target_ref)
    if target_hash is None:
        return None
    return ctx.emit_pathway.content_store.get(target_hash)


def identity_confers_function(
    att: Entity, function_name: str, ctx: HandlerContext,
    *, _visited: frozenset[bytes] | None = None,
) -> bool:
    """Per IDENTITY §3.6 v3.3 (SI-13): does `att` confer `function_name`
    on `att.attested`? Handles both identity-cert (direct function field)
    and lifecycle kinds (function inherited from target_cert).

    Identity-retirement returns False — the function is being retired,
    not conferred."""
    h = att.compute_hash()
    visited = _visited or frozenset()
    if h in visited:
        return False
    visited = visited | {h}

    props = att.data.get("properties") or {}
    kind = props.get("kind")
    if kind == KIND_IDENTITY_CERT:
        return props.get("function") == function_name
    if kind in (KIND_ROTATION_HANDOFF, KIND_ROTATION_RECOVERY):
        target = lookup_target_cert(att, ctx)
        if target is None:
            return False
        return identity_confers_function(target, function_name, ctx, _visited=visited)
    if kind == KIND_RETIREMENT:
        return False
    return False


class _Holder:
    """One head of a rotation road (repair set §7.12 rule 1): the statement
    that makes its `attested` key hold the function now, and its road back
    to the root, head first."""

    __slots__ = ("statement", "road")

    def __init__(self, statement: Entity, road: tuple[Entity, ...]) -> None:
        self.statement = statement
        self.road = road

    @property
    def key(self) -> bytes | None:
        return _normalize_hash(self.statement.data.get("attested"))


class _Roads:
    """One walk's result: its heads, and every counted statement on a road —
    heads and links."""

    __slots__ = ("heads", "counted")

    def __init__(self) -> None:
        self.heads: list[_Holder] = []
        self.counted: list[Entity] = []

    def holder_keys(self) -> set[bytes]:
        return {h.key for h in self.heads if h.key is not None}

    def road_keys(self) -> set[bytes]:
        """Every key a counted statement names. A link's key still signs what
        it signed (§4.3), so these are the keys a binding may chain to."""
        out: set[bytes] = set()
        for s in self.counted:
            k = _normalize_hash(s.data.get("attested"))
            if k is not None:
                out.add(k)
        return out

    def is_head(self, att: Entity) -> bool:
        h = att.compute_hash()
        return any(x.statement.compute_hash() == h for x in self.heads)

    def is_counted(self, att: Entity) -> bool:
        h = att.compute_hash()
        return any(s.compute_hash() == h for s in self.counted)


def _handoffs_of(s: Entity, ctx: HandlerContext) -> list[Entity]:
    """§7.12 rule 1's *next step* from ``s``: a handoff whose `target_cert` is
    ``s``, found through the `attesting` index — its `attesting` is ``s``'s
    `attested` (§4.3). `find_attestations_by`, never `_targeting` (rule 2)."""
    key = _normalize_hash(s.data.get("attested"))
    if key is None:
        return []
    s_hash = s.compute_hash()
    return find_attestations_by(
        key,
        lambda a, _c: (
            (a.data.get("properties") or {}).get("kind") == KIND_ROTATION_HANDOFF
            and _normalize_hash(
                (a.data.get("properties") or {}).get("target_cert"),
            ) == s_hash
        ),
        ctx,
    )


def _function_holders(
    quorum_id: bytes, function_name: str, ctx: HandlerContext,
    *, as_of: int | None = None,
) -> _Roads:
    """Repair set §7.12 `[MUST]` — **the holders of a function under a quorum
    are the heads of its rotation roads**, defined once (G-1).

    A **root** is a statement whose `attesting` is the quorum and that confers
    the function: an `identity-cert` or an `identity-rotation-recovery`. A
    **next step** from S is a handoff of S. A statement is **admitted** when
    `identity_verify_link` passes for it, and **counts** when it is admitted
    and not ended (§7.15 rule 2). A statement with an admitted next step is a
    **link**, ended or not (§7.12 rule 1 amended, cut H-1). The holders are
    the counted statements reached from a counted root by counted next steps
    that are not links.

    ⛔ **Every reader of *"who holds controller under Q now"* asked for Q's
    own statements, and a handoff's `attesting` is the old key** — so no
    reader here ever saw one. After a graceful roll the new key held no cap,
    was not the resolved controller and was not anchored, while the old key
    kept all three with no end but time.

    ⛔ **H-1: a recovery or retirement of a handoff revived the key that
    handed off.** Ending H stopped it counting, so C had no counted next step
    and was a head again beside the recovery's key. A quorum that does not
    know which key leaked recovers the road's head, and reviving C returns
    the function to the thief when C's key was the leak. A *revocation* of H
    is different: H is then not admitted at all, and C is the head again.

    ⛔ **H-6: *admitted* was identity's `admissible` and liveness**, steps 1,
    2 and 4. So the anchor's own revocation of H (step 3) left k2 holding,
    with every cert k2 signed then refused as a chain link — the anchor's
    revocation was weaker than the key it revoked. And a `public` handoff to
    a §9.2-confined key (step 4a) moved the function.

    ⚠ **A road past `max_depth` yields no holder** (ATTESTATION §9.1): a head
    past the bound is not known to be one. ⚠ **One walk is one top-level
    verification** (§7.15), so each statement's link verdict is asked once.
    """
    with _OneVerification():
        return _function_holders_walk(quorum_id, function_name, ctx, as_of)


def _function_holders_walk(
    quorum_id: bytes, function_name: str, ctx: HandlerContext,
    as_of: int | None,
) -> _Roads:
    out = _Roads()
    seen: set[bytes] = set()

    def admitted(s: Entity) -> bool:
        return identity_verify_link(s, ctx, as_of=as_of)[0]

    def counts(s: Entity) -> bool:
        # ⛔ **Not ended is item 57's and §5.1's, and both were live here.**
        # Without it the walk found BOTH a recovered cert and its recovery, and
        # the lowest-hash tie-break answered the **compromised key** whenever
        # the target sorted first; and a retired cert was enumerated by the
        # next `:configure`, which **minted its cap again**.
        return admitted(s) and not _ended_under(s, ctx)

    def walk(road: tuple[Entity, ...]) -> None:
        s = road[0]
        out.counted.append(s)
        nxt = []
        link = False
        for n in _handoffs_of(s, ctx):
            if not admitted(n):
                continue
            link = True
            nh = n.compute_hash()
            if nh in seen or _ended_under(n, ctx):
                continue
            seen.add(nh)
            nxt.append(n)
        if not nxt:
            if not link:
                out.heads.append(_Holder(s, road))
            return
        if len(road) >= DEFAULT_MAX_DEPTH:
            return
        for n in nxt:
            walk((n, *road))

    roots = find_attestations_by(
        quorum_id,
        lambda a, c: (
            (a.data.get("properties") or {}).get("kind")
            in (KIND_IDENTITY_CERT, KIND_ROTATION_RECOVERY)
            and identity_confers_function(a, function_name, c)
        ),
        ctx,
    )
    for root in roots:
        rh = root.compute_hash()
        if rh in seen or not counts(root):
            continue
        seen.add(rh)
        walk((root,))
    return out


def _controller_holders(quorum_id: bytes, ctx: HandlerContext) -> _Roads:
    """The set every reader of §7.12 rule 2 reads for `controller`, now."""
    return _function_holders(quorum_id, FUNCTION_CONTROLLER, ctx)


def _handoff_verifies(h: Entity, ctx: HandlerContext) -> bool:
    """A handoff, judged without `lifecycle_applies`: shape, item 55's
    `attesting == target.attested`, and the dual signature.

    ⛔⛔ **Two readers need this and must NOT use identity's `admissible`.**
    `admissible` runs `lifecycle_applies`, which refuses a handoff whose target
    is ended — so after a recovery of C, `admissible` no longer reaches the
    handoffs descending from C, and the cascade that has to end their keys
    (§7.11 rule 2 amended) would find none. And the anchor's certified check
    is *called from* `lifecycle_applies`, so walking handoffs there through
    `admissible` recurses: handoff → its target's recovery → the anchor → the
    certified check → the handoff.
    """
    if not _identity_structure_ok(h):
        return False
    if (h.data.get("properties") or {}).get("kind") != KIND_ROTATION_HANDOFF:
        return False
    target = lookup_target_cert(h, ctx)
    if target is None:
        return False
    old_key = _normalize_hash(target.data.get("attested"))
    new_key = _normalize_hash(h.data.get("attested"))
    if old_key is None or new_key is None:
        return False
    if _normalize_hash(h.data.get("attesting")) != old_key:
        return False
    return verify_specific_signer(h, old_key, ctx) and verify_specific_signer(
        h, new_key, ctx,
    )


def _descendant_keys(s: Entity, ctx: HandlerContext) -> list[bytes]:
    """``s``'s `attested`, then every key a handoff descending from ``s``
    names: the keys an ending of ``s`` ends as holders (§3.6
    `identity_is_ended`, §7.11 rule 2 amended). The handoffs are ended, so
    their liveness is not asked — only that they verify."""
    keys: list[bytes] = []
    first = _normalize_hash(s.data.get("attested"))
    if first is not None:
        keys.append(first)
    seen = {s.compute_hash()}
    frontier = [s]
    for _ in range(DEFAULT_MAX_DEPTH):
        if not frontier:
            break
        nxt: list[Entity] = []
        for f in frontier:
            for n in _handoffs_of(f, ctx):
                nh = n.compute_hash()
                if nh in seen or not _handoff_verifies(n, ctx):
                    continue
                seen.add(nh)
                k = _normalize_hash(n.data.get("attested"))
                if k is not None and k not in keys:
                    keys.append(k)
                nxt.append(n)
        frontier = nxt
    return keys


def _road_root(s: Entity, ctx: HandlerContext) -> Entity | None:
    """The root of the road ``s`` is on: ``s`` itself, or the first statement
    that is not a handoff, followed back through `target_cert`."""
    current = s
    seen: set[bytes] = set()
    for _ in range(DEFAULT_MAX_DEPTH):
        props = current.data.get("properties") or {}
        if props.get("kind") != KIND_ROTATION_HANDOFF:
            return current
        h = current.compute_hash()
        if h in seen:
            return None
        seen.add(h)
        nxt = lookup_target_cert(current, ctx)
        if nxt is None or nxt.type != ATTESTATION_TYPE:
            return None
        current = nxt
    return None


def walk_cert_chain_to_current_controller(
    quorum_id: bytes, ctx: HandlerContext,
    *, as_of: int | None = None,
) -> Entity | None:
    """Per IDENTITY §3.6 v3.3: live top-level controller cert under the
    given quorum_id at `as_of`. When `as_of` is None, returns the
    current live controller. Predicate uses `identity_confers_function`
    so rotation-handoff / rotation-recovery attestations ARE
    chain-walkable (they inherit the function from their target_cert).

    Multi-controller deployments (multiple concurrent live top-level
    controllers) tie-break by lowest content_hash.

    ⛔ **A candidate counts only if it VERIFIES as `quorum_id`'s statement**
    (companion item 15, relayed as go `ROUTING-2026-11-02-b` §3, routed to arch
    as A-G-02a-2 for the text). §3.6 kept candidates by `attesting` and
    `is_attestation_live` alone — and *find the live X* is not *find X*:
    liveness is a question about **what else exists** and never checks a
    statement's own signature (ATTESTATION §4.3). Built that way, one unsigned
    `{attesting: I, attested: X, function: controller}` made X the controller
    of member I **in every identity-resolved group I belongs to**, with no key
    involved anywhere.

    ⚠ **The verifier is IDENTITY's own `admissible`, not the substrate
    default.** `attesting` here is a quorum, which has no key and which no
    signature names as `signer`, so the single-signature default refuses every
    genuine controller cert. Identity's narrowing is steps 1 and 4 of
    `identity_verify_cert` — structure, then the topology-appropriate
    signature, which is K-of-N for a quorum (item 18).

    ⭐ **Cut G: it reads the holders** (§7.12 rule 2), the lowest
    `content_hash` among them, so a handoff moves the resolved controller.
    Cut H-6: the filter above is `_function_holders`' *counts* —
    `identity_verify_link` at `as_of`, and not ended (item 57) — applied to
    every statement on a road. ⚠ The resolver calls it directly, because the
    quorum resolution's recursion bound rides a context variable here and so
    spans every verification it makes (go `-10-i` §1's rule).
    """
    heads = _function_holders(
        quorum_id, FUNCTION_CONTROLLER, ctx, as_of=as_of,
    ).heads
    if not heads:
        return None
    return min((h.statement for h in heads), key=lambda c: c.compute_hash())


def resolve_controller_for_grants(
    peer_config: Entity, ctx: HandlerContext,
) -> Entity | None:
    """Per §3.2 normative rule: the live top-level controller cert this
    peer's controller_grants apply to. Sub-controllers do NOT inherit;
    they get separate V7 caps."""
    trusted_quorum = _normalize_hash(peer_config.data.get("trusts_quorum"))
    if trusted_quorum is None:
        return None
    return walk_cert_chain_to_current_controller(trusted_quorum, ctx)


# ---------------------------------------------------------------------------
# Topology dispatch (§3.6)
# ---------------------------------------------------------------------------


class _Topology:
    __slots__ = ("mode", "signers", "threshold", "expected_signer", "reason")

    def __init__(
        self, mode: str,
        *, signers: list[bytes] | None = None,
        threshold: int | None = None,
        expected_signer: bytes | None = None,
        reason: str | None = None,
    ) -> None:
        self.mode = mode
        self.signers = signers
        self.threshold = threshold
        self.expected_signer = expected_signer
        self.reason = reason


def identity_topology_for(
    att: Entity, ctx: HandlerContext,
) -> _Topology | None:
    """Per §3.6 topology dispatch on `properties.kind` + `properties.function`
    + `is_quorum_id(att.attesting)`. Returns None on dispatch failure
    (caller surfaces it as a verification error)."""
    props = att.data.get("properties") or {}
    kind = props.get("kind")
    function = props.get("function")
    attesting = _normalize_hash(att.data.get("attesting"))
    if attesting is None:
        return None

    if kind == KIND_IDENTITY_CERT:
        attesting_is_quorum = is_quorum_id(attesting, ctx)
        if function == FUNCTION_CONTROLLER and attesting_is_quorum:
            try:
                signers, threshold, _mode = current_signer_set(attesting, ctx)
            except (
                QuorumChainForked, QuorumResolverUnavailable,
                LookupError, ValueError,
            ) as e:
                return _Topology(TOPOLOGY_K_OF_N, reason=str(e))
            return _Topology(
                TOPOLOGY_K_OF_N, signers=signers, threshold=threshold,
            )
        # Sub-controller, agent, identifier, app-defined → single-sig.
        return _Topology(TOPOLOGY_SINGLE, expected_signer=attesting)

    if kind == KIND_ROTATION_HANDOFF:
        target = lookup_target_cert(att, ctx)
        if target is None:
            return None
        # Dual-sig: old key (= target.attested = att.attesting) AND new
        # key (= att.attested).
        old_key = _normalize_hash(target.data.get("attested"))
        new_key = _normalize_hash(att.data.get("attested"))
        if old_key is None or new_key is None:
            return None
        return _Topology(TOPOLOGY_DUAL, signers=[old_key, new_key])

    if kind in (KIND_ROTATION_RECOVERY, KIND_RETIREMENT):
        # K-of-N from quorum (att.attesting is the quorum_id).
        try:
            signers, threshold, _mode = current_signer_set(attesting, ctx)
        except (
            QuorumChainForked, QuorumResolverUnavailable,
            LookupError, ValueError,
        ) as e:
            return _Topology(TOPOLOGY_K_OF_N, reason=str(e))
        return _Topology(
            TOPOLOGY_K_OF_N, signers=signers, threshold=threshold,
        )

    return None


def identity_is_quorum_link(att: Entity, ctx: HandlerContext) -> bool:
    """Terminate predicate for chain walks: True if `att.attesting` is a
    quorum_id (i.e., att is a top-level cert)."""
    attesting = _normalize_hash(att.data.get("attesting"))
    if attesting is None:
        return False
    return is_quorum_id(attesting, ctx)


def _identity_structure_ok(att: Entity) -> bool:
    """Step 1 of `identity_verify_cert`, on its own — shape only.

    Extracted because item 18 makes it half of identity's `admissible`, and a
    second copy of these predicates is a second chance for the two to drift.
    """
    if att.type != ATTESTATION_TYPE:
        return False
    props = att.data.get("properties") or {}
    kind = props.get("kind")
    if kind != KIND_IDENTITY_CERT and kind not in IDENTITY_LIFECYCLE_KINDS:
        return False
    if kind == KIND_IDENTITY_CERT:
        function = props.get("function")
        if not isinstance(function, str) or not function:
            return False
        if props.get("mode") not in ALL_MODES:
            return False
        if props.get("mode") == MODE_PER_RELATIONSHIP:
            if _normalize_hash(props.get("contact_id")) is None:
                return False
    if kind in IDENTITY_LIFECYCLE_KINDS:
        if _normalize_hash(props.get("target_cert")) is None:
            return False
    return True


def _identity_admissible(ctx: HandlerContext) -> Any:
    """IDENTITY's `admissible` — companion item 18 `[MUST]`.

    > *"Step 2 calls `is_attestation_live` with identity's `admissible`: steps
    > 1 and 4 of `identity_verify_cert` applied to the candidate (structure,
    > then topology-appropriate signature)."*

    ⚠ **A NARROWING of the substrate default, never a widening.** The default
    is *verified as its own `attesting` party's*, which is single-signature;
    identity's topologies are single, dual and K-of-N, so the substrate default
    would **refuse** a correctly K-of-N-signed quorum statement. Narrowing to
    the topology-appropriate check is what §4.3 permits (*"a consumer MAY
    narrow it, never widen it"*) — and it is still a verification, which is
    the property that makes narrowing safe.

    ⛔ **Steps 2, 3 and 5 are deliberately NOT part of it.** Including liveness
    would recurse (liveness is what calls this), and including the chain walk
    would make every candidate's admissibility depend on a walk that is itself
    looking for admissible candidates. The signature and the shape are the two
    questions that can be asked of a candidate alone.

    ⛔⛔ **IT DISPATCHES ON KIND, AND IT MUST: A REVOCATION IS NOT AN IDENTITY
    KIND, SO THE NARROWING ALONE REFUSES EVERY REVOCATION AND NOTHING IS EVER
    REVOCABLE THROUGH A READER THAT PASSES IT.** *Measured 2026-11-02 by
    `convergence.quorum_revocation_counts_role_recognition`: after a 2-of-3
    quorum revoked controller cert R with two signatures, an agent under R was
    still recognized.* `_identity_structure_ok` refuses any `kind` outside
    `identity-cert` and the lifecycle set, and `identity_topology_for` has no
    case for a revocation — so a predicate built from steps 1 and 4 alone says
    *inadmissible* to the one statement whose whole job is to change liveness's
    answer, and the certificate it kills reads as live.
    **This is a FAIL-OPEN, and it is the exact shape item 18 read literally
    produces** — which `identity_verify_cert`'s step 3 already documents as
    DRAFT 4's correction to item 18, and which this function then reproduced
    one layer down. Step 3 verifies a revocation with the **substrate's**
    `verify_attestation_signature` for precisely this reason.

    So: an identity kind is judged by identity's narrowing; **anything else is
    judged by the substrate default** — *verified as its own `attesting`
    party's*, which is K-of-N under QUORUM §4.1 when that party is a quorum.
    Both arms verify, so this is still a narrowing of *"anything counts"* and
    never a widening of *"unverified counts"*.

    ⚠ **The cheap mistake to avoid is making the `else` arm `True`.** That
    reintroduces item 15's hole for every non-identity statement — an unsigned
    revocation naming the right party would kill any certificate whose hash is
    public, which is a remote denial with no key involved.
    """
    def admissible(att: Entity) -> bool:
        if att.type != ATTESTATION_TYPE:
            return False
        props = att.data.get("properties") or {}
        kind = props.get("kind")
        if kind == KIND_IDENTITY_CERT or kind in IDENTITY_LIFECYCLE_KINDS:
            if not _identity_structure_ok(att):
                return False
            return _identity_topology_signature_ok(att, ctx)
        if kind == KIND_REVOCATION:
            return _revocation_counts(att, ctx)
        return verify_attestation_signature(att, ctx)

    return admissible


def _revocation_counts(rev: Entity, ctx: HandlerContext) -> bool:
    """Does this revocation count at this reader? Companion item 56 `[MUST]`.

    > *"It enters through identity's `admissible` (item 18), so
    > `is_attestation_live` counts only such a revocation."*

    Two arms, and the split is load-bearing:

    - **A self-revocation** (`rev.attesting == target.attesting`) is the
      primitive layer's, ATTESTATION §4.3, and asks no authority question.
      Item 56 leaves it untouched in terms.
    - **An authority revocation** of an `identity-cert` must come from the
      reader's own anchor for the target (item 55's table).

    ⛔ **Putting the anchor condition on BOTH arms breaks ordinary revocation,
    and it is an easy mistake to make here.** An agent cert's own controller
    revoking it has `rev.attesting == C`, while the anchor for that cert is the
    **quorum** — so an anchor test applied to a self-revocation refuses every
    controller's revocation of its own agent certs. The question item 56 asks
    is *who else may end this cert*, not *may its own issuer*.

    A revocation of anything that is not an `identity-cert` keeps the substrate
    rule: a quorum event's revocation is QUORUM's question (items 26, 33).
    """
    if not verify_attestation_signature(rev, ctx):
        return False
    props = rev.data.get("properties") or {}
    target_hash = _normalize_hash(props.get("target_cert"))
    if target_hash is None:
        target_hash = _normalize_hash(rev.data.get("attested"))
    if target_hash is None:
        return True
    target = ctx.emit_pathway.content_store.get(target_hash)
    if target is None or target.type != ATTESTATION_TYPE:
        return True
    target_props = target.data.get("properties") or {}
    if target_props.get("kind") != KIND_IDENTITY_CERT:
        return True

    revoker = _normalize_hash(rev.data.get("attesting"))
    if revoker is not None and revoker == _normalize_hash(
        target.data.get("attesting"),
    ):
        return True  # self-revocation (ATTESTATION §4.3), unchanged
    return revoker is not None and identity_is_authorized_revoker(
        revoker, target, ctx,
    )


def identity_admissible(ctx: HandlerContext) -> Any:
    """IDENTITY's `admissible`, for a consumer outside this module.

    ⭐ **Every reader of an identity cert needs this one, and the substrate
    default is the wrong narrowing for all of them.** The default is *verified
    as its own `attesting` party's*, which is single-signature — but an
    identity cert's `attesting` is a quorum or a controller peer, and a quorum
    has no key. ROLE's recognition path reached for plain liveness because
    there was no exported verifier it could reach for instead, and that is how
    `identity_required` came to be satisfied by an unsigned attestation.
    """
    return _identity_admissible(ctx)


def _identity_find_authorizing(
    peer_hash: bytes, ctx: HandlerContext,
) -> list[Entity]:
    """Identity-specific chain-walk hook: **every** statement conferring a
    function on `peer_hash` that `identity_verify_link` accepts and that is
    not ended, in ascending `content_hash` order.

    ⛔ **It returned `min(live)` — one candidate — and that is companion item
    16's defect.** Any party able to bind its own correctly signed cert about
    this peer, with a lower content hash, made the genuine chain fail: the walk
    committed to the lower hash and could not terminate. Returning the list
    lets the walk try the next one.

    ⛔⛔ **Cut H-6 (repair set §7.15 rule 1): a candidate is kept only where
    `identity_verify_link` passes for it** — steps 1–4a, step 3 and §9.2
    included. It kept candidates by identity's `admissible` and liveness
    (steps 1, 2 and 4), and `identity_verify_cert` then checked the one chain
    the walk returned, so a revoked link tried first refused a cert with a
    good second road.

    ⛔ **It took `identity-cert` only, so a handoff's or a recovery's key had
    no road** (§7.14 item 5: *"a handoff's key, a recovery's key and a
    sub-controller, all of which `identity_verify_cert` step 5 already
    follows"* — and at this seat it did not). §3.6 defines this step as the
    default with the ended certs removed. ⚠ **A retirement is not taken**,
    and that is narrower than the text: a retirement's `attesting` is the
    quorum and its `attested` the retired key, so the default would make a
    retirement the quorum link that lets the retired key keep authorizing.
    It confers nothing (`identity_confers_function`), so it authorizes
    nothing. Routed as `SA-PY-126`.
    """
    candidates = find_attestations_targeting(
        peer_hash,
        lambda a, _c: (a.data.get("properties") or {}).get("kind")
        in _AUTHORIZING_KINDS,
        ctx,
    )
    kept = [
        c for c in candidates
        if identity_verify_link(c, ctx)[0]
        # Item 57's third site: everything descending from an ended cert
        # loses its chain with it, so the order a handoff and a recovery
        # arrive in changes nothing.
        and not _ended_under(c, ctx)
    ]
    return sorted(kept, key=lambda c: c.compute_hash())


#: The kinds `_identity_find_authorizing` may return: the statements that
#: confer a function on their `attested` key.
_AUTHORIZING_KINDS = (
    KIND_IDENTITY_CERT, KIND_ROTATION_HANDOFF, KIND_ROTATION_RECOVERY,
)


def _is_handle_bearing(cert: Entity, ctx: HandlerContext) -> bool:
    """Companion item 60 `[MUST]` — *handle-bearing* is one line.

    > *"An `identity-cert` is handle-bearing iff it is `function=identifier`,
    > or `function=controller` **bound under `system/identity/public/cert/`**.
    > A controller under `internal/cert/` is not handle-bearing, whether or not
    > sub-controller chains end at it. A rotation (handoff or recovery) is
    > handle-bearing iff its `target_cert` is."*

    ⚠ **By function AND path, which is the whole correction.** §4.2's table
    said an internal cert is handle-bearing *"iff function=identifier OR
    function=controller sub-controller chains terminate here"*, and that clause
    is struck: it disagreed with §4.2's own four-key worked example. Deciding
    by function alone makes a retirement of a four-key internal controller name
    **the controller's own entry**, which no contact holds — so the retirement
    reaches nobody and reads as applied.

    ⚠ **The path is read from the tree, not from `properties.mode`.** The two
    agree for a controller cert (`publish_attestation` moves only agent certs),
    and item 60 says *path*; a cert bound nowhere falls back to its declared
    mode, which is all a reader has for one it has only been handed.
    """
    props = cert.data.get("properties") or {}
    kind = props.get("kind")

    if kind in (KIND_ROTATION_HANDOFF, KIND_ROTATION_RECOVERY):
        target = lookup_target_cert(cert, ctx)
        if target is None:
            return False
        return _is_handle_bearing(target, ctx)

    if kind != KIND_IDENTITY_CERT:
        return False
    function = props.get("function")
    if function == FUNCTION_IDENTIFIER:
        return True
    if function != FUNCTION_CONTROLLER:
        return False

    h = cert.compute_hash()
    tree = ctx.emit_pathway.entity_tree
    if tree.get(tree.normalize_uri(cert_public_path(h))) == h:
        return True
    if tree.get(tree.normalize_uri(cert_internal_path(h))) == h:
        return False
    return props.get("mode") == MODE_PUBLIC


def _lifecycle_events_targeting(
    cert_hash: bytes, kinds: tuple[str, ...], ctx: HandlerContext,
) -> list[Entity]:
    """Bound lifecycle attestations whose `properties.target_cert` is
    ``cert_hash``. A lifecycle event names its target in `properties`, not in
    `attested`, so the substrate's `find_attestations_targeting` does not find
    one."""
    out: list[Entity] = []
    for kind in kinds:
        for att in find_attestations_with_kind(kind, ctx):
            props = att.data.get("properties") or {}
            if _normalize_hash(props.get("target_cert")) == cert_hash:
                out.append(att)
    return out


def _ended_under(cert: Entity, ctx: HandlerContext) -> bool:
    """Has a retirement or an **applied recovery** ended this cert?

    Companion item 57 `[MUST]`, and §5.1 for the retirement half:

    > *"Where a reader applies a recovery (item 55), its `target_cert` is
    > treated as a retired cert is (§5.1.1): no `enumerate_live_*` walk,
    > `walk_cert_chain_to_current_controller`, `resolve_controller_for_grants`
    > or identity `find_authorizing` step returns it as live."*

    ⛔ **Both halves were missing here.** §5.1 has said since it landed that
    retiring a cert *"MUST update both indexes such that subsequent
    `enumerate_live_*` walks no longer return the retired cert as live"*, and
    nothing in this module read a retirement when enumerating: `:configure`
    revoked the peer→controller cap in `process_attestation` and then **minted
    it again on the next configure**. go found the same at its own seat and
    asked each seat to check. The recovery half is item 57's, found by the
    conformance anchor: a recovery carries `target_cert` and not `supersedes`,
    so by ATTESTATION §4.3 the recovered cert stays live, and
    `walk_cert_chain_to_current_controller` took the **lowest hash** among the
    target and the recovery — answering the compromised key about half the
    time, and deterministically whenever the target sorted first.

    ⛔⛔ **This is NOT in `admissible`, and that is deliberate** (go's §2, which
    is right): `admissible` also decides **supersession**, so a retired
    successor filtered out there would **revive the cert it superseded**. The
    filter belongs at the walks and enumerations — the readers that ask *which
    cert holds this function now* — not at the predicate that asks *does this
    statement count at all*.

    ⚠ **The recovery itself keeps the function.** `identity_confers_function`
    reads the target's `properties`, never its liveness (item 57), so ending
    the target does not end the recovery that replaced it.
    """
    admissible = _identity_admissible(ctx)
    for event in _lifecycle_events_targeting(
        cert.compute_hash(), (KIND_RETIREMENT, KIND_ROTATION_RECOVERY), ctx,
    ):
        # `admissible` carries item 55's anchor check for a lifecycle event,
        # so an event this reader does not apply ends nothing.
        if not admissible(event):
            continue
        if not is_attestation_live(event, ctx, admissible=admissible):
            continue
        return True
    return False


def cached_anchor(
    handle: bytes, ctx: HandlerContext,
) -> tuple[Entity | None, bool]:
    """The cached `quorum-publish` for ``handle``, and whether it is **dead**.

    Companion item 50 `[MUST]`: *"A contact whose cached publish its quorum has
    revoked keeps the entry, marked dead. §9.4 refuses every recovery against
    it, and the no-entry rule does not apply to it."*

    ⭐ **Deadness is DERIVED, not stored.** The entry is a hash binding, and
    whether its publish carries a verified revocation by its own quorum is a
    question the tree already answers — so there is no second piece of state to
    keep consistent, and an entry cannot be *marked* dead by anything other
    than the revocation that makes it so. A stored flag would be a second
    source of truth for one fact, which is how a cache and the thing it caches
    stop agreeing.

    ⚠ **A dead entry is not an absent one** (item 50's reason): an entry that
    read as empty would reopen item 54's first-seed race, letting any quorum
    re-seed the slot by killing the publish in it.

    ⛔ **And *dead* is REVOKED, not *not live*.** The first build here derived
    it as `not is_attestation_live(cached)`, which is *superseded or revoked* —
    and a **superseded** cached publish is exactly what an anchor moving along
    its own chain looks like, so item 50's replacement path fired on every
    legitimate chain move and refused it. A DRAFT 14 row caught it in the same
    session, which is why that round's rows were kept rather than rewritten to
    match this round's code.
    """
    tree = ctx.emit_pathway.entity_tree
    path = contacts_quorum_publish_path(handle)
    cached_hash = tree.get(tree.normalize_uri(path))
    if cached_hash is None:
        return None, False
    cached = ctx.emit_pathway.content_store.get(cached_hash)
    if cached is None or cached.type != ATTESTATION_TYPE:
        return None, False
    props = cached.data.get("properties") or {}
    if props.get("kind") != KIND_QUORUM_PUBLISH:
        return None, False
    quorum_id = _normalize_hash(cached.data.get("attesting"))
    if quorum_id is None:
        return cached, False
    dead = event_is_revoked_by_its_own_set(cached, ctx, quorum_id=quorum_id)
    return cached, dead


def _named_handle_for(
    att: Entity, target: Entity, ctx: HandlerContext,
) -> bytes | None:
    """The handle a lifecycle event or revocation is judged at — item 55's
    table, with item 60 deciding *handle-bearing*.

    - a **recovery**: `properties.old_handle`, which MUST equal the target's
      `attested`;
    - a **retirement or revocation**: the target's `attested` when the target
      is handle-bearing, and otherwise the target's `attesting`.

    ⛔ **Named, never walked** (item 55): *"A chain can pass through handles
    whose entries name different quorums, so a chain cannot choose the
    entry."* One hop from the target, and no fallback past it.
    """
    props = att.data.get("properties") or {}
    if props.get("kind") == KIND_ROTATION_RECOVERY:
        return _normalize_hash(props.get("old_handle"))
    if _is_handle_bearing(target, ctx):
        return _normalize_hash(target.data.get("attested"))
    return _normalize_hash(target.data.get("attesting"))


#: Where a reader's anchor for a handle came from. The distinction is item
#: 58's: §9.4's cached-publish check is scoped *"at a contact's peer"*, so it
#: runs for an `ENTRY` anchor and **not** for a `TRUSTS_QUORUM` one. Read
#: unscoped, §9.4 makes an agent refuse its own identity's recoveries whenever
#: no publish for its handle reached it.
_ANCHOR_TRUSTS_QUORUM = "trusts_quorum"
_ANCHOR_ENTRY = "entry"


class _Anchor:
    __slots__ = ("quorum", "source", "dead")

    def __init__(
        self, quorum: bytes | None, source: str | None, *, dead: bool = False,
    ) -> None:
        self.quorum = quorum
        self.source = source
        self.dead = dead


def _agent_anchor(ctx: HandlerContext) -> bytes | None:
    """This reader's anchor **as one of the identity's agents** — item 55's
    first bullet: `peer-config`'s `trusts_quorum`, or ``None`` for a reader
    that is not configured (the contact case).

    ⭐ One answer, two readers: :func:`_anchor_for_handle`, which needs it per
    handle, and :func:`lifecycle_applies`, which needs it for a statement that
    names no handle at all. Two copies of *"what is this peer an agent of"* is
    how a configured agent comes to refuse its own quorum once.
    """
    config = _load_peer_config(ctx)
    if config is None:
        return None
    return _normalize_hash(config.data.get("trusts_quorum"))


def _anchor_for_handle(handle: bytes, ctx: HandlerContext) -> _Anchor:
    """This reader's own anchor quorum for ``handle``, where it came from, and
    whether it is a **dead** cache entry.

    Companion items 55 and 58. The order is item 58's, and the order is the
    ruling:

    1. **This reader's own `trusts_quorum` Q, for any handle Q has certified.**
       Found by a named lookup — Q's live certs whose `attested` is the handle,
       conferring `controller` or `identifier` — **never by a walk**. No
       contacts entry is consulted for such a handle.
    2. **Otherwise the cached contacts entry** for the handle (§9.4), scoped
       *"at a contact's peer"* as §4.4 already scopes it.
    3. **Otherwise no anchor**, and nothing is applied.

    ⛔ **This seat would have got the order wrong, and go did get it wrong.**
    Consulting the entry first lets a thief who holds h publish under its own
    quorum Q′, seed an entry at every agent of the identity that holds no entry
    for h, and then have that entry **outrank the agent's own trusts_quorum** —
    refusing Q's recovery and admitting Q′'s, at the identity's own agents.
    Recovery exists for exactly the case where h's key is stolen, so the entry
    cannot be the authority for a handle the reader's own quorum certified.

    ⛔⛔ **The lookup in step 1 reads DEFAULT liveness, and must.** Deciding
    whether a recovery applies asks whether Q certified the handle; if that
    question asked *"…and has this cert been recovered?"* it would call item
    57's `_ended_under`, which calls `admissible`, which calls back here. go
    relays this as item 58's recursion trap. The cert's own liveness is the
    right question anyway: *which handles are Q's* is older than *what has
    since happened to them*.
    """
    trusted = _agent_anchor(ctx)
    if trusted is not None:
        # ⭐⭐ **The named handle can BE the quorum, and then the quorum is
        # the anchor.** Item 55's retirement rule names the entry for
        # `target_cert.attesting` when the target is not handle-bearing —
        # and item 60 makes a `controller` cert bound under
        # `internal/cert/` not handle-bearing. For a **top-level**
        # controller cert that `attesting` is **the quorum itself**, which
        # is not a handle: no contacts entry can be keyed by it, and it
        # does not certify itself. So the two items compose to *no anchor
        # exists*, and **a top-level controller cert in `internal` mode
        # could be retired by nobody, anywhere.**
        #
        # ⛔ **That is not a reading we inferred — it was measured.** go's
        # own gate row `identity_d15_a_retirement_by_another_quorum_
        # revokes_no_cap` builds its controller cert with
        # `Mode: ModeInternal` (`convergence_acme.go`'s
        # `mintAndSignControllerCert`), and its **control** — Q's own
        # retirement of that cert, which must be applied — was refused
        # here for exactly this reason.
        #
        # ⚠ **The first build of this function over-narrowed item 55's
        # own first row.** That row is *"at the identity's agents,
        # `peer-config`'s `trusts_quorum`"* — **unconditional** for the
        # identity the peer is an agent of. Item 58 is a **precedence**
        # rule (*"no contacts entry is consulted for it"*), not a gate on
        # whether `trusts_quorum` is an anchor at all. Reading it as a gate
        # made an agent refuse its own quorum's statements about its own
        # controller.
        #
        # **Safe**, because nothing here grants: the event still has to
        # verify K-of-N over that quorum's current set, and an attacker
        # who merely *names* Q in a cert's `attesting` cannot sign as Q.
        # Routed with `SA-PY-111` as the third composition of items 55
        # and 60.
        if handle == trusted:
            return _Anchor(trusted, _ANCHOR_TRUSTS_QUORUM)
        if _handle_belongs_to_quorum(handle, trusted, ctx):
            return _Anchor(trusted, _ANCHOR_TRUSTS_QUORUM)

    cached, dead = cached_anchor(handle, ctx)
    if cached is not None:
        return _Anchor(
            _normalize_hash(cached.data.get("attesting")),
            _ANCHOR_ENTRY, dead=dead,
        )
    return _Anchor(None, None)


def lifecycle_applies(
    att: Entity, ctx: HandlerContext,
) -> tuple[bool, str | None]:
    """Companion item 55 `[MUST]` — does this reader apply this lifecycle
    event? Returns ``(ok, error_code)``.

    > *"A recovery or retirement by quorum R is applied only where **the
    > reader's own anchor for the target's identity is R**. … A reader with no
    > anchor for the identity does not apply it."*

    ⛔⛔ **THE HOLE THIS CLOSES WAS IN THE LANDED TEXT AND REACHED THE
    IDENTITY'S OWN AGENTS.** `identity_topology_for` judges a recovery or a
    retirement K-of-N over its **own** `attesting` quorum, and step 5 skips the
    chain walk because that party is a quorum — so **nothing tied `target_cert`
    to that quorum at all.** Any quorum Q′ could sign a recovery naming the
    victim's controller cert as its target: it verified K-of-N over Q′'s own
    set, inherited the target's function (§4.3), and rotated a controller Q′
    never certified. Measured from outside at this seat by go's row
    `identity_d15_a_retirement_by_another_quorum_revokes_no_cap`: Q′'s
    retirement revoked this peer's local peer→controller cap.

    ⚠ **NOT *"the quorum at the root of the target's chain"*,** which was
    arch's own first form and which its second review broke: a quorum can
    certify any key (item 54), so Q′ can end a chain from the victim's cert at
    Q′ wherever a link is a key, and the walk is existential (item 16). **A
    chain's root is a claim anyone can add to. It is not an authority.** The
    conformance anchor then found the same mistake's third instance in
    revocation (item 56), which is why `identity_is_authorized_revoker`'s walk
    is withdrawn below rather than reused here.

    The bindings item 55 adds besides the anchor:

    - `old_handle` MUST equal `target_cert.attested` — the key that now holds
      the function, so a handoff of a handoff and a recovery of a handoff both
      bind;
    - a handoff's `attesting` MUST equal `target_cert.attested`, so the field
      is not a second unchecked claim beside the dual signature;
    - **a handoff whose target has been recovered or retired is not applied** —
      the recovery exists because the old key is not trusted, and a handoff by
      that key would undo it;
    - an absent target is `404 attestation_not_found`, not a verification
      failure: the event is about an attestation this reader does not have.

    Item 59 adds the one case where a **dead** entry still decides: a
    retirement or revocation *removes* a function and grants nothing, so it is
    applied at a dead entry that names its quorum, while a recovery — which
    *takes* — is refused there.
    """
    props = att.data.get("properties") or {}
    kind = props.get("kind")

    target = lookup_target_cert(att, ctx)
    if target is None:
        # Item 55: *"The target is found as any entity is found: carried with
        # the event, held, or fetched. One that is not found is `404`."*
        return False, "attestation_not_found"
    target_attested = _normalize_hash(target.data.get("attested"))

    if kind == KIND_ROTATION_HANDOFF:
        # A handoff is not a quorum event: its authority is the dual
        # signature, which `identity_topology_for` already requires. Item 55
        # binds the field to the key, and refuses a handoff of a target
        # something has already ended.
        if _normalize_hash(att.data.get("attesting")) != target_attested:
            return False, "handoff_attesting_is_not_the_targets_attested"
        if _ended_under(target, ctx):
            return False, "handoff_of_an_ended_target"
        return True, None

    if kind == KIND_ROTATION_RECOVERY:
        # ⛔ **`old_handle` is REQUIRED only where the target is
        # handle-bearing** — §4.3's field table, verbatim: *"REQUIRED for
        # `identity-rotation-recovery` on handle-bearing certs; OPTIONAL for
        # others."* This read it as required everywhere, and item 55's
        # *"`old_handle` MUST equal `target_cert.attested`"* is what it read it
        # from: that sentence binds the field's **value**, and a binding on a
        # value says nothing about whether the field is there.
        #
        # ⛔⛔ **The consequence was `P-G-05f-2`, and it was a refusal of a
        # correct statement at the identity's own agents.** go's row
        # `identity_d17_a_recovery_created_with_its_signature_carried_is_200`:
        # at a peer trusting Q, Q's recovery of its own **internal** controller
        # cert — not handle-bearing, so no `old_handle` — answered `400
        # attestation_not_verified` here while go and rust answered `200`. The
        # row's **control**, a controller cert created exactly the same way,
        # passed, which is what made the create path and the keeper look fine
        # and sent the first reading of this at the quorum resolver.
        old_handle = _normalize_hash(props.get("old_handle"))
        if old_handle is None:
            if _is_handle_bearing(target, ctx):
                return False, "old_handle_is_required_for_a_handle_bearing_target"
        elif old_handle != target_attested:
            return False, "old_handle_is_not_the_targets_attested"

    revoker = _normalize_hash(att.data.get("attesting"))
    if revoker is None:
        return False, "missing_attesting"
    handle = _named_handle_for(att, target, ctx)
    if handle is None:
        # ⭐ **A recovery that names no handle answers to item 55's FIRST
        # bullet and to nothing else.** With no `old_handle` there is no
        # contacts entry to read — an entry is keyed by a handle — so the only
        # anchor is the reader's own `trusts_quorum`, read unconditionally.
        # That is go's `lifecycleApplies` fall-through and the reading go
        # confirmed for item 55 in answering `G-PY-04b-1`.
        #
        # ⚠ **It grants nothing on its own**: the event still verifies K-of-N
        # over that quorum's current set, so naming Q is not signing as Q. And
        # a reader with no `peer-config` has no anchor here at all, which is
        # the contact case — §9.4's cached-publish check needs a handle, and
        # this statement named none.
        if kind == KIND_ROTATION_RECOVERY:
            trusted = _agent_anchor(ctx)
            if trusted is None:
                return False, "no_anchor_for_the_targets_identity"
            if trusted != revoker:
                return False, "not_this_readers_anchor"
            return True, None
        return False, "no_handle_named_by_the_target"

    anchor = _anchor_for_handle(handle, ctx)
    if anchor.quorum is None:
        return False, "no_anchor_for_the_targets_identity"
    if anchor.quorum != revoker:
        return False, "not_this_readers_anchor"

    if kind == KIND_ROTATION_RECOVERY:
        if anchor.dead:
            # Item 50: every recovery against a dead entry is refused. Item
            # 59: a retirement or revocation there is applied, because it
            # removes a function and grants nothing.
            return False, "the_cached_anchor_is_dead"
        if anchor.source == _ANCHOR_ENTRY:
            # ⭐ **Item 49's second check, and it runs ONLY at a contact.**
            # §9.4's K-of-N is over the **cached** publish's snapshot, and the
            # current-set K-of-N in `_identity_topology_signature` is over the
            # quorum's set now. Both must pass (item 49), and item 58 scopes
            # this one to a contact: at the identity's own agents, where the
            # anchor is `trusts_quorum`, no contacts entry is consulted at all.
            #
            # ⚠ The transient cost item 49 states: a contact holding the
            # update and not the republish, or the reverse, refuses until the
            # other arrives — which is why a recovery SHOULD be signed by K of
            # the current set and K of the last published snapshot.
            if not _verify_recovery_against_cached_publish(att, ctx):
                return False, "recovery_against_cached_publish_failed"
    return True, None


def _anchor_quorum_for_target(
    target_cert: Entity, ctx: HandlerContext,
) -> bytes | None:
    """This reader's anchor quorum for ``target_cert``, or None.

    Item 55's table, reached through the handle the target names (item 60).
    Two callers want exactly this and it is one question: **who may end this
    certificate at this reader** — `identity_is_authorized_revoker`, which
    judges an arriving revocation, and `revoke_attestation`, which has to
    decide whose revocation to author.

    ⭐ **One answer, two readers.** The authoring side and the judging side
    disagreeing is a peer that mints revocations its own verifier will not
    count, which is what this seat shipped: `revoke_attestation` authored a
    self-revocation unconditionally while the verifier had no way to express an
    authority revocation at all.

    ⛔ **Cut H-6: a handoff has an anchor too, and it had none here.** This
    answered ``None`` for anything but an `identity-cert`, so the anchor's
    revocation of a handoff never counted at step 3 and k2 kept holding
    (§7.15 case 1, go row `identity_r83_the_anchors_revocation_of_the_
    handoff_ends_the_new_keys_cap`). Item 60 already says a rotation is
    handle-bearing iff its target is, so the named handle is defined for one.
    """
    target_props = target_cert.data.get("properties") or {}
    if target_props.get("kind") not in (KIND_IDENTITY_CERT, KIND_ROTATION_HANDOFF):
        return None
    probe = Entity(
        type=ATTESTATION_TYPE,
        data={
            "attesting": b"",
            "attested": target_cert.compute_hash(),
            "properties": {
                "kind": KIND_REVOCATION,
                "target_cert": target_cert.compute_hash(),
            },
        },
    )
    handle = _named_handle_for(probe, target_cert, ctx)
    if handle is None:
        return None
    return _anchor_for_handle(handle, ctx).quorum


def identity_is_authorized_revoker(
    revoker: bytes, target_cert: Entity, ctx: HandlerContext,
) -> bool:
    """Companion item 56 `[MUST]` — a quorum's revocation of an `identity-cert`
    is judged by **the reader's own anchor**, never by a chain's root.

    ⛔⛔ **The withdrawn construct is the one this function WAS.** It read
    §3.6's *"the quorum at the root of `target_cert`'s chain"* literally:

    > ```python
    > chain = walk_attesting_chain(target_cert, identity_is_quorum_link, ctx, …)
    > return revoker == _normalize_hash(chain[-1].data.get("attesting"))
    > ```

    Item 55 had already ruled that a root is not an authority, and revocation
    was the door it left open. The conformance anchor's cold read found it
    (`F202`): quorum Q′ certifies the victim's controller key C — which item 54
    shows any quorum can do — and gives that cert a **lower content hash** than
    Q's by any free field. ATTESTATION §5.1's walk is existential, so it then
    ends every agent cert of C **at Q′**, and Q′'s revocation of each one counts
    at every reader it reaches. *Grinding a content hash is cheap; being an
    authority is supposed not to be.*

    **Unchanged: self-revocation** (ATTESTATION §4.3, `rev.attesting ==
    att.attesting`), which is the primitive layer's and is not an authority
    question at all. Q's revocation of a cert Q issued is both, and §3.6's
    informative overlap paragraph keeps its result.
    """
    # Item 56 is about an `identity-cert`. A revocation of a quorum event is
    # QUORUM's question (items 26, 33) and keeps its own rule — which
    # `_anchor_quorum_for_target` expresses by answering None for one.
    #
    # Item 59: a dead entry still applies a revocation — it removes a function
    # and grants nothing — which is why no deadness test appears here.
    anchor = _anchor_quorum_for_target(target_cert, ctx)
    return anchor is not None and anchor == revoker


# ---------------------------------------------------------------------------
# Compromise-recovery validation (§9.4) — fail-closed against cached
# quorum-publish.
# ---------------------------------------------------------------------------


def identity_entitled_signers(
    att: Entity, ctx: HandlerContext,
) -> list[bytes]:
    """The signers an IDENTITY statement's own type names, beyond its
    `attesting` party — companion §0's *"an entitled signer is a signer that a
    signed entity's type specification names"*.

    ⛔⛔ **Two of go's three DRAFT 17 defects were this function not existing**
    (go `ROUTING-2026-11-05-d` §2, §3, which asked us to check), and both
    **refused correct events arriving by sync, silently.**
    :func:`~entity_handlers.attestation.entitled_signers_for` answered a
    quorum's *current* set, or `[attesting]` when `attesting` is not a quorum,
    so:

    - **A dual-signed handoff kept only k0's signature.** A handoff's
      `attesting` is a key, not a quorum, and `identity_topology_for` requires
      **both** keys (`TOPOLOGY_DUAL`) — so the keeper dropped k1's signature,
      the handoff then failed verification at every later read, and the
      contacts entry never followed its handle (item 54).
    - **A recovery after an update was refused at every contact.** §9.4 needs
      K of the **cached publish's** set as well as K of the current one (item
      49). Only the current set was kept, so the cached-publish check found no
      signature and failed closed (item 49's *"fail-closed on a cache miss"*
      reading a keeper's omission).

    ⚠ **Both are silences, not refusals, and that is why no row of ours saw
    them.** A dropped signature ends with the request; the reader that needs
    it looks at read time and finds nothing, which is indistinguishable from a
    statement nobody signed. go found them only once its rows drove the keeper
    — *"those rows wrote signatures straight into the store and so never
    exercised the keeper."*

    ⚠ **The entitlement stays bounded the way §0 requires**: every key
    returned is one **this statement's own fields** name, or one a bound
    publish this statement's own `old_handle` points at names. The caller
    chooses none of them, and `keep` still refuses a signature that does not
    verify under the key it is given.
    """
    props = att.data.get("properties") or {}
    kind = props.get("kind")
    if kind not in (KIND_ROTATION_HANDOFF, KIND_ROTATION_RECOVERY):
        return []

    extra: list[bytes] = []

    # Both rotation kinds name their new key, and both require its signature:
    # a handoff through `TOPOLOGY_DUAL`, a recovery because the key being
    # recovered onto must consent to receive the authority.
    attested = _normalize_hash(att.data.get("attested"))
    if attested is not None:
        extra.append(attested)

    if kind == KIND_ROTATION_RECOVERY:
        # Item 49's second anchor: the set named by the publish cached for
        # `old_handle`, resolved by its quorum's mode. Read from the BOUND
        # entry (item 42: bound, not carried), and only where the entry is
        # this recovery's own quorum's — the same condition
        # `_verify_recovery_against_cached_publish` enforces, so the keeper
        # cannot be talked into keeping for a set the verifier will not use.
        old_handle = _normalize_hash(props.get("old_handle"))
        attesting = _normalize_hash(att.data.get("attesting"))
        if old_handle is not None and attesting is not None:
            cached, _dead = cached_anchor(old_handle, ctx)
            if cached is not None and _normalize_hash(
                cached.data.get("attesting"),
            ) == attesting:
                cached_props = cached.data.get("properties") or {}
                raw = cached_props.get("signers") or []
                for x in raw:
                    h = _normalize_hash(x)
                    if h is not None:
                        extra.append(h)
                # The references a publish names are resolved by the quorum's
                # own mode before anyone looks for signatures by them — item
                # 34 / go's S-39, which cost this seat a round when
                # `entitled_signers_for` returned references.
                try:
                    from entity_handlers.quorum import resolve_member_set

                    resolved = resolve_member_set(
                        attesting,
                        [h for h in (
                            _normalize_hash(x) for x in raw
                        ) if h is not None],
                        ctx,
                    )
                except Exception:  # noqa: BLE001 — unresolvable; the raw
                    # references above are still entitled, and a reader
                    # verifies what it finds.
                    resolved = None
                if resolved:
                    extra.extend(resolved)

    seen: set[bytes] = set()
    out: list[bytes] = []
    for h in extra:
        if h not in seen:
            seen.add(h)
            out.append(h)
    return out


def _verify_recovery_against_cached_publish(
    att: Entity, ctx: HandlerContext,
) -> bool:
    """For `identity-rotation-recovery` targeting a handle-bearing cert,
    K-of-N MUST validate against the cached `quorum-publish` for the
    old handle (§9.4). Returns False on cache miss (fail-closed)."""
    props = att.data.get("properties") or {}
    old_handle = _normalize_hash(props.get("old_handle"))
    if old_handle is None:
        return False
    cache_path = ctx.emit_pathway.entity_tree.normalize_uri(
        contacts_quorum_publish_path(old_handle),
    )
    cached_hash = ctx.emit_pathway.entity_tree.get(cache_path)
    if cached_hash is None:
        return False
    cached = ctx.emit_pathway.content_store.get(cached_hash)
    if cached is None or cached.type != ATTESTATION_TYPE:
        return False
    cached_props = cached.data.get("properties") or {}
    if cached_props.get("kind") != KIND_QUORUM_PUBLISH:
        return False

    # ⛔ **The anchor must be the RECOVERY'S OWN quorum's** — companion item 46
    # `[MUST]`: *"a recovery is validated only against a cached publish whose
    # `attesting` is the recovery's."* Without it the fail-closed read below is
    # fail-closed about the wrong thing: it proves K-of-N over *some* cached
    # snapshot, so Mallory's quorum Qm rotating Alice's handle is judged over
    # whatever snapshot is cached at Alice's handle. Paired with the seeding
    # check (`_handle_belongs_to_quorum`) this closes item 46 from both ends —
    # one stops Qm's publish reaching the slot, this stops Qm spending an
    # anchor it did not put there.
    if _normalize_hash(cached.data.get("attesting")) != _normalize_hash(
        att.data.get("attesting"),
    ):
        return False

    signers_raw = cached_props.get("signers") or []
    signers = [
        s for s in (_normalize_hash(x) for x in signers_raw) if s is not None
    ]
    threshold = cached_props.get("threshold")
    if not signers or not isinstance(threshold, int) or threshold <= 0:
        return False

    return verify_k_of_n_signatures(
        att.compute_hash(), signers, threshold, ctx,
    )


# ---------------------------------------------------------------------------
# identity_verify_cert orchestration (§3.6)
# ---------------------------------------------------------------------------


class _Verification:
    """One top-level verification's state — repair set §7.7 rules 3 and 4.

    ``done`` holds completed verdicts, reused for this verification only.
    ``in_progress`` holds the statements whose verification has started and
    not finished: one reached again among them does not verify there.
    Both are keyed by ``(id(ctx), attestation hash)``.
    """

    __slots__ = ("done", "in_progress", "links")

    def __init__(self) -> None:
        self.done: dict[tuple[int, bytes], tuple[bool, str | None]] = {}
        self.in_progress: set[tuple[int, bytes]] = set()
        #: ``identity_verify_link``'s verdicts, keyed by ``(id(ctx), hash,
        #: as_of)`` — one per statement per top-level verification (§7.15's
        #: *cost and termination*).
        self.links: dict[
            tuple[int, bytes, int | None], tuple[bool, str | None],
        ] = {}


#: ``None`` outside a verification.
_VERIFICATION: contextvars.ContextVar[_Verification | None] = (
    contextvars.ContextVar("identity_verify_cert_verification", default=None)
)


class _OneVerification:
    """Open a top-level verification unless one is already open. Repair set
    §7.15: *"a holders walk is one top-level verification"* for the purpose
    of keeping each statement's verdict once."""

    __slots__ = ("_token",)

    def __enter__(self) -> None:
        self._token = (
            _VERIFICATION.set(_Verification())
            if _VERIFICATION.get() is None else None
        )

    def __exit__(self, *_exc: object) -> None:
        if self._token is not None:
            _VERIFICATION.reset(self._token)


def identity_verify_link(
    att: Entity, ctx: HandlerContext, *, as_of: int | None = None,
) -> tuple[bool, str | None]:
    """§3.6's ``identity_verify_link``, steps 1–4a, with its verdict kept for
    the length of the current top-level verification (§7.7 rule 3)."""
    v = _VERIFICATION.get()
    key = (id(ctx), att.compute_hash(), as_of)
    if v is not None:
        cached = v.links.get(key)
        if cached is not None:
            return cached
    verdict = _identity_verify_link(att, ctx, as_of=as_of)
    if v is not None:
        v.links[key] = verdict
    return verdict

#: Repair set §7.7 rule 4's verdict, for a statement re-entered while its own
#: verification is in progress. Diagnostic; at an operation it is `400
#: attestation_not_verified` like every other reason here.
REASON_REENTERED = "reentered_in_progress"


def identity_verify_cert(
    att: Entity, ctx: HandlerContext,
) -> tuple[bool, str | None]:
    """Sole identity validator. Composes substrate primitives + identity
    predicates. Returns (valid, error_code_or_None).

    ⛔ **§3.6 step 5 as it read verified each link in full, and each link's
    verification walked its own chain again** — 2^N in the chain's length
    (go `ROUTING-2026-11-07-d-…` §3; a 32-link chain did not finish in 300 s
    here). Cut B memoized completed verdicts, which bounded the cost and kept
    the re-walk. **The re-walk is ill-founded**: the walk is first-found, so a
    link's own walk need not be the outer chain's suffix, and two certs that
    authorize each other's ``attesting`` re-entered the outer cert, which was
    in progress and so not memoized. *Measured at `163835b`:*
    ``RecursionError`` for both certs of the mutual pair, in 1.5 s.

    So, per repair set §7.7: step 5 walks once and each link passes steps 1–4
    (:func:`_identity_verify_link`), never this function (rule 1, 2). Steps
    1–4 still reach here through ``identity_is_ended``, so a completed verdict
    is kept for the length of one top-level call (rule 3), and a statement
    reached again while in progress does not verify there (rule 4).
    """
    v = _VERIFICATION.get()
    if v is None:
        token = _VERIFICATION.set(_Verification())
        try:
            return identity_verify_cert(att, ctx)
        finally:
            _VERIFICATION.reset(token)
    key = (id(ctx), att.compute_hash())
    cached = v.done.get(key)
    if cached is not None:
        return cached
    if key in v.in_progress:
        return False, REASON_REENTERED
    v.in_progress.add(key)
    try:
        verdict = _identity_verify_cert_once(att, ctx)
    finally:
        v.in_progress.discard(key)
    v.done[key] = verdict
    return verdict


def _identity_verify_cert_once(
    att: Entity, ctx: HandlerContext,
) -> tuple[bool, str | None]:
    ok, reason = identity_verify_link(att, ctx)
    if not ok:
        return False, reason

    # Step 5 — chain walk back to quorum (skipped for top-level certs,
    # lifecycle events, and dual-sig — for those `identity_is_quorum_link`
    # either holds or does not apply).
    #
    # ⛔ **Walked ONCE** (repair set §7.7 rule 1), and walking again from a
    # link is what made the mutual pair recurse without bound.
    #
    # ⛔⛔ **Cut H-6 (§7.15 rule 1): the loop that checked the returned chain's
    # links is gone.** The walk is first-found, so a first chain with a link
    # its anchor revoked refused a cert another chain verified, and whether a
    # cert with a good road verified depended on how its statements' hashes
    # sorted (go row `identity_r83_a_cert_verifies_when_the_road_tried_first_
    # is_revoked`, red here). `_identity_find_authorizing` now returns only
    # links `identity_verify_link` accepts, so the walk is existential over
    # verified links. `chain_link_invalid` folds into
    # `chain_to_quorum_not_found`.
    topology = identity_topology_for(att, ctx)
    if (
        topology is not None
        and topology.mode == TOPOLOGY_SINGLE
        and not identity_is_quorum_link(att, ctx)
    ):
        chain = walk_attesting_chain(
            att, identity_is_quorum_link, ctx,
            find_authorizing_fn=_identity_find_authorizing,
            admissible=_identity_admissible(ctx),
        )
        if chain is None:
            return False, "chain_to_quorum_not_found"

    return True, None


def identity_recognizes_agent_cert(
    cert: Entity, ctx: HandlerContext, *, max_depth: int = DEFAULT_MAX_DEPTH,
) -> Entity | None:
    """ROLE §4.7's *recognize-on-attestation*, as repair set §7.14 item 5 and
    §7.15 rule 3 state it `[MUST]`: an agent cert is recognized when
    `identity_verify_cert` passes for it **by a chain whose quorum link** is
    this reader's own `trusts_quorum`, or is the quorum of a contacts entry
    this reader holds for the link's handle (§9.4; an entry for a dead
    publish does not count). Returns that quorum link, or ``None``.

    ⛔ **ROLE walked its own lookup** — controller `identity-cert`s whose
    `attested` was the signer — which misses a handoff's key, a recovery's
    key and a sub-controller, all of which the verifier follows. Two
    conformant peers then recognized different agents of one identity (go row
    `role_recognition_follows_a_handoff_through_the_verifier`, red here).

    ⚠ **The recognizing quorums are the walk's TERMINATE, never a test of the
    chain it returned** (go `-10-g` §4, §7.15 case 3). The walk returns the
    first chain to reach *any* quorum, so asking where that chain ended makes
    a controller certified under two quorums recognized or not by hash order.
    Every link still passes `identity_verify_link`, through
    `_identity_find_authorizing`.
    """
    with _OneVerification():
        if not identity_verify_link(cert, ctx)[0]:
            return None
        anchor = _agent_anchor(ctx)

        def recognizes(link: Entity, c: HandlerContext) -> bool:
            q = _normalize_hash(link.data.get("attesting"))
            if q is None or not is_quorum_id(q, c):
                return False
            if anchor is not None and q == anchor:
                return True
            handle = _normalize_hash(link.data.get("attested"))
            if handle is None:
                return False
            cached, dead = cached_anchor(handle, c)
            return (
                cached is not None and not dead
                and _normalize_hash(cached.data.get("attesting")) == q
            )

        if identity_is_quorum_link(cert, ctx):
            return cert if recognizes(cert, ctx) else None
        chain = walk_attesting_chain(
            cert, recognizes, ctx,
            find_authorizing_fn=_identity_find_authorizing,
            max_depth=max_depth,
            admissible=_identity_admissible(ctx),
        )
        return chain[-1] if chain else None


def _identity_verify_link(
    att: Entity, ctx: HandlerContext, *, as_of: int | None = None,
) -> tuple[bool, str | None]:
    """§3.6's ``identity_verify_link``: steps 1–4a of
    :func:`identity_verify_cert` applied to ``att``, and nothing else — no
    chain walk (repair set §7.7 rule 2). Callers go through
    :func:`identity_verify_link`, which keeps the verdict.

    ``as_of`` reads liveness at that time, for the resolver's historical
    resolution (`EXTENSION-QUORUM` §5)."""
    if att.type != ATTESTATION_TYPE:
        return False, "not_attestation"

    props = att.data.get("properties") or {}
    kind = props.get("kind")
    if kind != KIND_IDENTITY_CERT and kind not in IDENTITY_LIFECYCLE_KINDS:
        return False, "not_identity_attestation"

    if kind == KIND_IDENTITY_CERT:
        function = props.get("function")
        if not isinstance(function, str) or not function:
            return False, "invalid_function"
        # Standard functions are checked against valid_functions();
        # app-defined functions accepted via any-string fallback. To
        # reject obviously wrong values (None, "", non-string) we check
        # for non-empty string only.
        mode = props.get("mode")
        if mode not in ALL_MODES:
            return False, "invalid_mode"
        if mode == MODE_PER_RELATIONSHIP:
            if _normalize_hash(props.get("contact_id")) is None:
                return False, "missing_contact_id"

    if kind in IDENTITY_LIFECYCLE_KINDS:
        if _normalize_hash(props.get("target_cert")) is None:
            return False, "missing_target_cert"

    # Step 2 — generic liveness, with IDENTITY's own `admissible`
    # (companion item 18 `[MUST]`). No signature check of `att` itself here:
    # topology dispatch below is the sole signature authority, because K-of-N
    # and dual-sig do not fit the substrate's single-sig default.
    admissible = _identity_admissible(ctx)
    if not is_attestation_live(att, ctx, as_of=as_of, admissible=admissible):
        return False, "not_live"

    # Step 3 — authority revocation.
    #
    # ⛔ **THIS ACCEPTED A LIVE REVOCATION WHOSE SIGNATURE NOBODY CHECKED,
    # FROM A REVOKER NAMED BY A FIELD** (companion item 18's *"the case it
    # closes"*). `rev.attesting` is a field anyone can write, so binding an
    # unsigned revocation naming the chain's quorum killed any certificate
    # whose hash is public — a remote denial with no key involved.
    #
    # It now counts only when **verified as its `attesting` party's
    # statement** — K-of-N under QUORUM §4.1 when that party is a quorum —
    # **and** `identity_is_authorized_revoker` holds.
    #
    # ⚠ **A revocation is not an identity kind**, so steps 1 and 4 do not
    # apply to it and identity adds no topology for it: `identity_topology_for`
    # has no case for a revocation, and item 18 read literally through
    # identity's own `admissible` would therefore refuse **every** revocation.
    # That is why the verification here is the substrate's
    # `verify_attestation_signature` (*verified as its own `attesting`'s*,
    # which is K-of-N for a quorum) rather than identity's narrowing — the
    # correction DRAFT 4 made to this very item.
    for rev in find_revocations_for(att.compute_hash(), ctx):
        revoker = _normalize_hash(rev.data.get("attesting"))
        if revoker is None:
            continue
        if not verify_attestation_signature(rev, ctx):
            continue
        if not is_attestation_live(rev, ctx, as_of=as_of):
            continue
        if identity_is_authorized_revoker(revoker, att, ctx):
            return False, "authority_revoked"

    # Topology dispatch + validation (step 4) — now one function, because
    # item 18 makes it half of identity's `admissible` too.
    ok, reason = _identity_topology_signature(att, ctx)
    if not ok:
        return False, reason

    # Step 4a — §9.2 operational-key confinement, as repair set §7.1 scopes
    # it. It is the READER's verdict: all three of §6.3's sources get the same
    # answer (a local create `400` with its binding kept, an arrival unbound,
    # an invoked `:process_attestation` answered). After the topology check,
    # deliberately: a statement whose signatures do not verify is refused for
    # that, not for where its signers sit.
    #
    # ⭐ **Part of the link, not only of the top-level cert** (§7.15): a
    # walk that skipped it counted a `public` handoff to a confined key the
    # verifier refuses (go row `identity_r83_a_handoff_to_a_confined_key_
    # moves_nothing`).
    if _refused_by_op_confinement(att, ctx):
        return False, _REASON_CONFINED

    return True, None


def _identity_topology_signature_ok(att: Entity, ctx: HandlerContext) -> bool:
    """:func:`_identity_topology_signature`, as a bare predicate."""
    ok, _reason = _identity_topology_signature(att, ctx)
    return ok


def _identity_topology_signature(
    att: Entity, ctx: HandlerContext,
) -> tuple[bool, str | None]:
    """Step 4 — topology dispatch decides which signature validator runs.

    Single, dual, or K-of-N. **This is the sole signature authority for an
    identity statement**, because K-of-N and dual-sig do not fit the
    substrate's single-signature default.
    """
    props = att.data.get("properties") or {}
    kind = props.get("kind")

    topology = identity_topology_for(att, ctx)
    if topology is None:
        return False, "topology_dispatch_failed"

    # Item 55: a lifecycle event answers to the reader's own anchor. This runs
    # **before** the signature topology, because *"does this reader apply it
    # at all"* is cheaper than K-of-N and because a 404 for an absent target
    # must not be reported as a signature failure.
    if kind in IDENTITY_LIFECYCLE_KINDS:
        applies, why = lifecycle_applies(att, ctx)
        if not applies:
            return False, why

    if topology.mode == TOPOLOGY_K_OF_N:
        if topology.signers is None or topology.threshold is None:
            return False, topology.reason or "topology_unavailable"

        # ⛔⛔ **§9.4 USED TO RETURN HERE, AND THAT MADE IT A REPLACEMENT FOR
        # THE CURRENT-SET CHECK RATHER THAN AN ADDITION TO IT.** The arm read:
        #
        # > ```python
        # > if target_mode == MODE_PUBLIC:
        # >     if not _verify_recovery_against_cached_publish(att, ctx):
        # >         return False, "recovery_against_cached_publish_failed"
        # >     return True, None          # <-- K-of-N below never runs
        # > ```
        #
        # Companion item 49 `[MUST]` is explicit that both run: *"§9.4 is added
        # to phase 1. It does not replace it."* ⚠ **And arch recorded this seat
        # as already conformant** — its §6 table reads *"A-G-03h-1 = A-R35-2 |
        # go, rust (py concurs as built) | both checks"*. We did concur, and we
        # were wrong about our own code: the early return is right here, one
        # line above the check it skipped. **A seat agreeing that a rule is
        # already built is not evidence that it is**, and this is the second
        # round running where this file's answer to *"we already do that"* was
        # produced by reading the intent rather than the control flow.
        #
        # What it costs is exactly what item 49 says: *"a contact that holds a
        # `quorum-update` retiring set S, and still caches a publish naming S,
        # would accept S's recovery of the handle."* Item 41's retired-set
        # attack, moved to §9.4, and live here until now.
        #
        # So the arm below **falls through** to the current-set K-of-N, and
        # §9.4's half lives in `lifecycle_applies` with the rest of item 55's
        # anchor logic — where it runs only when the deciding anchor is a
        # contacts entry, because item 58 scopes §9.4 *"at a contact's peer"*.
        attesting = _normalize_hash(att.data.get("attesting"))
        if attesting is None:
            return False, "missing_attesting"
        # ⛔ **`topology.signers` is ALREADY RESOLVED — no resolver here.**
        # `identity_topology_for` builds it from `current_signer_set`, so
        # handing the resolver along resolved every member a **second** time.
        # This is the same defect as `quorum:verify`'s, at a second site, and
        # finding it is the whole argument for sweeping a class instead of
        # patching the one call a red row happens to point at: under `concrete`
        # the resolver is the identity function and nothing shows, and under
        # `identity-resolved` it asked for the controller OF a controller's peer
        # hash, found nothing, and emptied every slot.
        if not verify_k_of_n_signatures(
            att.compute_hash(), topology.signers, topology.threshold, ctx,
        ):
            return False, "k_of_n_failed"

    elif topology.mode == TOPOLOGY_SINGLE:
        attesting = _normalize_hash(att.data.get("attesting"))
        if attesting != topology.expected_signer:
            return False, "wrong_signer"
        if not verify_attestation_signature(att, ctx):
            return False, "invalid_signature"

    elif topology.mode == TOPOLOGY_DUAL:
        if not topology.signers or len(topology.signers) != 2:
            return False, "dual_signers_invalid"
        for signer in topology.signers:
            if not verify_specific_signer(att, signer, ctx):
                return False, f"missing_dual_sig:{signer.hex()[:16]}"

    else:
        return False, "unknown_topology"

    return True, None


# ---------------------------------------------------------------------------
# Operational-key confinement (§9.2)
# ---------------------------------------------------------------------------


#: §9.2's refusal REASON, which rides in a phase-1 `attestation_not_verified`
#: message like every other identity verdict.
#:
#: ⚠ **It used to be the error CODE**, and that was an invented one: IDENTITY
#: defines no code for §9.2 (§13's table has none; §9.2 says only *"structural
#: enforcement"*). Now that the check is a clause of `identity_verify_cert`,
#: the code is the one §6.3 already names for a statement that does not
#: verify, and this string says which clause refused it. go's row reads the
#: **binding**, not a code, so nothing in the cohort turns on either spelling.
_REASON_CONFINED = "controller_signature_forbidden_under_public"


def confined_controller_keys(ctx: HandlerContext) -> set[bytes]:
    """§9.2's confined set, as companion DRAFT 18's repair set §7.1 scopes it.

    > *"The set: keys `attested` by a controller cert that is **not
    > handle-bearing** (item 60), whose cert verifies to the **reader's own
    > anchor** (item 55). A sub-controller under a key already in the set
    > counts too. An ended controller stays in the set."*

    ⛔⛔ **Read literally, §9.2 refuses the default deployment's own
    statements**, and that is a hole in the landed text, not a build error.
    §4.1's table, §4.2's worked example, §4.3's dual signature and §7.1's
    *"contacts cache this as the identity's handle"* all put the **controller**
    at the public handle in the three-key shape — so a §9.2 that forbids a
    controller's signature under `public/` forbids every public agent cert and
    every handoff of the handle. go found it building the rule; arch confirmed
    the reading, and `GUIDE-IDENTITY` §8.3 (*confinement is a four-key
    property*) plus the repair set's own §1.3, filed 2026-09-09, had both said
    so already. **Two months of a held document nobody re-read.**

    **Four things the scoping decides, each with its own reason:**

    1. **Not handle-bearing, by item 60** — one test, not two. The handle is
       what contacts cache; confining it refuses the identity's own voice.
    2. **Only certs that verify to the reader's OWN anchor.** Otherwise any
       quorum certifies the victim's handle key as its internal controller and
       the victim's public statements are refused everywhere that cert reaches
       — item 54's premise turned into denial. **This is the part go did not
       raise and arch added.**
    3. **An ended controller stays in the set**, whether retired, recovered or
       revoked. Confinement only ever refuses, an ended key's signature confers
       nothing anyway, and a set that only grows gives two readers either side
       of a retirement's arrival the same verdict. The implementation note's
       *"remove on retirement"* is withdrawn. ⚠ The cost is real and stated: a
       former internal controller key must re-key before it can sign under
       `public/` for that identity.
    4. **It binds where the reader holds the cert**, so in practice at the
       identity's own agents. **A contact holds no internal cert, so §9.2
       refuses nothing there** — stated as a cost, not a guarantee. A contact
       is protected because it cannot walk a chain through a cert it cannot
       read.

    ⚠ **Verified, not live.** `admissible` stays (the cert must be this
    reader's own anchor's statement, which an unsigned claim is not);
    `is_attestation_live` is deliberately absent, which is point 3.
    """
    anchor = _agent_anchor(ctx)
    if anchor is None:
        return set()
    admissible = _identity_admissible(ctx)

    out: set[bytes] = set()
    # Issuers whose controller certs are already known to verify to the
    # anchor: the anchor itself, then every key the walk admits. One pop per
    # issuer, so a cert cycle cannot extend the frontier forever.
    frontier: list[bytes] = [anchor]
    seen: set[bytes] = set()
    while frontier:
        issuer = frontier.pop()
        if issuer in seen:
            continue
        seen.add(issuer)
        for cert in find_attestations_by(
            issuer,
            lambda a, c: identity_confers_function(a, FUNCTION_CONTROLLER, c),
            ctx,
        ):
            if not admissible(cert):
                continue
            if _is_handle_bearing(cert, ctx):
                continue
            attested = _normalize_hash(cert.data.get("attested"))
            if attested is None or attested in out:
                continue
            out.add(attested)
            frontier.append(attested)
    return out


def _refused_by_op_confinement(att: Entity, ctx: HandlerContext) -> bool:
    """§9.2's rule: *refuse an attestation under `system/identity/public/`
    whose **entitled signers** include a key in the confined set.*

    ⭐ **Entitled signers, not bound signatures**, and that is the ruling's
    word. *"That is the counted signers, not every signature that happens to
    sit beside it."* The first build of this scanned the whole tree for any
    `system/signature` targeting the statement, which refuses a statement
    because of a signature nobody counts — anyone may write at their own
    pointer, so that made §9.2 a remote denial primitive.

    ⚠ **A revocation is exempt**, and this is go's reading rather than a
    ruling: repair set §7.4 keeps every revocation bound until it verifies,
    and §9.2 refusing a revocation would be refusing a statement that
    *removes* — fail-open where the rest of §9.2 fails closed. go built the
    exemption and asked arch to confirm it (go `ROUTING-2026-11-05-i` §4); we
    follow go so the cohort does not split while the question is open, and
    `SA-PY-116` records that it is open.
    """
    from entity_handlers.attestation import KIND_REVOCATION, entitled_signers_for

    props = att.data.get("properties") or {}
    if props.get("kind") == KIND_REVOCATION:
        return False
    if not _is_bound_under_public(att, ctx):
        return False
    confined = confined_controller_keys(ctx)
    if not confined:
        return False
    return any(
        signer in confined for signer in entitled_signers_for(ctx, att)
    )


def _is_bound_under_public(
    att: Entity, ctx: HandlerContext, *, _visited: frozenset[bytes] = frozenset(),
) -> bool:
    """IDENTITY 3.13 `identity_is_under_public`: whether step 4a places ``att``
    under `public/`.

    Its **tier path** decides: bound at `public/cert/{hex(h)}` → yes, at
    `internal/cert/{hex(h)}` → no. A binding at any other path does not place
    it. A statement at neither tier path is placed by its target if it is a
    lifecycle event, else by its own `mode`.

    ⛔ **This returned on the first binding it found, anywhere** (go
    `-09-k` §2, F-4). A `mode: public` cert of a confined key, bound only
    outside `system/identity/`, read as not under `public/`, and step 4a let
    it — and the cert below it — verify here alone. A first-binding reading
    also answers by iteration order for a statement bound twice.
    """
    tree = ctx.emit_pathway.entity_tree
    h = att.compute_hash()
    seg = encode_hash_segment(h)
    if tree.get(tree.normalize_uri(f"{PUBLIC_ROOT}/{CERT_SEGMENT}/{seg}")) == h:
        return True
    if tree.get(tree.normalize_uri(f"{INTERNAL_ROOT}/{CERT_SEGMENT}/{seg}")) == h:
        return False
    props = att.data.get("properties") or {}
    if props.get("kind") in IDENTITY_LIFECYCLE_KINDS:
        if h in _visited:
            return False
        target = lookup_target_cert(att, ctx)
        return target is not None and _is_bound_under_public(
            target, ctx, _visited=_visited | {h},
        )
    return props.get("mode") == MODE_PUBLIC


# ---------------------------------------------------------------------------
# Peer-config persistence (§3.2)
# ---------------------------------------------------------------------------


def _persist_peer_config(
    ctx: HandlerContext,
    *,
    trusts_quorum: bytes,
    controller_grants: list[dict[str, Any]],
    bindings: list[dict[str, Any]] | None = None,
    metadata: Any | None = None,
    operation: str = _OP_CONFIGURE,
    link: dict[str, Any] | None = None,
) -> bytes:
    data: dict[str, Any] = {
        "trusts_quorum": trusts_quorum,
        "controller_grants": controller_grants,
    }
    # Repair set §7.6 rule 1: at a caller's request the record carries
    # `minted_under` and `expires_at`; the peer's own act carries neither.
    if link:
        data.update(link)
    if bindings:
        data["bindings"] = bindings
    if metadata is not None:
        data["metadata"] = metadata
    config = Entity(type=PEER_CONFIG_TYPE, data=data)
    emit_ctx = EmitContext.from_handler_grant(ctx, operation)
    config_hash = ctx.emit_pathway.emit(PEER_CONFIG_PATH, config, emit_ctx).hash
    # binding-admits Am. 9 §22.2 (IDENTITY-CONFIG-PLANT-1): configure is this
    # record's validating operation, on both roads, and leaves the proof the
    # one reader (:func:`_load_peer_config`) arms on.
    ctx.emit_pathway.armed_records.arm(
        _PEER_CONFIG_ARMED_KIND,
        ctx.emit_pathway.entity_tree.normalize_uri(PEER_CONFIG_PATH),
        _peer_config_generation(config),
    )

    # §7.6 rule 3 reads the record's `minted_under` from DURABLE state, and a
    # wire caller's token arrives in a request-scoped `included` (R-1). So the
    # caller's chain is kept, after the write, under a retention that lasts
    # while the record is bound — `capability:configure`'s shape for a policy
    # entry, which §7.6 gives this record.
    #
    # ⛔ **Without this every caller-requested record read as dead**: the link
    # resolved to nothing, so no arrival ever minted a cap, live caller or
    # not. go's wire row caught it with its control arm; the in-process row
    # had put the token in the store itself.
    record_effect = effect_at(ctx, "identity-peer-config", PEER_CONFIG_PATH)
    if link:
        retain_while_bound(ctx, "identity-peer-config")
        keep_callers_chain(ctx, record_effect)
    else:
        # The peer's own act: the record now relies on no caller's chain.
        release_chain_proof(ctx, record_effect)
    return config_hash


def _validate_bindings_structural(
    ctx: HandlerContext, bindings: list[Any],
) -> dict[str, Any] | None:
    """V7 PI-2 phase 1 (Rev 3): structural validation only — does NOT
    reference phase-2 enumeration output. Per IDENTITY §6 PR-8.4 binding
    error contract:

    | Failure mode                       | Status | Subcode                          |
    |------------------------------------|--------|----------------------------------|
    | handle_cert hash is zero/missing   | 400    | binding_missing_handle_cert      |
    | agent_cert hash is zero/missing    | 400    | binding_missing_agent_cert       |
    | Non-zero hash doesn't resolve      | 404    | binding_cert_not_found           |
    | Hash resolves but wrong shape      | 400    | binding_cert_wrong_kind          |

    Per Rev 3 PI-2 Phase 1 contract: handle_cert is function ∈
    {controller, identifier}; agent_cert is function=agent.

    Returns an `_error(...)` payload to short-circuit, or None on success.
    """
    for entry in bindings:
        if not isinstance(entry, dict):
            return _error(
                400, "invalid_params",
                "each binding entry must be a map "
                "{handle_cert, agent_cert, label?, metadata?}",
            )
        handle_cert_raw = entry.get("handle_cert")
        agent_cert_raw = entry.get("agent_cert")

        # Zero-hash / missing detection. A genuinely structurally-empty
        # hash is `b""` or absent, NOT just zero bytes — an all-zero
        # 33-byte hash is a structurally valid hash that happens to
        # not resolve, which falls under 404 binding_cert_not_found.
        handle_cert = _normalize_hash(handle_cert_raw)
        if handle_cert is None or handle_cert == b"":
            return _error(
                400, "binding_missing_handle_cert",
                "binding entry has a zero/missing handle_cert hash",
            )
        agent_cert = _normalize_hash(agent_cert_raw)
        if agent_cert is None or agent_cert == b"":
            return _error(
                400, "binding_missing_agent_cert",
                "binding entry has a zero/missing agent_cert hash",
            )

        for field, h, expected_functions in (
            (
                "handle_cert", handle_cert,
                (FUNCTION_CONTROLLER, FUNCTION_IDENTIFIER),
            ),
            ("agent_cert", agent_cert, (FUNCTION_AGENT,)),
        ):
            entity = ctx.emit_pathway.content_store.get(h)
            if entity is None:
                return _error(
                    404, "binding_cert_not_found",
                    f"binding {field} {h.hex()} does not resolve to a "
                    "system/attestation entity in the content store",
                )
            if entity.type != ATTESTATION_TYPE:
                return _error(
                    400, "binding_cert_wrong_kind",
                    f"binding {field} {h.hex()} resolves to a {entity.type!r} "
                    "entity, not system/attestation",
                )
            props = entity.data.get("properties") or {}
            if props.get("kind") != KIND_IDENTITY_CERT:
                return _error(
                    400, "binding_cert_wrong_kind",
                    f"binding {field} {h.hex()} resolves to attestation "
                    f"kind {props.get('kind')!r}, expected {KIND_IDENTITY_CERT!r}",
                )
            fn = props.get("function")
            if fn not in expected_functions:
                return _error(
                    400, "binding_cert_wrong_kind",
                    f"binding {field} {h.hex()} has function={fn!r}, "
                    f"expected one of {expected_functions!r}",
                )

    return None


def _enumerate_live_controller_certs(
    trusts_quorum: bytes, ctx: HandlerContext,
) -> _Roads:
    """V7 PI-2 phase 2: the holders of `controller` under `trusts_quorum`
    (repair set §7.12 rule 2), and every counted statement on their roads.

    Used by `:configure` (cap issuance and the binding check) and by §6.3's
    arrival mint (§7.11 rule 1), so the two mint for one set.

    ⛔ **This one issues capabilities, so *live* was not enough** (item 15).
    `:configure` mints a local peer→controller cap for every head here; an
    unsigned `{attesting: trusts_quorum, function: controller}` therefore
    minted a real capability for a key nobody vouched for. `admissible` is
    `_function_holders`' first test.

    ⛔ **Cut G: it read Q's own statements only** (go `-10-c` §2 G-1), so a
    handoff — whose `attesting` is the old key — was never enumerated:
    `configure` after a graceful roll minted for the old key and not the new.

    ⚠ **The binding check reads the ROAD keys, not the heads** (go `-10-c` §3).
    A handoff leaves the certs its old key signed verifying (§4.3), so an agent
    cert chaining to a link is not `binding_controller_not_live`.
    """
    return _controller_holders(trusts_quorum, ctx)


def _validate_bindings_against_live_controllers(
    ctx: HandlerContext,
    bindings: list[dict[str, Any]],
    live_controllers: set[bytes],
) -> dict[str, Any] | None:
    """V7 PI-2 phase 2 (Rev 3): for each binding, validate that the
    agent_cert chains to a live controller-cert in the trusted quorum.
    Prevents bindings to retired controllers. Phase 1 was structural;
    this check requires the live-controller enumeration output.

    Per Rev 3 (5): the binding-controller-liveness check moved from phase
    1 to phase 2 (post-enumeration) to keep phase boundaries clean and
    avoid duplicating the controller walk.
    """
    for entry in bindings:
        agent_cert_hash = _normalize_hash(entry.get("agent_cert"))
        if agent_cert_hash is None:
            # Phase 1 already rejected; defensive guard.
            continue
        agent_cert = ctx.emit_pathway.content_store.get(agent_cert_hash)
        if agent_cert is None:
            continue
        attesting = _normalize_hash(agent_cert.data.get("attesting"))
        if attesting is None:
            return _error(
                400, "binding_controller_not_live",
                f"agent_cert {agent_cert_hash.hex()} has no attesting field",
            )
        # Direct chain: agent_cert.attesting IS a live controller.
        if attesting in live_controllers:
            continue
        # Sub-controller chain: walk to a live top-level controller.
        chain_top = walk_cert_chain_to_current_controller(attesting, ctx)
        if chain_top is None:
            return _error(
                400, "binding_controller_not_live",
                f"agent_cert {agent_cert_hash.hex()} chains to attesting="
                f"{attesting.hex()}, which is not a live controller in the "
                "trusted quorum",
            )
        chain_attested = _normalize_hash(chain_top.data.get("attested"))
        if chain_attested not in live_controllers:
            return _error(
                400, "binding_controller_not_live",
                f"agent_cert {agent_cert_hash.hex()}'s controller chain does "
                "not terminate in a live top-level controller",
            )
    return None


def _peer_config_mints(config: Entity, ctx: HandlerContext) -> bool:
    """May a controller cap be minted from this record? (repair set §7.6 rule 3)

    ⛔ **§6.3's arrival mint read the persisted `controller_grants` as the
    peer's own act**, so a configure at a caller's request kept minting caps
    after the caller's token was revoked or expired. The record now carries
    the caller's link, and a dead link mints nothing. It is the policy entry's
    predicate because §7.6 gives the record the policy entry's shape.
    """
    from entity_core.capability.record_lifetime import policy_entry_is_live

    return policy_entry_is_live(
        config.data, ctx.emit_pathway.entity_tree, ctx.emit_pathway.content_store,
    )


def _peer_config_expiry(config: Entity) -> int | None:
    expires_at = config.data.get("expires_at")
    if isinstance(expires_at, int) and not isinstance(expires_at, bool):
        return expires_at
    return None


def _controller_cap_expiry(
    record: int | None, heads: list[_Holder], key: bytes,
) -> int | None:
    """Repair set §7.10 (amended after cut F): a controller cap ends no later
    than its record, and no later than the roads of the holders it stands for.

    A holder's bound is the **earliest** `expires_at` on its road back to the
    root — a link that expires fails the chain, so the key stops holding then.
    For a top-level cert or a recovery the road is the statement itself; for a
    handoff it includes the cert it rotated (G-3). One cap stands for every
    holder statement of ``key`` (phase 4's de-duplication), so the **latest**
    of their bounds bounds it, and a road with none imposes none. ``None`` is
    no bound.

    ⛔ **The cap took its `expires_at` from the record only** (go `-09-k` §3,
    F-1), and then, until cut G, from the head statement only — so a handoff's
    cap outlived the cert it rotated.
    """
    bound: int | None = None
    for holder in heads:
        if holder.key != key:
            continue
        road: int | None = None
        for s in holder.road:
            expires_at = s.data.get("expires_at")
            if isinstance(expires_at, int) and not isinstance(expires_at, bool):
                road = expires_at if road is None else min(road, expires_at)
        if road is None:
            return record
        bound = road if bound is None else max(bound, road)
    if bound is None or (record is not None and record <= bound):
        return record
    return bound


#: binding-admits Am. 9 §22.2's IDENTITY row: *"only a peer configuration
#: `configure` wrote arms the mint, and no field's absence arms it."* A record
#: bound by tree `put` with no `minted_under` read as the peer's own act and
#: live, so its quorum, controllers and `controller_grants` armed the arrival
#: mint — and its `trusts_quorum` was the agent anchor every recognition reads,
#: ROLE §4.7's included (go `-11-b` §1.1's reading, which this seat shares).
_PEER_CONFIG_ARMED_KIND = "identity/peer-config"


def _peer_config_generation(config: Entity) -> bytes:
    from entity_core.storage.armed import record_generation

    return record_generation(config.type, config.data)


def _load_peer_config(ctx: HandlerContext) -> Entity | None:
    """The peer configuration ``configure`` wrote, or ``None``.

    ⛔ **The one reader, and it checks the proof**: a record ``configure`` did
    not write reads as *not configured* — for the arrival mints, for the agent
    anchor and for ROLE §4.7's recognition alike. It arms nothing and anchors
    nothing (IDENTITY-CONFIG-PLANT-1).
    """
    full = ctx.emit_pathway.entity_tree.normalize_uri(PEER_CONFIG_PATH)
    h = ctx.emit_pathway.entity_tree.get(full)
    if h is None:
        return None
    entity = ctx.emit_pathway.content_store.get(h)
    if entity is None or entity.type != PEER_CONFIG_TYPE:
        return None
    if not ctx.emit_pathway.armed_records.is_armed(
        _PEER_CONFIG_ARMED_KIND, full, _peer_config_generation(entity),
    ):
        logger.info(
            "identity: the peer configuration at %s is not one configure "
            "wrote: it arms and anchors nothing (binding-admits §22.2)", full,
        )
        return None
    return entity


# ---------------------------------------------------------------------------
# Local peer→controller cap (§3.2 controller_grants)
# ---------------------------------------------------------------------------


def _local_peer_to_controller_cap_path(controller_hash: bytes) -> str:
    """One slot per top-level controller (multi-controller deployments
    may have several concurrent)."""
    return (
        f"system/capability/grants/identity/peer-to-controller/"
        f"{encode_hash_segment(controller_hash)}"
    )


def _emit_signed_cap(
    ctx: HandlerContext,
    cap_entity: Entity,
    granter_identity: Entity,
    signature_entity: Entity,
    storage_path: str,
    operation: str,
) -> bytes:
    """Emit a cap at its storage path; bind its signature at the V7
    invariant pointer.

    Per EXTENSION-IDENTITY v3.6 §6.0e (I-7): the cap signature
    MUST be bound at `/{granter_peer_id}/system/signature/{cap_hash_hex}`
    — the §3.5 invariant pointer — NOT at the v3.5 sibling `{cap_path}/
    signature`. Discovery uses the invariant pointer (B) per v7.45 chain
    machinery (`collect_chain_bundle`, receiver resolver, envelope
    ingest); the sibling-path convention has been removed entirely.
    Symmetric to ROLE v2.0 Amendment 3 (CP-3).
    """
    emit_ctx = EmitContext.from_handler_grant(ctx, operation)
    pathway = ctx.emit_pathway
    pathway.content_store.put(granter_identity)
    cap_hash = pathway.emit(storage_path, cap_entity, emit_ctx).hash
    # v7.65 §2: peer_id no longer in entity data — derive from pubkey
    from entity_core.crypto.identity import peer_id_from_identity_entity
    granter_peer_id = peer_id_from_identity_entity(
        {"data": granter_identity.data},
    )
    if not granter_peer_id:
        raise RuntimeError(
            "granter identity entity is missing public_key; cannot bind cap "
            "signature at V7 invariant pointer",
        )
    # ⛔ **Through `keep`, never through `emit` at the pointer** (companion
    # item 6 `[MUST]`, item 25): *"an extension stores a signature at an
    # invariant pointer only through `system/signature:keep`, its own
    # signatures included."* This wrote the path directly, which is the
    # unbounded cross-namespace write core C removed auto-binding for — and
    # unlike `keep` it verified nothing before storing.
    #
    # The cap is already bound above, so the target is **held**; keeping it
    # before the bind would answer `404 target_not_held` and store nothing.
    outcome = ctx.keep_signature(signature_entity, granter_identity)
    if not outcome.ok:
        raise RuntimeError(
            f"the granter signature over the issued cap was not kept: "
            f"{outcome.detail} ({outcome.code})",
        )
    return cap_hash


def _controller_cap_carry(
    ctx: HandlerContext, link: bytes | None, created_at: int,
) -> MintCarry | None:
    """What core ``-N`` rule 4 gives a controller cap minted under a record
    whose `minted_under` is ``link``, through
    :func:`~entity_core.capability.delegation.chain_of`: the record is not
    held (``-N`` Am. 1 §10.2), so the cap stands where a child of the caller's
    leaf would. It carries the depth that remains (:meth:`MintCarry.caveats`)
    and lives within the chain's least ``max_delegation_ttl``
    (:meth:`MintCarry.clamp_expiry`): a controller cap is held by the
    controller, so the clamp binds it (§10.3, §10.5; A-64-1 (4)). ``None`` for
    the peer's own act (no link: it imposes none).

    A chain that does not resolve carries ``max_delegation_depth: 0`` and no
    ttl; one that denies carries ``0`` and still takes the ttl — used and not
    delegated, fail closed, as a handshake under a denying entry does (§10.4;
    entity-core-go's ``recordCarry``). ``configure`` refused a non-empty
    record under a denying chain, so only a chain lost since reaches it.
    """
    if link is None:
        return None
    under = request_entity(ctx, bytes(link))
    if under is None:
        return MintCarry(depth=0)
    carry = mint_carry_under(ctx, under.to_dict(include_hash=True), created_at)
    if carry.denied is not None:
        return MintCarry(depth=0, ttl=carry.ttl)
    return carry


def _controller_cap_expiry_at(
    created_at: int, ceiling: int | None, carry: MintCarry | None,
) -> int | None:
    """A controller cap's ``expires_at`` at a mint at ``created_at``: no later
    than ``ceiling`` (the record and the holders' roads, §7.10) and, under a
    ``max_delegation_ttl``, no later than ``created_at`` plus it (``-N``
    rule 4; an unrepresentable sum drops out, §10.3)."""
    return ceiling if carry is None else carry.clamp_expiry(created_at, ceiling)


def _controller_cap_within_its_own_bound(
    cap_data: dict[str, Any], ceiling: int | None, carry: MintCarry | None,
    now_ms: int,
) -> bool:
    """Is a granted controller cap *"still within its own bound"* (``-N``
    Amendment 1 §10.5), so that reuse hands it back unchanged?

    Read as entity-core-go reads it (``-10-b`` §3 item 2(a)): not expired, and
    its ``expires_at`` **equal** to what the mint rule gives at its own
    ``created_at`` under today's ceiling and chain. Equality, not ``≤``: a cap
    minted under a shorter ceiling — a certificate since renewed (§7.10) —
    must not be handed back in place of the longer-lived cap a mint would
    give, and a cap minted before the clamp bound it must not outlive the
    clamp. Reuse never re-clamps: the bound is the cap's own, computed at its
    own ``created_at``, never at this call's clock. The marker and the
    issuance record are the caller's checks.
    """
    created_at = cap_data.get("created_at")
    if not isinstance(created_at, int) or isinstance(created_at, bool):
        return False
    expires_at = cap_data.get("expires_at")
    if expires_at != _controller_cap_expiry_at(created_at, ceiling, carry):
        return False
    return expires_at is None or expires_at > now_ms


def _issue_local_peer_to_controller_cap(
    ctx: HandlerContext,
    controller_hash: bytes,
    grants: list[dict[str, Any]],
    *,
    operation: str = _OP_CONFIGURE,
    expires_at: int | None = None,
    link: bytes | None = None,
) -> bytes:
    """Issue a V7 cap from this peer to the top-level controller.

    Repair set §7.6 rule 2: this peer's grant, so **no `parent` and no
    `minted_under`**, and `expires_at` no later than `peer_config`'s.
    ``link`` is the record's `minted_under`; the cap is indexed under it
    (§7.9 rule 1), or under `own` for the peer's own act.

    ⛔ **§7.9 rule 4, and the case it does not name.** `created_at` is the mint
    time, so a re-mint is new bytes — **except inside one millisecond**, where
    the same terms reproduce the same cap. Measured here before cut E (row
    `TestR79Lockout`): a marked cap was re-minted byte-identical, and the
    controller was locked out exactly as go's `created_at: 0` locked it out.
    And two records with the same terms in one millisecond minted **one** cap
    under two links (`TestR79OverRevocation`, go `-09-g` §3), which either
    link's revocation ends for both. So a mint that would reproduce a cap this
    peer has marked, or one indexed under another link, takes a later
    `created_at`.
    """
    if ctx.keypair is None:
        raise RuntimeError(
            "identity handler requires keypair access to issue peer→controller cap",
        )
    granter_identity = create_identity_entity(ctx.keypair)
    granter_hash = granter_identity.compute_hash()
    tree = ctx.emit_pathway.entity_tree
    granted = _list_granted_caps(ctx.emit_pathway)
    # One clock read for the carry, the reuse test and the mint.
    now_ms = int(time.time() * 1000)
    carry = _controller_cap_carry(ctx, link, now_ms)
    caveats = carry.caveats() if carry is not None else None
    terms: dict[str, Any] = {
        "grants": grants, "granter": granter_hash, "grantee": controller_hash,
    }
    # -N rule 4: the carried depth is a term — a cap minted before the record's
    # chain was read this way is not "the cap already granted".
    if caveats is not None:
        terms["delegation_caveats"] = caveats
    # ⚠ **The same grant under the same link is the cap already granted** (go's
    # reading, offered in `-09-g` §2). Without this every repeat of one
    # configure — the startup ceremony's own act above all, which no link or
    # expiry ever ends — leaves one more live cap in the index.
    #
    # ⭐ **`-N` Amendment 1 §10.5: "the same terms" are the terms the caller
    # sets — grants, grantee, link — and a cap still within its own clamped
    # bound is reused, never re-clamped.** `expires_at` is therefore not
    # compared as a term: under a `max_delegation_ttl` it is relative to the
    # mint time, so every re-apply would mint anew. It is compared against the
    # cap's OWN bound instead (:func:`_controller_cap_within_its_own_bound`).
    for g in granted:
        # -K Amendment 3: a term comparison ignores the nonce as well as the
        # mint time — both are the minter's, neither is a term.
        same = terms_of(g.cap.data)
        same.pop("expires_at", None)
        # -K §5.1: and only while its issuance record is held — a cap this
        # peer no longer honors is not "the cap already granted".
        if (
            g.link == link and same == terms
            and _controller_cap_within_its_own_bound(
                g.cap.data, expires_at, carry, now_ms,
            )
            and not marker_exists(tree, g.cap_hash)
            and holds_issuance_record(tree, g.cap_hash)
        ):
            ctx.emit_pathway.emit(
                _local_peer_to_controller_cap_path(controller_hash), g.cap,
                EmitContext.from_handler_grant(ctx, operation),
            )
            return g.cap_hash
    granted_under = {g.cap_hash: g.link for g in granted}
    created_at = now_ms
    while True:
        # The clamp is relative to THIS attempt's `created_at`, so a stepped
        # mint is still exactly within its own bound and reusable later.
        cap_expires = _controller_cap_expiry_at(created_at, expires_at, carry)
        cap_data: dict[str, Any] = {
            "grants": grants,
            "granter": granter_hash,
            "grantee": controller_hash,
            "created_at": created_at,
            # -K §3.4 (Amendments 2–4): drawn per attempt, so a retry is new
            # bytes without the clock. The `created_at` step below stays
            # until IDENTITY takes the -K fold (§12.2's companion edit).
            "nonce": draw_nonce(),
        }
        if cap_expires is not None:
            cap_data["expires_at"] = cap_expires
        if caveats is not None:
            cap_data["delegation_caveats"] = caveats
        cap_entity = Entity(type="system/capability/token", data=cap_data)
        cap_hash = cap_entity.compute_hash()
        another_link = (
            cap_hash in granted_under and granted_under[cap_hash] != link
        )
        if not another_link and not marker_exists(tree, cap_hash):
            break
        created_at += 1
    signature_entity = create_signature_entity(
        ctx.keypair, cap_hash, granter_hash,
    )
    # -K §5.1: the controller presents this root back to this peer, so it is
    # recorded before it is bound. A failed write raises
    # `IssuanceRecordError`, which the dispatcher answers `500 storage_error`.
    record_issuance(
        ctx.emit_pathway, cap_entity, EmitContext.from_handler_grant(ctx, operation),
    )
    emitted = _emit_signed_cap(
        ctx, cap_entity, granter_identity, signature_entity,
        _local_peer_to_controller_cap_path(controller_hash), operation,
    )
    _index_granted_cap(ctx, cap_entity, link, operation)
    return emitted


def _revoke_local_peer_to_controller_cap(
    ctx: HandlerContext,
    controller_hash: bytes,
    *,
    operation: str = _OP_PROCESS_ATTESTATION,
) -> bool:
    """Revoke the cap: unbind its path and **write its marker** (S-7).

    ⭐ This was *"unbind the cap and its V7 invariant-pointer signature"*,
    with no marker write anywhere — the identity half of the four unbind-only
    revocation flows `entity-core-go` warned about (`-06-g` §2.1). With
    §5.1's path check deleted (S-7), an unbind-only revocation is a **silent
    no-op**: the cap keeps authorizing and the operation answers `200`.

    Two changes, both S-7/S-10:

    * a `system/capability/revocation` marker is written for the cap hash —
      that is now the only thing a verifier reads;
    * the invariant-pointer signature is **not** deleted. S-10: *"a verified
      binding is never displaced"*; S-7: *"a signature is not authority
      (markers are). An orphaned signature is harmless."*

    The legacy v3.5 sibling sweep stays: `{cap_path}/signature` is not an
    invariant pointer and not under the reservation, so cleaning up pre-v3.6
    state is still ordinary hygiene.
    """
    storage_path = _local_peer_to_controller_cap_path(controller_hash)
    pathway = ctx.emit_pathway
    full = pathway.entity_tree.normalize_uri(storage_path)
    cap_hash = pathway.entity_tree.get(full)
    found = cap_hash is not None
    emit_ctx = EmitContext.from_handler_grant(ctx, operation)
    if found and cap_hash is not None:
        # ⛔ Marker FIRST: a failed write raises with the index intact, never
        # an unbound cap that is still live (go `-20-c` §3 item 1).
        write_revocation_marker(
            pathway, cap_hash, emit_ctx=emit_ctx, revoked_at=_now_ms(),
        )
        pathway.delete(storage_path, emit_ctx)
    # Legacy v3.5 sibling cleanup (no-op if the sibling was never written).
    legacy_sig_path = f"{storage_path}/signature"
    legacy_sig_full = pathway.entity_tree.normalize_uri(legacy_sig_path)
    if pathway.entity_tree.get(legacy_sig_full) is not None:
        pathway.delete(legacy_sig_path, emit_ctx)
    return found


_PEER_TO_CONTROLLER_PREFIX = (
    "system/capability/grants/identity/peer-to-controller/"
)

# ---------------------------------------------------------------------------
# The controller caps this peer granted — repair set §7.9 (cut E, E-2)
# ---------------------------------------------------------------------------
#
# ⛔ **A slot is where a controller's cap is bound, not the index of what this
# peer granted** (§7.9 rule 1). A later mint for the same controller binds over
# the earlier cap and does not revoke it (markers are the only revocation
# authority, core §5.1), so every cascade that walked `peer-to-controller/*`
# reached the last cap in each slot and no other. py measured the escape
# (`A-PY-09a-1`): a replaced record's cap outlived its caller's revoked token.
#
# The index is go's layout, so a reader of either tree finds the same thing:
#
#     system/identity/granted-controller-caps/{link_hex}/{cap_hex}  → the cap
#     system/identity/granted-controller-caps/own/{cap_hex}         → the cap
#
# `{link_hex}` is the `minted_under` of the record the cap was minted from
# (§7.6 rule 1); `own` holds a cap minted from the peer's own act, which no
# link ends. The cap names its grantee. A marked entry leaves the index
# (*"granted and not marked"*).

GRANTED_CONTROLLER_CAPS_PREFIX = "system/identity/granted-controller-caps"
_GRANTED_OWN = "own"
#: The retention an index entry holds on its link's chain. ⚠ Replacing
#: `peer_config` ends the replaced record's retention (core C item 3c), and a
#: link that cannot be read is revoked (core §5.5) — so an entry that did not
#: hold its own link would, at any collecting peer, end the cap it names for a
#: revocation that never happened.
_GRANTED_EFFECT_KIND = "identity-granted-controller-cap"


@dataclass(frozen=True)
class _GrantedCap:
    path: str
    link: bytes | None
    cap_hash: bytes
    cap: Entity


def _granted_cap_path(link: bytes | None, cap_hash: bytes) -> str:
    seg = encode_hash_segment(link) if link else _GRANTED_OWN
    return f"{GRANTED_CONTROLLER_CAPS_PREFIX}/{seg}/{encode_hash_segment(cap_hash)}"


def _list_granted_caps(pathway: EmitPathway) -> list[_GrantedCap]:
    """Rule 1's index, read from the tree."""
    tree, store = pathway.entity_tree, pathway.content_store
    full = tree.normalize_uri(GRANTED_CONTROLLER_CAPS_PREFIX) + "/"
    out: list[_GrantedCap] = []
    for uri in tree.list_prefix(GRANTED_CONTROLLER_CAPS_PREFIX):
        if not uri.startswith(full):
            continue
        rest = uri[len(full):]
        seg, _, leaf = rest.partition("/")
        if not leaf or "/" in leaf:
            continue
        link: bytes | None = None
        if seg != _GRANTED_OWN:
            try:
                link = bytes.fromhex(seg)
            except ValueError:
                continue
        cap_hash = tree.get(uri)
        cap = store.get(cap_hash) if cap_hash is not None else None
        if cap is None or cap.type != "system/capability/token":
            continue
        out.append(_GrantedCap(
            path=f"{GRANTED_CONTROLLER_CAPS_PREFIX}/{rest}",
            link=link, cap_hash=cap_hash, cap=cap,
        ))
    return out


def _index_granted_cap(
    ctx: HandlerContext, cap_entity: Entity, link: bytes | None, operation: str,
) -> None:
    """Name the cap in the index, and hold its link's chain for the entry."""
    pathway = ctx.emit_pathway
    path = _granted_cap_path(link, cap_entity.compute_hash())
    pathway.emit(path, cap_entity, EmitContext.from_handler_grant(ctx, operation))
    if not link:
        return
    effect = effect_at(ctx, _GRANTED_EFFECT_KIND, path)
    retain_while_bound(ctx, _GRANTED_EFFECT_KIND)
    if ctx.caller_capability_hash and bytes(ctx.caller_capability_hash) == link:
        # The configure that minted it: the caller's chain is still only in
        # this request's `included`, so it is kept from there — and BEFORE
        # anything in this request can write a marker, because a link the
        # store cannot read is a dead link to the cascade.
        keep_callers_chain(ctx, effect)
        return
    # An arrival mint under the bound record: the record's own retention
    # already put the chain in the store.
    store, hashes, h = pathway.content_store, [], link
    while isinstance(h, (bytes, bytearray)) and h and bytes(h) not in hashes:
        ent = store.get(bytes(h))
        if ent is None:
            break
        hashes.append(bytes(h))
        h = (ent.data or {}).get("parent")
    pathway.retentions.retain_all(hashes, effect)


def _mark_granted(
    pathway: EmitPathway,
    emit_ctx: EmitContext,
    select: Callable[[_GrantedCap], bool],
) -> list[bytes]:
    """Mark every indexed cap ``select`` picks, and unindex it.

    An entry already marked — by an earlier pass, or by any other road — is
    unindexed and not counted, so a caller looping on *"marked anything?"*
    reaches its fixed point. **Markers only**: the slot binding and the
    signature stay (S-7, S-10).
    """
    tree = pathway.entity_tree
    marked: list[bytes] = []
    for g in _list_granted_caps(pathway):
        if not marker_exists(tree, g.cap_hash):
            if not select(g):
                continue
            write_revocation_marker(
                pathway, g.cap_hash, emit_ctx=emit_ctx, revoked_at=_now_ms(),
            )
            marked.append(g.cap_hash)
        pathway.delete(g.path, emit_ctx)
        pathway.retentions.release(
            Effect(_GRANTED_EFFECT_KIND, tree.normalize_uri(g.path)),
        )
    return marked


def _cascade_revoke_caps_for_grantee(
    ctx: HandlerContext,
    grantee_hash: bytes,
    *,
    triggering_attestation_hash: bytes,
    operation: str = _OP_REVOKE_ATTESTATION,
) -> tuple[list[bytes], list[Exception]]:
    """V7 PI-13 (Rev 3) — cascade cap cleanup on revocation.

    Walks `system/capability/grants/identity/peer-to-controller/*`, reads
    each cap entity's `grantee`, and **revokes** caps whose grantee matches
    the revoked controller's `attested`: the path is unbound and a
    `system/capability/revocation` marker is written (S-7). The invariant
    pointer's signature is left alone (S-10). The v3.5 sibling
    `{cap_path}/signature` is still swept, as ordinary legacy hygiene.

    Returns (unbound_cap_hashes, errors). On any per-cap failure the cascade
    continues for the rest (PI-5 handler-failure-isolation); after the walk
    completes, the caller emits a recovery_signal controller-event for any
    failures so the controller can resolve the orphaned cap state.

    Per Rev 3 PI-13 framing: this describes ideal-state behavior. In a
    distributed deployment, peers converge through normal message exchange.
    The convergence window is an adversarial surface; deployments wanting
    stricter enforcement MAY layer capability-validation-time re-checks
    (a deployment-policy decision; not enforced here).
    """
    pathway = ctx.emit_pathway
    full_prefix = pathway.entity_tree.normalize_uri(_PEER_TO_CONTROLLER_PREFIX)
    bound_uris = pathway.entity_tree.list_prefix(_PEER_TO_CONTROLLER_PREFIX)
    unbound: list[bytes] = []
    errors: list[Exception] = []
    emit_ctx = EmitContext.from_handler_grant(ctx, operation)
    for full_uri in bound_uris:
        rest = full_uri[len(full_prefix):]
        if "/" in rest:
            continue  # signature sibling — handled below
        cap_hash = pathway.entity_tree.get(full_uri)
        if cap_hash is None:
            continue
        cap_entity = pathway.content_store.get(cap_hash)
        if cap_entity is None:
            continue
        cap_grantee = _normalize_hash((cap_entity.data or {}).get("grantee"))
        if cap_grantee != grantee_hash:
            continue
        # Compute the relative storage path (V7 convention: the path bound
        # in the tree is the absolute one; emit_pathway.delete accepts the
        # relative path).
        cap_storage_path = (
            _PEER_TO_CONTROLLER_PREFIX + rest
        )
        try:
            # S-7: write the marker that revokes it, THEN unbind the index —
            # a failed write raises into `errors` with the cap still indexed
            # and not counted (go `-20-c` §3 item 1). The invariant-pointer
            # signature deletion that used to be here is removed (S-10) — see
            # `_revoke_local_peer_to_controller_cap`.
            write_revocation_marker(
                pathway, cap_hash, emit_ctx=emit_ctx, revoked_at=_now_ms(),
            )
            pathway.delete(cap_storage_path, emit_ctx)
            # Defensive legacy sweep — v3.5 sibling sigs.
            legacy_sig_path = f"{cap_storage_path}/signature"
            legacy_sig_full = pathway.entity_tree.normalize_uri(legacy_sig_path)
            if pathway.entity_tree.get(legacy_sig_full) is not None:
                pathway.delete(legacy_sig_path, emit_ctx)
            unbound.append(cap_hash)
        except Exception as e:
            errors.append(e)

    # ⛔ **§7.9 rule 2: the slot walk above reaches the last cap minted for
    # the grantee and no other.** A cap a replaced record minted was bound
    # over, never marked, and outlived its controller's revocation.
    try:
        unbound.extend(_mark_granted_to(ctx, grantee_hash, operation))
    except Exception as e:
        errors.append(e)

    # Partial-failure tombstone: a recovery_signal event so the controller
    # knows the cascade left orphaned cap state.
    if errors:
        _emit_controller_event(
            ctx,
            event_subkind=EVENT_SUBKIND_RECOVERY_SIGNAL,
            handler_id=HANDLER_ID_REVOKE_ATTESTATION_CASCADE,
            attestation_hash=triggering_attestation_hash,
            attestation_kind=KIND_REVOCATION,
            error_code="cascade_partial_failure",
            error_detail=(
                f"{len(errors)} cap(s) under peer-to-controller/* could not "
                f"be unbound for grantee={grantee_hash.hex()}; "
                f"first error: {errors[0]}"
            ),
            operation=operation,
        )

    return unbound, errors


def _mark_granted_to(
    ctx: HandlerContext, grantee_hash: bytes, operation: str,
) -> list[bytes]:
    """§7.9 rule 2, §6.4's half: every indexed cap granted to ``grantee``,
    bound or not. A marker written here re-enters item 4's cascade, so a
    record minted under one of these caps ends with it."""
    return _mark_granted(
        ctx.emit_pathway,
        EmitContext.from_handler_grant(ctx, operation),
        lambda g: _normalize_hash(g.cap.data.get("grantee")) == grantee_hash,
    )


_OP_PEER_CONFIG_LINK_CASCADE = "peer_config_link_cascade"


def _cascade_peer_config_link(
    pathway: EmitPathway, local_peer_id: str,
) -> list[bytes]:
    """Repair set §7.6 item 4 as §7.9 rule 2 restates it `[MUST]` (cut E).

    > *"§7.6 item 4 marks every named cap minted under a link that no longer
    > holds: expired, revoked, or below a revoked link. It does so **whichever
    > record is bound now**."*

    ⛔ **Cut D built this against the current record**, and matched a cap to
    it by field. A cap a replaced record minted was therefore never reached:
    caller 1 configures (K1), caller 2 configures (K1′, bound over K1),
    caller 1's token is revoked — the current record's link is live, and K1
    stays presentable for ever when caller 1's token has no `expires_at`.

    The index (rule 1) names each cap with its link, so the question per entry
    is only *"does that link hold?"*, read by the predicate §7.6 rule 3 uses
    (:func:`~entity_core.capability.record_lifetime.policy_entry_is_live`). A
    cap the peer minted as its own act has no link and is never reached here.

    ⭐ **A fixed point, not one pass.** A marker this writes is a revocation in
    this namespace, so it can end another entry's link: a controller that
    configures presenting its own cap K1 has a record minted under K1, and
    K1's marker must end that record's cap too (§7.9's self-rooted shape). The
    hook re-enters on each marker; the guard keeps it from recursing and the
    loop here reaches the same set. Returns the caps it marked.
    """
    if getattr(pathway, _LINK_CASCADE_RUNNING, False):
        return []
    from entity_core.capability.record_lifetime import policy_entry_is_live

    tree, store = pathway.entity_tree, pathway.content_store
    emit_ctx = EmitContext.handler(
        author=local_peer_id,
        handler_pattern=IDENTITY_HANDLER_PATTERN,
        operation=_OP_PEER_CONFIG_LINK_CASCADE,
    )
    setattr(pathway, _LINK_CASCADE_RUNNING, True)
    try:
        revoked: list[bytes] = []
        def _link_ended(g: _GrantedCap, dead: dict[bytes, bool]) -> bool:
            if g.link is None:
                return False
            if g.link not in dead:
                dead[g.link] = not policy_entry_is_live(
                    {"minted_under": g.link}, tree, store,
                )
            return dead[g.link]

        while True:
            # One verdict per link per pass: a marker this pass writes can end
            # a link, and the next pass reads it.
            dead: dict[bytes, bool] = {}
            marked = _mark_granted(
                pathway, emit_ctx, lambda g, d=dead: _link_ended(g, d),
            )
            if not marked:
                return revoked
            revoked.extend(marked)
    finally:
        setattr(pathway, _LINK_CASCADE_RUNNING, False)


#: Set on the pathway while item 4's cascade runs, so a marker it writes does
#: not recurse into it through the hook (two peers in one process: two flags).
_LINK_CASCADE_RUNNING = "_identity_link_cascade_running"


class _PeerConfigLinkWatcher:
    """InternalHook: a revocation marker bound here may end `peer_config`'s
    link. See :func:`_cascade_peer_config_link`."""

    def __init__(self, ext: IdentityExtension) -> None:
        self._ext = ext

    def on_change_sync(self, event: ChangeEvent) -> int | None:
        if event.kind not in (ChangeKind.CREATED, ChangeKind.UPDATED):
            return None
        ext = self._ext
        if ext._pathway is None or ext._keypair is None:
            return None
        root = ext._pathway.entity_tree.normalize_uri(REVOCATIONS_ROOT) + "/"
        if not event.uri.startswith(root):
            return None
        try:
            # IDENTITY's own code: it marks under IDENTITY's grant (core -C
            # Am. 8 §14), never as the peer.
            _cascade_peer_config_link(
                own_code_pathway(ext._pathway, IDENTITY_HANDLER_PATTERN),
                ext._local_peer_id,
            )
        except Exception:  # noqa: BLE001 — a hook must not halt the write
            logger.exception("identity: peer_config link cascade failed")
        return None


class IdentityExtension(Extension):
    """The state-free half of IDENTITY that has to see writes it did not make.

    One hook today: repair set §7.6 item 4's cascade, which has to fire
    however the marker binds — `system/capability:revoke`, a raw `tree:put`,
    or a merge. Installed by `with_identity_handler()`, because the rule is a
    MUST of the handler and not an option beside it.
    """

    def __init__(self) -> None:
        self._pathway: EmitPathway | None = None
        self._keypair: Any = None
        self._local_peer_id: str = ""
        self._link_watcher: _PeerConfigLinkWatcher | None = None

    def initialize(self, ctx: ExtensionContext) -> None:
        if ctx.emit_pathway is None:
            return
        self._pathway = ctx.emit_pathway
        self._keypair = ctx.keypair
        self._local_peer_id = ctx.peer_id
        self._link_watcher = _PeerConfigLinkWatcher(self)
        ctx.emit_pathway._add_internal_hook(
            self._link_watcher, name="identity/peer-config-link-cascade",
        )

    def shutdown(self) -> None:
        if self._pathway is not None and self._link_watcher is not None:
            self._pathway._remove_internal_hook(self._link_watcher)


# ---------------------------------------------------------------------------
# identity-resolved resolver (§6.1) — registered against EXTENSION-QUORUM
# ---------------------------------------------------------------------------


def _make_identity_resolved_resolver(
    ctx_template: HandlerContext,
) -> Callable[..., bytes | None]:
    """Returns a closure suitable for QuorumExtension.register_resolver.

    Per QUORUM §5.2 v1.1 (SI-16): the resolver receives `(signer_ref,
    ctx, as_of=None)`. `signer_ref` is treated as a quorum_id (the
    canonical identity handle in identity-resolved mode); we walk to
    the live top-level controller cert at `as_of` and return its
    `attested` (the controller's peer hash). When `as_of` is None,
    returns the current controller.
    """
    def resolve(
        signer_ref: bytes, ctx: HandlerContext,
        as_of: int | None = None,
    ) -> bytes | None:
        cert = walk_cert_chain_to_current_controller(signer_ref, ctx, as_of=as_of)
        if cert is None:
            return None
        return _normalize_hash(cert.data.get("attested"))

    return resolve


def register_identity_resolved_resolver(ctx: HandlerContext) -> bool:
    """Per §6.1: register `identity-resolved` mode against the
    QuorumExtension. Idempotent — if the mode is already registered,
    keeps the existing resolver (per V7 PR-6 multi-registration semantics:
    re-registration of the same logical handler is a no-op; explicit
    replacement requires unregistration, which v2 does not expose)."""
    ext = get_quorum_extension(ctx)
    if ext is None:
        return False
    if ext.lookup_resolver(RESOLUTION_IDENTITY_RESOLVED) is not None:
        return True
    ext.register_resolver(
        RESOLUTION_IDENTITY_RESOLVED,
        _make_identity_resolved_resolver(ctx),
    )
    return True


# ---------------------------------------------------------------------------
# Signature ingestion from envelope.included (§6.2 v3.3 / SI-11)
# ---------------------------------------------------------------------------


def _store_carried_identities(ctx: HandlerContext, params: Any) -> None:
    """Put the `system/peer` entities a request carries into the content store.

    ⛔ **This is all that is left of IDENTITY §6.2's *signature ingestion*,
    and the rest of it was the dispatcher's removed auto-binding in a second
    place.** §6.2 said *"signatures arriving in `envelope.included` are bound
    at V7 invariant pointer paths by the dispatcher"*, and this function did
    exactly that before validation ran, with a `400 signature_path_conflict`
    arm on top. Post-`0.8.3.30` C removes all three: there is no auto-binding
    (item 3), no write rule, and `signature_path_conflict` raises on no
    condition (item 6).

    **A reader does not need a signature bound to find it** — companion §0: a
    candidate is found in the request's `included`, then at the signer's
    pointer, then by asking. So the pre-bind served nothing a reader needs. The
    signatures a statement's creation *keeps* are its **entitled signers'**,
    kept by the operation that binds the statement, after it binds it
    (:func:`~entity_handlers.attestation.keep_entitled_signatures`).

    Identities are a different question and are still stored here: they are
    content, not a pointer write, and the resolver needs them to recover a
    signer's key. Content-store presence is not *held* and confers nothing.

    ⭐ **Carried ATTESTATIONS are stored too, and item 55 requires it**: *"A
    contact does not hold an internal target, so the party that issues a
    recovery or a retirement MUST carry `target_cert` with it. Otherwise a
    four-key recovery cannot reach any contact."* `lookup_target_cert` resolves
    the target through the content store, so without this the carried target is
    dropped and every four-key recovery answers `404 attestation_not_found` at
    a contact.

    ⚠ **This cannot poison a walk, and that is why it is safe.** Every lookup
    that decides anything — `find_attestations_by`, `_targeting`,
    `_with_kind`, `find_revocations_for` — iterates **bound** attestations, so
    a carried entity is reachable by hash and invisible to every search. It is
    content, exactly as an identity is: unbound, unverified, and conferring
    nothing until a reader verifies it for itself.
    """
    if not isinstance(params, dict):
        return
    included = params.get("included")
    if included is None and "data" in params and isinstance(params["data"], dict):
        included = params["data"].get("included")
    if not included or not isinstance(included, (list, dict)):
        return
    entities = list(included.values()) if isinstance(included, dict) else list(included)
    for ent in entities:
        if not isinstance(ent, dict):
            continue
        if ent.get("type") not in ("system/peer", ATTESTATION_TYPE):
            continue
        try:
            ctx.emit_pathway.content_store.put(Entity.from_dict(ent))
        except (KeyError, TypeError):
            continue


def _carried_included(params: Any) -> Any:
    """The `included` a handler-call shape passes in `params`, or ``None``.

    The wire shape puts it on the envelope and the dispatcher exposes it as
    `ctx.included`; a direct handler call has no envelope, so the two sources
    are both consulted by the keep below.
    """
    if not isinstance(params, dict):
        return None
    included = params.get("included")
    if included is None and "data" in params and isinstance(params["data"], dict):
        included = params["data"].get("included")
    return included


# ---------------------------------------------------------------------------
# Quorum-publish caching (§5.1, §6 process_attestation)
# ---------------------------------------------------------------------------


#: The two functions a handle names (§14.4, *Handle*) — item 46.
_HANDLE_FUNCTIONS = (FUNCTION_CONTROLLER, FUNCTION_IDENTIFIER)


def _handle_belongs_to_quorum(
    handle: bytes, quorum_id: bytes, ctx: HandlerContext,
) -> bool:
    """`identity_anchor_for`'s **certified check** (repair set §7.14 item 2):
    is ``handle`` the `attested` of a statement on one of ``quorum_id``'s
    roads for `controller` or `identifier` — heads and links alike?

    ⛔ **Without a `whose` test any quorum seeded any handle a contact had not
    cached yet, and that was LIVE at this seat** (item 46): Mallory's quorum
    Qm published with `published_handle` = Alice's handle, and §9.4 then
    validated Qm's recovery of Alice's handle against Qm's own snapshot.
    Seeding no longer reads this function: under landed §9.4 an empty entry
    is seeded only by a publish the handle itself signed.

    ⭐ **Cut G: a handle on any of Q's rotation roads is Q's.** After k1 → k2
    the agent's anchor for k2 is Q; without it Q's recovery naming k2 found no
    anchor at the identity's own agents. Links count as well as heads: a
    link's key still signs what it signed (§4.3).

    ⛔ **Cut H-2: Q's recoveries are roots, and they were not.** This took
    `identity-cert` literally, for the seeding circularity that no longer
    exists. So at Q's own agents a recovered key was not Q's, and every later
    event naming it — a second recovery, a retirement, a revocation of the
    recovery — fell to a contacts entry, which whoever holds the recovered key
    can seed (go row `identity_r82_q_recovers_its_recovered_controller_again_
    past_a_foreign_entry`, red here).

    ⛔⛔ **Nothing on these roads is judged through identity's `admissible`,
    and no ended test is asked** (§7.14 item 2, §7.15 rule 4). This is called
    from `lifecycle_applies`, and identity's `admissible` and `_ended_under`
    both call back into it: a recovery root judged by `admissible` asks
    `lifecycle_applies` for itself, which asks this. So a cert is judged by
    its topology signature (it is no lifecycle kind), a recovery by
    :func:`_recovery_root_verifies`, a handoff by :func:`_handoff_verifies`,
    the last two under the substrate's liveness.
    """
    admissible = _identity_admissible(ctx)
    substrate = default_admissible(ctx)
    roots: list[Entity] = []
    for root in find_attestations_by(
        quorum_id,
        lambda a, c: (
            (a.data.get("properties") or {}).get("kind")
            in (KIND_IDENTITY_CERT, KIND_ROTATION_RECOVERY)
            and any(
                identity_confers_function(a, f, c) for f in _HANDLE_FUNCTIONS
            )
        ),
        ctx,
    ):
        kind = (root.data.get("properties") or {}).get("kind")
        if kind == KIND_IDENTITY_CERT:
            # Verified as the quorum's statement (item 26), then live (§4.3).
            if not admissible(root):
                continue
            if not is_attestation_live(root, ctx, admissible=admissible):
                continue
        else:
            if not _recovery_root_verifies(root, quorum_id, ctx):
                continue
            if not is_attestation_live(root, ctx, admissible=substrate):
                continue
        if _normalize_hash(root.data.get("attested")) == handle:
            return True
        roots.append(root)

    seen = {r.compute_hash() for r in roots}
    frontier = roots
    for _ in range(DEFAULT_MAX_DEPTH):
        if not frontier:
            break
        nxt: list[Entity] = []
        for s in frontier:
            for h in _handoffs_of(s, ctx):
                hh = h.compute_hash()
                if hh in seen:
                    continue
                seen.add(hh)
                if not _handoff_verifies(h, ctx):
                    continue
                if not is_attestation_live(h, ctx, admissible=substrate):
                    continue
                if _normalize_hash(h.data.get("attested")) == handle:
                    return True
                nxt.append(h)
        frontier = nxt
    return False


def _recovery_root_verifies(
    rec: Entity, quorum_id: bytes, ctx: HandlerContext,
) -> bool:
    """A recovery as a root of the certified check: shape, item 55's
    `old_handle` binding, and verified as ``quorum_id``'s statement (K-of-N
    over its set) — without `lifecycle_applies`, whose anchor is the
    question the certified check answers."""
    if not _identity_structure_ok(rec):
        return False
    if _normalize_hash(rec.data.get("attesting")) != quorum_id:
        return False
    target = lookup_target_cert(rec, ctx)
    if target is None:
        return False
    old_handle = _normalize_hash(
        (rec.data.get("properties") or {}).get("old_handle"),
    )
    if old_handle is not None and old_handle != _normalize_hash(
        target.data.get("attested"),
    ):
        return False
    return verify_attestation_signature(rec, ctx)


def _seed_quorum_publish_cache(att: Entity, ctx: HandlerContext) -> None:
    """Cache the handle's trust anchor at
    `contacts/{published_handle_hex}/quorum-publish` (§5.1, §6.3) — **whose,
    set once, and moving only along its own chain** (companion item 46).

    The three conditions, each of which was missing here:

    - **Whose.** :func:`_handle_belongs_to_quorum`. The attack it closes is in
      that function's docstring; it was open at this seat today, independent of
      this round.
    - **Set once.** With no entry, the **head** of the publish chain seeds it
      (item 41) — not whatever publish happened to arrive. A publish that is
      not the head is not the quorum's current statement, and two heads are a
      fork that determines nothing, so neither seeds.
    - **Moves along its chain.** With an entry, only a successor whose links
      run back to the cached publish replaces it.

    ⚠ **This runs on either arrival, in either order.** A publish that arrives
    before the handle's `identity-cert` seeds nothing; `_reseed_handles_for_
    quorum` re-runs it when that cert lands, which is item 46's *"the condition
    is checked when either entity arrives, in either order."* Without that
    half, a correct pair in the wrong order never seeds and every recovery for
    the handle fails closed forever.
    """
    props = att.data.get("properties") or {}
    if props.get("kind") != KIND_QUORUM_PUBLISH:
        return
    handle = _normalize_hash(props.get("published_handle"))
    if handle is None:
        return
    quorum_id = _normalize_hash(att.data.get("attesting"))
    if quorum_id is None:
        return

    path = contacts_quorum_publish_path(handle)
    cached, dead = cached_anchor(handle, ctx)

    if cached is None:
        # ⭐⭐ **Item 54 `[MUST]`: an empty entry is seeded only by a publish
        # **h itself signed**, and this REPLACES item 46's cert condition.**
        #
        # > *"A `system/signature` by h over that publish's content hash, found
        # > by core §3.5's read recipe and verified under h's key. The claim
        # > cached is "h's recovery authority is Q", and only h can make it."*
        #
        # ⛔ **Item 46's condition proved the wrong thing.** It asked whether
        # the contact holds a live `identity-cert`, verified as Q's, attesting
        # h — which proves **Q's claim about h** and nothing about h. A
        # top-level `identity-cert` is K-of-N by its quorum and its `attested`
        # key does **not** sign it (§3.6), so quorum Q′ can certify the
        # victim's handle h as its own controller, satisfy item 46's condition
        # for itself, and seed `contacts/{hex(h)}` at every contact with no
        # entry for h — *including every contact of an identity that opted out
        # of publication.* Q′'s recovery of h then passed both of item 49's
        # checks, each over Q′'s own sets.
        #
        # ⚠ **And item 46's condition could never hold in the four-key shape**,
        # because there the identifier cert is internal and no contact holds
        # it. So the withdrawn check was simultaneously too weak to stop an
        # attacker and too strong to let a four-key identity publish at all.
        # One signature replaces both failures: it covers the publish's quorum,
        # signers and `published_handle`, so it cannot be reused for another
        # chain, and the contact already holds h.
        if not verify_specific_signer(att, handle, ctx):
            return
        # Set once: the head seeds it, and only the head (item 41).
        head = publish_chain_head(quorum_id, ctx)
        if head is None or head.compute_hash() != att.compute_hash():
            return
    elif dead:
        # ⛔ **Item 50: a dead entry is not an empty one.** A contact whose
        # cached publish its quorum has revoked keeps the entry, and the
        # no-entry rule above does not apply to it — otherwise revoking a
        # publish would re-open item 54's first-seed race, and a retired set
        # whose keys leaked could *take* the anchor rather than merely deny it.
        # Two things replace a dead entry: a linked successor (the arm below),
        # or a head of the **same quorum's** chain that h has signed — h's
        # signature over **that head**, not an earlier one.
        if _normalize_hash(cached.data.get("attesting")) != quorum_id:
            return
        if not verify_specific_signer(att, handle, ctx):
            return
        if not publish_chain_links_back_to(
            att, cached, ctx, quorum_id=quorum_id,
        ):
            head = publish_chain_head(quorum_id, ctx)
            if head is None or head.compute_hash() != att.compute_hash():
                return
    else:
        if _normalize_hash(cached.data.get("attesting")) != quorum_id:
            return  # another quorum's anchor is not this one's to move
        if cached.compute_hash() == att.compute_hash():
            return  # already the anchor
        if not publish_chain_links_back_to(
            att, cached, ctx, quorum_id=quorum_id,
        ):
            return

    emit_ctx = EmitContext.from_handler_grant(ctx, _OP_PROCESS_ATTESTATION)
    ctx.emit_pathway.emit_hash(path, att.compute_hash(), emit_ctx)


def _reseed_handles_for_quorum(cert: Entity, ctx: HandlerContext) -> None:
    """A second moment at which an already-bound publish is re-offered.

    ⚠ **Item 54 withdrew the reason this function originally existed.** It was
    item 46's *"the condition is checked when either entity arrives, in either
    order"*, where the arriving `identity-cert` was the **evidence** a bound
    publish was waiting for. Item 54 replaces that evidence with h's own
    signature, so a cert arrival proves nothing now and this is no longer half
    of a requirement — it is a retry.

    **It is kept, because the ordering problem did not go away, it moved.** The
    primary mechanism is the keeper: `entitled_signers_for` now counts a
    publish's `published_handle` among its entitled signers, so h's signature
    is kept with the publish and is already there when the publish arrives.
    What has no trigger is h's signature arriving **after** the publish, by a
    bare `signature:keep` — and a missing anchor is a silent denial rather than
    a refusal, which is the failure mode this companion keeps finding. This
    retry covers the common ordering; a signature that arrives alone, later,
    does not seed until something else re-offers the head.

    ⚠ **That residue is stated rather than papered over**, and it is routed as
    a reading: go's shape has the same gap, and whether a seat must re-offer on
    signature arrival is not ruled.
    """
    props = cert.data.get("properties") or {}
    if props.get("kind") != KIND_IDENTITY_CERT:
        return
    if props.get("function") not in _HANDLE_FUNCTIONS:
        return
    handle = _normalize_hash(cert.data.get("attested"))
    quorum_id = _normalize_hash(cert.data.get("attesting"))
    if handle is None or quorum_id is None:
        return
    cached, _dead = cached_anchor(handle, ctx)
    if cached is not None:
        return  # an entry moves only along its own chain, or by item 54's move
    head = publish_chain_head(quorum_id, ctx)
    if head is None:
        return
    if _normalize_hash(
        (head.data.get("properties") or {}).get("published_handle"),
    ) != handle:
        return
    _seed_quorum_publish_cache(head, ctx)


def _move_handle_entry(att: Entity, ctx: HandlerContext) -> None:
    """Item 54 `[MUST]` — **the entry follows its handle, only where the new
    handle signed.**

    > *"An entry for h moves to the new handle h′ only when h′ has signed. A
    > verified `identity-rotation-handoff` of h's cert already carries h′'s
    > signature (its dual signature). A recovery accepted under item 49 moves
    > it only when it also carries a `system/signature` by its `attested` key
    > over the recovery's content hash. The move sets `contacts/{hex(h′)}` to
    > the same cached publish and **copies its state**: a dead entry stays dead
    > (item 50). It **replaces** any entry for h′, because h′ has consented.
    > The old entry is kept."*

    ⛔ **This was never built here at all.** `HANDLER_ID_UPDATE_HANDLE_CACHE_TO`
    existed as a constant, named in the §6.3 dispatch table, and **nothing
    called it** — so after a handoff or a recovery the contacts entry stayed
    keyed to the **old** handle, and every later lifecycle event for the new
    handle found no anchor and was refused fail-closed. A constant naming a
    side effect nobody applies is the shape of this round's other findings: a
    requirement that reads as built because something is named after it.

    ⛔⛔ **Why the new key's signature is required, and why a recovery cannot
    just move it:** without that signature, Q′ recovers a cert **of its own**
    onto the victim's key v, and an empty `contacts/{hex(v)}` takes Q′'s
    publish. That is item 54's hole entered by the other door, and arch's third
    review is what found it. So a recovery moves nothing unless its `attested`
    key signed the recovery.

    **Deadness is not copied, it is derived** — the move writes the same
    publish hash, so :func:`cached_anchor` answers *dead* for the new handle
    exactly when it does for the old one. Item 54's *"copies its state"* is
    satisfied by construction rather than by a second write.
    """
    props = att.data.get("properties") or {}
    kind = props.get("kind")
    if kind not in (KIND_ROTATION_HANDOFF, KIND_ROTATION_RECOVERY):
        return

    target = lookup_target_cert(att, ctx)
    if target is None:
        return
    old_handle = _normalize_hash(target.data.get("attested"))
    new_handle = _normalize_hash(att.data.get("attested"))
    if old_handle is None or new_handle is None or old_handle == new_handle:
        return

    cached, _dead = cached_anchor(old_handle, ctx)
    if cached is None:
        return  # nothing to move

    if kind == KIND_ROTATION_RECOVERY:
        # The handoff's dual signature already requires the new key; a
        # recovery's does not, so it is required here.
        if not verify_specific_signer(att, new_handle, ctx):
            return

    emit_ctx = EmitContext.from_handler_grant(ctx, _OP_PROCESS_ATTESTATION)
    ctx.emit_pathway.emit_hash(
        contacts_quorum_publish_path(new_handle), cached.compute_hash(),
        emit_ctx,
    )


# ---------------------------------------------------------------------------
# Side-effects (cap issuance / revocation / handle cache update)
# ---------------------------------------------------------------------------


#: Which class of phase-2b effect a call is for. **A closed vocabulary**, so an
#: unknown value is a `KeyError` at the dispatch below rather than a silently
#: skipped effect — which is a check reporting clean while switched off.
#:
#: ⭐ The split is `entity-core-rust`'s finding (rust `ROUTING-2026-11-05-d` §2,
#: `A-R38-1`). `READS` is every effect **another statement's verdict reads**;
#: `CAPS` is the local capability effects, which no verdict reads and which the
#: arrival fixed point therefore defers. `ALL` is for the two callers that have
#: no iteration to leak through — a local create and an invoked
#: `:process_attestation`.
_EFFECTS_READS = "reads"
_EFFECTS_CAPS = "caps"
_EFFECTS_ALL = "all"
_EFFECT_CLASSES = frozenset({_EFFECTS_READS, _EFFECTS_CAPS, _EFFECTS_ALL})


def _maybe_issue_local_controller_cap(
    att: Entity, ctx: HandlerContext, *, operation: str,
) -> None:
    """§6.3's `maybe_issue_local_controller_cap`, and repair set §7.11 rule 1
    (amended) says when the *maybe* holds: **when ``att`` makes its `attested`
    key a holder of `controller` under this peer's `trusts_quorum`** (§7.12) —
    ``att`` is a head of :func:`_enumerate_live_controller_certs`. That covers
    all three statements that confer it: a top-level controller cert, a
    recovery of one, and a handoff (§7.12 rule 3).

    ⛔ **This asked only whether `attesting` was *a* quorum in the local tree**
    (go `-09-k` §1, driven at py `51cf6bc`). Phase 1 verifies a cert over its
    own quorum, so a contact's public controller cert, synced in with its
    quorum, was minted **this** peer's `controller_grants`. A head of this
    peer's anchor's roads is under its anchor by construction, which is why
    no `attesting` test stands here any more: a handoff's `attesting` is a key.
    """
    config = _load_peer_config(ctx)
    if config is None:
        return
    trusts_quorum = _normalize_hash(config.data.get("trusts_quorum"))
    if trusts_quorum is None:
        return
    # Repair set §7.6 rule 3: a record whose link is dead mints nothing.
    if not _peer_config_mints(config, ctx):
        return
    grants = config.data.get("controller_grants")
    if not isinstance(grants, list) or not grants:
        return
    att_hash = att.compute_hash()
    holders = _enumerate_live_controller_certs(trusts_quorum, ctx)
    if not holders.is_head(att):
        return
    controller_hash = _normalize_hash(att.data.get("attested"))
    if controller_hash is None:
        return
    minted_under = config.data.get("minted_under")
    try:
        _issue_local_peer_to_controller_cap(
            ctx, controller_hash, grants, operation=operation,
            expires_at=_controller_cap_expiry(
                _peer_config_expiry(config), holders.heads, controller_hash,
            ),
            link=(
                bytes(minted_under)
                if isinstance(minted_under, (bytes, bytearray))
                and minted_under else None
            ),
        )
    except Exception as e:
        # Cap-issue failure: cap not bound → consistent state.
        _emit_controller_event(
            ctx,
            event_subkind=EVENT_SUBKIND_FAILURE_OBSERVATION,
            handler_id=HANDLER_ID_MAYBE_ISSUE_LOCAL_CONTROLLER_CAP,
            attestation_hash=att_hash,
            attestation_kind=(att.data.get("properties") or {}).get("kind"),
            error_code="cap_issue_failed",
            error_detail=str(e),
            operation=operation,
        )


def _revoke_local_caps_for_key(
    ctx: HandlerContext, key: bytes, *, att: Entity, operation: str,
) -> None:
    """`revoke_local_caps_for_attested`: every cap this peer granted ``key``,
    by grantee through the index (§7.9 rule 2) — the slot holds the last cap
    only. A failure leaves a cap that still authorizes, which is the orphaned
    state a `recovery_signal` is for."""
    try:
        _revoke_local_peer_to_controller_cap(ctx, key, operation=operation)
        _mark_granted_to(ctx, key, operation)
    except Exception as e:
        _emit_controller_event(
            ctx,
            event_subkind=EVENT_SUBKIND_RECOVERY_SIGNAL,
            handler_id=HANDLER_ID_REVOKE_LOCAL_CAPS_FOR_ATTESTED,
            attestation_hash=att.compute_hash(),
            attestation_kind=(att.data.get("properties") or {}).get("kind"),
            error_code="cap_revoke_failed",
            error_detail=str(e),
            operation=operation,
        )


def _anchor_trusts(ctx: HandlerContext) -> bytes | None:
    config = _load_peer_config(ctx)
    if config is None:
        return None
    return _normalize_hash(config.data.get("trusts_quorum"))


def _end_holders_of(
    ended: Entity, ctx: HandlerContext, *, att: Entity, operation: str,
) -> None:
    """Repair set §7.11 rule 2 (amended after cut F): an ending of ``ended``
    — a recovery, a retirement or a revocation — **ends every handoff
    descending from it too**, and marks the caps of each key it ends.

    Two conditions, each from the amendment's text:

    - **Under this peer's anchor only.** The road ``ended`` is on must root
      at `trusts_quorum` — the mint's own condition. A contact's ending moves
      a contacts entry (§9.4) and ends no capability here.
    - **A key still holding `controller` by another holder statement there
      keeps its cap**, since the cap is per key (phase 3's de-duplication).
      Read after the ending is in place, so the ended road is already gone
      from the holders.

    ⛔ **A recovery, retirement or revocation marked the target's own key
    only**, so after a handoff C → k2 an ending of C left k2 — the key C's
    authority had moved to — holding its cap (go `-10-c` §4,
    `…a_recovery_after_a_handoff_ends_the_new_keys_cap`).
    """
    for key in _keys_an_ending_ends(ended, ctx):
        _revoke_local_caps_for_key(ctx, key, att=att, operation=operation)


def _keys_an_ending_ends(ended: Entity, ctx: HandlerContext) -> list[bytes]:
    """The keys whose caps an ending of ``ended`` marks — one answer for the
    arrival effects and for `revoke_attestation`'s cascade (§6.4)."""
    trusts_quorum = _anchor_trusts(ctx)
    if trusts_quorum is None:
        return []
    if not identity_confers_function(ended, FUNCTION_CONTROLLER, ctx):
        return []
    root = _road_root(ended, ctx)
    if root is None or _normalize_hash(root.data.get("attesting")) != trusts_quorum:
        return []
    still = _enumerate_live_controller_certs(trusts_quorum, ctx).holder_keys()
    return [k for k in _descendant_keys(ended, ctx) if k not in still]


def _revoke_local_caps_for_recovered(
    att: Entity, ctx: HandlerContext, *, operation: str,
) -> None:
    """Repair set §7.11 rule 2: a recovery is the claim that the superseded
    key is compromised, so it ends every cap this peer granted that key — and,
    amended after cut F, every key a handoff descending from its target names.

    Only a recovery **by this peer's anchor** reaches the caps
    (`attesting == trusts_quorum`), and :func:`_end_holders_of` asks the same
    of the target's road. A contact's recovery ends nothing here.

    ⛔ **A recovery only moved the handle cache** (go `-09-k` §5, F-3): the
    compromised key's cap stayed presentable — measured over the wire at py
    `51cf6bc`, K_C still 200.
    """
    trusts_quorum = _anchor_trusts(ctx)
    if (
        trusts_quorum is None
        or _normalize_hash(att.data.get("attesting")) != trusts_quorum
    ):
        return
    target = lookup_target_cert(att, ctx)
    if target is None:
        return
    _end_holders_of(target, ctx, att=att, operation=operation)


def _apply_handoff_effects(
    att: Entity, ctx: HandlerContext, *, operation: str,
) -> None:
    """Repair set §7.12 rule 3 `[MUST]` — **a handoff's arrival, and its local
    create, have the effects of a controller statement** (G-2):

    1. `revoke_local_caps_for_attested` for its `attesting` key, when that key
       no longer holds `controller` by any holder statement under
       `trusts_quorum` (§7.11 rule 2);
    2. `maybe_issue_local_controller_cap` for its `attested` key, when that
       key is now a holder there.

    Both are judged under this peer's anchor: a handoff that is not a counted
    statement on one of `trusts_quorum`'s roads — a contact's — does neither.
    The old key is marked first, so the cap the new key is minted is never
    one the cascade reaches.

    ⛔ **A handoff had no capability effect at all**, at any seat (go `-10-c`
    §4): after a graceful roll the new key held nothing and the old key kept
    its cap, with no end but time.
    """
    trusts_quorum = _anchor_trusts(ctx)
    if trusts_quorum is None:
        return
    if not identity_confers_function(att, FUNCTION_CONTROLLER, ctx):
        return
    holders = _enumerate_live_controller_certs(trusts_quorum, ctx)
    if not holders.is_counted(att):
        return
    old_key = _normalize_hash(att.data.get("attesting"))
    if old_key is not None and old_key not in holders.holder_keys():
        _revoke_local_caps_for_key(ctx, old_key, att=att, operation=operation)
    _maybe_issue_local_controller_cap(att, ctx, operation=operation)


_OP_REVOCATION_SWEEP = "process_attestation-revocation-revoke-cap"


def _end_revoked_roads(ctx: HandlerContext) -> None:
    """Repair set §7.14 item 3 `[MUST]` — §6.3's
    `(revocation, *) → revoke_local_caps_for_attested`, on every road (H-3).

    **The obligation is on the outcome**: a controller cap stops being
    presentable no later than the fixed point of the write at which a
    revocation of its road *first counts* — usually the revocation's own
    arrival, but it can be a later write, such as the quorum event that lets
    it verify. So this reads the caps, not one arriving revocation: every cap
    this peer granted and has not marked, whose grantee is named on a road
    from this peer's anchor that carries a revocation that counts, is marked
    — unless the grantee still holds `controller` there. A revocation that
    does not count marks nothing, and a marker is never undone.

    ⛔ **Only `revoke_attestation` cascaded here**, so Q's revocation of the
    anchor's controller cert, made at another of Q's agents and synced in,
    ended the cert and left its cap presentable (go rows `identity_r82_a_
    revocation_arriving_by_sync_ends_the_controller_cap` and `…_after_a_
    handoff_ends_the_new_keys_cap`, both red here).
    """
    anchor = _anchor_trusts(ctx)
    if anchor is None:
        return
    grantees: list[bytes] = []
    for g in _list_granted_caps(ctx.emit_pathway):
        k = _normalize_hash(g.cap.data.get("grantee"))
        if k is not None and k not in grantees:
            grantees.append(k)
    if not grantees:
        return
    with _OneVerification():
        revoked = [k for k in grantees if _road_revoked(k, anchor, ctx)]
        if not revoked:
            return
        still = _enumerate_live_controller_certs(anchor, ctx).holder_keys()
    for k in revoked:
        if k in still:
            continue
        _revoke_local_caps_for_key(
            ctx, k, att=_sweep_trigger(k), operation=_OP_REVOCATION_SWEEP,
        )


def _sweep_trigger(key: bytes) -> Entity:
    """The entity a sweep's failure event names: it has no one triggering
    statement, so it names the key."""
    return Entity(type=ATTESTATION_TYPE, data={
        "attesting": b"", "attested": key,
        "properties": {"kind": KIND_REVOCATION},
    })


def _road_revoked(key: bytes, anchor: bytes, ctx: HandlerContext) -> bool:
    """Is a statement conferring `controller` on ``key``, on a road that
    starts at ``anchor``, revoked by a revocation that counts — itself, or a
    statement it rotates? A revocation of a root ends every road from it; a
    revocation of a handoff ends that handoff's road on, and its target is
    the head again (§7.12 amended: a revoked handoff is not live)."""
    naming = find_attestations_targeting(
        key,
        lambda a, c: identity_confers_function(a, FUNCTION_CONTROLLER, c),
        ctx,
    )
    for s in naming:
        revoked, cur = False, s
        for _ in range(DEFAULT_MAX_DEPTH):
            revoked = revoked or _revoked_by_counting(cur, ctx)
            if (cur.data.get("properties") or {}).get("kind") != KIND_ROTATION_HANDOFF:
                # A root: a cert or a recovery, the anchor's own statement.
                if revoked and _normalize_hash(cur.data.get("attesting")) == anchor:
                    return True
                break
            nxt = lookup_target_cert(cur, ctx)
            if nxt is None or nxt.type != ATTESTATION_TYPE:
                break
            cur = nxt
    return False


def _revoked_by_counting(att: Entity, ctx: HandlerContext) -> bool:
    """§3.6 step 3's *a revocation counts*, with the statement's own issuer
    among its revokers (liveness's self-revocation): verified as its
    revoker's statement, live, and by ``att``'s issuer or an authorized
    revoker. An unverifiable revocation stays bound and counts toward nothing
    (§6.3 phase 2a)."""
    issuer = _normalize_hash(att.data.get("attesting"))
    admissible = _identity_admissible(ctx)
    for rev in find_revocations_for(att.compute_hash(), ctx):
        revoker = _normalize_hash(rev.data.get("attesting"))
        if revoker is None:
            continue
        if not verify_attestation_signature(rev, ctx):
            continue
        if not is_attestation_live(rev, ctx, admissible=admissible):
            continue
        if revoker == issuer or identity_is_authorized_revoker(revoker, att, ctx):
            return True
    return False


def _apply_post_validation_side_effects(
    att: Entity, ctx: HandlerContext, *, operation: str,
    effects: str = _EFFECTS_ALL,
) -> None:
    """Apply post-validate state updates per §6 process_attestation.

    Per V7 PI-5: each phase-2 handler runs independently; a handler failure
    MUST NOT propagate or affect other handlers. Failures are captured and
    emitted as controller-event entities (phase 3). Handler ids match the
    §6.3 dispatch table; event_subkind is RECOVERY_SIGNAL when the failure
    leaves orphaned state, FAILURE_OBSERVATION otherwise.

    ⭐ **`effects` exists for the arrival fixed point, and the split is
    `entity-core-rust`'s finding** (rust `ROUTING-2026-11-05-d` §2, its
    `A-R38-1`). The effects here fall into two classes:

    - **Effects another statement's verdict READS** — the seeding here and
      item 54's entry move. These MUST run during the iteration, on a
      statement's first acceptance, or the fixed point cannot converge on the
      state it is judging against.
    - **Local capability effects, which no verdict reads** — issuing a
      peer→controller cap, revoking one. ⛔ **Running these on first
      acceptance means a cert accepted on pass 1 and refused on pass 2 has
      already minted its cap in one bind order and not the other**, which is
      exactly the *"or any side effect"* half of repair set §7.2. So the
      arrival loop defers them to the fixed point and runs them only for
      statements still accepted there.

    ⚠ **A local create and an invoked `:process_attestation` pass the default**
    — there is no iteration for them, so there is no residue to defer, and
    splitting their behaviour would be a divergence with no rule behind it.
    """
    if effects not in _EFFECT_CLASSES:
        raise ValueError(f"unknown phase-2b effect class {effects!r}")
    reads = effects in (_EFFECTS_READS, _EFFECTS_ALL)
    caps = effects in (_EFFECTS_CAPS, _EFFECTS_ALL)

    props = att.data.get("properties") or {}
    kind = props.get("kind")
    att_hash = att.compute_hash()

    # ⭐ **Item 46's *either order*, and it is not optional.** The seeding
    # condition is *"the contact holds a live `identity-cert`, verified as Q's,
    # attesting h"* — a condition on **two** entities, and arch states it is
    # *"checked when either entity arrives, in either order."* The publish-side
    # half alone leaves a correct pair that arrived publish-first unseeded
    # forever, and every recovery for that handle then fails closed. This is
    # the cert-side half; it re-offers the chain's head and re-checks all three
    # conditions rather than bypassing any.
    if reads:
        _reseed_handles_for_quorum(att, ctx)

    if kind == KIND_IDENTITY_CERT and props.get("function") == FUNCTION_CONTROLLER:
        # (identity-cert, controller) → maybe_issue_local_controller_cap.
        # A LOCAL CAP EFFECT: no verdict reads it, so the arrival loop defers
        # it to the fixed point (see this function's docstring).
        if caps:
            _maybe_issue_local_controller_cap(att, ctx, operation=operation)
        return

    if kind in (KIND_ROTATION_HANDOFF, KIND_ROTATION_RECOVERY):
        # (rotation, *) → update_handle_cache_to (item 54). This runs only
        # after the statement verified, and verification now carries item 55's
        # anchor check — so an event this reader does not apply moves nothing.
        #
        # ⚠ **This one IS read by another verdict** — item 55's anchor for the
        # new handle — so it runs during the iteration and is not deferrable.
        if reads:
            try:
                _move_handle_entry(att, ctx)
            except Exception as e:
                _emit_controller_event(
                    ctx,
                    event_subkind=EVENT_SUBKIND_FAILURE_OBSERVATION,
                    handler_id=HANDLER_ID_UPDATE_HANDLE_CACHE_TO,
                    attestation_hash=att_hash,
                    attestation_kind=kind,
                    error_code="handle_cache_move_failed",
                    error_detail=str(e),
                    operation=operation,
                )
        # (identity-rotation-recovery, *) → revoke_local_caps_for_attested
        # for the superseded key and every key handed off from it, then
        # maybe_issue_local_controller_cap for the new one (repair set §7.11
        # rules 1 and 2, amended). Both are local cap effects, and neither's
        # failure stops the other (PI-5). The old keys are marked first, so
        # the cap the new key is minted is never one the cascade reaches.
        if caps and kind == KIND_ROTATION_RECOVERY:
            _revoke_local_caps_for_recovered(att, ctx, operation=operation)
            _maybe_issue_local_controller_cap(att, ctx, operation=operation)
        # (identity-rotation-handoff, *) → the effects of a controller
        # statement (§7.12 rule 3, G-2).
        if caps and kind == KIND_ROTATION_HANDOFF:
            _apply_handoff_effects(att, ctx, operation=operation)
        return

    if kind == KIND_RETIREMENT:
        # (identity-retirement, *) → revoke_local_caps_for_attested. The
        # other local cap effect, and the one with **no compensating
        # action** — nothing un-revokes a cap — so deferring it to the fixed
        # point matters more here than for the issue above.
        #
        # ⭐ Amended after cut F: it ends every handoff descending from its
        # target too, under this peer's anchor, sparing a key that still
        # holds (§7.11 rule 2) — :func:`_end_holders_of`.
        if not caps:
            return
        target = lookup_target_cert(att, ctx)
        if target is None:
            return
        _end_holders_of(target, ctx, att=att, operation=operation)


# ---------------------------------------------------------------------------
# Handler operations (§6)
# ---------------------------------------------------------------------------


async def handle_configure(
    ctx: HandlerContext, params: dict[str, Any],
) -> dict[str, Any]:
    """V7 PI-2 (Rev 3) — :configure as a 5-phase ordered algorithm.

    Phases execute in order; failure at phase N short-circuits the rest.

    Phase 1: validate_inputs — structural only, does NOT reference phase 2
        output. Rejects malformed bindings with 400/404 error codes per
        IDENTITY §6 PR-8.4. Empty bindings is a valid shape (peer bound
        to a quorum with controller caps but no bindings yet).
    Phase 2: enumerate_live_controller_certs(trusts_quorum) AND validate
        binding-chain. Reads the holders of `controller` under trusts_quorum
        (repair set §7.12), counting only statements that are **verified**
        (identity's `admissible`, items 35 and 36), live and not ended. Then
        validates each binding's agent_cert chains to a key on a holder's
        road (400 binding_controller_not_live).
    Phase 3: **retired** (item 36). Its check is phase 2's, and `403
        controller_invalid` with it — an unverified cert is ignored, never
        fatal, so one unsigned attestation no longer vetoes the whole call.
    Phase 4: issue_local_caps — mint local-peer→controller caps + sign +
        bind at PI-9 path with PI-10 signature sibling. Reconciles stale
        peer→controller caps whose grantee is no longer live.
    Phase 5: register_bindings — persist peer-config (with bindings).
    """
    data = _params_data(params)
    trusts_quorum = _normalize_hash(data.get("trusts_quorum"))
    if trusts_quorum is None:
        return _error(400, "invalid_params", "trusts_quorum is required")

    if not is_quorum_id(trusts_quorum, ctx):
        return _error(
            404, "quorum_not_found",
            "no system/quorum entity bound at canonical path for trusts_quorum",
        )

    grants_raw = data.get("controller_grants") or []
    if not isinstance(grants_raw, list):
        return _error(
            400, "invalid_params", "controller_grants must be a list",
        )

    bindings = data.get("bindings")
    if bindings is not None and not isinstance(bindings, list):
        return _error(400, "invalid_params", "bindings must be a list")

    # ----- Phase 1: validate_inputs (structural) -----
    if bindings:
        err = _validate_bindings_structural(ctx, bindings)
        if err is not None:
            return err

    # ----- Phase 2: enumerate_live_controller_certs + binding-chain ----
    holders = _enumerate_live_controller_certs(trusts_quorum, ctx)
    if bindings:
        err = _validate_bindings_against_live_controllers(
            ctx, bindings, holders.road_keys(),
        )
        if err is not None:
            return err

    # ----- Phase 3: RETIRED, with `403 controller_invalid` ----
    #
    # ⭐ **Companion item 36 `[MUST]`:** *"Phase 2 keeps a controller cert only
    # if it is live and identity's `admissible` holds for it (item 35). A cert
    # that does not verify is not a controller: it is ignored, and a binding
    # that chains to it gets phase 2's `400 binding_controller_not_live`.
    # Phase 3's check moves into phase 2, and **`403 controller_invalid` is
    # retired**."*
    #
    # ⛔ **A presence-based veto over `configure` is what phase 3 actually
    # was.** It iterated the enumeration and aborted the **whole call** on the
    # first cert that failed. Under the landed order the enumeration was
    # liveness-only, so one unsigned controller cert under the trusted quorum
    # — which anyone able to write an attestation the index finds can bind —
    # refused `configure` for every genuine controller too. No caps issued, no
    # peer-config persisted, and the refusal named the attacker's own junk.
    #
    # ⚠ **Retiring the check is only safe because phase 2 now EXCLUDES**, and
    # it does: `_enumerate_live_controller_certs` applies
    # `_identity_admissible` (item 18 — structure, then the topology-
    # appropriate signature, K-of-N over the quorum for a top-level
    # controller) before liveness. So an unverified cert never reaches a cap,
    # which is what phase 3 existed to guarantee; what changes is that **junk
    # is ignored rather than fatal.** That is item 28's rule for *no live
    # controller* applied to *no verified one*.
    #
    # ⛔ **Do not restore this as "defense in depth".** Two checks for one
    # property, where the second one's failure mode is a denial the first
    # one's is not, is not depth — it is a second, worse answer to a question
    # already settled. The gate that holds the exclusion is in
    # `test_companion_draft12_quorum.py`; the one that holds the retirement is
    # the 403 census.

    # ----- Phase 4: issue_local_caps (PI-9 path + PI-10 signature) ----
    # ⛔ **I-2 — bounded by the caller** (§6.0a issue_local_caps, v3.11; core
    # §6.2 *Mints at a caller's request*). This minted `controller_grants`
    # with no comparison at all, so any holder of `identity:configure` named
    # what the peer signed to a controller. Arch's audit found it
    # (``ROUTING-2026-11-06-d`` §1, relayed as go 11-06-b I-2). The subset is
    # §5.5a surface 4's: the grants in OUR frame, the presented capability in
    # its granter's (X-12). A configure with no presented capability is the
    # peer's own act (§6.0f) and is not at a caller's request.
    #
    # ⚠ **Rules 2 and 3 land on the RECORD, not on the cap** (repair set
    # §7.6, which rules SA-PY-119). §6.0a's *"as `parent`"* predates C-10, and
    # the controller presents this cap, so neither link can sit on it:
    # `parent` fails linkage and `minted_under` is 403 at every use. The link
    # is stamped on `peer_config` below, and the cap is this peer's grant.
    #
    # ⛔ **Absent is the peer's own act only when the dispatch says so** (core
    # -C Amendment 1). This read `_presented_capability` — *"is there a
    # `grants` list"* — so an absent capability AND one that did not decode
    # both minted the controller caps unbounded.
    if (refused := _caller_authority_refusal(ctx, "a `configure` at a caller's request")) is not None:
        return refused
    presented = _caller_capability_data(ctx) if _at_a_callers_request(ctx) else None
    if presented is not None and grants_raw:
        # ⭐ **Core `-N` rule 4: a controller cap is a token this peer mints on
        # the caller's behalf, so the record is judged as a delegation from the
        # authority configure runs under, BEFORE scope.** A caveat of its chain
        # that forbids a child refuses `403 capability_denied`. Empty
        # `controller_grants` pass nothing on and are never refused (N-e). The
        # caps minted under the record carry the depth that remains, read
        # through its `minted_under` (:func:`_controller_cap_carry`).
        carry = mint_carry_under(ctx, None, int(time.time() * 1000))
        if carry.denied is not None:
            return _error(403, "capability_denied", f"configure: {carry.denied}")
    if presented is not None:
        # ⛔ ROLE Am. 1 §8.4 (G-10j-5): an operation whose effect is a mint at
        # its caller's request, under a chain that leaves every such mint no
        # lifetime, is refused before its first write — nothing it stores
        # could ever be used. A controller cap is minted per controller
        # whatever its grants, so empty `controller_grants` do not escape it
        # (go `-11-b` §1.1's reading, and its code: `-N` rule 2's).
        ttl = mint_carry_under(ctx, None, int(time.time() * 1000)).ttl
        if ttl is not None and ttl <= 0:
            return _error(
                403, "capability_expired",
                "configure: the presented chain's max_delegation_ttl leaves "
                "every controller capability no lifetime; nothing is stored",
            )
    if presented is not None:
        bounded = mint_within_presented(
            list(grants_raw), presented["grants"], ctx.local_peer_id,
            ctx.caller_capability_granter_peer_id or ctx.local_peer_id,
        )
        if not bounded.valid:
            return _error(
                403, "scope_exceeds_authority",
                "`controller_grants` exceed the caller's presented capability "
                f"(§6.0a): {bounded.error}",
            )

    # Repair set §7.6 (SA-PY-119, ruled): `peer_config` is the stored
    # authority, linked to the caller as a policy entry is (core §6.2 rules 2
    # and 3), and the caps are minted from it as this peer's grant. Anything
    # the caller put in these two fields is dropped.
    link: dict[str, Any] = {}
    if presented is not None:
        caller_expires = presented.get("expires_at")
        if isinstance(caller_expires, int) and not isinstance(caller_expires, bool):
            link["expires_at"] = caller_expires
        if ctx.caller_capability_hash:
            link["minted_under"] = bytes(ctx.caller_capability_hash)
        written = link.get("expires_at")
        if isinstance(written, int) and written <= int(time.time() * 1000):
            return _error(
                403, "capability_expired",
                f"the configuring capability expires at {written}, so the "
                "record would be written dead (§7.6, core §6.2 rule 2); "
                "nothing is stored",
            )

    # Register identity-resolved resolver against quorum extension before
    # cap issuance so any in-flight resolver lookups during emit see the
    # mode registered.
    register_identity_resolved_resolver(ctx)

    issued_caps: list[dict[str, Any]] = []
    if grants_raw:
        # Per EXTENSION-IDENTITY v3.7 §6.0a Phase 4 (A.4):
        # issue ONE local-peer→controller cap per **distinct verified
        # controller**, NOT per attestation. Multiple controller-cert
        # attestations may target the same controller peer (e.g., quorum
        # rotation, re-attestation); deduping by `attested` ensures the
        # cap-issuance count is bounded by the number of live controllers,
        # not by the attestation cardinality. Closes workbench
        # PERSISTENCE-FEEDBACK Finding 1 Q1.
        seen_controllers: set[bytes] = set()
        for holder in holders.heads:
            controller_hash = holder.key
            if controller_hash is None:
                continue
            if controller_hash in seen_controllers:
                continue
            seen_controllers.add(controller_hash)
            try:
                cap_hash = _issue_local_peer_to_controller_cap(
                    ctx, controller_hash, list(grants_raw),
                    expires_at=_controller_cap_expiry(
                        link.get("expires_at"), holders.heads, controller_hash,
                    ),
                    link=link.get("minted_under"),
                )
            except RuntimeError as e:
                return _error(500, "internal_error", str(e))
            cap_path = _local_peer_to_controller_cap_path(controller_hash)
            issued_caps.append({
                "controller_hex": encode_hash_segment(controller_hash),
                "cap_hash": cap_hash,
                "cap_path": ctx.emit_pathway.entity_tree.normalize_uri(cap_path),
            })

    # ⛔ **A configure withdraws nothing already granted** (repair set §7.9
    # rule 3, ruled after cut E). A reconcile here marked the slot cap of
    # every controller not live under the new anchor — the slot's only, so
    # what an old controller kept depended on how many configures it had
    # seen. It came out with F-1 (go `-09-k` §2), which is what now bounds an
    # expired controller's cap. Withdrawal is `system/capability:revoke` of
    # what the index names (core §6.2 CAP-4).

    # ----- Phase 5: register_bindings (persist peer-config) ----
    metadata = data.get("metadata")
    config_hash = _persist_peer_config(
        ctx,
        trusts_quorum=trusts_quorum,
        controller_grants=list(grants_raw),
        bindings=bindings,
        metadata=metadata,
        link=link,
    )

    peer_config_path_abs = ctx.emit_pathway.entity_tree.normalize_uri(
        PEER_CONFIG_PATH,
    )
    # Result per Go's IdentityConfigureResultData (cross-impl): caps list
    # carries (controller_hex, cap_hash, cap_path) per Rev 3 PI-2 result
    # shape. Backward-compat: legacy `local_peer_to_controller_caps`
    # remains as the flat list of cap hashes for clients on the older
    # shape.
    return _ok(
        "system/identity/configure-result",
        {
            "peer_config_path": peer_config_path_abs,
            "caps": issued_caps,
            "local_peer_to_controller_caps": [c["cap_hash"] for c in issued_caps],
            "peer_config": config_hash,
            "trusts_quorum": trusts_quorum,
        },
    )


async def handle_create_quorum(
    ctx: HandlerContext, params: dict[str, Any],
) -> dict[str, Any]:
    """Per §6: delegate to QUORUM:create (substrate); identity does not
    duplicate the quorum-creation logic. Caller passes the quorum
    parameters; the identity handler returns the quorum_id and stored
    path, and writes nothing else (repair set §7.8)."""
    from entity_handlers.quorum import quorum_handler  # local import; avoids cycle

    data = _params_data(params)
    sub_result = await quorum_handler(
        "system/quorum", "create", {"data": data}, ctx,
    )
    if sub_result["status"] != 200:
        return sub_result
    quorum_id = sub_result["result"]["data"]["quorum_id"]

    # ⛔ **Writes no `peer_config`, whatever the caller holds** (repair set
    # §7.8 `[MUST]`). This seeded `trusts_quorum` on a peer with no record —
    # and before cut B it copied a caller-supplied `controller_grants` too,
    # bounded by nothing. Every form of the seed goes around `configure`:
    # unchecked, a quorum creator chose a fresh peer's trust anchor; checked,
    # the record still carried no `minted_under` and outlived the caller
    # (§7.6). **The trust anchor has one writer, `configure`**, and the
    # startup ceremony runs it after this in every shape (§6.0f).

    return _ok(
        "system/identity/create-quorum-result",
        {"quorum_id": quorum_id},
    )


async def _handle_attestation_write(
    ctx: HandlerContext, params: dict[str, Any], *, supersede: bool,
) -> dict[str, Any]:
    """Shared body for create_attestation and supersede_attestation.

    Per EXTENSION-ATTESTATION §6.1 / EXTENSION-IDENTITY §6: params carry
    flat top-level fields `{attesting, attested, properties, supersedes?,
    not_before?, expires_at?}`. There is no envelope-wrapped
    `{attestation: <entity>}` form."""

    # The carried identities go to the content store so the resolver can
    # recover a signer's key; nothing is bound, and no signature is kept
    # before the statement it is over exists (core C items 3 and 3c).
    _store_carried_identities(ctx, params)

    data = _params_data(params)
    attesting = _normalize_hash(data.get("attesting"))
    attested = _normalize_hash(data.get("attested"))
    properties = data.get("properties")
    supersedes_raw = data.get("supersedes")
    supersedes = (
        _normalize_hash(supersedes_raw) if supersedes_raw is not None else None
    )
    not_before = data.get("not_before")
    expires_at = data.get("expires_at")

    if attesting is None:
        return _error(400, "invalid_params", "attesting is required")
    if attested is None:
        return _error(400, "invalid_params", "attested is required")
    if not isinstance(properties, dict):
        return _error(400, "invalid_params", "properties must be a map")
    if supersede and supersedes is None:
        return _error(
            400, "invalid_params",
            "supersede_attestation requires supersedes",
        )

    kind = properties.get("kind")
    if kind != KIND_IDENTITY_CERT and kind not in IDENTITY_LIFECYCLE_KINDS:
        return _error(400, "invalid_request", f"unknown identity kind {kind!r}")

    # Structural validation (mode REQUIRED on all identity-certs; etc.)
    if kind == KIND_IDENTITY_CERT:
        function = properties.get("function")
        if not isinstance(function, str) or not function:
            return _error(400, "invalid_request", "function is required")
        mode = properties.get("mode")
        if mode not in ALL_MODES:
            return _error(400, "invalid_request", f"mode {mode!r} not valid")
        if mode == MODE_PER_RELATIONSHIP:
            if _normalize_hash(properties.get("contact_id")) is None:
                return _error(
                    400, "invalid_request",
                    "contact_id is required for mode=per-relationship",
                )
        # V7 PI-11 — per-function valid-modes enforcement (§4.2 table).
        valid_modes_err = _validate_function_mode(
            function, mode, attesting, ctx,
        )
        if valid_modes_err is not None:
            return valid_modes_err

    if kind in IDENTITY_LIFECYCLE_KINDS:
        if _normalize_hash(properties.get("target_cert")) is None:
            return _error(
                400, "invalid_request",
                "target_cert is required on lifecycle attestations",
            )

    # Per V7 PI-1 (audit I-1 / R-8'): when `supersede=True`, only kinds in
    # REBIND_KINDS may legitimately rebind `attesting`/`attested` (rotation
    # case — controller key replacement changes the chain root). Other kinds
    # follow substrate `:supersede` semantics: attesting/attested MUST equal
    # the predecessor's (same-subject, same-attester supersession). Adding a
    # kind to the list is a future spec amendment.
    if supersede and supersedes is not None:
        predecessor = ctx.emit_pathway.content_store.get(supersedes)
        if predecessor is None or predecessor.type != ATTESTATION_TYPE:
            return _error(
                404, "attestation_not_found",
                "supersedes hash does not resolve to a system/attestation",
            )
        pred_kind = (predecessor.data.get("properties") or {}).get("kind")
        if pred_kind not in REBIND_KINDS:
            pred_attesting = _normalize_hash(predecessor.data.get("attesting"))
            pred_attested = _normalize_hash(predecessor.data.get("attested"))
            if attesting != pred_attesting or attested != pred_attested:
                return _error(
                    400, "invalid_request",
                    "non-rebind kinds must preserve predecessor attesting/attested "
                    f"(predecessor.kind={pred_kind!r})",
                )

    att = make_attestation(
        attesting=attesting,
        attested=attested,
        properties=properties,
        supersedes=supersedes,
        not_before=not_before if isinstance(not_before, int) else None,
        expires_at=expires_at if isinstance(expires_at, int) else None,
    )
    props = properties

    # Persist to content store first so signature-lookup over the entity
    # hash works.
    ctx.emit_pathway.content_store.put(att)

    # Distinct result type per op aligns with the v3.3 manifest naming
    # surfaced in the v3.3 cross-impl review.
    result_type = (
        "system/identity/supersede-attestation-result"
        if supersede
        else "system/identity/create-attestation-result"
    )

    # Resolve canonical storage path. Embedded mode → no tree write.
    expected_path = canonical_storage_path(att, ctx)
    if expected_path is None:
        if (
            kind == KIND_IDENTITY_CERT
            and props.get("function") == FUNCTION_AGENT
            and props.get("mode") == MODE_EMBEDDED
        ):
            # Per IDENTITY §4.2: embedded mode lives inline in cap envelopes,
            # not in the tree. Result carries `embedded_attestation` (the
            # inline AttestationData — flat fields, NOT the wrapped Entity)
            # and `attestation_hash = ZERO_HASH` to signal "no tree write."
            # Go's CBOR decoder reads `embedded_attestation` directly as
            # AttestationData struct; returning the Entity wrapper hides
            # attesting/attested under a `data` key and breaks decode.
            return _ok(
                result_type,
                {
                    "attestation_hash": ZERO_HASH,
                    "embedded_attestation": att.data,
                },
            )
        return _error(
            400, "invalid_request",
            "could not resolve canonical path for attestation",
        )

    # Resource-target check (path-as-resource per V7 §3.2).
    rt = _resource_target(ctx)
    if rt is not None:
        rt_norm = ctx.emit_pathway.entity_tree.normalize_uri(rt)
        ep_norm = ctx.emit_pathway.entity_tree.normalize_uri(expected_path)
        if rt_norm != ep_norm:
            return _error(
                400, "invalid_request",
                f"resource target {rt!r} does not match canonical path {expected_path!r}",
            )

    # ⭐ **§9.2's check is NOT here any more** — it is a clause of
    # `identity_verify_cert`, which this operation reaches below (item 52's
    # phase 1). The pre-bind call that stood here was a structural scan over
    # *bound* signatures, so it was a **no-op on a fresh create** — nothing is
    # signed yet at that point — and it never ran for an arrival at all. One
    # site, one answer, all three of §6.3's sources.

    # Per EXTENSION-ATTESTATION §6.1: the create handler does NOT validate
    # the signature graph or authority — those are the consumer's domain
    # (`:process_attestation`, `:configure`, `:verify`). Locally-created
    # attestations are bound unconditionally so callers can sign-after-create
    # (the natural ordering, since signatures target the attestation hash).
    # Cross-peer arrivals still fail-closed via `:process_attestation`.
    # ⭐ **Item 45: the tier path is DERIVED, so it is the caller's access.**
    # §5.3's internal/public/relationship path contains the hash of the
    # attestation this operation is about to author, which no caller can name —
    # and this handler had **no `check_caller_permission` call site at all**,
    # so until now every such path was bound with the caller's authority never
    # consulted. The frame is IDENTITY's own namespace under the operation the
    # caller invoked (core §6.3).
    operation = (
        _OP_SUPERSEDE_ATTESTATION if supersede else _OP_CREATE_ATTESTATION
    )
    err = _check_caller_path_in(
        ctx, expected_path,
        handler_pattern=IDENTITY_HANDLER_PATTERN, operation=operation,
        what="the attestation's tier path",
    )
    if err is not None:
        return err

    emit_ctx = EmitContext.from_handler_grant(ctx, operation)
    ctx.emit_pathway.emit(expected_path, att, emit_ctx)

    # ⭐ **Now that the statement is bound, the creating operation keeps its
    # ENTITLED signers' signatures and nothing else** (companion items 2, 23).
    # After the bind, not before: `keep` answers `404 target_not_held` for a
    # target the request merely carries, so keeping first stores nothing and
    # reports success.
    keep_entitled_signatures(ctx, att, included=_carried_included(params))

    # ⭐ **Phase 1 runs on a local create** — companion item 52 `[MUST]`, and
    # IDENTITY §6.3 phase 2a has said so since it landed: a local create
    # *"MUST return the validation error to the caller without unbinding the
    # entity."* **Neither go nor this seat ran it**, and the comment that used
    # to sit here is why:
    #
    # > *"Local state-update side effects (cap issue/revoke). Safe
    # > pre-validation because these caps are local-only — if the cert later
    # > proves invalid, consumers (`:process_attestation`) will trigger the
    # > corresponding revocations."*
    #
    # ⛔⛔ **That reasoning is sound for ISSUING a cap and false for REVOKING
    # one.** An issued cap is withdrawn by the later refusal; a **revoked** cap
    # has no compensating action, and no consumer un-revokes anything. The
    # asymmetry was a live defect, measured from outside by go's DRAFT 15 row
    # `identity_d15_a_retirement_by_another_quorum_revokes_no_cap` (`P-G-04c-2`):
    # a quorum with no authority over this identity created a retirement here,
    # the local peer→controller cap was revoked **before any verification ran at
    # all**, and `process_attestation` then refused the request shape — so the
    # damage was done by the operation that was never supposed to be the
    # authority, and the operation that *is* the authority answered `400`.
    #
    # Two of this round's items each close it independently (52's phase 1, 55's
    # anchor). The ordering is fixed here as its own change, so **neither is
    # load-bearing alone**: a side effect never runs for a statement this peer
    # has not verified, whatever the statement claims.
    #
    # ⚠ **After the keep, not before.** The signatures a reader needs are the
    # ones the keep just stored; verifying first refuses every correctly signed
    # create whose signatures arrived carried.
    valid, reason = identity_verify_cert(att, ctx)
    if not valid:
        # §6.3 phase 2a: the binding STAYS. The caller re-submits with
        # corrected signatures or rolls back — that is the remedy §6.3 names,
        # and it is why this is a code rather than a bare `400`.
        return _error(400, _CODE_NOT_VERIFIED, reason or "")

    # Local state-update side effects (cap issue/revoke), now strictly after
    # the statement verified.
    _apply_post_validation_side_effects(att, ctx, operation=operation)

    return _ok(
        result_type,
        {
            "attestation_hash": att.compute_hash(),
            "kind": kind,
            "stored_at": expected_path,
        },
    )


# ⭐ **`_extract_attestation` is deleted, and a gate found it, not a reader.**
# It decoded `params.attestation` into an `Entity`, and item 59 made that field
# not part of the request — so last round's build left it with no caller, in the
# same commit that removed its last one (`f368d42`). The first run of
# `TestNoPrivateHelperOutlivesItsLastCaller` named it. **An orphan from the
# PREVIOUS round of this exact work survived a full suite, a `make test` and a
# cohort gate run**, which is what the new gate is for: nothing in a diff says
# *"this function now has no callers."*


async def handle_create_attestation(
    ctx: HandlerContext, params: dict[str, Any],
) -> dict[str, Any]:
    return await _handle_attestation_write(ctx, params, supersede=False)


async def handle_supersede_attestation(
    ctx: HandlerContext, params: dict[str, Any],
) -> dict[str, Any]:
    return await _handle_attestation_write(ctx, params, supersede=True)


async def handle_revoke_attestation(
    ctx: HandlerContext, params: dict[str, Any],
) -> dict[str, Any]:
    """Per EXTENSION-IDENTITY §6 / TV-REVOKE-ATTESTATION-RESULT-HASH:
    mint a `system/attestation` entity with `kind=revocation` targeting
    the attestation identified by `target_hash`. The revocation entity
    is bound at the same audience-tier path as the target (via
    `canonical_storage_path`'s revocation rule that resolves the tier
    from the target). The result carries the revocation entity's
    content_hash as `revocation_hash` — downstream consumers
    (re-signing, liveness checks, etc.) need this hash.

    The target's tree binding is NOT removed — its liveness is
    determined by the chain walk (`_is_self_revoked`), which finds the
    minted revocation entity targeting it.

    Target may be identified by:
    - `params.target_hash`: the attestation's content hash (canonical
      wire form per EXTENSION-ATTESTATION §6.3).
    - `ctx.resource_targets[0]` or `params.path`: the canonical storage
      path (Python-internal convenience)."""
    from entity_handlers.attestation import KIND_REVOCATION

    data = _params_data(params)
    reason = data.get("reason")

    # Resolve the target entity (via target_hash or path).
    target_hash = _normalize_hash(data.get("target_hash"))
    if target_hash is not None:
        att = ctx.emit_pathway.content_store.get(target_hash)
        if att is None or att.type != ATTESTATION_TYPE:
            return _error(
                404, "attestation_not_found",
                "no system/attestation entity in content store at target_hash",
            )
    else:
        path = _resource_target(ctx)
        if path is None:
            path = data.get("path")
            if not isinstance(path, str):
                return _error(
                    400, "invalid_params",
                    "target_hash or resource target (attestation path) is required",
                )
        full = ctx.emit_pathway.entity_tree.normalize_uri(path)
        h = ctx.emit_pathway.entity_tree.get(full)
        if h is None:
            return _error(404, "attestation_not_found", "no entity bound at path")
        att = ctx.emit_pathway.content_store.get(h)
        if att is None or att.type != ATTESTATION_TYPE:
            return _error(
                400, "invalid_request", "bound entity is not an attestation",
            )
        target_hash = att.compute_hash()

    # ----- Who revokes -----
    #
    # ⛔⛔ **This authored a SELF-revocation unconditionally, so this peer could
    # not author an authority revocation at all** — and §3.6 recognises two
    # revokers, not one. `attesting` was always the target's own `attesting`,
    # which is right for *the issuer withdraws its own statement* and leaves
    # *the identity's quorum ends this certificate* unreachable, which is the
    # case item 56 is entirely about.
    #
    # ⚠ **It was measured from outside, and only once item 52 made this
    # operation verify what it authors.** `entity-core-go`'s
    # `encryption.cert_lifecycle_tier_c` asks for a revocation under the
    # identity's quorum and carries two founders' signatures — and **the
    # revoking party is not on the wire**: go's own client builds the
    # revocation it *expects* the peer to author, signs that, and carries the
    # signatures. So a peer that authors a different `attesting` than the
    # caller signed produces a statement nobody has signed. Before item 52
    # that answered `200` and bound a dead revocation; after it, `400`.
    #
    # ⚠ **And this seat checked go's relayed warning about this very function
    # and drew the wrong conclusion.** go `-11-04-e` §2: *"`revoke_attestation`
    # picked its revoking quorum by walking — check your revoke path for the
    # same shape."* We checked, found we used the target's `attesting` instead,
    # and concluded there was nothing to do. The absence of go's defect was not
    # the presence of the behaviour: *"we don't have your bug"* and *"we have
    # the feature your bug was in"* are different findings.
    #
    # **So the peer authors the revocation the caller has actually signed**,
    # choosing between the two parties §3.6 recognises:
    #
    # 1. **the reader's own anchor quorum for the target** (item 55's table) —
    #    an authority revocation, which is what counts at other readers;
    # 2. **the target's own `attesting`** — a self-revocation (ATTESTATION
    #    §4.3), which item 56 leaves untouched.
    #
    # Each candidate is tested against the signatures the request carries,
    # **before anything is bound**, so the choice is the caller's in the only
    # way the wire allows: by what it signed. When neither verifies the first
    # candidate is authored anyway and item 52's phase 1 answers `400` with the
    # binding kept — which is the create-then-sign path, and is what go's
    # client means by *unverified but bound*.
    #
    # ⭐ **And `attesting` IS a request param** — `EXTENSION-ATTESTATION` §6.3:
    # *"**Params:** `{target_hash: hash, reason?: string, attesting: hash}`"*.
    # So the revoker is the caller's to name and this handler reads it. The
    # inference below is the fallback for a caller that omits it, which is
    # every caller in the cohort today: go's own identity client sends
    # `{TargetHash, Reason}` and reconstructs the revocation it expects
    # client-side. Routed as `SA-PY-113`.
    #
    # ⛔⛔ **AND THE AUTHORED SHAPE WAS NON-CONFORMANT.** `properties` carried
    # a `target_cert` field. §4.4 is explicit, with a literal:
    #
    # > ```
    # > attesting:  <revoker peer hash>
    # > attested:   <X's content hash>
    # > properties: {kind: "revocation", reason: "..."}
    # > ```
    #
    # and §6.3's `:revoke` equivalence repeats it. **A revocation's target is
    # `attested`** — which is what `find_revocations_for` matches on — and the
    # extra property changed the entity's **content hash**, so a signature a
    # conforming caller computed over the §4.4 shape was over a hash this peer
    # never authored.
    #
    # ⭐ **It was invisible until item 52 made this operation verify what it
    # authors, and then it cost eight cohort rows at once**: two
    # `revoke_attestation` calls answering `400`, the five
    # `quorum_revocation_counts_*` rows downstream of them (a revocation that
    # was never bound cannot be counted by `configure`, the controller walk,
    # the resolved signer set, or ROLE recognition), and
    # `encryption.cert_lifecycle_tier_c`. **One non-conformant field, eight red
    # rows, and every one of them reads as a different defect.**
    rev_props: dict[str, Any] = {"kind": KIND_REVOCATION}
    if isinstance(reason, str) and reason:
        rev_props["reason"] = reason

    carried = _carried_included(params)

    def _candidate(revoker: bytes) -> Entity:
        return make_attestation(
            attesting=revoker, attested=target_hash, properties=rev_props,
        )

    candidates: list[bytes] = []
    named = _normalize_hash(data.get("attesting"))
    if named is not None:
        candidates.append(named)
    anchor_quorum = _anchor_quorum_for_target(att, ctx)
    if anchor_quorum is not None:
        candidates.append(anchor_quorum)
    target_attesting = _normalize_hash(att.data.get("attesting"))
    if target_attesting is not None:
        candidates.append(target_attesting)
    # Dedupe, order preserved.
    seen: set[bytes] = set()
    candidates = [
        c for c in candidates if not (c in seen or seen.add(c))
    ]
    if not candidates:
        return _error(
            400, "invalid_request",
            "target attestation has no `attesting` field and the request "
            "names no revoker",
        )

    rev_att = _candidate(candidates[0])
    for revoker in candidates:
        cand = _candidate(revoker)
        if verify_attestation_signature(cand, ctx, included=carried):
            rev_att = cand
            break
    revocation_hash = rev_att.compute_hash()
    ctx.emit_pathway.content_store.put(rev_att)

    # The revocation lives at the same audience-tier path as the target,
    # leaf-keyed by the revocation's own hash (per §5.3 path resolution
    # for KIND_REVOCATION).
    rev_path = canonical_storage_path(rev_att, ctx)
    if rev_path is None:
        return _error(
            400, "invalid_request",
            "could not resolve canonical path for the revocation attestation",
        )
    # Item 45: the revocation's own canonical path is derived from the hash of
    # the revocation this operation authors, so it is the caller's access.
    err = _check_caller_path_in(
        ctx, rev_path,
        handler_pattern=IDENTITY_HANDLER_PATTERN,
        operation=_OP_REVOKE_ATTESTATION,
        what="the revocation's canonical path",
    )
    if err is not None:
        return err

    emit_ctx = EmitContext.from_handler_grant(ctx, _OP_REVOKE_ATTESTATION)
    ctx.emit_pathway.emit(rev_path, rev_att, emit_ctx)

    # ⛔ **This creating operation kept NOTHING, and it is the only one that
    # did not** (companion items 22, 23). `create_attestation`,
    # `supersede_attestation`, ATTESTATION's own `revoke` and both QUORUM
    # writers all call `keep_entitled_signatures` after their bind; IDENTITY's
    # `revoke_attestation` authored a statement and dropped every signature
    # carried over it. Nothing noticed, because until item 52 below nothing
    # here ever *read* a revocation's signature at this operation — the reader
    # that needed it was `identity_verify_cert`'s step 3, one call away, which
    # finds signatures bound by whoever else happened to bind them.
    #
    # ⚠ **Second instance of the class last round named:** *a requirement split
    # across two functions gets built in the one the row names.* The keep was
    # built at four sites and missed at the fifth, and the fifth is the one with
    # no row of its own.
    keep_entitled_signatures(ctx, rev_att, included=_carried_included(params))

    # ⭐ **Phase 1 on a local revoke** — companion item 52 `[MUST]`.
    #
    # ⚠ **The verifier is the SUBSTRATE's, not `identity_verify_cert`'s**, and
    # that is deliberate: a revocation is not an identity kind, so
    # `identity_verify_cert` answers `not_identity_attestation` for it and
    # `identity_topology_for` has no case for one. The substrate default —
    # *verified as its own `attesting` party's* — is **K-of-N under QUORUM §4.1
    # when that party is a quorum** (`verified_as_party`), which is exactly the
    # topology a quorum's revocation needs.
    #
    # ⭐ **go's §4 first finding does not reproduce here, and this pins that.**
    # go asked: *"does your `identity_verify_cert` verify a quorum's revocation
    # K-of-N over its set?"* At this seat it never sees one — step 3 delegates
    # to the substrate for precisely the reason go's code got wrong, and that
    # delegation is already documented as DRAFT 4's correction to item 18. So
    # the answer is *checked, and clear for a structural reason* rather than
    # *clear by luck*; the row
    # `test_a_quorums_revocation_verifies_as_a_statement` holds it.
    if not verify_attestation_signature(rev_att, ctx):
        # The binding stays (§6.3 phase 2a), as on the create path.
        return _error(
            400, _CODE_NOT_VERIFIED,
            "the revocation does not verify as its attesting party's statement",
        )

    # V7 PI-13 (Rev 3) — cascade cap cleanup. When the revoked target is
    # a controller cert, walk the peer-to-controller/* subtree and unbind
    # any cap whose grantee matches the revoked controller's `attested`.
    # Cap signature siblings unbind alongside; partial-failure recovery is
    # captured via a recovery_signal controller-event.
    #
    # ⭐ Amended after cut F (§7.11 rule 2): the revocation ends every handoff
    # descending from its target too, so the cascade reaches each key on
    # those roads — under this peer's anchor, sparing a key that still holds
    # `controller` by another holder statement there.
    target_props = att.data.get("properties") or {}
    for controller_hash in _keys_an_ending_ends(att, ctx):
        _cascade_revoke_caps_for_grantee(
            ctx,
            controller_hash,
            triggering_attestation_hash=revocation_hash,
            operation=_OP_REVOKE_ATTESTATION,
        )
    # The same arm as an arrival's (§7.14 item 3), so a local revocation and
    # a synced one end the same caps.
    _sweep_revoked_roads(ctx)

    return _ok(
        "system/identity/revoke-attestation-result",
        {
            # Cross-impl: `revocation_hash` is the canonical Go-aligned
            # field; downstream callers re-sign / verify against it.
            "revocation_hash": revocation_hash,
            "kind": target_props.get("kind"),
            "stored_at": rev_path,
        },
    )


def _path_for_mode(
    mode: str, content_hash: bytes, contact_id: bytes | None = None,
) -> str | None:
    """Per IDENTITY §4.2a: resolve a cert's canonical storage path from the
    target audience-tier mode (NOT from the entity's intrinsic
    properties.mode — `:publish_attestation` chooses the audience tier
    explicitly via the `new_mode` parameter and rebinds the same entity
    there)."""
    if mode == MODE_INTERNAL:
        return cert_internal_path(content_hash)
    if mode == MODE_PUBLIC:
        return cert_public_path(content_hash)
    if mode == MODE_PER_RELATIONSHIP:
        if contact_id is None:
            return None
        return cert_relationship_path(contact_id, content_hash)
    if mode == MODE_EMBEDDED:
        return None  # no tree write
    return None


def _bound_tier_path(att: Entity, ctx: HandlerContext) -> str | None:
    """Where ``att`` is actually bound among the audience tiers, or None.

    Companion item 51, and go's third §4 finding: `publish_attestation` moves a
    cert **between** tiers without rewriting `properties.mode`, so the
    declared mode is only where the cert *started*. Every reader of *"the path
    it is leaving"* has to ask the tree.

    ⚠ **The per-relationship tier is keyed by `contact_id`**, which the moved
    entity still carries in its own properties — so that candidate is
    computable too, and a cert currently in a relationship tier is found
    rather than missed.
    """
    h = att.compute_hash()
    tree = ctx.emit_pathway.entity_tree
    candidates = [cert_internal_path(h), cert_public_path(h)]
    contact_id = _normalize_hash(
        (att.data.get("properties") or {}).get("contact_id"),
    )
    if contact_id is not None:
        candidates.append(cert_relationship_path(contact_id, h))
    for path in candidates:
        if tree.get(tree.normalize_uri(path)) == h:
            return path
    # Not in a tier this function can name: fall back to the declared mode, so
    # a caller that bound the cert somewhere unusual still gets its old path
    # checked rather than skipped.
    return canonical_storage_path(att, ctx)


async def handle_publish_attestation(
    ctx: HandlerContext, params: dict[str, Any],
) -> dict[str, Any]:
    """Per V7 PI-3 — :publish_attestation as a 3-phase MOVE with named
    contracts.

    Phase 1: validate_input
      - target_mode ∈ {internal, public, per-relationship}; embedded NOT
        movable (400 invalid_target_mode).
      - attestation must be kind=identity-cert + function=agent
        (400 not_publishable_kind otherwise).
    Phase 2: compute_paths
      - old_path = canonical_storage_path(att, current mode)
      - new_path = canonical_storage_path(att, target_mode)
    Phase 3: move (tombstone-style recovery per Rev 3 PI-3)
      - bind(new_path); on failure surface error (no orphan)
      - unbind(old_path); on failure SHOULD retry once; on retry failure
        emit a recovery_signal controller-event entity (per PI-5) — entity
        remains bound at BOTH paths until the controller acts.
    """
    data = _params_data(params)
    att_hash = _normalize_hash(data.get("attestation_hash"))
    new_mode = data.get("new_mode")
    contact_id = _normalize_hash(data.get("contact_id")) if data.get("contact_id") else None

    # Phase 1: validate_input.
    if att_hash is None:
        return _error(400, "invalid_params", "attestation_hash is required")
    if new_mode == MODE_EMBEDDED:
        # Per PI-3: embedded is NOT a movable target. The previous behavior
        # returned an inline embedded result here; that conflated "publish to
        # embedded mode" with "create_attestation in embedded mode."
        return _error(
            400, "invalid_target_mode",
            "embedded is not a movable target_mode for :publish_attestation",
        )
    if new_mode not in (MODE_INTERNAL, MODE_PUBLIC, MODE_PER_RELATIONSHIP):
        return _error(400, "invalid_params", f"invalid new_mode {new_mode!r}")

    if new_mode == MODE_PER_RELATIONSHIP and contact_id is None:
        return _error(
            400, "invalid_request",
            "contact_id required for mode=per-relationship",
        )

    # ⭐ **Item 51: `new_path` is checked BEFORE phase 1 answers**, because it
    # is computable from `attestation_hash` and `target_mode` alone: *"A caller
    # whose grant does not reach the target tier gets `403` whether or not the
    # attestation exists."* Checking it after the lookup leaks the existence of
    # an attestation to a caller with no authority over the tier it is being
    # moved to.
    new_path = _path_for_mode(new_mode, att_hash, contact_id=contact_id)
    if new_path is None:
        return _error(400, "invalid_request", "could not resolve new path")
    err = _check_caller_path_in(
        ctx, new_path,
        handler_pattern=IDENTITY_HANDLER_PATTERN,
        operation=_OP_PUBLISH_ATTESTATION,
        what="the cert's new tier path",
    )
    if err is not None:
        return err

    att = ctx.emit_pathway.content_store.get(att_hash)
    if att is None or att.type != ATTESTATION_TYPE:
        return _error(404, "attestation_not_found", "attestation not in content store")

    props = att.data.get("properties") or {}
    if props.get("kind") != KIND_IDENTITY_CERT:
        return _error(
            400, "not_publishable_kind",
            ":publish_attestation only applies to identity-cert",
        )
    if props.get("function") != FUNCTION_AGENT:
        return _error(
            400, "not_publishable_kind",
            ":publish_attestation only applies to agent certs",
        )

    # Phase 2: compute_paths.
    #
    # ⛔ **`old_path` is read from WHERE THE ENTITY IS BOUND, not from its
    # `properties.mode`.** This was `canonical_storage_path(att, ctx)`, which
    # derives the path from the cert's declared mode — and
    # `publish_attestation` moves a cert **without rewriting that field**, so
    # after one move the declared mode still named the tier the cert had left.
    # Two consequences, and go found the first at its own seat: a move back to
    # the declared tier computed `old_path == new_path` and read as a no-op
    # when it was a real move, and a second move (public → per-relationship)
    # computed the *internal* path, found nothing to unbind, and left the
    # entity bound at **both** tiers. go's §4: *"Read where it is bound."*
    old_path = _bound_tier_path(att, ctx)

    # ⭐ **Item 51: the path a move LEAVES is the caller's access too.**
    # `unbind(old_path)` is a write the caller's request decides as much as
    # `bind(new_path)`, and `old_path` contains the hash of the attestation, so
    # the caller does not name it — core §6.8 row 1. Without this check a
    # caller granted only the target tier removes a binding from a tier its
    # grant does not reach.
    #
    # ⚠ **Checked BEFORE phase 3 binds anything**, so a refusal leaves both
    # paths exactly as they were. go asked this as `A-G-03h-1b`/`A-G-03h-2`
    # and arch ruled yes; this seat deliberately checked only `new_path` while
    # the question was open, and recorded that it was doing so.
    if old_path is not None:
        err = _check_caller_path_in(
            ctx, old_path,
            handler_pattern=IDENTITY_HANDLER_PATTERN,
            operation=_OP_PUBLISH_ATTESTATION,
            what="the path the move leaves",
        )
        if err is not None:
            return err

    # ⭐ **A move to the current mode is a no-op `200`** (item 51). As phase 3
    # is written it would `bind(new_path)` and then `unbind(old_path)` — the
    # same path — **deleting the attestation**. Nothing is bound or unbound.
    if old_path is not None and old_path == new_path:
        return _ok(
            "system/identity/publish-attestation-result",
            {
                "new_path": ctx.emit_pathway.entity_tree.normalize_uri(
                    new_path,
                ),
                "attestation_hash": att.compute_hash(),
                "mode": new_mode,
                "stored_at": new_path,
            },
        )

    # Phase 3: move.
    emit_ctx = EmitContext.from_handler_grant(ctx, _OP_PUBLISH_ATTESTATION)
    try:
        ctx.emit_pathway.emit(new_path, att, emit_ctx)
    except Exception as e:
        # bind(new_path) failed: old path remains bound. No orphan; no
        # tombstone needed. Surface the error.
        #
        # `storage_error`, not the minted `bind_failed`. §3.3's 500 row
        # (0.8.2.8) defines it — *"a content-store or tree bind/read failed …
        # a store failure anywhere is `storage_error`"* — and `emit()` is a
        # tree bind. This site is what `entity-core-go` was looking for when
        # they asked whether any of py's local-files `io_error`s were tree
        # binds: none are (all seven are the enumerated OS syscalls), and the
        # tree bind wearing a minted name was here instead.
        return _error(500, "storage_error", str(e))

    # Unbind old, with a single retry, per PI-3 SHOULD-retry.
    if old_path is not None and old_path != new_path:
        old_full = ctx.emit_pathway.entity_tree.normalize_uri(old_path)
        if ctx.emit_pathway.entity_tree.get(old_full) == att.compute_hash():
            unbind_err: Exception | None = None
            for _attempt in range(2):
                try:
                    ctx.emit_pathway.delete(old_path, emit_ctx)
                    unbind_err = None
                    break
                except Exception as e:
                    unbind_err = e
            if unbind_err is not None:
                # Retry failed: entity bound at BOTH paths. Emit a
                # recovery_signal tombstone (per PI-5 retention: MUST NOT
                # be pruned until cleared) so the controller can resolve
                # the orphaned binding manually.
                _emit_controller_event(
                    ctx,
                    event_subkind=EVENT_SUBKIND_RECOVERY_SIGNAL,
                    handler_id=HANDLER_ID_PUBLISH_ATTESTATION,
                    attestation_hash=att.compute_hash(),
                    attestation_kind=KIND_IDENTITY_CERT,
                    error_code="unbind_failed_after_retry",
                    error_detail=(
                        f"orphaned binding: entity bound at both "
                        f"{old_path!r} and {new_path!r}; {unbind_err}"
                    ),
                    operation=_OP_PUBLISH_ATTESTATION,
                )

    new_path_abs = ctx.emit_pathway.entity_tree.normalize_uri(new_path)
    return _ok(
        "system/identity/publish-attestation-result",
        {
            # Per Go's IdentityPublishAttestationResultData (cross-impl):
            # `new_path` is absolute (V7 §1.4) and contains the SAME
            # `attestation_hash` segment as the input — the entity is
            # unchanged across the move.
            "new_path": new_path_abs,
            "attestation_hash": att.compute_hash(),
            "mode": new_mode,
            "stored_at": new_path,
        },
    )


async def handle_process_attestation(
    ctx: HandlerContext, params: dict[str, Any],
) -> dict[str, Any]:
    """Per IDENTITY §6.3 v3.3: convergence point for any identity-context
    attestation entering the local tree at the named subtrees (regardless
    of source — sync, local create, L0, envelope.included).

    Three-phase algorithm:
    1. Validate via identity_verify_cert.
    2a. On validation failure, answer the caller. **Nothing is unbound** —
        see the block below (companion item 59, `SA-PY-112`).
    2b. On success, dispatch side effects in deterministic order per kind.
    3. quorum-publish caching for arriving quorum-publish attestations.

    ⛔ **This handler used to unbind on every validation failure, and that
    let any caller granted `process_attestation` delete an attestation
    somebody else's local create kept bound.** §6.3 phase 2a scopes the
    fail-closed unbind to *"a binding that a sync or other non-local path
    produces"*; a path a caller **names** is already bound, either by an
    arrival that passed phase 1 or by a local create item 52 keeps. Removing
    it is a write the `process_attestation` grant does not give. Filed as
    `SA-PY-112` from reading items 52 and 59 together, ruled option 1 by arch
    (`ROUTING-2026-11-05-a` §2), and it was live at **all three** seats.

    ⛔⛔ **And when the unbind left here it had no other caller, because this
    seat had no sync-path convergence point at all** — `SA-PY-114`. §6.3's
    *"regardless of source"* was implemented for exactly two sources, the
    local create and this operation, and an identity-context attestation that
    arrived by `system/tree:merge` bound and was never judged. **go's gate
    measured it from outside the moment the rows existed: five of DRAFT 17's
    two-peer rows red at this seat, four of them because a publish arriving by
    sync seeded nothing and one of them a fail-OPEN** — Q′'s recovery of a
    handle Q′ had certified without the handle's signature was *applied* at a
    contact with no entry. That is the takeover the two-peer rule exists to
    catch, and no in-process row of ours could see it.

    The arrival half now lives in :func:`converge_arriving_attestations`,
    called from `system/tree:merge`. **Both halves run the same body**
    (:func:`_converge`) and differ in one argument, so phase 2a's scope is a
    parameter rather than two implementations that can drift.

    ⭐ **The request is the stored path, and params carry nothing** (companion
    item 59 `[MUST]`). §6's table says the resource is *"the attestation's
    stored path"*, and the attestation is **the entity bound there** — so this
    handler reads the tree rather than trusting a carried copy.

    ⛔ **This required `params.attestation` and that was not the request.** The
    three seats each invented a different shape — go read the bound entity,
    rust required `params.attestation_hash`, we required `params.attestation` —
    so go's DRAFT 15 gate row measured our *shape* and never reached the
    behaviour it was written to measure: item 55's defect was live underneath a
    `400 invalid_request`. **A handler that refuses the ruled request shape is
    untestable by the cohort, and it reads as a peer that refuses the attack.**
    A params field naming the attestation is now ignored, as any unknown field
    is (core §1.8).
    """
    # As at `create`: identities to the content store, nothing bound.
    _store_carried_identities(ctx, params)

    data = _params_data(params)

    # Path-as-resource per V7 §3.2 and item 59: the resource names where the
    # attestation is bound. `params.path` is the same claim for a direct
    # in-process handler call, which has no envelope to carry a resource
    # target — it is not a second request shape, and nothing else is read
    # from params.
    path = _resource_target(ctx)
    if path is None:
        path = data.get("path")
    if not isinstance(path, str) or not path:
        return _error(
            400, "invalid_params",
            "the resource target (the attestation's stored path) is required",
        )

    # An invoked operation produced no binding, so it removes none (item 59).
    return _converge(ctx, path)


@dataclass(frozen=True)
class _Verdict:
    """§6.3 phase 1's answer about one statement, with no action taken.

    ⭐ **Separating the verdict from its disposition is companion DRAFT 18's
    repair set §7.2** — *"the order in which the write binds them MUST NOT
    change any verdict **or any side effect**."* A function that judges and
    acts in one breath cannot be asked the same question twice, and asking it
    twice is the whole of the fixed point
    (:func:`converge_arriving_attestations`).
    """

    #: False for a kind §6.3's convergence point does not cover at all —
    #: distinct from *refused*, because nothing is unbound for it.
    handled: bool
    accepted: bool
    kind: Any = None
    reason: str = ""


def _judge(ctx: HandlerContext, att: Entity) -> _Verdict:
    """§6.3 phase 1 for one bound attestation: the kind dispatch, no action.

    ⭐ **This is the one body both of §6.3's sources judge through**, and the
    kind dispatch lives here and nowhere else. The alternative — an arrival
    path that re-implements it — is how a rule gets built in the source the row
    names and nowhere else, which is this repo's own *"a requirement split
    across two functions gets built in the one the row names"* finding.

    ⚠ **It takes no action of any sort**: no unbind, no seeding, no handle
    move, no cap. Its callers dispose of the verdict, and they differ in
    exactly the way item 59 and repair set §7.2 say they differ.
    """
    from entity_handlers.quorum import KIND_QUORUM_UPDATE

    props = att.data.get("properties") or {}
    kind = props.get("kind")

    if kind in (KIND_QUORUM_PUBLISH, KIND_QUORUM_UPDATE):
        accepted = process_quorum_attestation(att, ctx)
        return _Verdict(
            handled=True, accepted=accepted, kind=kind,
            reason=(
                "" if accepted
                else f"{kind} failed substrate validation"
            ),
        )

    if kind != KIND_IDENTITY_CERT and kind not in IDENTITY_LIFECYCLE_KINDS:
        return _Verdict(handled=False, accepted=False, kind=kind)

    valid, reason = identity_verify_cert(att, ctx)
    return _Verdict(
        handled=True, accepted=valid, kind=kind, reason=reason or "",
    )


def _apply_acceptance(
    ctx: HandlerContext, att: Entity, kind: Any, *, operation: str,
    effects: str = _EFFECTS_ALL,
) -> None:
    """Phase 2b — what an **accepted** statement changes, run exactly once.

    ⚠ **Every state change §6.3 makes is in here, and that is load-bearing for
    the fixed point.** Repair set §7.2 extends item 42's rule to *"any side
    effect"*: a statement re-judged on a later pass must not seed its anchor,
    move a handle or issue a cap a second time, so the loop calls this on the
    pass a statement is **first** accepted on and never again.

    ``effects`` carries rust's `A-R38-1` split through to
    :func:`_apply_post_validation_side_effects`: `_EFFECTS_READS` is what
    another verdict reads and runs during the iteration; `_EFFECTS_CAPS` is the
    local capability effects, which no verdict reads and which the fixed point
    defers.
    """
    if kind == KIND_QUORUM_PUBLISH:
        # Seeding a contact's anchor is read by item 49's and item 55's
        # verdicts, so it belongs to `READS` and never to `CAPS`.
        if effects in (_EFFECTS_READS, _EFFECTS_ALL):
            _seed_quorum_publish_cache(att, ctx)
        return
    from entity_handlers.quorum import KIND_QUORUM_UPDATE
    if kind == KIND_QUORUM_UPDATE:
        # The walk is the quorum's own state; an update changes nothing here.
        return
    _apply_post_validation_side_effects(
        att, ctx, operation=operation, effects=effects,
    )


def _converge(ctx: HandlerContext, path: str) -> dict[str, Any]:
    """§6.3's convergence point as the **invoked** `:process_attestation`.

    ⭐ **An invoked operation produced no binding, so it removes none** (item
    59). The binding at ``path`` is already there — put by an arrival that
    passed phase 1, or by a local create item 52 keeps — and the verdict is the
    answer, not a licence to write.

    ⛔ **This handler used to unbind on every validation failure**, and that
    let any caller granted `process_attestation` delete an attestation somebody
    else's local create kept bound (`SA-PY-112`). The unbind now has exactly
    one caller, the arrival loop below.
    """
    tree = ctx.emit_pathway.entity_tree
    bound_hash = tree.get(tree.normalize_uri(path))
    if bound_hash is None:
        # Item 59: an unbound path is an absent attestation (item 53's row).
        return _error(
            404, "attestation_not_found",
            f"no attestation is bound at {path!r}",
        )
    att = ctx.emit_pathway.content_store.get(bound_hash)
    if att is None or att.type != ATTESTATION_TYPE:
        return _error(400, "invalid_request", "expected system/attestation")

    verdict = _judge(ctx, att)
    if not verdict.handled:
        return _error(
            400, "invalid_request", f"kind {verdict.kind!r} not handled",
        )
    if not verdict.accepted:
        return _error(400, _CODE_NOT_VERIFIED, verdict.reason)

    _apply_acceptance(
        ctx, att, verdict.kind, operation=_OP_PROCESS_ATTESTATION,
    )

    if verdict.kind == KIND_QUORUM_PUBLISH:
        return _ok(
            "system/protocol/status",
            {"status": 200, "kind": verdict.kind, "cached": True},
        )
    from entity_handlers.quorum import KIND_QUORUM_UPDATE
    if verdict.kind == KIND_QUORUM_UPDATE:
        return _ok(
            "system/protocol/status", {"status": 200, "kind": verdict.kind},
        )
    return _ok(
        "system/protocol/status",
        {
            "status": 200, "kind": verdict.kind,
            "attestation": att.compute_hash(),
        },
    )


def _fail_closed_unbind(ctx: HandlerContext, path: str | None) -> None:
    """Phase 2a's unbind — **for an arrival, and only for an arrival.**

    ⚠ **Its one caller used to be the invoked `:process_attestation`, which
    item 59 says must not unbind.** For the length of one commit this function
    had no caller at all, which is how `SA-PY-114` was found: the arrival that
    §6.3 scopes phase 2a to had no site here. Its caller now is
    :func:`converge_arriving_attestations`, through :func:`_converge`.
    """
    if path is None:
        return
    full = ctx.emit_pathway.entity_tree.normalize_uri(path)
    if ctx.emit_pathway.entity_tree.get(full) is None:
        return  # already unbound or never bound
    emit_ctx = EmitContext.from_handler_grant(ctx, _OP_PROCESS_ATTESTATION)
    ctx.emit_pathway.delete(path, emit_ctx)


#: The subtrees §6.3's convergence point covers, peer-relative. Signature
#: siblings are excluded: a signature is not an attestation and judging one
#: as a cert refuses every arrival that carries its own proof.
_SYNC_CERT_PREFIXES = (
    "system/identity/internal/cert/",
    "system/identity/public/cert/",
)


def _is_identity_sync_surface(bare: str) -> bool:
    """Whether a peer-relative path is one §6.3's arrival half judges.

    ⚠ **The quorum event subtree is in it**, because a `quorum-publish` is the
    statement that seeds a contact's anchor (§5.1, items 46/50/54) and it
    arrives at `system/quorum/{hex(q)}/event/{hex(h)}`, not under
    `system/identity/`. A filter written from the handler's name alone would
    have covered the certs and silently dropped the publishes — which is four
    of the five rows go's gate reddened here.
    """
    if "/signature" in bare:
        return False
    if bare.startswith(_SYNC_CERT_PREFIXES):
        return True
    if bare.startswith("system/identity/relationships/"):
        return "/cert/" in bare
    if bare.startswith("system/quorum/"):
        return "/event/" in bare
    return False


def converge_arriving_attestations(
    ctx: HandlerContext, bound: Iterable[tuple[str, bytes]],
) -> None:
    """§6.3's convergence point for the **sync path** — the arrival half.

    > *"`process_attestation` is the convergence point for any
    > identity-context attestation entering the local tree at the named
    > subtrees (regardless of source — sync, local create, L0,
    > `envelope.included`)."* (IDENTITY §6.3)

    ⛔⛔ **This seat implemented two of those sources and not the one phase 2a
    is written for** (`SA-PY-114`). A `system/tree:merge` bound an arriving
    cert, publish or lifecycle event and nothing judged it: no verification,
    no unbind, no seeding, no handle move. Measured from outside by go's
    DRAFT 17 two-peer rows — **four red because an arriving publish seeded
    nothing, and one red as a fail-OPEN**, a recovery applied for a handle
    whose entry did not exist.

    ⭐ **Called AFTER the merge's whole bind loop and after its keeper**, and
    that order is load-bearing twice over:

    - **After the keeper**, because `keep_arriving_signatures` is what puts a
      carried signature at the §3.5 pointer a verifier reads. Converging
      inside the bind loop would refuse every correctly signed arrival, and
      then unbind it.
    - **Over the whole bind set**, which is item 42's *"the order in which one
      write binds its bindings MUST NOT change what is kept"* extended to what
      is judged: a cert that bound before its quorum is indistinguishable from
      one that bound after.

    ⛔⛔ **Over the whole bind set was not enough, and this was ONE PASS IN BIND
    ORDER** — companion DRAFT 18's repair set §7.2, measured from outside as
    `P-G-05f-1`: a merge carrying Q's publish and Q's correct recovery of h
    judged the recovery **before** the publish seeded the anchor item 49 reads,
    refused it and unbound it. Reversing the two paths in the same merge gave
    the opposite verdict for the same statements, which is precisely what §7.2
    forbids.

    ⭐⭐ **So it is a FIXED POINT, and every statement is re-judged — accepted
    ones too.** Arch's addition (`ROUTING-2026-11-05-b` §3.1) is the part a
    reading of go's code produced rather than a run of it: *"re-judging only
    what was refused … reaches one answer only while accepting a statement
    never changes what another statement's verdict reads. Item 54's entry move
    changes exactly that."* Two recoveries in one merge both read h's contacts
    entry and one of them **moves** it, so a loop that stops re-asking about an
    accepted statement keeps a verdict the state it was read from no longer
    supports. That is `P-G-05h-1`, and it is why the loop below compares a
    whole pass of verdicts rather than counting refusals.

    **Four properties, each paid for:**

    1. **A pass judges every candidate**, in a kind order that seeds anchors
       before the statements that answer to them — so the common case settles
       in one pass and the loop is a guarantee rather than a cost.
    2. **A side effect runs once**, on the pass a statement is *first*
       accepted. :func:`_apply_acceptance` holds all of them, so there is one
       place this is true.
    3. **The unbind happens at the fixed point, not during it** — otherwise a
       statement refused on pass 1 and accepted on pass 2 is unbound before the
       publish that vindicates it is judged.
    4. ⭐ **A local capability effect waits for the fixed point too, and this
       one is `entity-core-rust`'s finding, not ours** (rust
       `ROUTING-2026-11-05-d` §2, `A-R38-1`). No verdict reads a
       peer→controller cap, so issuing or revoking one on *first* acceptance
       means a cert accepted on pass 1 and refused on pass 2 has already
       minted its cap — **in one bind order and not the other**, which is
       §7.2's *"or any side effect"* in the one class where the iteration can
       leak. go runs them on first acceptance; rust defers them; we defer.
       The asymmetry that makes this worth the extra pass is item 52's own:
       an issued cap is withdrawn by a later refusal, a **revoked** one has no
       compensating action at all.

    ⚠ **The frame is IDENTITY's own, not the merge caller's.** A convergence
    running under `system/tree`'s grant would author identity's side effects —
    a seeded anchor, a moved handle, a minted cap — on the authority of
    whoever sent the merge. The context is re-framed to
    `IDENTITY_HANDLER_PATTERN` with no caller capability, so every write below
    is identity's own under §6.3, and nothing a caller holds widens it.

    ⚠ **Scope: the sync surface, which is `system/tree`'s writes.** §6.3 also
    names L0 and `envelope.included`; a bootstrap or an L0 write is this
    peer's own operator and item 52's *keep the binding* reasoning covers it,
    so narrowing phase 2a to the non-local path is deliberate and is recorded
    in `SA-PY-114` rather than assumed.
    """
    # Core -C Am. 8 §14 (arch -10-c ①): the arrival pass is IDENTITY's own
    # code, so it writes under IDENTITY's grant. It ran as the peer's own act,
    # writing with no capability at all.
    identity_ctx = _own_code_ctx(ctx)
    tree = ctx.emit_pathway.entity_tree

    candidates: list[tuple[str, Entity]] = []
    for uri, h in bound:
        bare = _bare_path(ctx, uri)
        if not _is_identity_sync_surface(bare):
            continue
        att = ctx.emit_pathway.content_store.get(bytes(h))
        if att is None or att.type != ATTESTATION_TYPE:
            continue
        if tree.get(tree.normalize_uri(uri)) != bytes(h):
            continue  # superseded or already unbound within this write
        candidates.append((uri, att))
    if not candidates:
        # ⭐ H-3: a write that binds no identity statement can still be the
        # one at which a revocation already bound here first counts.
        _sweep_revoked_roads(identity_ctx)
        return

    # ⚠ A STABLE sort, so ties inside one kind keep the merge's own bind
    # order — the only order the sender expressed.
    candidates.sort(key=lambda c: _arrival_pass_order(c[1]))

    #: Every candidate's verdict on the current pass, and the ones whose side
    #: effects have already run. Keyed by path: one path is one statement here,
    #: because a superseded binding was filtered out above.
    verdicts: dict[str, bool] = {}
    candidate_by_uri = dict(candidates)
    applied: set[str] = set()
    #: The kind each accepted candidate was judged as, so the deferred cap pass
    #: dispatches on the verdict's own answer rather than re-deriving it.
    kinds: dict[str, Any] = {}

    # One pass per candidate is enough for any chain of dependencies among
    # them (each pass settles at least one more statement), plus one to
    # observe that nothing changed. The bound exists so a pathological
    # oscillation ends in a fail-closed unbind rather than a hung merge.
    for _ in range(len(candidates) + 1):
        pass_verdicts: dict[str, bool] = {}
        for uri, att in candidates:
            try:
                verdict = _judge(identity_ctx, att)
            except Exception:
                # ⚠ A convergence failure MUST NOT fail the merge: §6.3's
                # phases are independent (PI-5), and a merge that reports 500
                # because one of twenty bindings raised tells the sender
                # nothing about the nineteen. *Not applied* is the fail-closed
                # answer for this binding.
                logger.exception("identity convergence failed for %s", uri)
                pass_verdicts[uri] = False
                continue
            if not verdict.handled:
                # A kind §6.3's convergence point does not cover is not a
                # refusal: nothing is unbound for it. ⚠ **A revocation is the
                # case that matters** — repair set §7.4 (R-6) keeps an
                # arriving revocation bound until it verifies, because
                # unbinding fails closed for a statement that grants and
                # **open** for one that removes.
                continue
            pass_verdicts[uri] = verdict.accepted
            if verdict.accepted and uri not in applied:
                applied.add(uri)
                kinds[uri] = verdict.kind
                try:
                    # ⚠ `READS` only: the cap effects wait for the fixed
                    # point (property 4 above). Everything a verdict reads
                    # happens here, or the loop converges on state it is not
                    # judging against.
                    _apply_acceptance(
                        identity_ctx, att, verdict.kind,
                        operation=_OP_PROCESS_ATTESTATION,
                        effects=_EFFECTS_READS,
                    )
                except Exception:
                    logger.exception(
                        "identity side effects failed for %s", uri,
                    )
        stable = pass_verdicts == verdicts
        verdicts = pass_verdicts
        if stable:
            break

    # Phase 2a, at the fixed point: an arrival that does not verify is unbound
    # — ⛔ **except a quorum's own statement**, which is only read here.
    # binding-admits §23.5 (arch `-11-o` §1.1, go's shape): *"seed only from
    # what verifies, and never unbind."* The check on what IDENTITY reads is
    # the protection; an unbind protects nothing, since the record can be bound
    # again at once, and it is a write in another party's namespace, triggered
    # by data that party sent, that destroys a record which may verify once the
    # identity it names arrives. So IDENTITY's grant names no quorum path.
    for uri, accepted in verdicts.items():
        if not accepted and not _is_quorum_statement(candidate_by_uri.get(uri)):
            _fail_closed_unbind(identity_ctx, uri)

    # The deferred local cap effects, for statements still accepted here and
    # for no others. ⭐ rust's `A-R38-1`: a cert accepted on an early pass and
    # refused at the fixed point minted nothing, so a bind order cannot decide
    # whether a cap exists.
    for uri, att in candidates:
        if not verdicts.get(uri):
            continue
        try:
            _apply_acceptance(
                identity_ctx, att, kinds.get(uri),
                operation=_OP_PROCESS_ATTESTATION, effects=_EFFECTS_CAPS,
            )
        except Exception:
            logger.exception("identity cap effects failed for %s", uri)

    # §7.14 item 3, at the fixed point: the caps of every road a revocation
    # now counts against — this write's, or an earlier one's that this write
    # let verify.
    _sweep_revoked_roads(identity_ctx)


def _is_quorum_statement(att: Entity | None) -> bool:
    """A `quorum-publish` or `quorum-update`: the quorum's own record, which
    IDENTITY reads and seeds from and never removes (§23.5)."""
    from entity_handlers.quorum import KIND_QUORUM_UPDATE

    if att is None:
        return False
    kind = (att.data.get("properties") or {}).get("kind")
    return kind in (KIND_QUORUM_PUBLISH, KIND_QUORUM_UPDATE)


def _own_code_ctx(ctx: HandlerContext) -> HandlerContext:
    """IDENTITY's own-code context (core -C Am. 8 §14, go ``OwnCodeContext``):
    its writes are judged against IDENTITY's grant, it serves no caller, and
    it is never the peer's own act."""
    return own_code_context(
        ctx.emit_pathway, IDENTITY_HANDLER_PATTERN,
        local_peer_id=ctx.local_peer_id,
        remote_peer_id=ctx.remote_peer_id,
        keypair=getattr(ctx, "keypair", None),
    )


def _sweep_revoked_roads(ctx: HandlerContext) -> None:
    """:func:`_end_revoked_roads`, isolated (PI-5): a failure in it MUST NOT
    fail the write that triggered it. It is IDENTITY's own code wherever it
    is called from — an arrival's fixed point or `revoke-attestation` — so
    it runs under IDENTITY's grant (core -C Am. 8 §14)."""
    try:
        _end_revoked_roads(_own_code_ctx(ctx))
    except Exception:
        logger.exception("identity revocation sweep failed")


def _arrival_pass_order(att: Entity) -> int:
    """The order one convergence pass judges arriving statements in.

    ⭐ **This is an optimisation, not the correctness argument.** The fixed
    point in :func:`converge_arriving_attestations` is what makes the verdict
    independent of order; this makes the common case reach it on the first
    pass, by judging a statement after the state it answers to exists:

    1. a quorum's own events, which seed the anchors items 49/54/55 read;
    2. `identity-cert`, which a rotation's `target_cert` points at;
    3. a handoff, which item 54 can move an entry a recovery then reads;
    4. everything else.

    ⚠ **Do not read a passing row as evidence for this order.** Remove the
    fixed point and these rows still pass; remove this and they still pass.
    The order is here so a twenty-statement merge does not take twenty passes.
    """
    from entity_handlers.quorum import KIND_QUORUM_UPDATE

    kind = (att.data.get("properties") or {}).get("kind")
    if kind in (KIND_QUORUM_PUBLISH, KIND_QUORUM_UPDATE):
        return 0
    if kind == KIND_IDENTITY_CERT:
        return 1
    if kind == KIND_ROTATION_HANDOFF:
        return 2
    return 3


def _bare_path(ctx: HandlerContext, uri: str) -> str:
    """``uri`` with this peer's namespace prefix removed, if present."""
    normalized = ctx.emit_pathway.entity_tree.normalize_uri(uri)
    stripped = normalized.lstrip("/")
    prefix = f"{ctx.local_peer_id}/"
    if stripped.startswith(prefix):
        return stripped[len(prefix):]
    return stripped


async def identity_handler(
    path: str,
    operation: str,
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Dispatch `system/identity:*` operations per EXTENSION-IDENTITY v3.2 §6."""
    if operation == _OP_CONFIGURE:
        return await handle_configure(ctx, params)
    if operation == _OP_CREATE_QUORUM:
        return await handle_create_quorum(ctx, params)
    if operation == _OP_CREATE_ATTESTATION:
        return await handle_create_attestation(ctx, params)
    if operation == _OP_SUPERSEDE_ATTESTATION:
        return await handle_supersede_attestation(ctx, params)
    if operation == _OP_REVOKE_ATTESTATION:
        return await handle_revoke_attestation(ctx, params)
    if operation == _OP_PUBLISH_ATTESTATION:
        return await handle_publish_attestation(ctx, params)
    if operation == _OP_PROCESS_ATTESTATION:
        return await handle_process_attestation(ctx, params)
    return _error(
        501, "unsupported_operation",
        f"identity handler does not support {operation!r}",
    )


__all__ = [
    "IDENTITY_HANDLER_PATTERN",
    "IdentityExtension",
    # Identity-owned types
    "PEER_CONFIG_TYPE",
    "IDENTITY_BINDING_TYPE",
    # Path roots
    "IDENTITY_ROOT",
    "INTERNAL_ROOT",
    "PUBLIC_ROOT",
    "RELATIONSHIPS_ROOT",
    "CONTACTS_ROOT",
    "PEER_CONFIG_PATH",
    "CERT_SEGMENT",
    "QUORUM_PUBLISH_LEAF",
    # Kinds
    "KIND_IDENTITY_CERT",
    "KIND_ROTATION_HANDOFF",
    "KIND_ROTATION_RECOVERY",
    "KIND_RETIREMENT",
    "IDENTITY_LIFECYCLE_KINDS",
    # Functions / modes
    "FUNCTION_CONTROLLER",
    "FUNCTION_AGENT",
    "FUNCTION_IDENTIFIER",
    "VALID_FUNCTIONS",
    "MODE_INTERNAL",
    "MODE_PUBLIC",
    "MODE_PER_RELATIONSHIP",
    "MODE_EMBEDDED",
    "ALL_MODES",
    "RESOLUTION_IDENTITY_RESOLVED",
    # Path helpers
    "encode_hash_segment",
    "cert_internal_path",
    "cert_public_path",
    "cert_relationship_path",
    "contacts_quorum_publish_path",
    "canonical_storage_path",
    # Identity helpers
    "valid_functions",
    "identity_lifecycle_kinds",
    "lookup_target_cert",
    "identity_confers_function",
    "walk_cert_chain_to_current_controller",
    "resolve_controller_for_grants",
    # Validators
    "identity_topology_for",
    "identity_is_quorum_link",
    "identity_is_authorized_revoker",
    "identity_verify_cert",
    # Resolver
    "register_identity_resolved_resolver",
    # Handler
    "identity_handler",
    "handle_configure",
    "handle_create_quorum",
    "handle_create_attestation",
    "handle_supersede_attestation",
    "handle_revoke_attestation",
    "handle_publish_attestation",
    "handle_process_attestation",
]
