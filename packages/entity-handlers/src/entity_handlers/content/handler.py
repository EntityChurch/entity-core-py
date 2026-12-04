"""System content handler per EXTENSION-CONTENT v3.5 §6.

Two operations, both hash-addressed in their params but path-as-resource
at the cap-scope level per the v3.5 §6.2 / §6.3 normative tightening:

* ``system/content:get`` — type-agnostic hash → entity retrieval. Returns
  a ``system/content/content-response`` listing ``found`` and ``missing``
  hashes; resolved entities ride in the response envelope's ``included``
  map. The §4.3 small-content optimization is applied here: if a
  resolved entity is a ``system/content/blob`` with ``total_size <=
  MIN_CHUNK_SIZE`` (64 KiB), its chunks are also inline-included.

* ``system/content:ingest`` — content-store writes. Envelope mode stores
  root + every included entity, hash-validating each. Entity mode stores
  a single standalone entity. Returns ``system/content/ingest-result``.
  In envelope mode with a non-null ``envelope.root``, the result MUST
  carry the inlined ``root`` (§11.1 MUST).

**Behavior change vs v3.4 (§6.2 / §6.3):** both ops MUST return
``path_required`` when the EXECUTE arrives without a ``resource`` field.
Python had no v3.4 surface, so no migration; we ship v3.5 directly.

**Two-level cap check (§6.4).** Dispatch already verifies the handler
grant scope (operation, namespace resource). The handler performs the
path-scope check via :py:meth:`HandlerContext.check_caller_permission`
as defense-in-depth — when ``resource`` was present, this is redundant
but cheap; when ``resource`` was absent we already errored before this
point.
"""

from __future__ import annotations

import logging
from typing import Any

from entity_core.handlers.context import HandlerContext, peer_own_act
from entity_core.protocol.entity import Entity
from entity_core.protocol.framing import (
    MAX_MESSAGE_SIZE,
    HashValidationError,
    validate_carried_content_hash,
    validate_entity_hash,
)
from entity_core.utils.ecf import Hash, ecf_encode, get_hash_algorithm
from entity_handlers._common import (
    error_response,
    normalize_hash,
    require_single_resource_target,
)
from entity_handlers.content.chunking import MIN_CHUNK_SIZE

logger = logging.getLogger(__name__)

CONTENT_HANDLER_PATTERN: str = "system/content"
"""Per the §4.9 (GUIDE-EXTENSION-DEVELOPMENT) registration discipline:
the handler binds at the prefix path; the manifest's ``pattern`` field
advertises the spec glob (``system/content/*``). The dispatcher walks
back from the request path to find this prefix.
"""


# -----------------------------------------------------------------------------
# Deployment topology (CONTENT §6.4.1): namespace-scoped, and nothing else
# -----------------------------------------------------------------------------
#
# This handler runs the **namespace-scoped topology** (§6.4.1, the production
# default) with §6.4.2's Hash Tree Presence, and declares no single-trust arm.
# `ingest` into namespace N binds every entity it stores at `{N}/{hex(H)}`;
# `get` under N serves H only when that binding names H.
#
# ⛔ **It read "single-trust-domain topology only" until -L's first pass**, and
# that was the default every `with_content_handler()` peer ran: `get` served
# `content_store.get(H)` for any held H to any caller with `get` on any
# namespace. §6.4.1 says single-trust *"MUST NOT be enabled as the default
# configuration"*, and core -L says why the default mattered:
# **holding a hash admits it for no one** (L3) — the store holds entities for
# every principal at once and dedups across them.
#   core:  PROPOSAL-POST-0.8.3.33-L-A-HASH-THE-CALLER-NAMES-IS-AUTHORITY-TO-NOTHING
#   arch:  PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ
#          §3 row *CONTENT §6.2 get*; DRAFT 3 §12.3 row *CONTENT §4.3 inline include*
# The arm is removed rather than made opt-in: no builder selected it, so it
# would be code nothing runs (go declares none either). The namespace is the
# operation's anchor, and a hash not bound under it is `missing`, exactly as
# an unheld one — see `_admitted`.
# -----------------------------------------------------------------------------


# -----------------------------------------------------------------------------
# Dispatch
# -----------------------------------------------------------------------------


async def content_handler(
    path: str,
    operation: str,
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Dispatch ``system/content:{operation}`` per §6.2 / §6.3.

    Args:
        path: Full request path (includes the ``system/content`` prefix
            and any namespace tail). Per §6.4, the namespace is whatever
            follows the prefix.
        operation: ``"get"`` or ``"ingest"``.
        params: EXECUTE params entity dict (``{"type": ..., "data": ...}``)
            or the bare data dict.
        ctx: Handler context. ``ctx.resource_targets`` carries the
            EXECUTE's ``resource.targets`` — REQUIRED for both ops in
            v3.5; absence → ``path_required``.

    Returns:
        Response dict per the handler protocol (``{"status", "result"}``).
    """
    params_data = _extract_params(params)

    if operation == "get":
        return await _handle_get(params_data, ctx)
    if operation == "ingest":
        return await _handle_ingest(params_data, ctx)

    return error_response(
        501,
        "unsupported_operation",
        f"system/content handler does not support operation: {operation}",
    )


def _extract_params(params: Any) -> dict[str, Any]:
    """Pull the operation data dict out of a ``{type, data}`` envelope
    or accept a bare dict, mirroring the tree handler's convention.
    """
    if isinstance(params, dict):
        if "data" in params and isinstance(params["data"], dict):
            return params["data"]
        return params
    return {}


# -----------------------------------------------------------------------------
# get (§6.2)
# -----------------------------------------------------------------------------


async def _handle_get(
    params: dict[str, Any], ctx: HandlerContext
) -> dict[str, Any]:
    """Per §6.2: hash-addressed retrieval, resolved through the namespace.

    §6.2's pseudocode reads ``content_store.get(hash)``; §6.4.2 says a
    namespace-scoped ``get`` *"resolve[s] via tree:get({namespace}/{hex(H)})"*.
    This follows §6.4.2, as A-67's CONTENT §6.2 row rules: each hash is
    admitted by :func:`_admitted` or lands in ``missing``.

    v3.5 strengthening (§6.2 path-as-resource MUST): without a resource
    target, this returns ``path_required``.

    §4.3 inline-include extension: when a resolved entity is a
    ``system/content/blob`` and its ``total_size <= MIN_CHUNK_SIZE`` (64
    KiB), its chunks are ALSO included — the small-content
    one-round-trip optimization. Applied here on the system content
    handler's ``get`` because it's idempotent w/r/t correctness and
    saves a downstream EXECUTE for the dominant small-content case.
    """
    target_path, _err = require_single_resource_target(
        ctx, "system/content:get requires a resource target (v3.5 §6.2 / V7 §3.2)",
    )
    if _err is not None:
        return _err

    # Dispatch-level check_permission has already verified the handler-
    # scope + resource-scope grant covers this EXECUTE (V7 §5.2). Per
    # §6.4 the handler MAY add a defense-in-depth check_caller_permission,
    # but it's redundant when `resource` was present — and we already
    # errored above when it was absent. Skipping it keeps the handler
    # focused on its actual job (hash → entity resolution).

    raw_hashes = params.get("hashes") or []
    if not isinstance(raw_hashes, list):
        return error_response(
            400, "invalid_params", "`hashes` must be a list of system/hash values"
        )

    # Per RULINGS-STORAGE-SUBSTITUTE-CROSS-IMPL Ruling 4: the
    # substitute chain's `source_peer_id` is **local dispatcher context**,
    # NOT a wire field on `system/content:get-request`. The chain helper
    # `consult_substitute_chain(...)` is exposed for SDK / dispatcher use;
    # this handler does NOT auto-invoke it. Phase 2 (transport composition
    # + dispatcher tree-walk) is where consumer-side wiring lives.

    assert target_path is not None
    included: dict[bytes, dict[str, Any]] = {}
    found: list[Hash] = []
    missing: list[Any] = []

    # CONTENT v3.6 Amendment 1 (§6.2 frame-budget MUST): consult the
    # connection's configured frame budget at response-construction time
    # (V7 §1.1.4 — currently the system-wide MAX_MESSAGE_SIZE in Python; per
    # spec NOT a hardcoded literal — reading the named constant is the
    # configured-budget path). Reserve headroom for the wire envelope's
    # outer scaffold (root entity + map keys + signatures + transport
    # framing) so the receiver's frame-size guard doesn't trip on the
    # response payload's last entity. The 14 MiB / 16 MiB split below leaves
    # ~12% margin which empirically covers worst-case envelope overhead for
    # the response shapes the content handler produces.
    budget = max(MAX_MESSAGE_SIZE - (MAX_MESSAGE_SIZE // 8), 64 * 1024)
    included_bytes = 0

    for raw in raw_hashes:
        h = normalize_hash(raw)
        if h is None:
            # Malformed hash in the request — record as missing rather
            # than fail the whole op. The spec's `missing` semantics
            # accommodate "can't be served" for any local reason.
            missing.append(raw if isinstance(raw, (bytes, bytearray)) else b"")
            continue
        entity = _admitted(ctx, target_path, h)
        if entity is None:
            missing.append(h)
            continue
        entity_dict = entity.to_dict()
        entity_size = _estimate_entity_size(entity_dict)
        if included_bytes + entity_size > budget and found:
            # Frame-budget spillover (CONTENT v3.6 Amendment 1 §6.2): include
            # as many as fit in request order; move the rest to `missing`.
            # Emit the entry as a bare hash — per CONTENT v3.6 Amendment 2
            # §6.2 the canonical `missing` shape is `array_of system/hash`;
            # the earlier per-entry `{hash, pending}` dict form was retracted
            # as non-conformant. Sync-state visibility, when offered, rides
            # on an optional sidecar `pending` field (subset of `missing`) —
            # not populated here because frame-budget spillover is a
            # transport-layer concern, not a sync-state assertion. The
            # requester (typically `content.EnsureClosure`) retries with
            # the missing hashes; subsequent dispatches have a fresh
            # budget. If `found` is empty we still include this entity to
            # guarantee forward progress per request.
            missing.append(h)
            continue
        included[h] = entity_dict
        included_bytes += entity_size
        found.append(h)
        # §4.3 small-content inline-include — also under the frame-budget
        # discipline; partial inlining is allowed.
        if entity.type == "system/content/blob":
            included_bytes = _inline_chunks_if_small(
                entity, ctx, target_path, included, included_bytes, budget,
            )

    # v3.6 F4 wire-shape convergence: result carries the
    # content-response entity directly; fetched entities ride in the
    # outer wire envelope's `included` map via the `envelope_included`
    # opt-in hoist (peer.py::_collect_wire_included). This matches Go's
    # shape on the entity-delivery channel and the V7 §3.3 v7.51
    # envelope-`included` preservation pattern; consumers read from
    # `envelope.included` rather than parsing entities out of the
    # response body.
    #
    # We retain `found: array_of hash` (NOT a counter) because telling
    # consumers WHICH hashes hit is strictly more useful than a count;
    # they otherwise have to set-difference `missing` from the request
    # to recover the same information. See COORDINATION-CONTENT-V3.6-V2
    # for the push-back on §8.3's `found: uint64` proposal.
    response = {
        "type": "system/content/content-response",
        "data": {"found": found, "missing": missing},
    }
    return {
        "status": 200,
        "result": response,
        "envelope_included": included,
    }


def _admitted(
    ctx: HandlerContext, namespace: str, h: Hash,
) -> Entity | None:
    """The entity ``get`` under ``namespace`` may serve for ``h``, or ``None``.

    Core -L (`PROPOSAL-POST-0.8.3.33-L-A-HASH-THE-CALLER-NAMES-IS-AUTHORITY-TO-NOTHING`)
    L1: a hash the request names is admitted only when *supplied* or
    *readable*, and ``get`` supplies nothing, so it is *readable* or nothing:

    1. **Bound at the anchor.** ``{namespace}/{hex(H)}`` binds ``h`` (§6.4.2).
       The namespace is the path the operation names (-L Amendment 1); no
       other path is searched, and a store hit is not a binding (L3).
    2. **Readable there by this principal.** -L's *Readable*: *"a `get` of
       that path by the principal would pass `check_caller_path` (§6.3)"*.
       The frame is ``system/content`` — core §6.3: *"`EXTENSION-CONTENT`'s
       `get` passes `system/content`, which is conformant"* — so this is
       §6.4.3's *probe-only* grant (``system/content:get`` on
       ``{namespace}/*``) and needs no ``tree:get``. Only the peer's own act
       (core -C Amendment 1: no capability AND the dispatch marked ``PEER``)
       is not judged by -L. ⛔ This read the capability's truthiness, so an
       absent one — and a present one that is falsy — was served.

    Every refusal is ``None``, which the caller files under ``missing`` with
    nothing in ``included`` — the answer an unheld hash gets (L2).
    """
    leaf = f"{namespace.rstrip('/')}/{bytes(h).hex()}"
    if ctx.emit_pathway.entity_tree.get(leaf) != h:
        return None
    if not peer_own_act(ctx) and not ctx.check_caller_permission("get", leaf):
        return None
    return ctx.emit_pathway.content_store.get(h)


def _inline_chunks_if_small(
    blob: Entity,
    ctx: HandlerContext,
    namespace: str,
    included: dict[bytes, dict[str, Any]],
    included_bytes: int,
    budget: int,
) -> int:
    """§4.3: when a returned blob's ``total_size`` is at or below
    ``MIN_CHUNK_SIZE`` (64 KiB), also include its chunk entities in the
    response envelope.

    Returns the running ``included_bytes`` count after any chunks added.

    Pragmatic SHOULD: a chunk that is not admitted is not an error here —
    the caller discovers it on reassembly and refetches it. **Admitted is
    :func:`_admitted`, exactly as for a requested hash** (A-67 DRAFT 3 §12.3,
    *CONTENT §4.3 inline include*): the chunk list is caller-authored, so a
    blob naming a chunk held for someone else carries out nothing of it.

    Frame-budget discipline (CONTENT v3.6 Amendment 1 §6.2): chunks that
    would push the included payload over budget are silently skipped — the
    consumer's reassembly fetches them in the standard
    ``system/content:get`` retry path. This preserves the small-content
    one-round-trip optimization for the common case while remaining
    frame-budget-safe.
    """
    total_size = blob.data.get("total_size")
    if not isinstance(total_size, int) or total_size > MIN_CHUNK_SIZE:
        return included_bytes
    for chunk_hash in blob.data.get("chunks") or []:
        if not isinstance(chunk_hash, (bytes, bytearray)):
            continue
        h = bytes(chunk_hash)
        if h in included:
            continue
        chunk = _admitted(ctx, namespace, h)
        if chunk is None:
            continue
        chunk_dict = chunk.to_dict()
        chunk_size = _estimate_entity_size(chunk_dict)
        if included_bytes + chunk_size > budget:
            continue
        included[h] = chunk_dict
        included_bytes += chunk_size
    return included_bytes


def _estimate_entity_size(entity_dict: dict[str, Any]) -> int:
    """Estimate the on-wire byte cost of an entity in the envelope's `included`.

    Returns the ECF (deterministic CBOR) encoded length — the exact size the
    entity occupies on the wire when delivered via envelope.included.
    Estimation is exact for our purposes; the only off-by-a-few-bytes is the
    list-element overhead from CBOR array encoding, which the budget
    headroom (~12% reserve) absorbs.
    """
    try:
        return len(ecf_encode(entity_dict))
    except Exception:
        # Defensive — if an entity dict is malformed in a way ECF can't
        # encode, fall back to a generous estimate so we err on the side of
        # NOT including it (one missing-list entry beats a frame overflow).
        return MAX_MESSAGE_SIZE


# -----------------------------------------------------------------------------
# ingest (§6.3)
# -----------------------------------------------------------------------------


async def _handle_ingest(
    params: dict[str, Any], ctx: HandlerContext
) -> dict[str, Any]:
    """Per §6.3: write entities into the content store from an envelope
    or a standalone entity.

    Two input modes, exactly one required:

    * ``envelope``: stores ``envelope.root`` (if present) + every
      ``envelope.included`` entry. Each included entry's content hash
      MUST be recomputed against its key (``hash_mismatch`` on
      discrepancy). The result inlines ``root`` (§11.1 MUST when
      ``envelope.root`` is non-null).
    * ``entity``: stores a single entity. ``root`` is absent from the
      result.

    Both modes are idempotent — content-addressed storage is inherently
    idempotent; re-ingesting a known entity is a no-op.

    v3.5 strengthening (§6.3 path-as-resource MUST): without a resource
    target, this returns ``path_required``. The namespace path scopes
    *which writers can land bytes in which namespace partition* — the
    hashes are operation payload, the path is the cap-scope resource.
    """
    target_path, _err = require_single_resource_target(
        ctx, "system/content:ingest requires a resource target (v3.5 §6.3 / V7 §3.2)",
    )
    if _err is not None:
        return _err

    # See _handle_get for the rationale on skipping the redundant
    # path-scope defense-in-depth check.

    envelope = params.get("envelope")
    entity_payload = params.get("entity")

    if envelope is not None and entity_payload is not None:
        return error_response(
            400, "ambiguous_input", "Specify envelope or entity, not both"
        )
    if envelope is None and entity_payload is None:
        return error_response(
            400, "missing_input", "Specify envelope or entity"
        )

    store = ctx.emit_pathway.content_store

    # CONTENT §6.4.2 Hash Tree Presence MUST: for every ingested entity,
    # write a tree binding at `{target_path}/{hex(H)} → H`. This is the
    # missing-cohort-wide piece the arch ruling (follow-up
    # §2.3) identified as blocking namespace-scoped serving — without
    # this binding, NamespaceScope.in_scope can never fire. The ingest is
    # the only place this can land idempotently per the spec model
    # (CONTENT §6.4.1 namespace-scoped topology + §6.4.2 presence
    # predicate). The hex form is the full 33-byte hash (algorithm byte +
    # SHA-256 digest, `bytes.hex()`); the URL form (32-byte digest hex)
    # is normalized at the serving boundary, not stored.
    def _bind_namespace_presence(h: Hash) -> None:
        leaf = f"{target_path}/{bytes(h).hex()}"
        ctx.emit_pathway.emit_hash(leaf, h)

    # ----- Envelope mode -----
    if envelope is not None:
        if not isinstance(envelope, dict):
            return error_response(
                400, "invalid_params", "`envelope` must be a structured value"
            )
        env_data = envelope.get("data", envelope)
        root_dict = env_data.get("root")
        included_map = env_data.get("included") or {}
        if not isinstance(included_map, dict):
            return error_response(
                400, "invalid_params", "`envelope.included` must be a hash → entity map"
            )

        # Admit the whole envelope BEFORE storing any of it, so a refused
        # entry leaves nothing behind — not even an honest root beside it.
        root_entity: Entity | None = None
        if root_dict is not None:
            root_entity, err = _admit_ingest_entity(
                root_dict, "`envelope.root` is not a valid entity",
            )
            if err is not None:
                return err

        # Included entries — hash-validate each against its key (§6.3
        # "Each included entity's content hash is verified against its
        # key"). The key is compared against the hash COMPUTED from the
        # entry's {type, data}: comparing it against the entry's own carried
        # claim checked the caller against the caller (T8 row 7).
        admitted: list[Entity] = []
        for raw_key, raw_entity in included_map.items():
            key = normalize_hash(raw_key)
            if key is None:
                return error_response(
                    400, "hash_mismatch", "included key is not a valid hash"
                )
            entity, err = _admit_ingest_entity(
                raw_entity, "included value is not a valid entity",
                absent_hash_algorithm=get_hash_algorithm(key),
            )
            if err is not None:
                return err
            assert entity is not None
            if entity.compute_hash() != key:
                return error_response(
                    400,
                    "hash_mismatch",
                    "included entity hash does not match key",
                )
            admitted.append(entity)

        ingested = 0
        root_hash: Hash | None = None
        if root_entity is not None:
            root_hash = root_entity.compute_hash()
            store.put(root_entity)
            _bind_namespace_presence(root_hash)
            ingested += 1
        for entity in admitted:
            h = entity.compute_hash()
            store.put(entity)
            _bind_namespace_presence(h)
            ingested += 1

        # F-CIMP-1 generalization — when `envelope.root` is
        # absent (bundle-only envelope), `root_hash` has nothing to point at.
        # The pre-fix shape emitted `b""` (zero-length bytes) which is not
        # a valid 33-byte hash and would fail Go's hash decoder with the
        # same "invalid hash: expected 33 bytes, got 0" error that
        # surfaced F-CIMP-1 in revision:config. Omit the field rather
        # than emit a malformed sentinel. Type-definition side: §6.3
        # `system/content/ingest-result.root_hash` is now treated as
        # optional in the bundle-only path (parallels `root` which §11.1
        # already omits when envelope.root is null).
        result_data: dict[str, Any] = {
            "ingested_count": ingested,
        }
        if root_hash is not None:
            result_data["root_hash"] = root_hash
        if root_dict is not None:
            # §11.1 MUST: the inlined root pass-through. Round-trip the
            # entity through our value form so the result carries a
            # stable dict shape.
            result_data["root"] = root_dict

        return {
            "status": 200,
            "result": {
                "type": "system/content/ingest-result",
                "data": result_data,
            },
        }

    # ----- Entity mode -----
    if not isinstance(entity_payload, dict):
        return error_response(
            400, "invalid_params", "`entity` must be a {type, data, ...} value"
        )
    entity, err = _admit_ingest_entity(
        entity_payload, "`entity` is not a valid entity",
    )
    if err is not None:
        return err
    assert entity is not None
    entity_hash = entity.compute_hash()
    store.put(entity)
    _bind_namespace_presence(entity_hash)
    return {
        "status": 200,
        "result": {
            "type": "system/content/ingest-result",
            "data": {
                "root_hash": entity_hash,
                "ingested_count": 1,
            },
        },
    }


def _admit_ingest_entity(
    d: Any,
    shape_error: str,
    *,
    absent_hash_algorithm: int | None = None,
) -> tuple[Entity | None, dict[str, Any] | None]:
    """Admit one ingested ``{type, data, ...}`` value — §1.8 item 1,
    *validate, then trust*. Returns ``(entity, None)`` or ``(None, error)``.

    ⛔ **T8 row 7 — this was a coercion that trusted the claim.** It built
    ``Entity(type, data, content_hash=d.get("content_hash"))`` with no
    recompute and no type check, and :meth:`Entity.compute_hash` returns a
    carried hash verbatim, so ingest stored arbitrary ``{type, data}`` under
    any hash the caller named — and bound §6.4.2 presence for it — in all
    three modes.

    * **Carried hash** — ``tree:put``'s admission ladder (core §6.3), reused:
      a value that never was a ``system/hash`` is ``400 invalid_request``, a
      format this peer does not run is ``400 unsupported_content_hash_format``,
      and one that disagrees with ``content_hash({type, data})`` is
      ``400 hash_mismatch`` (§5.2a). Once it binds it is trusted verbatim and
      unknown top-level fields are kept (``from_wire_dict``, §1.8 #5).
    * **No carried hash** — computed, as CONTENT §6.3's ``content_hash(entity)``
      is. Unlike ``tree:put`` this is not a refusal: §6.3 types the value as
      ``core/entity`` and its algorithm hashes it. In ``included`` the key
      names the format (``absent_hash_algorithm``).
    """
    if not isinstance(d, dict):
        return None, error_response(400, "invalid_params", shape_error)
    t = d.get("type")
    data = d.get("data")
    if not isinstance(t, str) or not isinstance(data, dict):
        return None, error_response(400, "invalid_params", shape_error)
    if d.get("content_hash") is None:
        return Entity(type=t, data=data, hash_algorithm=absent_hash_algorithm), None
    hash_error = validate_carried_content_hash(d)
    if hash_error is not None:
        return None, error_response(400, hash_error[0], hash_error[1])
    try:
        validate_entity_hash(d)
    except HashValidationError as exc:
        return None, error_response(
            400, "hash_mismatch",
            f"entity content_hash does not match its {{type, data}}: {exc}",
        )
    entity, _ = Entity.from_wire_dict(d)
    return entity, None


__all__ = [
    "CONTENT_HANDLER_PATTERN",
    "content_handler",
]
