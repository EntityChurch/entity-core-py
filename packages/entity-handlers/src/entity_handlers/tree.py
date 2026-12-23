"""System tree handler for entity tree operations.

Per ENTITY-CORE-PROTOCOL-V7 §6.3, the tree handler provides direct access to
the entity tree (location index + content store) with two-level capability checks.

Core operations:
- get: Read an entity or listing (trailing / = listing)
- put: Store entity or remove binding (null entity = remove)

Extension operations (EXTENSION-TREE):
- snapshot: Capture tree state as content-addressable entity
- diff: Compare two snapshots
- merge: Apply snapshot bindings into a tree
- extract: Bundle subtree as transferable envelope
- create: Create a non-default tree
- destroy: Remove a non-default tree
"""

from __future__ import annotations

import logging
from typing import Any

from entity_core.handlers.context import HandlerContext, no_authority
from entity_core.protocol.entity import Entity
from entity_core.protocol.framing import (
    HashValidationError,
    validate_carried_content_hash,
    validate_entity_hash,
    validate_entity_structure,
)
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitContext
from entity_core.storage.entity_tree import EntityTree
from entity_core.utils.ecf import (
    ZERO_HASH,
    Hash,
    UnsupportedContentHashFormatError,
    hash_to_display,
    is_zero_hash,
    validate_hash,
)
from entity_core.utils.path import validate_path_chars
from entity_handlers._common import at_a_callers_request as _at_a_callers_request
from entity_handlers._common import caller_authority_refusal as _caller_authority_refusal
from entity_handlers._common import hash_result as _hash_result
from entity_handlers._common import incomplete_walk_response as _incomplete_walk_response
from entity_handlers._common import (
    refuse_an_emptied_resource as _refuse_an_emptied_resource,
)
from entity_handlers._common import (
    require_single_resource_target as _require_single_resource_target,
)
from entity_handlers._common import unresolvable_tree_path as _unresolvable_tree_path
from entity_handlers.attestation import keep_arriving_signatures
from entity_handlers.manifest import error_response as _error_response
from entity_handlers.root_tracker import TRACKING_CONFIG_TYPE

logger = logging.getLogger(__name__)

TREE_HANDLER_PATTERN = "system/tree"


def caller_can_read(ctx: HandlerContext, request_prefix: str, relative: str) -> bool:
    """§6.3's per-entry read check — *one* derivation, three bulk readers.

    .. rubric:: The rule is CORE and unconditional

        *"**Listing filter.** When the tree handler returns a listing, each
        entry MUST be individually checked against the request's capability
        using ``check_path_permission``. Entries for which
        ``check_path_permission`` returns DENY MUST be omitted from the
        listing. The listing's ``count`` field MUST reflect the filtered entry
        count… Pagination applies to the filtered result set."*
        — `ENTITY-CORE-PROTOCOL` §6.3

    `entity-core-go` and `entity-core-rust` both close this citing
    `EXTENSION-TREE` §8.2 (View Trees). **That citation does not reach this
    peer**: §12.2 files view trees under SHOULD and this tree implements none,
    so read that way the obligation is out of scope — which is exactly the
    reading a seat without view trees arrives at, and exactly the seat whose
    listings are unfiltered. §6.3 is an obligation on *the tree handler*.

    .. rubric:: Why a named function rather than an inline check per operation

    The three bulk readers derive their subjects independently — a listing
    expands child names, ``snapshot`` and ``extract`` walk ``list_prefix`` —
    and the prefix check they each already run authorizes **the prefix**, not
    the entries. `F68`'s law: where a gate narrows a set and a consumer
    re-widens it, the enforcement has to be one derivation, not two agreeing
    ones. A fourth bulk reader added later inherits this by calling it.

    .. rubric:: The authority is the CALLER's — SA-PY-55

    §6.3's paragraph and §6.7's refusal of a read carve-out both say *"the
    request's capability"*. §6.8's authority table names *"a listing entry"*
    among the **handler-derived** paths, whose authority is the handler's own
    grant — under which this filter would remove nothing, the tree handler's
    grant covering what it serves. Routed rather than settled; the reading is
    pinned by a test so it is a decision and not an accident.

    .. rubric:: The rule binds ANY bulk enumerator, not only this handler
       (0.8.2.22, J5)

    §6.3's sentence read *"When the **tree handler** returns a listing"* while
    §6.8's discriminator is general over handlers. 0.8.2.22 widened it to
    *"when **any handler returns a multi-entry result whose entries are tree
    paths** — a tree listing, a domain listing, or any bulk enumerator"*. The
    second in-tree caller is ``entity_handlers/system.py``'s ``system/*``
    catch-all listing, which reaches the **same** ``EntityTree`` and was
    unfiltered: a caller refused ``data/alpha`` here could enumerate it, and
    read its content hash, by asking ``system/*`` for ``data/`` instead.

    .. rubric:: The frame is ``system/tree`` at every caller, and it is an
       ARGUMENT the wrapper must not fix (SA-PY-58)

    §6.3 (0.8.2.23): *"``handler_pattern`` is the handler that OWNS the
    operation being authorized, never the handler performing the check."* The
    access is a **tree read** wherever it is enumerated from, so the frame is
    ``system/tree`` — the literal `EXTENSION-SUBSCRIPTION` §2.3, `HISTORY`
    §4.2 and `COMPUTE` §7.2 all write. Left to
    :py:meth:`HandlerContext.check_caller_permission`'s default it would be
    *the dispatching handler*, which is right here by coincidence and wrong at
    the domain listing: a caller holding ``{system/tree: get}`` would have that
    grant discarded unread because the running handler is ``system/*``.

    Args:
        ctx: The handler context (its ``caller_capability`` is the authority).
        request_prefix: The prefix **as the caller spelled it**, so the entry
            path canonicalizes in the caller's frame. Deriving it from the
            normalized absolute prefix instead would hand
            ``check_path_permission`` a value the caller never wrote.
        relative: The entry's path relative to that prefix.

    Returns:
        True if the caller's capability grants ``get`` on the entry.
    """
    return ctx.check_caller_permission(
        "get", request_prefix + relative, handler_pattern=TREE_HANDLER_PATTERN,
    )


def _cascade_halt_response(emit_result: Any) -> dict[str, Any]:
    """The ``207`` for a commit whose Phase 1 cascade halted.

    The binding change landed and stays; the body says which consumer stopped
    the chain and which never ran. One builder for a write and a removal.
    """
    halted_list = []
    if emit_result.consumers_halted:
        halted_list.append({
            "name": emit_result.consumers_halted.name,
            "error": {
                "type": "system/protocol/error",
                "data": {
                    "code": "cascade_halt",
                    "message": f"Consumer returned status {emit_result.consumers_halted.status}",
                },
            },
        })
    return {
        "status": 207,
        "result": {
            "type": "system/tree/partial-result",
            "data": {
                "binding_committed": True,
                "consumers_completed": list(emit_result.consumers_completed),
                "consumers_halted": halted_list,
                "consumers_skipped": list(emit_result.consumers_skipped),
                "cascade_depth": emit_result.cascade_depth,
            },
        },
    }


async def tree_handler(
    path: str,
    operation: str,
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Handle system/tree operations.

    V4 Two-level capability check:
    1. Handler scope: system/tree with operation (checked by dispatch)
    2. Path scope: actual path with get/put

    Args:
        path: The full path (including system/tree prefix).
        operation: The operation (get, put, snapshot, diff, merge, extract, create, destroy).
        params: Operation parameters.
        ctx: Handler context.

    Returns:
        Response dict with status and result.
    """
    # Extract params data (params is a full entity per spec §3.4)
    params_data = params.get("data", params) if isinstance(params, dict) else {}

    # §3.3 (0.8.2.24 N6) — AT THE HANDLER ENTRY, for every operation, and the
    # placement is the finding.
    #
    # None of `system/tree`'s eight operations REQUIRES a resource, so all
    # eight are governed by N6's resource-optional row: an absent `resource`
    # takes the operation's own absent-case behaviour; a `resource` PRESENT
    # whose effective list is empty MUST be refused `400 path_required` and
    # MUST NOT be served that behaviour.
    #
    # ⛔ The first cut of this put a guard in `_handle_get`, `_handle_put` and
    # `_handle_extract` — the three operations that read `ctx.resource_targets`
    # — which is a census keyed on *reads the field*. **Five of the eight do
    # not read it at all**: `snapshot`, `diff`, `merge`, `create` and
    # `destroy` take their path from `params` unconditionally. That is
    # SA-PY-59's class (*"the handler that takes its path from `params` is
    # reached by nothing"*) on the most-dispatched handler in the peer, and it
    # makes the params-only operations the ones where serving the absent-case
    # behaviour is WIDEST: `snapshot`'s default prefix is `""`, the whole
    # tree, and `snapshot` is the row EXTENSION-TREE §8.4 exempts from the
    # path-level check on the argument that it cannot commit to bindings the
    # caller may not see.
    #
    # So the unit is the HANDLER, not the operations that happen to read the
    # field — a guard per reading site shrinks as sites are fixed and can
    # never reach a site that ignores the value.
    emptied = _refuse_an_emptied_resource(
        ctx,
        f"system/tree:{operation} takes its path from the resource target "
        "when one is given",
    )
    if emptied is not None:
        return emptied

    # ⛔ Core -C Amendment 1 (go `tree.Handler.Handle`): a dispatch with no
    # principal that is not the peer's own act has no authority, refused here
    # before any operation reads an absent capability as *unscoped*. The unit
    # is the handler for the reason above: `snapshot`, `create` and `destroy`
    # run no caller-path check that would refuse it on their own.
    if no_authority(ctx):
        return _error_response(
            403, "capability_denied",
            f"no principal: system/tree:{operation} is not the peer's own act "
            "and presents no capability (core -C Amendment 1)",
        )

    if operation == "get":
        return await _handle_get(params_data, ctx)
    elif operation == "put":
        return await _handle_put(params_data, ctx)
    elif operation == "snapshot":
        return await _handle_snapshot(params_data, ctx)
    elif operation == "diff":
        return await _handle_diff(params_data, ctx)
    elif operation == "merge":
        return await _handle_merge(params_data, ctx)
    elif operation == "extract":
        return await _handle_extract(params_data, ctx)
    elif operation == "create":
        return await _handle_create(params_data, ctx)
    elif operation == "destroy":
        return await _handle_destroy(params_data, ctx)
    else:
        return {
            "status": 501,
            "result": {
                "type": "system/protocol/error",
                "data": {
                    "code": "unsupported_operation",
                    "message": f"Tree handler does not support operation: {operation}",
                },
            },
        }


async def _handle_get(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Handle get operation - entity read or listing.

    Per spec §6.3:
    - path without trailing /: return entity at path
    - path with trailing / or empty: return listing
    - mode "hash": return only content hash

    V7 §3.2: the authorization-bearing path SHOULD ride in
    execute.resource.targets (then the dispatch layer's capability check
    covers it). Taking it from params is the sanctioned alternative — but
    then the handler MUST perform its own auth check against that path,
    which the check_caller_permission below does for both sources.

    Args:
        params: Request parameters (mode, limit, offset, path).
        ctx: Handler context with resource_targets.

    Returns:
        Response dict with status and result.
    """
    # V7 §3.2: prefer the resource target; else the path rides in params
    # (sanctioned — the handler-side check below carries the auth obligation).
    if ctx.resource_targets:
        request_path = ctx.resource_targets[0]
    else:
        request_path = params.get("path", "")
    mode = params.get("mode", "entity")
    limit = params.get("limit")
    offset = params.get("offset", 0)
    # A present `mode` outside `"entity" | "hash"` — `""` included — is not a
    # value the field defines, so it is not the default either (post-
    # `0.8.3.41` -A Z6). `400 invalid_params`, as rust reads it (rust `-30-c`
    # §2; A-30c-2 asks arch to say so). It was served as `"entity"`.
    if mode not in ("entity", "hash"):
        return _error_response(
            400, "invalid_params",
            f"get mode {mode!r} is not one of \"entity\" | \"hash\" (§3.9)",
        )

    # §5.4's third ruled consumer (0.8.2.20) — a path that canonicalizes to
    # NEVER_MATCH MUST NOT be resolved against the tree. Structural, so it
    # runs ahead of the authorization check.
    unresolvable = _unresolvable_tree_path(request_path, ctx.local_peer_id)
    if unresolvable is not None:
        return unresolvable

    # §6.7 (0.8.2.20): **not a secondary check.** The dispatch-level check
    # authorizes the request the caller MADE; this one authorizes the path the
    # handler is ABOUT TO TOUCH, and they differ whenever any part of the
    # subject is derived after dispatch. The earlier characterization of this
    # line as defense-in-depth rested on the premise that the dispatch-level
    # check handles the primary resource check — F68 is the case where that
    # premise is false, and the characterization is WITHDRAWN at §6.3, §6.7,
    # §9.1 and the §8 layer table. It is also why this runs on a **read**: the
    # rule was scoped to writes and the measured harm was a `get`.
    if not ctx.check_caller_permission("get", request_path):
        return {
            "status": 403,
            "result": {
                "type": "system/protocol/error",
                "data": {
                    "code": "capability_denied",
                    "message": f"Capability doesn't grant get on path: {request_path}",
                },
            },
        }

    # Trailing slash or empty = listing
    if request_path.endswith("/") or request_path == "":
        return _handle_tree_listing(request_path, ctx, limit, offset)

    # Get by path
    full_uri = ctx.emit_pathway.entity_tree.normalize_uri(request_path)
    content_hash = ctx.emit_pathway.entity_tree.get(full_uri)

    if content_hash is None:
        return {
            "status": 404,
            "result": {
                "type": "system/protocol/error",
                "data": {
                    "code": "not_found",
                    "message": f"Not found: {request_path}",
                },
            },
        }

    # Mode "hash" = the bound hash as a `system/hash`, whose `data` IS the
    # CBOR byte string (`ENTITY-NATIVE-TYPE-SYSTEM` §4.5; `-41-B` R28). This
    # was `{"hash": …}`, a map, which is not that type; go answered
    # `{"content_hash": …}` and rust the bstr (go `-01-b`, R28-a). Our own
    # HTTP leaf route (`_handle_tree_entity`) already served the bstr.
    if mode == "hash":
        return {"status": 200, "result": _hash_result(content_hash)}

    # Mode "entity" = return full entity
    entity = ctx.emit_pathway.content_store.get(content_hash)
    if entity is None:
        return {
            "status": 404,
            "result": {
                "type": "system/protocol/error",
                "data": {
                    "code": "entity_missing",
                    "message": f"Entity missing from content store: {hash_to_display(content_hash)}",
                },
            },
        }

    return {
        "status": 200,
        "result": entity.to_dict(),
    }


def _handle_tree_listing(
    path: str,
    ctx: HandlerContext,
    limit: int | None,
    offset: int,
) -> dict[str, Any]:
    """Handle tree listing for paths ending with / or empty.

    Args:
        path: The prefix path (ends with / or empty).
        ctx: Handler context.
        limit: Maximum entries to return.
        offset: Skip this many entries.

    Returns:
        Response dict with tree/listing entity.
    """
    prefix = ctx.emit_pathway.entity_tree.normalize_uri(path)
    uris = ctx.emit_pathway.entity_tree.list_prefix(prefix)

    # Build entries: extract child names and their info
    entries: dict[str, dict[str, Any]] = {}
    seen_prefixes: set[str] = set()

    for uri in uris:
        # Get the part after the prefix
        suffix = uri[len(prefix):]
        if not suffix:
            continue

        # Get immediate child name (first path segment)
        parts = suffix.split("/")
        child_name = parts[0]

        if child_name in seen_prefixes:
            continue
        seen_prefixes.add(child_name)

        # Check if this is a direct entity or a subtree
        child_uri = prefix + child_name
        content_hash = ctx.emit_pathway.entity_tree.get(child_uri)
        has_children = len(parts) > 1 or any(
            u.startswith(child_uri + "/") for u in uris
        )

        entries[child_name] = {
            "hash": content_hash,  # bytes or None for wire format
            "has_children": has_children,
        }

    # ⛔ **A listing filter on `system/deletion-marker` stood here, and it is
    # GONE** (core `-E` E3: the live tree is type-blind). It omitted a
    # marker-bound child, so `get` and `list` disagreed about one path, a
    # deleted path kept a live entry forever, and the writer and a remote saw
    # one delete two ways. Its citations named nothing about markers. A marker
    # put at a path is an ordinary binding, listed like any other; live
    # deletion is `put(path, null)` (§6.3). Markers mean *deleted* only inside
    # version tries (`revision.py`), where a merge reads them.

    # §6.3's listing filter — every entry checked individually against the
    # CALLER's capability, and the check runs BEFORE `count` is taken and
    # before the page is cut. Both of those orderings are their own MUST:
    # a `count` over the unfiltered set leaks the hidden entries' existence
    # once their names are gone, and paginating first hands the caller a
    # short page whose missing rows are exactly the hidden ones.
    for child_name in list(entries.keys()):
        if not caller_can_read(ctx, path, child_name):
            del entries[child_name]

    # Apply offset and limit
    sorted_entries = sorted(entries.items())
    total_count = len(sorted_entries)

    if offset > 0:
        sorted_entries = sorted_entries[offset:]
    if limit is not None:
        sorted_entries = sorted_entries[:limit]

    paginated_entries = dict(sorted_entries)

    result = {
        "type": "system/tree/listing",
        "data": {
            "path": path,
            "entries": paginated_entries,
            "count": total_count,
            "offset": offset,
        },
    }
    return {"status": 200, "result": result}


def _admit_put_entity(
    entity_data: Any,
) -> tuple[Entity | None, dict[str, Any] | None]:
    """`tree:put`'s admission ladder — a check on the REQUEST ALONE.

    Returns ``(entity, None)`` on admission, ``(None, error_response)``
    otherwise. ⭐ **It reads no tree state, and that is the property that
    places it**: arch's F200 puts admission ahead of every precondition, and
    *ahead of* is only meaningful because there is nothing here for the
    receiver's state to inform. Extracted so the order is visible at the one
    call site rather than implied by where a block happens to sit.

    §1.8 strict entity fidelity: `put` is a WIRE-RECEIPT path, so a carried
    `content_hash` is validated and then trusted verbatim — never recomputed.
    `Entity.from_dict` drops it and re-derives on demand under this peer's
    HOME format, which is invisible while author and receiver share a format
    (the recompute coincides) and silently rewrites the reference the moment
    they do not: a SHA-384-authored entity read back as a SHA-256 hash, so no
    holder of the authored reference can resolve it (ENC-ROUNDTRIP-FORMAT-1,
    V7 §1.8 / v7.69 §4.5a). Validation is format-aware — it reads the claimed
    hash's own leading format byte, not our default.

    ENTITY-CORE-PROTOCOL 0.8.2.11 §6.3 — admission is TWO ORDERED STEPS, and
    the order is a data dependency rather than a convention: step 2's inputs
    are exactly what step 1 establishes, because you cannot compare a carried
    `content_hash` against `content_hash({type, data})` until you know there
    IS a content_hash, a type and a data. So a submission that is BOTH
    malformed and mis-hashed is step 1's and answers `invalid_request` — the
    caller reading *"your hash is wrong"* when the fix is *"your entity is not
    an entity"* is the failure this ordering prevents, and no vector carrying
    a single fault can discriminate it (each row's own input reaches its own
    branch either way).
    """
    # STEP 1a — shape.
    structural_error = validate_entity_structure(entity_data)
    if structural_error is not None:
        return None, _error_response(
            400, "invalid_request", f"entity does not decode: {structural_error}"
        )

    # STEP 1b — the carried hash is a well-formed `system/hash` this peer can
    # verify. Two codes: `invalid_request` for a value that never was a hash,
    # `unsupported_content_hash_format` for one that is a hash in a format we
    # do not implement (Appendix A v4.5's fourth row, restated from §4.7 row 5).
    #
    # There is NO authoring arm. `put` is a receipt path: an absent
    # `content_hash` is a required field's absence and refuses at row 1. This
    # peer used to fall through to `Entity.from_dict` and mint one, which is
    # supplying an authorship the protocol assigns to the submitter — and it
    # was invisible here because our own SDK stripped the hash, so the two
    # defects compensated inside one tree and the round-trip looked perfect.
    hash_error = validate_carried_content_hash(entity_data)
    if hash_error is not None:
        return None, _error_response(400, hash_error[0], hash_error[1])

    # STEP 2 — the carried hash is the entity's hash.
    #
    # `HashFormatError` is NOT caught here, and that is deliberate rather than
    # an omission: step 1b has already established the hash parses, so an arm
    # for it would be unreachable — a second path to one wire answer that no
    # mutation of step 1b could redden. A mutation that unarms step 1b now
    # reddens the `invalid_request` rows instead of being absorbed.
    try:
        validate_entity_hash(entity_data)
    except HashValidationError as exc:
        return None, _error_response(
            400, "hash_mismatch",
            f"entity content_hash does not match its {{type, data}}: {exc}",
        )
    entity, _ = Entity.from_wire_dict(entity_data)
    return entity, None


def _keep_and_converge(
    ctx: HandlerContext,
    did_bind_at: list[tuple[str, bytes]],
    carried_included: Any,
) -> None:
    """The keeper and then §6.3's arrival convergence, for one tree write.

    ⭐ **THE KEEPER ON THE SYNC PATH** — companion items 22, 34 and 42
    `[MUST]`: *"no reader sees a synced statement before its entitled signers'
    signatures are kept."*

    ⛔ **Without it a correctly signed statement arriving over the wire counts
    for nothing, silently.** A signature's home is another peer's namespace
    (`/{signer}/system/signature/{target}`), which item 22 refuses to widen a
    sync surface into, so a carried signature stays content-store-only — and
    `signed_by_signer` reads this request's `included` and then the
    **pointer**. The next reader carries nothing and finds nothing, so an
    arriving `quorum-update` binds, verifies for nobody, and the quorum never
    rotates. A silence, not a refusal, which is why no row saw it.

    ⭐⭐ **THEN THE CONVERGENCE POINT** — IDENTITY §6.3's *"regardless of
    source"*, which at this seat covered the local create and the invoked
    operation and **not the arrival phase 2a is written for** (`SA-PY-114`).
    An arriving cert, publish or lifecycle event bound and nothing judged it:
    no verification, no unbind, no seeding, no handle move.

    ⚠ **The convergence runs AFTER the keeper, and that is not a style
    choice.** The keeper is what puts a carried signature at the §3.5 pointer
    the verifier reads; converging first refuses every correctly signed
    arrival and then unbinds it.

    ⚠ **Called once per write, over its WHOLE bind set** — item 42's *"the
    order in which one write binds its bindings MUST NOT change what is
    kept"*, which repair set §7.2 extends to what is judged. Never from inside
    a bind loop. **There must be no `await` between a write's last binding and
    this call**, or a reader can interleave and the property is gone;
    `test_the_merge_keeper_runs_with_no_suspension_point_before_it` holds that.

    ⭐ **Two callers, because `put` is an arrival too** — repair set §7.3
    (R-5). §6.3's *"regardless of source"* names sync, local create, L0 and
    `envelope.included`; `merge` was built and `put` was not, so a cert
    written remotely at a cert path stayed bound however it was signed. The
    reason it is a MUST and not a nicety: **an operation that is not judged is
    a bypass of the one that is**, and §6.3's own reason for phase 2a is that
    `enumerate_live_*` reads the index, not a verdict.
    """
    from entity_handlers.identity import converge_arriving_attestations

    keep_arriving_signatures(
        ctx, [h for _uri, h in did_bind_at], included=carried_included,
    )
    converge_arriving_attestations(ctx, did_bind_at)


async def _handle_put(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Handle put operation - store entity or remove binding.

    Per spec §6.3:
    - entity present: store entity and bind path
    - entity absent/null: remove binding at path

    V7 §3.2: the authorization-bearing path SHOULD ride in
    execute.resource.targets (then the dispatch layer's capability check
    covers it). Taking it from params is the sanctioned alternative — but
    then the handler MUST perform its own auth check against that path,
    which the check_caller_permission below does for both sources.

    Args:
        params: Request parameters (entity, path).
        ctx: Handler context with resource_targets.

    Returns:
        Response dict with status and result.
    """
    # V7 §3.2: prefer the resource target; else the path rides in params
    # (sanctioned — the handler-side check below carries the auth obligation).
    #
    # ⛔ **`put` writes at its resource, so §3.3's cardinality binds it**: more
    # than one effective target is `ambiguous_resource` and a pattern is
    # `malformed_resource`. This read `resource_targets[0]`, so two targets
    # wrote the first and `…/card/*` bound a literal pattern key, `200` both
    # times (go `-28-a`, K-27a-2's `core_effective_put_*` rows). An absent
    # `resource` is `None` here and still falls to `params`; a present one
    # emptied by `exclude` was refused in `handle`, above every operation.
    if ctx.resource_targets is not None:
        resolved, refusal = _require_single_resource_target(
            ctx, "system/tree:put requires one concrete resource target (the path it writes)",
        )
        if refusal is not None:
            return refusal
        request_path = resolved or ""
    else:
        request_path = params.get("path", "")
    entity_data = params.get("entity")
    # The key's PRESENCE decides whether the put is conditional (post-`0.8.3.41`
    # -A Z2, §3.9): a present null is CAS-create, never absent (§1.3).
    cas_present = "expected_hash" in params
    expected_hash = params.get("expected_hash")

    # V7 §1.4 / v7.72 §9.5a CORE-TREE-PATH-FLEX-1: reject control characters
    # (NUL, C0 range, DEL) in the write path before any binding. Form-agnostic
    # char scan — runs ahead of the auth check so a malformed path fails
    # structurally with 400 invalid_path rather than leaking an authz verdict.
    path_char_error = validate_path_chars(request_path)
    if path_char_error is not None:
        return _error_response(400, "invalid_path", f"invalid path: {path_char_error}")

    # §5.4's third ruled consumer (0.8.2.20) — a path that canonicalizes to
    # NEVER_MATCH MUST NOT be **stored** or used as a storage key. Same
    # placement and the same reason as the char scan directly above.
    unresolvable = _unresolvable_tree_path(request_path, ctx.local_peer_id)
    if unresolvable is not None:
        return unresolvable

    # §6.7 (0.8.2.20): not a secondary check — see `_handle_tree_get`.
    if not ctx.check_caller_permission("put", request_path):
        return {
            "status": 403,
            "result": {
                "type": "system/protocol/error",
                "data": {
                    "code": "capability_denied",
                    "message": f"Capability doesn't grant put on path: {request_path}",
                },
            },
        }

    full_uri = ctx.emit_pathway.entity_tree.normalize_uri(request_path)

    # ⭐ **THE WHOLE ORDER IS NOW NAMED, AND THIS IS IT** — core D DRAFT 3
    # item 2 `[MUST]` (0.8.3.31): *"Once §5.2's order has admitted the request,
    # `put` checks in this order: the path check (§5.4), then, for a write,
    # `put` admission (structure, then hash), then the `expected_hash`
    # precondition (§3.9), then, for a removal, whether a binding is at the
    # path."* Which is the order above and below, unchanged — the build of
    # D DRAFT 3 at this seat is a read, not a move.
    #
    # ⛔ **A tampered entity used to answer `409 hash_mismatch`** when the
    # caller also lost the CAS race, and the two share the token: the caller
    # was told *retry, you lost a race* about a submission that was never
    # admissible and will fail identically on every retry. Admission is a
    # question about the **request alone** — it needs no tree state at all.
    #
    # ⚠ **The path check stays ABOVE this, and that is RULED now rather than
    # held.** DRAFT 2's *"After admission"* was read as admission-first;
    # arch's `A-G-02f-1` / `PY-42` settled it the other way and **withdrew the
    # F200 ruling** that had said otherwise, which go had followed and has
    # since moved back. ⚠ **The reason is not the leak we argued.** We said a
    # caller refused at the path could learn whether `P` is bound; arch:
    # *"py's reachability argument is not the reason — a caller refused at the
    # path has already passed dispatch scope, so a `400` tells it nothing it
    # lacked. The reason is the order"*: §5.2 runs every authority step before
    # the handler judges `params.data`, the path check is the handler's
    # authority step (§6.3, *not a secondary check*), and it reads no part of
    # `entity`. **Right answer, wrong property** — worth keeping, because a
    # position defended on something the rule does not turn on lasts only
    # while the two coincide.
    #
    # Guarded on a write: a removal carries no entity, and a removal's own
    # 404 keeps its place after `expected_hash` for the reason stated below.
    entity: Entity | None = None
    if entity_data is not None:
        entity, admission_error = _admit_put_entity(entity_data)
        if admission_error is not None:
            return admission_error
        # H-5 rule 4 (§3.4.1a): a tracking config whose prefix does not end
        # with `/` is refused where it is configured — here, since tracking
        # is configured by `put`. It used to be stored, and the tracker then
        # ignored it, so the caller saw a 200 for a prefix nothing tracked.
        if entity.type == TRACKING_CONFIG_TYPE:
            tc_prefix = entity.data.get("prefix") if isinstance(entity.data, dict) else None
            if not isinstance(tc_prefix, str) or not tc_prefix.endswith("/"):
                return _error_response(
                    400, "invalid_params",
                    "a tracking config's prefix must end with '/' (use '/' "
                    f"for the universal tree); got {tc_prefix!r}",
                )

    # CAS check (§3.9 as post-`0.8.3.41` -A Z2 states it). The key's presence
    # decides: ABSENT → unconditional; `ZERO_HASH` or null → CAS-create; any
    # other well-formed `system/hash` → CAS-replace; anything else → 400.
    #
    # ⛔ **A present null was read as absent, so it overwrote** (go `-29-c`
    # Z-c: `200`, the binding moved). It is the input the normative mirror
    # recipe sends on every created event — a `select` that misses yields
    # null (EXTENSION-CONTINUATION §2.2) — so the recipe's bootstrap was the
    # lost update CAS-create exists to prevent. And `h''`, `h'00'` and
    # `0x00‖0x00×31` were CAS-create here (zeros of any length), `409` or
    # `400` elsewhere (Z-d): one sentinel, one spelling (Z1).
    if cas_present:
        if expected_hash is None or is_zero_hash(expected_hash):
            cas_create = True
        else:
            cas_create = False
            # Judged as §4.11 judges a hash, malformed wins: one that does
            # not decode or has the wrong width is `params.data`'s fault,
            # `400 invalid_params` (§5.2); a format this peer does not run is
            # `400 unsupported_content_hash_format`, whatever its length.
            if not isinstance(expected_hash, (bytes, bytearray)):
                return _error_response(
                    400, "invalid_params",
                    f"expected_hash is {type(expected_hash).__name__}, not a "
                    "system/hash (§3.9)",
                )
            try:
                validate_hash(bytes(expected_hash))
            except UnsupportedContentHashFormatError as exc:
                return _error_response(400, "unsupported_content_hash_format", str(exc))
            except ValueError as exc:
                return _error_response(
                    400, "invalid_params",
                    f"expected_hash is not a well-formed system/hash (§3.9): {exc}",
                )
            expected_hash = bytes(expected_hash)
        current_hash = ctx.emit_pathway.entity_tree.get(full_uri)
        if cas_create:
            # CAS-create: succeed only if the path is unbound (§3.9).
            if current_hash is not None:
                return _error_response(
                    409,
                    "hash_mismatch",
                    f"CAS-create expected path unbound, but {request_path} is bound",
                )
        elif current_hash != expected_hash:
            # CAS-replace: a known prior hash gates the replace (differs or
            # unbound → 409).
            return _error_response(
                409,
                "hash_mismatch",
                f"expected_hash does not match current binding at {request_path}",
            )

    # Remove binding if entity is null/absent.
    #
    # Through the emit pathway, not `entity_tree.remove` — an unbind is a
    # tree-root change like any other, and a raw tree mutation emits no
    # ChangeEvent, so every consumer of the cascade misses it: subscribers
    # never learn the path was unbound, and the published-root republisher
    # (PROPOSAL-PEER-MANIFEST §4, "on every tree-root change") keeps
    # advertising a root that still commits to the deleted binding.
    if entity_data is None:
        # ⚠ **The `GrowOnlyError` arm that stood here is gone with the
        # reservation** (post-`0.8.3.30` C items 1 and 6): no path in this
        # tree is grow-only, so an unbind raises nothing and `403
        # permission_denied` has no condition to answer here. The caller's
        # authority over the path is the only bound, and it is checked above.
        #
        # ⛔ **A removal answers for the binding it names** — post-`0.8.3.30`
        # D item 2, F191. This answered `200 {removed: true}` whether or not
        # anything was there, which says the caller's operation happened when
        # it did not. §3.3's table is the complete set of statuses and has no
        # success code for *nothing was there*; `404 not_found` is the domain
        # outcome its own row describes (*"the requested entity, binding or
        # hash is absent"*), and it is what `get` answers for the same path.
        #
        # ⭐ **The order is the part worth stating, and D DRAFT 3 now states
        # it.** DRAFT 1's item 2 put the `expected_hash` precondition before
        # the path check; this peer checked the path first, the reference
        # implementation did too, and DRAFT 2 then ruled the path check first
        # *"for a write as for a removal"* — DRAFT 3 keeps that and places
        # admission between them. The leak argument we routed (a caller that
        # may NOT write `P` sends the zero hash and tells a bound path from an
        # unbound one by `409` versus `403`) is **not** the reason arch gave;
        # see the note at the admission block above.
        #
        # So `expected_hash` has already run: a non-zero hash on an unbound
        # path answered `409 hash_mismatch` and the zero hash on a bound one
        # answered `409` too, which is why *"the zero hash never removes
        # anything."*
        if ctx.emit_pathway.entity_tree.get(full_uri) is None:
            return _error_response(
                404, "not_found",
                f"no binding at {request_path}, so the removal removed "
                f"nothing and the tree is unchanged (§6.3)",
            )
        # ⛔ **A halted removal is a 207, as a halted write is** (go `-17-c`
        # G-17c-3, arch S-17c-2). The unbind is the commit; a consumer is a
        # step after it. This discarded the result and answered `200
        # removed: true` over a halt, claiming every consumer ran.
        removal = ctx.emit_pathway.delete(
            full_uri, EmitContext.from_handler_context(ctx, "put")
        )
        if removal.status == 207:
            return _cascade_halt_response(removal)
        # post-0.8.4 `-M` M4 (§6.3 *`put`'s result*): the hash bound at the
        # path after the `put`, which after a removal is `ZERO_HASH` (§1.2) —
        # the value a following CAS-create names in `expected_hash` (§3.9).
        # This answered `system/tree/put-result {path, removed: true}`, a type
        # no document defines (go G-09e-5, PUT-RESULT-2).
        return {"status": 200, "result": _hash_result(ZERO_HASH)}

    # Store the entity admitted above. `entity` is non-None on this branch —
    # the removal arm returned, and admission either produced it or returned
    # its own refusal.
    assert entity is not None
    emit_ctx = EmitContext.from_handler_context(ctx, "put")

    # ⛔ **A `tree:put` under `system/signature/` is an ORDINARY write.**
    #
    # This is where the whole slot model used to sit: a path-keyed detour that
    # refused a write unless the entity was a `system/signature` whose
    # `target` was `t` and whose `signer` derived `p` and which verified and
    # whose slot was not already held — every refusal `400
    # signature_path_conflict` (D-17). Post-`0.8.3.30` C removes it, item by
    # item: `signature_path_conflict` raises on no condition (item 6), nothing
    # is permanent at a pointer (item 1), and *"what sits there is governed
    # like any other path: a peer decides what its own tree holds, and a write
    # by another party is a write under the capability it was granted."*
    #
    # ⚠ **The three drafts that tried to fix what a pointer may hold are what
    # justifies deleting rather than tightening.** Each closed one free field
    # and the next review found another, because the predicate was defending a
    # permanence rule that should not exist. With no comparison at all, a
    # relabel at B's pointer simply *is* B's signature over H — F173 has
    # nothing left to act on — and a reader that finds junk there treats it as
    # *not found here* and looks further.
    #
    # The one way a party other than the peer stores a signature is
    # `system/signature:keep`, which verifies before it stores (§6.2). A peer
    # SHOULD NOT grant tree write under any `system/signature/` path, its own
    # handlers included — and that is a grant-issuance rule, not a check here.

    emit_result = ctx.emit_pathway.emit(full_uri, entity, emit_ctx)

    if emit_result.status >= 500:
        return _error_response(
            # C-1 (arch §4, relayed by go `-06-c` §1): the ask we filed is
            # ruled, and it moved the **status** as well as the code —
            # **`409 cascade_depth_exceeded`**, not a 503.
            #
            # That is the right class and it is worth saying why: a 503 says
            # *try again later*, and a cascade that recursed past the bound
            # will do it again on every retry. 409 says the request conflicts
            # with the receiver's state, which is what a depth limit is.
            #
            # X-10's note is kept as the record of how the gap was found:
            # `cascade_depth_exceeded` was in no spec code set and
            # `EXTENSION-TREE` defined no 503 row at all, so there was no
            # extension-owned spelling to use and we emitted the default and
            # routed the ask instead of inventing one.
            409, "cascade_depth_exceeded",
            "Write refused: cascade depth limit exceeded",
        )

    if emit_result.status == 207:
        return _cascade_halt_response(emit_result)

    # ⭐ **R-5: a remote `put` IS an arrival** — repair set §7.3, ruled from
    # §6.3's *"regardless of source"*. This seat built the merge half and left
    # this one, and filed it as `SA-PY-114`'s residue (*"the same shape"*)
    # rather than as a split over the text; arch read it at source and said so:
    # *"this was never a split over the text; two seats had not built it yet."*
    #
    # ⛔ **Unbuilt, it is a bypass of the operation that is judged.** An
    # unverifiable cert written at a cert path by `put` stayed bound here while
    # the same cert arriving by `merge` was unbound — and `enumerate_live_*`
    # reads the index, not a verdict, so that binding is what every later
    # reader counts.
    #
    # ⚠ **A local write never reaches here.** IDENTITY's own operations emit
    # through the pathway under their own grant, a bootstrap uses
    # `EmitContext.bootstrap()`, and an L0 write is this peer's operator —
    # none of them is a `system/tree:put`. So *"the writer's handler_pattern"*
    # stays this seat's local-write marker and item 52's *keep the binding* is
    # untouched.
    #
    # ⚠ **No tree condition here, unlike `merge`'s.** `put` writes through the
    # emit pathway and so only ever writes the default tree — the registry
    # trees `merge` can target are reached by `target_tree`, which `put` has
    # no parameter for. The keeper's *"default tree only"* guard is therefore
    # already satisfied rather than omitted.
    _keep_and_converge(
        ctx, [(full_uri, bytes(emit_result.hash))],
        _put_carried_included(params, ctx),
    )

    # post-0.8.4 `-M` M4 (§6.3 *`put`'s result* `[MUST]`): a `system/hash`
    # whose `data` is the hash now bound — the written entity's
    # `content_hash`, byte string, never a map that carries it — so it is the
    # `expected_hash` a following CAS-replace names (§3.9). This answered
    # `system/tree/put-result {path, hash, uri}`, a map under a type no
    # document defines (go G-09e-5, PUT-RESULT-1).
    return {"status": 200, "result": _hash_result(emit_result.hash)}


def _put_carried_included(params: dict[str, Any], ctx: HandlerContext) -> Any:
    """What a `put` carries: the envelope's `included`, or a params copy.

    The wire shape puts `included` on the envelope and the dispatcher exposes
    it as `ctx.included`; a direct handler call has no envelope, so both are
    consulted — the same two sources `entity_handlers.identity`'s
    `_carried_included` reads, for the same reason.
    """
    carried = params.get("included")
    if carried is None:
        carried = getattr(ctx, "included", None)
    return carried


# =============================================================================
# Tree Extension Operations (EXTENSION-TREE.md v3.0)
# =============================================================================


def _get_tree(ctx: HandlerContext, tree_id: str | None) -> EntityTree | None:
    """Get tree by ID, defaulting to default tree.

    Args:
        ctx: Handler context with tree registry.
        tree_id: Tree ID to look up, or None for default tree.

    Returns:
        The EntityTree if found, None if tree_id specified but not found.
    """
    # Only ABSENT names the default tree: a present `""` is a value (post-
    # `0.8.3.41` -A Z6), and no tree is registered under it.
    if tree_id is None:
        return ctx.emit_pathway.entity_tree
    if ctx.tree_registry and tree_id:
        return ctx.tree_registry.get(tree_id)
    return None


async def _handle_snapshot(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Handle snapshot operation - capture tree state.

    Per EXTENSION-TREE.md §3:
    - Captures tree bindings as content-addressable entity
    - Same bindings produce same snapshot (deterministic)
    - Non-empty prefix must end with /

    Args:
        params: Request parameters (prefix, tree_id).
        ctx: Handler context.

    Returns:
        Response dict with snapshot entity.
    """
    prefix = params.get("prefix", "")
    tree_id = params.get("tree_id")

    # Validate prefix format
    if prefix and not prefix.endswith("/"):
        return _error_response(400, "invalid_prefix", "Non-empty prefix must end with /")

    # Get the target tree
    tree = _get_tree(ctx, tree_id)
    if tree is None:
        return _error_response(404, "tree_not_found", f"Tree not found: {tree_id}")

    # Check get permission on prefix
    if not ctx.check_caller_permission("get", prefix):
        return _error_response(403, "capability_denied", f"Capability doesn't grant get on prefix: {prefix}")

    # Build bindings with relative paths
    full_prefix = tree.normalize_uri(prefix)
    bindings: dict[str, bytes] = {}

    for uri in tree.list_prefix(full_prefix):
        h = tree.get(uri)
        if h:
            # Extract relative path
            relative = uri[len(full_prefix):]
            # §6.3's per-entry filter, and `EXTENSION-TREE` §8.4's row
            # *"snapshot — captures only bindings visible through the
            # filter."* This is the row neither sibling closed, and it is the
            # one that subsumes the other two: §11 exempts `diff` from path
            # checks outright, so a root committing to an excluded binding
            # makes the filtered listing and the filtered extract both
            # reachable around via an operation that needs no authority. The
            # trie nodes also ride out in `envelope_included` below, so an
            # unfiltered root is a *delivered* key, not merely a committed one.
            if not caller_can_read(ctx, prefix, relative):
                continue
            bindings[relative] = h

    # Build content-addressed trie per EXTENSION-TREE v3.2 §3
    from entity_core.storage.trie import IncompleteWalk, build_trie

    sorted_bindings = sorted(bindings.items())
    trie_root = build_trie(sorted_bindings, ctx.emit_pathway.content_store)

    # Per I3: snapshot is pure content — no prefix field.
    # Prefix is operational context provided by the consumer.
    snapshot = Entity(
        type="system/tree/snapshot",
        data={"root": trie_root},
    )

    # Include trie nodes so callers can traverse without extra round-trips.
    # v3.6 F4-cycle wire-shape pattern: result carries the snapshot entity
    # directly; trie nodes ride in the outer wire envelope's `included`
    # map via the `envelope_included` opt-in hoist (peer.py drains it at
    # send time). This matches the cross-impl wire convention Go's
    # validate-peer expects — decoding result.data as snapshot shape
    # rather than peeling a system/envelope wrapper off first.
    #
    # The nodes are PRESENTED, so the walk is the strict one (§3.8 R1): a
    # node of the root just built that does not resolve is `502
    # incomplete_walk`, never a shorter bundle.
    included: dict[bytes, dict[str, Any]] = {}
    try:
        _collect_trie_entities(ctx.emit_pathway.content_store, trie_root, included)
    except IncompleteWalk as walk:
        return _incomplete_walk_response(walk, trie_root, snapshot.compute_hash())

    return {
        "status": 200,
        "result": snapshot.to_dict(),
        "envelope_included": included,
    }


def _collect_trie_entities(
    content_store: Any,
    node_hash: bytes,
    collected: dict[bytes, dict[str, Any]],
    declared_by: bytes | None = None,
    leaves: dict[bytes, bytes] | None = None,
) -> None:
    """Recursively collect trie node entities for extract envelope.

    ``leaves``, when given, records each bucket leaf's declaring node, so a
    leaf that does not resolve can name its R3 cut point.

    Per TREE §6.2: extract envelope MUST include all reachable trie nodes
    so the receiver can walk the trie to resolve bindings. v4.0 walks the
    ``{map, data}`` shape — buckets terminate (their tuples reference
    leaf data entities, not child nodes); only ``Link`` entries (33-byte
    sub-node hashes encoded as CBOR byte strings) recurse.

    §3.8 R1: a declared node that does not resolve — absent, or not a trie
    node — raises :class:`IncompleteWalk`. It returned early here, which
    shipped an envelope missing a subtree of its own root, and §6.2's
    *"walking the returned root MUST NOT reach an entity outside
    `included`"* is exactly what that broke.
    """
    from entity_core.storage.trie import TRIE_NODE_TYPE, IncompleteWalk

    if node_hash in collected:
        return
    ent = content_store.get(node_hash)
    if ent is None or ent.type != TRIE_NODE_TYPE:
        raise IncompleteWalk(node_hash, declared_by)
    collected[node_hash] = ent.to_dict()
    # v4.0 node shape: data is a dense array of Entry (Bucket | Link).
    # Bucket = list[[key, value_hash]] — terminates here; Link = 33-byte
    # sub-node hash — recurse.
    for entry in ent.data.get("data", []):
        if isinstance(entry, (bytes, bytearray)):
            _collect_trie_entities(content_store, bytes(entry), collected, node_hash, leaves)
        elif leaves is not None:
            for pair in entry:
                leaves.setdefault(bytes(pair[1]), node_hash)


# ---------------------------------------------------------------------------
# Admission of a hash the request names (core -L; A-67 DRAFT 3 + Amendment 1)
# ---------------------------------------------------------------------------
#
# Core -L L1-L3 (entity-core-protocol
# PROPOSAL-POST-0.8.3.33-L-A-HASH-THE-CALLER-NAMES-IS-AUTHORITY-TO-NOTHING;
# its TREE instances are entity-system-architecture
# PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ
# §1, §3, §12.3, §13.1): an entity a handler reaches by a hash the request
# names is admitted only when the caller SUPPLIED it in this operation, or may
# already READ it from an anchor the request names. Holding is never
# admission, and an inadmissible hash answers exactly as a hash not held.
#
# "Readable" is `ctx.caller_may_get(path)`: a `system/tree:get` of the path by
# this caller, under `system/tree`'s serve bound. The peer's own act (core -C
# Amendment 1: no capability AND the dispatch marked `PEER`) reads the store
# directly. `_common.at_a_callers_request` is the one test; a local copy here
# read *"is there a `grants` list"*, so absent and undecodable were both ours.


def _is_prefix(prefix: Any) -> bool:
    return isinstance(prefix, str) and (prefix == "" or prefix.endswith("/"))


class _CarriedNodes:
    """The peer's own act: the store, then the request's view (S-10)."""

    def __init__(self, ctx: HandlerContext) -> None:
        self._ctx = ctx

    def get(self, h: bytes) -> Any:
        return self._ctx.resolve_carried(h)


class _AdmittedNodes:
    """The node source a walk reads under a caller capability (-L Am. 3 item 5).

    A node resolves only if it was SUPPLIED in this operation (``staged``,
    then the request's ``included``, both matched on the hash this peer
    computes) or is READABLE — a node of a trie the caller reads at an anchor
    the request names, built lazily on the first miss. **The store is never a
    source**, so *held for someone else* and *not held* are one code path and
    one answer, at the same step, by construction. Read-only.
    """

    def __init__(
        self,
        ctx: HandlerContext,
        *,
        staged: dict[bytes, Entity] | None = None,
        lazy: list[Any] | None = None,
    ) -> None:
        self._supplied = [staged or {}, ctx.included]
        self._readable: list[Any] = []
        self._lazy = list(lazy or [])

    def get(self, h: bytes) -> Any:
        from entity_core.handlers.context import supplied_entity

        ent = supplied_entity(h, *self._supplied)
        if ent is not None:
            return ent
        while True:
            for store in self._readable:
                ent = store.get(h)
                if ent is not None:
                    return ent
            if not self._lazy:
                return None
            store = self._lazy.pop(0)()
            if store is not None:
                self._readable.append(store)


def _caller_current_trie(
    ctx: HandlerContext, tree: EntityTree, prefix: str,
) -> tuple[bytes, ContentStore]:
    """The trie ``snapshot`` of ``prefix`` answers this caller now, built into
    a scratch store: every binding under ``prefix`` the caller may ``get``
    (§6.3's per-entry filter, re-rooted as §6.2 re-roots). Its nodes are
    exactly the nodes of a trie the caller reads, so the scratch store IS the
    readable node set. Building into scratch persists nothing: an admission
    question never writes to the peer's store."""
    from entity_core.storage.trie import build_trie

    full_prefix = tree.normalize_uri(prefix)
    bindings: list[tuple[str, bytes]] = []
    for uri in tree.list_prefix(full_prefix):
        h = tree.get(uri)
        relative = uri[len(full_prefix):]
        if h and ctx.caller_may_get(prefix + relative):
            bindings.append((relative, h))
    scratch = ContentStore()
    return build_trie(sorted(bindings), scratch), scratch


class _AnchorTrie:
    """The trie a caller reads now at one prefix the request names, computed
    at most once per operation.

    As a snapshot ANCHOR (A-67 DRAFT 3 Amendment 1 §13.1) the prefix must be
    named and one the caller may ``get`` under; it then admits exactly ONE
    snapshot, the one ``snapshot`` of that prefix answers this caller now.
    A request that names no prefix has no anchor and admits by supplied
    only. As a READABLE source (``as_anchor=False`` — a merge's target,
    whose every binding already passed the caller's ``get``) no
    prefix-level check is asked.
    """

    def __init__(
        self,
        ctx: HandlerContext,
        prefix: str | None,
        *,
        tree: EntityTree | None = None,
        as_anchor: bool = True,
    ) -> None:
        self._ctx = ctx
        self._prefix = prefix
        self._tree = tree if tree is not None else ctx.emit_pathway.entity_tree
        self._as_anchor = as_anchor
        self._done = False
        self._root: bytes | None = None
        self._nodes: ContentStore | None = None

    def _load(self) -> None:
        if self._done:
            return
        self._done = True
        prefix = self._prefix
        if not _is_prefix(prefix):
            return
        if self._as_anchor and not self._ctx.caller_may_get(prefix):
            return
        self._root, self._nodes = _caller_current_trie(self._ctx, self._tree, prefix)

    def current(self, named: bytes) -> Entity | None:
        """The snapshot ``named`` names, if it is the caller's current one."""
        self._load()
        if self._root is None:
            return None
        snapshot = Entity(type="system/tree/snapshot", data={"root": self._root})
        return snapshot if snapshot.compute_hash() == bytes(named) else None

    def readable(self) -> ContentStore | None:
        self._load()
        return self._nodes


class _OwnNodes:
    """The peer's own merge: what it staged, then its store and the view."""

    def __init__(self, ctx: HandlerContext, staged: dict[bytes, Entity]) -> None:
        self._ctx = ctx
        self._staged = staged

    def get(self, h: bytes) -> Any:
        staged = self._staged.get(bytes(h))
        return staged if staged is not None else self._ctx.resolve_carried(h)


def _stage(stage: ContentStore, entity_data: dict[str, Any]) -> tuple[Any, Any]:
    """Stage one supplied entity: ``(its hash, None)`` or ``(None, a 400)``.

    §1.8: a carried ``content_hash`` is validated against ``{type, data}`` —
    the scratch store refuses one that is not its own — and then trusted.
    """
    from entity_core.storage.content_store import ContentHashMismatchError

    try:
        if "content_hash" in entity_data:
            entity, _claimed = Entity.from_wire_dict(entity_data)
        else:
            entity = Entity.from_dict(entity_data)
        return stage.put(entity), None
    except (ContentHashMismatchError, KeyError, TypeError, ValueError) as exc:
        return None, _error_response(
            400, "invalid_params", f"source_envelope entity rejected: {exc}",
        )


def _admit_snapshot(ctx: HandlerContext, named: Any, anchor: _AnchorTrie) -> Entity | None:
    """A snapshot the request names: supplied, or the anchor's current one.

    ``None`` is *not held*, whether the peer holds it or not.
    """
    if not isinstance(named, (bytes, bytearray)):
        return None
    supplied = ctx.resolve_supplied(named)
    if supplied is not None:
        return supplied
    return anchor.current(bytes(named))


def _extract_bindings_from_snapshot(
    snapshot: Entity,
    content_store: Any,
) -> dict[str, bytes]:
    """Extract flat bindings from a snapshot's trie (§3.1: a snapshot is
    ``{root}``; the v3.x flat ``bindings`` form is gone, and with it a road
    that bound hashes no trie node ever declared).

    Args:
        snapshot: A system/tree/snapshot entity (callers check ``root``).
        content_store: Where the walk reads nodes — the store for the peer's
            own act, an admitted-node view under a caller capability.

    Returns:
        Dict mapping relative paths to entity hashes.

    Raises:
        IncompleteWalk: a declared node did not resolve (§3.8 R1).
    """
    from entity_core.storage.trie import collect_all_bindings

    return dict(collect_all_bindings(bytes(snapshot.data["root"]), "", content_store))


def _is_snapshot(entity: Entity) -> bool:
    return entity.type == "system/tree/snapshot" and isinstance(
        entity.data.get("root"), (bytes, bytearray),
    )


async def _handle_diff(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Handle diff operation - compare two snapshots.

    Per EXTENSION-TREE.md §4, under A-67 DRAFT 3 Amendment 1 §13.1: each
    snapshot (and every trie node the diff reads) is supplied in the request
    or is the caller's current snapshot of ``prefix``. §4's *"does not
    require tree access"* stays true of a client diffing entities it holds.

    Args:
        params: Request parameters (base, target hashes, optional prefix).
        ctx: Handler context.

    Returns:
        Response dict with diff entity.
    """
    base_hash = params.get("base")
    target_hash = params.get("target")

    if not base_hash or not target_hash:
        return _error_response(400, "invalid_request", "Both base and target hashes required")

    prefix = params.get("prefix")
    if prefix is not None and not _is_prefix(prefix):
        return _error_response(400, "invalid_prefix", "Non-empty prefix must end with /")

    if (refused := _caller_authority_refusal(ctx, "a tree diff")) is not None:
        return refused
    if _at_a_callers_request(ctx):
        # ⛔ A-67 DRAFT 3 Amendment 1 §13.1, the TREE §4.2 row (core -L
        # L1-L3, Amendment 2 item 3, Amendment 3 item 5). §4.2's *"no
        # path-level authorization"* made any held root a full listing for
        # any caller who named it — a snapshot is a small entity naming a
        # root, and anyone who knows a root can build one. Each snapshot is
        # admitted by SUPPLIED (carried in this request) or as the CURRENT
        # snapshot of `prefix`, which the caller may `get` under. **No
        # version arm:** a non-current snapshot by hash is `404
        # snapshot_not_found`, the same answer as one not held, with and
        # without `prefix` — no peer can tell an old root of this prefix
        # from a root of any other.
        anchor = _AnchorTrie(ctx, prefix)
        base_entity = _admit_snapshot(ctx, base_hash, anchor)
        target_entity = _admit_snapshot(ctx, target_hash, anchor)
        # Every node the diff reads is admitted like a leaf: supplied, or a
        # node of the trie the caller reads at `prefix` now. The store is not
        # a source, so a node held for someone else and a node not held are
        # one miss at one step, and the walk answers both `502
        # incomplete_walk` (§3.8 R1, Amendment 3 item 5).
        nodes: Any = _AdmittedNodes(ctx, lazy=[anchor.readable])
    else:
        # No presented capability: the peer's own act, over what it holds.
        # S-10 rev 8/9: the request's view first-class beside the store.
        base_entity = ctx.resolve_carried(base_hash)
        target_entity = ctx.resolve_carried(target_hash)
        nodes = _CarriedNodes(ctx)

    if base_entity is None:
        return _error_response(404, "snapshot_not_found", "Base snapshot not found")
    if target_entity is None:
        return _error_response(404, "snapshot_not_found", "Target snapshot not found")

    # Verify they are snapshots
    if not _is_snapshot(base_entity):
        return _error_response(400, "invalid_type", "Base is not a snapshot")
    if not _is_snapshot(target_entity):
        return _error_response(400, "invalid_type", "Target is not a snapshot")

    from entity_core.storage.trie import IncompleteWalk

    # §3.8 R1 / §4.3's `null` branches: a node either walk needed that does
    # not resolve is `502 incomplete_walk`, never a shorter diff. A missing
    # root is declared by the snapshot that named it (R3).
    try:
        base_bindings = _extract_bindings_from_snapshot(base_entity, nodes)
    except IncompleteWalk as walk:
        return _incomplete_walk_response(walk, base_entity.data.get("root"), base_hash)
    try:
        target_bindings = _extract_bindings_from_snapshot(target_entity, nodes)
    except IncompleteWalk as walk:
        return _incomplete_walk_response(walk, target_entity.data.get("root"), target_hash)

    # Compute diff
    added: dict[str, bytes] = {}
    removed: dict[str, bytes] = {}
    changed: dict[str, dict[str, bytes]] = {}
    unchanged = 0

    for path, h in target_bindings.items():
        if path not in base_bindings:
            added[path] = h
        elif base_bindings[path] != h:
            changed[path] = {"base_hash": base_bindings[path], "target_hash": h}
        else:
            unchanged += 1

    for path, h in base_bindings.items():
        if path not in target_bindings:
            removed[path] = h

    diff_entity = Entity(
        type="system/tree/diff",
        data={
            "base": base_hash,
            "target": target_hash,
            "added": added,
            "removed": removed,
            "changed": changed,
            "unchanged": unchanged,
        },
    )

    return {
        "status": 200,
        "result": diff_entity.to_dict(),
    }


def _apply_prefix(
    relative_path: str,
    source_prefix: str | None,
    target_prefix: str | None,
) -> str:
    """Apply prefix to a relative path for merge placement.

    Per I3 (EXTENSION-TREE.md §5.4 amended):
    - target_prefix takes priority: place at target_prefix + relative_path
    - source_prefix as fallback: place at source_prefix + relative_path
    - Neither: use relative_path as-is

    Args:
        relative_path: Path relative to snapshot root.
        source_prefix: Where the snapshot content logically resides.
        target_prefix: Where merged bindings should be placed.

    Returns:
        The target path for this binding.
    """
    if target_prefix is not None:
        return target_prefix + relative_path
    if source_prefix is not None:
        return source_prefix + relative_path
    return relative_path


def _not_a(field: str, value: Any, expected: str) -> str:
    """Name what arrived in place of ``expected`` — the upstream step's own
    code, when what arrived is a forwarded error."""
    kind = value.get("type") if isinstance(value, dict) else type(value).__name__
    msg = f"{field} is a {kind!r}, not {expected}"
    if isinstance(value, dict) and kind == "system/protocol/error":
        data = value.get("data") if isinstance(value.get("data"), dict) else {}
        if data.get("code"):
            msg += (
                f" — the upstream step answered {data.get('code')}: "
                f"{data.get('message', '')}"
            )
    return msg


async def _handle_merge(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Handle merge operation - apply snapshot into tree.

    Per EXTENSION-TREE.md §5:
    - Applies snapshot bindings to target tree
    - Supports conflict strategies: no-overwrite, source-wins, target-wins
    - Pre-checks all paths for put permission (atomic)
    - Merge is additive (does not remove paths)

    Under a caller capability (A-67 DRAFT 3 §1/§3, Amendment 1 §13.1): the
    source, every trie node and every leaf it binds are admitted only as
    supplied or readable; a conflict names the bound hash only to a caller
    that may ``get`` it; the envelope is staged, and only the bound set is
    persisted — before the first binding, never on ``dry_run`` or a refusal.

    Args:
        params: Request parameters (source, target_tree, strategy, prefixes, dry_run).
        ctx: Handler context.

    Returns:
        Response dict with merge result.
    """
    source_hash = params.get("source")
    source_envelope = params.get("source_envelope")
    target_tree_id = params.get("target_tree")
    strategy = params.get("strategy", "no-overwrite")
    source_prefix = params.get("source_prefix")
    target_prefix = params.get("target_prefix")
    dry_run = params.get("dry_run", False)

    #: What the write **carries** — the `source_envelope`'s `included`, which
    #: is where a synced statement's signatures ride (item 22). Kept apart from
    #: `did_bind` below, because item 42 turns on exactly that distinction.
    carried_included: Any = None
    #: The envelope's members and root, staged by the hash this peer computed.
    staged: dict[bytes, Entity] = {}

    # If source_envelope is provided, ingest its entities and use root as source.
    # Accepts either a raw envelope or an entity wrapping an envelope
    # (from continuation chains where extract result is wrapped as entity).
    #
    # ⛔ **B-5 (cut B): a typed decode refuses an entity of another type.** A
    # continuation step with no `on_error` forwards an error result
    # (CONTINUATION §3.4), so a refused `tree:extract` reaches merge as a
    # `system/protocol/error`. In `source` it was not a hash, resolved to
    # nothing, and answered `404 snapshot_not_found`; in `source_envelope` it
    # answered `missing root`. Either way the upstream refusal was hidden. go
    # found the same mask (`2dd8606`); the answer is go's, `400 invalid_params`
    # naming what arrived.
    if source_hash is not None and not isinstance(source_hash, (bytes, bytearray)):
        return _error_response(
            400, "invalid_params", _not_a("source", source_hash, "a snapshot hash"),
        )
    if source_envelope is not None:
        if not isinstance(source_envelope, dict):
            return _error_response(
                400, "invalid_params", "source_envelope must be an envelope",
            )
        env_data = source_envelope
        # §5.4: entity-wrapped `{type, data, …}` or raw `{root, included}`.
        # A typed one must BE an envelope.
        if "type" in env_data:
            if env_data.get("type") not in ("system/envelope", "system/protocol/envelope"):
                return _error_response(
                    400, "invalid_params",
                    _not_a("source_envelope", env_data, '"system/protocol/envelope"'),
                )
            env_data = env_data.get("data") or {}
            if not isinstance(env_data, dict):
                return _error_response(
                    400, "invalid_params", "source_envelope data is not an envelope",
                )

        root_entity = env_data.get("root")
        included = env_data.get("included", {})
        carried_included = included

        if root_entity is None:
            return _error_response(400, "invalid_params", "source_envelope missing root")
        # Step 1 before the type, as `put` orders admission: an entity that
        # does not decode is `invalid_request`, and only one that does is
        # judged by what it is.
        root_error = validate_entity_structure(root_entity)
        if root_error is not None:
            return _error_response(
                400,
                "invalid_request",
                f"source_envelope root does not decode: {root_error}",
            )
        # Judged before anything is ingested: a root that is not a snapshot
        # used to be stored, with every `included` member, and then refused.
        if root_entity.get("type") != "system/tree/snapshot":
            root_type = root_entity.get("type")
            return _error_response(
                400, "invalid_params",
                f'source_envelope root is a {root_type!r}, not a "system/tree/snapshot"',
            )

        # ⭐ STAGED, never stored on receipt — A-67 DRAFT 3 Amendment 1 §13.1
        # `[MUST]`: *"supplied bytes are staged for the operation, and the
        # peer persists only what the operation binds and the nodes it
        # computes. `dry_run` and a refused merge persist nothing."* This
        # `cs.put` every member first, `dry_run` included, so any principal
        # could grow the store without bound by asking for a merge it was
        # refused. The stage is a scratch store, so a member the store would
        # refuse (§1.8: a carried `content_hash` that is not its own) is
        # refused here, `400`, before anything is bound — and the merge reads
        # what was supplied keyed by the hash THIS peer computed, never by
        # the map's key.
        #
        # The same structural guard `put` carries, at the second site that
        # decodes a caller-supplied entity. Appendix A has no `merge` row for
        # an undecodable entity, so this is §3.3's generic 400 default.
        stage = ContentStore()
        for entity_data in (included.values() if isinstance(included, dict) else included):
            if isinstance(entity_data, dict):
                member_error = validate_entity_structure(entity_data)
                if member_error is not None:
                    return _error_response(
                        400,
                        "invalid_request",
                        f"source_envelope included entity does not decode: {member_error}",
                    )
                _member, staged_error = _stage(stage, entity_data)
                if staged_error is not None:
                    return staged_error

        source_hash, staged_error = _stage(stage, root_entity)
        if staged_error is not None:
            return staged_error
        staged = dict(stage.iter_all())

    if not source_hash:
        return _error_response(400, "invalid_request", "Source snapshot hash or source_envelope required")

    # Validate strategy
    valid_strategies = ("no-overwrite", "source-wins", "target-wins")
    if strategy not in valid_strategies:
        return _error_response(400, "invalid_strategy", f"Strategy must be one of: {valid_strategies}")

    if (refused := _caller_authority_refusal(ctx, "a tree merge")) is not None:
        return refused
    capped = _at_a_callers_request(ctx)

    # The source snapshot.
    #
    # ⛔ A-67 DRAFT 3 Amendment 1 §13.1, merge `source` (core -L L1-L3): a
    # snapshot named by hash is admitted only if SUPPLIED (the envelope's
    # root, or carried in the request) or as `source_prefix`'s CURRENT
    # snapshot for this caller. *"The result of an extract the principal
    # could run now"* is withdrawn (§12.3), and so is the version arm (§13.1:
    # a merge from a version is REVISION `merge`). Otherwise `404
    # snapshot_not_found`, the answer a snapshot not held gets, at the same
    # step. `from_anchor`: its leaves are bindings this caller reads at
    # `source_prefix` now.
    from_anchor = False
    source_anchor = _AnchorTrie(ctx, source_prefix)
    if staged:
        snapshot = staged.get(bytes(source_hash))
    elif capped:
        snapshot = ctx.resolve_supplied(source_hash)
        if snapshot is None:
            snapshot = source_anchor.current(bytes(source_hash))
            from_anchor = snapshot is not None
    else:
        # The peer's own act: its store and the request's view (S-10).
        snapshot = ctx.resolve_carried(source_hash)
    if snapshot is None:
        return _error_response(404, "snapshot_not_found", "Source snapshot not found")
    if not _is_snapshot(snapshot):
        return _error_response(400, "invalid_type", "Source is not a snapshot")

    # Get target tree
    tree = _get_tree(ctx, target_tree_id)
    if tree is None:
        return _error_response(404, "tree_not_found", f"Tree not found: {target_tree_id}")

    # The walk's node source.
    #
    # Core -L Amendment 3 item 5 `[MUST]` (§13.1, merge interior nodes):
    # under a caller capability every trie node the merge reads is admitted
    # like a leaf — SUPPLIED (staged, or the request's `included`) or
    # READABLE: a node of the trie the caller reads at the target now (nodes
    # an envelope omits as unchanged are the target's), or of
    # `source_prefix`'s current trie when the source was admitted through it.
    # The store is not a source, so held-not-admitted answers as not held.
    if capped:
        readable = [source_anchor.readable] if from_anchor else []
        placed_at = target_prefix if target_prefix is not None else source_prefix
        readable.append(
            _AnchorTrie(ctx, placed_at or "", tree=tree, as_anchor=False).readable,
        )
        nodes: Any = _AdmittedNodes(ctx, staged=staged, lazy=readable)
    else:
        nodes = _OwnNodes(ctx, staged)

    # Per I3: snapshot has no prefix — use source_prefix/target_prefix from params
    #
    # §3.8 R1: a source node that does not resolve is `502 incomplete_walk`
    # before anything is bound — never a merge of whatever did resolve.
    from entity_core.storage.trie import IncompleteWalk

    try:
        bindings = _extract_bindings_from_snapshot(snapshot, nodes)
    except IncompleteWalk as walk:
        return _incomplete_walk_response(walk, snapshot.data.get("root"), source_hash)

    # Pre-check: verify put authorization on all target paths (atomic).
    #
    # §5.4 (0.8.2.21) — the path is validated at the BOUNDARY, whatever carried
    # it. `target_path` is built by concatenating a caller-supplied
    # `target_prefix`/`source_prefix` (params) onto a handler-derived relative
    # key, so it is caller-derived and reaches `tree.set` — and no
    # resource-target pre-validator sees it. Measured before this guard:
    # `target_prefix: "\x01x"` answered **200** and bound a control character
    # as a tree key. The reserved-prefix forms (`../`, `./`, `*/`) were refused
    # only BY ACCIDENT, as `403 capability_denied` — the sentinel makes them
    # match no grant — which is a refusal resting on the authorization check
    # rather than on the validator, and the wrong status besides.
    for relative in bindings:
        target_path = _apply_prefix(relative, source_prefix, target_prefix)
        invalid = _unresolvable_tree_path(target_path, ctx.local_peer_id)
        if invalid is not None:
            return invalid
        if not ctx.check_caller_permission("put", target_path):
            return _error_response(
                403,
                "capability_denied",
                f"Capability doesn't grant put on path: {target_path}",
            )

    # ⛔ A-67 DRAFT 3 §1, merge leaves (core -L L1-L3). A `put` check on the
    # target says the caller may WRITE there; it says nothing about whether
    # the caller may have the bytes it is binding. Each leaf hash is admitted
    # only if SUPPLIED (keyed by the hash this peer computes), already bound
    # at its target, or READABLE at `source_prefix` + its relative path.
    # Otherwise the whole merge is `403` before anything is bound, `dry_run`
    # alike — §1's *"road 1 does not depend on what the peer holds, so it
    # confirms nothing"*.
    from entity_core.handlers.context import supplied_entity

    if capped:
        default_tree = ctx.emit_pathway.entity_tree
        for relative, h in bindings.items():
            if supplied_entity(h, staged, ctx.included) is not None:
                continue
            target_path = _apply_prefix(relative, source_prefix, target_prefix)
            if tree.get(tree.normalize_uri(target_path)) == h:
                continue
            if source_prefix is not None:
                source_path = source_prefix + relative
                if ctx.caller_may_get(source_path) and (
                    from_anchor
                    or default_tree.get(default_tree.normalize_uri(source_path)) == h
                ):
                    continue
            return _error_response(
                403,
                "capability_denied",
                f"merge binding at {target_path} names an entity this request "
                "did not supply and the caller may not read at source_prefix",
            )

    # Execute merge
    applied = 0
    skipped = 0
    conflicts: dict[str, dict[str, Any]] = {}

    # Merged bindings MUST flow through the EmitPathway so secondary indexes
    # (the query handler's type/reverse/path-link indexes) stay consistent —
    # a bare `tree.set` binds the hash but never fires the index hook, so
    # synced entities become fetchable via listing+get yet invisible to
    # `system/query:find` (the psync_query_namespace 0-match WARN). The
    # entities are in the content store by the time they bind (persisted
    # below), so `emit_hash` is the right primitive (its own docstring names
    # merge as the use case). Only the *default* tree is wired to the
    # IndexManager; a non-default registry tree isn't, and `emit_hash` would
    # mis-route to the default tree — so fall back to `tree.set` there.
    emit_ctx = EmitContext.from_handler_context(ctx, "put")
    is_default_tree = tree is ctx.emit_pathway.entity_tree

    # Each binding's disposition, decided before ANY is applied.
    plan: list[tuple[str, str, bytes, Any]] = []
    for relative, h in bindings.items():
        target_path = _apply_prefix(relative, source_prefix, target_prefix)
        uri = tree.normalize_uri(target_path)
        plan.append((target_path, uri, bytes(h), tree.get(uri)))

    # ⭐ PERSIST THE WHOLE BOUND SET BEFORE THE FIRST BINDING (§13.1's staging
    # row; go ROUTING-2026-11-20-e §2): a hook on one binding reads by hash
    # what ANOTHER binding of this merge names — an identity statement's
    # cert. go persisted each leaf at its own bind and broke
    # `identity_d17_two_peer_one_merge_is_judged_after_its_last_binding`: a
    # statement bound ahead of its cert was judged without it. Reached only
    # past every refusal and never on `dry_run`, so a refused merge and a
    # dry run still persist nothing. What persists is exactly what binds:
    # a supplied member that is only carried stays staged.
    if not dry_run:
        content_store = ctx.emit_pathway.content_store
        for _path, _uri, h, existing in plan:
            if existing is None or (existing != h and strategy == "source-wins"):
                supplied = supplied_entity(h, staged, ctx.included)
                if supplied is not None:
                    content_store.put(supplied)

    #: Every hash this write **binds** — companion item 42's *binds, not
    #: carries*. Collected as the bindings are applied and handed to the sync
    #: keeper below; what the merge merely carried is not in it.
    did_bind: list[bytes] = []
    #: The same set with its paths, for §6.3's arrival convergence — which
    #: needs to know **where** a statement bound, not only that it did.
    did_bind_at: list[tuple[str, bytes]] = []

    def _apply_binding(uri: str, h: Hash) -> None:
        if is_default_tree:
            ctx.emit_pathway.emit_hash(uri, h, emit_ctx)
        else:
            tree.set(uri, h)
        did_bind.append(bytes(h))
        did_bind_at.append((uri, bytes(h)))

    def _conflict(target_path: str, existing: bytes, h: bytes, resolution: str) -> None:
        # A-67 DRAFT 3 §3, conflict `existing_hash`: *"reported only when a
        # `get` of the target path by the principal would pass
        # `check_caller_path`; otherwise the conflict carries `incoming_hash`
        # and `resolution` only."* A put-only caller learned the bound hash.
        conflict: dict[str, Any] = {"incoming_hash": h, "resolution": resolution}
        if not capped or ctx.caller_may_get(target_path):
            conflict["existing_hash"] = existing
        conflicts[target_path] = conflict

    for target_path, uri, h, existing in plan:
        if existing is None:
            # New path - apply (and count as applied even in dry-run, so
            # `applied` reports the would-apply count). Cross-impl: this
            # mirrors Go's `core/tree/operations.go` (`applied++`
            # unconditionally on the `!exists` branch).
            if not dry_run:
                _apply_binding(uri, h)
            applied += 1
        elif existing == h:
            # Same hash - skip
            skipped += 1
        else:
            # Conflict - handle per strategy
            if strategy == "source-wins":
                if not dry_run:
                    _apply_binding(uri, h)
                applied += 1
                _conflict(target_path, existing, h, "used-incoming")
            elif strategy == "target-wins":
                skipped += 1
                _conflict(target_path, existing, h, "kept-existing")
            else:  # no-overwrite
                skipped += 1
                _conflict(target_path, existing, h, "unresolved")

    # ⭐ **THE KEEPER ON THE SYNC PATH** — companion items 22, 34 and 42
    # `[MUST]`: *"no reader sees a synced statement before its entitled
    # signers' signatures are kept."*
    #
    # ⛔ **Without this a correctly signed statement arriving by merge counts
    # for nothing, silently.** A signature's home is another peer's namespace
    # (`/{signer}/system/signature/{target}`), which item 22 refuses to widen a
    # sync surface into, so a carried signature stays content-store-only — and
    # `signed_by_signer` reads this request's `included` and then the
    # **pointer**. The next reader carries nothing and finds nothing, so a
    # merged `quorum-update` binds, verifies for nobody, and the quorum never
    # rotates. It is a silence, not a refusal, which is why no row saw it.
    #
    # ⚠ **Placed AFTER the whole bind loop, and that placement IS item 42.**
    # *"The order in which one write binds its bindings MUST NOT change what is
    # kept."* Selection runs once over the complete bind set, so it cannot
    # observe a partial one — a statement that bound before its quorum is
    # indistinguishable from one that bound after. **There must be no `await`
    # between the loop above and this call**, or a reader can interleave and
    # the property is gone; `test_the_merge_keeper_runs_with_no_suspension_
    # point_before_it` holds that.
    #
    # ⚠ Default tree only: a non-default registry tree's bindings are not in
    # the tree the keeper's own reads (`_resolve_quorum_entity`, the signature
    # pointer) consult, so selecting there would select from nothing.
    if did_bind and is_default_tree and not dry_run:
        _keep_and_converge(ctx, did_bind_at, carried_included)

    result_entity = Entity(
        type="system/tree/merge-result",
        data={
            "applied": applied,
            "skipped": skipped,
            "conflicts": conflicts,
            "strategy": strategy,
        },
    )

    return {
        "status": 200,
        "result": result_entity.to_dict(),
    }


async def _handle_extract(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Handle extract operation - bundle subtree as envelope.

    Per EXTENSION-TREE.md §6:
    - Creates snapshot as root
    - Bundles referenced entities in included
    - Optional paths filter for selective extraction

    For *incremental* cross-peer transport (only what changed since a
    version the caller already has), use `revision:fetch-diff`
    (EXTENSION-REVISION §4.4.19), not `tree:extract`. The `since` parameter
    prototyped here in v3.14 was withdrawn in TREE v3.15: its input is a
    version hash and version→trie-root deref is the revision extension's
    job, so the capability is correctly homed on revision, not tree.

    Args:
        params: Request parameters (prefix, tree_id, paths).
        ctx: Handler context.

    Returns:
        Response dict with envelope containing snapshot and entities.
    """
    # V7: Prefix from resource target first, fallback to params.
    prefix = params.get("prefix", "")
    if ctx.resource_targets:
        prefix = ctx.resource_targets[0]
    tree_id = params.get("tree_id")
    paths_filter = params.get("paths")

    # Validate prefix format
    if prefix and not prefix.endswith("/"):
        return _error_response(400, "invalid_prefix", "Non-empty prefix must end with /")

    # Get the target tree
    tree = _get_tree(ctx, tree_id)
    if tree is None:
        return _error_response(404, "tree_not_found", f"Tree not found: {tree_id}")

    # Check get permission on prefix
    if not ctx.check_caller_permission("get", prefix):
        return _error_response(403, "capability_denied", f"Capability doesn't grant get on prefix: {prefix}")

    full_prefix = tree.normalize_uri(prefix)
    bindings: dict[str, bytes] = {}

    if paths_filter:
        # Filtered: read specific paths directly.
        #
        # §5.4 (0.8.2.21) — path validation is a property of the BOUNDARY, not
        # of the channel. Every entry of this caller-supplied array reaches
        # `tree.get` and is the same kind of input as a resource target at the
        # point of use, but no resource-target pre-validator ever sees it.
        # `CORE-PARAMS-PATH-TOTAL-1` is this exact vector: before this guard
        # `paths: ["\x01x"]` answered **200**, which is the row's stated
        # false-pass shape ("a peer that pre-validates only the resource
        # target answers 200 or dies").
        # The unit is the caller's ENTRY, not the joined path. Validating
        # `full_prefix + path` instead lets a reserved form through: the
        # sentinel's `./` / `../` / `*/` test is anchored at the START of the
        # string, so concatenation moves the reserved prefix into the interior
        # where nothing looks for it. Measured — `paths: ["../escape"]`
        # validated as the joined `/{peer}/data/../escape` still answered 200.
        for path in paths_filter:
            invalid = _unresolvable_tree_path(path, ctx.local_peer_id)
            if invalid is not None:
                return invalid
            # §6.3's per-entry filter. An excluded path is treated as ABSENT
            # rather than refused: §6.1's table already makes a well-formed
            # path that binds nothing a silent omission, and answering 403
            # here would tell the caller that a path it may not read exists —
            # the disclosure the filter is for, arriving as a status code.
            if not caller_can_read(ctx, prefix, path):
                continue
            uri = full_prefix + path
            h = tree.get(uri)
            if h:
                bindings[path] = h
    else:
        # Full prefix: all bindings under prefix
        for uri in tree.list_prefix(full_prefix):
            h = tree.get(uri)
            if h:
                relative = uri[len(full_prefix):]
                if not caller_can_read(ctx, prefix, relative):
                    continue
                bindings[relative] = h

    from entity_core.storage.trie import build_trie

    sorted_bindings = sorted(bindings.items())
    trie_root = build_trie(sorted_bindings, ctx.emit_pathway.content_store)

    # Per I3: snapshot is pure content — no prefix field
    snapshot = Entity(
        type="system/tree/snapshot",
        data={"root": trie_root},
    )

    # Bundle trie node entities (per TREE §6.2 — MUST include all reachable nodes).
    from entity_core.storage.trie import IncompleteWalk

    cs = ctx.emit_pathway.content_store
    included: dict[bytes, dict[str, Any]] = {}
    declarers: dict[bytes, bytes] = {}
    try:
        _collect_trie_entities(cs, trie_root, included, leaves=declarers)
    except IncompleteWalk as walk:
        return _incomplete_walk_response(walk, trie_root, snapshot.compute_hash())

    # Bundle data entities from bindings. §6.2 *"included MUST contain … all
    # data entities referenced by leaf bindings"*: one not held is `502
    # incomplete_walk` (`TREE-WALK-VALUE-1`, SA-PY-135), never omitted.
    for h in bindings.values():
        entity = cs.get(h)
        if entity is None:
            return _incomplete_walk_response(IncompleteWalk(h, declarers.get(h)))
        included[h] = entity.to_dict()

    # extract's contract is intentionally the system/envelope wrapper
    # shape (the operation IS the bundle — that's its purpose). The
    # cross-impl wire contract (Go's validate_peer: `extract result
    # type is "system/tree/snapshot" (expected system/envelope)`)
    # confirms this. snapshot is the one that returns the typed
    # entity directly + envelope_included hoist; extract is the bundle.
    return {
        "status": 200,
        "result": {
            "type": "system/envelope",
            "data": {
                "root": snapshot.to_dict(),
                "included": included,
            },
        },
    }


async def _handle_create(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Handle create operation - create non-default tree.

    Per EXTENSION-TREE.md §7.2:
    - Creates a new tree with given configuration
    - tree_id must not already exist
    - If source present, capability must also be present

    Args:
        params: Tree configuration (tree_id, root_structure, purpose, etc.).
        ctx: Handler context.

    Returns:
        Response dict with tree config.
    """
    if ctx.tree_registry is None:
        return _error_response(
            501, "unsupported_operation", "Tree registry not available",
        )

    tree_id = params.get("tree_id")
    if not tree_id:
        return _error_response(400, "invalid_config", "tree_id is required")

    # Check if tree already exists
    if ctx.tree_registry.exists(tree_id):
        return _error_response(409, "tree_exists", f"Tree already exists: {tree_id}")

    # Validate source/capability relationship
    source = params.get("source")
    capability = params.get("capability")
    if source and not capability:
        return _error_response(400, "invalid_config", "capability required when source is present")

    # Validate capability exists if provided
    if capability:
        if not ctx.emit_pathway.content_store.has(capability):
            return _error_response(404, "capability_not_found", "Referenced capability not in content store")

    # Create the tree
    try:
        ctx.tree_registry.create(params)
    except ValueError as e:
        return _error_response(400, "invalid_config", str(e))

    return {
        "status": 200,
        "result": {
            "type": "system/tree/config",
            "data": params,
        },
    }


async def _handle_destroy(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Handle destroy operation - remove non-default tree.

    Per EXTENSION-TREE.md §7.3:
    - Removes tree and all its bindings
    - Cannot destroy default tree

    Args:
        params: Tree ID as string or dict with data field.
        ctx: Handler context.

    Returns:
        Response dict with boolean result.
    """
    # Handle both string params and wrapped params
    if isinstance(params, str):
        tree_id = params
    else:
        tree_id = params.get("data", "") if isinstance(params, dict) else ""
        # Also check for direct tree_id field
        if not tree_id and isinstance(params, dict):
            tree_id = params.get("tree_id", "")

    if not tree_id:
        return _error_response(400, "default_tree", "Cannot destroy default tree")

    if ctx.tree_registry is None:
        return _error_response(
            501, "unsupported_operation", "Tree registry not available",
        )

    if not ctx.tree_registry.exists(tree_id):
        return _error_response(404, "tree_not_found", f"Tree not found: {tree_id}")

    try:
        ctx.tree_registry.destroy(tree_id)
    except ValueError as e:
        return _error_response(400, "default_tree", str(e))
    except KeyError as e:
        return _error_response(404, "tree_not_found", str(e))

    return {
        "status": 200,
        "result": {
            "type": "primitive/bool",
            "data": True,
        },
    }
