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

from entity_core.handlers.context import HandlerContext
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
from entity_core.storage.reserved import GrowOnlyError
from entity_core.types.deletion_marker import is_deletion_marker
from entity_core.utils.ecf import Hash, hash_to_display, is_zero_hash
from entity_core.utils.path import validate_path_chars
from entity_handlers._common import (
    refuse_an_emptied_resource as _refuse_an_emptied_resource,
)
from entity_handlers._common import unresolvable_tree_path as _unresolvable_tree_path
from entity_handlers.manifest import error_response as _error_response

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


def _put_signature_through_s10(
    ctx: HandlerContext, full_uri: str, entity: Entity,
) -> dict[str, Any] | None:
    """Route a signature write at an invariant pointer through S-10.

    Returns a response when this write IS such a signature (bound, or
    refused), and ``None`` when it is an ordinary `tree:put` the caller
    should continue with.

    The discriminator is the **path**, not the entity type: an entity of type
    `system/signature` written somewhere that is not a signature slot is an
    ordinary write (a fixture, an archive), and a non-signature entity
    written *at* a slot is refused below because it cannot verify.

    .. rubric:: Every refusal here is `400 signature_path_conflict` (D-17)

    **The code moved, not the behaviour.** These refusals answered `403
    permission_denied` (and `400 invalid_request` for a missing field), and
    `signature_path_conflict` sat in §3.3's 400 code list with **no section
    defining it** — so every reference build picked its own answer and the
    three differed. D-17 (post-0.8.3.29 DRAFT 2, F166) gives the code its home
    in §3.5 and rules it for the whole class:

        *"An operation that binds an entity at a path the caller names binds a
        `system/signature` at a signature slot `/{p}/system/signature/{hex(t)}`
        only when the signature's `target` is `t`, its `signer` derives `p`
        (§7.4), and it verifies. Otherwise — a different signer or target, a
        signature that does not verify, an entity that is not a
        `system/signature`, or a slot already holding a different signature
        that verifies — the operation binds nothing, at that path or any
        other, and answers `400 signature_path_conflict`."*

    ⚠ **Why `403 permission_denied` was the wrong fact, and not merely the
    wrong spelling.** §3.3 gives that code one meaning: *the executing
    handler's own grant is missing or fails §6.8.* Nothing about the handler's
    grant fails here — the caller's bytes and the slot disagree, which depends
    only on the request and on what the slot already holds. That is a `400`.
    A caller reading `permission_denied` is told to go and fix a grant.

    ⚠ **The `400 invalid_request` arms move too, and they are the ones that
    look like they should not.** A signature with no `target` reads as
    structurally invalid, and `invalid_request` is §3.3's default for that.
    But D-17's rule is stated as a positive condition with one `Otherwise` —
    a slot takes this signature only when `target` *is* `t` — and an absent
    `target` fails that condition like any other value that is not `t`. One
    class, one code; splitting it by *which* field was wrong is how a caller
    gets two remedies for one fact.
    """
    from entity_core.protocol.signature_binding import bind_verified_signature
    from entity_core.storage.reserved import SIGNATURE_SLOT_SEGMENT

    if SIGNATURE_SLOT_SEGMENT not in f"/{full_uri.strip('/')}":
        return None

    sig_data = entity.data if isinstance(entity.data, dict) else {}
    target = sig_data.get("target")
    signer = sig_data.get("signer")
    if entity.type != "system/signature":
        return _error_response(
            400, "signature_path_conflict",
            "a signature slot holds only a `system/signature` (§3.5, D-17); "
            f"got {entity.type}",
        )
    if not isinstance(target, (bytes, bytearray)) or not target:
        return _error_response(
            400, "signature_path_conflict",
            "the signature has no `target`, so it is not the signature this "
            "slot takes (§3.5, D-17)",
        )
    if not isinstance(signer, (bytes, bytearray)) or not signer:
        return _error_response(
            400, "signature_path_conflict",
            "the signature has no `signer`, so no slot derives from it "
            "(§3.5, D-17)",
        )

    store = ctx.emit_pathway.content_store

    def _identity_for(h: bytes) -> dict[str, Any] | None:
        included = ctx.included or {}
        raw = included.get(h)
        if isinstance(raw, dict):
            return raw
        stored = store.get(h)
        return stored.to_dict() if stored is not None else None

    # The slot's own namespace names the signer, and the caller chose the
    # path — so the peer-id is taken from the signer's resolved identity, not
    # from the URI. A path naming one peer and a `signer` naming another must
    # not bind under the path's spelling.
    from entity_core.crypto.identity import peer_id_from_identity_entity

    identity = _identity_for(bytes(signer))
    if identity is None:
        return _error_response(
            400, "signature_path_conflict",
            "the signature's `signer` does not resolve to a known key, so "
            "the signature cannot verify (§3.5: verify before bind; D-17)",
        )
    signer_peer_id = peer_id_from_identity_entity(identity)
    if not signer_peer_id:
        return _error_response(
            400, "signature_path_conflict",
            "the signature's `signer` names no key, so no slot derives from "
            "it (§3.5, D-17)",
        )

    # ⛔ **AND A MISMATCH IS A REFUSAL, NOT A REDIRECT.** The paragraph above
    # is right that the peer-id comes from the signer and never from the URI,
    # and it was discharged by handing the derived path to
    # `bind_verified_signature` — which binds there and **answers `200`**. So
    # a caller putting a stranger's signature at the destination's slot got
    # *"bound"* for a path that stayed empty, and the one artifact saying
    # otherwise was the `path` field of a success.
    #
    # Nothing was mis-bound: the signature landed at the stranger's own slot
    # and a resolver reading the destination's slot never found it, which is
    # why every local row stayed green and why the security property held.
    # What was wrong is the **answer**. §4658 binds a signature at *"the §3.5
    # invariant pointer … deriving `signer_peer_id` from the signer's
    # `(public_key, key_type)`"* — one slot per (signer, target) — so a `put`
    # naming any other slot is a request this operation cannot perform, and
    # go's gate asserts the refusal (`odr3`'s `plantForgedSignature`).
    #
    # ⚠ **Compared as the WHOLE path, not just the peer segment**, which
    # costs nothing and also refuses a signature over target T filed at the
    # slot for target T' — the same smuggle through the other segment.
    from entity_core.utils.path import invariant_signature_path

    canonical = ctx.emit_pathway.entity_tree.normalize_uri(
        invariant_signature_path(signer_peer_id, bytes(target)),
    )
    if ctx.emit_pathway.entity_tree.normalize_uri(full_uri) != canonical:
        return _error_response(
            400, "signature_path_conflict",
            "a signature binds only at its signer's slot (§3.5, D-17): this "
            f"one belongs at {canonical}, the write named a different slot, "
            "and nothing is bound at either",
        )

    store.put(entity)
    outcome = bind_verified_signature(
        entity, signer_peer_id, bytes(target),
        ctx.emit_pathway.entity_tree, store, _identity_for,
    )
    if not outcome.bound:
        # D-17's remaining two inputs: a signature that does not verify, and a
        # slot already holding a different signature that verifies. Same
        # class, same code — see this function's docstring.
        return _error_response(
            400, "signature_path_conflict", outcome.reason,
        )
    return {
        "status": 200,
        "result": {
            "type": "system/protocol/status",
            "data": {"status": "bound", "path": outcome.path},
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

    # Mode "hash" = return only the hash (as bytes for wire format)
    if mode == "hash":
        return {
            "status": 200,
            "result": {
                "type": "system/hash",
                "data": {"hash": content_hash},
            },
        }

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

    # V7 §6.3 + v7.72 §9.5a CORE-TREE-DELETE-1: a direct child bound to a
    # system/deletion-marker is omitted from the listing. O(1) format-relative
    # hash test, no store I/O. A marker-bound leaf with no nested children
    # drops entirely; one that still has nested children stays as a
    # directory-only entry (its binding indicator suppressed). Filter runs
    # before pagination so count reflects the live (non-tombstoned) set.
    for child_name in list(entries.keys()):
        info = entries[child_name]
        if is_deletion_marker(info["hash"]):
            info["hash"] = None
            if not info["has_children"]:
                del entries[child_name]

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
    if ctx.resource_targets:
        request_path = ctx.resource_targets[0]
    else:
        request_path = params.get("path", "")
    entity_data = params.get("entity")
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

    # CAS check (V7 §3.9, three cases; the zero-hash case is v7.50 CAS-create).
    # Applies to both write and remove. ABSENT (None) → unconditional.
    if expected_hash is not None:
        current_hash = ctx.emit_pathway.entity_tree.get(full_uri)
        if is_zero_hash(expected_hash):
            # CAS-create: the zero hash means "expect the path unbound". Succeed
            # only if currently unbound; a binding already present → 409. This is
            # what lets the mirror recipe bootstrap a fresh path from a created
            # event (previous_hash zero/absent → expected_hash zero) as a clean
            # create instead of an unconditional overwrite (EXTENSION-SUBSCRIPTION
            # §2.2 mirror recipe).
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
        try:
            ctx.emit_pathway.delete(
                full_uri, EmitContext.from_handler_context(ctx, "put")
            )
        except GrowOnlyError as exc:
            # S-7's grow-only reservation, ruled `403 permission_denied`.
            # This is the arm `revocation_marker_delete_refused` drives: a
            # `tree:put` with a null entity aimed at a marker. Without the
            # mapping it reached the wire as `500 internal_error` — the
            # refusal was correct and reported as a crash.
            return _error_response(403, "permission_denied", str(exc))
        return {
            "status": 200,
            "result": {
                "type": "system/tree/put-result",
                "data": {"path": request_path, "removed": True},
            },
        }

    # Store entity.
    #
    # §1.8 strict entity fidelity: `put` is a WIRE-RECEIPT path, so a carried
    # content_hash is validated and then trusted verbatim — never recomputed.
    # `Entity.from_dict` drops it and re-derives on demand under this peer's
    # HOME format, which is invisible while author and receiver share a format
    # (the recompute coincides) and silently rewrites the reference the moment
    # they do not: a SHA-384-authored entity read back as a SHA-256 hash, so no
    # holder of the authored reference can resolve it (ENC-ROUNDTRIP-FORMAT-1,
    # V7 §1.8 / v7.69 §4.5a). Validation is format-aware — it reads the claimed
    # hash's own leading format byte, not our default.
    #
    # ENTITY-CORE-PROTOCOL 0.8.2.11 §6.3 — admission is TWO ORDERED STEPS, and
    # the order is a data dependency rather than a convention: step 2's inputs
    # are exactly what step 1 establishes, because you cannot compare a carried
    # `content_hash` against `content_hash({type, data})` until you know there
    # IS a content_hash, a type and a data. So a submission that is BOTH
    # malformed and mis-hashed is step 1's and answers `invalid_request` — the
    # caller reading "your hash is wrong" when the fix is "your entity is not
    # an entity" is the failure this ordering prevents, and no vector carrying
    # a single fault can discriminate it (each row's own input reaches its own
    # branch either way).
    #
    # STEP 1a — shape.
    structural_error = validate_entity_structure(entity_data)
    if structural_error is not None:
        return _error_response(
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
        return _error_response(400, hash_error[0], hash_error[1])

    # STEP 2 — the carried hash is the entity's hash.
    #
    # §1.8 strict entity fidelity: a validated content_hash is trusted verbatim
    # and never recomputed. `Entity.from_dict` would drop it and re-derive on
    # demand under this peer's HOME format, which is invisible while author and
    # receiver share a format (the recompute coincides) and silently rewrites
    # the reference the moment they do not: a SHA-384-authored entity read back
    # as a SHA-256 hash, so no holder of the authored reference can resolve it
    # (ENC-ROUNDTRIP-FORMAT-1, V7 §1.8 / v7.69 §4.5a). Validation is
    # format-aware — it reads the claimed hash's own leading format byte.
    #
    # `HashFormatError` is NOT caught here, and that is deliberate rather than
    # an omission: step 1b has already established the hash parses, so an arm
    # for it would be unreachable — a second path to one wire answer that no
    # mutation of step 1b could redden. A mutation that unarms step 1b now
    # reddens the `invalid_request` rows instead of being absorbed.
    try:
        validate_entity_hash(entity_data)
    except HashValidationError as exc:
        return _error_response(
            400, "hash_mismatch",
            f"entity content_hash does not match its {{type, data}}: {exc}",
        )
    entity, _ = Entity.from_wire_dict(entity_data)
    emit_ctx = EmitContext.from_handler_context(ctx, "put")

    # ⭐ **A `tree:put` of a `system/signature` at an invariant pointer goes
    # through S-10's decision, not straight into the tree.**
    #
    # The slot is under S-7's grow-only reservation, so a plain `emit` would
    # raise `GrowOnlyError` on the second write — which is right for a
    # marker and **wrong here**: S-10 says *"a slot holding a signature that
    # does not verify is reclaimed by one that does."* Refusing the second
    # write unconditionally is the junk-suppresses-genuine defect with the
    # polarity flipped, and go measured exactly that: the junk was accepted
    # `200` and the **genuine** signature behind it answered `500` from the
    # unmapped reservation error (`signature_junk_does_not_suppress_
    # genuine`).
    #
    # So: verify, then bind, reclaiming an unverified incumbent. A signature
    # that does not verify is refused here rather than bound — which is also
    # what makes the junk-first arm honest instead of merely survivable.
    signature_outcome = _put_signature_through_s10(ctx, full_uri, entity)
    if signature_outcome is not None:
        return signature_outcome

    try:
        emit_result = ctx.emit_pathway.emit(full_uri, entity, emit_ctx)
    except GrowOnlyError as exc:
        # S-7's reservation, ruled `403 permission_denied` (go `-06-f` §4).
        #
        # ⚠ **It reached the wire as `500 internal_error` until this arm
        # existed.** The refusal was correct — the marker was not deleted and
        # the token stayed revoked — and the *code* was an unhandled Python
        # exception, which is indistinguishable from a crash to every
        # instrument the cohort has. go scored the row WARN for the code
        # alone (`revocation_marker_delete_refused`: *"marker delete refused
        # and the token stays revoked, but answered 500"*). A refusal
        # delivered as a 500 is a correct security property reported as a
        # fault.
        return _error_response(403, "permission_denied", str(exc))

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

    return {
        "status": 200,
        "result": {
            "type": "system/tree/put-result",
            "data": {"path": request_path, "hash": emit_result.hash, "uri": full_uri},
        },
    }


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
    if not tree_id:
        return ctx.emit_pathway.entity_tree
    if ctx.tree_registry:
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
    from entity_core.storage.trie import TRIE_NODE_TYPE, build_trie, collect_trie_hashes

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
    included: dict[bytes, dict[str, Any]] = {}
    trie_hashes = collect_trie_hashes(trie_root, ctx.emit_pathway.content_store)
    for th in trie_hashes:
        node = ctx.emit_pathway.content_store.get(th)
        if node and node.type == TRIE_NODE_TYPE:
            included[th] = node.to_dict()

    return {
        "status": 200,
        "result": snapshot.to_dict(),
        "envelope_included": included,
    }


def _collect_trie_entities(
    content_store: ContentStore,
    node_hash: bytes,
    collected: dict[bytes, dict[str, Any]],
) -> None:
    """Recursively collect trie node entities for extract envelope.

    Per TREE §6.2: extract envelope MUST include all reachable trie nodes
    so the receiver can walk the trie to resolve bindings. v4.0 walks the
    ``{map, data}`` shape — buckets terminate (their tuples reference
    leaf data entities, not child nodes); only ``Link`` entries (33-byte
    sub-node hashes encoded as CBOR byte strings) recurse.
    """
    if node_hash in collected:
        return
    ent = content_store.get(node_hash)
    if ent is None:
        return
    collected[node_hash] = ent.to_dict()
    if ent.type != "system/tree/snapshot/node":
        return
    # v4.0 node shape: data is a dense array of Entry (Bucket | Link).
    # Bucket = list[[key, value_hash]] — terminates here; Link = 33-byte
    # sub-node hash — recurse.
    for entry in ent.data.get("data", []):
        if isinstance(entry, (bytes, bytearray)):
            _collect_trie_entities(content_store, bytes(entry), collected)


def _extract_bindings_from_snapshot(
    snapshot: Entity,
    content_store: ContentStore,
) -> dict[str, bytes]:
    """Extract flat bindings from a snapshot (handles both trie and legacy formats).

    Args:
        snapshot: A system/tree/snapshot entity.
        content_store: Content store for loading trie nodes.

    Returns:
        Dict mapping relative paths to entity hashes.
    """
    root_hash = snapshot.data.get("root")
    if root_hash is not None:
        from entity_core.storage.trie import collect_all_bindings
        return dict(collect_all_bindings(root_hash, "", content_store))

    # Legacy flat format fallback
    return snapshot.data.get("bindings", {})


async def _handle_diff(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Handle diff operation - compare two snapshots.

    Per EXTENSION-TREE.md §4:
    - Pure computation on snapshot entities
    - No tree access required
    - Both snapshots must be in content store or included

    Args:
        params: Request parameters (base, target hashes).
        ctx: Handler context.

    Returns:
        Response dict with diff entity.
    """
    base_hash = params.get("base")
    target_hash = params.get("target")

    if not base_hash or not target_hash:
        return _error_response(400, "invalid_request", "Both base and target hashes required")

    # S-10 rev 8/9: the two snapshots are hashes **the caller supplied**, so
    # they resolve through the request's view and then the store. A
    # store-only read answers `404 snapshot_not_found` for a snapshot
    # sitting in the very request that asked, because carriage persists
    # nothing (rev 9) — eight `tree_operations.diff_*` rows, all cascading
    # from one.
    base_entity = ctx.resolve_carried(base_hash)
    target_entity = ctx.resolve_carried(target_hash)

    if base_entity is None:
        return _error_response(404, "snapshot_not_found", "Base snapshot not found")
    if target_entity is None:
        return _error_response(404, "snapshot_not_found", "Target snapshot not found")

    # Verify they are snapshots
    if base_entity.type != "system/tree/snapshot":
        return _error_response(400, "invalid_type", "Base is not a snapshot")
    if target_entity.type != "system/tree/snapshot":
        return _error_response(400, "invalid_type", "Target is not a snapshot")

    # Extract bindings (handles both trie and legacy formats)
    base_bindings = _extract_bindings_from_snapshot(base_entity, ctx.emit_pathway.content_store)
    target_bindings = _extract_bindings_from_snapshot(target_entity, ctx.emit_pathway.content_store)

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

    # If source_envelope is provided, ingest its entities and use root as source.
    # Accepts either a raw envelope or an entity wrapping an envelope
    # (from continuation chains where extract result is wrapped as entity).
    if source_envelope is not None:
        env_data = source_envelope
        # If it's an entity wrapping an envelope, unwrap to get envelope data.
        if isinstance(env_data, dict) and env_data.get("type") in ("system/envelope", "system/protocol/envelope"):
            env_data = env_data.get("data", {})

        root_entity = env_data.get("root")
        included = env_data.get("included", {})

        if root_entity is None:
            return _error_response(400, "invalid_params", "source_envelope missing root")

        # Ingest all included entities into content store.
        #
        # The same structural guard `put` carries, at the second site that
        # decodes a caller-supplied entity. Appendix A has no `merge` row for
        # an undecodable entity, so this is §3.3's generic 400 default. Without
        # it a malformed `source_envelope` member reaches `Entity.from_dict`
        # and dies as a KeyError/TypeError — i.e. as a client-triggerable 500,
        # which is the same defect `put` had, in the copy nobody drove.
        cs = ctx.emit_pathway.content_store
        for entity_data in (included.values() if isinstance(included, dict) else included):
            if isinstance(entity_data, dict):
                member_error = validate_entity_structure(entity_data)
                if member_error is not None:
                    return _error_response(
                        400,
                        "invalid_request",
                        f"source_envelope included entity does not decode: {member_error}",
                    )
                ent = Entity.from_dict(entity_data)
                cs.put(ent)

        # Store the root (snapshot) entity and use its hash as source.
        root_error = validate_entity_structure(root_entity)
        if root_error is not None:
            return _error_response(
                400,
                "invalid_request",
                f"source_envelope root does not decode: {root_error}",
            )
        root_ent = Entity.from_dict(root_entity)
        source_hash = cs.put(root_ent)

    if not source_hash:
        return _error_response(400, "invalid_request", "Source snapshot hash or source_envelope required")

    # Validate strategy
    valid_strategies = ("no-overwrite", "source-wins", "target-wins")
    if strategy not in valid_strategies:
        return _error_response(400, "invalid_strategy", f"Strategy must be one of: {valid_strategies}")

    # Get source snapshot
    # S-10 rev 8/9: a caller-supplied hash, so the request's view counts.
    snapshot = ctx.resolve_carried(source_hash)
    if snapshot is None:
        return _error_response(404, "snapshot_not_found", "Source snapshot not found")
    if snapshot.type != "system/tree/snapshot":
        return _error_response(400, "invalid_type", "Source is not a snapshot")

    # Get target tree
    tree = _get_tree(ctx, target_tree_id)
    if tree is None:
        return _error_response(404, "tree_not_found", f"Tree not found: {target_tree_id}")

    # Per I3: snapshot has no prefix — use source_prefix/target_prefix from params
    bindings = _extract_bindings_from_snapshot(snapshot, ctx.emit_pathway.content_store)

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

    # Execute merge
    applied = 0
    skipped = 0
    conflicts: dict[str, dict[str, Any]] = {}

    # Merged bindings MUST flow through the EmitPathway so secondary indexes
    # (the query handler's type/reverse/path-link indexes) stay consistent —
    # a bare `tree.set` binds the hash but never fires the index hook, so
    # synced entities become fetchable via listing+get yet invisible to
    # `system/query:find` (the psync_query_namespace 0-match WARN). The
    # entities are already in the content store (ingested from the snapshot),
    # so `emit_hash` is the right primitive (its own docstring names merge as
    # the use case). Only the *default* tree is wired to the IndexManager;
    # a non-default registry tree isn't, and `emit_hash` would mis-route to
    # the default tree — so fall back to `tree.set` there.
    emit_ctx = EmitContext.from_handler_context(ctx, "put")
    is_default_tree = tree is ctx.emit_pathway.entity_tree

    def _apply_binding(uri: str, h: Hash) -> None:
        if is_default_tree:
            ctx.emit_pathway.emit_hash(uri, h, emit_ctx)
        else:
            tree.set(uri, h)

    for relative, h in bindings.items():
        target_path = _apply_prefix(relative, source_prefix, target_prefix)
        uri = tree.normalize_uri(target_path)
        existing = tree.get(uri)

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
                conflicts[target_path] = {
                    "existing_hash": existing,
                    "incoming_hash": h,
                    "resolution": "used-incoming",
                }
            elif strategy == "target-wins":
                skipped += 1
                conflicts[target_path] = {
                    "existing_hash": existing,
                    "incoming_hash": h,
                    "resolution": "kept-existing",
                }
            else:  # no-overwrite
                skipped += 1
                conflicts[target_path] = {
                    "existing_hash": existing,
                    "incoming_hash": h,
                    "resolution": "unresolved",
                }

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
    cs = ctx.emit_pathway.content_store
    included: dict[bytes, dict[str, Any]] = {}
    _collect_trie_entities(cs, trie_root, included)

    # Bundle data entities from bindings.
    for h in bindings.values():
        entity = cs.get(h)
        if entity:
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
