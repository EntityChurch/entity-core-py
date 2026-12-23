"""Type handler for EXTENSION-TYPE v1.1.

Registered at pattern ``system/type``. Implements the v1.1 §2.3
two-phase validation flow plus narrowing verification (§6.4 — landed
in T4 alongside this module).

Phase 1 — structural validation. Resolve the type definition (Strategy
1 path-convention lookup per §1.5: ``system/type/{name}``), then
check required-field presence and that each member is of its declared
type — NATIVE-TYPE-SYSTEM §7.3's ``validate_value``: a primitive (or a
type extending one, §5.5.2) by its value, a record type by descending
into it, ``array_of`` / ``map_of`` element by element, ``union_of`` by
matching a variant (§7.3.1). A failure inside a member is reported under
that top-level member's name (core §3.10, core -M M3), and one inside no
member under ``""`` (-M Am. 1 §9.5 (e)). A type the walk cannot resolve fails
closed (§9.5 (b)), and so does a value whose validation needs more than 64
levels, counted as -M Am. 2 §10.3 counts them (``_too_deep``).
Generic resolution (§6.6) is not built: a ``type_param`` member is reported
in ``unevaluated_fields`` rather than judged.

Phase 2 — constraint dispatch. For each field-spec whose
``constraints`` array is non-empty, the type handler dispatches each
constraint via ``ctx.execute()`` to the standard pattern
``system/type/constraint/*`` (or any custom-handler pattern per §2.2).
The constraint handler returns ``{valid, reason?}`` per §5.3; the
type handler collects violations with the §1.2 ``kind``
discriminator. Dispatch failure on a constraint becomes a
``kind: unknown_constraint`` violation per §1.2.

Effective fields include the ``extends`` chain (§6): the
type-handler walks parents via the same Strategy-1 lookup and
unions their field surfaces; child field-specs override parent
field-specs on key collision.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from entity_core.types.registry import get_type_entity
from entity_handlers._common import error_response as _error
from entity_handlers.type_analysis import (
    COMPARE_RESULT_TYPE,
    COMPATIBILITY_REPORT_TYPE,
    RECONCILE_RESULT_TYPE,
    TYPE_ENTITY_TYPE,
    _normalize_type_lookup,
    op_adopt,
    op_compare,
    op_compatible,
    op_converge,
    op_reconcile,
)
from entity_handlers.type_narrowing import MAX_VALIDATE_LEVELS, verify_narrowing

if TYPE_CHECKING:
    from entity_core.handlers.context import HandlerContext

logger = logging.getLogger(__name__)

TYPE_HANDLER_PATTERN = "system/type"

# Owned by EXTENSION-TYPE v1.1 §8.4.
_VALIDATE_RESULT_TYPE = "system/type/validate-result"

# Field-spec extension surfaces this handler interprets. Anything else
# the validator encounters on a field-spec it doesn't understand is
# reported via `unevaluated_fields` per §8.4 so the caller knows the
# validation report is partial.
_FIELDSPEC_KNOWN_KEYS = frozenset({
    "type_ref",
    "array_of",
    "map_of",
    "key_type",
    "optional",
    "byte_size",
    "union_of",
    "type_param",
    "type_args",
    "default",
    "constraints",  # this extension's contract
})

# Type-definition surfaces the validator interprets at the top level
# of `data` (everything else surfaces in `unevaluated_fields` to
# match the §8.4 honesty contract).
_TYPEDEF_KNOWN_KEYS = frozenset({
    "name",
    "fields",
    "extends",
    "layout",
    "type_params",
    "type_args",
})


# ---------------------------------------------------------------------------
# Public handler
# ---------------------------------------------------------------------------


async def type_handler(
    path: str,
    operation: str,
    params: dict[str, Any],
    ctx: "HandlerContext",
) -> dict[str, Any]:
    """Dispatch the type-handler ops per EXTENSION-TYPE v1.1 §7.1.

    Only ``validate`` lands in T3; the SHOULD-implement ops
    (``compare``, ``compatible``) land in T5; the MAY-implement ops
    (``converge``, ``adopt``, ``reconcile``) are deferred per §12.3.
    """
    if operation == "validate":
        return await _op_validate(params, ctx)
    if operation == "compare":
        return _op_compare_dispatch(params, ctx)
    if operation == "compatible":
        return _op_compatible_dispatch(params, ctx)
    if operation == "converge":
        return _op_converge_dispatch(params, ctx)
    if operation == "adopt":
        return _op_adopt_dispatch(params, ctx)
    if operation == "reconcile":
        return _op_reconcile_dispatch(params, ctx)
    return _error(
        501,
        "unsupported_operation",
        f"system/type handler does not support operation: {operation}",
    )


# ---------------------------------------------------------------------------
# Analysis op dispatchers — thin adapters into type_analysis
# ---------------------------------------------------------------------------


# `PROPOSAL-TYPE-OPERATION-ERROR-TAXONOMY` §6a.3, adopting `entity-core-go`'s
# spelling. Cited to the **proposal**, deliberately, and not to its target
# `EXTENSION-TYPE` §8.5 — that anchor is already occupied by
# `### 8.5 system/type/violation` (verified in the arch tree), so a reader sent
# to §8.5 today gets the violation type rather than this rule. The fold owes a
# renumber; the behaviour does not wait on it.
#
# Bare `not_found` — which this seat emitted — is ambiguous with the
# entity-level 404 that `0.8.2.7`'s 404 row carves out, and says nothing about
# *which* lookup missed. Under `0.8.2.7` a more-specific code is permitted only
# where defined for the operation in a spec code set, and `EXTENSION-TYPE`
# declares none: this proposal is `COHORT-OPEN-ITEMS` OP-3's first worked
# instance, so the row's home is owed rather than existing.
_TYPE_NOT_FOUND = "type_not_found"


def _type_not_found(missing: list[str]) -> dict[str, Any]:
    """The one refusal, so the five operations cannot drift apart.

    `converge`/`adopt`/`reconcile` each reached this answer through their own
    `except ValueError` arm, spelled three ways at two statuses. One spelling
    with five call sites is the remedy the *two hand-rolled copies of one
    traversal* entry prescribes.
    """
    return _error(
        404,
        _TYPE_NOT_FOUND,
        "type not present in the type system: " + ", ".join(sorted(missing)),
    )


def _unresolvable(
    ctx: "HandlerContext", *names: str,
) -> dict[str, Any] | None:
    """`404 type_not_found` when any named type does not resolve, else None.

    ``PROPOSAL-TYPE-OPERATION-ERROR-TAXONOMY`` row 4, on the criterion arch
    adopted from ``entity-core-rust`` and which replaced its own flat `404`:
    ***can the declared result type carry the outcome?*** On ``validate`` it
    can — ``validate-result.violations`` expresses *"I could not resolve that
    type"*, so :func:`_op_validate` answers `200`, `valid: false` and always
    has. On ``compare``/``compatible`` the declared ``compatibility-report``
    has nowhere to put it, so an unresolved path is a lookup miss and nothing
    else.

    **The half that was not waiting on the ruling.** Before this, an
    unresolvable path fell through to ``_effective_fields(None) -> {}`` and
    entered the diff as *a type with no fields*. The status was the visible
    disagreement; the invisible one is that ``compatible`` then reported two
    **nonexistent** types as compatible, because ``missing_required_a`` and
    ``missing_required_b`` are both empty and nothing is incompatible. A caller
    doing schema exploration got ``compatible: true`` for a typo. Row 4 decides
    whether the refusal is a `404`; it never licensed inventing an empty type,
    so that part is a defect under either reading.
    """
    # `_normalize_type_lookup` FIRST, and this line is the whole bug the first
    # version of this helper shipped. `op_compare`/`op_compatible` resolve
    # through it — a caller may pass a bare name (`app/user`), a peer-relative
    # tree path (`system/type/app/user`) or an absolute one — and this gate
    # resolved the **raw** argument, so every prefixed form read as
    # unresolvable and answered 404. `entity-core-go`'s `type.op_compare_
    # roundtrip` / `op_compatible_roundtrip` caught it; they pass the prefixed
    # form, which is the form a probe naturally writes and our fixtures did not.
    #
    # This is the standing *"verify the value the check reads is the value at
    # THAT point in the pipeline, not the one the caller had"* rule — the same
    # shape as the §5.2 `target_peer` fix, where a new check read a path
    # `extract_handler_path` had already stripped. One parameter name, two
    # representations, and a gate on the wrong side of the conversion.
    missing = [
        n for n in names
        if _resolve_type(_normalize_type_lookup(n), ctx) is None
    ]
    if not missing:
        return None
    return _type_not_found(missing)


def _op_compare_dispatch(
    params: dict[str, Any], ctx: "HandlerContext",
) -> dict[str, Any]:
    body = params.get("data", params) if isinstance(params, dict) else {}
    a = body.get("type_a")
    b = body.get("type_b")
    if not isinstance(a, str) or not isinstance(b, str):
        return _error(
            400,
            "invalid_request",
            "system/type:compare requires `type_a` and `type_b` paths",
        )
    missing = _unresolvable(ctx, a, b)
    if missing is not None:
        return missing
    data = op_compare(a, b, resolve=lambda n: _resolve_type(n, ctx))
    return {"status": 200, "result": {"type": COMPARE_RESULT_TYPE, "data": data}}


def _op_compatible_dispatch(
    params: dict[str, Any], ctx: "HandlerContext",
) -> dict[str, Any]:
    body = params.get("data", params) if isinstance(params, dict) else {}
    a = body.get("type_a")
    b = body.get("type_b")
    direction = body.get("direction", "bidirectional")
    if not isinstance(a, str) or not isinstance(b, str):
        return _error(
            400,
            "invalid_request",
            "system/type:compatible requires `type_a` and `type_b` paths",
        )
    if direction not in {"forward", "backward", "bidirectional"}:
        return _error(
            400,
            "invalid_request",
            "system/type:compatible `direction` must be forward/backward/bidirectional",
        )
    missing = _unresolvable(ctx, a, b)
    if missing is not None:
        return missing
    data = op_compatible(a, b, direction, resolve=lambda n: _resolve_type(n, ctx))
    return {
        "status": 200,
        "result": {"type": COMPATIBILITY_REPORT_TYPE, "data": data},
    }


def _op_converge_dispatch(
    params: dict[str, Any], ctx: "HandlerContext",
) -> dict[str, Any]:
    body = params.get("data", params) if isinstance(params, dict) else {}
    paths = body.get("type_paths")
    if not isinstance(paths, list) or len(paths) < 2:
        return _error(
            400,
            "invalid_request",
            "system/type:converge requires `type_paths` (>= 2 entries)",
        )
    if not all(isinstance(p, str) for p in paths):
        # Was silently filtered, which made `[1, 2]` answer *"requires >= 2
        # entries"* — a message about a defect the request does not have, and
        # the filtered list is also what let the length check inside
        # `op_converge` stay reachable behind a guard that had already passed.
        return _error(
            400,
            "invalid_request",
            "system/type:converge `type_paths` entries must be strings",
        )
    missing = _unresolvable(ctx, *paths)
    if missing is not None:
        return missing
    try:
        result = op_converge(paths, resolve=lambda n: _resolve_type(n, ctx))
    except ValueError as exc:  # pragma: no cover — both arms guarded above
        return _error(400, "invalid_request", str(exc))
    return {"status": 200, "result": result}


def _op_adopt_dispatch(
    params: dict[str, Any], ctx: "HandlerContext",
) -> dict[str, Any]:
    body = params.get("data", params) if isinstance(params, dict) else {}
    source_path = body.get("source_path")
    local_name = body.get("local_name")
    if not isinstance(source_path, str):
        return _error(
            400, "invalid_request", "system/type:adopt requires `source_path`",
        )
    if local_name is not None and not isinstance(local_name, str):
        return _error(
            400, "invalid_request", "`local_name` must be a string when present",
        )
    # Local + remote resolution both use the same emit pathway here —
    # cross-peer adopt is a wire/connection concern handled by the
    # peer's outbound dispatch elsewhere; the op itself just needs a
    # resolver for each side.
    missing = _unresolvable(ctx, source_path)
    if missing is not None:
        return missing
    # No `except ValueError` arm, and its absence is load-bearing. `op_adopt`
    # raises for exactly one reason — the source did not resolve — which the
    # gate above now decides. Keeping the arm as "defence" left two independent
    # paths producing one wire answer, so **unarming the gate changed nothing
    # observable and no mutation could redden the row**: measured, 33/33 green
    # with the gate deleted. A dead arm that silently substitutes for a gate is
    # the same defect as two spellings of one refusal, wearing safety as a
    # costume. `converge`/`reconcile` keep theirs because theirs answers a
    # *different* status for *different* causes, which is why their mutation
    # fires.
    result = op_adopt(
        source_path=source_path,
        local_name=local_name,
        resolve_remote=lambda n: _resolve_type(n, ctx),
        resolve_local=lambda n: _resolve_type(n, ctx),
    )
    return {"status": 200, "result": result}


def _op_reconcile_dispatch(
    params: dict[str, Any], ctx: "HandlerContext",
) -> dict[str, Any]:
    body = params.get("data", params) if isinstance(params, dict) else {}
    paths = body.get("type_paths")
    strategy = body.get("strategy")
    if not isinstance(paths, list) or len(paths) < 2:
        return _error(
            400,
            "invalid_request",
            "system/type:reconcile requires `type_paths` (>= 2 entries)",
        )
    if not all(isinstance(p, str) for p in paths):
        return _error(
            400,
            "invalid_request",
            "system/type:reconcile `type_paths` entries must be strings",
        )
    # Hoisted out of `op_reconcile`, and the hoist is the point rather than
    # tidiness: the new lookup gate below would otherwise sit *ahead* of the
    # enum check, so a request that is wrong in both dimensions would answer
    # `404` for a `strategy` the operation cannot perform under at all. A
    # structural defect of the request is decided before a lookup miss — the
    # order `compare`/`compatible` already had, made explicit here instead of
    # inherited from which check happened to be written first.
    if strategy not in {"intersect", "union", "prefer"}:
        return _error(
            400, "invalid_request",
            "system/type:reconcile requires `strategy` (intersect|union|prefer)",
        )
    missing = _unresolvable(ctx, *paths)
    if missing is not None:
        return missing
    try:
        result = op_reconcile(
            paths,
            strategy=strategy,
            resolve=lambda n: _resolve_type(n, ctx),
        )
    except ValueError as exc:  # pragma: no cover — all three arms guarded above
        return _error(400, "invalid_request", str(exc))
    return {"status": 200, "result": {"type": RECONCILE_RESULT_TYPE, "data": result}}


# ---------------------------------------------------------------------------
# validate (§2.3)
# ---------------------------------------------------------------------------


@dataclass
class _Violation:
    field: str
    kind: str               # "structural" | "constraint" | "unknown_constraint"
    reason: str
    constraint: str | None = None

    def as_dict(self) -> dict[str, Any]:
        """Flat wire shape for `array_of system/type/violation`.

        Per the entity-field-annotation rule (matching Go + the
        existing core/query/match convention): only an explicit
        `type_ref: "core/entity"` carries a `{type, data}` wrapper.
        Named type_refs like `system/type/violation` mean a flat
        record matching that type's `fields` shape. The
        cross-impl validate-peer test decodes flat; Python now
        emits flat to match.
        """
        out: dict[str, Any] = {
            "field": self.field,
            "kind": self.kind,
            "reason": self.reason,
        }
        if self.constraint is not None:
            out["constraint"] = self.constraint
        return out


async def _op_validate(
    params: dict[str, Any],
    ctx: "HandlerContext",
) -> dict[str, Any]:
    body = params.get("data", params) if isinstance(params, dict) else {}
    entity = body.get("entity")
    if not isinstance(entity, dict):
        return _error(
            400,
            "invalid_request",
            "system/type:validate requires `entity` (a `{type, data}` dict)",
        )

    # Core §3.10 as `-38-D` D1 writes it: *"`type_name` absent means the
    # entity's own type `[MUST]`. With `type_name` and `entity.type` both
    # absent, the answer is `400 invalid_request`."* Strategy 1 resolves the
    # name through the `system/type/{name}` path convention.
    #
    # ⛔ **The member was `type_path`** (`EXTENSION-TYPE` §8.3). D1 renames it
    # on the wire, and a sender that still writes `type_path` is now validated
    # against the entity's own type — the member is unknown, and ignored.
    # A present `type_name` that is not a type name is the request's shape,
    # not a fall-through to `entity.type`.
    if body.get("type_name") is not None:
        type_name = body["type_name"]
        if not isinstance(type_name, str) or not type_name:
            return _error(
                400,
                "invalid_request",
                "system/type:validate `type_name` is not a system/type/name",
            )
    else:
        type_name = entity.get("type")
    if not isinstance(type_name, str) or not type_name:
        return _error(
            400,
            "invalid_request",
            "system/type:validate requires either params.type_name or entity.type",
        )

    # ⭐ **A failure that is inside no member names `field: ""`** (core -M
    # Am. 1 §9.5 (e)): *"When no member failed (for example, `data` is not a
    # map), `field` is the empty string."* The three arms below — the type
    # does not resolve, its `extends` chain does not, `data` is not what the
    # type's slot holds — are each a failure of no member of `data`.
    #
    # ⛔ **They named `type`, `extends` and `data`** (our SA-PY-158): `type`
    # is the entity's, not a member of its `data`, and `extends` and `data`
    # are no members of an instance's `data` at all — three locations a
    # reader would look for and not find.
    entity_data = entity.get("data")

    # §9.5 (c), NATIVE-TYPE-SYSTEM §5.5.2: *"Validate as the primitive
    # type."* A type that is, or only extends, a primitive validates its
    # `data` as that primitive — never as a record.
    descent = _Descent(ctx)
    shape = descent.shape(type_name)
    if shape.primitive is not None:
        reason = _primitive_check(shape.primitive, entity_data)
        return _ok_result(
            valid=reason is None,
            violations=[] if reason is None else [
                _Violation(field="", kind="structural", reason=(
                    reason if shape.primitive == type_name
                    else f"type {type_name} extends {shape.primitive}: {reason}"
                )),
            ],
            unevaluated_fields=[],
        )

    type_def = _resolve_type(type_name, ctx)
    if type_def is None:
        return _ok_result(
            valid=False,
            violations=[
                _Violation(
                    field="",
                    kind="structural",
                    reason=f"type definition not found: system/type/{type_name}",
                )
            ],
            unevaluated_fields=[],
        )

    # Walk extends chain to build effective field set + collect
    # unevaluated extension surfaces from every link in the chain.
    fields, unevaluated, walk_error = _effective_fields(type_def, ctx)
    if walk_error is not None:
        return _ok_result(
            valid=False,
            violations=[
                _Violation(field="", kind="structural", reason=walk_error)
            ],
            unevaluated_fields=sorted(unevaluated),
        )

    if not isinstance(entity_data, dict):
        return _ok_result(
            valid=False,
            violations=[
                _Violation(
                    field="",
                    kind="structural",
                    reason="entity.data is not an object",
                )
            ],
            unevaluated_fields=sorted(unevaluated),
        )

    violations: list[_Violation] = []

    # Phase 1: structural validation. Required fields present, and every
    # member of its declared type, descending into it (core §3.10, -M M3).
    # The count runs along one path from the entity's own type (core -M Am. 2
    # §10.3): its `extends` links are levels its members' descent starts at.
    structural, unchecked = _structural_check(
        entity_data, fields, descent, shape.links,
    )
    violations.extend(structural)
    unevaluated.update(f"fields.{name}" for name in unchecked)

    # Phase 2: constraint dispatch — only run when structural is clean
    # per §2.3. The spec permits early termination *or* comprehensive
    # collection; we early-terminate at the phase boundary per the
    # natural-fall-out of the pseudocode.
    if not violations:
        violations.extend(await _constraint_phase(entity_data, fields, ctx))

    # Phase 3 (this extension): narrowing verification per §6.4. Runs
    # only when the input entity *is* a type definition itself and
    # carries an ``extends`` chain — that's the case where Liskov
    # substitution applies and the §6.2 constraint table is meaningful.
    # The spec frames this as "verified when a type definition with
    # `extends` is registered or validated" (§6.4).
    if entity.get("type") == "system/type" and "extends" in entity_data:
        for vd in verify_narrowing(
            entity_data,
            resolve_type=lambda n: _resolve_type(n, ctx),
        ):
            violations.append(
                _Violation(
                    field=vd["field"],
                    kind=vd["kind"],
                    reason=vd["reason"],
                    constraint=vd.get("constraint"),
                )
            )

    return _ok_result(
        valid=not violations,
        violations=violations,
        unevaluated_fields=sorted(unevaluated),
    )


# ---------------------------------------------------------------------------
# Type resolution + effective-fields walking (§1.5 Strategy 1, §6)
# ---------------------------------------------------------------------------


def _resolve_type(name: str, ctx: "HandlerContext") -> dict[str, Any] | None:
    """Strategy 1 lookup: ``system/type/{name}`` via the local tree.

    Returns the type-definition entity's `data` dict, or None when
    the lookup misses. Per §1.5 graph-integrity invariant 1, name →
    definition is deterministic within a peer.
    """
    emit = getattr(ctx, "emit_pathway", None)
    if emit is None:
        return None
    entity = get_type_entity(name, emit.content_store, emit.entity_tree)
    if entity is None:
        return None
    if not isinstance(entity.data, dict):
        return None
    return entity.data


def _effective_fields(
    type_data: dict[str, Any],
    ctx: "HandlerContext",
) -> tuple[dict[str, dict[str, Any]], set[str], str | None]:
    """Walk the `extends` chain and union the field surfaces.

    Returns ``(fields, unevaluated, error)`` where ``error`` is
    populated when the walk fails (cycle, parent not found). Per
    §1.5 invariant 3, cycle detection MUST run at the graph level
    and fail closed.
    """
    fields: dict[str, dict[str, Any]] = {}
    unevaluated: set[str] = set()
    own = type_data.get("name")
    # Keyed on the name each parent is LOOKED UP by, which is always text: a
    # stored definition's own `data.name` need not be (see
    # `type_analysis._effective_fields`, where keying on it never ended).
    visited: set[str] = {own} if isinstance(own, str) else set()

    chain: list[dict[str, Any]] = []
    cursor: dict[str, Any] | None = type_data
    while cursor is not None:
        chain.append(cursor)

        # Surface any unknown top-level keys on this link of the
        # chain (§8.4 honesty contract).
        for key in cursor:
            if key not in _TYPEDEF_KNOWN_KEYS:
                unevaluated.add(key)

        parent_name = cursor.get("extends")
        if not isinstance(parent_name, str) or not parent_name:
            break
        # Each link followed is a level (core -M Am. 2 §10.3), and past
        # MAX_VALIDATE_LEVELS the chain is not satisfied: a chain the walk did
        # not finish was not shown to hold. ⛔ This stopped one link short —
        # the 64th link followed already failed.
        if len(chain) > MAX_VALIDATE_LEVELS:
            return fields, unevaluated, _too_deep()
        if parent_name in visited:
            return fields, unevaluated, f"extends cycle detected at {parent_name}"
        visited.add(parent_name)
        cursor = _resolve_type(parent_name, ctx)
        if cursor is None:
            return (
                fields,
                unevaluated,
                f"extends parent not resolvable: system/type/{parent_name}",
            )

    # Walk parents-to-child so child overrides win on key collision.
    for link in reversed(chain):
        link_fields = link.get("fields")
        if not isinstance(link_fields, dict):
            continue
        for fname, fspec in link_fields.items():
            if not isinstance(fspec, dict):
                # Unknown shape — surface and skip.
                unevaluated.add(f"fields.{fname}")
                continue
            fields[fname] = fspec
            # Also surface field-spec extension keys for visibility.
            for key in fspec:
                if key not in _FIELDSPEC_KNOWN_KEYS:
                    unevaluated.add(f"fields.{fname}.{key}")

    return fields, unevaluated, None


# ---------------------------------------------------------------------------
# Phase 1 — structural check
# ---------------------------------------------------------------------------


#: NATIVE-TYPE-SYSTEM §3.1 — the eight primitives. A type whose ``extends``
#: chain reaches one of these is an extended (§5.5.2) or structured (§5.5.3)
#: primitive and is *"validated as the primitive type"*, never as a record —
#: ``system/hash`` declares ``fields`` and is still a byte string.
_PRIMITIVES = frozenset({
    "primitive/string",
    "primitive/bytes",
    "primitive/uint",
    "primitive/int",
    "primitive/float",
    "primitive/bool",
    "primitive/null",
    "primitive/any",
})

#: ⭐ **`validate` descends exactly MAX_VALIDATE_LEVELS (64) levels, counted
#: as core `-M` Amendment 2 §10.3 counts them**, and past them the value is not
#: satisfied: *"A level is one step of resolution or descent: an `extends` link
#: followed, or a `type_ref` followed into a nested value. A value whose
#: validation needs more is not satisfied: `valid` is `false`, and `field` is
#: the top-level member it was under."* The count runs along one path from the
#: entity's own type. An `array_of` element, a `map_of` key or value and a
#: `union_of` variant are not levels: each is the same value's shape, not a
#: type followed into a nested one.
#:
#: ⛔ **This counted nesting levels of the VALUE** — every array element and
#: every record's members one level below it, bound at the §4.10(d) receive
#: bound — which is go's defect 5 (go `-10-b` §2 item 3) in this peer too: a
#: type nesting itself through `array_of` spent two per record, so 34 of its
#: records failed closed where §10.3 admits 64. And the `extends` walks stopped
#: one link short of 64.
#:
#: What still bounds this walk's Python stack is the value: it recurses only
#: where the value nests, and a received value nests no deeper than §4.10(d)'s
#: bound on its frame (`MAX_RECEIVE_NESTING_DEPTH`).
def _too_deep() -> str:
    return (
        f"validation goes deeper than {MAX_VALIDATE_LEVELS} levels "
        f"(NATIVE-TYPE-SYSTEM §15.3, core -M Am. 2 §10.3)"
    )


class _Unchecked:
    """A member this validator could not judge — see :class:`_Descent`."""

    __slots__ = ()


#: The walk's third answer beside ``None`` (conforms) and a reason (does not).
_UNCHECKED = _Unchecked()

_Verdict = str | _Unchecked | None


@dataclass
class _Shape:
    """What a ``type_ref`` names, as far as a value's shape is concerned.

    Exactly one of the three is set: the primitive the value is validated as,
    the record's effective fields, or why the name does not resolve. ``links``
    is the `extends` links followed to reach it, each a level (core `-M` Am. 2
    §10.3) — the link to a primitive among them.
    """

    primitive: str | None = None
    fields: dict[str, dict[str, Any]] | None = None
    unresolved: str | None = None
    links: int = 0


class _Descent:
    """NATIVE-TYPE-SYSTEM §7.3 ``validate_value``, descending (core -M M3).

    Answers, for one value against one field-spec, ``None`` (of its declared
    type), a reason (not), or :data:`_UNCHECKED` (not judged here).

    **A definition the walk cannot resolve fails the member CLOSED** — a
    ``type_ref`` naming no type, a broken or cyclic ``extends`` chain under it,
    a field-spec with none of §4.2's five primary members or a ``union_of``
    with no variants. NATIVE-TYPE-SYSTEM §6.1 makes an unresolvable name an
    error and §6.2 a cycle one; EXTENSION-TYPE §1.5 invariant 3: *"A cycle in
    the `extends` graph fails type resolution closed"*; and this op already
    answers ``valid: false`` when the top-level type, or its own ``extends``
    chain, does not resolve. A member whose declared type cannot be resolved
    was not shown to be of it.

    **So does one that needs more than MAX_VALIDATE_LEVELS levels** (core
    `-M` Am. 2 §10.3; :func:`_too_deep`). ``level`` is the levels spent on the
    path so far.

    **Only this validator's own gap is :data:`_UNCHECKED`** — reported in
    ``unevaluated_fields`` (*"fields the validator could not interpret"*,
    core §3.10) with ``valid`` unmoved: a ``type_param``, because §6.6's
    ``resolve_generic`` is not built here.
    """

    def __init__(self, ctx: HandlerContext) -> None:
        self._ctx = ctx
        self._shapes: dict[str, _Shape] = {}

    # -- type_ref resolution (§1.5 Strategy 1, §5.5, §6.1) ---------------

    def shape(self, name: str) -> _Shape:
        if name in _PRIMITIVES:
            return _Shape(primitive=name)
        cached = self._shapes.get(name)
        if cached is None:
            cached = self._shapes[name] = self._resolve_shape(name)
        return cached

    def _resolve_shape(self, name: str) -> _Shape:
        type_def = _resolve_type(name, self._ctx)
        if type_def is None:
            return _Shape(unresolved=f"type definition not found: system/type/{name}")
        # §5.5.2 / §5.5.3: an extends chain reaching a primitive makes this
        # type that primitive, whatever `fields` it declares. §6.2: the chain
        # is walked with a visited set, and a cycle fails closed. Each link
        # followed is a level (-M Am. 2 §10.3), the link to the primitive too.
        visited = {name}
        cursor = type_def
        links = 0
        while True:
            parent = cursor.get("extends")
            if not isinstance(parent, str) or not parent:
                break
            links += 1
            if links > MAX_VALIDATE_LEVELS:
                return _Shape(unresolved=_too_deep())
            if parent in _PRIMITIVES:
                return _Shape(primitive=parent, links=links)
            if parent in visited:
                return _Shape(unresolved=f"extends cycle detected at {parent}")
            visited.add(parent)
            nxt = _resolve_type(parent, self._ctx)
            if nxt is None:
                return _Shape(
                    unresolved=f"extends parent not resolvable: system/type/{parent}"
                )
            cursor = nxt
        fields, _unevaluated, error = _effective_fields(type_def, self._ctx)
        if error is not None:
            return _Shape(unresolved=error)
        # §2.8: a named type that is not a primitive is a "bare value record"
        # — a map — even when it declares no fields.
        return _Shape(fields=fields, links=links)

    # -- §7.3 validate_value --------------------------------------------

    def value(self, value: Any, spec: Any, level: int) -> _Verdict:
        """``value`` against ``spec``, ``level`` levels down the path.

        `array_of`, `map_of` and `union_of` spend no level (-M Am. 2 §10.3):
        an element, a key, a value and a variant are judged at the level of
        the member that holds them."""
        if not isinstance(spec, dict):
            return "field-spec is not a map"

        if "array_of" in spec:
            if not isinstance(value, list):
                return "expected array (field has array_of)"
            return _first(
                (f"element {i}", self.value(el, spec["array_of"], level))
                for i, el in enumerate(value)
            )

        if "map_of" in spec:
            if not isinstance(value, dict):
                return "expected map (field has map_of)"
            # NATIVE-TYPE-SYSTEM §7.3's key arm, `primitive/string` when no
            # `key_type` is declared: -M Am. 2 §10.4, *"`map_of` (its keys and
            # its values)"* — the key type is part of the declared type.
            key_spec = {"type_ref": spec.get("key_type", "primitive/string")}
            return _first(
                pair
                for k, v in value.items()
                for pair in (
                    (f"key {k!r}", self.value(k, key_spec, level)),
                    (f"value at {k!r}", self.value(v, spec["map_of"], level)),
                )
            )

        if "union_of" in spec:
            return self._union(value, spec["union_of"], level)

        if "type_ref" in spec:
            return self._type_ref(value, spec["type_ref"], level)

        if "type_param" in spec:
            # §7.3 makes a `type_param` reaching validation an error, because
            # §6.6's `resolve_generic` has substituted every bound one first.
            # That substitution is not built here, so the gap is ours.
            return _UNCHECKED

        # §4.2: *"Implementations MUST reject field-specs that contain zero"*
        # of the five primary members.
        return "field-spec declares none of type_ref, array_of, map_of, union_of, type_param"

    def _type_ref(self, value: Any, ref: Any, level: int) -> _Verdict:
        """A `type_ref`: the `type_ref` descended is a level, and so is each
        `extends` link of the type it reaches (-M Am. 4 §12, Am. 5 §13: *"each
        `type_ref` descended and each `extends` link of the type it reaches"*).

        ⛔ **The `type_ref` was a level only when it reached a record** (the
        descent into its value), so a member typed N links above a primitive
        cost N, not 1 + N: VIOLATION-FIELD-6 at 64 links (65 levels) was
        `valid: true` here. go `-10-j` R3 found the same at go.
        """
        if not isinstance(ref, str):
            return "type_ref is not a type name"
        shape = self.shape(ref)
        if shape.unresolved is not None:
            return f"declared type {ref} does not resolve ({shape.unresolved})"
        level += 1 + shape.links
        if level > MAX_VALIDATE_LEVELS:
            return f"declared {ref}: {_too_deep()}"
        if shape.primitive is not None:
            return _primitive_check(shape.primitive, value)
        if not isinstance(value, dict) or shape.fields is None:
            return f"declared {ref}, a record type, and the value is not a map"
        return self.members(value, shape.fields, level)

    def _union(self, value: Any, variants: Any, level: int) -> _Verdict:
        """§7.3.1: the value is of the union's type when it is of ANY
        variant's. Undecided — no variant matched and one could not be
        judged — is :data:`_UNCHECKED`, not a failure."""
        if not isinstance(variants, list) or not variants:
            return "union_of declares no variants"
        undecided = False
        for variant in variants:
            verdict = self.value(value, variant, level)
            if verdict is None:
                return None
            if isinstance(verdict, _Unchecked):
                undecided = True
        if undecided:
            return _UNCHECKED
        return "matches no variant of union_of"

    def members(
        self,
        data: dict[str, Any],
        fields: dict[str, dict[str, Any]],
        level: int,
    ) -> _Verdict:
        """A record's members: §7.2's presence rule, then each by its spec."""
        return _first(
            (f"member {name}", self.member(data, name, fields[name], level))
            for name in fields
        )

    def member(
        self,
        data: dict[str, Any],
        name: str,
        spec: dict[str, Any],
        level: int,
    ) -> _Verdict:
        optional = spec.get("optional") is True
        if name not in data:
            # §7.2: an absent member with a `default` is valid; one without
            # is valid only when `optional`.
            if optional or "default" in spec:
                return None
            return "required field is missing"
        value = data[name]
        # An optional array/map member holding null is accepted, as it was
        # before the descent (§2.4 makes null distinct from absent; not
        # moved here, because M3 does not ask it to be).
        if value is None and optional and ("array_of" in spec or "map_of" in spec):
            return None
        return self.value(value, spec, level)


def _first(verdicts: Iterable[tuple[str, _Verdict]]) -> _Verdict:
    """The first failure, prefixed with where it is; else unchecked if any
    part was; else ``None``. Which nested failure is named, and how, is the
    ``reason``'s business — *"for a person and never compared"* (core §3.10)."""
    undecided = False
    for where, verdict in verdicts:
        if isinstance(verdict, _Unchecked):
            undecided = True
        elif verdict is not None:
            return f"{where}: {verdict}"
    return _UNCHECKED if undecided else None


def _structural_check(
    entity_data: dict[str, Any],
    fields: dict[str, dict[str, Any]],
    descent: _Descent,
    level: int,
) -> tuple[list[_Violation], list[str]]:
    """Required-field presence, and every member of its declared type.

    Returns ``(violations, unchecked)`` — ``unchecked`` names the top-level
    members the walk could not judge (:class:`_Descent`). ``level`` is the
    `extends` links the entity's own type spent (-M Am. 2 §10.3).

    **`field` is the TOP-LEVEL member** (core §3.10 as -M M3 states it):
    *"`field` names the member of the entity's `data` whose check failed —
    for a failure inside a member, that member."* A nested defect makes its
    top-level member not of its declared type, so one violation per failing
    member, never a dotted path — a `map_of` key may itself contain a `.`.
    """
    out: list[_Violation] = []
    unchecked: list[str] = []
    for fname in fields:
        verdict = descent.member(entity_data, fname, fields[fname], level)
        if isinstance(verdict, _Unchecked):
            unchecked.append(fname)
        elif verdict is not None:
            out.append(_Violation(field=fname, kind="structural", reason=verdict))
    return out, unchecked


def value_type_violation(
    value: Any, type_name: str, ctx: HandlerContext,
) -> str | None:
    """Why ``value`` is not a ``type_name``, or ``None`` when it is.

    This is the same descent `validate` runs (NATIVE-TYPE-SYSTEM §7.3
    ``validate_value``, core -M M3), against this peer's registered types and
    through every type ``type_name`` names. It is for a handler judging its
    own ``params`` against its ``input_type``: core §5.2 member types stops at
    ``params.data``, which is *"the handler's to judge (`400
    invalid_params`)"*. A definition that does not resolve fails closed, as it
    does at `validate`. A member this validator cannot judge (:data:`_UNCHECKED`)
    is not a defect in the value, so it conforms here.
    """
    verdict = _Descent(ctx).value(value, {"type_ref": type_name}, 0)
    return verdict if isinstance(verdict, str) else None


def _primitive_check(type_ref: str, value: Any) -> str | None:
    """Best-effort shape check for primitive type_refs.

    Returns an error message or None when the value satisfies the
    primitive. Mirrors ENTITY-NATIVE-TYPE-SYSTEM §3 primitives.
    """
    if type_ref == "primitive/any":
        return None
    if type_ref == "primitive/null":
        return None if value is None else "expected null"
    if type_ref == "primitive/bool":
        return None if isinstance(value, bool) else "expected bool"
    if type_ref == "primitive/string":
        return None if isinstance(value, str) else "expected string"
    if type_ref == "primitive/bytes":
        return (
            None if isinstance(value, (bytes, bytearray)) else "expected bytes"
        )
    if type_ref == "primitive/uint":
        if isinstance(value, bool):
            return "expected uint"
        return (
            None
            if isinstance(value, int) and value >= 0
            else "expected uint"
        )
    if type_ref == "primitive/int":
        if isinstance(value, bool):
            return "expected int"
        return None if isinstance(value, int) else "expected int"
    if type_ref == "primitive/float":
        if isinstance(value, bool):
            return "expected float"
        return (
            None if isinstance(value, (int, float)) else "expected float"
        )
    return None  # :class:`_Descent` passes only the eight, each handled above


# ---------------------------------------------------------------------------
# Phase 2 — constraint dispatch (§2.2 / §5.4)
# ---------------------------------------------------------------------------


async def _constraint_phase(
    entity_data: dict[str, Any],
    fields: dict[str, dict[str, Any]],
    ctx: "HandlerContext",
) -> list[_Violation]:
    out: list[_Violation] = []
    for fname, fspec in fields.items():
        if fname not in entity_data:
            continue  # §2.4: absent optional fields skip constraints.
        constraints = fspec.get("constraints")
        if not isinstance(constraints, list) or not constraints:
            continue
        value = entity_data[fname]
        for constraint in constraints:
            if not isinstance(constraint, dict):
                out.append(
                    _Violation(
                        field=fname,
                        kind="unknown_constraint",
                        reason="constraint entry is not a `{type, data}` object",
                    )
                )
                continue
            c_type = constraint.get("type")
            c_data = constraint.get("data") or {}
            if not isinstance(c_type, str):
                out.append(
                    _Violation(
                        field=fname,
                        kind="unknown_constraint",
                        reason="constraint missing `type`",
                    )
                )
                continue

            verdict = await _dispatch_constraint(value, c_type, c_data, ctx)
            if verdict.get("valid") is True:
                continue
            kind = verdict.get("violation_kind", "constraint")
            out.append(
                _Violation(
                    field=fname,
                    kind=kind,
                    constraint=c_type,
                    reason=verdict.get("reason", "constraint failed"),
                )
            )
    return out


async def _dispatch_constraint(
    value: Any,
    constraint_type: str,
    constraint_data: dict[str, Any],
    ctx: "HandlerContext",
) -> dict[str, Any]:
    """Dispatch one constraint via `ctx.execute()` per §2.2.

    Returns `{valid, reason?, violation_kind?}`. ``violation_kind`` is
    set to ``"unknown_constraint"`` when the constraint handler is
    missing or when the handler itself reports unknown semantics
    (consistent with §1.2 fail-closed).
    """
    request = {
        "data": {
            "value": value,
            "constraint_type": constraint_type,
            "constraint_data": constraint_data,
        }
    }
    try:
        result = await ctx.execute(constraint_type, "validate", request)
    except Exception as exc:  # pragma: no cover — defensive; ctx.execute returns ExecuteResult
        return {
            "valid": False,
            "reason": f"constraint_dispatch_failed: {exc}",
            "violation_kind": "unknown_constraint",
        }

    if not result.ok:
        # Dispatch resolved but the handler refused — treat the
        # underlying constraint as unevaluable (§1.2 fail-closed).
        msg = result.error or f"dispatch failed with status {result.status}"
        return {
            "valid": False,
            "reason": f"constraint_dispatch_failed: {msg}",
            "violation_kind": "unknown_constraint",
        }

    body = (result.result or {}).get("data") or {}
    if body.get("valid") is True:
        return {"valid": True}

    reason = body.get("reason") or "constraint failed"
    # Heuristic: the standard handler's "unknown constraint type: …"
    # reason maps to §1.2's unknown_constraint kind. Same for "unknown
    # format: …". Anything else is a regular constraint failure.
    kind = (
        "unknown_constraint"
        if reason.startswith("unknown constraint type:")
        or reason.startswith("unknown format:")
        else "constraint"
    )
    return {"valid": False, "reason": reason, "violation_kind": kind}


# ---------------------------------------------------------------------------
# Result shaping
# ---------------------------------------------------------------------------


def _ok_result(
    *,
    valid: bool,
    violations: list[_Violation],
    unevaluated_fields: list[str],
) -> dict[str, Any]:
    data: dict[str, Any] = {"valid": valid}
    if violations:
        data["violations"] = [v.as_dict() for v in violations]
    if unevaluated_fields:
        data["unevaluated_fields"] = unevaluated_fields
    return {"status": 200, "result": {"type": _VALIDATE_RESULT_TYPE, "data": data}}


__all__ = [
    "TYPE_HANDLER_PATTERN",
    "type_handler",
]
