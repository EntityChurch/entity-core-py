"""Handlers handler — V7 §6.2 system/handler.

Manages handler lifecycle. The `register` operation decomposes a manifest
into interface + handler entities, installs type definitions, and creates
the handler's capability grant. The `unregister` operation reverses these
steps. See V7 §6.1, §6.2, §3.12.
"""

from __future__ import annotations

import time
from typing import Any

from entity_core.capability.delegation import mint_within_presented
from entity_core.capability.grant_signing import (
    build_signed_handler_grant,
    grant_signature_path,
)
from entity_core.handlers.context import HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_core.types.registry import _normalize_pattern, bound_expression
from entity_handlers._chain_proof import (
    effect_at,
    keep_callers_chain,
    mint_carry_under,
    release_chain_proof,
    retain_while_bound,
)
from entity_handlers._common import at_a_callers_request as _at_a_callers_request
from entity_handlers._common import (
    caller_authority_refusal as _caller_authority_refusal,
)
from entity_handlers._common import caller_capability_data as _caller_capability_data
from entity_handlers._common import caller_grants as _caller_grants
from entity_handlers._common import error_response as _error
from entity_handlers._common import relative_under, require_single_resource_target

HANDLERS_HANDLER_PATTERN = "system/handler"


# ---------------------------------------------------------------------------
# Type definitions (V7 §3.12)
# ---------------------------------------------------------------------------

HANDLERS_TYPE_DEFS: list[dict[str, Any]] = [
    {
        "name": "system/handler/register-request",
        "description": "Register-request entity for system/handler:register",
        "fields": {
            "manifest": {"type_ref": "system/handler/manifest"},
            "types": {"map_of": {"type_ref": "system/type"}, "optional": True},
            "requested_scope": {
                "array_of": {"type_ref": "system/capability/grant-entry"},
                "optional": True,
            },
        },
    },
    {
        "name": "system/handler/register-result",
        "description": "Register-result entity returned by system/handler:register",
        "fields": {
            "pattern": {"type_ref": "system/tree/path"},
            "grant": {"type_ref": "system/capability/token"},
        },
    },
]


def _register_type_defs(emit_pathway: Any) -> None:
    """Install handler type definitions at system/type/*."""
    ctx = EmitContext.bootstrap()
    for type_def in HANDLERS_TYPE_DEFS:
        type_entity = Entity(type="system/type", data=type_def)
        emit_pathway.emit(f"system/type/{type_def['name']}", type_entity, ctx)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _decompose_manifest(
    manifest_data: dict[str, Any], entity_tree: Any = None,
) -> tuple[Entity, Entity, str, str]:
    """Decompose a manifest into (interface_entity, handler_entity,
    interface_path, storage_pattern) per V7 §6.2 process_registration.

    Returns the storage_pattern (canonical pattern path with trailing /*
    stripped) — that's where the handler entity is bound.

    ``entity_tree`` is the registering peer's: an entity-native handler's
    ``expression`` is the hash bound at its ``expression_path`` NOW, read
    there (core ``-J`` J1) — never taken from the manifest.
    """
    pattern = manifest_data["pattern"]
    storage_pattern = _normalize_pattern(pattern)
    interface_path = f"system/handler/{storage_pattern}"

    interface_entity = Entity(
        type="system/handler/interface",
        data={
            "pattern": pattern,
            "name": manifest_data["name"],
            "operations": manifest_data["operations"],
        },
    )

    handler_data: dict[str, Any] = {"interface": interface_path}
    if manifest_data.get("max_scope") is not None:
        handler_data["max_scope"] = manifest_data["max_scope"]
    if manifest_data.get("internal_scope") is not None:
        handler_data["internal_scope"] = manifest_data["internal_scope"]
    if manifest_data.get("expression_path") is not None:
        handler_data["expression_path"] = manifest_data["expression_path"]
        # ⛔ core -J J1 (§6.2 write 2): `register` records the hash bound at
        # `expression_path`, and dispatch runs only that expression (§6.1).
        # Absent when nothing is bound. A later `tree:put` at the path is a
        # different party's act — authority to `put` there is not authority
        # to `register` — and runs nothing. Stored, never published: the
        # `system/type/system/handler` block stays §9.5's until -J folds.
        recorded = (
            bound_expression(entity_tree, manifest_data["expression_path"])
            if entity_tree is not None else None
        )
        if recorded is not None:
            handler_data["expression"] = recorded
    # S-13: carry the declared constraint keys through to the entity the
    # dispatcher reads. A handler that declares none simply omits the field,
    # which is a *different* state from the dispatcher not having resolved
    # declarations at all — the first makes every constraint-bearing grant
    # entry unreadable here, the second skips the test.
    if manifest_data.get("constraint_keys") is not None:
        handler_data["constraint_keys"] = manifest_data["constraint_keys"]

    handler_entity = Entity(type="system/handler", data=handler_data)
    return interface_entity, handler_entity, interface_path, storage_pattern


# ---------------------------------------------------------------------------
# register / unregister
# ---------------------------------------------------------------------------

async def _handle_register(
    params_data: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """V7 §6.2 register: install interface + handler + grant + types.

    Per PROPOSAL-PATH-AS-RESOURCE-HYGIENE (P-V7-1): the handler pattern
    is derived from ctx.resource.targets[0] (= system/handler/{pattern}).
    manifest.pattern policy: absent → derive; present + matches → use;
    present + disagrees → reject 400 manifest_pattern_mismatch.
    """
    # §6.13 (0.8.2.20): *"Both `register` and `unregister` derive the pattern
    # from **`effective_targets(EXECUTE.resource, local_peer_id)[0]`** — never
    # from `EXECUTE.resource.targets[0]` [MUST]"*, with all three §3.3 arms
    # named for this operation by name: more than one -> `ambiguous_resource`,
    # zero (absent, empty, **or one target the caller excluded**) ->
    # `path_required`, a single pattern -> `malformed_resource`.
    #
    # These two sites inlined the first two arms and were correct on both --
    # which is exactly what made them the sites nobody would revisit when
    # 0.8.2.20 added the third. `ctx.resource_targets` is already the
    # effective list (the dispatcher narrows once, at the authorizer), so the
    # only thing the inline form still bought was a third place for the row to
    # drift. One helper, three arms, both verbs.
    handler_path, resource_error = require_single_resource_target(
        ctx, "register requires a resource target (system/handler/{pattern}) "
             "— §6.2, §6.13, §3.2 path-as-resource",
    )
    if resource_error is not None:
        return resource_error
    assert handler_path is not None
    # ⛔ **Through `relative_under`, because a resource target has THREE valid
    # spellings and the inline `startswith` accepted one of them.** go's C
    # DRAFT 10 row addresses this verb with `/{peer_id}/system/handler/…`,
    # which is what its harness builds for every delegated call, and both
    # verbs answered `400 malformed_resource` — *"that is not a handler
    # pattern"* about a target that is one. Every local row spells the target
    # peer-relative, so nothing here could see it.
    derived = relative_under(ctx, handler_path, "system/handler/")
    if derived is None:
        return _error(400, "malformed_resource",
                      "register resource must be system/handler/{pattern} at "
                      "this peer, in any of §3.6's spellings")
    derived_pattern = derived
    if not derived_pattern:
        return _error(400, "malformed_resource",
                      "register resource missing pattern after system/handler/")

    # Override prohibition (EXTENSION-COMPUTE, override prohibition — v3.29):
    # the compute builtins are registered at bootstrap and MUST NOT be
    # overridden, so that two peers dispatching to e.g.
    # system/compute/builtins/arithmetic cannot disagree on what "add" means.
    #
    # This rule **stands on its own** and is the reason the block below it is
    # gone rather than narrowed. It used to describe itself as a subset of the
    # core `system/*` reservation; v3.29 removed that framing when 0.8.2.13
    # withdrew the reservation, and re-based it on what it actually is — a
    # **cross-peer determinism** requirement, not a namespace policy. That is
    # why this one is a MUST while local install policy is not, and why it
    # binds every installation path.
    #
    # Returns BEFORE any emit: a refusal that published the manifest, handler
    # entity or grant anyway satisfies a status-only check while defeating the
    # prohibition entirely (GUIDE-CONFORMANCE §2.4a's negative half).
    if (
        derived_pattern == "system/compute/builtins"
        or derived_pattern.startswith("system/compute/builtins/")
    ):
        return _error(403, "builtin_override_prohibited",
                      "handlers under system/compute/builtins/* MUST NOT be "
                      "overridden (EXTENSION-COMPUTE override prohibition, "
                      "v3.29 — a cross-peer determinism requirement)")

    # NOTE (0.8.2.13): a blanket `system/*` registration refusal used to sit
    # here, citing V7 §6.2's *"Implementations MUST NOT allow user-installed
    # handlers to register at `system/*` paths."* **That sentence is withdrawn
    # and is no longer a conformance requirement.** Do not restore it.
    #
    # §6.1 now reads: installation at a `system/*` path is authorized by *the
    # same mechanism as any other registration* — `register` derives its
    # pattern from `EXECUTE.resource.targets[0]`, and the standard dispatch
    # capability check on `resource` (§6.13) decides whether the caller may
    # install there. The protocol places no additional constraint on the
    # prefix.
    #
    # The withdrawal's reasoning is worth keeping because it is the argument
    # against re-adding this: the rule entered the spec as an unexplained row
    # in a migration table and was never justified afterwards; it named a
    # party — "user" — the specification does not define and cannot
    # distinguish from an operator or an extension author; and it was enforced
    # by a hardcoded prefix match **ahead of authorization**, so it overrode
    # the grant a deployment had deliberately issued. A peer that refuses
    # `system/*` registrations is applying deployment policy and remains
    # conformant; so does one that permits them. We permit, and the capability
    # check is the enforcement point.
    manifest = params_data.get("manifest")
    if not isinstance(manifest, dict):
        return _error(400, "invalid_request",
                      "register requires manifest field (system/handler/manifest entity)")

    manifest_data = manifest.get("data") if "data" in manifest else manifest
    if not isinstance(manifest_data, dict):
        return _error(400, "invalid_request", "manifest.data missing or not an object")

    name = manifest_data.get("name")
    operations = manifest_data.get("operations")
    if not name or not isinstance(operations, dict):
        return _error(400, "invalid_request",
                      "manifest.data must include name and operations")

    declared_pattern = manifest_data.get("pattern")
    if declared_pattern is not None and declared_pattern != derived_pattern:
        return _error(400, "manifest_pattern_mismatch",
                      "manifest.pattern does not match resource-derived pattern")

    # Use the resource-derived pattern as authoritative; fill it into the
    # manifest data passed to _decompose_manifest so downstream entities
    # carry the agreed-upon pattern.
    if declared_pattern is None:
        manifest_data = {**manifest_data, "pattern": derived_pattern}
    pattern = derived_pattern

    interface_entity, handler_entity, interface_path, storage_pattern = (
        _decompose_manifest(manifest_data, ctx.emit_pathway.entity_tree)
    )

    # ⭐ **S-15 (revision 14) — `grant_scope = requested_scope or
    # internal_scope or []`, and the mint is BOUNDED BY THE CALLER.**
    #
    # > *"Whenever a peer creates or signs authority because a caller asked
    # > — a handler's grant at `register`, a policy entry at `configure`, a
    # > token an extension mints on the caller's behalf — it is attenuated
    # > from the caller's presented capability."*
    #
    # ⛔ **The confused deputy this closes is this exact function.** An
    # operator grants Alice `system/handler:register` on `app/foo` and
    # nothing else. She registers a handler whose code she wrote with any
    # `requested_scope` — compared with **nothing** — or with none at all,
    # which fell to the wildcard default below, and the peer runs her code
    # under it. *"A one-hour token leaves a permanent handler, and revoking
    # the token leaves the handler running."* §3.6's `requested_scope`
    # comment changes from *"(attenuated from the peer root capability)"* —
    # a bound against **this peer's** whole authority — to *"(bounded by the
    # registrant's presented capability)"*.
    requested_scope = params_data.get("requested_scope")
    if requested_scope is not None:
        if not isinstance(requested_scope, list):
            return _error(400, "invalid_request",
                          "requested_scope must be an array of grant entries")
        grant_entries = requested_scope
    elif manifest_data.get("internal_scope") is not None:
        grant_entries = manifest_data["internal_scope"]
    else:
        # ⚠ **`[]`, not a wildcard.** This was `{handlers: ["*"],
        # operations: ["*"], resources: ["*"]}` — wider even than the
        # default self-grant, which at least omitted `peers` and scoped
        # resources to `/*/*`. A handler declaring nothing is the landed
        # pure-functional handler and its serve bound admits nothing.
        grant_entries = []

    if ctx.keypair is None:
        return _error(
            500, "internal_error",
            "system/handler:register requires peer keypair (not provided in HandlerContext)",
        )

    # S-15 rule 1 — **scope.** What it grants ⊆ what the presented capability
    # covers, by §6.2's subset relation for `request`; beyond it, `403
    # scope_exceeds_authority`.
    #
    # ⚠ **Read in the granter's frame** (§6.3, revision 13): a relative
    # pattern in the caller's capability names its *granter's* namespace, and
    # reading it in the local frame is how a foreign-granted `app/*` is taken
    # for ours.
    # ⭐ **A register with NO presented capability is the peer's own act, and
    # S-15 exempts it in terms.**
    #
    # > *"The peer's own acts — startup, local configuration, the handlers it
    # > registers itself — are not at a caller's request, carry no `parent`,
    # > and are bounded by what they declare."*
    #
    # ⚠ **This is not a bypass, and the reason is structural rather than a
    # policy decision here.** `system/handler` is not in the bootstrap set
    # (§4.6's `hello`/`identify` are the whole of it), so an EXECUTE arriving
    # on the wire is refused by the dispatcher before this handler runs
    # unless it presented a capability. The only way to reach this function
    # with none is in-process — the builder's own registrations, an operator
    # tool, a test context — which is exactly the class S-15 exempts. If a
    # bootstrap-reachable `register` is ever added, this arm becomes the hole
    # and the exemption has to be re-argued.
    #
    # ⛔ **Absent, not undecodable** (go `-20-c` §3 item 4): a capability that
    # is present and has no `grants` list is a caller's, and refuses here. It
    # read as the peer's own act, which minted the handler grant UNBOUNDED.
    at_a_callers_request = _at_a_callers_request(ctx)
    caller_grants = _caller_grants(ctx)
    refusal = _caller_authority_refusal(ctx, "a `register` at a caller's request")
    if refusal is not None:
        return refusal
    caller_cap = _caller_capability_data(ctx)

    # ⭐ **Core `-N` rule 4 (`register`'s pseudocode): the grant is judged as
    # a delegation from the authority register runs under, BEFORE scope.** A
    # caveat of its chain that forbids a child refuses `403
    # capability_denied`; an empty grant scope passes nothing on and is never
    # refused (N-e). The grant carries no `delegation_caveats` of its own: a
    # later mint by the handler reads them through its `minted_under`
    # (`delegation.chain_of`), and its lifetime is clamped below. `now` is
    # the grant's `created_at` and the ttl's origin — one clock read.
    now = int(time.time() * 1000)
    carry = None
    if at_a_callers_request:
        carry = mint_carry_under(ctx, None, now)
        if carry.denied is not None:
            if grant_entries:
                return _error(403, "capability_denied", f"register: {carry.denied}")
            carry = None

    if grant_entries and at_a_callers_request:
        # §5.5a surface 4 (X-12): the registered handler's grant in OUR
        # frame, the presented capability in its granter's. Both-in-the-
        # granter's-frame admitted `data/*` under a foreign leaf `data/*`.
        result = mint_within_presented(
            grant_entries, caller_grants, ctx.local_peer_id,
            ctx.caller_capability_granter_peer_id or ctx.local_peer_id,
        )
        ok, sub_err = result.valid, result.error
        if not ok:
            return _error(
                403, "scope_exceeds_authority",
                f"requested_scope exceeds the registrant's own authority "
                f"(S-15 rule 1): {sub_err}",
            )

    # S-15 rules 2 and 3 — **time** and **revocation**. The peer sets both;
    # the caller does not. A presented capability with no `expires_at`
    # imposes none, and `parent` is what makes *"revoking the caller's token
    # revokes what it minted"* true: dispatch reads a handler grant's
    # `parent` from durable state and refuses a revoked or unresolvable one
    # `403 capability_revoked`, an expired one `403 capability_expired`.
    # The peer's own registrations pass neither: *"carry no `parent`, and are
    # bounded by what they declare."*
    # ⭐ **B-2, as SPLIT (proposal B DRAFT 3) — an own handler whose grant
    # scope is empty receives NO GRANT; a caller's `register` always writes
    # one, empty or not.**
    #
    # > *"An entity that authorizes nothing and exists only to be identical
    # > to its neighbours is state without a job, and one revocation marker
    # > names all of them."* (our `SA-PY-90`)
    #
    # The two halves have different reasons, and the split is what makes the
    # rule safe:
    #
    # * **our own handlers.** With no default self-grant, every built-in that
    #   declares nothing minted a **byte-identical** empty grant — same
    #   grants, same granter, same grantee, same `created_at` resolution —
    #   so a single revocation marker, keyed by hash, named all of them at
    #   once. §6.8's serve bound reads the absence exactly as it read the
    #   empty grant: **admitting nothing**.
    # * **a caller's `register`.** That grant is *not* identical to its
    #   neighbours and **it has a job**: it carries `parent`, which is S-15
    #   rule 3's only link from the installed handler back to the token that
    #   authorized it. Drop it and revoking the registering token no longer
    #   stops the handler — the exact hole S-15 was built to close. So it is
    #   written whether or not it is empty, and `register-result.grant`
    #   stays required.
    #
    # ⚠ **F107 defines "declares no scope", and the wire cannot see it.**
    # `requested_scope` and `internal_scope` both absent or empty.
    # **`max_scope` does not count**: it is the serve bound, it *"confers
    # nothing"* (§6.8), and it never enters the grant (step 3) — so it
    # neither causes a grant nor is one. go and keystone's M1 had read this
    # two ways with nothing able to tell them apart; the ruling is go's, and
    # it means `system/tree` — which declares `max_scope` alone — gets **no
    # grant**, with its `max_scope` as its serve bound.
    writes_a_grant = at_a_callers_request or bool(grant_entries)

    caller_expires = caller_cap.get("expires_at") if at_a_callers_request else None
    if not (isinstance(caller_expires, int) and not isinstance(caller_expires, bool)):
        caller_expires = None
    # -N rules 2 and 4: `MIN_DEFINED(presented.expires_at, now + ttl)`.
    if carry is not None:
        caller_expires = carry.clamp_expiry(now, caller_expires)

    # ⭐ **Rule 2's born-empty refusal — revision 15 ruling 5 (keystone
    # §3.3.2).**
    #
    # > *"A mint whose `expires_at` would not be later than its `created_at`
    # > (the mint time) is refused, **403 `capability_expired`**; a peer
    # > never stores a grant that is already empty."*
    #
    # ⚠ **Refusing at the mint is not the same as refusing at dispatch**, and
    # it is the reason this is a rule rather than an optimisation. A grant
    # written on an empty interval is refused by `verify_handler_grant`
    # whenever it is *read* — so the handler registers `200`, and then every
    # operation on it answers `403` with nothing saying why. Worse, the four
    # §11.6.1 writes have already landed: the manifest, the interface entity
    # and the type definitions are bound, and only the grant is useless. The
    # registration is refused as a whole instead, and **nothing is written**,
    # which is why this sits ahead of the first `emit`.
    if (
        at_a_callers_request
        and caller_expires is not None
        and caller_expires <= now
    ):
        return _error(
            403, "capability_expired",
            f"the registering capability expires at {caller_expires}, which "
            f"is not later than now — the handler's grant would be born on "
            f"an empty interval (§6.2 Mints at a caller's request, rule 2); "
            f"nothing is registered",
        )

    grant_entity = signature_entity = identity_entity = None
    if writes_a_grant:
        grant_entity, signature_entity, identity_entity = (
            build_signed_handler_grant(
                ctx.keypair, grant_entries,
                expires_at=caller_expires,
                created_at=now,
                # C-10, ruled: rule 3's link is `minted_under`, never §5.5's
                # `parent`. One meaning, one name — and `delegation.py`
                # refuses this grant if it is ever *presented*.
                minted_under=(
                    ctx.caller_capability_hash if at_a_callers_request else None
                ),
            )
        )
    grant_path = f"system/capability/grants/{storage_pattern}"

    emit_ctx = EmitContext.bootstrap()
    ep = ctx.emit_pathway

    # Ensure local identity entity is in the content store so the granter
    # hash referenced by the grant resolves at validation time (spec-gap §S2).
    if identity_entity is not None:
        ep.content_store.put(identity_entity)

    # 1) Interface entity (discovery)
    ep.emit(interface_path, interface_entity, emit_ctx)
    # 2) Handler entity (dispatch target)
    ep.emit(storage_pattern, handler_entity, emit_ctx)
    # 3) Capability grant + signature (V7 §6.2 + spec-gap §S1). The
    # signature lives at the §3.5 invariant-pointer path
    # `system/signature/{grant_hash}` (v7.74 v0.4 §3.4 convergence).
    #
    # **FOUR writes for an own handler with an empty scope, five otherwise**
    # (B-2 as split). §6.2's own count moves with it, and so do the counts at
    # step 4's comment, §6.13 (a) and §9's `register` floor row.
    if grant_entity is not None and signature_entity is not None:
        # -K §5.1: an own handler's grant carries no `minted_under`, is
        # presented by this seat, and so is a root this peer would honor —
        # recorded FIRST, so a failed record write leaves nothing written and
        # nothing returned. A grant minted at a caller's request carries
        # `minted_under` and is refused if ever presented (C-10), so it is
        # not a root this peer honors and has no record.
        if not at_a_callers_request:
            from entity_core.capability.issuance import (
                IssuanceRecordError,
                record_issuance,
            )

            try:
                record_issuance(ep, grant_entity, emit_ctx)
            except IssuanceRecordError as exc:
                return _error(exc.status, exc.code, str(exc))
        ep.emit(grant_path, grant_entity, emit_ctx)
        ep.emit(
            grant_signature_path(grant_entity.compute_hash()),
            signature_entity, emit_ctx,
        )

    if at_a_callers_request:
        # S-15: *"the token's chain is persisted so the reader can answer
        # after the request."* The retention is named by the grant it is for
        # (companion item 20).
        #
        # ⭐ **AFTER the grant is bound, and that move is core C DRAFT 10 item
        # 3c.** *"A retention ends when the authority it serves is no longer
        # bound … The release follows the write that ends the binding, never
        # precedes it."* The ending condition is now read at `keep` time
        # through `retain_while_bound`, so this call must run with the grant
        # already at `grant_path` — a keep taken before the binding would find
        # its own link *not held*, `keep_signature` would answer `404
        # target_not_held`, and the chain's signatures would be stored nowhere
        # while the write reported success.
        #
        # ⚠ **The ordering comment this replaces argued the other way** —
        # *"before the grant is bound, so a partial write cannot leave a grant
        # whose parent is unreadable"* — and the concern does not survive
        # inspection: the emits above are synchronous and in-process, so the
        # window it protects against does not exist, and `persist_chain_proof`
        # adds before it drops (`reset` last) precisely so a failed write
        # leaves the bound authority holding what it held.
        retain_while_bound(ctx, "handler-grant")
        keep_callers_chain(ctx, effect_at(ctx, "handler-grant", grant_path))
    # 4) Type definitions (optional)
    types_map = params_data.get("types") or {}
    if isinstance(types_map, dict):
        for type_name, type_def in types_map.items():
            type_entity_data = (
                type_def.get("data")
                if isinstance(type_def, dict) and "data" in type_def
                else type_def
            )
            type_entity = Entity(type="system/type", data=type_entity_data)
            ep.emit(f"system/type/{type_name}", type_entity, emit_ctx)

    # F-CIMP-4 — `grant` is `{type_ref: "system/capability/token"}`,
    # which in the cross-impl wire convention is the BARE CapabilityToken data
    # fields (grants / granter / grantee / created_at / ...), NOT a full
    # `{type, data, content_hash}` entity wrapper. Go decodes
    # `RegisterResultData.Grant` as `CapabilityTokenData` with cbor tags on
    # the data field names — emitting the entity wrapper hides `grantee`
    # under a `data` key, so Go's strict decoder finds `Grantee` = zero
    # and rejects with "register result grant.grantee is zero" (core-go
    # validate-peer entity_native hardening).
    #
    # Same wire-shape divergence class as F-CIMP-1: typed result field
    # whose Python-side shape doesn't match Go's struct-tag expectations.
    # **`register-result.grant` stays required** (B-2 as split): a `register`
    # at a caller's request always writes a grant, so the field is always
    # there on the path a remote caller can reach. The own-handler arm below
    # is in-process only — `system/handler` is not in §4.6's bootstrap set,
    # so an EXECUTE with no presented capability is refused by the dispatcher
    # before this function runs — and that arm has no wire result to shape.
    result_data: dict[str, Any] = {"pattern": pattern}
    if grant_entity is not None:
        result_data["grant"] = grant_entity.data
    return {
        "status": 200,
        "result": {
            "type": "system/handler/register-result",
            "data": result_data,
        },
    }


async def _handle_unregister(
    params_data: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """V7 §6.2 unregister: remove interface, handler, and grant entries.

    Per PROPOSAL-PATH-AS-RESOURCE-HYGIENE (P-V7-2): pattern is derived
    from ctx.resource.targets[0]; the unregister-request wrapper is
    eliminated and params is empty primitive/any.
    """
    # §6.13 (0.8.2.20): *"Both `register` and `unregister` derive the pattern
    # from **`effective_targets(EXECUTE.resource, local_peer_id)[0]`** — never
    # from `EXECUTE.resource.targets[0]` [MUST]"*, with all three §3.3 arms
    # named for this operation by name: more than one -> `ambiguous_resource`,
    # zero (absent, empty, **or one target the caller excluded**) ->
    # `path_required`, a single pattern -> `malformed_resource`.
    #
    # These two sites inlined the first two arms and were correct on both --
    # which is exactly what made them the sites nobody would revisit when
    # 0.8.2.20 added the third. `ctx.resource_targets` is already the
    # effective list (the dispatcher narrows once, at the authorizer), so the
    # only thing the inline form still bought was a third place for the row to
    # drift. One helper, three arms, both verbs.
    handler_path, resource_error = require_single_resource_target(
        ctx, "unregister requires a resource target (system/handler/{pattern}) "
             "— §6.2, §6.13, §3.2 path-as-resource",
    )
    if resource_error is not None:
        return resource_error
    assert handler_path is not None
    # ⛔ **Through `relative_under`, because a resource target has THREE valid
    # spellings and the inline `startswith` accepted one of them.** go's C
    # DRAFT 10 row addresses this verb with `/{peer_id}/system/handler/…`,
    # which is what its harness builds for every delegated call, and both
    # verbs answered `400 malformed_resource` — *"that is not a handler
    # pattern"* about a target that is one. Every local row spells the target
    # peer-relative, so nothing here could see it.
    derived = relative_under(ctx, handler_path, "system/handler/")
    if derived is None:
        return _error(400, "malformed_resource",
                      "unregister resource must be system/handler/{pattern} at "
                      "this peer, in any of §3.6's spellings")
    pattern = derived
    if not pattern:
        return _error(400, "malformed_resource",
                      "unregister resource missing pattern after system/handler/")

    storage_pattern = _normalize_pattern(pattern)
    interface_path = f"system/handler/{storage_pattern}"
    grant_path = f"system/capability/grants/{storage_pattern}"

    emit_ctx = EmitContext.bootstrap()
    ep = ctx.emit_pathway

    # ⭐ **S-7 (rev 5): `unregister` removes NO signature.** Three unbinds —
    # the manifest, the interface, and the grant — and that is all.
    #
    # The *"writer/unregister symmetry"* this used to implement was a real
    # rule and it had a hole underneath it. `system/capability/grants/
    # {pattern}` is written by **anyone holding a capability on that path**,
    # and the signature was removed at whatever token the path named *at the
    # time*. So: rebind the path to another token this peer had signed, then
    # `unregister` — and that unrelated token's verified signature is gone.
    # With S-10 in force, deleting a verified binding also revives whatever
    # the suppressed statement had established.
    #
    # S-7 states the replacement in one line: *"a signature is not authority
    # (markers are, S-7), and a verified signature binding is never displaced
    # (S-10). An orphaned signature is harmless."* Keystone found the same
    # fail-open in its own M1 build (C-1/C-2) and go moved off it this round
    # (Q-33). The half-removed state the old comment feared — grant gone,
    # signature lingering — is now the *intended* end state.
    #
    # ⚠ **Not changed:** `unregister` at a `system/*` pattern is authorized
    # by the capability check alone, as `register` is. Q-33's `system/*` half
    # was **not taken**: 0.8.2.13 withdrew the prefix rule deliberately.

    # ⛔ **`unregister` at a path holding no `system/handler` unbinds NOTHING
    # — revision 15 ruling 4 (keystone §3.3.4), and at this seat it was a
    # live arbitrary-unbind.**
    #
    # > *"`unregister` at a path holding no `system/handler` → **404
    # > `not_registered`**, nothing unbound."*
    #
    # The three deletes below took their paths from the caller's resource
    # with no check that a handler was ever there. The resource must begin
    # `system/handler/`, and **everything after that prefix is the pattern**
    # — so a resource of `system/handler/system/capability/revocations/{hex}`
    # made `storage_pattern` the marker's own path and the first delete
    # unbound a **revocation marker**, restoring a revoked capability. Three
    # of keystone's five M1 peers had the same shape.
    #
    # ⚠ **The S-7 reservation that used to stand in front of this is gone**
    # (revisions 12/14, and post-`0.8.3.30` C removed the last of it — no
    # path in this tree is grow-only), and the reservation was never the
    # guard here anyway: it lived in the *tree handler*, and this path writes
    # through the emit pathway directly. The
    # authority the caller presents is over `system/handler/*`; it is not
    # write authority over the revocation store, which A-52 says is granted
    # *"as you would grant administration"*.
    #
    # The check is **before the first delete**, so a refusal leaves all
    # three bindings alone — *"nothing unbound"* is the ruling's own wording
    # and a half-applied unregister is the state it exists to prevent.
    bound = ep.entity_tree.get(ep.entity_tree.normalize_uri(storage_pattern))
    registered = None
    if bound:
        registered = ep.content_store.get(bound)
    if registered is None or registered.type != "system/handler":
        return _error(
            404, "not_registered",
            f"no `system/handler` is bound at {storage_pattern!r}, so there "
            f"is nothing to unregister; nothing is unbound (§6.2 "
            f"`unregister`)",
        )

    # Removal via emit_pathway.delete fires DELETED events so consumers
    # (subscriptions, history, etc.) observe the unregistration.
    ep.delete(storage_pattern, emit_ctx)
    ep.delete(interface_path, emit_ctx)
    ep.delete(grant_path, emit_ctx)

    # ⭐ **The authority ends here, so its retention does** (companion item 6
    # `[MUST]`: *"an extension that declares a retention names the event that
    # ends it"*). `register` retained the caller's chain under this grant's
    # path so S-15 rule 3 could read `minted_under` after the request; with
    # the grant unbound nothing reads it again, and a retention with no end is
    # a target held forever — and so is every signature over it.
    #
    # ⚠ **`unregister` still removes NO signature** (§6.2, unchanged above).
    # Releasing a retention is not removing a kept signature: two parties that
    # keep one signature keep one entry, and neither can remove it from under
    # the other. What this does is stop *this* keeper holding the chain, and a
    # chain a second effect also retains stays held.
    release_chain_proof(ctx, effect_at(ctx, "handler-grant", grant_path))

    return {
        "status": 200,
        "result": {
            "type": "system/protocol/status",
            "data": {"pattern": pattern, "status": "unregistered"},
        },
    }


# ---------------------------------------------------------------------------
# Handler entry point
# ---------------------------------------------------------------------------

async def handlers_handler(
    path: str,
    operation: str,
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """V7 §6.2 system/handler — the handlers handler.

    Operations:
      - register(register-request) → register-result
      - unregister(unregister-request)

    The dispatch chain enforces the caller's capability covers
    `system/handler:{operation}`. This handler validates the request body
    and writes the four locations atomically per §6.2.
    """
    params_data = params.get("data", params) if isinstance(params, dict) else {}

    if operation == "register":
        return await _handle_register(params_data, ctx)
    if operation == "unregister":
        return await _handle_unregister(params_data, ctx)

    return _error(
        501, "unsupported_operation",
        f"system/handler does not support operation: {operation}",
    )
