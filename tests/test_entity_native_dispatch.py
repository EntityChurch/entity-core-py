"""Unit tests for V7 §6.6 entity-native handler dispatch.

Covers:
  - ComputeExtension.dispatch_entity_native: scope injection, result unwrap
  - ComputeExtension.make_entity_native_handler: V7 §7.1 fail-closed
    handler-grant check
  - V7 §6.8 context propagation: caller_capability + author flow into
    sub-dispatches
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import ExecuteResult
from entity_core.peer.extensions import ExtensionContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_handlers.compute import ComputeExtension


WILDCARD_CAP = {
    "grants": [{
        "handlers": {"include": ["*"]},
        "operations": {"include": ["*"]},
        "resources": {"include": ["*"]},
    }],
}


def _grant(handlers, operations, resources):
    return {
        "grants": [{
            "handlers": {"include": handlers},
            "operations": {"include": operations},
            "resources": {"include": resources},
        }],
    }


@pytest.fixture
def setup():
    keypair = Keypair.generate()
    cs = ContentStore()
    et = EntityTree(keypair.peer_id)
    ep = EmitPathway(cs, et)
    ext = ComputeExtension()
    ext_ctx = ExtensionContext(keypair=keypair, emit_pathway=ep)
    ext.initialize(ext_ctx)
    return ext, cs, et, ep, keypair


def _handler_ctx(
    ep, peer_id, *,
    handler_grant=None,
    handler_grant_hash=b"\x00" * 33,  # default: present
    caller_capability=None,
    handler_pattern="app/foo",
    resource_targets=None,
    remote_peer_id=None,
    remote_identity_hash=None,
    execute_dispatcher=None,
):
    """Build a minimal HandlerContext for entity-native dispatch tests."""
    ctx = MagicMock()
    ctx.handler_pattern = None  # a real context's default: no registered pattern
    ctx.constraint_keys_for = None
    ctx.emit_pathway = ep
    ctx.local_peer_id = peer_id
    ctx.handler_grant = handler_grant if handler_grant is not None else WILDCARD_CAP
    ctx.handler_grant_hash = handler_grant_hash
    ctx.caller_capability = caller_capability if caller_capability is not None else WILDCARD_CAP
    ctx.handler_pattern = handler_pattern
    ctx.resource_targets = resource_targets
    ctx.remote_peer_id = remote_peer_id or peer_id
    ctx.remote_identity_hash = remote_identity_hash
    ctx.bounds = None
    ctx._execute_dispatcher = execute_dispatcher

    if execute_dispatcher is not None:
        async def _ewc(uri, operation, params=None, capability_data=None,
                       resource_targets=None, **kwargs):
            return await execute_dispatcher(
                uri, operation, params, capability_data,
                None, None, resource_targets, **kwargs,
            )
        ctx.execute_with_capability = _ewc
    return ctx


def _registered_wrapper(ext, ep, pattern: str = "app/foo", expression_path: str = "app/foo/expr"):
    """The wrapper for a handler REGISTERED over the body now bound.

    Core ``-J`` J1: dispatch runs only the expression ``register`` recorded on
    the stored ``system/handler``, so each row registers — the peer's own
    seeding, ``register_handlers``, which reads the binding — after binding
    its body and before dispatching. These rows used to build the wrapper with
    no ``system/handler`` stored at all, which J1 refuses ``403``.
    """
    from entity_core.types.registry import register_handlers
    from entity_handlers.manifest import build_handler_manifest

    register_handlers(ep, [build_handler_manifest(
        name=pattern, pattern=pattern,
        operations={"compute": {"input_type": "primitive/any", "output_type": "primitive/any"}},
        expression_path=expression_path,
    )])
    return ext.make_entity_native_handler(expression_path)


def _store_lit(cs, value) -> bytes:
    return cs.put(Entity(type="compute/literal", data={"value": value}))


def _store(cs, entity: Entity) -> bytes:
    return cs.put(entity)


# ============================================================================
# dispatch_entity_native — happy paths
# ============================================================================

class TestEntityNativeDispatch:

    @pytest.mark.asyncio
    async def test_returns_wrapped_primitive_from_literal(self, setup):
        """V7 §6.6 step 5: bare primitive results MUST be wrapped as
        primitive/any so the wire response carries a typed entity."""
        ext, cs, et, ep, keypair = setup
        et.set("app/foo/expr", _store_lit(cs, 42))

        ctx = _handler_ctx(ep, keypair.peer_id)

        result = await ext.dispatch_entity_native(
            expression_path="app/foo/expr",
            scope_bindings={
                "operation": "compute", "params": {},
                "resource": [], "caller_capability": {},
            },
            eval_capability=WILDCARD_CAP,
            handler_ctx=ctx,
        )
        assert result == {
            "status": 200,
            "result": {"type": "primitive/any", "data": 42},
        }

    @pytest.mark.asyncio
    async def test_unwraps_compute_result_then_wraps_primitive(self, setup):
        """compute/result(value=primitive) → extract value, then wrap per §6.6
        step 5. The unwrap is sequential — an inner primitive still gets
        wrapped at the dispatch boundary."""
        ext, cs, et, ep, keypair = setup

        wrapper_value = {"type": "compute/result", "data": {"value": "hello"}}
        et.set("app/foo/expr", _store_lit(cs, wrapper_value))

        ctx = _handler_ctx(ep, keypair.peer_id)

        result = await ext.dispatch_entity_native(
            expression_path="app/foo/expr",
            scope_bindings={},
            eval_capability=WILDCARD_CAP,
            handler_ctx=ctx,
        )
        assert result == {
            "status": 200,
            "result": {"type": "primitive/any", "data": "hello"},
        }

    @pytest.mark.asyncio
    async def test_compute_error_yields_200(self, setup):
        """F10 (PROPOSAL-COMPUTE-NAVIGATION-AND-ERROR-SURFACE): an
        evaluator-produced compute/error is a *value* — handler-mode dispatch
        returns it at status 200 with the compute/error body, detected by
        result type, not by a transport 4xx."""
        ext, cs, et, ep, keypair = setup

        # compute/lookup/scope on a missing binding produces compute/error.
        scope_lookup = Entity(
            type="compute/lookup/scope",
            data={"name": "missing-binding"},
        )
        et.set("app/foo/expr", _store(cs, scope_lookup))

        ctx = _handler_ctx(ep, keypair.peer_id)

        result = await ext.dispatch_entity_native(
            expression_path="app/foo/expr",
            scope_bindings={},  # no bindings
            eval_capability=WILDCARD_CAP,
            handler_ctx=ctx,
        )
        assert result["status"] == 200
        assert result["result"]["type"] == "compute/error"
        assert result["result"]["data"]["code"] == "not_found"

    @pytest.mark.asyncio
    async def test_an_expression_path_naming_no_entity_is_501(self, setup):
        """Core §6.1 *No runnable body*: *"its `expression_path` names no
        entity"* → 501 `unsupported_operation` (was 404 `not_found`)."""
        ext, cs, et, ep, keypair = setup
        ctx = _handler_ctx(ep, keypair.peer_id)

        result = await ext.dispatch_entity_native(
            expression_path="app/foo/missing",
            scope_bindings={},
            eval_capability=WILDCARD_CAP,
            handler_ctx=ctx,
        )
        assert result["status"] == 501
        assert result["result"]["data"]["code"] == "unsupported_operation"

    @pytest.mark.asyncio
    async def test_non_compute_entity_at_expression_path_is_501(self, setup):
        """Core §6.1 *No runnable body*: *"its expression is of a kind this
        peer cannot evaluate"* → 501 `unsupported_operation`, never 400
        `invalid_expression` — the caller sent no expression."""
        ext, cs, et, ep, keypair = setup
        not_compute = Entity(type="app/data", data={"x": 1})
        et.set("app/foo/expr", _store(cs, not_compute))

        ctx = _handler_ctx(ep, keypair.peer_id)

        result = await ext.dispatch_entity_native(
            expression_path="app/foo/expr",
            scope_bindings={},
            eval_capability=WILDCARD_CAP,
            handler_ctx=ctx,
        )
        assert result["status"] == 501
        assert result["result"]["type"] == "system/protocol/error"
        assert result["result"]["data"]["code"] == "unsupported_operation"


# ============================================================================
# E1: scope injection
# ============================================================================

class TestScopeInjection:
    """The expression accesses request context via compute/lookup/scope."""

    def _scope_lookup_at(self, cs, et, name: str, expression_path: str):
        expr = Entity(type="compute/lookup/scope", data={"name": name})
        et.set(expression_path, _store(cs, expr))

    @pytest.mark.asyncio
    async def test_lookup_scope_operation(self, setup):
        ext, cs, et, ep, keypair = setup
        self._scope_lookup_at(cs, et, "operation", "app/foo/expr")

        result = await ext.dispatch_entity_native(
            expression_path="app/foo/expr",
            scope_bindings={
                "operation": "compute",
                "params": {},
                "resource": [],
                "caller_capability": {},
            },
            eval_capability=WILDCARD_CAP,
            handler_ctx=_handler_ctx(ep, keypair.peer_id),
        )
        assert result == {
            "status": 200,
            "result": {"type": "primitive/any", "data": "compute"},
        }

    @pytest.mark.asyncio
    async def test_lookup_scope_params(self, setup):
        ext, cs, et, ep, keypair = setup
        self._scope_lookup_at(cs, et, "params", "app/foo/expr")

        params_value = {"data": {"x": 42, "y": "hi"}}
        result = await ext.dispatch_entity_native(
            expression_path="app/foo/expr",
            scope_bindings={
                "operation": "compute",
                "params": params_value,
                "resource": [],
                "caller_capability": {},
            },
            eval_capability=WILDCARD_CAP,
            handler_ctx=_handler_ctx(ep, keypair.peer_id),
        )
        assert result == {"status": 200, "result": params_value}

    @pytest.mark.asyncio
    async def test_lookup_scope_resource(self, setup):
        ext, cs, et, ep, keypair = setup
        self._scope_lookup_at(cs, et, "resource", "app/foo/expr")

        result = await ext.dispatch_entity_native(
            expression_path="app/foo/expr",
            scope_bindings={
                "operation": "compute",
                "params": {},
                "resource": ["app/data/item-1"],
                "caller_capability": {},
            },
            eval_capability=WILDCARD_CAP,
            handler_ctx=_handler_ctx(ep, keypair.peer_id),
        )
        assert result == {"status": 200, "result": ["app/data/item-1"]}

    @pytest.mark.asyncio
    async def test_lookup_scope_caller_capability(self, setup):
        ext, cs, et, ep, keypair = setup
        self._scope_lookup_at(cs, et, "caller_capability", "app/foo/expr")

        narrow_cap = _grant(["system/tree"], ["get"], ["app/data/public/*"])

        result = await ext.dispatch_entity_native(
            expression_path="app/foo/expr",
            scope_bindings={
                "operation": "compute",
                "params": {},
                "resource": [],
                "caller_capability": narrow_cap,
            },
            eval_capability=WILDCARD_CAP,
            handler_ctx=_handler_ctx(ep, keypair.peer_id),
        )
        assert result == {"status": 200, "result": narrow_cap}


# ============================================================================
# §7.1: fail-closed handler grant
# ============================================================================

class TestFailClosedHandlerGrant:
    """The §6.8 fail-closed property, and **where it is enforced**.

    This class used to assert that the wrapper itself refuses a handler
    whose grant entity is absent. **B-2 (proposal B DRAFT 3) makes absence
    legitimate**: an own handler whose declared scope is empty has no grant,
    and §6.8 reads the absence as *admitting nothing* rather than as a
    refusal. So the wrapper's own presence gate is gone, and the property is
    upheld at the one site that can tell *absent* from *bound and invalid* —
    `Peer._authorize_handler_grant`.

    ⚠ **That gate was wrong twice, in the same place, against the same
    handler class.** First its emptiness half (pre-0.8.1, corrected by CAP-1
    — see the next row), then its presence half here. Both times a §6.8
    precondition was re-derived locally, and both times the local copy
    refused the pure-functional entity-native handler §6.8 exists to bless.
    """

    @pytest.mark.asyncio
    async def test_an_absent_grant_hash_is_not_the_wrappers_refusal(self, setup):
        """B-2: the wrapper runs; the authority it runs on is what binds.

        The ctx below is the shape B-2 produces — no grant entity, so no
        hash — and the handler must **run**. What keeps it safe is that the
        authority is empty: the row after this one drives an impure
        operation under it and requires the refusal to come from the per-op
        capability check.

        ⛔ **The trap this class was built around is still a trap**, and it
        is now the dispatcher's to avoid: a *fallback full-access* grant
        handed over because the entity was absent would invert the security
        model. `_authorize_handler_grant` answers `{"grants": []}`, never a
        wildcard — and `WILDCARD_CAP` is passed here deliberately to show
        that this function does not manufacture one either.
        """
        ext, cs, et, ep, keypair = setup
        et.set("app/foo/expr", _store_lit(cs, 99))

        wrapper = _registered_wrapper(ext, ep)
        ctx = _handler_ctx(
            ep, keypair.peer_id,
            handler_grant_hash=None,  # grant entity absent in tree — B-2
            handler_grant={"grants": []},  # the empty authority dispatch gives
        )

        result = await wrapper("app/foo", "compute", {}, ctx)
        assert result["status"] == 200, (
            f"the wrapper refused a handler with no grant entity "
            f"({result['status']}: {result['result']}); under B-2 that is "
            f"the ordinary state of a pure-functional handler"
        )

    @pytest.mark.asyncio
    async def test_an_empty_grant_is_valid_and_the_handler_runs(self, setup):
        """§6.8: *"A grant with an empty `grants` array is a valid, signed
        grant for a pure-functional handler."*

        **This row asserted the opposite, and it was asserting the
        pre-0.8.1 rule.** §6.2 item 1 read *"present and non-empty"* until
        **0.8.1 CAP-1** corrected it, because that *"contradicted §6.8 …
        and refused to dispatch the pure-functional entity-native handler
        §6.8 exists to bless."* We carried the old reading through the
        whole 0.8.2 line, so an entire legitimate handler class was
        undispatchable on this peer while the suite called it fail-closed.

        Non-emptiness added no safety and that is the part worth keeping:
        the ceiling model is satisfied by **presence and validity**, and
        every impure operation in the handler still fails its own per-op
        check against an empty grant — which is what
        `test_an_empty_grant_still_authorizes_nothing_impure` drives.
        `entity-core-rust` already allowed it; the divergence was ours.
        """
        ext, cs, et, ep, keypair = setup
        et.set("app/foo/expr", _store_lit(cs, 99))

        wrapper = _registered_wrapper(ext, ep)
        ctx = _handler_ctx(
            ep, keypair.peer_id,
            handler_grant={"grants": []},  # present, valid, and empty
        )

        result = await wrapper("app/foo", "compute", {}, ctx)
        assert result["status"] == 200, (
            f"a pure-functional handler with an empty grant answered "
            f"{result['status']}; §6.8 blesses exactly this handler class"
        )

    @pytest.mark.asyncio
    async def test_an_empty_grant_still_authorizes_nothing_impure(self, setup):
        """The safety half, and the reason removing the non-emptiness check
        costs nothing.

        §6.8: *"any impure operation in the handler's expression or code
        fails its per-op capability check because nothing in the grant
        covers the target."* So an empty grant is a **ceiling of nothing**,
        not an absence of a ceiling — which is what made the old
        `non-empty` check redundant as well as wrong. Without this row, the
        change above reads as a relaxation.

        The refusal is an error **value** inside a `200` — compute's own
        `permission_denied` from §9.1's value registry, not §3.3's wire
        code. The two spellings are swapped between those registries and
        this row is one of the places you can see it.
        """
        ext, cs, et, ep, keypair = setup
        et.set("secret/value", cs.put(Entity(type="primitive/any", data={"v": 1})))
        et.set(
            "app/foo/expr",
            cs.put(Entity(type="compute/lookup/tree", data={"path": "secret/value"})),
        )

        wrapper = _registered_wrapper(ext, ep)
        ctx = _handler_ctx(ep, keypair.peer_id, handler_grant={"grants": []})

        result = await wrapper("app/foo", "compute", {}, ctx)
        assert result["status"] == 200
        assert result["result"]["type"] == "compute/error"
        assert result["result"]["data"]["code"] == "permission_denied", (
            f"an impure op under an empty grant answered "
            f"{result['result']['data'].get('code')!r}; the empty grant is a "
            f"ceiling of nothing and must cover nothing"
        )

    @pytest.mark.asyncio
    async def test_present_grant_proceeds(self, setup):
        ext, cs, et, ep, keypair = setup
        et.set("app/foo/expr", _store_lit(cs, 99))

        wrapper = _registered_wrapper(ext, ep)
        ctx = _handler_ctx(ep, keypair.peer_id)

        result = await wrapper("app/foo", "compute", {}, ctx)
        assert result == {
            "status": 200,
            "result": {"type": "primitive/any", "data": 99},
        }


# ============================================================================
# §6.8: context propagation
# ============================================================================

class TestContextPropagation:
    """When an entity-native handler dispatches a sub-request via
    compute/apply, the original external caller's capability and identity
    propagate to the sub-handler — V7 §6.8."""

    @pytest.mark.asyncio
    async def test_caller_capability_and_author_propagate_to_subdispatch(self, setup):
        ext, cs, et, ep, keypair = setup

        # Build expression: compute/apply to system/tree:get with one arg.
        path_arg_h = _store_lit(cs, "app/data/x")

        apply_expr = Entity(type="compute/apply", data={
            "path": "system/tree",
            "operation": "get",
            "args": {"path": path_arg_h},
        })
        et.set("app/foo/expr", _store(cs, apply_expr))

        # Record the propagated kwargs the dispatcher receives.
        captured: dict = {}

        async def recording_dispatcher(
            uri, operation, params, capability,
            bounds, chain_id, resource_targets,
            *, propagated_caller_capability=None,
            propagated_author_peer_id=None,
            propagated_author_identity_hash=None,
        ):
            captured["uri"] = uri
            captured["operation"] = operation
            captured["dispatch_capability"] = capability
            captured["caller_capability"] = propagated_caller_capability
            captured["author_peer_id"] = propagated_author_peer_id
            captured["author_identity_hash"] = propagated_author_identity_hash
            return ExecuteResult(status=200, result={"value": "ok"})

        external_caller_cap = _grant(["*"], ["*"], ["*"])
        external_author = "external-peer-xyz"
        external_author_hash = b"\xab" * 33
        # Handler grant has content_store_access so the test can resolve
        # sub-entities of the apply expression. Production handlers would
        # tree-bind their sub-entities; this is a unit-test simplification
        # that doesn't affect the propagation behavior under test.
        handler_grant = _grant(["system/tree"], ["get"], ["app/data/*"])
        handler_grant["grants"][0]["allowances"] = {"content_store_access": True}

        wrapper = _registered_wrapper(ext, ep)
        ctx = _handler_ctx(
            ep, keypair.peer_id,
            handler_grant=handler_grant,
            caller_capability=external_caller_cap,
            remote_peer_id=external_author,
            remote_identity_hash=external_author_hash,
            execute_dispatcher=recording_dispatcher,
        )

        result = await wrapper("app/foo", "compute", {}, ctx)
        assert result["status"] == 200, result

        # The sub-dispatch's authorization uses the handler grant (default),
        # and the author comes from the external request — not from the
        # entity-native handler.
        assert captured["dispatch_capability"] == handler_grant
        # ⛔ core -C Amendment 6 row 64: compute no longer names a propagated
        # capability. It passed `ctx.caller_capability`, which at a nested
        # compute is compute's own AUTHORITY, not the initiator; the
        # dispatcher's own seed carries the initiator, for attribution only
        # (`test_c_am6_rows_63_64_a_sub_dispatch_runs_under_its_own_authority`).
        assert captured["caller_capability"] is None
        assert captured["author_peer_id"] == external_author
        assert captured["author_identity_hash"] == external_author_hash

    @pytest.mark.asyncio
    async def test_compute_apply_capability_field_overrides_dispatch_cap(self, setup):
        """When compute/apply has `capability` and `resource`, the dispatch
        uses the provided cap (after the full-resolution dual-check) and
        forwards the resolved resource targets. The author propagates
        unchanged; the provided cap is the sub-dispatch's authority (core -C
        Amendment 6 row 64).

        Per PROPOSAL-COMPUTE-APPLY-RESOURCE-CEILING (F1/F2/F4/F5):
        capability MUST be paired with resource; both ctx.capability (handler
        grant ceiling) and provided_cap MUST cover handler+operation+resource.
        """
        ext, cs, et, ep, keypair = setup

        # Provided cap (caller's). Will be bound in scope.
        provided = _grant(["system/tree"], ["get"], ["app/data/*"])

        # Cap field: lookup/scope("caller_capability")
        cap_lookup = Entity(type="compute/lookup/scope",
                            data={"name": "caller_capability"})
        cap_lookup_h = _store(cs, cap_lookup)

        # Resource: literal {targets: ["app/data/x"]} per F1/F4.
        resource_lit_h = _store_lit(cs, {"targets": ["app/data/x"]})

        path_arg_h = _store_lit(cs, "app/data/x")

        apply_expr = Entity(type="compute/apply", data={
            "path": "system/tree",
            "operation": "get",
            "args": {"path": path_arg_h},
            "resource": resource_lit_h,
            "capability": cap_lookup_h,
        })
        et.set("app/foo/expr", _store(cs, apply_expr))

        captured: dict = {}

        async def recording_dispatcher(
            uri, operation, params, capability,
            bounds, chain_id, resource_targets,
            *, propagated_caller_capability=None,
            propagated_author_peer_id=None,
            propagated_author_identity_hash=None,
        ):
            captured["dispatch_capability"] = capability
            captured["resource_targets"] = resource_targets
            captured["caller_capability"] = propagated_caller_capability
            captured["author_peer_id"] = propagated_author_peer_id
            return ExecuteResult(status=200, result={"value": "ok"})

        # Handler grant must also cover system/tree:get on app/data/* per
        # the dual-check. external_caller_cap is what's bound in scope for
        # caller_capability — and what compute/apply.capability resolves to.
        # content_store_access is a unit-test simplification (see the
        # other propagation test).
        handler_grant = _grant(["system/tree"], ["get"], ["app/data/*"])
        handler_grant["grants"][0]["allowances"] = {"content_store_access": True}

        wrapper = _registered_wrapper(ext, ep)
        ctx = _handler_ctx(
            ep, keypair.peer_id,
            handler_grant=handler_grant,
            caller_capability=provided,
            remote_peer_id="external-peer",
            execute_dispatcher=recording_dispatcher,
        )

        result = await wrapper("app/foo", "compute", {}, ctx)
        assert result["status"] == 200, result
        # Dispatch uses the provided cap (voluntary restriction).
        assert captured["dispatch_capability"] == provided
        # F4 — the resolved resource is propagated to the dispatched EXECUTE.
        assert captured["resource_targets"] == ["app/data/x"]
        # The author propagates from the outer call; the caller capability is
        # the dispatcher's to propagate (attribution only, core -C Am. 6 row
        # 64), and the sub-dispatch's authority is `provided`, above.
        assert captured["caller_capability"] is None
        assert captured["author_peer_id"] == "external-peer"


# ============================================================================
# E3 / V7 §6.6 step 5: result-shape rules at the dispatch boundary
# ============================================================================

class TestResultShape:
    """The dispatch boundary normalizes the evaluator's result so the wire
    response carries a typed entity. Bare primitives wrap as primitive/any;
    entity-shaped results pass through; compute/result is unwrapped first
    and the inner value re-evaluated under the same rules."""

    @pytest.mark.parametrize("value", [
        42, -1, 0, 3.14, "hi", "", True, False,
    ])
    @pytest.mark.asyncio
    async def test_primitive_results_wrapped_as_primitive_any(self, setup, value):
        ext, cs, et, ep, keypair = setup
        et.set("app/foo/expr", _store_lit(cs, value))

        result = await ext.dispatch_entity_native(
            expression_path="app/foo/expr",
            scope_bindings={},
            eval_capability=WILDCARD_CAP,
            handler_ctx=_handler_ctx(ep, keypair.peer_id),
        )
        assert result == {
            "status": 200,
            "result": {"type": "primitive/any", "data": value},
        }

    @pytest.mark.asyncio
    async def test_entity_shaped_result_passes_through(self, setup):
        """A literal whose value is already a typed entity dict is returned
        as-is — no re-wrapping."""
        ext, cs, et, ep, keypair = setup
        entity_value = {
            "type": "app/record",
            "data": {"name": "alice", "n": 7},
        }
        et.set("app/foo/expr", _store_lit(cs, entity_value))

        result = await ext.dispatch_entity_native(
            expression_path="app/foo/expr",
            scope_bindings={},
            eval_capability=WILDCARD_CAP,
            handler_ctx=_handler_ctx(ep, keypair.peer_id),
        )
        # Entity dicts pass through without primitive wrapping.
        assert result["status"] == 200
        assert result["result"] == entity_value

    @pytest.mark.asyncio
    async def test_compute_result_with_entity_value_passes_through(self, setup):
        """compute/result(value=<entity>) — extract value, return as-is."""
        ext, cs, et, ep, keypair = setup
        entity_value = {"type": "app/record", "data": {"k": 1}}
        wrapper_value = {
            "type": "compute/result",
            "data": {"value": entity_value},
        }
        et.set("app/foo/expr", _store_lit(cs, wrapper_value))

        result = await ext.dispatch_entity_native(
            expression_path="app/foo/expr",
            scope_bindings={},
            eval_capability=WILDCARD_CAP,
            handler_ctx=_handler_ctx(ep, keypair.peer_id),
        )
        assert result == {"status": 200, "result": entity_value}

    @pytest.mark.asyncio
    async def test_none_value_passes_through(self, setup):
        """None is not in the spec's primitive set (number/string/boolean) —
        leave it for the wire-side shim to normalize."""
        ext, cs, et, ep, keypair = setup
        et.set("app/foo/expr", _store_lit(cs, None))

        result = await ext.dispatch_entity_native(
            expression_path="app/foo/expr",
            scope_bindings={},
            eval_capability=WILDCARD_CAP,
            handler_ctx=_handler_ctx(ep, keypair.peer_id),
        )
        assert result == {"status": 200, "result": None}


class TestInEvalPermissionDenied:
    """v3.19c §3.2 (the 4xx→200 residual ruling): an impure-op permission_denied
    that occurs *during* evaluation is an error VALUE — status 200 +
    compute/error{permission_denied}, NOT a transport 4xx. 4xx is reserved for
    request-level / install authorization *before* eval. Mirrors the validator
    vectors lookup_tree_outside_scope (§7.2) and dual_check_handler_grant_blocks
    (§3.2), where all three impls return 200."""

    @pytest.mark.asyncio
    async def test_out_of_scope_tree_read_returns_200_error_value(self, setup):
        ext, cs, et, ep, keypair = setup
        et.set("secret/value", cs.put(Entity(type="primitive/any", data={"v": 1})))
        et.set("app/foo/expr", cs.put(Entity(type="compute/lookup/tree", data={"path": "secret/value"})))

        ctx = _handler_ctx(ep, keypair.peer_id)
        # Handler grant (eval ceiling) covers tree:get only on app/foo/* — NOT secret/value.
        restricted = {"grants": [{
            "handlers": {"include": ["system/tree"]},
            "operations": {"include": ["get"]},
            "resources": {"include": ["app/foo/*"]},
        }]}
        result = await ext.dispatch_entity_native(
            expression_path="app/foo/expr",
            scope_bindings={"operation": "compute", "params": {}, "resource": [], "caller_capability": {}},
            eval_capability=restricted,
            handler_ctx=ctx,
        )
        assert result["status"] == 200
        assert result["result"]["type"] == "compute/error"
        assert result["result"]["data"]["code"] == "permission_denied"


class TestE1BindsResourceAsRuled:
    """COMPUTE road Am. 4 (§12): through the registered wrapper, an absent
    `resource` binds `null` (the name is always bound, never
    `scope_unreachable`), and a present one binds as its
    `system/protocol/resource-target` entity carrying the effective targets."""

    async def _resource_seen(self, setup, resource_targets):
        ext, cs, et, ep, keypair = setup
        et.set("app/foo/expr", _store(cs, Entity(
            type="compute/lookup/scope", data={"name": "resource"},
        )))
        wrapper = _registered_wrapper(ext, ep)
        ctx = _handler_ctx(ep, keypair.peer_id, resource_targets=resource_targets)
        return await wrapper("app/foo", "compute", {}, ctx)

    @pytest.mark.asyncio
    async def test_an_absent_resource_binds_null(self, setup):
        result = await self._resource_seen(setup, None)
        assert result["status"] == 200, result
        assert result["result"] is None, result  # null, not a scope_unreachable error

    @pytest.mark.asyncio
    async def test_a_present_resource_binds_its_resource_target_entity(self, setup):
        result = await self._resource_seen(setup, ["app/data/x"])
        assert result["status"] == 200, result
        assert result["result"]["type"] == "system/protocol/resource-target", result
        assert result["result"]["data"] == {"targets": ["app/data/x"]}, result
