"""`EXTENSION-CONTINUATION` §3.7 — `resume` re-issues the SUSPENDED request,
under the REQUEST's bounds, and answers with that dispatch's own response.

§3.7 reconstructs the EXECUTE from the suspended state and returns
``dispatch(execute, …)``::

    execute = {
      uri:       suspended.data.target
      operation: suspended.data.operation
      resource:  suspended.data.resource
      params:    suspended.data.params
      bounds:    root_chain_depth_0(params.bounds or peer_defaults)
    }

go's ``continuations.resume_dispatches_under_the_requests_bounds`` (go
``-09-e`` §1.4, ask G-09e-9) found three defects here, each its own row below:

1. **The resource was dropped.** ``_handle_resume`` read
   ``suspended.data.resource`` and never passed it, so a suspended
   ``system/compute:eval`` came back ``path_required`` — *"eval requires a
   resource target"* — for a request that had named one.
2. **The answer was a wrapper.** The dispatch's response was folded into a
   ``system/continuation/resume-result`` that no specification defines,
   under the dispatch's status: go read ``400`` carrying a
   ``resume-result``. §3.7 returns the dispatch's response itself.
3. **``resume-request.bounds`` governed nothing.** The resumed dispatch ran
   under the bounds of the ``resume`` EXECUTE itself, with the request's
   ``bounds`` never read — rust's defect too (G-09e-10). Nothing else in go's
   check set sends that field, so a peer dropping it passed every resume row.

Driven over a socket, from a suspended entity in go's row's exact shape, so
the answer read here is the one a remote resumer receives.
"""

from __future__ import annotations

import time
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import DispatchOrigin, ExecuteResult, HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.bounds import BUDGET_EXHAUSTED_CODE
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_handlers.continuation import (
    CONTINUATION_HANDLER_PATTERN,
    CONTINUATION_SUSPENDED_TYPE,
    _synthesized_step_key,
    continuation_handler,
)
from tests.dial import accept_any_peer

EXPR = "app/resume-bounds/expr"


@pytest.fixture
async def wire():
    """A peer with every handler, and a session to it under its owner's key
    (go's row runs as the operator identity)."""
    peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
    ep = peer.emit_pathway

    def bind(path: str, entity: Entity) -> bytes:
        ep.emit(ep.entity_tree.normalize_uri(path), entity, EmitContext.bootstrap())
        return entity.compute_hash()

    # Operands bound beside the expression, as go's row puts them.
    one = bind("app/resume-bounds/one", Entity(type="compute/literal", data={"value": 1}))
    two = bind("app/resume-bounds/two", Entity(type="compute/literal", data={"value": 2}))
    bind(EXPR, Entity(type="compute/arithmetic", data={"op": "add", "left": one, "right": two}))
    await peer.start("127.0.0.1", 0)
    port = peer._server.sockets[0].getsockname()[1]
    conn = await Connection.connect("127.0.0.1", port, peer.keypair, accept_identity=accept_any_peer)
    try:
        yield peer, conn
    finally:
        conn.close()
        await conn.wait_closed()
        await peer.stop()


def _suspend(peer, arm: str) -> str:
    """Bind a suspended `eval` of ``EXPR``, as go's row writes it (§2.4)."""
    path = f"system/continuation/suspended/resume-bounds-{arm}"
    suspended = Entity(type=CONTINUATION_SUSPENDED_TYPE, data={
        "target": f"entity://{peer.peer_id}/system/compute",
        "operation": "eval",
        "resource": {"targets": [f"/{peer.peer_id}/{EXPR}"]},
        "params": {},
        "reason": "validation_test",
        "chain_id": f"resume-bounds-{arm}",
        "original_author": create_identity_entity(peer.keypair).compute_hash(),
        "suspended_at": int(time.time() * 1000),
    })
    ep = peer.emit_pathway
    ep.emit(ep.entity_tree.normalize_uri(path), suspended, EmitContext.bootstrap())
    return path


async def _resume(peer, conn, arm: str, request: dict[str, Any]):
    path = _suspend(peer, arm)
    resp = await conn.execute(
        f"entity://{peer.peer_id}/system/continuation", "resume",
        {"type": "system/continuation/resume-request", "data": request},
        resource={"targets": [path]},
    )
    return path, resp


def _value(result: Any) -> Any:
    """The value an `eval` answered, whichever carrier it rode in."""
    assert isinstance(result, dict), result
    data = result.get("data")
    return data.get("value") if isinstance(data, dict) and "value" in data else data


class TestTheResumedDispatchIsTheSuspendedRequest:
    @pytest.mark.asyncio
    async def test_control_no_bounds_answers_the_evals_value(self, wire):
        """go's control: no `bounds` → the resumed `eval`'s own `3`.

        Red with the resource dropped (`path_required`), and red with the
        wrapper (the value sits under `dispatch_result`)."""
        peer, conn = wire
        _, resp = await _resume(peer, conn, "control", {})

        assert int(resp.status) == 200, resp.result
        assert _value(resp.result) == 3, resp.result

    @pytest.mark.asyncio
    async def test_the_answer_is_the_dispatchs_response_not_a_wrapper(self, wire):
        """§3.7 `return dispatch(execute, …)`: the resume answers exactly what
        the reconstructed EXECUTE answers when sent directly. CONTINUATION §7.3
        lists no `resume-result` type, and nothing in the corpus defines one."""
        peer, conn = wire
        direct = await conn.execute(
            f"entity://{peer.peer_id}/system/compute", "eval", {},
            resource={"targets": [f"/{peer.peer_id}/{EXPR}"]},
        )
        _, resumed = await _resume(peer, conn, "same-answer", {})

        assert int(direct.status) == 200, direct.result
        assert _value(direct.result) == 3, "the comparison is vacuous unless eval ran"
        assert int(resumed.status) == int(direct.status)
        assert resumed.result == direct.result
        assert resumed.result.get("type") != "system/continuation/resume-result"

    @pytest.mark.asyncio
    async def test_the_suspended_entity_is_consumed(self, wire):
        peer, conn = wire
        path, resp = await _resume(peer, conn, "consumed", {})

        assert int(resp.status) == 200, resp.result
        tree = peer.emit_pathway.entity_tree
        assert tree.get(tree.normalize_uri(path)) is None


class TestTheRequestsBoundsGovernTheResumedDispatch:
    @pytest.mark.asyncio
    async def test_budget_one_exhausts_the_resumed_eval(self, wire):
        """go's row: `{budget: 1}` → `compute/error budget_exhausted`
        (COMPUTE §5.2 `init_budget` reads `bounds.budget`; `add(1, 2)` is three
        operations). Red with `resume-request.bounds` unread: the dispatch then
        ran under the resume EXECUTE's own bounds and answered `3`."""
        peer, conn = wire
        _, resp = await _resume(peer, conn, "budget-1", {"bounds": {"budget": 1}})

        assert isinstance(resp.result, dict), resp.result
        assert resp.result.get("type") == "compute/error", resp.result
        assert resp.result["data"]["code"] == BUDGET_EXHAUSTED_CODE, resp.result

    @pytest.mark.asyncio
    async def test_a_dispatch_refusal_is_forwarded_with_its_code(self, wire):
        """`{budget: 0}` is refused by the dispatcher before `eval` runs — a
        refusal with no body. It reaches the resumer as the dispatch's own
        `(400, budget_exhausted)`, the pair the wire ingress answers for the
        same bounds (core §3.3: a code on every error)."""
        peer, conn = wire
        _, resp = await _resume(peer, conn, "budget-0", {"bounds": {"budget": 0}})

        assert int(resp.status) == 400, resp.result
        assert resp.result["type"] == "system/protocol/error", resp.result
        assert resp.result["data"]["code"] == BUDGET_EXHAUSTED_CODE, resp.result

    @pytest.mark.asyncio
    async def test_bounds_that_are_not_a_map_are_refused(self, wire):
        """§2.6 types `bounds` as `system/bounds`. A value that is not one is
        the request's fault, refused before the suspended entity is spent."""
        peer, conn = wire
        path, resp = await _resume(peer, conn, "bad-bounds", {"bounds": "lots"})

        assert int(resp.status) == 400, resp.result
        assert resp.result["data"]["code"] == "invalid_params", resp.result
        tree = peer.emit_pathway.entity_tree
        assert tree.get(tree.normalize_uri(path)) is not None


class TestAResumeWithNoAuthorityIsRefused:
    @pytest.mark.asyncio
    async def test_no_capability_and_not_the_peers_own_act_is_refused_and_nothing_is_spent(self, wire):
        """A resume presenting no capability on a dispatch that is not the
        peer's own act has no authority (core -C Amendment 1). The resumed
        dispatch read an absent capability as the continuation handler's own
        grant, so it ran under that grant. In-process only: the wire refuses
        an absent capability before any handler. Red without the guard: the
        dispatcher is reached and the suspended entity is consumed."""
        peer, _ = wire
        path = _suspend(peer, "no-authority")
        dispatched: list[str] = []

        async def dispatcher(uri, operation, *args, **kwargs):
            dispatched.append(operation)
            raise AssertionError("a resume with no authority reached the dispatcher")

        ctx = HandlerContext(
            local_peer_id=peer.peer_id,
            remote_peer_id=peer.peer_id,
            # The whole-store grant the resumed dispatch fell back to.
            handler_grant={"grants": [{
                "handlers": {"include": ["*"]},
                "resources": {"include": ["*"]},
                "operations": {"include": ["*"]},
            }]},
            caller_capability=None,
            emit_pathway=peer.emit_pathway,
            keypair=peer.keypair,
            resource_targets=[path],
            _execute_dispatcher=dispatcher,
        )
        resp = await continuation_handler(
            CONTINUATION_HANDLER_PATTERN, "resume",
            {"type": "system/continuation/resume-request", "data": {}}, ctx,
        )

        assert resp["status"] == 403, resp
        assert resp["result"]["data"]["code"] == "capability_denied", resp
        assert dispatched == []
        tree = peer.emit_pathway.entity_tree
        assert tree.get(tree.normalize_uri(path)) is not None


# ---------------------------------------------------------------------------
# §3.7's head: the suspended path, what is there, and the order of the tail
# ---------------------------------------------------------------------------


def _bind(peer, path: str, entity: Entity) -> None:
    ep = peer.emit_pathway
    ep.emit(ep.entity_tree.normalize_uri(path), entity, EmitContext.bootstrap())


def _bound(peer, path: str) -> bool:
    tree = peer.emit_pathway.entity_tree
    return tree.get(tree.normalize_uri(path)) is not None


async def _send_resume(peer, conn, request: dict[str, Any], resource: dict | None):
    return await conn.execute(
        f"entity://{peer.peer_id}/system/continuation", "resume",
        {"type": "system/continuation/resume-request", "data": request},
        resource=resource,
    )


def _code(resp) -> str:
    return resp.result["data"]["code"]


class TestTheSuspendedPathIsTheOneEffectiveTarget:
    """§3.7: *"Resolve through the EFFECTIVE set (ENTITY-CORE-PROTOCOL.md
    §5.2) — never ctx.resource.targets[0]"* — none → `400 path_required`,
    more than one → `400 ambiguous_resource`, a pattern → `400
    malformed_resource`. This read `targets[0]`, fell back to
    `params.suspended_path` and `params.suspension_id`, and answered
    `missing_path`."""

    @pytest.mark.asyncio
    async def test_no_resource_is_path_required_and_params_name_nothing(self, wire):
        """§2.6's request has no path field. Red with the params fallback:
        the request named its path in `suspended_path` and was resumed."""
        peer, conn = wire
        path = _suspend(peer, "no-resource")
        resp = await _send_resume(
            peer, conn,
            {"suspended_path": path, "suspension_id": "resume-bounds-no-resource"},
            None,
        )

        assert int(resp.status) == 400, resp.result
        assert _code(resp) == "path_required", resp.result
        assert _bound(peer, path)

    @pytest.mark.asyncio
    async def test_two_targets_are_ambiguous_and_neither_is_spent(self, wire):
        """Red with `targets[0]`: the first was resumed and the second
        ignored."""
        peer, conn = wire
        first, second = _suspend(peer, "two-a"), _suspend(peer, "two-b")
        resp = await _send_resume(peer, conn, {}, {"targets": [first, second]})

        assert int(resp.status) == 400, resp.result
        assert _code(resp) == "ambiguous_resource", resp.result
        assert _bound(peer, first) and _bound(peer, second)

    @pytest.mark.asyncio
    async def test_a_pattern_is_malformed_resource(self, wire):
        peer, conn = wire
        path = _suspend(peer, "pattern")
        resp = await _send_resume(
            peer, conn, {}, {"targets": ["system/continuation/suspended/*"]},
        )

        assert int(resp.status) == 400, resp.result
        assert _code(resp) == "malformed_resource", resp.result
        assert _bound(peer, path)

    @pytest.mark.asyncio
    async def test_the_effective_target_is_resumed_not_targets_0(self, wire):
        """v1.25's case: `targets:[P,Q] exclude:[P]` has ONE effective target,
        `Q`, while `targets[0]` is still `P`."""
        peer, conn = wire
        p, q = _suspend(peer, "excluded-p"), _suspend(peer, "effective-q")
        resp = await _send_resume(
            peer, conn, {}, {"targets": [p, q], "exclude": [p]},
        )

        assert int(resp.status) == 200, resp.result
        assert _value(resp.result) == 3, resp.result
        assert _bound(peer, p), "the excluded target was resumed"
        assert not _bound(peer, q)

    @pytest.mark.asyncio
    async def test_a_self_excluded_target_is_path_required(self, wire):
        peer, conn = wire
        path = _suspend(peer, "self-excluded")
        resp = await _send_resume(peer, conn, {}, {"targets": [path], "exclude": [path]})

        assert int(resp.status) == 400, resp.result
        assert _code(resp) == "path_required", resp.result
        assert _bound(peer, path)


class TestWhatIsAtThePath:
    @pytest.mark.asyncio
    async def test_nothing_bound_is_not_found(self, wire):
        peer, conn = wire
        resp = await _send_resume(
            peer, conn, {}, {"targets": ["system/continuation/suspended/never"]},
        )

        assert int(resp.status) == 404, resp.result
        assert _code(resp) == "not_found", resp.result

    @pytest.mark.asyncio
    async def test_another_type_is_not_suspended_and_is_left_bound(self, wire):
        """§3.7 `error(400, "not_suspended")`. Red with the old code,
        `invalid_type`."""
        peer, conn = wire
        path = "system/continuation/suspended/not-one"
        _bind(peer, path, Entity(type="app/other", data={"v": 1}))
        resp = await _send_resume(peer, conn, {}, {"targets": [path]})

        assert int(resp.status) == 400, resp.result
        assert _code(resp) == "not_suspended", resp.result
        assert _bound(peer, path)


def _spy_ctx(peer, path: str, seen: list[dict]) -> HandlerContext:
    """The peer's own act, with a dispatcher that records what the resume
    dispatched — and whether the suspended entity was still bound then."""

    async def dispatcher(uri, operation, params, *args, **kwargs):
        seen.append({
            "uri": uri, "operation": operation, "params": params,
            "still_bound": _bound(peer, path),
        })
        return ExecuteResult(status=200, result={"type": "primitive/any", "data": "ok"})

    return HandlerContext(
        local_peer_id=peer.peer_id,
        remote_peer_id=peer.peer_id,
        handler_grant={},
        caller_capability={},
        origin=DispatchOrigin.PEER,
        emit_pathway=peer.emit_pathway,
        keypair=peer.keypair,
        resource_targets=[path],
        _execute_dispatcher=dispatcher,
    )


def _suspend_params(peer, arm: str, params: Any) -> str:
    path = f"system/continuation/suspended/merge-{arm}"
    data = {
        "target": f"entity://{peer.peer_id}/app/merge",
        "operation": "run",
        "reason": "validation_test",
        "chain_id": f"merge-{arm}",
        "original_author": create_identity_entity(peer.keypair).compute_hash(),
        "suspended_at": int(time.time() * 1000),
    }
    if params is not None:
        data["params"] = params
    _bind(peer, path, Entity(type=CONTINUATION_SUSPENDED_TYPE, data=data))
    return path


async def _resume_in_process(peer, path: str, request: dict, seen: list[dict]):
    return await continuation_handler(
        CONTINUATION_HANDLER_PATTERN, "resume",
        {"type": "system/continuation/resume-request", "data": request},
        _spy_ctx(peer, path, seen),
    )


class TestTheResolutionIsMergedIntoTheParams:
    """§3.7 `execute.params = merge(execute.params, params.resolution)`,
    read as §2.1's `shallow_merge`: top-level key union, the resolution's
    keys win, no recursion. The resolution was never read."""

    @pytest.mark.asyncio
    async def test_top_level_union_and_the_resolution_wins(self, wire):
        peer, _ = wire
        path = _suspend_params(peer, "union", {"a": 1, "b": {"x": 1}})
        seen: list[dict] = []
        resp = await _resume_in_process(
            peer, path, {"resolution": {"b": {"y": 2}, "c": 3}}, seen,
        )

        assert resp["status"] == 200, resp
        assert [s["params"] for s in seen] == [{"a": 1, "b": {"y": 2}, "c": 3}], seen

    @pytest.mark.asyncio
    async def test_absent_params_take_the_resolution(self, wire):
        """§2.1's empty scaffold: merge into `{}`."""
        peer, _ = wire
        path = _suspend_params(peer, "absent", None)
        seen: list[dict] = []
        resp = await _resume_in_process(peer, path, {"resolution": {"c": 3}}, seen)

        assert resp["status"] == 200, resp
        assert [s["params"] for s in seen] == [{"c": 3}], seen

    @pytest.mark.asyncio
    async def test_no_resolution_dispatches_the_stored_params(self, wire):
        peer, _ = wire
        path = _suspend_params(peer, "none", {"a": 1})
        seen: list[dict] = []
        resp = await _resume_in_process(peer, path, {}, seen)

        assert resp["status"] == 200, resp
        assert [s["params"] for s in seen] == [{"a": 1}], seen

    @pytest.mark.asyncio
    async def test_a_resolution_that_is_not_a_map_is_refused_and_nothing_is_spent(self, wire):
        peer, _ = wire
        path = _suspend_params(peer, "not-a-map", {"a": 1})
        seen: list[dict] = []
        resp = await _resume_in_process(peer, path, {"resolution": "theirs"}, seen)

        assert resp["status"] == 400, resp
        assert resp["result"]["data"]["code"] == "invalid_params", resp
        assert seen == []
        assert _bound(peer, path)

    @pytest.mark.asyncio
    async def test_a_resolved_put_binds_the_resolutions_entity(self, wire):
        """End to end over the socket: a suspended `tree:put` resumed with a
        `resolution` naming another entity binds that one."""
        peer, conn = wire
        out = "app/resume-merge/out"
        path = "system/continuation/suspended/merge-put"
        stored = Entity(type="app/note", data={"v": 1})
        chosen = Entity(type="app/note", data={"v": 2})
        _bind(peer, path, Entity(type=CONTINUATION_SUSPENDED_TYPE, data={
            "target": f"entity://{peer.peer_id}/system/tree",
            "operation": "put",
            "resource": {"targets": [out]},
            "params": {"entity": stored.to_dict(include_hash=True)},
            "reason": "validation_test",
            "chain_id": "merge-put",
            "original_author": create_identity_entity(peer.keypair).compute_hash(),
            "suspended_at": int(time.time() * 1000),
        }))
        resp = await _send_resume(
            peer, conn,
            {"resolution": {"entity": chosen.to_dict(include_hash=True)}},
            {"targets": [path]},
        )

        assert int(resp.status) == 200, resp.result
        tree = peer.emit_pathway.entity_tree
        assert tree.get(tree.normalize_uri(out)) == chosen.compute_hash()


class TestTheSuspendedEntityIsDeletedBeforeTheDispatch:
    @pytest.mark.asyncio
    async def test_the_dispatch_finds_it_already_gone(self, wire):
        """§3.7 deletes (`entity_tree.put(suspended_path, null)`) and then
        dispatches."""
        peer, _ = wire
        path = _suspend_params(peer, "order", {"a": 1})
        seen: list[dict] = []
        resp = await _resume_in_process(peer, path, {}, seen)

        assert resp["status"] == 200, resp
        assert len(seen) == 1, seen
        assert seen[0]["still_bound"] is False, "dispatched before the delete"


# ---------------------------------------------------------------------------
# §3.7 `execute.deliver_to = params.deliver_to`
# ---------------------------------------------------------------------------

INBOX = "system/inbox/resume-out"


def _delivered(peer, inbox: str, suspended_path: str):
    """The `system/inbox/delivery` bound for the resumed request, if any."""
    tree = peer.emit_pathway.entity_tree
    h = tree.get(tree.normalize_uri(
        f"{inbox}/{_synthesized_step_key('chain', suspended_path)}",
    ))
    return peer.emit_pathway.content_store.get(h) if h is not None else None


class TestDeliverToCarriesTheResult:
    @pytest.mark.asyncio
    async def test_the_result_is_delivered_and_the_resumer_is_answered_202(self, wire):
        """Core §3.2: a `deliver_to` has the result delivered *"instead of
        returning an EXECUTE_RESPONSE"*. Red with `deliver_to` unread: the
        resumer got `200` with `3` and the inbox got nothing."""
        peer, conn = wire
        path = _suspend(peer, "deliver")
        resp = await _send_resume(
            peer, conn,
            {"deliver_to": {"uri": INBOX, "operation": "receive"}},
            {"targets": [path]},
        )

        assert int(resp.status) == 202, resp.result
        delivery = _delivered(peer, INBOX, path)
        assert delivery is not None, "nothing was delivered to deliver_to"
        assert delivery.data["status"] == 200, delivery.data
        assert _value(delivery.data["result"]) == 3, delivery.data
        assert not _bound(peer, path)

    @pytest.mark.asyncio
    async def test_a_wildcard_deliver_to_is_scope_exceeds_authority(self, wire):
        """§3.6a: the token names one path. Refused before the suspended
        entity is spent."""
        peer, conn = wire
        path = _suspend(peer, "deliver-wild")
        resp = await _send_resume(
            peer, conn,
            {"deliver_to": {"uri": "system/inbox/*", "operation": "receive"}},
            {"targets": [path]},
        )

        assert int(resp.status) == 403, resp.result
        assert _code(resp) == "scope_exceeds_authority", resp.result
        assert _bound(peer, path)

    @pytest.mark.asyncio
    async def test_a_deliver_to_with_no_uri_is_invalid_params(self, wire):
        peer, conn = wire
        path = _suspend(peer, "deliver-no-uri")
        resp = await _send_resume(
            peer, conn, {"deliver_to": {"operation": "receive"}}, {"targets": [path]},
        )

        assert int(resp.status) == 400, resp.result
        assert _code(resp) == "invalid_params", resp.result
        assert _bound(peer, path)


def _grant(handler: str, resource: str, operation: str) -> dict:
    return {
        "handlers": {"include": [handler]},
        "resources": {"include": [resource]},
        "operations": {"include": [operation]},
    }


class TestDeliverToIsBoundedByTheResumer:
    """§3.6a v1.27 / core §6.2 *Mints at a caller's request*: this peer mints
    the delivery's token because the resumer asked, so a `deliver_to` beyond
    the resumer's capability is `403 scope_exceeds_authority` — the rule
    install applies to the installer's."""

    async def _resume_as(self, peer, path: str, deliver_uri: str):
        resumer = Keypair.generate()
        presented = {
            "grants": [
                _grant("system/continuation", "system/continuation/suspended/*", "resume"),
                _grant("system/compute", f"/{peer.peer_id}/{EXPR}", "eval"),
                # `eval` reads the operands bound beside the expression.
                _grant("system/tree", f"/{peer.peer_id}/app/resume-bounds/*", "get"),
                _grant("system/inbox", "system/inbox/resumer-mine", "receive"),
            ],
            "granter": create_identity_entity(peer.keypair).compute_hash(),
            "grantee": create_identity_entity(resumer).compute_hash(),
        }
        return await peer._dispatch_local_execute(
            "system/continuation", "resume",
            {"type": "system/continuation/resume-request",
             "data": {"deliver_to": {"uri": deliver_uri, "operation": "receive"}}},
            presented, None, None, [path],
            propagated_caller_capability=presented,
            propagated_author_identity_hash=create_identity_entity(resumer).compute_hash(),
        )

    @pytest.mark.asyncio
    async def test_beyond_the_resumer_is_refused_and_nothing_is_spent(self, wire):
        peer, _ = wire
        path = _suspend(peer, "beyond")
        res = await self._resume_as(peer, path, "system/inbox/resumer-other")

        assert res.status == 403, (res.status, res.code, res.error)
        assert res.result["data"]["code"] == "scope_exceeds_authority", res.result
        assert _bound(peer, path)

    @pytest.mark.asyncio
    async def test_within_the_resumer_is_delivered(self, wire):
        """The control for the row above."""
        peer, _ = wire
        path = _suspend(peer, "within")
        res = await self._resume_as(peer, path, "system/inbox/resumer-mine")

        assert res.status == 202, (res.status, res.code, res.error, res.result)
        assert not _bound(peer, path)
        delivery = _delivered(peer, "system/inbox/resumer-mine", path)
        assert delivery is not None, "nothing was delivered to deliver_to"
        assert _value(delivery.data["result"]) == 3, delivery.data
