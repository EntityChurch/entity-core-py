"""Core `-C` Am. 10 row 70 (with row 65's refused half): an entity-native
handler's caller-behalf act is ceilinged by its SERVE BOUND.

§6.1 said *"the handler's declared `internal_scope` bounds all of its impure
operations"*; §6.8, the home of both rows, says a caller-behalf act is row 1:
the caller's capability MUST cover it and the ceiling is the serve bound — the
manifest's `max_scope` when declared, the handler's own grant when not. A
caller-behalf act here is a `compute/apply` under a capability the expression
supplies (the E1 `caller_capability` binding). go's `-11-b` §1.4 named the same
defect at its seat, and the four cases below are `-C` §16's.

Here: own grant G covers `app/g/*`, `max_scope` M covers `app/m/*`, and the
caller's capability covers both.
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import ExecuteResult, HandlerContext
from entity_core.peer.extensions import ExtensionContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_handlers.compute import ComputeExtension
from tests.test_entity_native_dispatch import _registered_wrapper, _store, _store_lit


def _grants(*prefixes: str) -> list[dict]:
    return [{
        "handlers": {"include": ["system/tree"]},
        "operations": {"include": ["get"]},
        "resources": {"include": [f"{p}*" for p in prefixes]},
        "allowances": {"content_store_access": True},
    }]


async def _run(path: str, *, max_scope: list[dict] | None) -> tuple[dict, list]:
    keypair = Keypair.generate()
    cs = ContentStore()
    et = EntityTree(keypair.peer_id)
    ep = EmitPathway(cs, et)
    ext = ComputeExtension()
    ext.initialize(ExtensionContext(keypair=keypair, emit_pathway=ep))

    caller = {"grants": _grants("app/g/", "app/m/")}
    et.set("app/foo/expr", _store(cs, Entity(type="compute/apply", data={
        "path": "system/tree",
        "operation": "get",
        "args": {"path": _store_lit(cs, path)},
        "resource": _store_lit(cs, {"targets": [path]}),
        "capability": _store(cs, Entity(
            type="compute/lookup/scope", data={"name": "caller_capability"},
        )),
    })))

    dispatched: list = []

    async def dispatcher(uri, operation, params, capability, bounds, chain_id,
                         resource_targets, **_kwargs):
        dispatched.append(resource_targets)
        return ExecuteResult(status=200, result={"value": "ok"})

    ctx = HandlerContext(
        local_peer_id=keypair.peer_id,
        remote_peer_id="external-peer",
        handler_grant={"grants": _grants("app/g/")},
        caller_capability=caller,
        emit_pathway=ep,
        handler_pattern="app/foo",
        keypair=keypair,
        _execute_dispatcher=dispatcher,
    )
    ctx.handler_grant_hash = b"\x00" * 33
    ctx.serve_bound_grants = max_scope
    result = await _registered_wrapper(ext, ep)("app/foo", "compute", {}, ctx)
    return result, dispatched


@pytest.mark.asyncio
class TestRow70ACallerBehalfActIsBoundedByTheServeBound:
    async def test_inside_max_scope_outside_the_grant_is_admitted(self):
        result, dispatched = await _run("app/m/x", max_scope=_grants("app/m/"))
        assert dispatched == [["app/m/x"]], (result, dispatched)

    async def test_inside_the_grant_outside_max_scope_is_refused(self):
        result, dispatched = await _run("app/g/x", max_scope=_grants("app/m/"))
        assert dispatched == [], (result, dispatched)

    async def test_no_max_scope_the_ceiling_is_the_grant_and_refuses_outside_it(self):
        result, dispatched = await _run("app/m/x", max_scope=None)
        assert dispatched == [], (result, dispatched)

    async def test_no_max_scope_inside_the_grant_is_admitted(self):
        result, dispatched = await _run("app/g/x", max_scope=None)
        assert dispatched == [["app/g/x"]], (result, dispatched)
