"""`compute/lookup/tree` (and `store`) check the serve bound, not only the
capability — arch ``-08-o`` §4 item 2, relayed by go ``-08-j`` G-08j-6.

`EXTENSION-COMPUTE` §4.1's arm reads ``check_caller_path("get", path,
ctx.capability, ctx.serve_bound, "system/tree", ctx.local_peer_id)``, and §10.1:
*"`compute/lookup/tree` MUST check `ctx.capability` and `ctx.serve_bound` cover
the target path before reading."* §6.2 says the same of ``store``'s write.

**Confirmed at py:** ``EvalContext.check_read_permission`` /
``check_write_permission`` called ``check_path_permission`` on the capability
alone — the evaluation context carried no serve bound at all — so a handler's
declared ``max_scope`` bounded nothing a compute read or write reached.

Compute's own declared bound is ``/*/*`` (it serves caller-named paths), so on
a default peer the two halves coincide and nothing could see the gap. These
rows drive the handler with a real :class:`HandlerContext` whose serve bound is
narrower than the caller's capability, which is the configuration the
conjunction exists for.
"""

from __future__ import annotations

from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.peer.extensions import ExtensionContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitContext, EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_handlers.compute import ERR_PERMISSION_DENIED, ComputeExtension


def _g(handlers: list[str], ops: list[str], resources: list[str]) -> dict[str, Any]:
    return {
        "handlers": {"include": handlers},
        "operations": {"include": ops},
        "resources": {"include": resources},
    }


#: The caller may read and write all of ``app/*``.
CALLER = {"grants": [_g(["*"], ["*"], ["app/*"])]}
#: Compute, here, serves only ``app/served/*``.
BOUND = [_g(["*"], ["*"], ["app/served/*"])]


class _Rig:
    def __init__(self) -> None:
        self.kp = Keypair.generate()
        self.store = ContentStore()
        self.tree = EntityTree(self.kp.peer_id)
        self.ep = EmitPathway(self.store, self.tree)
        self.ext = ComputeExtension()
        self.ext.initialize(ExtensionContext(keypair=self.kp, emit_pathway=self.ep))

    def emit(self, path: str, entity: Entity) -> bytes:
        self.ep.emit(path, entity, EmitContext.bootstrap())
        h = self.tree.get(self.tree.normalize_uri(path))
        assert h is not None
        return h

    async def eval(self, path: str) -> dict[str, Any]:
        ctx = HandlerContext(
            local_peer_id=self.kp.peer_id,
            remote_peer_id=self.kp.peer_id,
            handler_grant={"grants": []},
            serve_bound_grants=BOUND,
            caller_capability=CALLER,
            caller_capability_granter_peer_id=self.kp.peer_id,
            emit_pathway=self.ep,
            handler_pattern="system/compute",
            resource_targets=[path],
        )
        return await self.ext.handler()("system/compute", "eval", {"data": {}}, ctx)


def _value(answer: dict[str, Any]) -> Any:
    assert answer["status"] == 200, answer
    assert answer["result"]["type"] != "compute/error", answer
    return answer["result"]["data"]


def _code(answer: dict[str, Any]) -> str:
    assert answer["status"] == 200, answer
    assert answer["result"]["type"] == "compute/error", answer
    return answer["result"]["data"]["code"]


@pytest.mark.asyncio
async def test_control_a_read_inside_the_serve_bound_is_served() -> None:
    rig = _Rig()
    rig.emit("app/served/x", Entity(type="app/data", data={"v": 1}))
    rig.emit("app/served/e", Entity(type="compute/lookup/tree", data={"path": "app/served/x"}))

    assert _value(await rig.eval("app/served/e")) == {"v": 1}


@pytest.mark.asyncio
async def test_a_read_the_capability_covers_and_the_serve_bound_does_not_is_refused() -> None:
    """Red before the fix: the capability alone was consulted, and the read
    outside compute's serve bound answered the value."""
    rig = _Rig()
    rig.emit("app/elsewhere/x", Entity(type="app/data", data={"v": 2}))
    rig.emit("app/served/e", Entity(type="compute/lookup/tree", data={"path": "app/elsewhere/x"}))

    assert _code(await rig.eval("app/served/e")) == ERR_PERMISSION_DENIED


@pytest.mark.asyncio
async def test_a_store_outside_the_serve_bound_writes_nothing() -> None:
    """§6.2's ``store`` row: *"with the handler's serve bound as the
    ceiling"*. The context has no dispatcher, so ``store`` takes the direct,
    gated write — the gate under test. Its operands are bound inside the
    bound, so they resolve and the write is what is judged."""
    rig = _Rig()
    rig.emit("app/served/e", Entity(type="compute/apply", data={
        "path": "system/compute/builtins/store", "operation": "eval",
        "args": {
            "path": rig.emit("app/served/p", Entity(
                type="compute/literal", data={"value": "app/elsewhere/w"},
            )),
            "value": rig.emit("app/served/v", Entity(type="compute/literal", data={"value": 1})),
        },
    }))

    assert _code(await rig.eval("app/served/e")) == ERR_PERMISSION_DENIED
    assert rig.tree.get(rig.tree.normalize_uri("app/elsewhere/w")) is None
