"""⛔ B-474: code that arrives as data runs with no authority, and an
installation runs the expression it audited.

arch ``PROPOSAL-EXTENSION-COMPUTE-CODE-THAT-ARRIVES-AS-DATA-RUNS-WITH-NO-AUTHORITY-AND-AN-INSTALLATION-RUNS-THE-EXPRESSION-IT-AUDITED``
DRAFT 1 (K1–K3, the new §4.8), relayed by go ``ROUTING-2026-12-08-j`` §1.
Rows CX-1…CX-9 are its §6; each has the control §6 names, so a refusal here is
the rule's and not a broken fixture.

* **K1** — a re-evaluation (and the index rebuild) runs ``root_expression``. A
  root path bound to another hash freezes the installation with
  ``root_expression_changed``, and the root path is a dependency of its own
  subgraph, so the rebinding is what triggers it. py wrote ``root_expression``
  and never read it.
* **K2** — an expression ``compute/lookup/tree`` reads is evaluated with no
  authority and in an empty scope.
* **K3** — a closure runs with the applying frame's authority only when its
  content hash is in the evaluation's authorized set, and the applying frame
  has authority (rule 4: authority is never regained).

**The codes §6 fixes.** A ``store`` or a closure body behind a tree read is
``not_found``: its sub-expressions are referenced by hash, and a frame without
authority resolves no hash it did not create — before any capability is
consulted. A bare ``lookup/tree`` in such a frame carries its path inline, so it
reaches the capability check and is ``permission_denied``.

Driven in process: the reactive rows through the compute handler with a real
:class:`HandlerContext` and a signed, recorded token, then through the tree's
change events (py runs a reactive ``store``, so CX-2 and CX-3 are real writes);
the explicit rows through a built peer's dispatcher, where ``store`` dispatches
``system/tree:put`` under the caller's capability.
"""

from __future__ import annotations

from typing import Any

import pytest

from entity_core.capability.grant import Grant, create_capability_token
from entity_core.capability.issuance import record_issuance
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.peer.extensions import ExtensionContext
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitContext, EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_handlers.compute import (
    BUILTIN_MAP,
    ERR_NOT_FOUND,
    ERR_PERMISSION_DENIED,
    Budget,
    ComputeExtension,
    EvalContext,
    Scope,
    _eval_builtin,
    _invoke_closure,
    evaluate,
    is_error,
)

ROOT_EXPRESSION_CHANGED = "root_expression_changed"
STORE = "system/compute/builtins/store"


def _lit(v: Any) -> Entity:
    return Entity(type="compute/literal", data={"value": v})


def _tree(path: str) -> Entity:
    return Entity(type="compute/lookup/tree", data={"path": path})


# ---------------------------------------------------------------------------
# The reactive rig (K1, and K2 on the reactive road)
# ---------------------------------------------------------------------------


class _Rig:
    def __init__(self) -> None:
        self.kp = Keypair.generate()
        self.store = ContentStore()
        self.tree = EntityTree(self.kp.peer_id)
        self.ep = EmitPathway(self.store, self.tree)
        self.me = create_identity_entity(self.kp)
        self.store.put(self.me)
        self.ext = ComputeExtension()
        self.ext.initialize(ExtensionContext(keypair=self.kp, emit_pathway=self.ep))

    def emit(self, path: str, entity: Entity) -> bytes:
        self.ep.emit(path, entity, EmitContext.bootstrap())
        h = self.tree.get(self.tree.normalize_uri(path))
        assert h is not None
        return h

    def put(self, entity: Entity) -> bytes:
        """A sub-expression bound at a path the installation grant reads —
        Tier 1's *readable* road, which a frame with authority takes and a
        frame without it does not. Bound nowhere, a frame WITH authority would
        not resolve it either, and every refusal below would pass vacuously."""
        self._n = getattr(self, "_n", 0) + 1
        return self.emit(f"app/n/{self._n}", entity)

    def token(self, extra: list[Grant] | None = None) -> Entity:
        grants = [
            Grant.create(handlers=["system/compute"], operations=["*"], resources=["app/*"]),
            Grant.create(handlers=["system/tree"], operations=["get", "put"], resources=["app/*"]),
            *(extra or []),
        ]
        token, _sig, _identity = create_capability_token(self.kp, self.me, grants)
        record_issuance(self.ep, token)
        self.store.put(token)
        return token

    async def install(self, root: str, token: Entity | None = None) -> dict[str, Any]:
        token = token if token is not None else self.token()
        ctx = HandlerContext(
            local_peer_id=self.kp.peer_id,
            remote_peer_id=self.kp.peer_id,
            handler_grant={"grants": []},
            caller_capability=dict(token.data),
            caller_capability_hash=token.compute_hash(),
            caller_capability_granter_peer_id=self.kp.peer_id,
            emit_pathway=self.ep,
            handler_pattern="system/compute",
            resource_targets=[root],
            keypair=self.kp,
            remote_identity_hash=self.me.compute_hash(),
            author_identity_hash=self.me.compute_hash(),
        )
        result = await self.ext.handler()("system/compute", "install", {"data": {}}, ctx)
        assert result["status"] == 200, result
        return result["result"]["data"]

    def read(self, path: str) -> Entity | None:
        h = self.tree.get(self.tree.normalize_uri(path))
        return None if h is None else self.store.get(h)

    def status(self, data: dict[str, Any]) -> str:
        sg = self.read(data["subgraph_path"])
        assert sg is not None
        return sg.data["status"]

    def result_value(self, data: dict[str, Any]) -> Any:
        written = self.read(data["result_path"])
        assert written is not None, "nothing was written at the result path"
        assert written.type != "compute/error", written.data
        return written.data.get("value") if written.type == "compute/result" else written.data

    def result_error(self, data: dict[str, Any]) -> str:
        written = self.read(data["result_path"])
        assert written is not None, "nothing was written at the result path"
        assert written.type == "compute/error", (written.type, written.data)
        return written.data["code"]


def _store_expr(rig: _Rig, path: str, value: Any) -> Entity:
    """``store(path, literal(value))``, its operands held and bound nowhere: the
    only road to them is the hash this entity names."""
    return Entity(type="compute/apply", data={
        "path": STORE, "operation": "eval",
        "args": {"path": rig.put(_lit(path)), "value": rig.put(_lit(value))},
    })


def _reads_then_stores(rig: _Rig, read: str, path: str, value: Any) -> Entity:
    """``let _ = lookup/tree(read) in store(path, value)`` — a ``store`` with a
    tree dependency, so a change at ``read`` triggers it."""
    return Entity(type="compute/let", data={
        "bindings": [{"name": "_", "value": rig.put(_tree(read))}],
        "body": rig.put(_store_expr(rig, path, value)),
    })


# ---------------------------------------------------------------------------
# K1 — an installation runs what it audited
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_cx_1_control_a_change_at_d_without_rebinding_the_root_follows_d() -> None:
    rig = _Rig()
    rig.emit("app/d", _lit(1))
    rig.emit("app/r", _tree("app/d"))
    data = await rig.install("app/r")
    rig.emit("app/d", _lit(2))
    assert rig.result_value(data) == 2
    assert rig.status(data) == "active"


@pytest.mark.asyncio
async def test_cx_1_a_rebound_root_freezes_with_root_expression_changed() -> None:
    """No write to ``D`` is needed: the root path is a dependency of its own
    subgraph, so the rebinding itself is the trigger.

    Red before K1: the root path was no dependency, so nothing re-evaluated and
    the result path stayed unbound.
    """
    rig = _Rig()
    rig.emit("app/d", _lit(1))
    rig.emit("app/r", _tree("app/d"))
    data = await rig.install("app/r")

    rig.emit("app/r", _lit(7))

    assert rig.result_error(data) == ROOT_EXPRESSION_CHANGED
    assert rig.status(data) == "frozen"


@pytest.mark.asyncio
async def test_cx_1_after_the_freeze_a_change_at_d_writes_nothing() -> None:
    rig = _Rig()
    rig.emit("app/d", _lit(1))
    rig.emit("app/r", _tree("app/d"))
    data = await rig.install("app/r")
    rig.emit("app/r", _lit(7))
    before = rig.tree.get(rig.tree.normalize_uri(data["result_path"]))

    rig.emit("app/d", _lit(3))

    assert rig.tree.get(rig.tree.normalize_uri(data["result_path"])) == before


@pytest.mark.asyncio
async def test_cx_2_a_rebound_root_that_writes_writes_nothing() -> None:
    """The rebound root is a ``store`` to a path the grant covers. It does not
    run under the installation grant: ``W`` stays unwritten after the rebinding
    AND after a change at the dependency the new root reads.

    Red before K1: the change at ``D`` re-evaluated the root path's current
    binding, so ``W`` was written under the installer's grant.
    """
    rig = _Rig()
    rig.emit("app/d", _lit(1))
    rig.emit("app/r", _tree("app/d"))
    data = await rig.install("app/r")

    rig.emit("app/r", _reads_then_stores(rig, "app/d", "app/w", 1))
    rig.emit("app/d", _lit(2))

    assert rig.read("app/w") is None, "the rebound root wrote under the installation grant"
    assert rig.result_error(data) == ROOT_EXPRESSION_CHANGED
    assert rig.status(data) == "frozen"


@pytest.mark.asyncio
async def test_cx_2_control_re_installing_the_root_runs_it() -> None:
    """Re-installation is the act that runs a new expression: the installer
    chose it, so ``W`` is written."""
    rig = _Rig()
    rig.emit("app/d", _lit(1))
    rig.emit("app/r", _tree("app/d"))
    await rig.install("app/r")
    rig.emit("app/r", _reads_then_stores(rig, "app/d", "app/w", 1))

    data = await rig.install("app/r")
    rig.emit("app/d", _lit(2))

    written = rig.read("app/w")
    assert written is not None and written.data == 1, written
    assert rig.status(data) == "active"


# ---------------------------------------------------------------------------
# K2 on the reactive road — code a subgraph reads through the tree
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_cx_3_a_tree_reached_write_is_not_found_and_writes_nothing() -> None:
    """Red before K2: the tree-read ``store`` ran under the installation grant,
    wrote ``W``, and the result was a put-result."""
    rig = _Rig()
    rig.emit("app/p", _lit(5))
    rig.emit("app/r", _tree("app/p"))
    data = await rig.install("app/r")

    rig.emit("app/p", _store_expr(rig, "app/w", 1))

    assert rig.read("app/w") is None, "a tree-read store wrote under the installation grant"
    assert rig.result_error(data) == ERR_NOT_FOUND


@pytest.mark.asyncio
async def test_cx_3_control_a_literal_read_through_the_tree_is_its_value() -> None:
    rig = _Rig()
    rig.emit("app/p", _lit(5))
    rig.emit("app/r", _tree("app/p"))
    data = await rig.install("app/r")
    rig.emit("app/p", _lit(6))
    assert rig.result_value(data) == 6


@pytest.mark.asyncio
async def test_cx_4_a_tree_reached_read_is_permission_denied() -> None:
    """``P`` holds ``lookup/tree(S)``, ``S`` covered by the grant. The inner
    read carries its path inline, reaches the capability check of a frame
    without authority, and is refused. ``S``'s value appears nowhere.

    Red before K2: the inner read ran under the installation grant and the
    result path held ``S``'s value.
    """
    rig = _Rig()
    rig.emit("app/s", _lit(4242))
    rig.emit("app/p", _lit(0))
    rig.emit("app/r", _tree("app/p"))
    data = await rig.install("app/r")

    rig.emit("app/p", _tree("app/s"))

    assert rig.result_error(data) == ERR_PERMISSION_DENIED
    written = rig.read(data["result_path"])
    assert 4242 not in (written.data or {}).values()


@pytest.mark.asyncio
async def test_cx_4_control_the_subgraph_reads_s_itself() -> None:
    rig = _Rig()
    rig.emit("app/s", _lit(1))
    rig.emit("app/r", _tree("app/s"))
    data = await rig.install("app/r")
    rig.emit("app/s", _lit(4242))
    assert rig.result_value(data) == 4242


def _foreign_peer() -> str:
    return Keypair.generate().peer_id


def _cx5_token(rig: _Rig, other: str) -> Entity:
    return rig.token(extra=[Grant.create(
        handlers=["system/tree"], operations=["get"],
        # A path under another peer's prefix is LOCAL namespace (§6.3 *Peers
        # vs resources*): `peers` stays the default, the local peer.
        resources=[f"/{other}/*"],
    )])


@pytest.mark.asyncio
async def test_cx_5_another_peers_expression_runs_with_no_authority() -> None:
    """CX-4 with ``P`` in another peer's namespace, held in the local tree: a
    path kept current from another peer holds that peer's code."""
    rig = _Rig()
    other = _foreign_peer()
    p = f"/{other}/x"
    rig.emit("app/s", _lit(4242))
    rig.emit(p, _lit(0))
    rig.emit("app/r", _tree(p))
    data = await rig.install("app/r", _cx5_token(rig, other))

    rig.emit(p, _tree("app/s"))

    assert rig.result_error(data) == ERR_PERMISSION_DENIED


@pytest.mark.asyncio
async def test_cx_5_control_another_peers_literal_is_read() -> None:
    """Without it the row above is satisfied by a read of ``P`` that was
    refused for being foreign, which says nothing about §4.8."""
    rig = _Rig()
    other = _foreign_peer()
    p = f"/{other}/x"
    rig.emit(p, _lit(0))
    rig.emit("app/r", _tree(p))
    data = await rig.install("app/r", _cx5_token(rig, other))

    rig.emit(p, _lit(55))

    assert rig.result_value(data) == 55


# ---------------------------------------------------------------------------
# K1 — the index rebuild reads root_expression
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_rebuild_registers_the_audited_expressions_dependencies() -> None:
    """A restart rebuilds the dependency index. Root rebound with no event (a
    direct tree write, as a restore would leave it) to an expression reading
    ``app/e``.

    Red before K1: the rebuild walked the CURRENT binding, registered ``app/e``,
    and a change there ran the rebound root.
    """
    rig = _Rig()
    rig.emit("app/d", _lit(1))
    rig.emit("app/e", _lit(1))
    rig.emit("app/r", _tree("app/d"))
    data = await rig.install("app/r")
    rig.tree.set(rig.tree.normalize_uri("app/r"), rig.put(_tree("app/e")))

    rig.ext.shutdown()
    restarted = ComputeExtension()
    restarted.initialize(ExtensionContext(keypair=rig.kp, emit_pathway=rig.ep))

    rig.emit("app/e", _lit(77))
    assert rig.read(data["result_path"]) is None, (
        "the rebuild registered the rebound root's dependency"
    )

    rig.emit("app/d", _lit(2))
    assert rig.result_error(data) == ROOT_EXPRESSION_CHANGED
    assert rig.status(data) == "frozen"


@pytest.mark.asyncio
async def test_the_rebuild_registers_the_root_path() -> None:
    rig = _Rig()
    rig.emit("app/d", _lit(1))
    rig.emit("app/r", _tree("app/d"))
    data = await rig.install("app/r")

    rig.ext.shutdown()
    restarted = ComputeExtension()
    restarted.initialize(ExtensionContext(keypair=rig.kp, emit_pathway=rig.ep))

    rig.emit("app/r", _lit(7))
    assert rig.result_error(data) == ROOT_EXPRESSION_CHANGED


# ---------------------------------------------------------------------------
# The explicit road (CX-6…CX-9), through a built peer's dispatcher
# ---------------------------------------------------------------------------


def _g(handlers: list[str], ops: list[str], resources: list[str]) -> dict:
    return {
        "handlers": {"include": handlers},
        "operations": {"include": ops},
        "resources": {"include": resources},
    }


#: The caller: compute `eval`, and tree `get`/`put` over `app/*` — so it covers
#: `W` and every node it reads.
CALLER = {"grants": [
    _g(["system/compute"], ["eval"], ["*"]),
    _g(["system/tree"], ["get", "put"], ["app/*"]),
]}


class _Peer:
    def __init__(self) -> None:
        self.peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
        self._n = 0

    def bind(self, path: str, entity: Entity) -> bytes:
        self.peer.emit_pathway.emit(path, entity, EmitContext.bootstrap())
        h = self.peer.emit_pathway.entity_tree.get(path)
        assert h is not None
        return h

    def node(self, entity: Entity) -> bytes:
        """A sub-expression bound at a path the caller reads — Tier 1's
        *readable* road, which a frame with authority takes and a frame
        without it does not."""
        self._n += 1
        return self.bind(f"app/n/{self._n}", entity)

    def read(self, path: str) -> Entity | None:
        tree = self.peer.emit_pathway.entity_tree
        h = tree.get(tree.normalize_uri(path))
        return None if h is None else self.peer.emit_pathway.content_store.get(h)

    def store_expr(self, path: str, value: Any) -> Entity:
        return Entity(type="compute/apply", data={
            "path": STORE, "operation": "eval",
            "args": {"path": self.node(_lit(path)), "value": self.node(_lit(value))},
        })

    async def eval(self, path: str, params: dict | None = None):
        return await self.peer._dispatch_local_execute(
            f"entity://{self.peer.peer_id}/system/compute", "eval",
            {"data": params or {}}, CALLER, None, None, resource_targets=[path],
        )


def _error_code(r) -> str:
    assert r.status == 200, (r.status, r.result)
    assert r.result["type"] == "compute/error", r.result
    return r.result["data"]["code"]


@pytest.mark.asyncio
async def test_cx_6_explicit_eval_of_a_tree_reached_write_writes_nothing() -> None:
    """Red before K2: the caller's capability covered ``W``, and the tree-read
    ``store`` ran under it."""
    p = _Peer()
    p.bind("app/p", p.store_expr("app/w", 1))
    p.bind("app/e", _tree("app/p"))

    r = await p.eval("app/e")

    assert _error_code(r) == ERR_NOT_FOUND
    assert p.read("app/w") is None, "explicit eval ran tree-read code under the caller's capability"


@pytest.mark.asyncio
async def test_cx_6_control_the_caller_evaluating_p_itself_writes() -> None:
    """Explicit ``eval``'s root is unchanged: the caller named it."""
    p = _Peer()
    p.bind("app/p", p.store_expr("app/w", 1))

    r = await p.eval("app/p")

    assert r.status == 200, r.result
    written = p.read("app/w")
    assert written is not None and written.data == 1, written


@pytest.mark.asyncio
async def test_cx_7_tree_read_code_does_not_see_the_readers_scope() -> None:
    """Red before K2: the reader's scope was handed to the tree-read code, and
    ``lookup/scope("s")`` returned the reader's ``42``."""
    p = _Peer()
    p.bind("app/p", Entity(type="compute/lookup/scope", data={"name": "s"}))
    p.bind("app/e", Entity(type="compute/let", data={
        "bindings": [{"name": "s", "value": p.node(_lit(42))}],
        "body": p.node(_tree("app/p")),
    }))

    r = await p.eval("app/e")

    assert _error_code(r) == ERR_NOT_FOUND


@pytest.mark.asyncio
async def test_cx_7_control_a_tree_read_literal_is_its_value() -> None:
    p = _Peer()
    p.bind("app/p", _lit(1))
    p.bind("app/e", Entity(type="compute/let", data={
        "bindings": [{"name": "s", "value": p.node(_lit(42))}],
        "body": p.node(_tree("app/p")),
    }))

    r = await p.eval("app/e")

    assert r.status == 200 and r.result["data"]["value"] == 1, r.result


def _thunk_that_stores(p: _Peer, path: str) -> Entity:
    return Entity(type="compute/lambda", data={"params": [], "body": p.node(p.store_expr(path, 1))})


@pytest.mark.asyncio
async def test_cx_8_a_closure_read_from_the_tree_runs_with_no_authority() -> None:
    """Red before K3: the closure ``lookup/tree`` produced was applied under
    the caller's capability, and its body wrote ``W``."""
    p = _Peer()
    p.bind("app/p", _thunk_that_stores(p, "app/w"))
    p.bind("app/e", Entity(type="compute/apply", data={
        "fn": p.node(_tree("app/p")), "args": {},
    }))

    r = await p.eval("app/e")

    assert _error_code(r) == ERR_NOT_FOUND
    assert p.read("app/w") is None, "a tree-read closure ran under the caller's capability"


@pytest.mark.asyncio
async def test_cx_8_control_the_same_lambda_reached_by_hash_runs() -> None:
    p = _Peer()
    p.bind("app/e", Entity(type="compute/apply", data={
        "fn": p.node(_thunk_that_stores(p, "app/w")), "args": {},
    }))

    r = await p.eval("app/e")

    assert r.status == 200, r.result
    assert r.result["type"] != "compute/error", r.result
    written = p.read("app/w")
    assert written is not None and written.data == 1, written


@pytest.mark.asyncio
async def test_a_stored_closure_read_from_the_tree_runs_with_no_authority() -> None:
    """A ``compute/closure`` bound at a path is a value, returned as itself by
    the read — and applied, it runs with none (§4.8 rule 3: *"one read from
    the tree"*). Red before K3: it ran under the caller's capability."""
    p = _Peer()
    p.bind("app/p", Entity(type="compute/closure", data={
        "params": [], "body": p.node(p.store_expr("app/w", 1)),
    }))
    p.bind("app/e", Entity(type="compute/apply", data={
        "fn": p.node(_tree("app/p")), "args": {},
    }))

    r = await p.eval("app/e")

    assert _error_code(r) == ERR_NOT_FOUND
    assert p.read("app/w") is None


@pytest.mark.asyncio
async def test_a_stored_closure_reached_by_hash_runs_with_authority() -> None:
    """§2.3 SA-1 / §4.8 rule 3: a ``compute/closure`` reached by content hash
    from a frame with authority joins the authorized set."""
    p = _Peer()
    closure = p.node(Entity(type="compute/closure", data={
        "params": [], "body": p.node(p.store_expr("app/w", 1)),
    }))
    p.bind("app/e", Entity(type="compute/apply", data={"fn": closure, "args": {}}))

    r = await p.eval("app/e")

    assert r.status == 200 and r.result["type"] != "compute/error", r.result
    assert p.read("app/w") is not None


@pytest.mark.asyncio
async def test_map_over_a_tree_read_closure_runs_each_body_with_no_authority() -> None:
    """The collection builtins apply closures too (``_invoke_closure``)."""
    p = _Peer()
    p.bind("app/p", Entity(type="compute/lambda", data={
        "params": ["x"], "body": p.node(p.store_expr("app/w", 1)),
    }))
    p.bind("app/e", Entity(type="compute/apply", data={
        "path": BUILTIN_MAP, "operation": "eval",
        "args": {"collection": p.node(_lit([1, 2])), "fn": p.node(_tree("app/p"))},
    }))

    r = await p.eval("app/e")

    assert p.read("app/w") is None, "map applied a tree-read closure under the caller's capability"
    assert r.status == 200, r.result


def _fib(node: Any, n_value: int) -> Entity:
    """GUIDE-COMPUTE §3.4 as the proposal restates it: ``fib = lambda(self, n):
    if(lte(n,1), n, add(apply(self,{self,n:n-1}), apply(self,{self,n:n-2})))``,
    invoked as ``let f = fib in apply(f, {self: f, n: N})``. Every reference is
    by hash or by scope — the lambda reaches itself as its first argument."""
    def scope(name: str) -> bytes:
        return node(Entity(type="compute/lookup/scope", data={"name": name}))

    n, self_ = scope("n"), scope("self")

    def call(k: int) -> bytes:
        return node(Entity(type="compute/apply", data={
            "fn": self_,
            "args": {"self": self_, "n": node(Entity(type="compute/arithmetic", data={
                "op": "sub", "left": n, "right": node(_lit(k)),
            }))},
        }))

    fib = node(Entity(type="compute/lambda", data={
        "params": ["self", "n"],
        "body": node(Entity(type="compute/if", data={
            "condition": node(Entity(type="compute/compare", data={
                "op": "lte", "left": n, "right": node(_lit(1)),
            })),
            "then": n,
            "else": node(Entity(type="compute/arithmetic", data={
                "op": "add", "left": call(1), "right": call(2),
            })),
        })),
    }))
    f = scope("f")
    return Entity(type="compute/let", data={
        "bindings": [{"name": "f", "value": fib}],
        "body": node(Entity(type="compute/apply", data={
            "fn": f, "args": {"self": f, "n": node(_lit(n_value))},
        })),
    })


@pytest.mark.asyncio
async def test_cx_9_self_application_through_the_dispatcher() -> None:
    """The whole program is supplied code, so the recursion runs with authority
    all the way down: every node is bound at a path the caller reads, which a
    frame without authority would not resolve. fib(10) fits the default budget
    of the wire road."""
    p = _Peer()
    p.bind("app/e", _fib(p.node, 10))

    r = await p.eval("app/e")

    assert r.status == 200, r.result
    assert r.result["type"] != "compute/error", r.result
    assert r.result["data"]["value"] == 55


def _bare_ctx() -> EvalContext:
    tree = EntityTree("rule-4-peer")
    return EvalContext(
        content_store=ContentStore(),
        entity_tree=tree,
        local_peer_id="rule-4-peer",
        capability={"grants": [_g(["*"], ["*"], ["*"])]},
        has_content_store_access=True,
    )


def test_cx_9_fib_20_by_self_application() -> None:
    """CX-9 at the row's own ``n = 20``, in process as go drives it, under a
    budget the wire default does not give: ``6765``, no depth error."""
    ctx = _bare_ctx()
    prog = _fib(ctx.content_store.put, 20)

    v = evaluate(prog, Scope(), Budget(operations=10_000_000, depth=1024), ctx)

    assert not is_error(v), v
    assert v == 6765


# ---------------------------------------------------------------------------
# §4.8 rule 4 — a frame without authority confers none
# ---------------------------------------------------------------------------


def _authorized_thunk(ctx: EvalContext) -> Entity:
    body = ctx.content_store.put(_lit(9))
    closure = Entity(type="compute/closure", data={"params": [], "body": body, "env": None})
    ctx.authorized_closures.add(Entity(type=closure.type, data=closure.data).compute_hash())
    return closure


def _closure_in_a_stored_environment(ctx: EvalContext, *, env_created: bool) -> Entity:
    """``E = apply(fn: H(C1), {})``: ``C1`` is a stored closure whose
    environment binds ``g`` to a stored closure ``C2`` with a ``store`` body,
    and ``C1``'s body applies ``g``. Every hash is fixed by ``E``'s bytes."""
    put = ctx.content_store.put
    c2 = Entity(type="compute/closure", data={
        "params": [],
        "body": put(Entity(type="compute/apply", data={
            "path": STORE, "operation": "eval",
            "args": {"path": put(_lit("app/w")), "value": put(_lit(1))},
        })),
    })
    env = put(Entity(type="compute/scope", data={"bindings": {
        "g": {"kind": "entity", "entity_hash": put(c2)},
    }}))
    if env_created:
        ctx.mark_created(env)
    c1 = put(Entity(type="compute/closure", data={
        "params": [],
        "body": put(Entity(type="compute/apply", data={
            "fn": put(Entity(type="compute/lookup/scope", data={"name": "g"})), "args": {},
        })),
        "env": env,
    }))
    return Entity(type="compute/apply", data={"fn": c1, "args": {}})


def test_a_closure_reached_by_hash_through_a_stored_environment_runs_with_authority() -> None:
    """§4.8 rule 3: *"every `compute/closure` entity reached by content hash
    from such a frame"*. ``C2`` is reached by hash through ``C1``'s stored
    environment, which ``C1``'s own hash fixes — supplied code, as go's
    ``LoadScope`` reads it (a request-named scope's bindings go through
    ``resolve``). Red before: py admitted the binding without recording it,
    so ``C2``'s body ran with no authority and did not resolve."""
    ctx = _bare_ctx()
    v = evaluate(_closure_in_a_stored_environment(ctx, env_created=False), Scope(), Budget(), ctx)
    assert not is_error(v), v
    assert ctx.entity_tree.get(ctx.entity_tree.normalize_uri("app/w")) is not None


def test_a_closure_captured_by_this_evaluation_earns_nothing_from_the_capture() -> None:
    """The other half, and why the record is keyed on the environment's
    origin: a scope THIS evaluation captured holds in-flight values, whose
    authority was decided where each was built — a closure a frame without
    authority built, captured beside authorized code, must not be laundered by
    the capture. ``C2`` was never built or reached by hash here, so it runs
    with none."""
    ctx = _bare_ctx()
    v = evaluate(_closure_in_a_stored_environment(ctx, env_created=True), Scope(), Budget(), ctx)
    assert is_error(v) and v["data"]["code"] == ERR_NOT_FOUND, v
    assert ctx.entity_tree.get(ctx.entity_tree.normalize_uri("app/w")) is None


def test_rule_4_control_an_authorized_closure_runs_in_a_frame_with_authority() -> None:
    ctx = _bare_ctx()
    closure = _authorized_thunk(ctx)
    assert _invoke_closure(closure, [], Budget(), ctx) == 9


def test_rule_4_an_authorized_closure_applied_without_authority_gets_none() -> None:
    """The closure is in the set; the frame applying it is not. Its body is
    reached by hash, and a frame without authority resolves only what this
    evaluation created — the content store allowance included."""
    ctx = _bare_ctx()
    closure = _authorized_thunk(ctx)
    result = _invoke_closure(closure, [], Budget(), ctx.without_authority())
    assert is_error(result) and result["data"]["code"] == ERR_NOT_FOUND, result


def test_rule_4_holds_at_map() -> None:
    ctx = _bare_ctx()
    closure = Entity(type="compute/closure", data={
        "params": ["x"], "body": ctx.content_store.put(_lit(9)), "env": None,
    })
    ctx.authorized_closures.add(Entity(type=closure.type, data=closure.data).compute_hash())
    assert _eval_builtin(BUILTIN_MAP, {"collection": [1], "fn": closure}, Budget(), ctx) == [9]

    out = _eval_builtin(
        BUILTIN_MAP, {"collection": [1], "fn": closure}, Budget(), ctx.without_authority(),
    )
    assert len(out) == 1 and is_error(out[0]), out
    assert out[0]["data"]["code"] == ERR_NOT_FOUND


def test_a_frame_without_authority_is_never_regained() -> None:
    ctx = _bare_ctx().without_authority()
    assert ctx.without_authority() is ctx
    assert ctx.no_authority
    assert not ctx.has_content_store_access
    assert not ctx.check_read_permission("/rule-4-peer/app/x")
    assert not ctx.check_write_permission("/rule-4-peer/app/x")
