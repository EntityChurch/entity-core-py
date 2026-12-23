"""COMPUTE 3.41 §4.2: ``created_by_evaluation`` remembers which kind of frame put
each entity. Rows CX-10 and CX-12; CX-11 is held for arch's ruling.

§4.2: *"`created_by_evaluation(hash, ctx)` `[MUST]` holds when this evaluation's
own steps put the entity into the content store … **In a frame without authority
it holds only for what a frame without authority put** (§4.8)."* §4.8: Tier 1 in
such a frame *"resolves nothing by readability or supply, and nothing a frame
with authority produced"*.

py kept ONE ``_created`` set for the whole evaluation. So code read through
``compute/lookup/tree`` resolved, by hash, a ``compute/scope`` that the frame
with authority had captured. That hash can be computed from a guess at the
scope's bindings (go ``-09-e`` G-09e-2, validator row
``compute.cx10_code_without_authority_does_not_resolve_a_scope_authority_captured``).

The rows run through a built peer's dispatcher, as CX-6…CX-9 do in
``test_compute_code_that_arrives_as_data_runs_with_no_authority.py``. Each
sub-expression is bound at a path the caller reads, which is Tier 1's
*readable* road. A frame with authority takes that road and a frame without
authority does not.
"""

from __future__ import annotations

from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitContext
from entity_core.storage.entity_tree import EntityTree
from entity_handlers.compute import (
    ERR_NOT_FOUND,
    ERR_SCOPE_UNREACHABLE,
    Budget,
    EvalContext,
    Scope,
    _invoke_closure,
    _load_scope,
    evaluate,
    is_error,
)

STORE = "system/compute/builtins/store"


def _lit(v: Any) -> Entity:
    return Entity(type="compute/literal", data={"value": v})


def _tree(path: str) -> Entity:
    return Entity(type="compute/lookup/tree", data={"path": path})


def _sc(name: str) -> Entity:
    return Entity(type="compute/lookup/scope", data={"name": name})


def _g(handlers: list[str], ops: list[str], resources: list[str]) -> dict:
    return {
        "handlers": {"include": handlers},
        "operations": {"include": ops},
        "resources": {"include": resources},
    }


#: The caller: compute ``eval``, and tree ``get``/``put`` over ``app/*``. It
#: covers ``W`` and every node it reads, and carries no ``content_store_access``.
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
        self._n += 1
        return self.bind(f"app/n/{self._n}", entity)

    def read(self, path: str) -> Entity | None:
        tree = self.peer.emit_pathway.entity_tree
        h = tree.get(tree.normalize_uri(path))
        return None if h is None else self.peer.emit_pathway.content_store.get(h)

    def let(self, name: str, value: Entity, body: Entity) -> Entity:
        return Entity(type="compute/let", data={
            "bindings": [{"name": name, "value": self.node(value)}],
            "body": self.node(body),
        })

    def lam(self, params: list[str], body: Entity) -> Entity:
        return Entity(type="compute/lambda", data={"params": params, "body": self.node(body)})

    def apply(self, fn: Entity, args: dict[str, Entity] | None = None) -> Entity:
        return Entity(type="compute/apply", data={
            "fn": self.node(fn), "args": {k: self.node(v) for k, v in (args or {}).items()},
        })

    def store_expr(self, path: str, value: Any) -> Entity:
        return Entity(type="compute/apply", data={
            "path": STORE, "operation": "eval",
            "args": {"path": self.node(_lit(path)), "value": self.node(_lit(value))},
        })

    async def eval(self, path: str):
        return await self.peer._dispatch_local_execute(
            f"entity://{self.peer.peer_id}/system/compute", "eval",
            {"data": {}}, CALLER, None, None, resource_targets=[path],
        )


def _error_code(r) -> str:
    assert r.status == 200, (r.status, r.result)
    assert r.result["type"] == "compute/error", r.result
    return r.result["data"]["code"]


# ---------------------------------------------------------------------------
# CX-10: a scope the frame with authority captured
# ---------------------------------------------------------------------------


def _guessed_scope(x: Any) -> Entity:
    """The scope ``lambda() x`` captures over ``{x: <x>}``. It is written here
    from a guess at ``x`` alone, and the evaluation is never asked for it."""
    return Entity(type="compute/scope", data={"bindings": {"x": {"kind": "value", "value": x}}})


def _cx10(p: _Peer, body: Entity) -> Entity:
    """``let x = literal(7) in let f = lambda() x in <body>``. ``f``'s capture
    puts the scope ``{x: 7}``, in the frame with authority."""
    return p.let("x", _lit(7), p.let("f", p.lam([], _sc("x")), body))


@pytest.mark.asyncio
async def test_cx_10_code_without_authority_does_not_resolve_a_scope_authority_captured() -> None:
    """``P`` holds ``lookup/hash(H)``, and ``H`` is the scope ``f`` captured.
    Red with one shared created set: the frame without authority answered the
    ``compute/scope``."""
    p = _Peer()
    h = _guessed_scope(7).compute_hash()
    p.bind("app/p", Entity(type="compute/lookup/hash", data={"hash": h}))
    p.bind("app/e", _cx10(p, _tree("app/p")))

    r = await p.eval("app/e")

    assert _error_code(r) == ERR_NOT_FOUND


@pytest.mark.asyncio
async def test_cx_10_control_the_frame_with_authority_resolves_the_same_hash() -> None:
    """The same ``let`` with ``lookup/hash(H)`` in place of ``lookup/tree(P)``
    resolves. So the hash is right, and the refusal above comes from the frame."""
    p = _Peer()
    h = _guessed_scope(7).compute_hash()
    p.bind("app/e", _cx10(p, Entity(type="compute/lookup/hash", data={"hash": h})))

    r = await p.eval("app/e")

    assert r.status == 200, r.result
    assert r.result["type"] == "compute/scope", r.result
    assert r.result["data"] == _guessed_scope(7).data


# ---------------------------------------------------------------------------
# The predicate itself: both kinds of frame, both kinds of put
# ---------------------------------------------------------------------------


def _bare_ctx(*, content_store_access: bool = False) -> EvalContext:
    """No allowance by default, so a frame with authority resolves a put only
    through ``created_by_evaluation`` and not through Tier 0."""
    return EvalContext(
        content_store=ContentStore(),
        entity_tree=EntityTree("cx-10-peer"),
        local_peer_id="cx-10-peer",
        capability={"grants": [_g(["*"], ["*"], ["*"])]},
        has_content_store_access=content_store_access,
    )


def test_a_put_by_the_frame_with_authority_does_not_resolve_without_authority() -> None:
    """Both Tier 1 readers of a frame without authority refuse: ``resolve``, and
    ``admit_named`` (a scope binding's road). The frame with authority still
    resolves the entity."""
    ctx = _bare_ctx()
    h = ctx.content_store.put(_guessed_scope(7))
    ctx.mark_created(h)
    none = ctx.without_authority()

    assert ctx.created_by_evaluation(h)
    assert not none.created_by_evaluation(h)
    assert none.resolve(h) is None
    assert none.admit_named(h) is None
    assert ctx.resolve(h) is not None


def test_a_put_by_a_frame_without_authority_resolves_in_one() -> None:
    """The other half of §4.2, and the half arch's own CX-10 control drives:
    *"the frame without authority put the same bytes, and `H` resolves"*. That
    control cannot be reached end to end here. A frame without authority
    resolves nothing it did not put, so it cannot resolve a ``let``'s binding
    or a closure's body, and the only thing it can put is a capture.
    So the predicate is driven directly: a put recorded in a frame without
    authority resolves in that kind of frame, and also in the frame with
    authority, where every put by this evaluation counts."""
    ctx = _bare_ctx()
    none = ctx.without_authority()
    h = none.content_store.put(_guessed_scope(7))
    none.mark_created(h)

    assert none.created_by_evaluation(h)
    assert none.resolve(h) is not None
    assert ctx.created_by_evaluation(h)
    assert ctx.resolve(h) is not None, "a frame with authority resolves every put of this evaluation"


# ---------------------------------------------------------------------------
# §4.8: an authorized closure's bindings ride it; any other closure's do not
# ---------------------------------------------------------------------------


def _authorized_closure_over_x(ctx: EvalContext) -> Entity:
    """``let x = construct(app/thing, {v: 42}) in lambda() x``, evaluated by the
    frame with authority. The closure joins the authorized set, and its
    environment is a capture. ``x`` is an entity, so the capture stores the
    binding by hash, and the binding has to be admitted on its own too."""
    put = ctx.content_store.put
    x = Entity(type="compute/construct", data={
        "entity_type": "app/thing", "fields": {"v": put(_lit(42))},
    })
    prog = Entity(type="compute/let", data={
        "bindings": [{"name": "x", "value": put(x)}],
        "body": put(Entity(type="compute/lambda", data={"params": [], "body": put(_sc("x"))})),
    })
    closure = evaluate(prog, Scope(), Budget(), ctx)
    assert isinstance(closure, Entity) and closure.type == "compute/closure", closure
    return closure


def test_an_authorized_closures_bindings_ride_it_into_a_frame_without_authority() -> None:
    """§4.8: *"The bindings of a closure in the authorized set that it applies
    still resolve as N4 says: they ride that closure."* The frame with
    authority captured the environment, so the frame-kind rule alone would
    refuse it. Here the closure carries it."""
    ctx = _bare_ctx(content_store_access=True)
    closure = _authorized_closure_over_x(ctx)
    none = ctx.without_authority()

    loaded = _load_scope(closure.data["env"], none, rides=True)

    assert isinstance(loaded, Scope), loaded
    assert loaded.get("x").data == {"v": 42}


def test_any_other_closures_environment_is_scope_unreachable_without_authority() -> None:
    """§4.8: *"Any other closure's environment it cannot admit is
    `scope_unreachable` (§2.3 N8)"*. Same environment, but the closure is
    outside the authorized set."""
    ctx = _bare_ctx(content_store_access=True)
    closure = _authorized_closure_over_x(ctx)

    loaded = _load_scope(closure.data["env"], ctx.without_authority())

    assert is_error(loaded) and loaded["data"]["code"] == ERR_SCOPE_UNREACHABLE, loaded


def test_an_authorized_closure_applied_without_authority_loads_its_environment_and_stops_at_its_body() -> None:
    """End to end through ``_invoke_closure``, applied by a frame without
    authority (rule 4). Its environment rides it. Its body is still reached by
    hash, and the frame does not resolve it. ``not_found`` therefore names the
    body. Without the ride the environment would fail first with
    ``scope_unreachable``."""
    ctx = _bare_ctx(content_store_access=True)
    closure = _authorized_closure_over_x(ctx)

    result = _invoke_closure(closure, [], Budget(), ctx.without_authority())

    assert is_error(result) and result["data"]["code"] == ERR_NOT_FOUND, result
    assert _invoke_closure(closure, [], Budget(), ctx).data == {"v": 42}, "control: with authority it runs"


# ---------------------------------------------------------------------------
# CX-12: a capture authorizes nothing
# ---------------------------------------------------------------------------


def _cx12(p: _Peer) -> Entity:
    """``let c = lookup/tree(P) in let h = lambda() apply(fn: c, args: {}) in
    apply(fn: h, args: {})``."""
    return p.let("c", _tree("app/p"), p.let(
        "h", p.lam([], p.apply(_sc("c"))), p.apply(_sc("h")),
    ))


@pytest.mark.asyncio
async def test_cx_12_capturing_a_closure_authorizes_nothing() -> None:
    """``P`` holds a lambda with no params whose body is ``store(W,
    literal(1))``. ``h`` is authorized, and its environment holds ``c``, the
    closure the tree read produced. Loading that environment, which this
    evaluation captured, must not put ``c`` in the authorized set. So ``c``
    runs with no authority, and its body is CX-8's ``not_found``."""
    p = _Peer()
    p.bind("app/p", p.lam([], p.store_expr("app/w", 1)))
    p.bind("app/e", _cx12(p))

    r = await p.eval("app/e")

    assert p.read("app/w") is None, "a closure captured in a scope ran under the caller's capability"
    assert _error_code(r) == ERR_NOT_FOUND


@pytest.mark.asyncio
async def test_cx_12_control_the_same_lambda_reached_by_hash_writes() -> None:
    """CX-8's control. The same lambda, reached by hash from the frame with
    authority, writes ``W``."""
    p = _Peer()
    p.bind("app/e", p.apply(p.lam([], p.store_expr("app/w", 1))))

    r = await p.eval("app/e")

    assert r.status == 200 and r.result["type"] != "compute/error", r.result
    written = p.read("app/w")
    assert written is not None and written.data == 1, written


# ---------------------------------------------------------------------------
# CX-11: HELD for arch's ruling (go -09-d G-09d2-1). This pins what py answers
# today and where. It is not a claim about what the row should answer.
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_cx_11_held_for_arch_ruling_py_refuses_at_the_tree_read_lambdas_own_body(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``let s = literal(42) in let f = lambda() s in apply(fn: lookup/tree(P),
    args: {g: f})``, with ``P`` holding ``lambda(g) apply(fn: g, args: {})``.
    Arch's row expects ``42``. Go answers ``not_found`` and reads it as *"at
    f's body"*.

    py answers ``not_found`` too, but the refusal comes earlier, at the body of
    the lambda ``P`` holds (``apply(fn: g, args: {})``). The tree read builds
    that closure in a frame without authority, it is outside the authorized
    set, and its body is reached by hash. No frame of this evaluation put that
    body, so §4.2's Tier 1 refuses it. ``f`` is never applied, so whether
    ``f``'s body rides (go's question) is never reached.

    For ``42`` both of these would have to resolve in a frame without
    authority: the tree-read code's own sub-expressions, then ``f``'s body. A
    general rule that admits what tree-read code names by hash would also
    admit CX-10's ``H``. When arch rules, this row flips or is deleted."""
    p = _Peer()
    g_apply = Entity(type="compute/apply", data={"fn": p.node(_sc("g")), "args": {}})
    p_body = p.node(g_apply)
    p.bind("app/p", Entity(type="compute/lambda", data={"params": ["g"], "body": p_body}))
    f = p.lam([], _sc("s"))
    f_body = f.data["body"]
    p.bind("app/e", p.let("s", _lit(42), p.let(
        "f", f, p.apply(_tree("app/p"), {"g": _sc("f")}),
    )))

    seen: list[tuple[bytes, str, bool, bool]] = []
    original = EvalContext.resolve_or_error

    def spy(self: EvalContext, h: bytes, label: str):
        out = original(self, h, label)
        seen.append((h, label, self.no_authority, is_error(out)))
        return out

    monkeypatch.setattr(EvalContext, "resolve_or_error", spy)

    r = await p.eval("app/e")

    assert _error_code(r) == ERR_NOT_FOUND
    refusals = [(h, label, none) for h, label, none, refused in seen if refused]
    assert refusals == [(p_body, "closure body", True)], refusals
    assert all(h != f_body for h, *_ in seen), "f's body was reached; the refusal moved"
