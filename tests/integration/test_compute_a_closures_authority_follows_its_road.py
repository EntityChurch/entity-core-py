"""⛔ A closure's authority follows its road, never its bytes; a memo never
crosses an authority.

arch ``PROPOSAL-EXTENSION-COMPUTE-A-CLOSURE-S-AUTHORITY-FOLLOWS-ITS-ROAD-NEVER-ITS-BYTES-AND-A-MEMO-NEVER-CROSSES-AN-AUTHORITY``
DRAFT 1 (go ``G-09g-1``, arch ``G-09f2-1``). Rows CX-11 (corrected) and
CX-13…CX-16 are its §6, each with the control §6 names, and R3's ``store``.
CX-10 as restated is in ``test_compute_created_by_evaluation_remembers_the_frame_kind.py``.

* **R1** — §4.8 rule 3 gave a closure authority when its content HASH was in
  the evaluation's authorized set. A closure read from the tree whose ``env``
  is a right guess at a scope the caller captured is byte-identical to the
  caller's own closure, so it ran with authority and answered ``7``; a wrong
  guess answered ``scope_unreachable``. The answer confirmed the guess. The
  road is now kept on the in-flight value, and the hash decides nothing.
* **R1, one code** — an environment a frame cannot admit and one that is not
  held answer alike: ``scope_unreachable``, one message.
* **R2** — py keeps no memo table. CX-15 and CX-16 hold by construction, and
  are here so that one added later has to meet them.
* **R3** — a value a ``store`` wrote is the evaluation's own step,
  ``created_by_evaluation``, though ``system/tree:put`` wrote it.

Driven through a built peer's dispatcher, as the 3.41 rows are.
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


def _by_hash(h: bytes) -> Entity:
    return Entity(type="compute/lookup/hash", data={"hash": h})


def _g(handlers: list[str], ops: list[str], resources: list[str], exclude: list[str] | None = None) -> dict:
    res: dict[str, Any] = {"include": resources}
    if exclude:
        res["exclude"] = exclude
    return {"handlers": {"include": handlers}, "operations": {"include": ops}, "resources": res}


#: The caller: compute ``eval``, and tree ``get``/``put`` over ``app/*``. No
#: ``content_store_access``.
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

    async def eval(self, path: str, capability: dict | None = None):
        return await self.peer._dispatch_local_execute(
            f"entity://{self.peer.peer_id}/system/compute", "eval",
            {"data": {}}, capability or CALLER, None, None, resource_targets=[path],
        )


def _error_code(r) -> str:
    assert r.status == 200, (r.status, r.result)
    assert r.result["type"] == "compute/error", r.result
    return r.result["data"]["code"]


def _value(r) -> Any:
    assert r.status == 200, (r.status, r.result)
    assert r.result["type"] == "compute/result", r.result
    return r.result["data"]["value"]


# ---------------------------------------------------------------------------
# CX-13 / CX-14: a tree-read closure that reproduces one the caller built
# ---------------------------------------------------------------------------


def _scope_x(x: Any) -> Entity:
    """The scope ``lambda() x`` captures over ``{x: <x>}``, written from a
    guess at ``x`` alone."""
    return Entity(type="compute/scope", data={"bindings": {"x": {"kind": "value", "value": x}}})


def _with_f(p: _Peer, body: Entity) -> Entity:
    """``let x = literal(7) in let f = lambda() lookup/scope("x") in <body>``."""
    return p.let("x", _lit(7), p.let("f", p.lam([], _sc("x")), body))


def _closure_at(p: _Peer, path: str, guess: Any) -> Entity:
    """At ``path``, a ``compute/closure`` with ``f``'s params and body and the
    env a guess ``{x: <guess>}`` names. With ``guess == 7`` it is byte-identical
    to ``f``."""
    env = _scope_x(guess).compute_hash()
    closure = Entity(type="compute/closure", data={
        "params": [], "body": _sc("x").compute_hash(), "env": env,
    })
    p.bind(path, closure)
    return closure


async def _arm_cx13(guess: Any):
    p = _Peer()
    _closure_at(p, "app/p", guess)
    p.bind("app/e", _with_f(p, p.apply(_tree("app/p"))))
    return await p.eval("app/e")


async def _arm_cx14(guess: Any, applied: str = "c"):
    p = _Peer()
    _closure_at(p, "app/p", guess)
    p.bind("app/e", _with_f(p, p.let(
        "c", _tree("app/p"), p.let("h", p.lam([], p.apply(_sc(applied))), p.apply(_sc("h"))),
    )))
    return await p.eval("app/e")


@pytest.mark.asyncio
async def test_cx_13_control_the_right_guess_is_byte_identical_to_f() -> None:
    """The row proves something only if arm A's closure IS ``f``: the scope
    ``f`` captures is the guessed one, and resolves by hash from the caller's
    frame (CX-10's control), and arm A's closure has ``f``'s hash."""
    p = _Peer()
    p.bind("app/e", _with_f(p, _by_hash(_scope_x(7).compute_hash())))
    r = await p.eval("app/e")
    assert r.result["type"] == "compute/scope", r.result

    p = _Peer()
    p.bind("app/e", _with_f(p, _sc("f")))
    f = Entity(**{k: (await p.eval("app/e")).result[k] for k in ("type", "data")})
    assert f.compute_hash() == _closure_at(_Peer(), "app/p", 7).compute_hash()


@pytest.mark.asyncio
async def test_cx_13_a_right_and_a_wrong_guess_answer_alike() -> None:
    """Red before R1: arm A (right guess) answered ``7``, because its hash was
    in the authorized set; arm B answered ``scope_unreachable``."""
    a = await _arm_cx13(7)
    b = await _arm_cx13(8)

    assert _error_code(a) == ERR_SCOPE_UNREACHABLE
    assert (a.status, a.result) == (b.status, b.result), "the answer confirms the guess"


@pytest.mark.asyncio
async def test_cx_13_control_the_callers_own_f_keeps_its_road() -> None:
    """A byte-identical value arrives first; the caller's own ``f`` still
    answers ``7``. A taint keyed by hash (R1-b) fails here."""
    p = _Peer()
    _closure_at(p, "app/p", 7)
    p.bind("app/e", _with_f(p, p.let("c", _tree("app/p"), p.apply(_sc("f")))))

    assert _value(await p.eval("app/e")) == 7


@pytest.mark.asyncio
async def test_cx_14_through_a_captured_scope_a_right_and_a_wrong_guess_answer_alike() -> None:
    """``c`` is captured into ``h``'s scope and restored from it. Red before
    R1: arm A answered ``7`` — the restored ``c`` was tested by hash."""
    a = await _arm_cx14(7)
    b = await _arm_cx14(8)

    assert _error_code(a) == ERR_SCOPE_UNREACHABLE
    assert (a.status, a.result) == (b.status, b.result), "the answer confirms the guess"


@pytest.mark.asyncio
async def test_cx_14_control_h_over_f_answers_7() -> None:
    assert _value(await _arm_cx14(7, applied="f")) == 7


# ---------------------------------------------------------------------------
# CX-11 (corrected): tree-read code applies no closure handed to it
# ---------------------------------------------------------------------------


def _cx11(p: _Peer, fn: Entity, g: Entity) -> Entity:
    """``let s = literal(42) in let f = lambda() lookup/scope("s") in
    apply(fn: <fn>, args: {g: <g>})``."""
    return p.let("s", _lit(42), p.let("f", p.lam([], _sc("s")), p.apply(fn, {"g": g})))


def _cx11_p(p: _Peer) -> tuple[Entity, bytes]:
    """``lambda(g) apply(fn: g, args: {})`` and its body's hash."""
    body = p.node(Entity(type="compute/apply", data={"fn": p.node(_sc("g")), "args": {}}))
    return Entity(type="compute/lambda", data={"params": ["g"], "body": body}), body


@pytest.mark.asyncio
async def test_cx_11_control_ps_lambda_by_hash_answers_42() -> None:
    p = _Peer()
    lam, _ = _cx11_p(p)
    p.bind("app/e", _cx11(p, lam, _sc("f")))
    assert _value(await p.eval("app/e")) == 42


@pytest.mark.asyncio
async def test_cx_11_the_refused_hash_is_ps_body_and_fs_body_is_never_looked_up(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``not_found``, never ``42``: code read from the tree resolves none of
    its own sub-expressions, so the refusal is ``P``'s lambda's body and ``f``
    is never applied (§4.8 *A frame without authority*, as R1 restates it)."""
    p = _Peer()
    lam, p_body = _cx11_p(p)
    p.bind("app/p", lam)
    f_body = _sc("s").compute_hash()
    p.bind("app/e", _cx11(p, _tree("app/p"), _sc("f")))

    seen: list[tuple[bytes, str, bool, bool]] = []
    original = EvalContext.resolve_or_error

    def spy(self: EvalContext, h: bytes, label: str):
        out = original(self, h, label)
        seen.append((h, label, self.no_authority, is_error(out)))
        return out

    monkeypatch.setattr(EvalContext, "resolve_or_error", spy)

    assert _error_code(await p.eval("app/e")) == ERR_NOT_FOUND
    refusals = [(h, label, none) for h, label, none, refused in seen if refused]
    assert refusals == [(p_body, "closure body", True)], refusals
    assert all(h != f_body for h, *_ in seen), "f's body was reached; the refusal moved"


@pytest.mark.asyncio
async def test_cx_11_discriminator_g_not_a_closure_is_still_not_found() -> None:
    """go's discriminator: with ``g`` bound to ``literal(42)`` nothing reaches
    ``g``, so the answer is ``not_found`` and never ``type_mismatch``."""
    p = _Peer()
    lam, _ = _cx11_p(p)
    p.bind("app/p", lam)
    p.bind("app/e", _cx11(p, _tree("app/p"), _lit(42)))
    assert _error_code(await p.eval("app/e")) == ERR_NOT_FOUND


# ---------------------------------------------------------------------------
# CX-15 / CX-16: a memo never crosses an authority (R2)
# ---------------------------------------------------------------------------

#: H: a compute/literal bound at one readable path, used by nothing else (a
#: byte-identical literal elsewhere would admit H by that path instead).
MEMO_H = 3_141_592_653


def _secret(p: _Peer) -> bytes:
    return p.bind("app/memo-secret/h", _lit(MEMO_H))


@pytest.mark.asyncio
async def test_cx_15_a_memo_entry_is_not_served_to_a_frame_of_another_kind() -> None:
    """``let a = lookup/hash(H) in lookup/tree(P)``, ``P`` holding a
    byte-identical ``lookup/hash(H)`` evaluated in an empty scope: the
    caller's frame resolved it, tree-read code may not be served it."""
    p = _Peer()
    h = _secret(p)
    p.bind("app/p", _by_hash(h))
    p.bind("app/e", p.let("a", _by_hash(h), _tree("app/p")))

    assert _error_code(await p.eval("app/e")) == ERR_NOT_FOUND


@pytest.mark.asyncio
async def test_cx_15_controls() -> None:
    p = _Peer()
    h = _secret(p)
    p.bind("app/own", p.let("a", _by_hash(h), _sc("a")))
    p.bind("app/one", _lit(1))
    p.bind("app/e", p.let("a", _by_hash(h), _tree("app/one")))

    assert _value(await p.eval("app/own")) == MEMO_H
    assert _value(await p.eval("app/e")) == 1


def _cap_b(*, admits_h: bool) -> dict:
    return {"grants": [
        _g(["system/compute"], ["eval"], ["*"]),
        _g(["system/tree"], ["get"], ["app/*"], None if admits_h else ["app/memo-secret/*"]),
    ]}


@pytest.mark.asyncio
async def test_cx_16_a_memo_entry_is_not_served_to_another_evaluation() -> None:
    """Principal A, who reads ``H``'s path, evaluates ``lookup/hash(H)``; then
    B, whose grant excludes it, evaluates the byte-identical expression on the
    same peer: ``not_found``. Control: B admitted resolves ``H``."""
    p = _Peer()
    h = _secret(p)
    p.bind("app/x", _by_hash(h))

    assert _value(await p.eval("app/x")) == MEMO_H
    assert _error_code(await p.eval("app/x", _cap_b(admits_h=False))) == ERR_NOT_FOUND
    assert _value(await p.eval("app/x", _cap_b(admits_h=True))) == MEMO_H


# ---------------------------------------------------------------------------
# R1, one code: an environment not held and one not admitted answer alike
# ---------------------------------------------------------------------------


def _bare_ctx(*, content_store_access: bool = False) -> EvalContext:
    return EvalContext(
        content_store=ContentStore(),
        entity_tree=EntityTree("road-peer"),
        local_peer_id="road-peer",
        capability={"grants": [_g(["*"], ["*"], ["*"])]},
        has_content_store_access=content_store_access,
    )


@pytest.mark.parametrize("no_authority", [False, True])
def test_an_environment_not_held_is_scope_unreachable_in_either_frame(no_authority: bool) -> None:
    """§4.3 ``load_scope`` as R1 restates it: N8's code, not ``not_found``,
    and the held-but-not-admitted answer exactly — message included, which
    would otherwise carry the bit the code no longer does."""
    ctx = _bare_ctx()
    held = ctx.content_store.put(_scope_x(7))
    ctx.mark_created(held)
    frame = ctx.without_authority() if no_authority else ctx

    unheld = _load_scope(b"\x00" + b"\xfe" * 32, frame)

    assert is_error(unheld) and unheld["data"]["code"] == ERR_SCOPE_UNREACHABLE, unheld
    if no_authority:
        assert _load_scope(held, frame) == unheld


# ---------------------------------------------------------------------------
# R1, the road is kept: in flight, never by the bytes
# ---------------------------------------------------------------------------


def test_a_closure_reached_by_hash_takes_a_road_without_touching_the_stored_value() -> None:
    """SA-1: a ``compute/closure`` reached by hash from a frame with authority
    comes by a road with authority. The road is never on the stored entity, so
    a tree read of the same hash returns a closure with none."""
    ctx = _bare_ctx(content_store_access=True)
    body = ctx.content_store.put(_lit(9))
    stored = Entity(type="compute/closure", data={"params": [], "body": body, "env": None})
    h = ctx.content_store.put(stored)
    ctx.entity_tree.set("app/c", h)

    by_hash = evaluate(_by_hash(h), Scope(), Budget(), ctx)
    by_tree = evaluate(_tree("app/c"), Scope(), Budget(), ctx)

    assert by_hash == stored and by_hash is not ctx.content_store.get(h)
    assert ctx.closure_runs_with_authority(by_hash)
    assert not ctx.closure_runs_with_authority(by_tree)
    assert not ctx.closure_runs_with_authority(ctx.content_store.get(h))


def test_a_closure_restored_from_a_scope_this_evaluation_captured_is_the_value_bound() -> None:
    """``load_scope`` of an environment this evaluation captured returns the
    in-flight values, never values decoded again from the stored scope (*the
    road is kept*)."""
    ctx = _bare_ctx(content_store_access=True)
    put = ctx.content_store.put
    inner = Entity(type="compute/lambda", data={"params": [], "body": put(_lit(5))})
    outer = Entity(type="compute/let", data={
        "bindings": [{"name": "k", "value": put(inner)}],
        "body": put(Entity(type="compute/lambda", data={"params": [], "body": put(_sc("k"))})),
    })
    closure = evaluate(outer, Scope(), Budget(), ctx)
    k = evaluate(Entity(type="compute/apply", data={"fn": put(_sc("c")), "args": {}}),
                 Scope({"c": closure}), Budget(), ctx)

    assert k.type == "compute/closure"
    assert ctx.closure_runs_with_authority(k)
    assert not ctx.closure_runs_with_authority(Entity(type=k.type, data=dict(k.data)))


# ---------------------------------------------------------------------------
# R3: a store's write is the evaluation's own step
# ---------------------------------------------------------------------------


def test_r3_a_stores_write_is_created_by_evaluation() -> None:
    """§4.2 as R3 adds to it (py SA-PY-156): whichever mechanism SA-10 uses."""
    ctx = _bare_ctx(content_store_access=True)
    put = ctx.content_store.put
    expr = Entity(type="compute/apply", data={
        "path": STORE, "operation": "eval",
        "args": {"path": put(_lit("app/r3")), "value": put(_lit(1))},
    })

    out = evaluate(expr, Scope(), Budget(), ctx)

    assert not is_error(out), out
    written = Entity(type="primitive/any", data=1).compute_hash()
    assert ctx.entity_tree.get("app/r3") == written
    assert ctx.created_by_evaluation(written)


@pytest.mark.asyncio
async def test_r3_a_store_dispatched_as_tree_put_is_created_by_evaluation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The SA-10 road: through a built peer, ``store`` dispatches
    ``system/tree:put``, which writes outside the evaluator. The hash it
    bound is still recorded as this evaluation's own put."""
    p = _Peer()
    p.bind("app/e", Entity(type="compute/apply", data={
        "path": STORE, "operation": "eval",
        "args": {"path": p.node(_lit("app/r3")), "value": p.node(_lit(1))},
    }))
    recorded: list[bytes] = []
    original = EvalContext.mark_created

    def spy(self: EvalContext, h: bytes) -> None:
        recorded.append(h)
        original(self, h)

    monkeypatch.setattr(EvalContext, "mark_created", spy)

    r = await p.eval("app/e")

    assert r.status == 200 and r.result["type"] != "compute/error", r.result
    tree = p.peer.emit_pathway.entity_tree
    written = tree.get(tree.normalize_uri("app/r3"))
    assert written is not None and written in recorded
