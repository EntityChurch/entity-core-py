"""⛔ The road belongs to the value in flight, wherever N1 places it; the whole
answer is covered; the memo rows are tier-neutral.

arch ``PROPOSAL-EXTENSION-COMPUTE-A-CLOSURE-S-AUTHORITY-FOLLOWS-ITS-ROAD-NEVER-ITS-BYTES-AND-A-MEMO-NEVER-CROSSES-AN-AUTHORITY``
**Amendment 1, §9** (§9.1 the road belongs to the value; §9.2 N4 restated;
§9.3 the whole answer; §9.4 rows CX-17, CX-18, CX-13/14 compared whole, CX-15/16
tier-neutral). DRAFT 1's rows CX-11 and CX-13…CX-16 are in
``test_compute_a_closures_authority_follows_its_road.py``; R-C1 (§9.2: an
environment this evaluation did not capture admits each binding by *supplied*
or *readable*) is pinned in ``tests/test_compute.py``'s
``TestScopeAdmissionLFirstPass``.

* **§9.1, R-C2** — ``load_scope`` of an environment this evaluation captured
  returns *"every binding as it was bound, values included"*. py restored an
  entity-kind binding that was not itself a closure (a record ``construct``
  built), and every ``kind:"value"`` binding (an array), from their stored
  encoding: a closure inside became the bare ``system/hash`` N1 stores for it,
  and applying it answered ``type_mismatch``. That is CX-17b, and the array
  arm here.
* **§9.1, CX-17** — a closure put into a record by ``construct`` and taken out
  by ``field`` keeps its road (SA-PY-164, py's reading, ruled right). It held
  before Am. 1; it is pinned so it keeps holding.
* **§9.1, CX-18** — a closure an entity-native handler's expression returns is
  returned as-is, ``200`` with the ``compute/closure`` entity (§3.2 E1).
* **§9.3, R-C3** — CX-13 and CX-14's arms compared whole: status, type, code
  and message, each arm's own input hashes masked.
* **§9.4, R-C5** — CX-15 and CX-16 as now worded: ``H`` is a
  ``compute/literal`` the caller supplies in ``included`` and binds at no
  path (Tier 1's *supplied*), never the ``content_store_access`` allowance.

Driven through a built peer's dispatcher, as the DRAFT 1 rows are; CX-18 on the
wire, through ``system/handler:register`` and an ``EXECUTE``, on port 0.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitContext
from entity_core.storage.entity_tree import EntityTree
from entity_core.utils.ecf import ecf_encode
from entity_handlers.compute import (
    BUILTIN_MAP,
    BUILTIN_RANGE,
    ERR_NOT_FOUND,
    ERR_SCOPE_UNREACHABLE,
    EvalContext,
    Scope,
    _capture_scope_in_flight,
)
from tests.dial import accept_any_peer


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

#: CX-17's ``T``: a type with one field ``g``.
T = "app/validate-cx17-holder"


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

    def builtin(self, path: str, args: dict[str, Entity]) -> Entity:
        return Entity(type="compute/apply", data={
            "path": path, "operation": "eval",
            "args": {k: self.node(v) for k, v in args.items()},
        })

    def construct(self, entity_type: str, fields: dict[str, Entity]) -> Entity:
        return Entity(type="compute/construct", data={
            "entity_type": entity_type, "fields": {k: self.node(v) for k, v in fields.items()},
        })

    def field(self, record: Entity, name: str) -> Entity:
        return Entity(type="compute/field", data={"name": name, "entity": self.node(record)})

    def index(self, array: Entity, i: int) -> Entity:
        return Entity(type="compute/index", data={
            "array": self.node(array), "index": self.node(_lit(i)),
        })

    async def eval(self, path: str, capability: dict | None = None,
                   included: dict[bytes, Entity] | None = None):
        return await self.peer._dispatch_local_execute(
            f"entity://{self.peer.peer_id}/system/compute", "eval",
            {"data": {}}, capability or CALLER, None, None, resource_targets=[path],
            included={h: e.to_dict() for h, e in (included or {}).items()} or None,
        )


def _error_code(r) -> str:
    assert r.status == 200, (r.status, r.result)
    assert r.result["type"] == "compute/error", r.result
    return r.result["data"]["code"]


def _value(r) -> Any:
    assert r.status == 200, (r.status, r.result)
    assert r.result["type"] == "compute/result", r.result
    return r.result["data"]["value"]


def _with_f(p: _Peer, body: Entity) -> Entity:
    """``let x = literal(7) in let f = lambda() lookup/scope("x") in <body>``."""
    return p.let("x", _lit(7), p.let("f", p.lam([], _sc("x")), body))


def _with_r(p: _Peer, body: Entity) -> Entity:
    """``let x = 7 in let f = lambda() x in let r = construct(T, {g: f}) in <body>``."""
    return _with_f(p, p.let("r", p.construct(T, {"g": _sc("f")}), body))


def _via_h(p: _Peer, body: Entity) -> Entity:
    """``let h = lambda() <body> in apply(fn: h, args: {})``: ``body`` runs from
    ``h``'s captured environment."""
    return p.let("h", p.lam([], body), p.apply(_sc("h")))


# ---------------------------------------------------------------------------
# CX-17 (§9.4): a closure through a record
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_cx_17_a_closure_put_into_a_record_and_taken_out_keeps_its_road() -> None:
    """§9.1: *"taking it out again (`compute/field` …) gives back exactly the
    road it had."* A kernel that strips the road at ``construct`` answers
    ``scope_unreachable``."""
    p = _Peer()
    p.bind("app/e", _with_r(p, p.apply(p.field(_sc("r"), "g"))))
    assert _value(await p.eval("app/e")) == 7


@pytest.mark.asyncio
async def test_cx_17_control_apply_f_beside_the_record_answers_7() -> None:
    p = _Peer()
    p.bind("app/e", _with_r(p, p.apply(_sc("f"))))
    assert _value(await p.eval("app/e")) == 7


# ---------------------------------------------------------------------------
# CX-17b (go's arm, proposed for §9.4) and R-C2: every binding as it was bound
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_cx_17b_a_closure_in_a_record_keeps_its_road_through_a_captured_scope() -> None:
    """§9.1 *the road is kept*: ``r`` is captured in ``h``'s environment and
    restored *"as it was bound, values included"*, so the closure in it keeps
    its road. Red before Am. 1: py restored ``r`` from its stored encoding, in
    which ``g`` is the bare ``system/hash`` N1 stores, and answered
    ``type_mismatch``."""
    p = _Peer()
    p.bind("app/e", _with_r(p, _via_h(p, p.apply(p.field(_sc("r"), "g")))))
    assert _value(await p.eval("app/e")) == 7


@pytest.mark.asyncio
async def test_cx_17b_control_h_over_f_answers_7() -> None:
    p = _Peer()
    p.bind("app/e", _with_r(p, _via_h(p, p.apply(_sc("f")))))
    assert _value(await p.eval("app/e")) == 7


def _with_array_of_f(p: _Peer, body: Entity) -> Entity:
    """``let x = 7 in let f = lambda() x in let a = map(range(1), lambda(i) f)
    in <body>``: ``a`` is an array holding ``f``, a ``kind:"value"`` binding
    when captured."""
    one_f = p.builtin(BUILTIN_MAP, {
        "collection": p.builtin(BUILTIN_RANGE, {"n": _lit(1)}),
        "fn": p.lam(["i"], _sc("f")),
    })
    return _with_f(p, p.let("a", one_f, body))


@pytest.mark.asyncio
async def test_r_c2_a_closure_in_a_value_binding_keeps_its_road_through_a_captured_scope() -> None:
    """§9.1: *"A `kind: "value"` binding can hold a closure (`construct` places
    one by hash, N1)"* — restored as bound, the closure in the array keeps its
    road. Red before Am. 1: ``index`` gave the stored ``system/hash``, and
    ``apply`` answered ``type_mismatch``."""
    p = _Peer()
    p.bind("app/e", _with_array_of_f(p, _via_h(p, p.apply(p.index(_sc("a"), 0)))))
    assert _value(await p.eval("app/e")) == 7


@pytest.mark.asyncio
async def test_r_c2_control_the_same_array_uncaptured_answers_7() -> None:
    p = _Peer()
    p.bind("app/e", _with_array_of_f(p, p.apply(p.index(_sc("a"), 0))))
    assert _value(await p.eval("app/e")) == 7


def _closure_at(p: _Peer, path: str, guess: Any) -> None:
    """At ``path``, a ``compute/closure`` with ``f``'s params and body over the
    env a guess ``{x: <guess>}`` names; ``guess == 7`` is byte-identical to
    ``f``."""
    env = Entity(type="compute/scope", data={"bindings": {"x": {"kind": "value", "value": guess}}})
    p.bind(path, Entity(type="compute/closure", data={
        "params": [], "body": _sc("x").compute_hash(), "env": env.compute_hash(),
    }))


@pytest.mark.asyncio
@pytest.mark.parametrize("guess", [7, 8])
async def test_r_c2_placing_a_closure_that_came_as_data_authorizes_nothing(guess: int) -> None:
    """§9.1: *"Placing a closure authorizes nothing … A record that arrived as
    data yields values that came as data."* A tree-read closure put into a
    record and restored from ``h``'s environment still runs with none:
    ``scope_unreachable`` for a right guess and a wrong one alike. Red before
    Am. 1 for a different reason: ``type_mismatch``, the stored hash."""
    p = _Peer()
    _closure_at(p, "app/p", guess)
    p.bind("app/e", _with_f(p, p.let(
        "r", p.construct(T, {"g": _tree("app/p")}),
        _via_h(p, p.apply(p.field(_sc("r"), "g"))),
    )))
    assert _error_code(await p.eval("app/e")) == ERR_SCOPE_UNREACHABLE


# ---------------------------------------------------------------------------
# R-C2 at the unit, and what N1 stores for a closure a value holds (go's open N1 question)
# ---------------------------------------------------------------------------


def _bare_ctx() -> EvalContext:
    return EvalContext(
        content_store=ContentStore(),
        entity_tree=EntityTree("road-peer"),
        local_peer_id="road-peer",
        capability={"grants": [_g(["*"], ["*"], ["*"])]},
    )


def _a_closure(ctx: EvalContext) -> Entity:
    body = ctx.content_store.put(_lit(1))
    return ctx.keep(
        Entity(type="compute/closure", data={"params": [], "body": body, "env": None}), road=True,
    )


def test_capture_restores_every_binding_as_bound_and_stores_a_contained_closure_by_hash() -> None:
    """In flight: each binding is the very value bound (§9.1, R-C2). Stored:
    unchanged by Am. 1 (§5 *"R1 changes what `load_scope` returns within the
    evaluation, never what is stored"*). A closure inside a ``kind:"value"``
    array is stored as its bare ``system/hash`` (N1, reference-don't-duplicate),
    and a record ``construct`` built is a ``kind:"entity"`` binding whose
    closure field is that hash too — never an inline entity. go stores the
    array's closure inline, an open N1 question; the scope hashes differ."""
    ctx = _bare_ctx()
    f = _a_closure(ctx)
    record = Entity(type=T, data={"g": f})
    array = [f]
    scope = Scope({"r": record, "a": array, "n": 5})

    env_hash, in_flight = _capture_scope_in_flight(scope, ctx)

    assert in_flight.get("r") is record
    assert in_flight.get("a") is array and in_flight.get("a")[0] is f
    assert in_flight.get("n") == 5
    assert ctx.closure_runs_with_authority(in_flight.get("a")[0])

    f_hash = Entity(type=f.type, data=f.data).compute_hash()
    stored = ctx.content_store.get(env_hash)
    bindings = stored.data["bindings"]
    assert bindings["a"] == {"kind": "value", "value": [f_hash]}
    assert bindings["n"] == {"kind": "value", "value": 5}
    assert bindings["r"]["kind"] == "entity"
    stored_record = ctx.content_store.get(bindings["r"]["entity_hash"])
    assert stored_record.data == {"g": f_hash}
    assert ctx.content_store.get(f_hash) == Entity(type=f.type, data=f.data)


# ---------------------------------------------------------------------------
# CX-13 / CX-14 compared whole (§9.3, §9.4's preamble; core §6.8)
# ---------------------------------------------------------------------------


def _own_hashes(guess: Any) -> list[bytes]:
    """The hashes only one arm's input carries: its closure and its env."""
    env = Entity(type="compute/scope", data={"bindings": {"x": {"kind": "value", "value": guess}}})
    closure = Entity(type="compute/closure", data={
        "params": [], "body": _sc("x").compute_hash(), "env": env.compute_hash(),
    })
    return [closure.compute_hash(), env.compute_hash()]


def _masked(value: Any, own: list[bytes]) -> Any:
    """``value`` with ``own``'s hashes masked in every form a kernel may print
    one: the raw bytes, the hex of the 33 bytes, and the hex of the digest."""
    if isinstance(value, dict):
        return {k: _masked(v, own) for k, v in value.items()}
    if isinstance(value, list):
        return [_masked(v, own) for v in value]
    if isinstance(value, (bytes, bytearray)):
        return "<input-hash>" if bytes(value) in own else value
    if isinstance(value, str):
        for h in own:
            for form in (h.hex(), h.hex().upper(), h[1:].hex(), h[1:].hex().upper()):
                value = value.replace(form, "<input-hash>")
    return value


async def _arm(guess: Any, *, through_h: bool):
    p = _Peer()
    _closure_at(p, "app/p", guess)
    if through_h:
        body = p.let("c", _tree("app/p"), _via_h(p, p.apply(_sc("c"))))
    else:
        body = p.apply(_tree("app/p"))
    p.bind("app/e", _with_f(p, body))
    return await p.eval("app/e")


@pytest.mark.asyncio
@pytest.mark.parametrize("through_h", [False, True], ids=["cx13", "cx14"])
async def test_cx_13_14_the_arms_answer_the_same_whole_answer(through_h: bool) -> None:
    """§9.4's preamble: *"compares the whole answer: status, entity type, `code`
    and `message`, with each arm's own input hashes masked"*. py's answers are
    byte-identical before masking — its N8 message names no hash — which is
    the stronger form; the masked comparison is the row's."""
    a = await _arm(7, through_h=through_h)
    b = await _arm(8, through_h=through_h)

    assert _error_code(a) == ERR_SCOPE_UNREACHABLE
    whole_a = (a.status, _masked(a.result, _own_hashes(7)))
    whole_b = (b.status, _masked(b.result, _own_hashes(8)))
    assert whole_a == whole_b, "the answer confirms the guess"
    assert ecf_encode({"type": a.result["type"], "data": a.result["data"]}) == ecf_encode(
        {"type": b.result["type"], "data": b.result["data"]},
    ), "byte-identical before masking"


# ---------------------------------------------------------------------------
# CX-15 / CX-16, tier-neutral (§9.4, R-C5): H supplied, bound nowhere
# ---------------------------------------------------------------------------

#: H: a compute/literal the caller supplies in ``included`` and binds at no
#: path, so Tier 1 admits it by supply alone, in a frame with authority only.
MEMO_H = "cx15-cx16 memo H, supplied, bound nowhere"
SECRET = _lit(MEMO_H)
SUPPLY = {SECRET.compute_hash(): SECRET}


@pytest.mark.asyncio
async def test_cx_15_tier_neutral_a_supplied_h_is_not_served_to_tree_read_code() -> None:
    """``let a = lookup/hash(H) in lookup/tree(P)``, ``P`` holding a
    byte-identical ``lookup/hash(H)``, ``H`` supplied: ``not_found``."""
    p = _Peer()
    by_hash = _by_hash(SECRET.compute_hash())
    p.bind("app/p", by_hash)
    p.bind("app/e", p.let("a", by_hash, _tree("app/p")))
    assert _error_code(await p.eval("app/e", included=SUPPLY)) == ERR_NOT_FOUND


@pytest.mark.asyncio
async def test_cx_15_tier_neutral_controls() -> None:
    """Own ``lookup/hash(H)``, ``H`` supplied → ``H``; not supplied →
    ``not_found`` (``H`` is admitted by supply alone, or the row proves
    nothing); ``P`` holding ``literal(1)`` → ``1``."""
    p = _Peer()
    by_hash = _by_hash(SECRET.compute_hash())
    p.bind("app/own", p.let("a", by_hash, _sc("a")))
    p.bind("app/one", _lit(1))
    p.bind("app/e", p.let("a", by_hash, _tree("app/one")))

    assert _value(await p.eval("app/own", included=SUPPLY)) == MEMO_H
    assert _error_code(await p.eval("app/own")) == ERR_NOT_FOUND
    assert _value(await p.eval("app/e", included=SUPPLY)) == 1


@pytest.mark.asyncio
async def test_cx_16_tier_neutral_a_supplied_h_is_not_served_to_another_evaluation() -> None:
    """Principal A's ``eval`` supplies ``H`` and resolves it; principal B, under
    another capability, evaluates the byte-identical expression at the same
    path without supplying it: ``not_found``. Control: B supplying ``H``."""
    p = _Peer()
    p.bind("app/x", _by_hash(SECRET.compute_hash()))
    b = {"grants": [_g(["system/compute"], ["eval"], ["*"]), _g(["system/tree"], ["get"], ["*"])]}

    assert _value(await p.eval("app/x", included=SUPPLY)) == MEMO_H
    assert _error_code(await p.eval("app/x", b)) == ERR_NOT_FOUND
    assert _value(await p.eval("app/x", b, included=SUPPLY)) == MEMO_H


# ---------------------------------------------------------------------------
# CX-18 (§9.4): a closure as an entity-native result, on the wire
# ---------------------------------------------------------------------------


@pytest.fixture
async def wire():
    peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().debug_mode(True).build()
    await peer.start("127.0.0.1", 0)
    host, port = peer._server.sockets[0].getsockname()[:2]
    conn = await Connection.connect(host, port, Keypair.generate(), accept_identity=accept_any_peer)
    try:
        yield peer, conn
    finally:
        conn.close()
        await conn.wait_closed()
        await peer.stop()


async def _execute(conn: Connection, peer, uri_path: str, operation: str, params: dict,
                   resource: dict | None = None):
    return await asyncio.wait_for(
        conn.execute(
            uri=f"entity://{peer.keypair.peer_id}/{uri_path}",
            operation=operation, params=params, resource=resource,
        ),
        timeout=5.0,
    )


async def _dispatch_entity_native(conn: Connection, peer, name: str, expr: Entity,
                                  *more: Entity):
    """Bind ``expr`` at the handler's ``expression_path`` (and ``more`` beside
    it), register a pure entity-native handler over it, and dispatch to it."""
    pattern = f"app/validate/compute-cx18/{name}"
    for i, e in enumerate(more):
        r = await _execute(conn, peer, "system/tree", "put",
                           {"type": "primitive/any", "data": {"path": f"{pattern}/sub-{i}", "entity": e.to_dict()}},
                           {"targets": [f"{pattern}/sub-{i}"]})
        assert r.status == 200, r.result
    r = await _execute(conn, peer, "system/tree", "put",
                       {"type": "primitive/any", "data": {"path": f"{pattern}/expr", "entity": expr.to_dict()}},
                       {"targets": [f"{pattern}/expr"]})
    assert r.status == 200, r.result
    r = await _execute(conn, peer, "system/handler", "register", {
        "pattern": pattern,
        "manifest": {
            "name": pattern, "pattern": pattern,
            "operations": {"compute": {"input_type": "primitive/any", "output_type": "primitive/any"}},
            "expression_path": f"{pattern}/expr",
            "internal_scope": [],
        },
        "requested_scope": [],
    }, {"targets": [f"system/handler/{pattern}"]})
    assert r.status == 200, r.result
    return await _execute(conn, peer, pattern, "compute", {"type": "primitive/any", "data": {}})


@pytest.mark.asyncio
async def test_cx_18_a_closure_as_an_entity_native_result_is_returned_as_is(wire) -> None:
    """§9.1: *"A closure the evaluation returns as its result is returned
    as-is, as any entity result is (§3.2, E1)"* — ``200`` with the
    ``compute/closure`` entity, materialized, never ``400
    invalid_expression``. Control: ``literal(1)`` → ``200`` with ``1``."""
    peer, conn = wire
    one = _lit(1)

    ctl = await _dispatch_entity_native(conn, peer, "ctl", one)
    assert ctl.status == 200, ctl.result
    assert ctl.result["type"] == "primitive/any" and ctl.result["data"] == 1, ctl.result

    lam = Entity(type="compute/lambda", data={"params": [], "body": one.compute_hash()})
    r = await _dispatch_entity_native(conn, peer, "main", lam, one)
    assert r.status == 200, r.result
    assert r.result["type"] == "compute/closure", r.result
    assert r.result["data"]["params"] == [] and r.result["data"]["body"] == one.compute_hash(), r.result
