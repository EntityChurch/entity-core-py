"""Core ``-P`` DRAFT 4 (with Amendment 1) and its companion DRAFT 3 (with
Amendment 1): a grant grants what each of its entries grants.

``PROPOSAL-POST-0.8.4-P-AN-ENTRY-THAT-GRANTS-NOTHING-FOR-AN-ACCESS-NEVER-HIDES-ONE-THAT-DOES``
§1: the authorizing entry is **the first passing entry that admits** what the
request asks for; when none does and a term narrows, the first that admits
everything else, whose terms then narrow. The companion
(``PROPOSAL-EVERY-HANDLER-SAYS-WHAT-A-REQUEST-ASKS-OF-A-GRANT-ENTRY-AND-A-QUERY-NAMES-ITS-SCOPE``)
says what QUERY, COMPUTE and SUBSTITUTE requests ask.

Every row is driven through the peer's own local dispatcher —
``check_permission`` and then the handler — never a hand-built context, because
what `-P` changes is which of the entries dispatch passed the handler reads.

**Py holds no ``host/process``**, so P-1…P-3 and P-9 are driven through
QUERY's content-store allowances (the `-P` §5 rows name host/process; go's
``-14-b`` §5 says any handler with ``allowances`` will do). **Py's QUERY keeps
no content-store index**, so an admitted content-store query here is ``501
unsupported_scope``, answered after admission (SA-PY-182, ruled; ``Q-P-12``):
that answer is what *admitted* reads as below. The admission arms of Q-P-4 and
Q-P-10 run, and their *"pathless results returned"* arms cannot. SUB-P-1 and SUB-P-2 are in
``tests/unit/test_core_g_g4_the_substitute_consult_is_check_permission.py``;
C-P-5 in ``tests/integration/test_compute_a_reactive_re_evaluation_verifies_its_installation.py``.

P-7 / C-P-3 run at a smaller scale than the rows state (depths 20 and 50, not
100 and 500): each unit of ``depth`` is a Python frame here, and the row's
logic — bounded at the ask, not at the larger entry — is the same.
"""

from __future__ import annotations

from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.protocol.bounds import Bounds
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_handlers.compute import (
    DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_OPS,
    init_budget,
)
from entity_handlers.query import MAX_QUERY_LIMIT, _authorizing_entry

_TREE_READ = {
    "handlers": {"include": ["system/tree"]},
    "operations": {"include": ["get"]},
    "resources": {"include": ["*"]},
}
_ALL_TYPES = {"include": ["*"]}
#: An admitted content-store query at a peer with no content-store index.
_ADMITTED = (501, "unsupported_scope")


def _q(*, constraints: dict | None = None, allowances: dict | None = None,
       operations: tuple[str, ...] = ("find", "count")) -> dict[str, Any]:
    g: dict[str, Any] = {
        "handlers": {"include": ["system/query"]},
        "operations": {"include": list(operations)},
        "resources": {"include": ["*"]},
    }
    if constraints is not None:
        g["constraints"] = constraints
    if allowances is not None:
        g["allowances"] = allowances
    return g


def _cs(types: Any = _ALL_TYPES) -> dict[str, Any]:
    """QUERY 1.13's two content-store allowances."""
    return {"scope": "content_store", "content_store_types": types}


def _c(**constraints: Any) -> dict[str, Any]:
    """An entry on ``system/compute``, eval and install."""
    g: dict[str, Any] = {
        "handlers": {"include": ["system/compute"]},
        "operations": {"include": ["eval", "install"]},
        "resources": {"include": ["*"]},
    }
    cs = constraints.pop("content_store_access", None)
    if constraints:
        g["constraints"] = {"system/compute": constraints}
    if cs is not None:
        g["allowances"] = {"content_store_access": cs}
    return g


@pytest.fixture
def peer():
    p = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
    ctx = EmitContext.bootstrap()
    for i in range(3):
        p.emit_pathway.emit(f"d/secret/{i}", Entity(type="app/secret", data={"i": i}), ctx)
    for i in range(60):
        p.emit_pathway.emit(f"d/user/{i}", Entity(type="app/user", data={"i": i}), ctx)
    return p


async def _query(peer, grants: list[dict], expr: dict, op: str = "find") -> tuple[int, Any]:
    r = await peer._dispatch_local_execute(
        f"entity://{peer.peer_id}/system/query", op, {"data": expr},
        {"grants": [*grants, _TREE_READ]}, None, None,
    )
    if r.status != 200:
        return r.status, (r.result or {}).get("data", {}).get("code") or r.code
    return 200, r.result["data"]


def _types(data: dict) -> set[str]:
    return {m["type"] for m in data["matches"]}


# --- core -P §5, through QUERY ------------------------------------------------


@pytest.mark.asyncio
async def test_p_1_an_entry_that_grants_less_does_not_hide_one_that_grants_it(peer) -> None:
    """P-1: the first entry passes and carries no allowance; the second
    carries the content store. A query naming it is admitted. Control: the
    second entry removed → refused. Red on first-wins."""
    ask = {"type_filter": "app/user", "scope": "content_store"}
    assert await _query(peer, [_q(), _q(allowances=_cs())], ask) == _ADMITTED
    assert await _query(peer, [_q()], ask) == (403, "scope_not_authorized")


@pytest.mark.asyncio
async def test_p_2_order_does_not_decide_admission(peer) -> None:
    ask = {"type_filter": "app/user", "scope": "content_store"}
    assert await _query(peer, [_q(allowances=_cs()), _q()], ask) == _ADMITTED


@pytest.mark.asyncio
async def test_p_3_no_entry_admits_it_the_first_passing_entrys_answer(peer) -> None:
    """P-3: no entry admits the ask (the content-store entry's types do not
    cover ``app/secret``) → the FIRST passing entry's refusal, which carries
    no content-store allowance."""
    grants = [_q(), _q(allowances=_cs({"include": ["app/user"]}))]
    ask = {"type_filter": "app/secret", "scope": "content_store"}
    assert await _query(peer, grants, ask) == (403, "scope_not_authorized")
    assert await _query(peer, list(reversed(grants)), ask) == (403, "type_not_authorized")


_P4 = [
    _q(constraints={"max_results": 1, "type_scope": {"include": ["app/secret"]}}),
    _q(constraints={"max_results": 1000, "type_scope": {"include": ["app/user"]}}),
]


@pytest.mark.asyncio
async def test_p_4_q_p_3_the_authorizing_entrys_terms_apply_whole(peer) -> None:
    """P-4 / Q-P-3: one entry's ``type_scope`` and ``max_results``, never one
    of each — at most 1 result, every one ``app/secret``."""
    status, data = await _query(peer, _P4, {"type_filter": "app/secret", "limit": 500})
    assert status == 200
    assert len(data["matches"]) == 1 and _types(data) == {"app/secret"}


@pytest.mark.asyncio
async def test_p_5_q_p_1_a_request_that_names_nothing_asks_for_the_default(peer) -> None:
    """P-5 / Q-P-1: no ``type_filter`` asks for every type; the second entry
    admits it. Control: alone, the first entry narrows to ``app/user``."""
    grants = [_q(constraints={"type_scope": {"include": ["app/user"]}}), _q()]
    status, data = await _query(peer, grants, {"path_prefix": "d/", "limit": 100})
    assert status == 200 and _types(data) == {"app/secret", "app/user"}
    status, data = await _query(peer, grants[:1], {"path_prefix": "d/", "limit": 100})
    assert status == 200 and _types(data) == {"app/user"}


@pytest.mark.asyncio
async def test_p_6_q_p_2_a_narrowing_term_reaches_the_entry_that_admits_as_asked(peer) -> None:
    grants = [_q(constraints={"max_results": 10}), _q(constraints={"max_results": 1000})]
    status, data = await _query(peer, grants, {"type_filter": "app/user", "limit": 50})
    assert status == 200 and len(data["matches"]) == 50
    status, data = await _query(peer, grants[:1], {"type_filter": "app/user", "limit": 50})
    assert status == 200 and len(data["matches"]) == 10


@pytest.mark.asyncio
async def test_p_8_q_p_6_order_decides_which_entry_narrows_only_when_none_admits(peer) -> None:
    """P-8 / Q-P-6: P-4's grant, no ``type_filter``: no entry admits every
    type, so the first that admits everything else narrows. Both answers are
    the rule working; a caller that names ``type_filter`` gets one order
    cannot change (P-4)."""
    ask = {"path_prefix": "d/", "limit": 500}
    status, data = await _query(peer, _P4, ask)
    assert status == 200 and len(data["matches"]) == 1 and _types(data) == {"app/secret"}
    status, data = await _query(peer, list(reversed(_P4)), ask)
    assert status == 200 and len(data["matches"]) == 60 and _types(data) == {"app/user"}


@pytest.mark.asyncio
async def test_p_9_a_holder_admits_what_its_delegate_admits(peer) -> None:
    """P-9 at the handler: the holder ``[{find}, {find, content store}]`` and
    a delegate holding the second entry alone are both admitted. On
    first-wins the holder was refused what its own delegate was granted
    (`-P` §0 item 2). The delegation's own validity is dispatch's (§5.6)."""
    ask = {"type_filter": "app/user", "scope": "content_store"}
    holder = [_q(), _q(allowances=_cs())]
    assert await _query(peer, holder, ask) == _ADMITTED
    assert await _query(peer, holder[1:], ask) == _ADMITTED


@pytest.mark.asyncio
async def test_p_11_an_unreadable_allowance_is_absent_for_its_key(peer) -> None:
    """P-11 (`-P` Am. 1): an unreadable ``content_store_types`` is absent —
    the content-store query is refused ``content_store_requires_types`` and
    a tree query under the same entry is admitted. Control: the same
    unknown field in a CONSTRAINT makes the entry unreadable: both refused."""
    bad = {"include": ["*"], "frobnicate": 1}
    grants = [_q(allowances={"scope": "content_store", "content_store_types": bad})]
    assert await _query(peer, grants, {"type_filter": "app/user", "scope": "content_store"}) == (
        403, "content_store_requires_types")
    status, data = await _query(peer, grants, {"type_filter": "app/user"})
    assert status == 200 and _types(data) == {"app/user"}

    control = [_q(constraints={"type_scope": bad}, allowances=_cs())]
    assert (await _query(peer, control, {"type_filter": "app/user", "scope": "content_store"}))[0] == 403
    assert (await _query(peer, control, {"type_filter": "app/user"}))[0] == 403


# --- QUERY 1.13 ---------------------------------------------------------------


@pytest.mark.asyncio
async def test_q_p_4_the_content_store_is_named_by_the_query(peer) -> None:
    """Q-P-4, its admission arms: admitted in either order; a query naming
    no ``scope`` under the content-store entry alone is a TREE query, not a
    content-store one (QUERY 1.13 §1.6 — before, the entry decided)."""
    grants = [_q(), _q(allowances=_cs())]
    ask = {"type_filter": "app/user", "scope": "content_store"}
    assert await _query(peer, grants, ask) == _ADMITTED
    assert await _query(peer, list(reversed(grants)), ask) == _ADMITTED
    status, data = await _query(peer, grants[1:], {"type_filter": "app/user"})
    assert status == 200 and all("path" in m for m in data["matches"])


@pytest.mark.asyncio
async def test_q_p_5_an_unadmitted_or_unknown_scope(peer) -> None:
    assert await _query(peer, [_q()], {"type_filter": "app/user", "scope": "content_store"}) == (
        403, "scope_not_authorized")
    assert await _query(peer, [_q()], {"type_filter": "app/user", "scope": "disk"}) == (
        400, "invalid_scope")


@pytest.mark.asyncio
async def test_q_p_7_a_delegate_that_adds_type_scope_gains_no_content_store(peer) -> None:
    """Q-P-7 (`-P` §1a): ``type_scope``'s presence admitted the content
    store, and §5.6 lets a delegate ADD a constraint key. Holder and delegate
    are both refused ``content_store_requires_types``."""
    ask = {"type_filter": "app/user", "scope": "content_store"}
    holder = [_q(allowances={"scope": "content_store"})]
    delegate = [_q(allowances={"scope": "content_store"},
                   constraints={"type_scope": _ALL_TYPES})]
    assert await _query(peer, holder, ask) == (403, "content_store_requires_types")
    assert await _query(peer, delegate, ask) == (403, "content_store_requires_types")


def test_q_p_8_a_max_results_above_max_query_limit_reads_as_it(peer) -> None:
    """Q-P-8 (`-P` §1a): ``max_results: 1_000_000`` reads as
    ``MAX_QUERY_LIMIT``; a limit of 50,000 is admitted by no entry and
    narrowed to it. Asserted at the selector: 10,001 bound entities is a
    slow fixture for one ``min``."""
    from entity_core.handlers.context import HandlerContext

    ctx = HandlerContext(
        local_peer_id=peer.peer_id, remote_peer_id="test-remote",
        handler_grant={"grants": []},
        caller_capability={"grants": [_q(constraints={"max_results": 1_000_000})]},
        emit_pathway=peer.emit_pathway, handler_pattern="system/query",
        caller_capability_granter_peer_id=peer.peer_id,
        constraint_keys_for=peer._declared_constraint_keys,
    )
    entry, refusal = _authorizing_entry(ctx, "find", {"type_filter": "app/user", "limit": 50_000})
    assert refusal is None and entry.max_results == MAX_QUERY_LIMIT


@pytest.mark.asyncio
async def test_q_p_9_a_partly_covered_glob_is_refused_and_count_asks_no_count(peer) -> None:
    scope = {"include": ["app/*"], "exclude": ["app/secret"]}
    grants = [_q(constraints={"type_scope": scope})]
    assert await _query(peer, grants, {"type_filter": "app/*"}) == (403, "type_not_authorized")
    status, data = await _query(peer, grants, {"path_prefix": "d/", "limit": 500})
    assert status == 200 and _types(data) == {"app/user"}
    status, n = await _query(peer, [_q(constraints={"max_results": 1})],
                             {"type_filter": "app/secret", "limit": 5}, op="count")
    assert (status, n) == (200, 3)


@pytest.mark.asyncio
async def test_q_p_10_content_store_types_admits_the_named_types_too(peer) -> None:
    """Q-P-10 (companion Am. 1), its admission arms: a content-store query
    naming ``app/secret`` is admitted by the entry whose
    ``content_store_types`` covers it, in either order. Control: the first
    entry alone → ``type_not_authorized``, and the same for ``app/*``."""
    grants = [_q(allowances=_cs({"include": ["app/user"]})), _q(allowances=_cs())]
    ask = {"type_filter": "app/secret", "scope": "content_store"}
    assert await _query(peer, grants, ask) == _ADMITTED
    assert await _query(peer, list(reversed(grants)), ask) == _ADMITTED
    assert await _query(peer, grants[:1], ask) == (403, "type_not_authorized")
    assert await _query(peer, grants[:1], {**ask, "type_filter": "app/*"}) == (
        403, "type_not_authorized")


# --- core -P §5 and COMPUTE 3.42, through system/compute -----------------------


def _bind_chain(peer, path: str, adds: int) -> None:
    """``adds`` nested additions, each child tree-bound (no Tier 0 needed):
    about ``adds`` operations and ``adds`` deep."""
    ep, ctx = peer.emit_pathway, EmitContext.bootstrap()
    ep.emit(f"{path}/one", Entity(type="compute/literal", data={"value": 1}), ctx)
    node = ep.entity_tree.get(f"{path}/one")
    one = node
    for i in range(adds):
        ep.emit(f"{path}/n{i}", Entity(type="compute/arithmetic", data={
            "op": "add", "left": node, "right": one,
        }), ctx)
        node = ep.entity_tree.get(f"{path}/n{i}")
    peer.emit_pathway.entity_tree.set(path, node)


async def _eval(
    peer, grants: list[dict], path: str, params: dict | None = None, *, budget: int | None = None,
) -> Any:
    r = await peer._dispatch_local_execute(
        f"entity://{peer.peer_id}/system/compute", "eval", {"data": params or {}},
        {"grants": [*grants, _TREE_READ]},
        Bounds(ttl=8, budget=budget) if budget is not None else None, None,
        resource_targets=[path],
    )
    if r.status != 200:
        return r.status
    result = r.result
    if result.get("type") == "compute/error":
        return result["data"]["code"]
    return result["data"].get("value") if isinstance(result.get("data"), dict) else result["data"]


@pytest.mark.asyncio
async def test_c_p_1_a_budgeted_entry_does_not_hide_an_unbudgeted_one(peer) -> None:
    _bind_chain(peer, "app/cp1", 25)
    grants = [_c(max_compute_operations=10), _c()]
    assert await _eval(peer, grants, "app/cp1") == 26
    assert await _eval(peer, grants[:1], "app/cp1") == "budget_exhausted"


@pytest.mark.asyncio
async def test_p_7_c_p_3_an_evaluation_is_bounded_at_its_ask(peer) -> None:
    """P-7 / C-P-3: ``[{max_compute_depth: 20}, {}]``, an eval naming
    ``max_depth: 50`` that recurses 30 deep completes, either order; one
    recursing 60 deep stops at 50 although the second entry allows the
    default. Control: the second entry removed → stopped at 20."""
    _bind_chain(peer, "app/d30", 30)
    _bind_chain(peer, "app/d60", 60)
    grants = [_c(max_compute_depth=20), _c()]
    ask = {"max_depth": 50}
    assert await _eval(peer, grants, "app/d30", ask) == 31
    assert await _eval(peer, list(reversed(grants)), "app/d30", ask) == 31
    assert await _eval(peer, grants, "app/d60", ask) == "depth_exceeded"
    assert await _eval(peer, grants, "app/d60") == 61, "unasked, the default bounds it"
    assert await _eval(peer, grants[:1], "app/d30", ask) == "depth_exceeded"


@pytest.mark.asyncio
async def test_c_p_2_the_content_store_tier_is_named_and_refuses(peer) -> None:
    """C-P-2: a pathless lookup resolves only for an eval NAMING
    ``content_store_access``, in either order; not named → ``not_found``,
    whatever the entries carry. Control: no entry carries it, named → 403."""
    note = Entity(type="app/note", data={"text": "behind the allowance"})
    peer.emit_pathway.content_store.put(note)
    peer.emit_pathway.emit("app/cp2", Entity(type="compute/lookup/hash", data={
        "hash": note.compute_hash(),
    }), EmitContext.bootstrap())
    grants = [_c(), _c(content_store_access=True)]
    named = {"content_store_access": True}

    async def resolves(gs: list[dict], params: dict | None) -> Any:
        r = await peer._dispatch_local_execute(
            f"entity://{peer.peer_id}/system/compute", "eval", {"data": params or {}},
            {"grants": [*gs, _TREE_READ]}, None, None, resource_targets=["app/cp2"],
        )
        if r.status != 200:
            return r.status
        return r.result.get("type") if r.result.get("type") != "compute/error" else r.result["data"]["code"]

    assert await resolves(grants, named) == "app/note"
    assert await resolves(list(reversed(grants)), named) == "app/note"
    assert await resolves(grants, None) == "not_found"
    assert await resolves(list(reversed(grants)), None) == "not_found"
    assert await resolves(grants[:1], named) == 403


def test_p_10_c_p_4_a_limit_a_delegate_adds_admits_nothing_its_holder_is_refused() -> None:
    """P-10 / C-P-4 (`-P` §1a): a present limit above the peer's default is
    the default. ``max_compute_operations: 10**9`` with ``params.budget`` and
    ``bounds.budget`` 500,000 → 100,000 (the default); ``max_compute_depth:
    4096`` with ``max_depth: 2000`` → 1,024. Landed COMPUTE gave the
    delegate 500,000 and 2,000. Asserted at ``init_budget``: 200,000 steps
    is a slow fixture for one ``min``, and ``init_budget`` is the one
    function both the explicit and the reactive road bound by."""
    entry = _c(max_compute_operations=10**9, max_compute_depth=4096)
    budget = init_budget({"budget": 500_000, "max_depth": 2000}, entry, 500_000)
    assert (budget.operations, budget.depth) == (DEFAULT_MAX_OPS, DEFAULT_MAX_DEPTH)
    holder = init_budget({"budget": 500_000, "max_depth": 2000}, _c(), 500_000)
    assert (budget.operations, budget.depth) == (holder.operations, holder.depth)


# --- companion Amendment 2 (QUERY 1.13, COMPUTE 3.42, core 0.8.4.16 §5.2) ------
#
# *"A request's ask for a narrowing term is read at most at what that term's
# absence reads as."* An ask above the ceiling is one no entry admits, so the
# selection fell through to the first entry that narrows, and order decided.


@pytest.mark.asyncio
async def test_q_p_11_a_limit_above_the_ceiling_reaches_the_entry_that_admits_the_ceiling(peer) -> None:
    """Q-P-11: 60 ``app/user`` seeded, ``limit: 50000``, ``[{max_results:
    10}, {}]`` in either order → 60. Control: the small entry alone → 10.
    Red unclamped: the small entry first answers 10."""
    grants = [_q(constraints={"max_results": 10}), _q()]
    ask = {"type_filter": "app/user", "limit": 50_000}
    for gs in (grants, list(reversed(grants))):
        status, data = await _query(peer, gs, ask)
        assert status == 200 and len(data["matches"]) == 60, (gs, data.get("total"))
    status, data = await _query(peer, grants[:1], ask)
    assert status == 200 and len(data["matches"]) == 10


@pytest.mark.asyncio
async def test_q_p_12_an_admitted_content_store_query_is_501_after_admission(peer) -> None:
    """Q-P-12 (SA-PY-182, ruled): a peer that does not support content-store
    queries answers an admitted one ``501 unsupported_scope`` — never a
    ``200`` carrying tree-bound results only. After admission, so a query no
    entry admits is still the refusal, and ``count`` answers the same."""
    ask = {"type_filter": "app/user", "scope": "content_store"}
    assert await _query(peer, [_q(allowances=_cs())], ask) == _ADMITTED
    assert await _query(peer, [_q(allowances=_cs())], ask, op="count") == _ADMITTED
    assert await _query(peer, [_q()], ask) == (403, "scope_not_authorized")
    status, data = await _query(peer, [_q(allowances=_cs())], {"type_filter": "app/user"})
    assert status == 200 and len(data["matches"]) == 60, "a tree query under it is unchanged"


@pytest.mark.asyncio
async def test_c_p_6_an_ask_above_the_default_reaches_the_entry_that_grants_the_default(peer) -> None:
    """C-P-6: ``[{max_compute_operations: 10}, {}]`` with ``bounds.budget``
    above the default reaches the second entry, either order; a depth arm,
    ``[{max_compute_depth: 8}, {}]`` with ``max_depth`` 4× the default.
    Controls: each small entry alone stops. Red unclamped: small first →
    ``budget_exhausted`` / ``depth_exceeded``."""
    _bind_chain(peer, "app/cp6", 25)
    ops = [_c(max_compute_operations=10), _c()]
    deep = [_c(max_compute_depth=8), _c()]
    over_ops = {"budget": DEFAULT_MAX_OPS * 5}
    over_depth = {"max_depth": DEFAULT_MAX_DEPTH * 4}
    for gs in (ops, list(reversed(ops))):
        assert await _eval(peer, gs, "app/cp6", over_ops, budget=DEFAULT_MAX_OPS * 5) == 26
    for gs in (deep, list(reversed(deep))):
        assert await _eval(peer, gs, "app/cp6", over_depth) == 26
    assert await _eval(
        peer, ops[:1], "app/cp6", over_ops, budget=DEFAULT_MAX_OPS * 5,
    ) == "budget_exhausted"
    assert await _eval(peer, deep[:1], "app/cp6", over_depth) == "depth_exceeded"
