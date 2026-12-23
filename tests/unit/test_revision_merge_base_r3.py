"""FOLLOWING R-3: one merge base, and no answer on a guess across a shallow boundary.

> *"**The merge base is one version.** … the member of *M* whose hash is
> smallest, compared as unsigned bytes. [REVISION 3.21: on a criss-cross, a
> virtual base, `test_revision_3_21_rows.py`.] … A merge whose ancestor walk reaches a
> shallow boundary before *M* is established does not merge."* — §3.3, with
> §11.3, §12.1 (a boundary that decides), §13.2 (pull deepens), §14.1 and
> §16.2 (the relationship is a walk too, and a boundary both walks reach hides
> neither head).

⛔ py's base was the first common ancestor a bidirectional BFS met, so the
answer depended on walk order. Its relationship answered `diverged` whenever
neither walk found the other head, even when a walk had stopped at history it
did not hold. So a follower that fetched shallow three-way merged on a guess.
In py's gate at `a8ab365f` these were the six REV-SHALLOW and REV-PULL-DEEPEN
rows, measured once §17's declaration let a `pull` leave the peer.

A version is *not held* here when its entry was never put in the store: the
walk sees only its hash, as a parent of something held.
"""

from __future__ import annotations

from itertools import count
from typing import Any

import pytest

from entity_core.handlers.context import ExecuteResult, HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.tree_registry import TreeRegistry
from entity_core.storage.trie import build_trie, collect_all_bindings
from entity_handlers.revision import (
    VERSION_ENTRY_TYPE,
    VersionRelationship,
    _check_relationship,
    _compute_prefix_hash,
    _head_path,
    _merge_base,
    _remote_head_path,
    revision_handler,
    sorted_parents,
)
from tests.peer_ids import fixture_peer_id

REMOTE_PEER = fixture_peer_id("revision_merge_base_r3-remote")
OPEN = {"grants": [{
    "handlers": {"include": ["*"]},
    "resources": {"include": ["*"]},
    "operations": {"include": ["*"]},
}]}
_n = count()


def _ctx(peer_id: str = "follower") -> HandlerContext:
    emit = EmitPathway(ContentStore(), EntityTree(peer_id))
    return HandlerContext(
        local_peer_id=peer_id, remote_peer_id="caller",
        handler_grant=OPEN, caller_capability=OPEN, emit_pathway=emit,
        tree_registry=TreeRegistry(emit.entity_tree, emit.content_store),
        handler_pattern="system/revision", serve_bound_for=lambda _p: OPEN,
    )


def _v(ctx: HandlerContext, parents: list[bytes], *, held: bool = True, tag: str = "") -> bytes:
    """A version over one file whose content names it; put in the store only
    when ``held``."""
    cs = ctx.emit_pathway.content_store
    root = build_trie([(f"f-{tag}", cs.put(Entity(type="test/file", data={"t": f"{tag}{next(_n)}"})))], cs)
    entry = Entity(type=VERSION_ENTRY_TYPE, data={"root": root, "parents": sorted_parents(parents)})
    return cs.put(entry) if held else entry.compute_hash()


def _common_1(ctx: HandlerContext, *, u_held: bool) -> dict[str, bytes]:
    """§12.1's shape: a → {B, P}, b → {B, Q}, B → Y1 → U → z, P → z, Q → z,
    with z sorting before B (nonces retried until it does). Held, U makes z an
    ancestor of B; unheld, nothing here can tell."""
    while True:
        z = _v(ctx, [], tag="z")
        u = _v(ctx, [z], held=u_held, tag="U")
        y1 = _v(ctx, [u], tag="Y1")
        big_b = _v(ctx, [y1], tag="B")
        if z < big_b:
            break
    p, q = _v(ctx, [z], tag="P"), _v(ctx, [z], tag="Q")
    return {"a": _v(ctx, [big_b, p], tag="a"), "b": _v(ctx, [big_b, q], tag="b"),
            "B": big_b, "Y1": y1, "z": z}


class TestTheBase:
    def test_a_criss_cross_has_one_virtual_base_from_either_side(self) -> None:
        """A criss-cross: both X and Y are maximal. The old BFS returned
        whichever it met first; R-3 then took the smaller hash, which 3.21
        replaced with the virtual base (§3.3): ``{root, parents: sorted(M)}``,
        here X's and Y's files, each a clean take over R."""
        ctx = _ctx()
        cs = ctx.emit_pathway.content_store
        r = _v(ctx, [])
        x, y = _v(ctx, [r], tag="X"), _v(ctx, [r], tag="Y")
        a, b = _v(ctx, [x, y], tag="a"), _v(ctx, [x, y], tag="b")
        bindings = {}
        for v in (x, y):
            bindings.update(collect_all_bindings(cs.get(v).data["root"], "", cs))
        virtual = Entity(type=VERSION_ENTRY_TYPE, data={
            "root": build_trie(sorted(bindings.items()), ContentStore()),
            "parents": sorted_parents([x, y]),
        }).compute_hash()
        assert _merge_base(ctx, a, b) == (virtual, None)
        assert _merge_base(ctx, b, a) == (virtual, None)

    def test_rev_shallow_common_1_a_deciding_boundary_is_named(self) -> None:
        ctx = _ctx()
        g = _common_1(ctx, u_held=False)
        assert _merge_base(ctx, g["a"], g["b"]) == (None, g["Y1"])

    def test_control_the_boundarys_parent_held_gives_b(self) -> None:
        ctx = _ctx()
        g = _common_1(ctx, u_held=True)
        assert _merge_base(ctx, g["a"], g["b"]) == (g["B"], None)

    def test_control_a_boundary_below_the_sole_maximal_member_decides_nothing(self) -> None:
        ctx = _ctx()
        u = _v(ctx, [], held=False)
        big_b = _v(ctx, [_v(ctx, [u])], tag="B")
        a, b = _v(ctx, [big_b], tag="a"), _v(ctx, [big_b], tag="b")
        assert _merge_base(ctx, a, b) == (big_b, None)

    def test_a_boundary_outside_c_decides_find_ancestors_base(self) -> None:
        """`find-ancestor` asks no relationship first, so the base walk's own
        rule is the only thing between it and a guess (§12.1)."""
        ctx = _ctx()
        x = _v(ctx, [], tag="X")
        y = _v(ctx, [_v(ctx, [], held=False)], tag="Y")
        a, b = _v(ctx, [x], tag="a"), _v(ctx, [x, y], tag="b")
        assert _merge_base(ctx, a, b) == (None, y)

    def test_independent_histories_have_no_base_and_are_diverged(self) -> None:
        ctx = _ctx()
        a, b = _v(ctx, []), _v(ctx, [])
        assert _merge_base(ctx, a, b) == (None, None)
        assert _check_relationship(ctx, a, b) == (VersionRelationship.DIVERGED, None)


class TestTheRelationship:
    def test_rev_shallow_relation_1_a_one_sided_boundary_has_no_answer(self) -> None:
        ctx = _ctx()
        head = _v(ctx, [])
        r1 = _v(ctx, [head], held=False)
        r2 = _v(ctx, [r1])
        assert _check_relationship(ctx, head, r2) == (None, r2)

    def test_control_the_whole_history_held_is_behind(self) -> None:
        ctx = _ctx()
        head = _v(ctx, [])
        r2 = _v(ctx, [_v(ctx, [head])])
        assert _check_relationship(ctx, head, r2) == (VersionRelationship.BEHIND, None)

    def test_rev_shallow_relation_2_a_found_ahead_is_never_refused(self) -> None:
        ctx = _ctx()
        pointer = _v(ctx, [_v(ctx, [], held=False)])
        head = _v(ctx, [pointer])
        assert _check_relationship(ctx, head, pointer) == (VersionRelationship.AHEAD, None)

    def test_rev_shallow_relation_3_a_boundary_both_walks_reach_hides_neither_head(self) -> None:
        ctx = _ctx()
        x = _v(ctx, [_v(ctx, [], held=False)], tag="X")
        a, b = _v(ctx, [x], tag="a"), _v(ctx, [x], tag="b")
        assert _check_relationship(ctx, a, b) == (VersionRelationship.DIVERGED, None)
        assert _merge_base(ctx, a, b) == (x, None)

    def test_control_a_boundary_one_walk_reaches_has_no_answer(self) -> None:
        ctx = _ctx()
        x = _v(ctx, [_v(ctx, [], held=False)], tag="X")
        y = _v(ctx, [_v(ctx, [], held=False)], tag="Y")
        a, b = _v(ctx, [x], tag="a"), _v(ctx, [x, y], tag="b")
        assert _check_relationship(ctx, a, b) == (None, y)


async def _call(ctx: HandlerContext, op: str, **data: Any) -> dict[str, Any]:
    return await revision_handler("system/revision", op, {"data": {"prefix": "", **data}}, ctx)


def _point(ctx: HandlerContext, head: bytes, remote: bytes | None = None) -> None:
    tree, cs = ctx.emit_pathway.entity_tree, ctx.emit_pathway.content_store
    ph = _compute_prefix_hash(ctx, "")
    tree.set(tree.normalize_uri(_head_path(ph)), cs.put(Entity(type="system/hash", data={"hash": head})))
    if remote is not None:
        tree.set(tree.normalize_uri(_remote_head_path(ph, REMOTE_PEER)), remote)


class TestTheAnswers:
    @pytest.mark.asyncio
    async def test_merge_answers_409_shallow_history_naming_the_boundary(self) -> None:
        ctx = _ctx()
        head = _v(ctx, [])
        r2 = _v(ctx, [_v(ctx, [head], held=False)])
        _point(ctx, head, r2)
        r = await _call(ctx, "merge", remote_version=r2)
        data = r["result"]["data"]
        assert (r["status"], data["code"], data["version"]) == (409, "shallow_history", r2), r

    @pytest.mark.asyncio
    async def test_find_ancestor_answers_the_same_409(self) -> None:
        ctx = _ctx()
        g = _common_1(ctx, u_held=False)
        _point(ctx, g["a"], g["b"])
        r = await _call(ctx, "find-ancestor", version_a=g["a"], version_b=g["b"])
        data = r["result"]["data"]
        assert (r["status"], data["code"], data["version"]) == (409, "shallow_history", g["Y1"]), r


class _Remote:
    """A remote whose history is r0 → r1 → r2 (head); the follower holds r0
    and its own l → r0, and fetches at depth 1."""

    def __init__(self) -> None:
        self.ctx = _ctx(REMOTE_PEER)
        self.r0 = _v(self.ctx, [], tag="r0")
        self.r1 = _v(self.ctx, [self.r0], tag="r1")
        self.r2 = _v(self.ctx, [self.r1], tag="r2")
        _point(self.ctx, self.r2)


def _follower(remote: _Remote, *, deepen: str = "serve") -> tuple[HandlerContext, list[dict]]:
    """``deepen``: `serve` answers the frontier page; `empty` answers it with
    no versions; `404` answers it `404 version_not_found`."""
    ctx = _ctx()
    cs, rcs = ctx.emit_pathway.content_store, remote.ctx.emit_pathway.content_store
    r0 = rcs.get(remote.r0)
    root = r0.data["root"]
    for h in [root, *(h for _p, h in collect_all_bindings(root, "", rcs))]:
        cs.put(rcs.get(h))  # r0's one-file trie: its root node and its leaf
    cs.put(r0)
    # The follower took r0 from this remote before, so H-15 sends it as the
    # first page's `since`; the deepen page must carry none.
    _point(ctx, _v(ctx, [remote.r0], tag="l"), remote.r0)
    fetches: list[dict] = []

    async def dispatcher(uri, op, params, cap, bounds, cid, rt=None, **kw):
        data = (params or {}).get("data") or {}
        if op == "fetch":
            fetches.append(dict(data))
            if data.get("frontier") and deepen == "404":
                return ExecuteResult(status=404, result={"type": "system/protocol/error", "data": {
                    "code": "version_not_found", "message": "not found"}})
        resp = await revision_handler("system/revision", op, params, remote.ctx)
        if op == "fetch" and resp["status"] == 200:
            env = resp["result"]["data"]
            body = {**env["root"]["data"], "has_more": False}
            included = env["included"]
            if data.get("frontier") and deepen == "empty":
                body["versions"], included = [], {}
            # The first page ends at depth 1 with nothing more offered, as the
            # gate's scripted remote does: only a deepen reaches r1.
            resp["result"]["data"] = {"root": {**env["root"], "data": body}, "included": included}
        return ExecuteResult(status=resp["status"], result=resp.get("result"))

    ctx._execute_dispatcher = dispatcher
    return ctx, fetches


class TestPullDeepens:
    """REV-SHALLOW-REFUSES, REV-SHALLOW-DEEPEN-2, REV-PULL-DEEPEN-404 (§13.2)."""

    async def _pull(self, ctx):
        return await _call(ctx, "pull", remote=REMOTE_PEER, depth=1)

    @pytest.mark.asyncio
    async def test_a_served_deepen_page_finds_the_base_and_merges(self) -> None:
        remote = _Remote()
        ctx, fetches = _follower(remote)
        r = await self._pull(ctx)
        assert r["status"] == 200 and r["result"]["data"]["status"] == "merged", r
        assert fetches[0].get("since") == [remote.r0], "the first page had no since to leak"
        assert len(fetches) == 2 and not fetches[0].get("frontier"), fetches
        assert fetches[1]["frontier"] == [remote.r1], fetches[1]
        assert "since" not in fetches[1] and "depth" not in fetches[1], fetches[1]
        tree = ctx.emit_pathway.entity_tree
        pointer = tree.get(tree.normalize_uri(_remote_head_path(_compute_prefix_hash(ctx, ""), REMOTE_PEER)))
        assert pointer == remote.r2, "the deepen moved the remote pointer"

    @pytest.mark.asyncio
    @pytest.mark.parametrize("deepen", ["empty", "404"])
    async def test_a_deepen_that_does_not_serve_the_parents_is_incomplete_walk(self, deepen) -> None:
        remote = _Remote()
        ctx, _ = _follower(remote, deepen=deepen)
        r = await self._pull(ctx)
        data = r["result"]["data"]
        assert (r["status"], data["code"]) == (502, "incomplete_walk"), r
        assert (data["missing_hash"], data["declared_by"]) == (remote.r1, remote.r2)
