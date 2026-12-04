"""KEPT §3f.4 and §3g.1: `fetch`'s cursor is a frontier, and *behind `since`*
is every ancestor of `since`, by any parent.

`PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX`
§3f.4 (G-20d-2, SA-PY-129 ruled `frontier`) and §3g.1 (G-21b-3,
``REV-FETCH-SINCE-MERGE``). py stopped the walk at `since` in BFS order, which
returns an ancestor of `since` that a merge's other parent reaches first, and
`pull` paged by doubling `depth` from the head under a 32-page cap.

The history, newest first::

    h ── m ─┬─ p ── p2 ── s ── v0
            └─ q ──────────────┘

`v0` is an ancestor of `s`, and BFS from `h` reaches it through `q` before it
reaches `s`.
"""

from __future__ import annotations

import pytest

from entity_core.handlers.context import ExecuteResult, HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.tree_registry import TreeRegistry
from entity_core.storage.trie import build_trie
from entity_handlers.revision import (
    VERSION_ENTRY_TYPE,
    _compute_prefix_hash,
    _head_path,
    revision_handler,
    sorted_parents,
)
from tests.peer_ids import fixture_peer_id

REMOTE_PEER = fixture_peer_id("revision_fetch_frontier_and_since-remote-peer")

OPEN = {"grants": [{
    "handlers": {"include": ["*"]},
    "resources": {"include": ["*"]},
    "operations": {"include": ["*"]},
}]}
UNHELD = b"\x00" + b"\x5a" * 32


def _ctx(emit: EmitPathway, peer_id: str) -> HandlerContext:
    return HandlerContext(
        local_peer_id=peer_id,
        remote_peer_id="caller",
        handler_grant=OPEN,
        caller_capability=OPEN,
        emit_pathway=emit,
        tree_registry=TreeRegistry(emit.entity_tree, emit.content_store),
        handler_pattern="system/revision",
        serve_bound_for=lambda _pattern: OPEN,
    )


class History:
    def __init__(self) -> None:
        self.emit = EmitPathway(ContentStore(), EntityTree(REMOTE_PEER))
        self.ctx = _ctx(self.emit, REMOTE_PEER)
        cs = self.emit.content_store
        doc = cs.put(Entity(type="test/file", data={"n": 0}))
        root = build_trie([("doc", doc)], cs)

        def version(*parents: bytes) -> bytes:
            return cs.put(Entity(type=VERSION_ENTRY_TYPE, data={
                "root": root, "parents": sorted_parents(list(parents)),
                "message": f"after {len(parents)}", "timestamp": len(parents),
            }))

        self.v0 = version()
        self.s = version(self.v0)
        self.p2 = version(self.s)
        self.p = version(self.p2)
        self.q = cs.put(Entity(type=VERSION_ENTRY_TYPE, data={
            "root": root, "parents": sorted_parents([self.v0]), "message": "q", "timestamp": 9,
        }))
        self.m = version(self.p, self.q)
        self.h = version(self.m)
        self.emit.emit(
            _head_path(_compute_prefix_hash(self.ctx, "")),
            Entity(type="system/hash", data={"hash": self.h}),
        )

    async def fetch(self, **data) -> dict:
        r = await revision_handler(
            "system/revision", "fetch", {"data": {"prefix": "", **data}}, self.ctx,
        )
        return r


def _page(r: dict) -> dict:
    assert r["status"] == 200, r
    return r["result"]["data"]["root"]["data"]


class TestBehindSinceIsEveryAncestor:

    @pytest.mark.asyncio
    async def test_an_ancestor_of_since_through_another_parent_is_not_returned(self):
        hist = History()
        page = _page(await hist.fetch(since=hist.s))
        assert set(page["versions"]) == {hist.h, hist.m, hist.p, hist.q, hist.p2}, (
            "v0 is behind `since` (its ancestor) and was returned through `q`"
        )
        assert page["has_more"] is False

    @pytest.mark.asyncio
    async def test_has_more_does_not_count_what_is_behind_since(self):
        hist = History()
        page = _page(await hist.fetch(since=hist.s, depth=5))
        assert len(page["versions"]) == 5 and page["has_more"] is False

    @pytest.mark.asyncio
    async def test_control_without_since_every_version_is_returned(self):
        hist = History()
        page = _page(await hist.fetch())
        assert len(page["versions"]) == 7


class TestTheWalkBeginsAtTheFrontier:

    @pytest.mark.asyncio
    async def test_the_walk_starts_at_each_frontier_version_inclusive(self):
        hist = History()
        page = _page(await hist.fetch(frontier=[hist.p]))
        assert page["versions"][0] == hist.p
        assert set(page["versions"]) == {hist.p, hist.p2, hist.s, hist.v0}

    @pytest.mark.asyncio
    async def test_a_frontier_still_stops_at_since(self):
        hist = History()
        page = _page(await hist.fetch(frontier=[hist.p, hist.q], since=hist.s))
        assert set(page["versions"]) == {hist.p, hist.q, hist.p2}

    @pytest.mark.asyncio
    async def test_a_frontier_outside_the_history_is_version_not_found(self):
        hist = History()
        r = await hist.fetch(frontier=[hist.p, UNHELD])
        assert (r["status"], r["result"]["data"]["code"]) == (404, "version_not_found")

    @pytest.mark.asyncio
    async def test_a_frontier_at_a_prefix_with_no_history_is_version_not_found(self):
        hist = History()
        r = await revision_handler(
            "system/revision", "fetch",
            {"data": {"prefix": "empty/", "frontier": [hist.p]}}, hist.ctx,
        )
        assert (r["status"], r["result"]["data"]["code"]) == (404, "version_not_found")


class TestPullDrivesTheFrontier:

    @staticmethod
    def _follower(hist: History, rewrite=None):
        emit = EmitPathway(ContentStore(), EntityTree("follower"))
        ctx = _ctx(emit, "follower")
        sent: list[dict] = []

        async def dispatcher(uri, op, params, cap, bounds, cid, rt=None, **kw):
            data = dict((params or {}).get("data") or {})
            if op == "fetch":
                sent.append(data)
                if rewrite is not None:
                    data = rewrite(data)
            resp = await revision_handler("system/revision", op, {**params, "data": data}, hist.ctx)
            return ExecuteResult(status=resp["status"], result=resp.get("result"))

        ctx._execute_dispatcher = dispatcher
        return ctx, sent

    @pytest.mark.asyncio
    async def test_a_page_boundary_across_a_merge_asks_for_every_cut_branch(self):
        hist = History()
        ctx, sent = self._follower(hist)
        r = await revision_handler(
            "system/revision", "pull",
            {"data": {"prefix": "", "remote": REMOTE_PEER, "depth": 2}}, ctx,
        )
        assert r["status"] == 200, r
        assert len(sent) > 1 and "frontier" not in sent[0]
        assert set(sent[1]["frontier"]) == {hist.p, hist.q}, (
            "the page [h, m] cuts both of m's parents"
        )
        assert all(d.get("depth") == 2 for d in sent), "depth is the caller's, not doubled"

    @pytest.mark.asyncio
    async def test_a_remote_that_ignores_the_frontier_is_refused_not_looped(self):
        hist = History()
        ctx, sent = self._follower(hist, rewrite=lambda d: {k: v for k, v in d.items() if k != "frontier"})
        r = await revision_handler(
            "system/revision", "pull",
            {"data": {"prefix": "", "remote": REMOTE_PEER, "depth": 2}}, ctx,
        )
        assert (r["status"], r["result"]["data"]["code"]) == (502, "incomplete_fetch"), r
        assert len(sent) == 2, "the second page added nothing and ended the pull"
