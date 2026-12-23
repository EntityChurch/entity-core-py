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
        page = _page(await hist.fetch(since=[hist.s]))
        assert set(page["versions"]) == {hist.h, hist.m, hist.p, hist.q, hist.p2}, (
            "v0 is behind `since` (its ancestor) and was returned through `q`"
        )
        assert page["has_more"] is False

    @pytest.mark.asyncio
    async def test_has_more_does_not_count_what_is_behind_since(self):
        hist = History()
        page = _page(await hist.fetch(since=[hist.s], depth=5))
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
        page = _page(await hist.fetch(frontier=[hist.p, hist.q], since=[hist.s]))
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
        assert (r["status"], r["result"]["data"]["code"]) == (502, "incomplete_walk"), r
        assert len(sent) == 2, "the second page added nothing and ended the pull"


def _wire_follower(hist: History, *, refuse_op: str | None = None, withhold: bool = False):
    """A follower whose outbound dispatch answers as the wire does: the
    remote's answer is marked ``remote=True`` and carries its code
    (``peer._remote_execute_result``)."""
    emit = EmitPathway(ContentStore(), EntityTree("follower"))
    ctx = _ctx(emit, "follower")
    sent: list[tuple[str, dict]] = []

    async def dispatcher(uri, op, params, cap, bounds, cid, rt=None, **kw):
        data = dict((params or {}).get("data") or {})
        sent.append((op, data))
        if op == refuse_op:
            return ExecuteResult(
                status=403, code="capability_denied", remote=True,
                result={"type": "system/protocol/error",
                        "data": {"code": "capability_denied", "message": "not you"}},
            )
        resp = await revision_handler("system/revision", op, {**params, "data": data}, hist.ctx)
        result = resp.get("result")
        if withhold and op == "fetch-entities":
            result = {"type": "system/envelope", "data": {
                "root": {"type": "system/revision/fetch-entities-result",
                         "data": {"missing": data.get("hashes") or []}},
                "included": {},
            }}
        code = ((result or {}).get("data") or {}).get("code") if resp["status"] >= 400 else None
        return ExecuteResult(status=resp["status"], result=result, remote=True, code=code)

    ctx._execute_dispatcher = dispatcher
    return ctx, sent


def _bound_under(ctx: HandlerContext, prefix: str) -> list[str]:
    tree = ctx.emit_pathway.entity_tree
    return tree.list_prefix(tree.normalize_uri(prefix))


class TestH14APullSaysWhichPartyFailed:
    """kept-version H-14 (§3k.1): `REV-PULL-REFUSED` and `REV-PULL-WITHHELD`,
    in process (py has no two-peer harness for them on the wire yet)."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("op", ["fetch", "fetch-entities"])
    async def test_rev_pull_refused_names_the_remotes_answer(self, op):
        hist = History()
        ctx, _sent = _wire_follower(hist, refuse_op=op)
        r = await revision_handler(
            "system/revision", "pull", {"data": {"prefix": "", "remote": REMOTE_PEER}}, ctx,
        )
        data = r["result"]["data"]
        assert (r["status"], data["code"]) == (502, "remote_refused"), r
        assert (data["remote_status"], data["remote_code"]) == (403, "capability_denied"), data
        assert "not you" not in data["message"], "the remote's message is not carried"
        assert _bound_under(ctx, "system/revision/") == [], "a refused pull binds nothing"

    @pytest.mark.asyncio
    async def test_rev_pull_withheld_is_incomplete_walk_with_its_cut_point(self):
        hist = History()
        ctx, _sent = _wire_follower(hist, withhold=True)
        r = await revision_handler(
            "system/revision", "pull", {"data": {"prefix": "", "remote": REMOTE_PEER}}, ctx,
        )
        data = r["result"]["data"]
        assert (r["status"], data["code"]) == (502, "incomplete_walk"), r
        assert isinstance(data.get("missing_hash"), bytes), data
        assert "declared_by" in data, data
        assert _bound_under(ctx, "system/revision/") == [], "a withheld pull binds nothing"

    @pytest.mark.asyncio
    async def test_control_the_remote_serving_everything_merges(self):
        hist = History()
        ctx, _sent = _wire_follower(hist)
        r = await revision_handler(
            "system/revision", "pull", {"data": {"prefix": "", "remote": REMOTE_PEER}}, ctx,
        )
        assert r["status"] == 200, r


class TestH15APullStartsFromItsPointer:
    """kept-version H-15 (§3k.2)."""

    @pytest.mark.asyncio
    async def test_a_second_pull_passes_its_remote_pointer_as_since(self):
        hist = History()
        ctx, sent = _wire_follower(hist)
        for _ in range(2):
            r = await revision_handler(
                "system/revision", "pull", {"data": {"prefix": "", "remote": REMOTE_PEER}}, ctx,
            )
            assert r["status"] == 200, r
        fetches = [d for op, d in sent if op == "fetch"]
        assert "since" not in fetches[0], "the first pull holds no pointer"
        assert fetches[-1].get("since") == [hist.h], (
            "the second pull walked the whole history again instead of starting "
            "from the head it last took"
        )

    @pytest.mark.asyncio
    async def test_a_callers_since_wins(self):
        hist = History()
        ctx, sent = _wire_follower(hist)
        await revision_handler(
            "system/revision", "pull", {"data": {"prefix": "", "remote": REMOTE_PEER}}, ctx,
        )
        await revision_handler(
            "system/revision", "pull",
            {"data": {"prefix": "", "remote": REMOTE_PEER, "since": [hist.s]}}, ctx,
        )
        assert [d for op, d in sent if op == "fetch"][-1]["since"] == [hist.s]

    @pytest.mark.asyncio
    async def test_an_unheld_since_walks_as_absent(self):
        hist = History()
        unheld = _page(await hist.fetch(since=[UNHELD]))
        whole = _page(await hist.fetch())
        assert set(unheld["versions"]) == set(whole["versions"]), unheld
        assert unheld["has_more"] is whole["has_more"]

    @pytest.mark.asyncio
    async def test_a_since_held_outside_this_history_walks_as_absent(self):
        """Held in the store but not a version of this prefix's history: the
        remote cannot place it, and its ancestors are not *behind* anything
        here."""
        hist = History()
        other = hist.emit.content_store.put(Entity(type=VERSION_ENTRY_TYPE, data={
            "root": None, "parents": sorted_parents([hist.v0]), "message": "elsewhere", "timestamp": 99,
        }))
        page = _page(await hist.fetch(since=[other]))
        assert hist.v0 in page["versions"], "v0 was treated as behind a since this history does not hold"


class TestRevFrontierCaller404:
    """`REV-FRONTIER-CALLER-404` (3.19, R18-4): only a frontier a served
    version declared is an incomplete walk.

    ⛔ py dropped a client-mode caller's `frontier` before it reached the
    remote, and it read any `404 version_not_found` to a frontier as
    `incomplete_walk`."""

    @pytest.mark.asyncio
    async def test_a_callers_frontier_the_remote_404s_is_remote_refused(self):
        hist = History()
        ctx, sent = _wire_follower(hist)
        r = await revision_handler(
            "system/revision", "fetch",
            {"data": {"prefix": "", "remote": REMOTE_PEER, "frontier": [UNHELD]}}, ctx,
        )
        data = r["result"]["data"]
        assert sent[0] == ("fetch", {"prefix": "", "frontier": [UNHELD]}), sent
        assert (r["status"], data["code"]) == (502, "remote_refused"), r
        assert (data["remote_status"], data["remote_code"]) == (404, "version_not_found"), data

    @pytest.mark.asyncio
    async def test_control_a_pull_pages_declared_frontier_404_is_incomplete_walk(self):
        hist = History()
        calls: list[int] = []

        def rewrite(d):
            if "frontier" in d:
                calls.append(1)
                return {**d, "frontier": [UNHELD]}
            return d

        ctx, _sent = TestPullDrivesTheFrontier._follower(hist, rewrite=rewrite)
        r = await revision_handler(
            "system/revision", "pull",
            {"data": {"prefix": "", "remote": REMOTE_PEER, "depth": 2}}, ctx,
        )
        assert calls, "the second page carried the frontier [h, m] declared"
        assert (r["status"], r["result"]["data"]["code"]) == (502, "incomplete_walk"), r
