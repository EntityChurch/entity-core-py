"""EXTENSION-REVISION 3.18 §4.4.6 — the served ``fetch``'s three obligations
that py, like go, did not meet before the fold was checked row by row:

- **The frame budget `[MUST]`** (``REV-FETCH-BUDGET-1``): versions in walk
  order while they fit in one frame, at least one; a cut sets ``has_more``.
  Paged only by ``depth``, a fetch naming none returned the whole history.
- **Nothing twice** across ``frontier`` pages, over a history with merges.
  Plain BFS repeats a version (go ``-14-e`` R-10: 301 repeats over 300 random
  merge histories at go); the walk is breadth-first in Kahn's order.
- **A headless prefix with a history is served** from its ``frontier``, with
  no ``head`` in the answer; it was answered empty, and a ``frontier`` page
  ``404``.
"""

from __future__ import annotations

import random

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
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

PERMISSIVE = {"grants": [{
    "handlers": {"include": ["*"]}, "resources": {"include": ["*"]},
    "operations": {"include": ["*"]},
}]}


@pytest.fixture
def ctx() -> HandlerContext:
    kp = Keypair.generate()
    emit = EmitPathway(ContentStore(), EntityTree(kp.peer_id))
    return HandlerContext(
        local_peer_id=kp.peer_id, remote_peer_id="caller",
        handler_grant=PERMISSIVE, caller_capability=PERMISSIVE, emit_pathway=emit,
        tree_registry=TreeRegistry(emit.entity_tree, emit.content_store),
        handler_pattern="system/revision", serve_bound_for=lambda _p: PERMISSIVE,
    )


def _version(cs: ContentStore, i: int, parents: list[bytes]) -> bytes:
    leaf = cs.put(Entity(type="test/file", data={"i": i}))
    root = build_trie([("f", leaf)], cs)
    return cs.put(Entity(type=VERSION_ENTRY_TYPE,
                         data={"root": root, "parents": sorted_parents(parents)}))


def _set_head(ctx: HandlerContext, version: bytes) -> None:
    tree, cs = ctx.emit_pathway.entity_tree, ctx.emit_pathway.content_store
    ph = _compute_prefix_hash(ctx, "proj/")
    tree.set(tree.normalize_uri(_head_path(ph)),
             cs.put(Entity(type="system/hash", data={"hash": version})))


def _bind_remote_pointer(ctx: HandlerContext, version: bytes) -> None:
    tree = ctx.emit_pathway.entity_tree
    ph = _compute_prefix_hash(ctx, "proj/")
    tree.set(tree.normalize_uri(f"system/revision/{ph}/remotes/other-peer"), version)


def _random_dag(cs: ContentStore, rng: random.Random, n: int) -> tuple[bytes, list[bytes]]:
    """``n`` versions, each with one or two earlier parents, joined at one
    head: a history with merges."""
    made = [_version(cs, 0, [])]
    for i in range(1, n):
        k = 2 if i > 1 and rng.random() < 0.5 else 1
        made.append(_version(cs, i, rng.sample(made, k)))
    tips = set(made)
    for v in made:
        for p in cs.get(v).data["parents"]:
            tips.discard(p)
    head = _version(cs, n, sorted(tips)) if len(tips) > 1 else next(iter(tips))
    return head, made + ([head] if head not in made else [])


async def _fetch(ctx: HandlerContext, **data) -> dict:
    r = await revision_handler(
        "system/revision", "fetch", {"data": {"prefix": "proj/", **data}}, ctx,
    )
    assert r["status"] == 200, r
    env = r["result"]["data"]
    return {"result": env["root"]["data"], "included": env["included"]}


async def _page_all(ctx: HandlerContext, **data) -> list[bytes]:
    """Py's own client rule (``_fetch_pages``): repeat with ``frontier`` set to
    the parents named by received versions that are not received, while
    ``has_more`` holds. Returns every version in the order received,
    duplicates kept."""
    received: list[bytes] = []
    included: dict = {}
    page = await _fetch(ctx, **data)
    while True:
        received += page["result"]["versions"]
        included.update(page["included"])
        if not page["result"]["has_more"]:
            return received
        frontier = []
        for v in received:
            for p in included[v]["data"]["parents"]:
                if p not in received and p not in frontier:
                    frontier.append(p)
        if not frontier:
            return received
        page = await _fetch(ctx, **data, frontier=frontier)


@pytest.mark.asyncio
async def test_rev_fetch_budget_1_the_frame_cuts_and_has_more_is_set(ctx, monkeypatch) -> None:
    """A history larger than one frame, fetched with no ``depth``: the first
    page fits, ``has_more`` is true, and repeating with ``frontier`` returns
    the rest with nothing twice."""
    import entity_handlers._frame_budget as rev

    cs = ctx.emit_pathway.content_store
    head, all_versions = _random_dag(cs, random.Random(7), 30)
    _set_head(ctx, head)
    # A frame that holds about three versions with their roots.
    one = len(__import__("entity_core.utils.ecf", fromlist=["ecf_encode"]).ecf_encode(
        cs.get(head).to_dict())) * 2
    monkeypatch.setattr(rev, "response_budget", lambda: one * 3)

    first = await _fetch(ctx)
    assert 1 <= len(first["result"]["versions"]) < len(all_versions)
    assert first["result"]["has_more"] is True
    got = await _page_all(ctx)
    assert len(got) == len(set(got)), "a version was returned twice"
    assert set(got) == set(all_versions)

    # At least one, whatever the budget.
    monkeypatch.setattr(rev, "response_budget", lambda: 1)
    tiny = await _fetch(ctx)
    assert len(tiny["result"]["versions"]) == 1 and tiny["result"]["has_more"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("seed", range(40))
async def test_r_10_no_frontier_page_repeats_a_version(ctx, seed) -> None:
    """R-10 over random merge histories, cut by ``depth`` (which rides every
    page): the union is the history, and nothing comes twice.

    Mutation-red: walk in plain BFS order (``_walk_history``'s) and
    versions repeat across pages."""
    rng = random.Random(seed)
    head, all_versions = _random_dag(ctx.emit_pathway.content_store, rng, rng.randint(6, 24))
    _set_head(ctx, head)
    got = await _page_all(ctx, depth=rng.randint(1, 4))
    assert len(got) == len(set(got)), "a version was returned twice"
    assert set(got) == set(all_versions)


@pytest.mark.asyncio
async def test_r_10_the_example(ctx) -> None:
    """``H → {A, B}``, ``A → C``, ``B → D → C``: in walk order ``C`` comes
    after ``D``, so a cut after ``C`` cannot leave ``D`` unreturned."""
    cs = ctx.emit_pathway.content_store
    c = _version(cs, 1, [])
    a = _version(cs, 2, [c])
    d = _version(cs, 3, [c])
    b = _version(cs, 4, [d])
    h = _version(cs, 5, [a, b])
    _set_head(ctx, h)
    order = (await _fetch(ctx))["result"]["versions"]
    assert order.index(c) > order.index(d) > order.index(b)
    assert order[0] == h


@pytest.mark.asyncio
async def test_a_headless_prefix_with_a_history_is_served(ctx) -> None:
    """A follower that fetched and never went in: no ``head``, a remote
    pointer. A ``frontier`` page walks; the answer names no ``head``.
    Without a ``frontier`` there is nothing to walk from, and the answer is
    empty, still with no ``head`` (``null`` is no ``system/hash``)."""
    cs = ctx.emit_pathway.content_store
    v1 = _version(cs, 1, [])
    v2 = _version(cs, 2, [v1])
    _bind_remote_pointer(ctx, v2)

    page = await _fetch(ctx, frontier=[v2])
    assert page["result"]["versions"] == [v2, v1]
    assert "head" not in page["result"]
    empty = await _fetch(ctx)
    assert empty["result"]["versions"] == [] and "head" not in empty["result"]

    r = await revision_handler(
        "system/revision", "fetch",
        {"data": {"prefix": "proj/", "frontier": [_version(cs, 9, [])]}}, ctx,
    )
    assert r["status"] == 404, "a frontier outside the history is still not found"
