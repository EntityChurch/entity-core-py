"""py's two responders stop at the frame budget, defer the rest, and keep `missing`
terminal — the deferred rollout's step 2.

`PROPOSAL-A-RESPONSE-THAT-STOPS-AT-THE-FRAME-BUDGET-DEFERS-THE-REST-AND-MISSING-STAYS-TERMINAL`
DRAFT 3, opened at py by go `ROUTING-2026-11-26-c-…` §1 (G-26c-2) and confirmed by go
`ROUTING-2026-11-27-a-…` §1 (G-27a-2). The four changes:

1. `fetch-entities` respects the frame budget (D-1). It was unbounded.
2. A first entity that alone exceeds it is `missing` and `too_large`, and the response
   goes on (D-2, D-5). `system/content` `get` used to include it anyway.
3. What did not fit is `deferred`; an unheld hash stays `missing` at every budget.
   `get` used to spill to `missing`.
4. Both result descriptors gain both fields.

**These are in-process rows, the evidence for this build.** Over the wire go runs
`defer-content`, `defer_fetch_entities` and `defer-terminal`; `DEFER-PROGRESS` and
`DEFER-TOO-LARGE` need a receiver that can declare a budget below 16 MiB (core
`-38-C`) and are authored, not run, at every seat (`-27-a` §2). The rows below that
match those two are reported as in-process, never as those rows.

The budget is lowered by replacing `_frame_budget.response_budget`, which is the one
place both responders read it.
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import DispatchOrigin, ExecuteResult, HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.tree_registry import TreeRegistry
from entity_core.storage.trie import build_trie
from entity_core.types.definitions import (
    type_system_content_content_response,
    type_system_revision_fetch_entities_result,
)
from entity_core.utils.ecf import ecf_encode
from entity_handlers import _frame_budget
from entity_handlers.content import CONTENT_HANDLER_PATTERN, content_handler
from entity_handlers.revision import (
    VERSION_ENTRY_TYPE,
    _compute_prefix_hash,
    _head_path,
    revision_handler,
    sorted_parents,
)
from tests.peer_ids import fixture_peer_id

KIB = 1024


@pytest.fixture
def budget(monkeypatch):
    """Set this test's frame budget, in bytes of entities."""

    def set_to(n: int) -> int:
        monkeypatch.setattr(_frame_budget, "response_budget", lambda: n)
        return n

    return set_to


def _padded(type_: str, n: int, size: int) -> Entity:
    """An entity of roughly ``size`` bytes, distinct per ``n``."""
    return Entity(type=type_, data={"n": n, "pad": bytes([n % 251]) * size})


def _size(d: dict) -> int:
    return len(ecf_encode(d))


def _exactly_one_list_each(requested: list[bytes], data: dict) -> None:
    """D-1: every requested hash appears in exactly one of found/missing/deferred,
    and `too_large` is a subset of `missing`."""
    lists = {k: [bytes(h) for h in data.get(k) or []] for k in ("found", "missing", "deferred")}
    for h in requested:
        where = [k for k, v in lists.items() if h in v]
        assert len(where) == 1, f"{h.hex()[:12]} is in {where}"
    assert set(map(bytes, data.get("too_large") or [])) <= set(lists["missing"])


# -----------------------------------------------------------------------------
# system/content get (EXTENSION-CONTENT §6.2)
# -----------------------------------------------------------------------------


NAMESPACE = "system/content"


def _content_ctx(store: ContentStore) -> HandlerContext:
    kp = Keypair.generate()
    return HandlerContext(
        local_peer_id=kp.peer_id,
        remote_peer_id=kp.peer_id,
        handler_grant={},
        caller_capability={},
        origin=DispatchOrigin.PEER,
        emit_pathway=EmitPathway(store, EntityTree(kp.peer_id)),
        handler_pattern=CONTENT_HANDLER_PATTERN,
        resource_targets=[NAMESPACE],
        keypair=kp,
    )


def _publish(ctx: HandlerContext, hashes) -> None:
    """The §6.4.2 binding `ingest` writes; `get` serves nothing else."""
    for h in hashes:
        ctx.emit_pathway.emit_hash(f"{NAMESPACE}/{bytes(h).hex()}", h)


async def _get(ctx: HandlerContext, hashes) -> dict:
    r = await content_handler(
        CONTENT_HANDLER_PATTERN, "get", {"data": {"hashes": list(hashes)}}, ctx,
    )
    assert r["status"] == 200, r
    return r


def _held(store: ContentStore, ctx: HandlerContext, sizes: list[int]) -> list[bytes]:
    hashes = [store.put(_padded("system/content/chunk", i, s)) for i, s in enumerate(sizes)]
    _publish(ctx, hashes)
    return hashes


class TestContentGet:
    @pytest.mark.asyncio
    async def test_defer_content_the_rest_is_deferred_and_asking_again_completes(self, budget):
        """`DEFER-CONTENT`, in-process. Was: the rest in `missing`, which the
        partial-sync sidecar calls terminal."""
        cap = budget(40 * KIB)
        store = ContentStore()
        ctx = _content_ctx(store)
        want = _held(store, ctx, [12 * KIB] * 8)

        r = await _get(ctx, want)
        data = r["result"]["data"]
        assert 0 < len(data["found"]) < len(want)
        assert data["missing"] == []
        assert data["deferred"], "the spill went somewhere other than `deferred`"
        assert "too_large" not in data
        _exactly_one_list_each(want, data)
        assert sum(_size(e) for e in r["envelope_included"].values()) <= cap

        got = {bytes(h) for h in data["found"]}
        ask = [bytes(h) for h in data["deferred"]]
        rounds = 1
        while ask:
            data = (await _get(ctx, ask))["result"]["data"]
            assert data["found"], "a round made no progress (D-2)"
            got |= {bytes(h) for h in data["found"]}
            ask = [bytes(h) for h in data.get("deferred") or []]
            rounds += 1
            assert rounds <= len(want)
        assert got == {bytes(h) for h in want}

    @pytest.mark.asyncio
    @pytest.mark.parametrize("cap", [1 * KIB, 40 * KIB, None])
    async def test_defer_terminal_an_unheld_hash_is_missing_at_every_budget(self, budget, cap):
        """`DEFER-TERMINAL`. None is the peer's own budget."""
        if cap is not None:
            budget(cap)
        store = ContentStore()
        ctx = _content_ctx(store)
        held = _held(store, ctx, [12 * KIB] * 4)
        unheld = bytes(store.put(Entity(type="t/x", data={"never": "bound"})))  # stored, not bound
        data = (await _get(ctx, [*held, unheld]))["result"]["data"]
        assert unheld in [bytes(h) for h in data["missing"]]
        assert unheld not in [bytes(h) for h in data.get("deferred") or []]
        assert unheld not in [bytes(h) for h in data.get("too_large") or []]
        _exactly_one_list_each([*held, unheld], data)

    @pytest.mark.asyncio
    async def test_a_first_entity_alone_over_the_budget_is_too_large_and_the_rest_progress(
        self, budget,
    ):
        """In-process for `DEFER-PROGRESS` and `DEFER-TOO-LARGE`'s responder half.
        Was: the first entity went into the frame anyway, over the budget."""
        budget(40 * KIB)
        store = ContentStore()
        ctx = _content_ctx(store)
        big, *small = _held(store, ctx, [64 * KIB, 4 * KIB, 4 * KIB])
        r = await _get(ctx, [big, *small])
        data = r["result"]["data"]
        assert [bytes(h) for h in data["too_large"]] == [bytes(big)]
        assert bytes(big) in [bytes(h) for h in data["missing"]]
        assert bytes(big) not in r["envelope_included"]
        assert [bytes(h) for h in data["found"]] == [bytes(h) for h in small]
        _exactly_one_list_each([big, *small], data)

    @pytest.mark.asyncio
    async def test_at_the_peers_own_budget_nothing_is_deferred(self):
        store = ContentStore()
        ctx = _content_ctx(store)
        want = _held(store, ctx, [12 * KIB] * 8)
        data = (await _get(ctx, want))["result"]["data"]
        assert len(data["found"]) == len(want)
        assert "deferred" not in data and "too_large" not in data

    @pytest.mark.asyncio
    async def test_an_inline_closure_is_a_prefix_in_chunk_order_and_in_no_list(self, budget):
        """D-1's last bullet. The second chunk does not fit and the third would;
        a prefix stops at the second. Was: skipped the second and sent the third."""
        store = ContentStore()
        ctx = _content_ctx(store)
        sizes = [20 * KIB, 20 * KIB, 2 * KIB]
        chunks = [store.put(_padded("system/content/chunk", i, s)) for i, s in enumerate(sizes)]
        blob = Entity(type="system/content/blob", data={
            "total_size": sum(sizes), "chunks": chunks,
        })
        blob_hash = store.put(blob)
        _publish(ctx, [blob_hash, *chunks])
        blob_size = _size(blob.to_dict())
        first = _size(store.get(chunks[0]).to_dict())
        budget(blob_size + first + 8 * KIB)

        r = await _get(ctx, [blob_hash])
        data = r["result"]["data"]
        assert [bytes(h) for h in data["found"]] == [bytes(blob_hash)]
        assert data["missing"] == [] and "deferred" not in data
        carried = [bytes(c) for c in chunks if bytes(c) in r["envelope_included"]]
        assert carried == [bytes(chunks[0])], (
            f"carried {len(carried)} chunks: not the prefix in the blob's chunk order"
        )


# -----------------------------------------------------------------------------
# system/revision fetch-entities (EXTENSION-REVISION §4.4.7) and pull (§4.4.8)
# -----------------------------------------------------------------------------


REMOTE_PEER = fixture_peer_id("responders_defer-remote-peer")

OPEN = {"grants": [{
    "handlers": {"include": ["*"]},
    "resources": {"include": ["*"]},
    "operations": {"include": ["*"]},
}]}


def _revision_ctx(emit: EmitPathway, peer_id: str) -> HandlerContext:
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


class Remote:
    """One version over files of the given sizes."""

    def __init__(self, sizes: list[int]) -> None:
        self.emit = EmitPathway(ContentStore(), EntityTree(REMOTE_PEER))
        self.ctx = _revision_ctx(self.emit, REMOTE_PEER)
        cs = self.emit.content_store
        self.leaves = [cs.put(_padded("test/file", i, s)) for i, s in enumerate(sizes)]
        self.root = build_trie([(f"f{i}", h) for i, h in enumerate(self.leaves)], cs)
        self.head = cs.put(Entity(type=VERSION_ENTRY_TYPE, data={
            "root": self.root, "parents": sorted_parents([]), "message": "v", "timestamp": 1,
        }))
        self.emit.emit(
            _head_path(_compute_prefix_hash(self.ctx, "")),
            Entity(type="system/hash", data={"hash": self.head}),
        )

    async def fetch(self, hashes) -> tuple[dict, dict]:
        r = await revision_handler("system/revision", "fetch-entities", {"data": {
            "prefix": "", "snapshot": self.root, "hashes": list(hashes),
        }}, self.ctx)
        assert r["status"] == 200, r
        env = r["result"]["data"]
        return env["root"]["data"], env["included"]


def _follower(remote: Remote):
    """A follower whose dispatches reach the remote's real handler unmodified."""
    emit = EmitPathway(ContentStore(), EntityTree("follower"))
    ctx = _revision_ctx(emit, "follower")
    asked: list[list[bytes]] = []

    async def dispatcher(uri, op, params, cap, bounds, cid, rt=None, **kw):
        if op == "fetch-entities":
            asked.append([bytes(h) for h in (params.get("data") or {}).get("hashes") or []])
        resp = await revision_handler("system/revision", op, params, remote.ctx)
        return ExecuteResult(status=resp["status"], result=resp.get("result"))

    ctx._execute_dispatcher = dispatcher
    return ctx, asked


async def _pull(ctx):
    return await revision_handler(
        "system/revision", "pull",
        {"data": {"prefix": "", "remote": REMOTE_PEER}}, ctx,
    )


class TestFetchEntities:
    @pytest.mark.asyncio
    async def test_defer_fetch_entities_respects_the_budget(self, budget):
        """`DEFER-FETCH-ENTITIES`'s responder half. Was: unbounded, every entity in
        one frame."""
        cap = budget(40 * KIB)
        remote = Remote([12 * KIB] * 8)
        data, included = await remote.fetch(remote.leaves)
        assert 0 < len(data["found"]) < len(remote.leaves)
        assert data["missing"] == [] and data["deferred"]
        assert sum(_size(e) for e in included.values()) <= cap
        assert set(map(bytes, included)) == set(map(bytes, data["found"]))
        _exactly_one_list_each(remote.leaves, data)

    @pytest.mark.asyncio
    async def test_a_pull_whose_closure_exceeds_the_budget_completes(self, budget):
        """`DEFER-FETCH-ENTITIES`'s falsifier, both ends real: py's pull against
        py's bounded responder."""
        budget(40 * KIB)
        remote = Remote([12 * KIB] * 8)
        ctx, asked = _follower(remote)
        r = await _pull(ctx)
        assert r["status"] == 200, r
        for leaf in remote.leaves:
            assert ctx.emit_pathway.content_store.has(leaf)
        assert len(asked) > 1, "the responder never deferred, so this row measured nothing"

    @pytest.mark.asyncio
    @pytest.mark.parametrize("cap", [1 * KIB, None])
    async def test_defer_terminal_a_hash_outside_the_snapshot_is_missing(self, budget, cap):
        if cap is not None:
            budget(cap)
        remote = Remote([4 * KIB] * 2)
        stranger = bytes(remote.emit.content_store.put(Entity(type="t/x", data={"not": "in trie"})))
        data, _ = await remote.fetch([*remote.leaves, stranger])
        assert stranger in [bytes(h) for h in data["missing"]]
        assert stranger not in [bytes(h) for h in data.get("deferred") or []]
        _exactly_one_list_each([*remote.leaves, stranger], data)

    @pytest.mark.asyncio
    async def test_an_entity_alone_over_the_budget_is_too_large_and_the_pull_says_so_once(
        self, budget,
    ):
        """In-process for `DEFER-PROGRESS` and `DEFER-TOO-LARGE`, both ends real."""
        budget(40 * KIB)
        remote = Remote([4 * KIB, 64 * KIB, 4 * KIB])
        big = bytes(remote.leaves[1])
        data, included = await remote.fetch(remote.leaves)
        assert [bytes(h) for h in data["too_large"]] == [big]
        assert big in [bytes(h) for h in data["missing"]] and big not in map(bytes, included)
        assert len(data["found"]) == 2

        ctx, asked = _follower(remote)
        r = await _pull(ctx)
        assert (r["status"], r["result"]["data"]["code"]) == (502, "entity_too_large"), r
        times = sum(batch.count(big) for batch in asked)
        assert times == 1, f"the too_large entity was asked for {times} times on one connection"


# -----------------------------------------------------------------------------
# Change 4: the descriptors carry both fields, optional
# -----------------------------------------------------------------------------


@pytest.mark.parametrize("descriptor", [
    type_system_content_content_response,
    type_system_revision_fetch_entities_result,
])
def test_the_result_type_publishes_deferred_and_too_large(descriptor):
    fields = descriptor().data["fields"]
    for name in ("deferred", "too_large"):
        assert fields[name] == {"array_of": {"type_ref": "system/hash"}, "optional": True}
    assert "optional" not in fields["found"] and "optional" not in fields["missing"]
