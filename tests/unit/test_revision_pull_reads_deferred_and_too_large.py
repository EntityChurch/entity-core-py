"""`pull`'s `fetch-entities` loop reads `deferred` and `too_large` — the deferred
rollout's step 1, callers first.

`PROPOSAL-A-RESPONSE-THAT-STOPS-AT-THE-FRAME-BUDGET-DEFERS-THE-REST-AND-MISSING-STAYS-TERMINAL`
DRAFT 2, relayed by go `ROUTING-2026-11-26-b-…` §1 (P-26b-2). §7 makes the order a
MUST across seats: every `pull` re-asks for `deferred` (D-4) and honours
`too_large` (D-5) **before** any responder bounds `fetch-entities`, because one
seat's responder serves the other seats' pulls.

- **D-4 holds by construction here.** `pull` re-asks by what its own store still
  lacks (`_collect_missing_pull_hashes`), so a deferred hash is asked for again
  without reading the list. The first row keeps that true.
- **D-5 did not.** A `too_large` hash came back every round until a round
  ingested nothing, and the pull failed `502 incomplete_fetch` — *missing*,
  which D-5 forbids a host to say.

py's own responder does not defer yet (step 2), so the remote's real
`fetch-entities` answer is rewritten the way a DRAFT 2 responder at its budget
answers. The pull itself is the real handler.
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

REMOTE_PEER = fixture_peer_id("revision_pull_deferred-remote-peer")

OPEN = {"grants": [{
    "handlers": {"include": ["*"]},
    "resources": {"include": ["*"]},
    "operations": {"include": ["*"]},
}]}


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


class Remote:
    """One version over eight files."""

    def __init__(self) -> None:
        self.emit = EmitPathway(ContentStore(), EntityTree(REMOTE_PEER))
        self.ctx = _ctx(self.emit, REMOTE_PEER)
        cs = self.emit.content_store
        self.leaves = [cs.put(Entity(type="test/file", data={"n": i})) for i in range(8)]
        root = build_trie([(f"f{i}", h) for i, h in enumerate(self.leaves)], cs)
        self.head = cs.put(Entity(type=VERSION_ENTRY_TYPE, data={
            "root": root, "parents": sorted_parents([]), "message": "v", "timestamp": 1,
        }))
        self.emit.emit(
            _head_path(_compute_prefix_hash(self.ctx, "")),
            Entity(type="system/hash", data={"hash": self.head}),
        )


def _follower(remote: Remote, oversize: frozenset[bytes] = frozenset()):
    """A follower whose `fetch-entities` answers arrive one entity at a time,
    the rest `deferred`, and any hash in ``oversize`` as `too_large`."""
    emit = EmitPathway(ContentStore(), EntityTree("follower"))
    ctx = _ctx(emit, "follower")
    asked: list[list[bytes]] = []

    async def dispatcher(uri, op, params, cap, bounds, cid, rt=None, **kw):
        resp = await revision_handler("system/revision", op, params, remote.ctx)
        if op != "fetch-entities" or resp["status"] != 200:
            return ExecuteResult(status=resp["status"], result=resp.get("result"))
        asked.append([bytes(h) for h in (params.get("data") or {}).get("hashes") or []])
        env = resp["result"]["data"]
        body = dict(env["root"]["data"])
        found = [bytes(h) for h in body["found"]]
        too_large = [h for h in found if h in oversize]
        kept = [h for h in found if h not in oversize][:1]
        body.update(
            found=kept,
            missing=[*body["missing"], *too_large],
            deferred=[h for h in found if h not in oversize and h not in kept],
        )
        if too_large:
            body["too_large"] = too_large
        included = {h: e for h, e in env["included"].items() if bytes(h) in kept}
        result = {"type": "system/envelope", "data": {
            "root": {**env["root"], "data": body}, "included": included,
        }}
        return ExecuteResult(status=200, result=result)

    ctx._execute_dispatcher = dispatcher
    return ctx, asked


async def _pull(ctx):
    return await revision_handler(
        "system/revision", "pull",
        {"data": {"prefix": "", "remote": REMOTE_PEER}}, ctx,
    )


@pytest.mark.asyncio
async def test_a_pull_against_a_responder_that_defers_completes():
    remote = Remote()
    ctx, asked = _follower(remote)
    r = await _pull(ctx)
    assert r["status"] == 200, r
    for leaf in remote.leaves:
        assert ctx.emit_pathway.content_store.has(leaf)
    assert len(asked[0]) > 1 and len(asked) >= len(remote.leaves), (
        "the responder never deferred, so this row measured nothing"
    )


@pytest.mark.asyncio
async def test_a_too_large_entity_ends_the_pull_says_why_and_is_asked_for_once():
    remote = Remote()
    big = bytes(remote.leaves[5])
    ctx, asked = _follower(remote, frozenset({big}))
    r = await _pull(ctx)
    assert (r["status"], r["result"]["data"]["code"]) == (502, "entity_too_large"), r
    times = sum(batch.count(big) for batch in asked)
    assert times == 1, f"the too_large entity was asked for {times} times on one connection"
