"""REV-PUSH-POINTER-1: a `push` that cannot send answers `501` and writes nothing.

FOLLOWING DRAFT 2 Am. 2 §12.2, R-8: *"`system/revision/{H}/remotes/{peer_id}`
is written only on evidence that the remote holds the version it names … A
peer whose `push` cannot send answers `501 unsupported_operation` … It never
answers `pushed` for a version only it holds."*

⛔ py's `push` sent `receive-version` and `update-head`, which no revision
handler answers (py's own included), counted no send as made, and answered
`200` with `status: "pushed"`. It wrote no pointer, so only the answer lied.
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.tree_registry import TreeRegistry
from entity_handlers.revision import revision_handler

PEER = "test-peer"
PREFIX = "app/"
OPEN = {"grants": [{"handlers": {"include": ["*"]},
                    "resources": {"include": ["*"]},
                    "operations": {"include": ["*"]}}]}


@pytest.fixture
def ctx() -> HandlerContext:
    tree = EntityTree(PEER)
    store = ContentStore()
    ep = EmitPathway(store, tree)
    ep.emit(f"{PREFIX}doc", Entity(type="t/d", data={"v": 1}))
    return HandlerContext(
        local_peer_id=PEER, remote_peer_id="remote-peer",
        handler_grant=OPEN, caller_capability=OPEN,
        serve_bound_for=lambda _p: OPEN, emit_pathway=ep,
        tree_registry=TreeRegistry(tree, store),
        handler_pattern="system/revision",
    )


async def _run(ctx, operation, **params):
    return await revision_handler("system/revision", operation, {"data": params}, ctx)


@pytest.mark.asyncio
async def test_push_answers_501_and_writes_no_remote_pointer(ctx) -> None:
    committed = await _run(ctx, "commit", prefix=PREFIX)
    assert committed["status"] == 200, committed
    remote = Keypair.generate().peer_id

    answer = await _run(ctx, "push", prefix=PREFIX, remote=remote)

    assert answer["status"] == 501, answer
    assert answer["result"]["data"]["code"] == "unsupported_operation"
    bound = ctx.emit_pathway.entity_tree.list_prefix("")
    assert any(p.endswith("/head") for p in bound), "the listing does not reach the revision records"
    pointers = [p for p in bound if "/remotes/" in p]
    assert pointers == [], f"push wrote a remote pointer: {pointers}"


@pytest.mark.asyncio
async def test_control_a_remote_that_is_no_peer_id_is_still_400(ctx) -> None:
    answer = await _run(ctx, "push", prefix=PREFIX, remote="../x")
    assert answer["status"] == 400, answer
