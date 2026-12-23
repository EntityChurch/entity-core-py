"""Core `-E` E7 — a trailing `/` is not a concrete path.

> *"where the effective list holds a single entry and that entry `is_pattern`,
> or ends in `/`, which names a listing and never a binding (§1.4), the
> operation answers **`400 malformed_resource`**."*

The text named only the pattern case, so a trailing `/` was undecided at
every resource-requiring operation, and this peer wrote a binding at
``app/x/``. ``tree:get`` is not resource-requiring: a trailing `/` is how it
is asked for a listing, and that row is the control.
"""

from __future__ import annotations

import pytest

from entity_core.handlers.context import HandlerContext
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.tree_registry import TreeRegistry
from entity_handlers.tree import tree_handler

_PERMISSIVE = {
    "grants": [{
        "handlers": {"include": ["*"]},
        "resources": {"include": ["*"]},
        "operations": {"include": ["*"]},
    }]
}


def _ctx(target: str) -> HandlerContext:
    tree = EntityTree("test-peer")
    store = ContentStore()
    return HandlerContext(
        local_peer_id="test-peer",
        remote_peer_id="remote-peer",
        handler_grant=_PERMISSIVE,
        caller_capability=_PERMISSIVE,
        emit_pathway=EmitPathway(store, tree),
        tree_registry=TreeRegistry(tree, store),
        handler_pattern="system/tree",
        resource_targets=[target],
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("target", ["app/x/", "app/"])
async def test_put_at_a_trailing_slash_is_malformed_resource(target: str) -> None:
    ctx = _ctx(target)
    result = await tree_handler(
        "system/tree", "put",
        {"data": {"entity": {"type": "test/blob", "data": {"v": 1}}}}, ctx,
    )
    assert result["status"] == 400, result
    assert result["result"]["data"]["code"] == "malformed_resource", result
    assert ctx.emit_pathway.entity_tree.get(
        ctx.emit_pathway.entity_tree.normalize_uri(target),
    ) is None, "a refused put bound nothing"


@pytest.mark.asyncio
async def test_get_at_a_trailing_slash_is_a_listing() -> None:
    """The control: `tree:get` does not require a resource."""
    result = await tree_handler("system/tree", "get", {"data": {}}, _ctx("app/"))
    assert result["status"] == 200, result
    assert "entries" in result["result"]["data"], result
