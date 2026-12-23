"""A removal whose cascade halts answers 207, the same as a write's.

go ``ROUTING-2026-11-17-c-entity-core-rust-entity-core-py-relay-k-and-rust-s-store-rulings-with-each-tree-s-sites``
G-17c-3, under arch's store model (S-17c-2): **the commit is the atomic act, and a
Phase 1 consumer is a step after it.** A consumer's failure is a halt: the binding
change stays, and the ``207`` says where the chain stopped.

``tree:put`` with an entity carried that. ``tree:put`` with ``entity: null`` called
``EmitPathway.delete`` and discarded its result, so a halted removal answered
``200 {removed: true}``, which claims every consumer ran.
"""

from __future__ import annotations

import pytest

from entity_core.handlers.context import HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import ChangeEvent, ChangeKind, EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.tree_registry import TreeRegistry
from entity_handlers.tree import tree_handler


class _HaltOnDelete:
    """A Phase 1 consumer that refuses every deletion it sees."""

    def on_change_sync(self, event: ChangeEvent) -> int | None:
        return 500 if event.kind is ChangeKind.DELETED else None


class _Counts:
    def __init__(self) -> None:
        self.deleted = 0

    def on_change_sync(self, event: ChangeEvent) -> int | None:
        if event.kind is ChangeKind.DELETED:
            self.deleted += 1
        return None


def _ctx(emit_pathway: EmitPathway, path: str) -> HandlerContext:
    permissive = {
        "grants": [{
            "handlers": {"include": ["*"]},
            "resources": {"include": ["*"]},
            "operations": {"include": ["*"]},
        }]
    }
    return HandlerContext(
        local_peer_id="test-peer",
        remote_peer_id="remote-peer",
        handler_grant=permissive,
        caller_capability=permissive,
        emit_pathway=emit_pathway,
        tree_registry=TreeRegistry(emit_pathway.entity_tree, emit_pathway.content_store),
        handler_pattern="system/tree",
        resource_targets=[path],
    )


@pytest.mark.asyncio
async def test_a_halted_removal_answers_207_and_the_unbind_stays() -> None:
    emit_pathway = EmitPathway(ContentStore(), EntityTree("test-peer"))
    later = _Counts()
    emit_pathway._add_internal_hook(_HaltOnDelete(), name="halts")
    emit_pathway._add_internal_hook(later, name="later")

    path = "data/halt/k1"
    emit_pathway.emit(path, Entity(type="test/blob", data={"v": 1}))

    result = await tree_handler(
        "system/tree", "put", {"data": {"entity": None}}, _ctx(emit_pathway, path)
    )

    assert result["status"] == 207, result
    data = result["result"]["data"]
    assert data["binding_committed"] is True
    assert [h["name"] for h in data["consumers_halted"]] == ["halts"]
    assert data["consumers_skipped"] == ["later"]
    # The commit is not undone by the halt, and the skipped consumer never ran.
    assert emit_pathway.entity_tree.get(emit_pathway.entity_tree.normalize_uri(path)) is None
    assert later.deleted == 0


@pytest.mark.asyncio
async def test_a_removal_with_no_halt_still_answers_200() -> None:
    emit_pathway = EmitPathway(ContentStore(), EntityTree("test-peer"))
    path = "data/halt/k2"
    emit_pathway.emit(path, Entity(type="test/blob", data={"v": 2}))

    result = await tree_handler(
        "system/tree", "put", {"data": {"entity": None}}, _ctx(emit_pathway, path)
    )

    assert result["status"] == 200, result
    # core §6.3 M4: a removal answers ZERO_HASH (§1.2), the hash bound after it
    assert result["result"] == {"type": "system/hash", "data": b"\x00" * 33}
