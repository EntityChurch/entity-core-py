"""`REV-THREE-WAY-FIELDS` with FOLLOWING DRAFT 2 Am. 1's arms (§11.1, R-7).

`EXTENSION-REVISION` §5.2: under `three-way`, a path both sides changed is
merged field by field, and is a conflict only where both changed one field
differently. ⛔ **py had no field merge**: every such path was a conflict. No
validator row drives it.

R-7 rules §5.2's two undefined edges: a key is compared as `(present, value)`,
so a removal is not a null; and a field merge runs only within one type.
"""

from __future__ import annotations

from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.tree_registry import TreeRegistry
from entity_core.storage.trie import build_trie, collect_all_bindings
from entity_handlers.revision import (
    CONFLICT_TYPE,
    VERSION_ENTRY_TYPE,
    _compute_prefix_hash,
    _head_path,
    revision_handler,
    sorted_parents,
)
from tests.own_code_grants import grant_own_code

PREFIX = "doc/"
PATH = "x"
PERMISSIVE = {"grants": [{
    "handlers": {"include": ["*"]},
    "resources": {"include": ["*"]},
    "operations": {"include": ["*"]},
}]}


def _peer() -> HandlerContext:
    keypair = Keypair.generate()
    emit = EmitPathway(ContentStore(), EntityTree(keypair.peer_id))
    grant_own_code(emit, keypair, "system/revision")
    return HandlerContext(
        local_peer_id=keypair.peer_id, remote_peer_id="caller",
        handler_grant=PERMISSIVE, caller_capability=PERMISSIVE,
        emit_pathway=emit,
        tree_registry=TreeRegistry(emit.entity_tree, emit.content_store),
        handler_pattern="system/revision",
        serve_bound_for=lambda _pattern: PERMISSIVE,
    )


def _version(ctx: HandlerContext, entity: Entity, parents: list[bytes]) -> bytes:
    cs = ctx.emit_pathway.content_store
    root = build_trie([(PATH, cs.put(entity))], cs)
    return cs.put(Entity(
        type=VERSION_ENTRY_TYPE, data={"root": root, "parents": sorted_parents(parents)},
    ))


async def _merge(
    ctx: HandlerContext, base: Entity, mine: Entity, theirs: Entity, **extra: Any,
) -> tuple[dict, Entity | None, bool]:
    """Merge ``theirs`` into a head at ``mine``, both children of ``base``.

    Returns the answer, the entity the merged version binds at the path, and
    whether a conflict was recorded there.
    """
    cs = ctx.emit_pathway.content_store
    tree = ctx.emit_pathway.entity_tree
    ph = _compute_prefix_hash(ctx, PREFIX)
    b = _version(ctx, base, [])
    m = _version(ctx, mine, [b])
    t = _version(ctx, theirs, [b])
    tree.set(tree.normalize_uri(_head_path(ph)), cs.put(Entity(type="system/hash", data={"hash": m})))
    tree.set(tree.normalize_uri(f"system/revision/{ph}/remotes/other-peer"), t)
    answer = await revision_handler(
        "system/revision", "merge",
        {"data": {"prefix": PREFIX, "remote_version": t, **extra}}, ctx,
    )
    assert answer["status"] == 200, answer
    version = answer["result"]["data"].get("version")
    bound = None
    conflicted = False
    if version is not None and not extra.get("dry_run"):
        bindings = dict(collect_all_bindings(cs.get(version).data["root"], "", cs))
        bound = cs.get(bindings[PATH])
        # REVISION 4.0 §2.2: the record travels in the version, at
        # `.conflicts/{p}` inside the prefix; the peer-local store is retired.
        record = bindings.get(".conflicts/" + PATH)
        conflicted = record is not None and cs.get(record).type == CONFLICT_TYPE
    return answer, bound, conflicted


def _e(data: Any, type_: str = "test/doc") -> Entity:
    return Entity(type=type_, data=data)


@pytest.mark.asyncio
async def test_different_fields_merge_with_no_conflict() -> None:
    _, bound, conflicted = await _merge(
        _peer(), _e({"a": 1, "b": 1}), _e({"a": 2, "b": 1}), _e({"a": 1, "b": 2}),
    )
    assert not conflicted
    assert bound is not None and bound.data == {"a": 2, "b": 2}


@pytest.mark.asyncio
async def test_both_orders_merge_to_one_version() -> None:
    """Two peers merging one pair of heads compute one version (§7.2)."""
    base, one, two = _e({"a": 1, "b": 1}), _e({"a": 2, "b": 1}), _e({"a": 1, "b": 2})
    first, _, _ = await _merge(_peer(), base, one, two)
    second, _, _ = await _merge(_peer(), base, two, one)
    assert first["result"]["data"]["version"] == second["result"]["data"]["version"]


@pytest.mark.asyncio
async def test_control_one_field_changed_two_ways_is_a_conflict() -> None:
    _, _, conflicted = await _merge(
        _peer(), _e({"a": 1}), _e({"a": 2}), _e({"a": 3}),
    )
    assert conflicted


@pytest.mark.asyncio
async def test_removal_arm_a_removed_key_is_absent_from_the_merge() -> None:
    """Local removes `a`, remote edits `b`: the merged entity has no `a`."""
    _, bound, conflicted = await _merge(
        _peer(), _e({"a": 1, "b": 1}), _e({"b": 1}), _e({"a": 1, "b": 2}),
    )
    assert not conflicted
    assert bound is not None and bound.data == {"b": 2}, bound and bound.data


@pytest.mark.asyncio
async def test_null_arm_null_is_not_absent() -> None:
    """Local binds `a` to null, remote removes `a`: not resolved."""
    _, _, conflicted = await _merge(
        _peer(), _e({"a": 1, "b": 1}), _e({"a": None, "b": 1}), _e({"b": 1}),
    )
    assert conflicted


@pytest.mark.asyncio
async def test_type_arm_a_type_change_is_a_conflict() -> None:
    _, _, conflicted = await _merge(
        _peer(), _e({"a": 1, "b": 1}), _e({"a": 2, "b": 1}, "test/other"), _e({"a": 1, "b": 2}),
    )
    assert conflicted


@pytest.mark.asyncio
async def test_data_that_is_not_a_map_gets_no_field_merge() -> None:
    _, _, conflicted = await _merge(_peer(), _e([1]), _e([2]), _e([3]))
    assert conflicted


@pytest.mark.asyncio
async def test_a_dry_run_stores_no_merged_entity() -> None:
    ctx = _peer()
    answer, _, _ = await _merge(
        ctx, _e({"a": 1, "b": 1}), _e({"a": 2, "b": 1}), _e({"a": 1, "b": 2}), dry_run=True,
    )
    assert answer["result"]["data"]["dry_run"] is True
    merged = _e({"a": 2, "b": 2}).compute_hash()
    assert ctx.emit_pathway.content_store.get(merged) is None, "a dry run stored the merged entity"
