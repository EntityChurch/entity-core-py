"""EXTENSION-REVISION 3.19's new §11.2a rows, in process.

- `REV-STALE-APPLIES-NOTHING` is
  ``test_revision_h9_h11_h12.py::TestTheTranscriptionIsConditionalAndCompareAndSwapsHead::
  test_a_three_way_merge_whose_head_moves_during_its_await``.
- `REV-FRONTIER-CALLER-404` is ``test_revision_fetch_frontier_and_since.py::TestRevFrontierCaller404``.
- The other three are here.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.trie import build_trie, collect_all_bindings
from entity_core.types.deletion_marker import deletion_marker_hash, is_deletion_marker
from entity_handlers.revision import (
    CONFLICT_TYPE,
    MERGE_RULE_PATH,
    MERGE_RULE_TYPE,
    VERSION_ENTRY_TYPE,
    _compute_prefix_hash,
    _conflict_path,
    _head_path,
    revision_handler,
    sorted_parents,
)
from tests.own_code_grants import grant_own_code
from tests.unit.test_revision_h9_h11_h12 import (
    _bind_remote_ref,
    _configure_auto_version,
    _ctx,
    _head,
    _start,
)

PREFIX = "doc/"


def _peer() -> tuple[HandlerContext, EmitPathway, Keypair]:
    keypair = Keypair.generate()
    emit = EmitPathway(ContentStore(), EntityTree(keypair.peer_id))
    grant_own_code(emit, keypair, "system/revision")
    return _ctx(emit, keypair.peer_id), emit, keypair


def _version(cs: ContentStore, bindings: dict[str, Any], parents: list[bytes]) -> bytes:
    items = sorted((p, e if isinstance(e, bytes) else cs.put(e)) for p, e in bindings.items())
    return cs.put(Entity(type=VERSION_ENTRY_TYPE, data={
        "root": build_trie(items, cs), "parents": sorted_parents(parents),
    }))


def _live(emit: EmitPathway, path: str) -> bytes | None:
    return emit.entity_tree.get(emit.entity_tree.normalize_uri(path))


class TestRevDeleteVsEditDefault:
    """`REV-DELETE-VS-EDIT-DEFAULT` (R18-3, §5.1): with no per-call value, no
    rule record and no config, a delete against an edit is decided by
    `deletion_resolution`'s default, `preserve-on-conflict`: the edit is bound
    and no conflict is written. Both sides, and with a rule record whose
    entries match nothing else. Red when the delete falls to the default
    three-way, which has no reading for a marker against an entity."""

    @staticmethod
    async def _merge(*, local_deletes: bool, rule: Entity | None = None) -> None:
        ctx, emit, _kp = _peer()
        cs = emit.content_store
        tree = emit.entity_tree
        ph = _compute_prefix_hash(ctx, PREFIX)
        base_doc = Entity(type="test/doc", data={"c": "base"})
        edit = Entity(type="test/doc", data={"c": "edited"})
        base_b: dict[str, Any] = {"p": base_doc, "keep": Entity(type="test/doc", data={"k": 0})}
        if rule is not None:
            base_b[MERGE_RULE_PATH] = rule
        base = _version(cs, base_b, [])
        deleted = _version(cs, {**base_b, "p": deletion_marker_hash()}, [base])
        edited = _version(cs, {**base_b, "p": edit}, [base])
        mine, theirs = (deleted, edited) if local_deletes else (edited, deleted)

        # The live tree as `mine` leaves it.
        for rel, h in collect_all_bindings(cs.get(mine).data["root"], "", cs):
            if not is_deletion_marker(h):
                tree.set(tree.normalize_uri(PREFIX + rel), h)
        tree.set(
            tree.normalize_uri(_head_path(ph)),
            cs.put(Entity(type="system/hash", data={"hash": mine})),
        )
        _bind_remote_ref(ctx, PREFIX, theirs)

        r = await revision_handler(
            "system/revision", "merge", {"data": {"prefix": PREFIX, "remote_version": theirs}}, ctx,
        )
        assert r["status"] == 200, r
        data = r["result"]["data"]
        assert data["status"] == "merged", data
        merged = dict(collect_all_bindings(cs.get(data["version"]).data["root"], "", cs))
        assert merged["p"] == edit.compute_hash(), "the edit is bound in the version"
        assert _live(emit, PREFIX + "p") == edit.compute_hash(), "and live"
        assert _live(emit, _conflict_path(ph, "p")) is None, "no conflict entity"

    @pytest.mark.asyncio
    async def test_local_deletes(self) -> None:
        await self._merge(local_deletes=True)

    @pytest.mark.asyncio
    async def test_remote_deletes(self) -> None:
        await self._merge(local_deletes=False)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("local_deletes", [True, False])
    async def test_a_rule_record_whose_entries_match_nothing_else(self, local_deletes: bool) -> None:
        rule = Entity(type=MERGE_RULE_TYPE, data={
            "rules": [{"pattern": "elsewhere/*", "strategy": "keep-both"}],
        })
        await self._merge(local_deletes=local_deletes, rule=rule)


class TestRevRevertRebindsDeleted:
    """`REV-REVERT-REBINDS-DELETED` (R18-5, §4.4.4): commit `p`, delete it,
    commit, revert the deletion: `p` is bound again. `conditional_bind`
    compares live values, so the deletion's marker reads as unbound. Red when
    a marker is read as a bound value (the restore reads as *"a live write:
    left alone"*)."""

    @pytest.mark.asyncio
    async def test_reverting_a_deletion_binds_the_path_again(self) -> None:
        ctx, emit, keypair = _peer()
        _configure_auto_version(emit, ctx, "proj/", "proj")
        _start(emit, keypair)
        doc = Entity(type="test/file", data={"c": "p"})
        emit.emit("proj/p.txt", doc)
        emit.delete("proj/p.txt")
        v_delete = _head(ctx, "proj/")
        assert _live(emit, "proj/p.txt") is None

        r = await revision_handler(
            "system/revision", "revert", {"data": {"prefix": "proj/", "version": v_delete}}, ctx,
        )
        assert r["status"] == 200, r
        assert r["result"]["data"]["status"] == "reverted", r
        assert _live(emit, "proj/p.txt") == doc.compute_hash()


class TestRevNestedHeads1:
    """`REV-NESTED-HEADS-1` (Am. 9, invariant (2)): auto-versioned configs at
    a prefix and at one nested under it; two merges at once, one into each,
    each binding paths the other's config versions. Both complete, each
    answering a version or `stale_local_head_retry`, and every live binding
    is in a version or was never applied. (The text's outer prefix is `/`; a
    peer-wide auto-version would version this fixture's own system writes, so
    the outer one here is `data/`. The nesting is what the row tests.)"""

    @pytest.mark.asyncio
    async def test_two_merges_into_nested_prefixes_at_once(self) -> None:
        ctx, emit, keypair = _peer()
        cs = emit.content_store
        _configure_auto_version(emit, ctx, "data/", "data")
        _configure_auto_version(emit, ctx, "data/sub/", "data-sub")
        _start(emit, keypair)
        emit.emit("data/sub/seed.txt", Entity(type="test/file", data={"c": "seed"}))
        outer_base, inner_base = _head(ctx, "data/"), _head(ctx, "data/sub/")

        outer_theirs = _version(cs, {
            "sub/seed.txt": Entity(type="test/file", data={"c": "seed"}),
            "sub/from-outer.txt": Entity(type="test/file", data={"c": "o"}),
        }, [outer_base])
        inner_theirs = _version(cs, {
            "seed.txt": Entity(type="test/file", data={"c": "seed"}),
            "from-inner.txt": Entity(type="test/file", data={"c": "i"}),
        }, [inner_base])
        _bind_remote_ref(ctx, "data/", outer_theirs)
        _bind_remote_ref(ctx, "data/sub/", inner_theirs)

        answers = await asyncio.wait_for(asyncio.gather(
            revision_handler("system/revision", "merge",
                             {"data": {"prefix": "data/", "remote_version": outer_theirs}}, ctx),
            revision_handler("system/revision", "merge",
                             {"data": {"prefix": "data/sub/", "remote_version": inner_theirs}}, ctx),
        ), timeout=10)
        for r in answers:
            assert r["status"] == 200, r
            data = r["result"]["data"]
            assert data.get("version") or data["status"] == "stale_local_head_retry", data

        for prefix in ("data/", "data/sub/"):
            head = _head(ctx, prefix)
            versioned = {
                prefix + rel for rel, h in collect_all_bindings(cs.get(head).data["root"], "", cs)
                if not is_deletion_marker(h)
            }
            tree = emit.entity_tree
            live = {
                uri.split(f"/{keypair.peer_id}/", 1)[1]
                for uri in tree.list_prefix(tree.normalize_uri(prefix))
            }
            assert live <= versioned, f"{prefix}: live bindings in no version: {live - versioned}"
        assert all(
            e.type != CONFLICT_TYPE for e in (cs.get(h) for h in cs._store) if e is not None
        )
