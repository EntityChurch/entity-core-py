"""Tests for PROPOSAL-REVISION-AUTO-VERSION-FIX (EXTENSION-REVISION v2.4→v2.5,
EXTENSION-TREE v3.8→v3.9).

Covers Groups A/B/C/E of the proposal:
  A. Config shape: auto_sync/remotes removed; merge_order default flipped;
     checkout_under_auto_version added.
  B. Multi-path operation ordering (head advance BEFORE binding application)
     in merge, checkout, cherry-pick, revert.
  C. Canonical tracked-root storage path substitution.
  E. validate_revision_config() rejects configs with auto_version: true
     whose prefix encompasses required-exclude paths without those excludes.
"""

from __future__ import annotations

import pytest

from entity_core.handlers.context import HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.tree_registry import TreeRegistry
from entity_core.types.definitions import type_system_revision_config
from entity_handlers.revision import (
    REQUIRED_EXCLUDE_PATHS,
    _compute_prefix_hash,
    _head_path,
    revision_handler,
    validate_revision_config,
)
from entity_handlers.root_tracker import TrackingConfig, _root_binding_path


# =============================================================================
# Group A — config shape
# =============================================================================


class TestRevisionConfigShape:
    def test_auto_sync_removed(self):
        fields = type_system_revision_config().data["fields"]
        assert "auto_sync" not in fields

    def test_remotes_removed(self):
        fields = type_system_revision_config().data["fields"]
        assert "remotes" not in fields

    def test_checkout_under_auto_version_present(self):
        fields = type_system_revision_config().data["fields"]
        assert "checkout_under_auto_version" in fields

    def test_merge_order_removed(self):
        """REVISION 4.0 V4: `merge_order` is removed, since no merge orders
        sides by it; a config carrying it is not refused, and it is not read."""
        fields = type_system_revision_config().data["fields"]
        assert "merge_order" not in fields


# =============================================================================
# Group B — head advance BEFORE bindings
# =============================================================================


@pytest.fixture
def content_store() -> ContentStore:
    return ContentStore()


@pytest.fixture
def entity_tree() -> EntityTree:
    return EntityTree("test-peer")


@pytest.fixture
def emit_pathway(content_store, entity_tree) -> EmitPathway:
    return EmitPathway(content_store, entity_tree)


@pytest.fixture
def tree_registry(entity_tree, content_store) -> TreeRegistry:
    return TreeRegistry(entity_tree, content_store)


@pytest.fixture
def handler_context(emit_pathway, tree_registry) -> HandlerContext:
    permissive = {
        "grants": [
            {
                "handlers": {"include": ["*"]},
                "resources": {"include": ["*"]},
                "operations": {"include": ["*"]},
            }
        ]
    }
    return HandlerContext(
        local_peer_id="test-peer",
        remote_peer_id="remote-peer",
        handler_grant=permissive,
        caller_capability=permissive,
        serve_bound_for=lambda _p: permissive,
        emit_pathway=emit_pathway,
        tree_registry=tree_registry,
        handler_pattern="system/revision",
    )


async def _commit(ctx, prefix=""):
    res = await revision_handler(
        "system/revision", "commit", {"data": {"prefix": prefix}}, ctx,
    )
    assert res["status"] == 200
    return res["result"]["data"]["version"]


def _assert_one_act_order(recorder: list[str], data_path: str) -> None:
    """H-11 items 2-3: `applying` is written before the binding and head is
    advanced after it. (The LAST head write: these rows version the universal
    prefix with no excludes, so the version trie carries the head path itself
    and a diff can rewrite it mid-apply — the fixture's artifact, not the
    operation's head advance.)"""
    applying_idx = next(
        i for i, u in enumerate(recorder) if "system/revision/" in u and u.endswith("/applying")
    )
    data_idx = next(i for i, u in enumerate(recorder) if data_path in u)
    last_head = max(
        i for i, u in enumerate(recorder) if "system/revision/" in u and u.endswith("/head")
    )
    assert applying_idx < data_idx, "the apply is recorded before its first binding"
    assert data_idx < last_head, "head advances after the last binding"


class TestOrderingHooks:
    """The structural rule, both halves.

    **checkout** keeps §6A's *head before bindings*: it is carried outside
    H-11 (§3e.3 *"Not in H-11"*), so its order is unchanged.

    **merge, cherry-pick and revert** are H-11 (EXTENSION-REVISION 3.17,
    `PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-
    ITS-PREFIX` §3e.3 item 2): *"Head, and the active branch, advance once,
    after the last binding lands"*, and the version being applied is recorded
    at `system/revision/{H}/applying` before the first binding. These three
    rows asserted the old order until H-11 — the order that minted
    intermediates binding the unapplied paths to the deletion marker.

    Verified by an emit-path hook that records the sequence of writes.
    """

    @pytest.fixture
    def recorder(self, emit_pathway):
        events: list[str] = []

        class _Recorder:
            def on_change_sync(self, event):
                events.append(event.uri)

        emit_pathway._add_internal_hook(_Recorder())
        return events

    @pytest.mark.asyncio
    async def test_merge_fast_forward_head_after_bindings(
        self, handler_context, emit_pathway, recorder,
    ):
        # Peer A has no commits. Peer B has one commit with a file.
        # Simulate by crafting a version on peer A with one file, then
        # resetting head and merging back.
        entity = Entity(type="test/file", data={"content": "v1"})
        emit_pathway.emit("data/f.txt", entity)
        source_hash = await _commit(handler_context, "")
        # Kept under a tag, so the version stays in the prefix's history once
        # head is cleared (core -L Amendment 3 item 4).
        tagged = await revision_handler(
            "system/revision", "tag", {"data": {"prefix": "", "name": "keep"}},
            handler_context,
        )
        assert tagged["status"] == 200

        # Clear HEAD to simulate "no local commits" fast-forward path.
        head_uri = emit_pathway.entity_tree.normalize_uri(
            _head_path(_compute_prefix_hash(handler_context, ""))
        )
        emit_pathway.entity_tree.remove(head_uri)
        # Clear data too so the fast-forward actually applies bindings.
        emit_pathway.entity_tree.remove(
            emit_pathway.entity_tree.normalize_uri("data/f.txt")
        )

        recorder.clear()
        res = await revision_handler(
            "system/revision", "merge",
            {"data": {"prefix": "", "remote_version": source_hash}},
            handler_context,
        )
        assert res["status"] == 200
        _assert_one_act_order(recorder, "/data/f.txt")

    @pytest.mark.asyncio
    async def test_checkout_head_before_bindings(
        self, handler_context, emit_pathway, recorder,
    ):
        # Create two versions with different file contents.
        emit_pathway.emit("data/f.txt", Entity(type="test/file", data={"c": "a"}))
        v1 = await _commit(handler_context, "")
        emit_pathway.emit("data/f.txt", Entity(type="test/file", data={"c": "b"}))
        v2 = await _commit(handler_context, "")
        assert v1 != v2

        recorder.clear()
        res = await revision_handler(
            "system/revision", "checkout",
            {"data": {"prefix": "", "version": v1}}, handler_context,
        )
        assert res["status"] == 200

        head_idx = next(
            i for i, u in enumerate(recorder) if "system/revision/" in u and "/head" in u
        )
        data_idx = next(
            (i for i, u in enumerate(recorder) if "/data/f.txt" in u), None
        )
        if data_idx is not None:
            assert head_idx < data_idx

    @pytest.mark.asyncio
    async def test_cherry_pick_head_after_bindings(
        self, handler_context, emit_pathway, recorder,
    ):
        # Versioned under `data/`, not the universal prefix: under REVISION 4.0
        # a pick decides every path both sides changed (§4.4.16), and the
        # universal prefix's versions carry this prefix's own head pointer,
        # which the version being picked and the head changed two ways
        # (`undecided`). 3.21's merge picked through it.
        emit_pathway.emit("data/a.txt", Entity(type="test/file", data={"c": "a"}))
        await _commit(handler_context, "data/")
        emit_pathway.emit("data/b.txt", Entity(type="test/file", data={"c": "b"}))
        v2 = await _commit(handler_context, "data/")

        # Remove b.txt and cherry-pick it back.
        emit_pathway.entity_tree.remove(
            emit_pathway.entity_tree.normalize_uri("data/b.txt")
        )
        await _commit(handler_context, "data/")

        recorder.clear()
        res = await revision_handler(
            "system/revision", "cherry-pick",
            {"data": {"prefix": "data/", "version": v2}}, handler_context,
        )
        assert res["status"] == 200
        assert res["result"]["data"]["status"] == "cherry_picked", res
        _assert_one_act_order(recorder, "/data/b.txt")

    @pytest.mark.asyncio
    async def test_revert_head_after_bindings(
        self, handler_context, emit_pathway, recorder,
    ):
        emit_pathway.emit("data/a.txt", Entity(type="test/file", data={"c": "a"}))
        await _commit(handler_context, "")
        emit_pathway.emit("data/a.txt", Entity(type="test/file", data={"c": "b"}))
        v2 = await _commit(handler_context, "")

        recorder.clear()
        res = await revision_handler(
            "system/revision", "revert",
            {"data": {"prefix": "", "version": v2}}, handler_context,
        )
        assert res["status"] == 200
        _assert_one_act_order(recorder, "/data/a.txt")


# =============================================================================
# Group C — tracked-root storage path canonicalization
# =============================================================================


class TestTrackedRootPath:
    """H-5 rule 3: a tracked root is keyed by its ABSOLUTE prefix."""

    def test_universal_tree_prefix(self):
        assert _root_binding_path("/", "self") == "system/tree/root"

    def test_peer_relative_subtree(self):
        assert _root_binding_path("project/", "self") == "system/tree/root/self/project"

    def test_nested_subtree(self):
        assert (
            _root_binding_path("project/src/", "self")
            == "system/tree/root/self/project/src"
        )

    def test_peer_qualified(self):
        assert _root_binding_path("/alice/data/", "self") == "system/tree/root/alice/data"

    def test_tracking_config_accepts_slash(self):
        config = TrackingConfig.from_dict({"prefix": "/", "enabled": True})
        assert config.prefix == "/"

    def test_tracking_config_rejects_empty_string(self):
        with pytest.raises(ValueError):
            TrackingConfig.from_dict({"prefix": "", "enabled": True})

    def test_tracking_config_rejects_missing_trailing_slash(self):
        with pytest.raises(ValueError):
            TrackingConfig.from_dict({"prefix": "project", "enabled": True})


# =============================================================================
# Group E — config-time validation
# =============================================================================


class TestCommitDedup:
    @pytest.mark.asyncio
    async def test_noop_commit_returns_current_head(self, handler_context, emit_pathway):
        # Use a specific prefix so bindings don't pick up the
        # system/revision/head/... writes from the prior commit.
        emit_pathway.emit("data/a.txt", Entity(type="test/file", data={"c": "a"}))
        first = await _commit(handler_context, "data/")

        # No tree changes between commits; second commit must return
        # the current head without creating a new entry.
        second = await _commit(handler_context, "data/")

        assert second == first, "no-op commit should return current head"

    @pytest.mark.asyncio
    async def test_real_change_creates_new_version(self, handler_context, emit_pathway):
        emit_pathway.emit("data/a.txt", Entity(type="test/file", data={"c": "a"}))
        first = await _commit(handler_context, "data/")

        emit_pathway.emit("data/b.txt", Entity(type="test/file", data={"c": "b"}))
        second = await _commit(handler_context, "data/")

        assert second != first


def _validate(config_data: dict) -> list[str]:
    # T8 row 8: a prefix is judged in the local peer's frame, so the validator
    # takes the local peer id. These rows use the root and unqualified
    # spellings, whose verdict does not depend on which peer is local.
    return validate_revision_config(config_data, "test-peer")


class TestValidateRevisionConfig:
    def test_auto_version_off_skips_validation(self):
        assert _validate({"prefix": "/", "auto_version": False}) == []

    def test_universal_tree_requires_excludes(self):
        errors = _validate({
            "prefix": "/", "auto_version": True,
        })
        assert errors
        # The single error mentions all required paths.
        joined = errors[0]
        for req in REQUIRED_EXCLUDE_PATHS:
            assert req.rstrip("/") in joined

    def test_universal_tree_with_system_shorthand_is_refused(self):
        """H-6: under `/` the subject is `{local}/system/…`, so `system/*`
        covers nothing (REV-REQEXCL-UNIVERSAL)."""
        errors = _validate({
            "prefix": "/",
            "auto_version": True,
            "exclude": ["system/*"],
        })
        assert errors

    def test_universal_tree_with_the_local_shorthand(self):
        errors = _validate({
            "prefix": "/",
            "auto_version": True,
            "exclude": ["test-peer/system/*"],
        })
        assert errors == []

    def test_universal_tree_with_explicit_excludes(self):
        errors = _validate({
            "prefix": "/",
            "auto_version": True,
            "exclude": [
                "test-peer/system/revision/*",
                "test-peer/system/tree/root/*",
                "test-peer/system/tree/tracking-config/*",
                "test-peer/system/history/*",
                "test-peer/system/clock/*",
            ],
        })
        assert errors == []

    def test_universal_tree_missing_one_exclude(self):
        errors = _validate({
            "prefix": "/",
            "auto_version": True,
            "exclude": [
                "test-peer/system/revision/*",
                "test-peer/system/tree/tracking-config/*",
                "test-peer/system/history/*",
                "test-peer/system/clock/*",
                # omit the tree/root subtree
            ],
        })
        assert errors
        assert "test-peer/system/tree/root/*" in errors[0]

    def test_application_prefix_doesnt_need_system_excludes(self):
        # A tracked prefix distinct from system/** is self-excluding.
        errors = _validate({
            "prefix": "project/",
            "auto_version": True,
        })
        assert errors == []

    def test_invalid_prefix_reported(self):
        errors = _validate({
            "prefix": "project",  # missing trailing slash
            "auto_version": True,
        })
        assert errors
        assert "prefix" in errors[0]
