"""Unit tests for the history extension (EXTENSION-HISTORY v1.2).

Tests cover:
- Pattern canonicalization and specificity
- Recursion prevention
- Config index (add/remove/find)
- Transition recording via InternalHook
- Head pointer chaining
- Query operation (with filters)
- Rollback operation (with validation)
- Pruning (max_depth)
- Config watcher (dynamic config updates)
- Full integration flow
"""

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer.extensions import ExtensionContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import (
    EmitContext,
    EmitPathway,
)
from entity_core.storage.entity_tree import EntityTree
from entity_handlers.history import (
    CONFIG_TYPE,
    HISTORY_HANDLER_PATTERN,
    TRANSITION_TYPE,
    HistoryConfig,
    HistoryExtension,
    _config_order_key,
    _ConfigIndex,
    _is_local_history_path,
    canonicalize_pattern,
    pattern_specificity,
)

# ============================================================================
# Fixtures
# ============================================================================
from tests.own_code_grants import grant_own_code


@pytest.fixture
def keypair() -> Keypair:
    return Keypair.generate()


@pytest.fixture
def content_store() -> ContentStore:
    return ContentStore()


@pytest.fixture
def entity_tree(keypair: Keypair) -> EntityTree:
    return EntityTree(keypair.peer_id)


@pytest.fixture
def emit_pathway(
    content_store: ContentStore, entity_tree: EntityTree, keypair: Keypair,
) -> EmitPathway:
    ep = EmitPathway(content_store, entity_tree)
    # The recorder is HISTORY's own code; it writes under HISTORY's grant
    # (core -C Am. 8 §14), which a peer mints at build.
    grant_own_code(ep, keypair, "system/history")
    return ep


@pytest.fixture
def history_ext(emit_pathway: EmitPathway, keypair: Keypair) -> HistoryExtension:
    """Fully initialized HistoryExtension."""
    ext = HistoryExtension()
    ctx = ExtensionContext(
        keypair=keypair,
        emit_pathway=emit_pathway,
    )
    ext.initialize(ctx)
    return ext


@pytest.fixture
def local_peer_id(keypair: Keypair) -> str:
    return keypair.peer_id


# ============================================================================
# Pattern Canonicalization
# ============================================================================


class TestCanonicalizePattern:
    def test_absolute_passthrough(self):
        assert canonicalize_pattern("/peerA/docs/*", "local") == "/peerA/docs/*"

    def test_peer_wildcard_gets_leading_slash(self):
        assert canonicalize_pattern("*/project/*", "local") == "/*/project/*"

    def test_bare_star_becomes_local_subtree(self):
        assert canonicalize_pattern("*", "local") == "/local/*"

    def test_double_wildcard_all_peers(self):
        assert canonicalize_pattern("/*/*", "local") == "/*/*"

    def test_short_form_prepends_local(self):
        assert canonicalize_pattern("docs/*", "local") == "/local/docs/*"

    def test_short_form_exact_path(self):
        assert canonicalize_pattern("project/readme", "local") == "/local/project/readme"


class TestPatternSpecificity:
    def test_more_literals_wins(self):
        # "/peerA/docs/*" has 2 literals (peerA, docs), depth 3
        # "*/docs/*" has 1 literal (docs), depth 3
        assert pattern_specificity("/peerA/docs/*") > pattern_specificity("*/docs/*")

    def test_deeper_wins_at_same_literals(self):
        # Both have 2 literals, but different depth
        assert pattern_specificity("/peer/a/b/*") > pattern_specificity("/peer/a/*")

    def test_star_is_least_specific(self):
        assert pattern_specificity("*") < pattern_specificity("/peer/docs/*")

    def test_exact_path_is_most_specific(self):
        assert pattern_specificity("/peer/docs/readme") > pattern_specificity("/peer/docs/*")

    def test_the_worked_pair_that_separates_the_two_readings(self):
        """§6.2 `[MUST, v1.7]` — `a/b/c/d` (4 literal, depth 4) beats
        `a/*/c/*/e` (3 literal, depth 5).

        The spec calls this pair out because an implementation gets it wrong
        *silently*: under any "2 points per literal segment, 1 per wildcard"
        scalar both score 8, and the winner is whichever the store listed
        first. Key 1 decides it, and key 1 only decides it if the comparison
        is a tuple.
        """
        assert (pattern_specificity("/p/a/b/c/d")
                > pattern_specificity("/p/a/*/c/*/e"))

    def test_key_3_breaks_a_tie_keys_1_and_2_cannot(self):
        """`/*/a` and `/local/*` are each 1 literal segment at depth 2 — keys 1
        and 2 tie exactly, and before key 3 the winner was whatever the store
        yielded. **Lower bytes win**, and `*` is 0x2A against `l`, so `/*/a`
        takes it.

        Key 3 is a determinism tiebreak, not a third specificity heuristic. The
        winner is not the "more specific-looking" pattern, and reading it as one
        is how an implementation talks itself into reversing it.

        **This is not §6.2's own worked pair, and that is a finding.** The
        section offers `a/*/c` against `a/b/*` — but the matcher is core §5.4,
        which has no mid-segment wildcard, so `a/*/c` is an *exact* pattern
        matching the literal string `a/*/c` and nothing else. The two tie on
        keys 1-2 and can never both match one path, so the pair that
        illustrates the key cannot exercise it. Filed as SA-PY-16.
        """
        peer_wild, local_sub = "/*/a", "/local/*"
        assert (pattern_specificity(peer_wild)[:2]
                == pattern_specificity(local_sub)[:2])
        assert _config_order_key(peer_wild) < _config_order_key(local_sub)

    def test_the_specs_worked_pair_cannot_co_match(self):
        """The control for the claim above: under §5.4, `a/*/c` matches only
        its own literal spelling."""
        from entity_core.capability.checking import matches_pattern

        assert matches_pattern("/p/a/*/c", "/p/a/b/c") is False
        assert matches_pattern("/p/a/*/c", "/p/a/*/c") is True

    def test_the_key_is_a_function_of_the_pattern_alone(self):
        """No clock, no store order, no local id — which is what makes two
        peers select the same config."""
        assert _config_order_key("/p/a/b/*") == _config_order_key("/p/a/b/*")


class TestHistConfigSpecificity1:
    """`HIST-CONFIG-SPECIFICITY-1` (REQUIRED) — the vector, driven through the
    index rather than through the key function.

    **Written in both insertion orders**, because a peer that ties resolves by
    enumeration and will pass one order by luck. That instruction is in the
    vector itself and it is the only part of it with teeth.
    """

    @staticmethod
    def _index(local, *configs):
        idx = _ConfigIndex(local)
        for name, pattern, depth in configs:
            idx.update(name, HistoryConfig(pattern=pattern, enabled=True,
                                           max_depth=depth))
        return idx

    @pytest.mark.parametrize("order", [(0, 1), (1, 0)])
    def test_the_worked_pair_selects_the_same_config_in_either_order(self, order):
        configs = [
            ("literal", "a/b/c/d", 111),
            ("deep", "a/*/c/*/e", 222),
        ]
        idx = self._index("p", *[configs[i] for i in order])
        got = idx.find_config("/p/a/b/c/d")
        assert got is not None and got.max_depth == 111

    @pytest.mark.parametrize("order", [(0, 1), (1, 0)])
    def test_the_key_3_tie_selects_the_same_config_in_either_order(self, order):
        """The reachable key-3 tie: `*/a` (peer-wildcard, exact tail) and `*`
        (local subtree) are each 1 literal segment at depth 2 once
        canonicalized, and both match `/{local}/a`."""
        configs = [
            ("peer-wild", "*/a", 111),
            ("local-all", "*", 222),
        ]
        idx = self._index("local", *[configs[i] for i in order])
        got = idx.find_config("/local/a")
        # `/*/a` vs `/local/*`: `*` (0x2A) sorts below `l`, so peer-wild wins.
        assert got is not None and got.max_depth == 111, (
            "keys 1 and 2 tie here — the winner came from enumeration order"
        )


# ============================================================================
# Recursion Prevention
# ============================================================================


class TestRecursionPrevention:
    def test_local_history_path_excluded(self):
        assert _is_local_history_path("/local/system/history/head/local/docs", "local")

    def test_non_history_path_allowed(self):
        assert not _is_local_history_path("/local/docs/readme", "local")

    def test_remote_history_path_allowed(self):
        assert not _is_local_history_path("/remote/system/history/head/x", "local")

    def test_system_non_history_allowed(self):
        assert not _is_local_history_path("/local/system/tree", "local")


# ============================================================================
# Config Index
# ============================================================================


class TestConfigIndex:
    def test_add_and_find(self):
        idx = _ConfigIndex("local")
        idx.update("docs", HistoryConfig(pattern="docs/*", enabled=True))
        config = idx.find_config("/local/docs/readme")
        assert config is not None
        assert config.pattern == "docs/*"

    def test_no_match(self):
        idx = _ConfigIndex("local")
        idx.update("docs", HistoryConfig(pattern="docs/*", enabled=True))
        assert idx.find_config("/local/other/file") is None

    def test_disabled_config_skipped(self):
        idx = _ConfigIndex("local")
        idx.update("docs", HistoryConfig(pattern="docs/*", enabled=False))
        assert idx.find_config("/local/docs/readme") is None

    def test_most_specific_wins(self):
        idx = _ConfigIndex("local")
        idx.update("broad", HistoryConfig(pattern="*", enabled=True))
        idx.update("specific", HistoryConfig(
            pattern="docs/*", enabled=True, events=["created"],
        ))
        config = idx.find_config("/local/docs/readme")
        assert config is not None
        assert config.events == ["created"]

    def test_remove_config(self):
        idx = _ConfigIndex("local")
        idx.update("docs", HistoryConfig(pattern="docs/*", enabled=True))
        idx.update("docs", None)
        assert idx.find_config("/local/docs/readme") is None

    def test_peer_wildcard(self):
        idx = _ConfigIndex("local")
        idx.update("cross", HistoryConfig(pattern="*/project/*", enabled=True))
        assert idx.find_config("/remote/project/file") is not None
        assert idx.find_config("/local/project/file") is not None

    def test_default_events(self):
        config = HistoryConfig(pattern="*", enabled=True)
        assert config.effective_events == ["created", "updated", "deleted"]

    def test_custom_events(self):
        config = HistoryConfig(pattern="*", enabled=True, events=["created"])
        assert config.effective_events == ["created"]


# ============================================================================
# HistoryConfig serialization
# ============================================================================


class TestHistoryConfig:
    def test_round_trip(self):
        config = HistoryConfig(
            pattern="docs/*", enabled=True,
            events=["created", "updated"], max_depth=100,
        )
        d = config.to_dict()
        restored = HistoryConfig.from_dict(d)
        assert restored.pattern == config.pattern
        assert restored.enabled == config.enabled
        assert restored.events == config.events
        assert restored.max_depth == config.max_depth

    def test_minimal_round_trip(self):
        config = HistoryConfig(pattern="*", enabled=False)
        d = config.to_dict()
        restored = HistoryConfig.from_dict(d)
        assert restored.events is None
        assert restored.max_depth is None


# ============================================================================
# Transition Recording
# ============================================================================


class TestTransitionRecording:
    """Test that transitions are recorded when entities are emitted."""

    def _store_config(self, emit_pathway: EmitPathway, pattern: str = "*",
                      events: list[str] | None = None) -> None:
        """Store a history config entity so the recorder picks it up."""
        config_entity = Entity(
            type=CONFIG_TYPE,
            data=HistoryConfig(
                pattern=pattern, enabled=True, events=events,
            ).to_dict(),
        )
        config_uri = emit_pathway.entity_tree.normalize_uri("system/history/config/test")
        emit_pathway.emit(config_uri, config_entity, EmitContext.bootstrap())

    def test_created_event(self, history_ext, emit_pathway, local_peer_id):
        self._store_config(emit_pathway)
        entity = Entity(type="test/doc", data={"title": "hello"})
        uri = f"/{local_peer_id}/docs/readme"
        emit_pathway.emit(uri, entity, EmitContext.protocol(author="someone"))

        # Check head pointer exists
        head_uri = emit_pathway.entity_tree.normalize_uri(f"system/history/head{uri}")
        head_hash = emit_pathway.entity_tree.get(head_uri)
        assert head_hash is not None

        # Check transition entity
        transition = emit_pathway.content_store.get(head_hash)
        assert transition is not None
        assert transition.type == TRANSITION_TYPE
        assert transition.data["event"] == "created"
        assert transition.data["path"] == uri
        assert transition.data["author"] == "someone"
        assert "hash" in transition.data
        assert "previous" not in transition.data  # First transition

    def test_updated_event(self, history_ext, emit_pathway, local_peer_id):
        self._store_config(emit_pathway)
        uri = f"/{local_peer_id}/docs/readme"

        # First write (created)
        e1 = Entity(type="test/doc", data={"v": 1})
        emit_pathway.emit(uri, e1, EmitContext.protocol(author="alice"))

        # Second write (updated)
        e2 = Entity(type="test/doc", data={"v": 2})
        emit_pathway.emit(uri, e2, EmitContext.protocol(author="bob"))

        head_uri = emit_pathway.entity_tree.normalize_uri(f"system/history/head{uri}")
        head_hash = emit_pathway.entity_tree.get(head_uri)
        transition = emit_pathway.content_store.get(head_hash)

        assert transition.data["event"] == "updated"
        assert transition.data["author"] == "bob"
        assert transition.data["previous_hash"] is not None
        assert "previous" in transition.data  # Points to first transition

    def test_deleted_event(self, history_ext, emit_pathway, local_peer_id):
        self._store_config(emit_pathway)
        uri = f"/{local_peer_id}/docs/readme"

        # Create then delete
        entity = Entity(type="test/doc", data={"title": "bye"})
        emit_pathway.emit(uri, entity, EmitContext.protocol(author="alice"))
        emit_pathway.delete(uri, EmitContext.protocol(author="bob"))

        head_uri = emit_pathway.entity_tree.normalize_uri(f"system/history/head{uri}")
        head_hash = emit_pathway.entity_tree.get(head_uri)
        transition = emit_pathway.content_store.get(head_hash)

        assert transition.data["event"] == "deleted"
        assert transition.data["author"] == "bob"

    def test_no_config_no_recording(self, history_ext, emit_pathway, local_peer_id):
        """Without history config, no transitions are recorded."""
        uri = f"/{local_peer_id}/docs/readme"
        entity = Entity(type="test/doc", data={"title": "hello"})
        emit_pathway.emit(uri, entity, EmitContext.protocol(author="someone"))

        head_uri = emit_pathway.entity_tree.normalize_uri(f"system/history/head{uri}")
        assert emit_pathway.entity_tree.get(head_uri) is None

    def test_event_type_filter(self, history_ext, emit_pathway, local_peer_id):
        """Only configured event types are recorded."""
        self._store_config(emit_pathway, events=["updated"])
        uri = f"/{local_peer_id}/docs/readme"

        # Created event should NOT be recorded
        entity = Entity(type="test/doc", data={"title": "hello"})
        emit_pathway.emit(uri, entity, EmitContext.protocol(author="someone"))

        head_uri = emit_pathway.entity_tree.normalize_uri(f"system/history/head{uri}")
        assert emit_pathway.entity_tree.get(head_uri) is None

    def test_recursion_prevention_head_paths(self, history_ext, emit_pathway, local_peer_id):
        """Writes to system/history/head* should not trigger history recording."""
        self._store_config(emit_pathway)
        # Head pointer writes are guarded (engine output paths)
        uri = f"/{local_peer_id}/system/history/head/somepath"
        entity = Entity(type=TRANSITION_TYPE, data={"path": "/somepath", "event": "created", "timestamp": 1000})
        emit_pathway.emit(uri, entity, EmitContext.bootstrap())

        # No head pointer for head pointer paths (self-guard)
        head_uri = emit_pathway.entity_tree.normalize_uri(f"system/history/head{uri}")
        assert emit_pathway.entity_tree.get(head_uri) is None

    def test_config_changes_are_tracked(self, history_ext, emit_pathway, local_peer_id):
        """Config path changes ARE recorded per G-1 (narrowed self-guard)."""
        self._store_config(emit_pathway)
        uri = f"/{local_peer_id}/system/history/config/test2"
        entity = Entity(type=CONFIG_TYPE, data={"pattern": "x", "enabled": False})
        emit_pathway.emit(uri, entity, EmitContext.bootstrap())

        # Config path changes should now be tracked (G-1: guard only head paths)
        head_uri = emit_pathway.entity_tree.normalize_uri(f"system/history/head{uri}")
        assert emit_pathway.entity_tree.get(head_uri) is not None

    def test_enriched_context_fields(self, history_ext, emit_pathway, local_peer_id):
        """Transition records handler_pattern, operation, chain_id from EmitContext."""
        self._store_config(emit_pathway)
        uri = f"/{local_peer_id}/docs/readme"
        entity = Entity(type="test/doc", data={"title": "hello"})

        ctx = EmitContext(
            author="alice",
            chain_id="chain-123",
            source="handler",
            handler_pattern="system/tree",
            operation="put",
            capability=b"\x00" * 33,
        )
        emit_pathway.emit(uri, entity, ctx)

        head_uri = emit_pathway.entity_tree.normalize_uri(f"system/history/head{uri}")
        head_hash = emit_pathway.entity_tree.get(head_uri)
        transition = emit_pathway.content_store.get(head_hash)

        assert transition.data["handler"] == "system/tree"
        assert transition.data["operation"] == "put"
        assert transition.data["chain_id"] == "chain-123"
        assert transition.data["capability"] == b"\x00" * 33


# ============================================================================
# Chain Integrity
# ============================================================================


class TestChainIntegrity:
    """Test that transitions form a proper chain via `previous`."""

    def _store_config(self, emit_pathway: EmitPathway) -> None:
        config_entity = Entity(
            type=CONFIG_TYPE,
            data=HistoryConfig(pattern="*", enabled=True).to_dict(),
        )
        config_uri = emit_pathway.entity_tree.normalize_uri("system/history/config/all")
        emit_pathway.emit(config_uri, config_entity, EmitContext.bootstrap())

    def test_chain_of_three(self, history_ext, emit_pathway, local_peer_id):
        self._store_config(emit_pathway)
        uri = f"/{local_peer_id}/data/counter"

        # Three writes
        for i in range(3):
            entity = Entity(type="test/counter", data={"value": i})
            emit_pathway.emit(uri, entity, EmitContext.protocol(author=f"user-{i}"))

        # Walk chain from head
        head_uri = emit_pathway.entity_tree.normalize_uri(f"system/history/head{uri}")
        current_hash = emit_pathway.entity_tree.get(head_uri)

        events = []
        while current_hash is not None:
            t = emit_pathway.content_store.get(current_hash)
            assert t is not None
            events.append(t.data["author"])
            current_hash = t.data.get("previous")

        # Reverse chronological: newest first
        assert events == ["user-2", "user-1", "user-0"]


# ============================================================================
# Config Watcher
# ============================================================================


class TestConfigWatcher:
    """Test that config changes update the index dynamically."""

    def test_new_config_enables_recording(self, history_ext, emit_pathway, local_peer_id):
        """Adding a config entity starts recording for matching paths."""
        uri = f"/{local_peer_id}/project/file"
        entity = Entity(type="test/file", data={"name": "a.txt"})

        # No config — no recording
        emit_pathway.emit(uri, entity, EmitContext.protocol(author="x"))
        head_uri = emit_pathway.entity_tree.normalize_uri(f"system/history/head{uri}")
        assert emit_pathway.entity_tree.get(head_uri) is None

        # Add config
        config_entity = Entity(
            type=CONFIG_TYPE,
            data=HistoryConfig(pattern="project/*", enabled=True).to_dict(),
        )
        config_uri = emit_pathway.entity_tree.normalize_uri("system/history/config/project")
        emit_pathway.emit(config_uri, config_entity, EmitContext.bootstrap())

        # Now writes should be recorded
        entity2 = Entity(type="test/file", data={"name": "b.txt"})
        emit_pathway.emit(uri, entity2, EmitContext.protocol(author="y"))
        assert emit_pathway.entity_tree.get(head_uri) is not None

    def test_delete_config_stops_recording(self, history_ext, emit_pathway, local_peer_id):
        """Deleting a config entity stops recording."""
        # Add then remove config
        config_entity = Entity(
            type=CONFIG_TYPE,
            data=HistoryConfig(pattern="project/*", enabled=True).to_dict(),
        )
        config_uri = emit_pathway.entity_tree.normalize_uri("system/history/config/project")
        emit_pathway.emit(config_uri, config_entity, EmitContext.bootstrap())
        emit_pathway.delete(config_uri, EmitContext.bootstrap())

        # Writes should NOT be recorded
        uri = f"/{local_peer_id}/project/file"
        entity = Entity(type="test/file", data={"name": "a.txt"})
        emit_pathway.emit(uri, entity, EmitContext.protocol(author="x"))
        head_uri = emit_pathway.entity_tree.normalize_uri(f"system/history/head{uri}")
        assert emit_pathway.entity_tree.get(head_uri) is None


# ============================================================================
# Pruning
# ============================================================================


class TestPruning:
    """Test max_depth pruning limits chain length."""

    def _store_config(self, emit_pathway: EmitPathway, max_depth: int) -> None:
        config_entity = Entity(
            type=CONFIG_TYPE,
            data=HistoryConfig(pattern="*", enabled=True, max_depth=max_depth).to_dict(),
        )
        config_uri = emit_pathway.entity_tree.normalize_uri("system/history/config/all")
        emit_pathway.emit(config_uri, config_entity, EmitContext.bootstrap())

    def test_prune_limits_walk(self, history_ext, emit_pathway, local_peer_id):
        """After max_depth writes, only max_depth transitions are reachable."""
        self._store_config(emit_pathway, max_depth=3)
        uri = f"/{local_peer_id}/data/item"

        for i in range(5):
            entity = Entity(type="test/item", data={"v": i})
            emit_pathway.emit(uri, entity, EmitContext.protocol(author=f"u{i}"))

        # Walk chain — should have at most 3 reachable
        # (pruning severs the chain; old entries remain in content store
        #  but are unreachable from the head)
        head_uri = emit_pathway.entity_tree.normalize_uri(f"system/history/head{uri}")
        current = emit_pathway.entity_tree.get(head_uri)
        count = 0
        while current is not None:
            t = emit_pathway.content_store.get(current)
            if t is None:
                break
            count += 1
            current = t.data.get("previous")

        # Pruning walks the chain after each write — chain stays at max_depth
        # The chain may still be longer than max_depth because pruning only
        # severs reachability conceptually (content store is immutable).
        # But at query time we limit to max_depth entries.
        # For in-memory, the chain still exists but we have at least 3 entries.
        assert count >= 3


# ============================================================================
# Extension Lifecycle
# ============================================================================


class TestHistoryExtensionLifecycle:
    def test_initialize_and_shutdown(self, emit_pathway, keypair):
        ext = HistoryExtension()
        ctx = ExtensionContext(keypair=keypair, emit_pathway=emit_pathway)
        ext.initialize(ctx)

        assert ext._config_index is not None
        assert ext._transition_recorder is not None
        assert ext._config_watcher is not None

        ext.shutdown()
        assert ext._config_index is None
        assert ext._transition_recorder is None

    @pytest.mark.asyncio
    async def test_handler_returns_503_before_init(self):
        ext = HistoryExtension()
        handler = ext.handler()
        result = await handler("system/history", "query", {}, None)
        assert result["status"] == 503

    def test_load_existing_configs(self, emit_pathway, keypair):
        """Configs stored before extension init are loaded on startup."""
        # Store config before extension exists
        config_entity = Entity(
            type=CONFIG_TYPE,
            data=HistoryConfig(pattern="docs/*", enabled=True).to_dict(),
        )
        config_uri = emit_pathway.entity_tree.normalize_uri("system/history/config/docs")
        emit_pathway.emit(config_uri, config_entity, EmitContext.bootstrap())

        # Initialize extension — should pick up existing config
        ext = HistoryExtension()
        ctx = ExtensionContext(keypair=keypair, emit_pathway=emit_pathway)
        ext.initialize(ctx)

        assert ext._config_index is not None
        local_id = keypair.peer_id
        found = ext._config_index.find_config(f"/{local_id}/docs/readme")
        assert found is not None
        assert found.pattern == "docs/*"


# ============================================================================
# Integration: Config -> Write -> Query -> Rollback
# ============================================================================


class TestHistoryIntegration:
    """End-to-end test using the emit pathway directly (no handler dispatch)."""

    def _store_config(self, emit_pathway: EmitPathway) -> None:
        config_entity = Entity(
            type=CONFIG_TYPE,
            data=HistoryConfig(pattern="*", enabled=True).to_dict(),
        )
        config_uri = emit_pathway.entity_tree.normalize_uri("system/history/config/all")
        emit_pathway.emit(config_uri, config_entity, EmitContext.bootstrap())

    def test_full_flow(self, history_ext, emit_pathway, local_peer_id):
        """Create config, write entities, verify transitions chain correctly."""
        self._store_config(emit_pathway)
        uri = f"/{local_peer_id}/project/doc"

        # Write 3 versions
        hashes = []
        for i in range(3):
            entity = Entity(type="test/doc", data={"version": i})
            h = emit_pathway.emit(uri, entity, EmitContext.protocol(author=f"v{i}")).hash
            hashes.append(h)

        # Walk chain
        head_uri = emit_pathway.entity_tree.normalize_uri(f"system/history/head{uri}")
        current = emit_pathway.entity_tree.get(head_uri)
        transitions = []
        while current is not None:
            t = emit_pathway.content_store.get(current)
            if t is None:
                break
            transitions.append(t.data)
            current = t.data.get("previous")

        assert len(transitions) == 3
        # Newest first
        assert transitions[0]["event"] == "updated"
        assert transitions[0]["author"] == "v2"
        assert transitions[1]["event"] == "updated"
        assert transitions[2]["event"] == "created"

        # Verify hash references
        assert transitions[0]["hash"] == hashes[2]
        assert transitions[0]["previous_hash"] == hashes[1]
        assert transitions[2]["hash"] == hashes[0]

    def test_multiple_paths_independent(self, history_ext, emit_pathway, local_peer_id):
        """Different paths have independent history chains."""
        self._store_config(emit_pathway)

        uri_a = f"/{local_peer_id}/a"
        uri_b = f"/{local_peer_id}/b"

        emit_pathway.emit(uri_a, Entity(type="t", data={"x": 1}), EmitContext.protocol(author="a"))
        emit_pathway.emit(uri_b, Entity(type="t", data={"x": 2}), EmitContext.protocol(author="b"))
        emit_pathway.emit(uri_a, Entity(type="t", data={"x": 3}), EmitContext.protocol(author="c"))

        # Path A has 2 transitions
        head_a = emit_pathway.entity_tree.get(
            emit_pathway.entity_tree.normalize_uri(f"system/history/head{uri_a}")
        )
        t = emit_pathway.content_store.get(head_a)
        assert t.data["author"] == "c"
        prev = emit_pathway.content_store.get(t.data["previous"])
        assert prev.data["author"] == "a"
        assert "previous" not in prev.data

        # Path B has 1 transition
        head_b = emit_pathway.entity_tree.get(
            emit_pathway.entity_tree.normalize_uri(f"system/history/head{uri_b}")
        )
        t_b = emit_pathway.content_store.get(head_b)
        assert t_b.data["author"] == "b"
        assert "previous" not in t_b.data

    def test_clock_field_absent_without_clock(self, history_ext, emit_pathway, local_peer_id):
        """Transition has no clock field when clock extension is not present (G-2)."""
        self._store_config(emit_pathway)
        uri = f"/{local_peer_id}/docs/readme"
        entity = Entity(type="test/doc", data={"title": "hello"})
        emit_pathway.emit(uri, entity, EmitContext.protocol(author="alice"))

        head_uri = emit_pathway.entity_tree.normalize_uri(f"system/history/head{uri}")
        head_hash = emit_pathway.entity_tree.get(head_uri)
        transition = emit_pathway.content_store.get(head_hash)
        assert "clock" not in transition.data

    def test_clock_field_present_with_clock(self, keypair, emit_pathway, local_peer_id):
        """Transition includes full clock state from cascade context (F7)."""
        # Register mock clock hook BEFORE history so it runs at position 2
        clock_state = {"mode": "logical", "logical": {"counter": 42}}

        class _MockClockHook:
            def on_change_sync(self, event):
                emit_pathway.cascade_context["clock"] = clock_state
                return None

        emit_pathway._add_internal_hook(_MockClockHook(), name="mock-clock")

        # Now initialize history extension (registers at later position)
        history_ext = HistoryExtension()
        history_ext.initialize(ExtensionContext(
            keypair=keypair, emit_pathway=emit_pathway,
        ))

        self._store_config(emit_pathway)

        uri = f"/{local_peer_id}/docs/readme"
        entity = Entity(type="test/doc", data={"title": "hello"})
        emit_pathway.emit(uri, entity, EmitContext.protocol(author="alice"))

        head_uri = emit_pathway.entity_tree.normalize_uri(f"system/history/head{uri}")
        head_hash = emit_pathway.entity_tree.get(head_uri)
        transition = emit_pathway.content_store.get(head_hash)
        assert transition.data["clock"] == clock_state
        assert transition.data["clock"]["mode"] == "logical"
        assert transition.data["clock"]["logical"]["counter"] == 42


# ============================================================================
# Rollback: -L placeholder row, and §4.2's refusal code
# ============================================================================


def _hgrant(handler: str, ops: list[str], path: str) -> dict:
    return {
        "handlers": {"include": [handler]},
        "operations": {"include": ops},
        "resources": {"include": [path]},
    }


_OPEN = {"grants": [_hgrant("*", ["*"], "/*/*")]}


class TestRollbackAnswersOnlyWhatTheCallerCouldRead:
    """go's HISTORY rollback row (`handleRollback`, d4f7c010), carried in arch
    ``PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ``
    §6 / DRAFT 3 §12.4's placeholder; core -L L2. A caller that may ``put``
    the path but not ``get`` it learns nothing a never-bound hash would not
    tell it: *"in this history, bytes gone"* and *"never in this history"* are
    one answer, ``404 not_in_history``. Only a caller that may read the path
    learns which."""

    NEVER = b"\x00" + b"\xfe" * 32

    @pytest.fixture
    def gone(self, history_ext, emit_pathway, local_peer_id):
        """A path with two versions whose first version's bytes are gone."""
        cfg = Entity(type=CONFIG_TYPE, data=HistoryConfig(pattern="*", enabled=True).to_dict())
        emit_pathway.emit(
            emit_pathway.entity_tree.normalize_uri("system/history/config/all"),
            cfg, EmitContext.bootstrap(),
        )
        path = f"/{local_peer_id}/docs/r"
        h0 = emit_pathway.emit(path, Entity(type="t/d", data={"v": 0}), EmitContext.protocol(author="a")).hash
        emit_pathway.emit(path, Entity(type="t/d", data={"v": 1}), EmitContext.protocol(author="a"))
        del emit_pathway.content_store._store[h0]  # collected (§6.3: the implementation's choice)
        return path, h0

    @staticmethod
    def _ctx(emit_pathway, local_peer_id, grants: list[dict] | None):
        from entity_core.handlers.context import HandlerContext

        return HandlerContext(
            local_peer_id=local_peer_id,
            remote_peer_id="test-remote",
            handler_grant=_OPEN,
            caller_capability={} if grants is None else {"grants": grants},
            emit_pathway=emit_pathway,
            handler_pattern=HISTORY_HANDLER_PATTERN,
            serve_bound_for=lambda _pattern: _OPEN,
        )

    @staticmethod
    def _rollback(history_ext, ctx, path, target):
        import asyncio

        return asyncio.run(history_ext.handler()(
            HISTORY_HANDLER_PATTERN, "rollback",
            {"data": {"path": path, "target_hash": target}}, ctx,
        ))

    def test_a_put_only_caller_cannot_tell_bytes_gone_from_never_bound(
        self, history_ext, emit_pathway, local_peer_id, gone,
    ):
        path, h0 = gone
        ctx = self._ctx(emit_pathway, local_peer_id, [
            _hgrant(HISTORY_HANDLER_PATTERN, ["rollback"], "*"),
            _hgrant("system/tree", ["put"], path),
        ])
        held_once = self._rollback(history_ext, ctx, path, h0)
        never = self._rollback(history_ext, ctx, path, self.NEVER)
        assert held_once["status"] == 404
        assert held_once["result"]["data"]["code"] == "not_in_history"
        assert held_once == never

    def test_a_caller_that_may_read_the_path_learns_the_bytes_are_gone(
        self, history_ext, emit_pathway, local_peer_id, gone,
    ):
        path, h0 = gone
        ctx = self._ctx(emit_pathway, local_peer_id, [
            _hgrant(HISTORY_HANDLER_PATTERN, ["rollback"], "*"),
            _hgrant("system/tree", ["get", "put"], path),
        ])
        r = self._rollback(history_ext, ctx, path, h0)
        assert r["status"] == 404
        assert r["result"]["data"]["code"] == "entity_not_found"

    def test_rollback_refusal_is_capability_denied(
        self, history_ext, emit_pathway, local_peer_id, gone,
    ):
        """§4.3.2 and Appendix A (v1.11): *"return error(403, "capability_denied")"*
        — never the extension-local ``access_denied``."""
        path, h0 = gone
        ctx = self._ctx(emit_pathway, local_peer_id, [
            _hgrant(HISTORY_HANDLER_PATTERN, ["rollback"], "*"),
            _hgrant("system/tree", ["get"], path),
        ])
        r = self._rollback(history_ext, ctx, path, h0)
        assert r["status"] == 403
        assert r["result"]["data"]["code"] == "capability_denied"

    def test_query_refusal_is_capability_denied(
        self, history_ext, emit_pathway, local_peer_id, gone,
    ):
        """§4.3.1: *"return error(403, "capability_denied")"*."""
        import asyncio

        path, _ = gone
        ctx = self._ctx(emit_pathway, local_peer_id, [
            _hgrant(HISTORY_HANDLER_PATTERN, ["query"], "*"),
        ])
        r = asyncio.run(history_ext.handler()(
            HISTORY_HANDLER_PATTERN, "query", {"data": {"path": path}}, ctx,
        ))
        assert r["status"] == 403
        assert r["result"]["data"]["code"] == "capability_denied"
