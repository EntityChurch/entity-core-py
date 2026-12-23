"""EXTENSION-TREE §3.8 — the walk contract: the absence of a node is never an answer.

*"R1 — a node that did not resolve is a failure, never an answer `[MUST]`"*,
and §12.1's vectors ``TREE-WALK-WITHHELD-1`` / ``CONTROL-1`` / ``PARENT-1``,
ported from go's ``core/tree/walk_contract_test.go`` row for row. **The
assertion is the error, never the count** (§12.1): a count also passes on a
walk that returns N by luck of which branch was cut.

py's ``_load_node`` returned an empty node on a miss, and every walk here
inherited it: an enumeration came back short, a diff came back short, and
``trie_put``/``trie_remove`` rebuilt over the empty subtree — so the root
they returned silently dropped every binding under the missing node.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.handlers.context import DispatchOrigin, HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.trie import (
    IncompleteWalk,
    build_trie,
    collect_all_bindings,
    collect_trie_entities_except,
    collect_trie_hashes,
    hash_bytes_of,
    load_trie_node,
    position_at_level,
    trie_diff,
    trie_put,
    trie_remove,
)
from entity_handlers.tree import tree_handler
from tests.own_code_grants import grant_own_code


def _withhold(cs: ContentStore, h: bytes) -> Entity:
    """Withhold one stored node — the origin that chooses what to serve."""
    return cs._store.pop(bytes(h))


def _links(node_hash: bytes, cs: ContentStore) -> list[bytes]:
    data = load_trie_node(node_hash, cs)
    return [bytes(e) for e in data["data"] if isinstance(e, (bytes, bytearray))]


def _withheld_trie(n: int, tag: str) -> tuple[ContentStore, bytes, bytes]:
    """``n`` bindings, the root, and one interior node the root links to."""
    cs = ContentStore()
    bindings = []
    for i in range(n):
        h = cs.put(Entity(type="test/doc", data={"tag": tag, "i": i}))
        bindings.append((f"k{i:03d}", h))
    root = build_trie(sorted(bindings), cs)
    links = _links(root, cs)
    assert links, "rig: the root must link to an interior node"
    return cs, root, links[0]


def _key_through(root: bytes, link: bytes, cs: ContentStore, used: set[str]) -> str:
    """A fresh key whose level-0 position is ``link``'s slot in ``root``."""
    data = load_trie_node(root, cs)
    bitmap = int.from_bytes(bytes(data["map"]), "big")
    slot = [p for p in range(32) if bitmap >> p & 1][data["data"].index(link)]
    for i in range(10_000):
        key = f"route-{i}"
        if key not in used and position_at_level(hash_bytes_of(key), 0) == slot:
            return key
    raise AssertionError("rig: no key routes through the link")


def _want(exc: pytest.ExceptionInfo, missing: bytes, declared_by: bytes | None) -> None:
    assert exc.value.code == "incomplete_walk" and exc.value.status == 502
    assert exc.value.missing_hash == missing, "R1: the declared node that did not resolve"
    assert exc.value.declared_by == declared_by, "R3: the cut point is the PARENT"


class TestTheWalkersFailRatherThanShorten:
    def test_collect_all_bindings_control_withheld_parent_and_root(self):
        cs, root, interior = _withheld_trie(120, "walk")
        # CONTROL-1: fully served → exactly N, no error. Without it a walk
        # that always fails scores green on the row below.
        assert len(collect_all_bindings(root, "", cs)) == 120
        # WITHHELD-1 + PARENT-1.
        _withhold(cs, interior)
        with pytest.raises(IncompleteWalk) as exc:
            collect_all_bindings(root, "", cs)
        _want(exc, interior, root)
        # A root that does not resolve: the walk cannot know its declarer.
        with pytest.raises(IncompleteWalk) as exc:
            collect_all_bindings(root, "", ContentStore())
        _want(exc, root, None)

    def test_a_node_that_resolves_to_another_type_did_not_resolve(self):
        cs, root, interior = _withheld_trie(120, "type")
        _withhold(cs, interior)
        impostor = Entity(type="test/doc", data={"not": "a node"})
        cs._store[interior] = impostor
        with pytest.raises(IncompleteWalk) as exc:
            collect_all_bindings(root, "", cs)
        _want(exc, interior, root)

    @pytest.mark.parametrize("side", ["added", "removed"])
    def test_trie_diff_either_side(self, side):
        cs, root, interior = _withheld_trie(120, "diff")
        empty = build_trie([], cs)
        added, _, _ = trie_diff(empty, root, cs)
        assert len(added) == 120  # control
        _withhold(cs, interior)
        pair = (empty, root) if side == "added" else (root, empty)
        with pytest.raises(IncompleteWalk) as exc:
            trie_diff(*pair, cs)
        _want(exc, interior, root)

    def test_trie_put_through_a_missing_node_does_not_rebuild_over_nothing(self):
        cs, root, interior = _withheld_trie(120, "put")
        under = len(collect_all_bindings(interior, "", cs))
        key = _key_through(root, interior, cs, {f"k{i:03d}" for i in range(120)})
        _withhold(cs, interior)
        with pytest.raises(IncompleteWalk) as exc:
            trie_put(root, key, b"\x00" + b"\x07" * 32, cs)
        _want(exc, interior, root)
        assert under >= 4, "the binding set a silent rebuild would have dropped"

    def test_trie_remove_beside_a_missing_node_does_not_collapse_it_away(self):
        """go ``TestWalkContract_TrieRemoveCollapse``: a remove whose CHAMP
        collapse must COUNT a sub-node it cannot load. Counting it as zero
        collapsed the parent into a short bucket, dropping every binding under
        the missing node — on a remove that never went through it."""
        cs, root, _ = _withheld_trie(3000, "rm")
        parent = grandchild = None
        for link in _links(root, cs):
            deeper = _links(link, cs)
            if deeper:
                parent, grandchild = link, deeper[0]
                break
        assert grandchild is not None, "rig: no depth-2 node at 3000 keys"
        in_grandchild = {k for k, _ in collect_all_bindings(grandchild, "", cs)}
        beside = [
            k for k, _ in collect_all_bindings(parent, "", cs) if k not in in_grandchild
        ]
        _withhold(cs, grandchild)
        # Removing keys beside the missing node until the parent must count it.
        with pytest.raises(IncompleteWalk) as exc:
            for key in beside:
                root = trie_remove(root, key, cs)
        _want(exc, grandchild, parent)

    def test_a_bundle_never_ships_without_a_node_of_its_own_root(self):
        cs, root, interior = _withheld_trie(120, "bundle")
        _withhold(cs, interior)
        with pytest.raises(IncompleteWalk) as exc:
            collect_trie_entities_except(root, set(), cs, {})
        _want(exc, interior, root)

    def test_a_bundle_never_ships_without_a_leaf_entity_it_names(self):
        """SA-PY-135 (ruled 2026-11-21): ``TREE-WALK-VALUE-1`` reaches a
        bundle — an unheld leaf is the walk failing, declared by its node."""
        cs = ContentStore()
        leaves = [cs.put(Entity(type="test/doc", data={"leaf": i})) for i in range(3)]
        root = build_trie([(f"k{i}", h) for i, h in enumerate(leaves)], cs)
        assert not _links(root, cs), "one node: the root declares every leaf"
        collect_trie_entities_except(root, set(), cs, {})  # control
        _withhold(cs, leaves[1])
        with pytest.raises(IncompleteWalk) as exc:
            collect_trie_entities_except(root, set(), cs, {})
        _want(exc, leaves[1], root)

        got: dict[bytes, dict] = {}
        collect_trie_entities_except(root, set(), cs, got, serves=lambda h: h != leaves[1])
        assert leaves[1] not in got and {leaves[0], leaves[2]} <= set(got), (
            "a leaf the responder does not serve is neither carried nor checked"
        )
        collect_trie_entities_except(root, {leaves[1]}, cs, {})  # in the skip set

    def test_the_one_tolerant_walk_is_the_skip_and_serve_set(self):
        """R4's opt-in: ``collect_trie_hashes`` comes back SMALLER and raises
        nothing, because every caller uses it as a set where smaller is the
        safe direction (what not to ship; what may be served)."""
        cs, root, interior = _withheld_trie(120, "skip")
        full = collect_trie_hashes(root, cs)
        _withhold(cs, interior)
        partial = collect_trie_hashes(root, cs)
        assert interior in partial and partial < full


# --------------------------------------------------------------------------
# The operations answer 502 incomplete_walk, carrying the cut point
# --------------------------------------------------------------------------


def _own_ctx(pathway: EmitPathway) -> HandlerContext:
    """No presented capability: the peer's own act, reading its store."""
    return HandlerContext(
        local_peer_id="p1", remote_peer_id="p1",
        handler_grant={"grants": []}, caller_capability={}, origin=DispatchOrigin.PEER,
        emit_pathway=pathway, handler_pattern="system/tree",
    )


def _snapshot_of(cs: ContentStore, root: bytes) -> bytes:
    return cs.put(Entity(type="system/tree/snapshot", data={"root": root}))


class TestTheOperationsAnswer502:
    def _rig(self):
        cs = ContentStore()
        pathway = EmitPathway(cs, EntityTree("p1"))
        bindings = [
            (f"k{i:03d}", cs.put(Entity(type="test/doc", data={"op": i})))
            for i in range(120)
        ]
        root = build_trie(sorted(bindings), cs)
        empty = build_trie([], cs)
        return cs, pathway, root, _snapshot_of(cs, empty), _snapshot_of(cs, root)

    def _diff(self, pathway, base, target):
        return asyncio.run(tree_handler(
            "system/tree", "diff", {"data": {"base": base, "target": target}},
            _own_ctx(pathway),
        ))

    def test_diff_withheld_interior_and_unresolvable_root(self):
        cs, pathway, root, base, target = self._rig()
        assert self._diff(pathway, base, target)["status"] == 200  # control
        interior = _links(root, cs)[0]
        held = _withhold(cs, interior)

        got = self._diff(pathway, base, target)
        assert got["status"] == 502, got
        err = got["result"]["data"]
        assert err["code"] == "incomplete_walk"
        assert (err["missing_hash"], err["declared_by"]) == (interior, root)

        # Identical snapshots too: `unchanged` is a count over the base trie
        # (§4.3 `count_leaf_bindings`), so the walk runs and meets the gap.
        got = self._diff(pathway, target, target)
        assert got["status"] == 502, got

        cs.put(held)
        _withhold(cs, root)
        got = self._diff(pathway, base, target)
        assert got["status"] == 502, got
        err = got["result"]["data"]
        assert err["missing_hash"] == root
        assert err["declared_by"] == target, "R3: a root is declared by its snapshot"

    def test_extract_withheld_leaf_entity(self):
        """§6.2: *"included MUST contain … all data entities referenced by
        leaf bindings"* — one not held is `502`, never a shorter bundle."""
        cs = ContentStore()
        pathway = EmitPathway(cs, EntityTree("p1"))
        hs = [pathway.emit(f"src/k{i}", Entity(type="test/doc", data={"x": i})).hash
              for i in range(3)]

        wide = {"grants": [{
            "handlers": {"include": ["*"]}, "operations": {"include": ["*"]},
            "resources": {"include": ["*"]},
        }]}
        ctx = HandlerContext(
            local_peer_id="p1", remote_peer_id="p1", handler_grant=wide,
            caller_capability=wide, emit_pathway=pathway, handler_pattern="system/tree",
        )

        def extract():
            return asyncio.run(tree_handler(
                "system/tree", "extract", {"data": {"prefix": "src/"}}, ctx,
            ))

        assert extract()["status"] == 200  # control
        _withhold(cs, hs[1])
        got = extract()
        assert got["status"] == 502, got
        err = got["result"]["data"]
        assert (err["code"], err["missing_hash"]) == ("incomplete_walk", hs[1])
        assert err["declared_by"] is not None, "R3: the node whose bucket names the leaf"

    def test_merge_binds_nothing_from_a_trie_with_a_withheld_node(self):
        cs, pathway, root, _base, _target = self._rig()
        interior = _links(root, cs)[0]
        nodes: dict[bytes, dict] = {}
        collect_trie_entities_except(root, set(), cs, nodes)
        nodes.pop(interior)
        _withhold(cs, interior)
        wide = {"grants": [{
            "handlers": {"include": ["*"]}, "operations": {"include": ["*"]},
            "resources": {"include": ["*"]},
        }]}
        ctx = HandlerContext(
            local_peer_id="p1", remote_peer_id="p1", handler_grant=wide,
            caller_capability=wide, emit_pathway=pathway,
            handler_pattern="system/tree",
        )
        snapshot = Entity(type="system/tree/snapshot", data={"root": root})
        got = asyncio.run(tree_handler(
            "system/tree", "merge",
            {"data": {
                "source_envelope": {
                    "root": snapshot.to_dict(),
                    "included": nodes,
                },
                "target_prefix": "dst/",
            }},
            ctx,
        ))
        assert got["status"] == 502, got
        assert got["result"]["data"]["missing_hash"] == interior
        assert not pathway.entity_tree.list_prefix(
            pathway.entity_tree.normalize_uri("dst/"),
        ), "nothing is bound from a walk that did not complete"


def test_the_cut_point_is_carried_not_declared_on_the_core_error_type():
    """R3 is what the `502` carries (the rows above); the type is §3.3's block.

    This asserted `missing_hash` and `declared_by` on the published
    `system/protocol/error`. §9.5 makes a core block its published entity, and
    go's exact floor census FAILs the two extra fields
    (`test_floor_types_are_their_blocks_9_5.py`).
    """
    from entity_core.types.definitions import type_system_protocol_error

    fields = type_system_protocol_error().data["fields"]
    assert set(fields) == {"code", "message"}


# --------------------------------------------------------------------------
# The incremental root maintainers: a missing node is a rebuild, never a loss
# --------------------------------------------------------------------------


def _slot_of(root: bytes, link: bytes, cs: ContentStore) -> int:
    data = load_trie_node(root, cs)
    bitmap = int.from_bytes(bytes(data["map"]), "big")
    return [p for p in range(32) if bitmap >> p & 1][data["data"].index(link)]


class TestTheMaintainedRootIsRebuiltNotTruncated:
    def test_root_tracker(self):
        from entity_core.crypto.identity import Keypair
        from entity_core.peer.extensions import ExtensionContext
        from entity_handlers.root_tracker import (
            TRACKING_CONFIG_PREFIX,
            TRACKING_CONFIG_TYPE,
            RootTrackerExtension,
            _root_binding_path,
        )

        kp = Keypair.generate()
        cs = ContentStore()
        tree = EntityTree(kp.peer_id)
        emit = EmitPathway(cs, tree)
        for i in range(120):
            emit.emit(f"docs/k{i:03d}", Entity(type="test/blob", data={"i": i}))
        emit.emit(
            f"{TRACKING_CONFIG_PREFIX}docs",
            Entity(type=TRACKING_CONFIG_TYPE, data={"prefix": "docs/", "enabled": True}),
        )
        grant_own_code(emit, kp, "system/tree")
        RootTrackerExtension().initialize(ExtensionContext(keypair=kp, emit_pathway=emit))
        root_uri = tree.normalize_uri(_root_binding_path("docs/", kp.peer_id))

        root = tree.get(root_uri)
        interior = _links(root, cs)[0]
        key = _key_through(root, interior, cs, {f"k{i:03d}" for i in range(120)})
        _withhold(cs, interior)
        emit.emit(f"docs/{key}", Entity(type="test/blob", data={"new": 1}))

        abs_prefix = tree.normalize_uri("docs/")
        expected = build_trie(sorted(
            (u[len(abs_prefix):], tree.get(u)) for u in tree.list_prefix(abs_prefix)
        ), cs)
        assert tree.get(root_uri) == expected, (
            "the tracked root is the full rebuild, not a root missing the "
            "withheld node's bindings"
        )
        assert len(collect_all_bindings(tree.get(root_uri), "", cs)) == 121

    def test_published_root_republisher(self):
        from entity_core.crypto.identity import Keypair
        from entity_core.peer.builder import PeerBuilder

        peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
        tree, cs = peer.entity_tree, peer.content_store
        for i in range(120):
            peer.emit_pathway.emit(
                f"system/content/public/k{i:03d}", Entity(type="system/blob", data={"i": i}),
            )
        peer.publish_root()
        peer.enable_root_republish()

        def published_root() -> bytes:
            return cs.get(tree.get("system/peer/published-root")).data["root_hash"]

        def content_committed() -> set[str]:
            # What must never be dropped: every content binding this rig
            # wrote. (The fallback's full rebuild — `publish_root(None)`,
            # unchanged here — also commits to the publisher's own bindings,
            # which the incremental root excludes, so the roots themselves
            # are not compared.)
            keys = collect_all_bindings(published_root(), "", cs)
            return {k for k, _ in keys if "/system/content/public/" in k}

        def content_bound() -> set[str]:
            return {u for u, _ in tree.all_bindings() if "/system/content/public/" in u}

        root = bytes(published_root())
        interior = _links(root, cs)[0]
        slot = _slot_of(root, interior, cs)
        # The republisher keys its trie by absolute URI.
        path = next(
            p for p in (f"system/content/public/route-{i}" for i in range(10_000))
            if tree.get(tree.normalize_uri(p)) is None
            and position_at_level(hash_bytes_of(tree.normalize_uri(p)), 0) == slot
        )
        _withhold(cs, interior)
        peer.emit_pathway.emit(path, Entity(type="system/blob", data={"new": 1}))
        assert len(content_bound()) == 121
        assert content_committed() == content_bound()

        # The NEXT change folds into the rebuilt root — not into an empty
        # trie, which would publish a one-binding root.
        peer.emit_pathway.emit(
            "system/content/public/after", Entity(type="system/blob", data={"n": 2}),
        )
        assert len(content_bound()) == 122
        assert content_committed() == content_bound()


# --------------------------------------------------------------------------
# A counterparty's trie: R4, no partial mode
# --------------------------------------------------------------------------


def _client(cs: ContentStore, withheld: set[bytes]):
    """An http-poll client whose host serves ``cs`` minus ``withheld``."""
    from entity_core.peer.http_poll_client import HttpPollClient
    from entity_core.utils.ecf import ecf_encode

    async def host(path: str) -> tuple[int, bytes]:
        h = bytes.fromhex(path.rsplit("/", 1)[1])
        ent = cs.get(h)
        if ent is None or h in withheld:
            return 404, b""
        return 200, ecf_encode({"type": ent.type, "data": ent.data})

    client = HttpPollClient("http://unused.invalid")
    client._get = host
    return client


class TestHttpPollWalkHasNoPartialMode:
    def test_control_then_a_withheld_interior_node(self):
        from entity_core.peer.http_poll_client import HttpPollError

        cs, root, interior = _withheld_trie(120, "http")
        assert len(asyncio.run(_client(cs, set()).walk_from_root(root))) == 120
        with pytest.raises(HttpPollError) as exc:
            asyncio.run(_client(cs, {interior}).walk_from_root(root))
        assert exc.value.code == "incomplete_walk"
        assert (exc.value.missing_hash, exc.value.declared_by) == (interior, root)

    def test_a_declared_child_that_is_not_a_node_did_not_resolve(self):
        """It was skipped, and the enumeration read the gap as empty."""
        from entity_core.peer.http_poll_client import HttpPollError
        from entity_core.storage.trie import TRIE_NODE_TYPE

        cs = ContentStore()
        leaf = cs.put(Entity(type="test/doc", data={"leaf": 1}))
        root = cs.put(Entity(type=TRIE_NODE_TYPE, data={
            "map": (1).to_bytes(4, "big"), "data": [leaf],
        }))
        with pytest.raises(HttpPollError) as exc:
            asyncio.run(_client(cs, set()).walk_from_root(root))
        assert exc.value.code == "incomplete_walk"
        assert (exc.value.missing_hash, exc.value.declared_by) == (leaf, root)
