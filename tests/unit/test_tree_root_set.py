"""`TREE-ROOT-SET-1`: a tracked root leaves out one set, on both roads, by path.

`PROPOSAL-A-TRACKED-ROOT-LEAVES-OUT-WHAT-ITS-OWN-WRITES-MOVE-AND-BOTH-ROADS-
LEAVE-OUT-THE-SAME-SET` §2 and §4 (arch `-15-c` §3 moves py). After each kind
of write the root moves or not as the set says, and a full build equals the
root kept write by write. The expected root here names the excluded paths
itself, so the row checks the set, not only that two roads agree.

⛔ py summarized `system/history/` and its published root on both roads, so
for one tree under `system/` it published a different root from go and rust.

Two roads hold a root here: the TREE root tracker (tracking `/`) and the
published root (`publish_root`'s full build and the republisher).
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer.builder import PeerBuilder
from entity_core.peer.extensions import ExtensionContext
from entity_core.peer.published_root import (
    PUBLISHED_ROOT_TYPE,
    published_root_signature_path,
)
from entity_core.protocol.auth import create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.trie import build_trie
from entity_handlers.root_tracker import (
    TRACKING_CONFIG_PREFIX,
    TRACKING_CONFIG_TYPE,
    RootTrackerExtension,
    tracked_root,
)
from tests.own_code_grants import grant_own_code


def _blob(n: object) -> Entity:
    return Entity(type="test/blob", data={"n": n})


class _Tracked:
    """A pathway with the root tracker tracking `/`."""

    def __init__(self) -> None:
        self.keypair = Keypair.generate()
        self.peer_id = self.keypair.peer_id
        self.emit = EmitPathway(ContentStore(), EntityTree(self.peer_id))
        grant_own_code(self.emit, self.keypair, "system/tree")
        self.emit.emit(f"{TRACKING_CONFIG_PREFIX}all", Entity(
            type=TRACKING_CONFIG_TYPE, data={"prefix": "/", "enabled": True},
        ))
        self.ext = self._start()
        self.excluded: set[str] = set()

    def _start(self) -> RootTrackerExtension:
        ext = RootTrackerExtension()
        ext.initialize(ExtensionContext(keypair=self.keypair, emit_pathway=self.emit))
        return ext

    def restart(self) -> None:
        self.ext.shutdown()
        self.ext = self._start()

    def root(self) -> bytes | None:
        return tracked_root(self.emit, "/")

    def abs(self, path: str) -> str:
        return self.emit.entity_tree.normalize_uri(path)

    def expected(self) -> bytes:
        """A full build of `/` less the set, named path by path."""
        tree = self.emit.entity_tree
        own_root = self.abs("system/tree/root")
        bindings = sorted(
            (uri[1:], h) for uri, h in tree.all_bindings()
            if uri not in self.excluded
            and uri != own_root and not uri.startswith(own_root + "/")
        )
        return build_trie(bindings, self.emit.content_store)

    def sign(self, entity: Entity) -> Entity:
        return create_signature_entity(self.keypair, entity.compute_hash())


class TestTheTrackerRoad:

    def test_each_write_moves_the_root_as_the_set_says(self) -> None:
        t = _Tracked()
        assert t.root() == t.expected()

        def write(path: str, entity: Entity, *, moves: bool, excluded: bool = False) -> None:
            before = t.root()
            t.emit.emit(path, entity)
            if excluded:
                t.excluded.add(t.abs(path))
            assert (t.root() != before) is moves, path
            assert t.root() == t.expected(), f"after {path}: the root equals a full build"

        write("app/doc", _blob(1), moves=True)
        write("system/history/head/x/app/doc", _blob("head"), moves=False, excluded=True)
        write("system/history/config/c", _blob("cfg"), moves=False, excluded=True)
        pr = Entity(type=PUBLISHED_ROOT_TYPE, data={"seq": 0})
        write("system/peer/published-root", pr, moves=False, excluded=True)
        t.emit.content_store.put(pr)
        write(published_root_signature_path(pr.compute_hash()), t.sign(pr),
              moves=False, excluded=True)
        other = _blob("content")
        t.emit.content_store.put(other)
        write("system/signature/other", t.sign(other), moves=True)
        # Another namespace the tracked `/` holds: the same set applies there.
        write(f"/{Keypair.generate().peer_id}/system/history/head/y", _blob("theirs"),
              moves=False, excluded=True)
        write(f"{TRACKING_CONFIG_PREFIX}more", Entity(
            type=TRACKING_CONFIG_TYPE, data={"prefix": "app/", "enabled": True},
        ), moves=True)

        kept = t.root()
        t.restart()
        assert t.root() == kept, "a rebuild at start-up gives the root kept write by write"

    def test_a_removal_is_judged_by_the_hash_it_removes(self) -> None:
        t = _Tracked()
        other = _blob("content")
        t.emit.content_store.put(other)
        t.emit.emit("system/signature/other", t.sign(other))
        with_sig = t.root()
        t.emit.delete("system/signature/other")
        assert t.root() != with_sig and t.root() == t.expected()

        pr = Entity(type=PUBLISHED_ROOT_TYPE, data={"seq": 1})
        t.emit.content_store.put(pr)
        path = published_root_signature_path(pr.compute_hash())
        t.emit.emit(path, t.sign(pr))
        before = t.root()
        t.emit.delete(path)
        assert t.root() == before, "removing an excluded signature moves nothing"


class TestThePublisherRoad:

    @pytest.fixture
    def peer(self):
        p = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
        p.publish_root()
        p.enable_root_republish()
        return p

    @staticmethod
    def _published(peer) -> bytes:
        h = peer.entity_tree.get("system/peer/published-root")
        return peer.content_store.get(h).data["root_hash"]

    @staticmethod
    def _expected(peer) -> bytes:
        """The tree less the set, named path by path: every namespace's
        `system/tree/root`… and `system/history/`…, the published-root
        binding, and the signature of every published root this peer made."""
        tree, cs = peer.entity_tree, peer.content_store
        signatures = {
            tree.normalize_uri(published_root_signature_path(h))
            for h, e in cs._store.items() if e.type == PUBLISHED_ROOT_TYPE
        }

        def left_out(uri: str) -> bool:
            rest = uri.split("/", 2)[2]
            return (rest == "system/tree/root" or rest.startswith("system/tree/root/")
                    or rest.startswith("system/history/")
                    or rest == "system/peer/published-root" or uri in signatures)

        bindings = sorted((u, h) for u, h in tree.all_bindings() if not left_out(u))
        return build_trie(bindings, cs)

    def test_history_moves_no_published_root_and_both_builds_agree(self, peer) -> None:
        start = self._published(peer)
        assert start == self._expected(peer)

        peer.emit_pathway.emit("system/history/head/x/app/doc", _blob("head"))
        assert self._published(peer) == start, "a history write publishes nothing"

        peer.emit_pathway.emit("app/doc", _blob(1))
        moved = self._published(peer)
        assert moved != start and moved == self._expected(peer)

        other = _blob("content")
        peer.content_store.put(other)
        peer.emit_pathway.emit("system/signature/other", create_signature_entity(
            peer.keypair, other.compute_hash(),
        ))
        assert self._published(peer) == self._expected(peer), "other signatures are content"

        incremental = self._published(peer)
        full = peer.publish_root().data["root_hash"]
        assert full == incremental, "the full build leaves out the same set"
