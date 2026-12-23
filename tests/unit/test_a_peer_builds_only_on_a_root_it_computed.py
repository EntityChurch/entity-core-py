"""A peer signs, serves, or builds on as its own root only a root it computed.

arch `ROUTING-2026-11-24-c-entity-core-go-THE-HELD-HALF-RIDES-THE-TAG-…` §2
(G-24a-2): *"Who may write `system/tree/root/{P}` is … whoever holds `put` over
it … A peer's signature is the peer's own act. A peer signs, serves under
closure, or builds on as its own root **only a root it computed**. A binding
… that it did not write is data from whoever wrote it."* No write rule and no
refusal code: these rows plant the binding the way any grant holder can, and
assert what this peer does with it.

The shapes are go's (`TestPublisherSignsOnlyARootTheTrackerWrote`,
`TestRootTrackerNeverBuildsOnARootItDidNotWrite`,
`TestRootTrackerTwoSpellingsOfOnePrefixShareTheirRoot`); py's consumers are
its own: the root tracker and auto-version over `system/tree/root/*`, and the
published-root republisher, its closure scope and the manifest over
`system/peer/published-root`.

⚠ **Auto-version has no row here, deliberately.** It now reads
`tracked_root` too, but it is armed only by a tracking config, and the
tracker's hook runs before it and has already repaired a planted binding — so
no in-process input distinguishes the two reads. A row that passes either way
is not evidence; the tracker rows are what hold it.
"""

from __future__ import annotations

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.extensions import ExtensionContext
from entity_core.peer.published_root import (
    PUBLISHED_ROOT_TYPE,
    PublishedRootRepublisher,
    build_published_root,
    closure_scope_for_published_root,
)
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitContext, EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.trie import build_trie, collect_all_bindings, empty_trie, trie_put
from entity_handlers.root_tracker import (
    TRACKING_CONFIG_PREFIX,
    TRACKING_CONFIG_TYPE,
    RootTrackerExtension,
    _is_root_binding_path,
    _root_binding_path,
    tracked_root,
)
from tests.own_code_grants import grant_own_code

ANY_WRITER = EmitContext.protocol(author="a-grant-holder")


def _tracker() -> tuple[EmitPathway, Keypair]:
    kp = Keypair.generate()
    emit = EmitPathway(ContentStore(), EntityTree(kp.peer_id))
    # The tracker is TREE's own code; it writes under TREE's grant (§23.6).
    grant_own_code(emit, kp, "system/tree")
    RootTrackerExtension().initialize(ExtensionContext(keypair=kp, emit_pathway=emit))
    return emit, kp


def _config(emit: EmitPathway, name: str, prefix: str, enabled: bool = True) -> None:
    emit.emit(
        f"{TRACKING_CONFIG_PREFIX}{name}",
        Entity(type=TRACKING_CONFIG_TYPE, data={"prefix": prefix, "enabled": enabled}),
    )


def _put(emit: EmitPathway, path: str, value: str) -> bytes:
    return emit.emit(path, Entity(type="test/blob", data={"v": value})).hash


def _rebuilt(emit: EmitPathway, prefix: str) -> bytes:
    abs_prefix = emit.entity_tree.normalize_uri(prefix)
    rows = sorted(
        (u[len(abs_prefix):], emit.entity_tree.get(u))
        for u in emit.entity_tree.list_prefix(abs_prefix)
        if not _is_root_binding_path(u, emit.entity_tree.local_peer_id)
        and emit.entity_tree.get(u) is not None
    )
    return build_trie(rows, emit.content_store)


def _forged_root(emit: EmitPathway, secret: bytes) -> bytes:
    """A trie node of the planter's own, naming a hash it wants served."""
    return trie_put(empty_trie(emit.content_store), "leak", secret, emit.content_store)


def _plant(emit: EmitPathway, uri: str, h: bytes) -> None:
    node = emit.content_store.get(h)
    assert node is not None
    emit.emit(uri, node, ANY_WRITER)


class TestTheRootTracker:
    def test_a_foreign_root_is_repaired_and_never_built_on(self) -> None:
        emit, kp = _tracker()
        _config(emit, "docs", "docs/")
        _put(emit, "docs/a", "a")
        secret = emit.content_store.put(Entity(type="test/blob", data={"v": "secret"}))
        uri = emit.entity_tree.normalize_uri(_root_binding_path("docs/", kp.peer_id))

        _plant(emit, uri, _forged_root(emit, secret))
        # Repaired at once: the binding is the live tree's root again.
        assert emit.entity_tree.get(uri) == _rebuilt(emit, "docs/")

        _put(emit, "docs/b", "b")
        root = emit.entity_tree.get(uri)
        assert root == _rebuilt(emit, "docs/")
        assert secret not in {h for _p, h in collect_all_bindings(root, "", emit.content_store)}, (
            "the next incremental root carried the planted bucket"
        )

    def test_a_binding_no_hook_saw_is_not_a_base(self) -> None:
        """A raw tree write fires no hook, so it is never repaired at the write
        — the next change still refuses it as a base."""
        emit, kp = _tracker()
        _config(emit, "docs", "docs/")
        _put(emit, "docs/a", "a")
        secret = emit.content_store.put(Entity(type="test/blob", data={"v": "secret"}))
        uri = emit.entity_tree.normalize_uri(_root_binding_path("docs/", kp.peer_id))
        emit.entity_tree.set(uri, _forged_root(emit, secret))
        assert tracked_root(emit, "docs/") is None

        _put(emit, "docs/b", "b")
        assert emit.entity_tree.get(uri) == _rebuilt(emit, "docs/")
        assert tracked_root(emit, "docs/") == emit.entity_tree.get(uri)

    def test_two_spellings_of_one_prefix_share_their_root(self) -> None:
        """go `629c713a`: `docs/` and `/{self}/docs/` share one storage path."""
        emit, kp = _tracker()
        _config(emit, "rel", "docs/")
        _config(emit, "abs", f"/{kp.peer_id}/docs/")
        _put(emit, "docs/x", "x")
        uri = emit.entity_tree.normalize_uri(_root_binding_path("docs/", kp.peer_id))
        assert tracked_root(emit, "docs/") == emit.entity_tree.get(uri)
        assert tracked_root(emit, f"/{kp.peer_id}/docs/") == emit.entity_tree.get(uri)

        # Disabling one spelling leaves the other's root standing.
        _config(emit, "abs", f"/{kp.peer_id}/docs/", enabled=False)
        assert emit.entity_tree.get(uri) is not None
        _put(emit, "docs/y", "y")
        assert emit.entity_tree.get(uri) == _rebuilt(emit, "docs/")


def _republishing_peer():
    peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
    peer.publish_root()
    peer.enable_root_republish()
    return peer


def _foreign_published_root(peer, root_hash: bytes, seq: int) -> bytes:
    """A published-root signed by SOMEONE ELSE, bound at this peer's path."""
    pr, _sig = build_published_root(Keypair.generate(), root_hash, seq, 1, predecessor=None)
    h = peer.content_store.put(pr)
    peer.entity_tree.set(peer.entity_tree.normalize_uri("system/peer/published-root"), h)
    return h


class TestThePublishedRoot:
    def test_seed_ignores_a_root_this_peer_did_not_publish(self) -> None:
        peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
        peer.publish_root()
        forged = trie_put(empty_trie(peer.content_store), "x", b"\x00" * 33, peer.content_store)
        _foreign_published_root(peer, forged, 7)
        assert PublishedRootRepublisher(peer)._seed_root() is None

    def test_seq_and_predecessor_come_from_this_peers_own_last_root(self) -> None:
        peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
        first = peer.publish_root()
        _foreign_published_root(peer, first.data["root_hash"], 1_000_000)
        second = peer.publish_root()
        assert second.data["seq"] == first.data["seq"] + 1
        assert second.data["predecessor"] == first.compute_hash()

    def test_the_closure_does_not_follow_a_foreign_root(self) -> None:
        peer = _republishing_peer()
        scope = closure_scope_for_published_root(
            peer.entity_tree, peer.content_store, peer.own_published_root,
        )
        before = scope.describe()
        secret = peer.content_store.put(Entity(type="test/blob", data={"v": "secret"}))
        forged = trie_put(empty_trie(peer.content_store), "leak", secret, peer.content_store)
        _foreign_published_root(peer, forged, 99)
        assert peer.own_published_root() is None
        assert not scope.in_scope(secret)
        assert scope.describe() == before

    def test_a_foreign_root_is_overwritten_by_the_next_publish(self) -> None:
        peer = _republishing_peer()
        _foreign_published_root(peer, b"\x00" * 33, 5)
        peer.emit_pathway.emit("data/z", Entity(type="test/blob", data={"v": "z"}), ANY_WRITER)
        peer._root_republisher.publish_now()
        own = peer.own_published_root()
        assert own is not None and own.type == PUBLISHED_ROOT_TYPE
        assert own.data["peer_id"] == peer.peer_id

