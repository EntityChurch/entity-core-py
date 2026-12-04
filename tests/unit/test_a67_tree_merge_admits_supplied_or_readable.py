"""TREE `merge` binds only what its caller supplied or could already read.

entity-system-architecture
`PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ`
§1 (envelope leaves, `source`), §3 (conflict `existing_hash`), §12.3 and
Amendment 1 §13.1 (the `source` anchor narrowed to `source_prefix`'s current
snapshot; staging `[MUST]`; interior nodes admitted like leaves), core -L
Amendment 3 item 5, and §7 / §13.3's conformance rows.

The merge bound every leaf hash of the caller's trie after a `put` check
alone, so a caller who knew a hash got the bytes bound into its own namespace;
it resolved `source` through `resolve_carried`, which reads the store first;
it stored every `included` member before any check, `dry_run` too; and it sent
a put-only caller the bound hash in every conflict.

The rig is §7's: C holds `get`/`put` on `c/` only; the peer binds X, bytes C
never received, at `other/x`.
"""

from __future__ import annotations

import asyncio

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.trie import build_trie, collect_trie_entities_except, load_trie_node
from entity_handlers.tree import tree_handler
from tests.trie_envelopes import snapshot_envelope

PEER = Keypair.from_seed(bytes([0x6A]) * 32)
_WIDE = {"grants": [{
    "handlers": {"include": ["*"]}, "operations": {"include": ["*"]},
    "resources": {"include": ["/*/*"]},
}]}


def _cap(*grants: tuple[list[str], list[str]]) -> dict:
    return {"grants": [{
        "handlers": {"include": ["system/tree"]}, "operations": {"include": ops},
        "resources": {"include": resources},
    } for ops, resources in grants]}


_C = _cap((["*"], ["c/*"]))
X = Entity(type="test/secret", data={"x": "not C's"})
UNHELD = b"\x00" + b"\x5b" * 32


def _world() -> EmitPathway:
    ep = EmitPathway(ContentStore(), EntityTree(PEER.peer_id))
    ep.emit("other/x", X)
    for i in range(120):
        ep.emit(f"c/mine{i:03d}", Entity(type="test/mine", data={"i": i}))
    return ep


def _ctx(ep: EmitPathway, cap: dict, included: dict | None = None) -> HandlerContext:
    return HandlerContext(
        local_peer_id=PEER.peer_id, remote_peer_id=PEER.peer_id,
        handler_grant=_WIDE, caller_capability=cap,
        caller_capability_granter_peer_id=PEER.peer_id,
        emit_pathway=ep, handler_pattern="system/tree",
        serve_bound_for=lambda _pattern: _WIDE,
        included=dict(included or {}),
    )


def _merge(ep: EmitPathway, cap: dict, data: dict, included: dict | None = None) -> dict:
    return asyncio.run(tree_handler("system/tree", "merge", {"data": data}, _ctx(ep, cap, included)))


def _bound(ep: EmitPathway, path: str) -> bytes | None:
    return ep.entity_tree.get(ep.entity_tree.normalize_uri(path))


def _answer(got: dict) -> tuple[int, str, str]:
    data = got["result"]["data"]
    return got["status"], data.get("code"), data.get("message")


class TestTheEnvelopesLeaves:
    def test_a_leaf_named_by_hash_alone_is_refused_and_nothing_is_bound(self):
        """§7: *"trie `{x: H(X)}` without X → `403`; nothing bound. With X
        included: `200`."*"""
        ep = _world()
        envelope = snapshot_envelope({"x": X.compute_hash()}, [])
        got = _merge(ep, _C, {"source_envelope": envelope, "target_prefix": "c/stolen/"})
        assert got["status"] == 403, got
        assert got["result"]["data"]["code"] == "capability_denied"
        assert _bound(ep, "c/stolen/x") is None
        # The answer does not depend on what the peer holds (road 1).
        unheld = snapshot_envelope({"x": UNHELD}, [])
        assert _answer(_merge(
            ep, _C, {"source_envelope": unheld, "target_prefix": "c/stolen/"},
        ))[:2] == (403, "capability_denied")

        envelope = snapshot_envelope({"x": X.compute_hash()}, [X])
        got = _merge(ep, _C, {"source_envelope": envelope, "target_prefix": "c/mine/"})
        assert got["status"] == 200, got
        assert _bound(ep, "c/mine/x") == X.compute_hash()

    def test_a_leaf_already_bound_at_its_target_is_admitted(self):
        ep = _world()
        mine = ep.content_store.get(_bound(ep, "c/mine000"))
        envelope = snapshot_envelope({"mine000": mine.compute_hash()}, [])
        got = _merge(ep, _C, {"source_envelope": envelope, "target_prefix": "c/"})
        assert got["status"] == 200, got
        assert got["result"]["data"]["skipped"] == 1

    def test_a_leaf_readable_at_source_prefix_is_admitted_and_only_there(self):
        ep = _world()
        mine = _bound(ep, "c/mine000")
        envelope = snapshot_envelope({"mine000": mine}, [])
        got = _merge(ep, _C, {
            "source_envelope": envelope, "source_prefix": "c/", "target_prefix": "c/copy/",
        })
        assert got["status"] == 200, got
        assert _bound(ep, "c/copy/mine000") == mine
        # `other/` is not C's to read, so naming it as the source is no road.
        envelope = snapshot_envelope({"x": X.compute_hash()}, [])
        got = _merge(ep, _C, {
            "source_envelope": envelope, "source_prefix": "other/", "target_prefix": "c/copy/",
        })
        assert got["status"] == 403, got


class TestTheSourceByHash:
    def test_a_held_snapshot_answers_as_one_not_held(self):
        """§7: *"a held snapshot naming H(X); then one not held → `404
        snapshot_not_found`, both identical."*"""
        ep = _world()
        held = Entity(type="system/tree/snapshot", data={
            "root": build_trie([("x", X.compute_hash())], ep.content_store),
        })
        ep.content_store.put(held)
        got = _merge(ep, _C, {"source": held.compute_hash(), "target_prefix": "c/s/"})
        unheld = _merge(ep, _C, {"source": UNHELD, "target_prefix": "c/s/"})
        assert _answer(got) == _answer(unheld) == (
            404, "snapshot_not_found", "Source snapshot not found",
        )
        # With a source_prefix C reads, it is still not C's current snapshot.
        got = _merge(ep, _C, {
            "source": held.compute_hash(), "source_prefix": "c/", "target_prefix": "c/s/",
        })
        assert _answer(got) == _answer(unheld)

    def test_the_callers_current_snapshot_of_source_prefix_is_admitted(self):
        ep = _world()
        snap = asyncio.run(tree_handler(
            "system/tree", "snapshot", {"data": {"prefix": "c/"}}, _ctx(ep, _C),
        ))["result"]["content_hash"]
        got = _merge(ep, _C, {"source": snap, "source_prefix": "c/", "target_prefix": "c/copy/"})
        assert got["status"] == 200, got
        assert got["result"]["data"]["applied"] == 120
        # An earlier snapshot of the same prefix is just a root (§13.1).
        ep.emit("c/later", Entity(type="test/mine", data={"later": 1}))
        got = _merge(ep, _C, {"source": snap, "source_prefix": "c/", "target_prefix": "c/copy2/"})
        assert got["status"] == 404, got


class TestInteriorNodes:
    def _forged(self, ep: EmitPathway, child: bytes) -> dict:
        """An envelope whose supplied root links to ``child``, supplied not."""
        root = Entity(type="system/tree/snapshot/node", data={
            "map": (1).to_bytes(4, "big"), "data": [child],
        })
        snapshot = Entity(type="system/tree/snapshot", data={"root": root.compute_hash()})
        return {
            "root": snapshot.to_dict(),
            "included": {root.compute_hash(): root.to_dict()},
        }

    def test_a_node_held_for_another_answers_as_a_node_not_held(self):
        """§13.3: *"an interior node held for another principal and not
        supplied, against one not held: identical answers."*"""
        ep = _world()
        other_root = build_trie(
            [(f"o{i:02d}", X.compute_hash()) for i in range(40)], ep.content_store,
        )
        held = _merge(ep, _C, {"source_envelope": self._forged(ep, other_root),
                               "target_prefix": "c/n/"})
        unheld = _merge(ep, _C, {"source_envelope": self._forged(ep, UNHELD),
                                 "target_prefix": "c/n/"})
        for got, missing in ((held, other_root), (unheld, UNHELD)):
            assert got["status"] == 502, got
            assert got["result"]["data"]["code"] == "incomplete_walk"
            assert got["result"]["data"]["missing_hash"] == missing
        assert set(held["result"]["data"]) == set(unheld["result"]["data"])

    def test_nodes_an_envelope_omits_as_the_targets_are_readable(self):
        """*"Nodes an envelope omits because they are unchanged from the target
        are nodes of a trie the principal reads at the target."*"""
        ep = _world()
        snap = asyncio.run(tree_handler(
            "system/tree", "snapshot", {"data": {"prefix": "c/"}}, _ctx(ep, _C),
        ))
        root = snap["result"]["data"]["root"]
        nodes: dict = {}
        collect_trie_entities_except(root, set(), ep.content_store, nodes)
        links = [e for e in load_trie_node(root, ep.content_store)["data"]
                 if isinstance(e, (bytes, bytearray))]
        assert links, "rig: the root must link to an interior node"
        nodes.pop(bytes(links[0]))
        envelope = {"root": snap["result"], "included": nodes}
        got = _merge(ep, _C, {"source_envelope": envelope, "target_prefix": "c/"})
        assert got["status"] == 200, got
        assert got["result"]["data"]["skipped"] == 120


class TestTheConflictHash:
    def test_existing_hash_only_to_a_caller_that_may_get_the_target(self):
        """§7: *"C holds `put`, not `get`, at the target → no `existing_hash`."*"""
        ep = _world()
        ep.emit("w/slot", Entity(type="test/slot", data={"was": 1}))
        incoming = Entity(type="test/slot", data={"is": 2})
        envelope = snapshot_envelope({"slot": incoming.compute_hash()}, [incoming])
        put_only = _cap((["*"], ["c/*"]), (["put"], ["w/*"]))
        got = _merge(ep, put_only, {"source_envelope": envelope, "target_prefix": "w/"})
        assert got["status"] == 200, got
        (conflict,) = got["result"]["data"]["conflicts"].values()
        assert "existing_hash" not in conflict
        assert conflict["incoming_hash"] == incoming.compute_hash()

        reader = _cap((["*"], ["c/*"]), (["put", "get"], ["w/*"]))
        got = _merge(ep, reader, {"source_envelope": envelope, "target_prefix": "w/"})
        (conflict,) = got["result"]["data"]["conflicts"].values()
        assert conflict["existing_hash"] == _bound(ep, "w/slot")


class TestStaging:
    def test_a_refused_merge_and_a_dry_run_persist_nothing(self):
        """§13.3: *"A refused merge, and a `dry_run`, carrying N bytes in
        `included`: the store holds none of them afterwards."*"""
        ep = _world()
        carried = [Entity(type="test/bulk", data={"n": n}) for n in range(16)]
        before = len(ep.content_store)

        # Refused: one leaf names X, which C neither supplied nor reads.
        refused = snapshot_envelope(
            {"x": X.compute_hash(), **{f"b{n}": e.compute_hash() for n, e in enumerate(carried)}},
            carried,
        )
        got = _merge(ep, _C, {"source_envelope": refused, "target_prefix": "c/r/"})
        assert got["status"] == 403, got
        assert len(ep.content_store) == before

        dry = snapshot_envelope({f"b{n}": e.compute_hash() for n, e in enumerate(carried)}, carried)
        got = _merge(ep, _C, {"source_envelope": dry, "target_prefix": "c/d/", "dry_run": True})
        assert got["status"] == 200 and got["result"]["data"]["applied"] == 16, got
        assert len(ep.content_store) == before

        # And a merge that binds persists what it binds — and only that.
        extra = Entity(type="test/bulk", data={"carried": "only"})
        envelope = snapshot_envelope(
            {f"b{n}": e.compute_hash() for n, e in enumerate(carried)}, [*carried, extra],
        )
        got = _merge(ep, _C, {"source_envelope": envelope, "target_prefix": "c/b/"})
        assert got["status"] == 200, got
        assert all(ep.content_store.get(e.compute_hash()) is not None for e in carried)
        assert ep.content_store.get(extra.compute_hash()) is None

    def test_the_whole_bound_set_is_held_before_the_first_binding(self):
        """go ROUTING-2026-11-20-e §2: *"a hook on one binding reads by hash
        what another binding names"* — leaf-by-leaf persistence broke
        `identity_d17_two_peer_one_merge_is_judged_after_its_last_binding`.
        Each hook reads the OTHER leaf at its own binding, in whichever order
        the trie yields them."""
        ep = _world()
        a = Entity(type="test/pair", data={"side": "a"})
        b = Entity(type="test/pair", data={"side": "b"})
        seen: dict[str, bool] = {}

        class _Reader:
            def __init__(self, mine: str, other: bytes) -> None:
                self.mine, self.other = mine, other

            def on_change_sync(self, _event) -> None:
                seen[self.mine] = ep.content_store.get(self.other) is not None

        ep._add_internal_hook(
            _Reader("a", b.compute_hash()), pattern=ep.entity_tree.normalize_uri("c/p/a"),
        )
        ep._add_internal_hook(
            _Reader("b", a.compute_hash()), pattern=ep.entity_tree.normalize_uri("c/p/b"),
        )
        envelope = snapshot_envelope({"a": a.compute_hash(), "b": b.compute_hash()}, [a, b])
        got = _merge(ep, _C, {"source_envelope": envelope, "target_prefix": "c/p/"})
        assert got["status"] == 200, got
        assert seen == {"a": True, "b": True}


def test_a_flat_bindings_snapshot_is_not_a_snapshot():
    """§3.1's snapshot is `{root}`; the v3.x flat form bound hashes no trie
    node declared, and it is gone (no back-compat paths)."""
    ep = _world()
    flat = Entity(type="system/tree/snapshot", data={"bindings": {"x": X.compute_hash()}})
    got = _merge(ep, _C, {"source_envelope": {"root": flat.to_dict(), "included": {}}})
    assert got["status"] == 400, got
    assert got["result"]["data"]["code"] == "invalid_type"
