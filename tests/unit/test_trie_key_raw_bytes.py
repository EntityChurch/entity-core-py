"""A trie key is routed, stored and compared by its own bytes (TK-1..TK-4).

`EXTENSION-TREE` 4.19 §3.1 (also §3.4.2, §3.7.1, §12.1): the routing input is
``UTF-8-bytes(relative_key)``, the key exactly as bound, and a bucket is sorted
bytewise over the key as bound. py applied NFC (``canonical_normalize``), go
and rust apply nothing, so a key holding a decomposed character gave py a
different root.

The expected roots here are built from §3.1's formula directly, a
node at the position ``SHA-256(UTF-8-bytes(key))`` selects, never from
``hash_bytes_of``, so a regression in the routing helper cannot pass them.
"""

from __future__ import annotations

import hashlib
import unicodedata

import pytest

from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.trie import (
    TRIE_NODE_TYPE,
    build_trie,
    collect_all_bindings,
    hash_bytes_of,
    trie_put,
)

# Words whose composed and decomposed spellings differ in bytes. The first one
# whose two spellings route to different level-0 positions is the
# discriminating key, so the rows cannot pass by a coincidence of buckets.
_CANDIDATES = ["é", "café", "naïve", "über", "résumé"]


def _level0(key: str) -> int:
    return hashlib.sha256(key.encode("utf-8")).digest()[0] >> 3


def _discriminating_pair() -> tuple[str, str]:
    for composed in _CANDIDATES:
        decomposed = unicodedata.normalize("NFD", composed)
        assert composed != decomposed
        if _level0(composed) != _level0(decomposed):
            return composed, decomposed
    raise AssertionError("no candidate routes its two spellings apart")


COMPOSED, DECOMPOSED = _discriminating_pair()


@pytest.fixture
def cs() -> ContentStore:
    return ContentStore()


def _value(cs: ContentStore, tag: str) -> bytes:
    return cs.put(Entity(type="test/value", data={"tag": tag}))


def _single_binding_root(cs: ContentStore, key: str, value: bytes) -> bytes:
    """The root of a one-binding trie, by the proposal's formula alone."""
    # §3.1 fixture #2: position p sets bit p of the big-endian 32-bit map.
    bitmap = (1 << _level0(key)).to_bytes(4, "big")
    node = Entity(type=TRIE_NODE_TYPE, data={"map": bitmap, "data": [[[key, value]]]})
    return cs.put(node)


def test_the_routing_input_is_the_key_as_bound():
    assert hash_bytes_of(DECOMPOSED) == hashlib.sha256(DECOMPOSED.encode("utf-8")).digest()
    assert hash_bytes_of(DECOMPOSED) != hash_bytes_of(COMPOSED)


def test_tk1_a_decomposed_key_is_routed_by_its_own_bytes(cs):
    value = _value(cs, "one")
    root = build_trie([(DECOMPOSED, value)], cs)
    assert root == _single_binding_root(cs, DECOMPOSED, value)


def test_tk2_both_spellings_are_two_bindings_with_one_root(cs):
    a, b = _value(cs, "composed"), _value(cs, "decomposed")
    forward = build_trie([(COMPOSED, a), (DECOMPOSED, b)], cs)
    backward = build_trie([(DECOMPOSED, b), (COMPOSED, a)], cs)
    assert forward == backward
    bindings = dict(collect_all_bindings(forward, "", cs))
    assert bindings == {COMPOSED: a, DECOMPOSED: b}
    # The one root: each spelling in its own bucket at its own bytes' position.
    # Under NFC both spellings shared the composed key's position.
    placed = sorted([(_level0(COMPOSED), COMPOSED, a), (_level0(DECOMPOSED), DECOMPOSED, b)])
    bitmap = sum(1 << p for p, _, _ in placed).to_bytes(4, "big")
    expected = Entity(
        type=TRIE_NODE_TYPE,
        data={"map": bitmap, "data": [[[k, v]] for _, k, v in placed]},
    )
    assert forward == cs.put(expected)

    tree = EntityTree(local_peer_id="2KpeerTK")
    tree.set(f"data/{COMPOSED}", a)
    tree.set(f"data/{DECOMPOSED}", b)
    assert tree.get(f"data/{COMPOSED}") == a
    assert tree.get(f"data/{DECOMPOSED}") == b


def test_tk2_a_bucket_is_ordered_by_the_bound_bytes(cs):
    """The proposal's open item 1: a bucket sorts by key, over the bound bytes.

    The bucket sort is ``str`` order, which is code-point order, which UTF-8
    preserves. Keys cannot be steered into one bucket through the API, so this
    asserts the two orders agree on keys where NFC and NFD differ.
    """
    keys = [COMPOSED, DECOMPOSED, "e", "f", "ée", "é́"]
    assert sorted(keys) == sorted(keys, key=lambda k: k.encode("utf-8"))


def test_tk3_an_ascii_key_is_unchanged(cs):
    value = _value(cs, "ascii")
    root = build_trie([("cafe", value)], cs)
    assert root == _single_binding_root(cs, "cafe", value)


def test_tk4_a_subset_root_under_a_prefix_filters_the_bound_bytes(cs):
    """§3.7.1: the subset root over the keys under ``docs/``, relative to it."""
    a, b, other = _value(cs, "a"), _value(cs, "b"), _value(cs, "other")
    full = [(f"docs/{COMPOSED}", a), (f"docs/{DECOMPOSED}", b), ("misc/x", other)]
    subset = [(k[len("docs/"):], h) for k, h in full if k.startswith("docs/")]
    root = build_trie(subset, cs)
    incremental = trie_put(build_trie([(DECOMPOSED, b)], cs), COMPOSED, a, cs)
    assert root == incremental
    assert dict(collect_all_bindings(root, "docs", cs)) == {
        f"docs/{COMPOSED}": a,
        f"docs/{DECOMPOSED}": b,
    }
    # The decomposed binding alone is the node at its own bytes' position.
    assert build_trie([(DECOMPOSED, b)], cs) == _single_binding_root(cs, DECOMPOSED, b)


# -----------------------------------------------------------------------------
# go's TK rows, through the tree handler's `snapshot` (go `tree_trie_keys.go`)
# -----------------------------------------------------------------------------
#
# go's TK-2 adds a third key, "f48", because the draft's two spellings never
# share a level-0 bucket and so cannot test bucket order (go -09-g §2: "Py's
# NFC fails it"). "f48" shares the decomposed key's slot 23: by the bound
# bytes that bucket is 65 CC 81 then 66 34 38; under NFC, C3 A9 sorts after
# "f48". The expected roots are written out node by node, never built by the
# trie code, and the root is the one the `snapshot` operation answers.

GO_DECOMPOSED = "e\u0301"  # 65 CC 81
GO_COMPOSED = "\u00e9"  # C3 A9
GO_BUCKET_MATE = "f48"


def _snapshot_root(cs: ContentStore, bindings: dict[str, bytes], prefix: str) -> bytes:
    """Bind each path through the emit pathway, then take the tree handler's
    snapshot over ``prefix``, as go's rows read a peer's root."""
    import asyncio

    from entity_core.handlers.context import HandlerContext
    from entity_core.storage.emit import EmitPathway
    from entity_core.storage.tree_registry import TreeRegistry
    from entity_handlers.tree import tree_handler

    tree = EntityTree("2KpeerTK")
    pathway = EmitPathway(cs, tree)
    for path, h in bindings.items():
        pathway.emit(path, cs.get(h))
    allow = {"grants": [{
        "handlers": {"include": ["*"]}, "resources": {"include": ["*"]},
        "operations": {"include": ["*"]},
    }]}
    ctx = HandlerContext(
        local_peer_id="2KpeerTK", remote_peer_id="2KpeerTK", handler_grant=allow,
        caller_capability=allow, emit_pathway=pathway,
        tree_registry=TreeRegistry(tree, cs), handler_pattern="system/tree",
    )
    r = asyncio.run(tree_handler("system/tree", "snapshot", {"data": {"prefix": prefix}}, ctx))
    assert r["status"] == 200, r
    return r["result"]["data"]["root"]


def _node(cs: ContentStore, buckets: dict[int, list[tuple[str, bytes]]]) -> bytes:
    """One trie node: ``buckets`` by level-0 position, each in the order given."""
    bitmap = sum(1 << p for p in buckets).to_bytes(4, "big")
    data = [[[k, v] for k, v in buckets[p]] for p in sorted(buckets)]
    return cs.put(Entity(type=TRIE_NODE_TYPE, data={"map": bitmap, "data": data}))


def test_go_tk_keys_land_where_go_says():
    assert GO_DECOMPOSED.encode() == b"e\xcc\x81" and GO_COMPOSED.encode() == b"\xc3\xa9"
    assert _level0(GO_DECOMPOSED) == _level0(GO_BUCKET_MATE) == 23
    assert _level0(GO_COMPOSED) == 9


def test_go_tk_3_control_an_ascii_key(cs):
    v = _value(cs, "value 0")
    root = _snapshot_root(cs, {"v/tk3/e": v}, "v/tk3/")
    assert root == _node(cs, {_level0("e"): [("e", v)]})


def test_go_tk_1_a_decomposed_key_is_routed_by_its_own_bytes(cs):
    v = _value(cs, "value 0")
    root = _snapshot_root(cs, {f"v/tk1/{GO_DECOMPOSED}": v}, "v/tk1/")
    assert root == _node(cs, {23: [(GO_DECOMPOSED, v)]})
    assert root != _node(cs, {9: [(GO_COMPOSED, v)]}), "routed by U+00E9: the key was normalized"


def test_go_tk_2_two_spellings_and_a_bucket_ordered_by_the_bound_bytes(cs):
    a, b, c = _value(cs, "value 0"), _value(cs, "value 1"), _value(cs, "value 2")
    root = _snapshot_root(cs, {
        f"v/tk2/{GO_COMPOSED}": a, f"v/tk2/{GO_DECOMPOSED}": b, f"v/tk2/{GO_BUCKET_MATE}": c,
    }, "v/tk2/")
    assert root == _node(cs, {9: [(GO_COMPOSED, a)], 23: [(GO_DECOMPOSED, b), (GO_BUCKET_MATE, c)]})
    # The order an NFC sort would give is another root.
    assert root != _node(cs, {9: [(GO_COMPOSED, a)], 23: [(GO_BUCKET_MATE, c), (GO_DECOMPOSED, b)]})
    assert dict(collect_all_bindings(root, "", cs)) == {
        GO_COMPOSED: a, GO_DECOMPOSED: b, GO_BUCKET_MATE: c,
    }


def test_go_tk_4_a_subset_by_a_prefix_holding_the_decomposed_key(cs):
    a, b = _value(cs, "value 0"), _value(cs, "value 1")
    bound = {f"v/tk4/{GO_DECOMPOSED}/x": a, f"v/tk4/{GO_COMPOSED}/x": b}
    root = _snapshot_root(cs, bound, f"v/tk4/{GO_DECOMPOSED}/")
    assert root == _node(cs, {_level0("x"): [("x", a)]})
