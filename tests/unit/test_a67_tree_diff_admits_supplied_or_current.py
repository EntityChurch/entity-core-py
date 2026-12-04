"""TREE `diff` admits a snapshot only as SUPPLIED or as the caller's CURRENT one.

entity-system-architecture
`PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ`
Amendment 1 §13.1, the TREE §4.2 row (which replaces DRAFT 3 §12.3's):

    *"A snapshot is admitted by supplied, or as the current snapshot of a
    `prefix` the principal may `get` under. … Point-in-time TREE `diff` of a
    non-current snapshot by hash alone is withdrawn: no peer can tell an old
    root of this prefix from a root of any other prefix."*

and §13.3: *"TREE `diff` of an earlier snapshot by hash, with `prefix`: `404
snapshot_not_found`, identical to an unheld one"*; *"an interior node held for
another principal and not supplied, against one not held: identical
answers"* (core -L Amendment 3 item 5).

§4.2 read *"no path-level authorization"*, so any held root expanded to a full
listing for any caller who named it — Amendment 1 item 4's confirmed road.

The rig is §7's: C holds `get`/`put` on `c/` only; the peer binds X, bytes C
never received, under `other/`.
"""

from __future__ import annotations

import asyncio

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import DispatchOrigin, HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_handlers.tree import tree_handler

PEER = Keypair.from_seed(bytes([0x67]) * 32)
_WIDE = {"grants": [{
    "handlers": {"include": ["*"]}, "operations": {"include": ["*"]},
    "resources": {"include": ["/*/*"]},
}]}
_C = {"grants": [{
    "handlers": {"include": ["system/tree"]}, "operations": {"include": ["*"]},
    "resources": {"include": ["c/*"]},
}]}
UNHELD = b"\x00" + b"\x5a" * 32


def _world() -> EmitPathway:
    ep = EmitPathway(ContentStore(), EntityTree(PEER.peer_id))
    for i in range(40):
        ep.emit(f"other/x{i:02d}", Entity(type="test/secret", data={"x": i}))
        ep.emit(f"c/mine{i:02d}", Entity(type="test/mine", data={"i": i}))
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


def _run(ctx: HandlerContext, op: str, data: dict) -> dict:
    return asyncio.run(tree_handler("system/tree", op, {"data": data}, ctx))


def _snapshot(ep: EmitPathway, cap: dict, prefix: str) -> tuple[bytes, dict]:
    """A snapshot ``cap`` takes now — HELD here, entity and nodes — with its
    hash and the nodes it bundles."""
    got = _run(_ctx(ep, cap), "snapshot", {"prefix": prefix})
    assert got["status"] == 200, got
    ep.content_store.put(Entity.from_wire_dict(got["result"])[0])
    return got["result"]["content_hash"], got.get("envelope_included") or {}


def _answer(got: dict) -> tuple[int, str, str]:
    data = got["result"]["data"]
    return got["status"], data.get("code"), data.get("message")


def test_a_held_snapshot_named_by_hash_answers_as_one_not_held():
    ep = _world()
    other, _nodes = _snapshot(ep, _WIDE, "other/")  # the peer's own, held
    named = _run(_ctx(ep, _C), "diff", {"base": other, "target": other})
    unheld = _run(_ctx(ep, _C), "diff", {"base": UNHELD, "target": UNHELD})
    assert _answer(named) == _answer(unheld) == (
        404, "snapshot_not_found", "Base snapshot not found",
    )
    # And with a prefix C does read: `other/`'s snapshot is not C's current
    # snapshot of `c/`, so it is not admitted through that anchor either.
    named = _run(_ctx(ep, _C), "diff", {"base": other, "target": other, "prefix": "c/"})
    assert _answer(named) == _answer(unheld)


def test_the_callers_current_snapshot_of_a_prefix_it_reads_is_admitted():
    ep = _world()
    current, _nodes = _snapshot(ep, _C, "c/")
    got = _run(_ctx(ep, _C), "diff", {"base": current, "target": current, "prefix": "c/"})
    assert got["status"] == 200, got
    assert got["result"]["data"]["unchanged"] == 40
    # Without the prefix there is no anchor: admitted by supplied only.
    got = _run(_ctx(ep, _C), "diff", {"base": current, "target": current})
    assert got["status"] == 404, got


def test_an_earlier_snapshot_of_the_prefix_is_not_admitted_by_hash():
    """§13.3's row: no version arm — the earlier root is just a root."""
    ep = _world()
    earlier, _nodes = _snapshot(ep, _C, "c/")
    ep.emit("c/new", Entity(type="test/mine", data={"new": 1}))
    current, _nodes = _snapshot(ep, _C, "c/")
    got = _run(_ctx(ep, _C), "diff", {"base": earlier, "target": current, "prefix": "c/"})
    unheld = _run(_ctx(ep, _C), "diff", {"base": UNHELD, "target": current, "prefix": "c/"})
    assert _answer(got) == _answer(unheld)
    assert got["status"] == 404


def test_a_prefix_the_caller_may_not_get_anchors_nothing():
    ep = _world()
    other, _nodes = _snapshot(ep, _WIDE, "other/")
    got = _run(_ctx(ep, _C), "diff", {"base": other, "target": other, "prefix": "other/"})
    assert got["status"] == 404, got


def test_a_supplied_snapshot_and_its_supplied_nodes_are_admitted():
    """The carried case: C diffs two snapshots it took earlier by carrying them."""
    ep = _world()
    earlier, nodes_a = _snapshot(ep, _C, "c/")
    snap_a = ep.content_store.get(earlier).to_dict()
    ep.emit("c/new", Entity(type="test/mine", data={"new": 1}))
    current, _nodes = _snapshot(ep, _C, "c/")
    carried = {earlier: snap_a, **nodes_a}
    # The base is supplied; the target is C's current one, read through the
    # anchor. The diff's nodes come from both.
    got = _run(
        _ctx(ep, _C, carried), "diff",
        {"base": earlier, "target": current, "prefix": "c/"},
    )
    assert got["status"] == 200, got
    assert list(got["result"]["data"]["added"]) == ["new"]


def test_a_supplied_snapshot_naming_a_held_root_reads_no_held_node():
    """Core -L Amendment 3 item 5: *"A node that is neither [supplied nor
    readable] answers as a node not held, at the same step."* C builds a
    snapshot entity over the root of a trie held for someone else — a
    snapshot is a small entity, and anyone who knows a root can build one."""
    ep = _world()
    other, _nodes = _snapshot(ep, _WIDE, "other/")
    held_root = ep.content_store.get(other).data["root"]
    forged = Entity(type="system/tree/snapshot", data={"root": held_root})
    unheld = Entity(type="system/tree/snapshot", data={"root": UNHELD})

    def diff(snap: Entity) -> dict:
        h = snap.compute_hash()
        return _run(_ctx(ep, _C, {h: snap.to_dict()}), "diff", {"base": h, "target": h})

    held_answer, unheld_answer = diff(forged), diff(unheld)
    for got, snap, root in ((held_answer, forged, held_root), (unheld_answer, unheld, UNHELD)):
        assert got["status"] == 502, got
        data = got["result"]["data"]
        assert data["code"] == "incomplete_walk"
        assert (data["missing_hash"], data["declared_by"]) == (root, snap.compute_hash())
    # One answer for both: the bodies differ only in the hashes they name.
    assert set(held_answer["result"]["data"]) == set(unheld_answer["result"]["data"])


def test_the_peers_own_act_reads_its_store():
    """No presented capability: not at a caller's request (S-15's reading)."""
    ep = _world()
    other, _nodes = _snapshot(ep, _WIDE, "other/")
    ctx = _ctx(ep, {})
    ctx.origin = DispatchOrigin.PEER  # core -C Amendment 1: stated, not inferred
    got = _run(ctx, "diff", {"base": other, "target": other})
    assert got["status"] == 200, got
    assert got["result"]["data"]["unchanged"] == 40


def test_no_capability_not_marked_the_peers_own_reads_nothing():
    """Core -C Amendment 1: absent alone is not the peer's own act. ⛔ This
    diff listed forty bindings of a root the caller only named."""
    ep = _world()
    other, _nodes = _snapshot(ep, _WIDE, "other/")
    got = _run(_ctx(ep, {}), "diff", {"base": other, "target": other})
    assert got["status"] == 403, got
    assert got["result"]["data"]["code"] == "capability_denied"


def test_a_malformed_prefix_is_refused():
    ep = _world()
    got = _run(_ctx(ep, _C), "diff", {"base": UNHELD, "target": UNHELD, "prefix": "c"})
    assert got["status"] == 400
    assert got["result"]["data"]["code"] == "invalid_prefix"


def test_resolve_supplied_never_reads_the_store():
    ep = _world()
    held = ep.content_store.get(ep.entity_tree.get(ep.entity_tree.normalize_uri("other/x00")))
    ctx = _ctx(ep, _C)
    assert ctx.resolve_carried(held.compute_hash()) is not None
    assert ctx.resolve_supplied(held.compute_hash()) is None
    # A member filed under a key it does not hash to supplies nothing.
    mine = Entity(type="test/mine", data={"carried": 1})
    ctx = _ctx(ep, _C, {held.compute_hash(): mine.to_dict()})
    assert ctx.resolve_supplied(held.compute_hash()) is None
    ctx = _ctx(ep, _C, {mine.compute_hash(): mine.to_dict()})
    assert ctx.resolve_supplied(mine.compute_hash()).data == {"carried": 1}
