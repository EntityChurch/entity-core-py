"""EXTENSION-REVISION 3.21's rows (§11.2a), in process.

3.21 folds FOLLOWING Amendments 11–15: a merge decides from content and never
from a version hash (§4.4.4, *The order at a path*), a criss-cross merges
against a virtual base that decides nothing (§3.3), a delete against an edit
left open binds the edit (§2.3), a transcription's check and binding at a path
are one step (§4.4.4 invariant (2)), and a version is placed by the content
versions under it (§3.4), so `since` is a list (§4.4.6, §4.4.8).

⛔ py ordered the two heads by version hash and every choice at a path
followed; took the smallest-hash member of *M* as the base; bound the deletion
marker at an open delete against an edit about half the time; checked out
unconditionally; and passed its remote pointer as `since`.

Where a row names a mutation, the fixture is built so the mutation would
decide differently, and that is asserted first: the version-hash order of the
two pairs of heads is opposite, or the smallest-hash member holds the other
write. The two seam rows run their mutation.

Peers here are trees over one content store: each holds every version the
others made, as a pull would leave it.
"""

from __future__ import annotations

from itertools import count
from typing import Any

import pytest

import entity_handlers.revision as revision
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import ExecuteResult, HandlerContext
from entity_core.peer.extensions import ExtensionContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.tree_registry import TreeRegistry
from entity_core.storage.trie import build_trie, collect_all_bindings
from entity_core.types.deletion_marker import deletion_marker_hash, is_deletion_marker
from entity_core.utils.ecf import (
    ALG_ECFV1_SHA256,
    ALG_ECFV1_SHA384,
    compute_ecf_hash,
    get_hash_digest,
)
from entity_handlers.auto_version import REVISION_CONFIG_TYPE, AutoVersionExtension
from entity_handlers.revision import (
    CONFLICT_TYPE,
    VERSION_ENTRY_TYPE,
    VersionRelationship,
    _check_relationship,
    _compute_prefix_hash,
    _config_path_for_prefix,
    _conflict_path,
    _find_merge_base,
    _head_path,
    _remote_head_path,
    keep_both_name,
    revision_handler,
    sorted_parents,
)
from entity_handlers.root_tracker import (
    TRACKING_CONFIG_PREFIX,
    TRACKING_CONFIG_TYPE,
    RootTrackerExtension,
)
from tests.own_code_grants import grant_own_code
from tests.peer_ids import fixture_peer_id

PREFIX = "doc/"
REMOTE_PEER = fixture_peer_id("revision_3_21_rows-remote")
OPEN = {"grants": [{
    "handlers": {"include": ["*"]},
    "resources": {"include": ["*"]},
    "operations": {"include": ["*"]},
}]}
_n = count()


def _peer(cs: ContentStore, peer_id: str | None = None) -> HandlerContext:
    keypair = Keypair.generate()
    emit = EmitPathway(cs, EntityTree(peer_id or keypair.peer_id))
    grant_own_code(emit, keypair, "system/revision")
    return _peer_on(emit)


def _peer_on(emit: EmitPathway) -> HandlerContext:
    return HandlerContext(
        local_peer_id=emit.entity_tree.local_peer_id, remote_peer_id="caller",
        handler_grant=OPEN, caller_capability=OPEN, emit_pathway=emit,
        tree_registry=TreeRegistry(emit.entity_tree, emit.content_store),
        handler_pattern="system/revision", serve_bound_for=lambda _p: OPEN,
    )


def _doc(cs: ContentStore, **data: Any) -> bytes:
    return cs.put(Entity(type="test/file", data=data))


def _version(cs: ContentStore, bindings: dict[str, bytes], parents: list[bytes]) -> bytes:
    root = build_trie(sorted(bindings.items()), cs)
    return cs.put(Entity(type=VERSION_ENTRY_TYPE, data={
        "root": root, "parents": sorted_parents(parents),
    }))


def _cross_link(cs: ContentStore, *parents: bytes) -> bytes:
    root = cs.get(parents[0]).data["root"]
    return cs.put(Entity(type=VERSION_ENTRY_TYPE, data={
        "root": root, "parents": sorted_parents(list(parents)),
    }))


def _bindings(cs: ContentStore, version: bytes) -> dict[str, bytes]:
    return dict(collect_all_bindings(cs.get(version).data["root"], "", cs))


def _set_head(ctx: HandlerContext, version: bytes) -> None:
    """Head at ``version``, and the live tree as it binds: a transcription
    moves only paths that still hold what head's trie binds."""
    tree = ctx.emit_pathway.entity_tree
    tree.set(
        tree.normalize_uri(_head_path(_compute_prefix_hash(ctx, PREFIX))),
        ctx.emit_pathway.content_store.put(Entity(type="system/hash", data={"hash": version})),
    )
    for path, h in _bindings(ctx.emit_pathway.content_store, version).items():
        if not is_deletion_marker(h):
            tree.set(tree.normalize_uri(PREFIX + path), h)


def _head(ctx: HandlerContext) -> bytes:
    tree = ctx.emit_pathway.entity_tree
    h = tree.get(tree.normalize_uri(_head_path(_compute_prefix_hash(ctx, PREFIX))))
    return ctx.emit_pathway.content_store.get(h).data["hash"]


def _fetched(ctx: HandlerContext, version: bytes) -> None:
    """Bind ``version`` under a remote ref, as a fetch would leave it."""
    tree = ctx.emit_pathway.entity_tree
    tree.set(tree.normalize_uri(_remote_head_path(_compute_prefix_hash(ctx, PREFIX), "other")), version)


async def _merge(ctx: HandlerContext, remote: bytes, **extra: Any) -> dict[str, Any]:
    _fetched(ctx, remote)
    answer = await revision_handler(
        "system/revision", "merge",
        {"data": {"prefix": PREFIX, "remote_version": remote, **extra}}, ctx,
    )
    assert answer["status"] == 200, answer
    return answer["result"]["data"]


def _live(ctx: HandlerContext, path: str) -> bytes | None:
    tree = ctx.emit_pathway.entity_tree
    return tree.get(tree.normalize_uri(PREFIX + path))


def _conflict(ctx: HandlerContext, path: str) -> Entity | None:
    tree = ctx.emit_pathway.entity_tree
    h = tree.get(tree.normalize_uri(_conflict_path(_compute_prefix_hash(ctx, PREFIX), path)))
    return ctx.emit_pathway.content_store.get(h) if h is not None else None


def _rule(**entry: Any) -> Entity:
    return Entity(type="system/revision/merge-rule", data={"rules": [{"pattern": "*", **entry}]})


def _hex8(h: bytes) -> str:
    return get_hash_digest(h)[:4].hex()


# =============================================================================
# The order at a path (§4.4.4; FOLLOWING §22.3)
# =============================================================================


def _two_pairs(cs: ContentStore, base_extra: dict[str, bytes] | None = None):
    """Concurrent writes ``x``, ``y`` at ``f`` over a base, each side also
    carrying a change of its own, so two pairs of heads meet the same two
    writes: ``(X1, Y)`` and ``(Y1, X)``. Retried until the version-hash order
    of the two pairs is opposite, so a rank by version hash binds a different
    entity at ``f`` in each."""
    while True:
        n = next(_n)
        base_b = {"f": _doc(cs, c=f"0-{n}"), **(base_extra or {})}
        base = _version(cs, base_b, [])
        x, y = _doc(cs, c=f"x-{n}"), _doc(cs, c=f"y-{n}")
        big_x = _version(cs, {**base_b, "f": x}, [base])
        big_y = _version(cs, {**base_b, "f": y}, [base])
        x1 = _version(cs, {**base_b, "f": x, "a": _doc(cs, c=f"a-{n}")}, [big_x])
        y1 = _version(cs, {**base_b, "f": y, "c": _doc(cs, c=f"c-{n}")}, [big_y])
        if (x1 < big_y) != (big_x < y1):
            return {"base": base, "x": x, "y": y, "X": big_x, "Y": big_y, "X1": x1, "Y1": y1}


class TestRevKeepBothByContent:
    """`REV-KEEP-BOTH-BY-CONTENT`: one entity at the path at every peer, the
    smaller content hash, and the other beside it under one name. Red under a
    rank by version hash: the two pairs' version orders are opposite."""

    @pytest.mark.asyncio
    async def test_three_peers_two_orders_one_entity_at_the_path(self) -> None:
        cs = ContentStore()
        w = _two_pairs(cs)
        low, high = sorted((w["x"], w["y"]))
        copy = keep_both_name("f", _hex8(high))
        for mine, theirs in ((w["X1"], w["Y"]), (w["Y1"], w["X"]), (w["X"], w["Y"])):
            peer = _peer(cs)
            _set_head(peer, mine)
            data = await _merge(peer, theirs, strategy="keep-both")
            assert data["status"] == "merged", data
            merged = _bindings(cs, data["version"])
            assert merged["f"] == low, "the path is not the smaller content hash"
            assert merged[copy] == high, "the other is not beside it under the one name"
            assert _live(peer, "f") == low


class TestRevConflictSideByContent:
    """`REV-CONFLICT-SIDE-BY-CONTENT`: one unresolved conflict reached by two
    pairs of heads whose version-hash order is opposite binds one entity at
    the path in both results, and that entity is the conflict's `local`."""

    @pytest.mark.asyncio
    async def test_both_pairs_bind_low(self) -> None:
        cs = ContentStore()
        w = _two_pairs(cs)
        low, high = sorted((w["x"], w["y"]))
        for mine, theirs, my_entity in ((w["X1"], w["Y"], w["x"]), (w["Y1"], w["X"], w["y"])):
            peer = _peer(cs)
            _set_head(peer, mine)
            data = await _merge(peer, theirs, strategy="manual")
            assert data["status"] == "merged_with_conflicts", data
            assert _bindings(cs, data["version"])["f"] == low
            conflict = _conflict(peer, "f")
            assert conflict is not None and conflict.type == CONFLICT_TYPE
            assert (conflict.data["local"], conflict.data["remote"]) == (low, high)
            side = conflict.data["caller_side"]
            assert conflict.data[side] == my_entity, "caller_side does not name this peer's entity"
            heads = {"local": conflict.data["version_local"], "remote": conflict.data["version_remote"]}
            assert heads[side] == mine


class TestTheOrderIsTheFloorFormats:
    """§4.4.4: *"the floor format, compared as unsigned bytes"*, for sides
    homed at SHA-384 too (FOLLOWING §24.6, rust's reading). Drawn so the two
    SHA-384 hashes and the two floor hashes order the sides opposite ways,
    which is where go's validator fixture at `b8589af0` (native hashes) and
    the text disagree."""

    def test_two_sha384_entities_are_ordered_by_their_floor_hashes(self) -> None:
        cs = ContentStore()
        for n in count():
            a = Entity(type="test/file", data={"c": f"a-{n}"}, hash_algorithm=ALG_ECFV1_SHA384)
            b = Entity(type="test/file", data={"c": f"b-{n}"}, hash_algorithm=ALG_ECFV1_SHA384)
            ha, hb = cs.put(a), cs.put(b)
            fa = compute_ecf_hash({"type": a.type, "data": a.data}, ALG_ECFV1_SHA256)
            fb = compute_ecf_hash({"type": b.type, "data": b.data}, ALG_ECFV1_SHA256)
            if (ha < hb) != (fa < fb):
                break
        low = ha if fa < fb else hb
        assert revision._order_at_path(cs, ha, hb, "deterministic")[0] == low
        assert revision._order_at_path(cs, hb, ha, "deterministic")[0] == low


class TestPerCallStrategyDecidesOnlyEditAgainstEdit:
    """§4.4.4 *Per-call values*: a per-call `strategy` decides every
    edit-against-edit path. ⛔ py applied a per-call `source-wins` to every
    path the heads bound differently, so a path only this side changed took
    the other side's stale entity."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("strategy", ["source-wins", "target-wins"])
    async def test_a_path_one_side_changed_keeps_the_change(self, strategy: str) -> None:
        cs = ContentStore()
        b = {"mine": _doc(cs, c="0"), "theirs": _doc(cs, c="0")}
        base = _version(cs, b, [])
        mine = _version(cs, {**b, "mine": _doc(cs, c="M")}, [base])
        theirs = _version(cs, {**b, "theirs": _doc(cs, c="T")}, [base])
        peer = _peer(cs)
        _set_head(peer, mine)
        data = await _merge(peer, theirs, strategy=strategy)
        merged = _bindings(cs, data["version"])
        assert cs.get(merged["mine"]).data == {"c": "M"}
        assert cs.get(merged["theirs"]).data == {"c": "T"}


# =============================================================================
# The merge base (§3.3; FOLLOWING §22.4, §23.5, §24.3)
# =============================================================================


def _criss_cross(cs: ContentStore) -> dict[str, bytes]:
    """`R` binds `a`, `b`; `P` writes `a` = `A`, `Q` writes `b` = `B`; both
    heads merged `P` and `Q` alike, one with a file of its own, and one side
    then edits `a` to `A'`. *M* = {`P`, `Q`}. Retried until `Q`, which holds
    `B` and the old `a`, is the smaller hash: the base R-3 chose."""
    while True:
        n = next(_n)
        a0, b0 = _doc(cs, c=f"a0-{n}"), _doc(cs, c=f"b0-{n}")
        big_a, big_b, a2 = _doc(cs, c=f"A-{n}"), _doc(cs, c=f"B-{n}"), _doc(cs, c=f"A2-{n}")
        r = _version(cs, {"a": a0, "b": b0}, [])
        p = _version(cs, {"a": big_a, "b": b0}, [r])
        q = _version(cs, {"a": a0, "b": big_b}, [r])
        if q > p:
            continue
        h1 = _version(cs, {"a": big_a, "b": big_b}, [p, q])
        h2 = _version(cs, {"a": big_a, "b": big_b, "s": _doc(cs, c=f"s-{n}")}, [p, q])
        h1e = _version(cs, {"a": a2, "b": big_b}, [h1])
        return {"P": p, "Q": q, "H1e": h1e, "H2": h2, "A2": a2, "B": big_b}


class TestRevCrissCrossVirtualBase:
    """`REV-CRISS-CROSS-VIRTUAL-BASE`: the merge binds `A'` with no conflict
    and no copy. Red under the smallest-hash member as the base: that member
    is `Q`, which holds the old `a`, so `a` reads as changed on both sides."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("strategy", ["keep-both", "manual", None])
    async def test_a_later_edit_merges_cleanly(self, strategy: str | None) -> None:
        cs = ContentStore()
        w = _criss_cross(cs)
        peer = _peer(cs)
        name, _bindings_, shallow = _find_merge_base(
            peer, frozenset({w["H1e"]}), frozenset({w["H2"]}),
        )
        assert shallow is None and name not in (w["P"], w["Q"]), "the base is a member of M"
        _set_head(peer, w["H1e"])
        data = await _merge(peer, w["H2"], **({"strategy": strategy} if strategy else {}))
        assert data["status"] == "merged", data
        merged = _bindings(cs, data["version"])
        assert merged["a"] == w["A2"] and merged["b"] == w["B"]
        assert not [p for p in merged if ".keep-both-" in p]
        assert _conflict(peer, "a") is None


def _three_members(cs: ContentStore) -> dict[str, Any]:
    n = next(_n)
    r = _version(cs, {"k": _doc(cs, c=f"k-{n}")}, [])
    members = {}
    for tag in ("p", "q", "s"):
        members[tag] = _version(cs, {"k": _bindings(cs, r)["k"], tag: _doc(cs, c=f"{tag}-{n}")}, [r])
    union = {"k": _bindings(cs, r)["k"]}
    for tag, m in members.items():
        union[tag] = _bindings(cs, m)[tag]
    m_list = list(members.values())
    h1 = _version(cs, {**union, "h": _doc(cs, c=f"h1-{n}")}, m_list)
    h2 = _version(cs, {**union, "h": _doc(cs, c=f"h2-{n}")}, m_list)
    return {"members": m_list, "union": union, "H1": h1, "H2": h2}


async def _find_ancestor(peer: HandlerContext, a: bytes, b: bytes) -> bytes | None:
    _set_head(peer, a)
    _fetched(peer, b)
    r = await revision_handler(
        "system/revision", "find-ancestor",
        {"data": {"prefix": PREFIX, "version_a": a, "version_b": b}}, peer,
    )
    assert r["status"] == 200, r
    return r["result"]["data"]["ancestor"]


class TestRevVirtualBaseOrder:
    """`REV-VIRTUAL-BASE-ORDER`: *M* of three members gives one virtual root,
    and `find-ancestor` answers one hash, the text's: `{root, parents:
    sorted(M)}`."""

    @pytest.mark.asyncio
    async def test_one_hash_from_either_side_at_two_peers(self) -> None:
        cs = ContentStore()
        w = _three_members(cs)
        expected = Entity(type=VERSION_ENTRY_TYPE, data={
            "root": build_trie(sorted(w["union"].items()), ContentStore()),
            "parents": sorted_parents(w["members"]),
        }).compute_hash()
        answers = {
            await _find_ancestor(_peer(cs), w["H1"], w["H2"]),
            await _find_ancestor(_peer(cs), w["H2"], w["H1"]),
        }
        assert answers == {expected}
        assert expected not in w["members"]

    @pytest.mark.asyncio
    async def test_the_virtual_base_is_never_stored(self) -> None:
        """§3.3: a peer MAY store it and MUST NOT make it a head; py stores
        nothing, not even its trie."""
        cs = ContentStore()
        w = _three_members(cs)
        peer = _peer(cs)
        before = len(cs._store)
        await _find_ancestor(peer, w["H1"], w["H2"])
        assert len(cs._store) == before + 1  # the head pointer entity alone


def _both_changed(cs: ContentStore) -> dict[str, Any]:
    """An inner merge whose members both changed `k` (a keep-both copy under
    a deciding merge) and `m` (a clean field merge under three-way), and where
    only `P` changed `c`."""
    n = next(_n)
    k0 = _doc(cs, c=f"k0-{n}")
    m0 = cs.put(Entity(type="test/record", data={"x": 0, "y": 0, "n": n}))
    c0, c1 = _doc(cs, c=f"c0-{n}"), _doc(cs, c=f"c1-{n}")
    r = _version(cs, {"k": k0, "m": m0, "c": c0}, [])
    mp = cs.put(Entity(type="test/record", data={"x": 1, "y": 0, "n": n}))
    mq = cs.put(Entity(type="test/record", data={"x": 0, "y": 1, "n": n}))
    p = _version(cs, {"k": _doc(cs, c=f"kP-{n}"), "m": mp, "c": c1}, [r])
    q = _version(cs, {"k": _doc(cs, c=f"kQ-{n}"), "m": mq, "c": c0}, [r])
    h1 = _version(cs, {"k": k0, "m": m0, "c": c1, "h": _doc(cs, c=f"h1-{n}")}, [p, q])
    h2 = _version(cs, {"k": k0, "m": m0, "c": c1, "h": _doc(cs, c=f"h2-{n}")}, [p, q])
    return {"H1": h1, "H2": h2, "k0": k0, "m0": m0, "c1": c1, "P": p, "Q": q}


class TestRevVirtualBaseDecidesNothing:
    """`REV-VIRTUAL-BASE-DECIDES-NOTHING` and `REV-VIRTUAL-BASE-CLEAN-TAKE`."""

    def test_both_changed_binds_the_inner_base_and_no_copy(self) -> None:
        """Under 23.2's inner result `k` would hold `low` with `high` beside
        it, and `m` the merged record (asserted mergeable first)."""
        cs = ContentStore()
        w = _both_changed(cs)
        peer = _peer(cs)
        assert revision._three_way_fields(
            cs, w["m0"], _bindings(cs, w["P"])["m"], _bindings(cs, w["Q"])["m"], store=False,
        ) is not None, "the fixture's record must be one a deciding merge would merge"
        _name, bindings, shallow = _find_merge_base(peer, frozenset({w["H1"]}), frozenset({w["H2"]}))
        assert shallow is None and bindings is not None
        assert bindings["k"] == w["k0"]
        assert bindings["m"] == w["m0"]
        assert not [p for p in bindings if ".keep-both-" in p]

    def test_clean_take_binds_the_change(self) -> None:
        """Red under the inner base's entity at every differing path."""
        cs = ContentStore()
        w = _both_changed(cs)
        _name, bindings, _shallow = _find_merge_base(
            _peer(cs), frozenset({w["H1"]}), frozenset({w["H2"]}),
        )
        assert bindings is not None and bindings["c"] == w["c1"]

    @pytest.mark.asyncio
    async def test_one_hash_whatever_the_peers_rule_and_handler(self) -> None:
        """No strategy, rule or handler runs in an inner merge, so peers
        configured three ways name one base. A handler that answers would
        decide `k` if it ran; it is never called."""
        cs = ContentStore()
        w = _both_changed(cs)
        plain, kb, handled = _peer(cs), _peer(cs), _peer(cs)
        for ctx, config in (
            (kb, ("system/revision/config/merge/path/all", {"pattern": "*", "strategy": "keep-both"})),
            (handled, ("system/revision/config/merge/type/test/file",
                       {"strategy": "handler", "handler": "app/merge/any"})),
        ):
            ctx.emit_pathway.emit(config[0], Entity(type="system/revision/merge-config", data=config[1]))
        calls: list[Any] = []

        async def dispatcher(*args: Any, **kwargs: Any) -> ExecuteResult:
            calls.append(args)
            return ExecuteResult(status=200, result={"data": {"resolved": True, "entity": w["k0"]}})

        handled._execute_dispatcher = dispatcher
        answers = {await _find_ancestor(p, w["H1"], w["H2"]) for p in (plain, kb, handled)}
        assert len(answers) == 1
        assert calls == []


# =============================================================================
# A delete against an edit (§2.3, §5.1; FOLLOWING §23.3, §24.4)
# =============================================================================


def _delete_and_edit(cs: ContentStore, strategy: str, *, edit_after_marker: bool = False):
    """A delete and an edit at `f` under a base rule of ``strategy`` with
    `three-way-fallthrough`; two pairs of heads `(D1, E)` and `(E1, D)` whose
    version-hash order is opposite."""
    marker = deletion_marker_hash()
    while True:
        n = next(_n)
        b = {"f": _doc(cs, c=f"0-{n}"), ".merge-rule": cs.put(_rule(
            strategy=strategy, deletion_resolution="three-way-fallthrough",
        ))}
        e = _doc(cs, c=f"e-{n}")
        if edit_after_marker and not e > marker:
            continue
        base = _version(cs, b, [])
        d = _version(cs, {**b, "f": marker}, [base])
        big_e = _version(cs, {**b, "f": e}, [base])
        d1 = _version(cs, {**b, "f": marker, "dd": _doc(cs, c=f"d-{n}")}, [d])
        e1 = _version(cs, {**b, "f": e, "ee": _doc(cs, c=f"ee-{n}")}, [big_e])
        if (d1 < big_e) != (d < e1):
            return {"D": d, "E": big_e, "D1": d1, "E1": e1, "e": e}


class TestRevFallthroughEditHolds:
    """`REV-FALLTHROUGH-EDIT-HOLDS`: the edit is bound in both results, and
    at each a conflict entity whose `local` is the edit and whose `remote` is
    absent. Red under a rank by version hash: py bound the side the version
    order put first, which in one of the two pairs is the deletion marker."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("strategy", ["three-way", "manual"])
    async def test_the_edit_is_bound_from_both_pairs(self, strategy: str) -> None:
        cs = ContentStore()
        w = _delete_and_edit(cs, strategy)
        for mine, theirs, editor in ((w["D1"], w["E"], False), (w["E1"], w["D"], True)):
            peer = _peer(cs)
            _set_head(peer, mine)
            data = await _merge(peer, theirs)
            assert data["status"] == "merged_with_conflicts", data
            assert _bindings(cs, data["version"])["f"] == w["e"]
            assert _live(peer, "f") == w["e"]
            conflict = _conflict(peer, "f")
            assert conflict is not None
            assert conflict.data["local"] == w["e"] and conflict.data.get("remote") is None
            assert conflict.data["caller_side"] == ("local" if editor else "remote")


class TestRevKeepBothFallthroughEditHolds:
    """`REV-KEEP-BOTH-FALLTHROUGH-EDIT-HOLDS`: under `keep-both`, the edit at
    the path, no `.keep-both-` path and no conflict entity, with the edit
    drawn to sort after the marker. Red under a marker ranked by content
    hash, which would keep the marker at the path and the edit beside it."""

    @pytest.mark.asyncio
    async def test_the_edit_holds_from_both_ends(self) -> None:
        cs = ContentStore()
        w = _delete_and_edit(cs, "keep-both", edit_after_marker=True)
        for mine, theirs in ((w["D"], w["E"]), (w["E"], w["D"])):
            peer = _peer(cs)
            _set_head(peer, mine)
            data = await _merge(peer, theirs)
            assert data["status"] == "merged", data
            merged = _bindings(cs, data["version"])
            assert merged["f"] == w["e"]
            assert not [p for p in merged if ".keep-both-" in p]
            assert not [h for h in merged.values() if is_deletion_marker(h)]
            assert _conflict(peer, "f") is None


# =============================================================================
# The check and the binding are one step (§4.4.4 invariant (2); FOLLOWING §25.2)
# =============================================================================


def _read_then_write(emit, uri, rel, target, from_bindings, emit_ctx):  # noqa: ANN001
    """The mutation: the check, the seam, then the write with no re-check."""
    tree = emit.entity_tree
    live_target = None if target is None or is_deletion_marker(target) else target
    read = from_bindings.get(rel)
    read = None if read is not None and is_deletion_marker(read) else read
    seen = tree.get(uri)
    if seen == live_target or seen != read:
        return False, None
    if revision._apply_gap_hook is not None:
        revision._apply_gap_hook(uri)
    if live_target is None:
        return True, emit.delete(uri, emit_ctx)
    return True, emit.emit_hash(uri, live_target, emit_ctx)


def _land_in_the_gap(monkeypatch: pytest.MonkeyPatch, ctx: HandlerContext, at: str, live: bytes) -> list[str]:
    """Arm the seam: the first time the bind of ``at`` has checked it, a
    write of ``live`` lands there. Returns the paths the seam was reached at."""
    reached: list[str] = []
    tree = ctx.emit_pathway.entity_tree

    def hook(uri: str) -> None:
        reached.append(uri)
        if uri == tree.normalize_uri(PREFIX + at) and reached.count(uri) == 1:
            tree.set(uri, live)

    monkeypatch.setattr(revision, "_apply_gap_hook", hook)
    return reached


async def _commit(ctx: HandlerContext) -> bytes:
    r = await revision_handler("system/revision", "commit", {"data": {"prefix": PREFIX}}, ctx)
    assert r["status"] == 200, r
    return r["result"]["data"]["version"]


def _apply_fixture() -> tuple[HandlerContext, bytes, bytes]:
    """A peer at `v0` over five paths, and `v1` changing all five."""
    cs = ContentStore()
    peer = _peer(cs)
    v0_b = {p: _doc(cs, c=f"{p}0") for p in "abcde"}
    v0 = _version(cs, v0_b, [])
    v1 = _version(cs, {p: _doc(cs, c=f"{p}1") for p in "abcde"}, [v0])
    _set_head(peer, v0)
    for p, h in v0_b.items():
        peer.emit_pathway.entity_tree.set(peer.emit_pathway.entity_tree.normalize_uri(PREFIX + p), h)
    return peer, v0, v1


class TestRevApplyConditionIsAtomic:
    """`REV-APPLY-CONDITION-IS-ATOMIC`: a put that lands at a path after the
    apply has checked it and before it binds stands, and the next version
    holds it."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("at", list("abcde"))
    async def test_a_put_in_the_gap_stands(self, monkeypatch: pytest.MonkeyPatch, at: str) -> None:
        peer, _v0, v1 = _apply_fixture()
        live = _doc(peer.emit_pathway.content_store, c="live")
        reached = _land_in_the_gap(monkeypatch, peer, at, live)
        data = await _merge(peer, v1)
        assert data["status"] == "fast_forward"
        assert len(reached) == 5, "the seam is not tried after each read"
        assert _live(peer, at) == live, "the apply overwrote a write that landed after its check"
        assert _bindings(peer.emit_pathway.content_store, await _commit(peer))[at] == live

    @pytest.mark.asyncio
    async def test_the_next_auto_version_holds_it(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The landed row's second half: under auto-version, the put that
        landed in the gap is in the next version, and the apply made no
        version of its own between."""
        cs = ContentStore()
        keypair = Keypair.generate()
        emit = EmitPathway(cs, EntityTree(keypair.peer_id))
        grant_own_code(emit, keypair, "system/revision")
        grant_own_code(emit, keypair, "system/tree")
        peer = _peer_on(emit)
        ph = _compute_prefix_hash(peer, PREFIX)
        emit.emit(_config_path_for_prefix(ph), Entity(
            type=REVISION_CONFIG_TYPE, data={"prefix": PREFIX, "auto_version": True},
        ))
        emit.emit(f"{TRACKING_CONFIG_PREFIX}doc", Entity(
            type=TRACKING_CONFIG_TYPE, data={"prefix": PREFIX, "enabled": True},
        ))
        ext_ctx = ExtensionContext(keypair=keypair, emit_pathway=emit)
        RootTrackerExtension().initialize(ext_ctx)
        AutoVersionExtension().initialize(ext_ctx)
        for p in "abcde":
            emit.emit(PREFIX + p, Entity(type="test/file", data={"c": f"{p}0"}))
        v0 = _head(peer)
        v1 = _version(cs, {p: _doc(cs, c=f"{p}1") for p in "abcde"}, [v0])
        live = Entity(type="test/file", data={"c": "live"})
        tree = emit.entity_tree

        def hook(uri: str) -> None:
            if uri == tree.normalize_uri(PREFIX + "c"):
                emit.emit(PREFIX + "c", live)

        monkeypatch.setattr(revision, "_apply_gap_hook", hook)
        data = await _merge(peer, v1)
        monkeypatch.setattr(revision, "_apply_gap_hook", None)
        assert (data["status"], _head(peer)) == ("fast_forward", v1)
        emit.emit(PREFIX + "z", Entity(type="test/file", data={"c": "next"}))
        nxt = _head(peer)
        assert v1 in cs.get(nxt).data["parents"], "the next auto-version is not on the merge's version"
        assert _bindings(cs, nxt)["c"] == live.compute_hash()

    @pytest.mark.asyncio
    async def test_mutation_read_then_write_overwrites_it(self, monkeypatch: pytest.MonkeyPatch) -> None:
        peer, _v0, v1 = _apply_fixture()
        live = _doc(peer.emit_pathway.content_store, c="live")
        _land_in_the_gap(monkeypatch, peer, "c", live)
        monkeypatch.setattr(revision, "_bind_if_live_holds", _read_then_write)
        await _merge(peer, v1)
        assert _live(peer, "c") != live, "the seam does not reach the window it guards"

    @pytest.mark.asyncio
    async def test_control_a_put_between_two_paths_stands_under_the_mutation(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Landed at `c` while `b` is being bound, the put is seen by `c`'s
        own check: a row that landed puts only between paths could not tell
        the mutation from the rule."""
        peer, _v0, v1 = _apply_fixture()
        live = _doc(peer.emit_pathway.content_store, c="live")
        tree = peer.emit_pathway.entity_tree

        def hook(uri: str) -> None:
            if uri == tree.normalize_uri(PREFIX + "b"):
                tree.set(tree.normalize_uri(PREFIX + "c"), live)

        monkeypatch.setattr(revision, "_apply_gap_hook", hook)
        monkeypatch.setattr(revision, "_bind_if_live_holds", _read_then_write)
        await _merge(peer, v1)
        assert _live(peer, "c") == live


class TestRevCheckoutLeavesALiveWrite:
    """`REV-CHECKOUT-LEAVES-A-LIVE-WRITE`: the same seam inside a `checkout`,
    at a changed path and at a removed one. ⛔ py's checkout bound and
    removed unconditionally."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("at", ["e", "i"])
    async def test_the_put_stands(self, monkeypatch: pytest.MonkeyPatch, at: str) -> None:
        cs = ContentStore()
        peer = _peer(cs)
        tree = peer.emit_pathway.entity_tree
        for p in "abcde":
            tree.set(tree.normalize_uri(PREFIX + p), _doc(cs, c=f"{p}0"))
        v0 = await _commit(peer)
        tree.set(tree.normalize_uri(PREFIX + "e"), _doc(cs, c="e1"))
        tree.set(tree.normalize_uri(PREFIX + "i"), _doc(cs, c="i1"))
        await _commit(peer)
        live = _doc(cs, c="live")
        reached = _land_in_the_gap(monkeypatch, peer, at, live)
        r = await revision_handler(
            "system/revision", "checkout", {"data": {"prefix": PREFIX, "version": v0}}, peer,
        )
        assert r["status"] == 200, r
        assert tree.normalize_uri(PREFIX + at) in reached
        assert _live(peer, at) == live, "checkout overwrote a write that landed after its check"
        assert _bindings(cs, await _commit(peer))[at] == live

    @pytest.mark.asyncio
    async def test_a_write_before_the_checkout_stands(self) -> None:
        """go's reading, and the one invariant (2) gives: a live write is a
        live write whenever it landed. §4.4.12's *"uncommitted changes … are
        overwritten"* reads the other way (SA-PY-185)."""
        cs = ContentStore()
        peer = _peer(cs)
        tree = peer.emit_pathway.entity_tree
        tree.set(tree.normalize_uri(PREFIX + "e"), _doc(cs, c="e0"))
        v0 = await _commit(peer)
        tree.set(tree.normalize_uri(PREFIX + "e"), _doc(cs, c="e1"))
        await _commit(peer)
        mine = _doc(cs, c="uncommitted")
        tree.set(tree.normalize_uri(PREFIX + "e"), mine)
        r = await revision_handler(
            "system/revision", "checkout", {"data": {"prefix": PREFIX, "version": v0}}, peer,
        )
        assert r["status"] == 200, r
        assert _live(peer, "e") == mine


# =============================================================================
# A version's place in history (§3.4, §4.4.6, §4.4.8; FOLLOWING §26)
# =============================================================================


def _cross_links(cs: ContentStore) -> dict[str, bytes]:
    """Three content versions `A`, `B`, `C` with one root and three lineages;
    `X1` = {A, B}, `X2` = {A, B, C}, and `Y` a commit on `X2`."""
    n = next(_n)
    r0 = _version(cs, {"f": _doc(cs, c=f"r-{n}")}, [])
    one = {"f": _doc(cs, c=f"one-{n}")}
    a = _version(cs, one, [r0])
    b = _version(cs, one, [_version(cs, {"f": _doc(cs, c=f"b-{n}")}, [r0])])
    c_parent = _version(cs, {"f": _doc(cs, c=f"c-{n}")}, [r0])
    c = _version(cs, one, [c_parent])
    x1, x2 = _cross_link(cs, a, b), _cross_link(cs, a, b, c)
    y = _version(cs, {"f": _doc(cs, c=f"y-{n}")}, [x2])
    return {"A": a, "B": b, "C": c, "C_parent": c_parent, "X1": x1, "X2": x2, "Y": y, "R0": r0}


class TestRevRelationshipIsUnder:
    """`REV-RELATIONSHIP-IS-UNDER`: local at `X2`, remote at `X1` is `ahead`,
    the other way `behind`, and a follower at `X1` fast-forwards to `X2`. Red
    under the relationship by ancestry: `X2` does not descend from `X1`."""

    @pytest.mark.asyncio
    async def test_a_cross_link_over_more_is_ahead(self) -> None:
        cs = ContentStore()
        w = _cross_links(cs)
        peer = _peer(cs)
        assert w["X1"] not in [p for p in cs.get(w["X2"]).data["parents"]]
        assert _check_relationship(peer, w["X2"], w["X1"]) == (VersionRelationship.AHEAD, None)
        assert _check_relationship(peer, w["X1"], w["X2"]) == (VersionRelationship.BEHIND, None)
        _set_head(peer, w["X1"])
        data = await _merge(peer, w["X2"])
        assert (data["status"], data["version"]) == ("fast_forward", w["X2"])


class TestRevSinceIsUnder:
    """`REV-SINCE-IS-UNDER`: a follower whose pointer is `X1` pulls from a
    remote that has moved to `X2` and committed `Y`. Its `since` is the
    content versions under `X1`, and it is served only `C`'s history, `X2`
    and `Y`. Red under `since` as the pointer alone: `X1` is in no reference's
    reach at the remote, so it is dropped and the whole history is served."""

    def _remote(self, cs: ContentStore, w: dict[str, bytes]) -> HandlerContext:
        remote = _peer(cs, REMOTE_PEER)
        _set_head(remote, w["Y"])
        return remote

    @pytest.mark.asyncio
    async def test_the_pull_passes_the_content_versions_under_its_pointer(self) -> None:
        cs = ContentStore()
        w = _cross_links(cs)
        remote = self._remote(cs, w)
        follower = _peer(cs, "follower")
        _set_head(follower, w["X1"])
        tree = follower.emit_pathway.entity_tree
        tree.set(tree.normalize_uri(_remote_head_path(_compute_prefix_hash(follower, PREFIX), REMOTE_PEER)), w["X1"])
        served: list[tuple[dict[str, Any], list[bytes]]] = []

        async def dispatcher(uri, op, params, *args: Any, **kwargs: Any) -> ExecuteResult:  # noqa: ANN001
            resp = await revision_handler("system/revision", op, params, remote)
            if op == "fetch":
                served.append((dict(params["data"]), resp["result"]["data"]["root"]["data"]["versions"]))
            return ExecuteResult(status=resp["status"], result=resp.get("result"), remote=True)

        follower._execute_dispatcher = dispatcher
        r = await revision_handler(
            "system/revision", "pull", {"data": {"prefix": PREFIX, "remote": REMOTE_PEER}}, follower,
        )
        assert r["status"] == 200, r
        sent, versions = served[0]
        assert sent["since"] == sorted([w["A"], w["B"]])
        assert set(versions) == {w["Y"], w["X2"], w["C"], w["C_parent"]}
        assert _head(follower) == w["Y"]

    @pytest.mark.asyncio
    async def test_mutation_the_pointer_alone_serves_everything(self) -> None:
        cs = ContentStore()
        w = _cross_links(cs)
        remote = self._remote(cs, w)
        r = await revision_handler(
            "system/revision", "fetch", {"data": {"prefix": PREFIX, "since": [w["X1"]]}}, remote,
        )
        versions = set(r["result"]["data"]["root"]["data"]["versions"])
        assert {w["A"], w["B"], w["R0"]} <= versions

    @pytest.mark.asyncio
    async def test_a_member_the_responder_cannot_place_is_dropped_alone(self) -> None:
        cs = ContentStore()
        w = _cross_links(cs)
        remote = self._remote(cs, w)
        r = await revision_handler(
            "system/revision", "fetch", {"data": {"prefix": PREFIX, "since": [w["X1"], w["A"], w["B"]]}},
            remote,
        )
        assert set(r["result"]["data"]["root"]["data"]["versions"]) == {
            w["Y"], w["X2"], w["C"], w["C_parent"],
        }

    @pytest.mark.asyncio
    @pytest.mark.parametrize("since", [b"\x00" + b"\x01" * 32, ["not a hash"], 7])
    async def test_since_is_an_array_of_hashes(self, since: Any) -> None:
        cs = ContentStore()
        remote = self._remote(cs, _cross_links(cs))
        r = await revision_handler(
            "system/revision", "fetch", {"data": {"prefix": PREFIX, "since": since}}, remote,
        )
        assert (r["status"], r["result"]["data"]["code"]) == (400, "invalid_params")


def _wire(peer: HandlerContext, remote: HandlerContext) -> list[tuple[dict[str, Any], list[bytes]]]:
    """``peer``'s outbound dispatch answered by ``remote``'s handler, as the
    wire would; returns the `fetch` pages it was served, with what it sent."""
    served: list[tuple[dict[str, Any], list[bytes]]] = []

    async def dispatcher(uri, op, params, *args: Any, **kwargs: Any) -> ExecuteResult:  # noqa: ANN001
        resp = await revision_handler("system/revision", op, params, remote)
        if op == "fetch" and resp["status"] == 200:
            served.append((dict(params["data"]), resp["result"]["data"]["root"]["data"]["versions"]))
        return ExecuteResult(status=resp["status"], result=resp.get("result"), remote=True)

    peer._execute_dispatcher = dispatcher
    return served


async def _pull(peer: HandlerContext, remote: str, **extra: Any) -> dict[str, Any]:
    r = await revision_handler(
        "system/revision", "pull", {"data": {"prefix": PREFIX, "remote": remote, **extra}}, peer,
    )
    assert r["status"] == 200, r
    return r["result"]["data"]


class TestRevPullSincePointer:
    """`REV-PULL-SINCE-POINTER` in the landed shape (go `-17-b` §3): A and B
    both edit and each pulls the other once; A edits again; B pulls A with no
    `since`. B's `since` is the content versions under the head it last took
    from A, and A serves only what came after it. Control: B passes its own
    head, here after a further edit of its own (go's reading), which A cannot
    place, and A serves the whole history."""

    async def _two_writers(self) -> dict[str, Any]:
        cs = ContentStore()
        a_id, b_id = fixture_peer_id("revision_3_21_rows-a"), fixture_peer_id("revision_3_21_rows-b")
        a, b = _peer(cs, a_id), _peer(cs, b_id)
        served_b = _wire(b, a)
        _wire(a, b)
        for peer, path, value in ((a, "fa", "a1"), (b, "fb", "b1")):
            peer.emit_pathway.entity_tree.set(
                peer.emit_pathway.entity_tree.normalize_uri(PREFIX + path), _doc(cs, c=value),
            )
        a1, b1 = await _commit(a), await _commit(b)
        merged_at_b = (await _pull(b, a_id))["version"]
        assert (await _pull(a, b_id))["status"] == "fast_forward"
        a.emit_pathway.entity_tree.set(a.emit_pathway.entity_tree.normalize_uri(PREFIX + "fa"), _doc(cs, c="a2"))
        a2 = await _commit(a)
        return {"a": a, "b": b, "a_id": a_id, "served": served_b, "cs": cs,
                "A1": a1, "B1": b1, "M": merged_at_b, "A2": a2}

    @pytest.mark.asyncio
    async def test_b_starts_from_the_head_it_last_took(self) -> None:
        w = await self._two_writers()
        before = len(w["served"])
        await _pull(w["b"], w["a_id"])
        sent, versions = w["served"][before]
        assert sent["since"] == [w["A1"]]
        assert set(versions) == {w["A2"], w["M"], w["B1"]}

    @pytest.mark.asyncio
    async def test_control_its_own_head_is_unplaceable_and_serves_everything(self) -> None:
        w = await self._two_writers()
        b, cs = w["b"], w["cs"]
        b.emit_pathway.entity_tree.set(b.emit_pathway.entity_tree.normalize_uri(PREFIX + "fb"), _doc(cs, c="b2"))
        b2 = await _commit(b)
        before = len(w["served"])
        await _pull(b, w["a_id"], since=[b2])
        sent, versions = w["served"][before]
        assert sent["since"] == [b2]
        assert set(versions) == {w["A2"], w["M"], w["B1"], w["A1"]}

