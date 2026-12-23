"""FOLLOWING Amendment 10 (§21.3): two heads with one root go in by one
cross-link, named by the content versions under them.

⛔ py minted ``{root, sorted[local, remote]}`` for every same-root pair, a
cross-link of the two heads themselves. With a stale view that is a new pair
every round: two peers following each other on one auto-versioned folder minted
about 95 versions a second with nothing written (go B-568). The other reading,
``max(local, remote)``, settles but drops the lower head's content versions from
head's ancestry. These rows are §21.7's, in process; each is red under one of
the two mints, which the row's docstring names.

Two peers here are two trees over one content store: each holds every version
the other made, as a pull would leave it.

**Restated for REVISION 4.0** (go restated its same-root rows the same way):
*Two heads with one root* is no separate rule and `converged_identical` is
retired. Two heads over one root are a sync merge, answered `merged`, naming
the derived version `{root, parents: sorted(cover), derived: true}`; every
property these rows hold (one hash each way, the lineage kept, the stale and
ring cases settling) is the sync merge's.
"""

from __future__ import annotations

from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.tree_registry import TreeRegistry
from entity_core.storage.trie import build_trie
from entity_handlers.revision import (
    VERSION_ENTRY_TYPE,
    VersionRelationship,
    _check_relationship,
    _compute_prefix_hash,
    _head_path,
    revision_handler,
    sorted_parents,
)
from tests.own_code_grants import grant_own_code

PREFIX = "doc/"
PERMISSIVE = {"grants": [{
    "handlers": {"include": ["*"]},
    "resources": {"include": ["*"]},
    "operations": {"include": ["*"]},
}]}


def _peer(cs: ContentStore) -> HandlerContext:
    keypair = Keypair.generate()
    emit = EmitPathway(cs, EntityTree(keypair.peer_id))
    grant_own_code(emit, keypair, "system/revision")
    return HandlerContext(
        local_peer_id=keypair.peer_id, remote_peer_id="caller",
        handler_grant=PERMISSIVE, caller_capability=PERMISSIVE,
        emit_pathway=emit,
        tree_registry=TreeRegistry(emit.entity_tree, emit.content_store),
        handler_pattern="system/revision",
        serve_bound_for=lambda _pattern: PERMISSIVE,
    )


class History:
    """Content versions of one file, each on its parents, in one store."""

    def __init__(self) -> None:
        self.cs = ContentStore()

    def root(self, value: int) -> bytes:
        f = self.cs.put(Entity(type="test/file", data={"f": value}))
        return build_trie([("f.txt", f)], self.cs)

    def version(self, value: int, *parents: bytes) -> bytes:
        return self.cs.put(Entity(type=VERSION_ENTRY_TYPE, data={
            "root": self.root(value), "parents": sorted_parents(list(parents)),
        }))

    def cross_link(self, *parents: bytes) -> bytes:
        """A sync merge of ``parents``, as a 4.0 peer mints it (§2.1, §3.6)."""
        root = self.cs.get(parents[0]).data["root"]
        return self.cs.put(Entity(type=VERSION_ENTRY_TYPE, data={
            "root": root, "parents": sorted_parents(list(parents)), "derived": True,
        }))

    def x(self, *content: bytes) -> bytes:
        """The sync merge of the cover ``content``, by the text alone:
        `{root, parents: sorted(cover), derived: true}` (REVISION 4.0 §3.6).
        Under 3.21 it was §21.3's ``X``, the same with no mark."""
        root = self.cs.get(content[0]).data["root"]
        return Entity(type=VERSION_ENTRY_TYPE, data={
            "root": root, "parents": sorted_parents(list(content)), "derived": True,
        }).compute_hash()


def _set_head(ctx: HandlerContext, version: bytes) -> None:
    tree = ctx.emit_pathway.entity_tree
    ph = _compute_prefix_hash(ctx, PREFIX)
    tree.set(
        tree.normalize_uri(_head_path(ph)),
        ctx.emit_pathway.content_store.put(Entity(type="system/hash", data={"hash": version})),
    )


def _head(ctx: HandlerContext) -> bytes:
    tree = ctx.emit_pathway.entity_tree
    h = tree.get(tree.normalize_uri(_head_path(_compute_prefix_hash(ctx, PREFIX))))
    return ctx.emit_pathway.content_store.get(h).data["hash"]


async def _merge(ctx: HandlerContext, remote: bytes, **extra: Any) -> dict[str, Any]:
    """Merge ``remote`` as a fetched version (bound under a remote ref)."""
    tree = ctx.emit_pathway.entity_tree
    ph = _compute_prefix_hash(ctx, PREFIX)
    tree.set(tree.normalize_uri(f"system/revision/{ph}/remotes/other-peer"), remote)
    answer = await revision_handler(
        "system/revision", "merge",
        {"data": {"prefix": PREFIX, "remote_version": remote, **extra}}, ctx,
    )
    assert answer["status"] == 200, answer
    return answer["result"]["data"]


def _under_head(ctx: HandlerContext, version: bytes) -> bool:
    head = _head(ctx)
    if head == version:
        return True
    relationship, shallow = _check_relationship(ctx, head, version)
    assert shallow is None
    return relationship == VersionRelationship.AHEAD


def _fixture() -> tuple[History, dict[str, bytes]]:
    """go `-15-m` §1's history: ``a`` (f=1 on base); ``b00`` (f=7 on base),
    ``b0`` (f=1 on b00), ``b1`` (f=9 on b0), ``b`` (f=1 on b1). ``a``, ``b0``
    and ``b`` are content versions with one root, and ``b`` descends from
    ``b0``."""
    h = History()
    v: dict[str, bytes] = {"base": h.version(0)}
    v["a"] = h.version(1, v["base"])
    v["b00"] = h.version(7, v["base"])
    v["b0"] = h.version(1, v["b00"])
    v["b1"] = h.version(9, v["b0"])
    v["b"] = h.version(1, v["b1"])
    return h, v


class TestOneCrossLink:
    """`REV-SAME-ROOT-ONE-CROSS-LINK`, `REV-SAME-ROOT-KEEPS-LINEAGE`."""

    @pytest.mark.asyncio
    async def test_a_merge_each_way_leaves_one_hash_and_the_next_is_in_sync(self) -> None:
        h, v = _fixture()
        pa, pb = _peer(h.cs), _peer(h.cs)
        _set_head(pa, v["a"])
        _set_head(pb, v["b0"])
        x = h.x(v["a"], v["b0"])

        at_a = await _merge(pa, v["b0"])
        at_b = await _merge(pb, v["a"])
        assert (at_a["status"], at_a["version"]) == ("merged", x)
        assert (at_b["status"], at_b["version"]) == ("merged", x)
        assert _head(pa) == _head(pb) == x

        assert (await _merge(pa, _head(pb)))["status"] == "already_in_sync"
        assert (await _merge(pb, _head(pa)))["status"] == "already_in_sync"

    @pytest.mark.asyncio
    async def test_both_content_heads_stay_under_head(self) -> None:
        """Red under ``max(local, remote)``: the lower head's lineage leaves."""
        h, v = _fixture()
        pa = _peer(h.cs)
        _set_head(pa, v["a"])
        await _merge(pa, v["b0"])
        assert _under_head(pa, v["a"]) and _under_head(pa, v["b0"])


class TestStale:
    """`REV-SAME-ROOT-STALE`: the deterministic row. Red under the storm's
    mint, which names ``{X0, b}``, and under ``max``."""

    @pytest.mark.asyncio
    async def test_a_cross_link_over_an_ancestor_is_replaced_by_the_newer_cover(self) -> None:
        h, v = _fixture()
        pa = _peer(h.cs)
        x0 = h.cross_link(v["a"], v["b0"])
        _set_head(pa, x0)

        answer = await _merge(pa, v["b"])
        x = h.x(v["a"], v["b"])
        assert (answer["status"], answer["version"]) == ("merged", x)
        assert _head(pa) == x
        assert h.cs.get(x).data["parents"] == sorted_parents([v["a"], v["b"]])
        for name in ("a", "b0", "b"):
            assert _under_head(pa, v[name]), name


class TestRing:
    """`REV-SAME-ROOT-RING`: three members, each with a content head of one
    root, end on one head with all three content versions under it."""

    @pytest.mark.asyncio
    async def test_three_members_in_a_chain_end_on_one_head(self) -> None:
        h = History()
        base = h.version(0)
        heads = [h.version(1, h.version(n, base)) for n in (5, 6, 7)]
        peers = [_peer(h.cs) for _ in heads]
        for p, head in zip(peers, heads, strict=True):
            _set_head(p, head)

        for _ in range(3):
            for i, p in enumerate(peers):
                await _merge(p, _head(peers[(i + 1) % 3]))

        x = h.x(*heads)
        assert [_head(p) for p in peers] == [x, x, x]
        for p in peers:
            assert all(_under_head(p, head) for head in heads)


class TestTheAnswer:
    """§21.3 steps 3 and 4."""

    @pytest.mark.asyncio
    async def test_a_head_that_already_is_x_writes_nothing(self) -> None:
        h, v = _fixture()
        pa = _peer(h.cs)
        c = h.version(1, h.version(3, v["base"]))
        x_all = h.cross_link(v["a"], v["b0"], c)
        _set_head(pa, x_all)
        before = len(h.cs)

        # A cross-link of two of the three is not an ancestor of x_all, and
        # under 3.21 §3.4 it is behind it: every content version under it is
        # under x_all, so local is `ahead` (it was `diverged`, and went in by
        # §21.3 to the same head).
        answer = await _merge(pa, h.cross_link(v["a"], v["b0"]))
        # `merge-result`: `version` is absent for `already_ahead` (go -18-g G-18g-2).
        assert answer["status"] == "already_ahead" and "version" not in answer
        assert _head(pa) == x_all
        assert len(h.cs) == before + 1  # only the remote's own cross-link

    @pytest.mark.asyncio
    async def test_a_dry_run_answers_the_same_and_moves_nothing(self) -> None:
        h, v = _fixture()
        pa = _peer(h.cs)
        _set_head(pa, v["a"])
        x = h.x(v["a"], v["b0"])

        answer = await _merge(pa, v["b0"], dry_run=True)
        # REVISION 4.0 §16.3: a dry run keeps nothing and names nothing it
        # computed by hash, so it answers the word and no version.
        assert answer["status"] == "would_merge" and "version" not in answer, answer
        assert _head(pa) == v["a"]
        assert h.cs.get(x) is None

    @pytest.mark.asyncio
    async def test_a_parent_not_held_is_shallow_history(self) -> None:
        h, v = _fixture()
        pa = _peer(h.cs)
        missing = Entity(type=VERSION_ENTRY_TYPE, data={
            "root": h.root(1), "parents": [v["b1"], v["base"]],
        }).compute_hash()  # never stored
        _set_head(pa, h.cross_link(v["a"], missing))
        tree = pa.emit_pathway.entity_tree
        ph = _compute_prefix_hash(pa, PREFIX)
        tree.set(tree.normalize_uri(f"system/revision/{ph}/remotes/other-peer"), v["b0"])

        answer = await revision_handler(
            "system/revision", "merge",
            {"data": {"prefix": PREFIX, "remote_version": v["b0"]}}, pa,
        )
        assert answer["status"] == 409, answer
        assert answer["result"]["data"]["code"] == "shallow_history"


class TestDifferentRoots:
    """R18-6's kept rule, restated by §21.3: two heads with **different** roots
    whose merge reaches an existing root are committed as ``{root,
    sorted[local, remote]}``, a content version (its parents' roots differ)."""

    @pytest.mark.asyncio
    async def test_a_merge_reaching_an_existing_root_is_committed(self) -> None:
        h = History()
        cs = h.cs
        f0 = cs.put(Entity(type="test/file", data={"f": 0}))
        f1 = cs.put(Entity(type="test/file", data={"f": 1}))
        g1 = cs.put(Entity(type="test/file", data={"g": 1}))

        def version(bindings: list[tuple[str, bytes]], *parents: bytes) -> bytes:
            return cs.put(Entity(type=VERSION_ENTRY_TYPE, data={
                "root": build_trie(sorted(bindings), cs),
                "parents": sorted_parents(list(parents)),
            }))

        base = version([("f.txt", f0)])
        a = version([("f.txt", f1)], base)
        b = version([("f.txt", f0), ("g.txt", g1)], base)
        existing = version([("f.txt", f1), ("g.txt", g1)], base)  # the root the merge reaches

        pa = _peer(cs)
        _set_head(pa, a)
        answer = await _merge(pa, b)
        assert answer["status"] == "merged", answer
        merged = cs.get(answer["version"])
        assert merged.data["root"] == cs.get(existing).data["root"]
        assert merged.data["parents"] == sorted_parents([a, b])


class TestMutualFollowSettles:
    """`REV-MUTUAL-FOLLOW-SETTLES`, as merges: after the last write, two peers
    each merging the other's head as it stood one round before stop moving,
    on one hash, having minted at most one version per cover. In process the
    staleness is fixed, not raced, so this is a bound on the rule, not the
    row's wire measurement."""

    @pytest.mark.asyncio
    async def test_stale_views_settle_with_bounded_mints(self) -> None:
        h = History()
        base = h.version(0)
        writes_a = [h.version(1, h.version(10 + i, base)) for i in range(4)]
        writes_b = [h.version(1, h.version(20 + i, base)) for i in range(4)]
        pa, pb = _peer(h.cs), _peer(h.cs)
        _set_head(pa, writes_a[0])
        _set_head(pb, writes_b[0])

        seen_a, seen_b = [_head(pa)], [_head(pb)]
        minted: set[bytes] = set()
        for rnd in range(40):
            if rnd < 4:  # the burst: each side's next content version arrives
                for p, w in ((pa, writes_a[rnd]), (pb, writes_b[rnd])):
                    await _merge(p, w)
            for p, other_seen in ((pa, seen_b), (pb, seen_a)):
                stale = other_seen[-2] if len(other_seen) > 1 else other_seen[-1]
                result = await _merge(p, stale)
                if result.get("version"):
                    minted.add(result["version"])
            seen_a.append(_head(pa))
            seen_b.append(_head(pb))

        assert _head(pa) == _head(pb)
        assert seen_a[-10:] == [seen_a[-1]] * 10 and seen_b[-10:] == [seen_b[-1]] * 10
        everything = writes_a + writes_b
        assert all(_under_head(pa, w) for w in everything)
        # Every version minted is a cover of the content written, and a head
        # moves only when its cover grows: no more than one per write, each side.
        assert len(minted - set(everything)) <= 2 * len(everything)
