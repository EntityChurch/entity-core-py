"""REVISION 4.2 §3.5 *At a shallow boundary* (arch A-20a-5), in process.

A boundary is a held version whose parents are not all held. A walk knows two
things of the history below it: every version there is its ancestor, and where
it binds ``p`` the writes to ``p`` at or below it are one write binding that, or
several. A walk never asks whether a boundary writes ``p``, and a descent test
has three answers. The state at ``p`` is found in three cases only, and
elsewhere the merge answers ``409 shallow_history`` naming a boundary. So a
shallow peer's state is a deep peer's, or none: never a different one.

Each DAG here is built by commits in one rig, then copied without the withheld
version into a fresh one, as a fetch at depth leaves a follower. Every
shallow row has its deep control, the same DAG with nothing withheld, so a
finding is always *the shallow answer is the deep one, or 409*.

The rows mirror go's `revision` rows `rev_shallow_boundary_both_walks_reach_hides_neither_head`
(REV-SHALLOW-RELATION-3), `rev_shallow_base_at_a_boundary_is_no_answer`
(REV-SHALLOW-BASE-AT-A-BOUNDARY) and `rev_shallow_common_boundary_has_no_base`'s
control 2. **Mutation-checked 2026-12-21**, each named on its row.
"""

from __future__ import annotations

from typing import Any

import pytest

from entity_core.protocol.entity import Entity
from tests.unit.test_revision_perfile_rows import PREFIX, Rig, _admit, doc

pytestmark = pytest.mark.asyncio


def _map(**fields: Any) -> Entity:
    return Entity(type="test/revision-shallow-map", data=dict(fields))


def _withholding(src: Rig, *withheld: bytes) -> Rig:
    """A fresh rig holding every entity ``src`` holds but ``withheld``."""
    dst = Rig()
    for h, ent in src.cs._store.items():
        if h not in withheld:
            dst.cs._store[h] = ent
    return dst


async def _merge(rig: Rig, local: bytes, remote: bytes) -> dict[str, Any]:
    """Head at ``local``, then a merge of ``remote``, both admitted as a fetch
    leaves them."""
    _admit(rig, local)
    r = await rig.op("checkout", version=local)
    assert r["status"] == 200, r
    _admit(rig, remote)
    return await rig.op("merge", remote_version=remote)


def _shallow(r: dict[str, Any]) -> bytes:
    data = r["result"]["data"]
    assert (r["status"], data.get("code")) == (409, "shallow_history"), r
    return data["version"]


def _ok(r: dict[str, Any]) -> dict[str, Any]:
    assert r["status"] == 200, r
    return r["result"]["data"]


class TestBothWalksReachOneBoundary:
    """REV-SHALLOW-RELATION-3: ``a`` and ``b`` over a common ``X`` whose parent
    is not held. ``f`` both heads wrote, one field two ways: open over a base
    of one writing boundary (the third case), its record bound. ``h`` only
    ``a`` wrote: ``X`` is superseded by that write (the first case). ``k``
    neither wrote. Nothing below ``X`` is read."""

    async def _dag(self) -> tuple[Rig, bytes, bytes, bytes, bytes, dict[str, Entity]]:
        src = Rig()
        ents = {n: doc(n) for n in ("f-w", "f-X", "f-a", "f-b", "h-X", "h-a", "k-X")}
        w = await src.commit_at(None, {"f": ents["f-w"], "h": doc("h-w"), "k": doc("k-w")})
        x = await src.commit_at(w, {"f": ents["f-X"], "h": ents["h-X"], "k": ents["k-X"]})
        a = await src.commit_at(x, {"f": ents["f-a"], "h": ents["h-a"]})
        b = await src.commit_at(x, {"f": ents["f-b"]})
        return src, w, x, a, b, ents

    async def _check(self, rig: Rig, a: bytes, b: bytes, ents: dict[str, Entity]) -> None:
        data = _ok(await _merge(rig, a, b))
        assert (data["status"], data.get("conflicts")) == ("merged_with_conflicts", ["f"]), data
        root = rig.entry(data["version"])["root"]
        assert rig.at(root, "h") == ents["h-a"].compute_hash()
        assert rig.at(root, "k") == ents["k-X"].compute_hash()
        rec = rig.record(root, "f")
        assert sorted(m.version for m in rec.frontier) == sorted([a, b])

    async def test_the_merge_completes_over_the_boundary(self) -> None:
        """**Mutation:** no third case, and ``f`` answers 409; every boundary
        the frontier walk reaches read as unsuperseded (no first case), and
        ``h`` does."""
        src, w, _x, a, b, ents = await self._dag()
        await self._check(_withholding(src, w), a, b, ents)

    async def test_control_the_deep_peer_answers_the_same(self) -> None:
        src, _w, _x, a, b, ents = await self._dag()
        await self._check(_withholding(src), a, b, ents)


class TestABaseAtABoundaryIsNoAnswer:
    """REV-SHALLOW-BASE-AT-A-BOUNDARY: ``a`` and ``b`` change different fields
    of ``p`` over ``X``, whose parent is not held. A field merge over ``X``'s
    binding as the base resolves ``p``; below ``X`` the base may be one write
    or several, and a base of several leaves it open. So the third case has
    no answer: 409 naming ``X``. Deep, ``X`` wrote ``p`` and it resolves.

    **Mutation:** the third case accepting a field merge that resolves, and
    the shallow peer answers ``merged`` naming a state it cannot know."""

    async def _dag(self) -> tuple[Rig, bytes, bytes, bytes, bytes]:
        src = Rig()
        w = await src.commit_at(None, {"p": _map(x=0, y=0, z=0)})
        x = await src.commit_at(w, {"p": _map(x=0, y=0, z=1)})
        a = await src.commit_at(x, {"p": _map(x=1, y=0, z=1)})
        b = await src.commit_at(x, {"p": _map(x=0, y=1, z=1)})
        return src, w, x, a, b

    async def test_shallow_names_the_boundary(self) -> None:
        src, w, x, a, b = await self._dag()
        assert _shallow(await _merge(_withholding(src, w), a, b)) == x

    async def test_control_deep_resolves(self) -> None:
        src, _w, _x, a, b = await self._dag()
        rig = _withholding(src)
        data = _ok(await _merge(rig, a, b))
        assert (data["status"], data.get("conflicts")) == ("merged", None), data
        got = rig.cs.get(rig.at(rig.entry(data["version"])["root"], "p"))
        assert got is not None and got.data == {"x": 1, "y": 1, "z": 1}


class TestABoundaryBelowACommonWrite:
    """Control 2 of REV-SHALLOW-COMMON-1, at the base: ``B`` writes ``p``, the
    boundary ``Y`` is below ``B`` only, and ``a``, ``b`` change different fields
    over ``B``. The base walk reaches ``Y``, and ``B``, a write common to the
    frontier, supersedes it: the first case, a base of ``B``, and the field
    merge resolves, as a deep peer's does.

    **Mutation:** the base walk's boundaries read as never superseded, and
    this answers 409 naming ``Y`` where the state is known."""

    async def _dag(self) -> tuple[Rig, bytes, bytes, bytes]:
        src = Rig()
        v = await src.commit_at(None, {"p": _map(x=0, y=0), "q": doc("q-v")})
        y = await src.commit_at(v, {"q": doc("q-Y")})
        b0 = await src.commit_at(y, {"p": _map(x=0, y=0, n=1)})
        a = await src.commit_at(b0, {"p": _map(x=1, y=0, n=1)})
        b = await src.commit_at(b0, {"p": _map(x=0, y=1, n=1)})
        return src, v, a, b

    @pytest.mark.parametrize("deep", [False, True])
    async def test_the_common_write_is_the_base(self, deep: bool) -> None:
        src, v, a, b = await self._dag()
        rig = _withholding(src) if deep else _withholding(src, v)
        data = _ok(await _merge(rig, a, b))
        assert (data["status"], data.get("conflicts")) == ("merged", None), data
        got = rig.cs.get(rig.at(rig.entry(data["version"])["root"], "p"))
        assert got is not None and got.data == {"x": 1, "y": 1, "n": 1}


class TestABoundaryNoWriteSupersedes:
    """The second case's failing arm: ``X`` is a sync merge that left ``p``
    open, its record bound, and one of its parents is not held. ``a`` and
    ``b`` write elsewhere over ``X``. ``p`` is computed (a record is bound), the
    walk finds no write to it, and ``X`` is not superseded. Every member
    descends from ``X``, but they bind a record at ``.conflicts/p``, so there
    is no answer: 409 naming ``X``. Deep, ``p``'s frontier is the two writes
    under ``X``, and the conflict is inherited.

    **Mutation:** the second case reading the members' binding without
    asking whether they bind a record, and the shallow merge answers 200."""

    async def _dag(self) -> tuple[Rig, bytes, bytes, bytes, bytes]:
        src = Rig()
        base = await src.commit_at(None, {"p": doc("p"), "q": doc("q")})
        p1 = await src.commit_at(base, {"p": doc("p1")})
        p2 = await src.commit_at(base, {"p": doc("p2")})
        x = _ok(await _merge(src, p1, p2))["version"]
        assert src.entry(x).get("derived") is True
        src.record(src.entry(x)["root"], "p")
        a = await src.commit_at(x, {"qa": doc("qa")})
        b = await src.commit_at(x, {"qb": doc("qb")})
        return src, p1, x, a, b

    async def test_shallow_names_the_boundary(self) -> None:
        src, p1, x, a, b = await self._dag()
        assert _shallow(await _merge(_withholding(src, p1), a, b)) == x

    async def test_control_deep_inherits_the_conflict(self) -> None:
        src, _p1, _x, a, b = await self._dag()
        rig = _withholding(src)
        data = _ok(await _merge(rig, a, b))
        assert data["status"] == "merged", data
        rig.record(rig.entry(data["version"])["root"], "p")


class TestAFoundAnswerIsTheDeepOne:
    """The first case over held writes alone: ``a`` and ``b`` each write a
    different path over the boundary ``X``; each path's one write supersedes
    ``X``. Merged, each path the one head's write, shallow as deep."""

    @pytest.mark.parametrize("deep", [False, True])
    async def test_each_path_takes_its_one_write(self, deep: bool) -> None:
        src = Rig()
        w = await src.commit_at(None, {"s": doc("s")})
        x = await src.commit_at(w, {"s": doc("s-X")})
        ea, eb = doc("a"), doc("b")
        a = await src.commit_at(x, {"pa": ea})
        b = await src.commit_at(x, {"pb": eb})
        rig = _withholding(src) if deep else _withholding(src, w)
        data = _ok(await _merge(rig, a, b))
        assert (data["status"], data.get("conflicts")) == ("merged", None), data
        root = rig.entry(data["version"])["root"]
        assert (rig.at(root, "pa"), rig.at(root, "pb")) == (ea.compute_hash(), eb.compute_hash())


assert PREFIX  # the rig's prefix; every path above is under it
