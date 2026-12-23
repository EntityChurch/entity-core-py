"""The per-file merge's rows (per-file DRAFT 9 §8 and its amendments), in process.

`PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-OWN-WRITES-A-SYNC-MERGE-DECIDES-NOTHING-
AND-A-CONFLICT-TRAVELS-IN-THE-VERSION`, folded as `EXTENSION-REVISION` 4.0, is
every peer's merge; the switch it ran behind is retired.

The first twelve classes are go's `revision_perfile` wire rows
(`cmd/internal/validate/revision_perfile.go`), driven the way go drives them:
several writers are branches of one prefix on one peer — check out a version,
write the live tree, commit — and a version is read from its own bytes. The
rest are rows the wire cannot drive: a forged derived version (a merge takes
nothing a caller supplies), the N-way field merge, keep-both's copies and the
display that ended, and the switch being off.
"""

from __future__ import annotations

from itertools import count
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import ExecuteResult, HandlerContext
from entity_core.peer.extensions import ExtensionContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.tree_registry import TreeRegistry
from entity_core.storage.trie import collect_all_bindings, trie_lookup
from entity_core.types.deletion_marker import is_deletion_marker
from entity_core.utils.ecf import compute_ecf_hash
from entity_handlers import revision_perfile as pf
from entity_handlers.auto_version import REVISION_CONFIG_TYPE, AutoVersionExtension
from entity_handlers.revision import (
    MERGE_RULE_TYPE,
    VERSION_ENTRY_TYPE,
    _config_path_for_prefix,
    revision_handler,
    sorted_parents,
)
from entity_handlers.root_tracker import (
    TRACKING_CONFIG_PREFIX,
    TRACKING_CONFIG_TYPE,
    RootTrackerExtension,
)
from tests.own_code_grants import grant_own_code

PREFIX = "pf/"
OPEN = {"grants": [{
    "handlers": {"include": ["*"]},
    "resources": {"include": ["*"]},
    "operations": {"include": ["*"]},
}]}
_n = count()


class Rig:
    """One peer, one prefix: writers are branches of it, as go's wire rig."""

    def __init__(self) -> None:
        cs = ContentStore()
        keypair = Keypair.generate()
        self._keypair = keypair
        self.emit = EmitPathway(cs, EntityTree(keypair.peer_id))
        grant_own_code(self.emit, keypair, "system/revision")
        self.cs = cs
        self.ctx = HandlerContext(
            local_peer_id=keypair.peer_id, remote_peer_id="caller",
            handler_grant=OPEN, caller_capability=OPEN, emit_pathway=self.emit,
            tree_registry=TreeRegistry(self.emit.entity_tree, cs),
            handler_pattern="system/revision", serve_bound_for=lambda _p: OPEN,
        )

    async def op(self, operation: str, **data: Any) -> dict[str, Any]:
        return await revision_handler(
            "system/revision", operation, {"data": {"prefix": PREFIX, **data}}, self.ctx,
        )

    def _uri(self, path: str) -> str:
        return self.emit.entity_tree.normalize_uri(PREFIX + path)

    def put(self, path: str, entity: Entity) -> None:
        self.emit.emit(self._uri(path), entity)

    def remove(self, path: str) -> None:
        self.emit.delete(self._uri(path))

    def live(self, path: str) -> bytes | None:
        return self.emit.entity_tree.get(self._uri(path))

    async def checkout(self, version: bytes) -> None:
        """go's `checkoutKeeping`: the head is kept by a branch first, so every
        version the rig made stays in the prefix's history (A-67 §1)."""
        st = await self.op("status")
        head = st["result"]["data"].get("head") if st["status"] == 200 else None
        if head:
            await self.op("branch", action="create", name=f"keep-{head.hex()[:16]}", **{"from": head})
        r = await self.op("checkout", version=version)
        assert r["status"] == 200, r

    async def commit_at(
        self, parent: bytes | None, set_: dict[str, Entity] | None = None, delete: tuple[str, ...] = (),
    ) -> bytes:
        if parent is not None:
            await self.checkout(parent)
        for k in sorted(set_ or {}):
            self.put(k, (set_ or {})[k])
        for k in delete:
            self.remove(k)
        r = await self.op("commit")
        assert r["status"] == 200, r
        return r["result"]["data"]["version"]

    async def merge(self, local: bytes, remote: bytes, **extra: Any) -> dict[str, Any]:
        await self.checkout(local)
        r = await self.op("merge", remote_version=remote, **extra)
        assert r["status"] == 200, r
        return r["result"]["data"]

    async def merge_all(self, first: bytes, *rest: bytes) -> bytes:
        cur = first
        for r in rest:
            cur = (await self.merge(cur, r))["version"]
            assert cur is not None
        return cur

    def entry(self, v: bytes) -> dict[str, Any]:
        e = self.cs.get(v)
        assert e is not None and e.type == VERSION_ENTRY_TYPE
        return e.data

    def at(self, root: bytes, path: str) -> bytes | None:
        return trie_lookup(root, path, self.cs)[0]

    def record(self, root: bytes, p: str) -> pf.ConflictRecord:
        h = self.at(root, pf.CONFLICTS_DIR + p)
        assert h is not None and not is_deletion_marker(h), f"no record at .conflicts/{p}"
        rec = pf.record_from_entity(self.cs.get(h))
        assert rec is not None and rec.path == p
        return rec

    def no_record(self, root: bytes, p: str) -> bool:
        h = self.at(root, pf.CONFLICTS_DIR + p)
        return h is None or is_deletion_marker(h)

    async def fork(self, path: str, n: int) -> tuple[bytes, list[bytes], list[bytes]]:
        """A base binding ``path`` and `stable`, and ``n`` writes of ``path`` off it."""
        base = await self.commit_at(None, {path: doc("base"), "stable": doc("stable")})
        writes, ents = [], []
        for i in range(n):
            e = doc(f"{path}-w{i}")
            writes.append(await self.commit_at(base, {path: e}))
            ents.append(e.compute_hash())
        return base, writes, ents


def doc(content: str) -> Entity:
    return Entity(type="test/revision-perfile-doc", data={"content": f"{content}-{next(_n)}"})


def rule(**entry: str) -> Entity:
    return Entity(type=MERGE_RULE_TYPE, data={"rules": [{"pattern": "*", **entry}]})


def names(rec: pf.ConflictRecord, versions: list[bytes], ents: list[bytes | None]) -> None:
    """The record's frontier is exactly ``versions``, sorted, each with its entity."""
    want = dict(zip(versions, ents, strict=True))
    assert [m.version for m in rec.frontier] == sorted(versions)
    assert {m.version: m.entity for m in rec.frontier} == want


# =============================================================================
# go's twelve wire rows
# =============================================================================


class TestSyncOrderFree:
    """`REV-SYNC-ORDER-FREE`, single-peer form: three writes merged in three
    orders are one version, parents the three writes, marked derived, one
    record naming all three."""

    @pytest.mark.asyncio
    async def test_three_orders_one_version(self) -> None:
        rig = Rig()
        base = await rig.commit_at(None, {"doc": doc("base"), "stable": doc("stable")})
        writes, ents = [], []
        for i in range(3):
            e = doc(f"w{i}")
            writes.append(await rig.commit_at(base, {"doc": e}))
            ents.append(e.compute_hash())
        a, b, c = writes
        got = [await rig.merge_all(*order) for order in ((a, b, c), (b, c, a), (c, a, b))]
        assert got[0] == got[1] == got[2]
        ver = rig.entry(got[0])
        assert ver["parents"] == sorted_parents(writes)
        assert ver["derived"] is True
        names(rig.record(ver["root"], "doc"), writes, ents)


class TestRecordIsInTheVersion:
    """`REV-CONFLICT-TRAVELS`, single-peer form."""

    @pytest.mark.asyncio
    async def test_the_record_is_bound_in_the_version(self) -> None:
        rig = Rig()
        _base, writes, ents = await rig.fork("doc", 2)
        m = await rig.merge(writes[0], writes[1])
        assert m["status"] == "merged_with_conflicts" and "doc" in m["conflicts"]
        root = rig.entry(m["version"])["root"]
        rec = rig.record(root, "doc")
        names(rec, writes, ents)
        shown = rig.at(root, "doc")
        assert shown in ents and rec.shown == shown
        # and the live tree transcribes it (§11.2)
        assert rig.live(".conflicts/doc") == rig.at(root, ".conflicts/doc")


class TestDerivedWritesNothing:
    """`REV-DERIVED-WRITES-NOTHING`: a commit elsewhere carries the record."""

    @pytest.mark.asyncio
    async def test_a_commit_elsewhere_carries_the_record(self) -> None:
        rig = Rig()
        _base, writes, _ents = await rig.fork("doc", 2)
        m = await rig.merge(writes[0], writes[1])
        mv = rig.entry(m["version"])
        rig.record(mv["root"], "doc")
        d = await rig.commit_at(m["version"], {"other": doc("elsewhere")})
        dv = rig.entry(d)
        assert dv["parents"] == [m["version"]] and "derived" not in dv
        assert rig.at(dv["root"], ".conflicts/doc") == rig.at(mv["root"], ".conflicts/doc")
        assert rig.at(dv["root"], "doc") == rig.at(mv["root"], "doc")


class TestAcceptBindsTheMarker:
    """`REV-WRITER-RECORDS`'s marker arms and `REV-RESOLVE-BY-ACCEPT`."""

    @pytest.mark.asyncio
    async def test_the_accept_and_a_commit_on_top(self) -> None:
        rig = Rig()
        _base, writes, _ents = await rig.fork("doc", 2)
        m = await rig.merge(writes[0], writes[1])
        shown = rig.at(rig.entry(m["version"])["root"], "doc")
        x = await rig.commit_at(m["version"], delete=(".conflicts/doc",))
        xv = rig.entry(x)
        assert is_deletion_marker(rig.at(xv["root"], ".conflicts/doc"))
        assert rig.at(xv["root"], "doc") == shown
        y = await rig.commit_at(x, {"other": doc("after")})
        assert is_deletion_marker(rig.at(rig.entry(y)["root"], ".conflicts/doc"))
        back = await rig.merge(y, writes[0])
        assert not back.get("conflicts")
        assert back.get("version") in (None, y)


class TestResolveTwice:
    """`REV-RESOLVE-TWICE`: two resolutions are a new open conflict."""

    @pytest.mark.asyncio
    async def test_two_resolutions_conflict(self) -> None:
        rig = Rig()
        _base, writes, _ents = await rig.fork("doc", 2)
        m = await rig.merge(writes[0], writes[1])
        ex, ey = doc("resolved-x"), doc("resolved-y")
        x = await rig.commit_at(m["version"], {"doc": ex})
        y = await rig.commit_at(m["version"], {"doc": ey})
        for v in (x, y):
            assert rig.no_record(rig.entry(v)["root"], "doc")
        n = await rig.merge(x, y)
        assert "doc" in n["conflicts"]
        names(rig.record(rig.entry(n["version"])["root"], "doc"), [x, y],
              [ex.compute_hash(), ey.compute_hash()])


class TestDeleteAgainstAnEdit:
    """`REV-PRESERVE-ON-CONFLICT` with §10.5's marker."""

    async def _run(self, merge_rule: Entity | None) -> tuple[Rig, bytes, bytes, bytes, dict, bytes]:
        rig = Rig()
        set_ = {"doc": doc("base"), "stable": doc("stable")}
        if merge_rule is not None:
            set_[".merge-rule"] = merge_rule
        base = await rig.commit_at(None, set_)
        d = await rig.commit_at(base, delete=("doc",))
        assert is_deletion_marker(rig.at(rig.entry(d)["root"], "doc"))
        e = doc("edit")
        ed = await rig.commit_at(base, {"doc": e})
        m = await rig.merge(d, ed)
        root = rig.entry(m["version"])["root"]
        assert rig.at(root, "doc") == e.compute_hash()
        return rig, d, ed, e.compute_hash(), m, root

    @pytest.mark.asyncio
    async def test_preserve_on_conflict_records_nothing(self) -> None:
        rig, _d, _ed, _e, m, root = await self._run(None)
        assert rig.no_record(root, "doc")
        assert "doc" not in (m.get("conflicts") or [])

    @pytest.mark.asyncio
    async def test_manual_records_both_the_delete_with_no_entity(self) -> None:
        rig, d, ed, e, _m, root = await self._run(
            rule(strategy="manual", deletion_resolution="three-way-fallthrough"),
        )
        names(rig.record(root, "doc"), [d, ed], [None, e])

    @pytest.mark.asyncio
    async def test_under_keep_both_the_edit_holds_with_no_copy(self) -> None:
        """`REV-KEEP-BOTH-FALLTHROUGH-EDIT-HOLDS`, restated from 3.21: under
        `keep-both`, a delete against an edit keeps the edit at the path, no
        copy beside it and no record (the default `preserve-on-conflict`)."""
        rig, _d, _ed, e, _m, root = await self._run(rule(strategy="keep-both"))
        assert rig.no_record(root, "doc")
        assert not [k for k in _bindings(rig, root) if ".keep-both-" in k]


def _bindings(rig: Rig, root: bytes) -> dict[str, bytes]:
    return dict(collect_all_bindings(root, "", rig.cs))


class TestWhatCountsAsARuleRecord:
    """REVISION 4.0 §2.3a *What counts*, restated from 3.21's rule-from-base
    rows (`REV-RULE-IN-THE-STATE` arm 3, `REV-RULE-MARKER-1`, the skipped
    entry and the malformed record). The state's `.merge-rule` is read; a
    `keep-both` entry is the tell, since it alone keeps a copy beside `doc`.
    **Mutation:** a reader that takes any entity at `.merge-rule`."""

    async def _copies(self, rig: Rig, extra: dict[str, Entity], remove_rule: bool = False) -> list[str]:
        base = await rig.commit_at(None, {"doc": doc("base"), **extra})
        a = await rig.commit_at(base, {"doc": doc("a")})
        b = await rig.commit_at(base, {"doc": doc("b")}, delete=(".merge-rule",) if remove_rule else ())
        m = await rig.merge(a, b)
        root = rig.entry(m["version"])["root"]
        assert not rig.no_record(root, "doc"), "CONTROL: doc is open"
        return [k for k in _bindings(rig, root) if ".keep-both-" in k]

    @pytest.mark.asyncio
    async def test_control_a_keep_both_record_keeps_a_copy(self) -> None:
        assert await self._copies(Rig(), {".merge-rule": rule(strategy="keep-both")})

    @pytest.mark.asyncio
    @pytest.mark.parametrize("where,entity", [
        pytest.param(".merge-rule", Entity(type="test/not-a-rule", data={
            "rules": [{"pattern": "*", "strategy": "keep-both"}]}), id="another-type"),
        pytest.param("notes/.merge-rule", rule(strategy="keep-both"), id="a-nested-rule"),
    ])
    async def test_another_type_or_a_nested_rule_is_no_record(self, where, entity) -> None:
        assert await self._copies(Rig(), {where: entity}) == []

    @pytest.mark.asyncio
    async def test_rev_rule_marker_1_a_deletion_marker_is_no_record(self) -> None:
        """`REV-RULE-MARKER-1`: one writer deletes `.merge-rule`, so the state
        binds the marker there: no rule record, the default, no `409`."""
        copies = await self._copies(Rig(), {".merge-rule": rule(strategy="keep-both")}, remove_rule=True)
        assert copies == []

    @pytest.mark.asyncio
    async def test_a_skipped_entry_hands_the_path_to_the_next(self) -> None:
        """§2.3a: a record that names a handler is skipped, and the next entry
        decides. (Not `lww`: *"accepted and MUST NOT resolve"*, it decides.)"""
        two = Entity(type=MERGE_RULE_TYPE, data={"rules": [
            {"pattern": "*", "strategy": "handler", "handler": "app/merge/x"},
            {"pattern": "*", "strategy": "keep-both"}]})
        assert await self._copies(Rig(), {".merge-rule": two})

    @pytest.mark.asyncio
    async def test_malformed_rules_is_a_record_and_every_path_takes_the_default(self) -> None:
        bad = Entity(type=MERGE_RULE_TYPE, data={"rules": "keep-both"})
        assert await self._copies(Rig(), {".merge-rule": bad}) == []


class TestTheDisplayIsByContent:
    """`REV-CONFLICT-SIDE-BY-CONTENT` and `REV-KEEP-BOTH-BY-CONTENT`, restated
    from 3.21 (REVISION 4.0 §2.2): an open path shows the edit with the
    smallest content hash, never the one a version order puts first; under
    `keep-both` the other is beside it, named from its own content. The two
    writes are drawn so the version-hash order and the content-hash order are
    opposite. **Mutation:** the display ranked by version hash."""

    async def _opposite(self, rig: Rig, merge_rule: Entity | None):
        set_ = {"doc": doc("base")}
        if merge_rule is not None:
            set_[".merge-rule"] = merge_rule
        base = await rig.commit_at(None, set_)
        for _ in range(64):
            ea, eb = doc("a"), doc("b")
            a = await rig.commit_at(base, {"doc": ea})
            b = await rig.commit_at(base, {"doc": eb})
            if (a < b) != (ea.compute_hash() < eb.compute_hash()):
                return a, b, ea.compute_hash(), eb.compute_hash()
        raise AssertionError("no opposite pair in 64 draws")

    @pytest.mark.asyncio
    @pytest.mark.parametrize("merge_rule", [None, "keep-both"])
    async def test_the_smaller_content_hash_is_shown_from_both_ends(self, merge_rule) -> None:
        rig = Rig()
        a, b, ha, hb = await self._opposite(
            rig, rule(strategy=merge_rule) if merge_rule else None)
        low, high = sorted((ha, hb))
        for local, remote in ((a, b), (b, a)):
            m = await rig.merge(local, remote)
            root = rig.entry(m["version"])["root"]
            assert rig.at(root, "doc") == low, (local == a, merge_rule)
            assert rig.record(root, "doc").shown == low
            copy = pf.copy_name("doc", high)
            assert rig.at(root, copy) == (high if merge_rule == "keep-both" else None)


class TestNoSpuriousConflict:
    """`REV-NO-SPURIOUS-CONFLICT`: the criss-cross."""

    @pytest.mark.asyncio
    async def test_the_later_edit_is_bound(self) -> None:
        rig = Rig()
        base = await rig.commit_at(None, {"doc": doc("base")})
        p, q, o1, o2 = [await rig.commit_at(base, s) for s in (
            {"doc": doc("x")}, {"doc": doc("y")}, {"o1": doc("o1")}, {"o2": doc("o2")})]
        h1 = await rig.merge_all(p, q, o1)
        h2 = await rig.merge_all(q, p, o2)
        for h in (h1, h2):
            rig.record(rig.entry(h)["root"], "doc")
        later = doc("later")
        lv = await rig.commit_at(h1, {"doc": later})
        for a, b in ((lv, h2), (h2, lv)):
            g = await rig.merge(a, b)
            assert "doc" not in (g.get("conflicts") or [])
            root = rig.entry(g["version"])["root"]
            assert rig.at(root, "doc") == later.compute_hash()
            assert rig.no_record(root, "doc")


class TestAgreedPathStands:
    """`REV-AGREED-PATH-STANDS`, both arms (§12.2, §15.1)."""

    @pytest.mark.asyncio
    async def test_the_decision_stands_under_a_later_rule(self) -> None:
        rig = Rig()
        base = await rig.commit_at(None, {
            "doc": doc("o"), ".merge-rule": rule(strategy="manual", deletion_resolution="preserve-on-conflict"),
        })
        z = await rig.commit_at(base, {"q": doc("z")})
        d = await rig.commit_at(base, delete=("doc",))
        e = doc("e")
        ed = await rig.commit_at(base, {"doc": e})
        x0 = (await rig.merge(d, ed))["version"]
        x = await rig.commit_at(x0, {".merge-rule": rule(strategy="manual", deletion_resolution="deletion-wins")})
        z2 = await rig.commit_at(x0, {"q2": doc("z2")})
        g = None
        for other in (z2, z):
            m = await rig.merge(x, other)
            root = rig.entry(m["version"])["root"]
            assert rig.at(root, "doc") == e.compute_hash()
            assert rig.no_record(root, "doc")
            g = m["version"]
        d2 = await rig.commit_at(g, delete=("doc",))
        e2 = await rig.commit_at(g, {"doc": doc("e2")})
        m2 = await rig.merge(d2, e2)
        h = rig.at(rig.entry(m2["version"])["root"], "doc")
        assert h is None or is_deletion_marker(h)


class TestAskedMergeDecides:
    """`REV-ASKED-MERGE-DECIDES`, single-peer form (§5, §15.2, §16.4)."""

    @pytest.mark.asyncio
    async def test_source_wins_is_a_writing_version(self) -> None:
        rig = Rig()
        _base, (a, b), ents = await rig.fork("doc", 2)
        sync = await rig.merge(a, b)
        assert "doc" in sync["conflicts"]
        asked = await rig.merge(a, b, strategy="source-wins")
        assert "doc" not in (asked.get("conflicts") or [])
        av = rig.entry(asked["version"])
        assert "derived" not in av
        assert av["parents"] == sorted_parents([a, b])
        assert rig.at(av["root"], "doc") == ents[1]
        assert is_deletion_marker(rig.at(av["root"], ".conflicts/doc"))
        back = await rig.merge(asked["version"], sync["version"])
        assert "doc" not in (back.get("conflicts") or [])
        assert back.get("version") in (None, asked["version"])

    @pytest.mark.asyncio
    async def test_the_side_is_what_one_head_holds(self) -> None:
        rig = Rig()
        _base, (a, b), ents = await rig.fork("doc", 2)
        remote = await rig.merge(a, b)
        local = await rig.commit_at(a, {"q": doc("q")})
        asked = await rig.merge(local, remote["version"], strategy="source-wins")
        assert asked["version"] is not None and "doc" not in (asked.get("conflicts") or [])
        assert rig.at(rig.entry(asked["version"])["root"], "doc") == ents[1]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("strategy", ["source-wins", "target-wins", None])
    async def test_a_one_member_cover_decides(self, strategy: str | None) -> None:
        """go -18-c G-18c-1, `rev_pf_asked_merge_on_a_fast_forward`: the local
        head ``a`` is behind ``c``, which carries ``doc`` open. The fast-forward
        is the sync merge; source-wins takes ``b``'s write in a writing version
        whose one parent is ``c``. target-wins has no write of its own side and
        a follow asks nothing: both fast-forward."""
        rig = Rig()
        _base, (a, b), ents = await rig.fork("doc", 2)
        sync = await rig.merge(a, b)
        c = await rig.commit_at(sync["version"], {"q": doc("q")})
        rig.record(rig.entry(c)["root"], "doc")
        extra = {"strategy": strategy} if strategy else {}
        asked = await rig.merge(a, c, **extra)
        if strategy != "source-wins":
            assert (asked["status"], asked["version"]) == ("fast_forward", c)
            return
        av = rig.entry(asked["version"])
        assert "derived" not in av and av["parents"] == [c]
        assert rig.at(av["root"], "doc") == ents[1]
        assert is_deletion_marker(rig.at(av["root"], ".conflicts/doc"))


class TestMergeWord:
    """§16.1: the word counts what the merge computes."""

    @pytest.mark.asyncio
    async def test_a_conflict_the_merge_leaves_open(self) -> None:
        rig = Rig()
        base, (a, b), _ents = await rig.fork("doc", 2)
        dry = await rig.merge(a, b, dry_run=True)
        assert (dry["status"], dry.get("conflicts")) == ("would_conflict", ["doc"])
        wet = await rig.merge(a, b)
        assert (wet["status"], wet.get("conflicts")) == ("merged_with_conflicts", ["doc"])
        x = await rig.commit_at(base, {"x": doc("x")})
        y = await rig.commit_at(base, {"y": doc("y")})
        dry = await rig.merge(x, y, dry_run=True)
        assert (dry["status"], dry.get("conflicts")) == ("would_merge", None)
        wet = await rig.merge(x, y)
        assert (wet["status"], wet.get("conflicts")) == ("merged", None)

    @pytest.mark.asyncio
    async def test_an_inherited_conflict_is_not_counted(self) -> None:
        rig = Rig()
        _base, (a, b), _ents = await rig.fork("doc", 2)
        sync = await rig.merge(a, b)
        c = await rig.commit_at(sync["version"], {"q": doc("q")})
        d = await rig.commit_at(sync["version"], {"r": doc("r")})
        dry = await rig.merge(c, d, dry_run=True)
        assert (dry["status"], dry.get("conflicts")) == ("would_merge", None)
        m = await rig.merge(c, d)
        assert (m["status"], m.get("conflicts")) == ("merged", None)
        rig.record(rig.entry(m["version"])["root"], "doc")

    @pytest.mark.asyncio
    async def test_a_dry_run_stores_nothing(self) -> None:
        rig = Rig()
        _base, (a, b), _ents = await rig.fork("doc", 2)
        before = len(rig.cs)
        await rig.checkout(a)
        before = len(rig.cs)
        r = await rig.op("merge", remote_version=b, dry_run=True)
        assert r["result"]["data"]["status"] == "would_conflict"
        assert len(rig.cs) == before


# =============================================================================
# Rows the wire cannot drive
# =============================================================================


def _admit(rig: Rig, version: bytes) -> None:
    """Bind ``version`` under a remote reference, as a fetch would leave it,
    so a merge may name it (A-67 §1)."""
    from entity_handlers.revision import _compute_prefix_hash, _remote_head_path

    tree = rig.emit.entity_tree
    tree.set(tree.normalize_uri(_remote_head_path(_compute_prefix_hash(rig.ctx, PREFIX), "other")), version)


def _forge(rig: Rig, root: bytes, parents: list[bytes], derived: Any = True) -> bytes:
    return rig.cs.put(Entity(type=VERSION_ENTRY_TYPE, data={
        "root": root, "parents": parents, "derived": derived,
    }))


async def _head(rig: Rig) -> bytes:
    return (await rig.op("status"))["result"]["data"]["head"]


class TestDerivedMismatchRefused:
    """`REV-DERIVED-MISMATCH-REFUSED` (§9.2): a derived version whose root
    binds the marker at `p` where the sync merge binds the edit is refused,
    naming the version and `p`; the head does not move. Accepted as a write,
    the delete would supersede the edit at every peer."""

    @pytest.mark.asyncio
    async def test_refused_naming_the_path(self) -> None:
        rig = Rig()
        base = await rig.commit_at(None, {"doc": doc("base"), "stable": doc("stable")})
        d = await rig.commit_at(base, delete=("doc",))
        e = await rig.commit_at(base, {"doc": doc("edit")})
        forged = _forge(rig, rig.entry(d)["root"], sorted_parents([d, e]))
        _admit(rig, forged)
        await rig.checkout(e)
        r = await rig.op("merge", remote_version=forged)
        data = r["result"]["data"]
        assert (r["status"], data["code"]) == (409, "derived_mismatch")
        assert (data["version"], data["path"]) == (forged, "doc")
        assert await _head(rig) == e

    @pytest.mark.asyncio
    async def test_the_honest_version_goes_in(self) -> None:
        """The control: the same two writes, merged, are accepted."""
        rig = Rig()
        base = await rig.commit_at(None, {"doc": doc("base")})
        d = await rig.commit_at(base, delete=("doc",))
        e = await rig.commit_at(base, {"doc": doc("edit")})
        honest = (await rig.merge(d, e))["version"]
        await rig.checkout(e)
        r = await rig.op("merge", remote_version=honest)
        assert r["status"] == 200, r


class TestDerivedNotACover:
    """`REV-DERIVED-NOT-A-COVER` (§10.4) and the mark's own shape (§16.5
    `PF-DERIVED-FALSE`): each answers `409 derived_mismatch` naming the
    version and no path."""

    async def _refused(self, rig: Rig, forged: bytes, local: bytes) -> None:
        _admit(rig, forged)
        await rig.checkout(local)
        r = await rig.op("merge", remote_version=forged)
        assert (r["status"], r["result"]["data"]["code"]) == (409, "derived_mismatch"), r
        assert r["result"]["data"]["version"] == forged
        assert "path" not in r["result"]["data"]

    @pytest.mark.asyncio
    async def test_a_parent_under_another(self) -> None:
        rig = Rig()
        a = await rig.commit_at(None, {"doc": doc("a")})
        b = await rig.commit_at(a, {"doc": doc("b")})
        other = await rig.commit_at(a, {"x": doc("x")})
        await self._refused(rig, _forge(rig, rig.entry(b)["root"], sorted_parents([a, b])), other)

    @pytest.mark.asyncio
    async def test_one_parent(self) -> None:
        rig = Rig()
        a = await rig.commit_at(None, {"doc": doc("a")})
        other = await rig.commit_at(a, {"x": doc("x")})
        await self._refused(rig, _forge(rig, rig.entry(a)["root"], [a]), other)

    @pytest.mark.asyncio
    async def test_a_mark_that_is_not_true(self) -> None:
        rig = Rig()
        _base, (a, b), _ents = await rig.fork("doc", 2)
        honest = (await rig.merge(a, b))["version"]
        other = await rig.commit_at(a, {"x": doc("x")})
        await self._refused(rig, _forge(rig, rig.entry(honest)["root"], sorted_parents([a, b]), False), other)


class TestFieldMergeN:
    """`REV-FIELD-MERGE-N` (§9.3): three concurrent writes to one record under
    the default rule, each a different key, are one entity holding all three,
    with no record, in every order. Two of them setting one key two ways are
    an open conflict."""

    async def _three(self, rig: Rig, values: list[dict[str, Any]]) -> list[bytes]:
        base = await rig.commit_at(None, {"rec": Entity(type="test/record", data={"a": 0, "b": 0, "c": 0})})
        return [
            await rig.commit_at(base, {"rec": Entity(type="test/record", data={"a": 0, "b": 0, "c": 0, **v})})
            for v in values
        ]

    @pytest.mark.asyncio
    async def test_three_keys_one_entity(self) -> None:
        rig = Rig()
        x, y, z = await self._three(rig, [{"a": 1}, {"b": 2}, {"c": 3}])
        got = {await rig.merge_all(*o) for o in ((x, y, z), (y, z, x), (z, x, y))}
        assert len(got) == 1
        root = rig.entry(got.pop())["root"]
        merged = rig.cs.get(rig.at(root, "rec"))
        assert merged.data == {"a": 1, "b": 2, "c": 3}
        assert rig.no_record(root, "rec")

    @pytest.mark.asyncio
    async def test_one_key_two_ways_is_open(self) -> None:
        rig = Rig()
        x, y, z = await self._three(rig, [{"a": 1}, {"a": 2}, {"c": 3}])
        v = await rig.merge_all(x, y, z)
        names(rig.record(rig.entry(v)["root"], "rec"), [x, y, z],
              [rig.at(rig.entry(w)["root"], "rec") for w in (x, y, z)])


class TestKeepBoth:
    """§2.3 under `keep-both`: the other edit is kept beside the path, at
    §2.3's name, and the record is bound; a copy the target no longer shows
    is a display that ended, and leaves the live tree (§11.3,
    `REV-DISPLAY-ENDED-UNBOUND`)."""

    @pytest.mark.asyncio
    async def test_a_copy_beside_and_a_display_that_ended(self) -> None:
        rig = Rig()
        base = await rig.commit_at(None, {"doc.txt": doc("base"), ".merge-rule": rule(strategy="keep-both")})
        ea, eb, ec = doc("a"), doc("b"), doc("c")
        a = await rig.commit_at(base, {"doc.txt": ea})
        b = await rig.commit_at(base, {"doc.txt": eb})
        m = await rig.merge(a, b)
        root = rig.entry(m["version"])["root"]
        shown = rig.at(root, "doc.txt")
        other = eb.compute_hash() if shown == ea.compute_hash() else ea.compute_hash()
        copy = pf.copy_name("doc.txt", other)
        assert rig.at(root, copy) == other
        assert rig.live(copy) == other
        rig.record(root, "doc.txt")
        # c replaces the copied write on its own line: the frontier is the
        # shown write and c, and the copied entity is no longer shown anywhere.
        copied, kept = (b, a) if other == eb.compute_hash() else (a, b)
        c = await rig.commit_at(copied, {"doc.txt": ec})
        n = await rig.merge(m["version"], c)
        nroot = rig.entry(n["version"])["root"]
        assert rig.at(nroot, copy) is None
        assert rig.live(copy) is None
        names(rig.record(nroot, "doc.txt"), [kept, c], [shown, ec.compute_hash()])


    @pytest.mark.asyncio
    async def test_status_names_the_kept_copy(self) -> None:
        """py's `status.keep_both_paths` (no spec field; py's own surface)
        names a kept copy the caller may read. Moved here from the retired
        per-call keep-both row."""
        rig = Rig()
        _shown, _other, copy = await _keep_both_open(rig)
        st = await rig.op("status")
        assert st["status"] == 200, st
        assert copy in (st["result"]["data"].get("keep_both_paths") or []), st

class TestPullComputesTheDerivedTree:
    """§12.4 site 1, `REV-PULL-RACES-GOING-IN`'s condition: a receiver never
    fetches a derived version's tree, it computes it from its parents. The
    follower's pull completes, no `fetch-entities` names the derived root, and
    it holds the remote's record."""

    @pytest.mark.asyncio
    async def test_no_fetch_names_the_derived_root(self) -> None:
        from entity_core.handlers.context import ExecuteResult

        remote = Rig()
        _base, (a, b), _ents = await remote.fork("doc", 2)
        d = (await remote.merge(a, b))["version"]
        d_root = remote.entry(d)["root"]
        follower = Rig()
        asked: list[bytes] = []

        async def dispatcher(uri, op, params, *args: Any, **kwargs: Any) -> ExecuteResult:  # noqa: ANN001
            if op == "fetch-entities":
                asked.append(params["data"]["snapshot"])
            resp = await revision_handler("system/revision", op, params, remote.ctx)
            return ExecuteResult(status=resp["status"], result=resp.get("result"), remote=True)

        follower.ctx._execute_dispatcher = dispatcher
        r = await revision_handler(
            "system/revision", "pull",
            {"data": {"prefix": PREFIX, "remote": remote.ctx.local_peer_id}}, follower.ctx,
        )
        assert r["status"] == 200, r
        assert r["result"]["data"]["version"] == d
        assert d_root not in asked
        assert follower.entry(d)["root"] == d_root
        follower.record(d_root, "doc")
        assert follower.live(".conflicts/doc") == follower.at(d_root, ".conflicts/doc")


class TestAnOmissionIsNoOpinion:
    """`REV-DELETE-IS-THE-MARKER`'s mutation (§10.5) and §15.3: a version that
    omits a path its base state binds writes nothing there; one that writes
    only another member of `p`'s unit holds what its base showed at `p`.
    py's own writers never omit such a path, so the versions are forged as
    another kernel could send them."""

    @staticmethod
    def _omitting(rig: Rig, parent: bytes, drop: str, extra: dict[str, bytes]) -> bytes:
        from entity_core.storage.trie import build_trie

        bindings = {k: h for k, h in collect_all_bindings(rig.entry(parent)["root"], "", rig.cs) if k != drop}
        bindings.update(extra)
        root = build_trie(sorted(bindings.items()), rig.cs)
        return rig.cs.put(Entity(type=VERSION_ENTRY_TYPE, data={"root": root, "parents": [parent]}))

    @pytest.mark.asyncio
    async def test_an_omitted_path_keeps_its_binding(self) -> None:
        rig = Rig()
        keep = doc("keep")
        # Under `manual` no field merge runs, so a spurious frontier member
        # carrying the base's entity cannot be merged away as "unchanged".
        base = await rig.commit_at(None, {
            "doc": keep, "stable": doc("stable"), ".merge-rule": rule(strategy="manual"),
        })
        omits = self._omitting(rig, base, "doc", {"x": rig.cs.put(doc("x"))})
        # Another branch writes `doc`: read as a write, the omission would
        # be a second frontier member, and an open conflict against it.
        edit = doc("edit")
        other = await rig.commit_at(base, {"doc": edit})
        _admit(rig, omits)
        m = await rig.merge(other, omits)
        root = rig.entry(m["version"])["root"]
        assert rig.at(root, "doc") == edit.compute_hash()
        assert rig.no_record(root, "doc")

    @pytest.mark.asyncio
    async def test_an_accept_that_omits_p_holds_what_was_shown(self) -> None:
        from entity_core.types.deletion_marker import deletion_marker_hash

        rig = Rig()
        _base, (a, b), _ents = await rig.fork("doc", 2)
        m = (await rig.merge(a, b))["version"]
        shown = rig.at(rig.entry(m)["root"], "doc")
        accept = self._omitting(rig, m, "doc", {".conflicts/doc": deletion_marker_hash()})
        other = await rig.commit_at(m, {"y": doc("y")})
        _admit(rig, accept)
        n = await rig.merge(other, accept)
        root = rig.entry(n["version"])["root"]
        assert rig.at(root, "doc") == shown
        assert rig.no_record(root, "doc")


def _wire(follower: Rig, remote: Rig, *, entries_only: bool = False) -> None:
    """``follower``'s outbound revision calls answered by ``remote``. With
    ``entries_only``, a `fetch` page's `included` carries version entries
    alone, as go's scripted remote serves it, so every trie node and leaf
    must come by `fetch-entities`."""
    from entity_core.handlers.context import ExecuteResult

    async def dispatcher(uri, op, params, *args: Any, **kwargs: Any) -> ExecuteResult:  # noqa: ANN001
        resp = await revision_handler("system/revision", op, params, remote.ctx)
        if entries_only and op == "fetch" and resp["status"] == 200:
            data = resp["result"]["data"]
            data["included"] = {
                k: v for k, v in (data.get("included") or {}).items()
                if isinstance(v, dict) and v.get("type") == VERSION_ENTRY_TYPE
            }
        return ExecuteResult(status=resp["status"], result=resp.get("result"), remote=True)

    follower.ctx._execute_dispatcher = dispatcher


class TestShallowPullDeepens:
    """`REV-SHALLOW-REFUSES` at a per-file follower (§2.2, §10.3): a depth-1
    follower's bare merge answers `409 shallow_history` naming the boundary,
    and its pull deepens and merges, as the landed rows ask."""

    @pytest.mark.asyncio
    async def test_the_pull_deepens_and_merges(self) -> None:
        remote, follower = Rig(), Rig()
        _wire(follower, remote)
        x = doc("x")
        c1 = await remote.commit_at(None, {"x": x})
        pull = {"remote": remote.ctx.local_peer_id}
        r = await follower.op("pull", **pull)
        assert r["status"] == 200, r
        follower.put("mine", doc("mine"))
        await follower.op("commit")
        r1 = await remote.commit_at(c1, {"y": doc("y")})
        r2 = await remote.commit_at(r1, {"z": doc("z")})
        r3 = await remote.commit_at(r2, {"w": doc("w")})
        r = await follower.op("fetch", depth=1, **pull)
        assert r["status"] == 200, r
        bare = await follower.op("merge", remote_version=r3)
        assert (bare["status"], bare["result"]["data"]["code"]) == (409, "shallow_history"), bare
        r = await follower.op("pull", **pull)
        assert r["status"] == 200, r
        assert r["result"]["data"]["version"] is not None


class TestADeepenFetchesTheTrees:
    """A pull that deepens past a shallow boundary holds the tree of every
    version it admits, at either build (A-67 §14.1: a reference admits a trie
    only because the operation that wrote it admitted the trie first).

    ⛔ The admission walk stopped at "this prefix's history", which counted
    the unheld parent a remote pointer names as held: the deepen received r2
    and r1's entries and fetched neither tree. The landed merge reads only
    its base and heads, so nothing saw it; the per-file merge reads every
    write's tree and answered `502 incomplete_walk` (go's
    `REV-SHALLOW-REFUSES` against py's per-file build)."""

    @pytest.mark.asyncio
    async def test_every_admitted_version_has_its_tree(self) -> None:
        remote, follower = Rig(), Rig()
        _wire(follower, remote, entries_only=True)
        c1 = await remote.commit_at(None, {"x": doc("x")})
        pull = {"remote": remote.ctx.local_peer_id}
        assert (await follower.op("pull", **pull))["status"] == 200
        follower.put("mine", doc("mine"))
        await follower.op("commit")
        r1 = await remote.commit_at(c1, {"y": doc("y")})
        r2 = await remote.commit_at(r1, {"z": doc("z")})
        r3 = await remote.commit_at(r2, {"w": doc("w")})
        assert (await follower.op("fetch", depth=1, **pull))["status"] == 200
        r = await follower.op("pull", **pull)
        assert r["status"] == 200, r
        for v in (r1, r2, r3):
            for path, h in collect_all_bindings(follower.entry(v)["root"], "", follower.cs):
                assert follower.cs.get(h) is not None, (v.hex(), path)


class TestResolve:
    """`resolve` under the per-file merge (§4, SA-PY-187): it reads the record
    the live tree transcribes, binds `p`, and unbinds the record and the
    unit's kept copies in one act; the next commit's marker at
    `.conflicts/{p}` closes the conflict."""

    @pytest.mark.asyncio
    async def test_take_the_other_one(self) -> None:
        rig = Rig()
        base = await rig.commit_at(None, {"doc.txt": doc("base"), ".merge-rule": rule(strategy="keep-both")})
        ea, eb = doc("a"), doc("b")
        a = await rig.commit_at(base, {"doc.txt": ea})
        b = await rig.commit_at(base, {"doc.txt": eb})
        m = await rig.merge(a, b)
        root = rig.entry(m["version"])["root"]
        shown = rig.at(root, "doc.txt")
        other = eb.compute_hash() if shown == ea.compute_hash() else ea.compute_hash()
        copy = pf.copy_name("doc.txt", other)
        r = await rig.op("resolve", path="doc.txt", resolved=other)
        assert r["status"] == 200, r
        assert r["result"]["data"]["remaining_conflicts"] == 0
        assert rig.live("doc.txt") == other
        assert rig.live(".conflicts/doc.txt") is None and rig.live(copy) is None
        v = rig.entry(await rig.commit_at(None))["root"]
        assert rig.at(v, "doc.txt") == other
        assert is_deletion_marker(rig.at(v, ".conflicts/doc.txt"))
        assert is_deletion_marker(rig.at(v, copy))

    @pytest.mark.asyncio
    async def test_no_record_is_no_conflict(self) -> None:
        rig = Rig()
        await rig.commit_at(None, {"doc": doc("only")})
        r = await rig.op("resolve", path="doc", resolved=None)
        assert (r["status"], r["result"]["data"]["code"]) == (404, "no_conflict")

    @pytest.mark.asyncio
    async def test_an_entity_the_unit_does_not_bind_is_refused(self) -> None:
        rig = Rig()
        _base, (a, b), _ents = await rig.fork("doc", 2)
        await rig.merge(a, b)
        stranger = rig.cs.put(doc("stranger"))
        r = await rig.op("resolve", path="doc", resolved=stranger)
        assert (r["status"], r["result"]["data"]["code"]) == (404, "resolved_not_found")


# =============================================================================
# DRAFT 10 §18.4 (arch -18-i; go -18-g scored py 17 of 21 before these)
# =============================================================================


async def _keep_both_open(rig: Rig) -> tuple[bytes, bytes, str]:
    """A `keep-both` merge of two writes of ``doc.txt``: the shown entity,
    the other one, and the kept copy's name."""
    base = await rig.commit_at(None, {"doc.txt": doc("base"), ".merge-rule": rule(strategy="keep-both")})
    ea, eb = doc("a"), doc("b")
    a = await rig.commit_at(base, {"doc.txt": ea})
    b = await rig.commit_at(base, {"doc.txt": eb})
    m = await rig.merge(a, b)
    shown = rig.at(rig.entry(m["version"])["root"], "doc.txt")
    assert shown is not None
    other = eb.compute_hash() if shown == ea.compute_hash() else ea.compute_hash()
    return shown, other, pf.copy_name("doc.txt", other)


class TestResolveEditedCopyStands:
    """`REV-RESOLVE-EDITED-COPY-STANDS` (§18.1, A-18i-1): a kept copy is the
    unit's only while it binds the frontier entity its name was made from. An
    edited one is a person's write; `resolve` ends displays, never a write."""

    @pytest.mark.asyncio
    async def test_the_edited_copy_stays_bound(self) -> None:
        rig = Rig()
        shown, _other, copy = await _keep_both_open(rig)
        edited = doc("edited-copy")
        rig.put(copy, edited)
        r = await rig.op("resolve", path="doc.txt", resolved=shown)
        assert r["status"] == 200, r
        assert rig.live("doc.txt") == shown
        assert rig.live(".conflicts/doc.txt") is None
        assert rig.live(copy) == edited.compute_hash()
        v = rig.entry(await rig.commit_at(None))["root"]
        assert is_deletion_marker(rig.at(v, ".conflicts/doc.txt"))
        assert rig.at(v, copy) == edited.compute_hash()

    @pytest.mark.asyncio
    async def test_an_edited_copy_is_not_the_units_to_resolve_to(self) -> None:
        rig = Rig()
        _shown, _other, copy = await _keep_both_open(rig)
        edited = doc("edited-copy")
        rig.put(copy, edited)
        r = await rig.op("resolve", path="doc.txt", resolved=edited.compute_hash())
        assert (r["status"], r["result"]["data"]["code"]) == (404, "resolved_not_found")
        assert rig.live(".conflicts/doc.txt") is not None


class TestResolveUnitOnly:
    """`REV-RESOLVE-UNIT-ONLY` (§18.1), as go drives it: the entity named is
    `stable`'s — held, readable, bound in the prefix, and not in the unit."""

    @pytest.mark.asyncio
    async def test_a_held_entity_bound_elsewhere_is_refused(self) -> None:
        rig = Rig()
        _base, (a, b), _ents = await rig.fork("doc", 2)
        await rig.merge(a, b)
        before = rig.live("doc")
        stable = rig.live("stable")
        assert stable is not None
        r = await rig.op("resolve", path="doc", resolved=stable)
        assert (r["status"], r["result"]["data"]["code"]) == (404, "resolved_not_found")
        assert rig.live("doc") == before
        assert rig.live(".conflicts/doc") is not None


class TestAskedNothingComingIn:
    """`REV-ASKED-NOTHING-COMING-IN` (§18.2) and go -18-g G-18g-2: the
    relationship is read first, and `merge-result` names no version for
    `already_in_sync` or `already_ahead`."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("strategy", ["target-wins", "source-wins"])
    async def test_in_sync_and_ahead_decide_nothing(self, strategy: str) -> None:
        rig = Rig()
        _base, (a, b), _ents = await rig.fork("doc", 2)
        d = (await rig.merge(a, b))["version"]
        for remote, word in ((d, "already_in_sync"), (a, "already_ahead")):
            got = await rig.merge(d, remote, strategy=strategy)
            assert got["status"] == word
            assert "version" not in got
            assert await _head(rig) == d
            assert rig.live(".conflicts/doc") is not None


def _store_conflicts(rig: Rig) -> list[str]:
    """What the retired peer-local store (`system/revision/{H}/conflicts/`) holds."""
    from entity_handlers.revision import _compute_prefix_hash

    tree = rig.emit.entity_tree
    return list(tree.list_prefix(tree.normalize_uri(
        f"system/revision/{_compute_prefix_hash(rig.ctx, PREFIX)}/conflicts/",
    )))


class TestPickDecidesOrWritesNothing:
    """`REV-PICK-DECIDES-OR-WRITES-NOTHING` (§18.3, A-18i-3): a pick is the
    caller's write. Where the head wrote the path since the picked change's
    ancestor, the caller's `strategy` decides, or the pick writes nothing and
    answers `undecided`. It records a conflict nowhere."""

    async def _cherry(self, rig: Rig) -> tuple[bytes, bytes, bytes]:
        base = await rig.commit_at(None, {"p": doc("base"), "stable": doc("stable")})
        ex, eh = doc("picked"), doc("head")
        x = await rig.commit_at(base, {"p": ex})
        await rig.commit_at(base, {"p": eh})
        return x, ex.compute_hash(), eh.compute_hash()

    async def _revert(self, rig: Rig) -> tuple[bytes, bytes, bytes]:
        e0 = doc("base")
        base = await rig.commit_at(None, {"p": e0, "stable": doc("stable")})
        x = await rig.commit_at(base, {"p": doc("reverted")})
        eh = doc("head")
        await rig.commit_at(x, {"p": eh})
        return x, e0.compute_hash(), eh.compute_hash()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("op", ["cherry-pick", "revert"])
    async def test_no_strategy_writes_nothing(self, op: str) -> None:
        rig = Rig()
        x, _applied, eh = await (self._cherry(rig) if op == "cherry-pick" else self._revert(rig))
        head = await _head(rig)
        r = await rig.op(op, version=x)
        assert r["status"] == 200, r
        data = r["result"]["data"]
        assert (data["status"], data["conflicts"]) == ("undecided", ["p"])
        assert "version" not in data
        assert await _head(rig) == head
        assert rig.live("p") == eh
        assert rig.live(".conflicts/p") is None
        assert _store_conflicts(rig) == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize("op", ["cherry-pick", "revert"])
    @pytest.mark.parametrize("strategy", ["source-wins", "target-wins"])
    async def test_the_caller_decides(self, op: str, strategy: str) -> None:
        rig = Rig()
        x, applied, eh = await (self._cherry(rig) if op == "cherry-pick" else self._revert(rig))
        head = await _head(rig)
        r = await rig.op(op, version=x, strategy=strategy)
        assert r["status"] == 200, r
        data = r["result"]["data"]
        assert data["status"] == ("cherry_picked" if op == "cherry-pick" else "reverted")
        assert not data.get("conflicts")
        assert rig.live(".conflicts/p") is None
        assert _store_conflicts(rig) == []
        if strategy == "target-wins":
            # DRAFT 11 §19.5: the only changed path was decided for the head,
            # so nothing is written and nothing is minted.
            assert "version" not in data
            assert await _head(rig) == head
            assert rig.live("p") == eh
            return
        ver = rig.entry(data["version"])
        assert ver["parents"] == [head] and "derived" not in ver
        assert rig.at(ver["root"], "p") == applied
        assert rig.live("p") == applied
        assert rig.no_record(ver["root"], "p")

    @pytest.mark.asyncio
    async def test_a_path_the_head_left_alone_is_applied(self) -> None:
        rig = Rig()
        base = await rig.commit_at(None, {"p": doc("base"), "q": doc("q")})
        eq = doc("q-picked")
        x = await rig.commit_at(base, {"q": eq})
        await rig.commit_at(base, {"p": doc("head")})
        r = await rig.op("cherry-pick", version=x)
        assert r["result"]["data"]["status"] == "cherry_picked", r
        assert rig.live("q") == eq.compute_hash()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("op", ["cherry-pick", "revert"])
    async def test_a_strategy_a_pick_does_not_admit(self, op: str) -> None:
        rig = Rig()
        x, _applied, _eh = await (self._cherry(rig) if op == "cherry-pick" else self._revert(rig))
        r = await rig.op(op, version=x, strategy="three-way")
        assert (r["status"], r["result"]["data"]["code"]) == (400, "invalid_strategy")


class TestPickOverAnOpenConflict:
    """`REV-PICK-OVER-AN-OPEN-CONFLICT` (§18.3), as go builds it: the picked
    change is made off the open version itself, so only the open conflict
    makes the path need a decision."""

    async def _open(self, rig: Rig) -> tuple[bytes, bytes, bytes, bytes]:
        _base, (a, b), _ents = await rig.fork("doc", 2)
        d = (await rig.merge(a, b))["version"]
        shown = rig.at(rig.entry(d)["root"], "doc")
        ex = doc("picked")
        x = await rig.commit_at(d, {"doc": ex})
        await rig.checkout(d)
        assert rig.live(".conflicts/doc") is not None
        return d, x, shown, ex.compute_hash()

    @pytest.mark.asyncio
    async def test_no_strategy_is_undecided(self) -> None:
        rig = Rig()
        d, x, shown, _ex = await self._open(rig)
        r = await rig.op("cherry-pick", version=x)
        data = r["result"]["data"]
        assert (data["status"], data["conflicts"], "version" in data) == ("undecided", ["doc"], False)
        assert await _head(rig) == d
        assert rig.live("doc") == shown and rig.live(".conflicts/doc") is not None

    @pytest.mark.asyncio
    async def test_source_wins_writes_the_unit(self) -> None:
        rig = Rig()
        _d, x, _shown, ex = await self._open(rig)
        r = await rig.op("cherry-pick", version=x, strategy="source-wins")
        v = r["result"]["data"]["version"]
        root = rig.entry(v)["root"]
        assert rig.at(root, "doc") == ex
        assert is_deletion_marker(rig.at(root, ".conflicts/doc"))
        assert rig.live("doc") == ex and rig.live(".conflicts/doc") is None
        assert _store_conflicts(rig) == []

    @pytest.mark.asyncio
    async def test_target_wins_leaves_it_open(self) -> None:
        rig = Rig()
        d, x, shown, _ex = await self._open(rig)
        r = await rig.op("cherry-pick", version=x, strategy="target-wins")
        data = r["result"]["data"]
        assert (data["status"], "version" in data) == ("cherry_picked", False), data
        assert await _head(rig) == d
        assert rig.live("doc") == shown
        assert rig.live(".conflicts/doc") is not None


# =============================================================================
# DRAFT 11 §19.7 (arch -18-l A-18l-1)
# =============================================================================


class TestPickJudgedByValue:
    """`REV-PICK-JUDGED-BY-VALUE` (§19.1): the head wrote `p` and then wrote
    back the ancestor's entity. It binds what the change was made from, so
    applying the change loses nothing it shows. **Mutation:** a history walk
    answers `undecided`."""

    @pytest.mark.asyncio
    async def test_a_head_that_wrote_back_the_ancestor_is_applied(self) -> None:
        rig = Rig()
        e0 = doc("base")
        base = await rig.commit_at(None, {"p": e0, "stable": doc("stable")})
        ex = doc("picked")
        x = await rig.commit_at(base, {"p": ex})
        h1 = await rig.commit_at(base, {"p": doc("head")})
        h2 = await rig.commit_at(h1, {"p": e0})
        r = await rig.op("cherry-pick", version=x)
        data = r["result"]["data"]
        assert data["status"] == "cherry_picked", data
        assert rig.entry(data["version"])["parents"] == [h2]
        assert rig.live("p") == ex.compute_hash()


class TestPickAppliesAnEditedCopy:
    """`REV-PICK-APPLIES-AN-EDITED-COPY` (§19.2, SA-PY-190): a pick does not
    apply a record, or a live kept copy of a unit open in the ancestor or the
    picked version. Every other path, whatever its name, is a file — a copy
    a person edited, or a file that only carries the shape. **Mutation:** a
    name-shaped skip drops the change and still answers `cherry_picked`."""

    @pytest.mark.asyncio
    async def test_a_change_to_an_edited_copy_is_picked(self) -> None:
        rig = Rig()
        shown, _other, copy = await _keep_both_open(rig)
        rig.put(copy, doc("kept-and-edited"))
        assert (await rig.op("resolve", path="doc.txt", resolved=shown))["status"] == 200
        c1 = await rig.commit_at(None)
        later = doc("changed-later")
        c2 = await rig.commit_at(c1, {copy: later})
        await rig.checkout(c1)
        r = await rig.op("cherry-pick", version=c2)
        assert r["result"]["data"]["status"] == "cherry_picked", r
        assert rig.live(copy) == later.compute_hash()

    @pytest.mark.asyncio
    async def test_a_file_that_only_carries_the_shape_is_picked(self) -> None:
        rig = Rig()
        shaped = pf.copy_name("notes.txt", doc("never-a-frontier").compute_hash())
        assert pf.kept_copy_owner(shaped) == "notes.txt"
        base = await rig.commit_at(None, {shaped: doc("v1"), "stable": doc("stable")})
        ev2 = doc("v2")
        x = await rig.commit_at(base, {shaped: ev2})
        await rig.checkout(base)
        r = await rig.op("cherry-pick", version=x)
        assert r["result"]["data"]["status"] == "cherry_picked", r
        assert rig.live(shaped) == ev2.compute_hash()

    @pytest.mark.asyncio
    async def test_a_live_copy_the_picked_change_carries_is_not_applied(self) -> None:
        """The other half of §19.2: the picked change is a `keep-both` merge
        against the parent that lost. Its `doc.txt` is applied; its record
        and its live copy are displays of a unit open in it, not writes."""
        rig = Rig()
        shown, other, copy = await _keep_both_open(rig)
        m = await _head(rig)
        loser = next(v for v in rig.entry(m)["parents"] if rig.at(rig.entry(v)["root"], "doc.txt") == other)
        await rig.commit_at(loser, {"unrelated": doc("unrelated")})
        r = await rig.op("cherry-pick", version=m, parent=loser)
        data = r["result"]["data"]
        assert data["status"] == "cherry_picked", data
        root = rig.entry(data["version"])["root"]
        assert rig.at(root, "doc.txt") == shown
        assert rig.at(root, copy) is None
        assert rig.no_record(root, "doc.txt")


class TestPickEndsWhatItCloses:
    """`REV-PICK-ENDS-WHAT-IT-CLOSES` (§19.3, PF-PICK-COPIES): under
    `keep-both` the head holds `doc.txt` open with a kept copy. A
    `source-wins` pick of a change to it closes the unit, and its record and
    unedited copy are unbound in the version, as `resolve` ends them.
    **Mutation:** the copies left bound."""

    @pytest.mark.asyncio
    async def test_the_record_and_the_copy_end(self) -> None:
        rig = Rig()
        _shown, other, copy = await _keep_both_open(rig)
        m = await _head(rig)
        assert rig.at(rig.entry(m)["root"], copy) == other, "CONTROL: the rig made a copy"
        ex = doc("picked")
        x = await rig.commit_at(m, {"doc.txt": ex})
        await rig.checkout(m)
        r = await rig.op("cherry-pick", version=x, strategy="source-wins")
        data = r["result"]["data"]
        assert data["status"] == "cherry_picked", data
        root = rig.entry(data["version"])["root"]
        assert rig.at(root, "doc.txt") == ex.compute_hash()
        assert is_deletion_marker(rig.at(root, ".conflicts/doc.txt"))
        assert rig.at(root, copy) is None
        assert rig.live(copy) is None and rig.live(".conflicts/doc.txt") is None


class TestPickWritesNothing:
    """`REV-PICK-WRITES-NOTHING` (§19.5): a pick that writes no path mints no
    version and leaves the head where it is, answering its applied word.
    **Mutation:** a version minted."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("op", ["cherry-pick", "revert"])
    async def test_target_wins_on_the_only_path(self, op: str) -> None:
        rig = Rig()
        x, _applied, eh = await (
            TestPickDecidesOrWritesNothing()._cherry(rig) if op == "cherry-pick"
            else TestPickDecidesOrWritesNothing()._revert(rig)
        )
        head = await _head(rig)
        r = await rig.op(op, version=x, strategy="target-wins")
        data = r["result"]["data"]
        assert data["status"] == ("cherry_picked" if op == "cherry-pick" else "reverted"), data
        assert "version" not in data
        assert await _head(rig) == head
        assert rig.live("p") == eh

    @pytest.mark.asyncio
    async def test_the_head_already_binds_the_change(self) -> None:
        rig = Rig()
        base = await rig.commit_at(None, {"p": doc("base")})
        ex = doc("picked")
        x = await rig.commit_at(base, {"p": ex})
        h = await rig.commit_at(base, {"p": ex})
        r = await rig.op("cherry-pick", version=x)
        data = r["result"]["data"]
        assert (data["status"], "version" in data) == ("cherry_picked", False), data
        assert await _head(rig) == h


def _scoped_ctx(rig: Rig, cap: dict[str, Any]) -> HandlerContext:
    return HandlerContext(
        local_peer_id=rig.ctx.local_peer_id, remote_peer_id="caller",
        handler_grant=OPEN, caller_capability=cap, emit_pathway=rig.emit,
        tree_registry=rig.ctx.tree_registry, handler_pattern="system/revision",
        serve_bound_for=lambda _p: OPEN,
    )


#: REVISION's operations on `pf/`, and `get` on the prefix and `pf/pub/*` only.
PUB_ONLY = {"grants": [
    {"handlers": {"include": ["system/revision"]}, "resources": {"include": ["pf/", "pf/*"]},
     "operations": {"include": ["*"]}},
    {"handlers": {"include": ["system/tree"]}, "resources": {"include": ["pf/", "pf/pub/*"]},
     "operations": {"include": ["get"]}},
]}


class TestUndecidedNamesWhatTheCallerReads:
    """§19.4: `undecided`'s `conflicts` lists the paths the principal may
    read; where it may read none, the answer is still `undecided` with
    `conflicts` absent. (The peer's own act names every path, by
    `_principal_may_get`'s own exemption; no dispatch here makes a pick the
    peer's own act, so no row drives it.)"""

    async def _two(self, rig: Rig, paths: tuple[str, ...]) -> bytes:
        base = await rig.commit_at(None, {q: doc(f"{q}-base") for q in paths})
        x = await rig.commit_at(base, {q: doc(f"{q}-picked") for q in paths})
        await rig.commit_at(base, {q: doc(f"{q}-head") for q in paths})
        return x

    async def _pick(self, ctx: HandlerContext, x: bytes) -> dict[str, Any]:
        r = await revision_handler(
            "system/revision", "cherry-pick", {"data": {"prefix": PREFIX, "version": x}}, ctx,
        )
        assert r["status"] == 200, r
        return r["result"]["data"]

    @pytest.mark.asyncio
    async def test_only_the_readable_path_is_named(self) -> None:
        rig = Rig()
        x = await self._two(rig, ("pub/a", "x"))
        head = await _head(rig)
        assert (await self._pick(rig.ctx, x))["conflicts"] == ["pub/a", "x"], "CONTROL"
        data = await self._pick(_scoped_ctx(rig, PUB_ONLY), x)
        assert (data["status"], data["conflicts"]) == ("undecided", ["pub/a"])
        assert await _head(rig) == head

    @pytest.mark.asyncio
    async def test_none_readable_is_undecided_with_no_conflicts(self) -> None:
        rig = Rig()
        x = await self._two(rig, ("x",))
        head = await _head(rig)
        data = await self._pick(_scoped_ctx(rig, PUB_ONLY), x)
        assert data["status"] == "undecided" and "conflicts" not in data, data
        assert "version" not in data
        assert await _head(rig) == head


# =============================================================================
# A peer's own resolution (§9.3, §10.1, §10.2, §11.3, §11.5; go -19-a G-19a-2)
# =============================================================================


#: A type no other row configures, so no per-type config (§5.1 step 1) decides.
OWN_TYPE = "test/revision-perfile-own-doc"


def odoc(x: int, y: int) -> Entity:
    return Entity(type=OWN_TYPE, data={"x": x, "y": y})


async def _configure(rig: Rig, path: str, **cfg: str) -> None:
    r = await rig.op("merge-config", scope="path", name=path, action="set",
                     config={"pattern": path, **cfg})
    assert r["status"] == 200, r


def _own_write(rig: Rig, v: bytes, path: str) -> dict[str, Any]:
    """``v`` is a peer's own resolution: a write whose one parent is the
    derived version, with no record open at ``path`` (go's `w11OwnWrite`)."""
    ve = rig.entry(v)
    assert "derived" not in ve and len(ve["parents"]) == 1, (
        f"the head is derived {ve.get('derived')} with {len(ve['parents'])} parents: "
        "the peer's own configuration resolved nothing (§9.3)")
    assert rig.entry(ve["parents"][0]).get("derived") is True
    assert rig.no_record(ve["root"], path)
    return ve


class _Handler:
    """A peer-local merge handler: records each request and resolves to
    ``entity``, which the peer holds. Set on the class, an instance is not
    bound, so ``__call__`` takes no context: `_dispatch_merge_handler`
    swallows a raise, and a stub with one argument too many is a handler
    that never resolves."""

    def __init__(self, rig: Rig, entity: Entity) -> None:
        self.calls: list[dict[str, Any]] = []
        self.hash = rig.cs.put(entity)

    async def __call__(self, uri: str, operation: str, params: Any = None, **_kw: Any) -> Any:
        self.calls.append({"uri": uri, "operation": operation, **params["data"]})
        return ExecuteResult(status=200, result={"data": {"resolved": True, "entity": self.hash}})


class TestOwnEntryResolves:
    """`rev_pf_own_entry_resolves` (go `revision_perfile_d11.go`), in process:
    a peer's own **built-in** entry decides as the rule record would with it
    in (§9.3), and a delete in the frontier goes to the peer's own
    `deletion_resolution`, never to its handler (§11.5). **Mutation:** own
    resolution that runs a handler only."""

    async def _merge(self, rig: Rig, path: str, record: dict[str, str], b: Entity | None) -> bytes:
        bv = await rig.commit_at(None, {
            path: odoc(0, 0), ".merge-rule": Entity(type=MERGE_RULE_TYPE, data={"rules": [record]}),
        })
        av = await rig.commit_at(bv, {path: odoc(1, 0)})
        other = await rig.commit_at(bv, {path: b} if b is not None else None,
                                    delete=() if b is not None else (path,))
        return (await rig.merge(av, other))["version"]

    @pytest.mark.asyncio
    async def test_manual_configured_decides_nothing(self) -> None:
        """The control: the peer configured `manual` leaves the path open."""
        rig = Rig()
        await _configure(rig, "doc", strategy="manual")
        v = await self._merge(rig, "doc", {"pattern": "*", "strategy": "manual"}, odoc(0, 1))
        assert rig.entry(v).get("derived") is True
        rig.record(rig.entry(v)["root"], "doc")

    @pytest.mark.asyncio
    async def test_three_way_configured_over_a_manual_record(self) -> None:
        rig = Rig()
        await _configure(rig, "doc", strategy="three-way")
        v = await self._merge(rig, "doc", {"pattern": "*", "strategy": "manual"}, odoc(0, 1))
        ve = _own_write(rig, v, "doc")
        assert rig.at(ve["root"], "doc") == odoc(1, 1).compute_hash()
        assert rig.live("doc") == odoc(1, 1).compute_hash()

    @pytest.mark.asyncio
    async def test_a_delete_goes_to_the_peers_deletion_resolution(self, monkeypatch: Any) -> None:
        rig = Rig()
        handler = _Handler(rig, odoc(9, 9))
        monkeypatch.setattr(HandlerContext, "execute_with_capability", handler)
        await _configure(rig, "doc", strategy="handler", handler="app/merge/own",
                         deletion_resolution="deletion-wins")
        v = await self._merge(rig, "doc", {
            "pattern": "*", "strategy": "three-way", "deletion_resolution": "three-way-fallthrough",
        }, None)
        ve = _own_write(rig, v, "doc")
        assert handler.calls == [], "a delete in the frontier reached a handler (§11.5)"
        got = rig.at(ve["root"], "doc")
        assert got is None or is_deletion_marker(got), "deletion-wins left doc bound"


class TestOwnHandlerCountsEntities:
    """`REV-OWN-HANDLER-REQUEST`'s three-writes-two-entities arm (§10.2,
    rust R-18j-1): two writes of one entity are one value, so a frontier of
    three writes holding two entities reaches the handler, `local` the lower
    floor-format content hash. **Mutation:** counting writes."""

    @pytest.mark.asyncio
    async def test_three_writes_two_entities_reach_the_handler(self, monkeypatch: Any) -> None:
        rig = Rig()
        resolved = doc("resolved")
        handler = _Handler(rig, resolved)
        monkeypatch.setattr(HandlerContext, "execute_with_capability", handler)
        await _configure(rig, "doc", strategy="handler", handler="app/merge/own")
        eb, e1, e2 = doc("base"), doc("one"), doc("two")
        base = await rig.commit_at(None, {"doc": eb})
        w0 = await rig.commit_at(base, {"doc": e1})
        w1 = await rig.commit_at(base, {"doc": e1, "elsewhere": doc("elsewhere")})
        w2 = await rig.commit_at(base, {"doc": e2})
        agreed = (await rig.merge(w0, w1))["version"]
        assert handler.calls == [], "CONTROL: two writes of one entity are one value"
        v = (await rig.merge(agreed, w2))["version"]
        assert len(handler.calls) == 1, handler.calls
        walk = pf.PfWalk(rig.cs)
        lo, hi = sorted([e1.compute_hash(), e2.compute_hash()], key=walk.content_key)
        call = handler.calls[0]
        assert (call["base"], call["local"], call["remote"]) == (eb.compute_hash(), lo, hi)
        ve = _own_write(rig, v, "doc")
        assert rig.at(ve["root"], "doc") == resolved.compute_hash()
        assert await _head(rig) == v


class TestOwnResolutionUnbindsCopies:
    """`TestPerFile_RevOwnResolutionUnbindsCopies` (go; §11.3, §19.3, rust
    R-18j-2): a resolved `keep-both` unit's kept copies are displays that
    ended, and are unbound, as an asked merge's are. **Mutation:** the
    marker bound at each copy."""

    @pytest.mark.asyncio
    async def test_the_copy_is_unbound_not_marked(self, monkeypatch: Any) -> None:
        rig = Rig()
        resolved = doc("resolved")
        handler = _Handler(rig, resolved)
        monkeypatch.setattr(HandlerContext, "execute_with_capability", handler)
        await _configure(rig, "doc.txt", strategy="handler", handler="app/merge/own")
        base = await rig.commit_at(None, {"doc.txt": doc("base"), ".merge-rule": rule(strategy="keep-both")})
        ea, eb = doc("a"), doc("b")
        a = await rig.commit_at(base, {"doc.txt": ea})
        b = await rig.commit_at(base, {"doc.txt": eb})
        v = (await rig.merge(a, b))["version"]
        assert len(handler.calls) == 1, handler.calls
        d_root = rig.entry(rig.entry(v)["parents"][0])["root"]
        copies = [pf.copy_name("doc.txt", e.compute_hash()) for e in (ea, eb)]
        assert any(rig.at(d_root, c) is not None for c in copies), "CONTROL: keep-both kept a copy"
        ve = _own_write(rig, v, "doc.txt")
        assert rig.at(ve["root"], "doc.txt") == resolved.compute_hash()
        for c in copies:
            assert trie_lookup(ve["root"], c, rig.cs)[0] is None, f"{c} is still bound (the marker?)"
            assert rig.live(c) is None


def _keep_both_naming(field_name: str) -> Entity:
    """A keep-both rule. Two of these naming different fields agree on
    `rules` and differ on `keep_both_fields`, so `.merge-rule` is open under
    the default, and the edit it displays is a keep-both rule either way."""
    return Entity(type=MERGE_RULE_TYPE, data={
        "rules": [{"pattern": "*", "strategy": "keep-both"}], "keep_both_fields": [field_name],
    })


class TestMergeRuleTakesTheDefaultAndIsRecordedWhenOpen:
    """REVISION 4.0 §3.6 step 2 (arch A-19h-3, B-607) and 4.1's *"an open
    `.merge-rule` gives no rule to any reader"* (§2.3a; A-19l-4, rust
    R-19f-1); go's `rev_pf_merge_rule_takes_the_default`. `.merge-rule` is
    decided under the default rule and that decision is its state; open, it
    is displayed like any path, its record at `.conflicts/.merge-rule`, and no
    reader — the sync merge, the merge a person asks for, own resolution —
    takes a rule from it. py re-decided it under the rule it yielded and
    skipped its record, so an open rule was a divergence no peer showed.
    **Mutations:** the record skipped; the asked merge reading the displayed
    rule."""

    @pytest.mark.asyncio
    async def test_one_field_each_merges_to_one_record(self) -> None:
        rig = Rig()
        r0 = {"rules": [{"pattern": "*", "strategy": "three-way"}]}
        base = await rig.commit_at(None, {"doc.txt": doc("base"),
                                          ".merge-rule": Entity(type=MERGE_RULE_TYPE, data=r0)})
        a = await rig.commit_at(base, {".merge-rule": Entity(type=MERGE_RULE_TYPE, data={
            **r0, "keep_both_order": "edited_at"})})
        b = await rig.commit_at(base, {".merge-rule": Entity(type=MERGE_RULE_TYPE, data={
            **r0, "keep_both_fields": ["content"]})})
        m = await rig.merge(a, b)
        root = rig.entry(m["version"])["root"]
        rec = rig.at(root, ".conflicts/.merge-rule")
        assert rec is None or is_deletion_marker(rec), "the default merged the two fields"
        merged = rig.cs.get(rig.at(root, ".merge-rule")).data
        assert merged["keep_both_order"] == "edited_at" and merged["keep_both_fields"] == ["content"]

    @pytest.mark.asyncio
    async def test_the_same_field_is_open_recorded_and_gives_no_rule(self) -> None:
        rig = Rig()
        base = await rig.commit_at(None, {"doc.txt": doc("base"), ".merge-rule": rule(strategy="three-way")})
        ea, eb = doc("a"), doc("b")
        a = await rig.commit_at(base, {"doc.txt": ea, ".merge-rule": _keep_both_naming("x")})
        b = await rig.commit_at(base, {"doc.txt": eb, ".merge-rule": _keep_both_naming("y")})
        m = await rig.merge(a, b)
        root = rig.entry(m["version"])["root"]
        rec = rig.at(root, ".conflicts/.merge-rule")
        assert rec is not None and not is_deletion_marker(rec), (
            "an open `.merge-rule` travels in the version with its record (P-3)")
        assert rig.live(".conflicts/.merge-rule") == rec
        # The default rule decided `doc.txt`: open, recorded, no kept copy —
        # neither keep-both's copies nor source-wins's pick.
        doc_rec = rig.at(root, ".conflicts/doc.txt")
        assert doc_rec is not None and not is_deletion_marker(doc_rec), m
        for e in (ea, eb):
            assert rig.at(root, pf.copy_name("doc.txt", e.compute_hash())) is None

    @pytest.mark.asyncio
    async def test_a_merge_a_person_asks_for_reads_no_rule_from_it(self) -> None:
        """The asked merge's reader (§2.3a, 4.1): a call naming no `strategy`
        takes each path's strategy from the rule record, and an open
        `.merge-rule` gives none, so the default three-way leaves `doc.txt`
        open. Read from the displayed rule, keep-both naming no field that
        conflicts (`title`) would decide it, taking the shown `content`."""
        rig = Rig()
        base = await rig.commit_at(None, {"doc.txt": doc("base"), ".merge-rule": rule(strategy="three-way")})
        ea, eb = doc("a"), doc("b")
        a = await rig.commit_at(base, {"doc.txt": ea, ".merge-rule": _keep_both_naming("x")})
        b = await rig.commit_at(base, {"doc.txt": eb, ".merge-rule": _keep_both_naming("y")})
        m = await rig.merge(a, b, keep_both_fields=["title"])
        root = rig.entry(m["version"])["root"]
        assert "doc.txt" in (m.get("conflicts") or []), m
        doc_rec = rig.at(root, ".conflicts/doc.txt")
        assert doc_rec is not None and not is_deletion_marker(doc_rec), m
        for e in (ea, eb):
            assert rig.at(root, pf.copy_name("doc.txt", e.compute_hash())) is None

    @pytest.mark.asyncio
    async def test_a_peers_own_resolution_reads_no_rule_from_it(self) -> None:
        """Own resolution's reader (§2.3a, 4.1): the peer's own `keep-both`
        entry takes its `keep_both_*` from the rule record, and an open
        `.merge-rule` gives none, so `keep_both_fields` is absent, names every
        field, and the unit stays open: the derived version stands. Read from
        the displayed rule (`keep_both_fields: ["x"]`, naming no field that
        conflicts), the peer would write its own resolution."""
        rig = Rig()
        await _configure(rig, "doc.txt", strategy="keep-both")
        base = await rig.commit_at(None, {"doc.txt": doc("base"), ".merge-rule": rule(strategy="three-way")})
        a = await rig.commit_at(base, {"doc.txt": doc("a"), ".merge-rule": _keep_both_naming("x")})
        b = await rig.commit_at(base, {"doc.txt": doc("b"), ".merge-rule": _keep_both_naming("y")})
        m = await rig.merge(a, b)
        assert rig.entry(m["version"]).get("derived") is True, "the peer resolved by the displayed rule"
        root = rig.entry(m["version"])["root"]
        doc_rec = rig.at(root, ".conflicts/doc.txt")
        assert doc_rec is not None and not is_deletion_marker(doc_rec), m


class TestAskedMergeUnbindsCopies:
    """§11.3, §16.4 in a merge a person asks for: `source-wins` over the
    `keep-both` unit the sync merge opens decides it, and the unit's kept
    copy is a display that ended, unbound, never given the marker. Found
    with no row guarding it, by the copies mutation of own resolution
    reaching this loop too (2026-12-19). **Mutation:** the marker bound at
    each copy."""

    @pytest.mark.asyncio
    async def test_the_copy_is_unbound_not_marked(self) -> None:
        rig = Rig()
        base = await rig.commit_at(None, {"doc.txt": doc("base"), ".merge-rule": rule(strategy="keep-both")})
        ea, eb = doc("a"), doc("b")
        a = await rig.commit_at(base, {"doc.txt": ea})
        b = await rig.commit_at(base, {"doc.txt": eb})
        sync = await rig.merge(a, b)
        copy = next(c for c in (pf.copy_name("doc.txt", e.compute_hash()) for e in (ea, eb))
                    if rig.at(rig.entry(sync["version"])["root"], c) is not None)
        m = await rig.merge(a, b, strategy="source-wins")
        assert m["status"] == "merged" and not m.get("conflicts"), m
        root = rig.entry(m["version"])["root"]
        assert rig.at(root, "doc.txt") == eb.compute_hash()
        assert is_deletion_marker(rig.at(root, ".conflicts/doc.txt"))
        assert trie_lookup(root, copy, rig.cs)[0] is None, f"{copy} is still bound (the marker?)"
        assert rig.live(copy) is None


# =============================================================================
# Keeping the live tree in step (§11.2; DRAFT 12 §20.2, §20.3)
# =============================================================================


def _start_auto_version(rig: Rig) -> None:
    """`auto_version: true` on `pf/`, after the rig has made its history."""
    tree = rig.emit.entity_tree
    ph = compute_ecf_hash({"type": "system/tree/path", "data": tree.normalize_uri(PREFIX)}).hex()
    rig.emit.emit(_config_path_for_prefix(ph), Entity(type=REVISION_CONFIG_TYPE, data={
        "prefix": PREFIX, "auto_version": True,
    }))
    rig.emit.emit(f"{TRACKING_CONFIG_PREFIX}pf", Entity(type=TRACKING_CONFIG_TYPE, data={
        "prefix": PREFIX, "enabled": True,
    }))
    grant_own_code(rig.emit, rig._keypair, "system/tree")
    ctx = ExtensionContext(keypair=rig._keypair, emit_pathway=rig.emit)
    RootTrackerExtension().initialize(ctx)
    AutoVersionExtension().initialize(ctx)


class TestAutoVersionKeepsNothingInStep:
    """DRAFT 12 §20.2 (R-19a-2): auto-version binds nothing under
    `.conflicts/`. A write to an open unit's path is versioned with the
    marker at its record (§12.3, §15.2), and the live record is left as it
    was for the next operation that moves the head. **Mutation:** an
    auto-version that transcribes the head's records."""

    @pytest.mark.asyncio
    async def test_the_live_record_is_left(self) -> None:
        rig = Rig()
        _base, writes, _ents = await rig.fork("doc", 2)
        m = await rig.merge(writes[0], writes[1])
        live_record = rig.live(".conflicts/doc")
        assert live_record is not None, "CONTROL: the merge transcribed the record"
        _start_auto_version(rig)
        ex = doc("written-under-auto-version")
        rig.put("doc", ex)
        head = await _head(rig)
        assert head != m["version"], "CONTROL: auto-version versioned the write"
        root = rig.entry(head)["root"]
        assert rig.at(root, "doc") == ex.compute_hash()
        assert is_deletion_marker(rig.at(root, ".conflicts/doc"))
        assert rig.live(".conflicts/doc") == live_record

    async def _auto_versioned_write(self, rig: Rig) -> tuple[bytes, bytes]:
        _base, writes, _ents = await rig.fork("doc", 2)
        await rig.merge(writes[0], writes[1])
        record = rig.live(".conflicts/doc")
        assert record is not None, "CONTROL: the merge transcribed the record"
        _start_auto_version(rig)
        rig.put("doc", doc("written-under-auto-version"))
        head = await _head(rig)
        assert rig.live(".conflicts/doc") == record, "CONTROL: auto-version left the record"
        return head, record

    @pytest.mark.asyncio
    async def test_a_dedup_commit_brings_the_live_record_into_step(self) -> None:
        """DRAFT 13 §21.1 (arch A-19g-1, G-19c-1 ruled yes): *"`commit` keeps
        the live tree in step with the version it answers, whether it moved
        the head or found the head already there (§6.2)"*. The commit after an
        auto-versioned write dedups and answers the head; py returned before
        the record steps, so the closed conflict's record stayed in the live
        tree. **Mutation:** the dedup road returns before the record steps."""
        rig = Rig()
        head, _record = await self._auto_versioned_write(rig)
        r = await rig.op("commit")
        assert r["status"] == 200, r
        assert r["result"]["data"]["version"] == head, "CONTROL: the commit dedups"
        assert rig.live(".conflicts/doc") is None

    @pytest.mark.asyncio
    async def test_a_dedup_commit_whose_caller_may_not_put_the_record_is_refused_whole(self) -> None:
        """A-19g-1's denial arm on the dedup road: the same refusal whole
        (§9.5), nothing written, head where it was."""
        rig = Rig()
        head, record = await self._auto_versioned_write(rig)
        r = await revision_handler(
            "system/revision", "commit", {"data": {"prefix": PREFIX}}, _scoped_ctx(rig, PUT_ELSEWHERE),
        )
        assert (r["status"], r["result"]["data"].get("code")) == (403, "capability_denied"), r
        assert await _head(rig) == head
        assert rig.live(".conflicts/doc") == record


class TestCommitMovesTheLiveRecords:
    """rust's `perfile_a_commit_moves_the_live_records_with_its_head`
    (R-19a-1; §11.2 `commit (records)`): a commit that writes a unit leaves
    the live tree binding exactly the version's records."""

    @pytest.mark.asyncio
    async def test_a_write_at_p(self) -> None:
        rig = Rig()
        _base, writes, _ents = await rig.fork("doc", 2)
        await rig.merge(writes[0], writes[1])
        assert rig.live(".conflicts/doc") is not None, "CONTROL"
        v = await rig.commit_at(None, {"doc": doc("closed-by-a-write")})
        assert is_deletion_marker(rig.at(rig.entry(v)["root"], ".conflicts/doc"))
        assert rig.live(".conflicts/doc") is None

    @pytest.mark.asyncio
    async def test_an_edited_kept_copy(self) -> None:
        rig = Rig()
        _shown, _other, copy = await _keep_both_open(rig)
        edited = doc("the copy, edited")
        v = await rig.commit_at(None, {copy: edited})
        root = rig.entry(v)["root"]
        assert is_deletion_marker(rig.at(root, ".conflicts/doc.txt"))
        assert rig.live(".conflicts/doc.txt") is None
        assert rig.live(copy) == edited.compute_hash() == rig.at(root, copy)


#: REVISION's operations on `pf/`, `get` everywhere, and `put` only elsewhere.
PUT_ELSEWHERE = {"grants": [
    {"handlers": {"include": ["system/revision"]}, "resources": {"include": ["pf/", "pf/*"]},
     "operations": {"include": ["*"]}},
    {"handlers": {"include": ["system/tree"]}, "resources": {"include": ["*"]},
     "operations": {"include": ["get"]}},
    {"handlers": {"include": ["system/tree"]}, "resources": {"include": ["elsewhere/*"]},
     "operations": {"include": ["put"]}},
]}


class TestCommitWhoseCallerMayNotPutTheRecord:
    """rust's `perfile_a_commit_whose_caller_may_not_put_the_record_writes_
    nothing` (R-19a-1's second arm): the record is a caller-authorized write
    (§11.2's `commit (records)` row), and `EXTENSION-REVISION` §9.5: *"If any
    path is denied, the entire operation MUST fail — no partial writes"*. So
    `403 capability_denied`, no version, head unmoved, the record still bound.
    **Mutation:** a denied record skipped and the commit answered 200."""

    async def _commit(self, rig: Rig, cap: dict[str, Any]) -> dict[str, Any]:
        return await revision_handler(
            "system/revision", "commit", {"data": {"prefix": PREFIX}}, _scoped_ctx(rig, cap),
        )

    @pytest.mark.asyncio
    async def test_refused_whole(self) -> None:
        rig = Rig()
        _base, writes, _ents = await rig.fork("doc", 2)
        await rig.merge(writes[0], writes[1])
        head, record = await _head(rig), rig.live(".conflicts/doc")
        rig.put("doc", doc("closed-by-a-write"))
        versions = sum(1 for _, e in rig.cs.iter_all() if e.type == VERSION_ENTRY_TYPE)
        r = await self._commit(rig, PUT_ELSEWHERE)
        assert (r["status"], r.get("error", {}).get("code") or r["result"]["data"].get("code")) == (
            403, "capability_denied"), r
        assert await _head(rig) == head
        assert rig.live(".conflicts/doc") == record
        assert sum(1 for _, e in rig.cs.iter_all() if e.type == VERSION_ENTRY_TYPE) == versions

    @pytest.mark.asyncio
    async def test_a_commit_that_moves_no_record_is_admitted(self) -> None:
        """The control: the same caller's commit of a write elsewhere moves
        no record, so nothing it may not `put` is written."""
        rig = Rig()
        _base, writes, _ents = await rig.fork("doc", 2)
        await rig.merge(writes[0], writes[1])
        record = rig.live(".conflicts/doc")
        rig.put("other", doc("elsewhere"))
        r = await self._commit(rig, PUT_ELSEWHERE)
        assert r["status"] == 200, r
        assert rig.live(".conflicts/doc") == record


class TestBehindASyncMergeFastForwards:
    """`REV-BEHIND-A-SYNC-MERGE-FAST-FORWARDS` (go
    `rev_pf_behind_a_sync_merge_is_a_fast_forward`; 4.2 §4.4.4, workbench
    G-21d-1): ``a`` and ``b`` write different paths and go in by a sync merge
    ``M``. From ``a``, a merge of ``M`` answers `fast_forward` naming ``M``
    whatever the call carries, dry or written. ``M``'s cover is its two
    writing versions, so the cover's size is not the test. **Mutation:** the
    fast-forward word tested on ``len(m.cover) == 1``, and every arm carrying
    a strategy answers `merged`."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("dry", [True, False])
    @pytest.mark.parametrize("strategy", [None, "three-way", "keep-both"])
    async def test_every_call_from_behind_fast_forwards(self, strategy: str | None, dry: bool) -> None:
        rig = Rig()
        base = await rig.commit_at(None, {"stable": doc("stable")})
        a = await rig.commit_at(base, {"a.txt": doc("a")})
        b = await rig.commit_at(base, {"b.txt": doc("b")})
        m = await rig.merge(b, a)
        assert m["status"] == "merged" and m["version"] is not None, m
        extra: dict[str, Any] = {"strategy": strategy} if strategy else {}
        if dry:
            extra["dry_run"] = True
        got = await rig.merge(a, m["version"], **extra)
        assert (got["status"], got.get("version")) == ("fast_forward", m["version"]), got
        head = (await rig.op("status"))["result"]["data"].get("head")
        assert head == (a if dry else m["version"])


class TestAskedMergeNeverOwnResolution:
    """`REV-ASKED-MERGE-NEVER-OWN-RESOLUTION` (go
    `rev_pf_asked_merge_never_falls_to_own_resolution`; 4.2 §4.4.4 *"if asked
    is not empty … elif len(N) > 1: own_resolution"*, §5.1 *"Nothing decided,
    no version: the answer is the sync merge's"*). Under a `manual` rule
    record, ``a`` and ``b`` change two different fields of ``aw/doc``; the
    peer's own entry for it is `three-way`, which would merge the fields. A
    call carrying `manual` decides nothing and answers the sync merge's
    derived version, ``aw/doc`` open. Control: no per-call value, the peer's
    own write on top. **Mutation:** own resolution gated on the call having
    decided something, and the `manual` arm comes back `merged`."""

    @staticmethod
    def _doc(x: int, y: int) -> Entity:
        return Entity(type="test/revision-perfile-doc", data={"x": x, "y": y})

    async def _fork(self, rig: Rig) -> tuple[bytes, bytes]:
        await _configure(rig, "aw/doc", strategy="three-way")
        base = await rig.commit_at(None, {"aw/doc": self._doc(0, 0), ".merge-rule": rule(strategy="manual")})
        a = await rig.commit_at(base, {"aw/doc": self._doc(1, 0)})
        b = await rig.commit_at(base, {"aw/doc": self._doc(0, 1)})
        return a, b

    @pytest.mark.asyncio
    async def test_a_call_that_decides_nothing_answers_the_sync_merge(self) -> None:
        rig = Rig()
        a, b = await self._fork(rig)
        got = await rig.merge(a, b, strategy="manual")
        assert got["status"] == "merged_with_conflicts" and "aw/doc" in got["conflicts"], got
        ve = rig.entry(got["version"])
        assert ve.get("derived") is True, "the peer's own configuration resolved an asked merge"
        rig.record(ve["root"], "aw/doc")

    @pytest.mark.asyncio
    async def test_control_with_no_per_call_value_the_peer_resolves(self) -> None:
        rig = Rig()
        a, b = await self._fork(rig)
        got = await rig.merge(a, b)
        assert got["status"] == "merged" and not got.get("conflicts"), got
        _own_write(rig, got["version"], "aw/doc")
