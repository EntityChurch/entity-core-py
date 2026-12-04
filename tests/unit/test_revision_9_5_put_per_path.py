"""EXTENSION-REVISION §9.5: a caller-authorized binding write is `put` on
every path it binds or unbinds, and *"if any path is denied, the entire
operation MUST fail — no partial writes"*.

go ``ROUTING-2026-11-25-a-…`` §2: py ran one check of the operation on the
prefix, then wrote every binding under the handler's grant
(``EmitContext.from_handler_grant``), so a caller with `checkout`, `merge`,
`pull`, `cherry-pick` or `revert` on a prefix bound paths under it it held no
`put` on. go's wire row ``revision.write_put_per_path_checkout`` measured py
``c7014c4`` at 200 with ``secret/x`` rebound.

Every row here has two versions of ``d/`` that differ at ``pub`` and
``secret/x``. ``PARTIAL`` holds every revision operation, ``get`` on the
prefix, and ``put`` on it except ``secret/``; each refusal row asserts that
neither path nor head moved. ``FULL`` is its control, with ``put`` over the
whole prefix. Measured before the fix: every PARTIAL row 200.

§3 of the same packet is here too: a pull's merge step is the pull's (§4.3
names no `merge` grant for it).
"""

from __future__ import annotations

import pytest

from entity_core.handlers.context import ExecuteResult, HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.tree_registry import TreeRegistry
from entity_handlers.revision import _compute_prefix_hash, _head_path, revision_handler
from tests.peer_ids import fixture_peer_id

REMOTE_PEER = fixture_peer_id("revision-9-5-remote")


def _g(handlers, resources, ops, exclude=None) -> dict:
    g = {
        "handlers": {"include": handlers},
        "resources": {"include": resources},
        "operations": {"include": ops},
    }
    if exclude:
        g["resources"]["exclude"] = exclude
    return g


OWNER = {"grants": [_g(["*"], ["*"], ["*"])]}
PARTIAL = {"grants": [
    _g(["system/revision"], ["d/", "d/*"], ["*"]),
    _g(["system/tree"], ["d/", "d/*"], ["get"]),
    _g(["system/tree"], ["d/*"], ["put"], exclude=["d/secret/*"]),
]}
FULL = {"grants": [
    _g(["system/revision"], ["d/", "d/*"], ["*"]),
    _g(["system/tree"], ["d/", "d/*"], ["get", "put"]),
]}


def _ctx(emit: EmitPathway, cap: dict, peer: str = "test-peer") -> HandlerContext:
    return HandlerContext(
        local_peer_id=peer,
        remote_peer_id="caller",
        handler_grant=OWNER,
        caller_capability=cap,
        emit_pathway=emit,
        tree_registry=TreeRegistry(emit.entity_tree, emit.content_store),
        handler_pattern="system/revision",
        serve_bound_for=lambda _pattern: OWNER,
    )


async def _op(ctx: HandlerContext, operation: str, data: dict) -> dict:
    return await revision_handler("system/revision", operation, {"data": data}, ctx)


class Rig:
    """``d/`` at v1 (pub=A1, secret/x=S1) and v2 (pub=A2, secret/x=S2)."""

    async def build(self, *, head_at_v1: bool = False) -> Rig:
        self.emit = EmitPathway(ContentStore(), EntityTree("test-peer"))
        self.owner = _ctx(self.emit, OWNER)
        self.a1 = self._bind("d/pub", {"v": "A1"})
        self.s1 = self._bind("d/secret/x", {"v": "S1"})
        self.v1 = await self._commit()
        self.a2 = self._bind("d/pub", {"v": "A2"})
        self.s2 = self._bind("d/secret/x", {"v": "S2"})
        self.v2 = await self._commit()
        if head_at_v1:
            # A branch keeps v2 in the prefix's history once head leaves it.
            r = await _op(self.owner, "branch", {"prefix": "d/", "name": "keep", "from": self.v2})
            assert r["status"] == 200, r
            r = await _op(self.owner, "checkout", {"prefix": "d/", "version": self.v1})
            assert r["status"] == 200, r
        return self

    def _bind(self, path: str, data: dict) -> bytes:
        return self.emit.emit(path, Entity(type="test/file", data=data)).hash

    async def _commit(self) -> bytes:
        r = await _op(self.owner, "commit", {"prefix": "d/"})
        assert r["status"] == 200, r
        return r["result"]["data"]["version"]

    def at(self, path: str) -> bytes | None:
        tree = self.emit.entity_tree
        return tree.get(tree.normalize_uri(path))

    def head(self) -> bytes | None:
        h = self.at(_head_path(_compute_prefix_hash(self.owner, "d/")))
        return self.emit.content_store.get(h).data["hash"] if h is not None else None

    def state(self) -> tuple:
        return self.at("d/pub"), self.at("d/secret/x"), self.head()


def _refused_and_unmoved(r: dict, before: tuple, rig: Rig, op: str) -> None:
    assert (r["status"], r["result"]["data"]["code"]) == (403, "capability_denied"), (
        f"{op} under put-except-secret/ bound paths the caller may not put ({r})"
    )
    assert rig.state() == before, f"{op}: a refused operation moved a path or head"


class TestCheckout:
    """go's wire row, here: a checkout of the older version rebinds both."""

    @pytest.mark.asyncio
    async def test_refused_whole_when_one_path_is_not_the_callers_to_put(self):
        rig = await Rig().build()
        before = rig.state()
        r = await _op(_ctx(rig.emit, PARTIAL), "checkout", {"prefix": "d/", "version": rig.v1})
        _refused_and_unmoved(r, before, rig, "checkout")

    @pytest.mark.asyncio
    async def test_control_put_over_the_prefix_restores_both(self):
        rig = await Rig().build()
        r = await _op(_ctx(rig.emit, FULL), "checkout", {"prefix": "d/", "version": rig.v1})
        assert r["status"] == 200, r
        assert rig.state() == (rig.a1, rig.s1, rig.v1)


class TestMergeFastForward:

    @pytest.mark.asyncio
    async def test_refused_whole(self):
        rig = await Rig().build(head_at_v1=True)
        before = rig.state()
        r = await _op(_ctx(rig.emit, PARTIAL), "merge", {"prefix": "d/", "remote_version": rig.v2})
        _refused_and_unmoved(r, before, rig, "merge")

    @pytest.mark.asyncio
    async def test_control(self):
        rig = await Rig().build(head_at_v1=True)
        r = await _op(_ctx(rig.emit, FULL), "merge", {"prefix": "d/", "remote_version": rig.v2})
        assert r["status"] == 200, r
        assert rig.state() == (rig.a2, rig.s2, rig.v2)


class TestMergeThreeWay:
    """A diverged merge: the local side edits ``pub``, the other side is v2.
    Its write set includes ``secret/x``, so it is refused before the conflict
    records or any binding land."""

    async def _diverged(self) -> Rig:
        rig = await Rig().build(head_at_v1=True)
        rig._bind("d/other", {"v": "local"})
        rig.local = await rig._commit()
        return rig

    @pytest.mark.asyncio
    async def test_refused_whole(self):
        rig = await self._diverged()
        before = rig.state()
        r = await _op(_ctx(rig.emit, PARTIAL), "merge", {"prefix": "d/", "remote_version": rig.v2})
        _refused_and_unmoved(r, before, rig, "merge")

    @pytest.mark.asyncio
    async def test_control(self):
        rig = await self._diverged()
        r = await _op(_ctx(rig.emit, FULL), "merge", {"prefix": "d/", "remote_version": rig.v2})
        assert r["status"] == 200, r
        assert rig.at("d/secret/x") == rig.s2


class TestCherryPickAndRevert:

    @pytest.mark.asyncio
    async def test_cherry_pick_refused_whole(self):
        rig = await Rig().build(head_at_v1=True)
        before = rig.state()
        r = await _op(_ctx(rig.emit, PARTIAL), "cherry-pick", {"prefix": "d/", "version": rig.v2})
        _refused_and_unmoved(r, before, rig, "cherry-pick")

    @pytest.mark.asyncio
    async def test_cherry_pick_control(self):
        rig = await Rig().build(head_at_v1=True)
        r = await _op(_ctx(rig.emit, FULL), "cherry-pick", {"prefix": "d/", "version": rig.v2})
        assert r["status"] == 200, r
        assert rig.at("d/secret/x") == rig.s2

    @pytest.mark.asyncio
    async def test_revert_refused_whole(self):
        rig = await Rig().build()
        before = rig.state()
        r = await _op(_ctx(rig.emit, PARTIAL), "revert", {"prefix": "d/", "version": rig.v2})
        _refused_and_unmoved(r, before, rig, "revert")

    @pytest.mark.asyncio
    async def test_revert_control(self):
        rig = await Rig().build()
        r = await _op(_ctx(rig.emit, FULL), "revert", {"prefix": "d/", "version": rig.v2})
        assert r["status"] == 200, r
        assert rig.at("d/secret/x") == rig.s1


class TestAWriteSetIsWhatMoves:
    """The check is over the paths the apply WRITES, not every path the
    version names: a checkout that leaves ``secret/x`` as it is needs no
    `put` there. Without this the fix refuses every partial writer."""

    @pytest.mark.asyncio
    async def test_a_checkout_that_moves_only_pub_is_admitted(self):
        rig = await Rig().build()
        rig._bind("d/pub", {"v": "A3"})
        v3 = await rig._commit()  # pub=A3, secret/x=S2: differs from v2 at pub only
        r = await _op(_ctx(rig.emit, PARTIAL), "checkout", {"prefix": "d/", "version": rig.v2})
        assert r["status"] == 200, r
        assert rig.state() == (rig.a2, rig.s2, rig.v2)
        assert v3 != rig.v2


async def _follower(cap: dict):
    """A remote with ``d/pub`` and ``d/secret/x`` committed; a follower with
    no history of ``d/``, under ``cap``."""
    remote_emit = EmitPathway(ContentStore(), EntityTree(REMOTE_PEER))
    remote = _ctx(remote_emit, OWNER, REMOTE_PEER)
    remote_emit.emit("d/pub", Entity(type="test/file", data={"v": "A"}))
    secret = remote_emit.emit("d/secret/x", Entity(type="test/file", data={"v": "S"})).hash
    r = await _op(remote, "commit", {"prefix": "d/"})
    assert r["status"] == 200, r
    emit = EmitPathway(ContentStore(), EntityTree("follower"))
    follower = _ctx(emit, cap, "follower")

    async def dispatcher(uri, op, params, c, bounds, cid, rt=None, **kw):
        resp = await revision_handler("system/revision", op, params, remote)
        return ExecuteResult(status=resp["status"], result=resp.get("result"))

    follower._execute_dispatcher = dispatcher
    return emit, follower, secret


class TestPull:

    @pytest.mark.asyncio
    async def test_a_pull_that_binds_an_unputtable_path_binds_nothing(self):
        emit, follower, _ = await _follower(PARTIAL)
        r = await _op(follower, "pull", {"prefix": "d/", "remote": REMOTE_PEER})
        assert (r["status"], r["result"]["data"]["code"]) == (403, "capability_denied"), r
        tree = emit.entity_tree
        assert tree.get(tree.normalize_uri("d/pub")) is None
        assert tree.get(tree.normalize_uri("d/secret/x")) is None

    @pytest.mark.asyncio
    async def test_control(self):
        emit, follower, secret = await _follower(FULL)
        r = await _op(follower, "pull", {"prefix": "d/", "remote": REMOTE_PEER})
        assert r["status"] == 200, r
        assert emit.entity_tree.get(emit.entity_tree.normalize_uri("d/secret/x")) == secret


class TestAPullIsThePulls:
    """go -25-a §3, EXTENSION-REVISION §4.3: *"Version operations require
    capability for the `system/revision` handler plus capability for the
    prefixes being operated on"* — no `merge` grant for a pull's merge step.
    Measured before: a pull-only grant refused 403 the first time there was
    anything to merge."""

    TREE = _g(["system/tree"], ["d/", "d/*"], ["get", "put"])

    @pytest.mark.asyncio
    async def test_a_pull_grant_merges_without_a_grant_named_merge(self):
        cap = {"grants": [_g(["system/revision"], ["d/", "d/*"], ["pull"]), self.TREE]}
        emit, follower, secret = await _follower(cap)
        r = await _op(follower, "pull", {"prefix": "d/", "remote": REMOTE_PEER})
        assert r["status"] == 200, r
        assert emit.entity_tree.get(emit.entity_tree.normalize_uri("d/secret/x")) == secret

    @pytest.mark.asyncio
    async def test_control_a_merge_only_grant_does_not_pull(self):
        cap = {"grants": [_g(["system/revision"], ["d/", "d/*"], ["merge"]), self.TREE]}
        _, follower, _ = await _follower(cap)
        r = await _op(follower, "pull", {"prefix": "d/", "remote": REMOTE_PEER})
        assert (r["status"], r["result"]["data"]["code"]) == (403, "capability_denied"), r
