"""EXTENSION-REVISION 3.17 H-9, H-11 and H-12.

`PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX`
§3e. H-10 is for review only and is not built.

- **H-11 ⛔** (§3e.3) — one act is one version. A merge applied N bindings
  after moving head, so under auto-version every write minted an intermediate
  whose deletion-marker emission diffed against a parent binding all N paths:
  ``V_i`` bound the N−i unapplied paths to the marker, and head ended on the
  last intermediate. ``REV-ONE-ACT-ONE-VERSION`` and ``REV-APPLY-RECOVERS``.
- **H-9** (§3e.1) — every conflict entity names `caller_side`.
- **H-12** (§3e.4) — `pull` reads every page. ``REV-PULL-PAGES``.
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import ExecuteResult, HandlerContext
from entity_core.peer.extensions import ExtensionContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitContext, EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.tree_registry import TreeRegistry
from entity_core.storage.trie import build_trie, collect_all_bindings
from entity_core.types.deletion_marker import is_deletion_marker
from entity_handlers.auto_version import REVISION_CONFIG_TYPE, AutoVersionExtension
from entity_handlers.revision import (
    _APPLYING_ARMED_KIND,
    APPLYING_TYPE,
    CONFLICT_TYPE,
    VERSION_ENTRY_TYPE,
    _applying_generation,
    _applying_path,
    _compute_prefix_hash,
    _config_path_for_prefix,
    _conflict_path,
    _head_path,
    revision_handler,
    sorted_parents,
)
from entity_handlers.root_tracker import (
    TRACKING_CONFIG_PREFIX,
    TRACKING_CONFIG_TYPE,
    RootTrackerExtension,
)
from tests.continuation_caps import host_grants, identity_hash, put_signed_cap
from tests.own_code_grants import grant_own_code
from tests.peer_ids import fixture_peer_id

REMOTE_PEER = fixture_peer_id("revision_h9_h11_h12-remote-peer")

PERMISSIVE = {
    "grants": [{
        "handlers": {"include": ["*"]},
        "resources": {"include": ["*"]},
        "operations": {"include": ["*"]},
    }],
}


def _ctx(emit: EmitPathway, peer_id: str) -> HandlerContext:
    return HandlerContext(
        local_peer_id=peer_id,
        remote_peer_id="caller",
        handler_grant=PERMISSIVE,
        caller_capability=PERMISSIVE,
        emit_pathway=emit,
        tree_registry=TreeRegistry(emit.entity_tree, emit.content_store),
        handler_pattern="system/revision",
        serve_bound_for=lambda _pattern: PERMISSIVE,
    )


def _configure_auto_version(emit: EmitPathway, ctx: HandlerContext, prefix: str, key: str) -> None:
    ph = _compute_prefix_hash(ctx, prefix)
    emit.emit(
        _config_path_for_prefix(ph),
        Entity(type=REVISION_CONFIG_TYPE, data={"prefix": prefix, "auto_version": True}),
    )
    emit.emit(
        f"{TRACKING_CONFIG_PREFIX}{key}",
        Entity(type=TRACKING_CONFIG_TYPE, data={"prefix": prefix, "enabled": True}),
    )


def _start(emit: EmitPathway, keypair: Keypair) -> AutoVersionExtension:
    # Auto-version is REVISION's own code; it writes under REVISION's grant
    # (core -C Am. 8 §14), which a peer mints at build.
    grant_own_code(emit, keypair, "system/revision")
    # The root tracker is TREE's own code, under TREE's grant (§23.6).
    grant_own_code(emit, keypair, "system/tree")
    ext_ctx = ExtensionContext(keypair=keypair, emit_pathway=emit)
    RootTrackerExtension().initialize(ext_ctx)
    av = AutoVersionExtension()
    av.initialize(ext_ctx)
    return av


def _head(ctx: HandlerContext, prefix: str) -> bytes | None:
    tree = ctx.emit_pathway.entity_tree
    h = tree.get(tree.normalize_uri(_head_path(_compute_prefix_hash(ctx, prefix))))
    if h is None:
        return None
    return ctx.emit_pathway.content_store.get(h).data["hash"]


def _versions(cs: ContentStore) -> list[tuple[bytes, Entity]]:
    return [
        (h, e) for h, e in cs._store.items() if e.type == VERSION_ENTRY_TYPE
    ]


def _binds_a_marker(cs: ContentStore, version: Entity) -> bool:
    return any(
        is_deletion_marker(h) for _p, h in collect_all_bindings(version.data["root"], "", cs)
    )


def _remote_version(cs: ContentStore, files: dict[str, dict], parents: list[bytes]) -> bytes:
    """A version as another peer would have made it: its entities held, its
    trie built, its entry stored — none of it bound here."""
    bindings = {p: cs.put(Entity(type="test/file", data=d)) for p, d in files.items()}
    root = build_trie(sorted(bindings.items()), cs)
    return cs.put(Entity(
        type=VERSION_ENTRY_TYPE, data={"root": root, "parents": sorted_parents(parents)},
    ))


def _bind_remote_ref(ctx: HandlerContext, prefix: str, version: bytes) -> None:
    """The remote-tracking reference a fetch would write: what makes a version
    this peer received part of the prefix's history (core -L Amendment 2)."""
    ph = _compute_prefix_hash(ctx, prefix)
    tree = ctx.emit_pathway.entity_tree
    tree.set(tree.normalize_uri(f"system/revision/{ph}/remotes/other-peer"), version)


@pytest.fixture
def keypair() -> Keypair:
    return Keypair.generate()


@pytest.fixture
def emit(keypair: Keypair) -> EmitPathway:
    ep = EmitPathway(ContentStore(), EntityTree(keypair.peer_id))
    # The completion's record and head writes are REVISION's own code, under
    # its grant (core -C Am. 8 §14), which a peer mints at build.
    grant_own_code(ep, keypair, "system/revision")
    return ep


@pytest.fixture
def ctx(emit: EmitPathway, keypair: Keypair) -> HandlerContext:
    return _ctx(emit, keypair.peer_id)


N_FILES = 6


class TestOneActIsOneVersion:
    """REV-ONE-ACT-ONE-VERSION: head advances once, to the version the
    operation names, and nothing between the old head and it binds a marker."""

    @pytest.mark.asyncio
    async def test_a_fast_forward_of_n_paths_mints_no_intermediate(self, emit, ctx, keypair):
        _configure_auto_version(emit, ctx, "proj/", "proj")
        _start(emit, keypair)
        emit.emit("proj/seed.txt", Entity(type="test/file", data={"c": "seed"}))
        v1 = _head(ctx, "proj/")
        assert v1 is not None

        files = {"seed.txt": {"c": "seed"}}
        files.update({f"f{i}.txt": {"c": i} for i in range(N_FILES)})
        remote = _remote_version(emit.content_store, files, [v1])
        _bind_remote_ref(ctx, "proj/", remote)
        before = {h for h, _ in _versions(emit.content_store)}

        r = await revision_handler(
            "system/revision", "merge",
            {"data": {"prefix": "proj/", "remote_version": remote}}, ctx,
        )

        assert r["status"] == 200, r
        assert r["result"]["data"]["status"] == "fast_forward"
        assert _head(ctx, "proj/") == remote, (
            "head is the version the merge named, not the last intermediate"
        )
        minted = [e for h, e in _versions(emit.content_store) if h not in before]
        assert minted == [], (
            f"{len(minted)} intermediate versions minted by the apply; "
            f"{sum(_binds_a_marker(emit.content_store, e) for e in minted)} bind the "
            "deletion marker at paths the merge had not applied yet"
        )
        for i in range(N_FILES):
            assert emit.entity_tree.get(emit.entity_tree.normalize_uri(f"proj/f{i}.txt"))

    @pytest.mark.asyncio
    async def test_a_three_way_merge_lands_head_on_v_merge(self, emit, ctx, keypair):
        _configure_auto_version(emit, ctx, "proj/", "proj")
        _start(emit, keypair)
        emit.emit("proj/seed.txt", Entity(type="test/file", data={"c": "seed"}))
        v1 = _head(ctx, "proj/")
        emit.emit("proj/mine.txt", Entity(type="test/file", data={"c": "mine"}))
        local = _head(ctx, "proj/")

        files = {"seed.txt": {"c": "seed"}}
        files.update({f"f{i}.txt": {"c": i} for i in range(N_FILES)})
        remote = _remote_version(emit.content_store, files, [v1])
        _bind_remote_ref(ctx, "proj/", remote)

        r = await revision_handler(
            "system/revision", "merge",
            {"data": {"prefix": "proj/", "remote_version": remote}}, ctx,
        )

        assert r["status"] == 200, r
        v_merge = r["result"]["data"]["version"]
        assert _head(ctx, "proj/") == v_merge
        merged = emit.content_store.get(v_merge)
        assert merged.data["parents"] == sorted_parents([local, remote])
        assert not _binds_a_marker(emit.content_store, merged)
        assert not any(
            _binds_a_marker(emit.content_store, e) for _h, e in _versions(emit.content_store)
        ), "no version anywhere in the DAG binds a marker — nothing was deleted"
        assert emit.entity_tree.get(emit.entity_tree.normalize_uri("proj/mine.txt"))

    @pytest.mark.asyncio
    async def test_cherry_pick_and_revert_land_head_on_their_own_version(
        self, emit, ctx, keypair,
    ):
        _configure_auto_version(emit, ctx, "proj/", "proj")
        _start(emit, keypair)
        emit.emit("proj/a.txt", Entity(type="test/file", data={"c": "a"}))
        emit.emit("proj/b.txt", Entity(type="test/file", data={"c": "b1"}))
        emit.emit("proj/b.txt", Entity(type="test/file", data={"c": "b2"}))
        v_b2 = _head(ctx, "proj/")

        r = await revision_handler(
            "system/revision", "revert", {"data": {"prefix": "proj/", "version": v_b2}}, ctx,
        )
        assert r["status"] == 200, r
        assert _head(ctx, "proj/") == r["result"]["data"]["version"]

        r = await revision_handler(
            "system/revision", "cherry-pick",
            {"data": {"prefix": "proj/", "version": v_b2}}, ctx,
        )
        assert r["status"] == 200, r
        assert _head(ctx, "proj/") == r["result"]["data"]["version"], (
            "a cherry-pick under auto-version would deadlock or mint past its "
            "own version if the suppression were not its own"
        )

    @pytest.mark.asyncio
    async def test_a_covering_parent_config_still_captures_each_write(
        self, emit, ctx, keypair,
    ):
        """The suppression is the transcription's OWN prefix only (§3e.3 item
        1; §6.1 *Nested-prefix coordination*). go's first skip suppressed every
        config on any merge write."""
        _configure_auto_version(emit, ctx, "proj/", "proj")
        _configure_auto_version(emit, ctx, "proj/sub/", "proj-sub")
        _start(emit, keypair)
        emit.emit("proj/sub/seed.txt", Entity(type="test/file", data={"c": "seed"}))
        v1 = _head(ctx, "proj/sub/")
        parent_before = _head(ctx, "proj/")

        files = {"seed.txt": {"c": "seed"}, "x.txt": {"c": "x"}, "y.txt": {"c": "y"}}
        remote = _remote_version(emit.content_store, files, [v1])
        _bind_remote_ref(ctx, "proj/sub/", remote)
        r = await revision_handler(
            "system/revision", "merge",
            {"data": {"prefix": "proj/sub/", "remote_version": remote}}, ctx,
        )

        assert r["status"] == 200, r
        assert _head(ctx, "proj/sub/") == remote
        parent_after = _head(ctx, "proj/")
        assert parent_after != parent_before, "the parent prefix versioned the writes"
        parent_bindings = dict(collect_all_bindings(
            emit.content_store.get(parent_after).data["root"], "", emit.content_store,
        ))
        assert "sub/x.txt" in parent_bindings and "sub/y.txt" in parent_bindings

    @pytest.mark.asyncio
    async def test_dry_run_writes_no_apply_record(self, emit, ctx, keypair):
        _configure_auto_version(emit, ctx, "proj/", "proj")
        _start(emit, keypair)
        emit.emit("proj/seed.txt", Entity(type="test/file", data={"c": "seed"}))
        v1 = _head(ctx, "proj/")
        remote = _remote_version(
            emit.content_store, {"seed.txt": {"c": "seed"}, "n.txt": {"c": 1}}, [v1],
        )
        _bind_remote_ref(ctx, "proj/", remote)

        r = await revision_handler(
            "system/revision", "merge",
            {"data": {"prefix": "proj/", "remote_version": remote, "dry_run": True}}, ctx,
        )
        assert r["status"] == 200
        ph = _compute_prefix_hash(ctx, "proj/")
        assert emit.entity_tree.get(emit.entity_tree.normalize_uri(_applying_path(ph))) is None
        assert _head(ctx, "proj/") == v1


def _interrupted_apply(
    emit: EmitPathway, ctx: HandlerContext, keypair: Keypair, *,
    armed: bool = True, capability: bool = True,
) -> tuple[bytes, bytes, bytes | None]:
    """A peer that stopped partway through a fast-forward: the record names
    the target, one of its bindings landed, head still names the old version.
    Written straight to the index — no hook ran, as no hook would after a kill.

    The record names the capability the apply ran under (kept-version §3j.2),
    kept as an apply keeps it: a root of this peer's covering its namespace,
    signed, with its issuance record."""
    tree = emit.entity_tree
    cs = emit.content_store
    ph = _compute_prefix_hash(ctx, "proj/")
    seed = cs.put(Entity(type="test/file", data={"c": "seed"}))
    tree.set(tree.normalize_uri("proj/seed.txt"), seed)
    v1 = cs.put(Entity(type=VERSION_ENTRY_TYPE, data={
        "root": build_trie([("seed.txt", seed)], cs), "parents": [],
    }))
    tree.set(tree.normalize_uri(_head_path(ph)), cs.put(Entity(type="system/hash", data={"hash": v1})))
    files = {"seed.txt": {"c": "seed"}}
    files.update({f"f{i}.txt": {"c": i} for i in range(N_FILES)})
    target = _remote_version(cs, files, [v1])
    _bind_remote_ref(ctx, "proj/", target)
    cap = put_signed_cap(
        emit, keypair, grantee=identity_hash(keypair), grants=host_grants(keypair),
    ) if capability else None
    data = {"prefix": tree.normalize_uri("proj/"), "version": target, "from": v1}
    if cap is not None:
        data["capability"] = cap
    record = Entity(type=APPLYING_TYPE, data=data)
    record_uri = tree.normalize_uri(_applying_path(ph))
    tree.set(record_uri, cs.put(record))
    if armed:
        # The apply wrote this record, so it left the proof (kept-version §3l).
        emit.armed_records.arm(_APPLYING_ARMED_KIND, record_uri, _applying_generation(record))
    tree.set(tree.normalize_uri("proj/f0.txt"), cs.put(Entity(type="test/file", data={"c": 0})))
    return v1, target, cap


class TestAnApplyThatStoppedIsCompletedBeforeThePrefixIsServed:
    """REV-APPLY-RECOVERS (§3e.3 item 3)."""

    def test_at_startup(self, emit, ctx, keypair):
        _configure_auto_version(emit, ctx, "proj/", "proj")
        _v1, target, _cap = _interrupted_apply(emit, ctx, keypair)
        before = {h for h, _ in _versions(emit.content_store)}

        _start(emit, keypair)

        assert _head(ctx, "proj/") == target
        for i in range(N_FILES):
            assert emit.entity_tree.get(emit.entity_tree.normalize_uri(f"proj/f{i}.txt"))
        ph = _compute_prefix_hash(ctx, "proj/")
        assert emit.entity_tree.get(emit.entity_tree.normalize_uri(_applying_path(ph))) is None
        assert [h for h, _ in _versions(emit.content_store) if h not in before] == [], (
            "the completion is the recorded version's, and mints nothing of its own"
        )

    @pytest.mark.asyncio
    async def test_at_the_top_of_the_next_operation(self, emit, ctx, keypair):
        """A prefix with no armed config completes at its next operation — here
        a `status`, which reads the prefix."""
        _v1, target, _cap = _interrupted_apply(emit, ctx, keypair)

        r = await revision_handler(
            "system/revision", "status", {"data": {"prefix": "proj/"}}, ctx,
        )

        assert r["status"] == 200
        assert r["result"]["data"]["head"] == target
        assert r["result"]["data"]["pending"] == 0


class TestH11Auth3APlantedApplyingRecordAppliesNothing:
    """H11-AUTH-3 (kept-version §3l; binding-admits Am. 9 §22.2's first row):
    an `applying` record bound by tree `put`, naming a version of the writer's
    choosing, is removed and binds nothing; the control is the record an
    apply wrote (REV-APPLY-RECOVERS above)."""

    @pytest.mark.asyncio
    async def test_a_planted_record_is_removed_and_applies_nothing(self, emit, ctx, keypair):
        v1, target, _cap = _interrupted_apply(emit, ctx, keypair, armed=False)
        ph = _compute_prefix_hash(ctx, "proj/")

        r = await revision_handler(
            "system/revision", "status", {"data": {"prefix": "proj/"}}, ctx,
        )

        assert r["status"] == 200
        assert r["result"]["data"]["head"] == v1, "the planted version was applied"
        for i in range(1, N_FILES):
            assert emit.entity_tree.get(emit.entity_tree.normalize_uri(f"proj/f{i}.txt")) is None
        assert emit.entity_tree.get(emit.entity_tree.normalize_uri(_applying_path(ph))) is None


class TestH11Auth2ACompletionRunsUnderTheCapabilityTheApplyRanUnder:
    """H11-AUTH-2 (kept-version §3j.2 `[MUST]`): completing an unfinished apply
    is a row-1 access under the capability the apply ran under, kept in its
    record and verified again. When it no longer holds, the completion binds
    nothing more: the landed binding stays, head stays at `from`, the record
    is removed. The control is REV-APPLY-RECOVERS above.

    ⛔ The completion took its authority from the record (§3j.1)."""

    async def _settled(self, emit, ctx, keypair, **kw):
        v1, target, cap = _interrupted_apply(emit, ctx, keypair, **kw)
        return v1, target, cap

    async def _status(self, ctx):
        r = await revision_handler(
            "system/revision", "status", {"data": {"prefix": "proj/"}}, ctx,
        )
        assert r["status"] == 200, r
        return r["result"]["data"]

    def _assert_nothing_more(self, emit, ctx, v1, head):
        tree = emit.entity_tree
        assert head == v1, "head moved off `from`"
        assert tree.get(tree.normalize_uri("proj/f0.txt")) is not None, "the landed binding is kept"
        for i in range(1, N_FILES):
            assert tree.get(tree.normalize_uri(f"proj/f{i}.txt")) is None, f"f{i} was bound"
        ph = _compute_prefix_hash(ctx, "proj/")
        assert tree.get(tree.normalize_uri(_applying_path(ph))) is None, "the record stayed"

    @pytest.mark.asyncio
    async def test_the_capability_revoked_completes_nothing_more(self, emit, ctx, keypair):
        from entity_core.capability.revocation import write_revocation_marker


        v1, _target, cap = await self._settled(emit, ctx, keypair)
        write_revocation_marker(emit, cap, emit_ctx=EmitContext.bootstrap(), revoked_at=1)
        self._assert_nothing_more(emit, ctx, v1, (await self._status(ctx))["head"])

    @pytest.mark.asyncio
    async def test_a_record_naming_no_capability_completes_nothing(self, emit, ctx, keypair):
        v1, _target, _cap = await self._settled(emit, ctx, keypair, capability=False)
        self._assert_nothing_more(emit, ctx, v1, (await self._status(ctx))["head"])

    @pytest.mark.asyncio
    async def test_a_capability_not_covering_a_binding_completes_nothing_more(
        self, emit, ctx, keypair,
    ):
        """§3j.2: *"does not cover a binding"*. The kept root covers only
        `seed.txt` and `f0.txt`, so `f1…` are outside it."""
        v1, target, _ = _interrupted_apply(emit, ctx, keypair, capability=False)
        tree, cs = emit.entity_tree, emit.content_store
        narrow = put_signed_cap(emit, keypair, grantee=identity_hash(keypair), grants=[{
            "handlers": {"include": ["*"]}, "operations": {"include": ["*"]},
            "resources": {"include": [tree.normalize_uri("proj/f0.txt")]},
        }])
        ph = _compute_prefix_hash(ctx, "proj/")
        record = Entity(type=APPLYING_TYPE, data={
            "prefix": tree.normalize_uri("proj/"), "version": target, "from": v1,
            "capability": narrow,
        })
        uri = tree.normalize_uri(_applying_path(ph))
        tree.set(uri, cs.put(record))
        emit.armed_records.arm(_APPLYING_ARMED_KIND, uri, _applying_generation(record))
        self._assert_nothing_more(emit, ctx, v1, (await self._status(ctx))["head"])


class TestTheConflictNamesTheCallersSide:
    """H-9, `REV-CONFLICT-CALLER-SIDE`: both orders of one two-sided edit; in
    each, `caller_side` names the merging peer's own entity."""

    @pytest.mark.asyncio
    async def test_both_orders(self, emit, ctx):
        cs = emit.content_store
        tree = emit.entity_tree
        ph = _compute_prefix_hash(ctx, "doc/")
        base = _remote_version(cs, {"x.txt": {"c": "base"}}, [])
        sides_seen = set()
        for attempt in range(12):
            mine = _remote_version(cs, {"x.txt": {"c": f"mine-{attempt}"}}, [base])
            theirs = _remote_version(cs, {"x.txt": {"c": f"theirs-{attempt}"}}, [base])
            tree.set(
                tree.normalize_uri(_head_path(ph)),
                cs.put(Entity(type="system/hash", data={"hash": mine})),
            )
            _bind_remote_ref(ctx, "doc/", theirs)
            r = await revision_handler(
                "system/revision", "merge",
                {"data": {"prefix": "doc/", "remote_version": theirs, "strategy": "manual"}},
                ctx,
            )
            assert r["status"] == 200, r
            conflict = cs.get(tree.get(tree.normalize_uri(_conflict_path(ph, "x.txt"))))
            assert conflict.type == CONFLICT_TYPE
            side = conflict.data["caller_side"]
            assert side in ("local", "remote")
            mine_entity = dict(collect_all_bindings(cs.get(mine).data["root"], "", cs))["x.txt"]
            assert conflict.data[side] == mine_entity, (
                f"caller_side={side!r} must name the merging peer's own entity"
            )
            # R18-7 (3.19 §2.2): the ordered sides' versions, never the
            # caller's head beside `caller_side`. REVISION 3.21: the side is
            # ordered at the path, by content, so `version_local` is the head
            # whose entity is `local` there.
            ordered = (mine, theirs) if side == "local" else (theirs, mine)
            assert (conflict.data["version_local"], conflict.data["version_remote"]) == ordered
            assert conflict.data[f"version_{side}"] == mine
            sides_seen.add(side)
            tree.remove(tree.normalize_uri(_conflict_path(ph, "x.txt")))
        assert sides_seen == {"local", "remote"}, (
            "the deterministic order put the caller's side on both sides across "
            "the attempts; a row that only ever saw one proves nothing"
        )


def _peer(peer_id: str) -> tuple[EmitPathway, HandlerContext]:
    emit = EmitPathway(ContentStore(), EntityTree(peer_id))
    return emit, _ctx(emit, peer_id)


class TestPullReadsEveryPage:
    """H-12, REV-PULL-PAGES: a history longer than one page pulls to the same
    head as a short one."""

    @pytest.mark.asyncio
    async def test_a_long_history_fast_forwards_like_a_short_one(self):
        remote_emit, remote_ctx = _peer(REMOTE_PEER)
        follower_emit, follower_ctx = _peer("follower")
        calls: list[str] = []

        async def dispatcher(uri, op, params, cap, bounds, cid, rt=None, **kw):
            calls.append(op)
            resp = await revision_handler("system/revision", op, params, remote_ctx)
            return ExecuteResult(status=resp["status"], result=resp.get("result"))

        follower_ctx._execute_dispatcher = dispatcher

        remote_emit.emit("data/a.txt", Entity(type="test/file", data={"n": 0}))
        await revision_handler("system/revision", "commit", {"data": {"prefix": ""}}, remote_ctx)
        r = await revision_handler(
            "system/revision", "pull", {"data": {"prefix": "", "remote": REMOTE_PEER}},
            follower_ctx,
        )
        assert r["status"] == 200, r

        for n in range(1, 7):
            remote_emit.emit("data/a.txt", Entity(type="test/file", data={"n": n}))
            last = await revision_handler(
                "system/revision", "commit", {"data": {"prefix": ""}}, remote_ctx,
            )
        remote_head = last["result"]["data"]["version"]

        calls.clear()
        r = await revision_handler(
            "system/revision", "pull",
            {"data": {"prefix": "", "remote": REMOTE_PEER, "depth": 2}}, follower_ctx,
        )

        assert r["status"] == 200, r
        assert r["result"]["data"]["status"] == "fast_forward", (
            "a pull that merged after one page saw no path from the remote head "
            "back to the follower's, and three-way merged an unrelated history"
        )
        assert _head(follower_ctx, "") == remote_head
        assert calls.count("fetch") > 1

    @pytest.mark.asyncio
    async def test_a_history_of_exactly_depth_versions_has_no_more(self):
        remote_emit, remote_ctx = _peer(REMOTE_PEER)
        for n in range(2):
            remote_emit.emit("data/a.txt", Entity(type="test/file", data={"n": n}))
            await revision_handler(
                "system/revision", "commit", {"data": {"prefix": ""}}, remote_ctx,
            )

        exact = await revision_handler(
            "system/revision", "fetch", {"data": {"prefix": "", "depth": 2}}, remote_ctx,
        )
        short = await revision_handler(
            "system/revision", "fetch", {"data": {"prefix": "", "depth": 1}}, remote_ctx,
        )

        exact_data = exact["result"]["data"]["root"]["data"]
        assert len(exact_data["versions"]) == 2
        assert exact_data["has_more"] is False
        short_data = short["result"]["data"]["root"]["data"]
        assert len(short_data["versions"]) == 1
        assert short_data["has_more"] is True


class TestARevisionWalkThatDoesNotResolveIs502:
    """EXTENSION-TREE §3.8 R1/R3 at REVISION: the trie walkers raise
    `IncompleteWalk`, and `revision_handler` maps it once, so no operation
    answers a partial history as a 200. A miss on a version's root is declared
    by the version that names it."""

    @pytest.mark.asyncio
    async def test_diff_over_a_version_whose_root_is_gone(self) -> None:
        kp = Keypair.generate()
        emit = EmitPathway(ContentStore(), EntityTree(kp.peer_id))
        ctx = _ctx(emit, kp.peer_id)
        emit.emit("app/a", Entity(type="t/d", data={"v": 1}))
        r = await revision_handler(
            "system/revision", "commit", {"data": {"prefix": "app/"}}, ctx)
        assert r["status"] == 200, r
        base = _head(ctx, "app/")
        emit.emit("app/b", Entity(type="t/d", data={"v": 2}))
        r = await revision_handler(
            "system/revision", "commit", {"data": {"prefix": "app/"}}, ctx)
        assert r["status"] == 200, r
        target = _head(ctx, "app/")

        base_root = emit.content_store.get(base).data["root"]
        del emit.content_store._store[bytes(base_root)]

        r = await revision_handler("system/revision", "diff", {"data": {
            "prefix": "app/", "base": base, "target": target,
        }}, ctx)
        assert r["status"] == 502, r
        data = r["result"]["data"]
        assert data["code"] == "incomplete_walk"
        assert bytes(data["missing_hash"]) == bytes(base_root)
        assert bytes(data["declared_by"]) == bytes(base)


class TestTheRecordNamesTheCapabilityTheApplyRanUnder:
    """kept-version §3j.2 and §3g.4 `[MUST]`, the half the apply writes: an
    apply that stops leaves a `system/revision/applying` record naming its
    prefix, version, `from`, and the capability its bindings were checked
    against, with that capability's chain kept."""

    def test_an_apply_that_stops_leaves_the_record(self, emit, ctx, keypair):
        from entity_handlers.revision import _transcribe

        tree = emit.entity_tree
        cap = put_signed_cap(emit, keypair, grantee=identity_hash(keypair), grants=host_grants(keypair))
        ctx.caller_capability = emit.content_store.get(cap).data
        ctx.caller_capability_hash = cap
        ph = _compute_prefix_hash(ctx, "proj/")
        v1 = emit.content_store.put(Entity(type=VERSION_ENTRY_TYPE, data={
            "root": build_trie([], emit.content_store), "parents": [],
        }))
        tree.set(tree.normalize_uri(_head_path(ph)), emit.content_store.put(
            Entity(type="system/hash", data={"hash": v1}),
        ))
        target = _remote_version(emit.content_store, {"a.txt": {"c": 1}}, [v1])

        def _stop(_read: dict) -> list:
            raise RuntimeError("the peer stopped")

        with pytest.raises(RuntimeError):
            _transcribe(ctx, "proj/", ph, target, EmitContext.bootstrap(), _stop, from_head=v1)
        bound = tree.get(tree.normalize_uri(_applying_path(ph)))
        record = emit.content_store.get(bound)
        assert record.type == APPLYING_TYPE
        assert record.data == {
            "prefix": tree.normalize_uri("proj/"), "version": target, "from": v1,
            "capability": cap,
        }


class TestTheTranscriptionIsConditionalAndCompareAndSwapsHead:
    """REVISION 3.18 §4.4.4 ``transcribe`` / ``conditional_bind`` and
    ``REV-STALE-PICK-1``: head is compare-and-swapped against the head the
    operation read, and a moved head answers ``200 stale_local_head_retry``
    with no ``version``; every binding lands only where the path still holds
    the replaced head's value, so a live write is left alone.

    Py compares FIRST and applies nothing on a stale head (go ``-14-e`` R-11,
    routed); the folded pseudocode lands the conditional bindings and then
    compare-and-swaps."""

    @staticmethod
    def _move_head_once(monkeypatch, emit, target_name: str):
        """Move head (an auto-versioned write) the first time ``target_name``
        in the revision module runs — after the operation read head and before
        it transcribes."""
        import entity_handlers.revision as rev

        real = getattr(rev, target_name)
        fired: list[bool] = []

        def _wrapped(*a, **kw):
            if not fired:
                fired.append(True)
                emit.emit("proj/other.txt", Entity(type="test/file", data={"c": "moved"}))
            return real(*a, **kw)

        monkeypatch.setattr(rev, target_name, _wrapped)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("operation,named", [("cherry-pick", "source"), ("revert", "reverted")])
    async def test_rev_stale_pick_1(self, emit, ctx, keypair, monkeypatch, operation, named):
        _configure_auto_version(emit, ctx, "proj/", "proj")
        _start(emit, keypair)
        emit.emit("proj/b.txt", Entity(type="test/file", data={"c": "b1"}))
        emit.emit("proj/b.txt", Entity(type="test/file", data={"c": "b2"}))
        v_b2 = _head(ctx, "proj/")
        live_b = emit.entity_tree.get(emit.entity_tree.normalize_uri("proj/b.txt"))

        # `sorted_parents` runs after the head read, before `_transcribe`.
        self._move_head_once(monkeypatch, emit, "sorted_parents")
        r = await revision_handler(
            "system/revision", operation, {"data": {"prefix": "proj/", "version": v_b2}}, ctx,
        )
        assert r["status"] == 200, r
        data = r["result"]["data"]
        assert data["status"] == "stale_local_head_retry", data
        assert "version" not in data
        assert data[named] == v_b2
        moved = _head(ctx, "proj/")
        assert moved != v_b2, "the injected write advanced head"
        assert emit.entity_tree.get(emit.entity_tree.normalize_uri("proj/b.txt")) == live_b, (
            "nothing applied on a stale head"
        )
        assert emit.entity_tree.get(emit.entity_tree.normalize_uri(
            _applying_path(_compute_prefix_hash(ctx, "proj/")))) is None

    @pytest.mark.asyncio
    async def test_a_three_way_merge_whose_head_moves_during_its_await(
        self, emit, ctx, keypair, monkeypatch,
    ):
        """The window py really has: ``_merge_bindings`` is awaited between
        the head read and the transcription."""
        import entity_handlers.revision as rev

        _configure_auto_version(emit, ctx, "proj/", "proj")
        _start(emit, keypair)
        emit.emit("proj/base.txt", Entity(type="test/file", data={"c": "base"}))
        base = _head(ctx, "proj/")
        emit.emit("proj/mine.txt", Entity(type="test/file", data={"c": "mine"}))
        remote = _remote_version(
            emit.content_store, {"base.txt": {"c": "base"}, "theirs.txt": {"c": "t"}}, [base],
        )
        _bind_remote_ref(ctx, "proj/", remote)

        real = rev._merge_bindings

        async def _moving(*a, **kw):
            out = await real(*a, **kw)
            emit.emit("proj/other.txt", Entity(type="test/file", data={"c": "moved"}))
            return out

        monkeypatch.setattr(rev, "_merge_bindings", _moving)
        r = await revision_handler(
            "system/revision", "merge",
            {"data": {"prefix": "proj/", "remote_version": remote}}, ctx,
        )
        assert r["status"] == 200, r
        assert r["result"]["data"]["status"] == "stale_local_head_retry"
        assert "version" not in r["result"]["data"]
        assert emit.entity_tree.get(emit.entity_tree.normalize_uri("proj/theirs.txt")) is None

    @pytest.mark.asyncio
    async def test_conditional_bind_leaves_a_live_write_alone(self, emit, ctx, keypair):
        """``conditional_bind``: a fast-forward over a path whose live value
        is an uncommitted edit (auto-version off) leaves the edit, binds what
        it may, and still advances head. Control: no live edit → the target's
        value."""
        ph = _compute_prefix_hash(ctx, "proj/")
        emit.emit(_config_path_for_prefix(ph), Entity(
            type=REVISION_CONFIG_TYPE, data={"prefix": "proj/", "auto_version": False},
        ))
        emit.emit("proj/a.txt", Entity(type="test/file", data={"c": "a1"}))
        emit.emit("proj/b.txt", Entity(type="test/file", data={"c": "b1"}))
        r = await revision_handler(
            "system/revision", "commit", {"data": {"prefix": "proj/"}}, ctx,
        )
        assert r["status"] == 200, r
        v1 = _head(ctx, "proj/")
        remote = _remote_version(
            emit.content_store, {"a.txt": {"c": "a2"}, "b.txt": {"c": "b2"}}, [v1],
        )
        _bind_remote_ref(ctx, "proj/", remote)
        mine = Entity(type="test/file", data={"c": "mine, uncommitted"})
        emit.emit("proj/a.txt", mine)

        r = await revision_handler(
            "system/revision", "merge",
            {"data": {"prefix": "proj/", "remote_version": remote}}, ctx,
        )
        assert r["result"]["data"]["status"] == "fast_forward", r
        assert _head(ctx, "proj/") == remote
        tree, cs = emit.entity_tree, emit.content_store
        assert cs.get(tree.get(tree.normalize_uri("proj/a.txt"))).data == mine.data, (
            "a live write is left alone"
        )
        assert cs.get(tree.get(tree.normalize_uri("proj/b.txt"))).data == {"c": "b2"}


class TestRevApplyForeignHead:
    """REV-APPLY-FOREIGN-HEAD (REVISION 3.18 §4.4.4 `[MUST]`): an apply stopped
    half way, then head moved by another act — the record is removed, nothing
    more is bound, head unchanged, and the next operation succeeds.

    Mutation-red: drop the ``from`` comparison in ``complete_pending_apply``
    and the recorded version is applied over the other act's head."""

    @pytest.mark.asyncio
    async def test_head_moved_by_another_act(self, emit, ctx, keypair):
        v1, target, _cap = _interrupted_apply(emit, ctx, keypair)
        tree, cs = emit.entity_tree, emit.content_store
        ph = _compute_prefix_hash(ctx, "proj/")
        other = cs.put(Entity(type=VERSION_ENTRY_TYPE, data={
            "root": build_trie([("seed.txt", tree.get(tree.normalize_uri("proj/seed.txt")))], cs),
            "parents": sorted_parents([v1]),
        }))
        tree.set(tree.normalize_uri(_head_path(ph)),
                 cs.put(Entity(type="system/hash", data={"hash": other})))

        r = await revision_handler(
            "system/revision", "status", {"data": {"prefix": "proj/"}}, ctx,
        )
        assert r["status"] == 200, r
        assert r["result"]["data"]["head"] == other, "head moved off the other act's"
        for i in range(1, N_FILES):
            assert tree.get(tree.normalize_uri(f"proj/f{i}.txt")) is None, f"f{i} was bound"
        assert tree.get(tree.normalize_uri(_applying_path(ph))) is None, "the record stayed"
        again = await revision_handler(
            "system/revision", "status", {"data": {"prefix": "proj/"}}, ctx,
        )
        assert again["status"] == 200


class TestAFastForwardRecordsTheFollowersOwnConflicts:
    """REVISION 3.18 §4.4.4 `[MUST]` — ``REV-FF-RECORDS-OWN-CONFLICT``,
    ``REV-FF-SETTLES-REBIND``, ``REV-FF-KEEPS-BOUND-SIDE``, in process: A is
    this peer, B the remote whose versions are built as B would build them.

    A and B edit ``a.txt`` from one base; B merges A's head with its own and
    keeps its side at the path. A fast-forwards over that merge."""

    @staticmethod
    async def _over_bs_merge(emit, ctx, keypair):
        _configure_auto_version(emit, ctx, "proj/", "proj")
        _start(emit, keypair)
        emit.emit("proj/a.txt", Entity(type="test/file", data={"c": "base"}))
        v0 = _head(ctx, "proj/")
        emit.emit("proj/a.txt", Entity(type="test/file", data={"c": "mine"}))
        v_a = _head(ctx, "proj/")
        v_b = _remote_version(emit.content_store, {"a.txt": {"c": "theirs"}}, [v0])
        merged = _remote_version(emit.content_store, {"a.txt": {"c": "theirs"}}, [v_a, v_b])
        _bind_remote_ref(ctx, "proj/", merged)
        versions_before = len(_versions(emit.content_store))
        r = await revision_handler(
            "system/revision", "merge",
            {"data": {"prefix": "proj/", "remote_version": merged}}, ctx,
        )
        assert r["status"] == 200 and r["result"]["data"]["status"] == "fast_forward", r
        return v_a, merged, versions_before

    @staticmethod
    def _conflict(emit, ctx) -> Entity | None:
        ph = _compute_prefix_hash(ctx, "proj/")
        h = emit.entity_tree.get(emit.entity_tree.normalize_uri(_conflict_path(ph, "a.txt")))
        return None if h is None else emit.content_store.get(h)

    @pytest.mark.asyncio
    async def test_rev_ff_records_own_conflict(self, emit, ctx, keypair):
        """Mutation-red: drop the recording call and no conflict exists."""
        v_a, merged, versions_before = await self._over_bs_merge(emit, ctx, keypair)
        assert _head(ctx, "proj/") == merged, "its tip equals the merge version"
        assert len(_versions(emit.content_store)) == versions_before, "no version minted"
        conflict = self._conflict(emit, ctx)
        assert conflict is not None and conflict.type == CONFLICT_TYPE
        side = conflict.data["caller_side"]
        mine = emit.content_store.get(conflict.data[side])
        assert mine.data == {"c": "mine"}, "A's edit is reachable through its own conflict"
        # R18-7 (3.19 §2.2): `version_local`/`version_remote` are the ordered
        # sides; `caller_side` says which of them is A's previous head.
        assert conflict.data[f"version_{side}"] == v_a, "the conflict names A's previous head"

    @pytest.mark.asyncio
    async def test_rev_ff_settles_rebind(self, emit, ctx, keypair):
        """B settles to a value that rebinds the path; A's fast-forward to the
        settlement removes A's conflict."""
        _v_a, merged, _ = await self._over_bs_merge(emit, ctx, keypair)
        settled = _remote_version(emit.content_store, {"a.txt": {"c": "settled"}}, [merged])
        _bind_remote_ref(ctx, "proj/", settled)
        r = await revision_handler(
            "system/revision", "merge",
            {"data": {"prefix": "proj/", "remote_version": settled}}, ctx,
        )
        assert r["result"]["data"]["status"] == "fast_forward", r
        assert self._conflict(emit, ctx) is None

    @pytest.mark.asyncio
    async def test_rev_ff_keeps_bound_side(self, emit, ctx, keypair):
        """B settles to the side the path already binds: nothing rebinds
        ``a.txt``, so A keeps its conflict (A settles it by its own
        ``resolve``)."""
        _v_a, merged, _ = await self._over_bs_merge(emit, ctx, keypair)
        kept = _remote_version(
            emit.content_store, {"a.txt": {"c": "theirs"}, "b.txt": {"c": "more"}}, [merged],
        )
        _bind_remote_ref(ctx, "proj/", kept)
        r = await revision_handler(
            "system/revision", "merge",
            {"data": {"prefix": "proj/", "remote_version": kept}}, ctx,
        )
        assert r["result"]["data"]["status"] == "fast_forward", r
        assert self._conflict(emit, ctx) is not None
