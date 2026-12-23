"""-L / A-67 at EXTENSION-REVISION: a hash the caller names is authority to nothing.

`PROPOSAL-POST-0.8.3.33-L-A-HASH-THE-CALLER-NAMES-IS-AUTHORITY-TO-NOTHING`
(Amendments 1-3) and `PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-
OR-COULD-ALREADY-READ` DRAFT 3 + Amendment 1 (§13), relayed as go built them by
entity-core-go `ROUTING-2026-11-20-e-entity-core-rust-entity-core-py-signaling-
step-1-first-then-the-held-rows-as-go-built-them-and-h-9-h-11-h-12` §2.

The rig is §7's: principal C holds `put` and `get` on `c/` only (and REVISION's
operations there); the peer binds X — bytes C never received — at `other/x`;
`other/` is versioned and its history is not readable by C. **Every refusal row
is checked byte-identical against the same request naming a hash the peer does
not hold.**
"""

from __future__ import annotations

import pytest

from entity_core.handlers.context import ExecuteResult, HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.tree_registry import TreeRegistry
from entity_core.storage.trie import build_trie, collect_all_bindings, collect_trie_hashes
from entity_handlers.revision import (
    VERSION_ENTRY_TYPE,
    _compute_prefix_hash,
    _head_path,
    revision_handler,
    sorted_parents,
)
from tests.peer_ids import fixture_peer_id

REMOTE_PEER = fixture_peer_id("revision_a67_admission-remote-peer")


def _g(handlers: list[str], resources: list[str], ops: list[str]) -> dict:
    return {
        "handlers": {"include": handlers},
        "resources": {"include": resources},
        "operations": {"include": ops},
    }


OWNER = {"grants": [_g(["*"], ["*"], ["*"])]}
#: §7's C: REVISION's operations and `get`/`put` on `c/` only.
C = {"grants": [
    _g(["system/revision"], ["c/", "c/*"], ["*"]),
    _g(["system/tree"], ["c/", "c/*"], ["get", "put"]),
]}
#: C2: REVISION's operations on `other/`, and `get` on the prefix and on
#: `other/pub/*` — not on `other/x` (core -L Amendment 3 item 6: *"A principal
#: whose `get` excludes `{prefix}/private/` reads every version of the prefix
#: except what is bound under that subtree"*).
C2 = {"grants": [
    _g(["system/revision"], ["other/", "other/*"], ["*"]),
    _g(["system/tree"], ["other/", "other/pub/*"], ["get"]),
]}
#: C3: REVISION's operations on `other/` and no `get` there at all — a
#: capability for the history handler's own operations decides only whether
#: the operation is dispatched; it never makes a byte readable (item 6).
C3 = {"grants": [_g(["system/revision"], ["other/", "other/*"], ["*"])]}

UNHELD = b"\x00" + b"\x5a" * 32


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


async def _commit(ctx: HandlerContext, prefix: str) -> bytes:
    r = await _op(ctx, "commit", {"prefix": prefix})
    assert r["status"] == 200, r
    return r["result"]["data"]["version"]


class Rig:
    """The peer: `other/` committed twice by its owner (X at `other/x`, and
    `other/pub/y` readable to C2), `c/` committed once by C."""

    def __init__(self, emit: EmitPathway, owner: HandlerContext, c: HandlerContext) -> None:
        self.emit, self.owner, self.c = emit, owner, c

    @classmethod
    async def build(cls) -> Rig:
        emit = EmitPathway(ContentStore(), EntityTree("test-peer"))
        owner, c = _ctx(emit, OWNER), _ctx(emit, C)
        rig = cls(emit, owner, c)
        rig.x = emit.emit("other/x", Entity(type="test/file", data={"secret": "X"})).hash
        rig.y = emit.emit("other/pub/y", Entity(type="test/file", data={"open": "Y"})).hash
        rig.other_v1 = await _commit(owner, "other/")
        emit.emit("other/x", Entity(type="test/file", data={"secret": "X2"}))
        rig.other_v2 = await _commit(owner, "other/")
        rig.other_root = emit.content_store.get(rig.other_v2).data["root"]
        emit.emit("c/doc", Entity(type="test/file", data={"mine": 1}))
        rig.c_v1 = await _commit(c, "c/")
        return rig

    def head(self, prefix: str) -> bytes | None:
        tree = self.emit.entity_tree
        h = tree.get(tree.normalize_uri(_head_path(_compute_prefix_hash(self.c, prefix))))
        return self.emit.content_store.get(h).data["hash"] if h is not None else None


@pytest.fixture
async def rig() -> Rig:
    return await Rig.build()


def _plant_conflict(rig: Rig, prefix: str, path: str) -> None:
    """A conflict record as a merge transcribes one (REVISION 4.0 §2.2): at
    `{prefix}.conflicts/{path}` in the live tree, naming a two-write frontier
    and showing what the live tree binds at the path. It was the retired
    peer-local store's shape and place."""
    from entity_handlers import revision_perfile as pf

    tree = rig.emit.entity_tree
    shown = tree.get(tree.normalize_uri(prefix + path))
    other = rig.emit.content_store.put(Entity(type="test/file", data={"other": path}))
    record = pf.ConflictRecord(path, (
        pf.FrontierMember(b"\x00" + b"\x01" * 32, shown),
        pf.FrontierMember(b"\x00" + b"\x02" * 32, other),
    ), shown)
    rig.emit.emit(prefix + pf.CONFLICTS_DIR + path, record.to_entity())


async def _identical(ctx: HandlerContext, operation: str, data: dict, key: str, held: bytes) -> dict:
    """Drive ``operation`` naming a held-but-inadmissible hash and an unheld
    one; the two answers must be the same bytes (core -L L2)."""
    a = await _op(ctx, operation, {**data, key: held})
    b = await _op(ctx, operation, {**data, key: UNHELD})
    assert a == b, f"{operation}: held-not-admitted {a} differs from not-held {b}"
    return a


class TestAVersionIsAdmittedOnlyFromThePrefixsHistory:
    """§1/§2/§3's version rows: *"a version is admitted only if it is in this
    prefix's DAG (reachable from its head or a ref) and the principal may read
    the prefix's history, or it was supplied in this operation."*"""

    @pytest.mark.parametrize("operation,key", [
        ("merge", "remote_version"),
        ("checkout", "version"),
        ("cherry-pick", "version"),
        ("revert", "version"),
    ])
    @pytest.mark.asyncio
    async def test_a_version_of_another_history_answers_as_not_held(
        self, rig, operation, key,
    ):
        a = await _identical(rig.c, operation, {"prefix": "c/"}, key, rig.other_v2)
        assert a["status"] == 404
        assert a["result"]["data"]["code"] == "version_not_found"
        assert rig.head("c/") == rig.c_v1, "nothing was applied"
        assert rig.emit.entity_tree.get(rig.emit.entity_tree.normalize_uri("c/x")) is None

    @pytest.mark.parametrize("operation,key", [("branch", "from"), ("tag", "version")])
    @pytest.mark.asyncio
    async def test_a_pointer_to_another_history_is_not_written(self, rig, operation, key):
        a = await _identical(
            rig.c, operation, {"prefix": "c/", "action": "create", "name": "grab"},
            key, rig.other_v2,
        )
        assert a["status"] == 404
        assert a["result"]["data"]["code"] == "version_not_found"
        ph = _compute_prefix_hash(rig.c, "c/")
        tree = rig.emit.entity_tree
        kind = "branches" if operation == "branch" else "tags"
        assert tree.get(tree.normalize_uri(f"system/revision/{ph}/{kind}/grab")) is None, (
            "a pointer write made any held version reachable from a reference"
        )

    @pytest.mark.asyncio
    async def test_diff_and_log_answer_as_not_held(self, rig):
        a = await _identical(rig.c, "diff", {"prefix": "c/", "target": rig.c_v1}, "base", rig.other_v1)
        assert (a["status"], a["result"]["data"]["code"]) == (404, "version_not_found")
        a = await _identical(rig.c, "log", {"prefix": "c/"}, "start_at", rig.other_v2)
        assert (a["status"], a["result"]["data"]["code"]) == (404, "version_not_found")

    @pytest.mark.asyncio
    async def test_find_ancestor_needs_its_prefix_and_both_versions_in_it(self, rig):
        r = await _op(rig.c, "find-ancestor", {"version_a": rig.c_v1, "version_b": rig.c_v1})
        assert (r["status"], r["result"]["data"]["code"]) == (400, "invalid_params"), (
            "§13.3: find-ancestor with no prefix gets the answer a missing "
            "required field gets"
        )
        a = await _identical(
            rig.c, "find-ancestor", {"prefix": "c/", "version_a": rig.c_v1}, "version_b",
            rig.other_v1,
        )
        assert (a["status"], a["result"]["data"]["code"]) == (404, "version_not_found")
        ok = await _op(
            rig.c, "find-ancestor", {"prefix": "c/", "version_a": rig.c_v1, "version_b": rig.c_v1},
        )
        assert ok["status"] == 200 and ok["result"]["data"]["ancestor"] == rig.c_v1

    @pytest.mark.asyncio
    async def test_resolve_admits_only_what_is_bound_where_the_caller_reads(self, rig):
        _plant_conflict(rig, "c/", "doc")
        a = await _identical(rig.c, "resolve", {"prefix": "c/", "path": "doc"}, "resolved", rig.x)
        assert (a["status"], a["result"]["data"]["code"]) == (404, "resolved_not_found")

    @pytest.mark.asyncio
    async def test_a_re_resolve_is_no_conflict_whatever_resolved_names(self, rig):
        """EXTENSION-REVISION `handle_resolve` asks the conflict's existence
        first: `404 no_conflict` (go `-21-a` §3, `resolve_idempotent`). py
        answered `conflict_not_found`, and asked `resolved` first, so a
        re-resolve naming a hash answered `resolved_not_found`."""
        _plant_conflict(rig, "c/", "doc")
        doc = rig.emit.entity_tree.get(rig.emit.entity_tree.normalize_uri("c/doc"))
        first = await _op(rig.c, "resolve", {"prefix": "c/", "path": "doc", "resolved": doc})
        assert first["status"] == 200, first
        for resolved in (doc, rig.x, None):
            again = await _op(rig.c, "resolve", {"prefix": "c/", "path": "doc", "resolved": resolved})
            assert (again["status"], again["result"]["data"]["code"]) == (404, "no_conflict")

    @pytest.mark.parametrize("operation,data", [
        ("merge", {"remote_version": "no-such-branch"}),
        ("diff", {"base": "no-such-branch"}),
        ("cherry-pick", {"version": "no-such-branch"}),
        ("revert", {"version": "no-such-branch"}),
    ])
    @pytest.mark.asyncio
    async def test_a_name_in_a_version_slot_that_resolves_nowhere_is_version_not_found(
        self, rig, operation, data,
    ):
        """A-67 §14.1, *"one code per object"*: a version slot answers
        `version_not_found` whatever form the ref took. py answered
        `ref_not_found` for a name, which is not a landed code (`-21-r` §7,
        SA-PY-130)."""
        r = await _op(rig.c, operation, {"prefix": "c/", "target": rig.c_v1, **data})
        assert (r["status"], r["result"]["data"]["code"]) == (404, "version_not_found"), r

    @pytest.mark.asyncio
    async def test_history_unreadable_without_get_even_with_the_operation(self, rig):
        """C3 may dispatch REVISION's operations on `other/` and may not `get`
        there: A-67 §15.3 refuses the history read `403`, by the capability
        alone, before anything is read (py answered `404 version_not_found`)."""
        c3 = _ctx(rig.emit, C3)
        a = await _op(c3, "log", {"prefix": "other/", "start_at": rig.other_v1})
        assert (a["status"], a["result"]["data"]["code"]) == (403, "capability_denied")
        owner_log = await _op(rig.owner, "log", {"prefix": "other/", "start_at": rig.other_v1})
        assert owner_log["status"] == 200, "CONTROL: the owner reads the same history"

    @pytest.mark.asyncio
    async def test_a_version_kept_under_a_reference_is_admitted(self, rig):
        """`fetch` then `merge`: a remote-tracking reference reaches the version,
        so it is admitted with nothing carried between the two (§13.3)."""
        cs = rig.emit.content_store
        doc = cs.put(Entity(type="test/file", data={"mine": 1}))
        new = cs.put(Entity(type="test/file", data={"theirs": 2}))
        theirs = cs.put(Entity(type=VERSION_ENTRY_TYPE, data={
            "root": build_trie(sorted({"doc": doc, "n": new}.items()), cs),
            "parents": sorted_parents([rig.c_v1]),
        }))
        refused = await _op(rig.c, "merge", {"prefix": "c/", "remote_version": theirs})
        assert refused["status"] == 404
        ph = _compute_prefix_hash(rig.c, "c/")
        rig.emit.entity_tree.set(
            rig.emit.entity_tree.normalize_uri(f"system/revision/{ph}/remotes/peer-r"), theirs,
        )
        r = await _op(rig.c, "merge", {"prefix": "c/", "remote_version": theirs})
        assert r["status"] == 200, r
        assert r["result"]["data"]["status"] == "fast_forward"


class TestTheResponderServesPerPath:
    """`fetch-entities`, responder `fetch` roots and `fetch-diff` serve per
    path (core -L Amendment 3 item 6); a snapshot or base outside the history
    answers as not held."""

    @pytest.mark.asyncio
    async def test_fetch_entities_admits_its_snapshot_from_the_history(self, rig):
        a = await _identical(
            rig.c, "fetch-entities", {"prefix": "c/", "hashes": [rig.x]}, "snapshot",
            rig.other_root,
        )
        assert (a["status"], a["result"]["data"]["code"]) == (404, "snapshot_not_found")

    @pytest.mark.asyncio
    async def test_fetch_entities_reports_an_unreadable_leaf_missing(self, rig):
        c2 = _ctx(rig.emit, C2)
        cs = rig.emit.content_store
        x2 = dict(collect_all_bindings(rig.other_root, "", cs))["x"]
        r = await _op(c2, "fetch-entities", {
            "prefix": "other/", "snapshot": rig.other_root, "hashes": [x2, rig.y, UNHELD],
        })
        assert r["status"] == 200, r
        found = r["result"]["data"]["root"]["data"]["found"]
        missing = r["result"]["data"]["root"]["data"]["missing"]
        assert found == [rig.y]
        assert missing == [x2, UNHELD], "unservable is `missing`, as not in the trie"

    @pytest.mark.asyncio
    async def test_fetch_diff_admits_its_base_and_carries_only_readable_leaves(self, rig):
        a = await _identical(rig.c, "fetch-diff", {"prefix": "c/"}, "base", rig.other_v1)
        assert (a["status"], a["result"]["data"]["code"]) == (404, "base_not_found")
        b = await _op(rig.c, "fetch-diff", {"prefix": "c/", "base": rig.x})
        assert b == a, "a held leaf, another history's version and an unheld hash: one answer"

        c2 = _ctx(rig.emit, C2)
        full = await _op(c2, "fetch-diff", {"prefix": "other/"})
        assert full["status"] == 200, full
        carried = set(full["result"]["data"]["included"])
        x2 = dict(collect_all_bindings(rig.other_root, "", rig.emit.content_store))["x"]
        assert rig.y in carried
        assert x2 not in carried, "a leaf C2 may not `get` is not carried"

    @pytest.mark.asyncio
    async def test_fetch_diff_an_unheld_leaf_is_502_only_where_it_would_be_carried(self, rig):
        """SA-PY-135 (ruled 2026-11-21): an unheld leaf is `502
        incomplete_walk`, never omitted — and only a leaf the responder
        serves is checked, so the `502` never names one the caller cannot
        `get`."""
        cs = rig.emit.content_store
        x2 = dict(collect_all_bindings(rig.other_root, "", cs))["x"]
        held = cs._store.pop(x2)
        c2 = await _op(_ctx(rig.emit, C2), "fetch-diff", {"prefix": "other/"})
        assert c2["status"] == 200, "x is not C2's to read: it is not carried, so not checked"
        owner = await _op(rig.owner, "fetch-diff", {"prefix": "other/"})
        assert owner["status"] == 502, owner
        err = owner["result"]["data"]
        assert (err["code"], err["missing_hash"]) == ("incomplete_walk", x2)
        cs._store[x2] = held
        assert (await _op(rig.owner, "fetch-diff", {"prefix": "other/"}))["status"] == 200

    @pytest.mark.asyncio
    async def test_fetch_diff_takes_a_carried_base_trie_from_what_was_carried(self, rig):
        """SUPPLIED: a base the caller carried is read only from what it
        carried — the skip set says nothing about what this peer holds."""
        cs = rig.emit.content_store
        base_root = cs.get(rig.c_v1).data["root"]
        carried = {h: cs.get(h).to_dict() for h in collect_trie_hashes(base_root, cs)}
        # A parent no history here has, so the version is NOT c_v1 by another
        # name: it is admitted only as carried.
        foreign = Entity(type=VERSION_ENTRY_TYPE, data={"root": base_root, "parents": [UNHELD]})
        assert rig.emit.content_store.get(foreign.compute_hash()) is None
        carried[foreign.compute_hash()] = foreign.to_dict()
        ctx = _ctx(rig.emit, C)
        ctx.included = carried
        r = await _op(ctx, "fetch-diff", {"prefix": "c/", "base": foreign.compute_hash()})
        assert r["status"] == 200, r
        assert r["result"]["data"]["included"] == {}, "the carried base already holds c/'s trie"

    @pytest.mark.asyncio
    async def test_fetch_omits_a_root_with_any_unreadable_leaf(self, rig):
        """`sec/` v1 binds only `sec/x`; v2 adds `sec/pub/y`. C4 reads the
        prefix and `sec/pub/*`: v1's root is omitted (the follower asks for it
        and is answered `missing`), and so is v2's mixed root (A-67 §14.1, a
        mixed node; P-25c-1). Measured before the fix: v2's root served.
        The readable leaf itself is still carried."""
        rig.emit.emit("sec/x", Entity(type="test/file", data={"secret": "S"}))
        v1 = await _commit(rig.owner, "sec/")
        rig.emit.emit("sec/pub/y", Entity(type="test/file", data={"open": "S"}))
        v2 = await _commit(rig.owner, "sec/")
        cs = rig.emit.content_store
        c4 = _ctx(rig.emit, {"grants": [
            _g(["system/revision"], ["sec/", "sec/*"], ["*"]),
            _g(["system/tree"], ["sec/", "sec/pub/*"], ["get"]),
        ]})
        r = await _op(c4, "fetch", {"prefix": "sec/"})
        assert r["status"] == 200
        included = r["result"]["data"]["included"]
        assert v1 in included and v2 in included
        assert cs.get(v1).data["root"] not in included
        assert cs.get(v2).data["root"] not in included, (
            "a mixed root was served: it names `sec/x`'s key and hash, which C4 "
            "may not `get`"
        )

    @pytest.mark.asyncio
    async def test_fetch_entities_answers_a_mixed_node_as_not_held(self, rig):
        """The same rule at `fetch-entities`: C2 reads `other/pub/*` and not
        `other/x`, so `other/`'s root, which names both, is `missing`. The
        owner, who reads every binding, is served it (the control)."""
        req = {"prefix": "other/", "snapshot": rig.other_root, "hashes": [rig.other_root]}
        c2 = await _op(_ctx(rig.emit, C2), "fetch-entities", req)
        assert c2["status"] == 200, c2
        assert c2["result"]["data"]["root"]["data"]["missing"] == [rig.other_root]
        owner = await _op(rig.owner, "fetch-entities", req)
        assert owner["result"]["data"]["root"]["data"]["found"] == [rig.other_root]


def _peer(peer_id: str, cap: dict) -> tuple[EmitPathway, HandlerContext]:
    emit = EmitPathway(ContentStore(), EntityTree(peer_id))
    return emit, _ctx(emit, cap, peer_id)


async def _remote_and_follower(*, withhold: bytes | None = None):
    """A remote binding `c/x` to X's bytes; a follower holding X for someone
    else at `other/x`. ``withhold`` makes the remote never send that hash."""
    remote_emit, remote = _peer(REMOTE_PEER, OWNER)
    x = remote_emit.emit("c/x", Entity(type="test/file", data={"secret": "X"})).hash
    remote_head = await _commit(remote, "c/")
    follower_emit, follower = _peer("follower", C)
    assert follower_emit.emit("other/x", Entity(type="test/file", data={"secret": "X"})).hash == x
    requested: list[bytes] = []

    async def dispatcher(uri, op, params, cap, bounds, cid, rt=None, **kw):
        resp = await revision_handler("system/revision", op, params, remote)
        if op == "fetch-entities":
            requested.extend(params["data"]["hashes"])
            if withhold is not None:
                resp["result"]["data"]["included"].pop(withhold, None)
        return ExecuteResult(status=resp["status"], result=resp.get("result"))

    follower._execute_dispatcher = dispatcher
    return follower_emit, follower, x, remote_head, requested


def _remote_ref(emit: EmitPathway, ctx: HandlerContext, prefix: str, peer: str) -> bytes | None:
    ph = _compute_prefix_hash(ctx, prefix)
    return emit.entity_tree.get(emit.entity_tree.normalize_uri(f"system/revision/{ph}/remotes/{peer}"))


class TestAHeldNodeTheRemoteNamesIsFetched:
    """§13.1's pull row and §13.3: *"A remote whose version names a root held
    here for another principal: the node is fetched, and nothing of the other
    principal's is bound."*"""

    @pytest.mark.asyncio
    async def test_a_remote_that_never_sends_x_binds_nothing(self):
        x = Entity(type="test/file", data={"secret": "X"}).compute_hash()
        emit, follower, x_bound, _head, requested = await _remote_and_follower(withhold=x)
        assert x_bound == x

        r = await _op(follower, "pull", {"prefix": "c/", "remote": REMOTE_PEER})

        assert r["status"] == 502, r
        assert r["result"]["data"]["code"] == "incomplete_walk"
        assert x in requested, "the held hash was asked for, not skipped"
        assert emit.entity_tree.get(emit.entity_tree.normalize_uri("c/x")) is None, (
            "the follower bound the other principal's X because it held it"
        )
        assert _remote_ref(emit, follower, "c/", REMOTE_PEER) is None, (
            "no reference is written until the whole trie has arrived"
        )

    @pytest.mark.asyncio
    async def test_a_remote_that_sends_x_is_merged(self):
        emit, follower, x, remote_head, requested = await _remote_and_follower()

        r = await _op(follower, "pull", {"prefix": "c/", "remote": REMOTE_PEER})

        assert r["status"] == 200, r
        assert x in requested
        assert emit.entity_tree.get(emit.entity_tree.normalize_uri("c/x")) == x
        assert _remote_ref(emit, follower, "c/", REMOTE_PEER) == remote_head


class TestEveryVersionTheReferenceReachesIsAdmitted:
    """A-67 Amendment 2 §14.1 (core -L Amendment 5 item 1): the trie of EVERY
    version a reference makes reachable is admitted before it is written,
    ancestors included (P-25c-2). The remote's v1 binds `c/x` to X, which the
    follower holds for another principal at `other/x`; its head v2 rebinds
    `c/x`. Measured before the fix: the head's trie alone was walked, the
    reference was written, and v1, naming X, became readable history."""

    async def _two_versions(self, *, withhold: bool):
        remote_emit, remote = _peer(REMOTE_PEER, OWNER)
        x = remote_emit.emit("c/x", Entity(type="test/file", data={"secret": "X"})).hash
        v1 = await _commit(remote, "c/")
        remote_emit.emit("c/x", Entity(type="test/file", data={"open": "Y"}))
        v2 = await _commit(remote, "c/")
        follower_emit, follower = _peer("follower", C)
        follower_emit.emit("other/x", Entity(type="test/file", data={"secret": "X"}))
        requested: list[bytes] = []

        async def dispatcher(uri, op, params, cap, bounds, cid, rt=None, **kw):
            resp = await revision_handler("system/revision", op, params, remote)
            if op == "fetch-entities":
                requested.extend(params["data"]["hashes"])
                if withhold:
                    resp["result"]["data"]["included"].pop(x, None)
            return ExecuteResult(status=resp["status"], result=resp.get("result"))

        follower._execute_dispatcher = dispatcher
        return follower_emit, follower, x, v1, v2, requested

    @pytest.mark.parametrize("operation", ["pull", "fetch"])
    @pytest.mark.asyncio
    async def test_an_ancestor_naming_a_held_leaf_is_fetched_or_nothing_is_written(
        self, operation,
    ):
        emit, follower, x, v1, _v2, requested = await self._two_versions(withhold=True)
        r = await _op(follower, operation, {"prefix": "c/", "remote": REMOTE_PEER})
        assert x in requested, "the ancestor's held leaf was asked for, not skipped"
        assert (r["status"], r["result"]["data"]["code"]) == (502, "incomplete_walk"), r
        assert _remote_ref(emit, follower, "c/", REMOTE_PEER) is None, (
            "the reference was written over an ancestor whose trie names a leaf "
            "held here for another principal"
        )

    @pytest.mark.parametrize("operation", ["pull", "fetch"])
    @pytest.mark.asyncio
    async def test_control_a_remote_that_sends_it_is_admitted(self, operation):
        emit, follower, x, _v1, v2, requested = await self._two_versions(withhold=False)
        r = await _op(follower, operation, {"prefix": "c/", "remote": REMOTE_PEER})
        assert r["status"] == 200, r
        assert x in requested
        assert _remote_ref(emit, follower, "c/", REMOTE_PEER) == v2


class TestClientModeFetch:
    """`fetch` with `remote` set runs on the follower: pull's transfer, no
    merge, and `remotes/{peer_id}` once the whole trie is in (§13.1; go's
    reading, at arch as G-20d-1)."""

    @pytest.mark.asyncio
    async def test_fetch_then_merge_needs_nothing_carried(self):
        emit, follower, x, remote_head, _ = await _remote_and_follower()

        f = await _op(follower, "fetch", {"prefix": "c/", "remote": REMOTE_PEER})

        assert f["status"] == 200, f
        assert f["result"]["data"]["root"]["data"]["head"] == remote_head
        assert emit.entity_tree.get(emit.entity_tree.normalize_uri("c/x")) is None, "no merge"
        assert _remote_ref(emit, follower, "c/", REMOTE_PEER) == remote_head
        m = await _op(follower, "merge", {"prefix": "c/", "remote_version": remote_head})
        assert m["status"] == 200, m
        assert emit.entity_tree.get(emit.entity_tree.normalize_uri("c/x")) == x

    @pytest.mark.asyncio
    async def test_an_incomplete_trie_writes_no_reference(self):
        x = Entity(type="test/file", data={"secret": "X"}).compute_hash()
        emit, follower, _x, _head, _ = await _remote_and_follower(withhold=x)
        f = await _op(follower, "fetch", {"prefix": "c/", "remote": REMOTE_PEER})
        assert f["status"] == 502
        assert _remote_ref(emit, follower, "c/", REMOTE_PEER) is None

    @pytest.mark.parametrize("remote", ["a/b", "..", ".", "not-a-peer-id"])
    @pytest.mark.asyncio
    async def test_a_remote_names_one_reference(self, remote):
        _, follower = _peer("follower", C)
        r = await _op(follower, "fetch", {"prefix": "c/", "remote": remote})
        assert (r["status"], r["result"]["data"]["code"]) == (400, "invalid_params")


class TestClientModeFetchIsAuthorizedAsPull:
    """A-67 Amendment 2 §14.1, the client-mode `fetch` row (P-25c-3): it
    dials a third peer and writes this peer's reference, so it is authorized
    as `pull`, and a caller holding only `fetch` is refused `403` before any
    outbound act. Measured before the fix: 200, the remote dialed, and
    `remotes/{remote}` written under a read grant."""

    FETCH_ONLY = {"grants": [
        _g(["system/revision"], ["c/", "c/*"], ["fetch"]),
        _g(["system/tree"], ["c/", "c/*"], ["get", "put"]),
    ]}
    PULL = {"grants": [
        _g(["system/revision"], ["c/", "c/*"], ["pull"]),
        _g(["system/tree"], ["c/", "c/*"], ["get", "put"]),
    ]}

    async def _drive(self, cap: dict) -> tuple[dict, list[str], EmitPathway, HandlerContext]:
        emit, follower, _x, _head, _ = await _remote_and_follower()
        follower.caller_capability = cap
        dialed: list[str] = []
        inner = follower._execute_dispatcher

        async def counting(uri, op, *a, **kw):
            dialed.append(op)
            return await inner(uri, op, *a, **kw)

        follower._execute_dispatcher = counting
        r = await _op(follower, "fetch", {"prefix": "c/", "remote": REMOTE_PEER})
        return r, dialed, emit, follower

    @pytest.mark.asyncio
    async def test_a_fetch_only_caller_is_refused_before_any_outbound_act(self):
        r, dialed, emit, follower = await self._drive(self.FETCH_ONLY)
        assert (r["status"], r["result"]["data"]["code"]) == (403, "capability_denied"), r
        assert dialed == [], "the remote was dialed under a grant to read this peer's history"
        assert _remote_ref(emit, follower, "c/", REMOTE_PEER) is None

    @pytest.mark.asyncio
    async def test_control_a_pull_grant_runs_it(self):
        r, dialed, emit, follower = await self._drive(self.PULL)
        assert r["status"] == 200, r
        assert "fetch" in dialed
        assert _remote_ref(emit, follower, "c/", REMOTE_PEER) is not None


#: §15.3's eight: every operation that reads a history's references or walks
#: from them, with the params each needs to get past its own validation.
HISTORY_READS = [
    ("log", {}),
    ("fetch", {}),
    ("fetch-diff", {"base": UNHELD}),
    ("diff", {"base": UNHELD, "target": UNHELD}),
    ("find-ancestor", {"version_a": UNHELD, "version_b": UNHELD}),
    ("status", {}),
    ("branch", {"action": "list"}),
    ("tag", {"action": "list"}),
]


class TestAHistoryIsReadableOnlyUnderGetOfItsPrefix:
    """A-67 §15.3 / `-L` Amendment 5 item 2: `403 capability_denied`, decided
    by the capability alone, the same whether or not the history exists."""

    @pytest.mark.parametrize("operation,data", HISTORY_READS)
    @pytest.mark.asyncio
    async def test_without_get_on_the_prefix_is_403_and_discloses_nothing(
        self, rig, operation, data,
    ):
        grants = {"grants": [_g(["system/revision"], ["other/", "other/*", "none/", "none/*"], ["*"])]}
        c3 = _ctx(rig.emit, grants)
        held = await _op(c3, operation, {"prefix": "other/", **data})
        empty = await _op(c3, operation, {"prefix": "none/", **data})
        assert (held["status"], held["result"]["data"]["code"]) == (403, "capability_denied"), held
        assert held == empty, "a history that exists answered differently from one that does not"

    @pytest.mark.parametrize("operation,data", HISTORY_READS)
    @pytest.mark.asyncio
    async def test_control_get_on_the_prefix_passes_the_gate(self, rig, operation, data):
        r = await _op(_ctx(rig.emit, C2), operation, {"prefix": "other/", **data})
        assert r["status"] != 403, r

    @pytest.mark.parametrize("operation", ["branch", "tag"])
    @pytest.mark.asyncio
    async def test_create_is_not_read_gated_and_discloses_no_head_to_a_non_reader(
        self, rig, operation,
    ):
        """go `-22-c` §1 (G-22c-1): `create` with no source stays ungated, but
        its `version` is the head, and a caller the history gate refuses
        learns no hash from it. A reader still gets it, so a peer that never
        returns `version` cannot pass. A named source cannot leak: a non-reader
        resolves no name (`_resolve_ref`), and a hash it supplied is its own."""
        reader = await _op(_ctx(rig.emit, C2), operation,
                           {"prefix": "other/", "action": "create", "name": "r1"})
        assert reader["status"] == 200, reader
        assert reader["result"]["data"]["version"] == rig.other_v2, reader
        r = await _op(_ctx(rig.emit, C3), operation,
                      {"prefix": "other/", "action": "create", "name": "n1"})
        assert r["status"] == 200, r
        assert "version" not in r["result"]["data"], r


class TestDiffAndStatusAnswerPerPath:
    """A-67 §15.3: *"a path the caller cannot `get` does not appear in
    `added`, `removed`, `changed` or `unchanged`."* C2 reads `other/` and
    `other/pub/*`, not `other/x`; v1→v2 changed `other/x` only."""

    @pytest.mark.asyncio
    async def test_diff_omits_an_excluded_change(self, rig):
        q = {"prefix": "other/", "base": rig.other_v1, "target": rig.other_v2}
        owner = (await _op(rig.owner, "diff", q))["result"]["data"]
        assert "x" in owner["changed"], "CONTROL: the owner sees the change"
        c2 = await _op(_ctx(rig.emit, C2), "diff", q)
        assert c2["status"] == 200, c2
        d = c2["result"]["data"]
        assert d["changed"] == {} and d["added"] == {} and d["removed"] == {}
        assert d["unchanged"] == 1, "only `pub/y` is readable"

    @pytest.mark.asyncio
    async def test_status_counts_only_readable_paths(self, rig):
        rig.emit.emit("other/x", Entity(type="test/file", data={"secret": "pending"}))
        _plant_conflict(rig, "other/", "x")
        owner = (await _op(rig.owner, "status", {"prefix": "other/"}))["result"]["data"]
        # 2 pending: `x`, and the record planted beside it with no version
        # behind it (a merge's records match the head they are transcribed
        # from; this one is a live write the head does not hold).
        assert (owner["pending"], owner["conflicts"]) == (2, 1), "CONTROL"
        c2 = (await _op(_ctx(rig.emit, C2), "status", {"prefix": "other/"}))["result"]["data"]
        assert (c2["pending"], c2["conflicts"]) == (0, 0), c2
