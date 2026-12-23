"""Core ``-C`` Amendment 1: an act is the peer's own only by the ORIGIN its
dispatch carries, never because a capability is absent.

``PROPOSAL-POST-0.8.3.33-C-THE-CORE-STATES-ITS-OWN-MINTS-NAMES-NO-EXTENSION-
AND-ADOPTS-ITS-DESIGN-CONTRACT`` §6 `[MUST]`:

    *An act is the peer's own only when the peer itself started it — at
    startup, from local configuration, for a handler it registers itself, or
    to complete an act of its own. That origin is a property the dispatch
    carries, never one inferred from a capability being absent. A dispatch
    that serves no principal and is not the peer's own act has no authority …
    A request that presents any capability value is at a caller's request. One
    that does not decode or verify is 403 capability_denied, and it is never
    read as absent.*

py had no origin field, and eleven sites read an absent capability as the
peer's own act (``ROUTING-2026-11-23-a-entity-core-go-entity-system-
architecture-the-absent-principal-hole-is-eleven-sites-not-three-and-o-draft-2-
reviewed-py-re-addresses-carried-chains-at-c1`` §1.1). Each class below has a
*refused* row (absent, not marked), a *control* (absent, marked the peer's own)
and, where the site decoded locally, an *undecodable* row. The gates are at
the top; the shared predicate's rows live in
``test_caller_capability_decode_refuses.py``.

.. rubric:: Mutation-verified (2026-11-23), each fix reverted alone

- dispatcher refusal off → ``TestTheDispatcher::…refused_before_the_handler``;
  (the child seed origin is REQUEST by construction since core -C Am. 7
  section 13.1; ``…beneath_the_peers_own_act_is_not_its_own`` holds it); a
  re-rooted sub-dispatch → ``…re_rooted…is_a_callers``.
- ``at_a_callers_request`` back to absence → 19 rows across five files.
- subscription own-act / entry refusal → ``TestSubscription`` (+ the gate).
- revision ``_scoped`` back to ``_presents_capability`` → ``TestRevisionReaders``.
- tree entry refusal off → only the ``create`` row; diff / merge decode
  refusal off → ``test_an_undecodable_capability_is_403_not_unscoped``.
- identity configure refusal off → the two r76 rows.
- content / local_files → their ``test_refused`` (+ the gate); history → the
  gate alone (its rollback arm is unreachable with an absent capability).
- config / merge-config H-13 off → ``TestH13`` at that op.
- ``origin=PEER`` dropped at ``identity_ctx`` / ``role_policy`` → the
  hand-built-context gate alone.
"""

from __future__ import annotations

import ast
import asyncio
from pathlib import Path
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import (
    DispatchOrigin,
    HandlerContext,
    no_authority,
    peer_own_act,
)
from entity_core.peer import PeerBuilder
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitContext, EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.tree_registry import TreeRegistry
from tests.peer_ids import fixture_peer_id
from tests.source_index import cached_walk, source_ast

ROOT = Path(__file__).resolve().parents[2]
SOURCES = sorted((ROOT / "packages").glob("*/src/**/*.py"))
PEER = DispatchOrigin.PEER
REQUEST = DispatchOrigin.REQUEST


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def _g(handlers: list[str], resources: list[str], ops: list[str]) -> dict:
    return {
        "handlers": {"include": handlers},
        "resources": {"include": resources},
        "operations": {"include": ops},
    }


OPEN = {"grants": [_g(["*"], ["*"], ["*"])]}


# ---------------------------------------------------------------------------
# The gates
# ---------------------------------------------------------------------------


def _calls(name: str):
    for path in SOURCES:
        tree = source_ast(path)
        for node in cached_walk(tree):
            if not isinstance(node, ast.Call):
                continue
            fn = node.func
            callee = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
            if callee == name:
                yield path.relative_to(ROOT).as_posix(), node


def test_every_hand_built_context_states_its_origin() -> None:
    """go ``TestEveryHandBuiltContextStatesItsOrigin``. The unset value fails
    closed, which is right for a caller's request and silently wrong for the
    peer's own act — so a context built in ``packages/`` says whose act it is,
    and there is no allowlist: the wire entry states ``REQUEST`` too."""
    built = 0
    hits: list[str] = []
    for rel, call in _calls("HandlerContext"):
        built += 1
        if not any(k.arg == "origin" for k in call.keywords):
            hits.append(f"{rel}:{call.lineno}")
    assert built >= 4, f"found {built} HandlerContext constructions: the scan did not run"
    assert not hits, (
        "a HandlerContext built without `origin=`; say whose act it is "
        "(DispatchOrigin.PEER or DispatchOrigin.REQUEST):\n  " + "\n  ".join(hits)
    )


def test_every_in_process_dispatch_states_its_origin() -> None:
    """The same rule one level up: every call of ``_dispatch_local_execute``
    in ``packages/`` passes ``origin=``. Its default is ``REQUEST``; a road
    that meant the peer's own act and forgot would fail closed, and one that
    meant a caller and was handed a seed of ``{}`` must not inherit ours."""
    calls = 0
    hits: list[str] = []
    for rel, call in _calls("_dispatch_local_execute"):
        calls += 1
        if not any(k.arg == "origin" for k in call.keywords):
            hits.append(f"{rel}:{call.lineno}")
    assert calls >= 2, f"found {calls} calls: the scan did not run"
    assert not hits, "an in-process dispatch without `origin=`:\n  " + "\n  ".join(hits)


# ---------------------------------------------------------------------------
# The predicate
# ---------------------------------------------------------------------------


def _bare(cap: Any, origin: DispatchOrigin | None = None) -> HandlerContext:
    emit = EmitPathway(ContentStore(), EntityTree("p"))
    ctx = HandlerContext(
        local_peer_id="p", remote_peer_id="p", handler_grant={},
        caller_capability=cap, emit_pathway=emit, origin=REQUEST,
    )
    if origin is not None:
        ctx.origin = origin
    return ctx


class TestThePredicate:
    def test_an_unmarked_context_is_a_callers_request(self) -> None:
        emit = EmitPathway(ContentStore(), EntityTree("p"))
        # The default is the thing under test: no `origin=` here.
        ctx = HandlerContext(
            local_peer_id="p", remote_peer_id="p", handler_grant={},
            caller_capability={}, emit_pathway=emit,
        )
        assert ctx.origin is REQUEST
        assert no_authority(ctx) and not peer_own_act(ctx)

    @pytest.mark.parametrize("absent", [None, {}])
    def test_absent_and_marked_is_the_peers_own(self, absent) -> None:
        ctx = _bare(absent, PEER)
        assert ctx.peer_own_act() and not ctx.no_authority()

    @pytest.mark.parametrize("present", [{"grants": []}, {"grants": "x"}, [], "", 0])
    def test_a_present_value_is_a_caller_whatever_the_origin(self, present) -> None:
        for origin in (PEER, REQUEST):
            ctx = _bare(present, origin)
            assert not ctx.peer_own_act() and not ctx.no_authority()


# ---------------------------------------------------------------------------
# The dispatcher: refused before the handler; the origin is the root's alone
# ---------------------------------------------------------------------------

PROBE = "probe/origin"
RELAY = "probe/relay"


class _Probe:
    def __init__(self) -> None:
        self.seen: list[tuple[DispatchOrigin, Any]] = []

    async def __call__(self, path, operation, params, ctx: HandlerContext) -> dict:
        self.seen.append((ctx.origin, ctx.caller_capability))
        return {"status": 200, "result": {"type": "probe/ok", "data": {}}}


class _Relay:
    """Sub-dispatches to the probe: as itself (``relay``), or re-rooted at a
    presented capability (``reroot``)."""

    async def __call__(self, path, operation, params, ctx: HandlerContext) -> dict:
        kwargs: dict[str, Any] = {}
        if operation == "reroot":
            kwargs["propagated_caller_capability"] = OPEN
        r = await ctx.execute_with_capability(
            PROBE, "poke", {}, capability_data=OPEN, resource_targets=["app/x"], **kwargs,
        )
        return {"status": r.status, "result": {"type": "probe/ok", "data": {}}}


@pytest.fixture
def rig():
    probe = _Probe()
    peer = (
        PeerBuilder()
        .with_keypair(Keypair.generate())
        .with_default_handlers()
        .with_handler(PROBE, probe, priority=200, name=PROBE)
        .with_handler(RELAY, _Relay(), priority=200, name=RELAY)
        .build()
    )
    return peer, probe


def _dispatch(peer, uri: str, op: str, *, origin: DispatchOrigin | None, principal=None,
              authority: Any = OPEN):
    kwargs: dict[str, Any] = {"propagated_caller_capability": {} if principal is None else principal}
    if origin is not None:
        kwargs["origin"] = origin
    return _run(peer._dispatch_local_execute(
        uri, op, {}, authority, None, None, ["app/x"], **kwargs,
    ))


class TestTheDispatcher:
    @pytest.mark.parametrize("origin", [None, REQUEST])
    def test_no_principal_not_the_peers_own_is_refused_before_the_handler(
        self, rig, origin,
    ) -> None:
        """§5.2 state (c): no authority supplied, none propagated, not the
        peer's own act → ``403``, before the handler."""
        peer, probe = rig
        r = _dispatch(peer, PROBE, "poke", origin=origin, authority={})
        assert r.status == 403, r
        assert r.code == "capability_denied"
        assert probe.seen == [], "the handler ran"

    @pytest.mark.parametrize("origin", [None, REQUEST])
    def test_a_grant_is_the_authority_with_no_principal_propagated(
        self, rig, origin,
    ) -> None:
        """§5.2 state (b): the dispatching handler's grant is the authority,
        whatever propagated. Core ``-C`` Am. 7 section 13.1: this is every
        sub-dispatch beneath a peer-root dispatch, where the initiator
        propagates as nothing."""
        peer, probe = rig
        r = _dispatch(peer, PROBE, "poke", origin=origin)
        assert r.status == 200, r
        assert probe.seen == [(REQUEST, OPEN)]

    def test_no_principal_on_the_peers_own_act_runs(self, rig) -> None:
        peer, probe = rig
        r = _dispatch(peer, PROBE, "poke", origin=PEER)
        assert r.status == 200, r
        assert probe.seen == [(PEER, {})]

    def test_a_sub_dispatch_beneath_the_peers_own_act_is_not_its_own(self, rig) -> None:
        """Core ``-C`` Am. 7 section 13.1: *"The peer's own act is the
        dispatch the peer makes. Every sub-dispatch beneath it is made by a
        handler, and runs under §5.2 state (b)"* — here, the capability the
        relay supplied."""
        peer, probe = rig
        assert _dispatch(peer, RELAY, "relay", origin=PEER).status == 200
        assert probe.seen == [(REQUEST, OPEN)]

    def test_a_sub_dispatch_re_rooted_at_a_presented_capability_is_a_callers(self, rig) -> None:
        peer, probe = rig
        assert _dispatch(peer, RELAY, "reroot", origin=PEER).status == 200
        assert probe.seen == [(REQUEST, OPEN)]

    def test_a_presented_principal_is_dispatched_whatever_the_origin(self, rig) -> None:
        peer, probe = rig
        assert _dispatch(peer, PROBE, "poke", origin=REQUEST, principal=OPEN).status == 200
        assert probe.seen == [(REQUEST, OPEN)]


# ---------------------------------------------------------------------------
# The sites
# ---------------------------------------------------------------------------


def _ctx(cap: Any, origin: DispatchOrigin, *, pattern: str, emit: EmitPathway | None = None,
         targets: list[str] | None = None) -> HandlerContext:
    emit = emit or EmitPathway(ContentStore(), EntityTree("test-peer"))
    return HandlerContext(
        local_peer_id="test-peer", remote_peer_id="caller",
        handler_grant=OPEN, caller_capability=cap, origin=origin,
        emit_pathway=emit, handler_pattern=pattern,
        tree_registry=TreeRegistry(emit.entity_tree, emit.content_store),
        serve_bound_for=lambda _p: OPEN, resource_targets=targets,
    )


class TestContentGet:
    """``content/handler._admitted``: ``if ctx.caller_capability and not
    check`` served an absent capability — and a present FALSY one."""

    def _world(self):
        from entity_handlers.content.handler import _admitted

        emit = EmitPathway(ContentStore(), EntityTree("test-peer"))
        ent = Entity(type="test/blob", data={"b": 1})
        h = ent.compute_hash()
        emit.emit(f"system/content/{h.hex()}", ent, EmitContext.bootstrap())
        return _admitted, emit, h

    @pytest.mark.parametrize("cap", [None, {}, [], ""])
    def test_refused(self, cap) -> None:
        admitted, emit, h = self._world()
        assert admitted(_ctx(cap, REQUEST, pattern="system/content", emit=emit), "system/content", h) is None

    def test_control(self) -> None:
        admitted, emit, h = self._world()
        assert admitted(_ctx({}, PEER, pattern="system/content", emit=emit), "system/content", h) is not None


class TestLocalFilesAdmit:
    """``local_files._admit_by_hash``: ``if not ctx.caller_capability: return
    store.get(h)`` — any held blob into a file, for no principal."""

    def _world(self):
        from entity_handlers.host_filesystem.operations import _admit_by_hash

        emit = EmitPathway(ContentStore(), EntityTree("test-peer"))
        ent = Entity(type="test/blob", data={"held": "for someone else"})
        emit.content_store.put(ent)
        return _admit_by_hash, emit, ent.compute_hash()

    @pytest.mark.parametrize("cap", [None, {}, []])
    def test_refused(self, cap) -> None:
        admit, emit, h = self._world()
        assert admit(_ctx(cap, REQUEST, pattern="system/local-files", emit=emit), h) is None

    def test_control(self) -> None:
        admit, emit, h = self._world()
        assert admit(_ctx({}, PEER, pattern="system/local-files", emit=emit), h) is not None


class TestSubscription:
    """``subscription._subscriber_verdict``: ``own_act = not
    ctx.caller_capability`` answered the MOST-disclosing verdict."""

    def test_the_verdict_for_no_principal_is_the_least_disclosing(self) -> None:
        from entity_handlers.subscription import DISCLOSURE_EVENT, _subscriber_verdict

        ctx = _ctx({}, REQUEST, pattern="system/subscription")
        assert _subscriber_verdict(ctx, "data/*")[0] == DISCLOSURE_EVENT

    def test_control_the_peers_own_is_hashes(self) -> None:
        from entity_handlers.subscription import DISCLOSURE_HASHES, _subscriber_verdict

        ctx = _ctx({}, PEER, pattern="system/subscription")
        assert _subscriber_verdict(ctx, "data/*")[0] == DISCLOSURE_HASHES

    @pytest.mark.parametrize("cap", [{}, {"grants": "x"}, []])
    def test_subscribe_refuses_before_anything_is_read(self, cap) -> None:
        from entity_handlers.subscription import _handle_subscribe

        ctx = _ctx(cap, REQUEST, pattern="system/subscription", targets=["data/*"])
        r = _run(_handle_subscribe({"deliver_to": {"uri": "x"}}, ctx))
        assert r["status"] == 403, r
        assert r["result"]["data"]["code"] == "capability_denied"
        assert ctx.emit_pathway.entity_tree.list_prefix("") == []


class TestTreeHandler:
    """The tree handler refuses no principal at its entry (go
    ``tree.Handler.Handle``): ``snapshot`` runs no caller-path check, and a
    no-principal snapshot of ``""`` committed to the whole tree."""

    def _emit(self) -> EmitPathway:
        emit = EmitPathway(ContentStore(), EntityTree("test-peer"))
        emit.emit("data/a", Entity(type="test/x", data={"a": 1}), EmitContext.bootstrap())
        return emit

    def _op(self, ctx, op: str, data: dict) -> dict:
        from entity_handlers.tree import tree_handler

        return _run(tree_handler("system/tree", op, {"data": data}, ctx))

    def _snapshot(self, emit: EmitPathway) -> bytes:
        r = self._op(_ctx(OPEN, REQUEST, pattern="system/tree", emit=emit), "snapshot", {"prefix": ""})
        assert r["status"] == 200, r
        emit.content_store.put(Entity.from_wire_dict(r["result"])[0])
        return r["result"]["content_hash"]

    @pytest.mark.parametrize("op", ["snapshot", "diff"])
    def test_refused(self, op) -> None:
        emit = self._emit()
        h = self._snapshot(emit)
        data = {"prefix": ""} if op == "snapshot" else {"base": h, "target": h}
        r = self._op(_ctx({}, REQUEST, pattern="system/tree", emit=emit), op, data)
        assert r["status"] == 403, r
        assert r["result"]["data"]["code"] == "capability_denied"

    def test_control(self) -> None:
        emit = self._emit()
        h = self._snapshot(emit)
        r = self._op(_ctx({}, PEER, pattern="system/tree", emit=emit), "diff", {"base": h, "target": h})
        assert r["status"] == 200, r

    def test_create_runs_no_check_of_its_own_so_the_entry_is_the_refusal(self) -> None:
        """``create`` checks no caller path, so the handler-entry refusal is
        the only thing between a no-principal dispatch and a new tree."""
        ctx = _ctx({}, REQUEST, pattern="system/tree", emit=self._emit())
        r = self._op(ctx, "create", {"tree_id": "t-nobody"})
        assert r["status"] == 403, r
        assert r["result"]["data"]["code"] == "capability_denied"
        assert not ctx.tree_registry.exists("t-nobody")
        own = _ctx({}, PEER, pattern="system/tree", emit=ctx.emit_pathway)
        own.tree_registry = ctx.tree_registry
        assert self._op(own, "create", {"tree_id": "t-own"})["status"] == 200

    @pytest.mark.parametrize("op", ["diff", "merge"])
    def test_an_undecodable_capability_is_403_not_unscoped(self, op) -> None:
        """``tree._at_callers_request`` read *"is there a `grants` list"*, so
        an undecodable capability took the peer's own (uncapped) arm."""
        emit = self._emit()
        h = self._snapshot(emit)
        data = {"base": h, "target": h} if op == "diff" else {"source": h, "target_prefix": "c/"}
        r = self._op(_ctx({"grants": "x"}, PEER, pattern="system/tree", emit=emit), op, data)
        assert r["status"] == 403, r
        assert r["result"]["data"]["code"] == "capability_denied"


class TestRevisionReaders:
    """``revision._presents_capability``: absent and undecodable both read
    the store unscoped, at about ten operations."""

    @pytest.mark.parametrize(("cap", "origin"), [({}, REQUEST), ({"grants": "x"}, PEER), ([], PEER)])
    def test_refused(self, cap, origin) -> None:
        from entity_handlers.revision import (
            _history_refusal,
            _PathReader,
            _principal_may_get,
            _readable_bindings,
        )

        ctx = _ctx(cap, origin, pattern="system/revision")
        assert _principal_may_get(ctx, "other/x") is False
        assert _history_refusal(ctx, "other/")["status"] == 403
        assert _readable_bindings(ctx, "other/", {"x": b"\x00" * 33}) == {}
        assert _PathReader(ctx, "other/").all is False

    def test_control(self) -> None:
        from entity_handlers.revision import (
            _history_refusal,
            _PathReader,
            _principal_may_get,
            _readable_bindings,
        )

        ctx = _ctx({}, PEER, pattern="system/revision")
        assert _principal_may_get(ctx, "other/x") is True
        assert _history_refusal(ctx, "other/") is None
        assert _readable_bindings(ctx, "other/", {"x": b"\x00" * 33}) == {"x": b"\x00" * 33}
        assert _PathReader(ctx, "other/").all is True


class TestH13:
    """H-13 (``PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-
    DELETE-NAMES-ITS-PREFIX`` §3f.5 `[MUST]`; go
    ``TestH13_AnOperationThatServesNobodyBindsNothing``): a REVISION operation
    that serves no principal and is not the peer's own act refuses ``403
    capability_denied`` before its first write, and binds nothing — driven at
    every operation that writes, against a prefix with history to act on."""

    OPS: list[tuple[str, dict]] = [
        ("commit", {"prefix": "test/"}),
        ("merge", {"prefix": "test/", "remote_version": "V0"}),
        ("cherry-pick", {"prefix": "test/", "version": "V1"}),
        ("revert", {"prefix": "test/", "version": "V1"}),
        ("checkout", {"prefix": "test/", "version": "V0"}),
        ("branch", {"prefix": "test/", "action": "create", "name": "b"}),
        ("tag", {"prefix": "test/", "action": "create", "name": "t"}),
        ("resolve", {"prefix": "test/", "path": "doc", "resolved": "V1"}),
        ("push", {"prefix": "test/", "remote": "origin"}),
        ("pull", {"prefix": "test/", "remote": fixture_peer_id("dispatch-origin-pull-remote")}),
        ("config", {"name": "c", "action": "set", "config": {"prefix": "test/"}}),
        ("merge-config", {"scope": "path", "name": "doc", "action": "set",
                          "config": {"pattern": "doc", "strategy": "source-wins"}}),
    ]

    @staticmethod
    def _world():
        from entity_handlers.revision import revision_handler

        emit = EmitPathway(ContentStore(), EntityTree("test-peer"))
        owner = _ctx(OPEN, REQUEST, pattern="system/revision", emit=emit)

        def op(ctx, name, data):
            return _run(revision_handler("system/revision", name, {"data": data}, ctx))

        emit.emit("test/doc", Entity(type="test/document", data={"c": "base"}))
        v0 = op(owner, "commit", {"prefix": "test/"})["result"]["data"]["version"]
        emit.emit("test/doc", Entity(type="test/document", data={"c": "one"}))
        v1 = op(owner, "commit", {"prefix": "test/"})["result"]["data"]["version"]
        return emit, op, {"V0": v0, "V1": v1}

    @staticmethod
    def _sub(data: dict, versions: dict) -> dict:
        return {k: versions.get(v, v) if isinstance(v, str) else v for k, v in data.items()}

    @staticmethod
    def _bindings(emit: EmitPathway) -> dict:
        tree = emit.entity_tree
        return {u: tree.get(u) for u in tree.list_prefix("")}

    @pytest.mark.parametrize(("name", "data"), OPS, ids=[o for o, _ in OPS])
    def test_an_operation_that_serves_nobody_binds_nothing(self, name, data) -> None:
        emit, op, versions = self._world()

        async def _outbound(*_a, **_k):  # pragma: no cover - the row fails if reached
            raise AssertionError(f"{name} dispatched with no principal")

        nobody = _ctx({}, REQUEST, pattern="system/revision", emit=emit)
        nobody._execute_dispatcher = _outbound
        assert nobody.no_authority(), "rig: the context must serve no principal"
        before = self._bindings(emit)
        r = op(nobody, name, self._sub(data, versions))
        assert r["status"] == 403, (name, r)
        assert r["result"]["data"]["code"] == "capability_denied", (name, r)
        assert self._bindings(emit) == before, f"{name} with no principal wrote"

    @pytest.mark.parametrize("name", ["config", "merge-config"])
    def test_control_the_peers_own_act_writes(self, name) -> None:
        emit, op, versions = self._world()
        data = dict(self.OPS)[name]
        r = op(_ctx({}, PEER, pattern="system/revision", emit=emit), name, data)
        assert r["status"] == 200, (name, r)
