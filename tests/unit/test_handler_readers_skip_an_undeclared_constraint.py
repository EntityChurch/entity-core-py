"""§5.6's undeclared-constraint skip at the readers no wire request isolates.

§5.6 `[MUST]`: *"The skip is in every function that decides from a grant
entry for a handler"*, and §6.3's ``check_path_permission`` runs
``constraints_declared(grant, handler_pattern, …)`` on every authority it is
handed — the principal's capability and the serve bound alike (row 1 is two
calls of it). The target handler is the one ``handler_pattern`` names: the
tree handler for a tree read, ``system/content`` for a content leaf.

Every site below decided from a grant entry with no
``declared_constraint_keys``, and ``None`` means *do not skip*, so an entry
carrying a constraint its target does not declare was read as unconstrained.
They are pinned in-process because none is separable on the wire: dispatch's
own skip shadows ``registry``'s decision check, the ceiling is the peer's own
configuration, a re-arm runs at load, a reverse write runs in a listener, and
the serving face takes no request at all. The two that ARE separable are wire
rows in ``tests/integration/test_handler_readers_skip_an_undeclared_constraint.py``.

A context with no resolver skips with the empty set — fail closed, as
``d5f4f30`` does at ``revoke`` — and the control with a resolver that
DECLARES the key shows the keys are read for the target handler.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

import tests.integration.test_l5_a_notification_carries_only_what_its_subscriber_could_read as l5
from entity_core.capability.token import Grant
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.peer.serving import CapTokenScope
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from tests.subscription_harness import build_harness, grant
from tests.unit.test_host_filesystem_content_mode_admits_by_l import (
    _bind,
    _g,
    _held_blob,
)
from tests.unit.test_host_filesystem_handler import _make_env
from tests.unit.test_host_filesystem_reverse_write_admits_for_the_writer import _settle

K = "k_undeclared"
UNDECLARED = {K: 1}
LOCAL = Keypair.generate().peer_id
OPEN = {"grants": [{
    "handlers": {"include": ["*"]},
    "resources": {"include": ["*"]},
    "operations": {"include": ["*"]},
}]}


def _entry(handlers: list[str], ops: list[str], resources: list[str], *,
           constrained: bool) -> dict[str, Any]:
    e: dict[str, Any] = {
        "handlers": {"include": handlers},
        "resources": {"include": resources},
        "operations": {"include": ops},
    }
    if constrained:
        e["constraints"] = dict(UNDECLARED)
    return e


def _declares(pattern: str):
    """A resolver under which only ``pattern`` declares ``K``."""
    return lambda p: frozenset({K}) if p == pattern else frozenset()


def _nothing_declared(_p: str) -> frozenset[str]:
    return frozenset()


# ---------------------------------------------------------------------------
# HandlerContext: `caller_may_get` (both arms) and `check_caller_permission`'s
# ceiling — the row-1 checks every listing and every handler reaches
# ---------------------------------------------------------------------------


def _ctx(caller: dict, *, bound: dict = OPEN, resolver: Any = _nothing_declared,
         serve_bound_grants: list | None = None) -> HandlerContext:
    return HandlerContext(
        local_peer_id=LOCAL,
        remote_peer_id="caller",
        handler_grant=OPEN,
        caller_capability=caller,
        serve_bound_grants=serve_bound_grants,
        serve_bound_for=lambda _p: bound,
        constraint_keys_for=resolver,
        handler_pattern="system/x",
        emit_pathway=EmitPathway(ContentStore(), EntityTree(LOCAL)),
    )


def _tree_get(*, constrained: bool) -> dict:
    return {"grants": [_entry(["system/tree"], ["get"], ["app/*"], constrained=constrained)]}


class TestCallerMayGet:
    """``HandlerContext._caller_may_tree``: the principal's ``get`` in
    ``system/tree``'s frame, then ``system/tree``'s serve bound."""

    def test_a_principal_entry_with_an_undeclared_constraint_reads_nothing(self):
        assert not _ctx(_tree_get(constrained=True)).caller_may_get("app/p")

    def test_no_resolver_fails_closed(self):
        assert not _ctx(_tree_get(constrained=True), resolver=None).caller_may_get("app/p")

    def test_control_the_tree_handler_declaring_the_key_reads_it(self):
        ctx = _ctx(_tree_get(constrained=True), resolver=_declares("system/tree"))
        assert ctx.caller_may_get("app/p")

    def test_control_the_running_handler_declaring_it_is_not_enough(self):
        """The frame is ``system/tree``, never the handler running the check."""
        ctx = _ctx(_tree_get(constrained=True), resolver=_declares("system/x"))
        assert not ctx.caller_may_get("app/p")

    def test_a_ceiling_entry_with_an_undeclared_constraint_bounds_nothing(self):
        ctx = _ctx(_tree_get(constrained=False), bound=_tree_get(constrained=True))
        assert not ctx.caller_may_get("app/p")

    def test_control_the_same_ceiling_unconstrained(self):
        ctx = _ctx(_tree_get(constrained=False), bound=_tree_get(constrained=False))
        assert ctx.caller_may_get("app/p")


class TestCheckCallerPermission:
    """``HandlerContext.check_caller_permission``: row 1, principal then
    ceiling, both in the frame the caller names."""

    def test_no_resolver_fails_closed_at_the_principal(self):
        ctx = _ctx(_tree_get(constrained=True), resolver=None)
        assert not ctx.check_caller_permission("get", "app/p", handler_pattern="system/tree")

    def test_a_ceiling_entry_with_an_undeclared_constraint_bounds_nothing(self):
        ctx = _ctx(
            _tree_get(constrained=False),
            serve_bound_grants=_tree_get(constrained=True)["grants"],
        )
        assert not ctx.check_caller_permission("get", "app/p", handler_pattern="system/tree")

    def test_control_the_ceiling_read_where_the_frame_declares_the_key(self):
        ctx = _ctx(
            _tree_get(constrained=False),
            serve_bound_grants=_tree_get(constrained=True)["grants"],
            resolver=_declares("system/tree"),
        )
        assert ctx.check_caller_permission("get", "app/p", handler_pattern="system/tree")


# ---------------------------------------------------------------------------
# Content admission in `system/content`'s frame: LOCAL-FILES' content-mode
# `write` (`_admit_by_hash`) and the reverse write (`writer_admission`)
# ---------------------------------------------------------------------------


def _content_cap(env, *, constrained: bool) -> dict:
    from entity_handlers.host_filesystem import HOST_FILESYSTEM_HANDLER_PATTERN

    content = _g(["system/content"], ["system/content", "system/content/*"], ["get"])
    if constrained:
        content["constraints"] = dict(UNDECLARED)
    return {"grants": [
        _g([HOST_FILESYSTEM_HANDLER_PATTERN], [env.prefix, f"{env.prefix}*"], ["*"]),
        content,
    ]}


def _content_ctx(env, cap: dict, *, handler_pattern: str, resolver: Any,
                 resource_targets: list[str] | None = None) -> HandlerContext:
    return HandlerContext(
        local_peer_id=env.keypair.peer_id,
        remote_peer_id="caller",
        handler_grant={},
        caller_capability=cap,
        caller_capability_granter_peer_id=env.keypair.peer_id,
        emit_pathway=env.pathway,
        handler_pattern=handler_pattern,
        resource_targets=resource_targets,
        keypair=env.keypair,
        constraint_keys_for=resolver,
    )


def _content_write(env, *, constrained: bool, resolver: Any = _nothing_declared) -> dict:
    from entity_handlers.host_filesystem import HOST_FILESYSTEM_HANDLER_PATTERN

    body = b"bound where only the constrained entry reads it\n"
    h, chunks, blob = _held_blob(env, body)
    _bind(env, blob, *chunks)
    target = f"{env.prefix}x.txt"
    ctx = _content_ctx(env, _content_cap(env, constrained=constrained),
                       handler_pattern=HOST_FILESYSTEM_HANDLER_PATTERN,
                       resolver=resolver, resource_targets=[target])
    return asyncio.run(env.handler_fn(target, "write", {"content": h}, ctx))


class TestLocalFilesContentWrite:
    def test_a_content_entry_with_an_undeclared_constraint_admits_nothing(self, tmp_path):
        env = _make_env(tmp_path)
        r = _content_write(env, constrained=True)
        assert (r["status"], r["result"]["data"].get("code")) == (404, "content_not_found"), r
        assert not (Path(env.fs_root) / "x.txt").exists()

    def test_control_system_content_declaring_the_key_admits_it(self, tmp_path):
        env = _make_env(tmp_path)
        r = _content_write(env, constrained=True, resolver=_declares("system/content"))
        assert r["status"] == 200, r

    def test_control_the_same_entry_unconstrained_admits_it(self, tmp_path):
        env = _make_env(tmp_path)
        r = _content_write(env, constrained=False)
        assert r["status"] == 200, r


def _reverse_write(env, *, constrained: bool, resolver: Any = _nothing_declared) -> Path:
    from entity_core.protocol.entity import Entity
    from entity_core.storage.emit import EmitContext
    from entity_handlers.host_filesystem.types import TYPE_BUNDLE_FILE

    body = b"the writer reads this only through the constrained entry\n"
    h, chunks, blob = _held_blob(env, body)
    _bind(env, blob, *chunks)
    ctx = _content_ctx(env, _content_cap(env, constrained=constrained),
                       handler_pattern="system/tree", resolver=resolver)
    entity = Entity(type=TYPE_BUNDLE_FILE, data={"content": h})
    env.pathway.emit(f"{env.prefix}x.txt", entity, EmitContext.from_handler_context(ctx, "put"))
    return Path(env.fs_root) / "x.txt"


class TestWriterAdmission:
    """``storage.emit.writer_admission``: the reverse write admits a blob
    bound at ``system/content/{hex}`` only when the writer may ``get`` it in
    ``system/content``'s frame."""

    def test_a_content_entry_with_an_undeclared_constraint_leaves_the_disk_unchanged(
        self, tmp_path,
    ):
        async def go():
            env = _make_env(tmp_path)
            out = _reverse_write(env, constrained=True)
            assert not await _settle(out, expect=False)
        asyncio.run(go())

    def test_control_system_content_declaring_the_key_writes_it(self, tmp_path):
        async def go():
            env = _make_env(tmp_path)
            out = _reverse_write(env, constrained=True, resolver=_declares("system/content"))
            assert await _settle(out, expect=True)
        asyncio.run(go())


# ---------------------------------------------------------------------------
# REGISTRY: `approve-request`/`deny-request`'s decision check
# ---------------------------------------------------------------------------


class TestRegistryDecisionCheck:
    """``registry._load_for_decision`` re-asks ``check_handler_scope`` for
    the decision operation on ``system/registry``. On the wire dispatch asks
    the same question first, with the skip, so this row drives the handler
    directly — with the peer's own resolver."""

    @staticmethod
    async def _decide(*, constrained: bool) -> dict:
        peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
        ctx = HandlerContext(
            local_peer_id=peer.keypair.peer_id,
            remote_peer_id="an-operator",
            handler_grant=OPEN,
            caller_capability={"grants": [_entry(
                ["system/registry"], ["approve-request"], ["*"], constrained=constrained,
            )]},
            emit_pathway=peer.emit_pathway,
            _execute_dispatcher=peer._dispatch_local_execute,
            handler_pattern="system/registry",
            keypair=peer.keypair,
            constraint_keys_for=peer._declared_constraint_keys,
        )
        h = peer.handlers.find_handler("system/registry")
        return await h("system/registry", "approve-request", {"data": {}}, ctx)

    @pytest.mark.asyncio
    async def test_an_entry_with_an_undeclared_constraint_is_not_entitled(self):
        r = await self._decide(constrained=True)
        assert (r["status"], r["result"]["data"].get("code")) == (403, "not_entitled"), r

    @pytest.mark.asyncio
    async def test_control_the_same_entry_unconstrained_reaches_the_params(self):
        r = await self._decide(constrained=False)
        assert (r["status"], r["result"]["data"]["code"]) == (400, "invalid_params"), r


# ---------------------------------------------------------------------------
# SUBSCRIPTION: the re-decision at load (A-67 §14.1)
# ---------------------------------------------------------------------------


@pytest.fixture
def h():
    harness = build_harness()
    yield harness
    harness.extension.shutdown()


def _constrained(resources: list[str], ops: list[str]) -> Grant:
    return Grant.create(handlers=["*"], resources=resources, operations=ops,
                        peers=["*"], constraints=dict(UNDECLARED))


class TestSubscriptionReArm:
    """``SubscriptionExtension._not_rearmable`` re-decides ``subscribe`` (in
    ``system/subscription``'s frame) and the disclosure level's ``get`` (in
    ``system/tree``'s, under the subscription serve bound) from the stored
    capability. Neither handler declares a constraint key."""

    @staticmethod
    def _plant(h, grants: list[Grant]):
        cap = l5.mint_caller_cap(h, grants)
        l5.TestLoadReDecides._hold(h, cap)
        return l5.TestLoadReDecides._restart(h, subscriber_capability=cap.compute_hash())

    @pytest.mark.asyncio
    async def test_a_subscribe_entry_with_an_undeclared_constraint_re_arms_nothing(self, h):
        await l5._subscribed(h, [grant(["/*/*"])])
        ext = self._plant(h, [grant(["/*/*"], operations=["get"]),
                              _constrained(["/*/*"], ["subscribe"])])
        assert ext.list_subscriptions() == []

    @pytest.mark.asyncio
    async def test_control_the_same_entry_unconstrained_re_arms(self, h):
        await l5._subscribed(h, [grant(["/*/*"])])
        ext = self._plant(h, [grant(["/*/*"], operations=["get"]),
                              grant(["/*/*"], operations=["subscribe"])])
        assert ext.list_subscriptions()

    @pytest.mark.asyncio
    async def test_a_get_entry_with_an_undeclared_constraint_discloses_the_event_only(self, h):
        _cap, sid = await l5._subscribed(h, [grant(["/*/*"])])
        ext = self._plant(h, [grant(["/*/*"], operations=["subscribe"]),
                              _constrained(["/*/*"], ["get"])])
        assert ext.get_subscription(sid).disclosure == "event"

    @pytest.mark.asyncio
    async def test_control_the_same_get_entry_unconstrained_discloses_hashes(self, h):
        _cap, sid = await l5._subscribed(h, [grant(["/*/*"])])
        ext = self._plant(h, [grant(["/*/*"], operations=["subscribe"]),
                              grant(["/*/*"], operations=["get"])])
        assert ext.get_subscription(sid).disclosure == "hashes"

    def test_a_built_peer_hands_its_extensions_the_resolver(self):
        """Without the wiring every re-arm reads the empty set — fail closed,
        and wrong the day a handler declares a key."""
        from entity_handlers.subscription import SubscriptionExtension

        peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
        (ext,) = [e for e in peer._extensions if isinstance(e, SubscriptionExtension)]
        resolve = ext._ctx.constraint_keys_for
        assert resolve is not None
        assert resolve("system/query") == frozenset({"type_scope", "max_results"})


# ---------------------------------------------------------------------------
# The serving face: `CapTokenScope.in_scope_path`
# ---------------------------------------------------------------------------


class TestServingFace:
    """The published ``serve_scope.cap`` is *"the effective cap"* for a
    tree-face read, evaluated by *"the same call the live-EXECUTE dispatcher
    uses"* — so an entry the live tree read skips, the served one skips."""

    @staticmethod
    def _scope(*, constrained: bool) -> CapTokenScope:
        cap = {"grants": [_entry(["*"], ["get"], ["/*/pub/*"], constrained=constrained)]}
        return CapTokenScope(cap, EntityTree(LOCAL), LOCAL)

    def test_an_entry_with_an_undeclared_constraint_serves_nothing(self):
        assert not self._scope(constrained=True).in_scope_path(f"/{LOCAL}/pub/x")

    def test_control_the_same_entry_unconstrained_serves_it(self):
        assert self._scope(constrained=False).in_scope_path(f"/{LOCAL}/pub/x")
