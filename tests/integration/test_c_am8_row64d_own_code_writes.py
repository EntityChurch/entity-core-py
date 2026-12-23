"""Core `-C` Am. 8 §14, row 64 arm (d): a handler's own code writes under its grant.

arch `ROUTING-2026-12-10-c-…` ruling ① (G-10c-R1): *"Code a handler runs, a
hook, sweep, timer or recovery, at startup or later, dispatching or not, is
that handler's, and its writes are §6.8 Autonomous writes under its grant."*
Each class is one site: the refusal arm narrows the handler's grant (a valid,
signed grant that does not cover what the site writes) and shows the site
writes nothing; the control is the same world under the declared grant.

Every arm here wrote before :mod:`entity_core.storage.own_code` — the sites
ran as the peer's own act, or under a hand-built context, with no authority
checked. Sites with a row elsewhere: ROLE's exclusion sweep
(``tests/unit/test_role.py::TestRoleExtensionFleetSweep``).
"""

from __future__ import annotations

from entity_core.protocol.entity import Entity
from tests.identity_round_helpers import sign
from tests.own_code_grants import grant_own_code

IDENTITY = "system/identity"

#: A valid IDENTITY grant that covers its event log and nothing it mints,
#: indexes or marks with.
_EVENTS_ONLY = [{
    "handlers": {"include": ["system/tree"]},
    "operations": {"include": ["put"]},
    "resources": {"include": ["system/identity/events/*"]},
}]


def _narrow_identity(ctx) -> None:
    grant_own_code(ctx.pathway, ctx.keypair, IDENTITY, _EVENTS_ONLY)


class TestIdentityArrivalCapEffects:
    """`converge_arriving_attestations` → `_apply_acceptance`'s deferred cap
    effects: a controller cert accepted on arrival mints the peer→controller
    capability, which IDENTITY writes, indexes and records as issued."""

    def test_a_grant_not_covering_the_mint_mints_nothing(self):
        from tests.integration.test_binding_admits_22_planted_records import (
            TestIdentityConfigPlant1,
        )
        from tests.integration.test_identity_r80_cut_f import _Anchor

        w = _Anchor(64_000)
        _narrow_identity(w.ctx)
        key = TestIdentityConfigPlant1._arrive_controller_cert(w, 64_010)
        assert w.granted_to(key) == [], (
            "the arrival minted a controller cap IDENTITY's grant does not cover"
        )

    def test_control_under_the_declared_grant_it_mints(self):
        from tests.integration.test_binding_admits_22_planted_records import (
            TestIdentityConfigPlant1,
        )
        from tests.integration.test_identity_r80_cut_f import _Anchor

        w = _Anchor(64_020)
        key = TestIdentityConfigPlant1._arrive_controller_cert(w, 64_030)
        assert len(w.granted_to(key)) == 1


class TestIdentityRevocationSweep:
    """`_sweep_revoked_roads` (§7.14 item 3) at the write where a revocation
    first counts: it marks every cap on the revoked road."""

    def _world(self, seed: int, *, narrow: bool):
        from tests.integration.test_identity_r80_cut_f import _Anchor
        from tests.integration.test_identity_r82_cut_h import (
            _arrive_revocation,
            _revocation,
        )

        w = _Anchor(seed)
        k_c = w.slot_cap(w.c)
        rev = _revocation(w.q, w.cert)
        _arrive_revocation(w, rev, [])
        sign(w.ctx.pathway, w.q_kp, w.q_h, rev.compute_hash())
        assert not w.refused(k_c), "fixture: nothing has run the sweep yet"
        if narrow:
            _narrow_identity(w.ctx)
        return w, k_c

    def _unrelated_write(self, w, seed: int) -> None:
        from tests.integration.test_companion_draft18_identity import _arrive

        other = Entity(type="test/unrelated", data={"n": seed})
        res = _arrive(w.ctx, {"test/unrelated": other.compute_hash()}, [other])
        assert res["status"] == 200, res

    def test_a_grant_not_covering_the_marker_marks_nothing(self):
        w, k_c = self._world(64_100, narrow=True)
        self._unrelated_write(w, 64_100)
        assert not w.refused(k_c), "the sweep marked a cap outside IDENTITY's grant"

    def test_control_under_the_declared_grant_it_marks(self):
        w, k_c = self._world(64_110, narrow=False)
        self._unrelated_write(w, 64_110)
        assert w.refused(k_c)


class TestIdentityPeerConfigLinkCascade:
    """`_PeerConfigLinkWatcher` → `_cascade_peer_config_link` (§7.6 item 4):
    a marker that ends `peer_config`'s link marks every cap minted under it."""

    def test_a_grant_not_covering_the_marker_marks_nothing(self):
        from tests.integration.test_identity_r79_controller_cap_index import _World

        w = _World(64_200)
        p1 = w.token()
        k1 = w.mint(p1)
        _narrow_identity(w.ctx)
        w.revoke(p1)
        assert not w.refused(k1), "the cascade marked a cap outside IDENTITY's grant"

    def test_control_under_the_declared_grant_it_marks(self):
        from tests.integration.test_identity_r79_controller_cap_index import _World

        w = _World(64_210)
        p1 = w.token()
        k1 = w.mint(p1)
        w.revoke(p1)
        assert w.refused(k1)


class TestRevisionAutoVersion:
    """`AutoVersionExtension._fire_for_config` (EXTENSION-REVISION §4): a
    write under an auto-versioned prefix advances the prefix's head, which
    REVISION writes under `system/revision/{ph}/` (§9.5)."""

    def _world(self, *, grants):
        from entity_core.crypto.identity import Keypair
        from entity_core.storage.content_store import ContentStore
        from entity_core.storage.emit import EmitPathway
        from entity_core.storage.entity_tree import EntityTree
        from tests.unit.test_revision_h9_h11_h12 import (
            _configure_auto_version,
            _ctx,
            _start,
        )

        keypair = Keypair.generate()
        emit = EmitPathway(ContentStore(), EntityTree(keypair.peer_id))
        ctx = _ctx(emit, keypair.peer_id)
        _configure_auto_version(emit, ctx, "proj/", "proj")
        _start(emit, keypair)
        if grants is not None:
            grant_own_code(emit, keypair, "system/revision", grants)
        emit.emit("proj/a.txt", Entity(type="test/file", data={"c": 1}))
        return ctx

    def test_a_grant_not_covering_the_head_advances_nothing(self):
        from tests.unit.test_revision_h9_h11_h12 import _head

        ctx = self._world(grants=[{
            "handlers": {"include": ["system/tree"]},
            "operations": {"include": ["put"]},
            "resources": {"include": ["system/tree/tracking-config/*"]},
        }])
        assert _head(ctx, "proj/") is None, (
            "auto-version advanced a head REVISION's grant does not cover"
        )

    def test_control_under_the_declared_grant_it_advances(self):
        from tests.unit.test_revision_h9_h11_h12 import _head

        assert _head(self._world(grants=None), "proj/") is not None


def _built_peer():
    from entity_core.crypto.identity import Keypair
    from entity_core.peer import PeerBuilder

    return PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()


def _rebind_on_peer(peer, pattern: str, grants: list[dict]) -> None:
    """A valid, signed, narrower grant for ``pattern``, bound where the peer
    binds it: the peer's own resolver verifies it as it verifies any."""
    from entity_core.capability.grant_signing import (
        build_signed_handler_grant,
        grant_signature_path,
    )
    from entity_core.storage.own_code import grant_path

    grant, signature, _ = build_signed_handler_grant(peer.keypair, grants)
    peer.emit_pathway.emit(grant_signature_path(grant.compute_hash()), signature)
    peer.emit_pathway.emit(grant_path(pattern), grant)


def _bound_data(peer, path: str):
    tree = peer.emit_pathway.entity_tree
    h = tree.get(tree.normalize_uri(path))
    return None if h is None else peer.emit_pathway.content_store.get(h).data


class TestClockAdvancement:
    """`_ClockAdvancementHook` (EXTENSION-CLOCK §4): every tree write advances
    `system/clock/logical`, which CLOCK binds."""

    def _counter_after_a_write(self, narrow: bool):
        peer = _built_peer()
        # `wall` (the default) binds nothing; `logical` keeps the counter.
        peer.emit_pathway.emit(
            "system/clock/config", Entity(type="system/clock/config", data={"mode": "logical"}),
        )
        if narrow:
            _rebind_on_peer(peer, "system/clock", [{
                "handlers": {"include": ["system/subscription"]},
                "operations": {"include": ["subscribe"]},
                "resources": {"include": ["system/clock/tick/*"]},
            }])
        before = (_bound_data(peer, "system/clock/logical") or {}).get("counter", 0)
        peer.emit_pathway.emit("app/a", Entity(type="test/file", data={"c": 1}))
        after = (_bound_data(peer, "system/clock/logical") or {}).get("counter", 0)
        return before, after

    def test_a_grant_not_covering_the_clock_advances_nothing(self):
        before, after = self._counter_after_a_write(narrow=True)
        assert after == before, "the clock advanced outside CLOCK's grant"

    def test_control_under_the_declared_grant_it_advances(self):
        before, after = self._counter_after_a_write(narrow=False)
        assert after == before + 1


class TestHistoryRecorder:
    """`_TransitionRecorder` (EXTENSION-HISTORY §2): a write under a recorded
    pattern binds a transition at `system/history/head{uri}`."""

    def _head_after_a_write(self, narrow: bool):
        from entity_handlers.history import CONFIG_TYPE, HistoryConfig

        peer = _built_peer()
        peer.emit_pathway.emit(
            "system/history/config/all",
            Entity(type=CONFIG_TYPE, data=HistoryConfig(pattern="*", enabled=True).to_dict()),
        )
        if narrow:
            _rebind_on_peer(peer, "system/history", [{
                "handlers": {"include": ["system/tree"]},
                "operations": {"include": ["put"]},
                "resources": {"include": ["system/history/other/*"]},
            }])
        peer.emit_pathway.emit("app/a", Entity(type="test/file", data={"c": 1}))
        uri = peer.emit_pathway.entity_tree.normalize_uri("app/a")
        return _bound_data(peer, f"system/history/head{uri}")

    def test_a_grant_not_covering_the_head_records_nothing(self):
        assert self._head_after_a_write(narrow=True) is None, (
            "the recorder bound a transition outside HISTORY's grant"
        )

    def test_control_under_the_declared_grant_it_records(self):
        assert self._head_after_a_write(narrow=False) is not None


#: A valid SUBSCRIPTION grant that covers delivery's ceiling and none of the
#: engine's own writes.
_RECEIVE_ONLY = [{
    "handlers": {"include": ["*"]},
    "operations": {"include": ["receive"]},
    "resources": {"include": ["/*/*"]},
}]


class TestSubscriptionEngine:
    """The delivery engine's §4.7 `lost` markers and the record a
    `max_events` termination removes, which SUBSCRIPTION writes."""

    async def _world(self, *, narrow: bool, refused: bool, **limits):
        from tests.integration.test_subscription_lost_markers_4_7 import (
            REFUSED,
            _subscribed,
        )
        from tests.subscription_harness import build_harness

        h = build_harness(answer=REFUSED if refused else None)
        sub_id = await _subscribed(h, **({"limits": limits} if limits else {}))
        if narrow:
            grant_own_code(h.emit, h.engine, "system/subscription", _RECEIVE_ONLY)
        return h, sub_id

    async def _markers_after_a_refusal(self, *, narrow: bool):
        from tests.integration.test_subscription_lost_markers_4_7 import _markers
        from tests.subscription_harness import bind, settle

        h, sub_id = await self._world(narrow=narrow, refused=True)
        bind(h, "data/x")
        await settle()
        return _markers(h, sub_id)

    async def _record_after_max_events(self, *, narrow: bool):
        from tests.subscription_harness import bind, settle

        h, sub_id = await self._world(narrow=narrow, refused=False, max_events=1)
        bind(h, "data/a")
        await settle()
        bind(h, "data/b")
        await settle()
        return h.tree.get(h.tree.normalize_uri(f"system/subscription/{sub_id}"))

    async def test_a_grant_not_covering_the_marker_binds_none(self):
        assert await self._markers_after_a_refusal(narrow=True) == []

    async def test_control_under_the_declared_grant_it_binds_one(self):
        assert await self._markers_after_a_refusal(narrow=False)

    async def test_a_grant_not_covering_the_record_leaves_it_bound(self):
        assert await self._record_after_max_events(narrow=True) is not None

    async def test_control_under_the_declared_grant_the_record_is_removed(self):
        assert await self._record_after_max_events(narrow=False) is None


class TestDiscoveryCandidates:
    """`DiscoveryExtension._write_candidate` (EXTENSION-DISCOVERY §3.0): an
    arrival a browse session observes binds its candidate, which DISCOVERY
    writes at `system/discovery/candidate/*`."""

    async def _arrival_bound(self, *, narrow: bool):
        from entity_core.peer.extensions import ExtensionContext
        from entity_handlers.discovery import CANDIDATE_PREFIX, DiscoveryExtension
        from tests.integration.test_discovery import FakeBackend, _call, _obs

        peer = _built_peer()
        ext = DiscoveryExtension(scan_ceiling=4, max_candidate_payload=4096)
        backend = FakeBackend()
        ext.register_backend(backend)
        ext.initialize(ExtensionContext(keypair=peer.keypair, emit_pathway=peer.emit_pathway))
        await _call(ext, peer, "scan", {"backend": "fake"})
        if narrow:
            _rebind_on_peer(peer, "system/discovery", [{
                "handlers": {"include": ["system/tree"]},
                "operations": {"include": ["put"]},
                "resources": {"include": ["system/discovery/other/*"]},
            }])
        backend.arrive(_obs("late"))
        return _bound_data(peer, f"{CANDIDATE_PREFIX}fake/late")

    async def test_a_grant_not_covering_the_candidate_binds_none(self):
        assert await self._arrival_bound(narrow=True) is None

    async def test_control_under_the_declared_grant_it_binds(self):
        assert await self._arrival_bound(narrow=False) is not None


class TestComputeFreeze:
    """`_freeze_subgraph` (EXTENSION-COMPUTE §7.2): a re-evaluation that finds
    its installation revoked rewrites the record at `system/compute/processes/*`
    as `frozen` — COMPUTE's bookkeeping. The result error is the installer's
    path and is not this row's."""

    async def _status_after_a_revocation(self, *, narrow: bool) -> str:
        from tests.integration.test_compute_a_reactive_re_evaluation_verifies_its_installation import (
            _WIDE,
            _reads_app_data,
            _revoke,
            _Rig,
            _value,
        )

        rig = _Rig()
        _reads_app_data(rig)
        t = rig.token(_WIDE)
        data = await rig.install(t)
        if narrow:
            grant_own_code(rig.ep, rig.kp, "system/compute", [{
                "handlers": {"include": ["system/tree"]},
                "operations": {"include": ["put"]},
                "resources": {"include": ["system/compute/other/*"]},
            }])
        _revoke(rig, t.compute_hash())
        rig.emit("app/data", _value(2))
        return rig.subgraph(data).data["status"]

    async def test_a_grant_not_covering_the_record_leaves_it_unfrozen(self):
        assert await self._status_after_a_revocation(narrow=True) == "active"

    async def test_control_under_the_declared_grant_it_freezes(self):
        assert await self._status_after_a_revocation(narrow=False) == "frozen"


class TestAnExtensionsOwnDispatch:
    """`extension_execute`, the callback every extension is handed: with
    nothing presented, the dispatch is the named handler's own code and runs
    under that handler's grant (core -C Am. 8 §14, *"dispatching or not"*).
    It ran under a full-access grant of the peer's; NETWORK's backoff timer
    (`advance` on its standing continuation) was its one caller."""

    def _network(self, peer):
        from entity_handlers.network import NetworkExtension

        return next(e for e in peer._extensions if isinstance(e, NetworkExtension))

    async def _advance(self, peer, **kw):
        return await self._network(peer)._execute(
            "system/continuation", "advance",
            {"type": "system/continuation/advance-request", "data": {}},
            resource_targets=["system/network/peers/x/on-reconnect-backoff"],
            reactive_trigger=True, **kw,
        )

    async def test_a_dispatch_naming_no_handler_is_refused(self):
        result = await self._advance(_built_peer())
        assert (result.status, result.code) == (403, "permission_denied"), result

    async def test_a_handler_whose_grant_does_not_cover_it_is_refused(self):
        peer = _built_peer()
        _rebind_on_peer(peer, "system/network", [{
            "handlers": {"include": ["system/subscription"]},
            "operations": {"include": ["subscribe"]},
            "resources": {"include": ["/*/*"]},
        }])
        result = await self._advance(peer, acting_as="system/network")
        assert result.status == 403, result

    async def test_control_under_the_declared_grant_it_is_dispatched(self):
        """Past authorization: no continuation is installed there, so the
        handler's own answer, never the dispatcher's 403."""
        result = await self._advance(_built_peer(), acting_as="system/network")
        assert result.status != 403, result
