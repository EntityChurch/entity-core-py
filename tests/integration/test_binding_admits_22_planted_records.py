"""binding-admits Am. 7 §20.1 and Am. 9 §22 — a planted record arms nothing.

Only a record its validating operation wrote wields the authority it names
(:mod:`entity_core.storage.armed`). Each row plants a record by tree ``put``
over a genuine one, naming the authority this peer really retains for that one
beside a parameter of the planter's choosing, and checks it runs nothing; the
control runs the same record through its validating operation.
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer.extensions import ExtensionContext
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitContext, EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_handlers.compute import ComputeExtension
from entity_handlers.continuation import CONTINUATION_TYPE
from tests.integration.test_compute_result_path_error_code_only import (
    _install as _compute_install,
)
from tests.integration.test_compute_result_path_error_code_only import (
    _read as _compute_read,
)
from tests.integration.test_continuation_stored_authority_t8 import (
    _advance,
    _forward,
    _included,
    _install,
    _installer_cap,
    _landed,
    _legit_chain,
    _peer,
)


def _tree_put(peer) -> EmitContext:
    """What a holder of `system/tree: put` on the path writes under."""
    return EmitContext.handler(
        author=peer.peer_id, handler_pattern="system/tree", operation="put",
    )


def _tree_put_ep(ep) -> EmitContext:
    return EmitContext.handler(
        author=ep.entity_tree.local_peer_id, handler_pattern="system/tree", operation="put",
    )


async def _installed(peer, host, installer, path: str, **extra):
    root, root_sig, leaf, leaf_sig = _legit_chain(host, installer)
    cont = _forward(leaf.compute_hash(), **extra)
    res = await _install(
        peer, installer, _installer_cap(host, installer), path, cont,
        _included(root, root_sig, leaf, leaf_sig, create_identity_entity(installer)),
    )
    assert res.status == 200, (res.status, res.code, res.error)
    return cont


class TestContinuationPlant1:
    """CONTINUATION-PLANT-1 (§22.3): a continuation bound by tree `put` over
    an installed one, naming the `dispatch_capability` the peer retains for it
    and a target of the writer's choosing, dispatches nothing."""

    @pytest.mark.asyncio
    async def test_a_planted_target_is_not_dispatched(self):
        peer, host = _peer()
        installer = Keypair.generate()
        path = "system/continuation/t8/plant"
        cont = await _installed(peer, host, installer, path)

        planted = dict(cont)
        planted["resource"] = {"targets": ["data/t8/chosen"]}
        peer.emit_pathway.emit(
            peer.entity_tree.normalize_uri(path),
            Entity(type=CONTINUATION_TYPE, data=planted),
            _tree_put(peer),
        )
        adv = await _advance(peer, _installer_cap(host, installer), path)
        assert adv.status == 200, (adv.status, adv.code)
        assert adv.result["data"]["advanced"] is False, adv.result
        assert not _landed(peer, "data/t8/chosen"), (
            "a planted continuation spent the installer's retained capability "
            "on a target of the planter's choosing"
        )

    @pytest.mark.asyncio
    async def test_control_the_installed_continuation_advances(self):
        peer, host = _peer()
        installer = Keypair.generate()
        path = "system/continuation/t8/control"
        await _installed(peer, host, installer, path, remaining_executions=2)
        adv = await _advance(peer, _installer_cap(host, installer), path)
        assert adv.result["data"]["advanced"] is True, adv.result
        assert _landed(peer, "data/t8/out")

    @pytest.mark.asyncio
    async def test_the_same_record_rebound_after_exhaustion_arms_nothing(self):
        """The end event removes the proof: re-binding the exhausted record's
        exact bytes by `put` does not bring its authority back."""
        peer, host = _peer()
        installer = Keypair.generate()
        path = "system/continuation/t8/spent"
        cont = await _installed(peer, host, installer, path, remaining_executions=1)
        adv = await _advance(peer, _installer_cap(host, installer), path)
        assert adv.result["data"]["advanced"] is True, adv.result
        peer.entity_tree.remove(peer.entity_tree.normalize_uri("data/t8/out"))

        peer.emit_pathway.emit(
            peer.entity_tree.normalize_uri(path),
            Entity(type=CONTINUATION_TYPE, data=cont),
            _tree_put(peer),
        )
        adv = await _advance(peer, _installer_cap(host, installer), path)
        assert adv.result["data"]["advanced"] is False, adv.result
        assert not _landed(peer, "data/t8/out")


@pytest.fixture
def compute_rig():
    """The compute rig of `test_compute_result_path_error_code_only`."""
    keypair = Keypair.generate()
    content_store = ContentStore()
    entity_tree = EntityTree(keypair.peer_id)
    ep = EmitPathway(content_store, entity_tree)
    ext = ComputeExtension()
    ext.initialize(ExtensionContext(keypair=keypair, emit_pathway=ep))
    return ext, content_store, entity_tree, ep, keypair


class TestComputePlant1:
    """COMPUTE-PLANT-1 (§22.3): a subgraph record bound by tree `put` over an
    installed one, naming the installation grant the peer retains for that
    installer and a `result_path` of the writer's choosing, re-evaluates
    nothing and writes nothing there — not even a freeze's error."""

    @staticmethod
    async def _installed(compute_rig):
        ext, content_store, entity_tree, ep, keypair = compute_rig
        ep.emit("app/data", Entity(type="compute/literal", data={"value": 1}))
        ep.emit("app/expr", Entity(type="compute/lookup/tree", data={"path": "app/data"}))
        return await _compute_install(ext, ep, keypair)

    @pytest.mark.asyncio
    async def test_a_planted_result_path_is_not_written(self, compute_rig):
        ext, content_store, entity_tree, ep, keypair = compute_rig
        data = await self._installed(compute_rig)
        sg_path = entity_tree.normalize_uri(data["subgraph_path"])
        subgraph = content_store.get(entity_tree.get(sg_path))
        planted = {**subgraph.data, "result_path": "app/chosen"}
        ep.emit(sg_path, Entity(type="system/compute/subgraph", data=planted), _tree_put_ep(ep))

        ep.emit("app/data", Entity(type="compute/literal", data={"value": 2}))
        assert _compute_read(content_store, entity_tree, "app/chosen") is None, (
            "a planted subgraph record re-evaluated under the installer's "
            "retained grant and wrote at the planter's result_path"
        )
        # A record that drops its grant would freeze, and a freeze writes too.
        stripped = {k: v for k, v in planted.items() if k != "installation_grant"}
        ep.emit(sg_path, Entity(type="system/compute/subgraph", data=stripped), _tree_put_ep(ep))
        ep.emit("app/data", Entity(type="compute/literal", data={"value": 3}))
        assert _compute_read(content_store, entity_tree, "app/chosen") is None

    @pytest.mark.asyncio
    async def test_control_the_installed_subgraph_re_evaluates(self, compute_rig):
        ext, content_store, entity_tree, ep, keypair = compute_rig
        data = await self._installed(compute_rig)
        ep.emit("app/data", Entity(type="compute/literal", data={"value": 2}))
        written = _compute_read(content_store, entity_tree, data["result_path"])
        assert written is not None
        assert written.data["value"] == 2


class TestEveryArmedRecordWriterLeavesTheProof:
    """binding-admits Am. 9 §22.1: code that writes a record of an armed kind
    from its own code is that record's validating operation and leaves the
    proof, or the record arms nothing and nothing says so (go's NETWORK stopped
    redialling). The enforcement point arch named, as go's
    `TestEveryArmedRecordWriterBeginsItsGeneration`: every source file that
    builds a continuation record also arms one."""

    def test_every_continuation_writer_arms(self):
        import pathlib
        import re

        root = pathlib.Path(__file__).resolve().parents[2] / "packages"
        builds = re.compile(
            r'Entity\(\s*type\s*=\s*(?:CONTINUATION_TYPE|CONTINUATION_JOIN_TYPE'
            r'|"system/continuation"|"system/continuation/join"|params_type)(?=[\s,)])',
        )
        writers = []
        for path in sorted(root.rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            if builds.search(text):
                writers.append(path)
                assert "arm_continuation(" in text, (
                    f"{path.relative_to(root)} builds a continuation record and "
                    "never arms one: an advance will treat what it writes as planted"
                )
        assert {p.name for p in writers} >= {"continuation.py", "network.py"}, writers


class TestIdentityConfigPlant1:
    """IDENTITY-CONFIG-PLANT-1 (§22.3): a `peer_config` bound by tree `put`
    with no `minted_under`, and a quorum, controllers and `controller_grants`
    of the writer's choosing, mints no controller capability on an arrival —
    and anchors nothing (go `-11-b` §1.1's reading: one reader, gated)."""

    @staticmethod
    def _arrive_controller_cert(w, seed: int):
        from entity_core.protocol.auth import create_identity_entity as _ident
        from entity_handlers.identity import cert_public_path
        from tests.identity_round_helpers import bind_peer, signer
        from tests.integration.test_companion_draft18_identity import _arrive, _sig
        from tests.integration.test_identity_r80_cut_f import _controller_cert

        kp, key = signer(seed)
        bind_peer(w.ctx.pathway, kp)
        cert = _controller_cert(w.ctx, w.q, key, w.q_kp, w.q_h, bind=False)
        ch = cert.compute_hash()
        res = _arrive(
            w.ctx, {cert_public_path(ch): ch},
            [cert, _sig(w.q_kp, w.q_h, ch), _ident(w.q_kp)],
        )
        assert res["status"] == 200, res
        return key

    def test_a_planted_config_mints_and_anchors_nothing(self):
        from entity_handlers.identity import (
            PEER_CONFIG_PATH,
            PEER_CONFIG_TYPE,
            _agent_anchor,
        )
        from tests.identity_round_helpers import handler_ctx
        from tests.integration.test_identity_r80_cut_f import _Anchor

        w = _Anchor(92_000, configure_now=False)
        w.ctx.pathway.emit(
            w.tree.normalize_uri(PEER_CONFIG_PATH),
            Entity(type=PEER_CONFIG_TYPE, data={
                "trusts_quorum": w.q,
                "controller_grants": [{
                    "handlers": {"include": ["*"]},
                    "resources": {"include": ["*"]},
                    "operations": {"include": ["*"]},
                }],
            }),
            _tree_put_ep(w.ctx.pathway),
        )
        assert _agent_anchor(handler_ctx(w.ctx)) is None, (
            "a planted peer_config's trusts_quorum became this peer's agent anchor"
        )
        key = self._arrive_controller_cert(w, 92_010)
        assert w.granted_to(key) == [], (
            "a planted peer_config armed the arrival's controller-cap mint"
        )

    def test_a_config_planted_over_a_configured_one_mints_nothing(self):
        from entity_handlers.identity import PEER_CONFIG_PATH, PEER_CONFIG_TYPE
        from tests.integration.test_identity_r80_cut_f import _Anchor

        w = _Anchor(92_100)
        full = w.tree.normalize_uri(PEER_CONFIG_PATH)
        configured = w.ctx.pathway.content_store.get(w.tree.get(full))
        widened = {**configured.data, "controller_grants": [{
            "handlers": {"include": ["*"]},
            "resources": {"include": ["*"]},
            "operations": {"include": ["*"]},
        }]}
        w.ctx.pathway.emit(full, Entity(type=PEER_CONFIG_TYPE, data=widened), _tree_put_ep(w.ctx.pathway))
        key = self._arrive_controller_cert(w, 92_110)
        assert w.granted_to(key) == []

    def test_control_configure_then_the_arrival_mints(self):
        from tests.integration.test_identity_r80_cut_f import _Anchor

        w = _Anchor(92_200)
        key = self._arrive_controller_cert(w, 92_210)
        assert len(w.granted_to(key)) == 1


def test_every_peer_config_writer_arms():
    """§22.1 for IDENTITY's record: every source that builds a `peer_config`
    records configure's proof (go's gate covers its `peer_config` writers)."""
    import pathlib
    import re

    root = pathlib.Path(__file__).resolve().parents[2] / "packages"
    builds = re.compile(r'Entity\(\s*type\s*=\s*(?:PEER_CONFIG_TYPE|"system/identity/peer-config")(?=[\s,)])')
    writers = [p for p in sorted(root.rglob("*.py")) if builds.search(p.read_text(encoding="utf-8"))]
    assert [p.name for p in writers] == ["identity.py"], writers
    for path in writers:
        assert "armed_records.arm(\n        _PEER_CONFIG_ARMED_KIND" in path.read_text(encoding="utf-8"), path
