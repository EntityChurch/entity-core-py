"""T8 — a continuation's stored authority is verified, and its result
deliver_token is bounded (go ``ROUTING-2026-11-06-b`` §3, classes 3 and 4).

**Class 3** — EXTENSION-CONTINUATION §3.6 step 5, §4.2, §4.3. The stored
``dispatch_capability`` is authority wielded long after the install request
ends, so it is verified the way ``verify_request`` verifies a presented
capability — chain, every link's signature, a root this peer recognizes,
validity of every link and revocation of every link — at install (when the
target is fixed and ours) **and at every advance** (forward, join, a
fire-partial round). Before this, install ran only the §3.1a in-chain check
(*"the writer is a granter somewhere"*) and the advance handed the stored
cap's ``data`` to the local dispatcher, which runs scope alone: an installer
holding nothing but ``install`` + ``advance`` stored a self-signed ``/*/*``
cap naming itself as granter and reached a handler it holds no grant for.

**Class 4** — §3.6a (v1.27 [MUST]). The result deliver_token is minted
because a caller asked, so ``deliver_to`` is bounded by the installer's
presented capability at install (``403 scope_exceeds_authority``), read per
the X-12 frame rule (core §5.5a surface 4): what this peer mints in its own
frame, the presented capability in its granter's. The token carries
``expires_at`` no later than the dispatch window and is not minted once the
window has ended.

Every row is driven through a REAL peer's in-process dispatcher — a stub
dispatcher cannot be evidence about what the dispatcher checks — and the
oracle is the side effect: whether the target handler's write landed.
"""

from __future__ import annotations

import time

import pytest

from entity_core.capability.issuance import issuance_record_path
from entity_core.capability.revocation import write_revocation_marker
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.protocol.auth import (
    create_identity_entity,
    create_signature_entity,
)
from entity_core.protocol.delivery import DeliverySpec
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_core.utils.path import invariant_signature_path
from entity_handlers.continuation import (
    CONTINUATION_JOIN_TYPE,
    CONTINUATION_TYPE,
)
from tests.continuation_caps import bind_as_installed

HOUR_MS = 3_600_000


# ---------------------------------------------------------------------------
# Fixture construction
# ---------------------------------------------------------------------------


def _now() -> int:
    return int(time.time() * 1000)


#: Each peer this module builds, by its key's peer id, so `_cap` can write a
#: root's issuance record at its issuer (-K §5.1; go's `recordLocalRoots`).
_PEERS: dict[str, object] = {}


def _peer() -> tuple[object, Keypair]:
    kp = Keypair.generate()
    peer = PeerBuilder().with_keypair(kp).with_all_handlers().build()
    peer.content_store.put(create_identity_entity(kp))
    _PEERS[kp.peer_id] = peer
    return peer, kp


def _id_hash(kp: Keypair) -> bytes:
    return create_identity_entity(kp).compute_hash()


def _cap(
    signer: Keypair,
    *,
    grantee: bytes,
    grants: list[dict],
    parent: bytes | None = None,
    created_at: int | None = None,
    expires_at: int | None = None,
    caveats: dict | None = None,
) -> tuple[Entity, Entity]:
    """A capability signed by its granter, ``signer``."""
    data: dict = {
        "grants": grants,
        "granter": _id_hash(signer),
        "grantee": grantee,
        "created_at": created_at if created_at is not None else _now() - 1000,
    }
    if parent is not None:
        data["parent"] = parent
    if expires_at is not None:
        data["expires_at"] = expires_at
    if caveats is not None:
        data["delegation_caveats"] = caveats
    cap = Entity(type="system/capability/token", data=data)
    sig = create_signature_entity(signer, cap.compute_hash(), _id_hash(signer))
    issuer = _PEERS.get(signer.peer_id)
    if parent is None and issuer is not None:
        # -K §5.1: the operation that signs a root records it at the issuer;
        # this fixture stands in for that operation.
        tree = issuer.entity_tree
        h = cap.compute_hash()
        tree.set(tree.normalize_uri(issuance_record_path(h)), h)
    return cap, sig


def _included(*entities: Entity) -> dict[bytes, dict]:
    return {e.compute_hash(): e.to_dict() for e in entities}


def _store_and_bind(peer, signer: Keypair, cap: Entity, sig: Entity) -> bytes:
    """Put a link durably the way install would have kept it: the link and
    the signer's identity in the store, the signature at its invariant
    pointer. Used for the "stored anyway" rows, which bypass install."""
    store = peer.content_store
    cap_hash = store.put(cap)
    store.put(create_identity_entity(signer))
    sig_hash = store.put(sig)
    path = invariant_signature_path(signer.peer_id, cap_hash)
    peer.entity_tree.set(peer.entity_tree.normalize_uri(path), sig_hash)
    return cap_hash


def _tree_put_grant(host_peer_id: str, prefix: str = "data/t8/*") -> dict:
    return {
        "handlers": {"include": ["system/tree"]},
        "resources": {"include": [f"/{host_peer_id}/{prefix}"]},
        "operations": {"include": ["put"]},
    }


def _installer_cap(host: Keypair, installer: Keypair, extra: list[dict] | None = None) -> dict:
    """What the installer PRESENTS: ``install`` + ``advance`` on the
    continuation namespace and nothing else (plus ``extra``)."""
    grants = [{
        "handlers": {"include": ["system/continuation"]},
        "resources": {"include": ["system/continuation/t8/*"]},
        "operations": {"include": ["install", "advance"]},
    }] + list(extra or [])
    return {"grants": grants, "granter": _id_hash(host), "grantee": _id_hash(installer)}


def _legit_chain(host: Keypair, installer: Keypair, *, root_expires_at: int | None = None,
                 leaf_expires_at: int | None = None, leaf_grantee: bytes | None = None,
                 leaf_caveats: dict | None = None):
    """§4.2's local shape: rooted at the host, the installer in-chain as the
    leaf granter, granted to the host that will dispatch it."""
    grant = _tree_put_grant(host.peer_id)
    root, root_sig = _cap(host, grantee=_id_hash(installer), grants=[grant],
                          expires_at=root_expires_at)
    leaf, leaf_sig = _cap(installer, grantee=leaf_grantee or _id_hash(host), grants=[grant],
                          parent=root.compute_hash(), expires_at=leaf_expires_at,
                          caveats=leaf_caveats)
    return root, root_sig, leaf, leaf_sig


def _put_entity() -> dict:
    return Entity(type="app/t8", data={"v": 1}).to_dict(include_hash=True)


def _forward(cap_hash: bytes, **extra) -> dict:
    data = {
        "target": "system/tree",
        "operation": "put",
        "resource": {"targets": ["data/t8/out"]},
        "params": {"entity": _put_entity()},
        "dispatch_capability": cap_hash,
    }
    data.update(extra)
    return data


async def _install(peer, installer: Keypair, presented: dict, path: str, cont: dict,
                   included: dict, typ: str = CONTINUATION_TYPE):
    return await peer._dispatch_local_execute(
        "system/continuation", "install", {"type": typ, "data": cont},
        presented, None, None, [path],
        propagated_caller_capability=presented,
        propagated_author_identity_hash=_id_hash(installer),
        included=included,
    )


def _trigger_cap(peer) -> dict:
    """What the delivery that triggers the advance carries.

    ⚠ **It covers the onward write, deliberately.** Written when this peer's
    onward dispatch read the TRIGGER's capability at the target's §6.3 path
    check. §3.6b is built now (B-10), so the trigger no longer reaches the
    target at all, and :class:`TestTheAdvanceRunsUnderItsStoredCapability`
    drives a trigger that covers nothing. Kept covering, so these rows still
    isolate the level-1 check on the stored capability."""
    return {
        "grants": [_tree_put_grant(peer.peer_id)],
        "granter": _id_hash(peer.keypair),
        "grantee": _id_hash(peer.keypair),
    }


async def _advance(peer, presented: dict, path: str, params: dict | None = None,
                   *, trigger: dict | None = None):
    """A reactive advance (a delivery reaching the continuation): no
    ``advance`` capability is asked of the trigger, and the continuation
    dispatches under its stored one."""
    return await peer._dispatch_local_execute(
        "system/continuation", "advance", {"data": params or {}},
        presented, None, None, [path],
        propagated_caller_capability=trigger if trigger is not None else _trigger_cap(peer),
        reactive_trigger=True,
    )


def _landed(peer, path: str = "data/t8/out") -> bool:
    return peer.entity_tree.get(peer.entity_tree.normalize_uri(path)) is not None


def _bound(peer, path: str) -> bool:
    return peer.entity_tree.get(peer.entity_tree.normalize_uri(path)) is not None


def _bind_continuation(peer, path: str, data: dict, typ: str = CONTINUATION_TYPE) -> None:
    """Bound as a past install would have bound it, proof included (§20.1):
    these rows are about what an advance re-verifies, not about planting."""
    bind_as_installed(peer.emit_pathway, path, Entity(type=typ, data=data), EmitContext.bootstrap())


def _self_authored_attack(installer: Keypair, host: Keypair):
    """A root the installer signed itself, ``/*/*`` on every handler."""
    return _cap(installer, grantee=_id_hash(host), grants=[{
        "handlers": {"include": ["*"]},
        "resources": {"include": ["/*/*"]},
        "operations": {"include": ["*"]},
    }])


# ---------------------------------------------------------------------------
# Class 3 — the stored dispatch_capability is verified
# ---------------------------------------------------------------------------


class TestTheStoredDispatchCapabilityIsVerified:

    @pytest.mark.asyncio
    async def test_d_a_locally_rooted_signed_live_chain_installs_and_advances(self):
        """The positive control. Without it every refusal below would also
        hold for a fixture that never dispatched anything."""
        peer, host = _peer()
        installer = Keypair.generate()
        root, root_sig, leaf, leaf_sig = _legit_chain(host, installer)
        path = "system/continuation/t8/legit"

        res = await _install(
            peer, installer, _installer_cap(host, installer), path,
            _forward(leaf.compute_hash(), remaining_executions=3),
            _included(root, root_sig, leaf, leaf_sig, create_identity_entity(installer)),
        )
        assert res.status == 200, (res.status, res.code, res.error)

        adv = await _advance(peer, _installer_cap(host, installer), path)
        assert adv.status == 200, (adv.status, adv.code, adv.error)
        assert adv.result["data"]["dispatch_status"] == 200, adv.result
        assert _landed(peer), "the legitimate dispatch did not reach system/tree"

    @pytest.mark.asyncio
    async def test_a_a_self_authored_root_is_refused_at_install(self):
        """(a) The installer holds only install + advance, and stores a root it
        signed itself. The §3.1a in-chain check passes — it IS a granter — so
        only verification refuses it: its root is not this peer."""
        peer, host = _peer()
        installer = Keypair.generate()
        attack, attack_sig = _self_authored_attack(installer, host)
        path = "system/continuation/t8/attack"

        res = await _install(
            peer, installer, _installer_cap(host, installer), path,
            _forward(attack.compute_hash(), remaining_executions=3),
            _included(attack, attack_sig, create_identity_entity(installer)),
        )
        assert res.status == 403, (res.status, res.code, res.error)
        assert res.code == "capability_denied", res.code
        assert not _bound(peer, path), "a refused install bound the continuation"

    @pytest.mark.asyncio
    async def test_a_a_self_authored_root_stored_anyway_is_refused_at_advance(self):
        """(a) again, reached without install: the advance verifies too, so a
        continuation that got into the tree some other way still cannot wield
        a capability this peer never conferred."""
        peer, host = _peer()
        installer = Keypair.generate()
        attack, attack_sig = _self_authored_attack(installer, host)
        cap_hash = _store_and_bind(peer, installer, attack, attack_sig)
        path = "system/continuation/t8/attack-stored"
        _bind_continuation(peer, path, _forward(cap_hash, remaining_executions=3))

        adv = await _advance(peer, _installer_cap(host, installer), path)
        assert not _landed(peer), (
            "a self-authored /*/* capability reached system/tree:put — the "
            "advance wielded authority this peer never conferred"
        )
        assert adv.result["data"]["dispatch_status"] == 403, adv.result

    @pytest.mark.asyncio
    async def test_b_a_capability_revoked_after_install_refuses_the_advance(self):
        """(b) Valid at install, revoked after: the marker on ANY link — here
        the root, an ancestor of what is stored — ends it."""
        peer, host = _peer()
        installer = Keypair.generate()
        root, root_sig, leaf, leaf_sig = _legit_chain(host, installer)
        path = "system/continuation/t8/revoked"
        presented = _installer_cap(host, installer)

        res = await _install(
            peer, installer, presented, path, _forward(leaf.compute_hash()),
            _included(root, root_sig, leaf, leaf_sig, create_identity_entity(installer)),
        )
        assert res.status == 200, (res.status, res.code, res.error)
        assert (await _advance(peer, presented, path)).status == 200
        assert _landed(peer), "control: the live chain did not dispatch"
        peer.emit_pathway.delete(
            peer.entity_tree.normalize_uri("data/t8/out"), EmitContext.bootstrap(),
        )

        write_revocation_marker(
            peer.emit_pathway, root.compute_hash(), emit_ctx=EmitContext.bootstrap(),
            revoked_at=_now(),
        )
        adv = await _advance(peer, presented, path)
        assert not _landed(peer), "a revoked dispatch_capability still dispatched"
        assert adv.result["data"]["dispatch_status"] == 403, adv.result

    @pytest.mark.asyncio
    async def test_c_an_expired_ancestor_under_a_leaf_with_no_expiry_is_refused(self):
        """(c) The leaf names no end; its root ended an hour ago. Refused at
        install and, stored anyway, at advance. (This shape is also a
        widening — nil under finite, §5.6 — so the walk refuses it at the
        leaf's attenuation before it reaches the root's interval; either
        refusal is the conformant answer and neither dispatches.)"""
        peer, host = _peer()
        installer = Keypair.generate()
        past = _now() - HOUR_MS
        root, root_sig, leaf, leaf_sig = _legit_chain(host, installer, root_expires_at=past)
        # The root's interval must be non-empty or it is a different refusal.
        root = Entity(type=root.type, data={**root.data, "created_at": past - HOUR_MS})
        root_sig = create_signature_entity(host, root.compute_hash(), _id_hash(host))
        leaf = Entity(type=leaf.type, data={**leaf.data, "parent": root.compute_hash()})
        leaf_sig = create_signature_entity(installer, leaf.compute_hash(), _id_hash(installer))
        path = "system/continuation/t8/expired-ancestor"

        res = await _install(
            peer, installer, _installer_cap(host, installer), path, _forward(leaf.compute_hash()),
            _included(root, root_sig, leaf, leaf_sig, create_identity_entity(installer)),
        )
        assert res.status == 403, (res.status, res.code, res.error)
        assert res.code in ("capability_denied", "capability_expired"), res.code
        assert not _bound(peer, path)

        _store_and_bind(peer, host, root, root_sig)
        cap_hash = _store_and_bind(peer, installer, leaf, leaf_sig)
        stored_path = "system/continuation/t8/expired-ancestor-stored"
        _bind_continuation(peer, stored_path, _forward(cap_hash))
        adv = await _advance(peer, _installer_cap(host, installer), stored_path)
        assert not _landed(peer), "a chain with an expired ancestor dispatched"
        assert adv.result["data"]["dispatch_status"] == 403, adv.result

    @pytest.mark.asyncio
    async def test_c_an_expired_chain_is_capability_expired(self):
        """The validity step proper: every link ended, so the walk reaches the
        interval check and answers with its own code — a refusal the
        attenuation step cannot supply."""
        peer, host = _peer()
        installer = Keypair.generate()
        past = _now() - HOUR_MS
        root, root_sig = _cap(host, grantee=_id_hash(installer),
                              grants=[_tree_put_grant(host.peer_id)],
                              created_at=past - HOUR_MS, expires_at=past)
        leaf, leaf_sig = _cap(installer, grantee=_id_hash(host),
                              grants=[_tree_put_grant(host.peer_id)],
                              parent=root.compute_hash(),
                              created_at=past - HOUR_MS, expires_at=past)
        path = "system/continuation/t8/expired"

        res = await _install(
            peer, installer, _installer_cap(host, installer), path, _forward(leaf.compute_hash()),
            _included(root, root_sig, leaf, leaf_sig, create_identity_entity(installer)),
        )
        assert res.status == 403, (res.status, res.code, res.error)
        assert res.code == "capability_expired", res.code

        _store_and_bind(peer, host, root, root_sig)
        cap_hash = _store_and_bind(peer, installer, leaf, leaf_sig)
        stored_path = "system/continuation/t8/expired-stored"
        _bind_continuation(peer, stored_path, _forward(cap_hash))
        adv = await _advance(peer, _installer_cap(host, installer), stored_path)
        assert not _landed(peer)
        assert adv.result["data"]["dispatch_status"] == 403, adv.result

    @pytest.mark.asyncio
    async def test_the_armers_own_leaf_installs_and_advances_at_a_local_target(self):
        """Core §6.8 row 1: a dispatch_capability is *"a standing capability a
        principal armed"*. At a local target the armer's own token is that
        principal's capability, and it dispatches (arch `-25-k` §1).

        ⛔ This row asserted the opposite until 2026-11-25: py read §4.2 (iii)
        as binding a local target, and refused a leaf granted back to the
        installer. (iii) is conditioned on a remote target."""
        peer, host = _peer()
        installer = Keypair.generate()
        root, root_sig, leaf, leaf_sig = _legit_chain(
            host, installer, leaf_grantee=_id_hash(installer),
        )
        path = "system/continuation/t8/self-wielded"
        res = await _install(
            peer, installer, _installer_cap(host, installer), path, _forward(leaf.compute_hash()),
            _included(root, root_sig, leaf, leaf_sig, create_identity_entity(installer)),
        )
        assert res.status == 200, (res.status, res.code, res.error)

        adv = await _advance(peer, _installer_cap(host, installer), path)
        assert adv.status == 200, (adv.status, adv.code, adv.error)
        assert adv.result["data"]["dispatch_status"] == 200, adv.result
        assert _landed(peer), "the armer's own token did not dispatch"


class TestAThirdPartysTokenIsNeverArmed:
    """Core §6.8 row 1, arch A-25o-2: the leaf is granted to the armer, or to
    this peer BY the armer. The §3.1a in-chain check does not say that — a
    third party's token names the armer upstream whenever the armer delegated
    to it, and tokens are readable by anyone. Refused at install, at every
    target, `target_extract` included; the oracle is that nothing dispatches.

    Wire row: `continuations.dispatch_capability_third_party_grantee_never_dispatches`."""

    async def _refused(self, peer, installer: Keypair, cont: dict, included: dict) -> None:
        host = peer.keypair
        path = "system/continuation/t8/third-party"
        res = await _install(peer, installer, _installer_cap(host, installer), path, cont, included)
        assert res.status == 403, (res.status, res.code, res.error)
        assert res.code == "capability_denied", res.code
        assert not _bound(peer, path), "a refused install bound the continuation"
        assert not _landed(peer)

    def _armer_to_third_party(self, host: Keypair, installer: Keypair):
        third = Keypair.generate()
        grant = _tree_put_grant(host.peer_id)
        root, root_sig = _cap(host, grantee=_id_hash(installer), grants=[grant])
        leaf, leaf_sig = _cap(installer, grantee=_id_hash(third), grants=[grant],
                              parent=root.compute_hash())
        return leaf, _included(root, root_sig, leaf, leaf_sig,
                               create_identity_entity(installer), create_identity_entity(third))

    @pytest.mark.asyncio
    async def test_granted_by_the_armer_to_a_third_party_at_a_fixed_local_target(self):
        peer, host = _peer()
        installer = Keypair.generate()
        leaf, included = self._armer_to_third_party(host, installer)
        await self._refused(peer, installer, _forward(leaf.compute_hash()), included)

    @pytest.mark.asyncio
    async def test_granted_by_the_armer_to_a_third_party_under_target_extract(self):
        """The T8 static verify is skipped for a `target_extract`; this is not."""
        peer, host = _peer()
        installer = Keypair.generate()
        leaf, included = self._armer_to_third_party(host, installer)
        cont = _forward(leaf.compute_hash(), result_transform={"target_extract": "route.to"})
        await self._refused(peer, installer, cont, included)

    @pytest.mark.asyncio
    async def test_granted_by_the_armer_to_a_third_party_at_a_remote_target(self):
        peer, host = _peer()
        installer = Keypair.generate()
        leaf, included = self._armer_to_third_party(host, installer)
        remote = Keypair.generate().peer_id
        cont = _forward(leaf.compute_hash(), target=f"/{remote}/system/tree")
        await self._refused(peer, installer, cont, included)

    @pytest.mark.asyncio
    async def test_granted_below_the_armer_to_a_third_party(self):
        """The armer is in-chain (it granted the middle link), so §3.1a
        passes; the leaf is a delegate's, to someone else."""
        peer, host = _peer()
        installer = Keypair.generate()
        middle, third = Keypair.generate(), Keypair.generate()
        grant = _tree_put_grant(host.peer_id)
        root, root_sig = _cap(host, grantee=_id_hash(installer), grants=[grant])
        mid, mid_sig = _cap(installer, grantee=_id_hash(middle), grants=[grant],
                            parent=root.compute_hash())
        leaf, leaf_sig = _cap(middle, grantee=_id_hash(third), grants=[grant],
                              parent=mid.compute_hash())
        await self._refused(peer, installer, _forward(leaf.compute_hash()), _included(
            root, root_sig, mid, mid_sig, leaf, leaf_sig, create_identity_entity(installer),
            create_identity_entity(middle), create_identity_entity(third),
        ))

    @pytest.mark.asyncio
    async def test_granted_to_this_peer_by_a_delegate_of_the_armer(self):
        """Case 3 names THE ARMER as the leaf's granter. A leaf granted to
        this peer by someone the armer delegated to is that someone's."""
        peer, host = _peer()
        installer = Keypair.generate()
        middle = Keypair.generate()
        grant = _tree_put_grant(host.peer_id)
        root, root_sig = _cap(host, grantee=_id_hash(installer), grants=[grant])
        mid, mid_sig = _cap(installer, grantee=_id_hash(middle), grants=[grant],
                            parent=root.compute_hash())
        leaf, leaf_sig = _cap(middle, grantee=_id_hash(host), grants=[grant],
                              parent=mid.compute_hash())
        await self._refused(peer, installer, _forward(leaf.compute_hash()), _included(
            root, root_sig, mid, mid_sig, leaf, leaf_sig, create_identity_entity(installer),
            create_identity_entity(middle),
        ))


class TestTheStoredDispatchCapabilityIsVerifiedOnEveryPath:

    @pytest.mark.asyncio
    async def test_a_join_wielding_a_self_authored_root_does_not_dispatch(self):
        """The join's terminal dispatch is an advance too."""
        peer, host = _peer()
        installer = Keypair.generate()
        attack, attack_sig = _self_authored_attack(installer, host)
        cap_hash = _store_and_bind(peer, installer, attack, attack_sig)
        path = "system/continuation/t8/join-a"
        join = _forward(cap_hash)
        join.pop("params")
        # The one slot is `entity`, so the assembled params ARE a tree put.
        join.update({"expected": ["entity"], "received": {}})
        _bind_continuation(peer, path, join, CONTINUATION_JOIN_TYPE)

        adv = await _advance(peer, _installer_cap(host, installer), path,
                             {"slot": "entity", "result": _put_entity()})
        assert adv.status == 200, (adv.status, adv.code, adv.error)
        assert not _landed(peer), "a join dispatched under a self-authored root"
        assert adv.result["data"]["dispatch_status"] == 403, adv.result

    @pytest.mark.asyncio
    async def test_a_fire_partial_round_wielding_a_self_authored_root_does_not_dispatch(self):
        """A deadline-driven partial round dispatches under the same stored
        authority, so it is verified the same way."""
        peer, host = _peer()
        installer = Keypair.generate()
        attack, attack_sig = _self_authored_attack(installer, host)
        cap_hash = _store_and_bind(peer, installer, attack, attack_sig)
        path = "system/continuation/t8/join-partial"
        join = _forward(cap_hash)
        join.pop("params")
        join.update({
            "expected": ["entity", "b"], "received": {"entity": _put_entity()},
            "completion_deadline_ms": 1, "on_incomplete": "fire-partial",
            "round_id": 0, "round_started_at_ms": _now() - 60_000,
        })
        _bind_continuation(peer, path, join, CONTINUATION_JOIN_TYPE)

        await _advance(peer, _installer_cap(host, installer), path,
                       {"slot": "b", "result": {"v": 2}})
        assert not _landed(peer), "a fire-partial round dispatched under a self-authored root"


# ---------------------------------------------------------------------------
# Class 4 — the result deliver_token is bounded
# ---------------------------------------------------------------------------


class TestTheAdvanceRunsUnderItsStoredCapability:
    """B-10, CONTINUATION §3.6b: the advance's `dispatch_capability` is the
    caller capability at the target's path check, not the trigger's."""

    @pytest.mark.asyncio
    async def test_a_trigger_that_covers_nothing_does_not_stop_a_covered_advance(self):
        peer, host = _peer()
        installer = Keypair.generate()
        root, root_sig, leaf, leaf_sig = _legit_chain(host, installer)
        path = "system/continuation/t8/b10"
        res = await _install(
            peer, installer, _installer_cap(host, installer), path,
            _forward(leaf.compute_hash(), remaining_executions=3),
            _included(root, root_sig, leaf, leaf_sig, create_identity_entity(installer)),
        )
        assert res.status == 200, (res.status, res.code, res.error)

        nothing = {
            "grants": [_tree_put_grant(peer.peer_id, prefix="elsewhere/*")],
            "granter": _id_hash(peer.keypair),
            "grantee": _id_hash(peer.keypair),
        }
        adv = await _advance(peer, _installer_cap(host, installer), path, trigger=nothing)
        assert adv.status == 200, (adv.status, adv.code, adv.error)
        assert adv.result["data"]["dispatch_status"] == 200, (
            "§3.6b: the target's path check read the trigger's capability",
            adv.result,
        )
        assert _landed(peer)


def _receive_grant(resource: str) -> dict:
    return {
        "handlers": {"include": ["system/inbox"]},
        "resources": {"include": [resource]},
        "operations": {"include": ["receive"]},
    }


class TestTheResultDeliverTokenIsBounded:

    async def _install_with_deliver_to(self, deliver_uri: str, presented_extra: list[dict],
                                       *, presented_granter: Keypair | None = None,
                                       presented_caveats: dict | None = None,
                                       leaf_caveats: dict | None = None):
        peer, host = _peer()
        installer = Keypair.generate()
        root, root_sig, leaf, leaf_sig = _legit_chain(host, installer, leaf_caveats=leaf_caveats)
        presented = _installer_cap(host, installer, presented_extra)
        if presented_caveats is not None:
            presented["delegation_caveats"] = presented_caveats
        if presented_granter is not None:
            # X's leaf: its bare patterns name X's namespace, so the install
            # grant names ours absolutely or the install itself is refused.
            peer.content_store.put(create_identity_entity(presented_granter))
            presented["granter"] = _id_hash(presented_granter)
            presented["grants"][0]["resources"] = {
                "include": [f"/{host.peer_id}/system/continuation/t8/*"],
            }
        path = "system/continuation/t8/deliver"
        res = await _install(
            peer, installer, presented, path,
            _forward(leaf.compute_hash(),
                     deliver_to={"uri": deliver_uri, "operation": "receive"}),
            _included(root, root_sig, leaf, leaf_sig, create_identity_entity(installer)),
        )
        return peer, host, installer, presented, path, res

    @pytest.mark.asyncio
    async def test_a_deliver_to_beyond_the_installer_is_scope_exceeds_authority(self):
        """go's driven case: ``receive`` on its own inbox only, ``deliver_to``
        another inbox → 403, nothing installed."""
        peer, _, _, _, path, res = await self._install_with_deliver_to(
            "system/inbox/t8-other", [_receive_grant("system/inbox/t8-mine")],
        )
        assert res.status == 403, (res.status, res.code, res.error)
        assert res.code == "scope_exceeds_authority", res.code
        assert not _bound(peer, path)

    @pytest.mark.asyncio
    async def test_a_deliver_to_within_the_installer_installs(self):
        """The control for the row above."""
        peer, _, _, _, path, res = await self._install_with_deliver_to(
            "system/inbox/t8-mine", [_receive_grant("system/inbox/t8-mine")],
        )
        assert res.status == 200, (res.status, res.code, res.error)
        assert _bound(peer, path)

    @pytest.mark.asyncio
    async def test_install_caveat_1_a_denying_chain_refuses_the_install(self):
        """INSTALL-CAVEAT-1 (CONTINUATION resume §10.2, Am. 3 §11): a
        `deliver_to` on the host's inbox under a `dispatch_capability` that
        carries `{no_delegation: true}` — every advance would mint no result
        token — is `403 capability_denied`, and nothing is stored."""
        peer, _, _, _, path, res = await self._install_with_deliver_to(
            "system/inbox/t8-mine", [_receive_grant("system/inbox/t8-mine")],
            leaf_caveats={"no_delegation": True},
        )
        assert (res.status, res.code) == (403, "capability_denied"), (res.status, res.code, res.error)
        assert not _bound(peer, path)

    @pytest.mark.asyncio
    async def test_install_caveat_1_runs_before_the_installer_bound(self):
        """Am. 3 §11: the check runs before §3.6a's *Bounded by the
        installer*, so a pattern `deliver_to` under a denying chain answers
        `capability_denied`, not `scope_exceeds_authority`."""
        peer, _, _, _, path, res = await self._install_with_deliver_to(
            "system/inbox/*", [_receive_grant("system/inbox/*")],
            leaf_caveats={"no_delegation": True},
        )
        assert (res.status, res.code) == (403, "capability_denied"), (res.status, res.code)
        assert not _bound(peer, path)

    @pytest.mark.asyncio
    async def test_a_wildcard_deliver_to_is_not_one_path(self):
        """B-9, §3.6a: *"exactly one handler, one path, and one operation."*
        The installer holds `receive` on every inbox, so the bound alone
        admitted this, and the token named a pattern."""
        peer, _, _, _, path, res = await self._install_with_deliver_to(
            "system/inbox/*", [_receive_grant("system/inbox/*")],
        )
        assert res.status == 403, (res.status, res.code, res.error)
        assert res.code == "scope_exceeds_authority", res.code
        assert not _bound(peer, path)

    @pytest.mark.asyncio
    async def test_x12_arm_a_a_foreign_leaf_does_not_cover_our_inbox(self):
        """X-12 arm A: the presented leaf is X's, and its bare
        ``system/inbox/*`` names X's namespace. A ``deliver_to`` in OURS is
        not within it."""
        foreign = Keypair.generate()
        peer, host, _, _, path, res = await self._install_with_deliver_to(
            "system/inbox/t8-x", [_receive_grant("system/inbox/*")],
            presented_granter=foreign,
        )
        assert res.status == 403, (res.status, res.code, res.error)
        assert res.code == "scope_exceeds_authority", res.code
        assert not _bound(peer, path)

    @pytest.mark.asyncio
    async def test_x12_arm_b_a_foreign_leaf_covering_its_own_namespace_mints_nothing_there(self):
        """X-12 arm B's input: X's leaf covers a ``deliver_to`` in X's
        namespace — and that inbox is not this host's, so no token this host
        can mint is one X's inbox accepts. CONTINUATION resume draft Am. 1
        §9.1: ``400 missing_deliver_token``, nothing stored, *"before Bounded
        by the installer reads the caller's authority"*. Red before §9.1:
        the bound admitted it and the continuation was stored (``200``), one
        that could never deliver."""
        foreign = Keypair.generate()
        peer, host, _, _, path, res = await self._install_with_deliver_to(
            f"entity://{foreign.peer_id}/system/inbox/t8-x",
            [_receive_grant("system/inbox/*")],
            presented_granter=foreign,
        )
        assert res.status == 400, (res.status, res.code, res.error)
        assert res.code == "missing_deliver_token", res.code
        assert not _bound(peer, path)

    @pytest.mark.asyncio
    async def test_install_deliver_1_another_peers_inbox_under_authority_over_every_path(self):
        """INSTALL-DELIVER-1 (CONTINUATION resume draft Am. 1 §9.1, §9.6): an
        install of a forward continuation whose ``deliver_to`` names an inbox
        on another peer, the installer's capability covering every path:
        ``400 missing_deliver_token``, nothing stored. Control:
        :meth:`test_a_deliver_to_within_the_installer_installs`. Red before
        §9.1: ``403 scope_exceeds_authority`` from the installer bound."""
        other = Keypair.generate()
        peer, _, _, _, path, res = await self._install_with_deliver_to(
            f"entity://{other.peer_id}/system/inbox/t8-x",
            [_receive_grant("/*/*")],
        )
        assert res.status == 400, (res.status, res.code, res.error)
        assert res.code == "missing_deliver_token", res.code
        assert not _bound(peer, path)

    @pytest.mark.asyncio
    async def test_install_deliver_1_is_judged_before_the_dispatch_capability(self):
        """Judged on the request's own bytes, *"before anything is stored"*:
        a foreign ``deliver_to`` beside a ``dispatch_capability`` the request
        does not carry is still ``400 missing_deliver_token``, not ``404
        dispatch_capability_not_found``."""
        peer, host = _peer()
        installer = Keypair.generate()
        other = Keypair.generate()
        presented = _installer_cap(host, installer, [_receive_grant("/*/*")])
        path = "system/continuation/t8/deliver-uncarried"
        res = await _install(
            peer, installer, presented, path,
            _forward(b"\x00" + b"\x11" * 32,
                     deliver_to={"uri": f"entity://{other.peer_id}/system/inbox/x",
                                 "operation": "receive"}),
            {},
        )
        assert res.status == 400, (res.status, res.code, res.error)
        assert res.code == "missing_deliver_token", res.code
        assert not _bound(peer, path)

    @pytest.mark.asyncio
    async def test_the_delivery_runs_under_a_one_path_token_with_an_expiry(self):
        """At advance the delivery's authority is the minted token — one
        handler, one path, one operation, ``expires_at`` set — not the
        continuation handler's own grant."""
        peer, host, installer, presented, path, res = await self._install_with_deliver_to(
            "system/inbox/t8-mine", [_receive_grant("system/inbox/t8-mine")],
        )
        assert res.status == 200, (res.status, res.code, res.error)

        seen: list[tuple[str, dict]] = []
        orig = peer._dispatch_local_execute

        async def _spy(uri, operation, params, capability, *a, **k):
            seen.append((operation, capability))
            return await orig(uri, operation, params, capability, *a, **k)

        peer._dispatch_local_execute = _spy
        try:
            adv = await orig(
                "system/continuation", "advance", {"data": {}},
                presented, None, None, [path],
                propagated_caller_capability=_trigger_cap(peer),
                reactive_trigger=True,
            )
        finally:
            peer._dispatch_local_execute = orig
        assert adv.status == 200, (adv.status, adv.code, adv.error)
        receives = [cap for (op, cap) in seen if op == "receive"]
        assert receives, f"no delivery was dispatched: {seen}"
        token = receives[0]
        assert token.get("grants") == [{
            "handlers": {"include": ["system/inbox"]},
            "resources": {"include": [f"/{host.peer_id}/system/inbox/t8-mine"]},
            "operations": {"include": ["receive"]},
        }], token
        assert isinstance(token.get("expires_at"), int), token
        assert token["expires_at"] > _now(), token
        assert "delegation_caveats" not in token, token

    @pytest.mark.asyncio
    async def test_a_deliver_to_under_an_installer_leaf_forbidding_a_child_is_capability_denied(
        self,
    ):
        """Core `-N` rule 4, ahead of rule 1: §3.6a's *Bounded by the
        installer* is rules 1–4 (`-N` Am. 1 §10.5, §10.7), and the token
        would stand as a child of the installer's presented leaf, which
        carries `no_delegation` — `403 capability_denied`, nothing stored.
        Control: :meth:`test_a_deliver_to_within_the_installer_installs`.
        Red before: installed (`200`)."""
        peer, _, _, _, path, res = await self._install_with_deliver_to(
            "system/inbox/t8-mine", [_receive_grant("system/inbox/t8-mine")],
            presented_caveats={"no_delegation": True},
        )
        assert res.status == 403, (res.status, res.code, res.error)
        assert res.code == "capability_denied", res.code
        assert not _bound(peer, path)

    @pytest.mark.asyncio
    async def test_at_an_advance_the_token_is_a_child_of_the_dispatch_capability(self):
        """go's reading (e) of `-N` rule 4 at an advance (go `-10-b` §3 item
        2): the installer's presented capability is not kept, so the mint is
        judged under the continuation's `dispatch_capability` — §3.6b's
        *"caller capability of the advance context"* — and the token carries
        the `max_delegation_depth` that remains below it. Red before: the
        token carried no `delegation_caveats`."""
        peer, host, installer, presented, path, res = await self._install_with_deliver_to(
            "system/inbox/t8-mine", [_receive_grant("system/inbox/t8-mine")],
            leaf_caveats={"max_delegation_depth": 2, "max_delegation_ttl": 60_000},
        )
        assert res.status == 200, (res.status, res.code, res.error)

        seen: list[tuple[str, dict]] = []
        orig = peer._dispatch_local_execute

        async def _spy(uri, operation, params, capability, *a, **k):
            seen.append((operation, capability))
            return await orig(uri, operation, params, capability, *a, **k)

        peer._dispatch_local_execute = _spy
        try:
            adv = await orig(
                "system/continuation", "advance", {"data": {}},
                presented, None, None, [path],
                propagated_caller_capability=_trigger_cap(peer),
                reactive_trigger=True,
            )
        finally:
            peer._dispatch_local_execute = orig
        assert adv.status == 200, (adv.status, adv.code, adv.error)
        receives = [cap for (op, cap) in seen if op == "receive"]
        assert receives, f"no delivery was dispatched: {seen}"
        token = receives[0]
        assert token.get("delegation_caveats") == {"max_delegation_depth": 1}, token
        assert token["expires_at"] <= token["created_at"] + 60_000, token


class TestTheMintStopsAtTheWindow:
    """§3.6a ``expires_at <= the continuation's own dispatch window``, and
    §4.3: the dispatch_capability's TTL is that window."""

    def _ctx(self) -> tuple[HandlerContext, Keypair]:
        peer, host = _peer()
        return HandlerContext(
            local_peer_id=peer.peer_id, remote_peer_id=peer.peer_id,
            handler_grant={}, caller_capability={}, emit_pathway=peer.emit_pathway,
            keypair=host, handler_pattern_for=lambda p: "system/inbox",
        ), host

    def test_the_token_ends_with_the_window(self):
        ctx, host = self._ctx()
        end = _now() + 30_000
        window, _ = _cap(host, grantee=_id_hash(host), grants=[], expires_at=end)
        from entity_handlers.continuation import _mint_result_deliver_token

        token = _mint_result_deliver_token(
            ctx, DeliverySpec(uri="system/inbox/w", operation="receive"), window,
        )
        assert token is not None
        assert token.data["expires_at"] <= end
        assert token.data["grantee"] == _id_hash(host)

    def test_no_token_is_minted_after_the_window_ends(self):
        ctx, host = self._ctx()
        past = _now() - 5_000
        window, _ = _cap(host, grantee=_id_hash(host), grants=[],
                         created_at=past - 5_000, expires_at=past)
        from entity_handlers.continuation import _mint_result_deliver_token

        assert _mint_result_deliver_token(
            ctx, DeliverySpec(uri="system/inbox/w", operation="receive"), window,
        ) is None

    def test_an_unbounded_window_still_mints_a_bounded_token(self):
        ctx, host = self._ctx()
        window, _ = _cap(host, grantee=_id_hash(host), grants=[])
        from entity_handlers.continuation import _mint_result_deliver_token

        token = _mint_result_deliver_token(
            ctx, DeliverySpec(uri="system/inbox/w", operation="receive"), window,
        )
        assert token is not None
        assert isinstance(token.data.get("expires_at"), int)


class TestOneHoldContinuousAcrossTheBind:
    """B-8, E-14 (arch `ROUTING-2026-11-07-b-…` §2 Q3): the install's
    retention holds the chain until its bind commits, the bound continuation
    holds it from then, and the bound hold ends on ANY removal or replacement
    of the binding.

    ⛔ **A plain removal released nothing here.** Only exhaustion (either reap)
    called the release, so a continuation unbound by `tree:put` left its
    chain held for the peer's lifetime.
    """

    async def _installed(self, name: str, **extra):
        peer, host = _peer()
        installer = Keypair.generate()
        root, root_sig, leaf, leaf_sig = _legit_chain(host, installer)
        path = f"system/continuation/t8/{name}"
        res = await _install(
            peer, installer, _installer_cap(host, installer), path,
            _forward(leaf.compute_hash(), remaining_executions=3, **extra),
            _included(root, root_sig, leaf, leaf_sig, create_identity_entity(installer)),
        )
        assert res.status == 200, (res.status, res.code, res.error)
        return peer, host, installer, path, root, leaf

    @pytest.mark.asyncio
    async def test_the_chain_is_held_and_its_signatures_kept_after_install(self):
        peer, _h, installer, _p, root, leaf = await self._installed("b8-held")
        assert peer.emit_pathway.is_held(root.compute_hash())
        assert peer.emit_pathway.is_held(leaf.compute_hash())
        # The pre-bind hold is what let keep store the installer's signature.
        sig_at = invariant_signature_path(installer.peer_id, leaf.compute_hash())
        assert _bound(peer, sig_at), "the chain signature was not kept"

    @pytest.mark.asyncio
    async def test_a_plain_removal_releases_the_chain(self):
        peer, _h, _i, path, root, leaf = await self._installed("b8-removed")
        peer.emit_pathway.delete(path, EmitContext.bootstrap())
        assert not peer.emit_pathway.is_held(leaf.compute_hash())
        # ⚠ **-K: the root stays held, by its issuance record and nothing
        # else.** The record binds the token itself (-K §3.2), and a bound
        # entity is held (§6.2), so the continuation's release no longer
        # releases a root this peer issued. Routed: -K gives a record no end
        # but a MAY, so issued roots accumulate without a drop policy.
        root_hash = root.compute_hash()
        tree = peer.entity_tree
        assert tree.paths_for_hash(root_hash) == [
            tree.normalize_uri(issuance_record_path(root_hash)),
        ]
        assert not peer.emit_pathway.retentions.is_retained(root_hash)

    @pytest.mark.asyncio
    async def test_a_replacement_by_another_entity_releases_the_chain(self):
        peer, _h, _i, path, _root, leaf = await self._installed("b8-replaced")
        peer.emit_pathway.emit(
            path, Entity(type="app/not-a-continuation", data={"v": 1}),
            EmitContext.bootstrap(),
        )
        assert not peer.emit_pathway.is_held(leaf.compute_hash())

    @pytest.mark.asyncio
    async def test_a_state_only_rebinding_keeps_the_chain_held(self):
        """The guide: a rebinding that changes only state releases nothing —
        an advance decrements `remaining_executions` and rebinds."""
        peer, host, installer, path, root, leaf = await self._installed("b8-state")
        adv = await _advance(peer, _installer_cap(host, installer), path)
        assert adv.status == 200, (adv.status, adv.code, adv.error)
        assert _bound(peer, path), "the advance should leave 2 executions"
        assert peer.emit_pathway.is_held(leaf.compute_hash())
        assert peer.emit_pathway.is_held(root.compute_hash())


class TestACrossPeerDispatchCarriesItsDelivery:
    """B-9 on the wire, CONTINUATION §3.6 step 4 + §3.6a *Transport*: a
    cross-peer dispatch carries `deliver_to` and a `deliver_token` granted to
    the servicing peer, its chain in `included`, and the servicing peer
    delivers.

    ⛔ **go's gate found this one; no row here could.** This seat delivered
    the result itself after the reply, so the dispatched EXECUTE carried no
    `deliver_to` at all (`continuations.deliver_token_names_one_handler_path_
    operation`: *"P never dispatched the continuation's EXECUTE with
    deliver_to"*). The row captures what the host hands the wire.
    """

    @pytest.mark.asyncio
    async def test_the_dispatched_execute_carries_a_token_for_the_servicing_peer(
        self, monkeypatch,
    ):
        from entity_core.handlers.context import ExecuteResult
        from entity_core.protocol.signature_binding import signed_by

        peer, host = _peer()
        installer = Keypair.generate()
        servicing = Keypair.generate()
        peer.content_store.put(create_identity_entity(servicing))
        echo = {
            "handlers": {"include": ["system/tree"]},
            "resources": {"include": [f"/{servicing.peer_id}/data/*"]},
            "operations": {"include": ["get"]},
        }
        # §4.2 case 3: rooted at the target peer, granted on to the host.
        root, root_sig = _cap(servicing, grantee=_id_hash(installer), grants=[echo])
        leaf, leaf_sig = _cap(installer, grantee=_id_hash(host), grants=[echo],
                              parent=root.compute_hash())
        inbox = "system/inbox/t8-b9-wire"
        path = "system/continuation/t8/b9-wire"
        res = await _install(
            peer, installer,
            _installer_cap(host, installer, [_receive_grant(inbox)]), path,
            {
                "target": f"entity://{servicing.peer_id}/system/tree",
                "operation": "get",
                "resource": {"targets": [f"/{servicing.peer_id}/data/x"]},
                "dispatch_capability": leaf.compute_hash(),
                "deliver_to": {"uri": inbox, "operation": "receive"},
                "remaining_executions": 1,
            },
            _included(root, root_sig, leaf, leaf_sig,
                      create_identity_entity(installer),
                      create_identity_entity(servicing)),
        )
        assert res.status == 200, (res.status, res.code, res.error)

        sent: dict = {}

        async def _capture(uri, operation, params, resource_targets=None, **kw):
            sent.update(kw, uri=uri)
            return ExecuteResult(status=202, result={"type": "system/protocol/status", "data": {}})

        monkeypatch.setattr(peer, "_remote_execute", _capture)
        adv = await _advance(peer, _installer_cap(host, installer), path)
        assert adv.status == 200, (adv.status, adv.code, adv.error)

        delivery = sent.get("result_delivery")
        assert delivery is not None, "the cross-peer EXECUTE carried no deliver_to"
        assert delivery["deliver_to"]["uri"] == inbox
        token = delivery["token"]
        grants = token["data"]["grants"]
        assert len(grants) == 1
        assert grants[0]["handlers"]["include"] == ["system/inbox"]
        assert grants[0]["resources"]["include"] == [f"/{host.peer_id}/{inbox}"]
        assert grants[0]["operations"]["include"] == ["receive"]
        assert token["data"]["granter"] == _id_hash(host)
        assert token["data"]["grantee"] == _id_hash(servicing), (
            "§3.6a: the grantee is the servicing peer, the delivery's author"
        )
        sigs = [e for e in delivery["chain"] if e["type"] == "system/signature"]
        assert len(sigs) == 1
        host_identity = create_identity_entity(host)
        assert signed_by(
            Entity.from_dict(token).compute_hash(), _id_hash(host),
            lambda h: host_identity.data if h == _id_hash(host) else None,
            included={Entity.from_dict(sigs[0]).compute_hash(): sigs[0]},
        ), "the host's signature over the token does not verify"
        assert not _bound(peer, inbox), "the host delivered as well (double delivery)"
