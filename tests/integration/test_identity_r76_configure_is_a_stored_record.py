"""Repair set §7.6 — a configure at a caller's request is a stored record, and
the controller cap is minted from it (B-7, track T8).

arch `ROUTING-2026-11-07-b-entity-core-go-cut-a-s-build-is-closed-the-fold-waits-on-your-four-checks-the-four-questions-are-ruled-and-cut-b-starts-at-all-three-seats`
§2 Q1, ruling `SA-PY-119`:

1. `peer_config` carries `minted_under` and `expires_at` ≤ the caller's;
2. the controller cap carries **no `parent`, no `minted_under`**, `expires_at`
   ≤ the record's;
3. **every** mint that reads `peer_config`, §6.3's arrival mint included,
   refuses on a dead record.

⛔ **Rule 3's second road was live here.** `_apply_acceptance` re-minted caps
from the persisted `controller_grants` as the peer's own act, so a caller whose
token had been revoked still had controller caps issued on its configure.

Row names follow go's PASS 7 rows
(`identity_r76_*`) so a cross-seat report lines up.
"""

from __future__ import annotations

import asyncio
import time

from entity_core.capability.revocation import write_revocation_marker
from entity_core.handlers.context import DispatchOrigin
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_handlers.attestation import make_attestation
from entity_handlers.identity import (
    FUNCTION_CONTROLLER,
    KIND_IDENTITY_CERT,
    MODE_PUBLIC,
    PEER_CONFIG_PATH,
    cert_public_path,
    identity_handler,
)
from entity_handlers.quorum import quorum_entity_path
from tests.identity_round_helpers import (
    bind_peer,
    cert,
    handler_ctx,
    make_ctx,
    process,
    quorum,
    signer,
)

_GRANT = {
    "handlers": {"include": ["system/tree"]},
    "operations": {"include": ["get"]},
    "resources": {"include": ["app/*"]},
}


def _now() -> int:
    return int(time.time() * 1000)


def _caller_token(ctx, *, expires_at: int | None) -> Entity:
    me = create_identity_entity(ctx.keypair)
    ctx.pathway.content_store.put(me)
    data = {
        "grants": [_GRANT],
        "granter": me.compute_hash(),
        "grantee": me.compute_hash(),
        "created_at": _now(),
    }
    if expires_at is not None:
        data["expires_at"] = expires_at
    token = Entity(type="system/capability/token", data=data)
    ctx.pathway.content_store.put(token)
    return token


def _controller(ctx, q, q_kp, q_h, seed):
    ctrl_kp, ctrl_h = signer(seed)
    bind_peer(ctx.pathway, ctrl_kp)
    probe = make_attestation(
        attesting=q, attested=ctrl_h,
        properties={"kind": KIND_IDENTITY_CERT,
                    "function": FUNCTION_CONTROLLER, "mode": MODE_PUBLIC},
    )
    att = cert(
        ctx.pathway, attesting=q, attested=ctrl_h,
        function=FUNCTION_CONTROLLER, mode=MODE_PUBLIC,
        path=cert_public_path(probe.compute_hash()),
        signers=[(q_kp, q_h)],
    )
    return att, ctrl_h


def _world(seed: int):
    ctx = make_ctx()
    q_kp, q_h = signer(seed)
    bind_peer(ctx.pathway, q_kp)
    q = quorum(ctx.pathway, [q_h], 1, salt=seed)
    first, first_h = _controller(ctx, q, q_kp, q_h, seed + 1)
    return ctx, q, (q_kp, q_h), first_h


def _configure(
    ctx, q, token: Entity | None, *, grants=None, quorum_id=None,
    origin: DispatchOrigin = DispatchOrigin.PEER, presented=None,
):
    hc = handler_ctx(ctx)
    hc.origin = origin
    if presented is not None:
        hc.caller_capability = presented
    elif token is None:
        hc.caller_capability = {}
    else:
        hc.caller_capability = token.data
        hc.caller_capability_hash = token.compute_hash()
        hc.caller_capability_granter_peer_id = ctx.keypair.peer_id
    return asyncio.run(identity_handler(
        "system/identity", "configure",
        {"data": {
            "trusts_quorum": quorum_id if quorum_id is not None else q,
            "controller_grants": grants if grants is not None else [_GRANT],
        }},
        hc,
    ))


def _bound(ctx, path: str) -> Entity | None:
    h = ctx.pathway.entity_tree.get(ctx.pathway.entity_tree.normalize_uri(path))
    return None if h is None else ctx.pathway.content_store.get(h)


def _cap(ctx, ctrl_h: bytes) -> Entity | None:
    return _bound(
        ctx,
        f"system/capability/grants/identity/peer-to-controller/{ctrl_h.hex()}",
    )


class TestTheRecordCarriesTheCallersLink:
    def test_the_record_names_the_callers_token_and_its_expiry(self):
        ctx, q, _qs, _first = _world(76_100)
        token = _caller_token(ctx, expires_at=_now() + 3_600_000)
        assert _configure(ctx, q, token)["status"] == 200
        record = _bound(ctx, PEER_CONFIG_PATH)
        assert record is not None
        assert record.data.get("minted_under") == token.compute_hash()
        assert record.data.get("expires_at") == token.data["expires_at"]

    def test_the_peers_own_act_records_neither(self):
        ctx, q, _qs, _first = _world(76_110)
        assert _configure(ctx, q, None)["status"] == 200
        record = _bound(ctx, PEER_CONFIG_PATH)
        assert "minted_under" not in record.data
        assert "expires_at" not in record.data

    def test_no_capability_not_marked_the_peers_own_mints_nothing(self):
        """Core -C Amendment 1: absent alone is not the peer's own act. ⛔
        `_presented_capability` read it as one and minted the controller caps
        UNBOUNDED (``ROUTING-2026-11-23-a-…`` §1.1)."""
        ctx, q, _qs, first = _world(76_111)
        result = _configure(ctx, q, None, origin=DispatchOrigin.REQUEST)
        assert result["status"] == 403, result
        assert result["result"]["data"]["code"] == "capability_denied"
        assert _bound(ctx, PEER_CONFIG_PATH) is None
        assert _cap(ctx, first) is None

    def test_a_present_capability_that_does_not_decode_mints_nothing(self):
        """*"One that does not decode … is never read as absent"* — even on a
        dispatch marked the peer's own: a presented value is a caller's."""
        ctx, q, _qs, first = _world(76_112)
        result = _configure(ctx, q, None, presented={"grants": "x"})
        assert result["status"] == 403, result
        assert result["result"]["data"]["code"] == "capability_denied"
        assert _bound(ctx, PEER_CONFIG_PATH) is None
        assert _cap(ctx, first) is None

    def test_a_token_that_has_already_expired_writes_no_record(self):
        ctx, q, _qs, first = _world(76_120)
        token = _caller_token(ctx, expires_at=_now() - 1)
        result = _configure(ctx, q, token)
        assert result["status"] == 403, result
        assert result["result"]["data"]["code"] == "capability_expired"
        assert _bound(ctx, PEER_CONFIG_PATH) is None
        assert _cap(ctx, first) is None


class TestTheControllerCapIsThisPeersGrant:
    def test_the_controller_cap_carries_no_parent_and_no_minted_under(self):
        ctx, q, _qs, first = _world(76_200)
        token = _caller_token(ctx, expires_at=_now() + 3_600_000)
        assert _configure(ctx, q, token)["status"] == 200
        cap = _cap(ctx, first)
        assert cap is not None
        assert "parent" not in cap.data
        assert "minted_under" not in cap.data

    def test_the_controller_cap_expires_no_later_than_the_caller(self):
        ctx, q, _qs, first = _world(76_210)
        token = _caller_token(ctx, expires_at=_now() + 3_600_000)
        assert _configure(ctx, q, token)["status"] == 200
        cap = _cap(ctx, first)
        assert cap.data.get("expires_at") is not None
        assert cap.data["expires_at"] <= token.data["expires_at"]


class TestADeadRecordMintsNothing:
    def test_a_revoked_callers_record_mints_nothing_on_arrival(self):
        ctx, q, (q_kp, q_h), _first = _world(76_300)
        token = _caller_token(ctx, expires_at=_now() + 3_600_000)
        assert _configure(ctx, q, token)["status"] == 200
        write_revocation_marker(
            ctx.pathway, token.compute_hash(),
            emit_ctx=EmitContext.bootstrap(), revoked_at=_now(),
        )
        late, late_h = _controller(ctx, q, q_kp, q_h, 76_302)
        process(ctx, late)
        assert _cap(ctx, late_h) is None, (
            "§7.6 rule 3: the caller's token is revoked, so the record it "
            "configured mints nothing at an arrival"
        )

    def test_control_a_live_record_does_mint_on_arrival(self):
        """Without this the row above could pass because arrival mints nothing
        at all."""
        ctx, q, (q_kp, q_h), _first = _world(76_310)
        token = _caller_token(ctx, expires_at=_now() + 3_600_000)
        assert _configure(ctx, q, token)["status"] == 200
        late, late_h = _controller(ctx, q, q_kp, q_h, 76_312)
        process(ctx, late)
        cap = _cap(ctx, late_h)
        assert cap is not None
        assert cap.data.get("expires_at") == token.data["expires_at"]


class TestTheOrderIsPhaseThrees:
    def test_beyond_authority_naming_a_missing_quorum_is_404(self):
        """§6.0a puts the bound at phase 3, after the quorum lookup."""
        ctx, _q, _qs, _first = _world(76_400)
        token = _caller_token(ctx, expires_at=_now() + 3_600_000)
        wide = {**_GRANT, "resources": {"include": ["/*/*"]}}
        result = _configure(
            ctx, None, token, grants=[wide], quorum_id=b"\x00" + b"\x7f" * 32,
        )
        assert result["status"] == 404, result
        assert result["result"]["data"]["code"] == "quorum_not_found"


class TestCreateQuorumWritesNoPeerConfig:
    """Repair set §7.8 `[MUST]` (cut D item D-2): *"`create_quorum` on a peer
    with no `peer_config` binds the quorum and leaves
    `system/identity/peer-config` unbound, whatever the caller holds. On a
    peer with a `peer_config`, the record is unchanged."*

    ⛔ **This seat seeded `trusts_quorum` on a fresh peer, with no check of the
    caller's access to the record** — and before cut B it copied a caller's
    `controller_grants` too. go's row is
    `convergence.identity_r78_create_quorum_writes_no_peer_config`.
    """

    def _create_quorum(self, ctx, salt):
        f_kp, f_h = signer(salt)
        bind_peer(ctx.pathway, f_kp)
        signers, threshold = [f_h], 1
        probe = Entity(type="system/quorum", data={
            "signers": signers, "threshold": threshold,
        })
        hc = handler_ctx(ctx)
        hc.resource_targets = [quorum_entity_path(probe.compute_hash())]
        result = asyncio.run(identity_handler(
            "system/identity", "create_quorum",
            {"data": {
                "signers": signers, "threshold": threshold,
                "controller_grants": [{**_GRANT, "resources": {"include": ["/*/*"]}}],
            }},
            hc,
        ))
        assert result["status"] == 200, result
        q = result["result"]["data"]["quorum_id"]
        assert ctx.pathway.entity_tree.get(
            ctx.pathway.entity_tree.normalize_uri(quorum_entity_path(q)),
        ) is not None, "the control: the quorum is bound"
        return q

    def test_a_fresh_peer_keeps_no_peer_config(self):
        ctx = make_ctx()
        self._create_quorum(ctx, 76_500)
        assert _bound(ctx, PEER_CONFIG_PATH) is None, (
            "create_quorum wrote peer_config; the trust anchor has one "
            "writer, configure (§7.8)"
        )

    def test_an_existing_record_is_unchanged(self):
        ctx, q, _qs, _first = _world(76_520)
        assert _configure(ctx, q, None)["status"] == 200
        path = ctx.pathway.entity_tree.normalize_uri(PEER_CONFIG_PATH)
        before = ctx.pathway.entity_tree.get(path)
        assert before is not None
        self._create_quorum(ctx, 76_530)
        assert ctx.pathway.entity_tree.get(path) == before


class TestAWireCallersTokenIsKept:
    """The shape go's wire row drives and the rows above do not: the caller's
    token reaches the handler in the request's `included` only, never in the
    store. §7.6 rule 3 reads `minted_under` from durable state, so `configure`
    has to keep the chain itself.

    ⛔ **Every row above put the token in the store**, and go's control arm
    (`convergence.identity_r76_a_revoked_callers_record_mints_nothing_on_arrival`)
    was the first thing to configure the way a wire caller does: the record's
    link resolved to nothing, and no arrival minted a cap for a live caller.
    """

    def _configure_over_the_wire(self, ctx, q):
        me = create_identity_entity(ctx.keypair)
        token = Entity(type="system/capability/token", data={
            "grants": [_GRANT],
            "granter": me.compute_hash(),
            "grantee": me.compute_hash(),
            "created_at": _now(),
            "expires_at": _now() + 3_600_000,
        })
        sig = create_signature_entity(ctx.keypair, token.compute_hash(), me.compute_hash())
        hc = handler_ctx(ctx)
        hc.caller_capability = token.data
        hc.caller_capability_hash = token.compute_hash()
        hc.caller_capability_granter_peer_id = ctx.keypair.peer_id
        hc.included = {
            e.compute_hash(): e.to_dict(include_hash=True) for e in (token, sig, me)
        }
        assert ctx.pathway.content_store.get(token.compute_hash()) is None
        result = asyncio.run(identity_handler(
            "system/identity", "configure",
            {"data": {"trusts_quorum": q, "controller_grants": [_GRANT]}},
            hc,
        ))
        assert result["status"] == 200, result
        return token

    def test_a_live_wire_callers_record_mints_on_arrival(self):
        ctx, q, (q_kp, q_h), _first = _world(76_600)
        token = self._configure_over_the_wire(ctx, q)
        late, late_h = _controller(ctx, q, q_kp, q_h, 76_602)
        process(ctx, late)
        cap = _cap(ctx, late_h)
        assert cap is not None, "the record's link did not resolve after the request"
        assert cap.data.get("expires_at") == token.data["expires_at"]

    def test_a_revoked_wire_callers_record_mints_nothing(self):
        ctx, q, (q_kp, q_h), _first = _world(76_610)
        token = self._configure_over_the_wire(ctx, q)
        write_revocation_marker(
            ctx.pathway, token.compute_hash(),
            emit_ctx=EmitContext.bootstrap(), revoked_at=_now(),
        )
        late, late_h = _controller(ctx, q, q_kp, q_h, 76_612)
        process(ctx, late)
        assert _cap(ctx, late_h) is None


class TestARefusedConfigureWritesNothing:
    """go's `authz_mint_foreign_granter_subset_identity_configure` reported
    *"the refused configure rewrote peer_config"*. It snapshots the record
    BEFORE its own `create_quorum`, and §6.0's `create_quorum` then
    *"additionally wrote `peer-config.trusts_quorum`"* when none existed (struck
    by repair set §7.8). This row is our half: the refusal itself writes
    nothing."""

    def test_a_beyond_authority_configure_leaves_the_record_byte_identical(self):
        ctx, q, _qs, first = _world(76_700)
        assert _configure(ctx, q, None)["status"] == 200
        before = ctx.pathway.entity_tree.get(
            ctx.pathway.entity_tree.normalize_uri(PEER_CONFIG_PATH),
        )
        token = _caller_token(ctx, expires_at=_now() + 3_600_000)
        wide = {**_GRANT, "resources": {"include": ["/*/*"]}}
        result = _configure(ctx, q, token, grants=[wide])
        assert result["status"] == 403, result
        assert result["result"]["data"]["code"] == "scope_exceeds_authority"
        after = ctx.pathway.entity_tree.get(
            ctx.pathway.entity_tree.normalize_uri(PEER_CONFIG_PATH),
        )
        assert after == before


class TestRevokingTheRecordsLinkRevokesItsControllerCaps:
    """Repair set §7.6 item 4, ruled 2026-11-09 `[MUST]` (cut D item D-4):
    *"when `peer_config`'s `minted_under` is revoked, the controller caps
    minted from that record are revoked with it."* go's wire row is
    `convergence.identity_r76_revoking_the_callers_token_revokes_the_controller_caps_minted_from_its_record`.

    ⛔ **Nothing did this here**: revocation stopped every later mint (rule 3)
    and a cap already issued lasted to its own `expires_at` — which, for a
    caller with none, is forever.

    The hook is :class:`IdentityExtension`'s, so each row installs it the
    way `with_identity_handler()` does; the marker is written the way
    `system/capability:revoke` writes one.
    """

    def _world(self, seed):
        from entity_core.peer.extensions import ExtensionContext
        from entity_handlers.identity import IdentityExtension

        ctx, q, qs, first = _world(seed)
        ext = IdentityExtension()
        ext.initialize(ExtensionContext(
            keypair=ctx.keypair, emit_pathway=ctx.pathway,
        ))
        return ctx, q, qs, first

    def _revoke(self, ctx, token):
        write_revocation_marker(
            ctx.pathway, token.compute_hash(),
            emit_ctx=EmitContext.bootstrap(), revoked_at=_now(),
        )

    def _revoked(self, ctx, cap) -> bool:
        from entity_core.capability.revocation import marker_exists

        return marker_exists(ctx.pathway.entity_tree, cap.compute_hash())

    def test_a_no_expiry_callers_caps_are_revoked_with_its_token(self):
        ctx, q, _qs, first = self._world(76_800)
        token = _caller_token(ctx, expires_at=None)
        assert _configure(ctx, q, token)["status"] == 200
        cap = _cap(ctx, first)
        assert cap is not None and "expires_at" not in cap.data
        assert not self._revoked(ctx, cap), "the control: live before"
        self._revoke(ctx, token)
        assert self._revoked(ctx, cap), (
            "the caller's token is revoked and the cap minted from its record "
            "carries no expiry: nothing else will ever end it"
        )

    def test_a_marker_for_another_token_revokes_nothing(self):
        ctx, q, _qs, first = self._world(76_810)
        token = _caller_token(ctx, expires_at=None)
        assert _configure(ctx, q, token)["status"] == 200
        other = _caller_token(ctx, expires_at=_now() + 3_600_000)
        assert other.compute_hash() != token.compute_hash()
        self._revoke(ctx, other)
        assert not self._revoked(ctx, _cap(ctx, first))

    def test_a_peer_own_record_is_never_cascaded(self):
        ctx, q, _qs, first = self._world(76_820)
        assert _configure(ctx, q, None)["status"] == 200
        token = _caller_token(ctx, expires_at=None)
        self._revoke(ctx, token)
        assert not self._revoked(ctx, _cap(ctx, first))

    def test_a_cap_the_record_did_not_mint_is_left_alone(self):
        ctx, q, (q_kp, q_h), first = self._world(76_830)
        token = _caller_token(ctx, expires_at=None)
        assert _configure(ctx, q, token)["status"] == 200
        mine = _cap(ctx, first)
        # A second slot holding a cap this peer granted with other grants.
        from entity_handlers.identity import _issue_local_peer_to_controller_cap

        _late, late_h = _controller(ctx, q, q_kp, q_h, 76_832)
        other_grant = {**_GRANT, "operations": {"include": ["put"]}}
        assert other_grant != _GRANT
        _issue_local_peer_to_controller_cap(
            handler_ctx(ctx), late_h, [other_grant],
        )
        foreign = _cap(ctx, late_h)
        self._revoke(ctx, token)
        assert self._revoked(ctx, mine)
        assert not self._revoked(ctx, foreign)


class TestARecordBornDeadOverABoundRecord:
    """go's second arm of `TestARecordBornDeadIsCapabilityExpired`: with a
    record bound, the dead configure leaves it byte-identical."""

    def test_the_bound_record_is_unchanged(self):
        ctx, q, _qs, _first = _world(76_900)
        assert _configure(ctx, q, None)["status"] == 200
        path = ctx.pathway.entity_tree.normalize_uri(PEER_CONFIG_PATH)
        before = ctx.pathway.entity_tree.get(path)
        token = _caller_token(ctx, expires_at=_now() - 1)
        result = _configure(ctx, q, token)
        assert result["status"] == 403, result
        assert result["result"]["data"]["code"] == "capability_expired"
        assert ctx.pathway.entity_tree.get(path) == before
