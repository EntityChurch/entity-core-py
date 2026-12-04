"""Repair set §7.9 — a controller cap is ended by what it was minted under, and
the peer can name every one it granted (cut E item E-2, track T8).

go `ROUTING-2026-11-09-g-entity-core-rust-entity-core-py-cut-d-is-closed-cut-e-is-the-last-identity-cut-and-two-records-in-one-millisecond-mint-one-cap`
§2, §3:

1. the peer names every controller cap it granted and has not marked, with
   its grantee and the link it was minted under;
2. **both** cascades — §6.4's by grantee, §7.6 item 4's by link — read that,
   never the slots alone, and item 4's runs to a fixed point;
3. replacing `peer_config` revokes nothing by itself;
4. `created_at` is the mint time, and a mint that would reproduce a cap this
   peer marked — or one indexed under **another** link (go's §3, asked of
   arch) — takes a later one.

⛔ **The escape was py's own measurement** (`A-PY-09a-1`): both cascades walked
`peer-to-controller/*`, and a later configure binds over the earlier cap
without revoking it, so the earlier cap was reachable by neither.

Row names follow go's PASS 7 rows (`identity_r79_*`) so a cross-seat report
lines up. Every row that compares two caps freezes the clock, because
**two configures in one millisecond is the case the rule has to survive** and
a row that relies on the wall clock moving passes by timing.
"""

from __future__ import annotations

import asyncio
import time

import pytest

from entity_core.capability.revocation import marker_exists, write_revocation_marker
from entity_core.peer.extensions import ExtensionContext
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_handlers.attestation import make_attestation
from entity_handlers.identity import (
    FUNCTION_CONTROLLER,
    GRANTED_CONTROLLER_CAPS_PREFIX,
    KIND_IDENTITY_CERT,
    KIND_RETIREMENT,
    MODE_PUBLIC,
    IdentityExtension,
    cert_public_path,
    identity_handler,
)
from tests.identity_round_helpers import (
    bind_peer,
    cert,
    handler_ctx,
    lifecycle,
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
_CONFIGURE = {
    "handlers": {"include": ["system/identity"]},
    "operations": {"include": ["configure"]},
    "resources": {"include": ["*"]},
}


def _now() -> int:
    return int(time.time() * 1000)


@pytest.fixture
def one_millisecond(monkeypatch):
    """Every mint in the row lands in the same millisecond."""
    frozen = time.time()
    monkeypatch.setattr(time, "time", lambda: frozen)


class _World:
    def __init__(self, seed: int) -> None:
        self.ctx = make_ctx()
        self.q_kp, self.q_h = signer(seed)
        bind_peer(self.ctx.pathway, self.q_kp)
        self.q = quorum(self.ctx.pathway, [self.q_h], 1, salt=seed)
        c_kp, self.c = signer(seed + 1)
        bind_peer(self.ctx.pathway, c_kp)
        probe = make_attestation(
            attesting=self.q, attested=self.c,
            properties={"kind": KIND_IDENTITY_CERT,
                        "function": FUNCTION_CONTROLLER, "mode": MODE_PUBLIC},
        )
        self.cert = cert(
            self.ctx.pathway, attesting=self.q, attested=self.c,
            function=FUNCTION_CONTROLLER, mode=MODE_PUBLIC,
            path=cert_public_path(probe.compute_hash()),
            signers=[(self.q_kp, self.q_h)],
        )
        # The §7.6 item 4 hook, installed as `with_identity_handler()` does.
        IdentityExtension().initialize(ExtensionContext(
            keypair=self.ctx.keypair, emit_pathway=self.ctx.pathway,
        ))
        # ⚠ Distinct links by construction: `now - salt` with a moving `now`
        # gives two tokens one millisecond apart the same bytes (measured: the
        # full suite reused K1 for K1′, correctly, because P1 was P2).
        self._base = _now()
        self._salt = 0

    @property
    def tree(self):
        return self.ctx.pathway.entity_tree

    def token(self, grants=None) -> Entity:
        """A narrowed self-delegated link P, with no `expires_at` — every P of
        a row shares that, so two of them differ in their link only (§4)."""
        me = create_identity_entity(self.ctx.keypair)
        self.ctx.pathway.content_store.put(me)
        self._salt += 1
        token = Entity(type="system/capability/token", data={
            "grants": grants if grants is not None else [_GRANT],
            "granter": me.compute_hash(),
            "grantee": me.compute_hash(),
            "created_at": self._base - self._salt,
        })
        self.ctx.pathway.content_store.put(token)
        return token

    def configure(self, presenting: Entity, grants=None) -> dict:
        hc = handler_ctx(self.ctx)
        hc.caller_capability = presenting.data
        hc.caller_capability_hash = presenting.compute_hash()
        hc.caller_capability_granter_peer_id = self.ctx.keypair.peer_id
        return asyncio.run(identity_handler(
            "system/identity", "configure",
            {"data": {
                "trusts_quorum": self.q,
                "controller_grants": grants if grants is not None else [_GRANT],
            }},
            hc,
        ))

    def slot_cap(self) -> Entity:
        uri = self.tree.normalize_uri(
            "system/capability/grants/identity/peer-to-controller/"
            f"{self.c.hex()}",
        )
        h = self.tree.get(uri)
        assert h is not None, "no controller cap bound at C's slot"
        return self.ctx.pathway.content_store.get(h)

    def mint(self, presenting: Entity, grants=None) -> Entity:
        result = self.configure(presenting, grants)
        assert result["status"] == 200, result
        return self.slot_cap()

    def revoke(self, entity: Entity) -> None:
        """The marker `system/capability:revoke` writes."""
        write_revocation_marker(
            self.ctx.pathway, entity.compute_hash(),
            emit_ctx=EmitContext.bootstrap(), revoked_at=_now(),
            revoked_by=entity.data["granter"],
        )

    def refused(self, cap: Entity) -> bool:
        return marker_exists(self.tree, cap.compute_hash())

    def indexed(self) -> set[bytes]:
        full = self.tree.normalize_uri(GRANTED_CONTROLLER_CAPS_PREFIX)
        return {
            self.tree.get(uri)
            for uri in self.tree.list_prefix(GRANTED_CONTROLLER_CAPS_PREFIX)
            if uri.startswith(full + "/")
        }


class TestTheIndex:
    """Rule 1: every cap granted and not marked, named with its link."""

    def test_a_cap_bound_over_is_still_named(self):
        w = _World(79_000)
        k1 = w.mint(w.token())
        k1b = w.mint(w.token())
        assert k1.compute_hash() != k1b.compute_hash()
        assert {k1.compute_hash(), k1b.compute_hash()} <= w.indexed(), (
            "the slot holds K1′ only; the index must still name K1"
        )

    def test_a_marked_cap_leaves_the_index(self):
        w = _World(79_010)
        p1 = w.token()
        k1 = w.mint(p1)
        w.revoke(p1)
        assert w.refused(k1)
        assert k1.compute_hash() not in w.indexed()

    def test_an_entry_keeps_its_links_chain_held(self):
        """go's ⚠ (§2): replacing `peer_config` ends the replaced record's
        retention, and an entry whose link is not held reads as revoked at any
        seat that collects. The entry holds it."""
        w = _World(79_020)
        p1 = w.token()
        w.mint(p1)
        w.mint(w.token())
        assert w.ctx.pathway.retentions.is_retained(p1.compute_hash()), (
            "P1's record is replaced; K1's index entry still relies on P1"
        )


class TestR79Escape:
    """`identity_r79_revoking_a_replaced_records_link_ends_the_cap_it_minted`"""

    def test_k1_refused_k1b_admitted(self):
        w = _World(79_100)
        p1, p2 = w.token(), w.token()
        k1 = w.mint(p1)
        k1b = w.mint(p2)
        w.revoke(p1)
        assert w.refused(k1), (
            "P1's record was replaced, so a cascade reading the current record "
            "or the slot never reaches K1, and nothing else ends it"
        )
        assert not w.refused(k1b)


class TestR79Controller:
    """`identity_r79_revoking_a_controller_ends_every_cap_granted_to_it` —
    §6.4, and §6.3's retirement, which is the same cascade by grantee."""

    def test_revoke_attestation_ends_k1_and_k1b(self):
        w = _World(79_200)
        k1 = w.mint(w.token())
        k1b = w.mint(w.token())
        shape = make_attestation(
            attesting=w.q, attested=w.cert.compute_hash(),
            properties={"kind": "revocation", "reason": "rotated"},
        )
        sig = create_signature_entity(w.q_kp, shape.compute_hash(), w.q_h)
        result = asyncio.run(identity_handler(
            "system/identity", "revoke_attestation",
            {"data": {
                "target_hash": w.cert.compute_hash(), "reason": "rotated",
                "included": [sig.to_dict()],
            }},
            handler_ctx(w.ctx),
        ))
        assert result["status"] == 200, result
        assert w.refused(k1b)
        assert w.refused(k1), "§6.4 walked the slot only, and K1 is not in it"

    def test_a_retirement_ends_k1_and_k1b(self):
        w = _World(79_210)
        k1 = w.mint(w.token())
        k1b = w.mint(w.token())
        ret = lifecycle(
            w.ctx.pathway, kind=KIND_RETIREMENT, attesting=w.q,
            attested=w.c, target_cert=w.cert, signers=[(w.q_kp, w.q_h)],
        )
        assert process(w.ctx, ret)["status"] == 200
        assert w.refused(k1b)
        assert w.refused(k1)


class TestR79Lockout:
    """`identity_r79_a_controller_whose_cap_was_ended_is_granted_a_new_one` —
    rule 4's marked arm."""

    def test_a_remint_in_the_same_millisecond_is_new_bytes(self, one_millisecond):
        w = _World(79_300)
        p1 = w.token()
        k1 = w.mint(p1)
        w.revoke(p1)
        assert w.refused(k1)
        k2 = w.mint(w.token())
        assert k2.compute_hash() != k1.compute_hash(), (
            "the same terms in the same millisecond reproduced a marked cap: "
            "the controller is locked out"
        )
        assert not w.refused(k2)


class TestR79OverRevocation:
    """`identity_r79_revoking_a_later_records_link_leaves_an_earlier_records_cap`
    — and go's §3: two records in one millisecond must not mint one cap."""

    def test_k1b_refused_k1_admitted(self, one_millisecond):
        w = _World(79_400)
        p1, p2 = w.token(), w.token()
        k1 = w.mint(p1)
        k1b = w.mint(p2)
        assert k1.compute_hash() != k1b.compute_hash(), (
            "two records with the same terms in one millisecond minted one cap "
            "under two links, so revoking either ends both"
        )
        w.revoke(p2)
        assert w.refused(k1b)
        assert not w.refused(k1)


class TestR79SelfRooted:
    """`identity_r79_a_controller_configuring_under_its_own_cap_keeps_both`"""

    def test_k1_and_k2_live_then_both_end_with_p(self, one_millisecond):
        w = _World(79_500)
        grants = [_GRANT, _CONFIGURE]
        p = w.token(grants)
        k1 = w.mint(p, grants)
        # C configures **presenting K1**: the new record's link is K1.
        k2 = w.mint(k1, grants)
        assert k2.compute_hash() != k1.compute_hash()
        assert not w.refused(k1) and not w.refused(k2), (
            "replacing the record revokes nothing (rule 3): a controller that "
            "configures under its own cap keeps both"
        )
        w.revoke(p)
        assert w.refused(k1)
        assert w.refused(k2), (
            "K1's marker ends the record minted under K1: the cascade must "
            "re-enter until it reaches its fixed point"
        )


class TestAWireCaller:
    """The shape go's wire rows drive: the caller's token reaches `configure`
    in the request's `included` only.

    ⚠ **The index names a link the store has not got yet.** Phase 4 mints
    before phase 5 keeps the caller's chain, and phase 4's reconcile can write
    a marker, which runs item 4's cascade *inside the request*. A link the
    store cannot read is a dead link to that cascade, so the entry has to keep
    its chain as it is written, or a configure that reconciles a stale slot
    marks the cap it has just minted.
    """

    def _over_the_wire(self, w: _World) -> Entity:
        me = create_identity_entity(w.ctx.keypair)
        w._salt += 1
        token = Entity(type="system/capability/token", data={
            "grants": [_GRANT],
            "granter": me.compute_hash(),
            "grantee": me.compute_hash(),
            "created_at": w._base - w._salt,
        })
        sig = create_signature_entity(
            w.ctx.keypair, token.compute_hash(), me.compute_hash(),
        )
        hc = handler_ctx(w.ctx)
        hc.caller_capability = token.data
        hc.caller_capability_hash = token.compute_hash()
        hc.caller_capability_granter_peer_id = w.ctx.keypair.peer_id
        hc.included = {
            e.compute_hash(): e.to_dict(include_hash=True)
            for e in (token, sig, me)
        }
        assert w.ctx.pathway.content_store.get(token.compute_hash()) is None
        result = asyncio.run(identity_handler(
            "system/identity", "configure",
            {"data": {"trusts_quorum": w.q, "controller_grants": [_GRANT]}},
            hc,
        ))
        assert result["status"] == 200, result
        return token

    def test_a_reconciling_configure_keeps_the_cap_it_minted(self):
        from entity_handlers.identity import _issue_local_peer_to_controller_cap

        w = _World(79_600)
        _gone_kp, gone = signer(79_602)
        _issue_local_peer_to_controller_cap(handler_ctx(w.ctx), gone, [_GRANT])
        p1 = self._over_the_wire(w)
        k1 = w.slot_cap()
        assert not w.refused(k1), (
            "reconcile's marker ran the link cascade before the caller's chain "
            "was stored, and the fresh cap read as minted under a dead link"
        )
        assert w.ctx.pathway.retentions.is_retained(p1.compute_hash())
        k1b = w.mint(w.token())
        w.revoke(p1)
        assert w.refused(k1)
        assert not w.refused(k1b)


class TestTheSameGrantUnderTheSameLink:
    """go's reuse: a repeat of one configure is the cap already granted, so
    the index does not grow by a live cap per repeat."""

    def test_a_repeat_rebinds_the_granted_cap(self):
        w = _World(79_700)
        p = w.token()
        k1 = w.mint(p)
        time.sleep(0.003)  # a later millisecond: identical bytes cannot pass it
        assert w.mint(p).compute_hash() == k1.compute_hash()
        assert w.indexed() == {k1.compute_hash()}

    def test_other_grants_under_the_same_link_are_a_new_cap(self):
        w = _World(79_710)
        grants = [_GRANT, _CONFIGURE]
        p = w.token(grants)
        k1 = w.mint(p, grants)
        k2 = w.mint(p, [_GRANT])
        assert k2.compute_hash() != k1.compute_hash()
        assert w.indexed() == {k1.compute_hash(), k2.compute_hash()}
