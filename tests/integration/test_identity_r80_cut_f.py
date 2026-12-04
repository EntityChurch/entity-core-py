"""Repair set §7.10 and §7.11 — a controller cap lives exactly as long as its
controller does (cut F, track T8), and py's two cut E carries (F-4).

go `ROUTING-2026-11-09-k-entity-core-rust-entity-core-py-cut-f-is-the-last-identity-cut-py-mints-a-foreign-quorum-s-controller-a-cap-and-four-rows-measure-it`:

- **§1, ⛔ against landed text:** the arrival mint asked only whether
  `attesting` was *a* quorum here, so a contact's controller cert, synced in
  with its quorum, was minted this peer's `controller_grants`. Driven over the
  wire at py `51cf6bc`.
- **F-1 (§7.10):** a cap's `expires_at` is no later than its cert's; one cap
  for several live certs of a controller is bounded by the latest, and a cert
  with none imposes none.
- **F-2/F-3 (§7.11):** the mint set is phase 2's on every road, a recovery
  included, and a recovery of the anchor's controller ends the superseded
  key's caps.
- **F-4:** step 4a places a statement by its tier path (3.13
  `identity_is_under_public`); configure's reconcile is gone (§7.9 rule 3).

Row names follow go's PASS 7 rows (`identity_r80_*`). ⚠ go's expiry row
cannot wait out the skew over the wire, so **the refusal after T is driven
here, with the clock pinned** — the in-process row is the gate for it.
"""

from __future__ import annotations

import time

from entity_core.capability.revocation import marker_exists
from entity_core.capability.temporal import DEFAULT_SKEW_MS, temporal_validity
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_handlers.attestation import make_attestation
from entity_handlers.identity import (
    CERT_SEGMENT,
    FUNCTION_CONTROLLER,
    INTERNAL_ROOT,
    KIND_IDENTITY_CERT,
    KIND_ROTATION_RECOVERY,
    MODE_INTERNAL,
    MODE_PUBLIC,
    PUBLIC_ROOT,
    _is_bound_under_public,
    _list_granted_caps,
    _local_peer_to_controller_cap_path,
    cert_public_path,
    contacts_quorum_publish_path,
    encode_hash_segment,
)
from entity_handlers.quorum import quorum_event_path
from tests.identity_round_helpers import (
    bind_peer,
    bootstrap,
    configure,
    handler_ctx,
    lifecycle,
    make_ctx,
    process,
    quorum,
    sign,
    signer,
)
from tests.integration.test_companion_draft18_identity import _arrive, _sig

_HOUR = 3_600_000


def _now() -> int:
    return int(time.time() * 1000)


def _controller_cert(ctx, q, key, q_kp, q_h, *, expires_at=None, mode=MODE_PUBLIC,
                     bind=True) -> Entity:
    att = make_attestation(
        attesting=q, attested=key,
        properties={"kind": KIND_IDENTITY_CERT,
                    "function": FUNCTION_CONTROLLER, "mode": mode},
        expires_at=expires_at,
    )
    if bind:
        bootstrap(ctx.pathway, cert_public_path(att.compute_hash()), att)
        sign(ctx.pathway, q_kp, q_h, att.compute_hash())
    return att


class _Anchor:
    """A reader configured as an agent of Q, which certifies controller C."""

    def __init__(self, seed: int, *, expires_at=None, configure_now=True) -> None:
        self.ctx = make_ctx()
        self.q_kp, self.q_h = signer(seed)
        bind_peer(self.ctx.pathway, self.q_kp)
        self.q = quorum(self.ctx.pathway, [self.q_h], 1, salt=seed)
        self.c_kp, self.c = signer(seed + 1)
        bind_peer(self.ctx.pathway, self.c_kp)
        self.cert = _controller_cert(
            self.ctx, self.q, self.c, self.q_kp, self.q_h, expires_at=expires_at,
        )
        if configure_now:
            assert configure(self.ctx, self.q)["status"] == 200

    @property
    def tree(self):
        return self.ctx.pathway.entity_tree

    def slot_cap(self, key: bytes) -> Entity | None:
        h = self.tree.get(self.tree.normalize_uri(
            _local_peer_to_controller_cap_path(key),
        ))
        return None if h is None else self.ctx.pathway.content_store.get(h)

    def granted_to(self, key: bytes) -> list[Entity]:
        return [
            g.cap for g in _list_granted_caps(self.ctx.pathway)
            if g.cap.data.get("grantee") == key
        ]

    def refused(self, cap: Entity) -> bool:
        return marker_exists(self.tree, cap.compute_hash())


class TestR80ForeignQuorum:
    """`identity_r80_a_controller_cert_under_another_quorum_arriving_by_sync_mints_no_cap`
    — §7.11 rule 1, and landed §3.2 `resolve_controller_for_grants`."""

    def _contact(self, w: _Anchor, seed: int):
        q2_kp, q2_h = signer(seed)
        bind_peer(w.ctx.pathway, q2_kp)
        q2 = quorum(w.ctx.pathway, [q2_h], 1, salt=seed)
        c2_kp, c2 = signer(seed + 1)
        bind_peer(w.ctx.pathway, c2_kp)
        return q2_kp, q2_h, q2, c2

    def test_invoked_convergence_mints_no_cap(self):
        w = _Anchor(80_000)
        q2_kp, q2_h, q2, c2 = self._contact(w, 80_010)
        foreign = _controller_cert(w.ctx, q2, c2, q2_kp, q2_h)
        assert process(w.ctx, foreign)["status"] == 200, (
            "fixture: the contact's cert must verify over its own quorum, or "
            "the row measures phase 1 and not the mint"
        )
        assert w.slot_cap(c2) is None
        assert w.granted_to(c2) == [], (
            "a controller of Q′, which this peer does not trust, was minted "
            "this peer's controller_grants (go -09-k §1)"
        )

    def test_arriving_by_merge_mints_no_cap(self):
        w = _Anchor(80_100)
        q2_kp, q2_h, q2, c2 = self._contact(w, 80_110)
        foreign = _controller_cert(w.ctx, q2, c2, q2_kp, q2_h, bind=False)
        fh = foreign.compute_hash()
        res = _arrive(
            w.ctx, {cert_public_path(fh): fh},
            [foreign, _sig(q2_kp, q2_h, fh), create_identity_entity(q2_kp)],
        )
        assert res["status"] == 200, res
        assert w.tree.get(w.tree.normalize_uri(cert_public_path(fh))) == fh, (
            "fixture: the contact's cert must stay bound (it verified), or "
            "its effects never ran and the row measures nothing"
        )
        assert w.granted_to(c2) == []

    def test_control_the_anchors_cert_arriving_mints_a_cap(self):
        w = _Anchor(80_200)
        c3_kp, c3 = signer(80_210)
        bind_peer(w.ctx.pathway, c3_kp)
        own = _controller_cert(w.ctx, w.q, c3, w.q_kp, w.q_h, bind=False)
        oh = own.compute_hash()
        res = _arrive(
            w.ctx, {cert_public_path(oh): oh},
            [own, _sig(w.q_kp, w.q_h, oh), create_identity_entity(w.q_kp)],
        )
        assert res["status"] == 200, res
        assert len(w.granted_to(c3)) == 1


class TestR80CapEndsWithItsCert:
    """`identity_r80_a_controller_cap_ends_no_later_than_its_cert` — §7.10."""

    def test_own_act_cap_carries_the_certs_expiry_and_is_refused_after_it(self):
        t = _now() + _HOUR
        w = _Anchor(80_300, expires_at=t)
        k = w.slot_cap(w.c)
        assert k is not None
        assert k.data.get("expires_at") == t, (
            "the peer's own act set no expires_at, so the cap outlived the "
            "cert (F-1)"
        )
        assert temporal_validity(k.data, t - 1)[0] is True
        ok, why = temporal_validity(k.data, t + DEFAULT_SKEW_MS)
        assert (ok, why) == (False, "expired"), "refused after T, past the skew"

    def test_the_renewal_mints_a_new_cap_admitted_after_t(self):
        t = _now() + _HOUR
        t2 = t + _HOUR
        w = _Anchor(80_310, expires_at=t)
        k = w.slot_cap(w.c)
        renewal = _controller_cert(w.ctx, w.q, w.c, w.q_kp, w.q_h, expires_at=t2)
        assert process(w.ctx, renewal)["status"] == 200
        k2 = w.slot_cap(w.c)
        assert k2 is not None and k2.compute_hash() != k.compute_hash()
        # One cap stands for both live certs: the latest bounds it.
        assert t < k2.data["expires_at"] <= t2
        assert temporal_validity(k2.data, t + DEFAULT_SKEW_MS)[0] is True

    def test_a_cert_with_no_expiry_imposes_none(self):
        t = _now() + _HOUR
        w = _Anchor(80_320, expires_at=t)
        forever = _controller_cert(w.ctx, w.q, w.c, w.q_kp, w.q_h)
        assert process(w.ctx, forever)["status"] == 200
        assert "expires_at" not in w.slot_cap(w.c).data

    def test_the_records_bound_still_holds_when_it_is_earlier(self):
        """The cert's bound only narrows: a caller's earlier expiry wins."""
        from entity_handlers.identity import _controller_cap_expiry, _Holder

        cert = make_attestation(
            attesting=b"\x00" * 33, attested=b"\x01" * 33,
            properties={"kind": KIND_IDENTITY_CERT,
                        "function": FUNCTION_CONTROLLER},
            expires_at=2_000,
        )
        heads = [_Holder(cert, (cert,))]
        assert _controller_cap_expiry(1_000, heads, b"\x01" * 33) == 1_000
        assert _controller_cap_expiry(3_000, heads, b"\x01" * 33) == 2_000
        assert _controller_cap_expiry(None, heads, b"\x01" * 33) == 2_000
        assert _controller_cap_expiry(None, heads, b"\x02" * 33) is None
        # Cut G (§7.10 amended): a handoff's bound is its whole road's.
        handoff = make_attestation(
            attesting=b"\x01" * 33, attested=b"\x03" * 33,
            properties={"kind": "identity-rotation-handoff",
                        "target_cert": cert.compute_hash()},
            expires_at=5_000,
        )
        road = [_Holder(handoff, (handoff, cert))]
        assert _controller_cap_expiry(None, road, b"\x03" * 33) == 2_000


class TestR80RecoveryEndsTheSupersededKey:
    """`identity_r80_a_recovery_ends_the_superseded_keys_cap` — §7.11 rule 2,
    and rule 1's recovery half."""

    def _recover(self, w: _Anchor, seed: int, *, attesting=None, signers=None):
        n_kp, n = signer(seed)
        bind_peer(w.ctx.pathway, n_kp)
        rec = lifecycle(
            w.ctx.pathway, kind=KIND_ROTATION_RECOVERY,
            attesting=attesting or w.q, attested=n,
            target_cert=w.cert, old_handle=w.c,
            signers=signers or [(w.q_kp, w.q_h), (n_kp, n)],
        )
        return n, rec

    def test_the_old_keys_caps_end_and_the_new_key_is_minted(self):
        w = _Anchor(80_400)
        k_c = w.slot_cap(w.c)
        assert k_c is not None
        n, rec = self._recover(w, 80_410)
        assert process(w.ctx, rec)["status"] == 200
        assert w.refused(k_c), "the compromised key's cap stayed live (F-3)"
        assert w.granted_to(w.c) == []
        minted = w.granted_to(n)
        assert len(minted) == 1, "the recovery minted the new key nothing (F-2)"
        assert not w.refused(minted[0])

    def test_every_cap_of_the_old_key_ends_not_only_the_slots(self):
        w = _Anchor(80_420)
        assert configure(w.ctx, w.q, controller_grants=[
            {"path": "other/*", "ops": ["read"]},
        ])["status"] == 200
        caps = w.granted_to(w.c)
        assert len(caps) == 2, "fixture: two caps for C, one bound over"
        _, rec = self._recover(w, 80_430)
        assert process(w.ctx, rec)["status"] == 200
        assert all(w.refused(k) for k in caps)

    def test_a_contacts_recovery_ends_nothing_here(self):
        """The cascade answers to the anchor (go's reading, `-09-k` §3).

        ⚠ **The recovery must be ACCEPTED here, or the row is vacuous** — its
        first draft passed with the anchor check deleted, because a reader
        with no anchor for c's identity refused the recovery before any
        effect ran. So Q's publish seeds the contacts entry for c (the reader
        sees Q as a contact), and the row asserts the 200.
        """
        from tests.identity_round_helpers import publish_entity

        w = _Anchor(80_440)
        k_c = w.slot_cap(w.c)
        z_kp, z_h = signer(80_450)
        bind_peer(w.ctx.pathway, z_kp)
        z = quorum(w.ctx.pathway, [z_h], 1, salt=80_450)
        # C holds a cap from when this reader trusted Q; it now trusts Z, and
        # a configure withdraws nothing (§7.9 rule 3).
        assert configure(w.ctx, z)["status"] == 200
        pub = publish_entity(w.q, [w.q_h], 1, published_handle=w.c, salt=80_440)
        ph = pub.compute_hash()
        res = _arrive(w.ctx, {quorum_event_path(w.q, ph): ph}, [
            pub, _sig(w.q_kp, w.q_h, ph), create_identity_entity(w.q_kp),
            _sig(w.c_kp, w.c, ph), create_identity_entity(w.c_kp),
        ])
        assert res["status"] == 200, res
        assert w.tree.get(w.tree.normalize_uri(
            contacts_quorum_publish_path(w.c),
        )) == ph, "fixture: no contacts entry for c, so the recovery is refused"
        _, rec = self._recover(w, 80_460)
        assert process(w.ctx, rec)["status"] == 200, (
            "fixture: the contact's recovery must be accepted, or its effects "
            "never run and the row measures nothing"
        )
        assert not w.refused(k_c), (
            "a recovery under a quorum this peer does not trust marked a cap"
        )


class TestF4ConfigureWithdrawsNothing:
    """F-4 / §7.9 rule 3: configure's reconcile is gone."""

    def test_moving_the_anchor_leaves_the_old_controllers_cap_live(self):
        w = _Anchor(80_500)
        k_c = w.slot_cap(w.c)
        z_kp, z_h = signer(80_510)
        bind_peer(w.ctx.pathway, z_kp)
        z = quorum(w.ctx.pathway, [z_h], 1, salt=80_510)
        assert configure(w.ctx, z)["status"] == 200
        assert not w.refused(k_c)
        assert w.slot_cap(w.c) is not None


class TestF4StepFourAPlacement:
    """`identity_r80_step_4a_a_public_cert_bound_only_off_tier_is_placed_by_its_mode`
    — 3.13 `identity_is_under_public`."""

    def _att(self, mode: str) -> Entity:
        return make_attestation(
            attesting=b"\x00" + b"\x07" * 32, attested=b"\x00" + b"\x08" * 32,
            properties={"kind": KIND_IDENTITY_CERT,
                        "function": FUNCTION_CONTROLLER, "mode": mode},
        )

    def _tier(self, root: str, att: Entity) -> str:
        return f"{root}/{CERT_SEGMENT}/{encode_hash_segment(att.compute_hash())}"

    def test_bound_only_off_tier_is_placed_by_mode(self):
        ctx = make_ctx()
        att = self._att(MODE_PUBLIC)
        bootstrap(ctx.pathway, "app/elsewhere/cert", att)
        assert _is_bound_under_public(att, handler_ctx(ctx)) is True, (
            "a binding off the tier paths placed a public cert outside "
            "public/, and step 4a let a confined key's cert through (F-4)"
        )

    def test_the_tier_path_wins_over_mode(self):
        ctx = make_ctx()
        att = self._att(MODE_PUBLIC)
        bootstrap(ctx.pathway, self._tier(INTERNAL_ROOT, att), att)
        assert _is_bound_under_public(att, handler_ctx(ctx)) is False
        att2 = self._att(MODE_INTERNAL)
        bootstrap(ctx.pathway, self._tier(PUBLIC_ROOT, att2), att2)
        assert _is_bound_under_public(att2, handler_ctx(ctx)) is True

    def test_a_second_binding_does_not_change_the_answer(self):
        ctx = make_ctx()
        att = self._att(MODE_PUBLIC)
        bootstrap(ctx.pathway, "app/a/first", att)
        bootstrap(ctx.pathway, self._tier(PUBLIC_ROOT, att), att)
        bootstrap(ctx.pathway, "app/z/last", att)
        assert _is_bound_under_public(att, handler_ctx(ctx)) is True
