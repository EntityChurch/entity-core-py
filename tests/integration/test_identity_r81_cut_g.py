"""Repair set §7.12 — a handoff moves the function (cut G, track T8), with
§7.10 and §7.11 as amended after cut F.

go `ROUTING-2026-11-10-c-entity-core-rust-entity-core-py-cut-g-is-built-at-go-a-handoff-moves-the-function-and-six-rows-are-red-at-both-of-you`:

- **G-1:** one holders function, read by every reader of *"who holds
  controller under Q now"* — configure's phase 2, the arrival and local-create
  mint, `walk_cert_chain_to_current_controller`, `resolve_controller_for_grants`
  and the anchor's certified check.
- **G-2:** a handoff's arrival and its local create mint for its `attested`
  when that key is now a holder, and mark its `attesting` key's caps unless
  that key still holds by another holder statement.
- **G-3:** §7.10's bound over the whole road.

Row names follow go's (`identity_r81_*`). The rows past go's seven — the road
bound, a binding to a link, the certified check, the retirement and
revocation cascades — are this seat's, from §7.10–§7.12's text.
"""

from __future__ import annotations

import asyncio

from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_handlers.attestation import make_attestation
from entity_handlers.identity import (
    FUNCTION_AGENT,
    KIND_IDENTITY_CERT,
    KIND_RETIREMENT,
    KIND_ROTATION_HANDOFF,
    KIND_ROTATION_RECOVERY,
    MODE_INTERNAL,
    _anchor_for_handle,
    _load_peer_config,
    _make_identity_resolved_resolver,
    cert_public_path,
    identity_handler,
    resolve_controller_for_grants,
    walk_cert_chain_to_current_controller,
)
from tests.identity_round_helpers import (
    bind_peer,
    configure,
    handler_ctx,
    lifecycle,
    process,
    quorum,
    signer,
)
from tests.integration.test_companion_draft18_identity import _arrive, _sig
from tests.integration.test_identity_r80_cut_f import (
    _HOUR,
    _Anchor,
    _controller_cert,
    _now,
)


def _handoff(w: _Anchor, seed: int, *, target=None, old=None, bind=True):
    """H: ``old`` (default C's key) → a fresh key, target ``target`` (C)."""
    target = target if target is not None else w.cert
    old_kp, old_h = old if old is not None else (w.c_kp, w.c)
    n_kp, n = signer(seed)
    bind_peer(w.ctx.pathway, n_kp)
    h = lifecycle(
        w.ctx.pathway, kind=KIND_ROTATION_HANDOFF,
        attesting=old_h, attested=n, target_cert=target,
        signers=[(old_kp, old_h), (n_kp, n)], bind=bind,
    )
    return n_kp, n, h


def _live(w: _Anchor, key: bytes) -> list:
    return [k for k in w.granted_to(key) if not w.refused(k)]


class TestR81HandoffArrivingBySync:
    """`identity_r81_a_handoff_arriving_by_sync_moves_the_controller_cap`."""

    def test_by_merge(self):
        w = _Anchor(81_000)
        k_c = w.slot_cap(w.c)
        assert k_c is not None
        n_kp, n, h = _handoff(w, 81_010, bind=False)
        hh = h.compute_hash()
        res = _arrive(w.ctx, {cert_public_path(hh): hh}, [
            h, _sig(w.c_kp, w.c, hh), _sig(n_kp, n, hh),
            create_identity_entity(w.c_kp), create_identity_entity(n_kp),
        ])
        assert res["status"] == 200, res
        assert w.tree.get(w.tree.normalize_uri(cert_public_path(hh))) == hh, (
            "fixture: the handoff must stay bound (it verified), or its "
            "effects never ran and the row measures nothing"
        )
        assert len(_live(w, n)) == 1, "the handoff minted the new key nothing"
        assert w.refused(k_c), "the old key kept its cap across a handoff"

    def test_invoked(self):
        w = _Anchor(81_020)
        k_c = w.slot_cap(w.c)
        _, n, h = _handoff(w, 81_030)
        assert process(w.ctx, h)["status"] == 200
        assert len(_live(w, n)) == 1
        assert w.refused(k_c)


class TestR81HandoffCreatedLocally:
    """`identity_r81_a_handoff_created_locally_moves_the_controller_cap` —
    §7.13 item 1."""

    def test_local_create(self):
        w = _Anchor(81_100)
        k_c = w.slot_cap(w.c)
        _, n, h = _handoff(w, 81_110, bind=False)
        path = cert_public_path(h.compute_hash())
        res = asyncio.run(identity_handler(
            "system/identity", "create_attestation",
            {"data": {
                "attesting": w.c, "attested": n,
                "properties": h.data["properties"],
            }},
            handler_ctx(w.ctx, resource_targets=[path]),
        ))
        assert res["status"] == 200, res
        assert res["result"]["data"]["attestation_hash"] == h.compute_hash()
        assert len(_live(w, n)) == 1
        assert w.refused(k_c)


class TestR81ConfigureAfterAHandoff:
    """`identity_r81_configure_after_a_handoff_mints_for_the_new_key_only`."""

    def test_mints_for_the_new_key_only(self):
        w = _Anchor(81_200)
        _, n, h = _handoff(w, 81_210)
        assert process(w.ctx, h)["status"] == 200
        res = configure(w.ctx, w.q)
        assert res["status"] == 200, res
        minted = {c["controller_hex"] for c in res["result"]["data"]["caps"]}
        from entity_handlers.identity import encode_hash_segment
        assert minted == {encode_hash_segment(n)}, (
            "configure's phase 2 read Q's own statements only, so it minted "
            "for the old key and never for the new one"
        )

    def test_an_agent_cert_the_old_key_signed_still_binds(self):
        """A handoff leaves the certs its old key signed verifying (§4.3), so
        a binding chaining to a LINK is not `binding_controller_not_live`."""
        w = _Anchor(81_220)
        _, _n, h = _handoff(w, 81_230)
        assert process(w.ctx, h)["status"] == 200
        agent = make_attestation(
            attesting=w.c, attested=b"\x00" + b"A" * 32,
            properties={"kind": KIND_IDENTITY_CERT,
                        "function": FUNCTION_AGENT, "mode": MODE_INTERNAL},
        )
        w.ctx.pathway.content_store.put(agent)
        res = asyncio.run(identity_handler(
            "system/identity", "configure",
            {"data": {
                "trusts_quorum": w.q,
                "controller_grants": [],
                "bindings": [{
                    "handle_cert": w.cert.compute_hash(),
                    "agent_cert": agent.compute_hash(),
                }],
            }},
            handler_ctx(w.ctx),
        ))
        assert res["status"] == 200, res


class TestR81ResolvedController:
    """`identity_resolved_a_handoff_moves_the_resolved_controller` — and the
    two other readers that share the walk."""

    def test_the_resolver_and_the_grants_reader_follow_the_handoff(self):
        w = _Anchor(81_300)
        _, n, h = _handoff(w, 81_310)
        assert process(w.ctx, h)["status"] == 200
        hc = handler_ctx(w.ctx)
        resolve = _make_identity_resolved_resolver(hc)
        assert resolve(w.q, hc) == n
        head = walk_cert_chain_to_current_controller(w.q, hc)
        assert head is not None and head.compute_hash() == h.compute_hash()
        held = resolve_controller_for_grants(_load_peer_config(hc), hc)
        assert held is not None and held.data["attested"] == n

    def test_two_handoffs_of_one_statement_are_two_holders(self):
        """§7.12 rule 4: the tie-break is unchanged."""
        w = _Anchor(81_320)
        _, n1, h1 = _handoff(w, 81_330)
        _, n2, h2 = _handoff(w, 81_340)
        assert process(w.ctx, h1)["status"] == 200
        assert process(w.ctx, h2)["status"] == 200
        assert len(_live(w, n1)) == 1 and len(_live(w, n2)) == 1
        hc = handler_ctx(w.ctx)
        low = min((h1, h2), key=lambda x: x.compute_hash())
        assert walk_cert_chain_to_current_controller(w.q, hc).compute_hash() \
            == low.compute_hash()

    def test_a_handoff_of_a_handoff_moves_it_again(self):
        w = _Anchor(81_350)
        n1_kp, n1, h1 = _handoff(w, 81_360)
        assert process(w.ctx, h1)["status"] == 200
        k1 = _live(w, n1)[0]
        _, n2, h2 = _handoff(w, 81_370, target=h1, old=(n1_kp, n1))
        assert process(w.ctx, h2)["status"] == 200
        assert w.refused(k1)
        assert len(_live(w, n2)) == 1
        assert _make_identity_resolved_resolver(handler_ctx(w.ctx))(
            w.q, handler_ctx(w.ctx),
        ) == n2


class TestR81ContactControl:
    """`identity_r81_a_handoff_under_another_quorum_mints_and_marks_nothing`
    (control) — §7.11 rule 2 amended: both effects under this peer's anchor."""

    def test_a_contacts_handoff_mints_nothing(self):
        w = _Anchor(81_400)
        k_c = w.slot_cap(w.c)
        q2_kp, q2_h = signer(81_410)
        bind_peer(w.ctx.pathway, q2_kp)
        q2 = quorum(w.ctx.pathway, [q2_h], 1, salt=81_410)
        # The contact's quorum certifies the SAME key, so a cascade that
        # ignored the anchor would have a cap here to reach.
        c2 = _controller_cert(w.ctx, q2, w.c, q2_kp, q2_h)
        _, n, h = _handoff(w, 81_420, target=c2)
        assert process(w.ctx, h)["status"] == 200, (
            "fixture: the contact's handoff must be accepted, or its effects "
            "never run and the row measures nothing"
        )
        assert w.granted_to(n) == [], "a contact's handoff minted a cap here"
        assert not w.refused(k_c)


class TestR81RecoveryAfterAHandoff:
    """`identity_r81_a_recovery_after_a_handoff_ends_the_new_keys_cap`
    (control) — §7.11 rule 2 amended: an ending reaches every handoff
    descending from what it ends."""

    def test_recovery_of_c_ends_the_new_keys_cap(self):
        w = _Anchor(81_500)
        _, n, h = _handoff(w, 81_510)
        assert process(w.ctx, h)["status"] == 200
        caps_n = _live(w, n)
        assert len(caps_n) == 1, "fixture: the handoff must move the cap"
        r_kp, r = signer(81_520)
        bind_peer(w.ctx.pathway, r_kp)
        rec = lifecycle(
            w.ctx.pathway, kind=KIND_ROTATION_RECOVERY,
            attesting=w.q, attested=r, target_cert=w.cert, old_handle=w.c,
            signers=[(w.q_kp, w.q_h), (r_kp, r)],
        )
        assert process(w.ctx, rec)["status"] == 200
        assert all(w.refused(k) for k in caps_n), (
            "a recovery of C left the key C was handed off to holding its cap"
        )
        assert len(_live(w, r)) == 1

    def test_retirement_of_c_ends_the_new_keys_cap(self):
        w = _Anchor(81_530)
        _, n, h = _handoff(w, 81_540)
        assert process(w.ctx, h)["status"] == 200
        caps_n = _live(w, n)
        assert len(caps_n) == 1
        ret = lifecycle(
            w.ctx.pathway, kind=KIND_RETIREMENT, attesting=w.q,
            attested=w.c, target_cert=w.cert, signers=[(w.q_kp, w.q_h)],
        )
        assert process(w.ctx, ret)["status"] == 200
        assert all(w.refused(k) for k in caps_n)

    def test_revocation_of_c_ends_the_new_keys_cap(self):
        w = _Anchor(81_550)
        _, n, h = _handoff(w, 81_560)
        assert process(w.ctx, h)["status"] == 200
        caps_n = _live(w, n)
        assert len(caps_n) == 1
        shape = make_attestation(
            attesting=w.q, attested=w.cert.compute_hash(),
            properties={"kind": "revocation", "reason": "rotated"},
        )
        sig = create_signature_entity(w.q_kp, shape.compute_hash(), w.q_h)
        res = asyncio.run(identity_handler(
            "system/identity", "revoke_attestation",
            {"data": {
                "target_hash": w.cert.compute_hash(), "reason": "rotated",
                "included": [sig.to_dict()],
            }},
            handler_ctx(w.ctx),
        ))
        assert res["status"] == 200, res
        assert all(w.refused(k) for k in caps_n)

    def test_recovery_of_the_handoff_is_applied_at_the_agent(self):
        """The certified check follows the handoff (§7.12 rule 2's last
        reader): with no contacts entry, Q's recovery naming the handed-off
        key as `old_handle` is applied only if Q is its anchor here."""
        w = _Anchor(81_570)
        _, n, h = _handoff(w, 81_580)
        assert process(w.ctx, h)["status"] == 200
        hc = handler_ctx(w.ctx)
        assert _anchor_for_handle(n, hc).quorum == w.q
        caps_n = _live(w, n)
        r_kp, r = signer(81_590)
        bind_peer(w.ctx.pathway, r_kp)
        rec = lifecycle(
            w.ctx.pathway, kind=KIND_ROTATION_RECOVERY,
            attesting=w.q, attested=r, target_cert=h, old_handle=n,
            signers=[(w.q_kp, w.q_h), (r_kp, r)],
        )
        assert process(w.ctx, rec)["status"] == 200
        assert all(w.refused(k) for k in caps_n)
        assert len(_live(w, r)) == 1


class TestR81SecondCertKeepsItsCap:
    """`identity_r81_a_key_holding_by_a_second_cert_keeps_its_cap_across_a_handoff`
    (control) — the one exception to rule 2."""

    def test_k1_holds_by_a_second_cert(self):
        w = _Anchor(81_600)
        second = _controller_cert(
            w.ctx, w.q, w.c, w.q_kp, w.q_h, mode=MODE_INTERNAL,
        )
        assert process(w.ctx, second)["status"] == 200
        caps_c = _live(w, w.c)
        assert caps_c, "fixture: C must hold a cap before the handoff"
        _, n, h = _handoff(w, 81_610)
        assert process(w.ctx, h)["status"] == 200
        assert len(_live(w, n)) == 1
        assert _live(w, w.c) == caps_c, (
            "a key still holding controller by a second cert lost its cap"
        )


class TestR81RoadBound:
    """G-3, §7.10 amended: the cap ends no later than the earliest
    `expires_at` on the holder's road."""

    def test_a_handoffs_cap_ends_no_later_than_the_cert_it_rotated(self):
        t = _now() + _HOUR
        w = _Anchor(81_700, expires_at=t)
        _, n, h = _handoff(w, 81_710)
        assert process(w.ctx, h)["status"] == 200
        caps = _live(w, n)
        assert len(caps) == 1
        assert caps[0].data.get("expires_at") is not None
        assert caps[0].data["expires_at"] <= t, (
            "the handoff's cap outlived the cert it rotated"
        )


class TestR81RecoveryOfTheHandoffRevivesNothing:
    """Repair set §7.12 rule 1 as amended after cut G (§7.14 item 1, cut H-1)
    — **the pin is inverted.** Cut G pinned go's reading 1 as written: a
    recovery whose target is H ended H, C then had no counted next step, and
    C was a holder again beside the recovery's key. Arch flipped it for a
    security reason: a quorum that does not know which key leaked recovers the
    road's head, and reviving C hands the function back to the thief when C's
    key was the leak. An ended next step still makes its target a link.
    """

    def test_a_recovery_of_the_handoff_leaves_only_the_recovery_key(self):
        from entity_handlers.identity import _controller_holders

        w = _Anchor(81_800)
        _, n, h = _handoff(w, 81_810)
        assert process(w.ctx, h)["status"] == 200
        r_kp, r = signer(81_820)
        bind_peer(w.ctx.pathway, r_kp)
        rec = lifecycle(
            w.ctx.pathway, kind=KIND_ROTATION_RECOVERY,
            attesting=w.q, attested=r, target_cert=h, old_handle=n,
            signers=[(w.q_kp, w.q_h), (r_kp, r)],
        )
        assert process(w.ctx, rec)["status"] == 200
        holders = _controller_holders(w.q, handler_ctx(w.ctx)).holder_keys()
        assert holders == {r}, "a recovery of the handoff revived C's key"
        res = configure(w.ctx, w.q)
        assert res["status"] == 200
        assert _live(w, w.c) == [], "configure minted the handed-off key again"
        assert len(_live(w, r)) == 1
