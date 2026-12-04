"""Repair set §7.14 and §7.15 — cut H with H-6 (track T8), the last IDENTITY
cut before the 3.14 / ROLE 2.7 fold.

go `ROUTING-2026-11-10-g-entity-core-rust-entity-core-py-cut-h-is-built-at-go-nothing-revives-a-synced-revocation-ends-the-cap-and-role-recognizes-through-the-verifier`
and `ROUTING-2026-11-10-i-entity-core-rust-entity-core-py-cut-h-gains-h-6-a-walk-counts-only-what-the-verifier-accepts-and-cut-h-is-the-last-cut-before-the-fold`:

- **H-1:** an ended next step still makes its target a link, so a recovery
  or retirement of a handoff revives nothing; a revocation of it does.
- **H-2:** Q's recoveries are roots of the anchor's certified check.
- **H-3:** `(revocation, *) → revoke_local_caps_for_attested`, on every road,
  only for a revocation that counts.
- **H-4:** ROLE §4.7 recognition is the verifier's walk, terminating at a
  recognizing quorum.
- **H-6:** every walk counts a statement only where `identity_verify_link`
  passes, and no verdict depends on which chain is tried first.

Row names follow go's (`identity_r82_*`, `identity_r83_*`, `role_*`).
"""

from __future__ import annotations

import asyncio

from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_handlers.attestation import make_attestation
from entity_handlers.identity import (
    FUNCTION_AGENT,
    FUNCTION_CONTROLLER,
    KIND_IDENTITY_CERT,
    KIND_RETIREMENT,
    KIND_ROTATION_HANDOFF,
    KIND_ROTATION_RECOVERY,
    MODE_INTERNAL,
    _controller_holders,
    _make_identity_resolved_resolver,
    canonical_storage_path,
    cert_internal_path,
    contacts_quorum_publish_path,
    encode_hash_segment,
    identity_handler,
    identity_verify_cert,
)
from entity_handlers.role_policy import recognize_identity_cert
from tests.identity_round_helpers import (
    bind_peer,
    bind_publish,
    bootstrap,
    configure,
    handler_ctx,
    lifecycle,
    process,
    quorum,
    sign,
    signer,
)
from tests.integration.test_companion_draft18_identity import _arrive, _sig
from tests.integration.test_identity_r80_cut_f import _Anchor, _controller_cert
from tests.integration.test_identity_r81_cut_g import _handoff, _live


def _minted(res: dict) -> set[str]:
    assert res["status"] == 200, res
    return {c["controller_hex"] for c in res["result"]["data"]["caps"]}


def _resolved(w: _Anchor) -> bytes | None:
    hc = handler_ctx(w.ctx)
    return _make_identity_resolved_resolver(hc)(w.q, hc)


def _revocation(attesting: bytes, target) -> object:
    return make_attestation(
        attesting=attesting, attested=target.compute_hash(),
        properties={"kind": "revocation", "reason": "cut-h"},
    )


def _arrive_revocation(w: _Anchor, rev, signers) -> None:
    """A revocation made at another agent, arriving by `system/tree:merge`."""
    rh = rev.compute_hash()
    path = canonical_storage_path(rev, handler_ctx(w.ctx))
    assert path is not None
    carried = [rev]
    for kp, h in signers:
        carried += [_sig(kp, h, rh), create_identity_entity(kp)]
    res = _arrive(w.ctx, {path: rh}, carried)
    assert res["status"] == 200, res
    assert w.tree.get(w.tree.normalize_uri(path)) == rh, (
        "fixture: a revocation stays bound whether or not it verifies "
        "(repair set §7.4), or the row measures the merge and not the arm"
    )


def _handed_off(seed: int):
    """C for k1, then H (k1 → k2) processed: k2 holds a cap, k1's is marked."""
    w = _Anchor(seed)
    k_c = w.slot_cap(w.c)
    n_kp, n, h = _handoff(w, seed + 10)
    assert process(w.ctx, h)["status"] == 200
    caps_n = _live(w, n)
    assert len(caps_n) == 1 and w.refused(k_c), (
        "fixture: cut G's handoff must move the cap, or nothing below is "
        "measured from the state the row names"
    )
    return w, n_kp, n, h, caps_n


class TestR82RecoveryOfTheHandoffRevivesNothing:
    """`identity_r82_a_recovery_of_the_handoff_revives_nothing` (H-1), and
    `identity_resolved_a_recovery_of_the_handoff_resolves_the_recovery_key`."""

    def test_k3_holds_alone(self):
        w, _n_kp, n, h, caps_n = _handed_off(82_000)
        r_kp, r = signer(82_020)
        bind_peer(w.ctx.pathway, r_kp)
        rec = lifecycle(
            w.ctx.pathway, kind=KIND_ROTATION_RECOVERY,
            attesting=w.q, attested=r, target_cert=h, old_handle=n,
            signers=[(w.q_kp, w.q_h), (r_kp, r)],
        )
        assert process(w.ctx, rec)["status"] == 200
        assert all(w.refused(k) for k in caps_n), "k2's cap survived"
        assert len(_live(w, r)) == 1
        assert _minted(configure(w.ctx, w.q)) == {encode_hash_segment(r)}, (
            "a configure after Q's recovery of C's handoff minted C a cap"
        )
        assert _resolved(w) == r


class TestR82RetirementOfTheHandoff:
    """`identity_r82_a_retirement_of_the_handoff_mints_no_key_on_its_road`
    (H-1 control)."""

    def test_no_key_on_the_road_holds(self):
        w, _n_kp, n, h, caps_n = _handed_off(82_100)
        ret = lifecycle(
            w.ctx.pathway, kind=KIND_RETIREMENT, attesting=w.q,
            attested=n, target_cert=h, signers=[(w.q_kp, w.q_h)],
        )
        assert process(w.ctx, ret)["status"] == 200
        assert all(w.refused(k) for k in caps_n)
        assert _controller_holders(w.q, handler_ctx(w.ctx)).holder_keys() == set()
        assert _minted(configure(w.ctx, w.q)) == set(), (
            "a configure after Q's retirement of C's handoff minted C a cap"
        )


class TestR82RevocationOfTheHandoffByItsIssuer:
    """`identity_r82_a_revocation_of_the_handoff_makes_the_rotated_cert_the_head_again`
    (H-1 control, H-3)."""

    def test_c_is_the_head_again(self):
        w, _n_kp, n, h, caps_n = _handed_off(82_200)
        _arrive_revocation(w, _revocation(w.c, h), [(w.c_kp, w.c)])
        assert all(w.refused(k) for k in caps_n), (
            "C presenting K_N answered 200 after k1 revoked the handoff"
        )
        assert _minted(configure(w.ctx, w.q)) == {encode_hash_segment(w.c)}
        assert _resolved(w) == w.c


class TestR82RecoveryRootsTheCertifiedCheck:
    """`identity_r82_q_recovers_its_recovered_controller_again_past_a_foreign_entry`
    (H-2)."""

    def test_the_second_recovery_is_applied(self):
        w = _Anchor(82_300)
        k3_kp, k3 = signer(82_310)
        bind_peer(w.ctx.pathway, k3_kp)
        r1 = lifecycle(
            w.ctx.pathway, kind=KIND_ROTATION_RECOVERY,
            attesting=w.q, attested=k3, target_cert=w.cert, old_handle=w.c,
            signers=[(w.q_kp, w.q_h), (k3_kp, k3)],
        )
        assert process(w.ctx, r1)["status"] == 200
        # Q′ holds the contacts entry for k3 — seeded by whoever holds k3.
        q2_kp, q2_h = signer(82_320)
        bind_peer(w.ctx.pathway, q2_kp)
        q2 = quorum(w.ctx.pathway, [q2_h], 1, salt=82_320)
        pub = bind_publish(w.ctx.pathway, q2, [q2_h], 1, published_handle=k3)
        bootstrap(w.ctx.pathway, contacts_quorum_publish_path(k3), pub)
        k4_kp, k4 = signer(82_330)
        bind_peer(w.ctx.pathway, k4_kp)
        r2 = lifecycle(
            w.ctx.pathway, kind=KIND_ROTATION_RECOVERY,
            attesting=w.q, attested=k4, target_cert=r1, old_handle=k3,
            signers=[(w.q_kp, w.q_h), (k4_kp, k4)],
        )
        res = process(w.ctx, r2)
        assert res["status"] == 200, (
            "Q's recovery of its own recovery R (old_handle k3) was refused "
            f"while Q′ holds the contacts entry for k3: {res}"
        )
        assert len(_live(w, k4)) == 1


class TestR82SyncedRevocation:
    """`identity_r82_a_revocation_arriving_by_sync_ends_the_controller_cap`
    (H-3), its handoff control, and the one that does not verify."""

    def test_root(self):
        w = _Anchor(82_400)
        k_c = w.slot_cap(w.c)
        assert k_c is not None and not w.refused(k_c)
        _arrive_revocation(w, _revocation(w.q, w.cert), [(w.q_kp, w.q_h)])
        assert w.refused(k_c), "K_C answered 200 after Q's synced revocation"

    def test_after_a_handoff(self):
        w, _n_kp, _n, _h, caps_n = _handed_off(82_410)
        _arrive_revocation(w, _revocation(w.q, w.cert), [(w.q_kp, w.q_h)])
        assert all(w.refused(k) for k in caps_n), (
            "K_N answered 200 after Q's synced revocation of C"
        )

    def test_a_revocation_that_does_not_verify_ends_nothing(self):
        w = _Anchor(82_420)
        k_c = w.slot_cap(w.c)
        _arrive_revocation(w, _revocation(w.q, w.cert), [])
        assert not w.refused(k_c), "an unverified revocation ended a cap"

    def test_a_later_write_that_lets_it_count(self):
        """§7.14 item 3: *the obligation is on the outcome* — the revocation
        is bound unsigned, and its signature arrives in a later write."""
        w = _Anchor(82_430)
        k_c = w.slot_cap(w.c)
        rev = _revocation(w.q, w.cert)
        _arrive_revocation(w, rev, [])
        assert not w.refused(k_c)
        # The signature lands without a write of its own (the keeper's road),
        # and the next merge — about something else entirely — is the write at
        # which the revocation first counts.
        sign(w.ctx.pathway, w.q_kp, w.q_h, rev.compute_hash())
        assert not w.refused(k_c), "fixture: nothing has run the arm yet"
        other = Entity(type="test/unrelated", data={"n": 82_430})
        res = _arrive(w.ctx, {"test/unrelated": other.compute_hash()}, [other])
        assert res["status"] == 200, res
        assert w.refused(k_c), "the write at which it first counted ended nothing"


def _agent(w: _Anchor, signer_kp, signer_h: bytes, seed: int):
    agent_kp, agent = signer(seed)
    bind_peer(w.ctx.pathway, agent_kp)
    a = make_attestation(
        attesting=signer_h, attested=agent,
        properties={"kind": KIND_IDENTITY_CERT, "function": FUNCTION_AGENT,
                    "mode": MODE_INTERNAL},
    )
    bootstrap(w.ctx.pathway, cert_internal_path(a.compute_hash()), a)
    sign(w.ctx.pathway, signer_kp, signer_h, a.compute_hash())
    return agent, a


class TestRoleRecognition:
    """`role_recognition_follows_a_handoff_through_the_verifier` (H-4) and
    `role_recognition_refuses_a_chain_ending_at_an_untrusted_quorum`."""

    def test_an_agent_signed_by_the_new_key_is_recognized(self):
        w, n_kp, n, _h, _caps = _handed_off(82_500)
        agent, _a = _agent(w, n_kp, n, 82_520)
        assert recognize_identity_cert(w.ctx.pathway, agent)[0], (
            "an agent cert signed by N did not recognize its agent"
        )

    def test_an_agent_the_old_key_signed_is_still_recognized(self):
        w, _n_kp, _n, _h, _caps = _handed_off(82_530)
        agent, _a = _agent(w, w.c_kp, w.c, 82_540)
        assert recognize_identity_cert(w.ctx.pathway, agent)[0]

    def test_a_chain_ending_at_an_untrusted_quorum_is_refused(self):
        w = _Anchor(82_550)
        q2_kp, q2_h = signer(82_560)
        bind_peer(w.ctx.pathway, q2_kp)
        q2 = quorum(w.ctx.pathway, [q2_h], 1, salt=82_560)
        k_kp, k = signer(82_570)
        bind_peer(w.ctx.pathway, k_kp)
        _controller_cert(w.ctx, q2, k, q2_kp, q2_h)
        agent, a = _agent(w, k_kp, k, 82_580)
        assert identity_verify_cert(a, handler_ctx(w.ctx))[0], (
            "fixture: the agent cert must verify, or the row measures the "
            "verifier and not the recognizing quorum"
        )
        assert not recognize_identity_cert(w.ctx.pathway, agent)[0]

    def test_a_controller_certified_under_two_quorums(self):
        """go `-10-g` §4's trap: the untrusted quorum's cert is the one the
        walk tries first, and the agent is recognized anyway."""
        for salt in range(82_600, 82_700):
            w = _Anchor(82_590)
            q2_kp, q2_h = signer(salt)
            bind_peer(w.ctx.pathway, q2_kp)
            q2 = quorum(w.ctx.pathway, [q2_h], 1, salt=salt)
            other = _controller_cert(w.ctx, q2, w.c, q2_kp, q2_h)
            if other.compute_hash() < w.cert.compute_hash():
                break
        else:
            raise AssertionError("fixture: no salt sorted Q2's cert first")
        agent, _a = _agent(w, w.c_kp, w.c, 82_710)
        recognized, link = recognize_identity_cert(w.ctx.pathway, agent)
        assert recognized and link == w.cert.compute_hash()


class TestR83AnchorRevokesTheHandoff:
    """`identity_r83_the_anchors_revocation_of_the_handoff_ends_the_new_keys_cap`
    (H-6 ①), `…_by_its_new_key_ends_nothing` (②), and
    `identity_resolved_the_anchors_revocation_of_the_handoff_resolves_the_rotated_key` (⑦)."""

    def test_anchor(self):
        w, _n_kp, n, h, caps_n = _handed_off(83_000)
        _arrive_revocation(w, _revocation(w.q, h), [(w.q_kp, w.q_h)])
        assert all(w.refused(k) for k in caps_n), (
            "C presenting K_N (the revoked handoff's key's) answered 200"
        )
        assert _minted(configure(w.ctx, w.q)) == {encode_hash_segment(w.c)}
        assert _resolved(w) == w.c, (
            "after Q's revocation of C's handoff the resolver did not answer C"
        )
        assert _live(w, n) == []

    def test_by_its_new_key(self):
        w, n_kp, n, h, caps_n = _handed_off(83_100)
        _arrive_revocation(w, _revocation(n, h), [(n_kp, n)])
        assert not any(w.refused(k) for k in caps_n), (
            "k2's own revocation of H — neither its issuer nor the anchor — "
            "ended k2's cap"
        )
        assert _resolved(w) == n


class TestR83HandoffToAConfinedKey:
    """`identity_r83_a_handoff_to_a_confined_key_moves_nothing` (H-6 ③): §9.2
    is step 4a, and a walk asks it of every link."""

    def test_moves_nothing(self):
        w = _Anchor(83_200)
        s_kp, s = signer(83_210)
        bind_peer(w.ctx.pathway, s_kp)
        # s is confined: Q certifies it as an INTERNAL controller (not
        # handle-bearing), and that cert is then retired — an ended
        # controller stays in §9.2's set, and holds nothing.
        internal = _controller_cert(
            w.ctx, w.q, s, w.q_kp, w.q_h, mode=MODE_INTERNAL, bind=False,
        )
        bootstrap(
            w.ctx.pathway, cert_internal_path(internal.compute_hash()), internal,
        )
        sign(w.ctx.pathway, w.q_kp, w.q_h, internal.compute_hash())
        ret = lifecycle(
            w.ctx.pathway, kind=KIND_RETIREMENT, attesting=w.q,
            attested=s, target_cert=internal, signers=[(w.q_kp, w.q_h)],
        )
        assert process(w.ctx, ret)["status"] == 200
        # A `public` handoff of C to s: bound under `public/`, and s is one of
        # its entitled signers.
        h = lifecycle(
            w.ctx.pathway, kind=KIND_ROTATION_HANDOFF,
            attesting=w.c, attested=s, target_cert=w.cert,
            signers=[(w.c_kp, w.c), (s_kp, s)],
        )
        process(w.ctx, h)
        assert _controller_holders(w.q, handler_ctx(w.ctx)).holder_keys() == {w.c}
        assert _minted(configure(w.ctx, w.q)) == {encode_hash_segment(w.c)}, (
            "a configure after C's handoff to a confined key moved the function"
        )


class TestR83Order:
    """`identity_r83_a_cert_verifies_when_the_road_tried_first_is_revoked`
    (H-6 ④), `…_tried_second_…` (⑤) and `…_with_both_roads_revoked_is_refused`
    (⑥): no verdict depends on which chain is tried first."""

    def _rig(self, seed: int):
        w = _Anchor(seed)
        c2_kp, c2 = signer(seed + 10)
        bind_peer(w.ctx.pathway, c2_kp)
        _controller_cert(w.ctx, w.q, c2, w.q_kp, w.q_h)
        s_kp, s = signer(seed + 20)
        bind_peer(w.ctx.pathway, s_kp)
        roads = []
        for kp, issuer in ((w.c_kp, w.c), (c2_kp, c2)):
            x = make_attestation(
                attesting=issuer, attested=s,
                properties={"kind": KIND_IDENTITY_CERT,
                            "function": FUNCTION_CONTROLLER,
                            "mode": MODE_INTERNAL},
            )
            bootstrap(w.ctx.pathway, cert_internal_path(x.compute_hash()), x)
            sign(w.ctx.pathway, kp, issuer, x.compute_hash())
            roads.append(x)
        roads.sort(key=lambda x: x.compute_hash())
        _agent_h, a = _agent(w, s_kp, s, seed + 30)
        assert identity_verify_cert(a, handler_ctx(w.ctx))[0], "fixture"
        return w, roads, a

    def _revoke(self, w: _Anchor, x) -> None:
        rev = _revocation(w.q, x)
        rh = rev.compute_hash()
        path = canonical_storage_path(rev, handler_ctx(w.ctx))
        bootstrap(w.ctx.pathway, path, rev)
        sign(w.ctx.pathway, w.q_kp, w.q_h, rh)
        assert not identity_verify_cert(x, handler_ctx(w.ctx))[0], (
            "fixture: the anchor's revocation must refuse the link at step 3"
        )

    def test_first_road_revoked(self):
        w, (first, _second), a = self._rig(83_300)
        self._revoke(w, first)
        ok, why = identity_verify_cert(a, handler_ctx(w.ctx))
        assert ok, (
            "Q revoked the authorizing cert of S that a walk tries first, S's "
            f"other road is good, and S's agent cert was refused: {why}"
        )

    def test_second_road_revoked(self):
        w, (_first, second), a = self._rig(83_400)
        self._revoke(w, second)
        assert identity_verify_cert(a, handler_ctx(w.ctx))[0]

    def test_both_roads_revoked(self):
        w, roads, a = self._rig(83_500)
        for x in roads:
            self._revoke(w, x)
        ok, why = identity_verify_cert(a, handler_ctx(w.ctx))
        assert not ok and why == "chain_to_quorum_not_found", why


class TestLocalRevokeOfTheHandoff:
    """The anchor revoking H through `revoke_attestation` ends the same caps
    as the synced row: one arm, two sources."""

    def test_local(self):
        w, _n_kp, n, h, caps_n = _handed_off(83_600)
        shape = _revocation(w.q, h)
        sig = _sig(w.q_kp, w.q_h, shape.compute_hash())
        res = asyncio.run(identity_handler(
            "system/identity", "revoke_attestation",
            {"data": {
                "target_hash": h.compute_hash(), "reason": "cut-h",
                "included": [sig.to_dict()],
            }},
            handler_ctx(w.ctx),
        ))
        assert res["status"] == 200, res
        assert res["result"]["data"]["revocation_hash"] == shape.compute_hash(), (
            "fixture: the peer must author the anchor's revocation, the one "
            "the caller signed"
        )
        assert all(w.refused(k) for k in caps_n)
        assert _resolved(w) == w.c
        assert _live(w, n) == []


class TestARetirementAuthorizesNothing:
    """`SA-PY-126`: §3.6's `identity_find_authorizing` is the default minus
    ended certs, and the default returns a retirement (`attesting` Q,
    `attested` the retired key), which is a quorum link. py takes only the
    kinds that confer a function, so the walk cannot terminate at the
    retirement. The row is red with `KIND_RETIREMENT` added to
    `_AUTHORIZING_KINDS`."""

    def test_an_agent_cert_the_retired_key_signs_does_not_verify(self):
        w = _Anchor(83_700)
        ret = lifecycle(
            w.ctx.pathway, kind=KIND_RETIREMENT, attesting=w.q,
            attested=w.c, target_cert=w.cert, signers=[(w.q_kp, w.q_h)],
        )
        assert process(w.ctx, ret)["status"] == 200
        agent, a = _agent(w, w.c_kp, w.c, 83_710)
        ok, why = identity_verify_cert(a, handler_ctx(w.ctx))
        assert not ok, "an agent cert the retired key signed verified"
        assert why == "chain_to_quorum_not_found", why
        assert not recognize_identity_cert(w.ctx.pathway, agent)[0]
