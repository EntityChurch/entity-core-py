"""IDENTITY §3.6 step 5: a chain is walked once, and each link passes steps 1–4.

Repair set §7.7 (arch `ROUTING-2026-11-09-a-entity-core-go-cut-b-is-closed-eight-readings-are-ruled-create-quorum-loses-its-seed-and-the-chain-check-walks-once`
§2.1; cut D item D-1, relayed by go
`ROUTING-2026-11-09-c-entity-core-rust-entity-core-py-cut-b-is-closed-cut-d-starts-at-your-seats-and-the-mutual-pair-crashed-go`).

⛔ **The memoized build this seat shipped in cut B re-walked every link**, and
the walk is first-found, so link *i*'s own walk need not be the outer chain's
suffix. Two certs that each authorize the other's ``attesting`` re-entered the
outer cert, which was still in progress and so not memoized, and the recursion
had no bound. The rows here are go's two (`r77`), in-process, plus the rule-4
guard that no fixture reaches under one walk.
"""

from __future__ import annotations

import threading

import pytest

from entity_handlers.attestation import make_attestation
from entity_handlers.identity import (
    FUNCTION_CONTROLLER,
    KIND_IDENTITY_CERT,
    MODE_INTERNAL,
    cert_internal_path,
    identity_verify_cert,
)
from tests.identity_round_helpers import (
    bind_peer,
    bootstrap,
    cert,
    configure,
    make_ctx,
    quorum,
    sign,
    signer,
)


def _probe(attesting: bytes, attested: bytes):
    return make_attestation(
        attesting=attesting, attested=attested,
        properties={
            "kind": KIND_IDENTITY_CERT,
            "function": FUNCTION_CONTROLLER,
            "mode": MODE_INTERNAL,
        },
    )


def _bind_cert(ctx, attesting, attested, signers):
    return cert(
        ctx.pathway,
        attesting=attesting, attested=attested,
        function=FUNCTION_CONTROLLER, mode=MODE_INTERNAL,
        path=cert_internal_path(_probe(attesting, attested).compute_hash()),
        signers=signers,
    )


def _within(seconds: float, fn):
    """Run ``fn`` on a thread; a verdict, an exception, or ``"hung"``."""
    out: dict[str, object] = {}

    def run():
        try:
            out["verdict"] = fn()
        except BaseException as exc:  # noqa: BLE001 — the row reports it
            out["raised"] = exc

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(seconds)
    if t.is_alive():
        return "hung"
    if "raised" in out:
        return out["raised"]
    return out["verdict"]


class TestTheMutualPairVerifies:
    """go `r77` `_two_certs_authorizing_each_others_attesting_both_verify`.

    Every cert here is an ``internal`` controller cert, as in go's rows.

    E Q → K1, C Q → K2, A K1 → K2, B K2 → K1. Keys are drawn until, in
    ascending content-hash order (this seat's candidate order, and go's),
    A's walk is A → B → C and B's is B → A → E: so verifying A reaches B as a
    link, and B's own walk goes back through A.
    """

    def _fixture(self, ctx):
        f_kp, f_h = signer(77_000)
        bind_peer(ctx.pathway, f_kp)
        q = quorum(ctx.pathway, [f_h], 1, salt=77_000)
        for seed in range(77_001, 79_000, 2):
            k1_kp, k1 = signer(seed)
            k2_kp, k2 = signer(seed + 1)
            e, c = _probe(q, k1), _probe(q, k2)
            a, b = _probe(k1, k2), _probe(k2, k1)
            if (
                b.compute_hash() < e.compute_hash()
                and a.compute_hash() < c.compute_hash()
            ):
                break
        else:  # pragma: no cover — ~1 in 4 draws qualifies
            pytest.fail("no key pair gives the looping order")
        bind_peer(ctx.pathway, k1_kp)
        bind_peer(ctx.pathway, k2_kp)
        _bind_cert(ctx, q, k1, [(f_kp, f_h)])
        _bind_cert(ctx, q, k2, [(f_kp, f_h)])
        a = _bind_cert(ctx, k1, k2, [(k1_kp, k1)])
        b = _bind_cert(ctx, k2, k1, [(k2_kp, k2)])
        return a, b

    @pytest.mark.parametrize("which", ["A", "B"])
    def test_both_certs_verify(self, which):
        ctx = make_ctx()
        a, b = self._fixture(ctx)
        att = a if which == "A" else b
        verdict = _within(60.0, lambda: identity_verify_cert(att, ctx.handler))
        assert verdict == (True, None), (
            f"{which} is well-founded (its outer chain reaches Q); got "
            f"{verdict!r}. A RecursionError or a hang is the re-walk of "
            "repair set §7.7 rule 1"
        )


class TestAChainWhoseMiddleLinkIsRevokedFails:
    """go `r77` `_a_chain_whose_middle_link_its_anchor_revoked_does_not_verify`.

    Q = [F] is this reader's anchor. C1 Q → K1, C2 K1 → K2, C3 K2 → K3,
    C4 K3 → K4, all ``internal``: not handle-bearing, so the anchor for each
    is the reader's ``trusts_quorum`` (a ``public`` C2 would name K2, which Q
    never certified, and Q's revocation would rightly not count). Q revokes
    C2. A revocation by Q of a cert K1 issued is an
    authority revocation, which liveness never sees — only step 3 does, so a
    link check that skips step 3 lets C4 verify.
    """

    def _fixture(self, ctx, *, revoke: bool):
        f_kp, f_h = signer(77_500)
        bind_peer(ctx.pathway, f_kp)
        q = quorum(ctx.pathway, [f_h], 1, salt=77_500)
        configure(ctx, q)
        attesting, sigs, certs = q, [(f_kp, f_h)], []
        for i in range(1, 5):
            k_kp, k_h = signer(77_500 + i)
            bind_peer(ctx.pathway, k_kp)
            certs.append(_bind_cert(ctx, attesting, k_h, sigs))
            attesting, sigs = k_h, [(k_kp, k_h)]
        if revoke:
            target = certs[1]
            rev = make_attestation(
                attesting=q, attested=target.compute_hash(),
                properties={
                    "kind": "revocation",
                    "target_cert": target.compute_hash(),
                },
            )
            bootstrap(ctx.pathway, cert_internal_path(rev.compute_hash()), rev)
            sign(ctx.pathway, f_kp, f_h, rev.compute_hash())
        return certs

    def test_the_unrevoked_chain_verifies(self):
        ctx = make_ctx()
        certs = self._fixture(ctx, revoke=False)
        assert identity_verify_cert(certs[-1], ctx.handler) == (True, None)

    def test_a_revoked_middle_link_fails_the_chain(self):
        ctx = make_ctx()
        certs = self._fixture(ctx, revoke=True)
        assert identity_verify_cert(certs[1], ctx.handler) == (
            False, "authority_revoked",
        ), "the control: Q's revocation of C2 counts at this reader"
        valid, reason = identity_verify_cert(certs[-1], ctx.handler)
        assert valid is False, (
            "C2 is revoked by the anchor; a link check without step 3 "
            "lets the chain below it verify"
        )
        # Repair set §7.15 rule 1 (cut H-6): the walk keeps only links
        # `identity_verify_link` accepts, so a revoked link is no road at
        # all and `chain_link_invalid` folds into this reason.
        assert reason == "chain_to_quorum_not_found", reason


class TestAStatementReEnteredWhileInProgressDoesNotVerifyThere:
    """Repair set §7.7 rule 4, driven directly.

    Under one walk no fixture above re-enters (go found the same: *"no test
    reaches it"*), so this row re-enters from inside step 3. It measures the
    guard, not a road to it.
    """

    def test_the_inner_call_fails_and_the_outer_verdict_stands(
        self, monkeypatch,
    ):
        import entity_handlers.identity as identity

        ctx = make_ctx()
        certs = TestAChainWhoseMiddleLinkIsRevokedFails()._fixture(
            ctx, revoke=False,
        )
        subject = certs[-1]
        inner: list[tuple[bool, str | None]] = []
        real = identity.find_revocations_for

        def reentering(target_hash, c):
            if target_hash == subject.compute_hash() and not inner:
                inner.append(identity.identity_verify_cert(subject, c))
            return real(target_hash, c)

        monkeypatch.setattr(identity, "find_revocations_for", reentering)
        assert identity_verify_cert(subject, ctx.handler) == (True, None)
        assert inner == [(False, identity.REASON_REENTERED)], inner

    def test_nothing_is_kept_past_one_verification(self, monkeypatch):
        """Rule 3: *nothing is kept past it.* A second top-level call sees
        the revocation bound between the two."""
        ctx = make_ctx()
        certs = TestAChainWhoseMiddleLinkIsRevokedFails()._fixture(
            ctx, revoke=False,
        )
        assert identity_verify_cert(certs[-1], ctx.handler) == (True, None)
        f_kp, f_h = signer(77_500)
        q = certs[0].data["attesting"]
        rev = make_attestation(
            attesting=q, attested=certs[1].compute_hash(),
            properties={
                "kind": "revocation", "target_cert": certs[1].compute_hash(),
            },
        )
        bootstrap(ctx.pathway, cert_internal_path(rev.compute_hash()), rev)
        sign(ctx.pathway, f_kp, f_h, rev.compute_hash())
        valid, reason = identity_verify_cert(certs[-1], ctx.handler)
        assert (valid, reason) == (False, "chain_to_quorum_not_found")
