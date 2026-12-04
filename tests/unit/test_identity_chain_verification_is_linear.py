"""IDENTITY §3.6 step 5, read literally, is exponential in the chain's length.

go `ROUTING-2026-11-07-d-entity-core-rust-entity-core-py-cut-b-starts-at-your-seats-the-rows-that-measure-it-and-an-exponential-chain-check-to-look-for`
§3 (`G-07d-2`): *"`for link in chain[1:]: identity_verify_cert(link)`, and each
of those walks and verifies its own chain again."* At go an 18-link chain took
35 s.

⛔ **It was present here, in exactly that shape**: `identity_verify_cert`
re-entered itself for each link, and each re-entry walked and verified its own
chain. Any caller who can create attestations could pin the peer's CPU with
about two dozen certs it signs itself.

The fix keeps each completed verdict for the length of one top-level
verification. One verification sees one state, so a link's verdict cannot
change inside it.

The fixture is go's X-10′ row (`identity_chain_of_32_accepted_33_refused`):
Q = [F]; C1 is Q's controller cert for K1; Ci is K(i−1)'s sub-controller cert
for Ki.
"""

from __future__ import annotations

import time

from entity_handlers.attestation import make_attestation
from entity_handlers.identity import (
    FUNCTION_CONTROLLER,
    KIND_IDENTITY_CERT,
    MODE_PUBLIC,
    cert_public_path,
    identity_verify_cert,
)
from tests.identity_round_helpers import bind_peer, cert, make_ctx, quorum, signer


def _chain(ctx, n: int, salt: int):
    f_kp, f_h = signer(salt)
    bind_peer(ctx.pathway, f_kp)
    q = quorum(ctx.pathway, [f_h], 1, salt=salt)
    attesting, sigs = q, [(f_kp, f_h)]
    certs = []
    for i in range(1, n + 1):
        k_kp, k_h = signer(salt + i)
        bind_peer(ctx.pathway, k_kp)
        probe = make_attestation(
            attesting=attesting, attested=k_h,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_PUBLIC,
            },
        )
        certs.append(cert(
            ctx.pathway,
            attesting=attesting, attested=k_h,
            function=FUNCTION_CONTROLLER, mode=MODE_PUBLIC,
            path=cert_public_path(probe.compute_hash()),
            signers=sigs,
        ))
        attesting, sigs = k_h, [(k_kp, k_h)]
    return certs


class TestTheChainCheckIsNotExponential:
    def test_a_32_attestation_chain_verifies_quickly(self):
        ctx = make_ctx()
        certs = _chain(ctx, 32, 21_000)
        start = time.monotonic()
        valid, reason = identity_verify_cert(certs[-1], ctx.handler)
        elapsed = time.monotonic() - start
        assert valid is True, reason
        assert elapsed < 10.0, (
            f"a 32-attestation chain took {elapsed:.1f} s; the step-5 "
            "re-verify is exponential again"
        )

    def test_a_33_attestation_chain_is_refused(self):
        ctx = make_ctx()
        certs = _chain(ctx, 33, 22_000)
        valid, _reason = identity_verify_cert(certs[-1], ctx.handler)
        assert valid is False

    def test_a_broken_inner_link_still_fails_the_whole_chain(self):
        """The memo must not hide a link's failure: drop K5's signature on C6
        and the chain's head no longer verifies."""
        ctx = make_ctx()
        certs = _chain(ctx, 8, 23_000)
        target = certs[5].compute_hash()
        for uri, bound in list(ctx.pathway.entity_tree.all_bindings()):
            entity = ctx.pathway.content_store.get(bound)
            if (
                entity is not None
                and entity.type == "system/signature"
                and entity.data.get("target") == target
            ):
                ctx.pathway.entity_tree.remove(uri)
        assert identity_verify_cert(certs[5], ctx.handler)[0] is False
        assert identity_verify_cert(certs[-1], ctx.handler)[0] is False
