"""F159 — a signature that does not verify must not hide one that does.

§5.2 (`ENTITY-CORE-PROTOCOL` 0.8.3.29): *"Every verification by a named
signer is `signature_verifies(target, signer_id, signer, included)`: true
when **any** signature in `included` with that target **and** that signer
verifies."*

.. rubric:: The defect, and why no honest test could see it

A lookup that takes the **first** signature it finds and then verifies only
that one. `included` is **outside the signed root**, so the author's own
signature cannot stop a second one being added — a carrier of a carried
request, or anyone on the path over a binding that is not secure, writes it.

* a decoy naming **another signer** fails a by-target lookup's signer test;
* a decoy naming the **right signer** that does not verify fails a by-signer
  lookup's verify.

**Either way an honest request is denied.** Every honest input still has a
verifying signature, so the whole suite — 5,583 rows here — was green with
the defect live at six sites.

.. rubric:: ⛔ Why this is WORSE at this seat than at go

go reads `included` in Go's randomized map order, so its decoys denied an
honest chain **about half the time** (go `13352ad`, which is why go plants 16
decoys and verifies 8 times). `Envelope.included` here is a **list in the
received map's order**, which is ECF §1.3 key order — length, then bytes.
So an attacker who grinds a decoy whose `content_hash` sorts below the real
signature's wins **every time**. `test_the_attack_is_deterministic_on_this_seat`
is that claim, measured rather than asserted.

.. rubric:: The six sites, and that arch's list names four

Arch and go name four: the single-signer chain link, the multi-signature
link, the multi-signature root, and the writer check. Two more are live
here and are the same shape:

* **the request's own signature** (§5.2 step 2 / D-5) — go had this one
  right already; this seat did not, and it is the one a plain `401` reaches;
* **the session proof** (§4.6 step 2) — routed to arch and go as a fifth
  site. It matters because *"any failure ends the session with no frame"*,
  so one planted signature ends the handshake at both ends, and because
  `plain` is built in this same round.

Every row below goes **red** with its fix reverted; each names which line to
revert in its docstring.
"""

from __future__ import annotations

import os
from typing import Any

from entity_core.capability.delegation import (
    check_creator_authority,
    find_signatures_by_signer,
    verify_capability_chain,
)
from entity_core.capability.token import CapabilityToken, Grant, MultiGranter
from entity_core.crypto.identity import Keypair
from entity_core.protocol.auth import (
    create_identity_entity,
    create_signature_entity,
    verify_request_integrity,
)
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import Execute
from entity_core.utils.ecf import ecf_decode, ecf_encode

#: go plants 16 decoys and verifies 8 times, because its exposure is a coin.
#: Ours is deterministic, so the count buys something different: it makes
#: *"the real signature is somewhere in a crowd"* the input, which is the
#: shape a by-signer lookup with a hash map would still pass on.
DECOYS = 16


def _peer() -> tuple[Keypair, dict[str, Any], bytes]:
    kp = Keypair.generate()
    identity = create_identity_entity(kp).to_dict(include_hash=True)
    return kp, identity, identity["content_hash"]


def _wire(entity_dict: dict[str, Any]) -> dict[str, Any]:
    """Attach a `content_hash` to a bare `{type, data}` dict."""
    from entity_core.utils.ecf import compute_ecf_hash

    out = dict(entity_dict)
    out["content_hash"] = compute_ecf_hash(
        {"type": entity_dict["type"], "data": entity_dict["data"]},
    )
    return out


def _decoy(target: bytes, signer: bytes, *, nonce: bytes) -> dict[str, Any]:
    """A `system/signature` over *target* naming *signer* that does NOT verify.

    `signature` is random, so each nonce yields a different `content_hash` —
    which is what lets the test grind one that sorts first. This is exactly
    the attacker's own instrument: nothing here is privileged.
    """
    return Entity(
        type="system/signature",
        data={
            "target": target,
            "signer": signer,
            "signature": nonce + os.urandom(64 - len(nonce)),
            "algorithm": "ed25519",
        },
    ).to_dict(include_hash=True)


def _decoys(target: bytes, signer: bytes, count: int = DECOYS) -> list[dict[str, Any]]:
    return [
        _decoy(target, signer, nonce=i.to_bytes(4, "big"))
        for i in range(count)
    ]


def _sorting_below(
    target: bytes, signer: bytes, real_hash: bytes,
) -> dict[str, Any]:
    """A decoy ground until its `content_hash` sorts BELOW *real_hash*.

    ECF §1.3 orders map keys by length then bytes, and every content hash
    here is the same length — so "sorts below" is a plain byte compare, and
    a few hundred tries always find one. That is the whole cost of the
    attack.
    """
    for _attempt in range(10_000):
        candidate = _decoy(target, signer, nonce=os.urandom(8))
        if bytes(candidate["content_hash"]) < bytes(real_hash):
            return candidate
    raise AssertionError("could not grind a lower-sorting decoy")


# ---------------------------------------------------------------------------
# Site 1 — the request's own signature (§5.2 step 2, D-5)
# ---------------------------------------------------------------------------


def _authored_request(kp: Keypair, identity: dict[str, Any], identity_hash: bytes):
    """An honest request, built by the production constructor.

    `create_authenticated_request` is used rather than a hand-built envelope
    so that the decoys are the *only* thing the test adds: if the honest
    half were assembled here it could drift from what this peer sends.
    """
    from entity_core.protocol.auth import create_authenticated_request

    token = CapabilityToken(
        grants=[Grant.create(handlers=["*"], resources=["*"], operations=["*"])],
        granter=identity_hash,
        grantee=identity_hash,
        created_at=1_700_000_000_000,
    )
    cap = _wire(token.to_entity())
    cap_sig = create_signature_entity(
        kp, target_hash=cap["content_hash"], signer_identity_hash=identity_hash,
    ).to_dict(include_hash=True)
    execute = Execute(
        request_id="f159-1",
        uri=f"entity://{kp.peer_id}/system/tree",
        operation="get",
        params={},
        audience=kp.peer_id,
    )
    envelope = create_authenticated_request(
        kp, execute, cap, [cap_sig], audience=kp.peer_id,
    ).to_envelope()
    root_hash = _as_bytes(envelope.root["content_hash"])
    return envelope, root_hash


def _as_bytes(value: Any) -> bytes:
    from entity_core.utils.ecf import normalize_hash

    return bytes(normalize_hash(value))


def _reordered(envelope: Envelope, decoys: list[dict[str, Any]], where: str) -> Envelope:
    """The same envelope with *decoys* placed before or after the honest set."""
    honest = list(envelope.included)
    included = [*decoys, *honest] if where == "first" else [*honest, *decoys]
    return Envelope(root=envelope.root, included=included)


class TestTheRequestsOwnSignature:
    """`auth.verify_request_integrity` — §5.2 step 2 / D-5.

    Revert by restoring `envelope.find_signature_for_target(execute_hash)`
    plus the `sig_signer == author` and single-verify arms.
    """

    def _verify(self, kp: Keypair, envelope: Envelope):
        return verify_request_integrity(
            envelope, now=1_700_000_000_000, local_peer_id=kp.peer_id, holds_issuance_record=None,
        )

    def test_control_an_honest_request_verifies(self):
        kp, identity, ih = _peer()
        envelope, _root_hash = _authored_request(kp, identity, ih)
        result = self._verify(kp, envelope)
        assert result.valid, result.error

    def test_a_decoy_by_another_signer_does_not_deny_the_request(self):
        """The by-target lookup's failure mode: a stranger's signature."""
        kp, identity, ih = _peer()
        _s_kp, stranger_identity, stranger_hash = _peer()
        envelope, root_hash = _authored_request(kp, identity, ih)
        for where in ("first", "last"):
            decoys = [
                *_decoys(root_hash, stranger_hash),
                stranger_identity,
            ]
            result = self._verify(kp, _reordered(envelope, decoys, where))
            assert result.valid, (where, result.error)

    def test_a_forged_decoy_naming_the_author_does_not_deny_the_request(self):
        """The by-signer lookup's failure mode: the right name, bad bytes."""
        kp, identity, ih = _peer()
        envelope, root_hash = _authored_request(kp, identity, ih)
        for where in ("first", "last"):
            result = self._verify(
                kp, _reordered(envelope, _decoys(root_hash, ih), where),
            )
            assert result.valid, (where, result.error)

    def test_fail_closed_decoys_with_no_real_signature_are_refused(self):
        """The half a permissive fix would break."""
        kp, identity, ih = _peer()
        envelope, root_hash = _authored_request(kp, identity, ih)
        honest_without_root_sig = [
            e for e in envelope.included
            if not (
                e.get("type") == "system/signature"
                and _as_bytes(e["data"]["target"]) == root_hash
            )
        ]
        stripped = Envelope(
            root=envelope.root,
            included=[*honest_without_root_sig, *_decoys(root_hash, ih)],
        )
        result = self._verify(kp, stripped)
        assert not result.valid
        assert result.error_code == "authentication_failed"

    def test_the_attack_is_deterministic_on_this_seat(self):
        """⛔ The claim that this was never a coin here — measured.

        A decoy ground to sort below the real signature arrives **first**
        after a real ECF round trip through `Envelope`, every time. go's
        exposure was order-dependent on a randomized map; ours was not,
        which is why *"every test passed"* was even weaker evidence here.
        """
        kp, identity, ih = _peer()
        envelope, root_hash = _authored_request(kp, identity, ih)
        real = next(
            e for e in envelope.included
            if e.get("type") == "system/signature"
            and _as_bytes(e["data"]["target"]) == root_hash
        )
        decoy = _sorting_below(root_hash, ih, _as_bytes(real["content_hash"]))

        for _ in range(8):
            # A REAL ECF round trip, because the ordering claim is about
            # the wire: `to_dict()`/`from_dict()` alone preserve insertion
            # order and would make the test pass for the wrong reason. The
            # attacker writes canonical ECF, so the lowest key goes first.
            wire = ecf_encode(_reordered(envelope, [decoy], "last").to_dict())
            received = Envelope.from_dict(ecf_decode(wire))
            over_the_root = [
                e for e in received.included
                if e.get("type") == "system/signature"
                and _as_bytes(e["data"]["target"]) == root_hash
            ]
            # The attacker's entry is the one a first-match lookup takes,
            # though it was appended last.
            assert _as_bytes(over_the_root[0]["content_hash"]) == _as_bytes(
                decoy["content_hash"],
            )
            # And it still does not deny the request.
            assert self._verify(kp, received).valid


# ---------------------------------------------------------------------------
# Sites 2 and 3 — the chain: a single-signer link, a multi-signature link
# ---------------------------------------------------------------------------


def _finders(included: list[dict[str, Any]]):
    by_hash = {bytes(e["content_hash"]): e for e in included}

    def lookup(h: bytes) -> dict[str, Any] | None:
        return by_hash.get(bytes(h))

    def find_sigs(target: bytes, signer: bytes) -> list[dict[str, Any]]:
        return find_signatures_by_signer(target, signer, included)

    return lookup, find_sigs


class TestTheSingleSignerChainLink:
    """`delegation.verify_capability_chain`, single-sig arm.

    Revert by restoring `find_signature(current_hash)` — the first
    signature over the link **by target alone**.
    """

    def _root(self, kp, identity_hash):
        token = CapabilityToken(
            grants=[Grant.create(handlers=["*"], resources=["*"], operations=["*"])],
            granter=identity_hash,
            grantee=identity_hash,
            created_at=1_700_000_000_000,
        )
        return _wire(token.to_entity())

    def test_control(self):
        kp, identity, ih = _peer()
        cap = self._root(kp, ih)
        sig = create_signature_entity(
            kp, target_hash=cap["content_hash"], signer_identity_hash=ih,
        ).to_dict(include_hash=True)
        included = [identity, cap, sig]
        lookup, find_sigs = _finders(included)
        assert verify_capability_chain(cap, lookup, find_sigs, kp.peer_id, holds_issuance_record=None).valid

    def test_a_strangers_signature_over_the_link_does_not_deny_it(self):
        kp, identity, ih = _peer()
        _s_kp, stranger_identity, stranger_hash = _peer()
        cap = self._root(kp, ih)
        sig = create_signature_entity(
            kp, target_hash=cap["content_hash"], signer_identity_hash=ih,
        ).to_dict(include_hash=True)
        included = [
            *_decoys(cap["content_hash"], stranger_hash),
            stranger_identity,
            identity,
            cap,
            sig,
        ]
        lookup, find_sigs = _finders(included)
        result = verify_capability_chain(cap, lookup, find_sigs, kp.peer_id, holds_issuance_record=None)
        assert result.valid, result.error

    def test_a_forged_signature_naming_the_granter_does_not_deny_it(self):
        kp, identity, ih = _peer()
        cap = self._root(kp, ih)
        sig = create_signature_entity(
            kp, target_hash=cap["content_hash"], signer_identity_hash=ih,
        ).to_dict(include_hash=True)
        for order in ("first", "last"):
            decoys = _decoys(cap["content_hash"], ih)
            base = [identity, cap, sig]
            included = [*decoys, *base] if order == "first" else [*base, *decoys]
            lookup, find_sigs = _finders(included)
            result = verify_capability_chain(cap, lookup, find_sigs, kp.peer_id, holds_issuance_record=None)
            assert result.valid, (order, result.error)

    def test_fail_closed_decoys_alone_refuse_the_chain(self):
        kp, identity, ih = _peer()
        cap = self._root(kp, ih)
        included = [
            identity,
            cap,
            *_decoys(cap["content_hash"], ih),
        ]
        lookup, find_sigs = _finders(included)
        assert not verify_capability_chain(cap, lookup, find_sigs, kp.peer_id, holds_issuance_record=None).valid


class TestTheMultiSignatureConstituents:
    """The multi-sig link and root arms, plus the writer check."""

    def _world(self, threshold: int = 2):
        local, local_id, local_hash = _peer()
        b, b_id, b_hash = _peer()
        c, c_id, c_hash = _peer()
        signers = sorted([local_hash, b_hash, c_hash])
        token = CapabilityToken(
            grants=[Grant.create(handlers=["*"], resources=["*"], operations=["*"])],
            granter=MultiGranter(signers=signers, threshold=threshold).to_dict(),
            grantee=local_hash,
            created_at=1_700_000_000_000,
        )
        cap = _wire(token.to_entity())
        identities = [
            local_id,
            b_id,
            c_id,
        ]
        return (local, local_hash), (b, b_hash), (c, c_hash), cap, identities

    def test_control_the_threshold_is_met(self):
        (local, lh), (b, bh), _c, cap, identities = self._world()
        sigs = [
            create_signature_entity(
                kp, target_hash=cap["content_hash"], signer_identity_hash=h,
            ).to_dict(include_hash=True)
            for kp, h in ((local, lh), (b, bh))
        ]
        included = [*identities, cap, *sigs]
        lookup, find_sigs = _finders(included)
        assert verify_capability_chain(
            cap, lookup, find_sigs, local.peer_id, local_identity_hash=lh, holds_issuance_record=None,
        ).valid

    def test_a_decoy_by_a_real_constituent_does_not_hold_the_count_down(self):
        """⛔ The multi-sig arm's F159: a decoy naming a constituent who DID sign.

        Revert by restoring `sig = find_signature_by_signer(...)` followed
        by a single `_verify_signer_signed_target`.
        """
        (local, lh), (b, bh), _c, cap, identities = self._world()
        sigs = [
            create_signature_entity(
                kp, target_hash=cap["content_hash"], signer_identity_hash=h,
            ).to_dict(include_hash=True)
            for kp, h in ((local, lh), (b, bh))
        ]
        for order in ("first", "last"):
            decoys = [
                *_decoys(cap["content_hash"], lh, count=DECOYS // 2),
                *_decoys(cap["content_hash"], bh, count=DECOYS // 2),
            ]
            base = [*identities, cap, *sigs]
            included = [*decoys, *base] if order == "first" else [*base, *decoys]
            lookup, find_sigs = _finders(included)
            result = verify_capability_chain(
                cap, lookup, find_sigs, local.peer_id, local_identity_hash=lh, holds_issuance_record=None,
            )
            assert result.valid, (order, result.error)

    def test_fail_closed_a_decoy_does_not_count_toward_the_threshold(self):
        """One real signature plus decoys is still below a threshold of 2."""
        (local, lh), (b, bh), _c, cap, identities = self._world()
        real = create_signature_entity(
            local, target_hash=cap["content_hash"], signer_identity_hash=lh,
        ).to_dict(include_hash=True)
        included = [
            *identities, cap, real, *_decoys(cap["content_hash"], bh),
        ]
        lookup, find_sigs = _finders(included)
        result = verify_capability_chain(
            cap, lookup, find_sigs, local.peer_id, local_identity_hash=lh, holds_issuance_record=None,
        )
        assert not result.valid
        assert "threshold" in (result.error or "").lower(), result.error

    def test_the_multisig_root_arm_this_peer_has_signed(self):
        """Site 4: *"and the local peer has signed"* — keystone's C-2.

        A decoy naming this peer is writable by anyone, since a peer's
        `system/peer` is public. Revert at the root arm's
        `find_signature_by_signer(current_hash, local_identity_hash)`.
        """
        (local, lh), (b, bh), _c, cap, identities = self._world()
        real = [
            create_signature_entity(
                kp, target_hash=cap["content_hash"], signer_identity_hash=h,
            ).to_dict(include_hash=True)
            for kp, h in ((local, lh), (b, bh))
        ]
        included = [
            *_decoys(cap["content_hash"], lh),
            *identities,
            cap,
            *real,
        ]
        lookup, find_sigs = _finders(included)
        result = verify_capability_chain(
            cap, lookup, find_sigs, local.peer_id, local_identity_hash=lh, holds_issuance_record=None,
        )
        assert result.valid, result.error

    def test_the_writer_check(self):
        """Site 5: `check_creator_authority`'s strict-with-signature arm."""
        (local, lh), (b, bh), _c, cap, identities = self._world()
        real = create_signature_entity(
            b, target_hash=cap["content_hash"], signer_identity_hash=bh,
        ).to_dict(include_hash=True)
        included = [
            *_decoys(cap["content_hash"], bh),
            *identities,
            cap,
            real,
        ]
        lookup, find_sigs = _finders(included)
        found = check_creator_authority(
            cap, bh, lookup,
            find_signatures_by_signer=find_sigs,
            identity_lookup=lookup,
        )
        assert found.found, "a writer who signed was denied by a decoy"

    def test_the_writer_check_fails_closed(self):
        """A writer in `signers` with only decoys is still not found."""
        (local, lh), (b, bh), (c, ch), cap, identities = self._world()
        included = [*identities, cap, *_decoys(cap["content_hash"], ch)]
        lookup, find_sigs = _finders(included)
        found = check_creator_authority(
            cap, ch, lookup,
            find_signatures_by_signer=find_sigs,
            identity_lookup=lookup,
        )
        assert not found.found


# ---------------------------------------------------------------------------
# Site 6 — the session proof (§4.6 step 2). NOT on arch's list.
# ---------------------------------------------------------------------------


class TestTheSessionProof:
    """`session_proof.verify_session_proof` — the fifth site, routed out.

    ⛔ *"Any failure ends the session with no frame"* (§4.7), so a planted
    signature here is a **handshake denial at both ends**, not a refused
    request. Unreachable over `ecs`, reachable by anyone over `plain`.
    """

    def _proof(self, channel: str = "ecs"):
        from entity_core.protocol.session_proof import (
            ROLE_RESPONDER,
            build_session_proof,
        )

        kp = Keypair.generate()
        binding = b"\x11" * 32
        declarations = b"\x00" + b"\x22" * 32
        parts = build_session_proof(
            kp, ROLE_RESPONDER, binding, channel, declarations,
        )
        return kp, binding, declarations, parts

    def _verify(self, kp, binding, declarations, included, channel="ecs"):
        from entity_core.protocol.session_proof import (
            ROLE_RESPONDER,
            verify_session_proof,
        )

        return verify_session_proof(
            included=included,
            expected_role=ROLE_RESPONDER,
            expected_peer_id=kp.peer_id,
            expected_binding=binding,
            expected_channel=channel,
            expected_declarations=declarations,
            public_key=kp.public_key_bytes(),
            key_type=kp.key_type,
        )

    def test_control_an_honest_proof_verifies(self):
        kp, binding, declarations, parts = self._proof()
        assert self._verify(kp, binding, declarations, parts.included()) is None

    def test_a_planted_signature_does_not_end_the_handshake(self):
        kp, binding, declarations, parts = self._proof()
        proof_hash = parts.proof_hash
        signer_hash = parts.identity.compute_hash()
        for order in ("first", "last"):
            decoys = [
                *_decoys(proof_hash, signer_hash, count=DECOYS // 2),
                *_decoys(proof_hash, b"\x00" + b"\x99" * 32, count=DECOYS // 2),
            ]
            honest = parts.included()
            included = [*decoys, *honest] if order == "first" else [*honest, *decoys]
            defect = self._verify(kp, binding, declarations, included)
            assert defect is None, (order, defect)

    def test_a_decoy_cannot_carry_another_key_type_past_the_check(self):
        """The `algorithm` test had to move inside the quantifier.

        A decoy claiming `algorithm: "ed448"` must not refuse a proof an
        honest ed25519 signature discharges — judging the field against
        whichever candidate a lookup picked is the same defect recoated.
        """
        kp, binding, declarations, parts = self._proof()
        mistyped = Entity(
            type="system/signature",
            data={
                "target": parts.proof_hash,
                "signer": parts.identity.compute_hash(),
                "signature": os.urandom(64),
                "algorithm": "ed448",
            },
        ).to_dict(include_hash=True)
        included = [mistyped, *parts.included()]
        assert self._verify(kp, binding, declarations, included) is None

    def test_fail_closed_decoys_alone_still_fail_the_proof(self):
        kp, binding, declarations, parts = self._proof()
        signer_hash = parts.identity.compute_hash()
        included = [
            parts.identity.to_dict(),
            parts.proof.to_dict(),
            *_decoys(parts.proof_hash, signer_hash),
        ]
        assert self._verify(kp, binding, declarations, included) is not None
