"""Layer A — the session proof (§4.6, K-1) and §4.7's first-frame checks.

A proof *"cannot be reflected (`role`), replayed on another session
(`binding`), or claimed by another key (`peer_id`)"*, and under the channel
proposal's K-1 it names the binding its value came from (`channel`). Each of
those four clauses is one row here, because each is a distinct attack and a
verifier can satisfy three of them while missing the fourth.

.. rubric:: Every failure in this file is a SILENT close

§4.7: *"any failure ends the session with no frame: the initiator is
answering no request."* So these refusals are observable only as a dropped
connection and a log line, which is exactly why the predicate is one function
with a stated reason rather than a `bool` at each call site — the reason is
the entire instrument.
"""

from __future__ import annotations

import time

from entity_core.channel import DEFAULT_CHANNEL
from entity_core.crypto.identity import Keypair
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.first_frame import (
    HELLO_TYPE,
    build_responder_first_frame,
    first_frame_defect,
    hello_membership_defect,
)
from entity_core.protocol.session_proof import (
    PROOF_TYPE,
    ROLE_INITIATOR,
    ROLE_RESPONDER,
    build_session_proof,
    find_session_proof,
    verify_session_proof,
)
from entity_core.utils.ecf import ALG_ECFV1_SHA256

_BINDING = bytes(range(32))
_OTHER_BINDING = bytes(reversed(range(32)))
_PROTOCOLS = ["entity-core/1.0"]

#: A stand-in declaration hash for the rows that are **not** about K-2. It is
#: a value, not a shape: these rows build a proof directly rather than off a
#: `hello`, so what matters is only that the proof's `declarations` and the
#: verifier's expectation are the same value. K-2's own arms live in
#: `test_k2_the_proof_covers_the_declarations.py`.
_DECLS = b"\x00" + bytes(range(1, 33))


def _frame(keypair: Keypair, binding: bytes = _BINDING, **kw) -> Envelope:
    return build_responder_first_frame(
        keypair, binding,
        protocols=kw.pop("protocols", _PROTOCOLS),
        now_ms=kw.pop("now_ms", int(time.time() * 1000)),
        **kw,
    )


# ---------------------------------------------------------------------------
# The proof's four clauses
# ---------------------------------------------------------------------------


def test_a_sound_proof_verifies() -> None:
    kp = Keypair.generate()
    parts = build_session_proof(kp, ROLE_INITIATOR, _BINDING, DEFAULT_CHANNEL, _DECLS)
    assert verify_session_proof(
        parts.included(),
        expected_role=ROLE_INITIATOR,
        expected_peer_id=kp.peer_id,
        expected_binding=_BINDING,
        expected_channel=DEFAULT_CHANNEL,
        expected_declarations=_DECLS,
        public_key=kp.public_key_bytes(),
        key_type=kp.key_type,
    ) is None


def test_a_reflected_proof_is_refused() -> None:
    """`role` — the initiator's own proof, played back at it.

    Without this clause an active party completes the exchange with each end
    and relays the *other end's* proof, and both sides authenticate
    themselves.
    """
    kp = Keypair.generate()
    parts = build_session_proof(kp, ROLE_INITIATOR, _BINDING, DEFAULT_CHANNEL, _DECLS)
    defect = verify_session_proof(
        parts.included(),
        expected_role=ROLE_RESPONDER,  # the verifier wanted the other role
        expected_peer_id=kp.peer_id,
        expected_binding=_BINDING,
        expected_channel=DEFAULT_CHANNEL,
        expected_declarations=_DECLS,
        public_key=kp.public_key_bytes(),
        key_type=kp.key_type,
    )
    assert defect is not None and "role" in defect


def test_a_proof_from_another_session_is_refused() -> None:
    """`binding` — this is the whole anti-replay mechanism.

    It replaces the issued nonce 0.8.3.26 retired. A proof is valid only
    under its own channel's binding value, and the two differ by
    construction because a party that completes each half separately cannot
    make them equal.
    """
    kp = Keypair.generate()
    parts = build_session_proof(kp, ROLE_INITIATOR, _OTHER_BINDING, DEFAULT_CHANNEL, _DECLS)
    defect = verify_session_proof(
        parts.included(),
        expected_role=ROLE_INITIATOR,
        expected_peer_id=kp.peer_id,
        expected_binding=_BINDING,
        expected_channel=DEFAULT_CHANNEL,
        expected_declarations=_DECLS,
        public_key=kp.public_key_bytes(),
        key_type=kp.key_type,
    )
    assert defect is not None and "binding" in defect


def test_a_proof_naming_another_binding_is_refused() -> None:
    """**K-1** — `channel` is in the signed bytes and is checked.

    *"The signature then names the protocol its value came from, and does not
    rest on two different bindings' 32-byte values never colliding."* A proof
    with **no** `channel` fails the same way, which is the DRAFT 2 sentence:
    *"a session proof with no `channel`, or one naming a binding other than
    the one the session runs, is a failed proof."*
    """
    kp = Keypair.generate()
    parts = build_session_proof(kp, ROLE_INITIATOR, _BINDING, "tls13", _DECLS)
    defect = verify_session_proof(
        parts.included(),
        expected_role=ROLE_INITIATOR,
        expected_peer_id=kp.peer_id,
        expected_binding=_BINDING,
        expected_channel=DEFAULT_CHANNEL,
        expected_declarations=_DECLS,
        public_key=kp.public_key_bytes(),
        key_type=kp.key_type,
    )
    assert defect is not None and "channel" in defect


def test_an_absent_channel_is_a_failed_proof_since_the_fold() -> None:
    """⭐ **THE SWITCH.** Two rows here asserted the opposite, and were right.

    They were `test_an_absent_channel_is_accepted_until_gos_oracle_carries_k1`
    and `test_a_peer_that_has_not_built_k1_still_authenticates`, and the
    second named the cost exactly: *"this is the `401` go's
    `authenticate_response_status` row measured."* K-1 was oracle-first, so
    for a while a py proof carrying `channel` and a go verifier that did not
    expect it were a two-seat divergence on a correct signature, and
    requiring the field would have refused a conformant `0.8.3.26` peer.

    `0.8.3.27` folds K-1 and is a declared wire break with `0.8.3.26`. An
    absent `channel` is a failed proof, on every binding, with no trigger
    left to read.
    """
    kp = Keypair.generate()
    from entity_core.protocol.auth import (
        create_peer_entity,
        create_signature_entity,
    )

    # A WHOLE proof with no `channel`, signed over its own bytes — so step 2
    # passes and the refusal below is the `channel` clause itself rather than
    # a signature that no longer covers what it is presented with.
    proof = Entity(
        type=PROOF_TYPE,
        data={
            "role": ROLE_INITIATOR,
            "peer_id": kp.peer_id,
            "binding": _BINDING,
            "declarations": _DECLS,
        },
        hash_algorithm=ALG_ECFV1_SHA256,
    )
    identity = create_peer_entity(kp.public_key_bytes(), kp.key_type)
    signature = create_signature_entity(
        kp, proof.compute_hash(), identity.compute_hash(),
        algorithm=ALG_ECFV1_SHA256,
    )

    defect = verify_session_proof(
        [identity.to_dict(), proof.to_dict(), signature.to_dict()],
        expected_role=ROLE_INITIATOR,
        expected_peer_id=kp.peer_id,
        expected_binding=_BINDING,
        expected_channel=DEFAULT_CHANNEL,
        expected_declarations=_DECLS,
        public_key=kp.public_key_bytes(),
        key_type=kp.key_type,
    )
    assert defect is not None and "channel" in defect, (
        f"an absent `channel` was accepted after the fold ({defect!r})"
    )


def test_a_wire_supplied_content_hash_does_not_decide_what_was_signed() -> None:
    """§4.6's hardening, and §5.2's validate-before-trust.

    The proof's `content_hash` is the signature's **target**, so trusting the
    wire-supplied one lets a sender nominate what its signature covers: sign
    a benign proof, send a hostile one, and claim the benign hash. The
    verifier recomputes from `{type, data}`.
    """
    kp = Keypair.generate()
    honest = build_session_proof(kp, ROLE_INITIATOR, _BINDING, DEFAULT_CHANNEL, _DECLS)

    hostile = Entity(
        type=PROOF_TYPE,
        data={
            "role": ROLE_INITIATOR,
            "peer_id": kp.peer_id,
            "binding": _OTHER_BINDING,  # another session
            "channel": DEFAULT_CHANNEL,
            "declarations": _DECLS,
        },
        hash_algorithm=ALG_ECFV1_SHA256,
    ).to_dict()
    # …presented under the honest proof's hash, with the honest signature.
    hostile["content_hash"] = honest.proof_hash

    defect = verify_session_proof(
        [kp and honest.identity.to_dict(), hostile, honest.signature.to_dict()],
        expected_role=ROLE_INITIATOR, expected_peer_id=kp.peer_id,
        expected_binding=_OTHER_BINDING, expected_channel=DEFAULT_CHANNEL,
        expected_declarations=_DECLS,
        public_key=kp.public_key_bytes(), key_type=kp.key_type,
    )
    assert defect is not None, (
        "the claimed `content_hash` was trusted, so a signature over one "
        "proof covered another"
    )


# ---------------------------------------------------------------------------
# C-5 — exactly one proof
# ---------------------------------------------------------------------------


def test_two_proofs_are_refused_rather_than_one_being_picked() -> None:
    """⭐ **C-5.** *"A verifier that picks one has let the sender choose
    which proof is checked."*

    Both proofs here are individually valid — the second is simply a second
    session's — so any selection rule admits a proof the verifier did not
    mean to check. The refusal is the only answer that does not hand the
    choice to the sender.
    """
    kp = Keypair.generate()
    first = build_session_proof(kp, ROLE_INITIATOR, _BINDING, DEFAULT_CHANNEL, _DECLS)
    second = build_session_proof(
        kp, ROLE_INITIATOR, _OTHER_BINDING, DEFAULT_CHANNEL, _DECLS
    )

    proof, defect = find_session_proof(
        first.included() + [second.proof.to_dict()],
    )
    assert proof is None
    assert defect is not None and "exactly one" in defect


def test_no_proof_at_all_is_a_defect() -> None:
    proof, defect = find_session_proof([])
    assert proof is None and defect is not None


# ---------------------------------------------------------------------------
# §4.1's first frame, and §4.7's ordered checks
# ---------------------------------------------------------------------------


def test_the_first_frames_root_is_a_hello_and_its_proof_is_the_responders() -> None:
    kp = Keypair.generate()
    frame = _frame(kp)
    assert frame.root["type"] == HELLO_TYPE
    assert first_frame_defect(
        frame, dialed_peer_id=kp.peer_id, our_binding=_BINDING,
    ) is None


def test_a_dial_that_named_another_peer_is_refused() -> None:
    kp, other = Keypair.generate(), Keypair.generate()
    defect = first_frame_defect(
        _frame(kp), dialed_peer_id=other.peer_id, our_binding=_BINDING,
    )
    assert defect is not None


def test_a_discovery_dial_makes_no_claim_about_which_peer_answered() -> None:
    """`dialed_peer_id=None` — *"a dial by address alone authenticates *a*
    key, not one the caller chose."*

    Every other check still runs; what is absent is the one check nobody can
    make. The caller's acceptance decision is taken **after** this returns
    and before `authenticate` goes out (§4.7, arch's ruling on `SA-PY-76`).
    """
    kp = Keypair.generate()
    assert first_frame_defect(
        _frame(kp), dialed_peer_id=None, our_binding=_BINDING,
    ) is None


def test_a_frame_bound_to_another_channel_is_refused() -> None:
    kp = Keypair.generate()
    frame = build_responder_first_frame(
        kp, _BINDING, channel="tls13",
        protocols=_PROTOCOLS, now_ms=int(time.time() * 1000),
    )
    defect = first_frame_defect(
        frame, dialed_peer_id=kp.peer_id, our_binding=_BINDING,
    )
    assert defect is not None and "channel" in defect


def test_a_frame_whose_binding_is_not_ours_is_refused() -> None:
    kp = Keypair.generate()
    defect = first_frame_defect(
        _frame(kp, binding=_OTHER_BINDING),
        dialed_peer_id=kp.peer_id, our_binding=_BINDING,
    )
    assert defect is not None and "binding" in defect


def test_an_execute_root_is_not_a_first_frame() -> None:
    """The root check is first, and it is what makes the rest well-defined."""
    kp = Keypair.generate()
    frame = _frame(kp)
    frame.root = dict(frame.root)
    frame.root["type"] = "system/protocol/execute"
    defect = first_frame_defect(
        frame, dialed_peer_id=kp.peer_id, our_binding=_BINDING,
    )
    assert defect is not None and "root" in defect


def test_a_key_type_the_initiator_cannot_verify_is_refused() -> None:
    kp = Keypair.generate()
    defect = first_frame_defect(
        _frame(kp), dialed_peer_id=kp.peer_id, our_binding=_BINDING,
        verifiable_key_types=("ed448",),
    )
    assert defect is not None and "key_type" in defect


def test_the_hello_must_carry_its_declared_members() -> None:
    """§3.8 membership, on the initiator's leg too.

    ⚠ **`nonce` is no longer a member**, and a membership list that still
    required it would refuse every conformant 0.8.3.26 responder while
    looking like a correctness check. That is the specific regression this
    row guards: the list moved when the fold removed the nonce.
    """
    assert hello_membership_defect(
        {"peer_id": "2KZF…", "protocols": ["entity-core/1.0"], "timestamp": 1},
    ) is None
    assert hello_membership_defect(
        {"peer_id": "2KZF…", "protocols": ["entity-core/1.0"]},
    ) == "`timestamp` is absent"
    assert hello_membership_defect(
        {"peer_id": "2KZF…", "protocols": [], "timestamp": 1},
    ) is not None
    assert hello_membership_defect(
        {"peer_id": "2KZF…", "protocols": ["x"], "timestamp": "now"},
    ) is not None


def test_a_hello_whose_peer_id_is_not_the_proofs_is_refused() -> None:
    kp, other = Keypair.generate(), Keypair.generate()
    frame = _frame(kp)
    frame.root = dict(frame.root)
    frame.root["data"] = dict(frame.root["data"])
    frame.root["data"]["peer_id"] = other.peer_id
    defect = first_frame_defect(
        frame, dialed_peer_id=kp.peer_id, our_binding=_BINDING,
    )
    assert defect is not None


# ---------------------------------------------------------------------------
# F160 — the identity is a CLASS, one step ahead of the signature
# ---------------------------------------------------------------------------
#
# post-`0.8.3.29` §5.2: *"A check that selects one candidate — by target, by
# signer, by position, by any key — and then judges it is non-conformant,
# because `included` is outside the signed root and anyone who can add to it
# chooses what is selected."*
#
# ⚠ **The signature half was fixed last round and the IDENTITY half was not.**
# `verify_session_proof` became any-candidate at F159; §4.7's
# *"`peer_id_of` the included `system/peer` equals it"* still took the first
# `system/peer` in `included` and judged only that one. go found the same
# shape in its own tree at `fa80b4f` — one step earlier than its verify loop —
# and asked both other seats to *read* their hello verification rather than
# sweep it, because *"a sweep that looks for 'verify, then return on failure'
# does not see this"*.
#
# ⛔ **At this seat the denial is DETERMINISTIC, not go's coin.**
# `Envelope.included` is a list in the received map's order (ECF §1.3), a
# FIXED order, so a decoy ground to sort below the honest identity wins every
# time. go reported its own as *"about half the time"*, which is a property of
# Go's randomized map iteration and not of the rule.


def _with_decoy_identity_first(frame: Envelope, decoy: dict) -> Envelope:
    """The same sound frame with one planted `system/peer` ahead of the real one.

    This is all an attacker on a non-secure binding (§4.0a `plain`) has to do:
    `included` is outside the signed root, so adding to it forges nothing and
    needs no key.
    """
    return Envelope(root=frame.root, included=[decoy, *(frame.included or [])])


def test_a_decoy_identity_sorted_first_does_not_deny_an_honest_frame() -> None:
    """⭐ **F160 at §4.7 — the row that fails when the fix is reverted.**

    The decoy is a wholly unrelated key, so it derives to a different peer-id
    than the proof claims. Under the select-then-judge form this answered
    *"the peer-id derived from the included identity is not the one the proof
    claims"* and **ended the handshake** — §4.7: *"any failure ends the
    session with no frame."*
    """
    from entity_core.protocol.auth import create_peer_entity

    kp = Keypair.generate()
    frame = _frame(kp)
    decoy = create_peer_entity(
        Keypair.generate().public_key_bytes(), "ed25519",
    ).to_dict(include_hash=True)

    assert first_frame_defect(
        _with_decoy_identity_first(frame, decoy),
        dialed_peer_id=kp.peer_id, our_binding=_BINDING,
    ) is None, (
        "a planted `system/peer` ahead of the honest one denied a sound "
        "first frame; §4.7's identity check is a rule over every candidate "
        "in `included` (F160)"
    )


def test_a_decoy_deriving_to_the_same_peer_id_does_not_deny_either() -> None:
    """⭐ **go's own narrower shape, driven here.**

    > *"A second `system/peer` with the same key and an extra data member
    > (decoded and ignored) derives to the same peer_id under a different
    > content hash. The signature names only the honest hash, so a decoy
    > sorted first ended the handshake."*

    ⭐ **Measured: this shape was never live at THIS seat, and the reason is
    worth keeping.** `verify_session_proof` rebuilds the identity entity from
    the presented `{public_key, key_type}` and takes **its** content hash as
    the `signer` to look for — it never reads the candidate's own
    `content_hash`. So a decoy carrying an extra `note` member collapses to
    the honest signer hash and the honest signature discharges it. go's seat
    compared the candidate's carried hash, which is what made the extra
    member load-bearing there.

    ⚠ **The row stays even though it passed before the fix.** It is go's
    shape, it is one line from being live if that rebuild is ever replaced by
    a read of the wire hash, and *"recompute, never trust"* (§5.2) is the
    property it pins. The row that WAS red here is the one above: an
    unrelated key, which fails the derivation comparison rather than the
    signature.
    """
    kp = Keypair.generate()
    frame = _frame(kp)
    decoy = Entity(
        type="system/peer",
        data={
            "public_key": kp.public_key_bytes(),
            "key_type": "ed25519",
            # An unknown member: §1.8 SHOULD preserve it, §7.4's derivation
            # does not read it, and it changes the content hash.
            "note": "decoy",
        },
        hash_algorithm=ALG_ECFV1_SHA256,
    ).to_dict(include_hash=True)

    assert first_frame_defect(
        _with_decoy_identity_first(frame, decoy),
        dialed_peer_id=kp.peer_id, our_binding=_BINDING,
    ) is None, (
        "a decoy identity deriving to the same peer-id under a different "
        "content hash denied a sound first frame (F160, go's shape)"
    )


def test_a_malformed_decoy_does_not_choose_the_log_line() -> None:
    """⚠ **The reported defect is the furthest-progressing candidate's.**

    Every refusal on this leg is a silent close, so the log line is the whole
    observable and attributing it correctly is the entire value of §4.7's
    order. A decoy with no `public_key` must not make the operator read
    *"carries no `public_key`"* about a frame whose real identity is sound —
    and here the frame IS sound, so the decoy must change nothing at all.
    """
    kp = Keypair.generate()
    frame = _frame(kp)
    decoy = {"type": "system/peer", "data": {"key_type": "ed25519"}}

    assert first_frame_defect(
        _with_decoy_identity_first(frame, decoy),
        dialed_peer_id=kp.peer_id, our_binding=_BINDING,
    ) is None


def test_the_quantifier_admits_nothing_a_sound_frame_did_not() -> None:
    """⭐ **The admitted/refused pair (F165): any-candidate is not fail-open.**

    A frame carrying ONLY decoys — no identity that derives to the claimed
    peer-id — is still refused. The fix is a quantifier over candidates, not
    a relaxation of what a candidate must satisfy, and a row that only drove
    the admitted half could not tell the two apart.
    """
    from entity_core.protocol.auth import create_peer_entity

    kp = Keypair.generate()
    frame = _frame(kp)
    decoys = [
        create_peer_entity(
            Keypair.generate().public_key_bytes(), "ed25519",
        ).to_dict(include_hash=True)
        for _ in range(3)
    ]
    # Keep the proof and the signature, drop every honest `system/peer`.
    kept = [
        e for e in (frame.included or [])
        if not (isinstance(e, dict) and e.get("type") == "system/peer")
    ]
    defect = first_frame_defect(
        Envelope(root=frame.root, included=[*decoys, *kept]),
        dialed_peer_id=kp.peer_id, our_binding=_BINDING,
    )
    assert defect is not None, (
        "a frame with no identity deriving to the proof's peer-id was "
        "accepted; the F160 fix quantifies over candidates and must not "
        "weaken what one has to satisfy"
    )


def test_the_verified_identity_is_returned_rather_than_re_selected() -> None:
    """⛔ **The coupling that the F160 fix would otherwise have broken.**

    The dialer records the responder's `system/peer` on the connection. It
    used to re-scan `included` for the first one, defended by a comment
    saying the two *"cannot resolve to a different one"* — true only because
    both ends used the same first-match rule. With §4.7 any-candidate, a
    re-scan would record the **decoy** while verifying the honest key: the
    same defect with the attacker's entity moved to the trusted side.

    So the verified candidate is returned, and this row pins that it is the
    honest one even when a decoy sorts first.
    """
    from entity_core.protocol.auth import create_peer_entity
    from entity_core.protocol.first_frame import verified_first_frame_identity

    kp = Keypair.generate()
    frame = _frame(kp)
    honest = create_peer_entity(kp.public_key_bytes(), "ed25519")
    decoy = create_peer_entity(
        Keypair.generate().public_key_bytes(), "ed25519",
    ).to_dict(include_hash=True)

    defect, identity = verified_first_frame_identity(
        _with_decoy_identity_first(frame, decoy),
        dialed_peer_id=kp.peer_id, our_binding=_BINDING,
    )
    assert defect is None, defect
    assert identity is not None
    assert identity["data"]["public_key"] == honest.data["public_key"], (
        "the identity handed back to the dialer was not the one whose "
        "signature verified"
    )


# ---------------------------------------------------------------------------
# F170 — the candidate is THE IDENTITY ENTITY, not any `system/peer` that
# verifies (DRAFT 3, post-`0.8.3.29`)
# ---------------------------------------------------------------------------
#
# ⛔ **This is the clause the F160 quantifier fix was short, and the rows
# above could not see it** — every one of them asserts a VERDICT, and F170's
# defect leaves the verdict sound. What it changes is **which entity the
# session keeps**, and the cost lands after the handshake: §3a verifies each
# response against the recorded responder identity, so an initiator holding
# the decoy discards the `authenticate` response and delivers nothing.
#
# ⚠ **And the fixture is the finding.** keystone rebuilt all five M1 peers'
# §4.7 decoy tests for this and reported the cause: *"every M1 decoy test
# planted a decoy that signed nothing, so the signature clause refused it
# before F170's question could come up"* — all five passed under DRAFT 2
# while each kept the wrong entity. The rule they drew, and it is general:
# **an adversarial input carries every property but the one under test.** So
# the decoy here signs the proof itself, under its own content hash as
# `signer`, and the row asserts that precondition rather than assuming it.


def _signing_decoy(keypair: Keypair, frame: Envelope) -> dict:
    """A same-key `system/peer` with one extra member, and its own signature.

    Not the identity entity (its hash is not the floor hash of its own
    `{public_key, key_type}`), but holding every other property §4.7 names:
    it derives to the claimed peer-id, its `key_type` is verifiable, and a
    signature over the proof by **it** verifies against its key.
    """
    from entity_core.protocol.auth import create_peer_entity, create_signature_entity

    decoy = Entity(
        type="system/peer",
        data={
            "public_key": keypair.public_key_bytes(),
            "key_type": keypair.key_type,
            # §1.8 SHOULD preserve it, §7.4's derivation does not read it,
            # and it moves the content hash off the floor hash.
            "note": "decoy",
        },
        hash_algorithm=ALG_ECFV1_SHA256,
    )
    proof, _ = find_session_proof(frame.included)
    assert proof is not None
    proof_hash = Entity(
        type=PROOF_TYPE, data=proof["data"], hash_algorithm=ALG_ECFV1_SHA256,
    ).compute_hash()
    decoy_signature = create_signature_entity(
        keypair, proof_hash, decoy.compute_hash(), algorithm=ALG_ECFV1_SHA256,
    )

    # The preconditions, asserted rather than assumed — this is the half
    # keystone's five peers were missing.
    from entity_core.crypto.identity import peer_id_from_identity_entity
    from entity_core.protocol.signature_binding import signature_entity_verifies

    assert peer_id_from_identity_entity({"data": decoy.data}) == keypair.peer_id
    assert decoy.compute_hash() != create_peer_entity(
        keypair.public_key_bytes(), keypair.key_type,
    ).compute_hash()
    assert signature_entity_verifies(
        decoy_signature.to_dict(), lambda h: {"data": decoy.data},
    ), "the decoy's own signature over the proof does not verify"

    return {
        "decoy": decoy.to_dict(include_hash=True),
        "signature": decoy_signature.to_dict(include_hash=True),
    }


def test_a_signing_decoy_is_not_kept_in_either_plant_order() -> None:
    """⭐ **F170's headline row, driven in both orders.**

    > *"§4.7's candidate is the identity entity: the `system/peer` whose
    > content hash is the floor hash of exactly `{public_key, key_type}`. A
    > same-key `system/peer` with a further data member is not it, even when
    > a signature by it over the proof verifies."* (DRAFT 3, F170)

    Both orders, because `included` is a list in the received map's order
    (ECF §1.3) and the attacker picks where the decoy sorts — a row that
    plants in one position only measures the position.
    """
    from entity_core.protocol.auth import create_peer_entity
    from entity_core.protocol.first_frame import verified_first_frame_identity

    kp = Keypair.generate()
    floor_hash = create_peer_entity(
        kp.public_key_bytes(), kp.key_type,
    ).compute_hash()

    orders_seen = set()
    for first in (True, False):
        frame = _frame(kp)
        parts = _signing_decoy(kp, frame)
        planted = [parts["decoy"], parts["signature"]]
        honest = list(frame.included or [])
        included = [*planted, *honest] if first else [*honest, *planted]
        orders_seen.add(first)

        defect, identity = verified_first_frame_identity(
            Envelope(root=frame.root, included=included),
            dialed_peer_id=kp.peer_id, our_binding=_BINDING,
        )
        assert defect is None, (first, defect)
        assert identity is not None
        kept = Entity(
            type="system/peer",
            data=identity["data"],
            hash_algorithm=ALG_ECFV1_SHA256,
        ).compute_hash()
        assert kept == floor_hash, (
            f"with the signing decoy planted {'first' if first else 'last'} "
            f"the session kept an entity that is not the identity entity "
            f"(F170); every response §3a verifies names the floor hash, so "
            f"this dial completes and then delivers nothing"
        )
    assert orders_seen == {True, False}


def test_a_frame_carrying_only_a_signing_decoy_is_refused() -> None:
    """⭐ **The refused half of the pair (`GUIDE-CONFORMANCE` §2.4a).**

    F170 is a narrowing, so the row that matters most is the one that fails
    if the narrowing is reverted *and* the one that fails if it over-refuses.
    The row above is the admitted control; this is the refusal. keystone's
    lean peer is the cautionary case — it preferred the floor identity *"if
    present, otherwise the first"*, so a frame carrying only the decoy
    passed.
    """
    kp = Keypair.generate()
    frame = _frame(kp)
    parts = _signing_decoy(kp, frame)
    # Keep the proof and the honest signature, drop the honest identity.
    kept = [
        e for e in (frame.included or [])
        if not (isinstance(e, dict) and e.get("type") == "system/peer")
    ]
    defect = first_frame_defect(
        Envelope(
            root=frame.root,
            included=[parts["decoy"], parts["signature"], *kept],
        ),
        dialed_peer_id=kp.peer_id, our_binding=_BINDING,
    )
    assert defect is not None, (
        "a frame whose only `system/peer` is a same-key decoy with an extra "
        "member was accepted; F170 has no fallback and no tie-break"
    )
    assert "identity entity" in defect, defect
