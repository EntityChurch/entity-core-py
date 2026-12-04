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


def test_an_absent_channel_is_accepted_until_gos_oracle_carries_k1() -> None:
    """⛔ **K-1's ABSENT arm is held, and it was measured rather than
    guessed.**

    DRAFT 2 says *"a session proof with no `channel` … is a failed
    proof"*, and go's packet told this seat to build it. The channel
    proposal's own §10 step 1 says **go's oracle carries K-1 first**, and go
    has not: driving `validate-peer -category session_layer` against this
    peer gave `session_hello_verified` **PASS** (go accepts our proof *with*
    `channel`, ignoring the unknown field) and
    `authenticate_response_status` **FAIL 401** — us refusing *go's* proof
    for not carrying it.

    So the field is safe to send and not yet safe to require, which is what
    an oracle-first ordering means. Landed §3.8 does not declare it either.

    ⚠ **The MISMATCH arm is not held** — see the row above. An absent field
    is a peer that has not built a proposal; a wrong one is a peer making a
    false statement, and refusing that costs no interoperability.
    """
    kp = Keypair.generate()
    parts = build_session_proof(kp, ROLE_INITIATOR, _BINDING, DEFAULT_CHANNEL, _DECLS)
    stripped = parts.proof.to_dict()
    del stripped["data"]["channel"]

    from entity_core.channel import enforce_object_protection

    assert enforce_object_protection(DEFAULT_CHANNEL) is False, (
        "the absence of K-1's `channel` is refused on `ecs` already; the "
        "trigger is *from the fold* over a secure binding (channel DRAFT 4), "
        "and flipping `OBJECT_PROTECTION_FOLD_LANDED` is the whole of the work"
    )
    # ⚠ The signature still covers the proof **with** `channel`, so this
    # stripped proof fails step 2 — which is correct and is not what the row
    # is about. What it asserts is that the `channel` CLAUSE does not fire.
    defect = verify_session_proof(
        [parts.identity.to_dict(), stripped, parts.signature.to_dict()],
        expected_role=ROLE_INITIATOR,
        expected_peer_id=kp.peer_id,
        expected_binding=_BINDING,
        expected_channel=DEFAULT_CHANNEL,
        expected_declarations=_DECLS,
        public_key=kp.public_key_bytes(),
        key_type=kp.key_type,
    )
    assert defect is not None and "channel" not in defect, (
        f"an absent `channel` was refused as a channel defect ({defect!r}); "
        f"over a secure binding the clause binds from the fold"
    )


def test_a_peer_that_has_not_built_k1_still_authenticates() -> None:
    """The arm that matters for interop: a whole proof with no `channel`.

    Signed over its own bytes, so step 2 passes — which is what go's peer
    sends today. This is the row that would have caught the `401` before a
    validator run did.
    """
    kp = Keypair.generate()
    from entity_core.protocol.auth import (
        create_peer_entity,
        create_signature_entity,
    )

    proof = Entity(
        type=PROOF_TYPE,
        data={
            "role": ROLE_INITIATOR,
            "peer_id": kp.peer_id,
            "binding": _BINDING,
        },
        hash_algorithm=ALG_ECFV1_SHA256,
    )
    identity = create_peer_entity(kp.public_key_bytes(), kp.key_type)
    signature = create_signature_entity(
        kp, proof.compute_hash(), identity.compute_hash(),
        algorithm=ALG_ECFV1_SHA256,
    )

    assert verify_session_proof(
        [identity.to_dict(), proof.to_dict(), signature.to_dict()],
        expected_role=ROLE_INITIATOR,
        expected_peer_id=kp.peer_id,
        expected_binding=_BINDING,
        expected_channel=DEFAULT_CHANNEL,
        expected_declarations=_DECLS,
        public_key=kp.public_key_bytes(),
        key_type=kp.key_type,
    ) is None, (
        "a conformant 0.8.3.26 proof that predates K-1 was refused — this is "
        "the `401` go's `authenticate_response_status` row measured"
    )


def test_a_proof_claimed_by_another_key_is_refused() -> None:
    """`peer_id` — step 2 proves possession of *a* key, step 1 binds it.

    Alice's proof presented with Bob's public key: the signature does not
    verify against Bob's key, and the `signer` is not Bob's identity hash
    either. Both halves are asserted because a verifier that checked only
    the signature would accept a proof whose `signer` named someone else.
    """
    alice, bob = Keypair.generate(), Keypair.generate()
    parts = build_session_proof(alice, ROLE_INITIATOR, _BINDING, DEFAULT_CHANNEL, _DECLS)
    defect = verify_session_proof(
        parts.included(),
        expected_role=ROLE_INITIATOR,
        expected_peer_id=alice.peer_id,
        expected_binding=_BINDING,
        expected_channel=DEFAULT_CHANNEL,
        expected_declarations=_DECLS,
        public_key=bob.public_key_bytes(),
        key_type=bob.key_type,
    )
    assert defect is not None


def test_an_absent_signature_and_an_invalid_one_are_the_same_failure() -> None:
    """§4.6 step 2 says so in terms, and it is not a stylistic point.

    A verifier that treats *absent* as a softer outcome than *invalid*
    admits an unsigned proof, because it only ever checked signatures it
    found.
    """
    kp = Keypair.generate()
    parts = build_session_proof(kp, ROLE_INITIATOR, _BINDING, DEFAULT_CHANNEL, _DECLS)

    without = [parts.identity.to_dict(), parts.proof.to_dict()]
    absent = verify_session_proof(
        without,
        expected_role=ROLE_INITIATOR, expected_peer_id=kp.peer_id,
        expected_binding=_BINDING, expected_channel=DEFAULT_CHANNEL,
        expected_declarations=_DECLS,
        public_key=kp.public_key_bytes(), key_type=kp.key_type,
    )
    assert absent is not None

    broken = parts.signature.to_dict()
    broken["data"] = dict(broken["data"])
    broken["data"]["signature"] = bytes(64)
    invalid = verify_session_proof(
        [parts.identity.to_dict(), parts.proof.to_dict(), broken],
        expected_role=ROLE_INITIATOR, expected_peer_id=kp.peer_id,
        expected_binding=_BINDING, expected_channel=DEFAULT_CHANNEL,
        expected_declarations=_DECLS,
        public_key=kp.public_key_bytes(), key_type=kp.key_type,
    )
    assert invalid is not None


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
