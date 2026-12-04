"""K-2 — the session proof covers the declaration it travels with.

> **Channel proposal DRAFT 3, §3.** *"`session-proof` gains `declarations:
> {type_ref: "system/hash"}`, the content hash of the declaration entity it is
> sent with: the responder's `hello`, the initiator's `authenticate` params. It
> is computed as the proof's own hash is (§4.5a). §4.6 step 1 gains "and its
> `declarations` is the content hash of the `authenticate` it arrived with";
> §4.7's check of the responder's proof gains the same against `hello`.
> **§4.6's "It signs no declaration" is deleted**: the declarations
> (`protocols`, `hash_formats`, `key_types`, `skew_ms`, the sibling's
> `once_max_ms`) then cannot be altered on any binding, where today only C-1
> protects them."*

.. rubric:: What was resting on the channel, and what it was worth

go's session differential (`-15-a` §2) found **three** guarantees resting on
C-1 rather than on an object: response integrity, live-request replay, and
**declaration integrity**. This is the third. §4.5's negotiation is computed
from the two declarations, so a party able to alter one chooses the
content-hash format, the key type and the skew the two peers will agree on —
and over a binding that is not secure nothing stopped it. The proof already
covered the channel (`binding`) and the binding's name (K-1, `channel`); K-2
makes it cover what the session negotiated over it.

.. rubric:: The asymmetry, and why absence is the only arm that is held

**A `declarations` naming another hash is refused from the start, on every
binding.** That is a peer asserting it signed a declaration other than the one
it sent, and no conformant peer sends one. An **absent** `declarations` is a
peer built to landed §3.8, which declares `{role, peer_id, binding}` — so
absence follows the DRAFT 4 trigger: refused from the first build over a
binding that is not secure, and from the fold over a secure one. On `ecs`, the
only binding this peer completes, that means accepted today. go's `-15-f` §3
states the same from their side.

.. rubric:: Mutation-checked

* drop the `declarations` compare in ``verify_session_proof`` →
  :func:`test_a_proof_naming_another_declaration_is_refused` and
  :func:`test_an_altered_hello_is_refused_at_the_initiator` fail;
* read the hash off the frame's wire ``content_hash`` instead of recomputing
  it → :func:`test_a_wire_supplied_hello_hash_does_not_decide_what_was_covered`
  fails, and K-2 asserts nothing: a sender would nominate which declaration
  its own proof covers.
"""

from __future__ import annotations

import time

from entity_core.channel import (
    DEFAULT_CHANNEL,
    SECURE_BINDINGS,
    enforce_object_protection,
)
from entity_core.crypto.identity import Keypair
from entity_core.protocol.auth import create_peer_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.first_frame import (
    HELLO_TYPE,
    build_responder_first_frame,
    first_frame_defect,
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
_PROTOCOLS = ["entity-core/1.0"]
_DECLS = b"\x00" + bytes(range(1, 33))
_OTHER_DECLS = b"\x00" + bytes(range(33, 65))


def _frame(keypair: Keypair, **kw) -> Envelope:
    return build_responder_first_frame(
        keypair, _BINDING,
        protocols=kw.pop("protocols", _PROTOCOLS),
        now_ms=kw.pop("now_ms", int(time.time() * 1000)),
        **kw,
    )


# ---------------------------------------------------------------------------
# The field is emitted, unconditionally
# ---------------------------------------------------------------------------


def test_the_responders_first_frame_carries_the_hash_of_its_own_hello() -> None:
    """Emission is never gated — *emit first, enforce second*.

    And the value is derived from the entity being sent, in the same
    function, so the two cannot disagree. A hash threaded in from a caller is
    a hash that can be stale, and a stale `declarations` is a proof that
    refuses itself at every conformant verifier.
    """
    kp = Keypair.generate()
    frame = _frame(kp)
    proof, defect = find_session_proof(frame.included)
    assert defect is None and proof is not None

    hello_hash = Entity(
        type=HELLO_TYPE,
        data=frame.root["data"],
        hash_algorithm=ALG_ECFV1_SHA256,
    ).compute_hash()
    assert proof["data"]["declarations"] == hello_hash, (
        "the responder's proof does not cover the hello it rides with"
    )


def test_the_initiators_authenticate_proof_carries_the_hash_of_its_params() -> None:
    """The other leg, built by `create_connect_authenticate_execute`."""
    from entity_core.handlers.connect import create_connect_authenticate_execute

    kp = Keypair.generate()
    execute, included = create_connect_authenticate_execute(kp, _BINDING)
    proof, defect = find_session_proof(included)
    assert defect is None and proof is not None

    params = execute.params
    params_hash = Entity(
        type=params["type"],
        data=params["data"],
        hash_algorithm=ALG_ECFV1_SHA256,
    ).compute_hash()
    assert proof["data"]["declarations"] == params_hash, (
        "the initiator's proof does not cover the `authenticate` it rides with"
    )


# ---------------------------------------------------------------------------
# The mismatch arm — refused from the start, on every binding
# ---------------------------------------------------------------------------


def test_a_proof_naming_another_declaration_is_refused() -> None:
    """K-2's own clause, driven at the predicate.

    The proof is sound in every other respect — role, peer_id, binding,
    channel, and a signature over its own bytes. The only defect is that its
    `declarations` names a declaration other than the one the verifier
    received.
    """
    kp = Keypair.generate()
    parts = build_session_proof(
        kp, ROLE_INITIATOR, _BINDING, DEFAULT_CHANNEL, _OTHER_DECLS,
    )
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
    assert defect is not None and "declarations" in defect, (
        f"a proof covering another declaration verified ({defect!r}); the "
        f"negotiation is then alterable by anyone on the path"
    )


def test_an_altered_hello_is_refused_at_the_initiator() -> None:
    """The attack, end to end on the §4.7 leg: alter the declaration.

    The responder's frame is built conformantly, then its `hello` is edited
    in flight to advertise a narrower `hash_formats` — exactly the alteration
    §4.5's negotiation would act on. The proof still verifies against its own
    bytes, because the attacker did not touch it. **K-2 is the only thing
    that catches this**, and before it the catch was C-1's alone.
    """
    kp = Keypair.generate()
    frame = _frame(kp, hash_formats=["ecfv1-sha256", "ecfv1-sha384"])

    altered = dict(frame.root)
    altered_data = dict(frame.root["data"])
    altered_data["hash_formats"] = ["ecfv1-sha256"]
    altered["data"] = altered_data

    defect = first_frame_defect(
        Envelope(root=altered, included=frame.included),
        dialed_peer_id=kp.peer_id,
        our_binding=_BINDING,
    )
    assert defect is not None and "declarations" in defect, (
        f"a hello altered in flight was accepted ({defect!r}) — the "
        f"negotiation it feeds is then the attacker's to choose (K-2)"
    )


def test_a_wire_supplied_hello_hash_does_not_decide_what_was_covered() -> None:
    """§5.2's validate-before-trust, applied to K-2's own input.

    The altered frame below also carries the **original** hello's
    `content_hash`, which is what an attacker able to edit the body would
    naturally keep. A verifier that read `declarations` against that field
    rather than against a hash it recomputed would accept the alteration and
    report nothing — K-2 present in the bytes and absent in effect.
    """
    kp = Keypair.generate()
    frame = _frame(kp, hash_formats=["ecfv1-sha256", "ecfv1-sha384"])
    original_hash = frame.root["content_hash"]

    altered = dict(frame.root)
    altered_data = dict(frame.root["data"])
    altered_data["hash_formats"] = ["ecfv1-sha256"]
    altered["data"] = altered_data
    altered["content_hash"] = original_hash  # the claim, kept

    defect = first_frame_defect(
        Envelope(root=altered, included=frame.included),
        dialed_peer_id=kp.peer_id,
        our_binding=_BINDING,
    )
    assert defect is not None and "declarations" in defect, (
        f"the frame's claimed `content_hash` decided what the proof covered "
        f"({defect!r}); a sender then nominates its own declaration"
    )


def test_a_conformant_frame_is_not_refused() -> None:
    """The control. Without it every row above is satisfied by a verifier
    that refuses all first frames."""
    kp = Keypair.generate()
    assert first_frame_defect(
        _frame(kp), dialed_peer_id=kp.peer_id, our_binding=_BINDING,
    ) is None


# ---------------------------------------------------------------------------
# The absence arm — held, and held by ONE named trigger
# ---------------------------------------------------------------------------


def test_a_peer_that_has_not_built_k2_still_authenticates() -> None:
    """The interop arm: a whole, correctly signed proof with no `declarations`.

    This is what a peer built to the landed §3.8 sends, and go accepts the
    same from us over `ecs` until the fold. Enforcing a proposed field ahead
    of the trigger refuses a conformant peer.
    """
    kp = Keypair.generate()
    proof = Entity(
        type=PROOF_TYPE,
        data={
            "role": ROLE_INITIATOR,
            "peer_id": kp.peer_id,
            "binding": _BINDING,
            "channel": DEFAULT_CHANNEL,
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
        "a conformant 0.8.3.26 proof that predates K-2 was refused over a "
        "secure binding; the trigger says *from the fold* there"
    )


def test_the_trigger_is_one_rule_and_it_reads_the_binding() -> None:
    """⭐ **One trigger for K-1, K-2 and the sibling's §3a** (DRAFT 4, A-79).

    Three rules with three booleans is three ways to be half-folded. This row
    pins the predicate's two arms so the fold is one flag:

    * over a **secure** binding, absence is accepted until
      `OBJECT_PROTECTION_FOLD_LANDED`;
    * over a binding that is **not** secure, absence is refused from the
      first build — *"`plain` without them is a session whose responses and
      replay bound rest on nothing"* (channel §4.4 rule 5).

    ⚠ An **unregistered** binding name counts as not secure, which is the
    fail-closed direction.
    """
    assert DEFAULT_CHANNEL in SECURE_BINDINGS
    assert enforce_object_protection(DEFAULT_CHANNEL) is False
    assert enforce_object_protection("plain") is True
    assert enforce_object_protection("something-nobody-registered") is True


def test_the_absence_arm_binds_when_the_fold_lands(monkeypatch) -> None:
    """And flipping the flag is the whole of the fold's cost here.

    Driven rather than asserted in prose, because *"the flip is one line"* is
    a claim about code nobody has executed until a row executes it.
    """
    import entity_core.channel as channel

    monkeypatch.setattr(channel, "OBJECT_PROTECTION_FOLD_LANDED", True)
    assert enforce_object_protection(DEFAULT_CHANNEL) is True

    kp = Keypair.generate()
    proof = Entity(
        type=PROOF_TYPE,
        data={
            "role": ROLE_RESPONDER,
            "peer_id": kp.peer_id,
            "binding": _BINDING,
            "channel": DEFAULT_CHANNEL,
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
        expected_role=ROLE_RESPONDER,
        expected_peer_id=kp.peer_id,
        expected_binding=_BINDING,
        expected_channel=DEFAULT_CHANNEL,
        expected_declarations=_DECLS,
        public_key=kp.public_key_bytes(),
        key_type=kp.key_type,
    )
    assert defect is not None and "declarations" in defect, (
        f"with the fold landed an absent `declarations` was still accepted "
        f"({defect!r})"
    )
