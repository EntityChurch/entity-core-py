"""Layer A — §4.6's session proof, and §4.7's checks on the first frame.

> ```
> proof = Entity {
>   type: "system/protocol/connect/session-proof",
>   data: { role, peer_id, binding, channel }
> }
> ```

A proof *"cannot be reflected (`role`), replayed on another session
(`binding`), or claimed by another key (`peer_id`)"*, and under the channel
proposal's **K-1** it also names the binding its value came from (`channel`).

**Layer A reads exactly one value from the channel: the binding value.**
Nothing here knows what a Noise message is, and that is the property the
channel proposal exists to make true in the text as well as in fact.

.. rubric:: K-1, and why `channel` is in the signed bytes

Keystone asked for it and arch ruled it in (channel DRAFT 1/2, §3): *"the
signature then names the protocol its value came from, and does not rest on
two different bindings' 32-byte values never colliding."* It is also the
practice of every channel-binding user — SCRAM-PLUS binds the binding type's
name in with the binding data (RFC 5802 §6).

⚠ **K-1 changes the signed proof's bytes for `ecs` too**, so it is built in
the same pass as the session here, exactly as go's `-10-14-a` §4 asks: *"then
the proof shape you ship is the final one, and you never carry two."*

⛔ **AND IT IS A SEQUENCING HAZARD FOR THIS SEAT.** K-1 is oracle-first
(channel §10 step 1): go's check set carries `channel` first, then go and M1
build it. At go `215befe` **neither `channel` nor `minted_under` exists
anywhere in go's tree**, so until go lands K-1 a py proof carrying `channel`
and a go verifier that does not expect it are a two-seat divergence on a
correct signature. Filed and routed; `channel` is built here because the
instruction is explicit and the alternative is carrying two proof shapes.

.. rubric:: A freshness note worth keeping beside the code

*"A proof is valid only received under its own session's keys"* — `h` is
computable from wire bytes, so it is **not a secret**. The proof's
confidentiality is the channel's; its freshness is `h`'s. An implementation
that treated `h` as a secret would be deriving a security property from the
wrong layer, and would also be surprised that §4.0 exposes the running hash.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from entity_core.protocol.auth import (
    create_peer_entity,
    create_signature_entity,
)
from entity_core.protocol.entity import Entity
from entity_core.utils.ecf import ALG_ECFV1_SHA256

__all__ = [
    "PROOF_TYPE",
    "ROLE_INITIATOR",
    "ROLE_RESPONDER",
    "SessionProofParts",
    "build_session_proof",
    "find_session_proof",
    "verify_session_proof",
]

PROOF_TYPE = "system/protocol/connect/session-proof"
ROLE_INITIATOR = "initiator"
ROLE_RESPONDER = "responder"

#: ⛔ **K-1's REFUSAL is held; K-1's EMISSION is not. Measured, not assumed.**
#:
#: go's `ROUTING-2026-10-14-a` §4 says: *"**K-1, from the channel proposal.**
#: The identity proof carries `channel`, and a mismatch is refused (channel
#: §10 step 1). Build it in the same pass as the session … then the proof
#: shape you ship is the final one, and you never carry two."* So we build
#: it — and the channel proposal's own §10 step 1 says the opposite about
#: **order**: *"K-1 alone, first, on `ecs` (keystone CH-K1). **go's oracle
#: carries it**, then go and M1 build it."*
#:
#: **go has not built it**, and this is measured rather than inferred. At go
#: `2c50a62` neither `channel` nor `minted_under` appears anywhere in their
#: tree, and driving `validate-peer -category session_layer` against this
#: peer gives:
#:
#: * `session_hello_verified` **PASS** — go's verifier accepts *our* proof
#:   **with** `channel`, ignoring the field it does not know (§2.10's
#:   MUST-ignore-unknowns doing its job);
#: * `authenticate_response_status` **FAIL**, `401` — because we refused
#:   *go's* proof for carrying no `channel`.
#:
#: So the field is **safe to send and not yet safe to require**, which is
#: exactly what an oracle-first ordering means.
#:
#: ⚠ **And the landed text does not require it either.** §3.8's
#: `session-proof` declares `{role, peer_id, binding}`; `channel` is the
#: channel **proposal**'s, *"non-binding until folded"*. A verifier enforcing
#: a proposed field ahead of the seat whose oracle leads is refusing a
#: conformant peer.
#:
#: ⚠ **This is NOT a dual-format path**, which `AGENTS.md` forbids and which
#: would be the obvious wrong fix here. One shape is emitted — the final one —
#: so no peer ever sees two proof shapes from us. What is held is one
#: *verification* clause, for as long as the cohort's build order says go
#: goes first.
#:
#: **Flipping this to `True` is the whole of the work when go's check set
#: carries the K-1 mismatch row.** `test_session_proof_and_first_frame.py`
#: drives both arms, so the flip is one line and the rows prove it.
K1_CHANNEL_REQUIRED = False


@dataclass(frozen=True)
class SessionProofParts:
    """The three entities a proof puts in `included`, and its own hash."""

    proof: Entity
    identity: Entity
    signature: Entity

    @property
    def proof_hash(self) -> bytes:
        return self.proof.compute_hash()

    def included(self) -> list[dict[str, Any]]:
        """The three entities for `envelope.included`.

        A **list**, because that is `Envelope`'s shape — it keys the map by
        each entity's `content_hash` when it serializes, which is §4.6's
        `envelope.included[peer_hash] = peer_entity` written once rather
        than at every construction site.
        """
        return [
            self.identity.to_dict(),
            self.proof.to_dict(),
            self.signature.to_dict(),
        ]


def build_session_proof(
    keypair,
    role: str,
    binding: bytes,
    channel: str,
) -> SessionProofParts:
    """Build and sign a session proof for this end of this channel.

    ⚠ **Authored at the floor, unconditionally.** §4.5a item 1b: the
    responder's first frame and `authenticate` *"cross before a format is
    negotiated, and are encoded under ECFv1-SHA-256 for the same reason"* —
    and item 1a pins the identity entity to the floor on every connection
    anyway. A proof authored under a negotiated non-floor format would be
    unverifiable by the end that has not finished negotiating.
    """
    if role not in (ROLE_INITIATOR, ROLE_RESPONDER):
        raise ValueError(f"role {role!r} is not initiator or responder")
    proof = Entity(
        type=PROOF_TYPE,
        data={
            "role": role,
            "peer_id": keypair.peer_id,
            "binding": bytes(binding),
            # K-1 (channel proposal §3): the binding this value came from.
            "channel": channel,
        },
        hash_algorithm=ALG_ECFV1_SHA256,
    )
    identity = create_peer_entity(keypair.public_key_bytes(), keypair.key_type)
    signature = create_signature_entity(
        keypair,
        proof.compute_hash(),
        identity.compute_hash(),
        algorithm=ALG_ECFV1_SHA256,
    )
    return SessionProofParts(proof=proof, identity=identity, signature=signature)


def find_session_proof(
    included: list[dict[str, Any]] | dict[bytes, dict[str, Any]] | None,
) -> tuple[dict[str, Any] | None, str | None]:
    """The one session proof in `included` — `(proof_dict, defect)`.

    ⭐ **C-5 (proposal B DRAFT 3): exactly one.**

    > *"At the responder, more than one is `401 authentication_failed` at
    > step 1: **a verifier that picks one has let the sender choose which
    > proof is checked.** At the initiator, more than one on the
    > responder's first frame ends the session with no frame, as any failed
    > proof there does."*

    The defect is not that two proofs are confusing — it is that *"the
    included proof"* is singular in §4.6 and §4.7, so every implementation
    had to invent a selection rule, and whatever rule it invented became an
    attacker's choice. Returning a defect rather than the first match is the
    whole of C-5.
    """
    if not included:
        return None, "no session proof in `included`"
    entries = included.values() if isinstance(included, dict) else included
    proofs = [
        entity for entity in entries
        if isinstance(entity, dict) and entity.get("type") == PROOF_TYPE
    ]
    if not proofs:
        return None, "no session proof in `included`"
    if len(proofs) > 1:
        return None, (
            f"{len(proofs)} session proofs in `included`; exactly one is "
            f"admitted (C-5) — a verifier that picked one would let the "
            f"sender choose which proof is checked"
        )
    return proofs[0], None


def verify_session_proof(
    included: list[dict[str, Any]] | dict[bytes, dict[str, Any]] | None,
    *,
    expected_role: str,
    expected_peer_id: str,
    expected_binding: bytes,
    expected_channel: str,
    public_key: bytes,
    key_type: str,
) -> str | None:
    """§4.6 steps 1–2 over a received proof. ``None`` when it verifies.

    The returned string is a *reason*, for a log and for a message — never a
    code. Both callers already know their code, and they differ: the
    responder answers `401 authentication_failed` and the initiator ends the
    session with no frame, because *"it is answering no request."*

    The checks, in §4.6's order:

    1. **Session binding** — the proof's `role`, its `peer_id`, its
       `binding` (this end's own binding value) and, under K-1, its
       `channel`.
    2. **Proof of possession** — a `system/signature` in `included` whose
       `target` is the proof's content hash, whose `signer` is the content
       hash of the identity built from `{public_key, key_type}`, and which
       verifies against the presented public key. **An absent signature and
       an invalid one are the same failure**, which §4.6 states explicitly
       and which matters: treating *absent* as a different (softer) outcome
       is how an unsigned proof gets admitted by a verifier that only
       checked signatures it found.

    ⚠ **The proof's own `content_hash` is recomputed, never trusted.** §4.6's
    hardening SHOULD and §5.2's validate-before-trust: the hash is the
    signature's target, so a wire-supplied one lets a sender nominate what
    its signature covers.
    """
    proof, defect = find_session_proof(included)
    if defect is not None:
        return defect
    assert proof is not None
    data = proof.get("data")
    if not isinstance(data, dict):
        return "the session proof carries no `data`"

    if data.get("role") != expected_role:
        return (
            f"the proof's `role` is {data.get('role')!r}, not "
            f"{expected_role!r} — a reflected proof"
        )
    if data.get("peer_id") != expected_peer_id:
        return (
            f"the proof's `peer_id` is {data.get('peer_id')!r}, not the "
            f"identity being authenticated"
        )
    binding = data.get("binding")
    if not isinstance(binding, (bytes, bytearray)) or bytes(binding) != bytes(
        expected_binding,
    ):
        return (
            "the proof's `binding` is not this channel's binding value — a "
            "proof replayed from another session"
        )
    # K-1 (channel §3, DRAFT 2): *"a session proof with no `channel`, or one
    # naming a binding other than the one the session runs, is a failed
    # proof."* Held for the ABSENT arm only — see `K1_CHANNEL_REQUIRED`.
    channel = data.get("channel")
    if channel is None:
        if K1_CHANNEL_REQUIRED:
            return (
                "the proof carries no `channel` — K-1 makes that a failed "
                "proof"
            )
        # A conformant 0.8.3.26 peer that has not built K-1. Accepting it is
        # the held clause, not a gap: the field is not in landed §3.8, and
        # go's oracle leads on it (channel §10 step 1).
    elif channel != expected_channel:
        # ⚠ **The MISMATCH arm is NOT held, and the asymmetry is the point.**
        # A proof naming *another* binding is the attack K-1 exists to
        # refuse — *"the signature … does not rest on two different
        # bindings' 32-byte values never colliding"* — and refusing it costs
        # no interoperability, because no peer sends a binding name it is
        # not running on. An absent field is a peer that has not built the
        # proposal; a wrong field is a peer making a false statement.
        return (
            f"the proof's `channel` is {channel!r}, not "
            f"{expected_channel!r} — the proof names a binding this session "
            f"does not run on (K-1)"
        )

    rebuilt = Entity(type=PROOF_TYPE, data=data, hash_algorithm=ALG_ECFV1_SHA256)
    proof_hash = rebuilt.compute_hash()
    identity = create_peer_entity(public_key, key_type)
    identity_hash = identity.compute_hash()

    signature = None
    entries = included.values() if isinstance(included, dict) else (included or [])
    for entity in entries:
        if not isinstance(entity, dict) or entity.get("type") != "system/signature":
            continue
        sig_data = entity.get("data")
        if not isinstance(sig_data, dict):
            continue
        if sig_data.get("target") == proof_hash:
            signature = sig_data
            break
    if signature is None:
        return (
            "no `system/signature` targets the session proof — an absent "
            "signature and an invalid one are the same failure (§4.6 step 2)"
        )
    if signature.get("signer") != identity_hash:
        return (
            "the signature's `signer` is not the content hash of the "
            "identity built from the presented `{public_key, key_type}`"
        )
    sig_bytes = signature.get("signature")
    if not isinstance(sig_bytes, (bytes, bytearray)):
        return "the signature is not bytes"

    from entity_core.crypto.identity import (
        UnsupportedKeyTypeError,
        key_type_byte_from_entity_data,
    )
    from entity_core.crypto.signing import verify_for_key_type

    algorithm = signature.get("algorithm")
    if algorithm != key_type:
        return (
            f"the signature's `algorithm` is {algorithm!r} and the presented "
            f"key is {key_type!r}"
        )
    try:
        key_type_byte = key_type_byte_from_entity_data(key_type)
    except UnsupportedKeyTypeError as exc:
        return str(exc)
    if not verify_for_key_type(
        key_type_byte, bytes(public_key), proof_hash, bytes(sig_bytes),
    ):
        return "the session proof's signature does not verify"
    return None
