"""Layer A — §4.6's session proof, and §4.7's checks on the first frame.

> ```
> proof = Entity {
>   type: "system/protocol/connect/session-proof",
>   data: { role, peer_id, binding, channel, declarations }
> }
> ```

A proof *"cannot be reflected (`role`), replayed on another session
(`binding`), or claimed by another key (`peer_id`)"*, and under the channel
proposal's **K-1** it also names the binding its value came from (`channel`)
and under **K-2** the declaration it travelled with (`declarations`).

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

.. rubric:: K-2, and what it closes that K-1 does not

> **Channel DRAFT 3, §3:** *"`session-proof` gains `declarations:
> {type_ref: "system/hash"}`, the content hash of the declaration entity it
> is sent with: the responder's `hello`, the initiator's `authenticate`
> params. §4.6's *"It signs no declaration"* is deleted: the declarations
> (`protocols`, `hash_formats`, `key_types`, `skew_ms`, the sibling's
> `once_max_ms`) then cannot be altered on any binding, where today only C-1
> protects them."*

**That is the gap go's differential found: declaration integrity was resting
on the channel.** §4.5's negotiation is computed from the two declarations, so
a party able to alter one picks the format, the key type and the skew the two
peers agree on — and over a binding that is not secure (the proposal's
`plain`) nothing stopped it. The proof already covered the channel; now it
covers what the session negotiated over it.

⚠ **K-1 and K-2 change the SAME entity, so they are one change** (channel §10
step 1) and the handshake vectors regenerate once. They are built here in one
pass for that reason, not for convenience.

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
    "ROLE_RENEW",
    "ROLE_RESPONDER",
    "SessionProofParts",
    "build_session_proof",
    "find_session_proof",
    "verify_session_proof",
]

PROOF_TYPE = "system/protocol/connect/session-proof"
ROLE_INITIATOR = "initiator"
ROLE_RESPONDER = "responder"
#: core `-E` E1: `connect:renew` is proved as `authenticate` is, under its own
#: role, so a renew proof is never read as an authenticate proof or the reverse.
ROLE_RENEW = "renew"

# ⭐ **THE SWITCH IS FLIPPED AND `_absence_refused` IS GONE** (0.8.3.27
# §3.8/§4.6, folded; go's relay §1 item 1). It held channel DRAFT 4's *emit
# first, enforce second* trigger for the two ABSENCE arms below: on `ecs` the
# channel protects the proof's fields, and a seat that had not built the
# proposal was still conformant to the landed §3.8, which declared
# `{role, peer_id, binding}` and nothing more.
#
# At `0.8.3.27` that seat is at a superseded revision and the fold is a
# declared wire break. An absent `channel` or `declarations` is now a failed
# proof on **every** binding. Emission was never gated, so no counterpart
# ever saw two proof shapes from us and flipping it changes nothing we send.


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
    declarations: bytes,
    *,
    algorithm: int = ALG_ECFV1_SHA256,
) -> SessionProofParts:
    """Build and sign a session proof for this end of this channel.

    ``declarations`` is **K-2**: the content hash of the declaration entity
    this proof travels with — the responder's `hello`, or the initiator's
    `authenticate` params. *"It is computed as the proof's own hash is
    (§4.5a)"*, which is the floor, and both declarations are authored there.

    ⚠ **Required, not optional, at this constructor.** A default would make
    *"the caller did not thread the hash through"* indistinguishable on the
    wire from *"this peer has not built K-2"*, and the first is a defect while
    the second is a conformant state. Two call sites exist; both know their
    declaration.

    ⚠ **Authored at the floor, unconditionally.** §4.5a item 1b: the
    responder's first frame and `authenticate` *"cross before a format is
    negotiated, and are encoded under ECFv1-SHA-256 for the same reason"* —
    and item 1a pins the identity entity to the floor on every connection
    anyway. A proof authored under a negotiated non-floor format would be
    unverifiable by the end that has not finished negotiating.

    ⭐ **Except a `renew`'s** (core `-E` Amendment 1 ruling 2): it crosses on
    an established session, so its proof and signature are authored under the
    session's active format, passed as ``algorithm``. The identity stays the
    floor's (item 1a) whatever ``algorithm`` is.
    """
    if role not in (ROLE_INITIATOR, ROLE_RESPONDER, ROLE_RENEW):
        raise ValueError(f"role {role!r} is not initiator, responder or renew")
    proof = Entity(
        type=PROOF_TYPE,
        data={
            "role": role,
            "peer_id": keypair.peer_id,
            "binding": bytes(binding),
            # K-1 (channel proposal §3): the binding this value came from.
            "channel": channel,
            # K-2 (channel §3, DRAFT 3): the declaration it travels with.
            "declarations": bytes(declarations),
        },
        hash_algorithm=algorithm,
    )
    identity = create_peer_entity(keypair.public_key_bytes(), keypair.key_type)
    signature = create_signature_entity(
        keypair,
        proof.compute_hash(),
        identity.compute_hash(),
        algorithm=algorithm,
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
    expected_declarations: bytes,
    public_key: bytes,
    key_type: str,
    proof_format: int = ALG_ECFV1_SHA256,
) -> str | None:
    """§4.6 steps 1–2 over a received proof. ``None`` when it verifies.

    ``proof_format`` is the format the proof's hash — the signature's target
    — is recomputed under: the floor for the handshake's two proofs, the
    session's active format for a `renew`'s (core `-E` Amendment 1).

    The returned string is a *reason*, for a log and for a message — never a
    code. Both callers already know their code, and they differ: the
    responder answers `401 authentication_failed` and the initiator ends the
    session with no frame, because *"it is answering no request."*

    The checks, in §4.6's order:

    1. **Session binding** — the proof's `role`, its `peer_id`, its
       `binding` (this end's own binding value), under K-1 its `channel`, and
       under K-2 its `declarations` (the hash of the `hello` or `authenticate`
       it arrived with).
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
    # proof."* Both arms bind since the fold (0.8.3.27).
    channel = data.get("channel")
    if channel is None:
        return (
            "the proof carries no `channel` — K-1 makes that a failed proof"
        )
    if channel != expected_channel:
        # ⚠ **The MISMATCH arm never waited for the fold, and the asymmetry
        # is why the transition was safe.**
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

    # ⭐ **K-2 (channel §3, DRAFT 3): the proof covers the declarations.**
    #
    # > §4.6 step 1 gains *"and its `declarations` is the content hash of the
    # > `authenticate` it arrived with"*; §4.7's check of the responder's
    # > proof gains the same against `hello`.
    #
    # ⛔ **What this closes is DECLARATION INTEGRITY, which was resting on the
    # channel.** §4.5's negotiation is computed from the two declarations, so a
    # party able to alter one chooses the content-hash format, the key type and
    # the skew the two peers agree on — and §4.6 used to say, in terms, *"it
    # signs no declaration."* That sentence is deleted.
    #
    # ⚠ **Same asymmetry as K-1, for the same reason.** Absence is held to the
    # trigger; **a `declarations` naming another hash is refused from the
    # start** — that is a peer asserting it signed a declaration other than the
    # one it sent, and it is the alteration this field exists to catch.
    declarations = data.get("declarations")
    if declarations is None:
        return (
            "the proof carries no `declarations` — K-2 makes that a failed "
            "proof"
        )
    if not isinstance(declarations, (bytes, bytearray)) or bytes(
        declarations,
    ) != bytes(expected_declarations):
        return (
            "the proof's `declarations` is not the content hash of the "
            "declaration it arrived with — the declaration was altered "
            "after the proof was made, or the proof belongs to another "
            "frame (K-2)"
        )

    rebuilt = Entity(type=PROOF_TYPE, data=data, hash_algorithm=proof_format)
    proof_hash = rebuilt.compute_hash()
    identity = create_peer_entity(public_key, key_type)
    identity_hash = identity.compute_hash()

    # ⛔ **F159 REACHES HERE TOO, AND ARCH'S LIST DOES NOT NAME IT.**
    #
    # §5.2 (0.8.3.29) states the rule for *"every verification by a named
    # signer"* and enumerates four sites: the request's own signature, a
    # single-signer chain link, each multi-signature constituent, and the
    # writer check. **The proof's signature is a fifth of exactly that
    # shape** — the signer is named (it must be the content hash of the
    # identity built from the presented `{public_key, key_type}`), and the
    # candidates come from `included`, which is nobody's signed statement.
    #
    # This arm took the first signature whose `target` was the proof hash
    # and then refused it if its `signer` was not that identity. So one
    # planted signature over the proof hash **ends the handshake at both
    # ends** — §4.7: *"any failure ends the session with no frame."*
    #
    # ⚠ **Over `ecs` nothing can reach it: the channel protects the frame.
    # Over `plain` anyone on the path can**, and `plain` is built in this
    # same round (§3 of go's relay). So this is not a latent defect here;
    # it is the defect the new binding would have shipped with.
    #
    # Routed to arch and go as a fifth site rather than fixed quietly.
    #
    # ⚠ **The `algorithm` test moves INSIDE the quantifier**, and it has to.
    # It is a condition on a candidate, not on the proof: judging it against
    # whichever candidate a lookup happened to pick is the same defect in a
    # second coat — a decoy carrying `algorithm: "ed448"` would refuse a
    # proof an honest ed25519 signature discharges.
    from entity_core.crypto.identity import (
        UnsupportedKeyTypeError,
        key_type_byte_from_entity_data,
    )
    from entity_core.crypto.signing import verify_for_key_type
    from entity_core.protocol.signature_binding import signatures_over

    candidates = signatures_over(proof_hash, identity_hash, included)
    if not candidates:
        return (
            "no `system/signature` over the session proof by the presented "
            "identity — an absent signature, one by another signer and an "
            "invalid one are the same failure (§4.6 step 2)"
        )
    try:
        key_type_byte = key_type_byte_from_entity_data(key_type)
    except UnsupportedKeyTypeError as exc:
        return str(exc)

    for candidate in candidates:
        sig_data = candidate.get("data")
        if not isinstance(sig_data, dict):
            continue
        # ⛔ **This was a HARD refusal on a field the signature does not
        # cover, and it is the one that would have broken interop outright**
        # (C item 7a): a counterpart that has removed the member sends a
        # signature with no `algorithm`, `!= key_type` is then true of it, and
        # every honest session proof is refused. The verifier is dispatched
        # from the presented identity's `key_type` and from nothing else.
        sig_bytes = sig_data.get("signature")
        if not isinstance(sig_bytes, (bytes, bytearray)):
            continue
        if verify_for_key_type(
            key_type_byte, bytes(public_key), proof_hash, bytes(sig_bytes),
        ):
            return None
    return (
        "no `system/signature` over the session proof by the presented "
        "identity verifies under its key type (§4.6 step 2)"
    )
