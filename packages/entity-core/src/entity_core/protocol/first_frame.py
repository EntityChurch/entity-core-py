"""§4.1's responder-first frame, and §4.7's checks on it.

> *"Immediately after `M2` the responder sends its first frame — **not an
> EXECUTE, and not a response** — whose root is its `hello` (§3.8) and whose
> `included` carries its `system/peer`, its `session-proof` (`role:
> "responder"`) and the signature over it. The initiator authenticates the
> responder from that frame (§4.7) **before it identifies itself**."*

.. rubric:: What 0.8.3.26 deleted here, and why it matters to this file

Until this revision `hello` was an **operation**: the initiator sent
`connect:hello` carrying a 32-byte nonce, the responder answered with its own
hello and nonce, and `authenticate` signed the nonce it had been issued. All
of that is gone:

* **there is no `hello` operation** — §9's floor names the connection handler
  with *"`authenticate` and `renew`"*, and §6.2's manifest example still
  listing `hello` is a stale-text item in proposal B (C-8). go's own check
  set still asserts the old shape, which is one of the five rows keystone
  reported back to go;
* **there is no issued nonce** — the channel's binding value `h` replaces it,
  and `invalid_nonce` and `connection_sequence_error` are **retired**:
  *"implementations MUST NOT emit either"*;
* **the first frame answers no request and receives no response**, so a
  failure here is *"end the session with no frame"* rather than a coded
  refusal. A refusal of the negotiation is the responder's refusal of
  `authenticate` (§4.6 step 0), which is coded and explicit.

.. rubric:: The initiator's checks are ORDERED, and the order is knowledge

§4.7 lists them in the order *"in which the responder can know each fact"*,
and :func:`first_frame_defect` follows it exactly. The reason to care is that
several of these refusals are indistinguishable from the outside — every one
of them is a silent close — so the only thing that makes two implementations
agree about *why* a dial failed is that they check in the same sequence. A
log line is the whole observable.
"""

from __future__ import annotations

from typing import Any

from entity_core.channel import DEFAULT_CHANNEL
from entity_core.primitives import Uint
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.session_proof import (
    ROLE_RESPONDER,
    build_session_proof,
    find_session_proof,
    verify_session_proof,
)
from entity_core.utils.ecf import ALG_ECFV1_SHA256

__all__ = [
    "HELLO_TYPE",
    "HELLO_REQUIRED_MEMBERS",
    "build_responder_first_frame",
    "first_frame_defect",
    "hello_membership_defect",
]

HELLO_TYPE = "system/protocol/connect/hello"

#: §3.8's members without `optional: true`.
#:
#: ⚠ **`nonce` is NOT one of them any more.** It was, and the session fold
#: removed it; a membership list that still required it would refuse every
#: conformant 0.8.3.26 responder while looking like a correctness check.
HELLO_REQUIRED_MEMBERS = ("peer_id", "protocols", "timestamp")


def hello_membership_defect(hello_data: Any) -> str | None:
    """§3.8's membership rules over a `hello`'s data. ``None`` when sound.

    Shared by both legs deliberately — the responder owes this at §4.7 step 4
    and the initiator owes it on the first frame — because *"a rule only one
    end of a handshake checks lets two permissive peers agree on a defect."*
    `0.8.3.22` found the responder defaulting an absent `timestamp` to `0`
    and the initiator leg had no check at all.
    """
    if not isinstance(hello_data, dict):
        return "the hello carries no `data` object"
    for member in HELLO_REQUIRED_MEMBERS:
        if member not in hello_data:
            return f"`{member}` is absent"
    if not hello_data.get("peer_id"):
        return "`peer_id` is empty"
    protocols = hello_data.get("protocols")
    if not isinstance(protocols, list) or not protocols:
        return "`protocols` is absent or empty"
    if not all(isinstance(p, str) for p in protocols):
        return "`protocols` carries a non-string"
    timestamp = hello_data.get("timestamp")
    if isinstance(timestamp, bool) or not isinstance(timestamp, int):
        return "`timestamp` is absent or not an unsigned integer"
    if timestamp < 0:
        return "`timestamp` is negative"
    return None


def build_responder_first_frame(
    keypair,
    binding: bytes,
    *,
    channel: str = DEFAULT_CHANNEL,
    protocols: list[str],
    hash_formats: list[str] | None = None,
    key_types: list[str] | None = None,
    skew_ms: int | None = None,
    now_ms: int,
) -> Envelope:
    """The responder's first frame: a `hello` root, and the proof in `included`.

    Authored at the floor (§4.5a item 1b) because it crosses before a format
    is negotiated.

    ⚠ **Its root is a `hello`, which §4.11 exempts from the
    *"root is neither EXECUTE nor EXECUTE_RESPONSE"* refusal by name.** An
    ingress that admits roots by that pair alone refuses the one frame the
    protocol requires a responder to send — and the exemption is in §4.11's
    table as a parenthesis, which is exactly the kind of place a reader
    skips.
    """
    data: dict[str, Any] = {
        "peer_id": keypair.peer_id,
        "protocols": list(protocols),
        "timestamp": Uint(now_ms),
    }
    if hash_formats is not None:
        data["hash_formats"] = list(hash_formats)
    if key_types is not None:
        data["key_types"] = list(key_types)
    if skew_ms is not None:
        data["skew_ms"] = Uint(skew_ms)

    hello = Entity(type=HELLO_TYPE, data=data, hash_algorithm=ALG_ECFV1_SHA256)
    # K-2 (channel §3, DRAFT 3): the proof covers the declaration it travels
    # with, which on this frame is the `hello` itself. Built from the entity
    # we are about to send, so the two cannot disagree by construction — a
    # hash threaded in from a caller is a hash that can be stale.
    proof = build_session_proof(
        keypair, ROLE_RESPONDER, binding, channel, hello.compute_hash(),
    )
    return Envelope(root=hello.to_dict(), included=proof.included())


def first_frame_defect(
    envelope: Envelope,
    *,
    dialed_peer_id: str | None,
    our_binding: bytes,
    channel: str = DEFAULT_CHANNEL,
    verifiable_key_types: tuple[str, ...] = ("ed25519", "ed448"),
) -> str | None:
    """§4.7's initiator checks, **in order**. ``None`` when the frame is sound.

    > *"On the responder's first frame the initiator checks, in order: the
    > root is a `hello`; the proof's `peer_id` is the peer it dialed;
    > `peer_id_of` the included `system/peer` (§7.4) equals it; its
    > `key_type` is one the initiator can verify; the proof's `role` is
    > `"responder"` and `binding` is the initiator's own `h`; the
    > signature's `signer` is that `system/peer`'s content hash and the
    > signature verifies against its key; the hello's `peer_id` equals the
    > proof's and is canonical (`is_canonical_peer_id`, §5.2), and the hello
    > carries every member §3.8 declares without `optional: true`. **Any
    > failure ends the session with no frame.**"*

    ``dialed_peer_id`` is ``None`` on a **discovery dial** — *"a dial by
    address alone … authenticates *a* key, not one the caller chose"* — and
    then the *"is the peer it dialed"* check is not one anybody can make. The
    caller's acceptance decision replaces it, and §4.7 requires that decision
    to be taken **after** these checks pass and before `authenticate` is
    sent.
    """
    root = envelope.root if isinstance(envelope.root, dict) else {}
    if root.get("type") != HELLO_TYPE:
        return (
            f"the first frame's root is {root.get('type')!r}, not a "
            f"{HELLO_TYPE} (§4.1)"
        )

    proof, proof_defect = find_session_proof(envelope.included)
    if proof_defect is not None:
        return proof_defect
    assert proof is not None
    proof_data = proof.get("data") if isinstance(proof.get("data"), dict) else {}
    claimed = proof_data.get("peer_id")
    if not isinstance(claimed, str) or not claimed:
        return "the proof carries no `peer_id`"

    if dialed_peer_id is not None and claimed != dialed_peer_id:
        return (
            f"the proof names {claimed[:16]}… and this dial named "
            f"{dialed_peer_id[:16]}…"
        )

    # `peer_id_of` the included identity must equal the claimed one, which is
    # §7.4's derivation rather than a field comparison: the identity entity
    # carries `{public_key, key_type}` and nothing else (§3.5).
    identity = None
    for entity in envelope.included or []:
        if isinstance(entity, dict) and entity.get("type") == "system/peer":
            identity = entity
            break
    if identity is None:
        return "the first frame carries no `system/peer` identity"
    identity_data = identity.get("data")
    if not isinstance(identity_data, dict):
        return "the identity entity carries no `data`"
    public_key = identity_data.get("public_key")
    key_type = identity_data.get("key_type", "ed25519")
    if not isinstance(public_key, (bytes, bytearray)) or not public_key:
        return "the identity entity carries no `public_key`"

    from entity_core.crypto.identity import (
        is_canonical_peer_id,
        peer_id_from_identity_entity,
    )

    derived = peer_id_from_identity_entity({"data": identity_data})
    if derived != claimed:
        return (
            "the peer-id derived from the included identity is not the one "
            "the proof claims (§7.4)"
        )

    if key_type not in verifiable_key_types:
        return (
            f"the responder's `key_type` is {key_type!r}, which this peer "
            f"cannot verify"
        )

    # ⚠ **K-2 moves ONE check ahead of step 1, and only one.** The proof's
    # `declarations` is compared against the hash of the `hello` this frame
    # carries, so step 1 now has the hello's shape as an input: a root with no
    # `data` object has no declaration hash to compute, and comparing against
    # a hash of `{}` would report *"the declarations do not match"* for a
    # frame whose defect is that it carries no declaration at all. Every
    # refusal on this leg is a silent close and the log line is the whole
    # observable, so **attributing it correctly is the entire value of the
    # §4.7 order** — which is why this is a hoist of the shape guard rather
    # than a vacuous compare.
    hello_data = root.get("data")
    if not isinstance(hello_data, dict):
        return "the hello carries no `data`"

    # `role`, `binding`, `channel`, `declarations`, and the signature — §4.6
    # steps 1-2's predicate, which is one function so the two legs cannot
    # drift.
    defect = verify_session_proof(
        envelope.included,
        expected_role=ROLE_RESPONDER,
        expected_peer_id=claimed,
        expected_binding=our_binding,
        expected_channel=channel,
        # Recomputed from the received `data`, never read off the frame's
        # `content_hash` (§5.2's validate-before-trust): a wire-supplied hash
        # would let a sender nominate which declaration its proof covers,
        # which is K-2 with its one job removed.
        expected_declarations=Entity(
            type=HELLO_TYPE, data=hello_data, hash_algorithm=ALG_ECFV1_SHA256,
        ).compute_hash(),
        public_key=bytes(public_key),
        key_type=key_type,
    )
    if defect is not None:
        return defect

    if hello_data.get("peer_id") != claimed:
        return "the hello's `peer_id` is not the proof's"
    if not is_canonical_peer_id(claimed):
        return (
            f"the responder's `peer_id` is not in §1.5's canonical form, so "
            f"it is not a peer-id"
        )
    membership = hello_membership_defect(hello_data)
    if membership is not None:
        return f"the responder's hello is malformed: {membership}"
    return None
