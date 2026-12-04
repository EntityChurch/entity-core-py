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
    "verified_first_frame_identity",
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


def verified_first_frame_identity(
    envelope: Envelope,
    *,
    dialed_peer_id: str | None,
    our_binding: bytes,
    channel: str = DEFAULT_CHANNEL,
    verifiable_key_types: tuple[str, ...] = ("ed25519", "ed448"),
) -> tuple[str | None, dict[str, Any] | None]:
    """§4.7's initiator checks, **in order** — ``(defect, verified_identity)``.

    > *"On the responder's first frame the initiator checks, in order: the
    > root is a `hello`; the proof's `peer_id` is the peer it dialed;
    > `peer_id_of` the included `system/peer` (§7.4) equals it; its
    > `key_type` is one the initiator can verify; the proof's `role` is
    > `"responder"` and `binding` is the initiator's own `h`; a signature in
    > `included` over the proof, by that `system/peer`'s content hash,
    > verifies against its key (`signature_verifies`, §5.2); the hello's
    > `peer_id` equals the proof's and is canonical (`is_canonical_peer_id`,
    > §5.2), and the hello carries every member §3.8 declares without
    > `optional: true`. **Any failure ends the session with no frame.**"*

    ``dialed_peer_id`` is ``None`` on a **discovery dial** — *"a dial by
    address alone … authenticates *a* key, not one the caller chose"* — and
    then the *"is the peer it dialed"* check is not one anybody can make. The
    caller's acceptance decision replaces it, and §4.7 requires that decision
    to be taken **after** these checks pass and before `authenticate` is
    sent.

    .. rubric:: ⭐ Why this RETURNS the identity, and why that is the fix's
       second half

    The caller needs the responder's `system/peer` afterwards (§3a's responder
    identity, recorded on the connection). It used to re-scan `included` for
    the first one and a comment asserted the two could not disagree — *"the
    same key by construction, not a second lookup that could resolve to a
    different one"*. **That was true only because both ends of the coupling
    used the same first-match rule**, so making this function any-candidate
    (F160, below) would have silently broken it: the verified key and the
    recorded key could then be two different entities, which is the original
    defect with the attacker's decoy on the *trusted* side.

    So the verified candidate is **returned** rather than re-derived.
    :func:`first_frame_defect` is the defect-only wrapper for callers that
    only need the verdict.

    ⚠ **And that coupling is why F170 is a denial rather than a cosmetic
    rule.** What this function returns is what the connection records as the
    responder's identity, so *"which candidate verified"* is a decision the
    §3a response check inherits. A candidate that satisfies every clause of
    §4.7 and is **not** the identity entity therefore passes the handshake
    and breaks every frame after it — see the F170 note in the loop below.
    """
    root = envelope.root if isinstance(envelope.root, dict) else {}
    if root.get("type") != HELLO_TYPE:
        return (
            f"the first frame's root is {root.get('type')!r}, not a "
            f"{HELLO_TYPE} (§4.1)"
        ), None

    proof, proof_defect = find_session_proof(envelope.included)
    if proof_defect is not None:
        return proof_defect, None
    assert proof is not None
    proof_data = proof.get("data") if isinstance(proof.get("data"), dict) else {}
    claimed = proof_data.get("peer_id")
    if not isinstance(claimed, str) or not claimed:
        return "the proof carries no `peer_id`", None

    if dialed_peer_id is not None and claimed != dialed_peer_id:
        return (
            f"the proof names {claimed[:16]}… and this dial named "
            f"{dialed_peer_id[:16]}…"
        ), None

    from entity_core.crypto.identity import (
        is_canonical_peer_id,
        peer_id_from_identity_entity,
    )

    # ⛔ **F160 REACHES THE IDENTITY, ONE STEP AHEAD OF THE SIGNATURE — AND
    # THIS ARM SELECTED.**
    #
    # §5.2 (post-`0.8.3.29`): *"A check that selects one candidate — by
    # target, by signer, by position, by any key — and then judges it is
    # non-conformant, because `included` is outside the signed root and
    # anyone who can add to it chooses what is selected."* The signature half
    # was made any-candidate last round (`verify_session_proof`); **the
    # identity it verifies against was still a first-match**, taken by a
    # `break` on the first `system/peer` in `included`.
    #
    # So one planted `system/peer` sorted ahead of the honest one answered
    # *"the peer-id derived from the included identity is not the one the
    # proof claims"* and **ended the handshake** — §4.7: *"any failure ends
    # the session with no frame."* `Envelope.included` is a list in the
    # received map's order (ECF §1.3), which is a FIXED order, so the
    # attacker picks it: a decoy whose content hash sorts first denies the
    # dial **every time**, not half the time.
    #
    # ⚠ **go found this in its own tree at `fa80b4f` and told us where to
    # look** (its relay §4: *"is anything selected before the verify
    # runs?"*). go's shape is narrower than ours — a second `system/peer`
    # with the **same key** and an extra ignored data member, deriving to the
    # same peer_id under a different content hash — and the defect here
    # admits any key at all, because the derivation comparison is what fails
    # rather than the signature's `signer`. **A sweep for "verify, then
    # return on failure" sees neither**, and go's AST gate did not either:
    # the selection is in a different statement from the judgement.
    #
    # ⚠ **Over `ecs` nothing can reach it; over `plain` anyone on the path
    # can** — and `plain` is registered at this seat since 2026-10-18.
    #
    # The fix is the quantifier: **every** `system/peer` in `included` is a
    # candidate, and the frame is sound if ANY of them satisfies the whole
    # conjunction §4.7 names — derives to the claimed peer-id, carries a
    # verifiable `key_type`, and is the key the proof's signature verifies
    # against. A decoy then costs an attacker nothing and buys nothing.
    candidates = [
        entity for entity in envelope.included or []
        if isinstance(entity, dict) and entity.get("type") == "system/peer"
    ]
    if not candidates:
        return "the first frame carries no `system/peer` identity", None

    # ⚠ **The §4.7 ORDER is preserved per candidate, and the reported defect
    # is the one that got FURTHEST.** Every refusal on this leg is a silent
    # close and the log line is the whole observable, so the order *"in which
    # the responder can know each fact"* is the entire diagnostic value of
    # these checks. Reporting the first candidate's defect would let a decoy
    # choose the log line too: plant an identity with no `public_key` and the
    # operator reads *"carries no `public_key`"* about a frame whose real
    # identity was sound-but-unsigned. Ranking by progress means the honest
    # candidate's own defect is what surfaces whenever there is one, and a
    # single-candidate frame reports exactly what it reported before.
    best_rank = -1
    best_defect: str | None = None

    def _consider(rank: int, defect: str) -> None:
        nonlocal best_rank, best_defect
        if rank > best_rank:
            best_rank, best_defect = rank, defect

    hello_data = root.get("data")

    for identity in candidates:
        identity_data = identity.get("data")
        if not isinstance(identity_data, dict):
            _consider(0, "the identity entity carries no `data`")
            continue
        public_key = identity_data.get("public_key")
        key_type = identity_data.get("key_type", "ed25519")
        if not isinstance(public_key, (bytes, bytearray)) or not public_key:
            _consider(1, "the identity entity carries no `public_key`")
            continue

        # ⛔ **F170 — "ANY CANDIDATE THAT VERIFIES" IS NOT "ANY `system/peer`
        # THAT VERIFIES", AND THE DIFFERENCE IS WHICH ENTITY THE SESSION
        # KEEPS.**
        #
        # DRAFT 3 (post-`0.8.3.29`), F170: §4.7's candidate is **the identity
        # entity** — the `system/peer` whose content hash is the floor hash of
        # exactly `{public_key, key_type}` (§4.5a item 1a `[derive-to-meet]`;
        # §3.5, *"two fields and not three"*). *"A `system/peer` with a
        # further data member is not the identity entity, even when a
        # signature by it over the proof verifies."*
        #
        # ⛔ **The quantifier fix of 2026-10-19 made this reachable.** F160
        # replaced *"the first `system/peer`"* with *"any that satisfies the
        # conjunction"* — correct, and the conjunction was one clause short.
        # `verify_session_proof` rebuilds the floor identity from the
        # candidate's `{public_key, key_type}` and looks for a signature by
        # **that** hash, so a decoy carrying the responder's own key plus one
        # extra member discharges the signature leg on the HONEST signature:
        # it derives to the claimed peer-id, its `key_type` is verifiable, and
        # the proof's real signature verifies against its key. Every clause
        # passed, so the decoy was returned as `verified_identity` and
        # recorded as the connection's `responder_identity`.
        #
        # ⚠ **The consequence is a denial, and it lands AFTER the handshake
        # looked sound.** §3a verifies each response against the responder
        # identity on the connection; every response the honest peer signs
        # names its own floor hash, so an initiator holding the decoy
        # discards the `authenticate` response and every frame after it. The
        # dial completes §4.7 and then delivers nothing — which is why no
        # §4.7 row could see it: `first_frame_defect` is `None` both ways.
        # go's row drives the whole delivery (`liveness.session_hello_decoy_
        # identity_initiator_completes`), and keystone found the same defect
        # at all five M1 peers with the same cause: **every decoy fixture
        # planted a decoy that signed nothing**, so the signature clause
        # refused it before F170's question could come up.
        #
        # At most one candidate per key can satisfy this, which is what makes
        # item 6's *"the reader takes the candidate the check returned"* a
        # single entity rather than a choice. Computed from the candidate's
        # own `data` and never read off its wire `content_hash` (§5.2,
        # validate-before-trust), and under the floor format unconditionally,
        # because that is the one format §4.5a pins the identity entity to.
        from entity_core.protocol.auth import create_peer_entity

        own_hash = Entity(
            type="system/peer",
            data=identity_data,
            hash_algorithm=ALG_ECFV1_SHA256,
        ).compute_hash()
        if own_hash != create_peer_entity(bytes(public_key), key_type).compute_hash():
            _consider(
                2,
                "the included `system/peer` is not the identity entity: its "
                "content hash is not the floor hash of its own "
                "`{public_key, key_type}` (§4.5a item 1a, F170)",
            )
            continue

        # `peer_id_of` the included identity must equal the claimed one,
        # which is §7.4's derivation rather than a field comparison: the
        # identity entity carries `{public_key, key_type}` and nothing else
        # (§3.5).
        derived = peer_id_from_identity_entity({"data": identity_data})
        if derived != claimed:
            _consider(
                3,
                "the peer-id derived from the included identity is not the "
                "one the proof claims (§7.4)",
            )
            continue

        if key_type not in verifiable_key_types:
            _consider(
                4,
                f"the responder's `key_type` is {key_type!r}, which this "
                f"peer cannot verify",
            )
            continue

        # ⚠ **K-2 moves ONE check ahead of step 1, and only one.** The
        # proof's `declarations` is compared against the hash of the `hello`
        # this frame carries, so step 1 now has the hello's shape as an
        # input: a root with no `data` object has no declaration hash to
        # compute, and comparing against a hash of `{}` would report *"the
        # declarations do not match"* for a frame whose defect is that it
        # carries no declaration at all. Attributing the refusal correctly
        # is the whole point of the §4.7 order, which is why this is a hoist
        # of the shape guard rather than a vacuous compare.
        if not isinstance(hello_data, dict):
            _consider(5, "the hello carries no `data`")
            continue

        # `role`, `binding`, `channel`, `declarations`, and the signature —
        # §4.6 steps 1-2's predicate, which is one function so the two legs
        # cannot drift. Already any-candidate over the signatures (F159), so
        # with the loop above the whole §4.7 check is now any-candidate in
        # BOTH of its `included` reads.
        defect = verify_session_proof(
            envelope.included,
            expected_role=ROLE_RESPONDER,
            expected_peer_id=claimed,
            expected_binding=our_binding,
            expected_channel=channel,
            # Recomputed from the received `data`, never read off the frame's
            # `content_hash` (§5.2's validate-before-trust): a wire-supplied
            # hash would let a sender nominate which declaration its proof
            # covers, which is K-2 with its one job removed.
            expected_declarations=Entity(
                type=HELLO_TYPE,
                data=hello_data,
                hash_algorithm=ALG_ECFV1_SHA256,
            ).compute_hash(),
            public_key=bytes(public_key),
            key_type=key_type,
        )
        if defect is not None:
            _consider(6, defect)
            continue

        # This candidate discharges §4.7's identity and proof checks whole.
        verified_identity = identity
        break
    else:
        # Every candidate failed. `best_defect` is the furthest-progressing
        # one's, which for a frame carrying only an honest identity is that
        # identity's own defect — byte-identical to what the select-then-judge
        # form reported.
        assert best_defect is not None
        return best_defect, None

    # The remaining §4.7 checks are about the `hello`, which is the frame's
    # signed ROOT — one object, chosen by nobody, so there is no candidate set
    # here and no quantifier to get wrong. `hello_data` is already known to be
    # a dict: the candidate that verified passed that guard.
    assert isinstance(hello_data, dict)
    if hello_data.get("peer_id") != claimed:
        return "the hello's `peer_id` is not the proof's", None
    if not is_canonical_peer_id(claimed):
        return (
            f"the responder's `peer_id` is not in §1.5's canonical form, so "
            f"it is not a peer-id"
        ), None
    membership = hello_membership_defect(hello_data)
    if membership is not None:
        return f"the responder's hello is malformed: {membership}", None
    return None, verified_identity


def first_frame_defect(
    envelope: Envelope,
    *,
    dialed_peer_id: str | None,
    our_binding: bytes,
    channel: str = DEFAULT_CHANNEL,
    verifiable_key_types: tuple[str, ...] = ("ed25519", "ed448"),
) -> str | None:
    """§4.7's verdict alone. ``None`` when the frame is sound.

    The defect-only face of :func:`verified_first_frame_identity`, for callers
    that do not need the responder's identity back.
    """
    defect, _identity = verified_first_frame_identity(
        envelope,
        dialed_peer_id=dialed_peer_id,
        our_binding=our_binding,
        channel=channel,
        verifiable_key_types=verifiable_key_types,
    )
    return defect
