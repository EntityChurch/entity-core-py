"""`ecs` against the cohort's handshake vectors — the gate for §4.0's bytes.

The vector file is the protocol corpus's
`entity-core-protocol/specs/test-vectors/channel-bindings/ecs-session-vectors.json`
(core 0.8.4.11, `-E` E8: byte-identical to the set go first published at
`core/session/testdata/nnhfs-vectors-go.json`, and read from the corpus since
go `-08-g` R-08g-2, so the rows no longer skip when go's tree is absent). It was
built independently at go (stdlib `crypto/mlkem` for keygen-from-`d‖z`, the
FIPS 203 §7.2 check and decapsulation; `circl` for the seeded encapsulation;
`crypto/ecdh` X25519; `x/crypto/chacha20poly1305`) — and **matched field by
field by keystone's C and Rust builds** (keystone `-10-13-a` §1: 30/30, 21/21,
56/56, 40/40, 37/37 across five M1 peers on three crypto routes).

So this is not one author's constants. Four of keystone's five peers share a
C-ABI, which makes their agreement one lineage rather than four — but swift's
route is independent of theirs, and go's is independent of both. A `0 F` here
is agreement across three independent derivations of §4.0.

.. rubric:: Why a vector set is the only instrument that works here

Every value below is derived from the two peers' secrets, so **two
implementations that make the same mistake agree with each other perfectly**
and with nobody else. The three candidates this file actually caught or would
catch:

* the ChaChaPoly nonce's **byte order** (Noise says 4 zero bytes then the
  counter *little*-endian);
* whether `h` takes the **ciphertext** or the plaintext in
  `DecryptAndHash`;
* whether `ekem1` mixes its shared secret **before or after** sending the
  token.

None of those is observable from a local round trip, because a local round
trip is this implementation talking to itself.

⚠ **The vector file is read from a sibling repository, read-only.** If it is
absent the rows **skip**, loudly: a missing oracle is not a pass, and it is
also not a failure of this tree. `tests/interop/` has the same property for
the same reason.
"""

from __future__ import annotations

import hashlib
import json
import pathlib

import pytest

from entity_core.channel import ecs
from entity_core.channel.noise import CipherState
from entity_core.crypto import mlkem

#: The protocol corpus, which `AGENTS.md` pins as a path because it is not
#: guessable. Read-only, always.
_VECTORS = (
    pathlib.Path(__file__).resolve().parents[2].parent
    / "entity-core-protocol" / "specs" / "test-vectors"
    / "channel-bindings" / "ecs-session-vectors.json"
)


#: The set `-E` E8 names, by its digest (go `-08-b` §3.1 item 2; core 0.8.4.11
#: ECS §7). The replay
#: is of THAT set, not of whatever file sits at the path: a changed file fails
#: here rather than replaying silently.
_E8_SHA256 = "9039a18e24a9e549966259c2d77cefcb524b0782b0427bb8c3f8a20d028bf3a6"


def _load() -> dict:
    if not _VECTORS.exists():
        pytest.skip(
            f"the cohort's session vectors are not on this host "
            f"({_VECTORS}); a missing oracle is a skip, never a pass",
        )
    raw = _VECTORS.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    assert digest == _E8_SHA256, (
        f"{_VECTORS} is not the set -E E8 names: sha256 {digest}, want {_E8_SHA256}"
    )
    return json.loads(raw)


@pytest.fixture(scope="module")
def vectors() -> dict:
    return _load()


def _hex(value: str) -> bytes:
    return bytes.fromhex(value)


def _pair(vectors: dict, arm: str) -> tuple[ecs.EcsHandshake, ecs.EcsHandshake]:
    """The two seeded sides of one arm (`handshake`, or `retry_k1`)."""
    inputs = vectors["inputs"]
    offer = _hex(inputs["offer"])
    retry_k = 1 if arm == "retry_k1" else None
    initiator = ecs.EcsHandshake(
        initiator=True, offer=offer, retry_k=retry_k,
        x25519_private=_hex(inputs["initiator_x25519_private"]),
        kem_seed=_hex(inputs["initiator_mlkem768_seed_d_z"]),
    )
    responder = ecs.EcsHandshake(
        initiator=False, offer=offer, retry_k=retry_k,
        x25519_private=_hex(inputs["responder_x25519_private"]),
        encaps_m=_hex(inputs["responder_encaps_m"]),
    )
    return initiator, responder


# ---------------------------------------------------------------------------
# The offer and the prologue
# ---------------------------------------------------------------------------


def test_the_offer_bytes_match(vectors: dict) -> None:
    """`"ECS" 0x01 ‖ 1 ‖ 44 ‖ the suite name`."""
    assert ecs.build_offer() == _hex(vectors["inputs"]["offer"])


def test_the_suite_name_is_44_bytes(vectors: dict) -> None:
    """§4.0: *"the protocol name is the 44 ASCII bytes above."*

    It is the string Noise hashes into `h`, so its length decides which
    branch of `InitializeSymmetric` runs — and at 44 bytes it is the hash
    branch, not the zero-padded one.
    """
    assert ecs.SUITE_NAME == vectors["inputs"]["suite"].encode()
    assert len(ecs.SUITE_NAME) == 44


def test_the_prologue_is_the_label_and_the_offer_as_sent(vectors: dict) -> None:
    assert ecs.prologue(
        _hex(vectors["inputs"]["offer"]),
    ) == _hex(vectors["handshake"]["prologue"])


def test_a_retry_appends_k_to_the_prologue(vectors: dict) -> None:
    """`P ‖ k`, which is what binds a forged retry to a failing tag.

    go's note is worth keeping beside this row: at a one-suite offer, `k = 1`
    names an `offer[1]` that does not exist, **so an initiator MUST abort on
    it** — this arm checks the derivation of `P′` only, and is not a
    reachable handshake.
    """
    assert ecs.prologue(
        _hex(vectors["inputs"]["offer"]), retry_k=1,
    ) == _hex(vectors["retry_k1"]["prologue"])


# ---------------------------------------------------------------------------
# The flights
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("arm", ["handshake", "retry_k1"])
def test_m1_matches_byte_for_byte(vectors: dict, arm: str) -> None:
    initiator, _ = _pair(vectors, arm)
    m1 = initiator.write_m1()
    assert len(m1) == ecs.M1_BYTES == 1216
    assert m1.hex() == vectors[arm]["m1"]


@pytest.mark.parametrize("arm", ["handshake", "retry_k1"])
def test_h_after_m1_matches(vectors: dict, arm: str) -> None:
    """The running `h`, which `h_after_m1` pins at both ends.

    Checked on the **responder** too, because `h` after `M1` is the first
    place the two sides can disagree while every length is still right.
    """
    initiator, responder = _pair(vectors, arm)
    m1 = initiator.write_m1()
    assert initiator.running_hash().hex() == vectors[arm]["h_after_m1"]
    responder.read_m1(m1)
    assert responder.running_hash().hex() == vectors[arm]["h_after_m1"]


@pytest.mark.parametrize("arm", ["handshake", "retry_k1"])
def test_m2_matches_byte_for_byte(vectors: dict, arm: str) -> None:
    initiator, responder = _pair(vectors, arm)
    responder.read_m1(initiator.write_m1())
    m2 = responder.write_m2()
    assert len(m2) == ecs.M2_BYTES == 1152
    assert m2.hex() == vectors[arm]["m2"]


@pytest.mark.parametrize("arm", ["handshake", "retry_k1"])
def test_the_binding_value_and_both_keys_match(vectors: dict, arm: str) -> None:
    """`h`, `k1` and `k2` — the whole output of the handshake.

    `k1` is the initiator's sending key and `k2` the responder's, and the row
    asserts the **assignment** rather than the set: swapping them is
    self-consistent at one seat and talks to nobody.
    """
    initiator, responder = _pair(vectors, arm)
    responder.read_m1(initiator.write_m1())
    initiator.read_m2(responder.write_m2())

    expected = vectors[arm]
    assert initiator.binding.hex() == expected["h"]
    assert responder.binding.hex() == expected["h"], (
        "the two ends derived different binding values, so every session "
        "proof would fail at the other end"
    )
    assert initiator._send.key.hex() == expected["k1"]
    assert initiator._recv.key.hex() == expected["k2"]
    assert responder._send.key.hex() == expected["k2"]
    assert responder._recv.key.hex() == expected["k1"]


# ---------------------------------------------------------------------------
# Transport messages
# ---------------------------------------------------------------------------


def test_every_transport_message_matches(vectors: dict) -> None:
    """The seven `t` rows, in order, in both directions.

    **The order is the test.** Each message's nonce is its direction's count
    from zero, so replaying the rows out of order, or encrypting one message
    twice, produces different bytes — which is exactly the property §4.0
    means by *"every message is encrypted exactly once."*

    The rows carry a `CLOSE` in each direction at the end, so this also pins
    that `CLOSE` is an ordinary transport message with an empty body and
    takes the next nonce rather than a reserved one.
    """
    initiator, responder = _pair(vectors, "handshake")
    responder.read_m1(initiator.write_m1())
    initiator.read_m2(responder.write_m2())

    for index, row in enumerate(vectors["transport"]):
        plaintext = bytes([row["type"]]) + _hex(row["body"] or "")
        sender, receiver = (
            (initiator, responder) if row["dir"] == "i2r"
            else (responder, initiator)
        )
        produced = sender.protect(plaintext)
        assert produced.hex() == row["t"], (
            f"transport message {index} ({row['dir']}, type {row['type']}) "
            f"does not match the cohort's bytes"
        )
        # And it opens at the other end, under that direction's own counter.
        assert receiver.unprotect(produced[2:]) == plaintext


def test_a_message_opens_only_at_its_own_position(vectors: dict) -> None:
    """C-2, driven: *"a byte delivered was sent once, in that position."*

    The receiver's counter is at 0, so the sender's **second** message does
    not open — which is the replay and reordering property, and it is a
    property of the counters rather than of anything on the wire.
    """
    initiator, responder = _pair(vectors, "handshake")
    responder.read_m1(initiator.write_m1())
    initiator.read_m2(responder.write_m2())

    initiator.protect(b"\x01first")
    second = initiator.protect(b"\x01second")

    with pytest.raises(ecs.NoiseError):
        responder.unprotect(second[2:])


def test_the_largest_data_body_is_this_bindings_own(vectors: dict) -> None:
    """65,518 for `ecs` — 65,535 less the tag and the type byte.

    The number belongs to the **binding** (channel proposal §4.1): `tls13`
    declares 65,534 because it delimits plaintext rather than ciphertext. A
    peer that hard-coded one number into the core would have to change the
    core to add a binding, which is the coupling the proposal removes.
    """
    assert ecs.LARGEST_DATA_BODY == 65_518

    state = CipherState(key=b"\x11" * 32)
    at_bound = ecs.protect(state, b"\x01" + b"x" * ecs.LARGEST_DATA_BODY)
    assert int.from_bytes(at_bound[:2], "big") == ecs.LEN16_MAX

    over = CipherState(key=b"\x11" * 32)
    with pytest.raises(ecs.EcsError):
        ecs.protect(over, b"\x01" + b"x" * (ecs.LARGEST_DATA_BODY + 1))


# ---------------------------------------------------------------------------
# FIPS 203 §7.2, which §4.0 makes the responder's business
# ---------------------------------------------------------------------------


def test_the_encapsulation_key_check_refuses_a_wrong_length() -> None:
    with pytest.raises(mlkem.MlKemError):
        mlkem.validate_encapsulation_key(b"\x00" * 1183)


def test_the_encapsulation_key_check_refuses_an_unreduced_coefficient(
    vectors: dict,
) -> None:
    """The **modulus** check, which is the half that is easy to skip.

    A length check alone passes a key whose coefficients are not reduced mod
    `q`, and §4.0 names the round trip explicitly:
    `ByteEncode₁₂(ByteDecode₁₂(ek[0:1152])) = ek[0:1152]`. The mutation here
    sets one 12-bit coefficient to `0xFFF` = 4095, which is above
    `q = 3329`.
    """
    inputs = vectors["inputs"]
    ek, _dk = mlkem.generate_keypair(
        _hex(inputs["initiator_mlkem768_seed_d_z"]),
    )
    mlkem.validate_encapsulation_key(ek)  # positive control

    tampered = bytearray(ek)
    tampered[0] = 0xFF
    tampered[1] |= 0x0F
    with pytest.raises(mlkem.MlKemError, match="modulus check"):
        mlkem.validate_encapsulation_key(bytes(tampered))


def test_a_handshake_refuses_an_unreduced_encapsulation_key(
    vectors: dict,
) -> None:
    """And the refusal reaches the responder's `read_m1`, not just the check.

    A predicate nothing calls is the shape this repo has been bitten by
    repeatedly — *"a rule added to a predicate does not reach a call site
    that does not call it"* — so the row drives the message rather than the
    function.
    """
    initiator, responder = _pair(vectors, "handshake")
    m1 = bytearray(initiator.write_m1())
    m1[32] = 0xFF
    m1[33] |= 0x0F
    with pytest.raises(mlkem.MlKemError):
        responder.read_m1(bytes(m1))


# ---------------------------------------------------------------------------
# Fresh handshakes, which is what a peer actually runs
# ---------------------------------------------------------------------------


def test_two_fresh_handshakes_agree_and_differ_from_each_other() -> None:
    """Unseeded, the way a connection runs it.

    Two properties in one row because they are the same property read twice:
    the two ends of **one** handshake agree on `h`, and two handshakes do
    **not** — *"every handshake generates fresh X25519 and ML-KEM key pairs,
    never cached or reused"*, which is C-1's *"learning one channel's keys
    exposes no other."*
    """
    offer = ecs.build_offer()
    bindings = []
    for _ in range(2):
        initiator = ecs.EcsHandshake(initiator=True, offer=offer)
        responder = ecs.EcsHandshake(initiator=False, offer=offer)
        responder.read_m1(initiator.write_m1())
        initiator.read_m2(responder.write_m2())
        assert initiator.binding == responder.binding
        bindings.append(initiator.binding)

        message = initiator.protect(b"\x01hello")
        assert responder.unprotect(message[2:]) == b"\x01hello"

    assert bindings[0] != bindings[1]


def test_a_tampered_ciphertext_fails_at_the_tag_not_at_the_kem() -> None:
    """Where §4.0 puts the failure, and why the KEM cannot report it.

    FIPS 203's decapsulation returns an *implicitly rejected* secret rather
    than an error, so a flipped bit in `ekem1`'s ciphertext gives the two
    ends different keys and the **final empty payload's AEAD tag** is what
    fails. An implementation expecting a KEM error here would report *"the
    handshake succeeded"* and then fail on the first transport message, with
    the symptom one layer away from the cause.
    """
    offer = ecs.build_offer()
    initiator = ecs.EcsHandshake(initiator=True, offer=offer)
    responder = ecs.EcsHandshake(initiator=False, offer=offer)
    responder.read_m1(initiator.write_m1())
    m2 = bytearray(responder.write_m2())
    m2[600] ^= 0x01

    with pytest.raises(ecs.NoiseError):
        initiator.read_m2(bytes(m2))
