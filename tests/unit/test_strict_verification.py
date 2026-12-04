"""Core §7.3's strict refusal set, constructed locally — C item 7.

The conformance anchor's corpus drives the same rule in
`tests/conformance/test_ed25519_strict_vectors.py`, and that file reads a
sibling repository, so **it skips in the container the canonical `make test`
runs in.** This file is the half that cannot skip: every input is built here,
from a key generated here, so the rule is pinned wherever the suite runs.

⛔ **`S + L` is the one to understand before the others.** `L` is just above
`2**252`, and the check a ref10-derived library performs is that the top three
bits of `S` are clear — which `S + L` satisfies for every `S` a signer
produces. So a lenient verifier accepts a signature **anyone can compute from
public bytes alone**, with no key: read a genuine signature off the wire, add a
constant, and it still verifies. That is why the rule is `S < L` and why the
library's answer is not the protocol's.
"""

from __future__ import annotations

import pytest

from entity_core.crypto.ed448 import (
    Ed448Keypair,
    ed448_public_key_from_bytes,
    verify_ed448_signature,
)
from entity_core.crypto.identity import Keypair
from entity_core.crypto.signing import (
    public_key_from_bytes,
    verify_for_key_type,
    verify_signature,
)
from entity_core.crypto.strict import (
    ED448_L,
    ED25519_L,
    ed448_strict_prechecks,
    ed25519_strict_prechecks,
)

_MESSAGE = b"core 7.3 strict verification"

#: Ed25519's prime field modulus; `y >= p` is the non-canonical encoding.
_P25519 = (1 << 255) - 19

#: The identity point `(0, 1)`, canonically encoded: `y = 1`, sign bit clear.
#: `[8]P` is the identity for it, so it is small-order and refused as `A` and
#: as `R` alike.
_IDENTITY_POINT = (1).to_bytes(32, "little")


@pytest.fixture
def ed25519_signed() -> tuple[bytes, bytes]:
    """A genuine key and a genuine signature over ``_MESSAGE``."""
    keypair = Keypair.generate()
    return keypair.public_key_bytes(), keypair.sign(_MESSAGE)


def _with_s(signature: bytes, s: int) -> bytes:
    return signature[:32] + s.to_bytes(32, "little")


def test_a_genuine_signature_verifies(ed25519_signed) -> None:
    """The control. Without it every refusal row below is satisfied by a
    verifier that refuses everything."""
    public_key, signature = ed25519_signed
    assert verify_signature(public_key_from_bytes(public_key), _MESSAGE, signature)
    assert ed25519_strict_prechecks(public_key, signature) is None


def test_s_plus_l_is_refused_and_is_computable_without_the_key(ed25519_signed) -> None:
    """F175, and the arithmetic that makes it a remote forgery, not a nit."""
    public_key, signature = ed25519_signed
    s = int.from_bytes(signature[32:], "little")
    forged = _with_s(signature, s + ED25519_L)

    # The forgery is built from public bytes and a constant: no key is used.
    assert forged != signature
    assert len(forged) == 64
    # And it would be accepted by a ref10-style three-bit test.
    assert (forged[63] & 0xE0) == 0

    refusal = ed25519_strict_prechecks(public_key, forged)
    assert refusal is not None and refusal.name == "S_ge_L"
    assert not verify_signature(public_key_from_bytes(public_key), _MESSAGE, forged)


def test_s_exactly_l_is_refused_and_s_one_below_l_passes_the_bound(
    ed25519_signed,
) -> None:
    """The bound is `S < L`, so `L` itself is out and `L - 1` is in.

    `L - 1` has no valid equation, so it is refused — by the equation, not by
    the bound. The assertion is on the **pre-check**, which is the only place
    the bound lives.
    """
    public_key, signature = ed25519_signed
    at_l = ed25519_strict_prechecks(public_key, _with_s(signature, ED25519_L))
    assert at_l is not None and at_l.name == "S_ge_L"
    assert ed25519_strict_prechecks(public_key, _with_s(signature, ED25519_L - 1)) is None


def test_a_small_order_r_is_refused(ed25519_signed) -> None:
    public_key, signature = ed25519_signed
    forged = _IDENTITY_POINT + signature[32:]
    refusal = ed25519_strict_prechecks(public_key, forged)
    assert refusal is not None and refusal.name == "small_order_R"


def test_a_small_order_a_is_refused(ed25519_signed) -> None:
    _public_key, signature = ed25519_signed
    refusal = ed25519_strict_prechecks(_IDENTITY_POINT, signature)
    assert refusal is not None and refusal.name == "small_order_A"


def test_a_non_canonical_y_is_refused_for_a_and_for_r(ed25519_signed) -> None:
    """`y = p + 1` is the identity point written in a second way.

    A lenient decoder reduces it mod `p` and the equation then holds, so the
    two encodings answer differently at two peers — which is the split the rule
    exists to close.
    """
    public_key, signature = ed25519_signed
    non_canonical = (_P25519 + 1).to_bytes(32, "little")
    assert int.from_bytes(non_canonical, "little") >= _P25519

    a_refusal = ed25519_strict_prechecks(non_canonical, signature)
    assert a_refusal is not None and a_refusal.name == "noncanonical_A"
    r_refusal = ed25519_strict_prechecks(public_key, non_canonical + signature[32:])
    assert r_refusal is not None and r_refusal.name == "noncanonical_R"


def test_x_zero_with_the_sign_bit_set_is_refused(ed25519_signed) -> None:
    """The second non-canonical form: the identity point, sign bit set.

    `x` is zero there, so there is no sign to carry; a writer that sets the bit
    has produced an encoding with two spellings for one point.
    """
    public_key, signature = ed25519_signed
    signed_identity = bytearray(_IDENTITY_POINT)
    signed_identity[31] |= 0x80
    refusal = ed25519_strict_prechecks(public_key, bytes(signed_identity) + signature[32:])
    assert refusal is not None and refusal.name == "noncanonical_R"


def test_a_y_that_decodes_to_no_point_is_refused(ed25519_signed) -> None:
    """Below `p` and still not a point — the third encoding arm.

    `y = 2` is a canonical field element for which `x**2` is a non-square, so
    no curve point has it. The rule names this arm explicitly.
    """
    _public_key, signature = ed25519_signed
    no_point = (2).to_bytes(32, "little")
    refusal = ed25519_strict_prechecks(no_point, signature)
    assert refusal is not None and refusal.name == "noncanonical_A"


#: A canonical Ed25519 point of order 8 — one of the eight points `[8]P`
#: sends to the identity. Used both as a small-order input (refused) and as
#: the summand that makes a **mixed-order** point (not refused for its order).
_ORDER_8_POINT = bytes.fromhex(
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"
)


def _add_and_encode(left: bytes, right: bytes) -> bytes:
    """`left + right` on Ed25519, canonically encoded.

    Affine, with the module's own field constants, because the point this
    builds has to be the sum of two real points rather than a chosen
    bit-pattern — a mixed-order point is a genuine key plus a torsion point and
    nothing else looks like one.
    """
    from entity_core.crypto.strict import _ED25519_D, _ED25519_P, _decode_point

    params = {
        "p": _ED25519_P,
        "d": _ED25519_D,
        "a_is_minus_one": True,
        "field_bytes": 32,
    }
    (x1, y1), _ = _decode_point(left, **params)
    (x2, y2), _ = _decode_point(right, **params)
    p, d = _ED25519_P, _ED25519_D
    t = (d * x1 * x2 * y1 * y2) % p
    x3 = ((x1 * y2 + x2 * y1) * pow(1 + t, p - 2, p)) % p
    y3 = ((y1 * y2 + x1 * x2) * pow(1 - t, p - 2, p)) % p
    encoded = bytearray(y3.to_bytes(32, "little"))
    encoded[31] |= (x3 & 1) << 7
    return bytes(encoded)


def test_an_order_8_point_is_small_order(ed25519_signed) -> None:
    """The precondition for the row below: this constant really is torsion.

    ⚠ **An adversarial input carries every property but the one under test.**
    Without this assertion the next row could pass because the summand decoded
    to nothing, or to the identity, and *not* because no subgroup check exists.
    """
    _public_key, signature = ed25519_signed
    refusal = ed25519_strict_prechecks(_ORDER_8_POINT, signature)
    assert refusal is not None and refusal.name == "small_order_A"


def test_nothing_is_refused_for_its_subgroup(ed25519_signed) -> None:
    """⛔ **The rule refuses no point for being outside the prime-order
    subgroup**, and a verifier that adds that test refuses MORE than the set.

    A mixed-order point — a genuine key plus a torsion point — is canonical, is
    on the curve, and is not small order, so every named refusal passes it
    through and the cofactorless equation alone decides. The anchor's corpus
    has the pair that proves both directions
    (`mixed_order_A_k_multiple_of_8` accepts, `mixed_order_A_cofactored_only`
    refuses **by the equation**); what this row pins locally is that nothing
    structural stands in the way of either.
    """
    public_key, signature = ed25519_signed
    mixed = _add_and_encode(public_key, _ORDER_8_POINT)

    assert mixed != public_key
    assert ed25519_strict_prechecks(mixed, signature) is None
    assert ed25519_strict_prechecks(public_key, mixed + signature[32:]) is None


def test_a_wrong_length_key_or_signature_is_refused(ed25519_signed) -> None:
    public_key, signature = ed25519_signed
    assert ed25519_strict_prechecks(public_key[:31], signature) is not None
    assert ed25519_strict_prechecks(public_key, signature[:63]) is not None


# ---------------------------------------------------------------------------
# Ed448 — RFC 8032 §5.2.7, the same four refusals with cofactor 4
# ---------------------------------------------------------------------------


@pytest.fixture
def ed448_signed() -> tuple[bytes, bytes]:
    keypair = Ed448Keypair.generate()
    return keypair.public_key_bytes(), keypair.sign(_MESSAGE)


def test_a_genuine_ed448_signature_verifies(ed448_signed) -> None:
    public_key, signature = ed448_signed
    assert ed448_strict_prechecks(public_key, signature) is None
    assert verify_ed448_signature(
        ed448_public_key_from_bytes(public_key), _MESSAGE, signature,
    )


def test_ed448_s_plus_l_is_refused(ed448_signed) -> None:
    public_key, signature = ed448_signed
    s = int.from_bytes(signature[57:], "little")
    forged = signature[:57] + (s + ED448_L).to_bytes(57, "little")
    refusal = ed448_strict_prechecks(public_key, forged)
    assert refusal is not None and refusal.name == "S_ge_L"
    assert not verify_ed448_signature(
        ed448_public_key_from_bytes(public_key), _MESSAGE, forged,
    )


def test_ed448_small_order_and_non_canonical_are_refused(ed448_signed) -> None:
    public_key, signature = ed448_signed
    identity_point = (1).to_bytes(56, "little") + b"\x00"

    a_refusal = ed448_strict_prechecks(identity_point, signature)
    assert a_refusal is not None and a_refusal.name == "small_order_A"

    r_refusal = ed448_strict_prechecks(public_key, identity_point + signature[57:])
    assert r_refusal is not None and r_refusal.name == "small_order_R"

    # The sign byte carries the sign bit and nothing else.
    dirty_sign_byte = (1).to_bytes(56, "little") + b"\x01"
    dirty = ed448_strict_prechecks(public_key, dirty_sign_byte + signature[57:])
    assert dirty is not None and dirty.name == "noncanonical_R"


# ---------------------------------------------------------------------------
# A key type is verifiable only once its verification is exact
# ---------------------------------------------------------------------------


def test_an_unverifiable_key_type_refuses_rather_than_verifying() -> None:
    """C item 7's fourth sentence, and the reason it is not a courtesy.

    ML-DSA-65 (`0x03`) is **allocated** — it addresses and is addressed — and
    its verification is not stated, so two conforming libraries may differ on
    pure versus pre-hash mode and on the context string. Verifying under it
    before that is stated would repeat F181 one key type over. The peer refuses
    wherever it must verify, and the refusal is §1.5's code.
    """
    from entity_core.crypto.identity import (
        ALLOCATED_KEY_TYPES,
        UnsupportedKeyTypeError,
    )

    assert 0x03 in ALLOCATED_KEY_TYPES  # addressable
    with pytest.raises(UnsupportedKeyTypeError):
        verify_for_key_type(0x03, b"\x00" * 32, _MESSAGE, b"\x00" * 64)


def test_the_advertised_key_types_are_exactly_the_verifiable_ones() -> None:
    """*"It does not advertise any other in `key_types` (§4.5)."*

    `experimental-test` (`0xFE`) is allocated and has no sign/verify semantics
    at all, so it is the one that must never appear here.
    """
    from entity_core.utils.ecf import DEFAULT_ADVERTISED_KEY_TYPES

    assert DEFAULT_ADVERTISED_KEY_TYPES == ["ed25519", "ed448"]
    with pytest.raises(Exception):
        verify_for_key_type(0xFE, b"\x00" * 64, _MESSAGE, b"\x00" * 64)
