"""Strict EdDSA verification — core §7.3, post-`0.8.3.30` C item 7.

> *"Ed25519 verification is RFC 8032 §5.1.7 with **exactly** these refusals, at
> every verification of a signature this protocol defines: `S >= L`; an
> encoding of the public key `A` or of `R` that is not canonical (its `y` is
> not below `p`, or `x = 0` with the sign bit set) or that decodes to no point
> on the curve; `A` or `R` of small order (`[8]P` is the identity); and a
> signature for which the cofactorless equation `[S]B = R + [k]A` does not
> hold."*

⛔ **The set is EXACT in both directions, and that is the whole rule.** A
verifier that refuses *more* is as non-conformant as one that refuses less:

* **A mixed-order `A` whose cofactorless equation holds is ACCEPTED.** There is
  no prime-order subgroup membership test. Only the holder of `A`'s key can
  make such a signature, so refusing it refuses a genuine statement.
* **Cofactored (ZIP-215) verification is NOT this rule.** It accepts
  small-order and mixed-order points this refuses. Either rule makes two peers
  agree; the specification picked this one.

.. rubric:: Why this module exists rather than a library flag

**Five of six Ed25519 libraries the conformance anchor measured are lenient by
default**, and the one this package already depended on is among them: OpenSSL
(through `cryptography`) implements ref10's checks — the top three bits of `S`
are zero, and the recomputed `R` is compared byte-for-byte — which is **not**
`S < L`. `L` is just above `2**252`, so `S + L` for any small `S` has those
three bits clear and is **accepted**. That is F175, and anyone can compute it
from public bytes alone.

So the structural half of the rule is done here, explicitly, and only the
cofactorless equation is delegated. The delegation is sound because:

* the equation the library computes is cofactorless (ref10 recomputes
  `R' = [S]B - [k]A` and compares its encoding with the `R` bytes received);
* comparing encodings is equivalent to comparing points **once `R` is known
  canonical**, which this module has already established; and
* the library performs no subgroup test, which the rule requires it not to.

.. rubric:: What is NOT in scope

A signature internal to a transport's own handshake — TLS 1.3's
`CertificateVerify`, anything inside a channel binding — is the transport's and
is verified by its library (C item 7, *Scope*). This module governs every
signature a `system/signature`, a request, a response or a capability carries.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = [
    "StrictRefusal",
    "ed25519_strict_prechecks",
    "ed448_strict_prechecks",
    "ED25519_L",
    "ED448_L",
]


# --------------------------------------------------------------------------
# Curve parameters
# --------------------------------------------------------------------------

#: Ed25519's prime field modulus, `2**255 - 19`.
_ED25519_P = (1 << 255) - 19

#: Ed25519's group order (RFC 8032 §5.1), the bound `S` must be below.
ED25519_L = (1 << 252) + 27742317777372353535851937790883648493

#: Ed25519's curve constant `d = -121665/121666 mod p`. The curve is the
#: twisted Edwards form with `a = -1`.
_ED25519_D = (
    -121665 * pow(121666, _ED25519_P - 2, _ED25519_P)
) % _ED25519_P

#: Ed448's prime field modulus, `2**448 - 2**224 - 1`.
_ED448_P = (1 << 448) - (1 << 224) - 1

#: Ed448's group order (RFC 8032 §5.2).
ED448_L = (1 << 446) - 13818066809895115352007386748515426880336692474882178609894547503885

#: Ed448's curve constant `d = -39081 mod p`. The curve is the untwisted
#: Edwards form, `a = 1`.
_ED448_D = (-39081) % _ED448_P


@dataclass(frozen=True)
class StrictRefusal:
    """Why a signature is refused before its equation is ever evaluated.

    ``name`` uses the conformance anchor's corpus vocabulary — ``S_ge_L``,
    ``noncanonical_A``, ``noncanonical_R``, ``small_order_A``,
    ``small_order_R`` — so a failure here is citable against
    ``ed25519-strict-vectors.json`` without a translation table. The sixth
    corpus name, ``equation``, is not produced here: the equation is the
    library's to evaluate, and this module's job is everything before it.
    """

    name: str
    detail: str


# --------------------------------------------------------------------------
# Field and point arithmetic
# --------------------------------------------------------------------------


def _sqrt_mod(value: int, p: int, exponent: int, candidates: tuple[int, ...]) -> int | None:
    """A square root of *value* mod *p*, or ``None`` when it is not a square.

    *exponent* is the exponent that yields a root candidate for this prime's
    shape, and *candidates* the multipliers to try (``(1,)`` for `p ≡ 3 mod 4`,
    and ``(1, sqrt(-1))`` for `p ≡ 5 mod 8`, which is Ed25519's case).
    """
    root = pow(value, exponent, p)
    for multiplier in candidates:
        candidate = (root * multiplier) % p
        if (candidate * candidate) % p == value % p:
            return candidate
    return None


#: `sqrt(-1) mod p` for Ed25519, used by the `p ≡ 5 mod 8` root recovery.
_ED25519_SQRT_M1 = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)


def _decode_point(
    encoded: bytes,
    *,
    p: int,
    d: int,
    a_is_minus_one: bool,
    field_bytes: int,
) -> tuple[tuple[int, int] | None, str | None]:
    """Decode an Edwards point, refusing every non-canonical encoding.

    Returns ``(point, None)`` or ``(None, reason)``. The two refusals are the
    ones the rule names, and they are deliberately not distinguished from each
    other: *"an encoding … that is not canonical (its `y` is not below `p`, or
    `x = 0` with the sign bit set) **or that decodes to no point on the
    curve**"* is one refusal class with one answer.
    """
    y = int.from_bytes(encoded[:field_bytes], "little")
    if field_bytes == 32:
        # Ed25519 packs the sign bit into bit 255 of the 32-byte field element.
        sign = (encoded[31] >> 7) & 1
        y &= (1 << 255) - 1
    else:
        # Ed448's 57th byte carries the sign bit and nothing else, so a set bit
        # anywhere below it is an encoding no canonical writer produces.
        sign = (encoded[field_bytes] >> 7) & 1
        if encoded[field_bytes] & 0x7F:
            return None, (
                "a non-canonical encoding: the sign byte has set bits below bit 7"
            )

    if y >= p:
        return None, "a non-canonical encoding: `y` is not below `p`"

    # Recover x from the curve equation.
    #   a = -1:  x**2 = (y**2 - 1) / (d*y**2 + 1)
    #   a = +1:  x**2 = (y**2 - 1) / (d*y**2 - 1)
    y2 = (y * y) % p
    numerator = (y2 - 1) % p
    denominator = ((d * y2) + (1 if a_is_minus_one else -1)) % p
    if denominator == 0:
        return None, "an encoding that decodes to no point on the curve"
    x2 = (numerator * pow(denominator, p - 2, p)) % p

    if p == _ED25519_P:
        x = _sqrt_mod(x2, p, (p + 3) // 8, (1, _ED25519_SQRT_M1))
    else:
        x = _sqrt_mod(x2, p, (p + 1) // 4, (1,))
    if x is None:
        return None, "an encoding that decodes to no point on the curve"

    if x == 0 and sign:
        return None, "a non-canonical encoding: `x = 0` with the sign bit set"
    if (x & 1) != sign:
        x = (p - x) % p
    return (x, y), None


def _is_small_order(
    point: tuple[int, int],
    *,
    p: int,
    d: int,
    a_is_minus_one: bool,
    cofactor_doublings: int,
) -> bool:
    """Whether `[cofactor]P` is the identity — the rule's small-order test.

    Stated as the arithmetic rather than as a blocklist of encodings, because a
    blocklist is a list that can be short by one and reads as complete. Three
    doublings for Ed25519 (cofactor 8), two for Ed448 (cofactor 4), in extended
    homogeneous coordinates so no modular inverse is needed per step.
    """
    x, y = point
    X, Y, Z = x % p, y % p, 1
    for _ in range(cofactor_doublings):
        A = (X * X) % p
        B = (Y * Y) % p
        C = (2 * Z * Z) % p
        D = (-A) % p if a_is_minus_one else A
        E = (((X + Y) * (X + Y)) - A - B) % p
        G = (D + B) % p
        F = (G - C) % p
        H = (D - B) % p
        X, Y, Z = (E * F) % p, (G * H) % p, (F * G) % p
    # The Edwards identity is (0, 1); in extended coordinates, X == 0 and Y == Z.
    return X % p == 0 and (Y - Z) % p == 0


# --------------------------------------------------------------------------
# The two pre-check entry points
# --------------------------------------------------------------------------


def ed25519_strict_prechecks(
    public_key: bytes, signature: bytes,
) -> StrictRefusal | None:
    """Every §7.3 refusal that is decided before the equation, for Ed25519.

    ``None`` means *nothing here refuses it* — the caller evaluates the
    cofactorless equation and that answer is final. A wrong length is not one
    of the four named refusals, so it is reported under the encoding class the
    bytes fail: a key or signature of the wrong size encodes no point.
    """
    if len(public_key) != 32:
        return StrictRefusal(
            "noncanonical_A",
            f"an Ed25519 public key is 32 bytes; got {len(public_key)}",
        )
    if len(signature) != 64:
        return StrictRefusal(
            "noncanonical_R",
            f"an Ed25519 signature is 64 bytes; got {len(signature)}",
        )

    s = int.from_bytes(signature[32:], "little")
    if s >= ED25519_L:
        return StrictRefusal(
            "S_ge_L",
            "`S` is not below the group order `L` (RFC 8032 §5.1.7); a lenient "
            "verifier accepts `S + L`, which anyone can compute from public bytes",
        )

    params = {
        "p": _ED25519_P,
        "d": _ED25519_D,
        "a_is_minus_one": True,
        "field_bytes": 32,
    }
    a_point, reason = _decode_point(public_key, **params)
    if a_point is None:
        return StrictRefusal("noncanonical_A", f"the public key `A` is {reason}")
    r_point, reason = _decode_point(signature[:32], **params)
    if r_point is None:
        return StrictRefusal("noncanonical_R", f"the signature's `R` is {reason}")

    order = {
        "p": _ED25519_P,
        "d": _ED25519_D,
        "a_is_minus_one": True,
        "cofactor_doublings": 3,
    }
    if _is_small_order(a_point, **order):
        return StrictRefusal(
            "small_order_A", "the public key `A` is a point of small order",
        )
    if _is_small_order(r_point, **order):
        return StrictRefusal(
            "small_order_R", "the signature's `R` is a point of small order",
        )
    return None


def ed448_strict_prechecks(
    public_key: bytes, signature: bytes,
) -> StrictRefusal | None:
    """The same four refusals for Ed448 — RFC 8032 §5.2.7, C item 7.

    Ed448's cofactor is 4 rather than 8, so the small-order test is `[4]P`, and
    the encoding is 57 bytes with the sign bit alone in the last one.
    """
    if len(public_key) != 57:
        return StrictRefusal(
            "noncanonical_A",
            f"an Ed448 public key is 57 bytes; got {len(public_key)}",
        )
    if len(signature) != 114:
        return StrictRefusal(
            "noncanonical_R",
            f"an Ed448 signature is 114 bytes; got {len(signature)}",
        )

    s = int.from_bytes(signature[57:], "little")
    if s >= ED448_L:
        return StrictRefusal(
            "S_ge_L",
            "`S` is not below the Ed448 group order `L` (RFC 8032 §5.2.7)",
        )

    params = {
        "p": _ED448_P,
        "d": _ED448_D,
        "a_is_minus_one": False,
        "field_bytes": 56,
    }
    a_point, reason = _decode_point(public_key, **params)
    if a_point is None:
        return StrictRefusal("noncanonical_A", f"the public key `A` is {reason}")
    r_point, reason = _decode_point(signature[:57], **params)
    if r_point is None:
        return StrictRefusal("noncanonical_R", f"the signature's `R` is {reason}")

    order = {
        "p": _ED448_P,
        "d": _ED448_D,
        "a_is_minus_one": False,
        "cofactor_doublings": 2,
    }
    if _is_small_order(a_point, **order):
        return StrictRefusal(
            "small_order_A", "the public key `A` is a point of small order",
        )
    if _is_small_order(r_point, **order):
        return StrictRefusal(
            "small_order_R", "the signature's `R` is a point of small order",
        )
    return None
