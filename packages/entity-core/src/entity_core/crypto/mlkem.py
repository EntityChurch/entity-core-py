"""ML-KEM-768 (FIPS 203), for the `ecs` channel's `e1` / `ekem1` tokens.

`ENTITY-CHANNEL-ECS` §2 names exactly one suite —
`Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256` — and **is the authority for
its KEM tokens**, because the Noise hybrid document is unofficial and names
no KEM. What this module owes that section:

* **`e1`** — a fresh ML-KEM-768 key pair per handshake, and its 1,184-byte
  encapsulation key `ek` on the wire;
* **`ekem1`** — FIPS 203 §7.2's encapsulation-key check, then
  `ML-KEM.Encaps(ek) → (ss, ct)` with `ct` 1,088 bytes;
* decapsulation at the initiator;
* **deterministic** key generation (from `d ‖ z`) and encapsulation (from
  `m`), which the §9 handshake vectors are expressed in and which no public
  API in a general KEM library is obliged to expose.

.. rubric:: Why the primitive is a dependency and the protocol is not

This repo takes its **primitives** from libraries — Ed25519 and
ChaCha20-Poly1305 from `cryptography`, XChaCha20 from PyNaCl, Argon2 from
`argon2-cffi` — and builds the **protocol** clean-room from the
specification. ML-KEM is a primitive of exactly that kind: re-deriving FIPS
203 here would prove nothing about the Entity Core Protocol, which is what
this seat exists to test. The clean-room work is the Noise composition, the
token rules, the prologue and the layering, and that is written in
`entity_core.channel`.

**`cryptography` 46.0.3 exposes no ML-KEM** (`dh, dsa, ec, ed25519, ed448,
padding, rsa, x25519, x448`), although the OpenSSL 3.5.4 beneath it
implements it — so the primitive is in the process and not through the
binding. Its EVP surface also cannot be driven with a fixed `m`, which is
what the seeded vectors need, so a `ctypes` route could interoperate but
could not be checked against the cohort's vector set. go hit the same wall
and used a second library for the seeded encapsulation alone.

**The choice is `kyber-py`** (MIT OR Apache-2.0, pure Python, no runtime
dependencies, `python>=3.9`), under this seat's own dependency rules, as go's
`ROUTING-2026-10-14-a` §2 says it is ours to make:

* pure Python, so the pinned container build and `uv sync --frozen` need no
  toolchain and no per-platform wheel;
* it exposes `_keygen_internal(d, z)` and `_encaps_internal(ek, m)`, so the
  §9 vectors are drivable rather than merely plausible;
* it implements FIPS 203's own input validation (the type and modulus checks)
  and raises on failure.

⚠ **It is not constant-time and does not claim to be.** Neither is any
pure-Python KEM, including one we wrote ourselves, so this is a property of
the runtime rather than of the choice. It is stated here because a reader
deploying this peer outside an interoperability harness needs to know it: the
mitigation is that `ek`/`ct` are ephemeral and single-use per handshake
(`ENTITY-CHANNEL-ECS` §2 *Lengths*), so there is no long-lived secret for a timing oracle to
recover.

.. rubric:: The §7.2 check is ours, not the library's

:func:`validate_encapsulation_key` implements the check **explicitly**, ahead
of encapsulation, because ECS §2 attaches a specific consequence to it —
*"closing with no byte on failure"* — and a `ValueError` raised from inside
somebody else's encrypt path is not a discriminator a channel can act on. The
library performs its own equivalent check; two checks agreeing costs
microseconds on a handshake and makes the refusal attributable.
"""

from __future__ import annotations

__all__ = [
    "CIPHERTEXT_BYTES",
    "DECAPSULATION_KEY_BYTES",
    "ENCAPSULATION_KEY_BYTES",
    "KEM_SEED_BYTES",
    "MlKemError",
    "SHARED_SECRET_BYTES",
    "decapsulate",
    "encapsulate",
    "generate_keypair",
    "validate_encapsulation_key",
]

#: FIPS 203, ML-KEM-768 (k = 3).
ENCAPSULATION_KEY_BYTES = 1184      # 384·k + 32
DECAPSULATION_KEY_BYTES = 2400      # 768·k + 96
CIPHERTEXT_BYTES = 1088             # 32·(du·k + dv) = 32·(10·3 + 4)
SHARED_SECRET_BYTES = 32
#: `d ‖ z`, the two 32-byte seeds `ML-KEM.KeyGen_internal` takes.
KEM_SEED_BYTES = 64

#: The number of 12-bit coefficients in `ek`'s polynomial vector: 256·k.
_COEFFICIENTS = 768
#: `ByteEncode₁₂` of 768 coefficients.
_ENCODED_BYTES = 1152               # 384·k
#: FIPS 203's modulus.
_Q = 3329


class MlKemError(Exception):
    """A refusal from the KEM, including §7.2's encapsulation-key check.

    The channel answers this by **closing with no byte** (`ENTITY-CHANNEL-ECS` §2 `ekem1`),
    which is why it is a distinct type rather than a bare `ValueError` from
    inside a library's encrypt path.
    """


def _ml_kem_768():
    """The library's ML-KEM-768 instance.

    Imported lazily so a peer that never opens a connection — a test
    constructing an `EntityTree`, a CLI listing identities — does not pay for
    it, and so the import error names the channel rather than a module nobody
    asked about.
    """
    from kyber_py.ml_kem import ML_KEM_768

    return ML_KEM_768


def validate_encapsulation_key(ek: bytes) -> None:
    """FIPS 203 §7.2's encapsulation-key check, as `ENTITY-CHANNEL-ECS` §2 states it.

    > *"the responder applies FIPS 203 §7.2's encapsulation-key check (`ek`
    > is 1,184 bytes and `ByteEncode₁₂(ByteDecode₁₂(ek[0:1152])) =
    > ek[0:1152]`), closing with no byte on failure"*

    Two questions, and the second is the one that is easy to skip:

    * **the type check** — `len(ek) == 1184`;
    * **the modulus check** — every 12-bit coefficient in `ek[0:1152]` is
      below `q = 3329`. That is exactly the stated round-trip:
      `ByteDecode₁₂` reduces each coefficient mod `q`, so re-encoding
      differs **iff** some coefficient was `≥ q`. Checking the coefficients
      is the same predicate, says what it means, and does not need the
      library's polynomial types.

    Raises:
        MlKemError: on either failure. The caller closes with no byte.
    """
    if not isinstance(ek, (bytes, bytearray)):
        raise MlKemError("encapsulation key is not bytes")
    if len(ek) != ENCAPSULATION_KEY_BYTES:
        raise MlKemError(
            f"encapsulation key is {len(ek)} bytes, not "
            f"{ENCAPSULATION_KEY_BYTES} (FIPS 203 §7.2 type check)",
        )

    encoded = memoryview(ek)[:_ENCODED_BYTES]
    # Three bytes carry two 12-bit coefficients, little-endian within the
    # pair: a = b0 | ((b1 & 0x0F) << 8), b = (b1 >> 4) | (b2 << 4).
    for i in range(0, _ENCODED_BYTES, 3):
        b0, b1, b2 = encoded[i], encoded[i + 1], encoded[i + 2]
        first = b0 | ((b1 & 0x0F) << 8)
        second = (b1 >> 4) | (b2 << 4)
        if first >= _Q or second >= _Q:
            raise MlKemError(
                f"encapsulation key coefficient at byte {i} is not reduced "
                f"mod q ({max(first, second)} ≥ {_Q}) — "
                f"ByteEncode₁₂(ByteDecode₁₂(ek)) ≠ ek (FIPS 203 §7.2 "
                f"modulus check)",
            )


def generate_keypair(seed: bytes | None = None) -> tuple[bytes, bytes]:
    """`(ek, dk)` — an ML-KEM-768 key pair.

    Args:
        seed: `d ‖ z`, 64 bytes, for the §9 vectors and for nothing else.
            ``None`` draws fresh randomness, which is what a handshake does:
            *"every handshake generates fresh X25519 and ML-KEM key pairs,
            never cached or reused"* (`ENTITY-CHANNEL-ECS` §2 *Lengths*).
    """
    kem = _ml_kem_768()
    if seed is None:
        ek, dk = kem.keygen()
    else:
        if len(seed) != KEM_SEED_BYTES:
            raise MlKemError(
                f"seed is {len(seed)} bytes, not {KEM_SEED_BYTES} (d ‖ z)",
            )
        ek, dk = kem._keygen_internal(bytes(seed[:32]), bytes(seed[32:]))
    if len(ek) != ENCAPSULATION_KEY_BYTES:  # pragma: no cover — library bug
        raise MlKemError(f"library produced a {len(ek)}-byte ek")
    return bytes(ek), bytes(dk)


def encapsulate(ek: bytes, m: bytes | None = None) -> tuple[bytes, bytes]:
    """`(ss, ct)` — `ENTITY-CHANNEL-ECS` §2 `ekem1`'s encapsulation, **after** the §7.2 check.

    Args:
        ek: the initiator's encapsulation key, as received.
        m: the 32-byte message, for the §9 vectors. ``None`` draws fresh
            randomness.

    Raises:
        MlKemError: if `ek` fails §7.2, or if the KEM refuses it. Either way
            the responder closes with no byte.
    """
    validate_encapsulation_key(ek)
    kem = _ml_kem_768()
    try:
        if m is None:
            ss, ct = kem.encaps(bytes(ek))
        else:
            if len(m) != SHARED_SECRET_BYTES:
                raise MlKemError(
                    f"encapsulation message is {len(m)} bytes, not 32",
                )
            ss, ct = kem._encaps_internal(bytes(ek), bytes(m))
    except MlKemError:
        raise
    except Exception as exc:  # the library's own §7.2-equivalent check
        raise MlKemError(f"encapsulation refused the key: {exc}") from exc
    if len(ct) != CIPHERTEXT_BYTES:  # pragma: no cover — library bug
        raise MlKemError(f"library produced a {len(ct)}-byte ciphertext")
    return bytes(ss), bytes(ct)


def decapsulate(dk: bytes, ct: bytes) -> bytes:
    """`ss` — the initiator's side of `ekem1`.

    ⚠ **ML-KEM's decapsulation does not fail.** FIPS 203's Fujisaki-Okamoto
    transform returns an *implicitly rejected* shared secret — derived from
    `z` and the ciphertext — for a ciphertext that does not decrypt, rather
    than an error. So a tampered `ct` produces a **different** `ss` at the
    two ends and the handshake fails at the next AEAD tag, which is where
    ECS §2 puts the failure: *"an altered offer or a forged retry that a
    tamperer forwards makes an AEAD tag in `M2` fail at the initiator."* A
    caller that expects an exception here has the wrong model of the
    primitive.

    Raises:
        MlKemError: only on a structurally wrong input (a ciphertext or
            decapsulation key of the wrong length).
    """
    if len(ct) != CIPHERTEXT_BYTES:
        raise MlKemError(
            f"ciphertext is {len(ct)} bytes, not {CIPHERTEXT_BYTES}",
        )
    if len(dk) != DECAPSULATION_KEY_BYTES:
        raise MlKemError(
            f"decapsulation key is {len(dk)} bytes, not "
            f"{DECAPSULATION_KEY_BYTES}",
        )
    kem = _ml_kem_768()
    ss = kem.decaps(bytes(dk), bytes(ct))
    return bytes(ss)
