"""Noise's symmetric state, for `Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256`.

Noise revision 34's `SymmetricState` and `CipherState`, specialized to the one
suite `ENTITY-CHANNEL-ECS` §2 registers: SHA-256 as `HASH`,
ChaCha20-Poly1305 as the AEAD, X25519 as the DH, and ML-KEM-768 behind the
`e1` / `ekem1` tokens that §2 itself defines.

.. rubric:: Why this is written here rather than taken from a library

The KEM is a primitive and comes from one (`entity_core.crypto.mlkem`). This
is **not** a primitive: it is the composition `ENTITY-CHANNEL-ECS` §2
specifies, and §2 *is the authority for it* — *"the Noise hybrid document is unofficial and
names no KEM"*. There is no library whose `NNhfs` agrees with this text by
construction, so the only thing that can establish agreement is the §9
vectors, and those are checked against the implementation that reads the
specification. That is this file.

.. rubric:: The three places this is easy to get wrong

1. **`h` is the protocol name hashed, not padded.** Noise pads the name with
   zeros to `HASHLEN` *only if it fits*; the name here is **44 bytes** and
   `HASHLEN` is 32, so `h = SHA256(name)`. Padding a 44-byte name is not
   expressible, but a 32-or-less suite name would make the other branch live
   and the two are not interchangeable.
2. **`EncryptAndHash` with no key is the identity on the payload** and still
   mixes it into `h`. That is what carries `e1`'s 1,184-byte `ek` *in the
   clear, into `h`* — ECS §2 says so in those words — and it is why `M1` is
   exactly 1,216 bytes rather than 1,232.
3. **ChaChaPoly's nonce is 4 zero bytes then the counter little-endian.**
   Noise's own encoding, not the AEAD's natural order; a big-endian counter
   agrees with itself at both ends of one implementation and with nobody
   else's, which is the class of defect only a cross-implementation vector
   finds.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

__all__ = [
    "CipherState",
    "HASHLEN",
    "MAX_NONCE",
    "NoiseError",
    "SymmetricState",
    "chacha_nonce",
    "hkdf",
]

#: SHA-256.
HASHLEN = 32
#: A `CipherState` refuses at `2⁶⁴ − 1`: *"sealing or opening at nonce
#: 2⁶⁴ − 1 fails, so a peer closes a session before a nonce reaches it"*
#: (`ENTITY-CHANNEL-ECS` §3).
MAX_NONCE = 2**64 - 1


class NoiseError(Exception):
    """A handshake or transport-message failure.

    ECS §2's disposition for every one of these is the same — **end the
    session with no byte sent** — because *"nothing the receiver could send
    would be authenticated as an answer."*
    """


def _hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def hkdf(chaining_key: bytes, ikm: bytes, outputs: int) -> tuple[bytes, ...]:
    """Noise's `HKDF(chaining_key, input_key_material, num_outputs)`.

    Noise's own two- or three-output form, which is HKDF-Extract followed by
    a counter-chained Expand. Not `cryptography`'s `HKDF`, which exposes one
    concatenated output and a `salt`/`info` split this construction does not
    use.
    """
    if outputs not in (2, 3):
        raise NoiseError(f"HKDF asked for {outputs} outputs, not 2 or 3")
    temp_key = _hmac_sha256(chaining_key, ikm)
    out1 = _hmac_sha256(temp_key, b"\x01")
    out2 = _hmac_sha256(temp_key, out1 + b"\x02")
    if outputs == 2:
        return out1, out2
    out3 = _hmac_sha256(temp_key, out2 + b"\x03")
    return out1, out2, out3


def chacha_nonce(n: int) -> bytes:
    """Noise's ChaChaPoly nonce: **4 zero bytes, then `n` little-endian**.

    ⚠ Not the 12-byte big-endian spelling an implementer reaches for first,
    and not `cryptography`'s business either — the library takes 12 bytes and
    has no opinion about their meaning. Two peers that both get this wrong
    the same way interoperate with each other and with nothing else.
    """
    if n < 0 or n > MAX_NONCE:
        raise NoiseError(f"nonce {n} is out of range")
    return b"\x00\x00\x00\x00" + n.to_bytes(8, "little")


@dataclass
class CipherState:
    """Noise's `CipherState` — a key and a per-direction message counter.

    Used both inside the handshake (where the AD is `h`) and afterwards for
    transport messages (where ECS §3 says the AD is **empty**).
    """

    key: bytes | None = None
    n: int = 0

    def has_key(self) -> bool:
        return self.key is not None

    def encrypt_with_ad(self, ad: bytes, plaintext: bytes) -> bytes:
        if self.key is None:
            return plaintext
        if self.n > MAX_NONCE:
            raise NoiseError(
                "nonce space exhausted: a session is closed before a nonce "
                "reaches 2⁶⁴ − 1 (ECS §3)",
            )
        out = ChaCha20Poly1305(self.key).encrypt(
            chacha_nonce(self.n), plaintext, ad or None,
        )
        self.n += 1
        return out

    def decrypt_with_ad(self, ad: bytes, ciphertext: bytes) -> bytes:
        if self.key is None:
            return ciphertext
        if self.n > MAX_NONCE:
            raise NoiseError(
                "nonce space exhausted: a session is closed before a nonce "
                "reaches 2⁶⁴ − 1 (ECS §3)",
            )
        try:
            out = ChaCha20Poly1305(self.key).decrypt(
                chacha_nonce(self.n), ciphertext, ad or None,
            )
        except Exception as exc:
            # ⚠ **The nonce is NOT advanced on a failure.** Noise's rule, and
            # it matters: advancing would desynchronize the counters, so one
            # corrupted message would make every later message fail too and
            # the symptom would name the wrong frame.
            raise NoiseError(f"AEAD authentication failed: {exc}") from exc
        self.n += 1
        return out


@dataclass
class SymmetricState:
    """Noise's `SymmetricState`: `h`, `ck`, and the handshake cipher.

    Built by :meth:`initialize` so the *name-hashed-not-padded* rule has one
    home.
    """

    h: bytes
    ck: bytes
    cipher: CipherState = field(default_factory=CipherState)

    @classmethod
    def initialize(cls, protocol_name: bytes) -> SymmetricState:
        """`InitializeSymmetric(protocol_name)`.

        `h = HASH(name)` for a name longer than `HASHLEN`, else the name
        zero-padded. The registered suite's name is 44 bytes, so the hash
        branch is the live one — see this module's docstring for why the dead
        branch is kept rather than asserted away.
        """
        if len(protocol_name) <= HASHLEN:
            h = protocol_name + b"\x00" * (HASHLEN - len(protocol_name))
        else:
            h = hashlib.sha256(protocol_name).digest()
        return cls(h=h, ck=h)

    def mix_key(self, ikm: bytes) -> None:
        self.ck, temp_k = hkdf(self.ck, ikm, 2)
        self.cipher = CipherState(key=temp_k, n=0)

    def mix_hash(self, data: bytes) -> None:
        self.h = hashlib.sha256(self.h + data).digest()

    def encrypt_and_hash(self, plaintext: bytes) -> bytes:
        ciphertext = self.cipher.encrypt_with_ad(self.h, plaintext)
        self.mix_hash(ciphertext)
        return ciphertext

    def decrypt_and_hash(self, ciphertext: bytes) -> bytes:
        plaintext = self.cipher.decrypt_with_ad(self.h, ciphertext)
        # **`h` takes the CIPHERTEXT, on both sides.** Mixing the plaintext
        # here would still agree with a sender that made the same mistake,
        # and with nobody else.
        self.mix_hash(ciphertext)
        return plaintext

    def split(self) -> tuple[CipherState, CipherState]:
        """`Split()` — the two transport cipher states.

        The first is the **initiator's sending** key and the second the
        responder's; each end swaps them according to its own role. ECS §2:
        *"after the handshake each side holds two cipher states and the
        session's binding."*
        """
        temp_k1, temp_k2 = hkdf(self.ck, b"", 2)
        return CipherState(key=temp_k1, n=0), CipherState(key=temp_k2, n=0)
