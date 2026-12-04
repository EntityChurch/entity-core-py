"""`ecs` — the secure channel `ENTITY-CHANNEL-ECS` 1.1 specifies, byte for byte.

The offer, the flights, the retry, the prologue, the one suite, the KEM
tokens, the lengths, the ephemerals, the keys, the binding value `h`, and the
protection of a transport message (`len16 ‖ ciphertext`).

**`ecs` is the floor and the only mandatory binding** (channel proposal §5,
ruled by the operator 2026-10-13): it is the one a browser peer can complete
over WebSocket, it is smaller, and it is built. `tls13` is a registered
second binding and is optional for this seat.

.. rubric:: What is deliberately NOT here

Per the channel proposal §3 (DRAFT 2, go CH-1), the plaintext **transport
message** — `type ‖ body`, `DATA`, `CLOSE`, the malformed-message rules, the
drain, `503 session_closing`, and the *admitted / not admitted* rule — is
**layer S and stays in the core**, on every binding. A binding supplies only
the protection and delimiting of each message. So this module ends at
*"these bytes, authenticated, in this order"* and
`entity_core.channel.transport` owns what the bytes mean.

That split is what makes `tls13` a second implementation of one interface
rather than a rewrite, and it is also what makes the close rule uniform:
*"a direction that ends without a received `CLOSE` was truncated, whatever
the binding reports."* Go's TLS stack cannot distinguish a truncated stream
from a clean one, so a contract property that rested on the binding's own
close signal would be a property a major stack cannot observe.

.. rubric:: What a reader should not take on trust

Everything in this file is checked against
`entity-core-go/core/session/testdata/nnhfs-vectors-go.json`, which go built
independently (stdlib `crypto/mlkem`, `circl` for the seeded encapsulation,
`crypto/ecdh`, `x/crypto/chacha20poly1305`) and which **keystone's C and Rust
builds match field by field**. So the vector set is a three-lineage oracle
rather than one author's constants, which is the only thing that makes a
`0 F` here mean anything: *"our constants checked against our constants"* is
what a local suite otherwise is.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

from entity_core.channel.noise import CipherState, NoiseError, SymmetricState
from entity_core.crypto import mlkem

__all__ = [
    "ECS_NAME",
    "ECS_VERSION",
    "EcsHandshake",
    "LEN16_MAX",
    "LARGEST_DATA_BODY",
    "M1_BYTES",
    "M2_BYTES",
    "PROLOGUE_LABEL",
    "RETRY_MAX",
    "SUITE_NAME",
    "build_offer",
    "parse_offer",
    "protect",
    "unprotect",
]

#: The binding's registered name (channel proposal §4.3 / §4.0a).
ECS_NAME = "ecs"

#: `"ECS" 0x01` — *"names this protocol and session-layer version; a stream
#: that is not this protocol is refused at its first byte."* The version byte
#: **is never negotiated** (§4.0a).
ECS_MAGIC = b"ECS"
ECS_VERSION = 0x01

#: The one suite every peer MUST offer and support. 44 ASCII bytes, and the
#: protocol name Noise hashes into `h`.
SUITE_NAME = b"Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256"

#: `P = "entity-core-session/1" ‖ offer` (as sent); after a retry, `P ‖ k`.
PROLOGUE_LABEL = b"entity-core-session/1"

#: `ENTITY-CHANNEL-ECS` §2 *Lengths*. `M1` = 32 + 1,184; `M2` = 32 + 1,088 + 16 + 16.
M1_BYTES = 32 + mlkem.ENCAPSULATION_KEY_BYTES
M2_BYTES = 32 + mlkem.CIPHERTEXT_BYTES + 16 + 16

#: A `len16` is two bytes big-endian, so a transport message's ciphertext is
#: at most 65,535 bytes — and at least 17 (the tag plus the type byte).
LEN16_MAX = 65535
MIN_CIPHERTEXT = 17

#: **This binding's largest `DATA` body: 65,518** — 65,535 less the 16-byte
#: tag and the type byte (channel proposal §4.1). `tls13` declares 65,534,
#: which is why the number belongs to the binding and not to the core.
LARGEST_DATA_BODY = LEN16_MAX - 16 - 1

#: A retry names `offer[k]` for `k` in `0x01`–`0x0F`.
RETRY_MIN = 0x01
RETRY_MAX = 0x0F

_SUPPORTED_SUITES = (SUITE_NAME,)


class EcsError(NoiseError):
    """An `ecs` framing or handshake refusal.

    A `NoiseError` because the disposition is identical and callers must not
    have to catch two things to answer one way: **close with no byte**.
    """


# ---------------------------------------------------------------------------
# The offer
# ---------------------------------------------------------------------------


def build_offer(suites: tuple[bytes, ...] = _SUPPORTED_SUITES) -> bytes:
    """`"ECS" 0x01 ‖ n ‖ n × (len ‖ suite name)`.

    One suite today. The shape takes up to 16 because *"agility is by suite
    name only"*: a change of KEM, cipher, hash or pattern is a new name in
    the offer, never a new version byte and never a fallback.
    """
    if not 1 <= len(suites) <= 16:
        raise EcsError(f"an offer carries 1–16 suites, not {len(suites)}")
    out = bytearray(ECS_MAGIC + bytes([ECS_VERSION, len(suites)]))
    for suite in suites:
        if not 1 <= len(suite) <= 64:
            raise EcsError(f"suite name length {len(suite)} is outside 1–64")
        out += bytes([len(suite)]) + suite
    return bytes(out)


def parse_offer(data: bytes) -> list[bytes]:
    """The suite names in a received flight-1 offer.

    ⛔ **Every malformed shape here is *closed with no byte*, and the list is
    exhaustive in ECS §2 because each member is a distinct parser state:**
    wrong prefix, `n` outside 1–16, a name of length 0 or over 64, a byte
    outside `0x21`–`0x7E`, a **duplicate** name, or a truncated offer.

    ⚠ **The duplicate check is the one with no natural home.** Nothing
    downstream needs names to be distinct — the responder picks the first it
    supports — so an implementation that skips it still interoperates with
    every honest peer. It is in the text because a duplicate is how an
    attacker makes two implementations disagree about which index `k` names,
    and the retry byte is an index.
    """
    if len(data) < 5:
        raise EcsError("offer is truncated")
    if bytes(data[:3]) != ECS_MAGIC:
        raise EcsError("stream does not begin with the `ECS` prefix")
    if data[3] != ECS_VERSION:
        raise EcsError(
            f"session-layer version {data[3]:#04x} is not "
            f"{ECS_VERSION:#04x}; the version byte is never negotiated",
        )
    count = data[4]
    if not 1 <= count <= 16:
        raise EcsError(f"offer declares {count} suites, outside 1–16")

    suites: list[bytes] = []
    pos = 5
    for _ in range(count):
        if pos >= len(data):
            raise EcsError("offer is truncated mid-name")
        length = data[pos]
        pos += 1
        if not 1 <= length <= 64:
            raise EcsError(f"suite name length {length} is outside 1–64")
        name = bytes(data[pos:pos + length])
        if len(name) != length:
            raise EcsError("offer is truncated mid-name")
        pos += length
        if any(b < 0x21 or b > 0x7E for b in name):
            raise EcsError("suite name carries a byte outside 0x21–0x7E")
        if name in suites:
            raise EcsError(f"offer repeats the suite {name!r}")
        suites.append(name)
    if pos != len(data):
        raise EcsError("offer carries trailing bytes")
    return suites


def select_suite(suites: list[bytes]) -> int:
    """The index of the **first offered suite the responder supports**.

    ``-1`` when none is: the responder answers `0xFF` and closes.
    """
    for index, name in enumerate(suites):
        if name in _SUPPORTED_SUITES:
            return index
    return -1


def prologue(offer: bytes, retry_k: int | None = None) -> bytes:
    """`P = "entity-core-session/1" ‖ offer`; after a retry, `P ‖ k`.

    **The offer as SENT**, which is the whole point: it enters `h`, so an
    altered offer or a forged retry that a tamperer forwards makes an AEAD
    tag in `M2` fail at the initiator. Re-deriving the offer from the parsed
    suite list instead of keeping the received bytes would make a tampered
    offer that happens to re-serialize identically invisible — and would
    quietly make the check depend on the serializer rather than on the wire.
    """
    out = PROLOGUE_LABEL + offer
    if retry_k is not None:
        if not RETRY_MIN <= retry_k <= RETRY_MAX:
            raise EcsError(f"retry index {retry_k} is outside 0x01–0x0F")
        out += bytes([retry_k])
    return out


# ---------------------------------------------------------------------------
# The handshake
# ---------------------------------------------------------------------------


@dataclass
class EcsHandshake:
    """One side of the `NNhfs` exchange.

    Seeded inputs exist for the §9 vectors and for nothing else; a handshake
    leaves them ``None`` and every key is fresh. ECS §2: *"ephemerals are
    single-use: every handshake generates fresh X25519 and ML-KEM key pairs,
    never cached or reused."*
    """

    initiator: bool
    offer: bytes
    retry_k: int | None = None
    #: Test vectors only.
    x25519_private: bytes | None = None
    kem_seed: bytes | None = None
    encaps_m: bytes | None = None

    def __post_init__(self) -> None:
        self._state = SymmetricState.initialize(SUITE_NAME)
        self._state.mix_hash(prologue(self.offer, self.retry_k))
        self._e = (
            X25519PrivateKey.from_private_bytes(self.x25519_private)
            if self.x25519_private is not None
            else X25519PrivateKey.generate()
        )
        self._ek: bytes | None = None
        self._dk: bytes | None = None
        self._binding: bytes | None = None
        self._send: CipherState | None = None
        self._recv: CipherState | None = None

    # -- the binding value ------------------------------------------------

    @property
    def binding(self) -> bytes:
        """The channel's binding value — `h`, the final handshake hash.

        > *"After the handshake each side holds two cipher states and the
        > session's **binding**, the final handshake hash `h` — the only
        > channel-binding value."* (`ENTITY-CHANNEL-ECS` §2 *Keys*)

        It is what §4.6's session proof signs, and under the channel
        proposal's K-1 the proof also names the binding it came from, so the
        signature does not rest on two bindings' 32-byte values never
        colliding.

        ⚠ **`h` is not a secret** — it is computable from wire bytes — and
        §4.6 says so: *"a proof is valid only received under its own
        session's keys."* The confidentiality of the proof is the channel's;
        the freshness is `h`'s.
        """
        if self._binding is None:
            raise EcsError("the channel is not established")
        return self._binding

    @property
    def established(self) -> bool:
        return self._binding is not None

    def running_hash(self) -> bytes:
        """`h` as it stands now.

        Exposed because keystone found a C-ABI defect of exactly this shape
        — a `session_handshake_hash` that refused before establishment where
        the specification gives the running `h` — and because the §9 vectors
        pin `h_after_m1`.
        """
        return self._state.h

    # -- flight 1, the initiator ------------------------------------------

    def write_m1(self) -> bytes:
        """`-> e, e1` — 1,216 bytes.

        `e` is the ephemeral public key, mixed into `h`. `e1` is the
        1,184-byte ML-KEM encapsulation key, carried by `EncryptAndHash`
        **with no key yet** — so *in the clear, into `h`*, which is ECS §2's
        own wording and the reason `M1` is 1,216 and not 1,232. The message
        then ends with an empty payload through `EncryptAndHash`, as every
        message in this pattern does; with no key that appends nothing and
        still advances `h`.
        """
        if not self.initiator:
            raise EcsError("the responder does not write M1")
        e_pub = self._e.public_key().public_bytes_raw()
        self._state.mix_hash(e_pub)
        self._ek, self._dk = mlkem.generate_keypair(self.kem_seed)
        ek_field = self._state.encrypt_and_hash(self._ek)
        tail = self._state.encrypt_and_hash(b"")
        m1 = e_pub + ek_field + tail
        if len(m1) != M1_BYTES:  # pragma: no cover — arithmetic guard
            raise EcsError(f"M1 is {len(m1)} bytes, not {M1_BYTES}")
        return m1

    def read_m1(self, m1: bytes) -> None:
        """The responder's side of `-> e, e1`, including the §7.2 check.

        A wrong length is refused **here** rather than by the KEM, because
        ECS §2 makes the length a property of the message: *"a peer aborts on
        any other length"*. Under a supported `offer[0]`, an `M1` of the
        wrong length is one of flight 1's malformed shapes.
        """
        if self.initiator:
            raise EcsError("the initiator does not read M1")
        if len(m1) != M1_BYTES:
            raise EcsError(f"M1 is {len(m1)} bytes, not {M1_BYTES}")
        self._re_pub = bytes(m1[:32])
        self._state.mix_hash(self._re_pub)
        ek = self._state.decrypt_and_hash(
            bytes(m1[32:32 + mlkem.ENCAPSULATION_KEY_BYTES]),
        )
        self._state.decrypt_and_hash(b"")
        # `ENTITY-CHANNEL-ECS` §2 `ekem1`: the check comes before encapsulation, and its
        # consequence is a close with no byte.
        mlkem.validate_encapsulation_key(ek)
        self._ek = ek

    # -- flight 2, the responder ------------------------------------------

    def write_m2(self) -> bytes:
        """`<- e, ee, ekem1` — 1,152 bytes, then `Split()`.

        Order is `ee` **then** `ekem1`, and it is load-bearing twice: `ee`
        gives the cipher a key, so `ekem1`'s ciphertext is *encrypted*
        (1,088 + 16), and ECS §2 says the shared secret is mixed **after** the
        token is sent (*"sends `EncryptAndHash(ct)`; then `MixKey(ss)`"*).
        Mixing first would encrypt `ct` under a key derived from `ct`.
        """
        if self.initiator:
            raise EcsError("the initiator does not write M2")
        if self._ek is None:
            raise EcsError("M1 has not been read")
        e_pub = self._e.public_key().public_bytes_raw()
        self._state.mix_hash(e_pub)
        self._state.mix_key(self._dh(self._re_pub))
        ss, ct = mlkem.encapsulate(self._ek, self.encaps_m)
        ct_field = self._state.encrypt_and_hash(ct)
        self._state.mix_key(ss)
        tail = self._state.encrypt_and_hash(b"")
        m2 = e_pub + ct_field + tail
        if len(m2) != M2_BYTES:  # pragma: no cover — arithmetic guard
            raise EcsError(f"M2 is {len(m2)} bytes, not {M2_BYTES}")
        self._finish()
        return m2

    def read_m2(self, m2: bytes) -> None:
        """The initiator's side, and **it processes all of `M2`**.

        > *"The initiator processes all of `M2` and aborts on any failure."*

        An all-zero X25519 output aborts (`ENTITY-CHANNEL-ECS` §2 *Lengths*), which is the
        low-order-point case: a peer that accepted it would derive a key an
        attacker knows.

        ⚠ **Decapsulation cannot fail** — FIPS 203 returns an implicitly
        rejected secret — so a tampered `ct` surfaces as the final empty
        payload's **AEAD tag** failing here, not as a KEM error. That is
        exactly where ECS §2 puts it.
        """
        if not self.initiator:
            raise EcsError("the responder does not read M2")
        if len(m2) != M2_BYTES:
            raise EcsError(f"M2 is {len(m2)} bytes, not {M2_BYTES}")
        if self._dk is None:
            raise EcsError("M1 has not been written")
        re_pub = bytes(m2[:32])
        self._state.mix_hash(re_pub)
        self._state.mix_key(self._dh(re_pub))
        ct_end = 32 + mlkem.CIPHERTEXT_BYTES + 16
        ct = self._state.decrypt_and_hash(bytes(m2[32:ct_end]))
        self._state.mix_key(mlkem.decapsulate(self._dk, ct))
        self._state.decrypt_and_hash(bytes(m2[ct_end:]))
        self._finish()

    # -- transport ---------------------------------------------------------

    def protect(self, plaintext: bytes) -> bytes:
        """One transport message out: `len16 ‖ ciphertext`.

        **Associated data is empty** (ECS §3), and the nonce is this
        direction's message count from zero — so *"every message is
        encrypted exactly once; a binding that retransmits retransmits
        stream bytes beneath the session."*
        """
        if self._send is None:
            raise EcsError("the channel is not established")
        return protect(self._send, plaintext)

    def unprotect(self, ciphertext: bytes) -> bytes:
        """One transport message in."""
        if self._recv is None:
            raise EcsError("the channel is not established")
        return unprotect(self._recv, ciphertext)

    @property
    def largest_data_body(self) -> int:
        """**65,518** — this binding's declaration (channel proposal §3).

        Layer S reads it to split the frame stream; it is not a core
        constant, which is the point of the proposal's declaration list —
        `tls13` declares 65,534 for the same stream.
        """
        return LARGEST_DATA_BODY

    # -- internals ---------------------------------------------------------

    def _dh(self, peer_public: bytes) -> bytes:
        try:
            shared = self._e.exchange(
                X25519PublicKey.from_public_bytes(peer_public),
            )
        except Exception as exc:
            raise EcsError(f"X25519 exchange failed: {exc}") from exc
        if shared == b"\x00" * 32:
            raise EcsError(
                "X25519 produced an all-zero output — a low-order peer key, "
                "refused per `ENTITY-CHANNEL-ECS` §2 *Lengths*",
            )
        return shared

    def _finish(self) -> None:
        k1, k2 = self._state.split()
        # `k1` is the INITIATOR's sending key on both sides. Swapping these
        # by role rather than by who called `split` is what makes the two
        # ends agree; getting it backwards is self-consistent and talks to
        # nobody.
        self._send, self._recv = (k1, k2) if self.initiator else (k2, k1)
        self._binding = self._state.h


def protect(state: CipherState, plaintext: bytes) -> bytes:
    """`len16 ‖ ciphertext` for one transport message.

    A module-level function as well as a method because `tls13` delimits the
    **same** plaintext with `len16 ‖ plaintext` and the core's transport
    layer must be able to ask a binding to do this without knowing which one
    it is.
    """
    ciphertext = state.encrypt_with_ad(b"", plaintext)
    if len(ciphertext) > LEN16_MAX:
        raise EcsError(
            f"transport message is {len(ciphertext)} bytes, over the "
            f"{LEN16_MAX}-byte `len16` bound",
        )
    return len(ciphertext).to_bytes(2, "big") + ciphertext


def unprotect(state: CipherState, ciphertext: bytes) -> bytes:
    """The plaintext of one transport message, by its length-prefixed body."""
    if len(ciphertext) < MIN_CIPHERTEXT:
        raise EcsError(
            f"transport message ciphertext is {len(ciphertext)} bytes, under "
            f"the {MIN_CIPHERTEXT}-byte minimum (tag plus a type byte)",
        )
    return state.decrypt_with_ad(b"", ciphertext)


def fresh_kem_seed() -> bytes:
    """A `d ‖ z` seed, for callers that want a deterministic handshake."""
    return os.urandom(mlkem.KEM_SEED_BYTES)
