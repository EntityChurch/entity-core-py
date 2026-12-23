"""§7.4's peer-id framing is a pair of VARINTS, and this peer wrote two bytes.

`ENTITY-CORE-PROTOCOL` §7.4:

    ``data = varint(key_type) || varint(hash_type) || digest``
    ``(key_type, rest) = read_varint(bytes)``

`crypto/identity.py` assembled ``bytes([key_type, hash_type])`` and read
``data[0], data[1]``. Those agree with the varint for every code below
`0x80` — Ed25519 `0x01`, Ed448 `0x02`, every reserved code through `0x0A`,
and both allocated `hash_type`s — and disagree for every code above it. §1.5
allocates exactly one such code today: **`0xFE`**, the experimental-test
cryptosystem, whose varint is the two bytes `0xFE 0x01`.

⛔ **The cost was a cross-peer authority split, measured by `entity-core-go`.**
Its `C-15` row (`peers_exclude_experimental_id_readable`, proposal
`POST-0.8.3.24` X-5) sends a received grant whose `peers.exclude` names a
declared-form `0xFE` id. go and rust read it as a peer-id and answer `200`;
py decoded `(0xFE, 0x01, 0x01‖32 B)` — a 33-byte digest where §1.5 declares
32 — so `is_canonical_peer_id` was false, `scope_readable` was false, and the
**entire grant was void**: `403`. One signed grant, two authority verdicts,
which is the harm X-5 exists to remove. go reported the red and could not
diagnose it; its note *"one place to look is the two-byte varint for `0xFE`
in your decode path"* is what this file pins.

⭐ **The emitter had it right and the peer did not.**
`conformance/emit.py:_multicodec_varint` has encoded §7.3's format codes as
LEB128 since it was written, and `_emit_peer_id` uses it. Two derivations of
one encoding in one repo, and the one that drifted is the one **no cohort
probe drives**: the emitter's vectors are compared as bytes, and the peer's
decoder is reached only over the wire. The agreement test at the bottom is
the enforcement point for that, and it is cheap.
"""

from __future__ import annotations

import hashlib

import base58
import pytest

from entity_core.conformance.emit import _multicodec_varint
from entity_core.crypto.identity import (
    HASH_TYPE_IDENTITY,
    HASH_TYPE_SHA256,
    KEY_TYPE_ED25519,
    KEY_TYPE_TEST_SYNTHETIC,
    decode_peer_id,
    encode_peer_id_varint,
    is_canonical_peer_id,
    peer_id_from_public_key_bytes,
)

EXPERIMENTAL_PUBKEY = bytes([0xAA]) * 64


def _spec_peer_id(key_type: int, hash_type: int, digest: bytes) -> str:
    """A peer-id assembled from §7.4's text, with no help from this module."""
    return base58.b58encode(
        _multicodec_varint(key_type) + _multicodec_varint(hash_type) + digest,
    ).decode("ascii")


class TestTheVarintItself:
    def test_codes_below_0x80_are_one_byte(self):
        """The whole Ed25519 line, which is why this was invisible."""
        for code in (0x00, 0x01, 0x02, 0x0A, 0x7F):
            assert encode_peer_id_varint(code) == bytes([code])

    def test_codes_at_or_above_0x80_are_two_bytes(self):
        assert encode_peer_id_varint(0x80) == bytes([0x80, 0x01])
        assert encode_peer_id_varint(0xFE) == bytes([0xFE, 0x01])

    def test_the_encoding_agrees_with_the_conformance_emitter(self):
        """One encoding, two derivations — pinned against each other.

        The emitter's copy is the one that was right. If a future edit makes
        them disagree again, this is the row that says so, rather than a
        cross-impl probe eighteen months later.
        """
        for code in range(0x100):
            assert encode_peer_id_varint(code) == _multicodec_varint(code), (
                f"code {code:#04x}: the peer and the conformance emitter "
                "disagree on §7.4's varint"
            )


class TestDecodeIsTheInverseOfTheEncoding:
    def test_experimental_test_id_round_trips(self):
        """The input go's C-15 sends, and the row py failed."""
        minted = peer_id_from_public_key_bytes(
            EXPERIMENTAL_PUBKEY, key_type=KEY_TYPE_TEST_SYNTHETIC,
        )
        key_type, hash_type, digest = decode_peer_id(minted)
        assert (key_type, hash_type) == (KEY_TYPE_TEST_SYNTHETIC, HASH_TYPE_SHA256)
        assert len(digest) == 32, (
            "the digest carried a leading 0x01 — the second varint byte read "
            "as digest content, which is the C-15 defect"
        )
        assert digest == hashlib.sha256(EXPERIMENTAL_PUBKEY).digest()

    def test_our_mint_agrees_with_the_spec_assembly_for_0xfe(self):
        """py's own `0xFE` peer-id string WAS a different string from go's."""
        minted = peer_id_from_public_key_bytes(
            EXPERIMENTAL_PUBKEY, key_type=KEY_TYPE_TEST_SYNTHETIC,
        )
        assert minted == _spec_peer_id(
            KEY_TYPE_TEST_SYNTHETIC,
            HASH_TYPE_SHA256,
            hashlib.sha256(EXPERIMENTAL_PUBKEY).digest(),
        )

    def test_ed25519_ids_are_unchanged(self):
        """The regression guard: `0x01` is one byte under both framings.

        Every peer-id in this ecosystem's live use is Ed25519, so a varint
        fix that moved these strings would be a flag day. It does not.
        """
        pubkey = bytes(range(32))
        minted = peer_id_from_public_key_bytes(pubkey, key_type=KEY_TYPE_ED25519)
        assert minted == base58.b58encode(
            bytes([KEY_TYPE_ED25519, HASH_TYPE_IDENTITY]) + pubkey,
        ).decode("ascii")
        assert decode_peer_id(minted) == (
            KEY_TYPE_ED25519, HASH_TYPE_IDENTITY, pubkey,
        )


class TestIsCanonicalPeerIdOnTheWireValue:
    """X-5, on the bytes a sibling peer actually sends."""

    def test_a_declared_form_experimental_id_is_a_peer_id(self):
        """`C-15`: `0xFE` is allocated (§1.5), so its declared form is a peer-id
        on every peer, whether or not the peer implements the algorithm."""
        peer_id = _spec_peer_id(0xFE, 0x01, bytes([0xCD]) * 32)
        assert is_canonical_peer_id(peer_id), (
            "a declared-form 0xFE id is not a peer-id here, so a received "
            "grant naming one in `peers` is void — go and rust honour it "
            "(C-15, X-5)"
        )

    def test_a_wrong_length_experimental_digest_is_not(self):
        """The fix must not widen the predicate: the length half still binds."""
        assert not is_canonical_peer_id(_spec_peer_id(0xFE, 0x01, bytes(33)))

    def test_the_old_two_byte_framing_is_no_longer_a_peer_id(self):
        """The bytes this peer used to MINT for `0xFE` are not a peer-id now.

        py emitted ``0xFE 0x01 ‖ digest`` — two framing bytes, as if the
        codes were fixed-width. Under §7.4 the leading `0xFE 0x01` IS the
        first varint (`key_type = 0xFE`), so the digest's first byte is read
        as the start of the second one. For a SHA-256 digest that byte is
        arbitrary, so the string usually does not decode at all and is never
        a peer-id either way.

        That is the flag day, and it is confined to the single allocated code
        above `0x7F`, which this repo mints only in fixtures — every live
        peer-id in the ecosystem is Ed25519 and its bytes are unchanged
        (`test_ed25519_ids_are_unchanged`).
        """
        old_string = base58.b58encode(
            bytes([0xFE, 0x01]) + bytes([0xCD]) * 32,
        ).decode("ascii")
        assert not is_canonical_peer_id(old_string)
        with pytest.raises(ValueError):
            decode_peer_id(old_string)


class TestMalformedVarints:
    """§7.4: *"if either varint is malformed … return does-not-decode."*"""

    def test_a_truncated_continuation_does_not_decode(self):
        with pytest.raises(ValueError):
            decode_peer_id(base58.b58encode(bytes([0xFE])).decode("ascii"))

    def test_a_minimal_three_byte_varint_decodes(self):
        """§7.3 *One encoding*: malformed is non-minimal or more than nine
        bytes, nothing else. ``FE 81 01`` is minimal and carries 16638.

        This asserted *does not decode* until 2026-12-09, from a two-byte
        reader that cited a `uint8` bound §1.5 does not state. rust found the
        same twin at its seat (rust `-09-b` §2 item 1)."""
        key_type, hash_type, digest = decode_peer_id(
            base58.b58encode(bytes([0xFE, 0x81, 0x01]) + bytes(32)).decode("ascii"),
        )
        assert key_type == 0x7E | (0x01 << 7) | (0x01 << 14)
        assert (hash_type, digest) == (0x00, bytes(31))

    def test_a_two_byte_varint_above_0xff_decodes(self):
        """``FE 02`` is 382: decodes, and is no allocated code, so no form
        predicate admits it (§1.5's refusal, not §7.4's)."""
        peer_id = base58.b58encode(bytes([0xFE, 0x02, 0x01]) + bytes(32)).decode("ascii")
        assert decode_peer_id(peer_id)[0] == 382
        assert not is_canonical_peer_id(peer_id)

    def test_a_nine_byte_minimal_varint_decodes_and_a_ten_byte_one_does_not(self):
        """The bound §7.3 does state: more than nine bytes is malformed."""
        nine = bytes([0x80] * 8 + [0x01])
        assert decode_peer_id(
            base58.b58encode(nine + bytes([0x00]) + bytes(32)).decode("ascii"),
        )[0] == 1 << 56
        ten = bytes([0x80] * 9 + [0x01])
        with pytest.raises(ValueError):
            decode_peer_id(base58.b58encode(ten + bytes([0x00]) + bytes(32)).decode("ascii"))

    def test_an_empty_input_does_not_decode(self):
        with pytest.raises(ValueError):
            decode_peer_id("")

    def test_a_non_minimal_varint_does_not_decode(self):
        """Y-2 (post-`0.8.3.25`): one encoding per varint, MUST.

        ``0x80 0x00`` is a non-minimal encoding of `0`. This assertion was
        **inverted** until Y-2: the decoder accepted it, deliberately and on
        the record, because `entity-core-go`'s `readVarintU8` accepted it and
        §7.4 did not name minimality among its malformed cases. Refusing it
        unilaterally would have made py reject a string go admits, so we filed
        the observation instead of settling it. Y-2 settles it for the cohort
        and go fixed its own decoder in the same round.

        ⚠ **The old assertion is why this test file is worth reading.** It was
        a correct record of a divergence we chose not to create, and it passed
        for a year while the fail-open it documented stayed live. A test that
        pins the *behaviour we would rather not have* needs the filing id in
        it, or the next reader cannot tell it from an endorsement.
        """
        peer_id = base58.b58encode(
            bytes([0x80, 0x00]) + bytes([0x00]) + bytes(32),
        ).decode("ascii")
        with pytest.raises(ValueError, match="non-minimal"):
            decode_peer_id(peer_id)

    def test_a_non_minimal_varint_in_the_hash_type_position_does_not_decode(self):
        """Y-2 binds the SECOND varint too, which is a different code path.

        ``_read_peer_id_varint`` is called twice and the minimality test lives
        inside it, so both positions are covered by construction — but only an
        assertion proves the second call is the same function.
        """
        peer_id = base58.b58encode(
            bytes([0x00]) + bytes([0x80, 0x00]) + bytes(32),
        ).decode("ascii")
        with pytest.raises(ValueError, match="non-minimal"):
            decode_peer_id(peer_id)

    def test_a_non_minimal_varint_of_a_nonzero_value_does_not_decode(self):
        """``0x81 0x00`` carries 1, which ``0x01`` already carried.

        The test is on the terminating byte, not on the value, which is what
        makes it one line. A rule written as *"refuse a value a shorter
        encoding carries"* needs a re-encode-and-compare; the normative
        wording (*"a varint of more than one byte whose final byte is
        `0x00`"*) is the same predicate without the arithmetic.
        """
        peer_id = base58.b58encode(
            bytes([0x81, 0x00]) + bytes([0x00]) + bytes(32),
        ).decode("ascii")
        with pytest.raises(ValueError, match="non-minimal"):
            decode_peer_id(peer_id)
