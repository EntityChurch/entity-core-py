"""§1.8 — a received entity's ``data`` keeps the bytes it arrived as.

The unit half of the defect `entity-core-go` measured on 2026-10-01
(`ROUTING-2026-10-01-g`): ``cbor2`` decodes a non-canonically-encoded CBOR
value to the same native object a canonical encoder would produce, so a peer
that hashes the *decoded* value computes a different digest than the sender did
— and answers ``400 hash_mismatch``, then closes, to a conformant counterpart.
One decode; 842 cascaded FAILs on the cohort gate.

`ENTITY-CORE-PROTOCOL` §1.8 says what to do instead, in three clauses this file
takes one at a time: **validate the hash and then trust it**, **store the
original bytes**, and **forward them as-is — MUST NOT re-serialize**.

.. rubric:: The fixture, and why it is the only shape that can see this

``{"v": 1}`` with the ``1`` written as ``0x18 0x01`` — a two-byte encoding of a
value that fits in the initial byte. Valid CBOR that no canonical encoder
authors, which is exactly `entity-core-go`'s discriminator
(``merge_noncanonical_byte_fidelity``): a decode→re-encode round trip changes
these bytes, and every *canonical* fixture round-trips byte-identically whether
a peer preserves provenance or not. A test built on canonical bytes measures
nothing here.
"""

from __future__ import annotations

import copy

import pytest

from entity_core.protocol.entity import Entity
from entity_core.protocol.framing import HashValidationError, validate_entity_hash
from entity_core.utils.ecf import (
    RawDict,
    RawList,
    compute_ecf_hash,
    ecf_decode,
    ecf_encode,
)

#: ``{"v": 1}``, with the 1 encoded non-minimally as ``0x18 0x01``.
NONCANON_DATA = bytes([0xA1, 0x61, 0x76, 0x18, 0x01])

#: ``["x"]`` as an indefinite-length array — the array-shaped sibling. A
#: canonical encoder emits ``0x81 0x61 0x78``; this is the same value in bytes
#: a re-encode would not reproduce.
NONCANON_LIST = bytes([0x9F, 0x61, 0x78, 0xFF])

ENTITY_TYPE = "system/validate/fidelity"


def _wire_entity(data_bytes: bytes, entity_type: str = ENTITY_TYPE) -> bytes:
    """One entity on the wire, with ``data`` spliced in verbatim.

    Hand-assembled rather than built with :func:`ecf_encode`, because the
    encoder is one of the things under test: the fixture has to carry the
    non-canonical bytes whatever the encoder does with them. ECF sorts the
    two keys by (equal) length then lexicographically, so ``data`` precedes
    ``type``.
    """
    type_bytes = ecf_encode(entity_type)
    return b"\xa2" + b"\x64data" + data_bytes + b"\x64type" + type_bytes


#: The digest a sender computes over those bytes: ``SHA256(ECF({type, data}))``
#: with ``data`` as the bytes it wrote. Derived from the same spliced form the
#: fixture uses, so it is the sender's claim and not a restatement of ours.
def _sender_hash(data_bytes: bytes) -> bytes:
    import hashlib

    return b"\x00" + hashlib.sha256(_wire_entity(data_bytes)).digest()


class TestTheDecodePreservesTheBytes:

    def test_entity_data_comes_back_as_a_raw_wrapper(self):
        frame = ecf_decode(
            ecf_encode({"root": {"type": "t/x", "data": {"a": 1}}}),
        )
        assert isinstance(frame["root"]["data"], RawDict)

    def test_a_non_canonical_data_value_keeps_its_exact_bytes(self):
        decoded = ecf_decode(_wire_entity(NONCANON_DATA))
        assert decoded["data"] == {"v": 1}, "still a plain decoded mapping"
        assert decoded["data"].raw_cbor == NONCANON_DATA

    def test_an_array_data_value_keeps_its_exact_bytes(self):
        decoded = ecf_decode(_wire_entity(NONCANON_LIST))
        assert isinstance(decoded["data"], RawList)
        assert decoded["data"] == ["x"]
        assert decoded["data"].raw_cbor == NONCANON_LIST

    def test_the_wrapper_is_a_plain_mapping_to_every_reader(self):
        """The load-bearing property of making these ``dict``/``list``
        subclasses: no handler, index, matcher or test has to know."""
        d = ecf_decode(_wire_entity(NONCANON_DATA))["data"]
        assert d == {"v": 1}
        assert dict(d) == {"v": 1}
        assert d["v"] == 1
        assert list(d.keys()) == ["v"]
        assert isinstance(d, dict)

    def test_a_scalar_data_value_is_left_alone(self):
        """``data`` may be any CBOR value. A scalar is not wrapped — equal
        small ints share an address, so an id-keyed range would be ambiguous
        rather than absent. Pinned so the gap is a decision, not a surprise."""
        decoded = ecf_decode(_wire_entity(ecf_encode(7)))
        assert decoded["data"] == 7

    def test_a_map_that_is_not_entity_shaped_is_untouched(self):
        decoded = ecf_decode(ecf_encode({"data": {"a": 1}}))
        assert type(decoded["data"]) is dict, (
            "no sibling `type` key, so this is not an entity's data field"
        )


class TestTheEncodeWritesThemBack:

    def test_a_wrapper_round_trips_byte_identically(self):
        frame = _wire_entity(NONCANON_DATA)
        assert ecf_encode(ecf_decode(frame)) == frame

    def test_a_canonical_frame_is_unchanged_by_the_mechanism(self):
        """The control. Every canonical shape must encode exactly as before —
        a byte-preserving decode that perturbed canonical output would be a
        cohort-wide hash divergence, which is worse than the defect."""
        frame = ecf_encode(
            {"root": {"type": "t/x", "data": {"b": 2, "a": [1, 2, 3]}},
             "included": [{"type": "t/y", "data": {}}]},
        )
        assert ecf_encode(ecf_decode(frame)) == frame

    def test_a_hand_built_wrapper_with_no_provenance_still_encodes(self):
        """Empty provenance falls back to a canonical encode rather than
        writing a zero-length member — a wrapper can reach the encoder from a
        copy, and a silently truncated map is unrecoverable."""
        assert ecf_encode(RawDict({"a": 1})) == ecf_encode({"a": 1})
        assert ecf_encode(RawList([1, 2])) == ecf_encode([1, 2])

    @pytest.mark.parametrize("clone", [copy.copy, copy.deepcopy])
    def test_copying_a_wrapper_keeps_the_provenance(self, clone):
        """A dropped ``raw_cbor`` is not an error — it is a byte-fidelity loss
        that surfaces as a hash mismatch at the far peer. ``dict`` subclasses
        lose ``__slots__`` state through the default copy protocol, so this is
        asserted rather than assumed."""
        original = ecf_decode(_wire_entity(NONCANON_DATA))["data"]
        assert clone(original).raw_cbor == NONCANON_DATA


class TestTheHashIsTheSendersHash:
    """§1.8 clause 1: *validate the hash (compute from ``{type, data}``,
    compare) and then trust it.*"""

    def test_the_computed_digest_matches_what_the_sender_claimed(self):
        decoded = ecf_decode(_wire_entity(NONCANON_DATA))
        assert compute_ecf_hash(
            {"type": decoded["type"], "data": decoded["data"]},
        ) == _sender_hash(NONCANON_DATA)

    def test_receipt_validation_admits_the_non_canonical_entity(self):
        """⭐ The row the defect was. Before the fix this raised
        ``HashValidationError``, which the peer answers with ``400
        hash_mismatch`` **and a close** — a remote DoS reachable by any peer
        holding an ordinary grant."""
        decoded = ecf_decode(_wire_entity(NONCANON_DATA))
        decoded["content_hash"] = _sender_hash(NONCANON_DATA)
        validate_entity_hash(decoded)  # must not raise

    def test_teeth_a_genuinely_mis_stamped_entity_is_STILL_refused(self):
        """Without this row the fix is satisfied by a peer that stopped
        validating hashes — which is strictly worse than refusing a
        conformant sender, because it admits forgeries."""
        decoded = ecf_decode(_wire_entity(NONCANON_DATA))
        decoded["content_hash"] = b"\x00" + b"\xab" * 32
        with pytest.raises(HashValidationError):
            validate_entity_hash(decoded)

    def test_an_entity_carries_the_bytes_through_the_model(self):
        """§1.8 clause 2/3 at the object layer: the ``Entity`` a received dict
        becomes re-emits the same bytes, so store-then-forward is byte-exact
        without the storage layer knowing anything about provenance."""
        decoded = ecf_decode(_wire_entity(NONCANON_DATA))
        decoded["content_hash"] = _sender_hash(NONCANON_DATA)
        entity, claimed = Entity.from_wire_dict(decoded)
        assert entity.compute_hash() == claimed
        assert ecf_encode(entity.to_dict(include_hash=False)) == _wire_entity(
            NONCANON_DATA,
        )

    def test_a_locally_authored_entity_hashes_canonically(self):
        """The other direction, pinned: provenance is only ever something that
        arrived. An entity this peer builds carries none, so its hash is the
        canonical one every other seat would compute for the same value."""
        local = Entity(type=ENTITY_TYPE, data={"v": 1})
        assert local.compute_hash() == _sender_hash(ecf_encode({"v": 1}))
