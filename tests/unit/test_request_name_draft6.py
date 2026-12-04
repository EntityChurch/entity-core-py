"""The `request` name (carried-request DRAFT 6 §1) and the closed wrapper (DRAFT 7 §1).

⭐ **The known-answer vector is go's, and it is pinned here as go's.** go
`ROUTING-2026-10-16-b` §2 publishes the envelope, the 106-byte preimage and the
name, with the status *"go's own value, checked against a rebuild that shares no
code with go. Keystone reproduces it next (K-29-2). Treat it as go's until then."*
Reproducing it from an independent construction is the only thing that turns it
into a cohort fact, and that is what :func:`test_the_name_reproduces_gos_vector`
is — it builds the three entities from their declared `data` **hex**, hashes them
here, and never copies go's intermediate hashes in as inputs.
"""

from __future__ import annotations

import pytest

from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.request_name import (
    closed_wrapper_violation,
    request_name,
    sort_key_encodings,
)
from entity_core.utils.ecf import ecf_encode

# go `ROUTING-2026-10-16-b` §2 — the three entities, `data` as hex.
#
# ⚠ **go's packet lists the two `included` hashes against the WRONG types**, and
# `entity-core-rust` caught it (`ROUTING-2026-10-16-a` §2). Confirmed
# independently here: `test/a` with `data = a1616e02` hashes to `0084f9…` and
# `test/b` with `a1616e03` hashes to `00223f…`, which is the swap of go's §2
# listing. **The preimage and the name are unaffected** — the array is sorted by
# key and `00223f… < 0084f9…` either way — so the vector is right and only its
# prose is wrong. This fixture is insensitive to it by construction, because it
# hashes the entities HERE rather than copying go's intermediate values, which is
# also why it could be used to check the claim.
GO_VECTOR_ENTITIES = [
    ("test/request-name", "a1616e01"),
    ("test/a", "a1616e02"),
    ("test/b", "a1616e03"),
]
GO_VECTOR_PREIMAGE = bytes.fromhex(
    "83582100b573043411fc6130c34e369cae222202acb705e55a6ece4dac5ede2befc6caf9"
    "582100223f069cbbea516891fe5e87bbf16e4d7a579dffbc02f3339cfda371e224972e"
    "58210084f9038104a97b80e10a600e6d4fb2c25182aa0f3f1800b5ae67a860f1345e38"
)
GO_VECTOR_NAME = bytes.fromhex(
    "0012fb05aeb4893c06681dea29017f57ee73399fea71c36342e419e1b20132fc2d"
)


def _vector_entities() -> list[dict]:
    """The vector's three entities, hashed HERE from their declared `data`."""
    from entity_core.utils.ecf import ecf_decode

    out = []
    for type_name, data_hex in GO_VECTOR_ENTITIES:
        entity = Entity(type=type_name, data=ecf_decode(bytes.fromhex(data_hex)))
        out.append(entity.to_dict(include_hash=True))
    return out


def _vector_wire() -> dict:
    root, a, b = _vector_entities()
    return Envelope(root=root, included=[a, b]).to_dict()


def test_the_name_reproduces_gos_vector() -> None:
    """⭐ The whole point: an independent construction lands on go's 33 bytes."""
    assert request_name(_vector_wire()) == GO_VECTOR_NAME


def test_the_preimage_reproduces_gos_106_bytes() -> None:
    """The preimage too, because a name that matched over a different preimage
    would be a coincidence this suite should not accept."""
    wire = _vector_wire()
    keys = sort_key_encodings(list(wire["included"].keys()))
    preimage = ecf_encode([wire["root"]["content_hash"], *keys])
    assert preimage == GO_VECTOR_PREIMAGE
    assert len(preimage) == 106


def test_the_name_is_a_system_hash_under_0x00() -> None:
    """DRAFT 6 §1: *"the result is a `system/hash` under `0x00`"* — 33 bytes,
    on every home format, because one envelope has one name at every peer."""
    name = request_name(_vector_wire())
    assert name is not None
    assert name[0] == 0x00
    assert len(name) == 33


def test_the_name_hashes_the_hashes_and_never_the_content() -> None:
    """*"Hash the hashes. Never re-hash the content."* Changing an included
    entity's content changes its hash and so the name; changing nothing but the
    `included` ORDER cannot, because the keys are sorted."""
    root, a, b = _vector_entities()
    forward = Envelope(root=root, included=[a, b]).to_dict()
    reversed_ = Envelope(root=root, included=[b, a]).to_dict()
    assert request_name(forward) == request_name(reversed_)


def test_an_envelope_with_nothing_included_is_named_from_its_root_alone() -> None:
    root, _a, _b = _vector_entities()
    wire = Envelope(root=root).to_dict()
    assert "included" not in wire
    expected_preimage = ecf_encode([root["content_hash"]])
    import hashlib

    assert request_name(wire) == bytes([0x00]) + hashlib.sha256(
        expected_preimage,
    ).digest()


def test_adding_an_included_entry_changes_the_name() -> None:
    """F120's own shape: a copy of a request carrying a different `included` set
    must not share the honest request's name."""
    root, a, b = _vector_entities()
    assert request_name(Envelope(root=root, included=[a]).to_dict()) != request_name(
        Envelope(root=root, included=[a, b]).to_dict(),
    )


def test_a_root_with_no_content_hash_has_no_name() -> None:
    assert request_name({"root": {"type": "test/x", "data": {}}}) is None


def test_the_key_sort_is_length_first_not_content_bytewise() -> None:
    """⚠ go's discriminating pair (`sortKeyEncodings`), and the only test in
    this file that can tell ECF §1.3 from RFC 8949 §4.2.1.

    A 33-byte key beginning `0x00 0xff` and a 49-byte key beginning `0x00 0x00`:
    content-bytewise puts the 49-byte one first, length-first puts the 33-byte
    one first. Every single-format envelope agrees under both rules, so nothing
    but a mixed pair can witness this.
    """
    short = bytes([0x00, 0xFF]) + b"\x11" * 31      # 33 bytes
    long = bytes([0x00, 0x00]) + b"\x11" * 47       # 49 bytes
    assert len(short) == 33
    assert len(long) == 49
    assert sort_key_encodings([long, short]) == [short, long]
    # And the sort is not merely stable-by-input-order.
    assert sort_key_encodings([short, long]) == [short, long]
    # The raw-content ordering is the one this must NOT be.
    assert sorted([long, short]) == [long, short]


# ---------------------------------------------------------------------------
# The closed wrapper (DRAFT 7 §1 / §12d). go's row
# `session_wrapper_closed_extra_keys_name_nothing` drives shapes ①–④.
# ---------------------------------------------------------------------------


def test_a_well_formed_wrapper_passes() -> None:
    assert closed_wrapper_violation(_vector_wire()) is None
    root, _a, _b = _vector_entities()
    assert closed_wrapper_violation({"root": root}) is None


@pytest.mark.parametrize("extra_key", ["extra", "envelope_hash", "included_extra"])
def test_shape_1_a_text_key_in_the_envelope_map_is_refused(extra_key: str) -> None:
    wire = _vector_wire()
    wire[extra_key] = 1
    assert closed_wrapper_violation(wire) is not None


def test_shape_1b_an_integer_key_in_the_envelope_map_is_refused() -> None:
    """*"Match keys on their encoded bytes."* An integer key is not a text key,
    and a decoder that coerced them would admit this."""
    wire = _vector_wire()
    wire[7] = "x"  # type: ignore[index]
    assert closed_wrapper_violation(wire) is not None


def test_shape_1c_a_byte_string_key_spelling_root_is_not_root() -> None:
    wire = _vector_wire()
    wire[b"root"] = wire["root"]  # type: ignore[index]
    assert closed_wrapper_violation(wire) is not None


def test_shape_2_a_key_in_the_roots_entity_map_is_refused() -> None:
    wire = _vector_wire()
    wire["root"] = {**wire["root"], "uri": "system/protocol/execute"}
    assert closed_wrapper_violation(wire) is not None


def test_shape_3_a_key_in_an_included_entitys_map_is_refused() -> None:
    wire = _vector_wire()
    key = next(iter(wire["included"]))
    wire["included"][key] = {**wire["included"][key], "note": "x"}
    assert closed_wrapper_violation(wire) is not None


def test_shape_4_included_with_no_entries_is_refused() -> None:
    """F121/F122: `{root}` and `{root, included: {}}` are two envelopes with one
    name, so only the first is legal."""
    root, _a, _b = _vector_entities()
    assert closed_wrapper_violation({"root": root, "included": {}}) is not None


def test_an_envelope_inside_data_stays_open() -> None:
    """⚠ The scope that must not be got wrong. §2.10 and the hash cover anything
    in `data`, so a carried `system/envelope` — `ext/inbox`'s whole mechanism —
    keeps its open typing. Only the frame's own wrapper is closed."""
    root, a, _b = _vector_entities()
    carried = {
        "root": {**a, "uri": "x", "surprise": 1},
        "included": {},
        "whatever": True,
    }
    root_with_carried = Entity(
        type="system/protocol/execute",
        data={"request_id": "r", "carried": carried},
    ).to_dict(include_hash=True)
    wire = Envelope(root=root_with_carried).to_dict()
    assert closed_wrapper_violation(wire) is None
