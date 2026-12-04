"""Y-2 and §4.7 step 4 — one encoding per varint, and what an undecodable
`peer_id` is refused *as*.

Proposal `POST-0.8.3.25` (revision 5) Y-2: *"an encoder emits the minimal
encoding and a decoder refuses any other. A varint of more than one byte whose
final byte is `0x00`, or of more than nine bytes, is malformed. In a `peer_id`
it does not decode (§7.4: **400 `invalid_request`** at a `peer_id` field; an
unreadable value in a scope). In a `content_hash` it is not a hash: **400
`invalid_request`**."*

.. rubric:: Why the defect is worth a file rather than a line

The two things Y-2 closes look like pedantry and are not:

* **One identity, two strings.** A `peers` grant dimension matches by **byte
  equality**. A non-minimal spelling of a peer-id is a *different string* for
  the same key, so an `exclude` entry written in one spelling carves out
  nothing against the other — and the split is **across seats**, not within
  one: a peer that compares bytes excludes it and a peer that decodes first
  does not. That is a cross-peer disagreement on an exclusion, which is the
  one class of divergence that silently *widens* authority.
* **One content hash, two byte strings.** `0x80 0x00 ‖ digest` decoded here to
  the *allocated* format `0x00` with a two-byte prefix, so the same entity had
  two hashes and `validate_hash` accepted both.

.. rubric:: The code is the finding, not the refusal

Every row below asserts a **code**, never just a rejection. Y-2's two
sentences deliberately route to `invalid_request` and not to
`unsupported_content_hash_format` / `unsupported_key_type`, because those say
*"this peer cannot speak your algorithm"* and the caller's remedy is to pick
another one — useless advice for bytes that named no algorithm. The
`NonMinimalVarintError` class exists for exactly this: it is a `ValueError`
and **not** an `UnsupportedContentHashFormatError`, so
`validate_carried_content_hash`'s existing two-arm `except` ladder routes it
without a third arm.
"""

from __future__ import annotations

import base58
import pytest

from entity_core.crypto.identity import Keypair, decode_peer_id
from entity_core.handlers.connect import (
    ADVERTISED_PROTOCOLS,
    ConnectError,
    ConnectState,
    check_declarations,
)
from entity_core.primitives import Uint
from entity_core.protocol.entity import Entity
from entity_core.protocol.framing import validate_carried_content_hash
from entity_core.utils.ecf import ALG_ECFV1_SHA256
from entity_core.utils.varint import (
    NonMinimalVarintError,
    decode_leb128,
    encode_leb128,
)

# ---------------------------------------------------------------------------
# The codec
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "value_a_shorter_encoding_carries"),
    [
        (bytes([0x80, 0x00]), 0),
        (bytes([0x81, 0x00]), 1),
        (bytes([0xFF, 0x00]), 127),
        (bytes([0x80, 0x80, 0x00]), 0),
    ],
)
def test_a_non_minimal_varint_is_malformed(raw, value_a_shorter_encoding_carries):
    """The predicate is *"final byte is 0x00"*, not *"re-encode and compare"*.

    Both are the same set for LEB128, and the normative wording is the one
    without the arithmetic. The parameter records what the input **would**
    have decoded to, so the table also shows that each refusal is a value the
    minimal encoder reaches by a different route.
    """
    assert encode_leb128(value_a_shorter_encoding_carries) != raw
    with pytest.raises(NonMinimalVarintError):
        decode_leb128(raw)


@pytest.mark.parametrize("value", [0, 1, 127, 128, 255, 300, 2**35])
def test_every_minimal_encoding_still_round_trips(value):
    """The refusal must not cost the encoder anything it legitimately emits.

    A minimality check written as *"the last byte must be non-zero"* would be
    wrong for the single-byte zero (`0x00` encodes 0 and terminates in
    `0x00`), which is why the test is guarded on ``consumed > 1``. This row is
    what fails if that guard is dropped.
    """
    raw = encode_leb128(value)
    assert decode_leb128(raw) == (value, len(raw))


def test_the_single_byte_zero_is_minimal_and_is_not_refused():
    """The off-by-one the ``consumed > 1`` guard exists for, as its own row."""
    assert decode_leb128(bytes([0x00])) == (0, 1)


def test_a_chain_longer_than_nine_bytes_is_malformed():
    """Y-2's second clause. Already enforced by ``max_bytes``; asserted so a
    later widening of that default is a failing test and not a silent
    relaxation of a MUST."""
    with pytest.raises(ValueError):
        decode_leb128(bytes([0x80] * 9 + [0x01]))


# ---------------------------------------------------------------------------
# Y-2 in a `content_hash`
# ---------------------------------------------------------------------------


def test_a_non_minimal_format_varint_is_not_a_hash_and_answers_invalid_request():
    """`0x80 0x00 ‖ 32` decoded to the ALLOCATED format `0x00`.

    That is the fail-open in its most concrete form: one entity with two
    accepted content hashes, both of which `validate_hash` passed. The code
    must be `invalid_request` (*"it is not a hash"*), not
    `unsupported_content_hash_format` — the format code it carries is
    perfectly supported, which is precisely why the old path admitted it.
    """
    entity = {"content_hash": bytes([0x80, 0x00]) + b"\x11" * 32}
    refusal = validate_carried_content_hash(entity)
    assert refusal is not None, "a non-minimal format varint must be refused"
    code, reason = refusal
    assert code == "invalid_request", (
        f"Y-2 pins `invalid_request` for a content_hash that is not a hash; "
        f"got {code!r} ({reason})"
    )


def test_the_minimal_spelling_of_the_same_format_is_still_accepted():
    """The positive control. A refusal that also refused the real thing would
    pass the row above and break every peer."""
    entity = {"content_hash": bytes([ALG_ECFV1_SHA256]) + b"\x11" * 32}
    assert validate_carried_content_hash(entity) is None


# ---------------------------------------------------------------------------
# Y-2 and §7.4's empty digest, in a `peer_id` field
# ---------------------------------------------------------------------------


def _hello_params(peer_id: str) -> dict:
    """A conformant initiator hello carrying ``peer_id`` verbatim.

    Everything other than `peer_id` is valid and floor-authored, so a refusal
    can only be about the `peer_id`. Without that, a row asserting
    `invalid_request` passes on any malformed hello.
    """
    return Entity(
        type="system/protocol/connect/hello",
        data={
            "peer_id": peer_id,
            "nonce": b"\x01" * 32,
            "protocols": list(ADVERTISED_PROTOCOLS),
            "timestamp": Uint(0),
        },
        hash_algorithm=ALG_ECFV1_SHA256,
    ).to_dict()


@pytest.mark.parametrize(
    ("label", "raw"),
    [
        # Y-2: a non-minimal `key_type` varint.
        ("non_minimal_key_type", bytes([0x80, 0x00]) + bytes([0x00]) + bytes(32)),
        # Y-2: a non-minimal `hash_type` varint — the second call site.
        ("non_minimal_hash_type", bytes([0x00]) + bytes([0x80, 0x00]) + bytes(32)),
        # §7.4's own list: "or digest is empty: return does-not-decode".
        ("empty_digest", bytes([0x00, 0x00])),
    ],
)
def test_an_undecodable_hello_peer_id_is_step_4_invalid_request(label, raw):
    """go's `connect_hello_undecodable_peer_id_invalid_request`, py's half.

    ⛔ **The `empty_digest` row was red at this seat**
    (`ROUTING-2026-10-06-c` §3). An empty digest was returned structurally as
    ``b""`` rather than raised, so it fell past step 4 and was caught by a
    *form* predicate at step 0/7 → `400 unsupported_key_type`. §7.4 lists the
    empty digest **beside** the malformed varints, so it is step 4. The
    remedy a caller needs is *send a digest*, not *try another algorithm*.
    """
    peer_id = base58.b58encode(raw).decode("ascii")
    with pytest.raises(ConnectError) as excinfo:
        check_declarations(ConnectState(), _hello_params(peer_id), Keypair.generate())
    assert excinfo.value.code == "invalid_request", (
        f"{label}: §4.7 step 4 pins `invalid_request`; got "
        f"{excinfo.value.code!r}"
    )


def test_a_canonical_peer_id_is_still_admitted():
    """The positive control for the three rows above.

    ⚠ A declaration check now **returns the active format** rather than a
    hello response — the responder's own declaration went out unprompted in
    its first frame — so *admitted* is *did not raise*, and the active
    format is the thing it decides.
    """
    initiator = Keypair.generate()
    state = ConnectState()
    active = check_declarations(
        state, _hello_params(initiator.peer_id), Keypair.generate(),
    )
    assert active == ALG_ECFV1_SHA256
    assert state.active_hash_format == ALG_ECFV1_SHA256


def test_an_unallocated_but_minimal_key_type_keeps_its_own_code():
    """The discriminator, as its own row.

    A `peer_id` whose varints are minimal and whose `key_type` the version
    does not allocate **decodes** — it names an algorithm this peer cannot
    verify — so it is step 7's `unsupported_key_type`, not step 4. If Y-2's
    refusal were raised from the same place, this row would flip, and the two
    inputs differ by one byte.
    """
    raw = bytes([0x7E]) + bytes([0x00]) + bytes(32)
    peer_id = base58.b58encode(raw).decode("ascii")
    # It decodes: that is the premise of the row.
    assert decode_peer_id(peer_id) == (0x7E, 0x00, bytes(32))
    with pytest.raises(ConnectError) as excinfo:
        check_declarations(ConnectState(), _hello_params(peer_id), Keypair.generate())
    assert excinfo.value.code == "unsupported_key_type", (
        "a minimal varint naming an unallocated key_type decodes, so it is "
        f"step 7 and not step 4; got {excinfo.value.code!r}"
    )
