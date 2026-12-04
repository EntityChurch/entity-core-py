"""K-10 — a frame that is not well-formed anywhere is `invalid_request`.

> *"A frame non-canonical early and not well-formed late: `invalid_request`.
> `non_canonical_ecf` is defined over bytes that **decode** as CBOR, and RFC
> 8949 well-formedness is a property of the whole data item. **ECF §9.2,
> editorial:** append *"A frame that is not well-formed anywhere is
> `invalid_request`, whatever non-canonical feature precedes the fault."*"*

Answered by landed text, so it needed no spec change — it needed the check
that §9.2 already required. go relayed it as **py-only** (`-06-c` §1:
*"finish the well-formedness check before answering `non_canonical_ecf`"*).

.. rubric:: Why the old behaviour was reasonable and still wrong

The walker stopped at the first defect in document order, and
`wellformedness_violation` carried a paragraph saying so: *"both are a `400`
refusal of the same frame and the caller re-encodes either way; a scanner that
could order them would have to parse indefinite-length containers and tag
bodies this walker deliberately refuses to parse. Stated rather than
hidden."*

Two things were wrong with that.

1. **The remedies are not the same.** `non_canonical_ecf` says *re-encode
   canonically*; `invalid_request` says *your bytes are not CBOR*. An honest
   caller told the first will re-encode, send the same truncation again, and
   get the same answer forever.
2. **The objection conflated accepting with parsing.** Indefinite-length
   containers and tags are well-formed CBOR. ECF's rule is that they may not
   *appear* — not that they cannot be *read*. The walker can traverse them to
   find the real fault and still report them as non-canonical, which is what
   it now does.

⚠ And a limit *stated rather than hidden* is still a limit. This one sat for
two releases with a paragraph explaining why it was acceptable, and the
paragraph is why nobody re-opened it.

.. rubric:: The vector go asked for

go `-06-c` §1: *"Your mixed-fault vector goes into go's check set; send it and
go will carry it."* `MIXED_FAULT_VECTOR` below is it, in one place so the
packet and the test cannot disagree about what was sent.
"""

from __future__ import annotations

import pytest

from entity_core.conformance.strict import (
    canonical_ecf_violation,
    wellformedness_violation,
)

#: ⭐ **The vector routed to `entity-core-go`.**
#:
#: ``a1`` map(1) · ``c0 01`` tag(0) 1 — a **tag**, which is non-canonical and
#: comes first · ``63 61`` text(3) carrying one byte — **truncated**, which is
#: not well-formed and comes second.
#:
#: Before this change the tag was reported and the frame answered
#: `400 non_canonical_ecf`. The truncation is the fact that matters.
MIXED_FAULT_VECTOR = bytes.fromhex("a1c00163" "61")


def test_the_mixed_fault_vector_is_not_well_formed():
    assert wellformedness_violation(MIXED_FAULT_VECTOR) is not None
    assert "truncated" in wellformedness_violation(MIXED_FAULT_VECTOR)


def test_the_mixed_fault_vector_reports_no_canonical_complaint():
    """`None` here is what routes the frame to `invalid_request`.

    The tag really is non-canonical and the walker really saw it. It is
    **withheld** because the frame is not well-formed, which is the ordering
    K-10 pins — not because the tag went unnoticed.
    """
    assert canonical_ecf_violation(MIXED_FAULT_VECTOR) is None


@pytest.mark.parametrize(
    ("label", "frame"),
    [
        # A tag early, a reserved additional-info value late.
        ("tag_then_reserved", bytes.fromhex("a1c0011c")),
        # An indefinite array early, a stray truncation late.
        ("indefinite_then_truncated", bytes.fromhex("9f0163" "61")),
        # An indefinite map early, a truncated chunk inside an indefinite
        # string late — the case that needs the chunk walker.
        ("indefinite_string_chunk_truncated", bytes.fromhex("bf61615f4361")),
        # Undefined (0xf7) early, unexpected EOF late.
        ("undefined_then_eof", bytes.fromhex("82f7")),
    ],
)
def test_a_well_formedness_fault_behind_a_non_canonical_one_still_wins(
    label, frame,
):
    """Each of these walked only as far as the first non-canonical feature.

    The four inputs exercise the four constructs the walker previously
    refused to traverse — a tag body, an indefinite array, an indefinite
    string's chunks, and an indefinite map — because *"it would have to parse
    them"* was the whole objection.
    """
    assert wellformedness_violation(frame) is not None, label
    assert canonical_ecf_violation(frame) is None, label


@pytest.mark.parametrize(
    ("label", "frame", "needle"),
    [
        ("a_tag", bytes.fromhex("c001"), "tag"),
        ("an_indefinite_array", bytes.fromhex("9f0102ff"), "indefinite"),
        ("an_indefinite_map", bytes.fromhex("bf616101ff"), "indefinite"),
        ("an_indefinite_string", bytes.fromhex("5f4161ff"), "indefinite"),
        ("undefined", bytes.fromhex("f7"), "undefined"),
        ("a_simple_value", bytes.fromhex("f0"), "simple value"),
        ("unsorted_map_keys", bytes.fromhex("a2616201616101"), "canonical order"),
        ("a_non_minimal_arg", bytes.fromhex("1800"), "non-minimal"),
    ],
)
def test_a_well_formed_frame_still_reports_its_canonical_member(
    label, frame, needle,
):
    """The positive controls, and they are the half that could silently break.

    Deferring the complaints means every one of them is now **recorded and
    returned at the end** rather than raised where it was found. A refactor
    that lost the `complaints` list would make all of these ``None`` — i.e.
    report every non-canonical frame as perfectly fine — and nothing in the
    K-10 rows above would notice, because they all expect ``None``.
    """
    violation = canonical_ecf_violation(frame)
    assert violation is not None, f"{label}: no canonical complaint reported"
    assert needle in violation, f"{label}: {violation}"
    assert wellformedness_violation(frame) is None, (
        f"{label}: a well-formed frame must have no well-formedness violation"
    )


def test_a_canonical_frame_is_clean_on_both_predicates():
    canonical = bytes.fromhex("a2616101616202")  # {"a": 1, "b": 2}
    assert canonical_ecf_violation(canonical) is None
    assert wellformedness_violation(canonical) is None


def test_an_indefinite_map_ending_between_a_key_and_its_value_is_malformed():
    """RFC 8949 §3, and it is only reachable now that the walker parses
    indefinite maps at all. `bf 61 61 ff` is a break where a value is owed."""
    frame = bytes.fromhex("bf6161ff")
    assert wellformedness_violation(frame) is not None
    assert "between a key and its value" in wellformedness_violation(frame)


@pytest.mark.parametrize(
    ("label", "frame"),
    [
        ("chunk_of_the_other_major", bytes.fromhex("5f6161ff")),
        ("nested_indefinite_chunk", bytes.fromhex("5f5fff")),
        ("missing_break", bytes.fromhex("5f4161")),
    ],
)
def test_an_indefinite_string_with_a_bad_chunk_is_malformed(label, frame):
    """The three ways RFC 8949 §3 says a chunk sequence can be ill-formed.

    Each is `invalid_request` and not `non_canonical_ecf`, even though the
    indefinite head that opened the string is itself the non-canonical
    feature — which is K-10 applied one level down.
    """
    assert wellformedness_violation(frame) is not None, label
    assert canonical_ecf_violation(frame) is None, label
