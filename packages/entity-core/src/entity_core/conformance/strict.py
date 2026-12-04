"""Strict Entity Canonical Form (ECF) validator.

Walks raw CBOR bytes and returns True iff the bytes meet the ECF canonical
rules from `ENTITY-CBOR-ENCODING.md` §§3-9 / RFC 8949 §4.2:

1. Definite lengths only — indefinite-length headers 0x5f / 0x7f / 0x9f /
   0xbf are forbidden.
2. Minimal arguments — every length / int argument uses the shortest of
   the inline / 1B / 2B / 4B / 8B forms that fits.
3. No tags (major type 6) — §6.3 forbids them at any depth.
4. No ``undefined`` (0xf7) and no simple values other than false/true/null.
5. Floats minimal per Rule 4 — every float MUST be encoded as the shortest
   of f16 / f32 / f64 that round-trips to the same value (with the canonical
   f16 NaN being 0x7e00).
6. Map keys sorted deterministically — shorter encoded key first, then
   lex-ascending byte-wise.

.. rubric:: This module moved onto the HOT PATH at 0.8.3.23, and two things
   had to change first

`ENTITY-CORE-PROTOCOL` §4.11 / `ENTITY-CBOR-ENCODING` 1.10: a non-canonical
encoding **anywhere in a frame** — not only inside a `data` field — is `400
non_canonical_ecf`. The check therefore runs on the raw frame bytes at every
receive boundary (`protocol.framing.admit_decoded_frame`), where the input is
chosen by a remote peer rather than by a fixture.

**1. The walk is ITERATIVE.** It was recursive (`_validate_item` calling
itself per nesting level), which is a remote-controlled stack-overflow the
moment a peer picks the depth — the same defect `utils.ecf._attach_raw_entity_data`
was already written iteratively to avoid, arriving on the validator instead of
on the decoder. A frame nested a few thousand deep costs a few thousand bytes
to send and killed the interpreter.

**2. Malformed and non-canonical are DIFFERENT ANSWERS**, so they are
different exceptions. §4.11 partitions the input and the codes are not
interchangeable:

    bytes that do NOT decode at all        -> 400 invalid_request   (arm a1)
    bytes that DO decode, non-canonically  -> 400 non_canonical_ecf

:func:`canonical_ecf_violation` therefore reports **only** canonical-form
members and stays silent on well-formedness. ``cbor2`` is the single
well-formedness authority and it has already accepted the payload by the time
this runs; a second opinion from this walker could only disagree with it, and
answering *"re-encode without the tag"* about bytes that are actually
truncated sends an honest caller to the wrong layer. :func:`is_canonical_ecf`
keeps the old all-or-nothing contract for the conformance emitter, which asks
a different question (*are these bytes canonical ECF*, full stop).
"""

from __future__ import annotations

import struct


def is_canonical_ecf(data: bytes) -> bool:
    """Return True iff ``data`` is a single valid canonical-ECF CBOR item.

    Trailing bytes after the item are a violation (canonical form is a
    single self-delimited item). Used by the `decode_reject` conformance
    category, which asks about the bytes alone with no decoder beside it — so
    here malformed and non-canonical are correctly the same answer.
    """
    try:
        end = _scan(data)
    except (_NonCanonicalError, _MalformedError):
        return False
    except (IndexError, struct.error):
        return False
    return end == len(data)


def canonical_ecf_violation(data: bytes) -> str | None:
    """The canonical-form rule ``data`` breaks, or ``None``.

    ``None`` means *"this walker has no `non_canonical_ecf` complaint"* — not
    *"these bytes are fine"*. Well-formedness failures deliberately return
    ``None``: see the module docstring. The caller is a receive boundary whose
    decoder has already vouched for well-formedness, and whose job is only to
    choose between `200` and `400 non_canonical_ecf`.

    The returned string names the member, because §4.11's whole content is
    that the code belongs to the cause and the caller's remedy differs per
    member — *"sort your map keys"* and *"re-encode without the tag"* are not
    the same instruction, even though they share a wire code.
    """
    try:
        end = _scan(data)
    except _NonCanonicalError as exc:
        return str(exc)
    except (_MalformedError, IndexError, struct.error):
        return None
    if end != len(data):
        # Trailing bytes. Not a canonical-FORM member: the item itself may be
        # perfectly canonical and the frame merely has junk after it, which is
        # a framing fact. Left to the decoder and the length prefix.
        return None
    return None


class _NonCanonicalError(Exception):
    """A canonical-FORM violation — one of ECF §9.2's members. `400
    non_canonical_ecf`."""


class _MalformedError(Exception):
    """Not well-formed CBOR at all — truncation, a reserved header, a stray
    break. `400 invalid_request`, and ``cbor2`` is the authority, not this."""


def _scan(data: bytes) -> int:
    """Validate the CBOR item at offset 0 iteratively. Returns its end offset.

    One explicit stack, because the nesting depth is chosen by whoever sent
    the bytes. Each frame is a container being filled:

    * ``kind``     — ``"A"`` array (``left`` values) or ``"M"`` map (``left`` pairs)
    * ``left``     — values / pairs still owed
    * ``prev``     — the previous KEY's raw bytes, for the §1.3 ordering check
    * ``want_key`` — whether the next item in a map is a key or its value
    * ``start``    — where this container's own first byte is, needed because a
                     container can itself BE a map key and the ordering check
                     compares whole encoded keys
    """
    pos = 0
    stack: list[dict] = []
    while True:
        start = pos
        pos, container = _read_one(data, pos)
        if container is not None:
            kind, count = container
            if count:
                stack.append({
                    "kind": kind, "left": count, "prev": None,
                    "want_key": True, "start": start,
                })
                continue
            # An empty container is already a complete item spanning
            # (start, pos) — fall through to the unwind with no frame pushed.

        # (start, pos) delimits one complete item. Hand it to the enclosing
        # container, completing containers as they fill.
        while stack:
            frame = stack[-1]
            if frame["kind"] == "M" and frame["want_key"]:
                key_bytes = data[start:pos]
                if frame["prev"] is not None and not _key_lt(frame["prev"], key_bytes):
                    raise _NonCanonicalError("map keys not in canonical order")
                frame["prev"] = key_bytes
                frame["want_key"] = False
                break
            frame["left"] -= 1
            if frame["kind"] == "M":
                frame["want_key"] = True
            if frame["left"]:
                break
            # This container is now complete, and becomes the item its own
            # parent has to account for — so `start` moves to the container's
            # first byte and the unwind continues one level out.
            stack.pop()
            start = frame["start"]
        else:
            # The stack emptied: the top-level item is complete.
            return pos


def _read_one(data: bytes, pos: int) -> tuple[int, tuple[str, int] | None]:
    """Read one item's header (and any payload bytes it owns).

    Returns ``(new_pos, container)``. ``container`` is ``None`` for a scalar —
    in which case ``new_pos`` is the item's end — or ``(kind, count)`` for an
    array / map, in which case ``new_pos`` is where its first element begins.
    """
    if pos >= len(data):
        raise _MalformedError("unexpected EOF")
    initial = data[pos]
    pos += 1
    major = initial >> 5
    info = initial & 0x1F

    # Major type 6 (tag) — forbidden in ECF at ANY position (§6.3). Since
    # 0.8.3.23 that explicitly includes the envelope, an entity wrapper, and a
    # tag wrapping the whole frame, not only a `data` field.
    if major == 6:
        raise _NonCanonicalError("tag encountered (major type 6 forbidden in ECF)")

    if major == 7:
        return _validate_primitive(data, pos, info), None

    arg, pos = _read_arg(data, pos, info)

    if major in (0, 1):
        # uint / nint — minimization already enforced by `_read_arg`.
        return pos, None
    if major == 2:
        end = pos + arg
        if end > len(data):
            raise _MalformedError("byte string truncated")
        return end, None
    if major == 3:
        end = pos + arg
        if end > len(data):
            raise _MalformedError("text string truncated")
        return end, None
    if major == 4:
        return pos, ("A", arg)
    if major == 5:
        return pos, ("M", arg)

    raise _MalformedError(f"unreachable major type {major}")


def _read_arg(data: bytes, pos: int, info: int) -> tuple[int, int]:
    """Read the unsigned argument; enforce minimal-length encoding.

    The minimization rule is identical whether the argument IS the integer
    value (majors 0 and 1) or a length (majors 2-5): the shortest form that
    fits is required. The old ``major_for_int_min`` parameter said so and then
    went unread by every branch, so it is gone.
    """
    if info < 24:
        return info, pos
    if info == 24:
        if pos + 1 > len(data):
            raise _MalformedError("truncated 1-byte arg")
        val = data[pos]
        if val < 24:
            raise _NonCanonicalError("non-minimal 1-byte arg")
        return val, pos + 1
    if info == 25:
        if pos + 2 > len(data):
            raise _MalformedError("truncated 2-byte arg")
        val = (data[pos] << 8) | data[pos + 1]
        if val < 256:
            raise _NonCanonicalError("non-minimal 2-byte arg")
        return val, pos + 2
    if info == 26:
        if pos + 4 > len(data):
            raise _MalformedError("truncated 4-byte arg")
        val = (
            (data[pos] << 24)
            | (data[pos + 1] << 16)
            | (data[pos + 2] << 8)
            | data[pos + 3]
        )
        if val < 65536:
            raise _NonCanonicalError("non-minimal 4-byte arg")
        return val, pos + 4
    if info == 27:
        if pos + 8 > len(data):
            raise _MalformedError("truncated 8-byte arg")
        val = 0
        for i in range(8):
            val = (val << 8) | data[pos + i]
        if val < (1 << 32):
            raise _NonCanonicalError("non-minimal 8-byte arg")
        return val, pos + 8
    if info == 31:
        raise _NonCanonicalError("indefinite-length encoding forbidden in ECF")
    # 28, 29, 30 are reserved and not well-formed CBOR.
    raise _MalformedError(f"reserved additional-info value {info}")


def _validate_primitive(data: bytes, pos: int, info: int) -> int:
    """Validate a major-type-7 item starting after the initial byte."""
    if info < 20:
        raise _NonCanonicalError(f"simple value {info} not allowed in ECF")
    if info == 20:  # false
        return pos
    if info == 21:  # true
        return pos
    if info == 22:  # null
        return pos
    if info == 23:
        raise _NonCanonicalError("undefined (0xf7) not allowed in ECF")
    if info == 24:
        # one-byte simple value
        if pos >= len(data):
            raise _MalformedError("truncated simple value")
        val = data[pos]
        if val < 32:
            raise _NonCanonicalError("non-minimal simple value encoding")
        # simple values 32..255 reserved / unassigned; reject conservatively
        raise _NonCanonicalError(f"simple value {val} not allowed in ECF")
    if info == 25:
        # f16 — already the shortest form, nothing to minimize.
        if pos + 2 > len(data):
            raise _MalformedError("truncated f16")
        return pos + 2
    if info == 26:
        # f32 — must NOT be representable as a shorter f16
        if pos + 4 > len(data):
            raise _MalformedError("truncated f32")
        (val,) = struct.unpack(">f", data[pos : pos + 4])
        if _float_fits_f16(val):
            raise _NonCanonicalError("f32 value MUST be encoded as f16 (minimization)")
        return pos + 4
    if info == 27:
        # f64 — must NOT be representable as a shorter f32 or f16
        if pos + 8 > len(data):
            raise _MalformedError("truncated f64")
        (val,) = struct.unpack(">d", data[pos : pos + 8])
        if _float_fits_f32(val):
            raise _NonCanonicalError("f64 value MUST be encoded as f32 or smaller")
        return pos + 8
    if info == 31:
        # A break stop code only appears inside an indefinite-length item, and
        # a bare one is not well-formed. `cbor2` owns that verdict.
        raise _MalformedError("break stop code forbidden in ECF")
    # 28, 29, 30 reserved
    raise _MalformedError(f"reserved additional-info value {info} for major 7")


def _float_fits_f32(val: float) -> bool:
    """True if ``val`` round-trips through f32 exactly (NaN handled)."""
    try:
        packed = struct.pack(">f", val)
    except (OverflowError, struct.error):
        return False
    (back,) = struct.unpack(">f", packed)
    if val != val:  # NaN
        return back != back
    return back == val


def _float_fits_f16(val: float) -> bool:
    """True if ``val`` round-trips through f16 exactly (NaN handled)."""
    try:
        packed = struct.pack(">e", val)
    except (OverflowError, struct.error):
        return False
    (back,) = struct.unpack(">e", packed)
    if val != val:  # NaN
        return back != back
    return back == val


def _key_lt(a: bytes, b: bytes) -> bool:
    """Canonical key-ordering predicate: shorter first, then lex-ascending."""
    if len(a) != len(b):
        return len(a) < len(b)
    return a < b
