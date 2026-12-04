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

#: §4.10(d) `[MUST]` (0.8.3.24) — the declared bound on a received frame's
#: nesting depth. §4.10's recommendation is **64**, explicitly non-normative;
#: what is normative is that the bound be *finite and declared*.
#:
#: *"A peer MUST enforce a finite, declared bound on the nesting depth of a
#: received frame, and MUST enforce it at or before every walk of the received
#: bytes — the decode, the canonical-form check (§1.11, ECF §9.2), and any
#: other — so that no walk's cost or stack depth is chosen by the sender."*
#:
#: ⛔ **This repo had NO such bound**, and the §1.11 walk being iterative is
#: not a substitute. `0.8.3.23` landed that iterative rewrite after a recursive
#: validator on the receive path turned into a remote stack-overflow DoS — 20
#: 000 levels is ~20 KB on the wire — and the lesson recorded then was about
#: *the input's provenance*, not about one module. §4.10(d) is the general form
#: of it: `cbor2`'s decoder recurses in C, `contains_cbor_tag` recurses over
#: the decoded object, and each new walk re-opens the question. A bound checked
#: **first** closes it for every walk at once, including walks not yet written.
MAX_RECEIVE_NESTING_DEPTH = 64


def nesting_depth_violation(
    data: bytes, limit: int = MAX_RECEIVE_NESTING_DEPTH,
) -> str | None:
    """The §4.10(d) bound, measured on raw bytes, or ``None`` (0.8.3.24).

    *"Depth counts each array, map and tag head, the outermost item being
    depth 1."* A frame exceeding the bound is **`400 invalid_request`**: *"the
    frame may be well-formed, but the responder cannot act on it as a
    request."*

    .. rubric:: ⚠ Why this is its own scanner and not a flag on ``_scan``

    It must be **tolerant of everything except depth**. `_scan` refuses a tag
    on sight (`non_canonical_ecf`) and refuses non-minimal heads, so a frame
    that is both over-deep and tagged would take the *other* code — and the
    ordering is fixed the other way: the depth bound runs *"at or before every
    walk"*, so it decides first. This walk therefore counts a tag head as a
    level, exactly as §4.10(d) says, and judges nothing else.

    It also stops the moment the bound is passed, so the cost of answering is
    bounded by the bound rather than by the frame — which is the point.
    ``None`` on malformed bytes: well-formedness is the decoder's verdict, and
    answering *"too deep"* about a truncated frame would be the same
    wrong-remedy error §4.11 partitions the codes to avoid.
    """
    too_deep = (
        f"received nesting depth exceeds the declared bound of {limit} "
        "(§4.10(d)); depth counts each array, map and tag head, the outermost "
        "item being depth 1"
    )
    #: Items still owed by each open container, innermost last. ``None`` marks
    #: an indefinite-length container, which only a break closes. The list's
    #: length is the current depth.
    pending: list[int | None] = []
    pos = 0
    try:
        while True:
            if pos >= len(data):
                return None
            initial = data[pos]
            pos += 1
            major, info = initial >> 5, initial & 0x1F

            if info == 31:
                if major == 7:
                    # Break: closes the innermost indefinite container. A bare
                    # break is not well-formed; the decoder answers that.
                    if not pending or pending[-1] is not None:
                        return None
                    pending.pop()
                    _settle(pending)
                    if not pending:
                        return None
                    continue
                # An indefinite-length container: a level, with no item count.
                pending.append(None)
                if len(pending) > limit:
                    return too_deep
                continue
            if info >= 28:
                return None  # reserved 28-30: not well-formed, not ours

            arg = info
            if info >= 24:
                width = {24: 1, 25: 2, 26: 4, 27: 8}[info]
                arg = int.from_bytes(data[pos : pos + width], "big")
                if pos + width > len(data):
                    return None
                pos += width

            if major in (4, 5, 6):
                # §4.10(d) counts a tag head as a level, exactly like a
                # container — a tag owes one item.
                owed = 1 if major == 6 else (arg * 2 if major == 5 else arg)
                if owed:
                    pending.append(owed)
                    if len(pending) > limit:
                        return too_deep
                    continue
                # An empty container is a complete item; fall through.
            elif major in (2, 3):
                pos += arg  # string payload
            elif major == 7 and info in (25, 26, 27):
                pass  # the float payload was consumed as `arg` above

            _settle(pending)
            if not pending:
                return None
    except IndexError:
        # Truncated. The decoder owns that verdict (§4.7 well-formedness).
        return None


def _settle(pending: list[int | None]) -> None:
    """Account one complete item against the open containers, closing any that
    this item filled. Indefinite containers are left for their break."""
    while pending:
        owed = pending[-1]
        if owed is None:
            return
        pending[-1] = owed - 1
        if pending[-1]:
            return
        pending.pop()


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
    # ⭐ **K-10 — the well-formedness walk finishes FIRST.**
    #
    # This raised on the first canonical-form member, so a frame that was
    # non-canonical early and **not well-formed late** answered
    # `non_canonical_ecf` — *"re-encode canonically"* about bytes no decoder
    # may accept. ECF §9.2 / arch §1.2: *"a frame that is not well-formed
    # anywhere is `invalid_request`, **whatever non-canonical feature precedes
    # the fault**."* go relayed it as py-only (`-06-c` §1).
    #
    # So the walk collects complaints and continues; a `_MalformedError` from
    # anywhere still aborts it, and this function then returns ``None`` —
    # which is what hands the frame to `wellformedness_violation` and the
    # `invalid_request` code. The complaint is reported only when the whole
    # frame is well-formed.
    complaints: list[str] = []
    try:
        end = _scan(data, complaints)
    except (_MalformedError, IndexError, struct.error):
        return None
    if complaints:
        # The first member, because §4.11's content is that the remedy differs
        # per member and the caller acts on one at a time. The rest are
        # reachable by re-running after the first is fixed, which is the same
        # loop a compiler's error list produces.
        return complaints[0]
    if end != len(data):
        # Trailing bytes. Not a canonical-FORM member: the item itself may be
        # perfectly canonical and the frame merely has junk after it, which is
        # a framing fact. Left to the decoder and the length prefix.
        return None
    return None


def wellformedness_violation(data: bytes) -> str | None:
    """The RFC 8949 §3 rule ``data`` breaks, or ``None``.

    The companion to :func:`canonical_ecf_violation`, and the two partition
    ECF §9.2's two codes: not well-formed → `400 invalid_request`; well-formed
    and not ECF → `400 non_canonical_ecf`.

    .. rubric:: ⛔ Why this exists: `cbor2` is not a well-formedness oracle in
       EITHER direction

    This module's docstring said the walker is *"deliberately silent on
    well-formedness so `cbor2` stays the single authority"*. `0.8.3.24` found
    that `cbor2` refuses a **superset** of not-well-formed (invalid UTF-8 —
    P-6, fixed by re-adjudicating its verdict with the canonical walker). The
    post-`0.8.3.24` round found the other half: it also **accepts a value
    that is not well-formed**. A break (`0xff`) in a value position decodes
    to `cbor2`'s ``break_marker`` sentinel instead of raising, so a frame
    carrying one was *admitted*, dispatched, and refused `401
    authentication_failed` — an authentication verdict about bytes that are
    not CBOR (`entity-core-go`'s `preadmission_stray_break_...` row).

    So the authority is: `cbor2` for bytes it rejects (re-adjudicated by
    :func:`canonical_ecf_violation`), and **this walker for bytes it
    accepts**. Neither alone is the partition.

    .. rubric:: ⭐ The FIRST-DEFECT limit is closed (K-10)

    This said: *"`_scan` stops at the first thing it finds, so a frame that is
    both non-canonical (early) and not well-formed (late) is reported here as
    `None` and takes `non_canonical_ecf` … a scanner that could order them
    would have to parse indefinite-length containers and tag bodies this
    walker deliberately refuses to parse. Stated rather than hidden."*

    The statement was honest and the objection was real, and the answer is
    that **refusing to accept a construct and refusing to parse it are
    different things**. Indefinite-length containers and tags are well-formed
    CBOR; ECF's rule is that they may not appear, not that they cannot be
    read. `_scan` now records the member and walks through them, so the
    well-formedness fault behind one is found and wins — which is arch's §1.2
    and the code this peer was measured wrong on (go `-06-c` §1, py-only).

    ⚠ **A limit stated rather than hidden is still a limit**, and this one sat
    for two releases with a paragraph explaining why it was acceptable. The
    paragraph was the reason nobody re-opened it.
    """
    # K-10: the scan no longer stops at the first canonical-form member, so a
    # well-formedness fault **behind** one is now found. The
    # `except _NonCanonicalError` arm that used to return ``None`` here is
    # gone with it — in deferring mode nothing raises that class.
    try:
        end = _scan(data, [])
    except _MalformedError as exc:
        return str(exc)
    except (IndexError, struct.error) as exc:
        return f"truncated: {exc}"
    if end != len(data):
        # A length-prefixed frame carries exactly one item. Trailing bytes
        # mean the sender's framing and ours disagree about where this frame
        # ends, which no canonical-form remedy addresses. `canonical_ecf_
        # violation` leaves this case *"to the decoder and the length
        # prefix"*; measured, neither refuses it — `cbor2.loads` stops at the
        # first complete item and ignores the rest.
        return (
            f"{len(data) - end} trailing byte(s) after a complete item; a "
            "frame carries exactly one"
        )
    return None


class _NonCanonicalError(Exception):
    """A canonical-FORM violation — one of ECF §9.2's members. `400
    non_canonical_ecf`."""


class _MalformedError(Exception):
    """Not well-formed CBOR at all — truncation, a reserved header, a stray
    break. `400 invalid_request`, and ``cbor2`` is the authority, not this."""


def _scan(data: bytes, complaints: list[str] | None = None) -> int:
    """Validate the CBOR item at offset 0 iteratively. Returns its end offset.

    One explicit stack, because the nesting depth is chosen by whoever sent
    the bytes. Each frame is a container being filled:

    * ``kind``     — ``"A"`` array (``left`` values), ``"M"`` map (``left``
                     pairs), or ``"T"`` tag (one item)
    * ``left``     — values / pairs still owed, or ``None`` for an
                     **indefinite-length** container, which is closed by a
                     break byte rather than by a count
    * ``prev``     — the previous KEY's raw bytes, for the §1.3 ordering check
    * ``want_key`` — whether the next item in a map is a key or its value
    * ``start``    — where this container's own first byte is, needed because a
                     container can itself BE a map key and the ordering check
                     compares whole encoded keys

    .. rubric:: ``complaints`` — why the walk continues past a non-canonical
       member

    ``None`` (the default) keeps the fast behaviour: the first canonical-form
    member raises, because the caller only wants to know *whether* the frame
    is canonical.

    A **list** switches the walker into *finish the well-formedness check
    first* mode: each canonical-form member is appended and the parse
    **continues**, so a well-formedness fault found later still wins. That is
    arch's §1.2 / ECF §9.2, and K-10 is the row: *"a frame that is not
    well-formed anywhere is `invalid_request`, **whatever non-canonical
    feature precedes the fault**."*

    ⚠ **This is what `wellformedness_violation` used to state as a limit**
    (*"the scan reports the FIRST defect … a frame that is both non-canonical
    early and not well-formed late is reported as `None` and takes
    `non_canonical_ecf`"*). The objection recorded there was real — continuing
    means **parsing the indefinite-length containers and tag bodies this
    walker refuses to accept**. The answer is that refusing to *accept* them
    and refusing to *parse* them are different things: they are well-formed
    CBOR structures, so the walk can traverse them to look for the real
    well-formedness fault and still report them as non-canonical. go
    relayed the item as py-only (`-06-c` §1).
    """
    pos = 0
    stack: list[dict] = []
    while True:
        # An indefinite-length container is closed by a break byte, and the
        # break can only appear here — where the next item would start.
        if (
            stack
            and stack[-1]["left"] is None
            and pos < len(data)
            and data[pos] == 0xFF
        ):
            frame = stack.pop()
            if frame["kind"] == "M" and not frame["want_key"]:
                raise _MalformedError(
                    "indefinite-length map ended between a key and its value",
                )
            pos += 1
            start = frame["start"]
        else:
            start = pos
            pos, container = _read_one(data, pos, complaints)
            if container is not None:
                kind, count = container
                if count is None or count:
                    stack.append({
                        "kind": kind, "left": count, "prev": None,
                        "want_key": True, "start": start,
                    })
                    continue
                # An empty container is already a complete item spanning
                # (start, pos) — fall through to the unwind with no frame
                # pushed.

        # (start, pos) delimits one complete item. Hand it to the enclosing
        # container, completing containers as they fill.
        while stack:
            frame = stack[-1]
            if frame["kind"] == "M" and frame["want_key"]:
                key_bytes = data[start:pos]
                if frame["prev"] is not None and not _key_lt(frame["prev"], key_bytes):
                    _complain(complaints, "map keys not in canonical order")
                frame["prev"] = key_bytes
                frame["want_key"] = False
                break
            if frame["kind"] == "M":
                frame["want_key"] = True
            if frame["left"] is None:
                # Indefinite: this item fills no slot. The container stays
                # open until its break byte.
                break
            frame["left"] -= 1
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


def _complain(complaints: list[str] | None, message: str) -> None:
    """Record a canonical-form member, or raise when not deferring.

    One function so the two modes cannot drift: every canonical-form member in
    this module goes through it, and a member added later that raises
    `_NonCanonicalError` directly would be invisible in deferring mode — it
    would abort the walk and the well-formedness fault behind it would never
    be found.
    """
    if complaints is None:
        raise _NonCanonicalError(message)
    complaints.append(message)


def _read_one(
    data: bytes, pos: int, complaints: list[str] | None = None,
) -> tuple[int, tuple[str, int | None] | None]:
    """Read one item's header (and any payload bytes it owns).

    Returns ``(new_pos, container)``. ``container`` is ``None`` for a scalar —
    in which case ``new_pos`` is the item's end — or ``(kind, count)`` for an
    array / map / tag, in which case ``new_pos`` is where its first element
    begins and ``count`` is ``None`` for an indefinite-length container.
    """
    if pos >= len(data):
        raise _MalformedError("unexpected EOF")
    initial = data[pos]
    pos += 1
    major = initial >> 5
    info = initial & 0x1F

    # ⭐ **X-9 (proposal POST-0.8.3.24, C-18) — additional-information 31 is
    # TWO different facts depending on the major type, and this walker had
    # one branch for both.**
    #
    # RFC 8949 §3 gives AI 31 a meaning on majors 2, 3, 4 and 5 — the
    # indefinite-length encoding, which is well-formed CBOR and merely not
    # canonical. On majors **0, 1 and 6** it has no meaning at all: the bytes
    # are **not well-formed**, which is `invalid_request`, not
    # `non_canonical_ecf`. ECF §9.2's well-formedness line names them
    # explicitly under X-9.
    #
    # The single branch lived in `_read_arg`, which cannot see the major —
    # so every AI-31 head answered *"indefinite-length encoding forbidden in
    # ECF"*, i.e. *"re-encode canonically"* about bytes no decoder may accept.
    # Measured by `entity-core-go`'s `preadmission_ai31_major0_...` row
    # against this peer: `400 non_canonical_ecf`, want `400 invalid_request`.
    #
    # Ordered ahead of the tag arm below on purpose: `0xdf` is an AI-31 tag
    # head, and *not well-formed* is the earlier fact about it — the frame
    # never gets as far as being a tag that ECF forbids.
    if info == 31 and major in (0, 1, 6):
        raise _MalformedError(
            f"additional-information 31 on major type {major} is not "
            "well-formed CBOR (RFC 8949 §3; ENTITY-CBOR-ENCODING §9.2)",
        )

    # Major type 6 (tag) — forbidden in ECF at ANY position (§6.3). Since
    # 0.8.3.23 that explicitly includes the envelope, an entity wrapper, and a
    # tag wrapping the whole frame, not only a `data` field.
    if major == 6:
        _complain(
            complaints, "tag encountered (major type 6 forbidden in ECF)",
        )
        # Deferring: a tag is well-formed CBOR carrying exactly one item, so
        # the walk reads its argument (the tag number) and then treats the
        # tagged value as the tag's single element. Refusing to *accept* a tag
        # and refusing to *parse* one are different things, and only the first
        # is ECF's rule.
        _arg, pos = _read_arg(data, pos, info, complaints)
        return pos, ("T", 1)

    if major == 7:
        return _validate_primitive(data, pos, info, complaints), None

    if info == 31 and major in (2, 3):
        # Indefinite-length byte / text string. Non-canonical (recorded by
        # `_read_arg` below in the raising mode); in deferring mode the chunks
        # are walked so a truncation among them is still found.
        _complain(complaints, "indefinite-length encoding forbidden in ECF")
        return _scan_indefinite_string(data, pos, major, complaints), None

    arg, pos = _read_arg(data, pos, info, complaints)
    if arg is None:
        # Indefinite-length array / map (majors 4 and 5). `_read_arg` has
        # already recorded the member; the container is closed by a break
        # byte, which `_scan` watches for.
        return pos, ("A" if major == 4 else "M", None)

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
        # ⭐ **P-6 (0.8.3.24) — invalid UTF-8 is a NON-CANONICAL member, not a
        # well-formedness failure, and the distinction is the whole row.**
        #
        # §4.7: *"Bytes that are not RFC 8949 well-formed — truncated, a
        # reserved additional-information value (28–30), a two-byte simple
        # value below 32 — are `invalid_request`. Bytes that are well-formed
        # and not ECF are `non_canonical_ecf`: … **invalid UTF-8 in a text
        # string** …"* RFC 8949 §3 well-formedness is a question about *heads
        # and lengths*; UTF-8 validity is a §5.3.2 **validity** question, one
        # layer up. A text string with a bad continuation byte is perfectly
        # well-formed CBOR.
        #
        # ⛔ **This walker never looked at the bytes, so `cbor2` answered
        # instead — and `cbor2` raises.** That made the frame undecodable, so
        # the receive boundary took §4.11 arm (a1) and answered
        # `400 invalid_request`: go's `merge_p6_invalid_utf8_refused` red at
        # this seat, and rust's too. The remedy codes differ (*re-encode*
        # vs *your bytes are truncated*), so this is not cosmetic.
        try:
            data[pos:end].decode("utf-8")
        except UnicodeDecodeError as exc:
            _complain(
                complaints, f"invalid UTF-8 in a text string ({exc.reason})",
            )
        return end, None
    if major == 4:
        return pos, ("A", arg)
    if major == 5:
        return pos, ("M", arg)

    raise _MalformedError(f"unreachable major type {major}")


def _scan_indefinite_string(
    data: bytes, pos: int, major: int, complaints: list[str] | None,
) -> int:
    """Walk an indefinite-length byte / text string's chunks to its break.

    RFC 8949 §3: the chunks are definite-length strings of the **same** major
    type, and anything else — a nested indefinite string, a chunk of the other
    major, a missing break — is **not well-formed**. So this is the one place
    the walker has to parse a construct ECF forbids: the truncation it is
    looking for may be inside a chunk, and the only way to find it is to
    traverse them.

    Chunks cannot nest, so this is a flat loop rather than another stack.
    """
    while True:
        if pos >= len(data):
            raise _MalformedError(
                "indefinite-length string truncated before its break",
            )
        if data[pos] == 0xFF:
            return pos + 1
        initial = data[pos]
        chunk_major = initial >> 5
        chunk_info = initial & 0x1F
        if chunk_major != major:
            raise _MalformedError(
                f"indefinite-length string chunk has major type "
                f"{chunk_major}, expected {major} (RFC 8949 §3)",
            )
        if chunk_info == 31:
            raise _MalformedError(
                "indefinite-length string chunk is itself indefinite "
                "(RFC 8949 §3)",
            )
        length, pos = _read_arg(data, pos + 1, chunk_info, complaints)
        if length is None:  # pragma: no cover - chunk_info == 31 handled above
            raise _MalformedError("indefinite-length string chunk has no length")
        end = pos + length
        if end > len(data):
            raise _MalformedError("indefinite-length string chunk truncated")
        pos = end


def _read_arg(
    data: bytes, pos: int, info: int, complaints: list[str] | None = None,
) -> tuple[int | None, int]:
    """Read the unsigned argument; enforce minimal-length encoding.

    The minimization rule is identical whether the argument IS the integer
    value (majors 0 and 1) or a length (majors 2-5): the shortest form that
    fits is required. The old ``major_for_int_min`` parameter said so and then
    went unread by every branch, so it is gone.

    Returns ``(None, pos)`` for ``info == 31`` — an indefinite-length
    container, which has no argument. The caller decides what that means for
    its major type.
    """
    if info < 24:
        return info, pos
    if info == 24:
        if pos + 1 > len(data):
            raise _MalformedError("truncated 1-byte arg")
        val = data[pos]
        if val < 24:
            _complain(complaints, "non-minimal 1-byte arg")
        return val, pos + 1
    if info == 25:
        if pos + 2 > len(data):
            raise _MalformedError("truncated 2-byte arg")
        val = (data[pos] << 8) | data[pos + 1]
        if val < 256:
            _complain(complaints, "non-minimal 2-byte arg")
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
            _complain(complaints, "non-minimal 4-byte arg")
        return val, pos + 4
    if info == 27:
        if pos + 8 > len(data):
            raise _MalformedError("truncated 8-byte arg")
        val = 0
        for i in range(8):
            val = (val << 8) | data[pos + i]
        if val < (1 << 32):
            _complain(complaints, "non-minimal 8-byte arg")
        return val, pos + 8
    if info == 31:
        _complain(complaints, "indefinite-length encoding forbidden in ECF")
        return None, pos
    # 28, 29, 30 are reserved and not well-formed CBOR.
    raise _MalformedError(f"reserved additional-info value {info}")


def _validate_primitive(
    data: bytes, pos: int, info: int, complaints: list[str] | None = None,
) -> int:
    """Validate a major-type-7 item starting after the initial byte."""
    if info < 20:
        _complain(complaints, f"simple value {info} not allowed in ECF")
        return pos
    if info == 20:  # false
        return pos
    if info == 21:  # true
        return pos
    if info == 22:  # null
        return pos
    if info == 23:
        _complain(complaints, "undefined (0xf7) not allowed in ECF")
        return pos
    if info == 24:
        # one-byte simple value
        if pos >= len(data):
            raise _MalformedError("truncated simple value")
        val = data[pos]
        if val < 32:
            # ⭐ **P-6 (0.8.3.24) — this is NOT WELL-FORMED, so it is
            # `invalid_request`, not `non_canonical_ecf`.** §4.7 names it among
            # the three well-formedness members: *"truncated …, a reserved
            # additional-information value (28–30), **a two-byte simple value
            # below 32**"*. RFC 8949 §3 forbids the two-byte encoding of a
            # value that has a one-byte form, at the well-formedness layer
            # rather than the canonical-form one.
            #
            # It was `_NonCanonicalError` here, i.e. *"re-encode canonically"*
            # about bytes no decoder may accept at all.
            raise _MalformedError(
                f"two-byte simple value {val} is below 32 and is not "
                "well-formed CBOR (RFC 8949 §3)",
            )
        # Simple values 32..255 are unassigned: well-formed, and not ECF.
        _complain(
            complaints, f"unassigned simple value {val} not allowed in ECF",
        )
        return pos + 1
    if info == 25:
        # f16 — already the shortest form, so nothing to minimize, but the NaN
        # PAYLOAD still has one canonical spelling.
        if pos + 2 > len(data):
            raise _MalformedError("truncated f16")
        # §4.7 lists *"a non-canonical NaN"* as a member of the class
        # (0.8.3.24). An f16 NaN is any value with exponent all-ones and a
        # non-zero mantissa — `0x7e00` is the canonical one, and `0x7e01`,
        # `0xfe00` and the rest are the same NaN spelled differently.
        #
        # ⚠ The module docstring already claimed this (*"with the canonical
        # f16 NaN being 0x7e00"*) and no code checked it. A documented rule
        # with no enforcement point is the standing shape; here the enforcement
        # point was one branch away the whole time, and f32/f64 NaNs were
        # already refused by minimization (both fit f16), so only the f16
        # spelling slipped through.
        raw = data[pos : pos + 2]
        if raw[0] & 0x7C == 0x7C and (raw[0] & 0x03 or raw[1]):
            if raw != b"\x7e\x00":
                _complain(
                    complaints,
                    f"non-canonical f16 NaN {raw.hex()} (canonical is 7e00)",
                )
        return pos + 2
    if info == 26:
        # f32 — must NOT be representable as a shorter f16
        if pos + 4 > len(data):
            raise _MalformedError("truncated f32")
        (val,) = struct.unpack(">f", data[pos : pos + 4])
        if _float_fits_f16(val):
            _complain(
                complaints, "f32 value MUST be encoded as f16 (minimization)",
            )
        return pos + 4
    if info == 27:
        # f64 — must NOT be representable as a shorter f32 or f16
        if pos + 8 > len(data):
            raise _MalformedError("truncated f64")
        (val,) = struct.unpack(">d", data[pos : pos + 8])
        if _float_fits_f32(val):
            _complain(
                complaints, "f64 value MUST be encoded as f32 or smaller",
            )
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
