"""Length-prefixed TCP framing.

The Entity Core Protocol uses length-prefixed frames over TCP:
  [4 bytes: length (big-endian)] [length bytes: CBOR payload]

Maximum message size is configurable but defaults to 16 MB.
"""

from __future__ import annotations

import asyncio
import logging
import struct
from typing import Any

from entity_core.conformance.strict import (
    canonical_ecf_violation,
    nesting_depth_violation,
    wellformedness_violation,
)
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.request_name import (
    closed_wrapper_violation,
    request_name,
)
from entity_core.utils.ecf import (
    Hash,
    UnsupportedContentHashFormatError,
    compute_ecf_hash,
    contains_cbor_tag,
    ecf_decode,
    ecf_encode,
    get_hash_algorithm,
    hash_equals,
    hash_to_display,
    normalize_hash,
    validate_hash,
    validate_supported_content_hash_format,
)

#: Local alias, matching `envelope.py`'s — the two files hold the two halves of
#: §1.8 item 1 and reading the same name in both is the point.
_normalize_hash = normalize_hash

# Maximum message size (16 MB default)
MAX_MESSAGE_SIZE = 16 * 1024 * 1024

#: How much of a refused oversize body is held at once while it is skipped.
#: The skip is what keeps the stream synchronized; this is what keeps it from
#: being the buffering §4.10(a) refuses.
OVERSIZE_SKIP_CHUNK = 64 * 1024

logger = logging.getLogger(__name__)


class FramingError(Exception):
    """Error during message framing/deframing.

    .. rubric:: A pre-admission refusal carries its own code AND its own
       stream disposition (§4.11, 0.8.2.25)

    §4.11 makes the coded frame an obligation of the **class** and the code an
    obligation of the **cause**, so this exception carries the pair rather
    than letting the serve loop re-derive it from the message text. Three
    causes reach this boundary and the corpus gives them three answers:

    * **oversize** (§4.10(a)) → **413** ``payload_too_large``
    * **un-parseable CBOR** (§4.7, §4.11) → **400** ``invalid_request``
    * **a truncated payload** (§4.7, §4.11) → **400** ``invalid_request``

    .. rubric:: ``stream_synchronized`` — the axis §4.11 does not name, and
       the one that decides whether arm (f) is satisfiable

    §4.11 says *"whether the peer closes the connection afterwards is its own
    choice"*, and §9's ``CORE-PREADMISSION-REFUSAL-1`` arm **(f)** requires
    that a pre-admission refusal on a **multiplexed** connection not cost an
    admitted in-flight request its response (§4.9(c)). Those two can only both
    hold where the refusal leaves the stream **synchronized** — i.e. where a
    whole length-prefixed frame was consumed and the next read starts on a
    frame boundary:

    * **un-parseable CBOR with a complete payload** — the frame was consumed
      whole, so the next boundary is known. The connection CAN survive, and
      arm (f) says it must. ``stream_synchronized = True``.
    * **a truncated payload** — the sender promised ``length`` bytes and sent
      fewer. There is no way to find the next boundary, so a peer that kept
      reading would interpret the *next* frame's bytes as the tail of this
      one. The close is forced, not chosen. ``stream_synchronized = False``.
    * **oversize** — detected at the length prefix, with the body still in
      the stream: ``stream_synchronized = False`` when raised. But the length
      is known, so the serving loop answers and then **skips** the body
      (:func:`skip_frame_body`: read and discarded in bounded chunks, never
      assembled), which puts it back on a frame boundary, and arm (f) binds it
      (SUITE `CORE-PREADMISSION-REFUSAL-1` (f) names (c) oversize among the
      members consumed whole). Before establishment the session ends with no
      byte (§4.2), so nothing is skipped.

    **This is routed (SA-PY-62).** §4.11 presents the class as uniform on the
    close and then asks arm (f) of the one arm — *"(a) a truncated /
    un-parseable CBOR frame"* — that spans both dispositions. The truncated
    half of arm (a) cannot satisfy arm (f) at any conformant peer.
    """

    #: HTTP-style status for the coded frame this refusal owes.
    status: int = 400
    #: §3.3 ``code`` naming the cause, so the caller's remedy is selectable.
    code: str = "invalid_request"
    #: Whether the next read starts on a frame boundary. See the rubric.
    stream_synchronized: bool = True
    #: Set by :func:`recv_envelope`: the refused frame is an `authenticate`
    #: (G1). Before establishment no other refused frame is answered.
    names_authenticate: bool = False

    def __init__(
        self,
        message: str,
        *,
        request_id: str | None = None,
        root_type: str | None = None,
    ) -> None:
        """``request_id`` — §5.2a's correlation, on the **base** class.

        ⭐ **``root_type`` is here for the same reason, and the reason is
        this docstring's own lesson.** §3.3 / §6.5: *"a frame whose root
        type is `system/protocol/execute/response` and that fails any arm
        above is **DISCARDED and counted, never answered**."* The serve loop
        cannot apply that without knowing what the root claimed to be, and
        it cannot re-read the payload — the frame is the one that failed.
        So the boundary carries the type out with the refusal.

        ⚠ **On the BASE class, deliberately**, because the paragraph below
        records what per-subclass kwargs cost last time: a new cause
        silently answered with an empty id. A new cause that silently
        answered with no `root_type` would **answer a response frame**,
        which is the one disposition §3.3 forbids.

        ⚠ **It was on two subclasses and belonged here.** §5.2a asks a
        decode-boundary refusal to correlate *"where the id is available"*, and
        which causes can reach an id has changed three times: at 0.8.2.24 only
        the hash arm could, at 0.8.3.23 the non-canonical arm could, and under
        carried-request DRAFT 6 **every** arm carries it — because withdrawing
        the id-only match made the id a diagnostic that nothing depends on, and
        the one thing an honest sender has left once the `request` name is
        withheld. A per-subclass kwarg meant a new cause silently answered with
        an empty id, which is §4.11's *"a drop blocks the caller"* wearing the
        costume of a coded refusal.
        """
        super().__init__(message)
        self.request_id = request_id
        self.root_type = root_type


class PayloadTooLargeError(FramingError):
    """The declared frame length exceeds the configured maximum (§4.10(a)).

    **413** ``payload_too_large``, raised at the length prefix with
    ``declared_length`` body bytes still unread, so the stream is not
    synchronized **when raised**. A reader that can afford it resynchronizes
    with :func:`skip_frame_body` after answering.

    ⛔ **Every kernel closed here** (go `-09-b` G-09b-2,
    `session_layer.core_preadmission_multiplex_inflight_survives` (c):
    *"connection reset by peer"*). The reasoning was that draining the body is
    the read §4.10(a) refuses. It is not: §4.10(a) refuses *buffering or
    decoding* it, and a skip does neither. §4.11 then forbids the close while
    an admitted request is in flight.

    *(0.8.2.25 — §4.10(a)'s emission was `SHOULD` + `MAY close` and is now a
    `[MUST]` governed by §4.11. This peer previously answered this arm with
    `400 invalid_request`, because the oversize check raised a bare
    ``FramingError`` and the serve loop had one code for every one of them.)*
    """

    status = 413
    code = "payload_too_large"
    stream_synchronized = False

    def __init__(self, message: str, *, declared_length: int) -> None:
        super().__init__(message)
        #: The body bytes the prefix declared, all still unread.
        self.declared_length = declared_length


class FrameTruncatedError(FramingError):
    """The sender declared ``length`` bytes and the stream ended early.

    **400** ``invalid_request`` (§4.7, §4.11), and the close is forced — see
    :class:`FramingError`'s ``stream_synchronized`` rubric.

    .. rubric:: This is NOT an ordinary disconnect, and conflating the two is
       how the coded frame went missing

    Both a truncated frame and a peer hanging up cleanly surface as
    ``asyncio.IncompleteReadError`` from ``readexactly``. They are different
    events with opposite obligations:

    * **nothing consumed at a frame boundary** — the peer closed between
      frames. No frame was ever offered, so there is nothing to refuse and
      §4.11 does not reach it. Silence is correct.
    * **a length prefix consumed, then a short payload** — the peer offered a
      frame and the frame is malformed. That is arm (a), and it owes
      ``400 invalid_request``.

    The serve loop caught ``IncompleteReadError`` first and logged *"peer hung
    up cleanly"* for both, so every truncated frame was answered with a **bare
    close** — the failure §4.11 names as indistinguishable from a network
    fault. Raising a distinct type is what lets the loop tell them apart.
    """

    status = 400
    code = "invalid_request"
    stream_synchronized = False


class FrameTooDeepError(FramingError):
    """The received frame nests past the declared bound (§4.10(d), 0.8.3.24).

    **400** ``invalid_request``: *"the frame may be well-formed, but the
    responder cannot act on it as a request"* (§4.7). §4.11 arm **(3a)**
    governs its emission and adds the observable that makes the arm testable —
    *"and a following request on the same peer succeeds"* — so the stream stays
    synchronized and the close is not forced.

    ``request_id`` is deliberately **absent**. §4.10(d): *"A `request_id` the
    walk could reach only by passing the bound is not available, so the refusal
    is then the best-effort uncorrelated frame."* Reaching for the id here
    would mean performing the walk the bound exists to refuse, which is the
    whole defect wearing the costume of good manners.
    """

    status = 400
    code = "invalid_request"
    stream_synchronized = True


class ClosedWrapperError(FramingError):
    """The frame's own wrapper is not §3.1's shape (DRAFT 7 §12d, F121).

    **400** ``invalid_request``, **no name**, stream synchronized — the payload
    was consumed whole, so §4.11 arm (f) binds and the close is a choice.

    .. rubric:: Why this is its own class and not a `FramingError` with a message

    Every refusal at this boundary has to answer *"does it name the envelope"*,
    and this member's answer is **never** — a wrapper that is not the shape §3.1
    fixes is a frame this peer did not establish, and DRAFT 6 §1 is explicit:
    *"short of that, the response carries no `request`."* Carrying the name here
    would be F120 with the attack moved one layer out: the extra key is covered
    by no hash, so anyone on the path can add one to an honest envelope and
    collect a refusal under the honest envelope's name.

    ⚠ **The code is `invalid_request` and not `non_canonical_ecf`**, and the
    distinction is the one 0.8.2.24 already ruled for the mis-keyed entry: these
    bytes are **perfectly canonical ECF**. What is wrong is not the encoding but
    the shape, so *"re-encode"* is the wrong remedy to hand a caller. arch names
    the code at §12d.
    """

    status = 400
    code = "invalid_request"
    stream_synchronized = True


class UnsupportedHashFormatError(FramingError):
    """A `content_hash` or `included` key names a format this peer does not run.

    **400** ``unsupported_content_hash_format`` (§4.7 row 4; DRAFT 7 §3), **no
    name**, stream synchronized.

    .. rubric:: ⛔ This was answering `hash_mismatch`, which is a different claim

    :func:`validate_entity_hash` wraps every ``ValueError`` from
    :func:`entity_core.utils.ecf.validate_hash` — including
    ``UnsupportedContentHashFormatError`` — into a ``HashValidationError``, and
    the serve loop maps that class flat to ``hash_mismatch``. So a frame whose
    hashes were *honest and in a format we do not run* was told its hash binding
    was false. §4.7 has had the split since row 4 existed and
    :func:`validate_carried_content_hash` already implements it exactly — for
    ``put``. **The rule was not un-implemented, it was unreached at this
    boundary**, which is the fourth or fifth instance of that class in this file
    alone.

    The caller-visible cost is the remedy each code selects: ``hash_mismatch``
    says *your bytes do not match your hash* to a peer whose bytes match
    perfectly, and ``unsupported_content_hash_format`` says *this peer cannot
    speak your format*, which is the only one of the two it can act on.
    """

    status = 400
    code = "unsupported_content_hash_format"
    stream_synchronized = True


class MalformedFrameError(FramingError):
    """`cbor2` accepted the frame and RFC 8949 §3 does not (X-9, C-18).

    **400** ``invalid_request``, correlated, stream synchronized — the
    payload was consumed whole, so the next read starts on a frame boundary.

    .. rubric:: The member that needed a class of its own

    Every other `FramingError` here means *the decoder refused these bytes*.
    This one means the opposite: the decoder **accepted** bytes that are not
    well-formed CBOR, so no amount of care in `classify_undecodable_frame`
    could ever reach it — that function only runs on a decode failure.

    One input is known and it is go's `C-18` row: a break (`0xff`) in a value
    position, which `cbor2` decodes to its ``break_marker`` sentinel. The
    frame was admitted, dispatched, and refused `401 authentication_failed`.
    A second is a frame with trailing bytes after a complete item, which
    `cbor2.loads` ignores.

    ⚠ **Correlated, unlike the generic framing arm.** The complete EXECUTE
    root precedes the malformation, so §4.11's *"where the id is available"*
    is satisfied — and an uncorrelated refusal of a frame whose id was
    sitting in the bytes is received by the sender as a timeout, which §4.11
    counts as a drop. That failure was measured once already while landing
    `0.8.3.23`; it does not need measuring twice.
    """

    status = 400
    code = "invalid_request"
    stream_synchronized = True


class NonCanonicalEcfError(FramingError):
    """The frame DECODED and is not canonical ECF — anywhere in the frame.

    **400** ``non_canonical_ecf`` (``ENTITY-CBOR-ENCODING`` §9.2, §5.4;
    ``ENTITY-CORE-PROTOCOL`` §1.11, §4.11), and the close is a **choice**: the
    length prefix completed and the payload was consumed whole, so the next
    read starts on a frame boundary and §9 arm (f) binds this member.
    ``stream_synchronized = True``.

    .. rubric:: 0.8.3.23 widened this class TWICE, and both widenings were
       already required

    * **By position.** It was *"a tag in a data-field position"*. §4.11 now
      says a CBOR major-type-6 item **anywhere in the frame** — within `data`
      at any depth, **or in the envelope, or in an entity wrapper, or wrapping
      the whole frame**. py already drove the wide reading inside `data` and
      routed the narrow wording as `SA-PY-66`; what it did *not* cover was a
      tag outside every `data` field, which decoded and was admitted.
    * **By member.** The code was never the tag rule's alone. §1.11 and ECF
      §9.2 have required refusing **every** non-canonical encoding since
      **0.8.2.27** — non-minimal integers, indefinite lengths, keys out of
      §1.3 order, non-shortest floats, `undefined`. ⛔ arch's
      `ROUTING-2026-09-16-h` told this cohort those members were *"optional
      new work"* and that existing behaviour was *"conformant and
      unchanged"*; **both halves were wrong**, corrected in arch's
      `2026-10-02-a` §3.1. A decoder running only a tag check admits all of
      them.

    Together those make the enforcement point the **raw frame bytes at the
    receive boundary**, which is where `admit_decoded_frame` now runs
    `conformance.strict.canonical_ecf_violation`.

    .. rubric:: 0.8.2.26 ``DR-3`` — this is not the framing arm, and the
       partition is the whole ruling

    Before `.26` §4.11's framing row read *"un-parseable, truncated or
    **non-canonical** CBOR"*, and a tag satisfied that row and §5.4's MUST
    simultaneously and incompatibly. `.26` removes the word and partitions
    the input::

        bytes that do NOT decode at all   -> 400 invalid_request   (framing)
        bytes that DO decode, with a tag  -> 400 non_canonical_ecf (§5.4)

    **The code selects the caller's remedy.** *"Re-encode without the tag"*
    is precisely the fix here, and it is not *"your bytes are truncated"* —
    which is the same argument 0.8.2.24 used, in the opposite direction, to
    refuse ``non_canonical_ecf`` on the truncated arm. Both halves of that
    argument are now live in this class.

    .. rubric:: ⛔ The measured pre-state, because it is the finding

    This peer had **no receive-path tag check at all**. ``ecf_decode``
    deliberately preserves tags as ``CBORTag`` (byte fidelity, §1.8), the
    envelope decoded, the root was a map, and the request was **admitted** —
    a tagged EXECUTE and its untagged twin answered *identically*. The code
    ``non_canonical_ecf`` had **zero emission sites** in the tree.

    And the rule was not un-implemented, it was **unreached**:
    :func:`entity_core.conformance.is_canonical_ecf` has carried an explicit
    *"tag encountered (major type 6 forbidden in ECF)"* arm since the initial
    release, with its only call site in the conformance *emitter*. A
    validator with no consumer on the path the rule governs — §2.4
    ``exclude``, the ``peers`` dimension and the resolver ceiling, a fourth
    time.
    """

    status = 400
    code = "non_canonical_ecf"
    stream_synchronized = True

    def __init__(
        self,
        message: str,
        *,
        request_id: str | None = None,
    ) -> None:
        """``request_id`` — the correlation §5.2a asks for, and this member HAS one.

        §5.2a: *"A peer that refuses at the decode boundary MUST emit the coded
        response correlated by ``request_id`` where the id is available, and
        otherwise MUST make a best-effort coded frame before closing."*

        ⛔ **Every other `FramingError` answers with an empty id, and that was
        right until 0.8.3.23 made this member reachable on a frame that
        DECODED.** An undecodable or truncated frame has no readable id — there
        is nothing to correlate by. A non-canonical one is the opposite case:
        the envelope parsed, the root is an EXECUTE, and its `request_id` is
        sitting there. Answering it with an empty id leaves the caller blocked
        to its own §6.11(c) deadline on a response that was actually sent,
        which is §4.11's *"a drop blocks the caller"* failure wearing the
        costume of a coded refusal.

        Measured while landing `.23`: the whole-frame check fired on
        `test_merge_byte_fidelity_and_nul_path_1_8` and the caller did not see
        a `400` — it saw a **`TimeoutError`**, with the peer logging
        *"unmatched EXECUTE_RESPONSE request_id=''"*. The refusal was correct
        and unreceivable.

        ``None`` keeps the best-effort arm for a caller that cannot reach an
        id — a non-canonical frame whose root is not a map, for instance.

        ⛔ **It carries NO `request`, and DRAFT 6 withdrew the reading that said
        it should.** F117 named any root the responder could hash; DRAFT 6 §1
        issues the name only to an envelope that **established**, and *"canonical
        over the whole frame"* is the first of its three conditions — which is
        exactly what this member failed. Naming it would hand anyone on the path
        a refusal under an honest envelope's name (F120).
        """
        super().__init__(message)
        self.request_id = request_id


class HashValidationError(Exception):
    """Entity content_hash doesn't match computed hash.

    .. rubric:: ``request_id`` — the correlation N4 asks for (0.8.2.24)

    §5.2a: *"A peer that refuses at the decode boundary MUST emit the coded
    response correlated by ``request_id`` where the id is available, and
    otherwise MUST make a best-effort coded frame before closing."*

    The id is available **exactly when the root decoded and only an included
    entry is bad** — which is the shape of the §1.8 forgery this row exists
    for: the root is a valid EXECUTE and the attacker has mis-stamped an
    entity in ``included``. So the receive path records the id on the way past
    rather than making the serve loop re-parse a payload it has just been told
    not to trust.

    ``None`` means *no reliable id* (the root itself failed, or carried none),
    and the caller emits the best-effort frame with an empty id.

    .. rubric:: ⛔ ``stream_synchronized`` — THIS CLASS HAD NONE, AND §4.11 ARM
       (f) WAS FAILING ON ARM (d)

    `FramingError` has carried the ``(status, code, stream_synchronized)`` triple
    since 0.8.2.25, under the rule stated there: *"the frame obligation belongs
    to the class; the code belongs to the cause"*, and the pair travels on the
    exception *"so a fourth cause added to `recv_envelope` cannot inherit a third
    cause's remedy by falling through to an `else`."* **This class is not a
    `FramingError` and was never given the triple**, so the serve loop's
    ``getattr(e, "stream_synchronized", False)`` read **False** and closed the
    connection after emitting the coded frame.

    §9's ``CORE-PREADMISSION-REFUSAL-1`` arm **(f)** binds *"(a1), (b), (c), (d),
    (e)"* — and **(d) is the mis-keyed `included` entry**. The frame decoded, so
    the length prefix completed and the payload was consumed whole: the next read
    starts on a frame boundary and the connection can, and must, survive. A peer
    that emits the frame and closes fails (f), *"which is why the arm exists
    separately from (a)."*

    ⚠ **Pre-existing, and only a pipelined cross-impl probe could see it.** A
    hash-binding refusal has always taken this path; what changed is reach —
    mechanism (a) (`SA-PY-95`) made every mis-keyed `included` key a member, so
    the class went from *"an entity whose own bytes do not hash to its own
    claimed hash"* to *"anything mis-filed in the map"*. This seat's own arm-(f)
    row drove the **undecodable** cause only — one cause of five, and the one
    that happens to be a `FramingError` — so a green suite said nothing about
    the other four. go's `session_...names_only_an_established_envelope`
    pipelines frames behind the refusal and is the first instrument in this
    cohort that could fail it.
    """

    #: Set by :func:`recv_envelope`, as on :class:`FramingError` (G1).
    names_authenticate: bool = False

    #: Arm (d)'s coded answer, pinned in the imperative at 0.8.2.24 and the same
    #: code+condition `EXTENSION-CONTENT` §6.3 and `EXTENSION-TREE` Appendix A
    #: define. Declared here so the triple lives on the exception for this cause
    #: too, rather than only in the serve loop's `isinstance` branch.
    status: int = 400
    code: str = "hash_mismatch"
    #: The frame DECODED. See the rubric — this was absent and defaulted to
    #: closing.
    stream_synchronized: bool = True

    def __init__(
        self,
        message: str,
        *,
        request_id: str | None = None,
        root_type: str | None = None,
    ) -> None:
        super().__init__(message)
        self.request_id = request_id
        #: The refused frame's root `type`, so the serve loop can apply
        #: §3.3's *"a response that fails the boundary is discarded and
        #: counted, never answered"* without re-reading a payload it has
        #: just been told not to trust. See `FramingError.__init__`.
        self.root_type = root_type


def _format_value_for_debug(value: Any, max_bytes: int = 64) -> str:
    """Format a value for debug logging, truncating large bytes."""
    if isinstance(value, bytes):
        if len(value) <= max_bytes:
            return f"bytes({len(value)}): {value.hex()}"
        return f"bytes({len(value)}): {value[:max_bytes].hex()}..."
    elif isinstance(value, dict):
        return "{" + ", ".join(f"{k}: {_format_value_for_debug(v)}" for k, v in sorted(value.items())) + "}"
    elif isinstance(value, list):
        if len(value) <= 3:
            return "[" + ", ".join(_format_value_for_debug(v) for v in value) + "]"
        return f"[{len(value)} items]"
    elif isinstance(value, str):
        if len(value) <= 100:
            return repr(value)
        return repr(value[:100]) + "..."
    else:
        return repr(value)


def validate_entity_structure(value: Any) -> str | None:
    """Return why ``value`` does not decode as an entity, or ``None``.

    The *structural* half of receipt validation, and the half that MUST run
    **before** :func:`validate_entity_hash` — EXTENSION-TREE Appendix A (v4.4)
    splits a bad submission into two 400 rows and the split is only
    expressible if structure is decided first:

    * *does not decode* → ``invalid_request`` (§3.3's generic 400 default);
    * *decodes, but the claimed hash is not its hash* → ``hash_mismatch``.

    A malformed entity that also carries a hash satisfies both descriptions,
    so an implementation that validates the hash first answers
    ``hash_mismatch`` for a submission whose real defect is its shape.
    Both siblings order it structure-first for exactly this reason
    (`entity-core-go` ``core/tree/handler.go`` decode-then-``Validate``,
    `entity-core-rust` ``core/tree/src/lib.rs`` ``decode_entity_from_cbor``
    then ``entity.validate``).

    Python is the seat that needs this stated as a function. Go and Rust
    decode into a typed ``Entity``, so *"does not decode"* is a language
    event they get for free; ``cbor2`` hands back a native mapping, so every
    shape below reaches the handler intact and fails later — as a
    ``TypeError``/``KeyError`` on the far side of the hash check, i.e. as a
    client-triggerable ``500``.

    **Ruled at 0.8.2.11 / EXTENSION-TREE v4.5, and the predicate we routed as
    SA-PY-41 was the answer.** The corpus did not need a new sentence: §3.9
    types ``put-request.entity`` as ``core/entity``, and
    ``ENTITY-NATIVE-TYPE-SYSTEM`` §8.1 declares that type with three fields and
    no ``optional`` marker on any of them — so *"does not decode"* means *"is
    not a `core/entity`"*. Six homes carried the strong form; §2.8 — the only
    table in the corpus describing what is **on the wire** at a ``core/entity``
    slot, i.e. exactly this surface — carried ``content_hash?`` and was
    corrected in the same fold.

    ==============================  ======  ======  ==============================
    Shape                            go      rust    Refused here
    ==============================  ======  ======  ==============================
    not a map                        yes     yes     yes
    ``type`` absent                  yes     yes     yes
    ``type`` not a text string       yes     yes     yes
    ``data`` absent                  yes     yes     yes
    ``type`` empty string            yes     no      **yes** — ruled 0.8.2.11 §6.3
    ``data`` null / non-map          no      no      no
    ==============================  ======  ======  ==============================

    The empty-``type`` row was routed as SA-PY-41 row 7 rather than settled
    locally, and the ruling went go's way: §6.3 step 1 says **non-empty**
    text-string ``type``, derived from §2.7 (*"the name is the interop
    contract"*) plus 0.8.2.4's precedent that a present-but-empty ``protocols``
    is *"a malformed request"*. An empty interop contract is not a contract.

    ``data: null`` stays **accepted** — §6.3 step 1 says *any CBOR value*, and
    names null as a legal payload outright, because ``primitive/any`` is
    unconstrained. This function refuses a *missing* ``data``, never an empty
    one, and a seat that "tightens" it to falsiness partitions the cohort in
    the direction nothing measures.

    **``content_hash`` is not checked here** — see
    :func:`validate_carried_content_hash`. The two clauses are §6.3 step 1's
    two halves and both emit ``invalid_request`` at ``put``, but they are
    separate functions because the *shape* half also guards
    ``system/tree:merge``'s ``source_envelope`` members, which are ingested by
    a path the admission ladder does not govern. Folding the hash clause in
    here would have extended a ruled ``put`` rule to an unruled surface by
    accident of code reuse.

    Args:
        value: The candidate entity, as decoded off the wire.

    Returns:
        A human-readable reason, or ``None`` when the shape decodes.
    """
    if not isinstance(value, dict):
        return f"entity must be a map, got {type(value).__name__}"
    if "type" not in value:
        return "entity is missing 'type'"
    if not isinstance(value["type"], str):
        return (
            "entity 'type' must be a text string, got "
            f"{type(value['type']).__name__}"
        )
    if value["type"] == "":
        return "entity 'type' is empty"
    if "data" not in value:
        return "entity is missing 'data'"
    return None


def validate_carried_content_hash(entity: dict[str, Any]) -> tuple[str, str] | None:
    """§6.3 step 1's ``content_hash`` clause. Returns ``(code, reason)`` or ``None``.

    ``put`` is a **receipt** path (0.8.2.11 §6.3, §1.8 item 1): the submitter
    authors the entity, the peer validates what it received, and a peer
    **MUST NOT** author a submitted entity's ``content_hash`` on the
    submitter's behalf. The authoring step exists and belongs to the SDK —
    ``SDK-OPERATIONS`` §3.2's ``put(path, type, data) → hash`` cannot return a
    hash it did not compute.

    Two codes come out of this one clause, and the split is
    ``ENTITY-CORE-PROTOCOL`` §4.7 row 5 restated on EXTENSION-TREE Appendix A
    v4.5:

    * **absent, null, not a bstr, or mis-sized for its format code** — the
      value never was a ``system/hash``, so the entity is not a
      ``core/entity``: ``400 invalid_request`` (row 1).
    * **well-formed but naming a format code this peer does not support** —
      the value *is* a structurally valid hash and the peer simply cannot
      verify it: ``400 unsupported_content_hash_format`` (row 4). Not row 1,
      and the distinction is caller-actionable: row 1 says *fix your request*,
      row 4 says *this peer cannot speak your format*.

    The order below is :func:`entity_core.utils.ecf.validate_hash`'s own —
    format code first, then digest length — which is the only order that has an
    answer, since the expected length is a function of the format code.

    Args:
        entity: A value that has already passed :func:`validate_entity_structure`.

    Returns:
        ``(code, reason)`` for a refusal, or ``None`` when the carried hash is
        well-formed and verifiable here.
    """
    if entity.get("content_hash") is None:
        return (
            "invalid_request",
            "entity is missing 'content_hash' — `put` is a receipt path and "
            "the peer does not author one (0.8.2.11 §6.3; the SDK's "
            "construction step is SDK-OPERATIONS §3.2)",
        )
    claimed = entity["content_hash"]
    if not isinstance(claimed, bytes):
        return (
            "invalid_request",
            f"entity 'content_hash' must be a byte string, got {type(claimed).__name__}",
        )
    try:
        validate_hash(claimed)
    except UnsupportedContentHashFormatError as exc:
        return ("unsupported_content_hash_format", str(exc))
    except ValueError as exc:
        return ("invalid_request", f"entity 'content_hash' is not a hash: {exc}")
    return None


def validate_entity_hash(entity: dict[str, Any]) -> Hash:
    """Validate that an entity's content_hash matches its content.

    Per spec section 1.3.1, implementations MUST:
    1. Compute the hash of the received {type, data}
    2. Compare against the claimed content_hash
    3. Reject the entity if they don't match

    Args:
        entity: The entity dict with type, data, and content_hash.

    Returns:
        The validated hash (bytes).

    This is **step 2** of ``put``'s admission ladder (0.8.2.11 §6.3) and it
    presupposes step 1: a caller that has an ``invalid_request`` row to answer
    runs :func:`validate_entity_structure` and
    :func:`validate_carried_content_hash` first, and only then arrives here
    with a value it knows is an entity carrying a parseable hash. The
    absent/unparseable arms below stay as a guard for the receipt sites that
    have no such ladder (``http_server``, ``http_client``), where a bad hash is
    a rejection and not a distinct wire row.

    Raises:
        HashValidationError: If content_hash doesn't match, is missing, or does
            not parse as a hash.
    """
    content_hash = entity.get("content_hash")
    if not content_hash:
        raise HashValidationError("Entity missing content_hash")

    try:
        if not isinstance(content_hash, bytes):
            raise HashValidationError(
                f"Invalid content_hash type: {type(content_hash)}"
            )
        validate_hash(content_hash)
        claimed = content_hash
    except ValueError as e:
        raise HashValidationError(f"Invalid hash format: {e}")

    # Compute hash from {type, data} only using ECF (CBOR canonical form).
    # V7 v7.69 §4.5a — recompute under the format the entity was authored
    # under (the self-describing leading byte of the claimed hash), NOT the
    # process-global default. A peer receiving a SHA-384-authored entity on a
    # connection whose active format is anything must still validate it; the
    # content_hash is self-describing, so validation reads its format code.
    hashable = {"type": entity.get("type"), "data": entity.get("data")}
    computed = compute_ecf_hash(hashable, get_hash_algorithm(claimed))

    # Compare hashes (V4: simple bytes comparison)
    if not hash_equals(claimed, computed):
        entity_type = entity.get("type", "unknown")
        entity_data = entity.get("data", {})

        # Log detailed debug info
        logger.error(
            "Hash mismatch for entity type=%s\n"
            "  Claimed: %s\n"
            "  Computed: %s\n"
            "  Data fields: %s\n"
            "  Data field types: %s",
            entity_type,
            hash_to_display(claimed),
            hash_to_display(computed),
            list(entity_data.keys()) if isinstance(entity_data, dict) else type(entity_data),
            {k: type(v).__name__ for k, v in entity_data.items()} if isinstance(entity_data, dict) else "N/A",
        )

        # Log each field value for debugging
        if isinstance(entity_data, dict):
            for key, value in sorted(entity_data.items()):
                logger.debug("  Field %s: %s", key, _format_value_for_debug(value))

        # Log the ECF bytes for comparison
        ecf_bytes = ecf_encode(hashable)
        logger.debug("  ECF bytes (%d): %s", len(ecf_bytes), ecf_bytes.hex())

        raise HashValidationError(
            f"Hash mismatch: claimed {hash_to_display(claimed)}, "
            f"computed {hash_to_display(computed)}"
        )

    return claimed


async def send_envelope(writer: asyncio.StreamWriter, envelope: Envelope) -> None:
    """Send a length-prefixed envelope over the wire.

    Args:
        writer: AsyncIO stream writer.
        envelope: The envelope to send.

    Raises:
        FramingError: If the message exceeds maximum size, or if the wrapper
            this peer is about to write is not §3.1's shape.
    """
    wire = envelope.to_dict()
    # ⭐ **DRAFT 7 §1 ON THE SEND SIDE, because the failure mode is SILENT.**
    #
    # A conformant peer refuses a frame with an extra wrapper key `400
    # invalid_request` **with no name**, so our caller cannot match the refusal
    # to its request and simply waits to its deadline: the symptom of writing a
    # bad wrapper is a **timeout**, at the far end, on every row. That is not a
    # hypothetical — it is precisely what go measured against this peer's
    # `included: {}` and reported in `ROUTING-2026-10-16-c` §4.
    #
    # ⚠ **And this peer has a live way to write one.** `Entity.to_dict` models a
    # top-level `uri` key (and re-emits anything in `extra`), and §1.1's entity
    # has three members with no `uri` among them. So the shape is reachable from
    # ordinary local construction, not only from a hostile input.
    #
    # Raising is the right disposition: an unsendable frame is a **defect in
    # this peer**, and the alternative — stripping the key — would silently
    # re-serialize an entity §1.8 says we must forward as-is.
    violation = closed_wrapper_violation(wire)
    if violation is not None:
        raise FramingError(
            "refusing to send a frame whose wrapper is not §3.1's shape "
            f"(carried-request DRAFT 7 §1): {violation}",
        )
    payload = ecf_encode(wire)

    if len(payload) > MAX_MESSAGE_SIZE:
        raise FramingError(f"Message too large: {len(payload)} bytes (max {MAX_MESSAGE_SIZE})")

    # Debug logging similar to Go/Rust peers
    if logger.isEnabledFor(logging.DEBUG):
        root = envelope.root
        root_type = root.get("type", "unknown") if isinstance(root, dict) else "unknown"
        root_hash = root.get("content_hash") if isinstance(root, dict) else None
        hash_display = hash_to_display(root_hash)[:16] + ".." if root_hash else "none"
        included_count = len(envelope.included) if envelope.included else 0
        logger.debug(
            "[wire] -> send root_type=%s content_hash=%s included_count=%d size=%d",
            root_type, hash_display, included_count, len(payload)
        )

    length = struct.pack(">I", len(payload))
    writer.write(length + payload)
    await writer.drain()


async def send_raw_frame(writer: asyncio.StreamWriter, payload: bytes) -> None:
    """Send pre-encoded ECF bytes verbatim as one length-prefixed frame.

    Unlike :func:`send_envelope`, this performs NO decode/re-encode of the
    payload — it writes the exact bytes given. Used by the EXTENSION-RELAY
    §3.1.1 terminal hop (§9 / §10.4): the relay forwards the source's
    original inner-envelope bytes unchanged, so the destination verifies the
    source's signature + capability chain exactly as on a direct connection.

    Args:
        writer: AsyncIO stream writer.
        payload: The pre-encoded envelope bytes (ECF of ``{root, included}``).

    Raises:
        FramingError: If the payload is empty or exceeds maximum size.
    """
    if not payload:
        raise FramingError("Empty raw frame")
    if len(payload) > MAX_MESSAGE_SIZE:
        raise FramingError(
            f"Message too large: {len(payload)} bytes (max {MAX_MESSAGE_SIZE})"
        )
    writer.write(struct.pack(">I", len(payload)) + payload)
    await writer.drain()


async def skip_frame_body(reader: asyncio.StreamReader, count: int) -> bool:
    """Read and discard ``count`` bytes, never holding more than a chunk.

    True when all of them arrived, which leaves the stream on the next frame
    boundary; False when it ended first, inside the frame. Unbounded in time,
    as every read of a frame body is: a sender that dribbles one holds only
    its own session.
    """
    remaining = count
    while remaining:
        step = min(remaining, OVERSIZE_SKIP_CHUNK)
        try:
            await reader.readexactly(step)
        except asyncio.IncompleteReadError:
            return False
        remaining -= step
    return True


async def recv_envelope(
    reader: asyncio.StreamReader,
    validate_hashes: bool = True,
) -> Envelope:
    """Receive a length-prefixed envelope from the wire.

    Args:
        reader: AsyncIO stream reader.
        validate_hashes: Whether to validate content_hash on all entities.

    Returns:
        The received Envelope.

    Raises:
        PayloadTooLargeError: Declared length over the maximum (413, §4.10(a)),
            raised at the prefix; see :func:`skip_frame_body`.
        FrameTruncatedError: A frame was offered and the stream ended early.
        FramingError: The payload is whole and does not decode (400).
        HashValidationError: If any entity's content_hash doesn't match.
        asyncio.IncompleteReadError: Clean EOF **at a frame boundary** — the
            peer hung up between frames. No frame was offered, so §4.11 does
            not reach it and the caller should treat it as an ordinary
            disconnect. Every *other* short read raises
            :class:`FrameTruncatedError` instead.
    """
    # §4.11 (0.8.2.25) — a clean EOF here is an ordinary disconnect and owes
    # nothing; a PARTIAL length prefix is a frame the sender began and did not
    # finish, which is arm (a) and owes a coded frame. `readexactly` reports
    # both as IncompleteReadError, so the discriminator is `e.partial`.
    try:
        length_bytes = await reader.readexactly(4)
    except asyncio.IncompleteReadError as e:
        if not e.partial:
            raise
        raise FrameTruncatedError(
            f"length prefix truncated: got {len(e.partial)} of 4 bytes",
        ) from e
    length = struct.unpack(">I", length_bytes)[0]

    if length > MAX_MESSAGE_SIZE:
        # §4.10(a)/§4.11 — 413, not the generic 400, raised from the declared
        # length before a byte of the body is read, so the refusal can go out
        # first. The body is the caller's to skip (`skip_frame_body`).
        raise PayloadTooLargeError(
            f"Message too large: {length} bytes (max {MAX_MESSAGE_SIZE})",
            declared_length=length,
        )

    if length == 0:
        raise FramingError("Empty message")

    # A short payload is a truncated FRAME, never a clean hangup: the sender
    # has already told us how many bytes to expect.
    try:
        payload = await reader.readexactly(length)
    except asyncio.IncompleteReadError as e:
        raise FrameTruncatedError(
            f"payload truncated: got {len(e.partial)} of {length} bytes",
        ) from e

    # §4.10(d) (P-7, 0.8.3.24) — BEFORE `ecf_decode`, whose C decoder
    # recurses, and before every other walk. See `enforce_receive_depth_bound`.
    enforce_receive_depth_bound(payload)

    try:
        data = ecf_decode(payload)
    except Exception as e:
        logger.error("[wire] <- recv CBOR decode error: %s (payload %d bytes: %s...)",
                     e, len(payload), payload.hex()[:64])
        # §4.7's well-formedness line (P-6, 0.8.3.24): the decoder refuses a
        # SUPERSET of "not well-formed", and the overflow is a
        # `non_canonical_ecf` member. One derivation, all three ingresses.
        raise classify_undecodable_frame(payload, str(e)) from e

    # Debug logging similar to Go/Rust peers
    if logger.isEnabledFor(logging.DEBUG):
        root = data.get("root", {}) if isinstance(data, dict) else {}
        root_type = root.get("type", "unknown") if isinstance(root, dict) else "unknown"
        root_hash = root.get("content_hash") if isinstance(root, dict) else None
        hash_display = hash_to_display(root_hash)[:16] + ".." if root_hash else "none"
        included = data.get("included", {}) if isinstance(data, dict) else {}
        included_count = len(included) if isinstance(included, (dict, list)) else 0
        logger.debug(
            "[wire] <- recv root_type=%s content_hash=%s included_count=%d size=%d",
            root_type, hash_display, included_count, len(payload)
        )

    # §4.11 — the pre-admission checks, shared with the HTTP ingress. ONE
    # derivation: this peer has two boundaries for the same bytes and the
    # second was a hand-rolled copy that had drifted twice. See
    # `admit_decoded_frame`.
    try:
        return admit_decoded_frame(data, validate_hashes=validate_hashes, raw=payload)
    except (FramingError, HashValidationError) as exc:
        # G1 (post-`0.8.3.41` -B DRAFT 5): before establishment only a frame
        # that is an `authenticate` — by its `uri` and `operation`, §4.7 step
        # 1a — is answered when it fails a §4.11 cause. The serve loop cannot
        # re-read a refused frame, so the boundary says which it was.
        #
        # ⛔ **Both §4.11 classes, not one.** A hash-binding failure (§1.8: a
        # mis-keyed `included` entry, *"referenced or not"*, is `400
        # hash_mismatch`, *"a pre-admission refusal"*) is a
        # `HashValidationError`, which is not a `FramingError`, so it was
        # never tagged and an establishing `authenticate` carrying one was
        # closed with no answer (conformance
        # `ROUTING-2026-11-28-f-entity-core-py-five-session-rules-the-peer-breaks-at-0-8-3-40`,
        # `CORE-AUTHN-STEP-ORDER-3`).
        exc.names_authenticate = names_authenticate(data)
        raise


def names_authenticate(data: Any) -> bool:
    """Is this decoded frame an `authenticate`, by its `uri` and `operation`?"""
    if not isinstance(data, dict):
        return False
    root = data.get("root")
    if not isinstance(root, dict) or root.get("type") != "system/protocol/execute":
        return False
    body = root.get("data")
    if not isinstance(body, dict):
        return False
    uri, operation = body.get("uri"), body.get("operation")
    if not isinstance(uri, str) or operation != "authenticate":
        return False
    from entity_core.utils.path import extract_handler_path

    return extract_handler_path(uri) == "system/protocol/connect"


def _correlation_id(data: Any) -> str | None:
    """The `request_id` a decode-boundary refusal correlates by, or ``None``.

    §5.2a (0.8.2.24 N4). One derivation, because **two** refusal paths now
    need it and they reach it from different causes: the hash-binding failure
    (`HashValidationError`) and, since 0.8.3.23, the whole-frame canonical
    failure (`NonCanonicalEcfError`). A second hand-rolled read is the shape
    this file already carries two scars from — see `admit_decoded_frame`.

    ``None`` whenever the frame does not actually offer one, which is the
    best-effort arm: no root, a non-map root, no `data`, or a `request_id`
    that is not a text string. **A non-string id is `None` rather than
    coerced** — correlating by `str(42)` would answer a caller that never
    asked, and §5.2a's alternative is an honest empty id.
    """
    if not isinstance(data, dict):
        return None
    root = data.get("root")
    if not isinstance(root, dict):
        return None
    root_data = root.get("data")
    if not isinstance(root_data, dict):
        return None
    candidate = root_data.get("request_id")
    return candidate if isinstance(candidate, str) else None


def enforce_receive_depth_bound(payload: bytes) -> None:
    """§4.10(d) `[MUST]` (0.8.3.24) — the bound, **before the first walk**.

    *"A peer MUST enforce a finite, declared bound on the nesting depth of a
    received frame, and MUST enforce it at or before every walk of the received
    bytes — the decode, the canonical-form check (§1.11, `ENTITY-CBOR-ENCODING`
    §9.2), and any other — so that no walk's cost or stack depth is chosen by
    the sender."*

    ⭐ **"At or before EVERY walk" is satisfied by running first, and that is
    the only way to satisfy it that survives the next walk being added.** This
    peer walks a received frame at least four times — `cbor2`'s decoder (which
    recurses, in C), `canonical_ecf_violation`, `contains_cbor_tag` (which
    recurses over the decoded object), and `_attach_raw_entity_data` — and a
    per-walk bound would have to be argued for again at each. One gate ahead of
    all of them is a property of the boundary rather than of any walker.

    ⛔ **The provenance lesson this generalizes was paid for in full at
    0.8.3.23.** Moving a *recursive* byte validator onto the receive path put
    caller-chosen nesting depth on the interpreter stack: ~20 KB on the wire
    raised `RecursionError`, which propagated **past** the §4.11 refusal path
    and killed the connection with no coded frame — a remote DoS introduced by
    the fix for a different remote DoS. The rewrite made that one walker
    iterative. §4.10(d) is the rule that stops the next walker having to
    re-learn it, and this function is where it binds.

    Raises :class:`FrameTooDeepError`; returns ``None`` when the frame is
    within the bound or is malformed in a way the decoder owns.
    """
    violation = nesting_depth_violation(payload)
    if violation is not None:
        raise FrameTooDeepError(violation)


def _best_effort_correlation_id(payload: bytes) -> str | None:
    """The `request_id` of a frame the STRICT decoder refused, or ``None``.

    §4.11 / §5.2a ask for a refusal *"correlated by `request_id` where
    available, and otherwise best-effort"*. For a frame that is well-formed
    CBOR and merely not canonical, the id **is** available — it is sitting in
    the bytes — and the only reason the strict decoder cannot hand it over is
    the defect somewhere else in the frame.

    ⚠ **This is a lenient decode used for ONE purpose and it admits nothing.**
    Its result never becomes an `Envelope`, is never hashed and never reaches a
    handler; the caller has already decided to refuse. `cbor2`'s C decoder
    ignores ``str_errors``, so the pure-Python decoder is used explicitly.

    The alternative is the failure 0.8.3.23 taught this file: a correct refusal
    the caller cannot receive, which it experiences as a `TimeoutError` and
    §4.11 counts as a drop.
    """
    try:
        from cbor2 import _decoder as _py_decoder

        return _correlation_id(_py_decoder.loads(payload, str_errors="replace"))
    except Exception:
        return _prefix_correlation_id(payload)


def _prefix_correlation_id(payload: bytes) -> str | None:
    """The `request_id` of a frame whose COMPLETE ROOT precedes the defect.

    ⭐ **X-9 / C-18 — the arm that makes the refusal receivable.** go's two
    `C-18` frames are ``{"root": <complete EXECUTE>, "included": <bad>}``:
    the malformation is in the *second* pair, so no whole-payload decode can
    succeed and the `request_id` is nonetheless sitting in bytes already
    read. §4.11 asks for correlation *"where the id is available"*, and it
    is; go's row fails a peer that refuses correctly and uncorrelated,
    because the sender then blocks to its own deadline.

    Reads the map header itself and then decodes pair by pair, keeping what
    completed and stopping at the first failure. ⚠ **Nothing here is
    admitted**: the caller has already decided to refuse, the result never
    becomes an `Envelope`, is never hashed and never reaches a handler. Its
    only consumer is the `request_id` string.

    Scoped to a small definite-length map, which is every frame this
    protocol defines (`root`, `included`) — a wider tolerant parser would be
    a second decoder, and a second decoder on a receive path is the thing
    §1.8 and `admit_decoded_frame` both exist to avoid.
    """
    if not payload:
        return None
    head = payload[0]
    if head >> 5 != 5 or (head & 0x1F) >= 24:
        return None
    try:
        from io import BytesIO

        from cbor2 import _decoder as _py_decoder

        decoder = _py_decoder.CBORDecoder(
            BytesIO(payload[1:]), str_errors="replace",
        )
    except Exception:
        return None
    pairs: dict[Any, Any] = {}
    for _ in range(head & 0x1F):
        try:
            key = decoder.decode()
            value = decoder.decode()
        except Exception:
            break
        try:
            pairs[key] = value
        except TypeError:  # an unhashable key — not our frame shape
            break
    return _correlation_id(pairs)


def classify_undecodable_frame(payload: bytes, reason: str) -> FramingError:
    """The §4.11 refusal a frame the decoder rejected actually owes.

    ⭐ **P-6 (0.8.3.24) — `cbor2` is not the authority on the partition, only
    on one side of it.** §4.7:

        *"'Decodes' is RFC 8949 §3 well-formedness. Bytes that are not
        well-formed — truncated (including after a tag head), a reserved
        additional-information value (28–30), a two-byte simple value below 32
        — are `invalid_request`. Bytes that are well-formed and not ECF are
        `non_canonical_ecf`: a tag, an indefinite length, a non-minimal head, a
        non-shortest float, a non-canonical NaN, keys out of order, duplicate
        keys, **invalid UTF-8 in a text string**, `undefined`, and any
        unassigned simple value."*

    ⛔ **`cbor2` refuses a superset of "not well-formed", and the overflow is
    exactly a `non_canonical_ecf` member.** Invalid UTF-8 is a §5.3.2
    *validity* failure, not a §3 well-formedness one — the heads and lengths
    are all correct — but a strict decoder raises on it, so the frame arrived
    at the boundary as *"does not decode"* and took arm (a1):
    `400 invalid_request`, i.e. *"your bytes are truncated"* about bytes that
    were not. That was go's `merge_p6_invalid_utf8_refused` red at this seat,
    and rust's.

    So the decoder's verdict is **re-adjudicated by the walker**, which answers
    the canonical-form question on the raw bytes and is silent on
    well-formedness. Walker says *non-canonical* → `NonCanonicalEcfError`;
    walker is silent → the decoder was right and it is `FramingError`.

    ⚠ **The walker could not be consulted before 0.8.3.24 even though it
    existed**, because it was reached only from `admit_decoded_frame`, which
    takes an already-decoded frame. A validator positioned after the decode
    cannot correct the decode. One more instance of the standing *"the rule was
    not un-implemented, it was unreached"* class — the fourth or fifth in this
    file alone.
    """
    violation = canonical_ecf_violation(payload)
    if violation is not None:
        return NonCanonicalEcfError(
            f"frame is well-formed CBOR and is not canonical ECF: {violation} "
            "(ENTITY-CBOR-ENCODING §9.2 / ENTITY-CORE-PROTOCOL §1.11, §4.7's "
            "well-formedness line, 0.8.3.24) — re-encode canonically. The "
            f"strict decoder reported: {reason}",
            request_id=_best_effort_correlation_id(payload),
        )
    # X-9 / C-18: `invalid_request`, and **correlated where the id is
    # available**. This returned a bare `FramingError`, which the serve loop
    # answers with an empty `request_id` — right for a truncated frame, where
    # there is nothing to read, and wrong for go's C-18 frames, whose
    # complete EXECUTE root precedes the malformation. The best-effort reader
    # returns `None` when there really is no id, so the truncated arm is
    # unchanged.
    return MalformedFrameError(
        f"Invalid CBOR payload: {reason}",
        request_id=_best_effort_correlation_id(payload),
    )


def admit_decoded_frame(
    data: Any,
    *,
    validate_hashes: bool = True,
    raw: bytes | None = None,
) -> Envelope:
    """The pre-admission checks a decoded frame owes, at EVERY boundary.

    ``data`` is the already-decoded CBOR of one frame. ``raw`` is the exact
    bytes it decoded from, when the caller has them — every ingress does, and
    **omitting it silently skips the whole-frame canonical check** (0.8.3.23),
    so new call sites pass it. ``None`` is tolerated only for callers that
    legitimately hold no bytes (a frame constructed in-process).

    Returns the :class:`Envelope` if the frame is admissible; raises the
    refusal carrying its own ``(status, code, stream_synchronized)`` otherwise.

    .. rubric:: ⛔ Why this is a function and not two correct-looking copies

    This peer has **two** ingresses for the same bytes — TCP
    (:func:`recv_envelope`) and HTTP (``http_server._decode_envelope_body``)
    — and the HTTP one was a hand-rolled copy under the docstring *"Validates
    hashes the same way ``recv_envelope`` does."* That sentence was true when
    it was written and had since become false **twice**:

    * **0.8.2.25's non-map arm** — *"never becomes an Envelope"* is wider than
      *"does not decode"*. The TCP side gained an ``isinstance(data, dict)``
      refusal; the HTTP side still went straight to ``data.get("root")``, so
      a payload decoding to CBOR ``null`` raised a bare ``AttributeError``
      out of the decode boundary rather than a coded refusal.
    * **0.8.2.26 row (5a)** — the tag policy. Adding it to the TCP side alone
      would have made this the *third* drift in the same pair.

    It is also the boundary **no cohort probe reaches**: every conformance
    prober in this ecosystem dials TCP, so the HTTP copy can be arbitrarily
    wrong and stay green forever. That is the standing *"a probe family's
    blind spot is the seat the prober sits in"* law, and the reason the
    remedy is one derivation rather than a second careful edit.

    The order is the ruling and it is **structural**, not incidental — see
    the source comments; two adjacent correct-looking checks read fine in
    either sequence.
    """
    # §4.11 row (5a) / `ENTITY-CBOR-ENCODING` §5.4 (0.8.2.26 DR-3) — the tag
    # policy, FIRST. The order is a ruling in BOTH directions and neither is
    # incidental:
    #
    # * before the non-map arm below, because a payload wrapped in **tag
    #   55799** (the CBOR self-describe marker — the one tag real encoders
    #   emit by accident) decodes to a `CBORTag`, which is not a dict. Ordered
    #   the other way it takes the framing arm and answers `400
    #   invalid_request` — *"your bytes are un-parseable"* — about bytes that
    #   parsed perfectly. That is DR-3's own defect, re-created by the row
    #   DR-3 produced. Measured: this WAS the behaviour until the ordering
    #   was fixed (SA-PY-66).
    # * before the hash validation below, because a tagged entity's hash may
    #   be perfectly VALID — the sender computed it over the same tagged
    #   bytes — so a hash-first order admits it. The two rules overlap on
    #   exactly one input and the code it owes is this one: "re-encode
    #   without the tag" is the caller's remedy, and "your hash is wrong" is
    #   not even true.
    #
    # ⚠ §4.11's row said *"in a data-field position"* and ECF §6.3 said *"at
    # any depth"*. py implemented the WIDER reading and routed it as SA-PY-66;
    # 0.8.3.23 settles it in that direction and goes further — see below.
    if contains_cbor_tag(data):
        raise NonCanonicalEcfError(
            "frame decoded but carries a CBOR tag (ENTITY-CBOR-ENCODING "
            "§5.4/§6.3; major type 6 is forbidden at any depth) — re-encode "
            "without the tag",
            request_id=_correlation_id(data),
        )

    # §4.11 / `ENTITY-CBOR-ENCODING` 1.10 (0.8.3.23) — THE WHOLE FRAME, on the
    # RAW BYTES, and both halves of that sentence are the fold.
    #
    # *"A tag outside `data` — in the envelope, in an entity wrapper, or
    # wrapping the whole frame — is the same member with the same code."* And
    # the member list was never only tags: §1.11 and ECF §9.2 have required
    # refusing **every** non-canonical encoding since 0.8.2.27 — non-minimal
    # integers, indefinite lengths, keys out of §1.3 order, non-shortest
    # floats, `undefined`. ⛔ **arch's `2026-09-16-h` told this cohort those
    # members were "optional new work" and that our existing behaviour was
    # conformant; both halves were wrong** (arch `2026-10-02-a` §3.1).
    #
    # ⚠ **Why the check above cannot be deleted even though this one subsumes
    # it.** `contains_cbor_tag` walks the DECODED object; this walks the bytes.
    # They are two derivations of one rule and the standing discipline is to
    # pin them against each other rather than to keep one — the pairing is
    # what caught `_CBOR_TAG_TYPES` naming the same class twice, a detector
    # blind on exactly the path it guarded. `test_tag_policy_preadmission_5a`
    # holds that agreement.
    #
    # ⚠ **The code is chosen by the CAUSE, and `cbor2` keeps the other half.**
    # `canonical_ecf_violation` reports canonical-FORM members only and is
    # silent on well-formedness, because the payload reaching here has already
    # decoded. §4.11 arm (a1) partitions it: bytes that do not decode are
    # `400 invalid_request` and never get here; bytes that decode and are not
    # canonical are this. A walker that also claimed truncation would answer
    # *"re-encode"* about bytes that are actually cut short, and it could
    # start refusing frames our own encoder produced — which is the one
    # failure mode a receive-path validator must not have.
    if raw is not None:
        # ⭐ **X-9 (post-`0.8.3.24`, C-18) — WELL-FORMEDNESS FIRST, because
        # `cbor2` accepting the frame is not evidence that it is CBOR.**
        #
        # The comment above says *"the payload reaching here has already
        # decoded"*, and that was taken to mean *"so it is well-formed"*. It
        # does not: a break (`0xff`) in a value position decodes to `cbor2`'s
        # ``break_marker`` sentinel rather than raising, so go's
        # `preadmission_stray_break_...` frame was **admitted here**, carried
        # on to dispatch, and refused `401 authentication_failed` — an
        # authentication verdict about bytes RFC 8949 §3 says are not CBOR.
        # The walker knew the whole time (`_MalformedError`); nothing asked
        # it, because `canonical_ecf_violation` swallows that arm by design.
        #
        # Ordered before the canonical check: §4.7 partitions on
        # well-formedness first, and the remedies differ — *"your bytes are
        # not CBOR"* is not *"re-encode canonically"*.
        #
        # ⚠ **Correlated.** Same argument as the member below and the same
        # measured failure behind it: the complete EXECUTE root precedes the
        # malformation, so the id IS available, and a refusal without it is
        # received as a `TimeoutError` rather than a `400`.
        malformation = wellformedness_violation(raw)
        if malformation is not None:
            raise MalformedFrameError(
                f"frame is not well-formed CBOR: {malformation} "
                "(RFC 8949 §3 / ENTITY-CBOR-ENCODING §9.2's well-formedness "
                "line, X-9) — `cbor2` accepted these bytes and they are not "
                "CBOR",
                request_id=_correlation_id(data),
            )

        violation = canonical_ecf_violation(raw)
        if violation is not None:
            raise NonCanonicalEcfError(
                f"frame decoded but is not canonical ECF: {violation} "
                "(ENTITY-CBOR-ENCODING §9.2 / ENTITY-CORE-PROTOCOL §1.11, "
                "§4.11; the member's scope is the WHOLE FRAME — envelope, "
                "entity wrapper and `data` alike, 0.8.3.23) — re-encode "
                "canonically",
                # Correlated, because this member's frame DECODED and §5.2a
                # asks for the id *where it is available*. See the class.
                request_id=_correlation_id(data),
            )

    # §4.11 (0.8.2.25) — "NEVER BECOMES AN ENVELOPE" IS WIDER THAN "DOES NOT
    # DECODE". `\xf6` is a valid CBOR null, `\xff` a break marker, `42` an
    # integer: all decode, none is a map, none has a `root`.
    if not isinstance(data, dict):
        raise FramingError(
            "frame decoded but is not an envelope map: "
            f"{type(data).__name__}",
        )

    # ⭐ **DRAFT 7 §1 / §12d (F121) — THE FRAME'S WRAPPER IS CLOSED**, and it is
    # checked HERE: *"after the whole-frame canonical check, before you name
    # anything."* Both halves of that placement are load-bearing.
    #
    # * **After canonical** — the shape question is only askable of bytes that
    #   are ECF, and the remedies differ: *"re-encode"* is not *"that key does
    #   not belong there."*
    # * **Before the name** — the whole ruling is that an extra key travels
    #   beside the name while being covered by no hash, so a check that ran
    #   after the name was issued would have already lost.
    #
    # ⚠ **A key the hashes do not cover is NOT an open-type field**, and arch
    # answered that question directly at §12d: §2.10 and ADR-0002's MUST-ignore
    # govern fields **in `data`**, and their reason is that the hash covers
    # them. The frame's wrapper is never hashed in transit, so MUST-ignore here
    # would make *"one name, one judgment"* a claim about every seat's decoder
    # — and one strict decoder anywhere reopens F120.
    violation = closed_wrapper_violation(data)
    if violation is not None:
        raise ClosedWrapperError(
            f"the frame's wrapper is not §3.1's shape: {violation}",
            # **No `request` — that is what go's row means by *"naming
            # nothing"*. The `request_id` IS carried where it is readable**, and
            # the two are not the same decision:
            #
            # * `request` is the name, and issuing one for a frame that did not
            #   establish is F120 — anyone on the path adds a key to an honest
            #   envelope and collects a refusal under the honest name.
            # * `request_id` is a sender-chosen string that, since DRAFT 6
            #   withdrew the id-only match, **nothing depends on**: *"a refusal
            #   MAY carry the `request_id` it read. Nothing depends on it."*
            #
            # ⚠ **And it is now the ONLY diagnostic an honest sender gets.**
            # Withholding the name means a caller cannot match the refusal and
            # waits to its deadline, so a wrapper mistake presents as a bare
            # timeout. Carrying the id puts the cause in the sender's log
            # instead of nowhere — which is why go carries it on both shapes of
            # their `session_unhashable_root_refused_with_request_id` row, and
            # why py WARNed on one half of it.
            request_id=_correlation_id(data),
        )

    if validate_hashes:
        _validate_envelope_hashes(data)

    envelope = Envelope.from_dict(data)
    # ⭐ **DRAFT 6 §1 — THE NAME IS ISSUED HERE AND NOWHERE ELSE.**
    #
    # > *"The responder names an envelope only after it has established it:
    # > canonical over the whole frame — the wrapper too, not only each `data`;
    # > the root is an entity; every hash binds. **Short of that, the response
    # > carries no `request`.**"*
    #
    # Every one of those three is a check above, in that order, and reaching
    # this line IS the establishment — which is why the name is set at the end
    # of this function rather than computed on demand by a responder. §12c:
    # *"the name is issued only when every listed hash binds and the envelope is
    # canonical"*, because a Merkle over carried hashes is otherwise forgeable —
    # alter an entry and keep its key and the name would be the honest one.
    #
    # ⚠ **Computed from the WIRE map, not from the Envelope.** `from_dict`
    # keeps `included` as a list and drops its keys; the name is over the keys
    # as they arrived. Those two agree only because the binding check above
    # passed, and that agreement is the whole of `SA-PY-95`.
    envelope.name = request_name(data) if validate_hashes else None
    return envelope


def _refuse_unverifiable_entity(
    entity: Any, label: str, *, request_id: str | None = None,
) -> None:
    """DRAFT 6 §3's first two rows, for one entity map in the frame's wrapper.

    > *"The root is an entity — a text `type`, `data` present, a
    > `content_hash`."* And in §3's table: **no `type`, or a `type` that is not
    > text → `400 invalid_request`** (*"was `hash_mismatch` at go"*); **no
    > `content_hash` → `400 invalid_request`. Never run it: running it is a
    > fail-open defect (arch F119)**; a `content_hash` **under a format you do
    > not run → `400 unsupported_content_hash_format`**.

    ⛔ **F119 WAS LIVE AT THIS SEAT AND NOTHING LOCAL COULD SEE IT.** The caller
    below ran the hash check *"`if` root.get("content_hash")"* — so a root
    carrying **no** `content_hash` skipped validation entirely, was admitted, and
    was **dispatched and run**. §1.1 is unambiguous (*"all entities MUST include
    `content_hash`"*) and so is the consequence: an unhashable root cannot be
    signature-verified against anything, so the one thing the guard protected
    was a request nobody could attribute. The conditional read as caution and
    was the fail-open.

    ⚠ **The three verdicts already existed, for `put`.**
    :func:`validate_entity_structure` and :func:`validate_carried_content_hash`
    are §6.3 step 1's ladder and give exactly these codes; they had simply never
    been called from the receive boundary. That is this file's standing class —
    *the rule was not un-implemented, it was unreached* — and the remedy is to
    call the existing ladder rather than write a fourth derivation of it.
    """
    structural = validate_entity_structure(entity)
    if structural is not None:
        raise FramingError(
            f"{label} is not an entity: {structural} (§1.1; carried-request "
            "DRAFT 6 §3)",
            request_id=request_id,
        )
    carried = validate_carried_content_hash(entity)
    if carried is None:
        return
    code, reason = carried
    if code == "unsupported_content_hash_format":
        raise UnsupportedHashFormatError(
            f"{label} names a content_hash format this peer does not run: "
            f"{reason} (§4.7 row 4; DRAFT 7 §3)",
            request_id=request_id,
        )
    raise FramingError(
        f"{label} does not carry a usable content_hash: {reason} "
        "(§1.1's MUST; arch F119 — running it is the fail-open)",
        request_id=request_id,
    )


def _validate_envelope_hashes(data: dict[str, Any]) -> None:
    """§1.8 validate-on-receipt for the root and every ``included`` entry.

    .. rubric:: ⭐ py moved from MECHANISM (b) TO MECHANISM (a), and DRAFT 6 is why

    This peer was **mechanism (b)** under §1.8 item 1 (0.8.2.26): the wire
    ``included`` map's keys were discarded at decode (``Envelope.from_dict``
    keeps a list), so there was no wire key to inspect and an *unreferenced*
    mis-keyed entry was not represented at all. `.26` blesses that explicitly
    and **forbids a conformance check from asserting a refusal on it**.

    ⛔ **Carried-request DRAFT 6 makes (b) unimplementable, and that is
    `SA-PY-95`.** The name is *"SHA-256 over the ECF array
    `[root.content_hash, k1, k2, …]`, the `k`s being every `included` key"*,
    issued **only when every listed hash binds** — because otherwise (§12c) *"an
    attacker alters an entry and keeps its key … so the name would be the honest
    one."* A peer that does not inspect every `included` key cannot discharge
    that condition: it can compute a name over the keys it was sent without
    checking them (which is exactly the forgery §12c closes), or compute one over
    each entity's own `content_hash` (which is then **not** a function of the
    bytes received, so an altered key produces the honest name). Neither is the
    rule. So the keys are bound here, at the one boundary, and py is mechanism
    (a) from this change forward.

    ⚠ **What that costs and what it buys.** It costs `.26`'s blessing, which this
    seat was the only user of — and the `DR-5` ingress census stays, because
    *"N−1 of N is wire-indistinguishable from N of N"* is a property of having
    N ingresses rather than of the mechanism. It buys go's
    `preadmission_miskeyed_included_refused`, which has been a **coin** here for
    three rounds (`SA-PY-71`, 2 F / 3 P on an unchanged peer) precisely because
    its min-hash target selection sometimes lands on an entry a (b) peer never
    resolves. Under (a) every entry is inspected, so the row has one answer.
    """
    root = data.get("root")
    included = data.get("included", {})

    # ⚠ **The `request_id` is carried on these refusals** — a MAY that nothing
    # depends on since DRAFT 6 withdrew the id-only match, and the only
    # diagnostic left to a sender once the name is withheld. go's
    # `session_unhashable_root_refused_with_request_id` carries it on both
    # shapes; py carried it on one, which is the WARN go reported in `-15-i` §3.
    #
    # ⭐ **D-8 (0.8.3.29): a refusal that read NO `request_id` carries the
    # empty string**, because §3.3's schema makes the member required and
    # §4.11's refusals may read none. `_correlation_id` answers `""` and
    # never coerces a non-string — correlating by `str(42)` would answer a
    # caller that never asked.
    request_id = _correlation_id(data)

    # ⭐ **The root's claimed `type`, carried out with every refusal below**
    # (§3.3, §6.5): *"a frame whose root type is
    # `system/protocol/execute/response` and that fails any arm above is
    # DISCARDED and counted, never answered."* It is a **claim**, not a
    # verified fact — the frame is the one that failed — and that is
    # sufficient: the rule is about what the sender said the frame was, and
    # a peer that answered a frame claiming to be a response would be
    # answering a response.
    root_type = (
        data.get("root", {}).get("type")
        if isinstance(data.get("root"), dict) else None
    )
    if not isinstance(root_type, str):
        root_type = None

    # -----------------------------------------------------------------
    # ⭐ **CAUSE BY CAUSE, EVERY ENTITY BEFORE THE NEXT CAUSE** (§4.11,
    # §6.5; 0.8.3.29 D-4/D-12).
    #
    # > *"The receive boundary is judged cause by cause: size → framing →
    # > depth → non-canonical ECF → the wrapper → the entity test → hash
    # > format → the root's binding → the `included` key bindings."*
    # > *"Each cause over EVERY entity or hash before the next."*
    #
    # ⛔ **This walked PER ENTITY, so the code a frame got depended on MAP
    # ORDER.** The root ladder ran, then for each `included` entry: the
    # entity test, its hash, its key's format, its key's binding. A frame
    # carrying one entry with an unsupported format and another with a
    # malformed hash was answered by whichever came first — which is the
    # defect D-12 names in one line: *"so a frame gets one code whatever
    # its map order."* go answered *"either, by map order"* before the fold
    # and so did we; at a seat whose map order is the sender's (ECF §1.3
    # key order) the **sender** chose the code.
    # -----------------------------------------------------------------

    def _labelled_entities() -> list[tuple[Any, str]]:
        out: list[tuple[Any, str]] = [(root, "the root")]
        if isinstance(included, dict):
            for entity_hash, entity in included.items():
                key_display = (
                    entity_hash.hex() if isinstance(entity_hash, bytes)
                    else str(entity_hash)
                )
                out.append((entity, f"included[{key_display[:16]}…]"))
        return out

    # CAUSE — **the entity test**, over the root and every `included` value.
    # A text `type`, `data` present, a `content_hash` present (DRAFT 6 §3).
    for entity, label in _labelled_entities():
        structural = validate_entity_structure(entity)
        if structural is not None:
            raise FramingError(
                f"{label} is not an entity: {structural} (§1.1; "
                f"carried-request DRAFT 6 §3)",
                request_id=request_id,
                root_type=root_type,
            )
        if entity.get("content_hash") is None:
            # ⛔ **F119: never run it.** A root carrying no `content_hash`
            # used to skip validation entirely and be dispatched — the
            # conditional read as caution and was the fail-open. An
            # unhashable root cannot be signature-verified against
            # anything, so the one thing the guard protected was a request
            # nobody could attribute.
            raise FramingError(
                f"{label} carries no `content_hash` (§1.1's MUST; arch "
                f"F119 — running it is the fail-open)",
                request_id=request_id,
                root_type=root_type,
            )

    # CAUSE — **hash format**, over EVERY hash in the frame: each entity's
    # own `content_hash` and each `included` KEY.
    #
    # ⭐ **Within this cause a MALFORMED hash WINS over an unsupported one**
    # (D-12), so the two passes below are deliberately separate loops over
    # the same list rather than one loop with two arms. *"Any hash that
    # does not decode, or is the wrong width for a format the peer runs →
    # `invalid_request`; otherwise → `unsupported_content_hash_format`."*
    #
    # ⚠ **A KEY is a `system/hash` before it is an address** — DRAFT 6 §3:
    # *"a `content_hash` **or key** under a format you do not run"*. This
    # answered `hash_mismatch` on the key until `entity-core-rust` found
    # it: a true statement about the wrong question, since nothing is
    # mis-filed — the peer cannot speak the format the address is written
    # in. **Three seats had three different wrong answers on one table**,
    # and no seat's fix list predicted another's, which is the argument for
    # driving the whole table rather than porting a sibling's list.
    hashes: list[tuple[Any, str]] = []
    for entity, label in _labelled_entities():
        hashes.append((entity.get("content_hash"), f"{label}'s `content_hash`"))
    if isinstance(included, dict):
        for entity_hash in included:
            key_display = (
                entity_hash.hex() if isinstance(entity_hash, bytes)
                else str(entity_hash)
            )
            hashes.append((entity_hash, f"included[{key_display[:16]}…]'s KEY"))

    for value, label in hashes:
        # Pass 1 — malformed: not bytes, does not decode, or the wrong
        # width for a format this peer DOES run.
        if not isinstance(value, (bytes, bytearray)):
            raise FramingError(
                f"{label} is {type(value).__name__}, and a `system/hash` is "
                f"bytes (§1.2)",
                request_id=request_id,
                root_type=root_type,
            )
        try:
            # ⚠ **`validate_hash`, not `validate_supported_content_hash_format`.**
            # The latter reads the leading varint and stops, so a bare
            # format byte with no digest passed it and fell through to the
            # root-binding cause as `hash_mismatch` — a true statement about
            # the wrong question. D-12 names the width explicitly: *"any
            # hash that does not decode, **or is the wrong width for a
            # format the peer runs**"*. The suite caught it; the probe did
            # not, because a width defect is not a format defect.
            validate_hash(bytes(value))
        except UnsupportedContentHashFormatError:
            continue  # pass 2's business — malformed wins over unsupported
        except ValueError as exc:
            raise FramingError(
                f"{label} is not a `system/hash`: {exc} (§1.2; D-12 — a "
                f"malformed hash wins over an unsupported one)",
                request_id=request_id,
                root_type=root_type,
            ) from exc

    for value, label in hashes:
        # Pass 2 — a well-formed hash naming a format this peer does not
        # run. Reached only once no hash in the frame is malformed.
        try:
            validate_hash(bytes(value))
        except UnsupportedContentHashFormatError as fmt_exc:
            raise UnsupportedHashFormatError(
                f"{label} names a content_hash format this peer does not "
                f"run: {fmt_exc} (§4.7 row 4; DRAFT 6 §3)",
                request_id=request_id,
                root_type=root_type,
            ) from fmt_exc
        except ValueError:  # pragma: no cover - pass 1 refused these
            continue

    # CAUSE — **the root's binding**.
    assert isinstance(root, dict)  # established by the entity test above
    try:
        validate_entity_hash(root)
    except HashValidationError as e:
        logger.error("Hash validation failed for ROOT entity")
        # **No name, and no id** (DRAFT 6 §1, §3's second row). F117's rule —
        # *"a root whose hash the responder can compute is named by that
        # hash"* — is **withdrawn** by DRAFT 6: a frame short of establishment
        # carries no `request` at all, and a root whose hash does not bind is
        # the canonical case.
        raise HashValidationError(
            str(e), request_id=request_id, root_type=root_type,
        ) from e

    # CAUSE — **the `included` key bindings**, last.
    #
    # ⭐ **MECHANISM (a) — THE KEY BINDS, OR THERE IS NO ENVELOPE.** An
    # entity can hash correctly and be filed under someone else's address,
    # which is the substitution `included` resolution is vulnerable to and
    # the input DRAFT 6's name is computed over. `400 hash_mismatch` is the
    # landed code (§4.11 arm (d)), and the refusal names nothing: naming it
    # would hand a path attacker a refusal under the honest envelope's name
    # (F120, §12c).
    if isinstance(included, dict):
        for entity_hash, entity in included.items():
            key_display = (
                entity_hash.hex() if isinstance(entity_hash, bytes)
                else str(entity_hash)
            )
            label = f"included[{key_display[:16]}…]"
            try:
                validated = validate_entity_hash(entity)
            except HashValidationError as e:
                logger.error(
                    "Hash validation failed for INCLUDED entity at key=%s",
                    key_display[:16] + "...",
                )
                raise HashValidationError(
            str(e), request_id=request_id, root_type=root_type,
        ) from e
            if not hash_equals(_normalize_hash(entity_hash), validated):
                logger.error(
                    "included key does not bind its entity: key=%s computed=%s",
                    key_display[:16] + "...", hash_to_display(validated)[:16],
                )
                raise HashValidationError(
                    f"{label} is mis-keyed: the key does not equal the "
                    f"entity's validated content_hash "
                    f"{hash_to_display(validated)} (§1.8 item 1 mechanism (a); "
                    "§4.11 arm (d)). This peer binds every `included` key "
                    "because carried-request DRAFT 6 computes an envelope's "
                    "name over all of them (SA-PY-95)",
                    request_id=request_id,
                    root_type=root_type,
                )
    elif isinstance(included, list):
        # An in-process envelope, never a wire frame: the wire form is a map and
        # the closed-wrapper check above refuses anything else. Kept for the
        # locally-constructed callers that pass `Envelope.included` through.
        for idx, entity in enumerate(included):
            if isinstance(entity, dict) and entity.get("content_hash"):
                try:
                    validate_entity_hash(entity)
                except HashValidationError as e:
                    logger.error(
                        "Hash validation failed for INCLUDED entity at index=%d",
                        idx,
                    )
                    raise HashValidationError(
                        str(e), request_id=request_id,
                    ) from e


async def send_message(writer: asyncio.StreamWriter, message: dict[str, Any]) -> None:
    """Send a message as an envelope with no included entities.

    Convenience function for simple messages.

    Args:
        writer: AsyncIO stream writer.
        message: The message entity dict.
    """
    await send_envelope(writer, Envelope(root=message))


async def recv_message(reader: asyncio.StreamReader) -> dict[str, Any]:
    """Receive a message, returning just the root entity.

    Convenience function when included entities aren't needed.

    Args:
        reader: AsyncIO stream reader.

    Returns:
        The root message entity dict.
    """
    envelope = await recv_envelope(reader)
    return envelope.root
