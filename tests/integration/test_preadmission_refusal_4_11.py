"""§4.11 (0.8.2.25) — a pre-admission refusal is ANSWERED, and the code is the
cause's.

0.8.2.25 gives the class a normative home. Four members had been specified
independently, each as a local answer to a local incident, and reached four
different strengths — §4.6 forbidding the bare close outright, §5.2a
forbidding both failures, §4.10(a) *permitting* the close, and §3.3
*requiring* it with no frame at all. A fifth member, the framing arm, was
specified nowhere and three implementations produced three different
caller-observable answers.

    *"A peer that refuses a frame pre-admission MUST put a coded
    EXECUTE_RESPONSE on the wire ``[MUST]`` … Whether the peer closes the
    connection afterwards is its own choice."*

    *"The frame obligation belongs to the CLASS; the CODE belongs to the
    CAUSE ``[MUST]``. A single code for the class would answer an honest
    caller under the wrong reason and send them to the wrong layer."*

.. rubric:: ⭐ SA-PY-61 was ruled in this seat's shape

py split the decode boundary at 0.8.2.24 and routed the split: N4 said a
decode-boundary refusal *"MUST emit the coded response above"* and the
response above was ``hash_mismatch``, which read literally answers *check
your hashes* to a caller whose bytes were truncated. 0.8.2.25 §5.2a:

    *"⚠ The code above is THIS arm's, not the class's ``[MUST]``. … a frame
    that does not decode into an Envelope at all is ``400 invalid_request``
    (§4.7, §4.11). … Answering ``hash_mismatch`` to a truncated payload is the
    same code-under-the-wrong-reason defect this revision corrected when it
    refused ``non_canonical_ecf``, arriving one boundary earlier inside the
    correction itself."*

So `test_a_framing_failure_is_not_reported_as_a_hash_problem` in the N4 file
was pinning the ruled answer a revision early, and its "if arch rules
otherwise this row flips" caveat is discharged.

.. rubric:: ⛔ What was NOT already right here, and go's packet says otherwise

`ROUTING-2026-09-15-b` reports the framing split closed with *"go was the
bare-close seat (not rust, which silent-drops, and **not py, which already
emits a coded frame**)."* Measured here before any edit, that is true of one
half of arm (a) and false of the other two members:

* **arm (a), truncated payload — BARE CLOSE.** ``recv_envelope`` reads the
  payload with ``readexactly``, so a short payload raises
  ``asyncio.IncompleteReadError`` — which the serve loop caught *first*, one
  arm above the refusal, and logged as ``reason=incomplete_read (peer hung up
  cleanly)`` before ``break``. A truncated frame and an ordinary disconnect
  are the same exception, and the loop had one answer for both: silence. Only
  the *whole-but-undecodable* half ever reached the coded frame.
* **arm (c), oversize — ``400 invalid_request``, where §4.10(a) has always
  said ``413 payload_too_large``.** The oversize check raised a bare
  ``FramingError`` and the refusal emitter's ``else`` gave every
  ``FramingError`` one code. ``payload_too_large`` had **zero** occurrences in
  this tree.
* **arm (f), multiplex survival — FAILED.** py emitted the coded frame and
  then closed, on every cause, with the reason stated in the source:
  *"framing can no longer be trusted, so we still close."*

This is the standing hearsay law on its **remedy** axis: go's measurement of
their own seat is correct, and the parenthetical about ours is a claim about
our code that our code answers differently. A peer that emits a coded frame
for one of three causes is *"a peer that already emits a coded frame"* from
outside.

.. rubric:: ⚠ And arm (f) is not satisfiable on all of arm (a) — SA-PY-62

§9's ``CORE-PREADMISSION-REFUSAL-1`` arm **(f)** requires that arm **(a)** —
*"a truncated / un-parseable CBOR frame"* — run on a multiplexed connection
without costing an admitted in-flight request its response. Those are two
different frames with opposite stream dispositions:

* **un-parseable, payload whole** — a complete length-prefixed frame was
  consumed, so the next read starts on a frame boundary. The connection can
  survive, and arm (f) says it must. Driven below.
* **truncated** — the sender promised ``length`` bytes and sent fewer. There
  is no next boundary to find; a peer that kept reading would parse the
  following frame's head as this frame's tail. The close is **forced**, so
  arm (f) is unsatisfiable on this half at any conformant peer.

Arm **(c)**, oversize, is NOT the truncated case, though this docstring said
so until 2026-12-09: its length prefix completed, so after answering at the
prefix the peer skips the body, unbuffered, and is back on a frame boundary.
§9 binds (f) to it, and it is driven below.

So §4.11's *"the close is its own choice"* is not a free choice — it is
available precisely when the refusal left the stream synchronized, and that
is a property of the frame rather than a peer preference. Routed as SA-PY-62;
the rows below assert the disposition each frame actually licenses.
"""

from __future__ import annotations

import asyncio
import struct

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer.builder import PeerBuilder
from entity_core.protocol.framing import (
    MAX_MESSAGE_SIZE,
    ecf_decode,
    ecf_encode,
)
from entity_core.protocol.messages import Execute
from tests.session_helpers import open_established
from tests.wire_frames import (
    root_entity,
    valid_execute_frame,
    valid_execute_wrapper,
)


@pytest.fixture
async def listening_peer():
    """A real peer on a real socket, on an EPHEMERAL port.

    Port 0, deliberately: the standing fixed-port discipline is six instances
    deep, and its sixth is that a port inside `ip_local_port_range` is
    *unclaimed* rather than *free*.
    """
    peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
    await peer.start("127.0.0.1", 0)
    port = peer._server.sockets[0].getsockname()[1]
    try:
        yield peer, port
    finally:
        await peer.stop()


def _frame(payload: bytes) -> bytes:
    return struct.pack(">I", len(payload)) + payload


#: A payload that is a WHOLE frame and genuinely un-parseable CBOR: major
#: type 3 (text string) declaring one byte of content and carrying none, so
#: the decoder hits EOF *inside* the item.
#:
#: ⚠ Not ``b"\xff\xff\xff\xff not cbor"``, which the N4 file uses and which
#: **decodes** — ``\xff`` is the CBOR break marker, so that payload never
#: reaches the decoder's error path at all. It used to surface as a bare
#: ``AttributeError`` from ``data.get("root")`` one line later. A probe whose
#: input is filtered by your own decoder is measuring the filter.
UNPARSEABLE_CBOR = b"\x61"

#: Decodes cleanly and is not a map — ``\xf6`` is CBOR ``null``. §4.11's arm
#: is *"never becomes an Envelope"*, which this satisfies without ever being
#: a decode failure.
DECODES_BUT_NOT_AN_ENVELOPE = b"\xf6"


def _valid_execute(request_id: str) -> bytes:
    """A structurally valid EXECUTE frame — :func:`tests.wire_frames.valid_execute_frame`.

    ⛔ **This was a local literal and it was NOT valid**, twice over: it wrote
    `included: {}` and gave the root **no `content_hash`**. Under carried-request
    DRAFT 7 both are refused for their own sake, so every arm-(f) row below was
    proving that a connection survives a refusal by driving a *third* refusal —
    the same shape this docstring already records for the `"system/execute"`
    type literal, arriving a second time through a different member of the
    frame. The fixture now lives in one module for the whole suite.
    """
    return valid_execute_frame(request_id)


async def _read_frame(session) -> bytes | None:
    """The next frame's payload, or ``None`` if the peer sent nothing.

    ``None`` IS the bare-close / silent-drop behaviour §4.11 forbids, so
    distinguishing it from a coded frame is the whole measurement.

    ⚠ **Read through the SESSION, not a socket** (0.8.3.26): *"nothing
    crosses a transport outside a secure channel."* A row that wrote these
    frames to a bare socket would be writing an invalid flight 1 and
    measuring the channel's refusal instead of §4.11's — and the two look
    identical from outside, which is what makes it worth saying.
    """
    return await session.read_raw_frame(timeout=5.0)


def _error_of(payload: bytes | None) -> tuple[int, str, str]:
    """``(status, code, request_id)`` from a response frame."""
    assert payload is not None, (
        "the peer put NOTHING on the wire. §4.11: 'Dropping the frame — no "
        "response and no close' and 'closing with no coded frame' are BOTH "
        "non-conformant, and they are distinct failures rather than one. A "
        "bare close is indistinguishable from a network fault (§4.6)."
    )
    env = ecf_decode(payload)
    data = env["root"].get("data", {})
    result = data.get("result") or {}
    code = result.get("code") or result.get("data", {}).get("code")
    return data.get("status"), code, data.get("request_id")


class TestTheTruncatedArmIsUnreachableOnASession:
    """⛔ **`SA-PY-91`: §4.11's truncated-frame arm has no input left on a
    session, and both ways of producing one are answered with no byte.**

    The arm is still in the table — *"a truncated frame, or a length prefix
    that never completes"* → `400 invalid_request` — and `0.8.2.25` widened
    the code precisely to cover it. §4.0 then makes it undrivable: the frame
    stream lives inside `DATA` messages, so a partial frame can only be
    stranded by **ending the direction**, and

    * a `CLOSE` *"not on a frame boundary"* is **malformed**, which *"ends the
      session with no byte sent"*;
    * a transport that ends is **truncation** (§4.0 *Close* (4)), with nothing
      to answer on;
    * a sender that stops and holds the session open has not refused
      anything — the receiver is still waiting.

    **These two rows therefore assert the reachable dispositions**, and they
    are kept rather than deleted because the behaviour has to stay traceable
    to the ruling: filed as `SA-PY-91`, routed, and nothing is relaxed —
    every whole-frame member of the class still answers, in the classes
    below.
    """

    @pytest.mark.asyncio
    async def test_a_close_mid_frame_is_refused_with_no_byte(
        self, listening_peer,
    ):
        """The first of the two ways, and §4.0 names the disposition."""
        _peer, port = listening_peer
        session, _first = await open_established("127.0.0.1", port)
        try:
            await session.send_raw(struct.pack(">I", 4096) + b"short")
            # Written through the binding, because this peer's own
            # `send_close` refuses a mid-frame close — the sender's half of
            # the same §4.0 rule. The hostile input needs a sender that does
            # not have it.
            from entity_core.protocol.session_transport import (
                CLOSE,
                encode_message,
            )
            session.stream._writer.write(
                session.stream._binding.protect(encode_message(CLOSE)),
            )
            await session.stream.drain()
            # ⚠ Raw bytes to EOF, not `_read_frame`: that returns ``None`` for
            # a `CLOSE` as for an EOF, so it passed while this peer SENT a
            # `CLOSE` here (conformance `-28-f`, `CORE-CLOSE-FRAME-BOUNDARY-1`,
            # measured at `1bb1230`).
            answer = await asyncio.wait_for(session.stream._reader.read(), 3.0)
            assert answer == b"", (
                "a `CLOSE` on a half-written frame was ANSWERED; §4.0 makes "
                "it a malformed transport message, which ends the session "
                "with no byte sent"
            )
        finally:
            await session.aclose()

    @pytest.mark.asyncio
    async def test_a_dead_transport_mid_frame_answers_nothing(
        self, listening_peer,
    ):
        """The second way: the direction ends, so it was truncated.

        ⚠ **This is the row that would be a §4.11 violation if §4.0 did not
        rule it.** *"Dropping the frame — no response and no close"* is
        non-conformant **for a refusal**, and this is not a refusal: the peer
        has nothing to refuse and no live direction to refuse it on.
        """
        _peer, port = listening_peer
        session, _first = await open_established("127.0.0.1", port)
        await session.send_raw(struct.pack(">I", 4096) + b"short")
        session.close()
        # Nothing to assert on the wire — the transport is gone, which is the
        # point. What the row holds is that the peer survives it, so the next
        # row's session can be established at all.
        await asyncio.sleep(0.1)

        again, first = await open_established("127.0.0.1", port)
        try:
            assert first.root.get("type") is not None, (
                "the peer did not survive a truncated frame stream — §4.9's "
                "no-crash rule reaches this too"
            )
        finally:
            await again.aclose()


class TestNeverBecomesAnEnvelopeIsWiderThanDoesNotDecode:
    """§4.7's widened scope (0.8.2.25): *"a frame that never becomes an
    Envelope at all ``[MUST]`` — un-parseable, truncated or non-canonical
    CBOR, or a length prefix that never completes."*

    Found building the arm (f) row, not routed by anyone. A payload can decode
    perfectly and still not be an envelope, and this peer had no check for it:
    the line after the decode is ``data.get("root")``, so CBOR ``null``
    reached it and raised ``AttributeError: 'NoneType' object has no attribute
    'get'`` out of the framing layer.

    It still produced a coded 400 — via the serve loop's catch-all — which is
    why nothing surfaced it. What the fallback could not supply is the
    ``stream_synchronized`` property, so the peer closed a connection whose
    stream was on a frame boundary, failing arm (f) on an input arch's own
    sentence covers.
    """

    @pytest.mark.asyncio
    async def test_a_payload_that_decodes_to_a_non_map_is_refused_AND_survives(
        self, listening_peer,
    ):
        _peer, port = listening_peer
        session, _first = await open_established("127.0.0.1", port)
        try:
            await session.send_raw(
                _frame(DECODES_BUT_NOT_AN_ENVELOPE)
                + _valid_execute("req-after-non-map")
            )
            refusal = _error_of(await _read_frame(session))
            following = _error_of(await _read_frame(session))
        finally:
            await session.aclose()

        assert refusal[0] == 400
        assert refusal[1] == "invalid_request"
        assert following[2] == "req-after-non-map", (
            "a whole frame that merely is not a map left the stream on a "
            "frame boundary, so §9 arm (f) applies: the connection MUST NOT "
            "be closed. Pre-fix this raised an AttributeError, which carries "
            "no stream disposition, so the peer closed."
        )


class TestTheOversizeArm:
    """Arm (c) — §4.10(a)'s code, which this peer did not emit anywhere.

    0.8.2.25 changed this arm's *strength* (``SHOULD`` + ``MAY close`` became
    a ``[MUST]`` governed by §4.11) and not its code: ``413
    payload_too_large`` has been §4.10(a)'s answer throughout. py answered
    ``400 invalid_request`` because the oversize check raised a bare
    ``FramingError`` and one ``else`` gave every ``FramingError`` one code —
    the *"a single code for the class"* defect §4.11 names, at the member
    whose code was never in question.
    """

    @pytest.mark.asyncio
    async def test_an_oversize_declaration_is_413_payload_too_large(
        self, listening_peer,
    ):
        """A length prefix over the maximum, and no payload at all.

        Nothing is sent after the prefix deliberately: the refusal MUST come
        from the declared length, *"before fully buffering or decoding it"*
        (§4.10(a)). A peer that waited for the bytes would hang here, which is
        the allocation this row exists to refuse.
        """
        _peer, port = listening_peer
        session, _first = await open_established("127.0.0.1", port)
        try:
            await session.send_raw(struct.pack(">I", MAX_MESSAGE_SIZE + 1))
            status, code, _rid = _error_of(await _read_frame(session))
        finally:
            await session.aclose()

        assert status == 413, (
            "§4.10(a)/§4.11: an inbound envelope over the configured maximum "
            "is `413 payload_too_large`. py answered 400 — a status in the "
            "wrong CLASS, so a caller cannot tell 'your request is malformed' "
            "(fix the request) from 'your request is too big' (split it)."
        )
        assert code == "payload_too_large"


class TestArmFTheConnectionSurvivesASYNCHRONIZEDRefusal:
    """Arm (f) — *"the arm nothing else implies"*.

    A pre-admission refusal on a **multiplexed** connection MUST NOT cost an
    admitted in-flight request its response (§4.9(c)). py emitted the coded
    frame and then closed on every cause, so it passed arms (a)-(e) and failed
    this one — which is exactly why §9 scores it separately.
    """

    @pytest.mark.asyncio
    async def test_a_bad_frame_between_two_valid_ones_costs_neither_a_response(
        self, listening_peer,
    ):
        """``[valid A][undecodable][valid B]`` in one write.

        Both A and B MUST be answered. This is the multiplex property without
        needing a slow handler to hold a request open: the refusal is
        interleaved between two admitted requests on one connection, and a
        peer that closes on the refusal loses B.
        """
        _peer, port = listening_peer
        session, _first = await open_established("127.0.0.1", port)
        try:
            await session.send_raw(
                _valid_execute("req-A")
                + _frame(UNPARSEABLE_CBOR)
                + _valid_execute("req-B")
            )
            seen = []
            for _ in range(3):
                payload = await _read_frame(session)
                if payload is None:
                    break
                seen.append(_error_of(payload))
        finally:
            await session.aclose()

        ids = [rid for _s, _c, rid in seen]
        assert "req-A" in ids, "the request BEFORE the bad frame was not answered"
        assert "req-B" in ids, (
            "the request AFTER the bad frame was not answered — the peer "
            "closed the connection to punish one undecodable frame, which "
            "§4.9(c) forbids for every admitted request on it and §4.10 "
            "forbids again ('MUST NOT degrade service to in-flight "
            "requests'). §9 arm (f)."
        )
        assert any(
            code == "invalid_request" and not rid for _s, code, rid in seen
        ), (
            "the refusal itself is still owed: surviving the bad frame MUST "
            "NOT be implemented by ignoring it, which is the silent-drop "
            "failure §4.11 lists as the weaker of the two."
        )

    @pytest.mark.asyncio
    async def test_an_oversize_frame_between_two_valid_ones_costs_neither_a_response(
        self, listening_peer, monkeypatch,
    ):
        """``[valid A][oversize prefix + its whole body][valid B]``: arm (f) for (c).

        SUITE `CORE-PREADMISSION-REFUSAL-1` (f) binds *"the members whose
        frame was consumed whole — (a1), (b), (c), (d)"*, oversize among them:
        its length prefix completed, so the body can be skipped, unbuffered,
        and the next frame read. py answered the `413` and then closed, as go
        and rust did (go `-09-b` G-09b-2,
        `core_preadmission_multiplex_inflight_survives` (c)).

        The maximum is lowered for the row so the body is small; the code
        path is the one a 16 MiB frame takes.
        """
        from entity_core.protocol import framing

        limit = 4096
        monkeypatch.setattr(framing, "MAX_MESSAGE_SIZE", limit)
        _peer, port = listening_peer
        session, _first = await open_established("127.0.0.1", port)
        try:
            oversize = struct.pack(">I", limit + 1) + b"\xa5" * (limit + 1)
            await session.send_raw(
                _valid_execute("req-A") + oversize + _valid_execute("req-B"),
            )
            seen = []
            for _ in range(3):
                payload = await _read_frame(session)
                if payload is None:
                    break
                seen.append(_error_of(payload))
        finally:
            await session.aclose()

        ids = [rid for _s, _c, rid in seen]
        assert "req-A" in ids, "the request BEFORE the oversize frame was not answered"
        assert (413, "payload_too_large") in [(s, c) for s, c, _rid in seen], (
            f"the oversize frame was not refused 413 payload_too_large: {seen}"
        )
        assert "req-B" in ids, (
            "the request AFTER the oversize frame was not answered: the peer "
            "closed. Its length prefix completed, so the body can be skipped "
            "and the stream stays on a frame boundary; §4.11 forbids the close "
            "while an admitted request is in flight. §9 arm (f), member (c)."
        )


    @pytest.mark.asyncio
    @pytest.mark.parametrize("cause", [
        "mis-keyed-included",
        "included-hash-mismatch",
        "closed-wrapper",
        "unhashed-root",
        "wrong-root-type",
    ])
    async def test_every_whole_consumed_cause_leaves_the_connection_serving(
        self, listening_peer, cause: str,
    ):
        """⛔ **ARM (f) WAS DRIVEN FOR ONE CAUSE OF FIVE, AND IT WAS FAILING ON
        THE OTHERS.** Found by go's gate, 2026-10-16.

        §9 binds arm (f) to *"the members whose frame was consumed whole —
        (a1), (b), (c), (d), (e)"*. The row above drives **(a1)** alone, the
        undecodable frame — and (a1) is the one cause that happens to raise a
        `FramingError`, which is the only class carrying
        ``stream_synchronized``. Every other cause reached the serve loop's
        ``getattr(e, "stream_synchronized", False)`` as a **False** and the
        peer **closed after emitting the coded frame**, which is precisely the
        failure (f) exists to score separately: *"py emitted the coded frame
        and then closed on every cause, so it passed arms (a)-(e) and failed
        this one."* That sentence was in this class's own docstring, describing
        a state it believed fixed.

        The specific miss was `HashValidationError`, which is not a
        `FramingError` and was never given the triple 0.8.2.25 put on that
        class. ⚠ **And the reason a 5,540-green suite could not see it is this
        row's absence, not the fix's difficulty** — one cause was driven, four
        were not, and *"N−1 of N is wire-indistinguishable from N of N"*
        applies to the causes of one arm exactly as `DR-5` applies to
        ingresses.

        ⚠ **Parametrized by CAUSE on purpose.** A single-cause row is what let
        this through; the parametrization is the enforcement point, so a sixth
        cause added to the boundary without a disposition fails here rather
        than at a counterpart's gate.
        """
        _peer, port = listening_peer
        session, _first = await open_established("127.0.0.1", port)
        try:
            await session.send_raw(
                _valid_execute("req-A")
                + _bad_frame(cause)
                + _valid_execute("req-B"),
            )
            seen = []
            for _ in range(3):
                payload = await _read_frame(session)
                if payload is None:
                    break
                seen.append(_error_of(payload))
        finally:
            await session.aclose()

        ids = [rid for _s, _c, rid in seen]
        assert "req-A" in ids, (
            f"[{cause}] the request BEFORE the bad frame was not answered"
        )
        assert "req-B" in ids, (
            f"[{cause}] the request AFTER the bad frame was not answered — the "
            f"peer closed to punish one refused frame. The frame was consumed "
            f"whole, so §9 arm (f) binds this cause and §4.9(c) owes every "
            f"admitted request on the connection its response"
        )


def _bad_frame(cause: str) -> bytes:
    """One frame per whole-consumed cause of §4.11, each refused for its own reason.

    Each is built from a LEGAL wrapper and broken in exactly one way, so a frame
    can never be illegal by accident in a second way it did not mean — which is
    how this file's fixtures came to be asserting verdicts about themselves.
    """
    from entity_core.protocol.entity import Entity

    beside = Entity(
        type="test/beside", data={"n": 1},
    ).to_dict(include_hash=True)
    wrapper = valid_execute_wrapper("req-bad")

    if cause == "mis-keyed-included":
        # Arm (d): the entity is sound, the KEY lies. Mechanism (a), SA-PY-95.
        wrapper["included"] = {b"\x00" + b"\x77" * 32: beside}
    elif cause == "included-hash-mismatch":
        # Arm (d)'s other half: the entity's own claimed hash is false.
        bad = {**beside, "content_hash": b"\x00" + b"\xaa" * 32}
        wrapper["included"] = {bad["content_hash"]: bad}
    elif cause == "closed-wrapper":
        # DRAFT 7 §1 — a key the hashes do not cover.
        wrapper["surprise"] = 1
    elif cause == "unhashed-root":
        # arch F119 — §1.1's MUST, and *"never run it"*.
        wrapper["root"] = {
            k: v for k, v in wrapper["root"].items() if k != "content_hash"
        }
    elif cause == "wrong-root-type":
        # Arm (b): a third root type.
        wrapper["root"] = root_entity("system/not/a/type", {"request_id": "x"})
    else:  # pragma: no cover - the parametrize list is the inventory
        raise AssertionError(f"unknown cause {cause!r}")
    return _frame(ecf_encode(wrapper))


class TestTheWrongRootTypeArm:
    """Arm (b) — and this peer was already right, ahead of the spec.

    §3.3 read *"the connection MUST be closed"* until 0.8.2.25, assigning no
    code and requiring no frame. py refused to close and answered a coded
    frame anyway, with the reason in the source: *"a validator probe should
    see the response, not a broken pipe. Stay on the connection: framing is
    intact; only the root type is unrecognized."* 0.8.2.25 ratified exactly
    that, and §9 records the prior form as *"a requirement that gates the
    defect is worse than an absent one."*

    Pinned rather than assumed: it is the one arm where this seat's behaviour
    was non-conformant to the letter and correct in substance, so a later
    reader "restoring" the close has a row to fail.
    """

    @pytest.mark.asyncio
    async def test_a_third_root_type_is_refused_and_the_connection_lives(
        self, listening_peer,
    ):
        _peer, port = listening_peer
        session, _first = await open_established("127.0.0.1", port)
        try:
            await session.send_raw(_frame(ecf_encode({
                "root": root_entity(
                    "system/not/a/message/type",
                    {"request_id": "req-third-type"},
                ),
            })) + _valid_execute("req-after"))

            first = _error_of(await _read_frame(session))
            second = _error_of(await _read_frame(session))
        finally:
            await session.aclose()

        assert first[0] == 400
        assert first[1] == "invalid_request", (
            "§3.3/§4.11 tabulate a non-EXECUTE/EXECUTE_RESPONSE root as "
            "`400 invalid_request`."
        )
        assert second[2] == "req-after", (
            "the frame after a wrong-root-type refusal was not answered — "
            "framing is intact here, so there is no reason to close and "
            "§4.9(c) forbids it for anything admitted."
        )


class TestTheTeeth:
    """Without these, the rows above pass on a peer that answers 400 to
    everything, or that has turned every ordinary disconnect into noise."""

    @pytest.mark.asyncio
    async def test_a_clean_EOF_AT_A_FRAME_BOUNDARY_is_still_silent(
        self, listening_peer,
    ):
        """The control the truncated-arm fix could break.

        A peer hanging up *between* frames offered no frame, so there is
        nothing to refuse and §4.11 does not reach it. If this row fails, the
        fix has started answering ordinary disconnects — which would put a
        coded refusal on the wire for every well-behaved client that closes a
        connection, and make the truncated rows above pass for the wrong
        reason.
        """
        _peer, port = listening_peer
        session, _first = await open_established("127.0.0.1", port)
        try:
            # A conformant close: `CLOSE` on a frame boundary, which is the
            # ordinary disconnect. The session's own end-marker is what makes
            # this distinguishable from the truncation above at all — before
            # the fold the discriminator was `IncompleteReadError.partial`,
            # and §4.0 now states it as a rule rather than leaving it to an
            # exception's attribute.
            await session.stream.send_close()
            payload = await _read_frame(session)
        finally:
            await session.aclose()

        assert payload is None, (
            "the peer answered a refusal to a session that simply closed at a "
            "frame boundary. Nothing was offered, so §4.11 does not reach it."
        )

    @pytest.mark.asyncio
    async def test_the_three_causes_do_not_collapse_to_one_answer(
        self, listening_peer,
    ):
        """§4.11's actual MUST is about the TABLE, not any row.

        *"The frame obligation belongs to the class; the CODE belongs to the
        cause."* Three causes, three pairs — a peer with one code for the
        class passes every individual row that only asserts "a frame arrived"
        and fails here.
        """
        _peer, port = listening_peer

        async def drive(frame_bytes: bytes) -> tuple[int, str]:
            session, _first = await open_established("127.0.0.1", port)
            try:
                await session.send_raw(frame_bytes)
                status, code, _rid = _error_of(await _read_frame(session))
                return status, code
            finally:
                await session.aclose()

        # ⚠ **Two causes, not three** — the truncated arm is unreachable on a
        # session (`SA-PY-91`), so a row that still drove it would be
        # asserting an answer §4.0 forbids. The claim this row makes is
        # unchanged: the class shares one obligation and the causes keep
        # different codes.
        framing = await drive(_frame(UNPARSEABLE_CBOR))
        oversize = await drive(struct.pack(">I", MAX_MESSAGE_SIZE + 1))

        assert framing == (400, "invalid_request")
        assert oversize == (413, "payload_too_large")
        assert oversize != framing, (
            "oversize and un-parseable answered the same pair — the code no "
            "longer selects the caller's remedy, which is the whole reason "
            "§4.11 splits the class from the cause."
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("plaintext", [
    bytes([0x00]), bytes([0x03]), bytes([0x04]), bytes([0x7F]), bytes([0xFF]),
    bytes([0x7F, 0x00]), bytes([0x02, 0x00]), bytes([0x02]) + b"\x00" * 16,
], ids=[
    "type-00", "type-03", "type-04", "type-7f", "type-ff", "type-7f-one-byte",
    "close-1-byte-body", "close-16-byte-body",
])
async def test_a_malformed_transport_message_ends_the_session_with_no_byte(
    listening_peer, plaintext,
) -> None:
    """§4.0: *"an unknown type, a `CLOSE` with a body … ends the session with
    no byte sent"* — read as raw bytes to EOF, so a `CLOSE` is visible.

    conformance ``ROUTING-2026-11-28-f-entity-core-py-five-session-rules-the-peer-breaks-at-0-8-3-40``,
    ``CORE-TRANSPORT-MALFORMED-1``: all twelve arms sent a `CLOSE` at
    ``1bb1230``. ``bd90f92`` fixed it with no row that could see the `CLOSE`.
    """
    _peer, port = listening_peer
    session, _first = await open_established("127.0.0.1", port)
    try:
        session.stream._writer.write(session.stream._binding.protect(plaintext))
        await session.stream.drain()
        answer = await asyncio.wait_for(session.stream._reader.read(), 3.0)
        assert answer == b"", (
            f"a malformed transport message {plaintext[:4].hex()} was "
            f"answered with {len(answer)} bytes; §4.0 sends none"
        )
    finally:
        await session.aclose()
