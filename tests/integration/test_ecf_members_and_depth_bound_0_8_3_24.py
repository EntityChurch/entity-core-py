"""0.8.3.24 — P-6 (the well-formedness line) and P-7 (the depth bound).

Two fold items that meet at the same place: the **raw bytes of a received
frame**, before anything has decoded them.

.. rubric:: P-6 — `invalid_request` vs `non_canonical_ecf` is RFC 8949 §3

§4.7, at `.24`:

    *"'Decodes' is RFC 8949 §3 well-formedness. Bytes that are not well-formed
    — truncated (including after a tag head), a reserved additional-information
    value (28–30), a two-byte simple value below 32 — are `invalid_request`.
    Bytes that are well-formed and not ECF are `non_canonical_ecf`: a tag, an
    indefinite length, a non-minimal head, a non-shortest float, a
    non-canonical NaN, keys out of order, duplicate keys, invalid UTF-8 in a
    text string, `undefined`, and any unassigned simple value."*

⛔ **`cbor2` refuses a superset of "not well-formed", and the overflow is
exactly a `non_canonical_ecf` member.** Invalid UTF-8 is a §5.3.2 *validity*
failure — every head and length is correct — but a strict decoder raises on
it, so the frame reached the boundary as *"does not decode"* and took §4.11
arm (a1). go measured `400 invalid_request` here at this seat and at rust's
(`merge_p6_invalid_utf8_refused`). The remedies differ: *re-encode* is not
*your bytes are truncated*.

The walker that answers the canonical question has existed since the initial
release and **could not be consulted**, because its only caller took an
already-decoded frame. A validator positioned after the decode cannot correct
the decode — the fifth instance in this file's neighbourhood of *"the rule was
not un-implemented, it was unreached."*

.. rubric:: P-7 — a bound, or the sender picks our stack depth

§4.10(d) is new and is a `[MUST]`: *"a finite, declared bound … enforced at or
before every walk of the received bytes — the decode, the canonical-form
check, and any other."* This peer had **none**. The 0.8.3.23 session paid for
the specific case (a recursive validator on the receive path = a remote
stack-overflow DoS, ~20 KB on the wire) and fixed that one walker; §4.10(d) is
the general rule, and the enforcement point is one gate ahead of every walk,
because a per-walk bound has to be argued for again each time a walk is added.
"""

from __future__ import annotations

import asyncio

import cbor2
import pytest

from entity_core.conformance.strict import (
    MAX_RECEIVE_NESTING_DEPTH,
    canonical_ecf_violation,
    nesting_depth_violation,
)
from entity_core.crypto.identity import Keypair
from entity_core.peer.builder import PeerBuilder
from entity_core.protocol.framing import (
    FrameTooDeepError,
    FramingError,
    NonCanonicalEcfError,
    classify_undecodable_frame,
)
from entity_core.protocol.messages import Execute, ExecuteResponse
from tests.session_helpers import open_established

PORT = 19097


@pytest.fixture
async def server_peer():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT)
    yield peer
    await peer.stop()


async def _send_raw(payload: bytes) -> ExecuteResponse | None:
    """Put one length-prefixed frame of arbitrary bytes on the wire.

    Deliberately NOT `send_envelope`: every input here is one our own encoder
    refuses to produce, which is the point — the receive boundary's job is to
    answer bytes a remote chose. Returns the decoded response, or ``None`` if
    the peer answered nothing at all (which §4.11 calls non-conformant).
    """
    # ⚠ **Over an ESTABLISHED SESSION** (0.8.3.26): §4.0 admits no plaintext
    # frame and §4.11 scopes its coded-frame obligation to a session, so a
    # bare socket would measure the channel refusing an invalid flight 1.
    session, _first = await open_established("127.0.0.1", PORT)
    try:
        await session.send_raw(len(payload).to_bytes(4, "big") + payload)
        body = await session.read_raw_frame(timeout=5.0)
        assert body is not None, (
            "the peer answered nothing; §4.11 forbids the silent drop on an "
            "established session"
        )
        return ExecuteResponse.from_entity(cbor2.loads(body)["root"])
    except (TimeoutError, asyncio.IncompleteReadError):
        return None
    finally:
        session.close()
        try:
            await session.stream.wait_closed()
        except Exception:
            pass


def _pair(response: ExecuteResponse | None) -> tuple[int, str] | None:
    if response is None:
        return None
    return int(response.status), response.result["data"]["code"]


def _frame_with_bad_text(raw_text: bytes) -> bytes:
    """A frame whose only defect is one text string, hand-assembled.

    The envelope shape is real so the frame is a plausible EXECUTE rather than
    a lone scalar — the member under test has to be reachable *inside* a frame
    the boundary would otherwise admit, which is `merge_p6_*`'s shape.
    """
    #        {"root": {"type": <text>, ...}}  — one map, one key, one value
    return b"\xa1" + cbor2.dumps("root") + b"\xa1" + cbor2.dumps("type") + raw_text


# --------------------------------------------------------------------------
# P-6 — the well-formedness line, at the walker
# --------------------------------------------------------------------------


class TestP6TheWalkerClassifiesCorrectly:

    def test_invalid_utf8_is_a_CANONICAL_FORM_member(self):
        """⭐ go's `merge_p6_invalid_utf8_refused`.

        Header `0x62` declares a 2-byte text string; `0xff 0xfe` is not valid
        UTF-8. The head and the length are correct, so RFC 8949 §3
        well-formedness holds and the member is `non_canonical_ecf`.
        """
        violation = canonical_ecf_violation(b"\x62\xff\xfe")
        assert violation is not None and "UTF-8" in violation

    def test_a_two_byte_simple_value_below_32_is_NOT_well_formed(self):
        """§4.7 names it among the three well-formedness members, so the
        walker must stay **silent** and let the decoder answer
        `invalid_request`.

        It was reported as a canonical-form violation here — *"re-encode
        canonically"* about bytes no decoder may accept at all.
        """
        assert canonical_ecf_violation(b"\xf8\x01") is None
        assert canonical_ecf_violation(b"\xf8\x1f") is None

    def test_an_unassigned_simple_value_at_or_above_32_IS_a_member(self):
        """Well-formed, and not ECF. The neighbour of the row above, with the
        opposite answer — which is why the boundary `val < 32` is the whole
        content of that pair."""
        violation = canonical_ecf_violation(b"\xf8\x20")
        assert violation is not None and "simple value" in violation

    @pytest.mark.parametrize("payload,member", [
        (b"\xf7", "undefined"),
        (b"\xc1\x01", "tag"),
        (b"\x9f\x01\xff", "indefinite"),
        (b"\x18\x01", "non-minimal"),
    ])
    def test_the_other_members_are_still_members(self, payload, member):
        violation = canonical_ecf_violation(payload)
        assert violation is not None, member

    def test_duplicate_map_keys_are_a_member(self):
        """§4.7 lists *"duplicate keys"* in its own right. Our ordering check
        requires a **strict** increase, so equal adjacent keys fail it — the
        member is covered by the predicate rather than by a second scan, and
        this row is what says so."""
        dup = b"\xa2" + cbor2.dumps("a") + b"\x01" + cbor2.dumps("a") + b"\x02"
        assert canonical_ecf_violation(dup) is not None

    @pytest.mark.parametrize("raw,canonical", [
        (b"\xf9\x7e\x01", False),
        (b"\xf9\xfe\x00", False),
        (b"\xf9\x7e\xff", False),
        (b"\xf9\x7e\x00", True),
    ])
    def test_the_f16_NaN_payload_has_one_canonical_spelling(self, raw, canonical):
        """§4.7 lists *"a non-canonical NaN"*.

        ⚠ The module docstring already claimed `0x7e00` was the canonical f16
        NaN and **no code checked it**. f32 and f64 NaNs were refused anyway
        (both fit f16, so minimization caught them), so only the f16 spelling
        slipped through — a documented rule with no enforcement point, which is
        the standing shape.
        """
        assert (canonical_ecf_violation(raw) is None) is canonical

    def test_a_real_f16_is_not_mistaken_for_a_NaN(self):
        """The control. An exponent that is not all-ones is an ordinary float,
        and a mask that caught those would redden every float-carrying
        entity."""
        assert canonical_ecf_violation(cbor2.dumps(1.5, canonical=True)) is None
        assert canonical_ecf_violation(cbor2.dumps(0.0, canonical=True)) is None

    def test_infinity_is_not_a_NaN(self):
        """Exponent all-ones with a ZERO mantissa is ±Inf, which has one
        encoding and is canonical. The mantissa test is what separates them."""
        assert canonical_ecf_violation(b"\xf9\x7c\x00") is None
        assert canonical_ecf_violation(b"\xf9\xfc\x00") is None


class TestP6TheBoundaryReAdjudicatesTheDecoder:

    def test_an_undecodable_but_well_formed_frame_becomes_non_canonical(self):
        """`classify_undecodable_frame` is the re-adjudication.

        The decoder said *"does not decode"*; the walker says *"well-formed and
        not canonical"*; the walker wins, because §4.7 defines the partition by
        RFC 8949 §3 and not by whatever a given library refuses.
        """
        refusal = classify_undecodable_frame(
            _frame_with_bad_text(b"\x62\xff\xfe"), "error decoding unicode string",
        )
        assert isinstance(refusal, NonCanonicalEcfError)
        assert (refusal.status, refusal.code) == (400, "non_canonical_ecf")

    def test_a_genuinely_malformed_frame_stays_invalid_request(self):
        """The control that keeps the re-adjudication honest.

        A truncated frame must NOT become `non_canonical_ecf`: *"re-encode"* is
        not the remedy for *"your bytes are cut short"*, and 0.8.2.24 ruled
        this direction explicitly. If the walker claimed truncation it could
        start refusing frames our own encoder produced, which is the one
        failure mode a receive-path validator must not have.
        """
        refusal = classify_undecodable_frame(b"\x82\x01", "premature end of stream")
        assert not isinstance(refusal, NonCanonicalEcfError)
        assert isinstance(refusal, FramingError)
        assert (refusal.status, refusal.code) == (400, "invalid_request")
        # X-9 made this arm a `MalformedFrameError` so it can CORRELATE when
        # the id is readable. A truncated frame has none, and the empty id is
        # the thing that matters here, not the class.
        assert getattr(refusal, "request_id", None) is None

    def test_the_refusal_IS_CORRELATED_so_the_caller_can_receive_it(self):
        """⭐ 0.8.3.23's lesson, applied to the new member.

        §4.11/§5.2a ask for correlation *"where available"*, and for a frame
        that is merely non-canonical the `request_id` **is** available — it is
        sitting in the bytes. Answering with an empty id leaves the caller
        blocked to its own §6.11(c) deadline on a response that was really
        sent, which §4.11 counts as a drop. That exact failure was measured
        while landing `.23`: a correct refusal, received as a `TimeoutError`.
        """
        frame = cbor2.dumps({
            "root": {
                "type": "system/protocol/execute",
                "data": {"request_id": "req-p6", "operation": "get"},
            },
            "included": {},
        }, canonical=True)
        # Corrupt one byte of a text string's payload, in place, so the frame
        # stays well-formed and stops being decodable.
        broken = frame.replace(b"get", b"g\xff\xfe")
        refusal = classify_undecodable_frame(broken, "error decoding unicode string")
        assert isinstance(refusal, NonCanonicalEcfError)
        assert refusal.request_id == "req-p6", (
            "the id is in the bytes; a lenient decode recovers it for "
            "correlation only and admits nothing"
        )

    @pytest.mark.asyncio
    async def test_invalid_utf8_over_the_WIRE_is_400_non_canonical_ecf(
        self, server_peer
    ) -> None:
        """go's row, driven on a socket rather than argued.

        A status-only check set cannot see this: both answers are `400`. The
        code is the whole finding, which is why §4.7 partitions by remedy.
        """
        frame = cbor2.dumps({
            "root": {
                "type": "system/protocol/execute",
                "data": {
                    "request_id": "req-utf8",
                    "uri": f"entity://{server_peer.peer_id}/system/status",
                    "operation": "get",
                },
            },
            "included": {},
        }, canonical=True)
        broken = frame.replace(b"system/status", b"system/stat\xff\xfe")
        assert len(broken) == len(frame), "the length prefix must stay honest"
        assert _pair(await _send_raw(broken)) == (400, "non_canonical_ecf")


# --------------------------------------------------------------------------
# P-7 — the declared bound
# --------------------------------------------------------------------------


def _nest(levels: int) -> bytes:
    """``levels`` nested one-element arrays, assembled as BYTES.

    ⚠ **Not via `cbor2.dumps`, and the reason is the finding.** The first
    version of this helper built a nested Python list and encoded it, and at
    20 000 levels it raised `RecursionError` **in the test's own encoder** —
    cbor2's encoder recurses too. An attacker has no such problem: `0x81` is
    one byte per level, so the hostile frame is a `bytes` literal costing
    `levels` bytes to construct and `levels` bytes to send.

    That asymmetry is exactly why §4.10(d) exists, and it is why a fixture
    built through our own encoder cannot express the input the rule is about.
    """
    return b"\x81" * levels + b"\x01"


class TestP7TheDepthBound:

    def test_the_bound_is_finite_and_declared(self):
        """§4.10(d) makes *finite and declared* the normative part; the value
        64 is §4.10's explicitly non-normative recommendation."""
        assert isinstance(MAX_RECEIVE_NESTING_DEPTH, int)
        assert 0 < MAX_RECEIVE_NESTING_DEPTH < 10_000

    def test_depth_counts_the_outermost_item_as_one(self):
        """*"Depth counts each array, map and tag head, the outermost item
        being depth 1."* So exactly `bound` levels is admissible and
        `bound + 1` is not — an off-by-one here is a conformance divergence,
        not a style question."""
        assert nesting_depth_violation(_nest(MAX_RECEIVE_NESTING_DEPTH)) is None
        assert nesting_depth_violation(_nest(MAX_RECEIVE_NESTING_DEPTH + 1)) is not None

    def test_maps_count_too(self):
        item: object = 1
        for _ in range(MAX_RECEIVE_NESTING_DEPTH + 1):
            item = {"k": item}
        assert nesting_depth_violation(cbor2.dumps(item, canonical=True)) is not None

    def test_a_TAG_HEAD_counts_as_a_level(self):
        """§4.10(d) says so explicitly, and the ordering matters: a frame that
        is both over-deep and tagged takes the **depth** code, because the
        bound runs *"at or before every walk"* and the tag check is a walk."""
        payload = b"\x01"
        for _ in range(MAX_RECEIVE_NESTING_DEPTH + 5):
            payload = b"\xd9\xd9\xf7" + payload
        assert nesting_depth_violation(payload) is not None

    def test_an_ordinary_envelope_is_nowhere_near_the_bound(self):
        """The control, and the reason the bound can be this low: a real frame
        nests a handful of levels. A bound correct code can reach is the only
        kind that means anything."""
        frame = cbor2.dumps({
            "root": {
                "type": "system/protocol/execute",
                "data": {
                    "request_id": "r",
                    "operation": "put",
                    "params": {"data": {"entity": {"type": "t", "data": {
                        "nested": [1, 2, {"deep": [{"deeper": True}]}],
                    }}}},
                },
            },
            "included": {},
        }, canonical=True)
        assert nesting_depth_violation(frame) is None

    def test_malformed_bytes_are_NOT_claimed_as_too_deep(self):
        """The decoder owns well-formedness. Answering *"too deep"* about a
        truncated frame is the same wrong-remedy error §4.11 partitions the
        codes to avoid."""
        assert nesting_depth_violation(b"\x82\x01") is None
        assert nesting_depth_violation(b"") is None
        assert nesting_depth_violation(b"\x9c") is None  # reserved 28

    @pytest.mark.asyncio
    async def test_a_deep_frame_is_400_invalid_request_over_the_wire(
        self, server_peer
    ) -> None:
        """§4.7: *"the frame may be well-formed, but the responder cannot act
        on it as a request."* `400 invalid_request`."""
        assert _pair(await _send_raw(_nest(5_000))) == (400, "invalid_request")

    @pytest.mark.asyncio
    async def test_the_peer_KEEPS_SERVING_after_a_deep_frame(
        self, server_peer
    ) -> None:
        """⭐ §4.11 arm (3a)'s own observable: *"and a following request on the
        same peer succeeds."*

        This is the arm that distinguishes a bound from a crash. The 0.8.3.23
        DoS answered nothing and killed the connection — a `RecursionError`
        propagating **past** the §4.11 refusal path — and from the outside
        *"refused correctly"* and *"died quietly"* differ only in whether the
        next request works.
        """
        assert _pair(await _send_raw(_nest(5_000))) == (400, "invalid_request")
        session, _first = await open_established("127.0.0.1", PORT)
        try:
            follow_up = Execute.create(
                uri=f"entity://{server_peer.peer_id}/system/status", operation="get",
            )
            from entity_core.protocol.envelope import Envelope

            await session.send(Envelope(root=follow_up.to_entity()))
            response = ExecuteResponse.from_entity((await session.recv()).root)
            # Pre-handshake, so the ANSWER is a refusal — what matters is that
            # the peer answered at all and on its own terms (§4.7's 401 arm),
            # not that it served the request.
            assert int(response.status) == 401, (
                "the peer must still be serving after refusing a deep frame; "
                f"got {response.status}"
            )
        finally:
            await session.aclose()

    @pytest.mark.asyncio
    async def test_a_deep_frame_does_not_raise_RecursionError_anywhere(
        self, server_peer
    ) -> None:
        """The regression this bound generalizes.

        20 000 levels is ~20 KB on the wire. Before 0.8.3.23's iterative
        rewrite that raised `RecursionError` out of the middle of the refusal
        path; the bound now means no walker ever sees it, so the depth that
        used to be fatal is answered at the boundary for the cost of reading
        64 headers.
        """
        assert _pair(await _send_raw(_nest(20_000))) == (400, "invalid_request")


class TestTheGateRunsBeforeEveryWalk:
    """§4.10(d): *"at or before every walk of the received bytes."*

    One gate ahead of all of them, because a per-walk bound has to be argued
    for again every time a walk is added — and this peer walks a received
    frame at least four times.
    """

    def test_the_depth_gate_precedes_the_decode_at_every_ingress(self):
        """A source-order assertion, which is unusual and is the point.

        The property is *"nothing walks these bytes before the bound is
        checked"*, and no behavioural test can see it: a frame within the bound
        behaves identically either way, and a frame past it is refused either
        way — until the walk that runs first is one that overflows a C stack
        instead of raising. `cbor2`'s decoder recurses in C, so an ordering
        regression here is a segfault, not a failed assertion.

        The three ingresses are TCP (`recv_envelope`), the HTTP server and the
        HTTP client. **No cohort probe dials HTTP**, so two of the three are
        unreachable by every check in the ecosystem.
        """
        import pathlib

        root = pathlib.Path(__file__).resolve().parents[2] / "packages"
        core = root / "entity-core" / "src" / "entity_core"
        ingresses = [
            core / "protocol" / "framing.py",
            core / "peer" / "http_server.py",
            core / "peer" / "http_client.py",
        ]
        for path in ingresses:
            src = path.read_text(encoding="utf-8")
            gate = src.index("enforce_receive_depth_bound(")
            # The *call*, not the import or the definition.
            calls = [
                i for i in range(len(src))
                if src.startswith("enforce_receive_depth_bound(", i)
                and not src[:i].rstrip().endswith("def")
            ]
            assert calls, f"{path.name} has no depth gate"
            gate = min(calls)
            decode = src.index("ecf_decode(")
            # In framing.py `ecf_decode` also appears in the import block; take
            # the first CALL with an argument that is not the import line.
            decodes = [
                i for i in range(len(src))
                if src.startswith("ecf_decode(", i)
            ]
            decode = min(decodes)
            assert gate < decode, (
                f"{path.name}: §4.10(d) requires the depth bound at or before "
                "EVERY walk, and `ecf_decode` recurses in C — an ordering "
                "regression here is a segfault, not a failed assertion"
            )

    def test_the_bound_is_enforced_by_a_raise_not_a_return(self):
        """`enforce_receive_depth_bound` must be impossible to call and ignore.

        Its sibling `nesting_depth_violation` returns a message, which a call
        site can drop on the floor — the shape that made `validate_absolute_path`
        a no-op at two call sites until `G6` wired its verdict. The enforcing
        wrapper raises.
        """
        from entity_core.protocol.framing import enforce_receive_depth_bound

        enforce_receive_depth_bound(_nest(4))  # within the bound: returns
        with pytest.raises(FrameTooDeepError):
            enforce_receive_depth_bound(_nest(MAX_RECEIVE_NESTING_DEPTH + 1))


class TestTheRefusalPathIsBehindTheBoundToo:
    """`entity-core-rust`'s §4 grep, answered at this seat.

    rust found a **pre-authentication process abort**: its bounded walker
    refused a deep frame correctly, and `decode_envelope_root` — a second,
    **unbounded** recursive walker, run on a frame that had *just been
    refused*, to recover the `request_id` for §4.11's coded refusal — then
    overflowed the stack. 50 000 nested array heads, one byte per level, so
    the sender pays nothing. *The unbounded walker sat downstream of the
    bounded walker's error path, which is the one place a reader asking "is
    the walk bounded?" does not look.* rust asked go and py to check for a
    third walker, and specifically for one on another walker's refusal path.

    ⭐ **This round added exactly that shape here** —
    `framing._prefix_correlation_id`, which decodes a refused frame pair by
    pair to correlate X-9's refusal (`cbor2`'s decoder recurses in C). It is
    safe, and the reason is P-7's design rather than care: §4.10(d)'s bound
    is enforced **at the boundary, before the first walk**, not per walker,
    so every later walk — including ones added afterwards on a refusal path
    — inherits it. That is what *"at or before EVERY walk is satisfied by
    running first, and that is the only way to satisfy it that survives the
    next walk being added"* buys, and this is the first time it has been
    collected.

    Pinned at all three ingresses, because the property belongs to the
    boundary and two of the three are unreachable by every probe in the
    ecosystem.
    """

    @pytest.mark.parametrize("ingress", [
        "protocol/framing.py", "peer/http_server.py", "peer/http_client.py",
    ])
    def test_no_walk_precedes_the_bound_at_any_ingress(self, ingress):
        import pathlib

        core = (
            pathlib.Path(__file__).resolve().parents[2]
            / "packages" / "entity-core" / "src" / "entity_core"
        )
        src = (core / ingress).read_text(encoding="utf-8")
        calls = [
            i for i in range(len(src))
            if src.startswith("enforce_receive_depth_bound(", i)
            and not src[:i].rstrip().endswith("def")
        ]
        assert calls, f"{ingress} has no depth gate"
        gate = min(calls)
        # Every walker this file can reach on the receive path, refusal
        # walkers included. A name added here that runs before the gate is
        # the regression rust paid for.
        for walker in (
            "ecf_decode(", "canonical_ecf_violation(", "wellformedness_violation(",
            "contains_cbor_tag(", "_best_effort_correlation_id(",
            "_prefix_correlation_id(", "_py_decoder.loads(", "decoder.decode(",
        ):
            first = src.find(walker)
            if first == -1:
                continue
            assert gate < first, (
                f"{ingress}: `{walker}` walks the received bytes before the "
                f"§4.10(d) bound is enforced. rust's §4 is what this row is "
                f"for: a walker on a REFUSAL path is still a walker, and the "
                f"one that recurses in C aborts the process instead of "
                f"raising"
            )

    def test_the_correlation_reader_is_never_reached_past_the_bound(self):
        """The behavioural half: a frame past the bound raises before the
        correlation reader runs, so the reader never sees sender-chosen
        depth."""
        from entity_core.protocol.framing import enforce_receive_depth_bound

        deep = _nest(MAX_RECEIVE_NESTING_DEPTH + 1)
        with pytest.raises(FrameTooDeepError):
            enforce_receive_depth_bound(deep)
