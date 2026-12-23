"""The whole frame is canonical ECF, or it is `400 non_canonical_ecf` (0.8.3.23).

`ENTITY-CORE-PROTOCOL` §4.11 / `ENTITY-CBOR-ENCODING` 1.10 close two gaps at
once, and this peer had both:

1. **Scope.** The member was read as *"a tag in a data-field position"*. It is
   *"a CBOR major-type-6 item **anywhere in the frame** — within a `data` field
   at any nesting depth, or in the envelope or an entity wrapper"*. py drove the
   wide reading **inside** `data` and routed the narrow wording as `SA-PY-66`;
   a tag outside every `data` field decoded and was **admitted**.
2. **Membership.** The code was never the tag rule's alone. §1.11 and ECF §9.2
   have required refusing **every** non-canonical encoding since **0.8.2.27**.
   ⛔ arch's `ROUTING-2026-09-16-h` told this cohort those members were
   *"optional new work"* and that existing behaviour was *"conformant and
   unchanged"* — **both halves wrong**, corrected in `2026-10-02-a` §3.1. A
   decoder running only a tag check admits all five others.

So the enforcement point is the **raw frame bytes at the receive boundary**,
not a walk of the decoded object. Two things make that safe, and both are
tested here rather than asserted in a comment:

* **the a1 partition holds** — bytes that do not decode stay `400
  invalid_request`; only bytes that decode and are non-canonical take this
  code. The walker is deliberately silent on well-formedness so `cbor2` stays
  the single authority (`conformance.strict.canonical_ecf_violation`);
* **no false positives on our own encoder** — `TestOurOwnFramesAreAdmissible`.
  A receive-path validator that can refuse frames its own peer produces is
  worse than no validator; go flagged this as the one guard to add
  (`ROUTING-2026-10-02-d` §2).
"""

from __future__ import annotations

import asyncio
import struct

import cbor2
import pytest

from entity_core.conformance.strict import (
    canonical_ecf_violation,
    is_canonical_ecf,
)
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.framing import Envelope
from entity_core.protocol.messages import Execute, ExecuteResponse
from entity_core.utils.ecf import ecf_encode
from tests.dial import accept_any_peer
from tests.session_helpers import open_established


@pytest.fixture
async def server_peer():
    peer = (
        PeerBuilder()
        .with_keypair(Keypair.generate())
        .with_all_handlers()
        .debug_mode(True)
        .build()
    )
    await peer.start("127.0.0.1", 0)
    host, port = peer._server.sockets[0].getsockname()[:2]
    yield peer, host, port
    await peer.stop()


def _execute_frame(peer_id: str) -> dict:
    """A plain, admissible EXECUTE as a decoded dict, ready to be re-encoded."""
    execute = Execute.create(
        uri=f"entity://{peer_id}/system/status", operation="get",
    )
    return Envelope(root=execute.to_entity()).to_dict()


async def _send_raw(bound, payload: bytes) -> tuple[int, str] | None:
    """Push one length-prefixed payload; return the responder's `(status, code)`.

    ``None`` means the peer answered nothing before closing — which is §4.11's
    named failure (*"indistinguishable from a network fault"*) and is never a
    pass.
    """
    # ⚠ **Over an ESTABLISHED SESSION** (0.8.3.26): §4.11 scopes its
    # coded-frame obligation to one, and §4.0 admits no plaintext frame at
    # all. A bare socket would make every row here measure the channel's
    # refusal of an invalid flight 1 — `None`, and a failure that looks
    # exactly like the non-conformance the rows are written to catch.
    _peer, host, port = bound
    session, _first = await open_established(host, port)
    try:
        await session.send_raw(struct.pack(">I", len(payload)) + payload)
        try:
            env = await asyncio.wait_for(session.recv(), timeout=5.0)
        except Exception:
            return None
        response = ExecuteResponse.from_entity(env.root)
        code = ""
        if isinstance(response.result, dict):
            code = response.result.get("data", {}).get("code", "")
        return int(response.status), code
    finally:
        await session.aclose()


class TestTagsOutsideData:
    """Gap 1 — the position. These are the frames that were admitted `200`."""

    async def test_a_tag_wrapping_the_whole_frame_is_refused(self, server_peer):
        """The input conformance measured a go peer answering `200` on.

        Tag 55799 is CBOR's self-describe marker — the one tag real encoders
        emit by accident — and here it wraps the entire envelope, outside every
        `data` field. A walker that descends into entity `data` never sees it.
        """
        peer = server_peer[0]
        payload = ecf_encode(cbor2.CBORTag(55799, _execute_frame(peer.peer_id)))
        result = await _send_raw(server_peer, payload)
        assert result is not None, (
            "the peer answered nothing — §4.11 forbids a bare close for every "
            "member of this class"
        )
        assert result == (400, "non_canonical_ecf"), (
            f"a tag wrapping the whole frame answered {result}; 0.8.3.23 makes "
            "it the same member with the same code as a tag inside `data`"
        )

    async def test_a_tag_in_the_envelope_is_refused(self, server_peer):
        """Inside the envelope map, outside any entity. Same member."""
        peer = server_peer[0]
        frame = _execute_frame(peer.peer_id)
        frame["included"] = cbor2.CBORTag(55799, [])
        result = await _send_raw(server_peer, ecf_encode(frame))
        assert result == (400, "non_canonical_ecf"), result

    async def test_a_tag_in_an_entity_wrapper_is_refused(self, server_peer):
        """On the entity map itself — beside `type`/`data`, not within `data`."""
        peer = server_peer[0]
        frame = _execute_frame(peer.peer_id)
        frame["root"]["content_hash"] = cbor2.CBORTag(
            55799, frame["root"]["content_hash"],
        )
        result = await _send_raw(server_peer, ecf_encode(frame))
        assert result == (400, "non_canonical_ecf"), result


class TestTheOtherFiveMembers:
    """Gap 2 — membership. Required since 0.8.2.27; arch called them optional.

    Each payload is hand-assembled, because the whole point is bytes no
    conformant encoder emits. They all **decode** — `cbor2` accepts every one —
    which is what puts them on this side of §4.11's a1 partition.
    """

    def _frame_with(self, peer_id: str, mutate) -> bytes:
        frame = _execute_frame(peer_id)
        return mutate(ecf_encode(frame))

    async def test_a_non_minimal_integer_is_refused(self, server_peer):
        """`{"v": 1}` with the 1 as `0x18 0x01` — go's own fixture's input.

        This is the exact shape of `merge_noncanonical_byte_fidelity`, which
        asserted `200` on it at both seats.
        """
        peer = server_peer[0]
        frame = _execute_frame(peer.peer_id)
        canonical = ecf_encode(frame)
        # `1` written in the 1-byte-argument form instead of inline.
        payload = canonical.replace(
            bytes([0xA1, 0x61, 0x76, 0x01]), bytes([0xA1, 0x61, 0x76, 0x18, 0x01]),
        )
        if payload == canonical:
            # No such literal in this frame — assemble the member directly so
            # the row never silently measures the unmutated frame.
            payload = bytes([0xA1, 0x61, 0x76, 0x18, 0x01])
        assert cbor2.loads(payload) is not None, "precondition: it must DECODE"
        result = await _send_raw(server_peer, payload)
        assert result is not None and result[0] == 400, result
        assert result[1] == "non_canonical_ecf", (
            f"a non-minimal integer answered code {result[1]!r}; §1.11 and ECF "
            "§9.2 have required refusing it since 0.8.2.27"
        )

    @pytest.mark.parametrize(
        "payload,member",
        [
            # Indefinite-length map: 0xbf … 0xff. Decodes fine; forbidden.
            pytest.param(
                bytes([0xBF, 0x61, 0x76, 0x01, 0xFF]), "indefinite length",
                id="indefinite-length-map",
            ),
            # Keys out of §1.3 order: "b" before "a" at equal length.
            pytest.param(
                bytes([0xA2, 0x61, 0x62, 0x01, 0x61, 0x61, 0x02]),
                "map keys not in canonical order", id="keys-out-of-order",
            ),
            # Non-minimal integer argument.
            pytest.param(
                bytes([0xA1, 0x61, 0x76, 0x18, 0x01]), "non-minimal",
                id="non-minimal-int",
            ),
            # A float32 carrying a value that fits f16 — the Rule-4 member,
            # and the one byte-pattern cbor2's C extension actually produces
            # (for 32768.0). A peer emitting it refuses its own frames.
            pytest.param(
                bytes([0xA1, 0x61, 0x66, 0xFA, 0x47, 0x00, 0x00, 0x00]),
                "f16 (minimization)", id="non-shortest-float",
            ),
            # `undefined` (0xf7).
            pytest.param(
                bytes([0xA1, 0x61, 0x76, 0xF7]), "undefined", id="undefined",
            ),
        ],
    )
    async def test_each_member_is_refused_non_canonical_ecf(
        self, server_peer, payload, member,
    ):
        """Every member decodes, and every member is `400 non_canonical_ecf`.

        ⚠ These frames are non-canonical **and** not envelopes — they have no
        `root`. The order in `admit_decoded_frame` is what makes the code
        right: the canonical check runs **before** the non-map arm, so the
        answer names the encoding rather than the shape. Ordered the other way
        every row here would read `invalid_request`, which is DR-3's own defect
        re-created from the far side.
        """
        # Precondition: the bytes DECODE. If they did not, §4.11 arm (a1)
        # would own them and `invalid_request` would be the right answer.
        cbor2.loads(payload)
        assert canonical_ecf_violation(payload) is not None, (
            f"precondition: the validator must see the {member!r} member in "
            f"{payload.hex()} — without this the row below passes vacuously"
        )
        result = await _send_raw(server_peer, payload)
        assert result is not None, (
            f"the peer answered nothing to the {member!r} member — §4.11 "
            "forbids a bare close"
        )
        assert result == (400, "non_canonical_ecf"), (
            f"the {member!r} member answered {result}"
        )


class TestTheA1PartitionStillHolds:
    """Malformed stays `invalid_request`; only non-canonical takes the new code.

    This is go's warning in `ROUTING-2026-10-02-d` §2 — *"watch the a1 vs
    non-canonical split"* — as a test. `canonical_ecf_violation` is silent on
    well-formedness for exactly this reason: `cbor2` is the single authority,
    and a walker that also claimed truncation would answer *"re-encode"* about
    bytes that are actually cut short.
    """

    @pytest.mark.parametrize(
        "payload,why",
        [
            pytest.param(b"\xa1\x61", "a truncated map", id="truncated-map"),
            pytest.param(b"\xff", "a bare break stop code", id="bare-break"),
            pytest.param(b"\x1c", "a reserved additional-info value", id="reserved-ai"),
        ],
    )
    async def test_undecodable_bytes_are_still_invalid_request(
        self, server_peer, payload, why,
    ):
        assert canonical_ecf_violation(payload) is None, (
            f"{why} is a WELL-FORMEDNESS failure and the canonical walker "
            "must stay silent on it — otherwise an honest caller with a short "
            "read is told to re-encode"
        )
        result = await _send_raw(server_peer, payload)
        assert result is not None and result[0] == 400, result
        assert result[1] == "invalid_request", (
            f"{why} answered code {result[1]!r}; §4.11 arm (a1) gives bytes "
            "that do not decode `invalid_request`, and 0.8.2.24 ruled "
            "`non_canonical_ecf` explicitly non-conformant there"
        )


class TestOurOwnFramesAreAdmissible:
    """⭐ The one guard a receive-path validator must have.

    *"it can never reject a frame our own encoder produced"* —
    `entity-core-go`, `ROUTING-2026-10-02-d` §2. A false positive here is not a
    failed test, it is a peer that cannot talk to itself, and it would present
    as an interop failure against whichever counterpart happened to send the
    shape first.

    This matters more at this seat than at go's: py's ECF emit deliberately
    uses cbor2's **pure-Python** encoder because the C extension violates
    Rule 4 at |x| ≥ 2**15. The two paths are one import apart, and the
    validator now refuses the C extension's output — so a "performance fix"
    swapping the encoder back would make this peer refuse its own frames.
    """

    @pytest.mark.parametrize(
        "value",
        [
            pytest.param({"k": 1}, id="small-int"),
            pytest.param({"k": 1.5}, id="f16-both-encoders-agree"),
            pytest.param({"k": 32768.0}, id="f16-only-our-encoder-minimizes"),
            pytest.param({"k": 65504.0}, id="f16-max"),
            pytest.param({"k": (1 << 64) - 1}, id="uint64-max"),
            pytest.param({"k": None, "l": 1}, id="null-value"),
            pytest.param({"b": 1, "a": 2}, id="keys-need-sorting"),
            pytest.param({"k": b"\x00" * 300}, id="2-byte-length-arg"),
            pytest.param({"k": [1, [2, [3, [4]]]]}, id="nested"),
            pytest.param({}, id="empty-map"),
            pytest.param({"k": []}, id="empty-array"),
            pytest.param({"k": True, "l": False}, id="bools"),
        ],
    )
    def test_the_encoder_output_is_never_refused(self, value):
        payload = ecf_encode(value)
        violation = canonical_ecf_violation(payload)
        assert violation is None, (
            f"our own encoder produced bytes the receive boundary refuses: "
            f"{value!r} -> {payload.hex()} -> {violation!r}. This peer cannot "
            "talk to itself"
        )

    async def test_the_whole_handshake_and_an_execute_round_trip(self, server_peer):
        """End to end through the real send path — handshake included.

        `Connection.connect` drives `hello`, `authenticate` and then the
        EXECUTE, so every frame on both legs is produced by our own encoder and
        admitted by our own receive boundary. That is a wider witness than any
        hand-built payload: the handshake carries nonces, public keys, protocol
        lists and timestamps, i.e. the byte shapes a curated fixture list is
        most likely to omit.

        ⚠ A raw socket is NOT the right instrument here. The first draft sent
        an unauthenticated EXECUTE and got `401 authentication_failed` — which
        is correct peer behaviour and says nothing about canonical form, but
        reads as a failure. The frame being *authorized* is not the subject;
        the frame being *admitted* is.
        """
        peer, host, port = server_peer
        conn = await Connection.connect(host, port, Keypair.generate(), accept_identity=accept_any_peer)
        try:
            response = await conn.execute(
                uri=f"entity://{peer.peer_id}/system/status", operation="get",
            )
            assert int(response.status) != 400 or (
                response.result.get("data", {}).get("code") != "non_canonical_ecf"
            ), (
                "a frame from our own send path was refused as non-canonical: "
                f"{response.result!r} — this peer cannot talk to itself"
            )
            assert int(response.status) == 200, repr(response.result)
        finally:
            conn.close()
            await conn.wait_closed()

    def test_a_frame_carrying_every_declared_entity_type_is_admissible(self):
        """Breadth, because the shapes above are hand-picked.

        A float hiding in one type definition is enough to make this peer
        refuse a conformant frame, and no probe would attribute it here.
        """
        from entity_core.types import get_all_type_entities

        for entity in get_all_type_entities():
            # `to_dict()` first: `ecf_encode` takes wire-shaped data and an
            # `Entity` is not serializable. The pure-Python encoder says so
            # loudly — "cannot serialize type Entity" — which is how this
            # row's first two drafts were caught.
            payload = ecf_encode(entity.to_dict())
            violation = canonical_ecf_violation(payload)
            assert violation is None, (
                f"the declared type {entity.data.get('name', entity.type)!r} "
                f"encodes to bytes this peer refuses: {violation!r}"
            )


class TestTheWalkerIsNotItselfADoS:
    """⭐ The de-recursion, as a property rather than a code comment.

    `_validate_item` called itself once per nesting level. That was harmless
    while the only caller was the conformance *emitter*, reading fixtures from
    disk. 0.8.3.23 puts the walker on the **receive path**, where the nesting
    depth is chosen by whoever sent the bytes — and a frame nested a few
    thousand deep costs a few thousand bytes to send.

    This is the same hazard `utils.ecf._attach_raw_entity_data` was already
    written iteratively to avoid (*"a frame's nesting depth is
    caller-controlled, so recursion here is a stack-overflow surface a remote
    peer picks the depth of"*), arriving on the validator instead of on the
    decoder — and it would have been introduced BY the fix for a different
    remote DoS, which is the part worth remembering.
    """

    def test_a_deeply_nested_array_does_not_blow_the_stack(self):
        """20k deep: ~20 KB on the wire, far past CPython's recursion limit.

        A recursive walker raises `RecursionError` here — which is not a
        `_NonCanonicalError`, so it would propagate out of
        `admit_decoded_frame`, past the §4.11 refusal path, and kill the
        connection without a coded frame. That is a remote DoS reachable with
        a frame smaller than this docstring's file.
        """
        depth = 20_000
        payload = bytes([0x81]) * depth + bytes([0x01])
        # No exception of any kind, and the verdict is "canonical" — a nest of
        # single-element arrays breaks no canonical-form rule.
        assert canonical_ecf_violation(payload) is None
        assert is_canonical_ecf(payload)

    def test_a_deeply_nested_map_does_not_blow_the_stack(self):
        """The map arm carries the key-ordering state, so it nests separately."""
        depth = 20_000
        # {"k": {"k": {... 1 ...}}}
        payload = bytes([0xA1, 0x61, 0x6B]) * depth + bytes([0x01])
        assert canonical_ecf_violation(payload) is None
        assert is_canonical_ecf(payload)

    async def test_a_deep_frame_over_the_wire_is_answered_and_the_peer_lives(
        self, server_peer,
    ):
        payload = bytes([0x81]) * 20_000 + bytes([0x01])
        answer = await _send_raw(server_peer, payload)
        assert answer is not None, (
            "the peer answered nothing to a deeply-nested frame — a bare "
            "close here is the stack-overflow signature"
        )
        # It is canonical, so the refusal is the *shape* arm: an array is not
        # an envelope. `invalid_request`, and crucially a coded frame at all.
        assert answer[0] == 400, answer

        alive = await _send_raw(server_peer, ecf_encode({"not": "a frame"}))
        assert alive is not None, (
            "the peer stopped answering after the deep frame — the walk is "
            "still consuming the interpreter's stack"
        )


class TestTheTwoDerivationsAgreeOnTags:
    """The byte walker and the object walker, pinned against each other.

    `utils.ecf.contains_cbor_tag` walks the DECODED object;
    `conformance.strict.canonical_ecf_violation` walks the BYTES. Both
    implement §6.3's tag rule, and the standing two-representations discipline
    says a rule with two implementations in one process is one refactor from
    disagreeing. `test_tag_policy_preadmission_5a` already pins the pair for
    tags inside `data`; this extends it to the positions 0.8.3.23 added.

    The pairing has caught a real defect before: `_CBOR_TAG_TYPES` was written
    as `(cbor2.CBORTag, _cext_types.CBORTag)`, which names **one class twice**,
    leaving the object walker blind on exactly the decoder path it guards.
    """

    @pytest.mark.parametrize(
        "obj",
        [
            pytest.param(cbor2.CBORTag(55799, {"a": 1}), id="tag-at-root"),
            pytest.param({"a": cbor2.CBORTag(55799, 1)}, id="tag-as-value"),
            pytest.param({"a": [cbor2.CBORTag(55799, 1)]}, id="tag-in-array"),
            pytest.param(
                {"a": {"b": {"c": cbor2.CBORTag(2, b"\x01")}}}, id="tag-nested-deep",
            ),
            pytest.param([cbor2.CBORTag(55799, [])], id="tag-in-root-array"),
        ],
    )
    def test_both_walkers_see_the_same_tag(self, obj):
        from entity_core.utils.ecf import contains_cbor_tag

        payload = ecf_encode(obj)
        by_bytes = canonical_ecf_violation(payload)
        by_object = contains_cbor_tag(obj)
        assert by_object is True, (
            f"the OBJECT walker missed a tag in {obj!r} — the byte walker "
            f"says {by_bytes!r}"
        )
        assert by_bytes is not None and "tag" in by_bytes, (
            f"the BYTE walker missed a tag in {obj!r} that the object walker "
            "found"
        )

    @pytest.mark.parametrize(
        "obj",
        [
            pytest.param({"a": 1}, id="plain-map"),
            pytest.param({"a": [1, {"b": None}]}, id="nested-no-tag"),
            pytest.param([], id="empty-array"),
        ],
    )
    def test_both_walkers_agree_when_there_is_no_tag(self, obj):
        from entity_core.utils.ecf import contains_cbor_tag

        payload = ecf_encode(obj)
        assert contains_cbor_tag(obj) is False
        assert canonical_ecf_violation(payload) is None
