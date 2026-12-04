"""Not-well-formed CBOR is `400 invalid_request`, and it keeps its request_id.

Proposal `POST-0.8.3.24` **X-9** / check `C-18`, and `ENTITY-CBOR-ENCODING`
§9.2's well-formedness line made explicit: *"RFC 8949 §3 is the definition
and the list illustrates it: truncated (including after a tag head), a
reserved additional-information value (28–30), **additional-information 31
on major type 0, 1 or 6**, **a break (`0xff`) outside an
indefinite-length item**, a two-byte simple value below 32."*

Both of go's `C-18` rows were **FAIL** against a py peer built from `dev` @
`0625978`:

| input | py answered | X-9 |
|---|---|---|
| a stray `0xff` as the `included` value | `401 authentication_failed` | `400 invalid_request`, correlated |
| additional-information 31 on major 0 (`0x1f`) | `400 non_canonical_ecf` | `400 invalid_request`, correlated |

Two different defects behind one proposal item, which is why they get their
own classes here.

.. rubric:: The AI-31 half — one branch, two majors it does not belong to

`conformance.strict._read_arg` answered additional-information 31 with
*"indefinite-length encoding forbidden in ECF"* for **every** major type.
That is right for majors 2–5, where an indefinite length is well-formed CBOR
and simply not canonical — and wrong for majors 0, 1 and 6, where RFC 8949
§3 assigns AI 31 no meaning at all, so the bytes are not well-formed and the
remedy is not *"re-encode canonically"*. One branch, serving a rule that is
true of four majors out of six.

.. rubric:: The stray-break half — the frame decoded

§4.11's arm (a1) and the walker both had the break right. The reason py
answered `401` is that neither ran: `cbor2` **decoded the frame**, stopping
at the complete root item and leaving the trailing bytes unread, so the
envelope was admitted and the unsigned EXECUTE inside it was refused by
`verify_request` — an authentication verdict about a frame that is not
CBOR. *A decoder that stops at the first complete item cannot be the
authority on what the rest of the frame contains.*

The correlation half is the other reason this matters. §4.11 asks for a
refusal *"correlated by `request_id` where the id is available"*, and here
it is available — the complete EXECUTE root precedes the malformation. An
uncorrelated refusal leaves the sender waiting to its deadline, which §4.11
counts as a drop and the caller experiences as a timeout.
"""

from __future__ import annotations

import asyncio
import struct

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.protocol.messages import Execute, ExecuteResponse
from entity_core.utils.ecf import ecf_encode
from tests.session_helpers import open_established

PORT = 19123


@pytest.fixture
async def server_peer():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_all_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT)
    yield peer
    await peer.stop()


def _frame_with_bad_included(peer_id: str, bad: bytes) -> tuple[bytes, str]:
    """go's C-18 payload, byte for byte: ``{"root": <EXECUTE>, "included": <bad>}``.

    Hand-assembled rather than encoded, because the whole point is a value no
    encoder would produce. The root is complete and precedes the
    malformation, which is what makes the `request_id` available.
    """
    execute = Execute.create(
        uri=f"entity://{peer_id}/system/tree", operation="get",
    )
    root = execute.to_entity()
    request_id = root["data"]["request_id"]
    payload = (
        b"\xa2"                       # map(2)
        + b"\x64root"                 # "root"
        + ecf_encode(root)
        + b"\x68included"             # "included"
        + bad
    )
    return payload, request_id


async def _send_raw(payload: bytes) -> tuple[int, str, str] | None:
    """``(status, code, request_id)`` of the peer's answer, or ``None``.

    ``None`` is a bare close or a silent drop, which §4.11 names as the
    non-conformance and is never a pass.

    ⚠ **Driven over an ESTABLISHED SESSION** (0.8.3.26), because §4.11's
    coded-frame obligation is now scoped to one: *"this section's coded-frame
    obligation applies on an established session, and to `authenticate` and
    what is pipelined behind it."* Writing these bytes to a bare socket would
    be writing an invalid flight 1 — the peer closes with no byte, `None`
    comes back, and the row fails for a reason that has nothing to do with
    well-formedness.
    """
    session, _first = await open_established("127.0.0.1", PORT)
    try:
        await session.send_raw(struct.pack(">I", len(payload)) + payload)
        try:
            env = await asyncio.wait_for(session.recv(), timeout=5.0)
        except Exception:
            return None
        response = ExecuteResponse.from_entity(env.root)
        body = response.result or {}
        data = body.get("data") if isinstance(body.get("data"), dict) else body
        return (
            int(response.status),
            data.get("code", ""),
            env.root.get("data", {}).get("request_id", ""),
        )
    finally:
        await session.aclose()



CASES = {
    "stray_break": b"\xff",
    "ai31_major0": b"\x1f",
    "ai31_major1": b"\x3f",
    "ai31_major6": b"\xdf",
}


class TestNotWellFormedIsInvalidRequestAndCorrelated:

    @pytest.mark.asyncio
    @pytest.mark.parametrize("label", list(CASES))
    async def test_each_input_is_400_invalid_request(self, server_peer, label):
        payload, _request_id = _frame_with_bad_included(
            server_peer.peer_id, CASES[label],
        )
        result = await _send_raw(payload)
        assert result is not None, (
            f"{label}: the peer answered nothing — §4.11 forbids a bare close "
            f"for this class"
        )
        status, code, _ = result
        assert (status, code) == (400, "invalid_request"), (
            f"{label}: got {status} {code!r}; RFC 8949 §3 makes these bytes "
            f"not well-formed and ECF §9.2 sends not-well-formed to "
            f"`invalid_request` — `non_canonical_ecf` is for well-formed "
            f"bytes that are not ECF, and a 401 is an authentication verdict "
            f"about a frame that is not CBOR"
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize("label", list(CASES))
    async def test_each_refusal_carries_the_requests_id(self, server_peer, label):
        """§4.11: *"correlated by `request_id` where the id is available."*

        It is available: the complete EXECUTE root precedes the bad bytes.
        An uncorrelated refusal is received by the sender as a timeout, which
        is the failure `0.8.3.23` already cost this file once.
        """
        payload, request_id = _frame_with_bad_included(
            server_peer.peer_id, CASES[label],
        )
        result = await _send_raw(payload)
        assert result is not None
        assert result[2] == request_id, (
            f"{label}: refused {result[0]} {result[1]!r} but UNCORRELATED "
            f"(request_id {result[2]!r}, want {request_id!r})"
        )


class TestTheIndefiniteLengthMajorsAreUnAFFECTED:
    """The other side of the partition, and the reason it is not one rule.

    On majors 2–5 an indefinite length IS well-formed CBOR — it is simply not
    canonical ECF, and the remedy *"re-encode with a definite length"* is
    real. Sending these to `invalid_request` would be the mirror of the
    defect above.
    """

    @pytest.mark.asyncio
    @pytest.mark.parametrize("label,bad", [
        ("indefinite_bytes", b"\x5f\x41\x61\xff"),
        ("indefinite_text", b"\x7f\x61\x61\xff"),
        ("indefinite_array", b"\x9f\x01\xff"),
        ("indefinite_map", b"\xbf\x61\x61\x01\xff"),
    ])
    async def test_an_indefinite_length_is_non_canonical_not_malformed(
        self, server_peer, label, bad,
    ):
        payload, request_id = _frame_with_bad_included(server_peer.peer_id, bad)
        result = await _send_raw(payload)
        assert result is not None, f"{label}: no coded answer"
        status, code, got_id = result
        assert (status, code) == (400, "non_canonical_ecf"), (
            f"{label}: got {status} {code!r}; an indefinite length on a "
            f"major that admits one is well-formed and not ECF"
        )
        assert got_id == request_id, (
            f"{label}: the non-canonical refusal is uncorrelated too"
        )


class TestTheWalkerPartitionsTheseDirectly:
    """The unit-level statement, so a regression names the rule, not a row."""

    @pytest.mark.parametrize("label", list(CASES))
    def test_the_walker_is_silent_on_not_well_formed(self, label):
        """`canonical_ecf_violation` returns ``None`` for not-well-formed
        bytes **by design** — it answers the canonical-FORM question only, and
        `cbor2` owns well-formedness. A complaint here would re-route these to
        `non_canonical_ecf`, which is the AI-31 defect exactly."""
        from entity_core.conformance.strict import canonical_ecf_violation

        assert canonical_ecf_violation(CASES[label]) is None

    @pytest.mark.parametrize("bad", [
        b"\x5f\x41\x61\xff", b"\x9f\x01\xff",
    ])
    def test_the_walker_does_complain_about_indefinite_lengths(self, bad):
        from entity_core.conformance.strict import canonical_ecf_violation

        violation = canonical_ecf_violation(bad)
        assert violation is not None and "indefinite" in violation

