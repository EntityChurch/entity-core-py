"""The closed wrapper and the envelope's name, over a socket (DRAFT 6 §1, DRAFT 7 §1).

`tests/unit/test_request_name_draft6.py` pins the construction; this file pins
what reaches the wire, which is a different claim. This file's own neighbours
record why: *"a row that asserts an exception is evidence about the exception;
only a row that reads the socket is evidence about the response"* — and since
DRAFT 6 there is a third step, because a refusal that names nothing is
**discarded by a conformant caller**, so only a row that reads the *frame* is
evidence about a refusal.

Driving go's rows:

* `session_wrapper_closed_extra_keys_name_nothing` — shapes ① text key, ① integer
  key, ② a key in the root's entity map, ③ a key in an included entity's map,
  ④ `{root, included: {}}`. Each must be a signed `400 invalid_request` **naming
  nothing**.
* `session_preadmission_refusal_names_only_an_established_envelope` — DRAFT 6
  §3's code table plus DRAFT 7 §3's three hash shapes.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import Peer, PeerBuilder
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import Execute, ExecuteResponse
from entity_core.protocol.request_name import request_name
from entity_core.utils.ecf import ecf_encode
from tests.session_helpers import SessionUnderTest, open_established
from tests.wire_frames import frame, legal_wrapper, root_entity

#: ⚠ **Checked free in BOTH senses before it was written down**: `ss -ltnp`
#: for a live listener and `grep -rn` across `tests/` for another file's
#: literal. The first draft used `19411`, which two other files already claim
#: (`test_reciprocal_grant.py`, `test_connection_multiplex.py`) — the
#: fixed-port class `PEERS-PORTS-AND-THE-VALIDATOR.md` records as having cost
#: seven sessions, and the grep is the half that catches it.
PORT = 19480


@pytest.fixture
async def server_peer():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT)
    yield peer
    await peer.stop()


def _execute_wrapper(peer: Peer, request_id: str) -> dict:
    """A canonical, correctly-hashed EXECUTE wrapper with one `included` entry.

    One entry rather than none, deliberately: the `included` keys are half the
    name's preimage, so a wrapper with an empty map cannot witness a name that
    drops them.
    """
    carried = Entity(type="test/carried", data={"n": 1}).to_dict(include_hash=True)
    return legal_wrapper(
        root_entity(Execute.TYPE, {
            "request_id": request_id,
            "uri": f"entity://{peer.peer_id}/system/tree",
            "operation": "get",
            "params": {"type": "system/tree/get-request", "data": {"path": "x"}},
        }),
        [carried],
    )


async def _refusal_of(
    session: SessionUnderTest, payload: bytes,
) -> tuple[int, str, dict]:
    """``(status, code, response data)`` from the frame the peer writes back.

    ⚠ Read as a **frame**, never through a `Connection`: a refusal that names
    nothing is discarded by §3a's caller test, so a conformant client is
    structurally unable to report what this row is measuring.
    """
    await session.send_raw(payload)
    response_env = await asyncio.wait_for(session.recv(), timeout=5)
    response = ExecuteResponse.from_entity(response_env.root)
    data = response_env.root["data"]
    result = response.result.get("data", {}) if isinstance(
        response.result, dict,
    ) else {}
    return int(response.status), str(result.get("code", "")), data


# ---------------------------------------------------------------------------
# go's `session_wrapper_closed_extra_keys_name_nothing` — shapes ①–④
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("shape", ["text-key", "integer-key", "bytes-key"])
async def test_shape_1_an_extra_key_in_the_envelope_map_is_refused_naming_nothing(
    server_peer, shape: str,
) -> None:
    """① A key beside `root`/`included`, in all three spellings go drives.

    ⭐ **The integer and byte-string spellings are the row's teeth.** *"Match
    keys on their encoded bytes — a byte string or an integer spelling `root` is
    not `root`."* A decoder that coerced map keys to text would admit a frame
    carrying `b"root"`, and every single-spelling probe would score it clean.

    ⚠ **And it must name NOTHING.** The extra key is covered by no hash, so it
    is bytes anyone on the path can add to an honest envelope. A peer that
    refused it under the honest envelope's name would be F120 again, made
    cheaply by a third party — which is precisely why arch closed the wrapper
    rather than making it MUST-ignore.
    """
    session, _first = await open_established("127.0.0.1", PORT)
    try:
        wrapper: dict = dict(_execute_wrapper(server_peer, "rid-wrapper"))
        if shape == "text-key":
            wrapper["envelope_hash"] = b"\x00" + b"\x11" * 32
        elif shape == "integer-key":
            wrapper[7] = "x"
        else:
            wrapper[b"root"] = wrapper["root"]

        status, code, data = await _refusal_of(session, frame(ecf_encode(wrapper)))
        assert (status, code) == (400, "invalid_request"), (
            f"answered {status}/{code!r}. DRAFT 7 §1: a wrapper key the hashes "
            f"do not cover is `400 invalid_request`. `non_canonical_ecf` would "
            f"be wrong — these bytes ARE canonical ECF, and *re-encode* is the "
            f"wrong remedy to hand a caller"
        )
        assert "request" not in data, (
            f"the refusal names {data.get('request')!r}. An extra wrapper key "
            f"is covered by no hash, so naming the refusal lets anyone on the "
            f"path collect a refusal under an honest envelope's name (F120)"
        )
    finally:
        await session.aclose()


@pytest.mark.asyncio
async def test_shape_2_an_extra_key_in_the_roots_entity_map_is_refused(
    server_peer,
) -> None:
    """② §1.1's entity has three members and `uri` is not one of them.

    ⚠ **`uri` is chosen because this peer can still EMIT it.**
    `Entity.to_dict` models a top-level `uri` key and writes it when set, so
    this shape is reachable from ordinary local construction rather than only
    from a hostile sender — which is why `send_envelope` now refuses to put one
    on the wire. See `test_the_send_side_refuses_to_write_one` below.
    """
    session, _first = await open_established("127.0.0.1", PORT)
    try:
        wrapper = _execute_wrapper(server_peer, "rid-root-key")
        wrapper["root"] = {**wrapper["root"], "uri": "system/tree"}
        status, code, data = await _refusal_of(session, frame(ecf_encode(wrapper)))
        assert (status, code) == (400, "invalid_request")
        assert "request" not in data
    finally:
        await session.aclose()


@pytest.mark.asyncio
async def test_shape_3_an_extra_key_in_an_included_entitys_map_is_refused(
    server_peer,
) -> None:
    """③ The same rule for each `included` value.

    ⚠ This is the shape a **relay** would propagate if the check sat only on
    the root: the entity rides in `included`, its own hash covers `{type, data}`
    and not the extra key, and the envelope's name is computed from the key —
    which is unchanged. So the extra key would travel under the honest name with
    nothing detecting it anywhere on the path.
    """
    session, _first = await open_established("127.0.0.1", PORT)
    try:
        wrapper = _execute_wrapper(server_peer, "rid-included-key")
        key = next(iter(wrapper["included"]))
        wrapper["included"][key] = {**wrapper["included"][key], "note": "x"}
        status, code, data = await _refusal_of(session, frame(ecf_encode(wrapper)))
        assert (status, code) == (400, "invalid_request")
        assert "request" not in data
    finally:
        await session.aclose()


@pytest.mark.asyncio
async def test_shape_4_included_with_no_entries_is_refused(server_peer) -> None:
    """④ `{root, included: {}}` — F121, and **this peer wrote it on every frame.**

    `Envelope.to_dict` always wrote the key, under a comment claiming *"for wire
    compatibility"*. At a DRAFT 7 seat that meant every py request refused with
    no name and every py response discarded — go measured it off our source and
    put it first in their relay: *"go↔py does not work until that one encoder
    changes."*

    ⚠ **arch's stated REASON for the rule is false, and go filed it as F122**:
    *"no request meets it honestly, since every request carries its author's
    signature in `included`."* `renew`, `ping` and an unauthored read have no
    author, and this peer sends all three — see
    :func:`test_an_unauthored_request_really_does_send_root_alone`, which is this
    seat's confirmation of keystone's finding rather than a repeat of it.
    """
    session, _first = await open_established("127.0.0.1", PORT)
    try:
        wrapper = legal_wrapper(root_entity(Execute.TYPE, {
            "request_id": "rid-empty-included",
            "uri": f"entity://{server_peer.peer_id}/system/tree",
            "operation": "get",
        }))
        assert "included" not in wrapper, "the encoder wrote an empty `included`"
        wrapper["included"] = {}
        status, code, data = await _refusal_of(session, frame(ecf_encode(wrapper)))
        assert (status, code) == (400, "invalid_request")
        assert "request" not in data
    finally:
        await session.aclose()


# ---------------------------------------------------------------------------
# The sender's half — F122, and the gate that keeps it from regressing
# ---------------------------------------------------------------------------


def test_the_encoder_omits_included_when_it_is_empty() -> None:
    wire = Envelope(root={"type": "t", "data": {}}).to_dict()
    assert wire == {"root": {"type": "t", "data": {}}}, (
        "an envelope with nothing to include must be written `{root}` "
        "(DRAFT 7 F121); writing `included: {}` gives two envelopes one name"
    )


@pytest.mark.asyncio
async def test_an_unauthored_request_really_does_send_root_alone(
    server_peer,
) -> None:
    """⭐ **F122 confirmed at a reference implementation, not at a spike peer.**

    keystone found arch's reason false and go widened it from `renew` to *"`ping`
    and an unauthored read have no author either"*. This row is the third
    witness and the one that matters for the fold's sequencing: a `connect:ping`
    built by this peer's own code carries **nothing** in `included`, so the
    `{root}` form is the shape a conformant sender actually produces rather than
    a case the rule merely permits.
    """
    execute = Execute.create(
        uri=f"entity://{server_peer.peer_id}/system/protocol/connect",
        operation="ping",
        params={"data": {"timestamp": 1, "sequence": 1}},
    )
    wire = Envelope(root=execute.to_entity()).to_dict()
    assert "included" not in wire, (
        "a `ping` carries an `included` map. It has no author, so there is no "
        "signature to carry — which is F122: arch's reason for the rule names "
        "`renew` alone and the class is every request with no author"
    )


@pytest.mark.asyncio
async def test_the_send_side_refuses_to_write_one(server_peer) -> None:
    """⛔ **The gate, because the failure mode is a TIMEOUT at the far end.**

    A conformant peer refuses a bad wrapper with no name, so our caller cannot
    match the refusal and waits to its deadline: writing an illegal wrapper
    presents as *every row timing out*, with no code anywhere. That is not
    hypothetical — it is what go measured against this peer's `included: {}`.

    So `send_envelope` runs the same predicate the receive side does, and
    raising is the right disposition: an unsendable frame is a defect in **this**
    peer. Stripping the key would be worse — it silently re-serializes an entity
    §1.8 says we must forward as-is.
    """
    from entity_core.protocol.framing import FramingError, send_envelope

    illegal = Envelope(
        root=Entity(
            type=Execute.TYPE,
            data={"request_id": "r", "uri": "x", "operation": "get"},
            uri="system/tree",          # §1.1 has no entity-level `uri`
        ).to_dict(include_hash=True),
    )
    with pytest.raises(FramingError, match="wrapper"):
        await send_envelope(None, illegal)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# DRAFT 6 §3 and DRAFT 7 §3 — the code table
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_an_established_envelope_is_named_when_a_field_does_not_type(
    server_peer,
) -> None:
    """⭐ The one row in DRAFT 6 §3's table that still carries a name.

    *"A root with an integer `operation`, every hash bound → `400
    invalid_request`, **the envelope's name**."* The discriminator is
    establishment: this frame is canonical, its root is an entity, and every
    hash binds — what fails is a field's *type*, which is a question about the
    request and not about the envelope.

    ⚠ **And the name must cover the `included` key.** The wrapper here carries
    one entry, so a responder that named the root's hash instead (F117, the
    reading this peer shipped) produces a different 33 bytes and this row
    catches it.
    """
    session, _first = await open_established("127.0.0.1", PORT)
    try:
        wrapper = _execute_wrapper(server_peer, "rid-integer-op")
        root_data = {**wrapper["root"]["data"], "operation": 5}
        wrapper["root"] = Entity(
            type=Execute.TYPE, data=root_data,
        ).to_dict(include_hash=True)
        expected = request_name(wrapper)

        status, code, data = await _refusal_of(session, frame(ecf_encode(wrapper)))
        assert (status, code) == (400, "invalid_request")
        assert data.get("request") == expected, (
            f"the refusal names {data.get('request')!r} and the envelope's name "
            f"is {expected!r}. Every hash bound and the frame was canonical, so "
            f"DRAFT 6 §3's first row applies and the envelope IS named"
        )
        assert data["request"] != wrapper["root"]["content_hash"], (
            "the refusal named the ROOT's hash — F117's withdrawn reading. The "
            "name covers the `included` keys too, which is the whole of F120"
        )
    finally:
        await session.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "label,bad_hash,expected_code",
    [
        # DRAFT 7 §3 row 1: a reserved code at the wrong width. *"A width is
        # known only for a code you run"*, so the code is refused for being
        # unrunnable rather than for its length — §1.2 rules the same for a
        # `peer_id` (0.8.3.25).
        ("reserved-code-wrong-width", b"\x02" + b"\x33" * 32,
         "unsupported_content_hash_format"),
        # Row 2: a non-minimal format varint. Core §7.3: *"a varint of more than
        # one byte whose final byte is 0x00 … is malformed"*, so it is not a
        # hash at all. ⭐ go read `0x80` as a one-byte code and answered
        # `unsupported_content_hash_format` until `8dab8b9`; py has had this
        # right since Y-2 (post-0.8.3.25), and this row is what makes that a
        # measured claim rather than a reading of our own source.
        ("non-minimal-varint", b"\x80\x00" + b"\x33" * 32, "invalid_request"),
        # Row 3: the format byte alone. There is no digest, so nothing names a
        # width to check it against.
        ("format-byte-alone", b"\x00", "invalid_request"),
    ],
)
async def test_the_hash_format_codes(
    server_peer, label: str, bad_hash: bytes, expected_code: str,
) -> None:
    """DRAFT 7 §3's three shapes, on the root's `content_hash`.

    All three name **nothing**: *"either way it gets no name, so DRAFT 6's
    security does not turn on this."*
    """
    session, _first = await open_established("127.0.0.1", PORT)
    try:
        wrapper = _execute_wrapper(server_peer, f"rid-{label}")
        wrapper["root"] = {**wrapper["root"], "content_hash": bad_hash}
        status, code, data = await _refusal_of(session, frame(ecf_encode(wrapper)))
        assert status == 400
        assert code == expected_code, (
            f"{label} answered {code!r}, expected {expected_code!r}. The two "
            f"codes select different remedies: `invalid_request` says *these "
            f"bytes are not a hash*, `unsupported_content_hash_format` says "
            f"*this peer cannot speak your format* — and only one of them is "
            f"actionable for each input"
        )
        assert "request" not in data
    finally:
        await session.aclose()


@pytest.mark.asyncio
async def test_an_included_key_under_a_format_we_do_not_run_is_the_unsupported_code(
    server_peer,
) -> None:
    """⛔ **The KEY half of DRAFT 6 §3's format row, and it was wrong here.**

    *"A `content_hash` **or key** under a format you do not run → `400
    unsupported_content_hash_format`."* A key naming an unrun format cannot equal
    any hash this peer computes, so the mechanism-(a) binding check refused it as
    **`hash_mismatch`** — a true statement about the wrong question: nothing is
    mis-filed, the peer cannot speak the format the address is written in.

    ⭐ **Found by `entity-core-rust`'s `ROUTING-2026-10-16-a` §4**, which drove
    the whole table at its own seat rather than porting go's fix list and found
    the complement of go's defect. **Three seats, three different wrong answers,
    and no seat's list predicted another's:** go read a non-minimal varint as a
    one-byte code; rust flattened an unsupported format into `invalid_request` at
    the entity; py answered `hash_mismatch` on the key. That is the argument for
    driving a code table in full at every seat, and this row is this seat paying
    it.
    """
    session, _first = await open_established("127.0.0.1", PORT)
    try:
        wrapper = _execute_wrapper(server_peer, "rid-key-format")
        entity = next(iter(wrapper["included"].values()))
        # `0x02` is reserved, not run here. The digest is the entity's real one,
        # so the ONLY thing wrong is the format the address is written in.
        wrapper["included"] = {
            bytes([0x02]) + entity["content_hash"][1:]: entity,
        }
        status, code, data = await _refusal_of(session, frame(ecf_encode(wrapper)))
        assert (status, code) == (400, "unsupported_content_hash_format"), (
            f"answered {status}/{code!r}. `hash_mismatch` claims the key does "
            f"not bind its entity; the digest here is the entity's own, and "
            f"what the peer cannot do is read the format code"
        )
        assert "request" not in data
    finally:
        await session.aclose()


@pytest.mark.asyncio
async def test_a_mis_keyed_included_entry_is_refused_naming_nothing(
    server_peer,
) -> None:
    """⭐ **Mechanism (a), on the wire, and it is new behaviour at this seat.**

    py discarded the wire `included` keys (mechanism (b) under §1.8 item 1) and
    moved to binding them because carried-request DRAFT 6 computes the
    envelope's name over every key and issues it *"only when every listed hash
    binds"* — see `SA-PY-95`. So a mis-keyed entry is now **detected** (`400
    hash_mismatch`) where it used to be a resolution **miss** (`401
    authentication_failed`) or, for an unreferenced entry, ignored entirely.

    Both dispositions are conformant and the spec says so: *"a check set MUST
    accept either the decode refusal or the per-site row and MUST NOT require
    both."* This row records which one this peer now gives, because that is the
    cohort-comparable fact.
    """
    session, _first = await open_established("127.0.0.1", PORT)
    try:
        wrapper = _execute_wrapper(server_peer, "rid-miskeyed")
        entity = next(iter(wrapper["included"].values()))
        wrapper["included"] = {b"\x00" + b"\x77" * 32: entity}
        status, code, data = await _refusal_of(session, frame(ecf_encode(wrapper)))
        assert (status, code) == (400, "hash_mismatch"), (
            f"answered {status}/{code!r}; §4.11 arm (d) pins `hash_mismatch` "
            f"for a mis-keyed `included` entry in the imperative"
        )
        assert "request" not in data, (
            "the refusal names an envelope whose `included` key does not bind. "
            "§12c: a Merkle over carried hashes is forgeable unless they bind — "
            "alter an entry and keep its key, and the name would be the honest "
            "one. So the name is issued only when every listed hash binds"
        )
        assert data["request_id"] == "rid-miskeyed", (
            "the id is dropped. The root here is sound and §5.2a asks for the "
            "correlation *where it is available* — this is the case it names"
        )
    finally:
        await session.aclose()
