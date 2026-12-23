"""a2-end and a2-close, on the wire: one framing row, two dispositions.

§4.11's framing row: *"A truncated frame is one the transport ended
mid-frame; a frame cut by a `CLOSE` is §4.0's malformed message and ends the
session with no byte"*. The first is a pre-admission refusal, owed a
best-effort coded `400 invalid_request` before the forced close.

py ended both with no byte: the session layer reported the transport's end
as a session truncation whether or not a frame was open (arch `-08-r` §3,
conformance `CORE-PREADMISSION-REFUSAL-1`). Each row is the other's control,
as go's oracle pair is (`session_frame_cut_by_transport_end_invalid_request`,
`session_frame_cut_by_close_no_byte`).
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer.builder import PeerBuilder
from entity_core.protocol.messages import ExecuteResponse
from entity_core.protocol.session_transport import CLOSE, encode_message
from entity_core.utils.ecf import ecf_decode
from tests.session_helpers import open_established

PORT = 19561

#: Half of an eight-byte frame: the length prefix and four payload bytes.
_HALF_A_FRAME = b"\x00\x00\x00\x08" + b"\xa1\x64type"


@pytest.fixture
async def server_peer():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().build()
    )
    await peer.start("127.0.0.1", PORT)
    yield peer
    await peer.stop()


@pytest.mark.asyncio
async def test_a2_end_half_a_frame_then_the_transport_ends_is_400(server_peer):
    session, response_env = await open_established("127.0.0.1", PORT, Keypair.generate())
    try:
        assert int(ExecuteResponse.from_entity(response_env.root).status) == 200
        await session.send_raw(_HALF_A_FRAME)
        session.stream._writer.write_eof()

        payload = await session.read_raw_frame(timeout=5)
        assert payload is not None, (
            "half a frame, then the transport ended: the session ended with no "
            "byte; §4.11 owes a best-effort coded 400 invalid_request"
        )
        response = ExecuteResponse.from_entity(ecf_decode(payload)["root"])
        data = response.result.get("data") if isinstance(response.result, dict) else {}
        assert (int(response.status), (data or {}).get("code")) == (400, "invalid_request")
    finally:
        session.close()


@pytest.mark.asyncio
async def test_a2_close_half_a_frame_then_a_close_ends_with_no_byte(server_peer):
    session, response_env = await open_established("127.0.0.1", PORT, Keypair.generate())
    try:
        assert int(ExecuteResponse.from_entity(response_env.root).status) == 200
        await session.send_raw(_HALF_A_FRAME)
        # Through the binding: `send_close` refuses to close mid-frame, which
        # is the sender's half of the rule, and this row is the hostile peer.
        stream = session.stream
        stream._writer.write(stream._binding.protect(encode_message(CLOSE)))
        await stream.drain()

        assert await session.read_raw_frame(timeout=5) is None
    finally:
        session.close()
