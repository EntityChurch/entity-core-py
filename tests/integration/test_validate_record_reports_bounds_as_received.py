"""Core `-D` Am. 5 §10.3: `system/validate/record` answers `200` with
`{bounds: <the received EXECUTE's bounds member>}`, exactly as received.

Over the wire, where this peer fills defaults and decrements `ttl` at ingress
(core §5.9) before any handler runs: the handler reports the member as it
arrived — `ttl` 41 is 41, not 40, and no member is added. An EXECUTE with no
`bounds` answers `{}` (go's `RecordHandler`).
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer.builder import PeerBuilder
from entity_core.protocol.messages import ExecuteResponse
from tests.integration.test_member_types_and_admission_0_8_3_29 import (
    _ABSENT,
    _raw_request,
)
from tests.session_helpers import open_established

PORT = 19548


@pytest.fixture
async def record_peer():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_all_handlers().with_conformance_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT)
    yield peer
    await peer.stop()


async def _record(peer, **overrides) -> tuple[int, dict]:
    import asyncio

    kp = Keypair.generate()
    session, response_env = await open_established("127.0.0.1", PORT, kp)
    try:
        auth = ExecuteResponse.from_entity(response_env.root)
        cap = response_env.find_included((auth.result.get("data") or {}).get("token"))
        chain = [e for e in (
            response_env.find_signature_for_target(cap["content_hash"]),
            response_env.find_included((cap.get("data") or {}).get("granter")),
        ) if e]
        envelope = _raw_request(
            peer, kp, cap, chain,
            uri=f"entity://{peer.peer_id}/system/validate/record",
            operation="record", **overrides,
        )
        await session.send(envelope)
        resp_env = await asyncio.wait_for(session.recv(), timeout=5)
        resp = ExecuteResponse.from_entity(resp_env.root)
        return int(resp.status), (resp.result or {}).get("data") or {}
    finally:
        session.close()


@pytest.mark.asyncio
async def test_bounds_are_reported_as_they_arrived(record_peer):
    status, data = await _record(record_peer, bounds={"ttl": 41, "budget": 9})
    assert status == 200, (status, data)
    assert data == {"bounds": {"ttl": 41, "budget": 9}}, (
        "record reported what this peer's ingress made of the bounds — a "
        "decremented ttl or a filled member — instead of what arrived"
    )


@pytest.mark.asyncio
async def test_no_bounds_member_answers_an_empty_map(record_peer):
    status, data = await _record(record_peer, bounds=_ABSENT)
    assert (status, data) == (200, {}), (status, data)
