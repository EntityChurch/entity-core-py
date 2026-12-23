"""EXTENSION-CONTINUATION §3.9: the dispatch layer brakes an inbound `chain_depth`.

> *"`chain_depth` is carried in `system/bounds` … and inherited across peer
> boundaries … When `bounds.chain_depth` exceeds the peer's maximum, the
> dispatch layer calls `suspend()` … If no suspension handler is registered,
> the dispatch layer returns the error response without creating a suspended
> entity."* — `{status: 429, result: {code: "bounds_exceeded"}}`

⛔ **py braked only inside CONTINUATION's advance**, so a request that
*arrived* past the ceiling was served: go's RESUME-AUTHOR-1 sends
`system/tree:get` with `chain_depth` 2^32 and py answered `404`, the one scored
skip in py's gate at `0ab5d64b` (go `-11-c` G-11c-1). py registers no
suspension handler, so the answer carries no `suspended_at`, the shape that
row reads as not-applicable. The in-process ingress gives the same
`(status, code)` (§3.3 dispatch-surface equivalence), as go's
`makeLocalExecute` does.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.bounds import MAX_CHAIN_DEPTH, Bounds
from tests.dial import accept_any_peer

PAST = 2**32
FULL = {
    "grants": [{
        "handlers": {"include": ["*"]},
        "resources": {"include": ["*"]},
        "operations": {"include": ["*"]},
        "peers": {"include": ["*"]},
    }]
}


@pytest.fixture
async def peer():
    p = (
        PeerBuilder().with_keypair(Keypair.generate()).with_default_handlers()
        .debug_mode(True).build()
    )
    await p.start("127.0.0.1", 0)
    try:
        yield p
    finally:
        await p.stop()


def _code(response) -> str:
    result = response.result if isinstance(response.result, dict) else {}
    data = result.get("data", result)
    return (data or {}).get("code", "")


async def _status_get(p, depth: int):
    host, port = p._server.sockets[0].getsockname()[:2]
    conn = await Connection.connect(host, port, Keypair.generate(), accept_identity=accept_any_peer)
    try:
        return await asyncio.wait_for(
            conn.execute(f"/{p.peer_id}/system/status", "get", {},
                         bounds=Bounds(chain_depth=depth)),
            5,
        )
    finally:
        conn.close()


@pytest.mark.asyncio
async def test_a_request_arriving_past_the_ceiling_is_429_bounds_exceeded(peer):
    response = await _status_get(peer, PAST)
    assert (int(response.status), _code(response)) == (429, "bounds_exceeded"), (
        f"an inbound chain_depth of 2^32 was not braked: {response.status} {response.result}"
    )
    result = response.result if isinstance(response.result, dict) else {}
    assert "suspended_at" not in result.get("data", result), (
        "no suspension handler is registered, so nothing was suspended"
    )


@pytest.mark.asyncio
async def test_control_a_request_at_the_ceiling_is_served(peer):
    response = await _status_get(peer, MAX_CHAIN_DEPTH)
    assert int(response.status) == 200


@pytest.mark.asyncio
async def test_the_in_process_ingress_answers_the_same_pair(peer):
    uri = f"entity://{peer.peer_id}/system/status"
    past = await peer._dispatch_local_execute(
        uri, "get", {}, FULL, Bounds(chain_depth=MAX_CHAIN_DEPTH + 1), None,
        ["system/status"],
    )
    assert (past.status, past.code) == (429, "bounds_exceeded")
    at = await peer._dispatch_local_execute(
        uri, "get", {}, FULL, Bounds(chain_depth=MAX_CHAIN_DEPTH), None,
        ["system/status"],
    )
    assert at.status == 200, (at.status, at.code, at.error)
