"""Concurrent `maintain-peer` calls answer as one-at-a-time calls (M1–M3).

arch `PROPOSAL-CONCURRENT-MAINTAIN-PEER-CALLS-ANSWER-AS-ONE-AT-A-TIME-AND-A-RELATIONSHIP-BEGINS-WHEN-IT-IS-ESTABLISHED`
DRAFT 1, its §4 rows N-a, N-b, N-c, driven in-process.

⛔ **What py did** (go ``ROUTING-2026-12-01-d-entity-core-rust-entity-core-py-maintain-peer-answers-as-one-at-a-time-and-the-g14-bound-covers-the-whole-establishment``,
G-01d-1): the re-entry branch keyed on ``existed``, a session record a
concurrent FIRST call created before its dial ended. The calls that waited on
a failed first dial found it and answered ``200`` naming a session already
dropped (N-a; go's G14-a measured it here). Calls that connected together each
read ``graph_installed`` False across an await and each subscribed (N-b).
"""

from __future__ import annotations

import asyncio
import time

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import remote as remote_module
from tests.integration.test_network_lifecycle import (
    _bound_port,
    _build_lifecycle_peer,
    _exec_network,
    _network_ext,
)

BOUND_S = 0.5
MAINTAIN = "system/network/maintain-request"


def _bound_under(peer, peer_id: str) -> list[str]:
    tree = peer.entity_tree
    return [
        *tree.list_prefix(f"system/network/peers/{peer_id}/"),
        *tree.list_prefix(f"system/inbox/network/{peer_id}/"),
    ]


def _subscriptions(peer) -> int:
    count = 0
    for uri in peer.entity_tree.list_prefix("system/subscription/"):
        h = peer.entity_tree.get(uri)
        ent = peer.content_store.get(h) if h else None
        if ent is not None and ent.type == "system/subscription":
            count += 1
    return count


async def _maintain(peer, peer_id: str, address: str):
    return await _exec_network(
        peer, "maintain-peer", {"peer_id": peer_id, "address": address},
        params_type=MAINTAIN,
    )


async def _silent_server(port: int = 0):
    accepted: list[asyncio.StreamWriter] = []

    async def silent(_reader, writer):
        accepted.append(writer)
        await asyncio.sleep(60)

    server = await asyncio.start_server(silent, "127.0.0.1", port)
    return server, accepted


async def _close(server, accepted) -> None:
    for w in accepted:
        w.close()
    server.close()
    await server.wait_closed()


@pytest.mark.asyncio
async def test_n_a_waiters_on_a_failed_first_dial_answer_502_and_leave_nothing(
    monkeypatch,
) -> None:
    monkeypatch.setattr(remote_module, "DIAL_ESTABLISH_TIMEOUT_S", BOUND_S)
    server, accepted = await _silent_server()
    address = f"127.0.0.1:{server.sockets[0].getsockname()[1]}"
    client = _build_lifecycle_peer(Keypair.generate())
    ghost = Keypair.generate().peer_id
    try:
        started = time.monotonic()
        results = await asyncio.gather(
            *(_maintain(client, ghost, address) for _ in range(3))
        )
        elapsed = time.monotonic() - started
        answers = [(r.status, r.result["data"].get("code")) for r in results]
        assert answers == [(502, "connection_failed")] * 3, answers
        assert elapsed < BOUND_S * 2.5, f"three calls took {elapsed:.2f}s"
        assert _bound_under(client, ghost) == []
        assert _network_ext(client).get_session(ghost) is None

        # Control: no relationship was left behind for a later call to find.
        later = await _maintain(client, ghost, address)
        assert later.status == 502, (later.status, later.result)
    finally:
        await client.stop()
        await _close(server, accepted)


@pytest.mark.asyncio
async def test_n_b_calls_that_connect_together_install_one_graph() -> None:
    client = _build_lifecycle_peer(Keypair.generate())
    target = _build_lifecycle_peer(Keypair.generate())
    await target.start("127.0.0.1", 0)
    address = f"127.0.0.1:{_bound_port(target)}"
    try:
        results = await asyncio.gather(
            *(_maintain(client, target.peer_id, address) for _ in range(3))
        )
        assert [r.status for r in results] == [200] * 3, [
            (r.status, r.result) for r in results
        ]
        data = [r.result["data"] for r in results]
        assert len({d["session_id"] for d in data}) == 1, data
        assert len({d["chain_id"] for d in data}) == 1, data
        assert len({tuple(d["subscriptions"]) for d in data}) == 1, data
        # One lifecycle subscription per kind: on-disconnect, on-reconnect.
        assert _subscriptions(client) == 2
    finally:
        await client.stop()
        await target.stop()


@pytest.mark.asyncio
async def test_n_c_a_relationship_answers_200_when_its_peer_goes_silent(
    monkeypatch,
) -> None:
    monkeypatch.setattr(remote_module, "DIAL_ESTABLISH_TIMEOUT_S", BOUND_S)
    client = _build_lifecycle_peer(Keypair.generate())
    target = _build_lifecycle_peer(Keypair.generate())
    await target.start("127.0.0.1", 0)
    port = _bound_port(target)
    address = f"127.0.0.1:{port}"
    server = accepted = None
    try:
        first = await _maintain(client, target.peer_id, address)
        assert first.status == 200, first.result
        session_id = first.result["data"]["session_id"]
        bound = sorted(_bound_under(client, target.peer_id))

        await target.stop()
        client.evict_remote_connection(target.peer_id)
        server, accepted = await _silent_server(port)

        started = time.monotonic()
        again = await _maintain(client, target.peer_id, address)
        elapsed = time.monotonic() - started
        assert again.status == 200, (again.status, again.result)
        assert again.result["data"]["session_id"] == session_id
        assert elapsed < BOUND_S * 2.5, f"took {elapsed:.2f}s"
        assert sorted(_bound_under(client, target.peer_id)) == bound
        assert _subscriptions(client) == 2
    finally:
        await client.stop()
        if server is not None:
            await _close(server, accepted)
