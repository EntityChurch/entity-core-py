"""K-73 at this seat: a dial into a counterpart that accepts and goes silent ends.

rust ``ROUTING-2026-11-30-b-entity-core-go-entity-core-py-entity-system-architecture-browser-rusts-dial-and-eviction-bugs-at-your-seats-and-two-validator-rows``
§3 (P-30b-1), read at our tree and not run: nothing bounded
``Connection.connect``, and the pool held ONE lock across every dial, so a
counterpart that accepted and never wrote held new dials to every peer,
forever — and each queued caller then redialed in turn.

This is rust's V-1 row, driven here: a listener that accepts and never writes,
several dispatches at once. Each ends with an error within the bound, and the
listener sees **one** connection, not one per waiter.
"""

from __future__ import annotations

import asyncio
import time

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import remote as remote_module
from entity_core.peer.remote import RemoteConnectionPool
from entity_core.storage.content_store import ContentStore
from entity_core.storage.entity_tree import EntityTree

BOUND_S = 0.5


@pytest.mark.asyncio
async def test_concurrent_dials_into_a_silent_counterpart_end_together_on_one_socket(
    monkeypatch,
) -> None:
    accepted: list[asyncio.StreamWriter] = []

    async def silent(_reader, writer):
        accepted.append(writer)
        await asyncio.sleep(60)

    server = await asyncio.start_server(silent, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    monkeypatch.setattr(remote_module, "DIAL_ESTABLISH_TIMEOUT_S", BOUND_S)

    kp = Keypair.generate()
    pool = RemoteConnectionPool(kp, ContentStore(), EntityTree(kp.peer_id))
    target = Keypair.generate().peer_id
    monkeypatch.setattr(
        pool, "_list_profile_candidates",
        lambda _pid: [("p0", "tcp", f"tcp://127.0.0.1:{port}", "ecs")],
    )
    try:
        started = time.monotonic()
        results = await asyncio.wait_for(
            asyncio.gather(
                *(pool.get_connection(target) for _ in range(5)),
                return_exceptions=True,
            ),
            timeout=BOUND_S * 6,
        )
        elapsed = time.monotonic() - started
        assert all(isinstance(r, ConnectionError) for r in results), results
        assert elapsed < BOUND_S * 3, f"the waiters ended one bound after another: {elapsed:.2f}s"
        assert len(accepted) == 1, f"{len(accepted)} connections for one dial"
        # A dial to ANOTHER peer is not held behind this one (the pool-wide lock).
        assert not pool._dials
    finally:
        for w in accepted:
            w.close()
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_two_silent_profiles_are_one_bound_not_two(monkeypatch) -> None:
    """G14 (`-41-B` DRAFT 10, core §4.10(i)): the bound is the ESTABLISHMENT's,
    *"every transport profile it tries"* included.

    ⛔ go ``ROUTING-2026-12-01-d-entity-core-rust-entity-core-py-maintain-peer-answers-as-one-at-a-time-and-the-g14-bound-covers-the-whole-establishment``
    (G-01d-3): ``_bounded`` wrapped each candidate in its own ``wait_for``, so
    a counterpart publishing N silent profiles held the dialer N bounds. Here
    the second profile is never reached: the first spent the whole bound.
    """
    accepted: list[asyncio.StreamWriter] = []

    async def silent(_reader, writer):
        accepted.append(writer)
        await asyncio.sleep(60)

    servers = [await asyncio.start_server(silent, "127.0.0.1", 0) for _ in range(2)]
    ports = [s.sockets[0].getsockname()[1] for s in servers]
    monkeypatch.setattr(remote_module, "DIAL_ESTABLISH_TIMEOUT_S", BOUND_S)

    kp = Keypair.generate()
    pool = RemoteConnectionPool(kp, ContentStore(), EntityTree(kp.peer_id))
    target = Keypair.generate().peer_id
    monkeypatch.setattr(
        pool, "_list_profile_candidates",
        lambda _pid: [
            (f"p{i}", "tcp", f"tcp://127.0.0.1:{port}", "ecs")
            for i, port in enumerate(ports)
        ],
    )
    try:
        started = time.monotonic()
        with pytest.raises(ConnectionError):
            await asyncio.wait_for(pool.get_connection(target), timeout=BOUND_S * 6)
        elapsed = time.monotonic() - started
        assert elapsed < BOUND_S * 1.6, (
            f"two silent profiles took {elapsed:.2f}s: one bound per profile"
        )
        assert len(accepted) == 1, f"{len(accepted)} profiles dialed past the bound"
    finally:
        for w in accepted:
            w.close()
        for s in servers:
            s.close()
            await s.wait_closed()
