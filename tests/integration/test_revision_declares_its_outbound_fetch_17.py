"""FOLLOWING §17.1: REVISION's own grant declares its outbound `fetch` at every peer.

> *"The revision handler's own grant declares an outbound entry for
> `system/revision` `fetch` and `fetch-entities` with `peers: ["*"]`. A pull's
> remote is its caller's argument (§4.4.8) and cannot be named when the
> handler is registered."*

⛔ **py's REVISION grant named no `peers`**, so §5.2 Dimension 4 bound its
outbound `fetch` to the local peer. py's own gate refused every `pull` with
`403 capability_denied` before the remote was asked anything. In py's gate
at `a8ab365f` that was twelve REVISION rows NOT MEASURED and
`REV-PULL-UNREACHABLE` failing. py's unit pull tests stub the remote, so
none of them could see it.

REV-PULL-UNREACHABLE is the row that tells the declaration apart from no
declaration with a single peer. With the reach declared, the dial is
attempted, reaches no responder, and the answer is the transport's
`503 service_unavailable` (kept-version §3o.1). Without it, the answer is
this peer's own `403`, never a transport code.
"""

from __future__ import annotations

import asyncio
import socket

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from tests.dial import accept_any_peer


def _closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _code(response) -> str:
    result = response.result if isinstance(response.result, dict) else {}
    data = result.get("data", result)
    return (data or {}).get("code", "")


@pytest.mark.asyncio
async def test_a_pull_from_an_unreachable_remote_answers_the_transport_code():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers()
        .debug_mode(True).build()
    )
    await peer.start("127.0.0.1", 0)
    dead = Keypair.generate()
    peer.register_remote(
        dead.peer_id, f"127.0.0.1:{_closed_port()}", public_key=dead.public_key_bytes(),
    )
    host, port = peer._server.sockets[0].getsockname()[:2]
    conn = await Connection.connect(host, port, Keypair.generate(), accept_identity=accept_any_peer)
    try:
        response = await asyncio.wait_for(
            conn.execute(
                f"/{peer.peer_id}/system/revision", "pull",
                {"prefix": "notes/", "remote": dead.peer_id},
                resource={"targets": ["notes/"]},
            ),
            30,
        )
        assert (int(response.status), _code(response)) == (503, "service_unavailable"), (
            f"a pull from a remote with no listener answered {response.status} "
            f"{response.result}: a 403 is this peer's own gate refusing the "
            "outbound fetch (FOLLOWING §17.1), never the remote's answer"
        )
    finally:
        conn.close()
        await peer.stop()
