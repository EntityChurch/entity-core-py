"""Gap B (PROPOSAL §8.6) — Python responds cleanly to
unknown root message types and stays on the connection.

Pre-fix: Python's inbound loop silently `break`-d when the root envelope
type wasn't ``Execute`` or ``ExecuteResponse``, which presented to
Rust/Go validators as a broken pipe with no diagnostic. The cohort then
had to guess what Python had rejected. This pin holds Python to:

- respond with an ExecuteResponse 400 carrying the offending type name
- KEEP the connection open (framing was intact; only the root type was
  unknown) so subsequent legitimate frames continue to work

We use a raw socket (no `Connection.connect` demuxer) so we can read
the response directly off the wire — the demuxer would claim the
reader exclusively for request-id-keyed Futures.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import ExecuteResponse
from tests.session_helpers import open_channel, open_established


@pytest.fixture
async def server_peer():
    keypair = Keypair.generate()
    peer = (
        PeerBuilder()
        .with_keypair(keypair)
        .with_default_handlers()
        .debug_mode(True)
        .build()
    )
    await peer.start("127.0.0.1", 19201)
    yield peer
    await peer.stop()


def _resp_message(resp: ExecuteResponse) -> str:
    """Extract `data.message` from the entity-shaped result."""
    result = resp.result
    if not isinstance(result, dict):
        return ""
    inner = result.get("data", result)
    if isinstance(inner, dict):
        return inner.get("message", "") or ""
    return ""


@pytest.mark.asyncio
async def test_an_unknown_root_type_before_establishment_ends_the_session(
    server_peer,
):
    """⛔ **This row expected a `400` and §4.2 withdrew the answer.**

    > *"Before establishment the responder accepts only `authenticate` and
    > what is pipelined behind it (0.8.3.26). **Anything else ends the session
    > with no frame.**"*

    And §4.11 narrows its own obligation to match, because before the
    responder's first frame nothing can be authenticated. So Gap B's
    behaviour — answer and stay — is now the **established**-session rule,
    which the next row drives; here the conformant answer is silence.

    ⚠ **Gap B's own point survives intact**: the pre-fix defect was a
    *silent `break` that looked like a broken pipe to a validator*, and the
    fix was to say what was rejected. On a session the saying moves to the
    log — `reason=not_authenticate_before_establishment uri=…` — because the
    wire is not available to say it on. A validator reading the peer's log
    still learns what was refused, which is what the gap was about.
    """
    session = await open_channel("127.0.0.1", 19201)
    try:
        weird = Entity(type="some/foreign/probe", data={"request_id": "probe-1"})
        await session.send(Envelope(root=weird.to_dict()))
        with pytest.raises(Exception):
            await asyncio.wait_for(session.recv(), timeout=2.0)
    finally:
        await session.aclose()


@pytest.mark.asyncio
async def test_the_session_survives_an_unknown_type_and_still_serves(
    server_peer,
):
    """Gap B's actual claim, on the surface that still carries it.

    After the peer rejects an unknown root type **on an established
    session**, the same session still serves a legitimate EXECUTE. Pre-fix
    the socket was closed — and on a multiplexed connection that destroys
    every admitted request, which §4.9(c) and §4.10 each forbid
    independently.
    """
    session, first = await open_established("127.0.0.1", 19201)
    try:
        assert ExecuteResponse.from_entity(first.root).status == 200

        weird = Entity(type="some/foreign/probe", data={"request_id": "probe-1"})
        await session.send(Envelope(root=weird.to_dict()))
        env = await asyncio.wait_for(session.recv(), timeout=3.0)
        resp = ExecuteResponse.from_entity(env.root)
        assert resp.status == 400, (
            f"expected 400 for unknown root type; got status={resp.status} "
            f"result={resp.result!r}"
        )
        msg = _resp_message(resp)
        assert "unknown message type" in msg, (
            f"expected a diagnostic naming the type; got msg={msg!r}"
        )
        assert "some/foreign/probe" in msg

        # …and the session still works.
        from entity_core.protocol.messages import Execute

        execute = Execute.create(
            uri=f"entity://{server_peer.peer_id}/system/status",
            operation="get",
        )
        await session.send(Envelope(root=execute.to_entity()))
        after = await asyncio.wait_for(session.recv(), timeout=3.0)
        assert after.root.get("type") == ExecuteResponse.TYPE, (
            "the session did not survive the refusal — a pre-admission "
            "refusal must not cost the connection"
        )
    finally:
        await session.aclose()
