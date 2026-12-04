"""Tests for authenticated EXECUTE requests.

Auth is always required - there is no bypass. Debug mode grants permissive
capabilities, but those capabilities are still verified.
"""

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import Peer, PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import Execute, ExecuteResponse


@pytest.fixture
async def server_peer():
    """Create and start a server peer."""
    keypair = Keypair.generate()
    # debug_mode=True grants capabilities to all connecting peers (for testing)
    # Auth is always required and verified - no bypass
    peer = PeerBuilder().with_keypair(keypair).with_default_handlers().debug_mode(True).build()
    await peer.start("127.0.0.1", 19002)
    yield peer
    await peer.stop()


@pytest.mark.asyncio
async def test_capability_grant_received(server_peer: Peer):
    """Client receives capability grant after connection."""
    client_keypair = Keypair.generate()

    conn = await Connection.connect("127.0.0.1", 19002, client_keypair)

    try:
        # Should have received a capability (stored as dict to preserve content_hash)
        assert conn.capability is not None
        assert conn.capability["type"] == "system/capability/token"
        assert "content_hash" in conn.capability  # Preserved from wire

        # Capability should have grants
        grants = conn.capability["data"].get("grants", [])
        assert len(grants) > 0

    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_the_connection_cap_expires(server_peer: Peer):
    """**Every capability the handshake mints carries `expires_at`** (S-7,
    rev 9, MUST).

    ⛔ **This test asserted the opposite, and the opposite was the hole.**
    It read: *"Connection cap MUST omit `expires_at` … a finite default
    forces clients minting chained dispatch caps with their own TTL to clamp
    below the parent's expiry — they don't, so §5.6 attenuation rejects."*
    The observation was true and the conclusion was backwards: a client that
    delegates below a connection capability **without** clamping is widening
    (nil under finite, landed §5.6), and the remedy is the client clamping,
    not the peer minting immortal authority.

    What was behind the old assertion is go's own threat model, read from the
    other end. go filed it on 2026-10-06: *"one holder of a **delegable,
    non-expiring** capability mints links to throwaway keys offline and
    revokes each, leaving N permanent markers."* Four revisions answered that
    with a quota, which refused revocations and needed a set of chosen
    parties that leaked four ways. Revision 9 answers it by making this
    token expire — the one word in the threat nobody had acted on.

    The value is local policy and is **declared**, which is the MUST; 24
    hours is ours and matches go's.
    """
    from entity_core.handlers.connect import DEFAULT_HANDSHAKE_TTL_MS

    client_keypair = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", 19002, client_keypair)
    try:
        assert conn.capability is not None
        data = conn.capability["data"]
        assert "expires_at" in data, (
            "a handshake-minted capability MUST carry `expires_at` (S-7, "
            "rev 9): it is the authority any identity can obtain without an "
            "operator's act, and lifetime is what bounds the records it can "
            "cause"
        )
        created_at = data["created_at"]
        assert data["expires_at"] == created_at + DEFAULT_HANDSHAKE_TTL_MS
        assert data["expires_at"] > created_at
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_authenticated_execute(server_peer: Peer):
    """Authenticated EXECUTE succeeds."""
    client_keypair = Keypair.generate()

    conn = await Connection.connect("127.0.0.1", 19002, client_keypair)

    try:
        # Send authenticated request
        response = await conn.execute(
            uri=f"entity://{server_peer.peer_id}/system/status",
            operation="get",
            authenticated=True,
        )

        assert response.status == 200
        assert response.result["type"] == "status"

    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_unauthenticated_request_fails(server_peer: Peer):
    """Unauthenticated request fails - auth is always required."""
    client_keypair = Keypair.generate()

    conn = await Connection.connect("127.0.0.1", 19002, client_keypair)

    try:
        # Send unauthenticated request - should fail
        execute = Execute.create(
            uri=f"entity://{server_peer.peer_id}/system/status",
            operation="get",
        )
        await conn.send(Envelope(root=execute.to_entity()))

        response_env = await conn.recv()
        response = ExecuteResponse.from_entity(response_env.root)

        # V7 v7.71 §3.3: a request with no author is an authentication-class
        # failure (the wire-side identity half of §5.2), so it surfaces 401
        # authentication_failed — NOT the 403 authorization-class DENY.
        assert response.status == 401
        assert response.result["data"]["code"] == "authentication_failed"

    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_storage_write_read(server_peer: Peer):
    """Authenticated write and read work correctly."""
    client_keypair = Keypair.generate()

    conn = await Connection.connect("127.0.0.1", 19002, client_keypair)

    try:
        # Write entity
        write_response = await conn.execute(
            uri=f"entity://{server_peer.peer_id}/data/auth-test",
            operation="write",
            # All three `core/entity` keys — `system/storage:write` delegates
            # to `system/tree:put`, which is a receipt path and authors nothing
            # (0.8.2.11 §6.3). The submitter constructs; here that is this test.
            params={"entity": Entity(type="test", data={"value": 42}).to_dict()},
            authenticated=True,
        )

        assert write_response.status == 200

        # Read it back
        read_response = await conn.execute(
            uri=f"entity://{server_peer.peer_id}/data/auth-test",
            operation="get",
            authenticated=True,
        )

        assert read_response.status == 200
        assert read_response.result["data"]["value"] == 42

    finally:
        conn.close()
        await conn.wait_closed()
