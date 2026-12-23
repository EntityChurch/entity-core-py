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
from tests.dial import accept_any_peer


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

    conn = await Connection.connect("127.0.0.1", 19002, client_keypair, accept_identity=accept_any_peer)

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
async def test_the_connection_cap_has_no_expiry_without_a_policy_entry(
    server_peer: Peer,
):
    """**A handshake mint's lifetime is its policy entry's — and with no
    entry there is no `expires_at`** (S-6, revision 12).

    > *"A token the handshake or `renew` mints under a policy entry —
    > `default` included — carries that entry's `ttl_ms` (landed §5.6's
    > rules, `0` included); absent, no `expires_at`. **What the floor alone
    > grants is minted as landed §4.4 says.**"*

    This fixture's peer has no policy entry for a fresh client, so what it
    mints is the floor and the floor forces nothing.

    .. rubric:: ⚠ This row has now asserted all three positions, and the
       history is the point

    1. **Landed:** the connection cap omits `expires_at`. The stated reason
       was that *"a finite default forces clients minting chained dispatch
       caps with their own TTL to clamp below the parent's expiry — they
       don't, so §5.6 attenuation rejects."*
    2. **Revision 9:** every handshake mint MUST carry one. The observation
       above was true and the conclusion backwards — a client delegating
       below a connection capability *without* clamping is widening (nil
       under finite, landed §5.6), and the remedy is the client clamping. The
       threat was go's, filed 2026-10-06: *"one holder of a delegable,
       non-expiring capability mints links to throwaway keys offline and
       revokes each, leaving N permanent markers."* Four revisions answered
       it with a quota, which refused revocations and needed a set of chosen
       parties that leaked four ways; revision 9 answered it by making the
       token expire.
    3. **Revision 12 deletes the forced expiry.** The marker's own
       `expires_at` is gone too (revision 13), so nothing is discarded and
       the record store no longer needs a lifetime to bound it. What bounds a
       token is the operator's `ttl_ms` on the entry that grants it, and
       §6.2 CAP-4 now says so in terms: *"an entry that grants above the
       floor SHOULD set `ttl_ms`."*

    ⭐ **A row that has flipped three times is worth keeping with its
    history attached**, because the next reader's question is not *"what does
    it assert"* but *"has this been settled."*
    """
    client_keypair = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", 19002, client_keypair, accept_identity=accept_any_peer)
    try:
        assert conn.capability is not None
        data = conn.capability["data"]
        assert "expires_at" not in data, (
            "the peer forced an `expires_at` on a floor-only handshake mint. "
            "Revision 12 deletes that: the lifetime is the policy entry's "
            "`ttl_ms`, and this client has no entry"
        )
        assert "created_at" in data
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_authenticated_execute(server_peer: Peer):
    """Authenticated EXECUTE succeeds."""
    client_keypair = Keypair.generate()

    conn = await Connection.connect("127.0.0.1", 19002, client_keypair, accept_identity=accept_any_peer)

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

    conn = await Connection.connect("127.0.0.1", 19002, client_keypair, accept_identity=accept_any_peer)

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

    conn = await Connection.connect("127.0.0.1", 19002, client_keypair, accept_identity=accept_any_peer)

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
