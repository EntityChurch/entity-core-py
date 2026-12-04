"""Core §4.4, *"Both ends grant by one rule (0.8.3.26)"*: *"A serving peer
that dials sends `grant` with at least its floor."*

go `ROUTING-2026-11-25-m-entity-core-rust-entity-core-py-neither-of-you-sends-a-grant-when-you-dial-so-p-s-dialing-end-cannot-be-driven-at-you`
(G-25m-1): py's dial built `authenticate` with no `grant` member, so -P's
dialing-end row (`handshake_token_the_dialer_replaced_is_revoked`) was
INCONCLUSIVE here — there was no token for a replacement to revoke.

The dialer's grant is the same assembly an inbound dialer would receive (floor
∪ the policy entry for the dialed identity), minted through the same
handshake-token slot as the §6.5 (b) reciprocal grant (-P: one live token per
remote). The responder installs it as this connection's originating authority,
connection-scoped, as go's `AcceptGrant` does.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.protocol.auth import create_identity_entity
from entity_core.utils.ecf import normalize_hash

DIALER_PORT, ACCEPTOR_PORT = 19431, 19432


def _build(*, serves: bool = True):
    kp = Keypair.generate()
    peer = PeerBuilder().with_keypair(kp).with_all_handlers().debug_mode(True).build()
    if not serves:
        # debug_mode hands out `default_grants`; empty is a floor of nothing.
        # Set on the peer: the builder reads an empty list as "unset".
        peer.default_grants = []
    return kp, peer


async def _pair(*, dialer_serves: bool):
    dialer_kp, dialer = _build(serves=dialer_serves)
    acceptor_kp, acceptor = _build()
    await dialer.start("127.0.0.1", DIALER_PORT)
    await acceptor.start("127.0.0.1", ACCEPTOR_PORT)
    dialer.register_remote(acceptor_kp.peer_id, f"127.0.0.1:{ACCEPTOR_PORT}")
    return dialer_kp, dialer, acceptor_kp, acceptor


async def _installed(acceptor, dialer_peer_id: str, timeout: float = 1.0):
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        channel = acceptor._inbound_for_reentry(dialer_peer_id)
        if channel is not None and channel.conn_state.originating_capability:
            return channel.conn_state.originating_capability
        await asyncio.sleep(0.01)
    return None


@pytest.mark.asyncio
async def test_a_serving_dialer_grants_the_peer_it_dials():
    dialer_kp, dialer, acceptor_kp, acceptor = await _pair(dialer_serves=True)
    try:
        await dialer._remote_pool.get_connection(acceptor_kp.peer_id)
        cap = await _installed(acceptor, dialer_kp.peer_id)
        assert cap is not None, (
            "the dialed peer holds no grant from the dialer: authenticate "
            "carried no `grant` (core §4.4, G-25m-1)"
        )
        data = cap["data"]
        assert normalize_hash(data["granter"]) == create_identity_entity(dialer_kp).compute_hash()
        assert normalize_hash(data["grantee"]) == create_identity_entity(acceptor_kp).compute_hash()
    finally:
        await dialer.stop()
        await acceptor.stop()


@pytest.mark.asyncio
async def test_the_dial_grant_is_the_remotes_one_handshake_token():
    """-P §4.2 at the dialing end: the token is in the remote's slot, so a
    second dial reuses it rather than minting (and revoking) another."""
    from entity_core.peer.session_entity import read_minted_capability

    dialer_kp, dialer, acceptor_kp, acceptor = await _pair(dialer_serves=True)
    try:
        await dialer._remote_pool.get_connection(acceptor_kp.peer_id)
        first = await _installed(acceptor, dialer_kp.peer_id)
        assert first is not None
        held = read_minted_capability(
            dialer.content_store, dialer.entity_tree,
            create_identity_entity(acceptor_kp).compute_hash(),
        )
        assert held is not None, "the dial grant was minted into no slot"
        assert normalize_hash(first["content_hash"]) == held[0].compute_hash()

        again = dialer._dial_grant_for(
            acceptor_kp.peer_id,
            create_identity_entity(acceptor_kp).to_dict(),
            normalize_hash(first["content_hash"])[0],
        )
        assert again is not None and again[0] == normalize_hash(first["content_hash"]), (
            "a repeat dial minted a second token for the same remote"
        )
    finally:
        await dialer.stop()
        await acceptor.stop()


@pytest.mark.asyncio
async def test_control_a_dialer_that_serves_nothing_grants_nothing():
    """§4.4: *"a peer that serves nothing grants a peer it dials nothing
    because its floor is empty, not because it dialed."* Also the control
    that the row above is not green on an acceptor that installs anything."""
    dialer_kp, dialer, acceptor_kp, acceptor = await _pair(dialer_serves=False)
    try:
        await dialer._remote_pool.get_connection(acceptor_kp.peer_id)
        assert await _installed(acceptor, dialer_kp.peer_id, timeout=0.5) is None
    finally:
        await dialer.stop()
        await acceptor.stop()
