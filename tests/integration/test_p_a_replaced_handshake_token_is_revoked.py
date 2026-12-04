"""-P: a token a new mint replaces is revoked, so withdrawal can name what is
outstanding.

`PROPOSAL-POST-0.8.3.33-P-A-TOKEN-A-NEW-MINT-REPLACES-IS-REVOKED-SO-WITHDRAWAL-CAN-NAME-WHAT-IS-OUTSTANDING`
DRAFT 2 §4.2 `[MUST]`: *"When the authenticate exchange or `connect:renew`
delivers a freshly minted token to a remote identity to which this granter
previously delivered one that is unexpired and unrevoked, the granter revokes
the previous token (§5.1) when it records the new one … This holds at both
ends of a handshake."* §5's rows, with the refusal code DRAFT 2 corrects to:
`403 capability_revoked`.

⛔ **What this peer did.** `write_session` overwrote the slot (`minted_capability`)
on every fresh mint, so the replaced token stayed live — indefinitely, when its
policy entry set no `ttl_ms` — and a CAP-4 withdrawal, which names *the* token
delivered to a remote, could not find it. The dialing end minted a fresh
reciprocal grant on every rendezvous dial and recorded it in no slot at all.
"""

from __future__ import annotations

import time

import pytest

from entity_core.capability.grant import Grant, create_capability_token
from entity_core.capability.revocation import marker_exists
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.peer.session_entity import read_minted_capability, write_session
from entity_core.protocol.auth import create_identity_entity
from entity_core.utils.ecf import normalize_hash

WIDE = [Grant.create(handlers=["system/tree"], operations=["get", "put"], resources=["*"])]
NARROW = [Grant.create(handlers=["system/tree"], operations=["get"], resources=["*"])]


class _Policy:
    """A grant resolver whose answer the row changes: the operator's edit."""

    def __init__(self, grants: list[Grant]) -> None:
        self.grants = grants

    def __call__(self, _peer_id: str, _hash: bytes | None) -> list[Grant]:
        return self.grants


def _server(keypair: Keypair, policy: _Policy):
    return (
        PeerBuilder().with_keypair(keypair).with_all_handlers()
        .with_grant_resolver(policy).build()
    )


def _port(peer) -> int:
    return peer._server.sockets[0].getsockname()[1]


async def _get(conn: Connection, server_peer_id: str, cap=None, chain=None):
    return await conn.execute(
        f"/{server_peer_id}/system/tree", "get", {"data": {"path": "app/x"}},
        resource={"targets": ["app/x"]},
        capability_override=cap, capability_chain_override=chain,
    )


def _pair(response) -> tuple[int, str | None]:
    result = response.result or {}
    data = result.get("data") if isinstance(result.get("data"), dict) else result
    return int(response.status), data.get("code")


def _hash_of(cap: dict) -> bytes:
    return bytes(normalize_hash(cap["content_hash"]))


@pytest.fixture
async def granter():
    policy = _Policy(WIDE)
    server = _server(Keypair.generate(), policy)
    await server.start("127.0.0.1", 0)
    try:
        yield server, policy
    finally:
        await server.stop()


class TestTheDialedEnd:
    @pytest.mark.asyncio
    async def test_a_replaced_token_is_refused_capability_revoked(self, granter) -> None:
        """§5 row 1: authenticate as R and keep T1; change R's policy entry;
        reconnect and receive T2; present T1 on a fresh session."""
        server, policy = granter
        client = Keypair.generate()
        first = await Connection.connect("127.0.0.1", _port(server), client)
        t1, t1_chain = first.capability, first.capability_chain
        assert _pair(await _get(first, server.peer_id))[0] == 404  # authorized
        first.close()

        policy.grants = NARROW
        second = await Connection.connect("127.0.0.1", _port(server), client)
        try:
            assert _hash_of(second.capability) != _hash_of(t1), "scope changed, so T2 is fresh"
            assert _pair(await _get(second, server.peer_id, t1, t1_chain)) == (
                403, "capability_revoked",
            )
            # Control: T2 is accepted.
            assert _pair(await _get(second, server.peer_id))[0] == 404
        finally:
            second.close()

    @pytest.mark.asyncio
    async def test_an_unchanged_policy_reuses_and_revokes_nothing(self, granter) -> None:
        """§4.2's reuse is what keeps the rule from revoking a live session's
        token on every reconnect."""
        server, _policy = granter
        client = Keypair.generate()
        first = await Connection.connect("127.0.0.1", _port(server), client)
        second = await Connection.connect("127.0.0.1", _port(server), client)
        try:
            assert _hash_of(second.capability) == _hash_of(first.capability)
            assert not marker_exists(server.entity_tree, _hash_of(first.capability))
            assert _pair(await _get(first, server.peer_id))[0] == 404
        finally:
            first.close()
            second.close()

    @pytest.mark.asyncio
    async def test_a_renewal_revokes_what_it_replaces(self, granter) -> None:
        """A renewal that mints fresh — the scope changed — revokes the token
        it replaces."""
        server, policy = granter
        conn = await Connection.connect("127.0.0.1", _port(server), Keypair.generate())
        try:
            t1, t1_chain = conn.capability, conn.capability_chain
            policy.grants = NARROW
            renewed = await conn.execute(
                uri=f"entity://{server.peer_id}/system/protocol/connect",
                operation="renew",
                params={"type": "primitive/any", "data": {}},
                authenticated=False,
            )
            assert int(renewed.status) == 200, renewed.result
            t2_hash = bytes(renewed.result["data"]["token"])
            assert t2_hash != _hash_of(t1)
            assert _pair(await _get(conn, server.peer_id, t1, t1_chain)) == (
                403, "capability_revoked",
            )
        finally:
            conn.close()

    @pytest.mark.asyncio
    async def test_a_renewal_under_unchanged_policy_revokes_nothing(self, granter) -> None:
        """Renew hands back what authenticate would (§4.2's reuse), so the
        holder's token — and anything rooted at it — stays live.

        ⛔ py's renew minted fresh on every call, so -P revoked the token a
        live holder was using: validator pass 7b's
        ``xsubd_an_owner_rooted_token_delivers_under_default_grants`` lost its
        deliver token, a leaf of the admin's connection grant, that way."""
        server, _policy = granter
        conn = await Connection.connect("127.0.0.1", _port(server), Keypair.generate())
        try:
            t1 = conn.capability
            renewed = await conn.execute(
                uri=f"entity://{server.peer_id}/system/protocol/connect",
                operation="renew",
                params={"type": "primitive/any", "data": {}},
                authenticated=False,
            )
            assert int(renewed.status) == 200, renewed.result
            assert bytes(renewed.result["data"]["token"]) == _hash_of(t1)
            assert not marker_exists(server.entity_tree, _hash_of(t1))
            assert _pair(await _get(conn, server.peer_id))[0] == 404
        finally:
            conn.close()

    def test_an_expired_replaced_token_takes_no_marker(self) -> None:
        """An ended token is outside every withdrawal already."""
        peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
        remote = Keypair.generate()
        remote_identity = create_identity_entity(remote)
        expired, _, _ = create_capability_token(
            peer.keypair, remote_identity, NARROW,
            expires_in_ms=1, now_ms=int(time.time() * 1000) - 60_000,
        )
        peer.content_store.put(expired)
        write_session(
            peer.emit_pathway, peer.content_store, peer.entity_tree,
            remote_peer_id=remote.peer_id,
            remote_identity_hash=remote_identity.compute_hash(),
            minted_capability=(expired, []),
        )
        fresh, _, _ = create_capability_token(peer.keypair, remote_identity, WIDE)
        assert peer._revoke_replaced_handshake_token(
            remote_identity.compute_hash(), fresh.compute_hash(),
        ) is None
        assert not marker_exists(peer.entity_tree, expired.compute_hash())


class TestTheDialingEnd:
    """§5 row 2: *"dial twice under a changed policy, present the first token,
    `403 capability_revoked`"* — at the §6.5 (b) reciprocal grant, the one
    token this peer delivers to the peer it dials."""

    async def _established(self, dialer_policy: _Policy):
        dialer_kp, acceptor_kp = Keypair.generate(), Keypair.generate()
        dialer = _server(dialer_kp, dialer_policy)
        acceptor = (
            PeerBuilder().with_keypair(acceptor_kp).with_all_handlers()
            .debug_mode(True).build()
        )
        await dialer.start("127.0.0.1", 0)
        await acceptor.start("127.0.0.1", 0)
        dialer.register_remote(acceptor_kp.peer_id, f"127.0.0.1:{_port(acceptor)}")
        acceptor.mark_rendezvous_establishment(dialer_kp.peer_id)
        await dialer.establish_via_rendezvous(acceptor_kp.peer_id)
        conn = await dialer._remote_pool.get_connection(acceptor_kp.peer_id)
        grantee = create_identity_entity(acceptor_kp).compute_hash()
        return dialer, acceptor, conn, grantee

    def _slot(self, dialer, grantee: bytes) -> bytes:
        cached = read_minted_capability(dialer.content_store, dialer.entity_tree, grantee)
        assert cached is not None, "the dialer's reciprocal grant is in no slot"
        return cached[0].compute_hash()

    @pytest.mark.asyncio
    async def test_a_reciprocal_grant_shares_the_slot_and_is_reused(self) -> None:
        dialer, acceptor, conn, grantee = await self._established(_Policy(WIDE))
        try:
            first = self._slot(dialer, grantee)
            await dialer._send_reciprocal_grant(conn)
            assert self._slot(dialer, grantee) == first, "an unchanged dial minted fresh"
            assert not marker_exists(dialer.entity_tree, first)
        finally:
            await dialer.stop()
            await acceptor.stop()

    @pytest.mark.asyncio
    async def test_a_replaced_reciprocal_grant_is_revoked(self) -> None:
        policy = _Policy(WIDE)
        dialer, acceptor, conn, grantee = await self._established(policy)
        try:
            first = self._slot(dialer, grantee)
            policy.grants = NARROW
            await dialer._send_reciprocal_grant(conn)
            second = self._slot(dialer, grantee)
            assert second != first
            assert dialer._capability_hash_is_revoked(first), (
                "the dialer's replaced reciprocal grant stayed live"
            )
            assert not dialer._capability_hash_is_revoked(second)
        finally:
            await dialer.stop()
            await acceptor.stop()
