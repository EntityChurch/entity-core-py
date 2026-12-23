"""Core `-F` F1: a mint revokes nothing, so an earlier handshake token stays live.

`PROPOSAL-POST-0.8.4-F-A-MINT-REVOKES-NOTHING-AND-A-WITHDRAWAL-REVOKES-EVERY-ROOT-ISSUED-TO-THE-IDENTITY`
DRAFT 1 §4.2 `[MUST]`: *"A token minted for an identity, at `authenticate` or
`renew`, leaves every earlier token of that identity as it was: the granter
neither revokes one nor drops its record because it minted another. This holds
at both ends of a handshake."* §6's rows F-1 to F-5.

⛔ **This file asserted the inverse** (`-P` §4.2, folded at `0.8.3.38`): a
replaced token was refused `403 capability_revoked`. `-F` withdraws that rule:
a `renew` on one session ended the token another session was using (§4.0), and
every handler and policy entry registered or configured under the old token
ended at each re-mint (`-F` §1 C2). The rows are inverted, not deleted.
"""

from __future__ import annotations

import time

import pytest

from entity_core.capability.grant import Grant, create_capability_token
from entity_core.capability.issuance import holds_issuance_record
from entity_core.capability.revocation import marker_exists, write_revocation_marker
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.peer.session_entity import read_minted_capability
from entity_core.protocol.auth import create_identity_entity
from entity_core.storage.emit import EmitContext
from entity_core.utils.ecf import normalize_hash
from tests.dial import accept_any_peer

WIDE = [Grant.create(handlers=["system/tree"], operations=["get", "put"], resources=["*"])]
NARROW = [Grant.create(handlers=["system/tree"], operations=["get"], resources=["*"])]
#: R may also `request` a root, for F-5's third kind of root.
REQUESTING = [
    *NARROW,
    Grant.create(handlers=["system/capability"], operations=["request"], resources=["*"]),
]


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


async def _renew(conn: Connection, server_peer_id: str):
    """The bare `renew` of `0.8.4.9`: unsigned, empty params (`-E` Am. 2)."""
    return await conn.execute(
        uri=f"entity://{server_peer_id}/system/protocol/connect",
        operation="renew",
        params={"type": "primitive/any", "data": {}},
        authenticated=False,
    )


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
    async def test_a_scope_change_leaves_the_earlier_token_live(self, granter) -> None:
        """F-1: authenticate as R and keep T1; change R's policy entry;
        reconnect and receive T2 ≠ T1; present T1 on a fresh session."""
        server, policy = granter
        client = Keypair.generate()
        first = await Connection.connect("127.0.0.1", _port(server), client, accept_identity=accept_any_peer)
        t1, t1_chain = first.capability, first.capability_chain
        assert _pair(await _get(first, server.peer_id))[0] == 404  # authorized
        first.close()

        policy.grants = NARROW
        second = await Connection.connect("127.0.0.1", _port(server), client, accept_identity=accept_any_peer)
        try:
            assert _hash_of(second.capability) != _hash_of(t1), "scope changed, so T2 is fresh"
            assert _pair(await _get(second, server.peer_id, t1, t1_chain))[0] == 404, (
                "the mint of T2 ended T1"
            )
            assert not marker_exists(server.entity_tree, _hash_of(t1))
            # Control: T2 is accepted.
            assert _pair(await _get(second, server.peer_id))[0] == 404
        finally:
            second.close()

    @pytest.mark.asyncio
    async def test_an_unchanged_policy_reuses_and_revokes_nothing(self, granter) -> None:
        """§4.2's reuse: an unchanged policy hands back the token delivered."""
        server, _policy = granter
        client = Keypair.generate()
        first = await Connection.connect("127.0.0.1", _port(server), client, accept_identity=accept_any_peer)
        second = await Connection.connect("127.0.0.1", _port(server), client, accept_identity=accept_any_peer)
        try:
            assert _hash_of(second.capability) == _hash_of(first.capability)
            assert not marker_exists(server.entity_tree, _hash_of(first.capability))
            assert _pair(await _get(first, server.peer_id))[0] == 404
        finally:
            first.close()
            second.close()

    @pytest.mark.asyncio
    async def test_a_renewal_leaves_the_earlier_token_live(self, granter) -> None:
        """F-2: R holds T1; R's entry changes, so each mint is fresh; `renew`
        delivers T2; the entry changes again and a fresh `authenticate`
        delivers T3; T1 is accepted after each, and its record is held (F1's
        *drops no record*: a dropped record would refuse it)."""
        server, policy = granter
        client = Keypair.generate()
        conn = await Connection.connect("127.0.0.1", _port(server), client, accept_identity=accept_any_peer)
        try:
            t1, t1_chain = conn.capability, conn.capability_chain
            policy.grants = NARROW
            renewed = await _renew(conn, server.peer_id)
            assert int(renewed.status) == 200, renewed.result
            t2_hash = bytes(renewed.result["data"]["token"])
            assert t2_hash != _hash_of(t1)
            assert _pair(await _get(conn, server.peer_id, t1, t1_chain))[0] == 404
            assert holds_issuance_record(server.entity_tree, _hash_of(t1))

            policy.grants = WIDE
            again = await Connection.connect("127.0.0.1", _port(server), client, accept_identity=accept_any_peer)
            try:
                t3_hash = _hash_of(again.capability)
                assert t3_hash not in (_hash_of(t1), t2_hash), "T3 is fresh"
                assert _pair(await _get(again, server.peer_id, t1, t1_chain))[0] == 404
                assert holds_issuance_record(server.entity_tree, _hash_of(t1))
            finally:
                again.close()
        finally:
            conn.close()

    @pytest.mark.asyncio
    async def test_a_renew_on_one_session_reaches_no_other(self, granter) -> None:
        """F-3, §4.0's invariant: R holds s1 and s2 with T1 in use on s1; R's
        entry changes; `renew` on s2 mints fresh; a request under T1 on s1 is
        accepted."""
        server, policy = granter
        client = Keypair.generate()
        s1 = await Connection.connect("127.0.0.1", _port(server), client, accept_identity=accept_any_peer)
        s2 = await Connection.connect("127.0.0.1", _port(server), client, accept_identity=accept_any_peer)
        try:
            t1 = s1.capability
            policy.grants = NARROW
            renewed = await _renew(s2, server.peer_id)
            assert int(renewed.status) == 200, renewed.result
            assert bytes(renewed.result["data"]["token"]) != _hash_of(t1)
            assert _pair(await _get(s1, server.peer_id))[0] == 404, (
                "a renew on s2 ended the token s1 is using"
            )
        finally:
            s1.close()
            s2.close()

    @pytest.mark.asyncio
    async def test_a_renewal_under_unchanged_policy_revokes_nothing(self, granter) -> None:
        """Renew hands back what authenticate would (§4.2's reuse: a granter
        MAY return a token it already delivered), so no record accumulates
        for a renewal that changes nothing."""
        server, _policy = granter
        conn = await Connection.connect("127.0.0.1", _port(server), Keypair.generate(), accept_identity=accept_any_peer)
        try:
            t1 = conn.capability
            renewed = await _renew(conn, server.peer_id)
            assert int(renewed.status) == 200, renewed.result
            assert bytes(renewed.result["data"]["token"]) == _hash_of(t1)
            assert not marker_exists(server.entity_tree, _hash_of(t1))
            assert _pair(await _get(conn, server.peer_id))[0] == 404
        finally:
            conn.close()

    def test_recording_a_fresh_token_writes_no_marker_and_drops_no_record(self) -> None:
        """F1 at the one record step every mint site calls: the earlier
        token keeps its record and takes no marker; the slot names the new
        one, for reuse."""
        peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
        remote = Keypair.generate()
        identity = create_identity_entity(remote)
        ih = identity.compute_hash()
        earlier, _, _ = create_capability_token(peer.keypair, identity, NARROW)
        peer._record_issuance(earlier)
        peer._record_handshake_token(ih, earlier, remote_peer_id=remote.peer_id, remote_public_key=None)
        fresh, _, _ = create_capability_token(peer.keypair, identity, WIDE)
        peer._record_issuance(fresh)
        peer._record_handshake_token(ih, fresh, remote_peer_id=remote.peer_id, remote_public_key=None)

        assert not marker_exists(peer.entity_tree, earlier.compute_hash())
        assert holds_issuance_record(peer.entity_tree, earlier.compute_hash())
        cached = read_minted_capability(peer.content_store, peer.entity_tree, ih)
        assert cached is not None and cached[0].compute_hash() == fresh.compute_hash()


class TestWithdrawalReachesEveryRoot:
    """F-5, F3: every root issued to R is named from the issuance records and
    a withdrawal revokes each. Here, three kinds: `authenticate`'s, a fresh
    `renew`'s and `request`'s. The delegated child and the handler `register`ed
    under T1 are go's gate rows (`withdrawal_reaches_every_root`)."""

    @pytest.mark.asyncio
    async def test_each_kind_of_root_is_named_then_revoked(self, granter) -> None:
        server, policy = granter
        policy.grants = REQUESTING
        client = Keypair.generate()
        ih = create_identity_entity(client).compute_hash()
        conn = await Connection.connect("127.0.0.1", _port(server), client, accept_identity=accept_any_peer)
        try:
            t1, t1_chain = conn.capability, conn.capability_chain
            policy.grants = [*REQUESTING, *WIDE]  # changed, so renew is fresh
            renewed = await _renew(conn, server.peer_id)
            assert int(renewed.status) == 200, renewed.result
            t2_hash = bytes(renewed.result["data"]["token"])
            t2 = renewed.envelope_included[t2_hash]
            t2_chain = [e for h, e in renewed.envelope_included.items() if bytes(h) != t2_hash]

            requested = await conn.execute(
                f"/{server.peer_id}/system/capability", "request",
                {"grants": [g.to_dict() for g in NARROW]},
                capability_override=t1, capability_chain_override=t1_chain,
            )
            assert int(requested.status) == 200, requested.result
            t3_hash = bytes(requested.result["data"]["token"])
            t3 = requested.envelope_included[t3_hash]
            t3_chain = [e for h, e in requested.envelope_included.items() if bytes(h) != t3_hash]

            named = server.issued_roots_for(ih)
            assert named.complete, named.unjudged
            roots = named.roots
            for h in (_hash_of(t1), t2_hash, t3_hash):
                assert h in roots, "a root issued to R is not named"

            # The policy write, then `revoke` of every root named (F3's order).
            policy.grants = []
            for h in roots:
                write_revocation_marker(
                    server.emit_pathway, h,
                    emit_ctx=EmitContext.bootstrap(), revoked_at=int(time.time() * 1000),
                )
            for cap, chain in ((t1, t1_chain), (t2, t2_chain), (t3, t3_chain)):
                assert _pair(await _get(conn, server.peer_id, cap, chain)) == (
                    403, "capability_revoked",
                )
            assert server.issued_roots_for(ih).roots == ()
        finally:
            conn.close()


class TestTheDialingEnd:
    """F-4: dial twice under a changed policy; the first token stays live, at
    the §6.5 (b) reciprocal grant this peer delivers to the peer it dials."""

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
    async def test_a_replaced_reciprocal_grant_stays_live(self) -> None:
        policy = _Policy(WIDE)
        dialer, acceptor, conn, grantee = await self._established(policy)
        try:
            first = self._slot(dialer, grantee)
            policy.grants = NARROW
            await dialer._send_reciprocal_grant(conn)
            second = self._slot(dialer, grantee)
            assert second != first
            assert not dialer._capability_hash_is_revoked(first), (
                "the dialer's re-mint ended its earlier reciprocal grant"
            )
            assert holds_issuance_record(dialer.entity_tree, first)
            assert not dialer._capability_hash_is_revoked(second)
            assert {first, second} <= set(dialer.issued_roots_for(grantee).roots)
        finally:
            await dialer.stop()
            await acceptor.stop()
