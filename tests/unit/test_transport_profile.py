"""Chunk C — `system/peer/transport/tcp` profile entity tests.

Per EXTENSION-NETWORK §6.5 (v1.4 Amendment 2) + PROPOSAL-EXTENSION-
NETWORK-TRANSPORT-FAMILY §4.1. `Peer.register_remote` writes the §4.1
TCP profile entity (replacing the legacy `{peer_id, address}` flat
shape); `RemoteConnectionPool._resolve_endpoint` reads it and parses the
`tcp://host:port` URL per D-14.
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer.builder import PeerBuilder
from entity_core.peer.remote import (
    RemoteConnectionPool,
    _parse_tcp_endpoint_url,
)
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext


def _hex(kp: Keypair) -> str:
    """V7 v7.64 §1.4 peer_id_hex for a keypair (lowercase hex of the
    peer's `system/peer` content_hash)."""
    return create_identity_entity(kp).compute_hash().hex()


class TestTcpEndpointUrlParser:
    def test_parses_standard_url(self):
        assert _parse_tcp_endpoint_url("tcp://127.0.0.1:9000") == ("127.0.0.1", 9000)

    def test_parses_hostname(self):
        assert _parse_tcp_endpoint_url("tcp://peer.example:443") == (
            "peer.example",
            443,
        )

    def test_rejects_wrong_scheme(self):
        with pytest.raises(ValueError, match="must start with 'tcp://'"):
            _parse_tcp_endpoint_url("https://host:443")

    def test_rejects_missing_port(self):
        with pytest.raises(ValueError, match="missing port"):
            _parse_tcp_endpoint_url("tcp://host")

    def test_rejects_non_integer_port(self):
        with pytest.raises(ValueError, match="non-integer port"):
            _parse_tcp_endpoint_url("tcp://host:abc")


def _put_profile(
    peer,
    remote_kp: Keypair,
    profile_id: str,
    *,
    address: str = "10.0.0.1:8080",
    entity_type: str = "system/peer/transport/tcp",
    transport_type: str | None = "tcp",
    url: str | None = None,
    omit_endpoint: bool = False,
) -> None:
    """Emit a custom transport-profile entity at the §6.5.1 path
    (V7 v7.64 §1.4: hex of the remote's ``system/peer`` content_hash)."""
    data: dict = {
        "peer_id": remote_kp.peer_id,
        "supported_ops": ["EXECUTE"],
        "freshness": "live",
        "nonce_required": True,
        "cap_flow": "both",
        "advertised_at": 1_000_000,
    }
    if transport_type is not None:
        data["transport_type"] = transport_type
    if not omit_endpoint:
        data["endpoint"] = {"url": url if url is not None else f"tcp://{address}"}
    entity = Entity(type=entity_type, data=data)
    peer.emit_pathway.emit(
        f"system/peer/transport/{_hex(remote_kp)}/{profile_id}",
        entity,
        EmitContext.bootstrap(),
    )


class TestRegisterRemoteProfile:
    """`Peer.register_remote` writes the §6.5.1 TCP profile at the
    `system/peer/transport/{peer_id}/{profile_id}` path (D1)."""

    def _make_peer(self):
        kp = Keypair.generate()
        return PeerBuilder().with_keypair(kp).with_all_handlers().build()

    def test_writes_at_profile_id_path(self):
        peer = self._make_peer()
        remote_kp = Keypair.generate()
        peer.register_remote(
            remote_kp.peer_id, "192.168.1.50:9000",
            public_key=remote_kp.public_key_bytes(),
        )

        # V7 v7.64 §1.4: path is `system/peer/transport/{peer_id_hex}/primary`.
        path = f"system/peer/transport/{_hex(remote_kp)}/primary"
        full_uri = peer.entity_tree.normalize_uri(path)
        h = peer.entity_tree.get(full_uri)
        assert h is not None
        entity = peer.content_store.get(h)
        assert entity is not None
        assert entity.type == "system/peer/transport/tcp"

    def test_explicit_profile_id_override(self):
        peer = self._make_peer()
        remote_kp = Keypair.generate()
        peer.register_remote(
            remote_kp.peer_id, "10.0.0.1:8080",
            public_key=remote_kp.public_key_bytes(),
            profile_id="cdn-mirror",
        )
        path = f"system/peer/transport/{_hex(remote_kp)}/cdn-mirror"
        assert peer.entity_tree.get(peer.entity_tree.normalize_uri(path)) is not None

    def test_profile_carries_all_required_fields(self):
        """§6.5: peer_id, transport_type, endpoint, supported_ops,
        freshness, nonce_required, cap_flow, advertised_at all required."""
        peer = self._make_peer()
        remote_kp = Keypair.generate()
        peer.register_remote(
            remote_kp.peer_id, "10.0.0.1:8080",
            public_key=remote_kp.public_key_bytes(),
        )

        path = f"system/peer/transport/{_hex(remote_kp)}/primary"
        full_uri = peer.entity_tree.normalize_uri(path)
        entity = peer.content_store.get(peer.entity_tree.get(full_uri))

        d = entity.data
        assert d["peer_id"] == remote_kp.peer_id
        assert d["transport_type"] == "tcp"
        assert d["endpoint"] == {"url": "tcp://10.0.0.1:8080"}
        assert d["supported_ops"] == ["EXECUTE"]
        assert d["freshness"] == "live"
        assert d["nonce_required"] is True
        assert d["cap_flow"] == "both"
        assert isinstance(d["advertised_at"], int)
        assert d["advertised_at"] > 0


class TestListProfileCandidates:
    """`RemoteConnectionPool._list_profile_candidates` applies the §6.5.1a
    D1 selection rule: `primary` first, then lex by profile-id;
    `advertised_at` is NOT a selection key. Returns
    `(profile_id, transport_type, url)` tuples for both tcp and http."""

    def _make_pool(self):
        kp = Keypair.generate()
        peer = PeerBuilder().with_keypair(kp).with_all_handlers().build()
        pool = RemoteConnectionPool(
            kp, peer.content_store, peer.entity_tree
        )
        return peer, pool

    def test_resolves_single_primary_profile(self):
        peer, pool = self._make_pool()
        remote_kp = Keypair.generate()
        peer.register_remote(
            remote_kp.peer_id, "10.0.0.1:8080",
            public_key=remote_kp.public_key_bytes(),
        )
        cands = pool._list_profile_candidates(remote_kp.peer_id)
        # §4.0a: no `channel` on the profile → `ecs`, resolved where the
        # entity is read (S-26). Pinned as a VALUE, not as an absence:
        # the field this tuple grew is the one that went unread.
        assert cands == [("primary", "tcp", "tcp://10.0.0.1:8080", "ecs")]

    def test_unregistered_peer_returns_empty(self):
        _peer, pool = self._make_pool()
        assert pool._list_profile_candidates("unknown-peer-id") == []

    def test_primary_first_then_lex(self):
        """D1: 'primary' first, then remaining by lex order."""
        peer, pool = self._make_pool()
        remote_kp = Keypair.generate()
        _put_profile(peer, remote_kp, "zzz-backup", address="3.3.3.3:9003")
        _put_profile(peer, remote_kp, "fallback", address="2.2.2.2:9002")
        _put_profile(peer, remote_kp, "cdn-mirror", address="4.4.4.4:9004")
        _put_profile(peer, remote_kp, "primary", address="1.1.1.1:9001")

        cands = pool._list_profile_candidates(remote_kp.peer_id)
        ids = [c[0] for c in cands]
        assert ids == ["primary", "cdn-mirror", "fallback", "zzz-backup"]

    def test_advertised_at_is_not_a_selection_key(self):
        """D3: `advertised_at` is informational, not a tiebreaker. Lex
        order on profile-id wins regardless of who claims to be newer."""
        peer, pool = self._make_pool()
        remote_kp = Keypair.generate()
        from entity_core.protocol.entity import Entity

        def emit(profile_id: str, host: str, port: int, advertised_at: int):
            ent = Entity(
                type="system/peer/transport/tcp",
                data={
                    "peer_id": remote_kp.peer_id,
                    "transport_type": "tcp",
                    "endpoint": {"url": f"tcp://{host}:{port}"},
                    "supported_ops": ["EXECUTE"],
                    "freshness": "live",
                    "nonce_required": True,
                    "cap_flow": "both",
                    "advertised_at": advertised_at,
                },
            )
            peer.emit_pathway.emit(
                f"system/peer/transport/{_hex(remote_kp)}/{profile_id}",
                ent,
                EmitContext.bootstrap(),
            )

        emit("alpha", "1.1.1.1", 9001, advertised_at=1_000)
        emit("beta", "2.2.2.2", 9002, advertised_at=999_999)
        cands = pool._list_profile_candidates(remote_kp.peer_id)
        assert [c[0] for c in cands] == ["alpha", "beta"]

    def test_non_live_profiles_filtered_out(self):
        """`websocket` is not yet a live-dialable profile type in v1; the
        resolver returns only `tcp` and `http`."""
        peer, pool = self._make_pool()
        remote_kp = Keypair.generate()
        peer.register_remote(
            remote_kp.peer_id, "1.1.1.1:9001",
            public_key=remote_kp.public_key_bytes(),
        )
        _put_profile(
            peer,
            remote_kp,
            "websocket-fallback",
            entity_type="system/peer/transport/websocket",
            url="wss://example.com/ws",
            transport_type="websocket",
        )
        cands = pool._list_profile_candidates(remote_kp.peer_id)
        assert [c[0] for c in cands] == ["primary"]

    def test_d5_transport_type_must_match_suffix_raises(self):
        """D5: a `system/peer/transport/tcp` entity declaring
        transport_type != 'tcp' MUST be rejected (fail closed)."""
        peer, pool = self._make_pool()
        remote_kp = Keypair.generate()
        _put_profile(
            peer,
            remote_kp,
            "primary",
            entity_type="system/peer/transport/tcp",
            transport_type="websocket",  # mismatch — D5 violation
        )
        with pytest.raises(ConnectionError, match="D5: MUST match suffix"):
            pool._list_profile_candidates(remote_kp.peer_id)

    def test_malformed_endpoint_raises(self):
        peer, pool = self._make_pool()
        remote_kp = Keypair.generate()
        _put_profile(peer, remote_kp, "primary", omit_endpoint=True)
        with pytest.raises(ConnectionError, match="missing endpoint"):
            pool._list_profile_candidates(remote_kp.peer_id)


class TestSelfPublication:
    """§6.5.1a D1: Peer.start() SHOULD self-publish own primary profile."""

    def test_start_writes_own_profile(self):
        import asyncio

        kp = Keypair.generate()
        peer = PeerBuilder().with_keypair(kp).with_all_handlers().build()

        async def run():
            # Use port 0 to let the OS pick — avoids collision in CI.
            await peer.start("127.0.0.1", 0)
            try:
                self_path = f"system/peer/transport/{peer.peer_id_hex}/primary"
                full_uri = peer.entity_tree.normalize_uri(self_path)
                h = peer.entity_tree.get(full_uri)
                assert h is not None, "expected self-published primary profile"
                ent = peer.content_store.get(h)
                assert ent.type == "system/peer/transport/tcp"
                assert ent.data["peer_id"] == peer.peer_id
                assert ent.data["transport_type"] == "tcp"
            finally:
                await peer.stop()

        asyncio.run(run())

    def test_start_does_not_clobber_existing_primary(self):
        """Operator may set a public address before start() — self-pub
        SHOULD NOT overwrite it."""
        import asyncio

        kp = Keypair.generate()
        peer = PeerBuilder().with_keypair(kp).with_all_handlers().build()
        # Operator pre-registers a public address.
        peer.register_remote(
            peer.peer_id, "public.example.com:9000",
            public_key=kp.public_key_bytes(),
        )

        async def run():
            await peer.start("127.0.0.1", 0)
            try:
                self_path = f"system/peer/transport/{peer.peer_id_hex}/primary"
                ent = peer.content_store.get(
                    peer.entity_tree.get(peer.entity_tree.normalize_uri(self_path))
                )
                # Operator's URL preserved; not clobbered by start()'s bind addr.
                assert ent.data["endpoint"]["url"] == "tcp://public.example.com:9000"
            finally:
                await peer.stop()

        asyncio.run(run())


class TestTheProfilesChannelReachesTheDial:
    """⛔ **S-26 — a profile naming `plain` was dialed over `ecs`.**

    `entity-core-go`'s `liveness.liveness_plain_dial_carries_expires_at`
    publishes a transport profile carrying `channel: "plain"` in this peer's
    tree and watches which binding the dial opens. It read `"ECS"` where
    `"ECP"` was named — *"the target dialed a profile naming plain and opened
    with "ECS", not "ECP""* — and it was the only failing row at this seat.

    Core §4.0a: *"`system/transport.channel` (§3.13) names the binding its
    addresses use; **absent means `ecs`** … A dialer speaks only the binding
    an address names."*

    .. rubric:: Why no existing row could see it

    Every row above asserts what the resolver RETURNS, and `channel` was not
    in what it returned — so the field was absent from the candidate tuple
    and absent from every assertion about it, consistently. The two halves
    agreed, and neither was the dial. ⚠ **A reader and its assertions written
    from the same shape cannot discover a field that shape is missing**, which
    is why the rows here are written against the *consumer's call*, not
    against the resolver's output.

    .. rubric:: And why the rows do not dial

    `plain` vs `ecs` is decided entirely before the first byte (§4.0a: *"No
    bytes are exchanged to choose a binding"*), so the observable is the
    ARGUMENT, not a handshake. These rows capture it. The wire half is go's
    row, and it is the one that counts — recorded here so a later reader
    knows this file is not claiming to cover it.
    """

    def _make_pool(self):
        kp = Keypair.generate()
        peer = PeerBuilder().with_keypair(kp).with_all_handlers().build()
        pool = RemoteConnectionPool(kp, peer.content_store, peer.entity_tree)
        return peer, pool

    def test_a_profile_naming_plain_resolves_as_plain(self):
        peer, pool = self._make_pool()
        remote_kp = Keypair.generate()
        peer.register_remote(
            remote_kp.peer_id, "10.0.0.1:8080",
            public_key=remote_kp.public_key_bytes(), channel="plain",
        )
        cands = pool._list_profile_candidates(remote_kp.peer_id)
        assert [c.channel for c in cands] == ["plain"]

    def test_a_profile_with_no_channel_resolves_as_ecs(self):
        """The admitted twin, and the one that pins the DEFAULT rather than
        the field: a resolver that returned `"plain"` unconditionally passes
        the row above."""
        peer, pool = self._make_pool()
        remote_kp = Keypair.generate()
        peer.register_remote(
            remote_kp.peer_id, "10.0.0.1:8080",
            public_key=remote_kp.public_key_bytes(),
        )
        cands = pool._list_profile_candidates(remote_kp.peer_id)
        assert [c.channel for c in cands] == ["ecs"]

    def test_register_remote_omits_the_field_for_the_floor(self):
        """`channel=None` writes NO field — not `"ecs"`.

        §1.8 preserves what we author, so a peer that spells the default
        explicitly puts a second form of one meaning on the wire and changes
        the entity's hash against a peer that omits it.
        """
        peer, _pool = self._make_pool()
        remote_kp = Keypair.generate()
        peer.register_remote(
            remote_kp.peer_id, "10.0.0.1:8080",
            public_key=remote_kp.public_key_bytes(),
        )
        uri = peer.entity_tree.normalize_uri(
            f"system/peer/transport/{_hex(remote_kp)}/primary"
        )
        entity = peer.content_store.get(peer.entity_tree.get(uri))
        assert "channel" not in entity.data

    @pytest.mark.asyncio
    async def test_the_resolved_channel_is_what_the_dial_is_given(self):
        """⭐ **The row that would have caught S-26 unaided.**

        The two rows above assert the resolver; this one asserts the
        ARGUMENT `Connection.connect` receives. S-26 was a correct resolver
        reading a field nobody handed on — so a row that stops at the
        resolver is satisfied by the defect.
        """
        peer, pool = self._make_pool()
        remote_kp = Keypair.generate()
        peer.register_remote(
            remote_kp.peer_id, "10.0.0.1:8080",
            public_key=remote_kp.public_key_bytes(), channel="plain",
        )

        seen: dict[str, object] = {}

        async def _capture(host, port, keypair, **kwargs):
            seen.update(kwargs)
            seen["host"], seen["port"] = host, port
            # Fail the dial rather than complete it: the observable is the
            # ARGUMENT, and no socket is needed to read it.
            raise OSError("captured before any socket")

        import entity_core.peer.connection as conn_mod

        original = conn_mod.Connection.connect
        conn_mod.Connection.connect = _capture  # type: ignore[assignment]
        try:
            with pytest.raises(ConnectionError):
                await pool.get_connection(remote_kp.peer_id)
        finally:
            conn_mod.Connection.connect = original  # type: ignore[assignment]

        assert seen["channel"] == "plain", seen
