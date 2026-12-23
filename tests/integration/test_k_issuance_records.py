"""-K: losing state never widens authority — a root is honored only while its
issuer holds its record.

Core ``PROPOSAL-POST-0.8.3.33-K-LOSING-STATE-NEVER-WIDENS-AUTHORITY-A-ROOT-IS-HONORED-ONLY-WHILE-ITS-ISSUER-HOLDS-ITS-RECORD``
§8, relayed by go
``ROUTING-2026-11-17-c-entity-core-rust-entity-core-py-relay-k-and-rust-s-store-rulings-with-each-tree-s-sites``.

**Written from the contract, against an injected restart or an injected failure**
(-K §8), never from one kernel's observed behaviour: go's and rust's store defects
were complementary, so a row read off either passes the other for the opposite
reason. The shapes are go's (``TestKARestartUnderTheSameKeyHonorsNothingIssuedBefore``,
``TestKBADroppedRecordIsRefused``, ``TestKCARecordCannotUnrevoke``,
``TestKAuthenticateWhoseRecordWriteFailsDeliversNoToken``,
``TestRequestWhoseRecordWriteFailsDeliversNoToken``); the code is not.

This seat is memory-only with a key that persists, so a restart is a fresh peer
under the same key: K5's second branch, taken by starting empty.
"""

from __future__ import annotations

import time

import pytest

from entity_core.capability.grant import Grant
from entity_core.capability.issuance import (
    ISSUED_ROOT,
    holds_issuance_record,
    issuance_record_path,
)
from entity_core.capability.revocation import write_revocation_marker
from entity_core.crypto.identity import Keypair
from entity_core.handlers.connect import ConnectError
from entity_core.handlers.context import HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_identity_entity
from entity_core.storage.emit import EmitContext
from entity_core.utils.ecf import normalize_hash
from entity_handlers.capability import CAPABILITY_HANDLER_PATTERN, capability_handler
from tests.dial import accept_any_peer

TREE_GET = [Grant.create(handlers=["system/tree"], operations=["get"], resources=["*"])]


def _server(keypair: Keypair):
    return (
        PeerBuilder().with_keypair(keypair).with_all_handlers()
        .with_grant_resolver(lambda _peer_id, _hash: TREE_GET)
        .build()
    )


def _port(peer) -> int:
    return peer._server.sockets[0].getsockname()[1]


async def _connect(server, client_kp: Keypair) -> Connection:
    return await Connection.connect("127.0.0.1", _port(server), client_kp, accept_identity=accept_any_peer)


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


def _fail_record_writes(peer) -> None:
    """Inject a store failure on exactly the record path: every other write lands."""
    real_emit = peer.emit_pathway.emit

    def emit(uri, entity, ctx=None):
        if ISSUED_ROOT in uri:
            raise OSError("injected: the record write did not land")
        return real_emit(uri, entity, ctx)

    peer.emit_pathway.emit = emit


class TestTheHandshakeTokenIsRecorded:
    @pytest.mark.asyncio
    async def test_a_handshake_token_is_recorded_and_honored(self) -> None:
        server = _server(Keypair.generate())
        await server.start("127.0.0.1", 0)
        try:
            conn = await _connect(server, Keypair.generate())
            try:
                assert holds_issuance_record(server.entity_tree, _hash_of(conn.capability))
                # Authorized: the tree answers for the path (404, nothing there).
                assert _pair(await _get(conn, server.peer_id))[0] == 404
            finally:
                conn.close()
        finally:
            await server.stop()


class TestARestartUnderTheSameKeyHonorsNothingIssuedBefore:
    """-K §8 rows 1 and 2: same key, tree lost."""

    async def _issued_then_restarted(self, *, revoke_first: bool):
        key, client_kp = Keypair.generate(), Keypair.generate()
        before = _server(key)
        await before.start("127.0.0.1", 0)
        conn = await _connect(before, client_kp)
        old_cap, old_chain = conn.capability, conn.capability_chain
        assert _pair(await _get(conn, before.peer_id))[0] == 404
        if revoke_first:
            write_revocation_marker(
                before.emit_pathway, _hash_of(old_cap),
                emit_ctx=EmitContext.bootstrap(), revoked_at=int(time.time() * 1000),
            )
            assert _pair(await _get(conn, before.peer_id)) == (403, "capability_revoked")
        conn.close()
        await before.stop()

        after = _server(key)  # the same key, an empty tree: the markers are gone too
        await after.start("127.0.0.1", 0)
        conn = await _connect(after, client_kp)
        return after, conn, old_cap, old_chain

    @pytest.mark.asyncio
    async def test_an_unrevoked_token_issued_before_is_refused(self) -> None:
        after, conn, cap, chain = await self._issued_then_restarted(revoke_first=False)
        try:
            assert _pair(await _get(conn, after.peer_id, cap, chain)) == (403, "capability_denied")
            # The holder re-establishes: the token this handshake minted works.
            assert _pair(await _get(conn, after.peer_id))[0] == 404
        finally:
            conn.close()
            await after.stop()

    @pytest.mark.asyncio
    async def test_a_revoked_token_does_not_come_back(self) -> None:
        """The defect -K closes: the marker went with the tree, the signature
        still verifies, and before -K this answered 200."""
        after, conn, cap, chain = await self._issued_then_restarted(revoke_first=True)
        try:
            assert _pair(await _get(conn, after.peer_id, cap, chain)) == (403, "capability_denied")
        finally:
            conn.close()
            await after.stop()


class TestARecordIsNotRevocation:
    @pytest.mark.asyncio
    async def test_a_dropped_record_is_refused(self) -> None:
        """-K §8 row 3: a peer MAY drop a record at any time; the root is then
        refused here, and no marker is involved."""
        server = _server(Keypair.generate())
        await server.start("127.0.0.1", 0)
        try:
            conn = await _connect(server, Keypair.generate())
            try:
                server.emit_pathway.delete(
                    issuance_record_path(_hash_of(conn.capability)), EmitContext.bootstrap(),
                )
                assert _pair(await _get(conn, server.peer_id)) == (403, "capability_denied")
            finally:
                conn.close()
        finally:
            await server.stop()

    @pytest.mark.asyncio
    async def test_a_record_cannot_unrevoke(self) -> None:
        """-K §8 row 4: a marked root with its record bound stays `revoked`, and
        the record check never turns that into `denied` (go's R3)."""
        server = _server(Keypair.generate())
        await server.start("127.0.0.1", 0)
        try:
            conn = await _connect(server, Keypair.generate())
            try:
                h = _hash_of(conn.capability)
                write_revocation_marker(
                    server.emit_pathway, h,
                    emit_ctx=EmitContext.bootstrap(), revoked_at=int(time.time() * 1000),
                )
                server.emit_pathway.emit(  # re-bound, as an operator might
                    issuance_record_path(h),
                    server.content_store.get(h), EmitContext.bootstrap(),
                )
                assert holds_issuance_record(server.entity_tree, h)
                assert _pair(await _get(conn, server.peer_id)) == (403, "capability_revoked")
            finally:
                conn.close()
        finally:
            await server.stop()


class TestAFailedRecordWriteDeliversNothing:
    """-K §8 row 5: *"If the write fails, the mint fails (500 storage_error /
    507 storage_full) and nothing is delivered."*"""

    @pytest.mark.asyncio
    async def test_authenticate_whose_record_write_fails_delivers_no_token(self) -> None:
        server = _server(Keypair.generate())
        # The handler grants built with the peer are recorded already.
        recorded_at_build = set(server.entity_tree.list_prefix(ISSUED_ROOT + "/"))
        _fail_record_writes(server)
        await server.start("127.0.0.1", 0)
        try:
            with pytest.raises(ConnectError) as refused:
                await _connect(server, Keypair.generate())
            assert (refused.value.status, refused.value.code) == (500, "storage_error")
            assert set(server.entity_tree.list_prefix(ISSUED_ROOT + "/")) == recorded_at_build
        finally:
            await server.stop()

    @pytest.mark.asyncio
    async def test_request_whose_record_write_fails_delivers_no_token(self) -> None:
        peer = _server(Keypair.generate())
        _fail_record_writes(peer)
        result = await capability_handler(
            CAPABILITY_HANDLER_PATTERN, "request",
            {"data": {"grants": [g.to_dict() for g in TREE_GET]}},
            _request_ctx(peer),
        )
        assert result["status"] == 500, result
        assert result["result"]["data"]["code"] == "storage_error"
        assert not result.get("envelope_included"), "a token was delivered"

    @pytest.mark.asyncio
    async def test_request_records_the_token_it_returns(self) -> None:
        """The twin: the same request with the store working writes the record
        before it returns, which is what makes a `request` token honored."""
        peer = _server(Keypair.generate())
        result = await capability_handler(
            CAPABILITY_HANDLER_PATTERN, "request",
            {"data": {"grants": [g.to_dict() for g in TREE_GET]}},
            _request_ctx(peer),
        )
        assert result["status"] == 200, result
        assert holds_issuance_record(peer.entity_tree, result["result"]["data"]["token"])


def _request_ctx(peer) -> HandlerContext:
    caller = Keypair.generate()
    caller_identity = create_identity_entity(caller)
    wide = {"grants": [{
        "handlers": {"include": ["*"]},
        "resources": {"include": ["*"]},
        "operations": {"include": ["*"]},
    }]}
    return HandlerContext(
        local_peer_id=peer.keypair.peer_id,
        remote_peer_id=caller.peer_id,
        handler_grant=wide,
        caller_capability=wide,
        emit_pathway=peer.emit_pathway,
        keypair=peer.keypair,
        included={},
        author_identity_hash=caller_identity.compute_hash(),
        remote_identity_hash=caller_identity.compute_hash(),
    )


class TestRootTrustIsRelaxedAtOneSiteOnly:
    """The enforcement point for *"where root trust is relaxed, the record check
    goes with it"* (-K §5.5), and nowhere else. `holds_issuance_record` has no
    default, so every caller states its frame; this pins which one may state
    *relaxed*."""

    def test_only_the_presented_arm_passes_a_relaxed_record_check(self) -> None:
        import pathlib
        import re

        root = pathlib.Path(__file__).resolve().parents[2] / "packages"
        sites = []
        for path in root.rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            for m in re.finditer(r"holds_issuance_record=None", text):
                enclosing = re.findall(r"\n    def (\w+)\(|\ndef (\w+)\(", text[: m.start()])
                name = next(n for pair in reversed(enclosing) for n in pair if n)
                sites.append((path.name, name))
        # The presented arm is one kernel predicate since deliver-token DRAFT 2
        # gave it a second caller (`subscribe`'s provenance check): the outbound
        # gate and `subscribe` both reach the relaxed check through it.
        assert sites == [("provenance.py", "minted_for")], sites
