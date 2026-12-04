"""-K DRAFT 2: the deltas from building DRAFT 1.

Core ``PROPOSAL-POST-0.8.3.33-K-LOSING-STATE-NEVER-WIDENS-AUTHORITY-A-ROOT-IS-HONORED-ONLY-WHILE-ITS-ISSUER-HOLDS-ITS-RECORD``
DRAFT 2 §8 and §11 (with §11.1), relayed by go
``ROUTING-2026-11-19-b-entity-core-py-entity-core-rust-entity-core-keystone-relay-k-draft-2-py-builds-the-deltas-rust-carries-them-keystone-after-py``.

Written from the contract against an injected drop, an injected store failure, or a
root signed outside any operation of the peer, never from one kernel's behaviour
(-K §8). DRAFT 1's rows stay in ``test_k_issuance_records.py``.
"""

from __future__ import annotations

import time

import pytest

from entity_core.capability.grant import Grant, create_capability_token
from entity_core.capability.issuance import (
    ISSUED_ROOT,
    holds_issuance_record,
    issuance_record_path,
    record_issuance,
    sweep_expired_issuance_records,
)
from entity_core.capability.revocation import write_revocation_marker
from entity_core.capability.standing import verify_standing_capability
from entity_core.capability.temporal import DEFAULT_SKEW_MS
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_identity_entity
from entity_core.storage.emit import EmitContext
from entity_core.storage.errors import StoreReadError
from entity_core.utils.ecf import normalize_hash

TREE_GET = [Grant.create(handlers=["system/tree"], operations=["get"], resources=["*"])]


def _server(keypair: Keypair):
    return (
        PeerBuilder().with_keypair(keypair).with_all_handlers()
        .with_grant_resolver(lambda _peer_id, _hash: TREE_GET)
        .build()
    )


def _port(peer) -> int:
    return peer._server.sockets[0].getsockname()[1]


async def _get(conn: Connection, server_peer_id: str, path: str = "app/x", cap=None, chain=None):
    return await conn.execute(
        f"/{server_peer_id}/system/tree", "get", {"data": {"path": path}},
        resource={"targets": [path]},
        capability_override=cap, capability_chain_override=chain,
    )


def _pair(response) -> tuple[int, str | None]:
    result = response.result or {}
    data = result.get("data") if isinstance(result.get("data"), dict) else result
    return int(response.status), data.get("code")


def _hash_of(cap: dict) -> bytes:
    return bytes(normalize_hash(cap["content_hash"]))


def _mark(peer, h: bytes) -> None:
    write_revocation_marker(
        peer.emit_pathway, h, emit_ctx=EmitContext.bootstrap(),
        revoked_at=int(time.time() * 1000),
    )


def _drop(peer, h: bytes) -> None:
    peer.emit_pathway.delete(issuance_record_path(h), EmitContext.bootstrap())


class TestAMarkedRootAnswersRevokedWithoutItsRecord:
    """DRAFT 2 §3.3, the pin: the record check yields to a held marker.

    go's validator row ``authz.authz_revoked_record_dropped_still_revoked``.
    Without the pin this answered ``capability_denied``: the chain step, where
    the record check sits, runs before revocation (§6.5)."""

    @pytest.mark.asyncio
    async def test_on_the_wire(self) -> None:
        server = _server(Keypair.generate())
        await server.start("127.0.0.1", 0)
        try:
            conn = await Connection.connect("127.0.0.1", _port(server), Keypair.generate())
            try:
                h = _hash_of(conn.capability)
                _mark(server, h)
                _drop(server, h)
                assert not holds_issuance_record(server.entity_tree, h)
                assert _pair(await _get(conn, server.peer_id)) == (403, "capability_revoked")
            finally:
                conn.close()
        finally:
            await server.stop()

    def test_on_the_standing_road(self) -> None:
        """`capability/standing.py` reaches the same chain step for authority a
        handler holds, and mapped every chain failure to `capability_denied`."""
        peer = _server(Keypair.generate())
        client = create_identity_entity(Keypair.generate())
        cap, granter, sig = create_capability_token(peer.keypair, client, TREE_GET)
        for e in (cap, granter, sig):
            peer.content_store.put(e)
        record_issuance(peer.emit_pathway, cap)
        view = {bytes(e.compute_hash()): e.to_dict() for e in (granter, sig, client)}

        def verdict():
            return verify_standing_capability(
                cap.to_dict(), content_store=peer.content_store,
                entity_tree=peer.entity_tree, local_peer_id=peer.peer_id, view=view,
            )

        assert verdict() is None
        h = bytes(cap.compute_hash())
        _mark(peer, h)
        _drop(peer, h)
        assert verdict()[0] == "capability_revoked"

    def test_an_unmarked_root_without_its_record_is_still_denied(self) -> None:
        """The pin's twin: it narrows `denied` to the marked case only."""
        peer = _server(Keypair.generate())
        client = create_identity_entity(Keypair.generate())
        cap, granter, sig = create_capability_token(peer.keypair, client, TREE_GET)
        view = {bytes(e.compute_hash()): e.to_dict() for e in (granter, sig, client)}
        refused = verify_standing_capability(
            cap.to_dict(), content_store=peer.content_store,
            entity_tree=peer.entity_tree, local_peer_id=peer.peer_id, view=view,
        )
        assert refused is not None and refused[0] == "capability_denied"
        assert "no issuance record" in refused[1], refused


class TestThePeerPresentsItsOwnHandlerGrant:
    """§8: the peer presenting its own handler grant to itself is admitted —
    the grant is recorded at build (DRAFT 2 deletes DRAFT 1's exclusion)."""

    def test_every_handler_grant_is_recorded_and_verifies_as_standing_authority(self) -> None:
        peer = _server(Keypair.generate())
        grants_root = peer.entity_tree.normalize_uri("system/capability/grants/")
        uris = peer.entity_tree.list_prefix(grants_root)
        assert uris, "the peer built no handler grants"
        for uri in uris:
            h = bytes(peer.entity_tree.get(uri))
            grant = peer.content_store.get(h).to_dict(include_hash=True)
            assert holds_issuance_record(peer.entity_tree, h), uri
            assert verify_standing_capability(
                grant, content_store=peer.content_store,
                entity_tree=peer.entity_tree, local_peer_id=peer.peer_id,
            ) is None, uri


class TestARootSignedOutsideAnyOperationIsRecordedByItsSigner:
    """§3.2 / §8: a root the peer's key signs with no operation of the peer
    running (an operator, an SDK, a multi-sig co-signature) is refused until the
    signing act writes its record, then admitted.

    go's validator row
    ``multisig.off_protocol_root_unrecorded_denied_then_recorded_accepted``."""

    @pytest.mark.asyncio
    async def test_refused_unrecorded_then_admitted(self) -> None:
        key, client_kp = Keypair.generate(), Keypair.generate()
        server = _server(key)
        await server.start("127.0.0.1", 0)
        try:
            conn = await Connection.connect("127.0.0.1", _port(server), client_kp)
            try:
                # The key holder signs a root directly: no peer operation ran.
                cap, granter, sig = create_capability_token(
                    key, create_identity_entity(client_kp), TREE_GET,
                )
                chain = [granter.to_dict(), sig.to_dict()]
                assert _pair(
                    await _get(conn, server.peer_id, cap=cap.to_dict(), chain=chain),
                ) == (403, "capability_denied")

                record_issuance(server.emit_pathway, cap)  # the signing act records
                assert _pair(
                    await _get(conn, server.peer_id, cap=cap.to_dict(), chain=chain),
                )[0] == 404  # admitted: the tree answers for the path
            finally:
                conn.close()
        finally:
            await server.stop()


class TestAListingWhoseReadFailsPartwayIsAStorageError:
    """DRAFT 2 §11.1: *"never a listing missing what the store could not
    read."* py's one tree backend is an in-memory dict, which cannot fail a read
    partway, so in production the row is vacuous here. This drives it against an
    injected failure, raised through `StoreReadError`, the channel a backend that
    can fail would use."""

    @pytest.mark.asyncio
    async def test_a_partial_prefix_listing_answers_500_storage_error(self) -> None:
        server = _server(Keypair.generate())
        for name in ("a", "b", "c"):
            server.emit_pathway.emit(
                f"app/{name}", create_identity_entity(Keypair.generate()),
                EmitContext.bootstrap(),
            )
        await server.start("127.0.0.1", 0)
        try:
            conn = await Connection.connect("127.0.0.1", _port(server), Keypair.generate())
            try:
                status, _ = _pair(await _get(conn, server.peer_id, path="app/"))
                assert status == 200  # the listing reads whole when the store works

                tree = server.entity_tree
                real_get = tree.get

                def get(uri):
                    if uri.endswith("/app/b"):
                        raise StoreReadError("injected: the read of app/b did not complete")
                    return real_get(uri)

                tree.get = get
                assert _pair(await _get(conn, server.peer_id, path="app/")) == (500, "storage_error")
            finally:
                conn.close()
        finally:
            await server.stop()


class TestARecordEndsAfterItsRootDoes:
    """DRAFT 2 §3.2 (py's R7): a record SHOULD drop after `expires_at + S`; a
    root with no `expires_at` keeps it."""

    def test_the_sweep_drops_only_records_past_expires_at_plus_skew(self) -> None:
        peer = _server(Keypair.generate())
        client = create_identity_entity(Keypair.generate())
        now = int(time.time() * 1000)

        def minted(expires_in_ms):
            cap, _, _ = create_capability_token(
                peer.keypair, client, TREE_GET, expires_in_ms, now_ms=now - 10 * DEFAULT_SKEW_MS,
            )
            return record_issuance(peer.emit_pathway, cap)

        ended = minted(DEFAULT_SKEW_MS)               # expired 9·S ago
        in_skew = minted(10 * DEFAULT_SKEW_MS - 1_000)  # expired 1 s ago: still within S
        live = minted(20 * DEFAULT_SKEW_MS)
        forever = minted(None)

        before = set(peer.entity_tree.list_prefix(ISSUED_ROOT + "/"))
        dropped = sweep_expired_issuance_records(
            peer.emit_pathway, now_ms=now, skew_ms=DEFAULT_SKEW_MS,
        )
        assert dropped == 1
        assert not holds_issuance_record(peer.entity_tree, ended)
        for h in (in_skew, live, forever):
            assert holds_issuance_record(peer.entity_tree, h)
        # Nothing else under `issued/` moved — the handler grants have no expiry.
        after = set(peer.entity_tree.list_prefix(ISSUED_ROOT + "/"))
        assert before - after == {
            peer.entity_tree.normalize_uri(issuance_record_path(ended)),
        }

    def test_the_peer_sweeps_at_build(self) -> None:
        """`build()` runs the sweep, so a store that kept records starts without
        the ended ones. In-memory, it finds only the handler grants and keeps them."""
        peer = _server(Keypair.generate())
        assert peer._sweep_expired_issuance_records() == 0
        assert peer.entity_tree.list_prefix(ISSUED_ROOT + "/")


class TestEveryRecordingRootTrustCallerPassesTheMarkerCheck:
    """The enforcement point for the pin. go found `capability_denied` hard-coded
    at two of its three roads, so a caller that checks the record and not the
    marker is the shape to refuse: every production `verify_capability_chain`
    call that passes a record check also passes `link_is_marked`."""

    def test_no_caller_checks_the_record_without_the_marker(self) -> None:
        import pathlib
        import re

        root = pathlib.Path(__file__).resolve().parents[2] / "packages"
        calls = 0
        missing = []
        for path in root.rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            for m in re.finditer(r"verify_capability_chain\(\n", text):
                depth, i = 1, m.end()
                while depth:
                    depth += {"(": 1, ")": -1}.get(text[i], 0)
                    i += 1
                args = text[m.end():i]
                if "holds_issuance_record=" not in args or "holds_issuance_record=None" in args:
                    continue
                calls += 1
                if "link_is_marked=" not in args:
                    missing.append(f"{path.name}:{text[:m.start()].count(chr(10)) + 1}")
        assert calls >= 2, calls  # auth.py and standing.py
        assert not missing, missing
