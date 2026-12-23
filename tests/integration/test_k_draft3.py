"""-K DRAFT 3: the record is its own step, immediately after revocation.

Core ``PROPOSAL-POST-0.8.3.33-K-LOSING-STATE-NEVER-WIDENS-AUTHORITY-A-ROOT-IS-HONORED-ONLY-WHILE-ITS-ISSUER-HOLDS-ITS-RECORD``
DRAFT 3 §12 (keystone F277, F278, F279), relayed by go
``ROUTING-2026-11-19-e-entity-core-py-entity-core-rust-entity-core-keystone-relay-k-draft-3-two-deltas-a-start-waits-for-its-clock-and-the-rows-to-carry``
§1 delta 1 and §3.

The order is *chain → scope → validity → revocation → record*. DRAFT 2 checked the
record inside the chain step and needed a pin (a held marker) to keep a revoked
root's code; with the pin deleted, no earlier step's code depends on record state
the caller cannot see. DRAFT 2's marked-root rows stay in ``test_k_draft2.py`` and
still hold — now because revocation comes first.
"""

from __future__ import annotations

import time

import pytest

from entity_core.capability.grant import Grant, create_capability_token
from entity_core.capability.issuance import holds_issuance_record, record_issuance
from entity_core.capability.standing import verify_standing_capability
from entity_core.crypto.identity import Keypair
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext

from tests.integration.test_k_draft2 import (
    TREE_GET,
    _drop,
    _get,
    _hash_of,
    _mark,
    _pair,
    _port,
    _server,
)
from tests.dial import accept_any_peer


async def _put(conn: Connection, server_peer_id: str, path: str = "app/x"):
    """An operation TREE_GET does not grant, so scope refuses it."""
    return await conn.execute(
        f"/{server_peer_id}/system/tree", "put",
        {"data": {"path": path, "entity": {"type": "t/d", "data": {}}}},
        resource={"targets": [path]},
    )


def _absolute(grants: list[dict], peer_id: str) -> list[dict]:
    """The parent's grants with resources spelled at ``peer_id``: a child's
    peer-relative pattern canonicalizes in its own granter's namespace (PR-8)."""
    out = []
    for g in grants:
        g = dict(g)
        res = dict(g.get("resources") or {})
        for k in ("include", "exclude"):
            if k in res:
                res[k] = [p if p.startswith("/") else f"/{peer_id}/{p}" for p in res[k]]
        g["resources"] = res
        out.append(g)
    return out


def _child(conn: Connection, *, expires_at: int) -> tuple[dict, list[dict]]:
    """A child of the connection's root, delegated by its grantee to itself."""
    identity = create_identity_entity(conn.keypair)
    identity_hash = identity.compute_hash()
    now = int(time.time() * 1000)
    leaf = Entity(type="system/capability/token", data={
        "grants": _absolute(conn.capability["data"]["grants"], conn.remote_peer_id),
        "granter": identity_hash,
        "grantee": identity_hash,
        "created_at": now - 10_000,
        "expires_at": expires_at,
        "parent": conn.capability["content_hash"],
    })
    sig = create_signature_entity(conn.keypair, leaf.compute_hash(), identity_hash)
    chain = [conn.capability, *(conn.capability_chain or []), identity.to_dict(), sig.to_dict()]
    return leaf.to_dict(), chain


class TestTheRecordComesAfterScope:
    """go's ``authz.authz_out_of_scope_revoked_root_record_held_and_dropped``
    (F278): an out-of-scope request answers scope's code, record held or not.
    It cannot tell a pin-less chain-step check apart — scope's code and the
    record's are the same — which is why the next class exists."""

    @pytest.mark.asyncio
    async def test_out_of_scope_revoked_root_answers_scope_held_and_dropped(self) -> None:
        server = _server(Keypair.generate())
        await server.start("127.0.0.1", 0)
        try:
            conn = await Connection.connect("127.0.0.1", _port(server), Keypair.generate(), accept_identity=accept_any_peer)
            try:
                h = _hash_of(conn.capability)
                _mark(server, h)
                assert holds_issuance_record(server.entity_tree, h)
                assert _pair(await _put(conn, server.peer_id)) == (403, "capability_denied")
                _drop(server, h)
                assert _pair(await _put(conn, server.peer_id)) == (403, "capability_denied")
            finally:
                conn.close()
        finally:
            await server.stop()


class TestTheRecordComesAfterValidity:
    """go's ``authz.authz_expired_chain_root_record_dropped`` (F277): an expired
    link answers ``capability_expired`` whether or not the root's record is
    held. Driven as go drives it at a black box — an expired child of a live
    root — because an expired root can only be reached by waiting out
    ``expires_at + S``. DRAFT 2 answered ``capability_denied`` after the drop."""

    @pytest.mark.asyncio
    async def test_expired_child_of_a_dropped_root_answers_expired(self) -> None:
        server = _server(Keypair.generate())
        server.emit_pathway.emit(
            "app/x", Entity(type="t/d", data={}), EmitContext.bootstrap(),
        )
        await server.start("127.0.0.1", 0)
        try:
            conn = await Connection.connect("127.0.0.1", _port(server), Keypair.generate(), accept_identity=accept_any_peer)
            try:
                now = int(time.time() * 1000)
                live, live_chain = _child(conn, expires_at=now + 600_000)
                expired, expired_chain = _child(conn, expires_at=now - 120_000)

                # Control: the live child is admitted while the record is held.
                assert _pair(await _get(conn, server.peer_id, cap=live, chain=live_chain))[0] == 200
                assert _pair(await _get(
                    conn, server.peer_id, cap=expired, chain=expired_chain,
                )) == (403, "capability_expired")

                _drop(server, _hash_of(conn.capability))
                assert _pair(await _get(
                    conn, server.peer_id, cap=expired, chain=expired_chain,
                )) == (403, "capability_expired"), (
                    "the record was checked before validity (F277)"
                )
                # Control: with the record gone, the live child is refused.
                assert _pair(await _get(
                    conn, server.peer_id, cap=live, chain=live_chain,
                )) == (403, "capability_denied")
            finally:
                conn.close()
        finally:
            await server.stop()

    def test_on_the_standing_road(self) -> None:
        """The stored-capability local branch (`capability/standing.py`, which
        CONTINUATION install and COMPUTE reach) applies the same order."""
        peer = _server(Keypair.generate())
        client = create_identity_entity(Keypair.generate())
        cap, granter, sig = create_capability_token(
            peer.keypair, client, TREE_GET, expires_in_ms=1,
            now_ms=int(time.time() * 1000) - 600_000,
        )
        view = {bytes(e.compute_hash()): e.to_dict() for e in (granter, sig, client)}
        verdict = verify_standing_capability(
            cap.to_dict(), content_store=peer.content_store,
            entity_tree=peer.entity_tree, local_peer_id=peer.peer_id, view=view,
        )
        assert not holds_issuance_record(peer.entity_tree, bytes(cap.compute_hash()))
        assert verdict is not None and verdict[0] == "capability_expired", verdict

        record_issuance(peer.emit_pathway, cap)
        _mark(peer, bytes(cap.compute_hash()))
        live, lg, ls = create_capability_token(peer.keypair, client, TREE_GET)
        view.update({bytes(e.compute_hash()): e.to_dict() for e in (lg, ls)})
        assert verify_standing_capability(
            live.to_dict(), content_store=peer.content_store,
            entity_tree=peer.entity_tree, local_peer_id=peer.peer_id, view=view,
        )[0] == "capability_denied", "an unrecorded live root is refused"


class TestEveryRecordingCallerAppliesTheRecord:
    """The enforcement point for DRAFT 3's split. The walk only REPORTS a
    missing record (``record_missing``), so a caller that passes a record
    reader and never reads the verdict has switched the check off — fail-open,
    and green at every row that does not drop a record. DRAFT 2's gate (every
    such caller passes ``link_is_marked``) retires with the pin."""

    def test_no_caller_passes_a_record_reader_and_ignores_the_verdict(self) -> None:
        import pathlib
        import re

        root = pathlib.Path(__file__).resolve().parents[2] / "packages"
        calls = 0
        ignored = []
        for path in root.rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            for m in re.finditer(r"(\w+) = verify_capability_chain\(\n", text):
                depth, i = 1, m.end()
                while depth:
                    depth += {"(": 1, ")": -1}.get(text[i], 0)
                    i += 1
                args = text[m.end():i]
                if "holds_issuance_record=" not in args or "holds_issuance_record=None" in args:
                    continue
                calls += 1
                if f"{m.group(1)}.record_missing" not in text[i:]:
                    ignored.append(f"{path.name}:{text[:m.start()].count(chr(10)) + 1}")
        assert calls >= 2, calls  # auth.py and standing.py
        assert not ignored, ignored


class TestAPostRestartRootIsDistinct:
    """DRAFT 3 delta 2 (§3.4 `[MUST]`, keystone F280), met by the nonce
    (Amendments 2–4). py is memory-only, so the second branch binds: no root
    minted after a start equals one minted before it, and a child delegated
    under the pre-restart root is refused after it. go's in-process twin is
    ``TestKHAPostRestartRootIsDistinctAndAPreRestartChildIsRefused``."""

    @pytest.mark.asyncio
    async def test_the_reissued_root_differs_and_the_old_child_is_refused(self) -> None:
        server_kp, client_kp = Keypair.generate(), Keypair.generate()

        first = _server(server_kp)
        await first.start("127.0.0.1", 0)
        try:
            conn = await Connection.connect("127.0.0.1", _port(first), client_kp, accept_identity=accept_any_peer)
            old_root = _hash_of(conn.capability)
            child, chain = _child(conn, expires_at=int(time.time() * 1000) + 600_000)
            conn.close()
        finally:
            await first.stop()

        second = _server(server_kp)  # same key, tree lost
        second.emit_pathway.emit("app/x", Entity(type="t/d", data={}), EmitContext.bootstrap())
        await second.start("127.0.0.1", 0)
        try:
            conn = await Connection.connect("127.0.0.1", _port(second), client_kp, accept_identity=accept_any_peer)
            try:
                assert _hash_of(conn.capability) != old_root, (
                    "the post-restart root reproduced the pre-restart bytes (F280)"
                )
                assert _pair(await _get(conn, second.peer_id, cap=child, chain=chain)) == (
                    403, "capability_denied",
                ), "a child of the pre-restart root was admitted after the restart"
                assert _pair(await _get(conn, second.peer_id))[0] == 200
            finally:
                conn.close()
        finally:
            await second.stop()
