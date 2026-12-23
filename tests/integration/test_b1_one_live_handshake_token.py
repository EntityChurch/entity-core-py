"""Core `-F` F1: recording a fresh handshake token revokes nothing, so one
identity may hold several live tokens, and F3 names every one of them.

`PROPOSAL-POST-0.8.4-F-A-MINT-REVOKES-NOTHING-AND-A-WITHDRAWAL-REVOKES-EVERY-ROOT-ISSUED-TO-THE-IDENTITY`
DRAFT 1 withdraws `-39-B` B1 (*"it revokes, in the same step, every handshake
token it has recorded for that identity"*). An identity can hold several: a mint
revokes nothing (§4.2), and a withdrawal names every root from the issuance
records (§6.2, :meth:`Peer.issued_roots_for`).

⛔ **This file asserted the inverse**: one live token per identity, with the
record step kept a plain ``def`` so two sessions could not read one prior. With
nothing revoked at the mint there is no prior to race on, and the rows are
inverted rather than deleted.
"""

from __future__ import annotations

import ast
import asyncio
import inspect
from pathlib import Path

import pytest

from entity_core.capability.grant import Grant, create_capability_token
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.peer.peer import Peer
from entity_core.peer.session_entity import (
    SESSION_PATH_PREFIX,
    SessionWriteRefusedError,
    read_minted_capability,
    write_session,
)
from entity_core.protocol.auth import create_identity_entity
from entity_core.storage.emit import EmitResult
from entity_core.utils.ecf import normalize_hash
from tests.dial import accept_any_peer
from tests.source_index import cached_walk, source_ast

PEER_PY = Path(inspect.getfile(Peer))


def _grants(n: int) -> list[Grant]:
    return [Grant.create(handlers=["system/tree"], operations=["get"], resources=[f"app/n{n}"])]


class _FreshEveryCall:
    """A policy whose answer changes on every read, so no mint is reused."""

    def __init__(self) -> None:
        self.n = 0

    def __call__(self, _peer_id: str, _hash: bytes | None) -> list[Grant]:
        self.n += 1
        return _grants(self.n)


def _peer(resolver=None) -> Peer:
    builder = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers()
    if resolver is not None:
        builder = builder.with_grant_resolver(resolver)
    return builder.build()


def _slot(peer: Peer, identity_hash: bytes) -> bytes | None:
    cached = read_minted_capability(peer.content_store, peer.entity_tree, identity_hash)
    return None if cached is None else cached[0].compute_hash()


class TestTheRecordStepRevokesNothing:
    """The enforcement point for F1 at py: the one record step every mint site
    calls writes no marker, and no mint site writes the slot around it."""

    def test_the_record_step_writes_no_marker(self) -> None:
        tree = source_ast(PEER_PY)
        step = next(
            fn for fn in cached_walk(tree)
            if isinstance(fn, ast.FunctionDef) and fn.name == "_record_handshake_token"
        )
        called = {
            getattr(n.func, "attr", None) or getattr(n.func, "id", None)
            for n in cached_walk(step) if isinstance(n, ast.Call)
        }
        assert "write_revocation_marker" not in called, "a mint revokes nothing (-F F1)"

    def test_the_replace_revoke_is_gone(self) -> None:
        text = PEER_PY.read_text()
        assert "_revoke_replaced_handshake_token" not in text
        assert "def _replaced_handshake_token" not in text

    def test_no_mint_site_writes_the_slot_itself(self) -> None:
        """Every write of the granter's slot goes through the one step, which
        also takes back the fresh record when the write is refused."""
        tree = source_ast(PEER_PY)
        offenders: list[str] = []
        for fn in cached_walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if fn.name == "_record_handshake_token":
                continue
            for node in cached_walk(fn):
                if not isinstance(node, ast.Call):
                    continue
                name = getattr(node.func, "attr", None) or getattr(node.func, "id", None)
                if name == "write_session" and any(
                    k.arg == "minted_capability" for k in node.keywords
                ):
                    offenders.append(f"{fn.name}:{node.lineno} writes the slot directly")
        assert offenders == []


class TestInterleavedMints:
    """Two sessions read the same prior and both mint fresh. All three stay
    live, and the slot names whichever recorded last (the reuse index)."""

    @pytest.mark.parametrize("order", [(0, 1), (1, 0)])
    def test_two_mints_from_one_prior_leave_all_live(self, order) -> None:
        peer = _peer()
        remote = Keypair.generate()
        identity = create_identity_entity(remote)
        ih = identity.compute_hash()
        prior, _, _ = create_capability_token(peer.keypair, identity, _grants(0))
        peer._record_issuance(prior)
        write_session(
            peer.emit_pathway, peer.content_store, peer.entity_tree,
            remote_peer_id=remote.peer_id, remote_identity_hash=ih,
            minted_capability=(prior, []),
        )
        tokens = [create_capability_token(peer.keypair, identity, _grants(i))[0] for i in (1, 2)]
        for t in tokens:
            peer._record_issuance(t)
        for i in order:
            peer._record_handshake_token(
                ih, tokens[i], remote_peer_id=remote.peer_id, remote_public_key=None,
            )
        everything = [t.compute_hash() for t in (prior, *tokens)]
        assert not any(peer._capability_hash_is_revoked(h) for h in everything)
        assert set(peer.issued_roots_for(ih).roots) == set(everything)
        assert _slot(peer, ih) == tokens[order[-1]].compute_hash()


class TestARefusedSlotWriteDeliversNothing:
    """A mint whose slot write is refused leaves the granter as it was: the
    earlier token live, no fresh record bound, nothing delivered."""

    def _granter_with_a_live_token(self):
        from entity_core.capability.issuance import holds_issuance_record

        peer = _peer()
        remote = Keypair.generate()
        identity = create_identity_entity(remote)
        ih = identity.compute_hash()
        prior, _, _ = create_capability_token(peer.keypair, identity, _grants(1))
        peer._record_issuance(prior)
        peer._record_handshake_token(
            ih, prior, remote_peer_id=remote.peer_id, remote_public_key=None,
        )
        fresh, _, _ = create_capability_token(peer.keypair, identity, _grants(2))
        peer._record_issuance(fresh)  # as the mint sites do, before recording
        assert holds_issuance_record(peer.entity_tree, fresh.compute_hash())
        return peer, remote, ih, prior, fresh

    def _left_as_it_was(self, peer, ih, prior, fresh) -> None:
        from entity_core.capability.issuance import holds_issuance_record

        assert _slot(peer, ih) == prior.compute_hash()
        assert not peer._capability_hash_is_revoked(prior.compute_hash()), (
            "a failed mint revoked the remote's live token"
        )
        assert not holds_issuance_record(peer.entity_tree, fresh.compute_hash()), (
            "a failed mint left the undelivered token's record bound"
        )

    def test_a_refused_slot_write_leaves_the_granter_as_it_was(self, monkeypatch) -> None:
        peer, remote, ih, prior, fresh = self._granter_with_a_live_token()
        real_emit = peer.emit_pathway.emit

        def refusing(uri, entity, ctx=None):
            if str(uri).startswith(SESSION_PATH_PREFIX):
                return EmitResult(hash=None, status=503)
            return real_emit(uri, entity, ctx)

        monkeypatch.setattr(peer.emit_pathway, "emit", refusing)
        with pytest.raises(SessionWriteRefusedError):
            peer._record_handshake_token(
                ih, fresh, remote_peer_id=remote.peer_id, remote_public_key=None,
            )
        self._left_as_it_was(peer, ih, prior, fresh)

    def test_a_mint_attempts_no_revocation(self, monkeypatch) -> None:
        """Inverted: this row failed the marker write and expected the mint to
        fail. No marker is attempted now, so the mint lands and the earlier
        token stays live with its record."""
        from entity_core.capability import revocation
        from entity_core.capability.issuance import holds_issuance_record

        peer, remote, ih, prior, fresh = self._granter_with_a_live_token()

        def failing(*_a, **_k):
            raise AssertionError("a mint wrote a revocation marker")

        monkeypatch.setattr(revocation, "write_revocation_marker", failing)
        peer._record_handshake_token(
            ih, fresh, remote_peer_id=remote.peer_id, remote_public_key=None,
        )
        assert _slot(peer, ih) == fresh.compute_hash()
        assert not peer._capability_hash_is_revoked(prior.compute_hash())
        assert holds_issuance_record(peer.entity_tree, prior.compute_hash())


class TestB1aOverTheWire:
    @pytest.mark.asyncio
    async def test_concurrent_authenticates_leave_every_token_live_and_named(self) -> None:
        """Inverted B1-a: one identity, several sessions, authenticate
        concurrently at a granter that mints fresh. Every delivered token is
        honored, and F3 names each one."""
        server = _peer(_FreshEveryCall())
        await server.start("127.0.0.1", 0)
        port = server._server.sockets[0].getsockname()[1]
        client = Keypair.generate()
        conns: list[Connection] = []
        try:
            conns = list(await asyncio.gather(*(
                Connection.connect("127.0.0.1", port, client, accept_identity=accept_any_peer) for _ in range(8)
            )))
            delivered = {bytes(normalize_hash(c.capability["content_hash"])) for c in conns}
            assert len(delivered) > 1, "the policy did not force fresh mints"
            assert not any(server._capability_hash_is_revoked(h) for h in delivered)
            ih = create_identity_entity(client).compute_hash()
            assert delivered <= set(server.issued_roots_for(ih).roots)
        finally:
            for c in conns:
                c.close()
            await server.stop()
