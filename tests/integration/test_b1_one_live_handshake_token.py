"""-39-B B1: recording a fresh handshake token revokes every live one recorded
for that identity, in the same step, so one identity holds one live token.

`PROPOSAL-POST-0.8.3.39-B-ONE-LIVE-HANDSHAKE-TOKEN-IS-KEYED-ON-THE-RECORD-AND-ONCE-SURVIVES-A-CLOCK-THAT-STEPS-BACK`
DRAFT 2 §1: *"When the granter records a freshly minted handshake token for a
remote identity (at `authenticate` or `renew`), it revokes (§5.1), in the same
step, every handshake token it has recorded for that identity that is unexpired
and unrevoked."* Rows B1-a (concurrent) and B1-b (sequential, which
`test_p_a_replaced_handshake_token_is_revoked.py` already holds).

⛔ **What go measured** (go `-27-f`): go left 7 live tokens from 16 concurrent
authenticates and rust 2 from 6, because two sessions read the same prior from
the slot. py passed only because its span had no ``await`` in it, and nothing
enforced that. It is now one plain ``def``, ``Peer._record_handshake_token``,
and the gate below holds it there. ``write_session`` also dropped the emit's
status, so a refused slot write delivered a token the slot did not name.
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


class TestTheRecordStepIsOneStep:
    """The enforcement point: what makes B1 hold at py is structural."""

    def test_the_record_step_is_not_a_coroutine(self) -> None:
        assert not inspect.iscoroutinefunction(Peer._record_handshake_token), (
            "an await in the record step lets two sessions read one prior (B1)"
        )

    def test_no_mint_site_writes_the_slot_itself(self) -> None:
        """Every revoke-and-write of the granter's slot goes through the one
        step. A site that calls either half directly has reopened the race."""
        tree = ast.parse(PEER_PY.read_text())
        offenders: list[str] = []
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if fn.name == "_record_handshake_token":
                continue
            for node in ast.walk(fn):
                if not isinstance(node, ast.Call):
                    continue
                name = getattr(node.func, "attr", None) or getattr(node.func, "id", None)
                if name == "_revoke_replaced_handshake_token":
                    offenders.append(f"{fn.name}:{node.lineno} revokes directly")
                if name == "write_session" and any(
                    k.arg == "minted_capability" for k in node.keywords
                ):
                    offenders.append(f"{fn.name}:{node.lineno} writes the slot directly")
        assert offenders == []


class TestInterleavedMints:
    """Two sessions read the same prior and both mint fresh. Whichever records
    second revokes the first, because the step re-reads the slot."""

    @pytest.mark.parametrize("order", [(0, 1), (1, 0)])
    def test_two_mints_from_one_prior_leave_one_live(self, order) -> None:
        peer = _peer()
        remote = Keypair.generate()
        identity = create_identity_entity(remote)
        ih = identity.compute_hash()
        prior, _, _ = create_capability_token(peer.keypair, identity, _grants(0))
        peer.content_store.put(prior)
        write_session(
            peer.emit_pathway, peer.content_store, peer.entity_tree,
            remote_peer_id=remote.peer_id, remote_identity_hash=ih,
            minted_capability=(prior, []),
        )
        # Both decided "fresh" against the same prior before either recorded.
        tokens = [create_capability_token(peer.keypair, identity, _grants(i))[0] for i in (1, 2)]
        for i in order:
            peer._record_handshake_token(
                ih, tokens[i], remote_peer_id=remote.peer_id, remote_public_key=None,
            )
        live = [t for t in [prior, *tokens] if not peer._capability_hash_is_revoked(t.compute_hash())]
        assert len(live) == 1
        assert live[0].compute_hash() == tokens[order[-1]].compute_hash()
        assert _slot(peer, ih) == live[0].compute_hash()


class TestARefusedSlotWriteDeliversNothing:
    """"In the same step" is both or neither (arch `-29-h` K-29b-2, go `-29-c`
    §2): a mint whose slot write or revocation fails leaves the granter as it
    was — the replaced token live, no fresh record bound, nothing delivered.

    ⛔ This row asserted the opposite: py revoked the replaced token FIRST and
    gave the fresh one a marker on a refused slot write, so a refused `renew`
    changed the remote's authority and left a fresh record bound.
    """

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

    def test_a_failed_revocation_leaves_the_granter_as_it_was(self, monkeypatch) -> None:
        """The revocation is the LAST write, so its failure puts the slot back."""
        from entity_core.capability import revocation

        peer, remote, ih, prior, fresh = self._granter_with_a_live_token()

        def failing(*_a, **_k):
            raise revocation.RevocationMarkerError("the marker did not land")

        monkeypatch.setattr(revocation, "write_revocation_marker", failing)
        with pytest.raises(revocation.RevocationMarkerError):
            peer._record_handshake_token(
                ih, fresh, remote_peer_id=remote.peer_id, remote_public_key=None,
            )
        self._left_as_it_was(peer, ih, prior, fresh)


class TestB1aOverTheWire:
    @pytest.mark.asyncio
    async def test_concurrent_authenticates_leave_one_live_token(self) -> None:
        """B1-a: one identity, several sessions, authenticate concurrently at a
        granter that mints fresh. At most one delivered token is honored."""
        server = _peer(_FreshEveryCall())
        await server.start("127.0.0.1", 0)
        port = server._server.sockets[0].getsockname()[1]
        client = Keypair.generate()
        conns: list[Connection] = []
        try:
            conns = list(await asyncio.gather(*(
                Connection.connect("127.0.0.1", port, client) for _ in range(8)
            )))
            delivered = {bytes(normalize_hash(c.capability["content_hash"])) for c in conns}
            assert len(delivered) > 1, "the policy did not force fresh mints"
            live = [h for h in delivered if not server._capability_hash_is_revoked(h)]
            assert len(live) == 1, f"{len(live)} live handshake tokens for one identity"
            ih = create_identity_entity(client).compute_hash()
            assert _slot(server, ih) == live[0]
        finally:
            for c in conns:
                c.close()
            await server.stop()
