"""The own-code enforcement point (core `-C` Am. 8 §14, arch `-10-c` ①, G-10c-R1).

Every write a handler's own code makes — a hook, sweep, timer or recovery —
is judged against that handler's grant, read now from
``system/capability/grants/{pattern}`` and verified as dispatch verifies it.
These rows drive :mod:`entity_core.storage.own_code` on a real built peer, so
the grants are the ones the peer minted. go's twins are
``core/handler/own_code_test.go``.
"""

from __future__ import annotations

import pytest

from entity_core.capability.grant_signing import (
    build_signed_handler_grant,
    grant_signature_path,
)
from entity_core.capability.revocation import write_revocation_marker
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import no_authority, peer_own_act
from entity_core.peer import PeerBuilder
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_core.storage.own_code import (
    OwnCodeWriteDeniedError,
    grant_path,
    own_code_context,
    own_code_pathway,
)

#: ROLE declares tree `get`/`put` on `system/role/*` and
#: `system/capability/grants/role-derived/*`, and `system/capability: revoke`
#: on `revocations/*` (ROLE R4) — a narrow grant with both arms.
ROLE = "system/role"


@pytest.fixture
def peer():
    return PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()


def _entity(n: int = 1) -> Entity:
    return Entity(type="app/note", data={"n": n})


def _bound(peer, path: str):
    tree = peer.emit_pathway.entity_tree
    return tree.get(tree.normalize_uri(path))


class TestAWriteItsGrantDoesNotCoverIsRefused:
    def test_emit_outside_the_grant_writes_nothing(self, peer) -> None:
        own = own_code_pathway(peer.emit_pathway, ROLE)
        with pytest.raises(OwnCodeWriteDeniedError) as raised:
            own.emit("app/elsewhere", _entity())
        assert (raised.value.status, raised.value.code) == (403, "permission_denied")
        assert _bound(peer, "app/elsewhere") is None

    def test_control_emit_inside_the_grant_lands(self, peer) -> None:
        own = own_code_pathway(peer.emit_pathway, ROLE)
        result = own.emit("system/role/r1", _entity())
        assert result.hash is not None
        assert _bound(peer, "system/role/r1") == result.hash

    def test_emit_hash_delete_and_the_direct_tree_are_judged_too(self, peer) -> None:
        h = peer.emit_pathway.emit("app/held", _entity(2)).hash
        own = own_code_pathway(peer.emit_pathway, ROLE)
        with pytest.raises(OwnCodeWriteDeniedError):
            own.emit_hash("app/other", h)
        with pytest.raises(OwnCodeWriteDeniedError):
            own.delete("app/held")
        with pytest.raises(OwnCodeWriteDeniedError):
            own.entity_tree.set("app/other", h)
        with pytest.raises(OwnCodeWriteDeniedError):
            own.entity_tree.remove("app/held")
        assert _bound(peer, "app/other") is None
        assert _bound(peer, "app/held") == h

    def test_reads_pass_through(self, peer) -> None:
        h = peer.emit_pathway.emit("app/held", _entity(3)).hash
        own = own_code_pathway(peer.emit_pathway, ROLE)
        assert own.entity_tree.get(own.entity_tree.normalize_uri("app/held")) == h
        assert own.content_store.get(h) is not None


class TestNoGrantOrAnUnsignedOneCoversNothing:
    def test_a_handler_with_no_grant_writes_nothing(self, peer) -> None:
        own = own_code_pathway(peer.emit_pathway, "app/never-registered")
        with pytest.raises(OwnCodeWriteDeniedError):
            own.emit("app/never-registered/x", _entity())

    def test_a_grant_planted_at_the_path_unsigned_covers_nothing(self, peer) -> None:
        pattern = "app/planted"
        planted = Entity(type="system/capability/token", data={
            "granter": b"\x00" * 33, "grantee": b"\x00" * 33,
            "grants": [{"handlers": {"include": ["*"]}, "operations": {"include": ["*"]},
                        "resources": {"include": ["/*/*"]}}],
        })
        peer.emit_pathway.emit(grant_path(pattern), planted)
        own = own_code_pathway(peer.emit_pathway, pattern)
        assert own.grant() is None
        with pytest.raises(OwnCodeWriteDeniedError):
            own.emit("app/planted/x", _entity())


class TestNeverUnbindsOrReplacesARevocationMarker:
    def _marker(self, peer, own, token: bytes) -> str:
        write_revocation_marker(own, token, emit_ctx=EmitContext(), revoked_at=1)
        return f"system/capability/revocations/{token.hex()}"

    def test_a_marker_at_an_unbound_path_is_bound_through_revoke(self, peer) -> None:
        own = own_code_pathway(peer.emit_pathway, ROLE)
        path = self._marker(peer, own, b"\x01" * 33)
        assert _bound(peer, path) is not None

    def test_a_marker_is_never_unbound_or_replaced(self, peer) -> None:
        own = own_code_pathway(peer.emit_pathway, ROLE)
        path = self._marker(peer, own, b"\x02" * 33)
        before = _bound(peer, path)
        with pytest.raises(OwnCodeWriteDeniedError):
            own.delete(path, EmitContext(operation="revoke"))
        with pytest.raises(OwnCodeWriteDeniedError):
            own.entity_tree.remove(path)
        with pytest.raises(OwnCodeWriteDeniedError):
            own.emit(path, _entity(9), EmitContext(operation="revoke"))
        assert _bound(peer, path) == before

    def test_a_revoke_grant_covers_a_marker_only_through_revoke(self, peer) -> None:
        """ROLE holds `revoke` over `revocations/*` and no tree `put` there:
        a plain bind at a marker path is administration, and refused."""
        own = own_code_pathway(peer.emit_pathway, ROLE)
        token = b"\x03" * 33
        path = f"system/capability/revocations/{token.hex()}"
        with pytest.raises(OwnCodeWriteDeniedError):
            own.emit(path, Entity(type="system/capability/revocation",
                                  data={"token": token, "revoked_at": 1}))
        assert _bound(peer, path) is None


class TestFollowsTheGrantBoundNow:
    def test_a_rebound_grant_moves_what_own_code_may_write(self, peer) -> None:
        own = own_code_pathway(peer.emit_pathway, ROLE)
        assert own.covers("system/role/a")
        narrower, signature, _ = build_signed_handler_grant(peer.keypair, [{
            "handlers": {"include": ["system/tree"]},
            "operations": {"include": ["put"]},
            "resources": {"include": ["system/role/only/*"]},
        }])
        peer.emit_pathway.emit(grant_signature_path(narrower.compute_hash()), signature)
        peer.emit_pathway.emit(grant_path(ROLE), narrower)
        assert not own.covers("system/role/a")
        assert own.covers("system/role/only/a")


class TestTheContextIsTheHandlersNeverThePeers:
    def test_own_code_context_serves_no_caller_and_is_not_the_peers_own_act(self, peer) -> None:
        ctx = own_code_context(peer.emit_pathway, ROLE, keypair=peer.keypair)
        assert not peer_own_act(ctx)
        assert no_authority(ctx)
        assert ctx.handler_pattern == ROLE
        assert ctx.handler_grant, "the grant bound now"
        with pytest.raises(OwnCodeWriteDeniedError):
            ctx.emit_pathway.emit("app/x", _entity())


class TestEachOwnCodeWriterHoldsTheGrantItsBookkeepingNeeds:
    """A grant that does not cover what a hook must write is a finding about
    the grant (arch B-515): each own-code writer's declared grant, as minted
    on a built peer, covers its own records and nothing of a caller's."""

    @pytest.mark.parametrize(("pattern", "covered", "not_covered"), [
        ("system/identity",
         ["system/identity/events/1/h/a/b", "system/capability/issued/00ab",
          "system/capability/grants/identity/peer-to-controller/00ab/00cd",
          "system/identity/granted-controller-caps/00ab/00cd",
          "/2Kforeign/system/identity/public/cert/00ab"],
         ["app/x", "system/capability/policy/00ab", "system/identity/peer-config",
          # §23.5: IDENTITY reads a quorum's statements and never removes one.
          "/2Kforeign/system/quorum/00ab/event/00cd"]),
        ("system/revision",
         ["system/revision/00ab/head", "system/revision/00ab/branches/main",
          "system/tree/tracking-config/k"],
         ["app/x", "proj/a.txt", "system/capability/issued/00ab"]),
        ("system/clock",
         ["system/clock/logical", "system/clock/vector", "system/clock/hlc"],
         ["app/x", "system/clock/config", "system/clock/logical/x"]),
        ("system/history",
         ["system/history/head/2Kpeer/app/x"],
         ["app/x", "system/history/config/all"]),
        ("system/subscription",
         ["system/runtime/chain-errors/lost/c/s/r/1", "system/subscription/s1"],
         ["app/x", "system/capability/issued/00ab"]),
        ("system/discovery",
         ["system/discovery/candidate/mdns/abc"],
         ["app/x", "system/discovery/decision/00ab"]),
        ("system/compute",
         ["system/compute/processes/abc"],
         ["app/x", "app/x/result", "system/compute/other"]),
        ("system/role",
         ["system/role/ctx/def", "system/capability/grants/role-derived/ctx/00ab/00cd"],
         ["app/x", "system/capability/issued/00ab"]),
    ])
    def test_the_minted_grant_covers_exactly_the_bookkeeping(
        self, peer, pattern, covered, not_covered,
    ) -> None:
        own = own_code_pathway(peer.emit_pathway, pattern)
        assert own.grant(), f"{pattern} has no verified grant bound"
        for path in covered:
            assert own.covers(path), path
        for path in not_covered:
            assert not own.covers(path), path
