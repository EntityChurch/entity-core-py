"""G-09b-6: a handler acting on its own behalf is judged by its grant.

go (``e20493eb``, ``HandlerContext.CheckActPath``): *"A handler's own-behalf
`configure` and `revoke` were refused 403 by the path check before the
handler's grant was read, so configure's own-behalf bound was unreachable."*
rust found the twin at IDENTITY ``configure`` and at ``keep``. Core §6.2
*Mints at a caller's request*: *"A handler that mints on its own behalf is
not the peer's own act: its mint is bounded by and minted under its own
grant, the authority its access runs under (§6.8)"*; §5.2's three-valued
authority, row (b): *"an in-process sub-dispatch. The authority is the
executing handler's grant"*.

**py is already correct at every site, by construction**, and these rows pin
it. go carries the act's authority in a field of its own
(``SubDispatchGrant``) beside a zero ``CallerCapability``, so a check that
read only the caller found nothing. py's dispatcher hands the child the
capability the dispatch ran under as ``caller_capability`` — since core
``-C`` Amendment 6 row 64, always, and never the propagated initiator
(``Peer._dispatch_local_execute``: ``child_caller_capability``;
``test_c_am6_rows_63_64_a_sub_dispatch_runs_under_its_own_authority.py``), so
each handler-side check — capability
``revoke``'s marker and ``configure``'s policy path, IDENTITY ``configure``'s
bound, ``keep``'s reach — reads the handler's grant. **Mutation-checked
2026-12-09:** handing the child ``{}`` instead of that capability (go's
shape before ``e20493eb``) turns every admitting ``direct`` row red — six
rows — while the refusing rows stay green, as a fail-closed defect would.

Two own-behalf roads, both through the peer's real dispatcher:

- ``direct`` — an in-process sub-dispatch under the grant, propagating
  nothing (the B-466 rows' ``_sub_dispatch``);
- ``propagated`` — ``ctx.execute_with_capability(...,
  propagated_caller_capability=ctx.handler_grant)`` from a handler running as
  the peer's own act, the shape ``network.py`` uses for its lifecycle
  subscriptions.

And the fail-closed control: an in-process context with no capability that
is not marked the peer's own act has no authority at either path check.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import DispatchOrigin, HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_handlers.capability import CAPABILITY_HANDLER_PATTERN, capability_handler

ROADS = ["direct", "propagated"]

READ = {
    "handlers": {"include": ["system/tree"]},
    "resources": {"include": ["app/*"]},
    "operations": {"include": ["get"]},
}


def _entry(handler: str, op: str, resource: str) -> dict[str, Any]:
    return {
        "handlers": {"include": [handler]},
        "resources": {"include": [resource]},
        "operations": {"include": [op]},
    }


@pytest.fixture
def peer():
    return PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()


def _grant(peer, *entries: dict[str, Any]) -> dict[str, Any]:
    """A handler grant: this peer's, to itself, live for an hour."""
    me = create_identity_entity(peer.keypair)
    peer.content_store.put(me)
    now = int(time.time() * 1000)
    return {
        "grants": list(entries),
        "granter": me.compute_hash(),
        "grantee": me.compute_hash(),
        "created_at": now - 1000,
        "expires_at": now + 3_600_000,
    }


def _grant_hash(grant: dict[str, Any]) -> bytes:
    return Entity(type="system/capability/token", data=grant).compute_hash()


async def _own_behalf(
    peer, road: str, pattern: str, op: str, data: dict[str, Any],
    grant: dict[str, Any], resource_targets: list[str] | None = None,
) -> tuple[int, str | None]:
    uri = f"entity://{peer.peer_id}/{pattern}"
    if road == "direct":
        result = await peer._dispatch_local_execute(
            uri, op, {"data": data}, grant, None, None, resource_targets,
        )
    else:
        ctx = HandlerContext(
            local_peer_id=peer.peer_id, remote_peer_id=peer.peer_id,
            handler_grant=grant, caller_capability={},
            origin=DispatchOrigin.PEER, emit_pathway=peer.emit_pathway,
            keypair=peer.keypair,
            _execute_dispatcher=peer._make_execute_dispatcher(
                {}, None, None, seed_origin=DispatchOrigin.PEER,
            ),
        )
        result = await ctx.execute_with_capability(
            uri, op, {"data": data}, resource_targets=resource_targets,
            propagated_caller_capability=ctx.handler_grant,
        )
    return result.status, result.code


def _bound(peer, path: str) -> Entity | None:
    tree = peer.entity_tree
    h = tree.get(tree.normalize_uri(path))
    return None if h is None else peer.content_store.get(h)


# ---------------------------------------------------------------------------
# capability `revoke` — S-7's marker check
# ---------------------------------------------------------------------------


class TestCapabilityRevoke:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("road", ROADS)
    async def test_a_grant_covering_the_marker_revokes(self, peer, road):
        token = b"\x00" + b"\x32" * 32
        grant = _grant(peer, _entry(
            CAPABILITY_HANDLER_PATTERN, "revoke", "system/capability/revocations/*",
        ))
        got = await _own_behalf(peer, road, CAPABILITY_HANDLER_PATTERN, "revoke",
                                {"token": token}, grant)
        assert got[0] == 200, got
        assert _bound(peer, f"system/capability/revocations/{token.hex()}") is not None

    @pytest.mark.asyncio
    @pytest.mark.parametrize("road", ROADS)
    async def test_a_grant_not_covering_the_marker_is_refused(self, peer, road):
        token = b"\x00" + b"\x31" * 32
        grant = _grant(peer, _entry(CAPABILITY_HANDLER_PATTERN, "revoke", "app/only/*"))
        got = await _own_behalf(peer, road, CAPABILITY_HANDLER_PATTERN, "revoke",
                                {"token": token}, grant)
        assert got == (403, "capability_denied"), got
        assert _bound(peer, f"system/capability/revocations/{token.hex()}") is None


# ---------------------------------------------------------------------------
# capability `configure` — F2's policy-path check, then S-15's bound
# ---------------------------------------------------------------------------


class TestCapabilityConfigure:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("road", ROADS)
    async def test_within_its_grant_it_writes_minted_under_the_grant(self, peer, road):
        grant = _grant(peer, READ, _entry(
            CAPABILITY_HANDLER_PATTERN, "configure", "system/capability/policy/*",
        ))
        got = await _own_behalf(
            peer, road, CAPABILITY_HANDLER_PATTERN, "configure",
            {"peer_pattern": "default", "grants": [READ]}, grant,
        )
        assert got[0] == 200, got
        entry = _bound(peer, "system/capability/policy/default")
        assert entry is not None
        assert entry.data.get("minted_under") == _grant_hash(grant)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("road", ROADS)
    async def test_an_entry_beyond_its_grant_is_scope_exceeds_authority(self, peer, road):
        grant = _grant(peer, READ, _entry(
            CAPABILITY_HANDLER_PATTERN, "configure", "system/capability/policy/*",
        ))
        wide = {**READ, "resources": {"include": ["/*/*"]}}
        got = await _own_behalf(
            peer, road, CAPABILITY_HANDLER_PATTERN, "configure",
            {"peer_pattern": "default", "grants": [wide]}, grant,
        )
        assert got == (403, "scope_exceeds_authority"), got

    @pytest.mark.asyncio
    @pytest.mark.parametrize("road", ROADS)
    async def test_a_grant_not_covering_the_policy_path_is_refused(self, peer, road):
        """Covers ``configure`` (so dispatch admits it) on a path it does not
        write: the handler's own check refuses, under the grant."""
        grant = _grant(peer, READ, _entry(
            CAPABILITY_HANDLER_PATTERN, "configure", "app/elsewhere/*",
        ))
        got = await _own_behalf(
            peer, road, CAPABILITY_HANDLER_PATTERN, "configure",
            {"peer_pattern": "default", "grants": [READ]}, grant,
        )
        assert got == (403, "capability_denied"), got
        assert _bound(peer, "system/capability/policy/default") is None


# ---------------------------------------------------------------------------
# IDENTITY `configure` — §6.0a's bound on `controller_grants`
# ---------------------------------------------------------------------------


def _identity_world(peer, seed: int) -> bytes:
    """A 1-of-1 quorum with one verified, live controller under it."""
    from entity_handlers.attestation import make_attestation
    from entity_handlers.identity import (
        FUNCTION_CONTROLLER,
        KIND_IDENTITY_CERT,
        MODE_PUBLIC,
        cert_public_path,
    )
    from tests.identity_round_helpers import bind_peer, cert, quorum, signer

    q_kp, q_h = signer(seed)
    bind_peer(peer.emit_pathway, q_kp)
    q = quorum(peer.emit_pathway, [q_h], 1, salt=seed)
    ctrl_kp, ctrl_h = signer(seed + 1)
    bind_peer(peer.emit_pathway, ctrl_kp)
    probe = make_attestation(
        attesting=q, attested=ctrl_h,
        properties={"kind": KIND_IDENTITY_CERT,
                    "function": FUNCTION_CONTROLLER, "mode": MODE_PUBLIC},
    )
    cert(
        peer.emit_pathway, attesting=q, attested=ctrl_h,
        function=FUNCTION_CONTROLLER, mode=MODE_PUBLIC,
        path=cert_public_path(probe.compute_hash()), signers=[(q_kp, q_h)],
    )
    return q


class TestIdentityConfigure:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("road", ROADS)
    async def test_within_its_grant_the_record_is_minted_under_the_grant(self, peer, road):
        from entity_handlers.identity import PEER_CONFIG_PATH

        q = _identity_world(peer, 9601)
        grant = _grant(peer, READ, _entry("system/identity", "configure", "*"))
        got = await _own_behalf(
            peer, road, "system/identity", "configure",
            {"trusts_quorum": q, "controller_grants": [READ]}, grant,
        )
        assert got[0] == 200, got
        record = _bound(peer, PEER_CONFIG_PATH)
        assert record is not None
        assert record.data.get("minted_under") == _grant_hash(grant)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("road", ROADS)
    async def test_controller_grants_beyond_its_grant_are_refused(self, peer, road):
        q = _identity_world(peer, 9611)
        grant = _grant(peer, READ, _entry("system/identity", "configure", "*"))
        wide = {**READ, "resources": {"include": ["/*/*"]}}
        got = await _own_behalf(
            peer, road, "system/identity", "configure",
            {"trusts_quorum": q, "controller_grants": [wide]}, grant,
        )
        assert got == (403, "scope_exceeds_authority"), got


# ---------------------------------------------------------------------------
# signature `keep` — the reach check (X-2) under the act's authority
# ---------------------------------------------------------------------------


def _own_signature_over_held(peer) -> dict[str, Any]:
    """This peer's own signature over an entity it holds at ``app/g09b6``.

    An own-behalf sub-dispatch is authored by this peer (``author`` defaults
    to the local peer), so ``signature.signer`` is this peer's identity."""
    held = Entity(type="test/g09b6", data={"n": 1})
    peer.emit_pathway.emit("app/g09b6", held, EmitContext.bootstrap())
    ident = create_identity_entity(peer.keypair)
    peer.content_store.put(ident)
    sig = create_signature_entity(peer.keypair, held.compute_hash(), ident.compute_hash())
    return {"signature": sig.to_dict(), "identity": ident.data}


KEEP = _entry("system/signature", "keep", "app/*")


class TestKeep:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("road", ROADS)
    async def test_a_grant_that_reaches_the_target_keeps(self, peer, road):
        grant = _grant(peer, KEEP, READ)
        got = await _own_behalf(
            peer, road, "system/signature", "keep", _own_signature_over_held(peer),
            grant, resource_targets=["app/g09b6"],
        )
        assert got[0] == 200, got

    @pytest.mark.asyncio
    @pytest.mark.parametrize("road", ROADS)
    async def test_a_grant_that_cannot_read_the_target_is_refused(self, peer, road):
        grant = _grant(peer, KEEP)
        got = await _own_behalf(
            peer, road, "system/signature", "keep", _own_signature_over_held(peer),
            grant, resource_targets=["app/g09b6"],
        )
        assert got == (403, "capability_denied"), got


# ---------------------------------------------------------------------------
# No authority at all: fail closed
# ---------------------------------------------------------------------------


def _no_authority_ctx(peer, capability: Any) -> HandlerContext:
    """In process, no capability, and not marked the peer's own act."""
    return HandlerContext(
        local_peer_id=peer.peer_id, remote_peer_id=peer.peer_id,
        handler_grant=_grant(peer, _entry(CAPABILITY_HANDLER_PATTERN, "*", "*")),
        caller_capability=capability, emit_pathway=peer.emit_pathway,
        keypair=peer.keypair, handler_pattern=CAPABILITY_HANDLER_PATTERN,
    )


@pytest.mark.parametrize("capability", [None, {}], ids=["none", "empty"])
class TestNoAuthority:
    def test_revoke_is_refused(self, peer, capability):
        token = b"\x00" + b"\x33" * 32
        got = asyncio.run(capability_handler(
            CAPABILITY_HANDLER_PATTERN, "revoke", {"data": {"token": token}},
            _no_authority_ctx(peer, capability),
        ))
        assert got["status"] == 403, got
        assert got["result"]["data"]["code"] == "capability_denied"
        assert _bound(peer, f"system/capability/revocations/{token.hex()}") is None

    def test_configure_is_refused(self, peer, capability):
        got = asyncio.run(capability_handler(
            CAPABILITY_HANDLER_PATTERN, "configure",
            {"data": {"peer_pattern": "default", "grants": [READ]}},
            _no_authority_ctx(peer, capability),
        ))
        assert got["status"] == 403, got
        assert got["result"]["data"]["code"] == "capability_denied"
        assert _bound(peer, "system/capability/policy/default") is None

    @pytest.mark.asyncio
    async def test_a_sub_dispatch_presenting_nothing_is_refused_before_any_handler(
        self, peer, capability,
    ):
        result = await peer._dispatch_local_execute(
            f"entity://{peer.peer_id}/{CAPABILITY_HANDLER_PATTERN}", "revoke",
            {"data": {"token": b"\x00" + b"\x34" * 32}}, capability, None, None,
        )
        assert (result.status, result.code) == (403, "capability_denied")


# ---------------------------------------------------------------------------
# The peer's own act passes both path checks (SA-PY-154, ruled: -C Am. 6 row 63)
# ---------------------------------------------------------------------------


class TestThePeersOwnActPassesRow63:
    """Not the own-behalf row: no capability, marked ``PEER``. Core ``-C``
    Amendment 6 row 63 ruled SA-PY-154: *"A dispatch that is the peer's own act
    (§5.2) is not a null capability, and passes this check"* — at ``revoke``
    as at ``configure``. py refused it at ``revoke`` until then.

    The dispatch authority covers both operations everywhere, as the B-466
    controls' does, so a refusal here would be the handler's, not dispatch's.
    The fail-closed control (no capability, not marked ``PEER``) is
    :class:`TestNoAuthority`."""

    @pytest.mark.asyncio
    async def test_revoke_admits_it(self, peer):
        token = b"\x00" + b"\x35" * 32
        result = await peer._dispatch_local_execute(
            f"entity://{peer.peer_id}/{CAPABILITY_HANDLER_PATTERN}", "revoke",
            {"data": {"token": token}}, _peer_dispatch_authority(peer), None, None,
            propagated_caller_capability={}, origin=DispatchOrigin.PEER,
        )
        assert result.status == 200, (result.status, result.code, result.error)
        assert _bound(peer, f"system/capability/revocations/{token.hex()}") is not None

    @pytest.mark.asyncio
    async def test_configure_admits_it(self, peer):
        result = await peer._dispatch_local_execute(
            f"entity://{peer.peer_id}/{CAPABILITY_HANDLER_PATTERN}", "configure",
            {"data": {"peer_pattern": "default", "grants": [READ]}},
            _peer_dispatch_authority(peer), None, None,
            propagated_caller_capability={}, origin=DispatchOrigin.PEER,
        )
        assert result.status == 200, (result.status, result.code, result.error)


def _peer_dispatch_authority(peer) -> dict[str, Any]:
    return _grant(peer, _entry(CAPABILITY_HANDLER_PATTERN, "*", "*"),
                  {**_entry("*", "*", "/*/*")})
