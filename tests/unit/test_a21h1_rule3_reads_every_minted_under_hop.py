"""Core §6.2 *Mints at a caller's request* rule 3 reads every ``minted_under``
hop — arch ``-21-h`` A-21h-1, keystone F371.

Keystone ``-21-f`` §1's scenario, through the real ``register``:

1. a caller holding C registers H1 (grant G1, ``minted_under`` C);
2. H1, on its own behalf, registers H2 (G2, ``minted_under`` G1);
3. H2, on its own behalf, registers H3 (G3, ``minted_under`` G2);
4. C is revoked, then each grant is read as dispatch reads it.

*"Revoking the caller's token revokes what it minted"* holds only if the read
goes on through G1's own ``minted_under`` to C. py's reader
(``record_lifetime.minted_under_is_live``) read the named link's ``parent``
chain and stopped at its root, so H2 and H3 stayed live on authority their
caller had lost. No wire row reaches an own-behalf mint, so this file is the
evidence.

**Mutation-checked 2026-12-21:** with the walk cut back to the first chain
(``return True`` where the root's ``minted_under`` is read), seven rows go
red: H2 and H3 under a revoked C, H3 under a revoked G1, the unresolvable
hop, the policy entry, the handshake's reader and the bound. The control and
H1 stay green.
"""

from __future__ import annotations

import time

import pytest

from entity_core.capability.grant import Grant
from entity_core.capability.issuance import record_issuance
from entity_core.capability.record_lifetime import policy_entry_is_live
from entity_core.capability.revocation import write_revocation_marker
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_handlers.handlers import HANDLERS_HANDLER_PATTERN, handlers_handler

_SCOPE = [Grant.create(
    handlers=["system/handler"], operations=["register"], resources=["*"],
)]


def _peer():
    return PeerBuilder().with_keypair(Keypair.generate()).build()


def _caller_root(peer) -> Entity:
    """C: a root this peer issued, granting what each level passes down."""
    identity = create_identity_entity(peer.keypair)
    peer.content_store.put(identity)
    token = Entity(type="system/capability/token", data={
        "grants": [g.to_dict() for g in _SCOPE],
        "granter": identity.compute_hash(),
        "grantee": identity.compute_hash(),
        "created_at": int(time.time() * 1000) - 1_000,
    })
    peer.content_store.put(token)
    record_issuance(peer.emit_pathway, token, EmitContext.bootstrap())
    return token


def _grant_of(peer, pattern: str) -> Entity:
    tree = peer.entity_tree
    bound = tree.get(tree.normalize_uri(f"system/capability/grants/{pattern}"))
    assert bound is not None, f"no grant bound for {pattern}"
    grant = peer.content_store.get(bytes(bound))
    assert grant is not None
    return grant


async def _register_under(peer, authority: Entity, pattern: str) -> Entity:
    """``register`` with ``authority`` as the capability the act runs under —
    the caller's token for H1, and for H2/H3 the registering handler's own
    grant, which is what py's dispatcher hands an own-behalf sub-dispatch
    (``test_g09b6_an_own_behalf_act_is_judged_by_its_grant``)."""
    identity = create_identity_entity(peer.keypair)
    ctx = HandlerContext(
        emit_pathway=peer.emit_pathway,
        local_peer_id=peer.peer_id,
        remote_peer_id=peer.peer_id,
        caller_capability=authority.data,
        handler_grant={"grants": []},
        keypair=peer.keypair,
        resource_targets=[f"system/handler/{pattern}"],
        handler_pattern=HANDLERS_HANDLER_PATTERN,
        caller_capability_hash=authority.compute_hash(),
        author_identity_hash=identity.compute_hash(),
        remote_identity_hash=identity.compute_hash(),
    )
    manifest = {
        "pattern": pattern,
        "name": pattern.replace("/", "-"),
        "operations": {"do": {"input_type": "primitive/any",
                              "output_type": "primitive/any"}},
        "internal_scope": [g.to_dict() for g in _SCOPE],
    }
    resp = await handlers_handler(
        HANDLERS_HANDLER_PATTERN, "register", {"data": {"manifest": manifest}}, ctx,
    )
    assert resp["status"] == 200, resp
    grant = _grant_of(peer, pattern)
    assert grant.data["minted_under"] == authority.compute_hash(), (
        "premise: the grant is minted under the authority register ran under"
    )
    return grant


async def _three_levels(peer):
    c = _caller_root(peer)
    g1 = await _register_under(peer, c, "app/h1")
    g2 = await _register_under(peer, g1, "app/h2")
    g3 = await _register_under(peer, g2, "app/h3")
    return c, g1, g2, g3


def _revoke(peer, token: Entity) -> None:
    write_revocation_marker(
        peer.emit_pathway, token.compute_hash(),
        emit_ctx=EmitContext.bootstrap(), revoked_at=int(time.time() * 1000),
    )


@pytest.mark.asyncio
async def test_control_every_level_dispatches_while_c_stands() -> None:
    peer = _peer()
    await _three_levels(peer)
    for pattern in ("app/h1", "app/h2", "app/h3"):
        assert peer._get_handler_grant(pattern) is not None, pattern


@pytest.mark.asyncio
@pytest.mark.parametrize("pattern", ["app/h1", "app/h2", "app/h3"])
async def test_revoking_c_ends_every_grant_built_under_it(pattern: str) -> None:
    """H1 was refused before the fix too; H2 and H3 were live."""
    peer = _peer()
    c, *_ = await _three_levels(peer)
    _revoke(peer, c)
    assert peer._get_handler_grant(pattern) is None, (
        f"{pattern} still dispatches on authority its caller lost"
    )


@pytest.mark.asyncio
async def test_revoking_a_middle_grant_ends_what_is_below_it_only() -> None:
    peer = _peer()
    _c, g1, _g2, _g3 = await _three_levels(peer)
    _revoke(peer, g1)
    # H1's own grant is read as its own dispatch reads it: through
    # `minted_under` (C), which stands. The marker on G1 itself is for a
    # reader of what G1 minted.
    assert peer._get_handler_grant("app/h1") is not None
    assert peer._get_handler_grant("app/h2") is None
    assert peer._get_handler_grant("app/h3") is None


@pytest.mark.asyncio
async def test_a_hop_that_does_not_resolve_is_refused() -> None:
    """G1 gone from the store: H3's walk reaches G2, then G2's `minted_under`
    names nothing this peer holds. Ancestry that cannot be read cannot be
    shown to be unrevoked."""
    peer = _peer()
    _c, g1, _g2, _g3 = await _three_levels(peer)
    del peer.content_store._store[g1.compute_hash()]
    assert peer._get_handler_grant("app/h3") is None


@pytest.mark.asyncio
async def test_a_policy_entry_reads_every_hop_too() -> None:
    """The same predicate behind a policy entry's liveness: an entry
    configured under G2 dies with C."""
    peer = _peer()
    c, _g1, g2, _g3 = await _three_levels(peer)
    entry = {"grants": [g.to_dict() for g in _SCOPE], "minted_under": g2.compute_hash()}
    assert policy_entry_is_live(entry, peer.entity_tree, peer.content_store) is True
    _revoke(peer, c)
    assert policy_entry_is_live(entry, peer.entity_tree, peer.content_store) is False


@pytest.mark.asyncio
async def test_a_walk_past_the_chain_bound_is_refused() -> None:
    """64 links, core §4.10 (b)'s default chain depth and the bound
    ``delegation.chain_of`` keeps for rule 4; the rule-3 walk keeps the same
    one. A grant's walk starts at its ``minted_under``: from d64 it reads
    d63 … d1 and C, 64 links, and stands.

    ``register`` will not mint a 65th level (rule 4 counts the presented
    grant too, so ``chain_of(d64)`` is 65 links), so d65 is bound by hand, as
    a corrupted or foreign store could hold it. Its walk is one past the
    bound and is refused, never read through."""
    from entity_core.capability.delegation import _MINT_CHAIN_MAX
    from entity_core.capability.grant_signing import (
        build_signed_handler_grant,
        grant_signature_path,
    )

    peer = _peer()
    authority = _caller_root(peer)
    for level in range(1, _MINT_CHAIN_MAX + 1):
        authority = await _register_under(peer, authority, f"app/d{level}")
    assert peer._get_handler_grant(f"app/d{_MINT_CHAIN_MAX}") is not None

    grant, sig, identity = build_signed_handler_grant(
        peer.keypair, [g.to_dict() for g in _SCOPE],
        minted_under=authority.compute_hash(),
    )
    emit_ctx = EmitContext.bootstrap()
    peer.content_store.put(identity)
    pattern = f"app/d{_MINT_CHAIN_MAX + 1}"
    peer.emit_pathway.emit(f"system/capability/grants/{pattern}", grant, emit_ctx)
    peer.emit_pathway.emit(grant_signature_path(grant.compute_hash()), sig, emit_ctx)
    assert peer._get_handler_grant(pattern) is None


@pytest.mark.asyncio
async def test_the_handshake_reads_every_hop_too() -> None:
    """Rust's sweep found a third reader at its handshake that did not call
    the shared predicate (rust ``-21-h`` §2). py's handshake reader,
    ``Peer._read_policy_grants_for``, reaches it through
    ``match_policy_entry``; this row pins that it does, through the method
    itself: an entry configured under G2 delivers its grants while C stands
    and nothing once C is revoked."""
    peer = _peer()
    c, _g1, g2, _g3 = await _three_levels(peer)
    entry = Entity(type="system/capability/policy-entry", data={
        "grants": [g.to_dict() for g in _SCOPE], "minted_under": g2.compute_hash(),
    })
    peer.emit_pathway.emit("system/capability/policy/default", entry, EmitContext.bootstrap())
    stranger = create_identity_entity(Keypair.generate()).compute_hash()
    assert peer._read_policy_grants_for(stranger), "control: the live entry grants"
    _revoke(peer, c)
    assert peer._read_policy_grants_for(stranger) == []
