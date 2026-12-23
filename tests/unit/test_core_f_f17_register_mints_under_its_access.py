"""Core `-F` Amendment 5, F17: a `register` mints under the authority its access
runs under, never under a null read as the peer's own act.

``PROPOSAL-POST-0.8.4-F-…`` §14.4, relayed by go ``ROUTING-2026-12-07-j`` §1
row 5. Row **F-17**, in process (§14.5).

§6.8: an autonomous sub-dispatch arrives with no caller capability, and the
executing handler's grant is the sole authority. Go keyed `register`'s own-act
branch on the author, so a handler registering on its own behalf minted
unbounded. **py conforms, and these rows hold it:** `register`'s own-act branch
is :func:`~entity_core.handlers.context.peer_own_act` (no capability **and**
origin ``PEER``, core `-C` Am. 1), and the sub-dispatch hands the child the
capability its handler-level check ran against — ``Peer._dispatch_local_execute``
sets the child's ``caller_capability`` to the propagated principal, else the
dispatch authority, which :meth:`HandlerContext.execute_with_capability`
defaults to the executing handler's own grant. So the bound and
`minted_under` come from that grant.

Driven through a real sub-dispatch (``execute_with_capability`` → the peer's
dispatcher → ``system/handler`` `register`), not a hand-built context at
`register`: the property is about what the sub-dispatch hands over.
"""

from __future__ import annotations

from typing import Any

import pytest

from entity_core.capability.grant import Grant
from entity_core.capability.grant_signing import build_signed_handler_grant, grant_signature_path
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import DispatchOrigin, HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.storage.emit import EmitContext
from entity_handlers.handlers import HANDLERS_HANDLER_PATTERN, handlers_handler

H = "app/h17"
P = "app/p17"
P_TARGET = f"system/handler/{P}"
#: H's grant: `register` at P, and nothing else.
_REGISTER_AT_P = [Grant.create(
    handlers=[HANDLERS_HANDLER_PATTERN], operations=["register"], resources=[P_TARGET],
)]
#: What H asks for at P: `system/tree` `get` on `app/*` — beyond H's grant.
_TREE_READ = [Grant.create(handlers=["system/tree"], operations=["get"], resources=["app/*"])]


def _manifest() -> dict[str, Any]:
    return {
        "pattern": P,
        "name": "p17",
        "operations": {"do": {"input_type": "primitive/any", "output_type": "primitive/any"}},
    }


def _peer_with_h(grant_entries: list[Grant] | None = _REGISTER_AT_P):
    """A peer on which H is installed with ``grant_entries`` as its grant."""
    async def _noop(path, operation, params, ctx):  # pragma: no cover
        return {"status": 200, "result": {}}

    peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().with_handler(H, _noop).build()
    grant_hash = None
    if grant_entries is not None:
        grant, sig, identity = build_signed_handler_grant(
            peer.keypair, [g.to_dict() for g in grant_entries],
        )
        peer.content_store.put(identity)
        peer._record_issuance(grant)
        ctx = EmitContext.bootstrap()
        peer.emit_pathway.emit(f"system/capability/grants/{H}", grant, ctx)
        peer.emit_pathway.emit(grant_signature_path(grant.compute_hash()), sig, ctx)
        grant_hash = grant.compute_hash()
    return peer, grant_hash


def _h_acting_on_its_own_behalf(peer, grant_hash) -> HandlerContext:
    """H's context on an autonomous road: no caller, not the peer's own act."""
    grant_data = peer._resolve_handler_grant(H)[0] if grant_hash is not None else None
    return HandlerContext(
        local_peer_id=peer.peer_id,
        remote_peer_id=peer.peer_id,
        handler_grant=grant_data,
        caller_capability=None,
        origin=DispatchOrigin.REQUEST,
        emit_pathway=peer.emit_pathway,
        keypair=peer.keypair,
        handler_pattern=H,
        handler_grant_hash=grant_hash,
        _execute_dispatcher=peer._make_execute_dispatcher(None, None, None),
    )


async def _register(ctx: HandlerContext, scope: list[Grant]):
    return await ctx.execute_with_capability(
        HANDLERS_HANDLER_PATTERN, "register",
        {"data": {"manifest": _manifest(), "requested_scope": [g.to_dict() for g in scope]}},
        resource_targets=[P_TARGET],
    )


def _installed(peer):
    bound = peer.entity_tree.get(peer.entity_tree.normalize_uri(f"system/capability/grants/{P}"))
    return peer.content_store.get(bound) if bound is not None else None


@pytest.mark.asyncio
async def test_f_17_a_handler_registering_on_its_own_behalf_is_bounded_by_its_grant() -> None:
    """**`403 scope_exceeds_authority`**, nothing installed.

    Mutation-red: read a register whose principal is the executing handler's
    grant as the peer's own act (skip the bound) and P is installed holding
    `system/tree` `get` on `app/*`.
    """
    peer, grant_hash = _peer_with_h()
    result = await _register(_h_acting_on_its_own_behalf(peer, grant_hash), _TREE_READ)
    assert (result.status, result.code) == (403, "scope_exceeds_authority"), result
    assert _installed(peer) is None, "the refusal must precede every write"


@pytest.mark.asyncio
async def test_f17_within_its_grant_it_installs_minted_under_that_grant() -> None:
    """The authority the access runs under also supplies `minted_under`
    (rule 3), so revoking H's grant ends what H installed."""
    peer, grant_hash = _peer_with_h()
    result = await _register(_h_acting_on_its_own_behalf(peer, grant_hash), _REGISTER_AT_P)
    assert result.status == 200, result
    installed = _installed(peer)
    assert installed is not None
    assert installed.data.get("minted_under") == grant_hash


@pytest.mark.asyncio
async def test_f17_no_caller_no_handler_grant_and_not_the_peers_own_act_is_denied() -> None:
    """Go's note: *"No caller, no handler grant and not the peer's own act →
    `403 capability_denied`"* — a mint at no authority."""
    peer, _ = _peer_with_h(grant_entries=None)
    result = await _register(_h_acting_on_its_own_behalf(peer, None), _TREE_READ)
    assert (result.status, result.code) == (403, "capability_denied"), result
    assert _installed(peer) is None


@pytest.mark.asyncio
async def test_f_17_control_the_peers_own_act_installs_with_no_minted_under() -> None:
    """The peer's own act — an explicit state, no capability and origin
    ``PEER`` — registers the same handler: installed, its grant carrying no
    `minted_under`."""
    peer, _ = _peer_with_h()
    own = HandlerContext(
        local_peer_id=peer.peer_id,
        remote_peer_id=peer.peer_id,
        handler_grant={"grants": []},
        caller_capability=None,
        origin=DispatchOrigin.PEER,
        emit_pathway=peer.emit_pathway,
        keypair=peer.keypair,
        handler_pattern=HANDLERS_HANDLER_PATTERN,
        resource_targets=[P_TARGET],
    )
    resp = await handlers_handler(
        HANDLERS_HANDLER_PATTERN, "register",
        {"data": {"manifest": _manifest(), "requested_scope": [g.to_dict() for g in _TREE_READ]}},
        own,
    )
    assert resp["status"] == 200, resp
    installed = _installed(peer)
    assert installed is not None
    assert "minted_under" not in installed.data or installed.data["minted_under"] is None
