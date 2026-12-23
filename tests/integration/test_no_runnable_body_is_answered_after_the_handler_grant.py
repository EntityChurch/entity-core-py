"""`501` for a handler with no runnable body comes AFTER the handler-grant
validation — arch ``-08-r`` §3's py row, relayed by go ``-08-j`` G-08j-7.

Core §6.1 *No runnable body*: *"answers 501 `unsupported_operation` (§3.3),
after `check_permission` and the handler-grant validation (§6.5) — so a handler
with neither a body nor a valid grant answers `403 permission_denied`"*; §5.2's
order puts *"the handler's grant (`403 permission_denied`, §6.8 item 1) →
operation-existence (`501 unsupported_operation`, a handler with no runnable
body included)"*; §6.8 item 5 refuses a grant whose ``minted_under`` is revoked.

**Confirmed at py:** ``Peer._resolve_for_dispatch`` answered ``501`` for the
``_no_runnable_body`` sentinel inside resolution — before the resource
dimension of ``check_permission`` and before ``_authorize_handler_grant`` — at
both dispatch sites (the wire's and ``_dispatch_local_execute``).

Built with ``with_capability_handler()`` only, so nothing is bound at ``*`` and
a body-less manifest resolves to no body at all (see
``test_registered_handler_with_no_body.py``).
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import pytest

from entity_core.capability.grant import Grant, create_capability_token
from entity_core.capability.grant_signing import build_signed_handler_grant, grant_signature_path
from entity_core.capability.issuance import record_issuance
from entity_core.capability.revocation import write_revocation_marker
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from tests.dial import accept_any_peer

PATTERN = "app/bodyless"

WIDE = {"grants": [{
    "handlers": {"include": ["*"]},
    "operations": {"include": ["*"]},
    "resources": {"include": ["/*/*"]},
}]}


def _peer():
    return PeerBuilder().with_keypair(Keypair.generate()).with_capability_handler().build()


def _bind_bodyless(peer, **declared: Any) -> None:
    """A `system/handler` with no `expression_path` and no compiled binding in
    this process: no runnable body."""
    tree = peer.entity_tree
    handler = Entity(type="system/handler", data={
        "interface": f"system/handler/{PATTERN}", **declared,
    })
    peer.content_store.put(handler)
    tree.set(tree.normalize_uri(PATTERN), handler.compute_hash())


def _bind_grant(peer, *, minted_under: bytes) -> None:
    grant, sig, identity = build_signed_handler_grant(peer.keypair, [], minted_under=minted_under)
    ep = peer.emit_pathway
    ep.content_store.put(identity)
    ep.emit(f"system/capability/grants/{PATTERN}", grant, EmitContext.bootstrap())
    ep.emit(grant_signature_path(grant.compute_hash()), sig, EmitContext.bootstrap())


def _registrant_token(peer) -> bytes:
    """The capability a `register` at a caller's request would have been
    minted under: a root this peer issued and recorded."""
    me = create_identity_entity(peer.keypair)
    peer.content_store.put(me)
    token, _sig, _identity = create_capability_token(
        peer.keypair, me, [Grant.create(handlers=["*"], operations=["*"], resources=["*"])],
    )
    record_issuance(peer.emit_pathway, token)
    peer.content_store.put(token)
    return token.compute_hash()


def _revoke(peer, h: bytes) -> None:
    write_revocation_marker(
        peer.emit_pathway, h, emit_ctx=EmitContext.bootstrap(),
        revoked_at=int(time.time() * 1000),
    )


async def _dispatch(peer):
    return await peer._dispatch_local_execute(PATTERN, "ping", {"data": {}}, WIDE, None, None)


def _status_code(result) -> tuple[int, str | None]:
    return result.status, result.code


@pytest.mark.asyncio
async def test_control_no_body_and_a_valid_grant_is_501() -> None:
    peer = _peer()
    _bind_bodyless(peer)
    _bind_grant(peer, minted_under=_registrant_token(peer))

    assert _status_code(await _dispatch(peer)) == (501, "unsupported_operation")


@pytest.mark.asyncio
async def test_no_body_and_a_revoked_minted_under_is_403_permission_denied() -> None:
    """The row arch read: revoking the registrant's token revokes what it
    minted (S-15 rule 3), and that refusal precedes operation-existence.

    Red before the fix: ``501 unsupported_operation``."""
    peer = _peer()
    _bind_bodyless(peer)
    token = _registrant_token(peer)
    _bind_grant(peer, minted_under=token)
    _revoke(peer, token)

    assert _status_code(await _dispatch(peer)) == (403, "permission_denied")


@pytest.mark.asyncio
async def test_no_body_and_a_declared_grant_scope_with_no_grant_is_403() -> None:
    """§6.8 item 1's grant-scope condition: a compiled handler that declares a
    scope and has no grant is refused — *"the refusal is what reports a broken
    install"* — whatever its body. Red before the fix: ``501``."""
    peer = _peer()
    _bind_bodyless(peer, internal_scope=[{
        "handlers": {"include": ["system/tree"]},
        "operations": {"include": ["get"]},
        "resources": {"include": ["app/*"]},
    }])

    assert _status_code(await _dispatch(peer)) == (403, "permission_denied")


@pytest.mark.asyncio
async def test_control_no_body_no_grant_and_no_declared_scope_is_501() -> None:
    """*"except one with no `expression_path`, whose `requested_scope` and
    `internal_scope` are each absent or empty, and no grant at all, whose
    absent grant admits nothing (§6.8) and which answers `501`"*."""
    peer = _peer()
    _bind_bodyless(peer)

    assert _status_code(await _dispatch(peer)) == (501, "unsupported_operation")


# ---------------------------------------------------------------------------
# The wire's dispatch site — a second copy of the same order
# ---------------------------------------------------------------------------

_PORT = 19475


@pytest.mark.asyncio
async def test_on_the_wire_no_body_and_a_revoked_minted_under_is_403() -> None:
    """The wire's ``handle_execute`` resolved through the same
    ``_resolve_for_dispatch`` and answered its ``501`` there. Red before the
    fix: ``501``."""
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_capability_handler().debug_mode(True).build()
    )
    _bind_bodyless(peer)
    token = _registrant_token(peer)
    _bind_grant(peer, minted_under=token)
    _revoke(peer, token)
    await peer.start("127.0.0.1", _PORT)
    try:
        conn = await Connection.connect("127.0.0.1", _PORT, Keypair.generate(), accept_identity=accept_any_peer)
        try:
            resp = await asyncio.wait_for(conn.execute(
                uri=f"entity://{peer.peer_id}/{PATTERN}", operation="ping",
                params={"type": "primitive/any", "data": {}},
            ), timeout=5.0)
        finally:
            conn.close()
            await conn.wait_closed()
    finally:
        await peer.stop()

    code = (resp.result.get("data") or {}).get("code") if isinstance(resp.result, dict) else None
    assert (resp.status, code) == (403, "permission_denied"), resp.result
