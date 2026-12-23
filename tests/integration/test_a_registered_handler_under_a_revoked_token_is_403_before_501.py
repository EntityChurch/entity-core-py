"""A handler registered under a token that is then revoked: ``403
permission_denied``, before any ``501`` (conformance finding 7).

The conformance rows: ``CORE-MINTED-UNDER-REVOKED-REGISTER-1`` arm (n) and
``CORE-EXISTENCE-LEVEL2-1`` arm (pd). A token Tr covering ``system/handler:
register`` on ``system/handler/local/*``; ``register`` at
``system/handler/local/cnf-{n}`` under Tr with the minimal manifest (a name
and one operation ``noop``, no body); Tr revoked; then ``noop`` at
``local/cnf-{n}``, without (n) and with (pd) a ``resource``.

Core §6.8 *Dispatch-time grant validation*, item 5: *"A grant carrying
`minted_under` is checked as §6.2 Mints at a caller's request rule 3 says: the
capability it names is valid and unrevoked"*, and *"A grant that is present
and fails any check is refused 403 `permission_denied`"*. §6.1: a handler with
no runnable body *"answers 501 `unsupported_operation` (§3.3), after
`check_permission` and the handler-grant validation (§6.5)"*. §6.7 makes the
pd answer ``403`` too: the caller's capability covers the resolved handler.

Every row registers through the peer's real ``system/handler:register`` on a
peer with every standard handler, as the validator's peer is built.
"""

from __future__ import annotations

import asyncio
import secrets
import time
from typing import Any

import pytest

from entity_core.capability.grant import Grant, create_capability_token
from entity_core.capability.issuance import record_issuance
from entity_core.capability.revocation import write_revocation_marker
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_identity_entity
from entity_core.storage.emit import EmitContext
from tests.dial import accept_any_peer

WIDE = {"grants": [{
    "handlers": {"include": ["*"]},
    "operations": {"include": ["*"]},
    "resources": {"include": ["*", "/*/*"]},
}]}


def _peer():
    return PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()


def _token(peer) -> dict[str, Any]:
    """Tr: a root this peer minted and recorded, covering ``register`` on
    ``system/handler/local/*`` (the row's T)."""
    me = create_identity_entity(peer.keypair)
    peer.content_store.put(me)
    token, sig, _identity = create_capability_token(
        peer.keypair, me, [Grant.create(
            handlers=["system/handler"], operations=["register"],
            resources=["system/handler/local/*"],
        )],
    )
    record_issuance(peer.emit_pathway, token)
    peer.content_store.put(token)
    peer.content_store.put(sig)
    return token.to_dict(include_hash=True)


async def _register(peer, token: dict[str, Any], name: str):
    return await peer._dispatch_local_execute(
        f"entity://{peer.peer_id}/system/handler", "register",
        {"data": {"manifest": {"name": f"cnf-{name}", "operations": {"noop": {}}}}},
        token["data"], None, None, [f"system/handler/local/cnf-{name}"],
    )


def _revoke(peer, h: bytes) -> None:
    write_revocation_marker(
        peer.emit_pathway, h, emit_ctx=EmitContext.bootstrap(),
        revoked_at=int(time.time() * 1000),
    )


async def _noop(peer, name: str, targets: list[str] | None = None):
    result = await peer._dispatch_local_execute(
        f"entity://{peer.peer_id}/local/cnf-{name}", "noop", {"data": {}}, WIDE,
        None, None, targets,
    )
    return result.status, result.code


async def _registered(peer) -> tuple[str, str, dict[str, Any]]:
    """n1 under Tr, n2 under Tr2; Tr revoked."""
    tr, tr2 = _token(peer), _token(peer)
    n1, n2 = secrets.token_hex(4), secrets.token_hex(4)
    for n, t in ((n1, tr), (n2, tr2)):
        r = await _register(peer, t, n)
        assert r.status == 200, r
    # The antecedent: both answer alike, and not 403.
    a1, a2 = await _noop(peer, n1), await _noop(peer, n2)
    assert a1 == a2 and a1[0] != 403, (a1, a2)
    _revoke(peer, tr["content_hash"])
    return n1, n2, tr


ARMS = [
    pytest.param(None, id="n"),
    pytest.param("cnf/x/p", id="pd-bound-path"),
    pytest.param("cnf/x/a", id="pd-unbound-path"),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("target", ARMS)
async def test_noop_at_a_handler_registered_under_a_revoked_token_is_permission_denied(target):
    peer = _peer()
    n1, _n2, _tr = await _registered(peer)
    got = await _noop(peer, n1, [target] if target else None)
    assert got == (403, "permission_denied"), (
        f"{got}: the handler's grant names a revoked minted_under, and §6.1 "
        "reports a missing body only after the handler-grant validation"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("target", ARMS)
async def test_control_the_handler_registered_under_a_live_token_answers_as_before(target):
    peer = _peer()
    _n1, n2, _tr = await _registered(peer)
    got = await _noop(peer, n2, [target] if target else None)
    assert got == (501, "unsupported_operation"), got


def test_no_built_in_manifest_loses_its_wildcard_body():
    """The fall-through to a shorter-prefix handler stays for a manifest whose
    implementation IS the wildcard (``system/*`` serves several built-ins).
    It is closed only for an installed handler — a grant bound at its
    pattern, or a declared grant scope — so no built-in manifest may be both
    installed and served only by a wildcard, or it would answer ``501``."""
    peer = _peer()
    tree = peer.entity_tree
    stranded, checked = [], []
    for uri in tree.list_prefix(""):
        entity = peer.content_store.get(tree.get(uri))
        if entity is None or entity.type != "system/handler":
            continue
        prefix = f"/{peer.peer_id}/"
        if not uri.startswith(prefix):
            continue
        pattern = uri[len(prefix):]
        checked.append(pattern)
        if pattern.startswith("system/handler/") or entity.data.get("expression_path"):
            continue
        if peer.handlers.find_exact(pattern) is None and peer._handler_is_installed(pattern):
            stranded.append(pattern)
    assert checked, "no built-in manifest was found to check"
    assert stranded == [], stranded


@pytest.mark.asyncio
async def test_on_the_wire_arm_n_is_permission_denied():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers()
        .debug_mode(True).build()
    )
    n1, _n2, _tr = await _registered(peer)
    await peer.start("127.0.0.1", 0)
    port = peer._server.sockets[0].getsockname()[1]
    try:
        conn = await Connection.connect("127.0.0.1", port, Keypair.generate(), accept_identity=accept_any_peer)
        try:
            resp = await asyncio.wait_for(conn.execute(
                uri=f"entity://{peer.peer_id}/local/cnf-{n1}", operation="noop",
                params={"type": "primitive/any", "data": {}},
            ), timeout=5.0)
        finally:
            conn.close()
            await conn.wait_closed()
    finally:
        await peer.stop()
    code = (resp.result.get("data") or {}).get("code") if isinstance(resp.result, dict) else None
    assert (resp.status, code) == (403, "permission_denied"), resp.result
