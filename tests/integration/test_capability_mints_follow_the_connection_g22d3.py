"""§4.5a item 1 at `system/capability`: a token minted for a caller rides back on
the caller's connection, so it is authored under that connection's format.

Found answering go's G-22d-3 (`ROUTING-2026-11-22-d-entity-core-rust-entity-core-py-the-wire-surface-follows-the-active-format-all-three-seats-authored-it-under-the-home-new-freeze-at-6bd9be7f`):
`_mint_token` built the token and its signature with no format, so a SHA-384
home answered `capability:request` with a `0x01` token on a `0x00` connection.
No handler could see the connection's format at all.

- `request` mints a root: the connection's format (`ctx.active_hash_format`).
- `delegate` mints a link: its parent's format, so the chain is one (§5.5).
  A parent outside the connection's format is §4.5a item 5's case and is
  routed, not decided here.

The live row found a fourth: `create_authenticated_request` signed the
request root's hash recomputed under the HOME (``Entity.from_dict`` drops the
format), so every authenticated request a SHA-384 home sent on a SHA-256
connection carried a signature over a hash that was not its root's: `401`.
"""

from __future__ import annotations

import asyncio
import contextlib

import pytest

from entity_core.capability.grant import Grant, create_capability_token
from entity_core.crypto.identity import Keypair
from entity_core.handlers.connect import create_connect_authenticate_execute
from entity_core.handlers.context import HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.protocol.auth import create_authenticated_request, create_identity_entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import Execute
from entity_core.utils.ecf import (
    ALG_ECFV1_SHA256,
    ALG_ECFV1_SHA384,
    get_default_hash_algorithm,
    set_default_hash_algorithm,
)
from entity_handlers.capability import CAPABILITY_HANDLER_PATTERN, capability_handler
from tests.session_helpers import open_channel

_PORT = 19462
TREE_GET = [Grant.create(handlers=["system/tree"], operations=["get"], resources=["*"])]
_REQUEST = [Grant.create(handlers=["system/capability"], operations=["request"], resources=["*"])]
_WIDE = {"grants": [{
    "handlers": {"include": ["*"]},
    "resources": {"include": ["*"]},
    "operations": {"include": ["*"]},
}]}


@contextlib.contextmanager
def _home(code: int):
    prev = get_default_hash_algorithm()
    set_default_hash_algorithm(code)
    try:
        yield
    finally:
        set_default_hash_algorithm(prev)


def _peer():
    return (
        PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers()
        .with_grant_resolver(lambda _peer_id, _hash: [*TREE_GET, *_REQUEST])
        .build()
    )


def _ctx(peer, caller: Keypair, active: int | None, included=None) -> HandlerContext:
    identity = create_identity_entity(caller)
    return HandlerContext(
        local_peer_id=peer.keypair.peer_id,
        remote_peer_id=caller.peer_id,
        handler_grant=_WIDE,
        caller_capability=_WIDE,
        emit_pathway=peer.emit_pathway,
        keypair=peer.keypair,
        included=included or {},
        author_identity_hash=identity.compute_hash(),
        remote_identity_hash=identity.compute_hash(),
        active_hash_format=active,
    )


def _minted(result) -> tuple[int, int]:
    """(token format, format of the signature over it)."""
    token = result["result"]["data"]["token"]
    included = result["envelope_included"]
    sig = next(
        e for e in included.values()
        if e.get("type") == "system/signature" and e["data"]["target"] == token
    )
    return token[0], sig["content_hash"][0]


@pytest.mark.asyncio
@pytest.mark.parametrize("active,want", [
    (ALG_ECFV1_SHA256, ALG_ECFV1_SHA256),  # negotiated below the home
    (None, ALG_ECFV1_SHA384),              # local, no connection: the home
])
async def test_request_mints_under_the_callers_connection(active, want):
    with _home(ALG_ECFV1_SHA384):
        peer = _peer()
        result = await capability_handler(
            CAPABILITY_HANDLER_PATTERN, "request",
            {"data": {"grants": [g.to_dict() for g in TREE_GET]}},
            _ctx(peer, Keypair.generate(), active),
        )
        assert result["status"] == 200, result
        assert _minted(result) == (want, want)


@pytest.mark.asyncio
@pytest.mark.parametrize("parent_format", [ALG_ECFV1_SHA256, ALG_ECFV1_SHA384])
async def test_delegate_mints_under_its_parents_format(parent_format):
    """Whatever the connection's or the home's format: a chain is one."""
    with _home(ALG_ECFV1_SHA384):
        # `delegate` is same-peer-only (501 for a remote caller), so the
        # caller is the peer itself: its token never rides a connection.
        peer = _peer()
        caller = peer.keypair
        parent, granter, sig = create_capability_token(
            peer.keypair, create_identity_entity(caller), TREE_GET, 60_000,
            algorithm=parent_format,
        )
        included = {e.compute_hash(): e.to_dict() for e in (parent, granter, sig)}
        other = ALG_ECFV1_SHA384 if parent_format == ALG_ECFV1_SHA256 else ALG_ECFV1_SHA256
        result = await capability_handler(
            CAPABILITY_HANDLER_PATTERN, "delegate",
            {"data": {
                "parent": parent.compute_hash(),
                "grants": [g.to_dict() for g in TREE_GET],
            }},
            _ctx(peer, caller, other, included),
        )
        assert result["status"] == 200, result
        assert _minted(result) == (parent_format, parent_format)


@pytest.mark.asyncio
@pytest.mark.parametrize("home", [ALG_ECFV1_SHA256, ALG_ECFV1_SHA384])
async def test_the_peer_hands_the_handler_its_connections_format(home):
    """The wiring: over a real socket, a SHA-384 home, a SHA-256-only
    session — the token `capability:request` answers is at `0x00`."""
    with _home(home):
        peer = _peer()
        await peer.start("127.0.0.1", _PORT)
        try:
            kp = Keypair.generate()
            session = await open_channel("127.0.0.1", _PORT)
            try:
                auth, included = create_connect_authenticate_execute(
                    kp, session.binding, hash_formats=["ecfv1-sha256"],
                )
                await session.send(Envelope(root=auth.to_entity(), included=included))
                established = await asyncio.wait_for(session.recv(), timeout=5.0)
                token_hash = established.root["data"]["result"]["data"]["token"]
                cap = established.find_included(token_hash)
                chain = [
                    e for e in established.included
                    if e is not cap and e.get("type") in ("system/signature", "system/peer")
                ]
                execute = Execute.create(
                    uri="system/capability", operation="request",
                    params={"grants": [g.to_dict() for g in TREE_GET]},
                )
                req = create_authenticated_request(
                    kp, execute, cap, chain,
                    algorithm=ALG_ECFV1_SHA256, audience=peer.keypair.peer_id,
                )
                await session.send(req.to_envelope())
                resp = await asyncio.wait_for(session.recv(), timeout=5.0)
                body = resp.root["data"]
                assert int(body["status"]) == 200, body
                token = body["result"]["data"]["token"]
                minted = resp.find_included(token)
                assert minted is not None
                assert token[0] == ALG_ECFV1_SHA256
                assert resp.find_signature_for_target(token)["content_hash"][0] == ALG_ECFV1_SHA256
            finally:
                await session.aclose()
        finally:
            await peer.stop()
