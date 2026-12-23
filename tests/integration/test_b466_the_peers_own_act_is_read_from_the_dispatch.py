"""B-466: the peer's own act is a state of the dispatch, never its author.

Core §5.2: the dispatch's authority is three-valued and *"supplied
explicitly, never inferred"*. §6.2 *Mints at a caller's request*: the peer's
own acts *"are an explicit state of the dispatch, never a null capability"*.

arch ``-08-u`` §3 names the defect at every site as one shape: **an act taken
as the peer's own because its author is the local peer id.** The author says
who signed or sent a request, not under what authority it runs, and an
autonomous sub-dispatch defaults its author to the local peer — so at each
such site a sub-dispatch skipped a bound a caller would meet.

py's sites, each driven both ways go's ``-08-m`` §3 asks:

- ``registry._is_operator`` (arch's table): ``remote_peer_id ==
  local_peer_id`` let ``:revoke-request`` and ``:renew-request`` skip the
  registrant's signed proof;
- ``signature._is_the_peers_own`` (not in arch's table; go's
  ``signature_handler.go`` shape): ``author == local identity`` chose
  ``keep``'s own road, which reads no resource and checks no reach.

Each has (a) an autonomous sub-dispatch — a capability, the author defaulted
to the local peer — (b) a request over a socket authored by this peer's own
identity presenting a capability (the F17 shape), and a control: the peer's
own act, no capability and ``origin=PEER``, still takes the unbounded road.
"""

from __future__ import annotations

import time
import unicodedata
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import DispatchOrigin, HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from tests.dial import accept_any_peer

BLANKET = {"grants": [{
    "handlers": {"include": ["*"]},
    "resources": {"include": ["*", "/*/*"]},
    "operations": {"include": ["*"]},
}]}


@pytest.fixture
def peer():
    return PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()


async def _sub_dispatch(peer, path: str, op: str, data: dict[str, Any], **kw: Any):
    """An in-process dispatch: the calling handler's grant as its authority,
    no propagated author — so the author defaults to this peer."""
    result = await peer._dispatch_local_execute(
        f"entity://{peer.peer_id}/{path}", op, {"data": data},
        kw.pop("caller_capability", BLANKET), None, None, **kw,
    )
    return result.status, result.code


async def _as_own_identity(peer, path: str, op: str, data: dict[str, Any]):
    """The F17 shape on the wire: this peer's own key, a session capability."""
    await peer.start("127.0.0.1", 0)
    port = peer._server.sockets[0].getsockname()[1]
    conn = await Connection.connect("127.0.0.1", port, peer.keypair, accept_identity=accept_any_peer)
    try:
        resp = await conn.execute(f"entity://{peer.peer_id}/{path}", op, data)
    finally:
        conn.close()
        await conn.wait_closed()
        await peer.stop()
    body = resp.result.get("data", {}) if isinstance(resp.result, dict) else {}
    return int(resp.status), body.get("code")


# ---------------------------------------------------------------------------
# registry: `:revoke-request` / `:renew-request`
# ---------------------------------------------------------------------------


async def _registered(peer) -> tuple[Keypair, bytes]:
    """A binding issued to a registrant, through `register-request` with its
    layer-1 proof — the road a registrant takes."""
    pol = Entity(type="system/registry/issuer-policy", data={
        "mode": "open", "allowlist": None, "name_constraints": None,
        "default_ttl": 3_600_000, "max_ttl": 86_400_000,
    })
    peer.emit_pathway.emit("system/registry/issuer-policy", pol, EmitContext.bootstrap())
    reg = Keypair.generate()
    data = {
        "name": unicodedata.normalize("NFC", "b466.example"),
        "target_peer_id": reg.peer_id, "transports": [], "requested_ttl": None,
        "nonce": b"\x11" * 16, "issued_at": int(time.time() * 1000),
    }
    ctx = HandlerContext(
        local_peer_id=peer.peer_id, remote_peer_id=reg.peer_id,
        handler_grant=BLANKET, caller_capability=BLANKET,
        emit_pathway=peer.emit_pathway, handler_pattern="system/registry",
        keypair=peer.keypair, included=_proof(peer, reg, "system/registry/register-request", data),
    )
    h = peer.handlers.find_handler("system/registry")
    r = await h("system/registry", "register-request", {"data": data}, ctx)
    assert r["status"] == 200, r
    return reg, r["result"]["data"]["binding_hash"]


def _proof(peer, kp: Keypair, req_type: str, data: dict[str, Any]) -> dict:
    rh = Entity(type=req_type, data=data).compute_hash()
    identity = create_identity_entity(kp)
    peer.content_store.put(identity)
    sig = create_signature_entity(kp, rh, identity.compute_hash())
    return {identity.compute_hash(): identity.to_dict(), sig.compute_hash(): sig.to_dict()}


def _revoke(bh: bytes) -> dict[str, Any]:
    return {"binding_hash": bh, "reason": "b466"}


def _renew(bh: bytes) -> dict[str, Any]:
    return {"binding_hash": bh, "ttl": 60_000, "nonce": b"\x22" * 16,
            "issued_at": int(time.time() * 1000)}


REGISTRY_OPS = [
    pytest.param("revoke-request", _revoke, id="revoke"),
    pytest.param("renew-request", _renew, id="renew"),
]


class TestRegistry:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("op,body", REGISTRY_OPS)
    async def test_a_sub_dispatch_meets_the_registrants_proof(self, peer, op, body):
        _reg, bh = await _registered(peer)
        got = await _sub_dispatch(peer, "system/registry", op, body(bh))
        assert got == (401, "signature_invalid"), (
            f"an in-process {op} with no proof answered {got}: its author "
            "defaulted to this peer and that was read as the operator (B-466)"
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize("op,body", REGISTRY_OPS)
    async def test_a_request_authored_by_this_peer_meets_the_proof(self, peer, op, body):
        _reg, bh = await _registered(peer)
        got = await _as_own_identity(peer, "system/registry", op, body(bh))
        assert got == (401, "signature_invalid"), got

    @pytest.mark.asyncio
    @pytest.mark.parametrize("op,body", REGISTRY_OPS)
    async def test_control_the_peers_own_act_needs_no_proof(self, peer, op, body):
        _reg, bh = await _registered(peer)
        got = await _sub_dispatch(
            peer, "system/registry", op, body(bh),
            propagated_caller_capability={}, origin=DispatchOrigin.PEER,
        )
        assert got[0] == 200, got

    @pytest.mark.asyncio
    @pytest.mark.parametrize("op,body", REGISTRY_OPS)
    async def test_control_the_registrants_proof_still_admits(self, peer, op, body):
        reg, bh = await _registered(peer)
        data = body(bh)
        req_type = f"system/registry/{op}"
        result = await peer._dispatch_local_execute(
            f"entity://{peer.peer_id}/system/registry", op, {"data": data},
            BLANKET, None, None, included=_proof(peer, reg, req_type, data),
        )
        assert result.status == 200, (result.status, result.code, result.error)


# ---------------------------------------------------------------------------
# signature: `keep`'s own road
# ---------------------------------------------------------------------------


def _keep_body(peer) -> dict[str, Any]:
    """A genuine signature by a stranger over an entity this peer holds."""
    held = Entity(type="test/b466", data={"n": 1})
    peer.emit_pathway.emit("app/b466/held", held, EmitContext.bootstrap())
    stranger = Keypair.generate()
    ident = create_identity_entity(stranger)
    sig = create_signature_entity(stranger, held.compute_hash(), ident.compute_hash())
    return {"signature": sig.to_dict(), "identity": ident.data}


class TestKeep:
    @pytest.mark.asyncio
    async def test_a_sub_dispatch_takes_the_callers_road(self, peer):
        """The caller's road refuses first on the missing resource: §6.2
        *"the effective targets of `resource` are exactly one concrete path
        P"*. The own road reads no resource and stored the signature."""
        got = await _sub_dispatch(peer, "system/signature", "keep", _keep_body(peer))
        assert got == (400, "path_required"), got

    @pytest.mark.asyncio
    async def test_a_request_authored_by_this_peer_takes_the_callers_road(self, peer):
        got = await _as_own_identity(peer, "system/signature", "keep", _keep_body(peer))
        assert got == (400, "path_required"), got

    @pytest.mark.asyncio
    async def test_control_the_peers_own_keep_stores(self, peer):
        got = await _sub_dispatch(
            peer, "system/signature", "keep", _keep_body(peer),
            propagated_caller_capability={}, origin=DispatchOrigin.PEER,
        )
        assert got[0] == 200, got
