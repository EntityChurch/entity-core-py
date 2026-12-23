"""A delivery into a local inbox is checked like any other (deliver-token DRAFT 2).

`PROPOSAL-THE-PUBLISHER-CHECKS-THAT-THE-INBOX-S-PEER-MINTED-THE-DELIVER-TOKEN-AND-THE-INBOX-DECIDES-WHAT-IT-COVERS`
§2.4 and Amendment 1, driven over a socket the way the cohort's check set drives
them: the subscriber connects, receives this peer's connection grant, and
leafs it back to this peer as the deliver token.

⛔ **What this peer did until DRAFT 2.** `subscribe` read the token's own scopes,
in this peer's frame, and every notification was then dispatched under a
full-access grant of this peer's, **with the operation the subscriber chose**
(SA-PY-142). So the token was never presented anywhere: a token that names the
subscriber's own inbox delivered into this peer's same-named one (row 1), a leaf
in its granter's frame carried its root's authority onto an inbox the root
never covered (row 3), and a `deliver_to` naming `data/…` with `put` wrote the
notification into the tree.

Each refusal row requires its control, and each binds §4.7's `lost` marker,
step = the subscription id.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import pytest

from entity_core.capability.grant import create_capability_token
from entity_core.capability.issuance import record_issuance
from entity_core.capability.revocation import write_revocation_marker
from entity_core.capability.token import Grant
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.protocol.signature_binding import keep_signature
from entity_core.storage.emit import EmitContext
from tests.dial import accept_any_peer

_PORT = 19373
PATTERN = "app/d2/*"


@pytest.fixture
async def peer():
    p = (
        PeerBuilder()
        .with_keypair(Keypair.generate())
        .with_all_handlers()
        .debug_mode(True)
        .build()
    )
    await p.start("127.0.0.1", _PORT)
    try:
        yield p
    finally:
        await p.stop()


@pytest.fixture
async def subscriber(peer):
    kp = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", _PORT, kp, accept_identity=accept_any_peer)
    try:
        yield kp, conn
    finally:
        conn.close()


def _leaf(
    granter: Keypair, grantee_identity: Entity, parent: dict[str, Any],
    *, resources: list[str], handlers: list[str] | None = None,
) -> tuple[Entity, Entity]:
    """``granter`` re-attenuates ``parent`` to ``grantee``: one inbox grant."""
    now = int(time.time() * 1000)
    data: dict[str, Any] = {
        "grants": [Grant.create(
            handlers=handlers or ["system/inbox"], resources=resources,
            operations=["receive"], peers=["*"],
        ).to_dict()],
        "granter": create_identity_entity(granter).compute_hash(),
        "grantee": grantee_identity.compute_hash(),
        "parent": parent["content_hash"],
        "created_at": now,
    }
    parent_expiry = (parent.get("data") or {}).get("expires_at")
    if parent_expiry is not None:
        data["expires_at"] = parent_expiry
    token = Entity(type="system/capability/token", data=data)
    sig = create_signature_entity(
        granter, token.compute_hash(), create_identity_entity(granter).compute_hash(),
    )
    return token, sig


async def _subscribe(
    peer, conn: Connection, kp: Keypair, token: Entity, chain: list[dict[str, Any]],
    deliver_to: dict[str, str],
) -> tuple[int, str, str]:
    resp = await asyncio.wait_for(
        conn.execute(
            uri=f"entity://{peer.peer_id}/system/subscription",
            operation="subscribe",
            params={
                "type": "system/subscription/request",
                "data": {
                    "events": ["created", "updated"],
                    "deliver_to": deliver_to,
                    "deliver_token": token.compute_hash(),
                },
            },
            resource={"targets": [PATTERN]},
            included=[
                token.to_dict(include_hash=True),
                create_identity_entity(kp).to_dict(include_hash=True),
                *chain,
            ],
        ),
        timeout=5.0,
    )
    data = (resp.result or {}).get("data") or {} if isinstance(resp.result, dict) else {}
    return int(resp.status), str(data.get("code", "")), str(data.get("subscription_id", ""))


def _write(peer, leaf: str) -> None:
    entity = Entity(type="test/d2", data={"at": leaf, "t": time.time_ns()})
    peer.emit_pathway.emit(
        peer.emit_pathway.entity_tree.normalize_uri(f"app/d2/{leaf}"),
        entity, EmitContext.protocol(author=peer.peer_id),
    )


def _under(peer, prefix: str) -> list[str]:
    tree = peer.emit_pathway.entity_tree
    return [
        u for u in tree.list_prefix(tree.normalize_uri(prefix))
        if tree.get(u) is not None
    ]


def _lost(peer, sub_id: str) -> list[str]:
    return [
        u for u in _under(peer, "system/runtime/chain-errors/lost/")
        if f"/{sub_id}/" in u
    ]


async def _eventually(probe, timeout: float = 3.0) -> Any:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        got = probe()
        if got:
            return got
        await asyncio.sleep(0.02)
    return probe()


def _conn_grant(conn: Connection) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """The connection grant: a root this peer issued the subscriber, recorded."""
    assert conn.capability is not None
    return conn.capability, list(conn.capability_chain or [])


async def _control(peer, kp, conn, inbox: str) -> str:
    """Amendment 1 row 2: rooted at this peer, the inbox named in its frame."""
    root, root_chain = _conn_grant(conn)
    token, sig = _leaf(
        kp, create_identity_entity(peer.keypair), root,
        resources=[f"/{peer.peer_id}/{inbox}"],
    )
    status, code, sub_id = await _subscribe(
        peer, conn, kp, token, [root, *root_chain, sig.to_dict(include_hash=True)],
        {"uri": inbox, "operation": "receive"},
    )
    assert (status, code) == (200, ""), (status, code)
    return sub_id


@pytest.mark.asyncio
async def test_a_token_rooted_at_the_inbox_peer_in_its_frame_delivers(peer, subscriber):
    """Amendment 1 row 2, the control every refusal row below leans on."""
    kp, conn = subscriber
    await _control(peer, kp, conn, "system/inbox/d2-control")
    _write(peer, "control")
    assert await _eventually(lambda: _under(peer, "system/inbox/d2-control/")), (
        "the correct token did not deliver: the local arrival check refuses "
        "what it must admit"
    )


@pytest.mark.asyncio
async def test_a_subscribers_own_bare_resource_does_not_reach_this_peers_inbox(
    peer, subscriber,
):
    """Amendment 1 row 1: a bare `system/inbox/x` in a token the SUBSCRIBER
    granted names the subscriber's own inbox (core §5.5a). Provenance holds —
    it is a leaf of this peer's root — so the refusal is on arrival."""
    kp, conn = subscriber
    await _control(peer, kp, conn, "system/inbox/d2-r1-control")
    root, root_chain = _conn_grant(conn)
    token, sig = _leaf(
        kp, create_identity_entity(peer.keypair), root,
        resources=["system/inbox/d2-r1"],
    )
    status, code, sub_id = await _subscribe(
        peer, conn, kp, token, [root, *root_chain, sig.to_dict(include_hash=True)],
        {"uri": "system/inbox/d2-r1", "operation": "receive"},
    )
    assert (status, code) == (200, ""), (status, code)
    _write(peer, "r1")
    assert await _eventually(lambda: _under(peer, "system/inbox/d2-r1-control/"))
    assert await _eventually(lambda: _lost(peer, sub_id)), "no §4.7 lost marker"
    assert not _under(peer, "system/inbox/d2-r1/"), (
        "delivered: the token was not presented on local arrival"
    )


@pytest.mark.asyncio
async def test_a_leaf_in_its_granters_frame_does_not_carry_the_root_elsewhere(
    peer, subscriber,
):
    """Amendment 1 row 3: this peer grants S `receive` on `/S/system/inbox/*`;
    S's leaf names bare `system/inbox/*`, the same set in S's frame, and S
    names this peer's own `system/inbox/y`."""
    kp, conn = subscriber
    await _control(peer, kp, conn, "system/inbox/d2-r3-control")
    root, root_identity, root_sig = create_capability_token(
        peer.keypair, create_identity_entity(kp),
        [Grant.create(
            handlers=["system/inbox"], resources=[f"/{kp.peer_id}/system/inbox/*"],
            operations=["receive"], peers=["*"],
        )],
        expires_in_ms=600_000,
    )
    record_issuance(peer.emit_pathway, root)
    assert keep_signature(
        root_sig, dict(root_identity.data), peer.emit_pathway.entity_tree,
        peer.emit_pathway.content_store, is_held=peer.emit_pathway.is_held,
    ).ok
    token, sig = _leaf(
        kp, create_identity_entity(peer.keypair), root.to_dict(include_hash=True),
        resources=["system/inbox/*"],
    )
    status, code, sub_id = await _subscribe(
        peer, conn, kp, token,
        [root.to_dict(include_hash=True), root_identity.to_dict(include_hash=True),
         root_sig.to_dict(include_hash=True), sig.to_dict(include_hash=True)],
        {"uri": "system/inbox/d2-r3", "operation": "receive"},
    )
    assert (status, code) == (200, ""), (status, code)
    _write(peer, "r3")
    assert await _eventually(lambda: _under(peer, "system/inbox/d2-r3-control/"))
    assert await _eventually(lambda: _lost(peer, sub_id)), "no §4.7 lost marker"
    assert not _under(peer, "system/inbox/d2-r3/")


@pytest.mark.asyncio
async def test_a_deliver_to_naming_another_handler_and_operation_is_refused(
    peer, subscriber,
):
    """The operation half (arch `-24-a` §4): a token for `receive` on an inbox,
    and a `deliver_to` naming `data/…` with `put`. Under the full-access grant
    the notification was written into the tree."""
    kp, conn = subscriber
    await _control(peer, kp, conn, "system/inbox/d2-op-control")
    root, root_chain = _conn_grant(conn)
    token, sig = _leaf(
        kp, create_identity_entity(peer.keypair), root,
        resources=[f"/{peer.peer_id}/system/inbox/d2-op"],
    )
    status, code, sub_id = await _subscribe(
        peer, conn, kp, token, [root, *root_chain, sig.to_dict(include_hash=True)],
        {"uri": "data/d2-planted", "operation": "put"},
    )
    assert (status, code) == (200, ""), (status, code)
    _write(peer, "op")
    assert await _eventually(lambda: _under(peer, "system/inbox/d2-op-control/"))
    assert await _eventually(lambda: _lost(peer, sub_id)), "no §4.7 lost marker"
    tree = peer.emit_pathway.entity_tree
    assert tree.get(tree.normalize_uri("data/d2-planted")) is None, (
        "a subscriber's deliver_to wrote into this peer's tree"
    )


@pytest.mark.asyncio
async def test_a_deliver_token_revoked_after_subscribe_stops_delivery(peer, subscriber):
    """The token's lifetime is judged at each arrival, so revoking the DELIVER
    TOKEN after subscribe — not the subscriber's own capability, which §13.1's
    liveness check would catch first — refuses the next delivery on arrival,
    `capability_revoked` its lost reason."""
    kp, conn = subscriber
    root, root_chain = _conn_grant(conn)
    token, sig = _leaf(
        kp, create_identity_entity(peer.keypair), root,
        resources=[f"/{peer.peer_id}/system/inbox/d2-rev"],
    )
    status, code, sub_id = await _subscribe(
        peer, conn, kp, token, [root, *root_chain, sig.to_dict(include_hash=True)],
        {"uri": "system/inbox/d2-rev", "operation": "receive"},
    )
    assert (status, code) == (200, ""), (status, code)
    _write(peer, "rev-1")
    assert await _eventually(lambda: _under(peer, "system/inbox/d2-rev/"))
    delivered = len(_under(peer, "system/inbox/d2-rev/"))

    write_revocation_marker(
        peer.emit_pathway, token.compute_hash(),
        emit_ctx=EmitContext.bootstrap(), revoked_at=int(time.time() * 1000),
    )
    _write(peer, "rev-2")
    lost = await _eventually(lambda: _lost(peer, sub_id))
    assert lost and any("/capability_revoked/" in u for u in lost), lost
    assert len(_under(peer, "system/inbox/d2-rev/")) == delivered


@pytest.mark.asyncio
async def test_a_subscriber_capability_revoked_ends_the_subscription_with_a_marker(
    peer, subscriber,
):
    """§13.1's liveness end is a capability rejection, so §4.7 binds its marker
    too (A-67 §14.1; go binds the same)."""
    kp, conn = subscriber
    sub_id = await _control(peer, kp, conn, "system/inbox/d2-live")
    root, _ = _conn_grant(conn)
    write_revocation_marker(
        peer.emit_pathway, bytes(root["content_hash"]),
        emit_ctx=EmitContext.bootstrap(), revoked_at=int(time.time() * 1000),
    )
    _write(peer, "live")
    lost = await _eventually(lambda: _lost(peer, sub_id))
    assert lost and any("/capability_revoked/" in u for u in lost), lost
    assert not _under(peer, "system/inbox/d2-live/")


@pytest.mark.asyncio
async def test_a_self_rooted_token_naming_this_peers_inbox_is_refused_at_subscribe(
    peer, subscriber,
):
    """DRAFT 2 §2.4's attack, at subscribe: provenance, `403
    deliver_token_insufficient`, before SB1."""
    kp, conn = subscriber
    token, granter_identity, sig = create_capability_token(
        kp, create_identity_entity(peer.keypair),
        [Grant.create(
            handlers=["system/inbox"],
            resources=[f"/{peer.peer_id}/system/inbox/d2-victim"],
            operations=["receive"], peers=["*"],
        )],
        expires_in_ms=600_000,
    )
    status, code, _ = await _subscribe(
        peer, conn, kp, token,
        [granter_identity.to_dict(include_hash=True), sig.to_dict(include_hash=True)],
        {"uri": "system/inbox/d2-victim", "operation": "receive"},
    )
    assert (status, code) == (403, "deliver_token_insufficient"), (status, code)


@pytest.mark.asyncio
async def test_an_async_result_into_a_local_inbox_is_checked_on_arrival(
    peer, subscriber,
):
    """INBOX §4.3 as DRAFT 2 amends it: a request's `deliver_to` naming a local
    inbox, under a token rooted at the CALLER over this peer's inbox by an
    absolute path. As bare `data` it was judged on its own scopes, and the
    result was written there."""
    kp, conn = subscriber
    token, granter_identity, sig = create_capability_token(
        kp, create_identity_entity(peer.keypair),
        [Grant.create(
            handlers=["system/inbox"],
            resources=[f"/{peer.peer_id}/system/inbox/d2-async"],
            operations=["receive"], peers=["*"],
        )],
        expires_in_ms=600_000,
    )
    await asyncio.wait_for(
        conn.execute(
            uri=f"entity://{peer.peer_id}/system/tree",
            operation="get",
            params={"type": "primitive/any", "data": {}},
            resource={"targets": ["app/d2/anything"]},
            deliver_to={
                "uri": f"entity://{peer.peer_id}/system/inbox/d2-async",
                "operation": "receive",
            },
            deliver_token_entity=token.to_dict(include_hash=True),
            deliver_token_chain=[
                granter_identity.to_dict(include_hash=True),
                sig.to_dict(include_hash=True),
            ],
        ),
        timeout=5.0,
    )
    await asyncio.sleep(0.3)
    assert not _under(peer, "system/inbox/d2-async/"), (
        "an async result was written into a local inbox under a token this "
        "peer never rooted"
    )
