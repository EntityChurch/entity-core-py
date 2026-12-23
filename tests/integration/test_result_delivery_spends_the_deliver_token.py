"""A result delivery under `deliver_to` spends the recipient's `deliver_token`,
not the servicing handler's grant (A-25q-2; CONTINUATION §3.6a, INBOX §2.3).

arch `ROUTING-2026-11-25-q-entity-core-go-A-RESULT-DELIVERY-IS-THE-ANSWER-TO-A-REQUEST-AND-SPENDS-NO-HANDLER-GRANT-…`,
relayed by go `-25-za` §3: *"A result delivery under `deliver_to` is authorized
at the recipient by the `deliver_token` the recipient minted. Do not consult the
servicing handler's grant for it."* The PD-2 gate stays on every origination.

⛔ **What this peer did.** go measured `convergence.bisync_a_to_b` with py as A
(go `-25-z` §2): B's continuation dispatches `system/tree:extract` at py with
`deliver_to` B's inbox and a B-minted token; py serviced it and then refused its
own delivery, *"Outbound sub-dispatch refused: the executing handler's grant does
not authorize receive on system/inbox/… in peer B's namespace (§1.4 PD-2, §5.2
Dimension 4)"*. The file never reached B.

The pair: B (the recipient) mints the token; the requester is a connection under
B's key. The control is the same request with a token B did NOT mint, which B
refuses on arrival, so a peer that delivers without any check cannot pass both.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import pytest

from entity_core.capability.grant import create_capability_token
from entity_core.capability.issuance import record_issuance
from entity_core.capability.token import Grant
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from tests.dial import accept_any_peer

#: Free on this host and in `tests/` when written (`ss -ltnp`, grep).
A_PORT = 19641
B_PORT = 19642

INBOX = "system/inbox/a25q2"


def _under(peer, prefix: str) -> list[str]:
    tree = peer.emit_pathway.entity_tree
    return [
        u for u in tree.list_prefix(tree.normalize_uri(prefix))
        if tree.get(u) is not None
    ]


async def _eventually(probe, timeout: float = 3.0) -> Any:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        got = probe()
        if got:
            return got
        await asyncio.sleep(0.02)
    return probe()


@pytest.fixture
async def pair():
    """A services; B receives. B hands A nothing on connect, so the only
    authority A can deliver under is the token B minted."""
    a_kp, b_kp = Keypair.generate(), Keypair.generate()
    peer_a = PeerBuilder().with_keypair(a_kp).with_all_handlers().debug_mode(True).build()
    peer_b = (
        PeerBuilder()
        .with_keypair(b_kp)
        .with_all_handlers()
        .with_grant_resolver(lambda _peer_id, _hash: [])
        .build()
    )
    await peer_a.start("127.0.0.1", A_PORT)
    await peer_b.start("127.0.0.1", B_PORT)
    peer_a.register_remote(
        b_kp.peer_id, f"127.0.0.1:{B_PORT}", public_key=b_kp.public_key_bytes(),
    )
    peer_a.emit_pathway.emit(
        peer_a.emit_pathway.entity_tree.normalize_uri("app/q2/file"),
        Entity(type="test/q2", data={"v": 1}),
        EmitContext.protocol(author=peer_a.peer_id),
    )
    conn = await Connection.connect("127.0.0.1", A_PORT, b_kp, accept_identity=accept_any_peer)
    try:
        yield peer_a, peer_b, b_kp, conn
    finally:
        conn.close()
        await peer_a.stop()
        await peer_b.stop()


def _token(minter: Keypair, grantee: Keypair, b_peer_id: str):
    """A §3.6a result token: one handler, one path, one operation, grantee
    the servicing peer, **no `peers` field** — go's shape."""
    return create_capability_token(
        minter, create_identity_entity(grantee),
        [Grant.create(
            handlers=["system/inbox"],
            resources=[f"/{b_peer_id}/{INBOX}"],
            operations=["receive"],
        )],
        expires_in_ms=600_000,
    )


async def _request_with_delivery(peer_a, b_peer_id, conn, token, granter_identity, sig):
    return await asyncio.wait_for(
        conn.execute(
            uri=f"entity://{peer_a.peer_id}/system/tree",
            operation="get",
            params={"type": "primitive/any", "data": {}},
            resource={"targets": ["app/q2/file"]},
            deliver_to={
                "uri": f"entity://{b_peer_id}/{INBOX}",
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


@pytest.mark.asyncio
async def test_a_result_delivers_under_the_token_the_recipient_minted(pair):
    peer_a, peer_b, b_kp, conn = pair
    token, granter_identity, sig = _token(b_kp, peer_a.keypair, peer_b.peer_id)
    record_issuance(peer_b.emit_pathway, token)

    resp = await _request_with_delivery(
        peer_a, peer_b.peer_id, conn, token, granter_identity, sig,
    )
    assert resp.status == 202, resp

    landed = await _eventually(lambda: _under(peer_b, INBOX + "/"))
    assert landed, (
        "the servicing peer did not deliver its result to the inbox whose peer "
        "minted the deliver_token: a result delivery spends that token and no "
        "handler grant (CONTINUATION §3.6a, INBOX §2.3; A-25q-2)"
    )


@pytest.mark.asyncio
async def test_a_token_the_recipient_did_not_mint_delivers_nothing(pair):
    """The control: one input different — the token's minter is a stranger."""
    peer_a, peer_b, b_kp, conn = pair
    stranger = Keypair.generate()
    token, granter_identity, sig = _token(stranger, peer_a.keypair, peer_b.peer_id)

    resp = await _request_with_delivery(
        peer_a, peer_b.peer_id, conn, token, granter_identity, sig,
    )
    assert resp.status in (202, 403), resp
    await asyncio.sleep(0.5)
    assert not _under(peer_b, INBOX + "/"), (
        "a result was delivered into B's inbox under a token B never minted"
    )


@pytest.mark.asyncio
async def test_a_token_the_recipient_minted_for_another_inbox_is_refused_there(pair):
    """The sender no longer judges what the token covers (core -I): a token B
    minted for this peer passes the sender for any inbox at B. So B's arrival
    check is the one that binds coverage, and it must: B minted the token for
    a different inbox, and nothing lands in the one `deliver_to` names."""
    peer_a, peer_b, b_kp, conn = pair
    token, granter_identity, sig = create_capability_token(
        b_kp, create_identity_entity(peer_a.keypair),
        [Grant.create(
            handlers=["system/inbox"],
            resources=[f"/{peer_b.peer_id}/system/inbox/elsewhere"],
            operations=["receive"],
        )],
        expires_in_ms=600_000,
    )
    record_issuance(peer_b.emit_pathway, token)

    resp = await _request_with_delivery(
        peer_a, peer_b.peer_id, conn, token, granter_identity, sig,
    )
    assert resp.status == 202, resp
    await asyncio.sleep(0.5)
    assert not _under(peer_b, INBOX + "/"), (
        "B accepted a delivery into an inbox its token does not cover"
    )
    assert not _under(peer_b, "system/inbox/elsewhere/")
