"""A `deliver_to` whose `deliver_token` arrives **only in `included`** (rev 9).

⛔ **This dispatch branch had no row, and revision 9 broke it in one line.**

Until revision 9, ingestion wrote every entity any caller carried into the
content store, so the dispatcher's `deliver_token` check —
`content_store.get(deliver_token)` — found it. Revision 9 persists nothing that
is merely carried (S-10), so the read returns `None` and every `subscribe` with
a `deliver_to` answers **`400 deliver_token not found`**.

The cohort gate found it as **28 failing `subscriptions` rows and 6 `liveness`
rows** — of which exactly **one** is a finding (`subscribe_returns_200`) and the
other 33 are *"blocked: depends on"*. A 5,448-green local suite was green
through all of it, because every subscription row we own either builds a
`HandlerContext` directly or omits `deliver_to`, and neither reaches the branch.

**So this file exists to drive the branch over a socket**, which is the only
way the question means anything: the token has to arrive on a wire, in
`included`, from a caller whose entities this peer does not store.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.capability.grant import mint_deliver_token
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_identity_entity

_PORT = 19371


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


@pytest.mark.asyncio
async def test_a_carried_deliver_token_resolves_through_the_requests_view(peer):
    """S-10 rev 8: *"every consumer resolves through the request's view."*

    The subscriber mints its own `deliver_token` — a capability over **its
    own** inbox, granted to the engine — and carries it. Nothing on this peer
    has ever seen it, which is the whole point: it is the caller's statement
    about the caller's inbox, and under revision 9 carrying it persists
    nothing.

    The row asserts the dispatcher **resolves** it. It deliberately does not
    assert the subscription succeeds end to end: what broke was resolution,
    and a row that also needed delivery to work would fail for reasons that
    have nothing to do with the view.
    """
    subscriber = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", _PORT, subscriber)
    try:
        engine_identity = create_identity_entity(peer.keypair)
        inbox_uri = "system/inbox/rev9"  # bare path, as go's harness sends

        token, granter_identity, token_sig = mint_deliver_token(
            subscriber,
            engine_identity,
            inbox_uri,
            ttl_ms=10 * 60 * 1000,
        )

        resp = await asyncio.wait_for(
            conn.execute(
                uri=f"entity://{peer.keypair.peer_id}/system/subscription",
                operation="subscribe",
                # ⭐ **`deliver_to` and `deliver_token` go in the PARAMS**,
                # which is where `EXTENSION-SUBSCRIPTION` §2.1 puts them and
                # where go's harness sends them — so the resolution that has
                # to work is the **handler's**, not the dispatcher's. Our
                # first draft of this row used the envelope-level fields and
                # passed while the handler was still broken: two branches,
                # two store reads, and only one of them is on this path.
                params={
                    "type": "system/subscription/subscribe-request",
                    "data": {
                        "pattern": "app/rev9/*",
                        "events": ["created", "updated", "deleted"],
                        "deliver_to": {
                            "uri": inbox_uri,
                            "operation": "receive",
                        },
                        "deliver_token": token.compute_hash(),
                    },
                },
                resource={"targets": ["app/rev9/*"]},
                included=[
                    token.to_dict(include_hash=True),
                    token_sig.to_dict(include_hash=True),
                    granter_identity.to_dict(include_hash=True),
                ],
            ),
            timeout=5.0,
        )

        code = ""
        if isinstance(resp.result, dict):
            code = (resp.result.get("data") or {}).get("code", "")
        message = ""
        if isinstance(resp.result, dict):
            message = (resp.result.get("data") or {}).get("message", "")

        # ⚠ **Scoped to RESOLUTION, deliberately.** What revision 9 broke is
        # whether a carried token resolves **at all**; whether its grant
        # covers the inbox URI is a §5.4 scope question with its own rows,
        # and a row asserting `200` here would fail on a fixture detail — the
        # token's patterns are peer-relative to the **subscriber** and the
        # frame they are matched in is this peer's. Pinning the two codes
        # that mean *"did not resolve"* is the whole claim, and they are the
        # two the gate reported.
        assert code not in ("missing_deliver_token", "chain_unreachable"), (
            "a carried deliver_token did not resolve: the handler read the "
            "content store alone, and under rev 9 a carried entity is "
            "persisted nowhere — 28 `subscriptions` rows and 6 `liveness` "
            f"rows go with it ({resp.status}/{code}: {message})"
        )
        assert code != "no_identity", (
            "the author identity did not reach the handler, which would make "
            "the assertion above vacuous"
        )
    finally:
        conn.close()
        await conn.wait_closed()
