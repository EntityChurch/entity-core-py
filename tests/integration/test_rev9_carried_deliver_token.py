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
from tests.dial import accept_any_peer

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
    conn = await Connection.connect("127.0.0.1", _PORT, subscriber, accept_identity=accept_any_peer)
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


@pytest.mark.asyncio
async def test_a_presented_capability_without_its_granter_is_refused(peer):
    """A-41 (rev 10) at the wire boundary — and **what it can measure here**.

    Revision 10 extends this module's rule (*"every consumer resolves a
    request's entities through the request's view"*) to the member that
    decides an authorization **frame**: *"a presented capability's granter
    where it decides the frame the capability is evaluated in (landed §5.2) —
    a granter that does not derive refuses the request."* §PR-8 frames a
    capability's bare `*` resource patterns on **its granter's** namespace,
    and the old code fell back to **this** peer's frame when the granter did
    not resolve, so a foreign grant covered our whole namespace.

    ⚠ **The refusal is built, and at this boundary another layer gets there
    first — so this row is NOT the frame's discriminator, and says so.** A
    presented chain is verified by checking each link's signature against its
    granter's public key, which needs the very entity being withheld: a
    foreign-granted capability whose granter reaches neither the request's
    view nor the store cannot verify **as a chain**, and never reaches the
    frame. Mutating the fallback back in leaves this row green.

    So what this row holds is the outcome — withholding the granter is
    refused, never admitted — and the predicate itself is pinned where it is
    decidable, in
    `tests/unit/test_pr8_granter_aware_canonicalization.py`, which **does**
    go red on that mutation. The frame limb stays reachable on the
    in-process sub-dispatch paths, where resolution is store-only and a
    cross-peer `dispatch_capability` rooted at another peer is ordinary
    (`EXTENSION-CONTINUATION` §4.2); that is where the refusal earns its
    keep, and it is routed as a reachability note rather than claimed here.
    """
    from entity_core.capability.grant import Grant, create_capability_token

    caller = Keypair.generate()
    foreign_granter = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", _PORT, caller, accept_identity=accept_any_peer)
    try:
        # A capability granted by a peer this one has never met, over a bare
        # peer-relative `*` — the pattern whose meaning IS the frame.
        cap, granter_identity, cap_sig = create_capability_token(
            foreign_granter,
            create_identity_entity(caller),
            [Grant.create(
                handlers=["system/tree"], resources=["*"],
                operations=["get"], peers=["*"],
            )],
            expires_in_ms=600_000,
        )

        async def _get(included: list[dict]):
            return await asyncio.wait_for(
                conn.execute(
                    uri=f"entity://{peer.keypair.peer_id}/system/tree",
                    operation="get",
                    params={
                        "type": "primitive/any",
                        "data": {"path": "system/type/system/peer"},
                    },
                    resource={"targets": ["system/type/system/peer"]},
                    capability_override=cap.to_dict(),
                    capability_chain_override=included,
                ),
                timeout=5.0,
            )

        withheld = await _get([cap_sig.to_dict()])
        assert withheld.status == 403, (
            "a presented capability whose granter reaches neither the "
            "request's view nor the store was ADMITTED — under §PR-8 its "
            "bare `*` can only have been framed at this peer, which is the "
            f"fail-open A-41 names ({withheld.status}: {withheld.result})"
        )

        # The control, and it is what makes the row above attributable: with
        # the granter carried, the request is still refused — a foreign `*`
        # means `/granter/*` and the target is ours — but by the **frame**,
        # not for want of one. If this arm ever answered 200, the frame would
        # have collapsed to local and the row above would be measuring
        # nothing.
        carried = await _get([cap_sig.to_dict(), granter_identity.to_dict()])
        assert carried.status == 403, (
            "a foreign granter's bare `*` authorized a target in THIS peer's "
            f"namespace: the frame collapsed to local ({carried.result})"
        )
    finally:
        conn.close()
        await conn.wait_closed()
