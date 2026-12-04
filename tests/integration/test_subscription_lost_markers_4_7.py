"""EXTENSION-SUBSCRIPTION §4.7: every terminal delivery failure binds a `lost`
marker, and the engine is never notified of its own.

> *"When a notification delivery fails terminally — limit-exceeded suppression
> (§4.6), transport failure, or capability rejection — the subscription engine
> MUST bind a `lost` marker at
> `system/runtime/chain-errors/lost/{chain_id}/{subscription_id}/{reason}/…`."*

⛔ **Until 2026-11-24 this engine bound none.** Its one binder (the sender-side
mirror of a receiver's `rejected` marker) handed `_bind_lost_marker` a shim
`EmitContext.from_handler_grant` could not read, so it raised and the marker
was logged and lost; and limit suppression, transport failure and a refusal
without a mirror pointer never called a binder at all. deliver-token DRAFT 2
made the gap matter: its refusal rows are *"not delivered, and a `lost`
marker"*.

⛔ **And the first fix looped.** A marker is a tree write, so a `*` subscription
whose deliveries fail was notified of each marker, failed again, and bound
another. The last row pins the bound.
"""

from __future__ import annotations

import pytest

from entity_core.handlers.context import ExecuteResult
from tests.subscription_harness import (
    bind,
    build_harness,
    grant,
    mint_caller_cap,
    settle,
    subscribe,
)

REFUSED = ExecuteResult(
    status=403, code="capability_denied", error="refused",
    result={"type": "system/protocol/error", "data": {"code": "capability_denied"}},
)


def _markers(h, sub_id: str) -> list[str]:
    prefix = h.tree.normalize_uri("system/runtime/chain-errors/lost/")
    return [u for u in h.tree.list_prefix(prefix) if f"/{sub_id}/" in u]


async def _subscribed(h, pattern: str = "data/*", **kw) -> str:
    cap = mint_caller_cap(h, [grant(["/*/*"])])
    r = await subscribe(h, cap, pattern, **kw)
    assert r["status"] == 200, r
    return r["result"]["data"]["subscription_id"]


@pytest.mark.asyncio
async def test_a_refused_delivery_binds_a_marker_named_for_its_code():
    h = build_harness(answer=REFUSED)
    sub_id = await _subscribed(h)
    bind(h, "data/x")
    await settle()
    markers = _markers(h, sub_id)
    assert markers and all("/capability_denied/" in u for u in markers), markers


@pytest.mark.asyncio
async def test_a_delivered_notification_binds_none():
    """Control."""
    h = build_harness()
    sub_id = await _subscribed(h)
    bind(h, "data/x")
    await settle()
    assert h.deliveries and not _markers(h, sub_id)


@pytest.mark.asyncio
async def test_max_events_ends_the_subscription_with_its_reason():
    h = build_harness()
    sub_id = await _subscribed(h, limits={"max_events": 1})
    bind(h, "data/a")
    await settle()
    bind(h, "data/b")
    await settle()
    assert any("/max_events_reached/" in u for u in _markers(h, sub_id))


@pytest.mark.asyncio
async def test_a_rate_limited_drop_binds_its_reason():
    h = build_harness()
    sub_id = await _subscribed(h, limits={"rate_limit": 1})
    bind(h, "data/a")
    await settle()
    bind(h, "data/b")
    await settle()
    assert any("/rate_limited/" in u for u in _markers(h, sub_id))


@pytest.mark.asyncio
async def test_a_failing_deliverer_on_everything_does_not_feed_on_its_own_markers():
    """One real write, one refused delivery, one marker — and the marker write
    is not delivered, so nothing more follows."""
    h = build_harness(answer=REFUSED)
    sub_id = await _subscribed(h, pattern="*")
    bind(h, "data/one")
    for _ in range(5):
        await settle()
    assert len(_markers(h, sub_id)) == 1, _markers(h, sub_id)
    assert len(h.deliveries) == 1, [d.data.get("uri") for d in h.deliveries]
