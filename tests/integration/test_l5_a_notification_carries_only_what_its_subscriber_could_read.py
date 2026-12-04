"""L-5: a notification carries only what its subscriber could already read.

ext ``PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-
READ`` §13.1, the three SUBSCRIPTION rows, built as go built them (go
``ROUTING-2026-11-20-e-…`` §2, last row):

(a) **disclosure, decided at subscribe over the pattern** — a hash with
    ``get``, the ``uri`` with ``list`` or ``get``, otherwise
    ``subscription_id`` and ``event`` only; partial coverage takes the
    narrower answer, and an ``include_payload`` body rides only at
    ``hashes``. Every notification carried ``uri`` and both hashes to every
    subscriber before, whatever it could read.
(b) **the verdict is stored** — ``disclosure`` and the carried capability's
    hash on the subscription entity, the capability entity kept; a loading
    engine arms nothing without both.
(c) **liveness at each delivery** — the stored capability must still be held,
    resolve, be valid now, be unrevoked, and have its root's -K record held,
    or the subscription ends. A failed read counts as not live.

§13.3's two rows are here by name: *"A subscriber with `list` and not `get`:
a `uri` and no hash. With neither: `event` only"* and *"A subscriber whose
capability is revoked after subscribing: no further notification."*
"""

from __future__ import annotations

import time

import pytest

from entity_core.capability.checking import NEVER_MATCH
from entity_core.capability.issuance import issuance_record_path
from entity_core.capability.revocation import write_revocation_marker
from entity_core.peer.extensions import ExtensionContext
from entity_core.storage.emit import EmitContext
from entity_handlers.subscription import (
    SubscriptionEntity,
    SubscriptionExtension,
)
from tests.subscription_harness import (
    bind,
    build_harness,
    grant,
    mint_caller_cap,
    settle,
    subscribe,
    subscribe_write_context,
    with_live_verdict,
)


@pytest.fixture
def h():
    harness = build_harness()
    yield harness
    harness.extension.shutdown()


def _record(h, subscription_id: str) -> SubscriptionEntity:
    uri = h.tree.normalize_uri(f"system/subscription/{subscription_id}")
    return SubscriptionEntity.from_dict(h.store.get(h.tree.get(uri)).data)


async def _subscribed(h, grants, pattern="data/*", **kw):
    cap = mint_caller_cap(h, grants)
    r = await subscribe(h, cap, pattern, **kw)
    assert r["status"] == 200, r
    return cap, r["result"]["data"]["subscription_id"]


async def _one_update(h) -> dict:
    """Create then update ``data/x``; return the update's notification."""
    bind(h, "data/x", {"v": 1})
    bind(h, "data/x", {"v": 2})
    await settle()
    assert [d.data["event"] for d in h.deliveries] == ["created", "updated"]
    return h.deliveries[-1].data


class TestDisclosure:

    @pytest.mark.asyncio
    async def test_get_discloses_the_uri_and_both_hashes(self, h):
        _cap, sid = await _subscribed(h, [grant(["/*/*"], operations=["get", "subscribe"])])
        assert _record(h, sid).disclosure == "hashes"
        n = await _one_update(h)
        assert set(n) == {"subscription_id", "event", "uri", "hash", "previous_hash"}

    @pytest.mark.asyncio
    async def test_list_and_not_get_discloses_the_uri_and_no_hash(self, h):
        """§13.3, by name."""
        _cap, sid = await _subscribed(h, [grant(["/*/*"], operations=["list", "subscribe"])])
        assert _record(h, sid).disclosure == "paths"
        n = await _one_update(h)
        assert set(n) == {"subscription_id", "event", "uri"}, (
            f"a subscriber with `list` and not `get` was sent {sorted(n)}"
        )

    @pytest.mark.asyncio
    async def test_neither_discloses_the_event_only(self, h):
        """§13.3, by name. The leak this closes: every subscriber received
        the path and both hashes of every change under its pattern."""
        _cap, sid = await _subscribed(h, [grant(["/*/*"], operations=["subscribe"])])
        assert _record(h, sid).disclosure == "event"
        n = await _one_update(h)
        assert set(n) == {"subscription_id", "event"}, (
            f"a subscriber with neither `get` nor `list` was sent {sorted(n)}"
        )

    @pytest.mark.asyncio
    async def test_partial_coverage_takes_the_narrower_answer(self, h):
        """``get`` over ``data/*`` except ``data/secret``, ``list`` over all
        of it: not ``hashes``, because the pattern is only partly readable."""
        _cap, sid = await _subscribed(h, [
            grant(["data/*"], exclude=["data/secret"], operations=["get"]),
            grant(["/*/*"], operations=["list", "subscribe"]),
        ])
        assert _record(h, sid).disclosure == "paths"

    @pytest.mark.asyncio
    async def test_partial_coverage_of_both_is_event(self, h):
        _cap, sid = await _subscribed(h, [
            grant(["data/*"], exclude=["data/secret"], operations=["get", "list"]),
            grant(["/*/*"], operations=["subscribe"]),
        ])
        assert _record(h, sid).disclosure == "event"

    @pytest.mark.asyncio
    async def test_the_tree_serve_bound_narrows_the_verdict(self, h):
        """*Readable* is ``caller_may_get``: the presented capability AND
        ``system/tree``'s serve bound."""
        bound = {"grants": [grant(["/*/*"], operations=["list"]).to_dict()]}
        _cap, sid = await _subscribed(h, [grant(["/*/*"])], tree_bound=bound)
        assert _record(h, sid).disclosure == "paths"

    @pytest.mark.asyncio
    async def test_a_granter_that_does_not_resolve_is_event(self, h):
        _cap, sid = await _subscribed(h, [grant(["/*/*"])], granter_frame=NEVER_MATCH)
        assert _record(h, sid).disclosure == "event"

    @pytest.mark.asyncio
    async def test_a_payload_body_rides_only_at_hashes(self, h):
        """``include_payload``'s own read passes (it is framed under the
        subscription handler's bound), but ``system/tree``'s bound refuses
        ``get``: the verdict is ``paths`` and no body leaves."""
        bound = {"grants": [grant(["/*/*"], operations=["list"]).to_dict()]}
        _cap, sid = await _subscribed(
            h, [grant(["/*/*"])], include_payload=True, tree_bound=bound,
        )
        assert _record(h, sid).disclosure == "paths"
        bind(h, "data/x", {"body": "not readable here"})
        await settle()
        assert len(h.deliveries) == 1
        assert not h.deliveries[0].included
        assert "hash" not in h.deliveries[0].data

    @pytest.mark.asyncio
    async def test_control_a_payload_body_rides_at_hashes(self, h):
        _cap, sid = await _subscribed(h, [grant(["/*/*"])], include_payload=True)
        doc = bind(h, "data/x", {"body": "readable"})
        await settle()
        assert doc in (h.deliveries[0].included or {})


class TestTheStoredVerdict:

    @pytest.mark.asyncio
    async def test_subscribe_stores_the_verdict_and_the_capability(self, h):
        cap, sid = await _subscribed(h, [grant(["/*/*"])])
        sub = _record(h, sid)
        assert sub.disclosure == "hashes"
        assert sub.subscriber_capability == cap.compute_hash()
        assert h.store.get(cap.compute_hash()) is not None, (
            "the capability was only carried; subscribe must keep it"
        )

    def _load(self, h, sub: SubscriptionEntity) -> SubscriptionExtension:
        from entity_core.protocol.entity import Entity

        h.tree.set(
            h.tree.normalize_uri(f"system/subscription/{sub.subscription_id}"),
            h.store.put(Entity(type=SubscriptionEntity.TYPE, data=sub.to_dict())),
        )
        h.extension.shutdown()
        ext = SubscriptionExtension()
        ext.initialize(ExtensionContext(keypair=h.engine, emit_pathway=h.emit))
        h.extension = ext
        return ext

    def _sub(self, h, sid: str) -> SubscriptionEntity:
        return with_live_verdict(SubscriptionEntity(
            subscription_id=sid, pattern="data/*", events=["created"],
            deliver_uri="/x/system/inbox/y", deliver_operation="receive",
            subscriber_identity=b"\x00" + b"\x01" * 32,
            deliver_token=b"\x00" + b"\x02" * 32,
            created_at=int(time.time() * 1000),
        ), h.emit, h.engine)

    def test_load_arms_nothing_without_a_disclosure(self, h):
        from dataclasses import replace
        assert self._load(h, replace(self._sub(h, "a"), disclosure=None)).list_subscriptions() == []

    def test_load_arms_nothing_with_an_unknown_disclosure(self, h):
        from dataclasses import replace
        sub = replace(self._sub(h, "a"), disclosure="everything")
        assert self._load(h, sub).list_subscriptions() == []

    def test_load_arms_nothing_without_a_capability(self, h):
        from dataclasses import replace
        sub = replace(self._sub(h, "a"), subscriber_capability=None)
        assert self._load(h, sub).list_subscriptions() == []

    def test_control_load_arms_a_record_with_both(self, h):
        assert self._load(h, self._sub(h, "a")).get_subscription("a") is not None

    def test_the_live_hook_arms_nothing_without_both(self, h):
        from dataclasses import replace

        from entity_core.protocol.entity import Entity

        sub = replace(self._sub(h, "a"), subscriber_capability=None)
        h.emit.emit(
            h.tree.normalize_uri("system/subscription/a"),
            Entity(type=SubscriptionEntity.TYPE, data=sub.to_dict()),
            subscribe_write_context(h.peer),
        )
        assert h.extension.get_subscription("a") is None


class TestLivenessAtEachDelivery:

    async def _first_then(self, h, sid: str, make_not_live) -> None:
        bind(h, "data/x", {"v": 1})
        await settle()
        assert len(h.deliveries) == 1, "control: delivered while live"
        make_not_live()
        bind(h, "data/x", {"v": 2})
        await settle()
        assert len(h.deliveries) == 1, "delivered after the capability stopped being live"
        assert h.extension.get_subscription(sid) is None, "the subscription did not end"
        assert h.tree.get(h.tree.normalize_uri(f"system/subscription/{sid}")) is None

    @pytest.mark.asyncio
    async def test_revoked_after_subscribing_no_further_notification(self, h):
        """§13.3, by name."""
        cap, sid = await _subscribed(h, [grant(["/*/*"])])
        await self._first_then(h, sid, lambda: write_revocation_marker(
            h.emit, cap.compute_hash(), emit_ctx=EmitContext.bootstrap(),
            revoked_at=int(time.time() * 1000),
        ))

    @pytest.mark.asyncio
    async def test_its_root_record_dropped_no_further_notification(self, h):
        cap, sid = await _subscribed(h, [grant(["/*/*"])])
        await self._first_then(h, sid, lambda: h.tree.remove(
            h.tree.normalize_uri(issuance_record_path(cap.compute_hash())),
        ))

    @pytest.mark.asyncio
    async def test_a_failed_read_is_not_live(self, h):
        cap, sid = await _subscribed(h, [grant(["/*/*"])])
        real_get = h.store.get

        def failing_get(key):
            if bytes(key) == cap.compute_hash():
                raise OSError("store read failed")
            return real_get(key)

        await self._first_then(h, sid, lambda: setattr(h.store, "get", failing_get))

    @pytest.mark.asyncio
    async def test_an_expired_capability_delivers_nothing(self, h):
        """Past ``expires_at`` beyond the declared skew: not live at the first
        delivery, so nothing is delivered and the subscription ends."""
        cap = mint_caller_cap(h, [grant(["/*/*"])], expires_in_ms=-600_000)
        r = await subscribe(h, cap, "data/*")
        assert r["status"] == 200, r
        sid = r["result"]["data"]["subscription_id"]
        bind(h, "data/x")
        await settle()
        assert h.deliveries == []
        assert h.extension.get_subscription(sid) is None

    @pytest.mark.asyncio
    async def test_control_a_live_capability_keeps_delivering(self, h):
        _cap, sid = await _subscribed(h, [grant(["/*/*"])])
        for v in range(3):
            bind(h, "data/x", {"v": v})
        await settle()
        assert len(h.deliveries) == 3
        assert h.extension.get_subscription(sid) is not None
