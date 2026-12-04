"""L-5: a notification carries only what its subscriber could already read.

ext ``PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-
READ`` §13.1, the three SUBSCRIPTION rows, built as go built them (go
``ROUTING-2026-11-20-e-…`` §2, last row):

(a) **disclosure, decided at subscribe over the pattern** — A-67 §14.1
    replaces §13.1's three levels with two: ``hashes`` (uri and both hashes)
    with ``get``, otherwise ``subscription_id`` and ``event`` only, decided
    under the subscription handler's own serve bound (§996); partial
    coverage takes the narrower answer, and an ``include_payload`` body rides
    only at ``hashes``. Every notification carried ``uri`` and both hashes to every
    subscriber before, whatever it could read.
(b) **the verdict is stored, and is never authority** — ``disclosure`` and
    the carried capability's hash on the subscription entity, the capability
    kept; a loading engine **re-decides** from that capability (A-67 §14.1):
    held, verifies, live, its grantee the subscriber, granting ``subscribe``
    over an absolute pattern, and arms the narrower level.
(c) **liveness at each delivery** — the stored capability must still be held,
    resolve, be valid now, be unrevoked, and have its root's -K record held,
    or the subscription ends. A failed read counts as not live.

§13.3's row *"A subscriber whose capability is revoked after subscribing: no
further notification"* is here by name.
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
    async def test_list_and_not_get_is_event_only(self, h):
        """A-67 §14.1: there is no ``paths`` level. No `list` operation
        exists, so a grant naming one reads nothing."""
        _cap, sid = await _subscribed(h, [grant(["/*/*"], operations=["list", "subscribe"])])
        assert _record(h, sid).disclosure == "event"
        n = await _one_update(h)
        assert set(n) == {"subscription_id", "event"}, sorted(n)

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
        """``get`` over ``data/*`` except ``data/secret``: the pattern is only
        partly readable, so not ``hashes``."""
        _cap, sid = await _subscribed(h, [
            grant(["data/*"], exclude=["data/secret"], operations=["get"]),
            grant(["/*/*"], operations=["subscribe"]),
        ])
        assert _record(h, sid).disclosure == "event"

    @pytest.mark.asyncio
    async def test_the_subscription_serve_bound_narrows_the_verdict(self, h):
        """*Covers* is the capability AND the subscription handler's own
        serve bound (§996, SA-PY-136 as ruled), not ``system/tree``'s."""
        bound = [grant(["/*/*"], operations=["put"]).to_dict()]
        _cap, sid = await _subscribed(h, [grant(["/*/*"])], serve_bound=bound)
        assert _record(h, sid).disclosure == "event"

    @pytest.mark.asyncio
    async def test_control_the_declared_bound_admits_get(self, h):
        _cap, sid = await _subscribed(h, [grant(["/*/*"])])
        assert _record(h, sid).disclosure == "hashes"

    @pytest.mark.asyncio
    async def test_include_payload_and_the_verdict_read_under_one_bound(self, h):
        """The body's read and the verdict ask the same question: a bound
        that refuses `get` refuses the body at subscribe, rather than storing
        a subscription whose body could never ride."""
        bound = [grant(["/*/*"], operations=["put"]).to_dict()]
        r = await subscribe(h, mint_caller_cap(h, [grant(["/*/*"])]), "data/*",
                            include_payload=True, serve_bound=bound)
        assert (r["status"], r["result"]["data"]["code"]) == (403, "payload_unauthorized")

    @pytest.mark.asyncio
    async def test_a_granter_that_does_not_resolve_is_event(self, h):
        _cap, sid = await _subscribed(h, [grant(["/*/*"])], granter_frame=NEVER_MATCH)
        assert _record(h, sid).disclosure == "event"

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


class TestLoadReDecides:
    """⛔ A-67 §14.1, SA-PY-136: *"the stored verdict is never authority."*

    Each row subscribes honestly, then overwrites the stored record in
    exactly one field — what a principal with `put` on the slot could write —
    and restarts. Before this, load checked the slot and the shape only, so
    every plant below was armed at its stored level.
    """

    @staticmethod
    def _restart(h, **change) -> SubscriptionExtension:
        from dataclasses import replace

        from entity_core.protocol.entity import Entity

        (sid,) = [s.subscription_id for s in h.extension.list_subscriptions()]
        sub = replace(_record(h, sid), **change)
        h.tree.set(
            h.tree.normalize_uri(f"system/subscription/{sid}"),
            h.store.put(Entity(type=SubscriptionEntity.TYPE, data=sub.to_dict())),
        )
        execute = h.extension._ctx.execute
        h.extension.shutdown()
        ext = SubscriptionExtension()
        ext.initialize(ExtensionContext(keypair=h.engine, emit_pathway=h.emit, execute=execute))
        h.extension = ext
        return ext

    @staticmethod
    def _hold(h, cap) -> None:
        """Hold ``cap`` verifiably, as a peer holds any capability it kept."""
        from entity_core.protocol.signature_binding import keep_signature

        granter, sig = h.carried_with[cap.compute_hash()]
        h.store.put(cap)
        h.store.put(granter)
        assert keep_signature(sig, dict(granter.data), h.tree, h.store, is_held=h.store.has).ok

    @pytest.mark.asyncio
    async def test_control_an_honest_record_re_arms_at_its_level(self, h):
        _cap, sid = await _subscribed(h, [grant(["/*/*"])])
        ext = self._restart(h)
        assert ext.get_subscription(sid).disclosure == "hashes"

    @pytest.mark.asyncio
    async def test_a_capability_granting_no_subscribe_arms_nothing(self, h):
        """The change feed: `put` on a slot, naming a capability the
        subscriber holds that grants `get` and no `subscribe`."""
        await _subscribed(h, [grant(["/*/*"])])
        # Control: a capability held the same way that DOES grant
        # `subscribe` re-arms, so the refusal below is the grant's.
        sibling = mint_caller_cap(h, [grant(["/*/*"], operations=["get", "subscribe"])])
        self._hold(h, sibling)
        assert self._restart(h, subscriber_capability=sibling.compute_hash()).list_subscriptions()
        other = mint_caller_cap(h, [grant(["/*/*"], operations=["get"])])
        self._hold(h, other)
        assert self._restart(h, subscriber_capability=other.compute_hash()).list_subscriptions() == []

    @pytest.mark.asyncio
    async def test_a_grantee_other_than_the_subscriber_arms_nothing(self, h):
        await _subscribed(h, [grant(["/*/*"])])
        ext = self._restart(h, subscriber_identity=b"\x00" + b"\x07" * 32)
        assert ext.list_subscriptions() == []

    @pytest.mark.asyncio
    async def test_a_relative_pattern_arms_nothing(self, h):
        """go `1ba25560`: a peer-relative `*` passes a check reading it as
        this peer's and is matched as every peer's."""
        await _subscribed(h, [grant(["/*/*"])])
        assert self._restart(h, pattern="*").list_subscriptions() == []

    @pytest.mark.asyncio
    async def test_a_stored_paths_level_arms_nothing(self, h):
        await _subscribed(h, [grant(["/*/*"])])
        assert self._restart(h, disclosure="paths").list_subscriptions() == []

    @pytest.mark.asyncio
    async def test_an_unheld_capability_arms_nothing(self, h):
        await _subscribed(h, [grant(["/*/*"])])
        ext = self._restart(h, subscriber_capability=b"\x00" + b"\x5a" * 32)
        assert ext.list_subscriptions() == []

    @pytest.mark.asyncio
    async def test_a_revoked_capability_arms_nothing(self, h):
        cap, _sid = await _subscribed(h, [grant(["/*/*"])])
        write_revocation_marker(
            h.emit, cap.compute_hash(), emit_ctx=EmitContext.bootstrap(),
            revoked_at=int(time.time() * 1000),
        )
        assert self._restart(h).list_subscriptions() == []

    @pytest.mark.asyncio
    async def test_a_planted_hashes_claim_arms_at_the_re_derived_level(self, h):
        """The narrower of stored and re-derived: a subscriber with
        `subscribe` and no `get` writes `hashes` over its own record."""
        _cap, sid = await _subscribed(h, [grant(["/*/*"], operations=["subscribe"])])
        assert _record(h, sid).disclosure == "event"
        ext = self._restart(h, disclosure="hashes", include_payload=True)
        assert ext.get_subscription(sid).disclosure == "event"
        bind(h, "data/x", {"body": "not readable to it"})
        await settle()
        assert [set(d.data) for d in h.deliveries] == [{"subscription_id", "event"}]
        assert not h.deliveries[0].included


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
    async def test_a_failed_read_withholds_and_ends_nothing(self, h):
        """⛔ R-28f-1 (arch `-30-n` §1 item 1, binding-admits §18 Amendment 5):
        only a verdict ends a subscription. A failed read withholds that
        notification, binds `lost` with `storage_error`, keeps the
        subscription, and the next delivery checks again.

        Mutation-red: send ``_liveness_unanswered`` arms to the ending branch
        (the build before this one) and the subscription is gone after the
        failed read.
        """
        cap, sid = await _subscribed(h, [grant(["/*/*"])])
        real_get = h.store.get
        lost: list[tuple[str, int]] = []
        real_bind = h.extension._bind_delivery_lost_marker

        def spy_bind(sub, event, code, status, chain_id):
            lost.append((code, status))
            return real_bind(sub, event, code, status, chain_id)

        h.extension._bind_delivery_lost_marker = spy_bind

        def failing_get(key):
            if bytes(key) == cap.compute_hash():
                raise OSError("store read failed")
            return real_get(key)

        bind(h, "data/x", {"v": 1})
        await settle()
        assert len(h.deliveries) == 1, "control: delivered while live"

        h.store.get = failing_get
        bind(h, "data/x", {"v": 2})
        await settle()
        assert len(h.deliveries) == 1, "delivered while liveness could not be read"
        assert lost == [("storage_error", 500)], lost
        assert h.extension.get_subscription(sid) is not None, "a failed read ended the subscription"
        assert h.tree.get(h.tree.normalize_uri(f"system/subscription/{sid}")) is not None

        h.store.get = real_get
        bind(h, "data/x", {"v": 3})
        await settle()
        assert len(h.deliveries) == 2, "the next delivery did not check again"

    @pytest.mark.asyncio
    async def test_a_failed_read_at_load_arms_nothing_and_destroys_nothing(self, h):
        """R-28f-1 at load: not armed, not destroyed — and one record's failed
        read does not abort the loop."""
        cap, sid = await _subscribed(h, [grant(["/*/*"])])
        real_get = h.store.get

        def failing_get(key):
            if bytes(key) == cap.compute_hash():
                raise OSError("store read failed")
            return real_get(key)

        h.store.get = failing_get
        ext = TestLoadReDecides._restart(h)
        assert ext.get_subscription(sid) is None, "armed on a failed read"
        assert h.tree.get(h.tree.normalize_uri(f"system/subscription/{sid}")) is not None

        h.store.get = real_get
        execute = ext._ctx.execute
        ext.shutdown()
        again = SubscriptionExtension()
        again.initialize(ExtensionContext(keypair=h.engine, emit_pathway=h.emit, execute=execute))
        assert again.get_subscription(sid) is not None, "the kept record did not re-arm once readable"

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
