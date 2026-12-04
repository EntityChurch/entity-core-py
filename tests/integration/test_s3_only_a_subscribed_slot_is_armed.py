"""S-3: only what subscribe bound at ``system/subscription/{id}`` is armed.

A subscription-typed entity reaches the subscription prefix by any writer that
may write there, and only one of them went through SUBSCRIPTION §3.1. Before
this, both arming paths took whatever they found:

- ``_load_existing_subscriptions`` armed every subscription-typed record under
  the prefix — nested ones included — keyed by the record's own
  ``subscription_id``, so one slot could arm a second id;
- the live index hook (``_on_subscription_change``) armed any such record
  written by anyone, and mixed its keys: it removed by slot and added by
  ``data.subscription_id``, so a record at slot ``a`` naming ``b`` armed ``b``
  and no delete of ``a`` ever disarmed it.

go built the same rule at its ``Engine.Load`` (slot, and the record names its
slot). The live half is ours: py arms from a tree hook where go registers
from the handler, so the hook arms only the handler's own write.
"""

from __future__ import annotations

import time

import pytest

from entity_core.peer.extensions import ExtensionContext
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_handlers.subscription import SubscriptionEntity, SubscriptionExtension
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


def _record(h, subscription_id: str, pattern: str = "data/*") -> Entity:
    token = Entity(type="system/capability/token", data={"grants": []})
    h.store.put(token)
    sub = SubscriptionEntity(
        subscription_id=subscription_id,
        pattern=pattern,
        events=["created", "updated", "deleted"],
        deliver_uri=f"/{h.subscriber.peer_id}/system/inbox/planted",
        deliver_operation="receive",
        subscriber_identity=b"\x00" + b"\x01" * 32,
        deliver_token=token.compute_hash(),
        created_at=int(time.time() * 1000),
    )
    sub = with_live_verdict(sub, h.emit, h.engine)
    return Entity(type=SubscriptionEntity.TYPE, data=sub.to_dict())


def _write(h, path: str, entity: Entity, context: EmitContext) -> None:
    h.emit.emit(h.tree.normalize_uri(path), entity, context)


def _tree_put(h) -> EmitContext:
    """What a caller's ``system/tree`` ``put`` writes under."""
    return EmitContext.protocol(
        author=h.subscriber.peer_id, handler_pattern="system/tree", operation="put",
    )


def _reload(h) -> SubscriptionExtension:
    h.extension.shutdown()
    ext = SubscriptionExtension()
    ext.initialize(ExtensionContext(keypair=h.engine, emit_pathway=h.emit))
    h.extension = ext
    return ext


class TestTheLiveHook:

    def test_a_tree_put_of_a_subscription_record_is_not_armed(self, h):
        """⛔ The plant: any caller holding ``tree:put`` on a slot."""
        _write(h, "system/subscription/plant", _record(h, "plant"), _tree_put(h))
        assert h.extension.get_subscription("plant") is None

    def test_a_record_naming_another_slot_is_not_armed(self, h):
        _write(h, "system/subscription/a", _record(h, "b"),
               subscribe_write_context(h.peer))
        assert h.extension.get_subscription("a") is None
        assert h.extension.get_subscription("b") is None

    def test_a_nested_record_is_not_armed(self, h):
        _write(h, "system/subscription/x/y", _record(h, "y"),
               subscribe_write_context(h.peer))
        assert h.extension.list_subscriptions() == []

    def test_control_the_handlers_own_write_at_its_slot_is_armed(self, h):
        _write(h, "system/subscription/ok", _record(h, "ok"),
               subscribe_write_context(h.peer))
        assert h.extension.get_subscription("ok") is not None

    def test_another_writer_overwriting_an_armed_slot_disarms_it(self, h):
        _write(h, "system/subscription/s", _record(h, "s"),
               subscribe_write_context(h.peer))
        assert h.extension.get_subscription("s") is not None
        _write(h, "system/subscription/s", _record(h, "s", pattern="secret/*"),
               _tree_put(h))
        assert h.extension.get_subscription("s") is None

    @pytest.mark.asyncio
    async def test_a_planted_record_delivers_nothing(self, h):
        _write(h, "system/subscription/plant", _record(h, "plant"), _tree_put(h))
        bind(h, "data/x")
        await settle()
        assert h.deliveries == []

    @pytest.mark.asyncio
    async def test_control_a_subscribe_arms_and_delivers(self, h):
        cap = mint_caller_cap(h, [grant(["/*/*"])])
        r = await subscribe(h, cap, "data/*")
        assert r["status"] == 200, r
        bind(h, "data/x")
        await settle()
        assert len(h.deliveries) == 1


class TestLoad:

    def test_a_nested_record_is_not_re_armed(self, h):
        h.tree.set(h.tree.normalize_uri("system/subscription/x/y"),
                   h.store.put(_record(h, "y")))
        assert _reload(h).list_subscriptions() == []

    def test_a_record_naming_another_slot_is_not_re_armed(self, h):
        h.tree.set(h.tree.normalize_uri("system/subscription/a"),
                   h.store.put(_record(h, "b")))
        ext = _reload(h)
        assert ext.get_subscription("a") is None
        assert ext.get_subscription("b") is None

    def test_control_a_record_at_its_slot_is_re_armed(self, h):
        h.tree.set(h.tree.normalize_uri("system/subscription/ok"),
                   h.store.put(_record(h, "ok")))
        assert _reload(h).get_subscription("ok") is not None
