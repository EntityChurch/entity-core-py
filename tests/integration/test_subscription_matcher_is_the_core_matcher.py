"""The subscription matcher IS the core matcher — SUBSCRIPTION §4.3, go's G-3.

> *"Subscription patterns use the same matching rules as capability patterns
> (ENTITY-CORE-PROTOCOL.md §5.4)."*

``SubscriptionExtension._pattern_matches`` was its own matcher, and it differed
from §5.4 in three places, each measured below:

1. **no peer-wildcard arm** — ``/*/data/*`` was accepted at subscribe and
   matched nothing, ever;
2. **a node arm** — ``uri == prefix[:-1]``, so ``/{P}/secret/*`` also matched
   the node ``/{P}/secret``. §5.4 keeps a path and its own subtree disjoint,
   and so does authorization: a grant excluding ``/{P}/secret`` admits a
   subscription to ``/{P}/secret/*`` under -M M3, and the node arm then
   delivered the excluded node;
3. **bare ``*`` matched every path in every namespace**, while authorization
   canonicalized the same ``*`` to ``/{local}/*``.

The emit pathway's own filter (``entity_core.storage.emit._pattern_matches``)
had the first two as well, and is routed to the core matcher too; its bare
``*`` stays *"every event"*, which is a listener registration and not a
capability pattern (see that function).
"""

from __future__ import annotations

import pytest

from entity_core.storage.emit import _pattern_matches as emit_matches
from tests.peer_ids import fixture_peer_id
from tests.subscription_harness import (
    bind,
    build_harness,
    grant,
    mint_caller_cap,
    settle,
    subscribe,
)

FOREIGN = fixture_peer_id("subscription-matcher-foreign")


@pytest.fixture
def h():
    harness = build_harness()
    yield harness
    harness.extension.shutdown()


class TestTheMatcher:

    def test_the_peer_wildcard_matches_any_peers_subtree(self, h):
        assert h.extension._pattern_matches("/*/data/*", f"/{h.peer}/data/x")
        assert h.extension._pattern_matches("/*/data/*", f"/{FOREIGN}/data/x")

    def test_a_subtree_pattern_does_not_match_its_own_node(self, h):
        """§5.4: ``/{P}/secret/*`` is everything under ``secret``, not
        ``secret`` itself."""
        assert not h.extension._pattern_matches(
            f"/{h.peer}/secret/*", f"/{h.peer}/secret",
        )
        assert h.extension._pattern_matches(
            f"/{h.peer}/secret/*", f"/{h.peer}/secret/x",
        )

    def test_bare_star_is_the_local_namespace(self, h):
        """Authorization read ``*`` as ``/{local}/*``; delivery must too."""
        assert h.extension._pattern_matches("*", f"/{h.peer}/data/x")
        assert not h.extension._pattern_matches("*", f"/{FOREIGN}/data/x")

    def test_a_relative_pattern_is_framed_at_the_local_peer(self, h):
        assert h.extension._pattern_matches("data/*", f"/{h.peer}/data/x")
        assert not h.extension._pattern_matches("data/*", f"/{FOREIGN}/data/x")


class TestTheEmitPathwayFilter:

    def test_the_peer_wildcard_arm(self):
        assert emit_matches("/*/data/*", f"/{FOREIGN}/data/x")

    def test_no_node_arm(self):
        assert not emit_matches(f"/{FOREIGN}/data/*", f"/{FOREIGN}/data")

    def test_bare_star_is_every_event(self):
        """A listener registered on ``*`` asked for every event, and the
        subscription engine's own fan-out is one: it filters per subscription
        after this."""
        assert emit_matches("*", f"/{FOREIGN}/data/x")


class TestEndToEnd:

    @pytest.mark.asyncio
    async def test_a_peer_wildcard_subscription_delivers(self, h):
        """G-3's reach: subscribe on ``/*/data/*`` and a bind under it is
        delivered. With the old matcher this was accepted and silent."""
        cap = mint_caller_cap(h, [grant(["/*/*"])])
        r = await subscribe(h, cap, "/*/data/*")
        assert r["status"] == 200, r
        bind(h, "data/x")
        await settle()
        assert [d.data.get("event") for d in h.deliveries] == ["created"]

    @pytest.mark.asyncio
    async def test_the_node_is_not_delivered_to_a_subtree_subscription(self, h):
        """⛔ The leak the node arm opens once -M M3 admits the subscription:
        grant ``/{P}/*`` except the node ``/{P}/secret``, subscribe
        ``/{P}/secret/*`` (admitted, disjoint from the node), bind the node."""
        cap = mint_caller_cap(
            h, [grant([f"/{h.peer}/*"], exclude=[f"/{h.peer}/secret"])],
        )
        r = await subscribe(h, cap, f"/{h.peer}/secret/*")
        assert r["status"] == 200, r
        bind(h, "secret")
        await settle()
        assert h.deliveries == [], (
            "a write to the excluded NODE /P/secret was delivered to a "
            "subscription on /P/secret/* — the node arm `uri == prefix[:-1]`"
        )
        bind(h, "secret/child")
        await settle()
        assert len(h.deliveries) == 1, "control: a write under it is delivered"
