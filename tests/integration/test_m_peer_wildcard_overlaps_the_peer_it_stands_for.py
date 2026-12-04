"""Core -M DRAFT 2 §5, row by row: a peer wildcard overlaps the peer it stands for.

``PROPOSAL-POST-0.8.3.33-M-A-PEER-WILDCARD-OVERLAPS-THE-PEER-IT-STANDS-FOR``.
§5.2's ``patterns_overlap`` compared ``/*/`` as the character ``*``, so the
pattern arm of ``check_resource_scope`` — and of ``check_path_permission``,
where SUBSCRIPTION §2.3 routes a pattern subject — ``continue``d past a grant
exclude it called disjoint and admitted the target over it. M1 reads ``/*/``
as ``matches_pattern`` does; M3 answers a concrete operand with
``matches_pattern``, which keeps a node and its own subtree disjoint.

The rows carry the proposal's ids so they can be exchanged with another seat
(go: ``core/capability/m_rows_test.go`` ``TestMRows``). Measured here before
the fix: M-a, M-b, M-f/1, M-f/2, M-h admitted (holes); M-j refused
(over-refusal).
"""

from __future__ import annotations

import pytest

from entity_core.capability.checking import (
    after_peer,
    check_path_permission,
    check_resource_scope,
    patterns_overlap,
)
from tests.peer_ids import fixture_peer_id
from tests.subscription_harness import (
    bind,
    build_harness,
    grant,
    mint_caller_cap,
    settle,
    subscribe,
)

P = fixture_peer_id("m-rows-p")
Q = fixture_peer_id("m-rows-q")

#: (id, grant include, grant exclude, target, caller exclude, admitted)
ROWS = [
    ("M-a", "/*/*", "/*/secret/*", f"/{P}/secret/*", None, False),
    ("M-b", "/*/*", f"/{P}/secret/*", "/*/secret/*", None, False),
    ("M-c", "/*/*", f"/{P}/secret/*", "/*/secret/*", f"/{P}/secret/*", True),
    ("M-d", "/*/*", "/*/secret/*", f"/{P}/public/*", None, True),
    ("M-f/1", "/*/*", "/*/secret/*", f"/{P}/*", None, False),
    ("M-f/2", "/*/*", f"/{P}/secret/*", "/*/*", None, False),
    ("M-g", "/*/*", "/*/secret/*", "/*/public/*", None, True),
    ("M-h", "/*/*", "/*/secret/*", "secret/*", None, False),
    ("M-i", "/*/*", f"/{Q}/secret/*", f"/{P}/secret/*", None, True),
    ("M-j", f"/{P}/*", f"/{P}/data", f"/{P}/data/*", None, True),
    # Amendment 1's check, CORE-OVERLAP-ROOT-WILDCARD: `/*` is every path of
    # every peer, so its remainder is `*`, which overlaps `secret/*`.
    ("Am1-B", "/*", "/*/secret/*", "/*", None, False),
    ("Am1-C", "/*", "/*/secret/*", "/*", "/*/secret/*", True),
]


def _cap(include: str, exclude: str) -> dict:
    return {"grants": [{
        "handlers": {"include": ["*"]},
        "operations": {"include": ["*"]},
        "peers": {"include": ["*"]},
        "resources": {"include": [include], "exclude": [exclude]},
    }]}


@pytest.mark.parametrize(
    "row,include,exclude,target,caller_exclude,admitted", ROWS,
    ids=[r[0] for r in ROWS],
)
def test_check_resource_scope(row, include, exclude, target, caller_exclude, admitted):
    got = check_resource_scope(
        _cap(include, exclude), handler_pattern="system/tree", operation="get",
        resource_targets=[target],
        resource_exclude=[caller_exclude] if caller_exclude else None,
        local_peer_id=P,
    )
    assert got is admitted, (
        f"{row}: grant {include!r} except {exclude!r}, target {target!r}, "
        f"caller exclude {caller_exclude!r}: admitted={got}, want {admitted}"
    )


@pytest.mark.parametrize(
    "row,include,exclude,target,admitted",
    [(r[0], r[1], r[2], r[3], r[5]) for r in ROWS if r[4] is None],
    ids=[r[0] for r in ROWS if r[4] is None],
)
def test_check_path_permission(row, include, exclude, target, admitted):
    """§6.3's pattern subject is authorized *"exactly as §5.2 authorizes a
    pattern target"*, with no caller-exclude channel — so every row without a
    caller exclude reads the same at this site. M-c needs one, and is §5.2's
    alone."""
    got = check_path_permission(
        _cap(include, exclude), "get", target, P, handler_pattern="system/tree",
    )
    assert got is admitted, (
        f"{row}: grant {include!r} except {exclude!r}, subject {target!r}: "
        f"admitted={got}, want {admitted}"
    )


class TestTheFunction:

    @pytest.mark.parametrize("p,want", [
        ("*", "*"),
        (f"/{P}/secret/*", "secret/*"),
        ("/*/secret/*", "secret/*"),
        (f"/{P}", ""),
        (f"/{P}/*", "*"),
        ("/*", "*"),  # -M Amendment 1: every path of every peer
    ])
    def test_after_peer(self, p, want):
        assert after_peer(p) == want

    def test_a_concrete_operand_is_exact_m3(self):
        """``/{P}/a`` and ``/{P}/a/*`` share no path (§5.4)."""
        assert patterns_overlap(f"/{P}/a", f"/{P}/a/*") is False
        assert patterns_overlap(f"/{P}/a/*", f"/{P}/a") is False
        assert patterns_overlap(f"/{P}/a/b", f"/{P}/a/*") is True
        assert patterns_overlap(f"/{P}/a", f"/{P}/a") is True
        assert patterns_overlap(f"/{P}/a", f"/{P}/b") is False

    def test_the_error_direction_is_kept_m2(self):
        """The character-prefix over-answer survives for two patterns (-M §2,
        §6 item 1): a wrong TRUE refuses more, never admits more."""
        assert patterns_overlap(f"/{P}/sec/*", f"/{P}/secret/*") is True


class TestTheReachMe:
    """M-e: M-a's grant on ``system/subscription`` ``subscribe`` and
    ``system/tree`` ``get``; ``include_payload`` on ``/{P}/secret/*``."""

    @pytest.fixture
    def h(self):
        harness = build_harness()
        yield harness
        harness.extension.shutdown()

    @pytest.mark.asyncio
    async def test_refused_at_subscribe_and_nothing_is_delivered(self, h):
        cap = mint_caller_cap(h, [grant(["/*/*"], exclude=["/*/secret/*"])])
        r = await subscribe(h, cap, f"/{h.peer}/secret/*", include_payload=True)
        assert r["status"] == 403, (
            f"M-e: an include_payload subscription on /P/secret/* under a grant "
            f"excluding /*/secret/* was admitted ({r})"
        )
        assert r["result"]["data"]["code"] == "payload_unauthorized"
        bind(h, "secret/doc", {"body": "excluded bytes"})
        await settle()
        assert h.deliveries == []

    @pytest.mark.asyncio
    async def test_control_an_unexcluded_pattern_delivers_its_bytes(self, h):
        """Without this the row above passes on an engine that delivers
        nothing at all."""
        cap = mint_caller_cap(h, [grant(["/*/*"], exclude=["/*/secret/*"])])
        r = await subscribe(h, cap, f"/{h.peer}/public/*", include_payload=True)
        assert r["status"] == 200, r
        doc = bind(h, "public/doc", {"body": "visible bytes"})
        await settle()
        assert len(h.deliveries) == 1
        assert doc in (h.deliveries[0].included or {})


class TestTheReachMeReversed:
    """M-e reversed, Trace 2's grant: include ``/*/*``, a **concrete** exclude
    ``/{P}/secret/*``, and ``include_payload`` on ``/*/secret/*``. go `-25-o`
    §2: *"M-e's reverse trace has no test"* here.

    §5 says the row is read only at a seat whose subscription matcher reads
    ``/*/`` — a matcher that cannot delivers nothing for an unrelated reason.
    The control is that proof at this seat: the same grant on ``/*/public/*``
    delivers."""

    @pytest.fixture
    def h(self):
        harness = build_harness()
        yield harness
        harness.extension.shutdown()

    @pytest.mark.asyncio
    async def test_refused_at_subscribe_and_nothing_is_delivered(self, h):
        cap = mint_caller_cap(h, [grant(["/*/*"], exclude=[f"/{h.peer}/secret/*"])])
        r = await subscribe(h, cap, "/*/secret/*", include_payload=True)
        assert r["status"] == 403, (
            f"M-e reversed: an include_payload subscription on /*/secret/* under "
            f"a grant excluding /P/secret/* was admitted ({r})"
        )
        assert r["result"]["data"]["code"] == "payload_unauthorized"
        bind(h, "secret/doc", {"body": "excluded bytes"})
        await settle()
        assert h.deliveries == []

    @pytest.mark.asyncio
    async def test_control_the_matcher_reads_the_peer_wildcard(self, h):
        cap = mint_caller_cap(h, [grant(["/*/*"], exclude=[f"/{h.peer}/secret/*"])])
        r = await subscribe(h, cap, "/*/public/*", include_payload=True)
        assert r["status"] == 200, r
        doc = bind(h, "public/doc", {"body": "visible bytes"})
        await settle()
        assert len(h.deliveries) == 1
        assert doc in (h.deliveries[0].included or {})


class TestTheRootWildcardAtDispatch:
    """-M Amendment 1 at the check `subscribe` relies on: the dispatcher's
    §5.2 resource check (go's ``subscriptions.peer_wildcard_exclude_subscribe``
    arms A and B). The subscribe handler does no resource check of its own
    without ``include_payload``, so this is the gate a `/*` subscription
    meets. A probe sink records whether dispatch let it through.
    Measured before the fix: B reached the sink, 200."""

    class _Sink:
        def __init__(self) -> None:
            self.reached = 0

        async def __call__(self, path, operation, params, ctx):
            self.reached += 1
            return {"status": 200, "result": {"type": "probe/ok", "data": {}}}

    async def _dispatch(self, exclude: list[str]) -> tuple[int, int]:
        from entity_core.crypto.identity import Keypair
        from entity_core.peer import PeerBuilder

        sink = self._Sink()
        peer = (
            PeerBuilder().with_keypair(Keypair.generate()).with_default_handlers()
            .with_handler("probe/sink", sink, priority=200, name="probe/sink")
            .build()
        )
        cap = {"grants": [{
            "handlers": {"include": ["*"]},
            "operations": {"include": ["*"]},
            "peers": {"include": ["*"]},
            "resources": {"include": ["/*"], "exclude": exclude},
        }]}
        r = await peer._dispatch_local_execute(
            "probe/sink", "subscribe", {"type": "probe/params", "data": {}},
            cap, None, None, resource_targets=["/*"],
        )
        return r.status, sink.reached

    @pytest.mark.asyncio
    async def test_b_the_excluded_subtree_refuses_the_root_pattern(self):
        status, reached = await self._dispatch(["/*/secret/*"])
        assert (status, reached) == (403, 0), (
            f"Am1-B: `/*` except `/*/secret/*` let `/*` through dispatch "
            f"(status {status}, reached {reached})"
        )

    @pytest.mark.asyncio
    async def test_a_control_an_unexcluded_root_grant_is_admitted(self):
        """Without this, B passes on a dispatcher that refuses `/*` outright."""
        status, reached = await self._dispatch([])
        assert (status, reached) == (200, 1)
