"""`EXTENSION-CONTINUATION` §3.7 as the resume draft states it — a resume is
judged before it consumes, keeps its chain, and mints its delivery token.

PROPOSAL-EXTENSION-CONTINUATION-A-RESUME-IS-JUDGED-BEFORE-IT-CONSUMES-KEEPS-
ITS-CHAIN-AND-MINTS-ITS-DELIVERY-TOKEN, DRAFT 1 (arch G-09f2-5; go G-09g-5):

- **R1** the request is judged against `system/continuation/resume-request`,
  through every type it names, after the effective target and BEFORE the
  suspended entry is read: `400 invalid_params`, at a path holding an entry
  and at one holding none alike. Every refusal precedes the delete.
- **R2** `bounds` are the request's member by member over the peer defaults;
  `chain_id` is the SUSPENDED entry's whatever the request carries;
  `chain_depth` is 0.
- **R3** `resolution` merges as §2.1's Merge mode; a non-map on either side
  is `400 invalid_params`.
- **R4** a `deliver_to`'s deliver_token is minted (§3.6a) BEFORE the delete,
  bounded by the resumer's capability.

The rows are the draft's §6 rows (RESUME-BOUNDS-1, -2, RESUME-MERGE-1,
RESUME-DELIVER-1) in go's shape (go `continuation_resume_draft_rows.go`):
driven on the wire through `system/continuation:resume`, against a suspended
entry bound directly with a `chain_id` the request never carries, whose
target is a handler that records what it received. Each refusal row has a
control showing the same input is live.
"""

from __future__ import annotations

import time
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import DispatchOrigin, ExecuteResult, HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.bounds import DEFAULT_TTL
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_handlers.continuation import (
    CONTINUATION_HANDLER_PATTERN,
    CONTINUATION_SUSPENDED_TYPE,
    continuation_handler,
)
from tests.dial import accept_any_peer

TARGET = "probe/resume-target"


class _Recorder:
    """The draft's *"handler that records the EXECUTE it received"*."""

    def __init__(self) -> None:
        self.seen: list[dict[str, Any]] = []

    async def __call__(
        self, path: str, operation: str, params: Any, ctx: HandlerContext,
    ) -> dict:
        self.seen.append({
            "params": params,
            "bounds": ctx.bounds.copy() if ctx.bounds is not None else None,
            "chain_id": ctx.chain_id,
        })
        return {
            "status": 200,
            "result": Entity(type="primitive/any", data={"recorded": True}).to_dict(),
        }


@pytest.fixture
async def wire():
    recorder = _Recorder()
    peer = (
        PeerBuilder()
        .with_keypair(Keypair.generate())
        .with_all_handlers()
        .with_handler(TARGET, recorder, priority=200, name=TARGET)
        .build()
    )
    await peer.start("127.0.0.1", 0)
    port = peer._server.sockets[0].getsockname()[1]
    conn = await Connection.connect("127.0.0.1", port, peer.keypair, accept_identity=accept_any_peer)
    try:
        yield peer, conn, recorder
    finally:
        conn.close()
        await conn.wait_closed()
        await peer.stop()


def _suspend(
    peer, arm: str, params: Any = None, *, chain_id: str | None = None,
    edit: Any = None,
) -> str:
    """Bind a suspended `run` of :data:`TARGET` (§2.4), on a chain the request
    never names. ``edit`` is applied to the data before it is bound, so a row
    can bind an entry §2.4's type does not admit, as a `tree:put` can."""
    path = f"system/continuation/suspended/judged-{arm}"
    data: dict[str, Any] = {
        "target": f"entity://{peer.peer_id}/{TARGET}",
        "operation": "run",
        "reason": "validation_test",
        "chain_id": chain_id or f"suspended-chain-{arm}",
        "original_author": create_identity_entity(peer.keypair).compute_hash(),
        "suspended_at": int(time.time() * 1000),
    }
    if params is not None:
        data["params"] = params
    if edit is not None:
        edit(data)
    ep = peer.emit_pathway
    ep.emit(
        ep.entity_tree.normalize_uri(path),
        Entity(type=CONTINUATION_SUSPENDED_TYPE, data=data),
        EmitContext.bootstrap(),
    )
    return path


def _bound(peer, path: str) -> bool:
    tree = peer.emit_pathway.entity_tree
    return tree.get(tree.normalize_uri(path)) is not None


async def _resume(conn, peer, request: Any, path: str):
    return await conn.execute(
        f"entity://{peer.peer_id}/system/continuation", "resume",
        {"type": "system/continuation/resume-request", "data": request},
        resource={"targets": [path]},
    )


def _code(resp) -> str:
    return resp.result["data"]["code"]


def _params(seen: dict[str, Any]) -> Any:
    p = seen["params"]
    return p.get("data", p) if isinstance(p, dict) and "type" in p else p


class TestResumeBounds1TheRequestIsJudgedBeforeTheEntryIsRead:
    """RESUME-BOUNDS-1 (R1)."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("bounds", [5, {"ttl": "x"}, {"budget": -1}, {"visited": [7]}])
    async def test_malformed_bounds_are_invalid_params_and_nothing_is_spent(
        self, wire, bounds,
    ):
        """①② — and two more members of `system/bounds`, judged through the
        type it names. `{ttl: "x"}` was dispatched: only `bounds` being a map
        was checked."""
        peer, conn, recorder = wire
        path = _suspend(peer, "rb1")
        resp = await _resume(conn, peer, {"bounds": bounds}, path)

        assert int(resp.status) == 400, resp.result
        assert _code(resp) == "invalid_params", resp.result
        assert _bound(peer, path), "a refused resume consumed the suspended entry"
        assert recorder.seen == [], "the target received the dispatch"

    @pytest.mark.asyncio
    @pytest.mark.parametrize("request_data", [
        {"bounds": 5},
        {"resolution": 5},
        {"deliver_to": {"operation": "receive"}},
    ])
    async def test_at_a_path_holding_no_entry_it_is_still_invalid_params(
        self, wire, request_data,
    ):
        """③ — *"400 invalid_params, not 404: the request is judged before
        the entry is read"*. Red before R1: each answered `404 not_found`."""
        peer, conn, _ = wire
        resp = await _resume(
            conn, peer, request_data, "system/continuation/suspended/judged-none",
        )

        assert int(resp.status) == 400, resp.result
        assert _code(resp) == "invalid_params", resp.result

    @pytest.mark.asyncio
    async def test_control_budget_7_dispatches_and_consumes(self, wire):
        peer, conn, recorder = wire
        path = _suspend(peer, "rb1-control", {"m": 1})
        resp = await _resume(conn, peer, {"bounds": {"budget": 7}}, path)

        assert int(resp.status) == 200, resp.result
        assert len(recorder.seen) == 1, recorder.seen
        assert not _bound(peer, path)


class TestResumeBounds2TheBoundsAreTheRequestsAndTheChainTheSuspendedOnes:
    """RESUME-BOUNDS-2 (R2)."""

    @pytest.mark.asyncio
    async def test_partial_bounds_fill_member_by_member_on_the_suspended_chain(self, wire):
        """`{budget: 7, chain_id: "other"}`: `budget` 7, the peer's default
        `ttl`, `chain_depth` 0, and the suspended entry's `chain_id` on both
        carriers. Red before R2: the chain was `"other"`."""
        peer, conn, recorder = wire
        path = _suspend(peer, "rb2", {"m": 1}, chain_id="the-suspended-chain")
        resp = await _resume(
            conn, peer, {"bounds": {"budget": 7, "chain_id": "other"}}, path,
        )

        assert int(resp.status) == 200, resp.result
        assert len(recorder.seen) == 1, recorder.seen
        bounds = recorder.seen[0]["bounds"]
        assert bounds is not None
        assert bounds.budget == 7
        # The default, less the one hop this dispatch spent.
        assert bounds.ttl == DEFAULT_TTL - 1, bounds
        assert bounds.chain_depth == 0
        assert bounds.chain_id == "the-suspended-chain", bounds
        assert recorder.seen[0]["chain_id"] == "the-suspended-chain"

    @pytest.mark.asyncio
    async def test_no_bounds_still_runs_on_the_suspended_chain(self, wire):
        """The chain is the entry's when the request names no bounds at all;
        before R2 the resumed dispatch carried no chain_id."""
        peer, conn, recorder = wire
        path = _suspend(peer, "rb2-none", {"m": 1}, chain_id="chain-without-bounds")
        resp = await _resume(conn, peer, {}, path)

        assert int(resp.status) == 200, resp.result
        assert recorder.seen[0]["bounds"].chain_id == "chain-without-bounds"
        assert recorder.seen[0]["chain_id"] == "chain-without-bounds"

    @pytest.mark.asyncio
    async def test_control_budget_9_reaches_the_target(self, wire):
        peer, conn, recorder = wire
        path = _suspend(peer, "rb2-control", {"m": 1})
        resp = await _resume(conn, peer, {"bounds": {"budget": 9}}, path)

        assert int(resp.status) == 200, resp.result
        assert recorder.seen[0]["bounds"].budget == 9


class TestResumeBounds2ThroughItsRecordingTarget:
    """RESUME-BOUNDS-2 with its recording target (CONTINUATION resume draft
    Am. 1 §9.6, R-N1, R-N2), in go's shape: the resumed EXECUTE's target is
    this peer's `system/validate/dispatch-outbound` (GUIDE-CONFORMANCE §7a),
    which relays it to the harness with the bounds it received — §5.9's one
    ttl decrement apart, nothing seeded. Here the harness is the wire: the
    relay's outbound EXECUTE is recorded at `_remote_execute`, so what the
    row reads is what would leave this peer."""

    @staticmethod
    def _relay_target(peer) -> dict:
        """The relay's §7a.1 params: `echo` at another peer, under a
        credential that peer roots for this one (the reentry arm)."""
        target = Keypair.generate()
        target_id = create_identity_entity(target)
        cap = Entity(type="system/capability/token", data={
            "grants": [{"handlers": {"include": ["*"]},
                        "resources": {"include": ["/*/*"]},
                        "operations": {"include": ["*"]}}],
            "granter": target_id.compute_hash(),
            "grantee": create_identity_entity(peer.keypair).compute_hash(),
            "created_at": int(time.time() * 1000) - 1_000,
        })
        sig = create_signature_entity(target, cap.compute_hash(), target_id.compute_hash())
        return {
            "target": f"entity://{target.peer_id}/system/validate/echo",
            "operation": "echo",
            "value": {"rb2": 1},
            "reentry_capability": cap.to_dict(include_hash=True),
            "reentry_granters": [target_id.to_dict(include_hash=True)],
            "reentry_cap_signatures": [sig.to_dict(include_hash=True)],
        }

    async def _resume_through_the_relay(self, bounds: dict, chain_id: str):
        peer = (
            PeerBuilder().with_keypair(Keypair.generate())
            .with_all_handlers().with_conformance_handlers().build()
        )
        sent: list[Any] = []

        async def _record(uri, operation, params, resource_targets=None, **kw):
            sent.append(kw.get("bounds"))
            return ExecuteResult(
                status=200, result={"type": "primitive/any", "data": {"echo": 1}},
            )

        peer._remote_execute = _record
        path = "system/continuation/suspended/judged-rb2-relay"
        ep = peer.emit_pathway
        ep.emit(ep.entity_tree.normalize_uri(path), Entity(
            type=CONTINUATION_SUSPENDED_TYPE, data={
                "target": f"entity://{peer.peer_id}/system/validate/dispatch-outbound",
                "operation": "dispatch",
                "params": self._relay_target(peer),
                "reason": "validation_test",
                "chain_id": chain_id,
                "original_author": create_identity_entity(peer.keypair).compute_hash(),
                "suspended_at": int(time.time() * 1000),
            },
        ), EmitContext.bootstrap())
        # Through the peer's own dispatcher, so the resumed EXECUTE reaches
        # the relay and the relay's reaches the wire.
        everything = {"grants": [{
            "handlers": {"include": ["*"]},
            "resources": {"include": ["*"]},
            "operations": {"include": ["*"]},
        }]}
        res = await peer._dispatch_local_execute(
            f"entity://{peer.peer_id}/system/continuation", "resume",
            {"type": "system/continuation/resume-request", "data": {"bounds": bounds}},
            everything, None, None, [path],
        )
        return {"status": res.status, "code": res.code, "result": res.result}, sent

    @pytest.mark.asyncio
    async def test_partial_bounds_reach_the_target_on_the_suspended_chain(self):
        """① `{budget: 7, chain_id: other}`: budget 7 (at most), a ttl (the
        peer's default), and the suspended entry's chain_id."""
        resp, sent = await self._resume_through_the_relay(
            {"budget": 7, "chain_id": "validate-rb2-other"}, "validate-rb2-chain",
        )

        assert resp["status"] == 200, resp
        assert len(sent) == 1 and sent[0] is not None, (resp,
            "the relay's outbound EXECUTE carried no bounds"
        )
        b = sent[0]
        assert b.chain_id == "validate-rb2-chain", b
        assert b.budget is not None and 0 < b.budget <= 7, b
        assert b.ttl is not None, b
        assert b.chain_depth == 0, b

    @pytest.mark.asyncio
    async def test_a_carried_ttl_is_told_apart_from_a_defaulted_one(self):
        """② `{budget: 9, ttl: 41}`: budget in (7, 9] and ttl 41 or 40."""
        resp, sent = await self._resume_through_the_relay(
            {"budget": 9, "ttl": 41}, "validate-rb2c-chain",
        )

        assert resp["status"] == 200, resp
        b = sent[0]
        assert b is not None and b.chain_id == "validate-rb2c-chain", b
        assert b.budget is not None and 7 < b.budget <= 9, b
        assert b.ttl in (40, 41), b


class TestResumeBounds2IntoRecord:
    """RESUME-BOUNDS-2 with `system/validate/record` as its target (core `-D`
    Am. 5 §10.3), as go's oracle drives it where the peer provides `record`:
    the target reports the `bounds` it received, so a relay that fills an
    absent `ttl` hides nothing."""

    async def _resume_into_record(self, bounds: dict, chain_id: str) -> dict:
        peer = (
            PeerBuilder().with_keypair(Keypair.generate())
            .with_all_handlers().with_conformance_handlers().build()
        )
        path = f"system/continuation/suspended/judged-rb2r-{chain_id}"
        ep = peer.emit_pathway
        ep.emit(ep.entity_tree.normalize_uri(path), Entity(
            type=CONTINUATION_SUSPENDED_TYPE, data={
                "target": f"entity://{peer.peer_id}/system/validate/record",
                "operation": "record",
                "params": {},
                "reason": "validation_test",
                "chain_id": chain_id,
                "original_author": create_identity_entity(peer.keypair).compute_hash(),
                "suspended_at": int(time.time() * 1000),
            },
        ), EmitContext.bootstrap())
        everything = {"grants": [{
            "handlers": {"include": ["*"]},
            "resources": {"include": ["*"]},
            "operations": {"include": ["*"]},
        }]}
        res = await peer._dispatch_local_execute(
            f"entity://{peer.peer_id}/system/continuation", "resume",
            {"type": "system/continuation/resume-request", "data": {"bounds": bounds}},
            everything, None, None, [path],
        )
        assert res.status == 200, (res.status, res.code, res.error)
        return (res.result or {}).get("data", {}).get("bounds")

    @pytest.mark.asyncio
    async def test_a_carried_ttl_arrives_as_sent(self):
        """② `{budget: 9, ttl: 41}`: record received ttl 41 and budget 9 —
        not 40, which is what this peer's dispatch leaves after its own
        decrement — on the suspended entry's chain."""
        b = await self._resume_into_record({"budget": 9, "ttl": 41}, "rb2r-two")
        assert b is not None, "record reported no bounds"
        assert (b.get("ttl"), b.get("budget"), b.get("chain_id")) == (41, 9, "rb2r-two"), b

    @pytest.mark.asyncio
    async def test_partial_bounds_arrive_with_the_resumes_default_ttl(self):
        """① `{budget: 7, chain_id: other}`: budget 7, the ttl the resume
        seeded (the peer's default), and the suspended entry's chain_id."""
        b = await self._resume_into_record(
            {"budget": 7, "chain_id": "validate-rb2r-other"}, "rb2r-one",
        )
        assert b is not None, "record reported no bounds"
        assert b.get("chain_id") == "rb2r-one", b
        assert b.get("budget") == 7, b
        assert isinstance(b.get("ttl"), int), b


class TestResumeMerge1TheResolutionMergesAsMergeMode:
    """RESUME-MERGE-1 (R3)."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(("stored", "resolution"), [
        ({"a": 1, "b": 1}, 5),
        ("x", {"b": 2}),
    ])
    async def test_a_non_map_on_either_side_is_invalid_params(
        self, wire, stored, resolution,
    ):
        peer, conn, recorder = wire
        path = _suspend(peer, f"rm1-{type(stored).__name__}", stored)
        resp = await _resume(conn, peer, {"resolution": resolution}, path)

        assert int(resp.status) == 400, resp.result
        assert _code(resp) == "invalid_params", resp.result
        assert _bound(peer, path)
        assert recorder.seen == []

    @pytest.mark.asyncio
    async def test_control_the_resolutions_keys_win(self, wire):
        peer, conn, recorder = wire
        path = _suspend(peer, "rm1-control", {"a": 1, "b": 1})
        resp = await _resume(conn, peer, {"resolution": {"b": 2, "c": 3}}, path)

        assert int(resp.status) == 200, resp.result
        assert _params(recorder.seen[0]) == {"a": 1, "b": 2, "c": 3}


class TestResumeChain1AnEntryNotOfItsTypeIsNotSuspended:
    """RESUME-CHAIN-1 (CONTINUATION resume draft Am. 1 §9.2, §9.6; R-N3): an
    entry whose data does not satisfy §2.4's type is `400 not_suspended`,
    judged before the delete, so it stays bound and the target receives
    nothing. `chain_id` is identity (core §3.11), never invented."""

    @pytest.mark.asyncio
    async def test_an_entry_with_no_chain_id_is_not_suspended_and_stays_bound(self, wire):
        """The row's input: bound by `tree:put` with no `chain_id`. Red before
        §9.2: dispatched (`200`), on no chain at all, and the entry spent."""
        peer, conn, recorder = wire
        path = _suspend(peer, "rc1", {"m": 1}, edit=lambda d: d.pop("chain_id"))
        resp = await _resume(conn, peer, {}, path)

        assert int(resp.status) == 400, resp.result
        assert _code(resp) == "not_suspended", resp.result
        assert _bound(peer, path), "a refused resume consumed the suspended entry"
        assert recorder.seen == [], "the target received the dispatch"

    @pytest.mark.asyncio
    @pytest.mark.parametrize(("arm", "edit"), [
        ("no-author", lambda d: d.pop("original_author")),
        ("no-at", lambda d: d.pop("suspended_at")),
        ("no-reason", lambda d: d.pop("reason")),
        ("chain-not-string", lambda d: d.update(chain_id=5)),
        ("author-not-hash", lambda d: d.update(original_author="x")),
    ])
    async def test_every_required_member_with_its_type(self, wire, arm, edit):
        """*"a missing `chain_id`, `original_author` or `suspended_at`
        included"* — every member §2.4 requires, with its declared type."""
        peer, conn, recorder = wire
        path = _suspend(peer, f"rc1-{arm}", {"m": 1}, edit=edit)
        resp = await _resume(conn, peer, {}, path)

        assert int(resp.status) == 400, resp.result
        assert _code(resp) == "not_suspended", resp.result
        assert _bound(peer, path)
        assert recorder.seen == []

    @pytest.mark.asyncio
    async def test_control_the_same_entry_with_a_chain_id_runs_on_it(self, wire):
        """*"the same entry with a `chain_id`: dispatched, on that
        `chain_id`"*."""
        peer, conn, recorder = wire
        path = _suspend(peer, "rc1-control", {"m": 1}, chain_id="rc1-the-chain")
        resp = await _resume(conn, peer, {}, path)

        assert int(resp.status) == 200, resp.result
        assert len(recorder.seen) == 1
        assert recorder.seen[0]["bounds"].chain_id == "rc1-the-chain"
        assert not _bound(peer, path)

    @pytest.mark.asyncio
    async def test_abandon_still_takes_an_entry_by_its_type_name(self, wire):
        """§9.2 restates resume's step 3 only; §3.8 `abandon` is unchanged
        (the draft's §5), so an operator can still clear such an entry."""
        peer, conn, _ = wire
        path = _suspend(peer, "rc1-abandon", {"m": 1}, edit=lambda d: d.pop("chain_id"))
        resp = await conn.execute(
            f"entity://{peer.peer_id}/system/continuation", "abandon",
            {"type": "system/continuation/abandon-request", "data": {}},
            resource={"targets": [path]},
        )

        assert int(resp.status) == 200, resp.result
        assert not _bound(peer, path)


# ---------------------------------------------------------------------------
# RESUME-DELIVER-1 (R4): the token is minted before the delete
# ---------------------------------------------------------------------------


def _resume_ctx(
    peer, path: str, dispatched: list[str], *, expired_capability: bool = False,
) -> HandlerContext:
    """A resume driven at the handler, with a dispatcher that records what it
    dispatched, so the only thing between the request and the delete is the
    one rule under test.

    Default: **the peer's own act** (no capability, ``origin=PEER``), which
    the resumer bound skips (§3.6a: an own act is bounded by what it
    declares), leaving the §3.6a mint itself to refuse. ``expired_capability``:
    a caller presenting a whole-store capability whose window has closed —
    the bound passes (it covers every local inbox), and the mint, bounded by
    that window, cannot be made."""

    async def dispatcher(uri, operation, *args, **kwargs):
        dispatched.append(operation)
        return ExecuteResult(status=200, result={"type": "primitive/any", "data": 1})

    capability: dict[str, Any] | None = None
    if expired_capability:
        now = int(time.time() * 1000)
        capability = {
            "grants": [{
                "handlers": {"include": ["*"]},
                "resources": {"include": ["*"]},
                "operations": {"include": ["*"]},
            }],
            "created_at": now - 60_000,
            "expires_at": now - 1_000,
        }
    return HandlerContext(
        local_peer_id=peer.peer_id,
        remote_peer_id=peer.peer_id,
        handler_grant={},
        caller_capability=capability,
        origin=DispatchOrigin.PEER,
        emit_pathway=peer.emit_pathway,
        keypair=peer.keypair,
        resource_targets=[path],
        handler_pattern_for=peer._handler_pattern_for,
        _execute_dispatcher=dispatcher,
    )


async def _resume_in_process(peer, path: str, request: dict, ctx: HandlerContext):
    return await continuation_handler(
        CONTINUATION_HANDLER_PATTERN, "resume",
        {"type": "system/continuation/resume-request", "data": request}, ctx,
    )


class TestResumeDeliver1TheTokenIsMintedBeforeTheDelete:
    @pytest.mark.asyncio
    async def test_a_closed_window_refuses_and_spends_nothing(self, wire):
        """§3.6a's mint is bounded by the resumer's window; it has closed, so
        no token can be minted — core §6.2 *Mints at a caller's request* rule
        2, `403 capability_expired`. Red before R4: the entry was deleted and
        the target dispatched, and only then did the mint fail, so the
        resumer was answered `202` for a delivery that was never made."""
        peer, _, _ = wire
        path = _suspend(peer, "rd1-expired", {"m": 1})
        dispatched: list[str] = []
        resp = await _resume_in_process(
            peer, path, {"deliver_to": {"uri": "system/inbox/rd1-expired"}},
            _resume_ctx(peer, path, dispatched, expired_capability=True),
        )

        assert resp["status"] == 403, resp
        assert resp["result"]["data"]["code"] == "capability_expired", resp
        assert _bound(peer, path), "the resume consumed the entry before it minted"
        assert dispatched == []

    @pytest.mark.asyncio
    async def test_control_without_deliver_to_the_same_context_dispatches(self, wire):
        """The window bounds only the mint: the same resume with no
        `deliver_to` dispatches and answers the dispatch's response (R5)."""
        peer, _, _ = wire
        path = _suspend(peer, "rd1-expired-control", {"m": 1})
        dispatched: list[str] = []
        resp = await _resume_in_process(
            peer, path, {}, _resume_ctx(peer, path, dispatched, expired_capability=True),
        )

        assert resp["status"] == 200, resp
        assert resp["result"] == {"type": "primitive/any", "data": 1}
        assert dispatched == ["run"]
        assert not _bound(peer, path)

    @pytest.mark.asyncio
    async def test_a_token_the_mint_cannot_make_is_refused_before_the_delete(self, wire):
        """A-RS-1 (1), the resume draft's Am. 1 §9.4: *"Every refusal, cannot
        mint included, precedes the delete."* The peer's own resume skips the
        resumer bound, so the §3.6a mint is the only thing that can refuse a
        `deliver_to` naming a pattern (one path, one operation, [MUST]): `403
        scope_exceeds_authority`, the entry still bound and nothing
        dispatched."""
        peer, _, _ = wire
        path = _suspend(peer, "rd1-cannot-mint", {"m": 1})
        dispatched: list[str] = []
        resp = await _resume_in_process(
            peer, path,
            {"deliver_to": {"uri": f"entity://{peer.peer_id}/system/inbox/*"}},
            _resume_ctx(peer, path, dispatched),
        )

        assert resp["status"] == 403, resp
        assert resp["result"]["data"]["code"] == "scope_exceeds_authority", resp
        assert _bound(peer, path), "the resume consumed the entry before it minted"
        assert dispatched == []

    @pytest.mark.asyncio
    async def test_another_peers_inbox_is_refused_before_the_delete(self, wire):
        """§3.6a mints *"from its own authority over the inbox it owns"*, so
        no token can name another peer's: CONTINUATION resume draft Am. 1
        §9.1 — `400 missing_deliver_token`, the entry still bound, for the
        peer's own resume too, which skips the resumer bound. Red before R4:
        the entry was deleted and the target dispatched; red before §9.1:
        `403 scope_exceeds_authority` (SA-PY-165)."""
        peer, _, _ = wire
        path = _suspend(peer, "rd1-foreign-own", {"m": 1})
        dispatched: list[str] = []
        other = Keypair.generate().peer_id
        resp = await _resume_in_process(
            peer, path,
            {"deliver_to": {"uri": f"entity://{other}/system/inbox/x"}},
            _resume_ctx(peer, path, dispatched),
        )

        assert resp["status"] == 400, resp
        assert resp["result"]["data"]["code"] == "missing_deliver_token", resp
        assert _bound(peer, path)
        assert dispatched == []

    @pytest.mark.asyncio
    async def test_control_this_peers_inbox_from_the_same_context_is_delivered(self, wire):
        peer, _, _ = wire
        path = _suspend(peer, "rd1-own-ctx", {"m": 1})
        dispatched: list[str] = []
        resp = await _resume_in_process(
            peer, path,
            {"deliver_to": {"uri": f"entity://{peer.peer_id}/system/inbox/rd1-own-ctx"}},
            _resume_ctx(peer, path, dispatched),
        )

        assert resp["status"] == 202, resp
        # The resumed `run`, then this host's delivery of its result.
        assert dispatched == ["run", "receive"]
        assert not _bound(peer, path)

    @pytest.mark.asyncio
    async def test_over_the_wire_another_peers_inbox_is_refused(self, wire):
        """RESUME-DELIVER-1 ③ (CONTINUATION resume draft Am. 1 §9.1, §9.6):
        the same `deliver_to` from a remote resumer is `400
        missing_deliver_token`, the entry still bound and the target
        untouched. Red before §9.1: the resumer bound refused it `403
        scope_exceeds_authority`."""
        peer, conn, recorder = wire
        path = _suspend(peer, "rd1-foreign", {"m": 1})
        other = Keypair.generate().peer_id
        resp = await _resume(
            conn, peer,
            {"deliver_to": {"uri": f"entity://{other}/system/inbox/x",
                            "operation": "receive"}},
            path,
        )

        assert int(resp.status) == 400, resp.result
        assert _code(resp) == "missing_deliver_token", resp.result
        assert _bound(peer, path)
        assert recorder.seen == []

    @pytest.mark.asyncio
    async def test_over_the_wire_at_a_path_holding_no_entry_it_is_still_missing_deliver_token(
        self, wire,
    ):
        """RESUME-DELIVER-1 ③ at a path holding no entry: *"also `400
        missing_deliver_token`, not `404`"* — the `deliver_to` is the
        request's, judged before the entry is read (Am. 1 §9.5). Red before
        §9.1: `404 not_found`."""
        peer, conn, _ = wire
        other = Keypair.generate().peer_id
        resp = await _resume(
            conn, peer,
            {"deliver_to": {"uri": f"entity://{other}/system/inbox/x",
                            "operation": "receive"}},
            "system/continuation/suspended/judged-foreign-none",
        )

        assert int(resp.status) == 400, resp.result
        assert _code(resp) == "missing_deliver_token", resp.result

    @pytest.mark.asyncio
    async def test_under_a_capability_covering_every_path_it_is_still_missing_deliver_token(
        self, wire,
    ):
        """③'s input exactly: *"the resumer's capability covers every
        path"* — `receive` on `/*/*` — and no capability makes another
        peer's inbox mintable (Am. 1 §9.1). Red before §9.1: the bound
        passed, and only the mint refused, `403 scope_exceeds_authority`."""
        peer, _, _ = wire
        path = _suspend(peer, "rd1-foreign-all", {"m": 1})
        dispatched: list[str] = []
        ctx = _resume_ctx(peer, path, dispatched)
        ctx.origin = DispatchOrigin.REQUEST
        ctx.caller_capability = {
            "grants": [{
                "handlers": {"include": ["*"]},
                "resources": {"include": ["/*/*"]},
                "operations": {"include": ["*"]},
            }],
            "created_at": int(time.time() * 1000) - 1_000,
        }
        other = Keypair.generate().peer_id
        resp = await _resume_in_process(
            peer, path,
            {"deliver_to": {"uri": f"entity://{other}/system/inbox/x",
                            "operation": "receive"}},
            ctx,
        )

        assert resp["status"] == 400, resp
        assert resp["result"]["data"]["code"] == "missing_deliver_token", resp
        assert _bound(peer, path)
        assert dispatched == []

    @pytest.mark.asyncio
    async def test_a_resumer_with_no_authority_is_answered_for_the_request_first(
        self, wire,
    ):
        """go's own defect (go `-10-b` §2 item 1): a caller with no authority
        got `403`. The foreign `deliver_to` is a property of the request,
        judged *"before Bounded by the installer reads the caller's
        authority"* (Am. 1 §9.1), so a resume presenting no capability on a
        dispatch that is not the peer's own act is `400
        missing_deliver_token` too. Red before: `403 capability_denied`."""
        peer, _, _ = wire
        path = _suspend(peer, "rd1-foreign-noauth", {"m": 1})
        dispatched: list[str] = []
        ctx = _resume_ctx(peer, path, dispatched)
        ctx.origin = DispatchOrigin.REQUEST
        other = Keypair.generate().peer_id
        resp = await _resume_in_process(
            peer, path,
            {"deliver_to": {"uri": f"entity://{other}/system/inbox/x"}},
            ctx,
        )

        assert resp["status"] == 400, resp
        assert resp["result"]["data"]["code"] == "missing_deliver_token", resp
        assert _bound(peer, path)
        assert dispatched == []

    @pytest.mark.asyncio
    async def test_control_with_no_authority_and_no_deliver_to_it_is_capability_denied(
        self, wire,
    ):
        """The control for the row above: the same context resuming without a
        `deliver_to` is still refused for having no authority, before the
        entry is read or consumed (core -C Am. 1)."""
        peer, _, _ = wire
        path = _suspend(peer, "rd1-noauth-control", {"m": 1})
        dispatched: list[str] = []
        ctx = _resume_ctx(peer, path, dispatched)
        ctx.origin = DispatchOrigin.REQUEST
        resp = await _resume_in_process(peer, path, {}, ctx)

        assert resp["status"] == 403, resp
        assert resp["result"]["data"]["code"] == "capability_denied", resp
        assert _bound(peer, path)
        assert dispatched == []

    @pytest.mark.asyncio
    async def test_control_this_peers_inbox_is_delivered(self, wire):
        peer, conn, recorder = wire
        path = _suspend(peer, "rd1-own", {"m": 1})
        resp = await _resume(
            conn, peer,
            {"deliver_to": {"uri": f"entity://{peer.peer_id}/system/inbox/rd1-own",
                            "operation": "receive"}},
            path,
        )

        assert int(resp.status) == 202, resp.result
        assert len(recorder.seen) == 1
        assert not _bound(peer, path)


# ---------------------------------------------------------------------------
# RESUME-AUTHOR-1 (Am. 1 §9.3): whoever writes a suspended entry writes every
# member §2.4 requires, and `original_author` is who began the chain
# ---------------------------------------------------------------------------


def _harness_dispatch_cap(conn, client: Keypair, peer, grants: list[dict]):
    """go's `CreateDispatchCapability`: a leaf the caller delegates from its
    connection capability to the host, which will dispatch it (§4.2)."""
    me = create_identity_entity(client)
    now = int(time.time() * 1000)
    cap = Entity(type="system/capability/token", data={
        "grants": grants,
        "granter": me.compute_hash(),
        "grantee": create_identity_entity(peer.keypair).compute_hash(),
        "parent": conn.capability["content_hash"],
        "created_at": now,
        "expires_at": now + 3_600_000,
    })
    sig = create_signature_entity(client, cap.compute_hash(), me.compute_hash())
    return cap, sig, me


class TestResumeAuthor1ADepthBrakeSuspensionCarriesItsOriginalAuthor:
    @pytest.mark.asyncio
    async def test_a_chain_this_caller_began_is_suspended_under_its_identity_and_resumes(
        self,
    ):
        """RESUME-AUTHOR-1 (CONTINUATION resume draft Am. 1 §9.3, §9.6), in
        go's shape (`…a_depth_brake_suspension_carries_its_original_author_and_resumes`):
        a standing continuation whose advance delivers to its own inbox path,
        kicked once by this caller (author X), runs to the §3.9 depth brake.
        The suspended entry carries `original_author` = X's identity hash and
        a `suspended_at`, and a resume of it is not refused `not_suspended`.
        """
        # X is not the host: `wire`'s connection authenticates with the
        # peer's own key, under which "the caller" and "this peer" coincide.
        # A debug-mode peer grants a stranger's connection what the
        # validator's holds.
        peer = (
            PeerBuilder().with_keypair(Keypair.generate())
            .with_all_handlers().debug_mode(True).build()
        )
        await peer.start("127.0.0.1", 0)
        client = Keypair.generate()
        port = peer._server.sockets[0].getsockname()[1]
        conn = await Connection.connect("127.0.0.1", port, client, accept_identity=accept_any_peer)
        try:
            await self._drive(peer, conn, client)
        finally:
            conn.close()
            await conn.wait_closed()
            await peer.stop()

    async def _drive(self, peer, conn, client: Keypair) -> None:
        cont_path = "system/inbox/ra1"
        cap, sig, me = _harness_dispatch_cap(conn, client, peer, [{
            "handlers": {"include": ["system/inbox"]},
            "resources": {"include": [f"/{peer.peer_id}/{cont_path}"]},
            "operations": {"include": ["receive"]},
        }])
        installed = await conn.execute(
            f"entity://{peer.peer_id}/system/continuation", "install",
            {"type": "system/continuation", "data": {
                "target": f"entity://{peer.peer_id}/system/inbox",
                "operation": "receive",
                "resource": {"targets": [cont_path]},
                "dispatch_capability": cap.compute_hash(),
            }},
            resource={"targets": [cont_path]},
            included=[cap.to_dict(include_hash=True), sig.to_dict(include_hash=True),
                      me.to_dict(include_hash=True)],
        )
        assert int(installed.status) == 200, installed.result

        tree = peer.emit_pathway.entity_tree
        root = "system/continuation/suspended/"
        before = set(tree.list_prefix(root))
        await conn.execute(
            f"entity://{peer.peer_id}/system/continuation", "advance",
            {"type": "system/continuation/advance-request", "data": {"result": {"ra1": 1}}},
            resource={"targets": [cont_path]},
        )
        # The continuation goes before anything is resumed, so a resumed
        # delivery lands in a mailbox and does not loop again.
        peer.emit_pathway.delete(tree.normalize_uri(cont_path), EmitContext.bootstrap())

        store = peer.emit_pathway.content_store
        found = [
            (uri, store.get(tree.get(uri)))
            for uri in tree.list_prefix(root) if uri not in before
        ]
        found = [(u, e) for u, e in found if e is not None and e.type == CONTINUATION_SUSPENDED_TYPE]
        assert found, "the chain reached no depth-brake suspension"
        uri, ent = found[0]
        assert ent.data.get("original_author") == me.compute_hash(), (
            "original_author is not the identity of the caller who began the "
            f"chain: {ent.data.get('original_author')!r}"
        )
        at = ent.data.get("suspended_at")
        assert isinstance(at, int) and not isinstance(at, bool) and at > 0, ent.data

        resp = await _resume(conn, peer, {}, uri)
        assert not (int(resp.status) == 400 and _code(resp) == "not_suspended"), resp.result


# ---------------------------------------------------------------------------
# Core -N rule 4 on the result deliver_token a resume mints
# ---------------------------------------------------------------------------


def _resumer_leaf(conn, peer, sp: str, inbox: str, caveats: dict | None):
    """go's `mintSelfChain` leaf: delegated from the connection capability,
    covering `resume` on the suspended path, `run` on the target and
    `receive` on one inbox path, with ``caveats`` as its
    `delegation_caveats`. Returns the leaf and the bundle that carries its
    chain."""
    me = create_identity_entity(conn.keypair)
    abs_ = lambda p: f"/{peer.peer_id}/{p}"  # noqa: E731
    data: dict[str, Any] = {
        "grants": [
            {"handlers": {"include": ["system/continuation"]},
             "resources": {"include": [abs_(sp)]},
             "operations": {"include": ["resume"]}},
            {"handlers": {"include": [TARGET]},
             "resources": {"include": [abs_("*")]},
             "operations": {"include": ["run"]}},
            {"handlers": {"include": ["system/inbox"]},
             "resources": {"include": [abs_(inbox)]},
             "operations": {"include": ["receive"]}},
        ],
        "granter": me.compute_hash(),
        "grantee": me.compute_hash(),
        "parent": conn.capability["content_hash"],
        "created_at": int(time.time() * 1000) - 1_000,
    }
    if caveats is not None:
        data["delegation_caveats"] = caveats
    leaf = Entity(type="system/capability/token", data=data)
    sig = create_signature_entity(conn.keypair, leaf.compute_hash(), me.compute_hash())
    bundle = [
        leaf.to_dict(include_hash=True), sig.to_dict(include_hash=True),
        me.to_dict(include_hash=True), conn.capability, *(conn.capability_chain or []),
    ]
    return leaf, bundle


def _delivered(peer, inbox: str) -> list[str]:
    tree = peer.emit_pathway.entity_tree
    return tree.list_prefix(f"{inbox}/")


class TestTheResumeDeliverTokenIsBoundedByTheResumersDelegationCaveats:
    """go's row `continuations.resume_deliver_token_is_bounded_by_the_resumers_delegation_caveats`:
    core `-N` rule 4 and its Am. 1 §10.5, §10.7 (a mint at a caller's request
    stands as a child of the caller's presented leaf, whichever handler makes
    it) on CONTINUATION §3.6a's result deliver_token, whose *Bounded by the
    installer* is rules 1–4. Every refusal precedes the delete (the resume
    draft's Am. 1 §9.4)."""

    async def _resume_under(self, wire, arm: str, caveats: dict | None):
        peer, conn, recorder = wire
        sp = _suspend(peer, f"rdc-{arm}", {"m": 1})
        inbox = f"system/inbox/rdc-{arm}"
        leaf, bundle = _resumer_leaf(conn, peer, sp, inbox, caveats)
        resp = await conn.execute(
            f"entity://{peer.peer_id}/system/continuation", "resume",
            {"type": "system/continuation/resume-request", "data": {
                "deliver_to": {"uri": f"entity://{peer.peer_id}/{inbox}",
                               "operation": "receive"},
            }},
            resource={"targets": [sp]},
            capability_override=leaf.to_dict(include_hash=True),
            capability_chain_override=bundle,
        )
        return peer, recorder, sp, inbox, resp

    @pytest.mark.asyncio
    async def test_under_a_leaf_carrying_no_delegation_it_is_capability_denied(self, wire):
        """The token would stand as a child of the resumer's leaf, which
        forbids one: `403 capability_denied`, the entry still bound, the
        target untouched and nothing delivered. Red before: delivered (`202`)
        under a caveat-free token."""
        peer, recorder, sp, inbox, resp = await self._resume_under(
            wire, "nodeleg", {"no_delegation": True},
        )

        assert int(resp.status) == 403, resp.result
        assert _code(resp) == "capability_denied", resp.result
        # The refusal is the mint's, not the dispatcher's chain check.
        assert "deliver_token" in resp.result["data"].get("message", ""), resp.result
        assert _bound(peer, sp), "a refused resume consumed the suspended entry"
        assert recorder.seen == []
        assert _delivered(peer, inbox) == []

    @pytest.mark.asyncio
    async def test_under_a_leaf_with_no_depth_left_it_is_capability_denied(self, wire):
        """`max_delegation_depth: 0` on the leaf: a child of it is one hop
        too deep (§5.7 `mint_caveats`)."""
        peer, recorder, sp, inbox, resp = await self._resume_under(
            wire, "depth0", {"max_delegation_depth": 0},
        )

        assert int(resp.status) == 403, resp.result
        assert _code(resp) == "capability_denied", resp.result
        assert "deliver_token" in resp.result["data"].get("message", ""), resp.result
        assert _bound(peer, sp)
        assert recorder.seen == []

    @pytest.mark.asyncio
    async def test_control_the_same_leaf_without_caveats_delivers(self, wire):
        peer, recorder, sp, inbox, resp = await self._resume_under(wire, "control", None)

        assert int(resp.status) == 202, resp.result
        assert len(recorder.seen) == 1
        assert not _bound(peer, sp)
        assert _delivered(peer, inbox), "nothing was delivered to the resumer's inbox"


class TestTheResumeDeliverTokenCarriesWhatRule4Gives:
    """What the minted token carries (core `-N` rule 4): the
    `max_delegation_depth` that remains below the resumer's leaf, and an
    `expires_at` within its least `max_delegation_ttl`."""

    @pytest.mark.asyncio
    async def test_the_token_carries_the_depth_that_remains_and_the_ttl_clamp(self, wire):
        peer, _, _ = wire
        path = _suspend(peer, "rdc-carry", {"m": 1})
        seen: list[tuple[str, Any]] = []

        async def dispatcher(uri, operation, params, capability, *args, **kwargs):
            seen.append((operation, capability))
            return ExecuteResult(status=200, result={"type": "primitive/any", "data": 1})

        ctx = _resume_ctx(peer, path, [])
        ctx._execute_dispatcher = dispatcher
        ctx.origin = DispatchOrigin.REQUEST
        ctx.caller_capability = {
            "grants": [{
                "handlers": {"include": ["*"]},
                "resources": {"include": ["*"]},
                "operations": {"include": ["*"]},
            }],
            "created_at": int(time.time() * 1000) - 1_000,
            "delegation_caveats": {"max_delegation_depth": 3, "max_delegation_ttl": 60_000},
        }
        resp = await _resume_in_process(
            peer, path,
            {"deliver_to": {"uri": f"entity://{peer.peer_id}/system/inbox/rdc-carry"}},
            ctx,
        )

        assert resp["status"] == 202, resp
        delivery = [cap for op, cap in seen if op == "receive"]
        assert delivery, seen
        token = delivery[0]
        token = token.get("data", token) if isinstance(token, dict) else token
        assert token["delegation_caveats"] == {"max_delegation_depth": 2}, token
        assert token["expires_at"] <= token["created_at"] + 60_000, token

    @pytest.mark.asyncio
    async def test_control_a_leaf_with_no_caveats_mints_a_token_with_none(self, wire):
        peer, _, _ = wire
        path = _suspend(peer, "rdc-carry-none", {"m": 1})
        seen: list[tuple[str, Any]] = []

        async def dispatcher(uri, operation, params, capability, *args, **kwargs):
            seen.append((operation, capability))
            return ExecuteResult(status=200, result={"type": "primitive/any", "data": 1})

        ctx = _resume_ctx(peer, path, [])
        ctx._execute_dispatcher = dispatcher
        ctx.origin = DispatchOrigin.REQUEST
        ctx.caller_capability = {
            "grants": [{
                "handlers": {"include": ["*"]},
                "resources": {"include": ["*"]},
                "operations": {"include": ["*"]},
            }],
            "created_at": int(time.time() * 1000) - 1_000,
        }
        resp = await _resume_in_process(
            peer, path,
            {"deliver_to": {"uri": f"entity://{peer.peer_id}/system/inbox/rdc-carry-none"}},
            ctx,
        )

        assert resp["status"] == 202, resp
        token = [cap for op, cap in seen if op == "receive"][0]
        token = token.get("data", token) if isinstance(token, dict) else token
        assert "delegation_caveats" not in token, token
        assert token["expires_at"] > token["created_at"] + 60_000, token
