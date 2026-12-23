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
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.bounds import DEFAULT_TTL
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_handlers.continuation import (
    CONTINUATION_HANDLER_PATTERN,
    CONTINUATION_SUSPENDED_TYPE,
    continuation_handler,
)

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
    conn = await Connection.connect("127.0.0.1", port, peer.keypair)
    try:
        yield peer, conn, recorder
    finally:
        conn.close()
        await conn.wait_closed()
        await peer.stop()


def _suspend(peer, arm: str, params: Any = None, *, chain_id: str | None = None) -> str:
    """Bind a suspended `run` of :data:`TARGET` (§2.4), on a chain the request
    never names."""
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
    async def test_another_peers_inbox_is_refused_before_the_delete(self, wire):
        """§3.6a mints *"from its own authority over the inbox it owns"*, so
        no token can name another peer's. The peer's own resume skips the
        resumer bound, so the mint is what refuses: `403
        scope_exceeds_authority`, the entry still bound (go answers `400
        missing_deliver_token`; the draft names no code — routed). Red before
        R4: the entry was deleted, the target dispatched, and the result
        handed to another peer's inbox under no token."""
        peer, _, _ = wire
        path = _suspend(peer, "rd1-foreign-own", {"m": 1})
        dispatched: list[str] = []
        other = Keypair.generate().peer_id
        resp = await _resume_in_process(
            peer, path,
            {"deliver_to": {"uri": f"entity://{other}/system/inbox/x"}},
            _resume_ctx(peer, path, dispatched),
        )

        assert resp["status"] == 403, resp
        assert resp["result"]["data"]["code"] == "scope_exceeds_authority", resp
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
        """The same `deliver_to` from a remote resumer: the resumer bound
        refuses it first (already so before R4), with the entry still bound."""
        peer, conn, recorder = wire
        path = _suspend(peer, "rd1-foreign", {"m": 1})
        other = Keypair.generate().peer_id
        resp = await _resume(
            conn, peer,
            {"deliver_to": {"uri": f"entity://{other}/system/inbox/x",
                            "operation": "receive"}},
            path,
        )

        assert int(resp.status) == 403, resp.result
        assert _code(resp) == "scope_exceeds_authority", resp.result
        assert _bound(peer, path)
        assert recorder.seen == []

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
