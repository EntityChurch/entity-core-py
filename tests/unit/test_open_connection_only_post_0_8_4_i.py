"""post-0.8.4 core -I — the mark in process: inherited, never cleared, local only.

The wire rows are `tests/integration/test_open_connection_only_post_0_8_4_i.py`.
These are the parts a socket cannot isolate: that nothing a handler passes
clears the mark, that a transport error on rung 1's send still demotes and its
redispatch never dials (NETWORK §10.4, row NET-OPEN-ONLY-2's mechanism), and
the SDK surface a host's timer pass starts from.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import ExecuteResult, HandlerContext
from entity_core.peer import NoOpenConnectionError, PeerBuilder
from entity_core.sdk import ConnectionDispatcher, HandlerContextDispatcher
from entity_sdk import EntityClient, HandlerUndeclared, NoOpenConnection
from entity_sdk.errors import error_for_status

KP = Keypair.generate()
_PEER = PeerBuilder().with_keypair(KP).build()


class _Recorder:
    """A dispatcher double that records the mark each call carried."""

    def __init__(self) -> None:
        self.marks: list[bool] = []

    async def __call__(self, *args: Any, **kwargs: Any) -> ExecuteResult:
        self.marks.append(kwargs.get("open_connection_only", False))
        return ExecuteResult(status=200, result={"type": "primitive/any", "data": None})


def _ctx(dispatcher: _Recorder, *, marked: bool = False) -> HandlerContext:
    return HandlerContext(
        local_peer_id=KP.peer_id, remote_peer_id=KP.peer_id,
        handler_grant={"grants": []}, caller_capability={"grants": []},
        emit_pathway=_PEER.emit_pathway, open_connection_only=marked,
        _execute_dispatcher=dispatcher,
    )


class TestTheContextCarriesTheMark:
    def test_a_marked_context_marks_every_kind_of_sub_dispatch(self):
        rec = _Recorder()
        ctx = _ctx(rec, marked=True)

        async def run():
            await ctx.execute("system/tree", "get")
            await ctx.execute_with_capability("system/tree", "get")

        asyncio.run(run())
        assert rec.marks == [True, True]

    @pytest.mark.parametrize("marked", [True, False])
    def test_a_result_delivery_to_deliver_to_inherits_it(self, marked):
        """arch's open-only SDK draft §6 row SDK-OPEN-ONLY-4, at py's one road.

        S1: *"Every sub-dispatch inherits it, at any depth, and so does the
        delivery of the call's own result to its `deliver_to`."* py's SDK
        `execute` takes no `deliver_to`, so the kernel delivers a result only
        where a handler calls :meth:`HandlerContext.deliver_async`. Under a
        marked context that delivery carries the mark; unmarked, it carries
        none.
        """
        from entity_core.protocol.delivery import DeliverySpec

        rec = _Recorder()
        ctx = _ctx(rec, marked=marked)
        asyncio.run(ctx.deliver_async(
            "r-1", 200, None,
            deliver_to=DeliverySpec(uri=f"entity://{KP.peer_id}/system/inbox/r"),
        ))
        assert rec.marks == [marked], (
            "the delivery of the call's own result to its deliver_to did not "
            "inherit the open-only mark (arch's open-only SDK draft, S1)"
        )

    def test_nothing_a_handler_passes_clears_it(self):
        rec = _Recorder()
        ctx = _ctx(rec, marked=True)
        asyncio.run(ctx.execute("system/tree", "get", open_connection_only=False))
        assert rec.marks == [True], "a handler removed the mark (post-0.8.4 -I I1)"

    def test_a_handler_may_add_it_to_one_sub_request(self):
        rec = _Recorder()
        ctx = _ctx(rec)

        async def run():
            await ctx.execute("system/tree", "get", open_connection_only=True)
            await ctx.execute("system/tree", "get")

        asyncio.run(run())
        assert rec.marks == [True, False]

    def test_marking_copies_and_leaves_the_original_unmarked(self):
        rec = _Recorder()
        ctx = _ctx(rec)
        marked = ctx.marked_open_connection_only()
        assert marked.open_connection_only and not ctx.open_connection_only
        asyncio.run(marked.execute("system/tree", "get"))
        assert rec.marks == [True]

    def test_an_unmarked_context_passes_nothing_to_a_dispatcher_that_predates_it(self):
        """The kwarg rides only when set, so older doubles are called as before."""
        seen: list[dict] = []

        async def old(*args, **kwargs):
            seen.append(kwargs)
            return ExecuteResult(status=200)

        asyncio.run(_ctx(old).execute("system/tree", "get"))  # type: ignore[arg-type]
        assert "open_connection_only" not in seen[0]


class _FailingEndpoint:
    """A pooled session believed active whose send fails under it."""

    is_closed = False

    def __init__(self, cause: BaseException | None = None) -> None:
        self.sends = 0
        self.cause = cause or ConnectionResetError("severed without a close reaching us")

    async def execute(self, *args: Any, **kwargs: Any):
        self.sends += 1
        raise self.cause

    async def aclose(self) -> None:
        return None

    def close(self) -> None:
        return None


class _AcceptedSession:
    """A live session the target opened to us (the rung-1 inbound arm)."""

    def __init__(self, remote_peer_id: str) -> None:
        self.remote_peer_id = remote_peer_id
        self.conn_state = None
        self.sends = 0

    async def execute(self, *args: Any, **kwargs: Any):
        self.sends += 1
        return SimpleNamespace(status=200, result={"type": "primitive/any", "data": "ok"})


def _with_accepted_session(peer: Any, b: str, monkeypatch: Any) -> _AcceptedSession:
    accepted = _AcceptedSession(b)

    async def no_wait(*args: Any, **kwargs: Any) -> None:
        return None

    monkeypatch.setattr(peer, "_await_reciprocal_grant", no_wait)
    monkeypatch.setattr(peer, "_inbound_for_reentry", lambda pid: accepted if pid == b else None)
    return accepted


class TestATransportErrorUnderTheMark:
    """NET-OPEN-ONLY-2 (core 0.8.4.12 §6.8, NETWORK 1.25 §10.4; arch `-08-n` §2).

    A marked send that fails answers the transport's code, ``connection_broken``
    or ``recv_timeout``, as an unmarked send does: the target may have admitted
    it, so *"no frame was sent"* would be false. The seam still demotes, and
    nothing resends it (§6.11(c)). py made a second pass through step 1a here,
    which answered ``503 no_open_connection`` or sent the request again over
    an accepted session.
    """

    @pytest.mark.asyncio
    async def test_the_failed_send_is_demoted_and_answers_connection_broken(self, monkeypatch):
        peer = PeerBuilder().with_keypair(Keypair.generate()).build()
        b = Keypair.generate().peer_id
        endpoint = _FailingEndpoint()
        peer._remote_pool._connections[b] = endpoint  # type: ignore[assignment]

        demoted: list[str] = []
        real_demote = peer._remote_pool.demote_on_transport_error

        def spy_demote(peer_id, failed, cause):
            demoted.append(peer_id)
            real_demote(peer_id, failed, cause)

        async def no_dial(*args, **kwargs):
            raise AssertionError("a failed send under the mark dialed")

        monkeypatch.setattr(peer._remote_pool, "demote_on_transport_error", spy_demote)
        monkeypatch.setattr(peer._remote_pool, "get_connection", no_dial)

        result = await peer._remote_execute(
            f"entity://{b}/system/tree", "get", None, open_connection_only=True,
        )

        assert endpoint.sends == 1
        assert demoted == [b], (
            "the transport error under the mark was not demoted — a peer's "
            "status would depend on which dispatch touched the dead session "
            "(NETWORK §10.4)"
        )
        assert (result.status, result.code) == (503, "connection_broken"), result

    @pytest.mark.asyncio
    async def test_a_deadline_under_the_mark_answers_recv_timeout(self):
        peer = PeerBuilder().with_keypair(Keypair.generate()).build()
        b = Keypair.generate().peer_id
        peer._remote_pool._connections[b] = _FailingEndpoint(TimeoutError())  # type: ignore[assignment]
        result = await peer._remote_execute(
            f"entity://{b}/system/tree", "get", None, open_connection_only=True,
        )
        assert (result.status, result.code) == (503, "recv_timeout"), result

    @pytest.mark.asyncio
    async def test_nothing_resends_it_over_an_accepted_session(self, monkeypatch):
        """Rust's case: a dead dialed session beside a live accepted one.

        The failed send answers ``connection_broken`` and is not sent again
        over the accepted session; the caller's next marked dispatch, a new
        request, goes over it.
        """
        peer = PeerBuilder().with_keypair(Keypair.generate()).build()
        b = Keypair.generate().peer_id
        endpoint = _FailingEndpoint()
        peer._remote_pool._connections[b] = endpoint  # type: ignore[assignment]
        accepted = _with_accepted_session(peer, b, monkeypatch)

        first = await peer._remote_execute(
            f"entity://{b}/system/tree", "get", None, open_connection_only=True,
        )
        assert (first.status, first.code) == (503, "connection_broken"), first
        assert accepted.sends == 0, "the failed request was sent a second time"

        second = await peer._remote_execute(
            f"entity://{b}/system/tree", "get", None, open_connection_only=True,
        )
        assert second.status == 200, second
        assert (endpoint.sends, accepted.sends) == (1, 1)

    @pytest.mark.asyncio
    async def test_unmarked_the_same_failure_answers_the_same_code(self):
        """The row's control: unmarked, the same code and the same demotion."""
        peer = PeerBuilder().with_keypair(Keypair.generate()).build()
        b = Keypair.generate().peer_id
        peer._remote_pool._connections[b] = _FailingEndpoint()  # type: ignore[assignment]
        result = await peer._remote_execute(f"entity://{b}/system/tree", "get", None)
        assert (result.status, result.code) == (503, "connection_broken"), result

        peer._remote_pool._connections[b] = _FailingEndpoint(TimeoutError())  # type: ignore[assignment]
        result = await peer._remote_execute(f"entity://{b}/system/tree", "get", None)
        assert (result.status, result.code) == (503, "recv_timeout"), result

    @pytest.mark.asyncio
    async def test_a_closed_pooled_session_is_not_open_and_is_left_in_place(self):
        """No status write and no eviction on the refusal (N3)."""
        peer = PeerBuilder().with_keypair(Keypair.generate()).build()
        b = Keypair.generate().peer_id
        endpoint = _FailingEndpoint()
        endpoint.is_closed = True
        peer._remote_pool._connections[b] = endpoint  # type: ignore[assignment]

        result = await peer._remote_execute(
            f"entity://{b}/system/tree", "get", None, open_connection_only=True,
        )

        assert (result.status, result.code) == (503, "no_open_connection")
        assert endpoint.sends == 0
        assert peer._remote_pool._connections.get(b) is endpoint


class TestTheOtherDialSites:
    @pytest.mark.asyncio
    async def test_ensure_connected_under_the_mark_dials_nothing(self, monkeypatch):
        peer = PeerBuilder().with_keypair(Keypair.generate()).build()

        async def no_dial(*args, **kwargs):
            raise AssertionError("ensure_connected dialed under the mark")

        monkeypatch.setattr(peer._remote_pool, "get_connection", no_dial)
        with pytest.raises(NoOpenConnectionError):
            await peer.ensure_connected(
                Keypair.generate().peer_id, open_connection_only=True,
            )

    @pytest.mark.asyncio
    async def test_the_relay_terminal_hop_under_the_mark_dials_nothing(self, monkeypatch):
        from entity_core.protocol.entity import Entity

        peer = PeerBuilder().with_keypair(Keypair.generate()).build()

        async def no_dial(*args, **kwargs):
            raise AssertionError("the terminal hop dialed under the mark")

        monkeypatch.setattr(peer._remote_pool, "get_connection", no_dial)
        inner = Entity(type="system/envelope", data={"root": {}, "included": []})
        delivered = await peer._relay_deliver_inner(
            Keypair.generate().peer_id, inner, open_connection_only=True,
        )
        assert delivered is False


class TestTheSdkSurface:
    def test_a_local_client_marks_every_operation(self):
        rec = _Recorder()
        client = EntityClient(HandlerContextDispatcher(_ctx(rec)), KP.peer_id)
        marked = client.open_connection_only()

        async def run():
            await marked.execute("system/tree", "get")
            await client.execute("system/tree", "get")

        asyncio.run(run())
        assert rec.marks == [True, False], "marking one client changed the other"

    def test_a_client_over_a_connection_has_nothing_to_mark(self):
        client = EntityClient(ConnectionDispatcher(object()), KP.peer_id)  # type: ignore[arg-type]
        with pytest.raises(RuntimeError, match="never crosses a wire"):
            client.open_connection_only()

    def test_the_refusal_is_its_own_error_type(self):
        err = error_for_status(503, None, code="no_open_connection", message="m")
        assert isinstance(err, NoOpenConnection)
        assert err.code == "no_open_connection"
        assert isinstance(error_for_status(503, None), HandlerUndeclared)

    def test_an_in_process_refusal_reaches_the_caller_with_its_code(self):
        async def refusing(*args, **kwargs):
            return ExecuteResult(status=503, code="no_open_connection", error="none open")

        client = EntityClient(HandlerContextDispatcher(_ctx(refusing)), KP.peer_id)  # type: ignore[arg-type]
        with pytest.raises(NoOpenConnection):
            asyncio.run(client.execute("system/tree", "get"))
