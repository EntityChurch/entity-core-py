"""post-0.8.4 core -I and NETWORK §10.4 — a dispatch that may not dial, on real sockets.

core `PROPOSAL-POST-0.8.4-I-A-DISPATCH-THAT-MAY-NOT-DIAL-PASSES-THE-MARK-TO-EVERY-SUB-DISPATCH-AND-NEVER-TO-THE-WIRE`
(DRAFT 1) and arch `PROPOSAL-EXTENSION-NETWORK-A-DISPATCH-MARKED-OPEN-CONNECTION-ONLY-TAKES-RUNG-ONE-AND-NEVER-DIALS`
(DRAFT 1), built ahead of their fold:

> While it is set, an outbound dispatch made under the context MUST NOT begin a
> session, or dial a transport, to reach its target: it is carried by a session
> already established with the target, in either direction, whose record is
> `active`, or it fails `503 no_open_connection`.

.. rubric:: How a dial is counted, and why every refusal row has a control

The mark is local, so each row is driven **at the marking peer A** and counted
**at the target B**: B's accept handler is wrapped before it listens, and every
transport connection it accepts is one dial. *"Zero dials"* is evidence only
where B would have accepted and counted one, so B's listener is published in
A's tree and each refusal row's control shows the count moving. A row that only
asserted the `503` would pass at a peer that refuses every remote dispatch.

Ports 19771–19779: free on this host (`ss -ltnp`) and in `tests/` when written.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.capability.grant import Grant
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder, liveness
from entity_core.protocol.auth import create_identity_entity
from entity_handlers.conformance import (
    DISPATCH_OUTBOUND_HANDLER_PATTERN,
    ECHO_HANDLER_PATTERN,
)

A_PORT, B_PORT, C_PORT = 19771, 19772, 19773

TARGET_HANDLER = "system/tree"
TARGET_OPERATION = "get"
TARGET_RESOURCE = "system/type/probe"

#: Longer than a dial to a loopback listener takes (go's oracle uses 1.5 s).
QUIET_S = 0.5


def _tree_get_grant() -> dict:
    return {
        "grants": [
            Grant.create(
                handlers=[TARGET_HANDLER],
                operations=[TARGET_OPERATION],
                resources=["/*/*"],
                peers=["*"],
            ).to_dict(),
        ],
    }


class _Counted:
    """A listening peer that counts the transport connections it accepts."""

    def __init__(self, peer, keypair):
        self.peer, self.keypair = peer, keypair
        self.accepts = 0
        handle = peer._handle_connection

        async def counting(reader, writer):
            self.accepts += 1
            await handle(reader, writer)

        peer._handle_connection = counting

    @property
    def peer_id(self) -> str:
        return self.keypair.peer_id

    @property
    def identity_hash(self) -> bytes:
        return create_identity_entity(self.keypair).compute_hash()


def _build(keypair, *, conformance: bool = False, grants=None):
    builder = PeerBuilder().with_keypair(keypair).with_all_handlers()
    if conformance:
        builder = builder.with_conformance_handlers()
    if grants is not None:
        builder = builder.with_grant_resolver(lambda _peer_id, _hash: grants)
    return builder.build()


async def _start(peer, port, keypair) -> _Counted:
    counted = _Counted(peer, keypair)
    await peer.start("127.0.0.1", port)
    return counted


def _publish(dialer, target: _Counted, port: int) -> None:
    """Put ``target``'s listener in ``dialer``'s tree, so a dial would land."""
    dialer.register_remote(
        target.peer_id, f"127.0.0.1:{port}",
        public_key=target.keypair.public_key_bytes(),
    )


async def _tree_get(peer_a, b_peer_id: str, *, marked: bool):
    return await peer_a._dispatch_local_execute(
        f"entity://{b_peer_id}/{TARGET_HANDLER}",
        TARGET_OPERATION,
        {"data": {"path": TARGET_RESOURCE}},
        _tree_get_grant(),
        None,
        None,
        resource_targets=[TARGET_RESOURCE],
        open_connection_only=marked,
    )


async def _maintain_peer(peer_a, b_peer_id: str, *, marked: bool, address: str | None = None):
    data = {"peer_id": b_peer_id}
    if address is not None:
        data["address"] = address
    return await peer_a._dispatch_local_execute(
        "system/network",
        "maintain-peer",
        {"type": "system/network/maintain-request", "data": data},
        {"grants": [Grant.create(
            handlers=["system/network"], operations=["maintain-peer"],
            resources=["/*/*"],
        ).to_dict()]},
        None,
        None,
        open_connection_only=marked,
    )


def _transport_profiles(peer) -> dict:
    return {
        path: h for path, h in peer.entity_tree._tree.items()
        if "/system/peer/transport/" in path
    }


def _status_hash(peer, counted: _Counted):
    path = peer.entity_tree.normalize_uri(liveness.peer_status_path(counted.identity_hash))
    return peer.entity_tree.get(path)


@pytest.fixture
async def a_and_b():
    a_kp, b_kp = Keypair.generate(), Keypair.generate()
    peer_a = _build(a_kp)
    peer_b = _build(b_kp, grants=[
        Grant.create(handlers=["*"], operations=["*"], resources=["/*/*"]),
    ])
    a = await _start(peer_a, A_PORT, a_kp)
    b = await _start(peer_b, B_PORT, b_kp)
    _publish(peer_a, b, B_PORT)
    try:
        yield a, b
    finally:
        await peer_a.stop()
        await peer_b.stop()


class TestNoSessionDialsNothing:
    """Rows I-1 (refusal) and NET-OPEN-ONLY-1, with the control."""

    @pytest.mark.asyncio
    async def test_a_marked_dispatch_with_no_session_is_refused_and_dials_nothing(
        self, a_and_b,
    ):
        a, b = a_and_b
        status_before = _status_hash(a.peer, b)

        marked = await _tree_get(a.peer, b.peer_id, marked=True)
        await asyncio.sleep(QUIET_S)

        assert (marked.status, marked.code) == (503, "no_open_connection"), marked
        assert b.accepts == 0, (
            f"B accepted {b.accepts} connection(s) from a dispatch marked "
            "open_connection_only (post-0.8.4 -I I1: it begins no session)"
        )
        # N3: the refusal is not a failure observation — no status write.
        assert _status_hash(a.peer, b) == status_before

        # The control: unmarked, the same dispatch dials, and B counts it.
        control = await _tree_get(a.peer, b.peer_id, marked=False)
        assert control.status in (200, 404), control
        assert b.accepts == 1, (
            "the control did not reach B — without a counted dial the zero "
            "above is not evidence"
        )

    @pytest.mark.asyncio
    async def test_an_open_session_carries_a_marked_dispatch(self, a_and_b):
        """Rows I-2 and NET-OPEN-ONLY-4(a): A dialed B, and the session is up."""
        a, b = a_and_b
        opened = await _tree_get(a.peer, b.peer_id, marked=False)
        assert opened.status in (200, 404), opened
        before = b.accepts

        marked = await _tree_get(a.peer, b.peer_id, marked=True)

        assert marked.status in (200, 404), (
            f"the marked dispatch over the open session answered {marked}; "
            "it is carried by a session already established"
        )
        assert b.accepts == before, "the marked dispatch dialed a second session"


class TestTheAcceptedSessionCarriesIt:
    """NET-OPEN-ONLY-4(b): B dialed A, A dialed nothing."""

    @pytest.mark.asyncio
    async def test_a_session_the_target_opened_carries_the_marked_dispatch(self):
        a_kp, b_kp = Keypair.generate(), Keypair.generate()
        wide = [Grant.create(handlers=["*"], operations=["*"], resources=["/*/*"])]
        peer_a = _build(a_kp, grants=wide)
        peer_b = _build(b_kp, grants=wide)
        a = await _start(peer_a, A_PORT, a_kp)
        b = await _start(peer_b, B_PORT, b_kp)
        _publish(peer_b, a, A_PORT)
        # A knows B's listener too, so a dial from A would be accepted and
        # counted: the zero below is evidence only because of this.
        _publish(peer_a, b, B_PORT)
        try:
            opened = await _tree_get(peer_b, a.peer_id, marked=False)
            assert opened.status in (200, 404), opened
            assert a.accepts == 1 and b.accepts == 0
            assert peer_a._remote_pool.open_connection(b.peer_id) is None

            marked = await _tree_get(peer_a, b.peer_id, marked=True)

            assert marked.status in (200, 404), (
                f"A refused ({marked}) with B's session to A open — under the "
                "mark that session MUST be used (NETWORK §10.4, N2)"
            )
            assert b.accepts == 0, "A dialed B instead of using B's session"
        finally:
            await peer_a.stop()
            await peer_b.stop()


class TestTheMarkReachesEverySubDispatch:
    """NET-OPEN-ONLY-3 / I-1: a local handler's remote leg inherits the mark.

    The root dispatch is LOCAL (the `dispatch-outbound` scaffold on A), and the
    scaffold makes the remote sub-dispatch itself, with no mark of its own. It
    is the falsifier for a peer that checks before its own dispatch and nowhere
    else.
    """

    @pytest.mark.asyncio
    async def test_a_handlers_remote_leg_under_a_marked_root_dials_nothing(self):
        a_kp, b_kp = Keypair.generate(), Keypair.generate()
        peer_a = _build(a_kp, conformance=True)
        peer_b = _build(b_kp, conformance=True, grants=[
            Grant.create(
                handlers=[ECHO_HANDLER_PATTERN], operations=["echo"],
                resources=[f"/*/{ECHO_HANDLER_PATTERN}"],
            ),
        ])
        await _start(peer_a, A_PORT, a_kp)
        b = await _start(peer_b, B_PORT, b_kp)
        _publish(peer_a, b, B_PORT)

        async def drive(marked: bool):
            # The ambient arm: no in-band credential. B's connect grant is the
            # credential PD-2 relaxes Dimension 4 on, so the unmarked control
            # dials to fetch it — and the marked root must not.
            return await peer_a._dispatch_local_execute(
                DISPATCH_OUTBOUND_HANDLER_PATTERN,
                "dispatch",
                {"type": "primitive/any", "data": {
                    "target": f"entity://{b.peer_id}/{ECHO_HANDLER_PATTERN}",
                    "operation": "echo",
                    "value": "open-connection-only",
                }},
                {"grants": [Grant.create(
                    handlers=[DISPATCH_OUTBOUND_HANDLER_PATTERN],
                    operations=["dispatch"],
                    resources=["/*/*"],
                ).to_dict()]},
                None,
                None,
                open_connection_only=marked,
            )

        try:
            marked = await drive(True)
            await asyncio.sleep(QUIET_S)
            assert b.accepts == 0, (
                f"B accepted {b.accepts} connection(s): the scaffold's remote "
                "leg did not inherit its root's mark (post-0.8.4 -I I1)"
            )
            # Relayed by the scaffold as itself, not wrapped as a 502. The
            # scaffold's `_error` body is the bare `{code, message}` in
            # process; the wire encoder types it.
            code = marked.code or (marked.result or {}).get("code")
            assert (marked.status, code) == (503, "no_open_connection"), marked

            control = await drive(False)
            assert b.accepts == 1, "the unmarked control did not reach B"
            assert control.status == 200, control
        finally:
            await peer_a.stop()
            await peer_b.stop()


class TestTheMarkNeverReachesTheWire:
    """I-3 / NET-OPEN-ONLY-5: B serves A's marked request under its own context."""

    @pytest.mark.asyncio
    async def test_the_peer_serving_a_marked_request_dials_as_it_would(self):
        a_kp, b_kp, c_kp = Keypair.generate(), Keypair.generate(), Keypair.generate()
        wide = [Grant.create(handlers=["*"], operations=["*"], resources=["/*/*"])]
        peer_a = _build(a_kp, grants=wide)
        peer_b = _build(b_kp, conformance=True, grants=wide)
        peer_c = _build(c_kp, conformance=True, grants=[
            Grant.create(
                handlers=[ECHO_HANDLER_PATTERN], operations=["echo"],
                resources=[f"/*/{ECHO_HANDLER_PATTERN}"],
            ),
        ])
        await _start(peer_a, A_PORT, a_kp)
        b = await _start(peer_b, B_PORT, b_kp)
        c = await _start(peer_c, C_PORT, c_kp)
        _publish(peer_a, b, B_PORT)
        _publish(peer_b, c, C_PORT)
        try:
            # A's session to B, opened unmarked.
            opened = await _tree_get(peer_a, b.peer_id, marked=False)
            assert opened.status in (200, 404), opened

            # A marked dispatch to B's scaffold, which dispatches to C.
            served = await peer_a._dispatch_local_execute(
                f"entity://{b.peer_id}/{DISPATCH_OUTBOUND_HANDLER_PATTERN}",
                "dispatch",
                {"type": "primitive/any", "data": {
                    "target": f"entity://{c.peer_id}/{ECHO_HANDLER_PATTERN}",
                    "operation": "echo",
                    "value": "never-on-the-wire",
                }},
                {"grants": [Grant.create(
                    handlers=["*"], operations=["*"], resources=["/*/*"],
                    peers=["*"],
                ).to_dict()]},
                None,
                None,
                open_connection_only=True,
            )

            assert c.accepts == 1, (
                f"C counted {c.accepts} dial(s) from B: B received the mark. "
                "It is never placed on the wire (post-0.8.4 -I I1)"
            )
            assert served.status == 200, served
            assert b.accepts == 1, "A dialed B a second time"
        finally:
            await peer_a.stop()
            await peer_b.stop()
            await peer_c.stop()


class TestMaintainPeerUnderTheMark:
    """A marked `maintain-peer` with no session establishes nothing."""

    @pytest.mark.asyncio
    async def test_a_marked_maintain_peer_is_refused_and_installs_nothing(
        self, a_and_b,
    ):
        a, b = a_and_b
        status_before = _status_hash(a.peer, b)
        result = await a.peer._dispatch_local_execute(
            "system/network",
            "maintain-peer",
            {"type": "system/network/maintain-request", "data": {"peer_id": b.peer_id}},
            {"grants": [Grant.create(
                handlers=["system/network"], operations=["maintain-peer"],
                resources=["/*/*"],
            ).to_dict()]},
            None,
            None,
            open_connection_only=True,
        )
        await asyncio.sleep(QUIET_S)

        assert result.status == 503, result
        assert b.accepts == 0
        assert _status_hash(a.peer, b) == status_before

    @pytest.mark.asyncio
    async def test_with_an_address_it_still_changes_nothing(self, a_and_b):
        """NET-OPEN-ONLY-7 (NETWORK 1.25 §10.4): *"refused … and changes nothing"*.

        The row above names no `address`. With one, py published it as a
        transport profile (a tree write) before the mark was consulted, and
        then refused: go's `handleMaintainPeer` had the same order (go `-08-i`
        §3).
        """
        a, b = a_and_b
        profiles_before = _transport_profiles(a.peer)
        result = await _maintain_peer(a.peer, b.peer_id, marked=True, address="127.0.0.1:19779")
        await asyncio.sleep(QUIET_S)

        assert (result.status, result.code) == (503, "no_open_connection"), result
        assert b.accepts == 0
        assert _transport_profiles(a.peer) == profiles_before, (
            "a marked maintain-peer with no session wrote a transport profile"
        )

    @pytest.mark.asyncio
    async def test_with_an_open_session_it_is_the_ordinary_maintain_peer(self, a_and_b):
        """The ruling's other half (arch `-08-n` §3): marked, over an open session, 200."""
        a, b = a_and_b
        opened = await _tree_get(a.peer, b.peer_id, marked=False)
        assert opened.status in (200, 404), opened
        before = b.accepts

        result = await _maintain_peer(a.peer, b.peer_id, marked=True)

        assert result.status == 200, result
        assert b.accepts == before, "the marked maintain-peer dialed a second session"
