"""Core §4.2a on the reentry road, over `plain`: keystone K-09c-3, both halves.

> **Every other authored request is *unprotected*:** a **carried** request
> [...] and **any authored request on a session whose binding is not secure**.
> An unprotected request MUST carry `expires_at`, and is refused without one,
> **`400 invalid_request`** (§5.2's structure step).

(`ENTITY-CORE-PROTOCOL` 0.8.4.15 §4.2a; §3.2 types the member; `ENTITY-CHANNEL-PLAIN`
§4 item 6 restates it for `plain`.)

The reentry road is core §6.11(b): A originates back to B over the session B
opened, because A holds no route of its own to B. That road is
:class:`ReentryChannel`, and B serves what arrives on a connection it dialed.
keystone's `-09-c` §2 found four of its five peers sent this road with no
`expires_at` and asked go for a row (K-09c-3); go's reentry rows now refuse
it (go `-10-b` §1). Here both ends are py, in process, every listener on port 0:

- **The sending half.** Over `plain`, A's sub-dispatch to B carries
  `expires_at`, and B serves it.
- **The receiving half, at the end that dialed.** Over `plain`, an authored
  request from the session's peer with no `expires_at` is refused `400
  invalid_request`; over `ecs` the channel protects it and it is served.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.capability.grant import Grant
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer import connection as connection_module
from entity_handlers.conformance import ECHO_HANDLER_PATTERN
from tests.frame_counting import bound_address


def _build(keypair: Keypair, *, accept_plain: bool = False):
    builder = (
        PeerBuilder().with_keypair(keypair).with_all_handlers()
        .with_conformance_handlers().debug_mode(True)
    )
    if accept_plain:
        builder = builder.accept_plain()
    return builder.build()


class _Pair:
    """B dialed A over ``channel``; A holds no route to B but that session."""

    def __init__(self, a, a_kp, b, b_kp):
        self.a, self.a_kp, self.b, self.b_kp = a, a_kp, b, b_kp
        #: Every EXECUTE B served on its dialed connection: (root data, channel).
        self.served: list[tuple[dict, str]] = []
        run = b._run_handler_task

        async def recording(envelope, conn_state, writer):
            data = envelope.root.get("data") or {}
            if data.get("operation") == "echo":
                self.served.append((data, conn_state.connect.channel))
            await run(envelope, conn_state, writer)

        b._run_handler_task = recording

    async def echo_from_a_to_b(self):
        """A's local dispatch of `echo` at B: the §6.11(b) reentry road."""
        return await self.a._dispatch_local_execute(
            f"entity://{self.b_kp.peer_id}/{ECHO_HANDLER_PATTERN}",
            "echo",
            {"type": "primitive/any", "data": "reentry-over-plain"},
            {"grants": [Grant.create(
                handlers=[ECHO_HANDLER_PATTERN], operations=["echo"],
                resources=["/*/*"], peers=["*"],
            ).to_dict()]},
            None,
            None,
        )


async def _open(channel: str) -> _Pair:
    a_kp, b_kp = Keypair.generate(), Keypair.generate()
    a = _build(a_kp, accept_plain=True)
    b = _build(b_kp)
    pair = _Pair(a, a_kp, b, b_kp)
    await a.start("127.0.0.1", 0)
    b.register_remote(
        a_kp.peer_id, bound_address(a),
        public_key=a_kp.public_key_bytes(), channel=channel,
    )
    endpoint = await b._remote_pool.get_connection(a_kp.peer_id)
    assert endpoint.channel == channel, endpoint.channel
    # The dialer's §4.4 grant is A's originating authority on that session.
    deadline = asyncio.get_running_loop().time() + 2.0
    while asyncio.get_running_loop().time() < deadline:
        reentry = a._inbound_for_reentry(b_kp.peer_id)
        if reentry is not None and reentry.conn_state.originating_capability:
            break
        await asyncio.sleep(0.01)
    else:
        raise AssertionError("harness: A never held B's dial grant")
    assert a._remote_pool.open_connection(b_kp.peer_id) is None, (
        "harness: A holds its own route to B, so the reentry road is not driven"
    )
    return pair


async def _close(pair: _Pair) -> None:
    await pair.b.stop()
    await pair.a.stop()


@pytest.mark.asyncio
async def test_a_reentry_sub_dispatch_over_plain_carries_expires_at():
    pair = await _open("plain")
    try:
        result = await pair.echo_from_a_to_b()

        assert len(pair.served) == 1, (
            f"B served {len(pair.served)} echo EXECUTE(s); the reentry road "
            f"was not driven (answer {result})"
        )
        data, channel = pair.served[0]
        assert channel == "plain", channel
        assert isinstance(data.get("expires_at"), int), (
            "A's sub-dispatch to B over a `plain` session carried no "
            "`expires_at`. Core §4.2a: any authored request on a session "
            "whose binding is not secure is unprotected and MUST carry it "
            "(keystone K-09c-3)"
        )
        assert result.status == 200, result
    finally:
        await _close(pair)


@pytest.mark.asyncio
@pytest.mark.parametrize(("channel", "refused"), [("plain", True), ("ecs", False)])
async def test_the_dialing_end_refuses_an_unprotected_request_with_no_expires_at(
    monkeypatch, channel, refused,
):
    """B is the end that dialed: §4.2a is the receiver's rule on every session.

    A is made to author its sub-dispatch with no deadline, which is the
    sending defect keystone found at four of its five peers.
    """
    pair = await _open(channel)
    try:
        monkeypatch.setattr(
            connection_module, "unprotected_request_deadline", lambda _channel: None,
        )
        result = await pair.echo_from_a_to_b()

        assert len(pair.served) == 1, f"the reentry road was not driven ({result})"
        assert "expires_at" not in pair.served[0][0], "harness: a deadline was sent"
        if refused:
            assert (result.status, result.code) == (400, "invalid_request"), (
                f"B, which dialed A over `plain`, answered {result} to an "
                "authored request from A with no `expires_at`. Core §4.2a: it "
                "is unprotected and refused `400 invalid_request`"
            )
        else:
            assert result.status == 200, (
                f"over `ecs` the request is protected by the channel and "
                f"needs no `expires_at` (§4.2a), but B answered {result}"
            )
    finally:
        await _close(pair)


@pytest.mark.asyncio
async def test_the_dialing_ends_dispatch_tap_sees_a_request_served_after_the_handshake():
    """go `-10-b` §5, last paragraph: go's dialing end's wire hooks saw no
    inbound frame after the handshake, so its mutation read as 15 s of silence.

    py has no wire-level hook. Its diagnostic instrument is
    :class:`entity_core.diagnostic.DispatchTap`, a handler wrapper, so it sees
    whatever reaches a handler, by whichever road. This pins that at the end
    that dialed: A's echo to B over B's own session is recorded by B's tap.
    """
    from entity_core.diagnostic import DispatchTap

    pair = await _open("ecs")
    try:
        tap = DispatchTap()
        registered = pair.b.handlers.find_exact(ECHO_HANDLER_PATTERN)
        registered.handler = tap.wrap(registered.handler)

        result = await pair.echo_from_a_to_b()

        assert result.status == 200, result
        assert tap.histogram(), (
            "B, the end that dialed, served A's echo after the handshake, and "
            f"its DispatchTap recorded nothing: {tap.summary()}"
        )
        assert [(r.operation, r.status) for r in tap.records] == [("echo", 200)], tap.summary()
    finally:
        await _close(pair)
