"""Two origination rows of go's oracle, driven in process through `dispatch-outbound`.

Both send `echo` from a target A through its §7a.1 scaffold to a harness peer,
and **both verdicts are a frame count at the harness peer, read before the
code** (`tests/frame_counting.py` counts what each listener reads after its
channel). Every listener binds port 0.

**1. Core §4.7, the dialing end** — `a_dial_that_names_a_peer_refuses_a_listener_answering_as_another`
(rust's test name; go `-09-j` §2):

> On the responder's first frame the initiator checks, in order: [...] the
> proof's `peer_id` is the peer it dialed [...] **Any failure ends the session
> with no byte** (§4.2): the initiator is answering no request.

A holds a transport profile for B whose address is C's listener. C must read no
frame (go `-09-j` §2: with go's dialed-peer comparison off, the answer was `503
recv_timeout`, a code in the accepted class, and only *C read two frames*
failed it), and the answer must be a refusal in the 502/503 class. Control: a
fresh B' whose profile names its own listener answers `echo` 200 and reads it.

**2. Core §6.11(c), §6.12** — `a_send_the_transport_breaks_under_answers_503_and_is_not_resent`
(keystone K-09c-2): see the test's own docstring.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.capability.grant import Grant
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_handlers.conformance import (
    DISPATCH_OUTBOUND_HANDLER_PATTERN,
    ECHO_HANDLER_PATTERN,
)
from tests.frame_counting import Counts, FrameWatcher, bound_address

#: go's oracle watches C for 300 ms after the answer: a late frame is a frame.
WATCH_S = 0.3


def _echo_grants() -> list[Grant]:
    return [Grant.create(
        handlers=[ECHO_HANDLER_PATTERN], operations=["echo"],
        resources=[f"/*/{ECHO_HANDLER_PATTERN}"],
    )]


def _build(keypair: Keypair, *, grants=None):
    builder = (
        PeerBuilder().with_keypair(keypair).with_all_handlers()
        .with_conformance_handlers()
    )
    if grants is not None:
        builder = builder.with_grant_resolver(lambda _peer_id, _hash: grants)
    return builder.build()


async def _echo_to(dialer, peer_id: str, *, open_only: bool = False):
    """The scaffold's ambient arm: one `echo` to ``peer_id`` (§7a.1).

    ``open_only`` has the scaffold add py's open-only mark to its one
    sub-request (arch's open-only SDK draft, S1; the mark is local).
    """
    data = {
        "target": f"entity://{peer_id}/{ECHO_HANDLER_PATTERN}",
        "operation": "echo",
        "value": "dial-named-peer",
    }
    if open_only:
        data["open_connection_only"] = True
    return await dialer._dispatch_local_execute(
        DISPATCH_OUTBOUND_HANDLER_PATTERN,
        "dispatch",
        {"type": "primitive/any", "data": data},
        {"grants": [Grant.create(
            handlers=[DISPATCH_OUTBOUND_HANDLER_PATTERN],
            operations=["dispatch"],
            resources=["/*/*"],
        ).to_dict()]},
        None,
        None,
    )


def _inner_status(result) -> int | None:
    """The relayed sub-dispatch status inside a 200 scaffold answer."""
    data = (result.result or {}).get("data") if isinstance(result.result, dict) else None
    return data.get("status") if isinstance(data, dict) else None


def _code(result) -> str | None:
    return result.code or (
        (result.result or {}).get("code") if isinstance(result.result, dict) else None
    )


@pytest.mark.asyncio
async def test_a_dial_that_names_b_reaches_c_and_c_reads_no_frame(monkeypatch):
    watcher = FrameWatcher(monkeypatch)
    a_kp, ctl_kp, b_kp, c_kp = (Keypair.generate() for _ in range(4))
    peer_a = _build(a_kp)
    peer_ctl = _build(ctl_kp, grants=_echo_grants())
    peer_b = _build(b_kp, grants=_echo_grants())
    peer_c = _build(c_kp, grants=_echo_grants())
    ctl: Counts = watcher.watch(peer_ctl)
    b: Counts = watcher.watch(peer_b)
    c: Counts = watcher.watch(peer_c)
    started = []
    try:
        for p in (peer_a, peer_ctl, peer_b, peer_c):
            await p.start("127.0.0.1", 0)
            started.append(p)

        # Control: B' at its own listener answers echo, and reads it.
        peer_a.register_remote(
            ctl_kp.peer_id, bound_address(peer_ctl),
            public_key=ctl_kp.public_key_bytes(),
        )
        control = await _echo_to(peer_a, ctl_kp.peer_id)
        assert control.status == 200 and _inner_status(control) == 200, control
        assert ctl.executes("echo") == 1, (
            f"control failed: B' {ctl}; without it the arm below is not "
            "attributable to who answers at the address"
        )

        # Arm: A's only address for B is C's listener.
        peer_a.register_remote(
            b_kp.peer_id, bound_address(peer_c),
            public_key=b_kp.public_key_bytes(),
        )
        answer = await _echo_to(peer_a, b_kp.peer_id)
        await asyncio.sleep(WATCH_S)

        assert c.accepts >= 1, (
            f"INCONCLUSIVE: A never dialed C's listener (answer {answer}), so "
            "the dialing end was not driven"
        )
        assert not c.frames, (
            f"a dial that named B reached C's listener and went on: C {c} "
            f"(answer {answer}). §4.7: the initiator checks on the responder's "
            "first frame that the proof's peer_id is the peer it dialed, and "
            "any failure ends the session with no byte"
        )
        assert b.accepts == 0 and not b.frames, f"B was reached: {b}"
        inner = _inner_status(answer)
        assert not (answer.status == 200 and inner is not None and 200 <= inner < 300), (
            f"the echo to B was answered {answer}, though C read no frame"
        )
        assert answer.status in (502, 503) or inner in (502, 503), (
            f"the echo to B was refused {answer.status} {_code(answer)!r}, "
            "outside the 502/503 transport class go and rust answer"
        )
    finally:
        for p in started:
            await p.stop()


#: go's oracle watches B for 1.5 s after the answer: longer than a redial to a
#: loopback listener takes, so a resend after the answer is still seen.
RESEND_WATCH_S = 1.5


@pytest.mark.asyncio
@pytest.mark.parametrize("open_only", [False, True], ids=["unmarked", "open-only"])
async def test_a_send_the_transport_breaks_under_answers_503_and_is_not_resent(
    monkeypatch, open_only,
):
    """Core §6.11(c), §6.12: keystone K-09c-2, go's row of the same name.

    The ``open-only`` arm is arch's open-only SDK draft §6 row SDK-OPEN-ONLY-5:
    the same failed send under the open-only mode answers the transport's code,
    **never `no_open_connection`** (a frame may have arrived), and is not
    resent either. The control echo is unmarked, since it opens the session.

    A holds a session to B that it opened and used (the control echo). B reads
    A's second echo and ends the transport under it, with no CLOSE and no
    answer. *"After `connection_broken` the outcome is unknown [...] resends
    only as a new request"*: A answers `503 connection_broken` or `503
    recv_timeout`, relayed or wrapped, and B reads no further echo. **The
    verdict reads B's echo count first, then the code**, as the oracle does.
    """
    watcher = FrameWatcher(monkeypatch)
    a_kp, b_kp = Keypair.generate(), Keypair.generate()
    peer_a = _build(a_kp)
    peer_b = _build(b_kp, grants=_echo_grants())
    b: Counts = watcher.watch(peer_b)
    started = []
    try:
        for p in (peer_a, peer_b):
            await p.start("127.0.0.1", 0)
            started.append(p)
        peer_a.register_remote(
            b_kp.peer_id, bound_address(peer_b), public_key=b_kp.public_key_bytes(),
        )

        # Control: the first echo opens A's session to B and is answered.
        control = await _echo_to(peer_a, b_kp.peer_id)
        assert control.status == 200 and _inner_status(control) == 200, control
        assert b.executes("echo") == 1, f"control failed: B {b}"

        # Arm: B breaks every transport under the second echo.
        b.break_at_echo = 2
        answer = await _echo_to(peer_a, b_kp.peer_id, open_only=open_only)
        await asyncio.sleep(RESEND_WATCH_S)
        n = b.executes("echo")

        assert b.breaks == 1 and n >= 2, (
            f"INCONCLUSIVE: B broke nothing; A's second echo never reached it "
            f"(B {b}; answer {answer})"
        )
        assert n == 2, (
            f"the send B broke under was resent: B read {n - 1} echo EXECUTEs "
            f"after the control, want 1 (B {b}; answer {answer}). §6.11(c): a "
            "caller resends only as a new request"
        )
        inner = _inner_status(answer)
        assert not (answer.status == 200 and inner is not None and 200 <= inner < 300), (
            f"the echo B broke the transport under was answered {answer}"
        )
        code = _code(answer)
        inner_code = (
            ((answer.result or {}).get("data") or {}).get("result") or {}
        ).get("code") if answer.status == 200 else None
        assert (answer.status, code) in (
            (503, "connection_broken"), (503, "recv_timeout"),
        ) or (inner, inner_code) in (
            (503, "connection_broken"), (503, "recv_timeout"),
        ), (
            f"the echo B broke the transport under was answered {answer}; "
            "§6.12 names 503 connection_broken or 503 recv_timeout"
        )
    finally:
        for p in started:
            await p.stop()
