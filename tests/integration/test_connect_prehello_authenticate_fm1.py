"""FM-1 — an `authenticate` arriving before any hello nonce was issued.

§4.7 row 6 pins *"Nonce mismatch / absent / **pre-hello** (§4.6 step 1)"* to
**401 `invalid_nonce`**, and §4.7's closing paragraph says in terms that this
input is **not** the out-of-order row: a captured `authenticate` replayed onto
a fresh connection *is* a pre-hello `authenticate`, so it is an authentication
failure and not a malformed request. §4.6 step 1 and §4.2 (0.8.2.1) agree.

.. rubric:: What this peer did, and why the relayed remedy was not enough

`entity-core-go`'s FM-1 relay read our site correctly — the pre-hello branch is
`handle_connect_authenticate`'s opening phase check, one call frame *above* the
nonce comparison, which is why a search near the nonce logic misses it — and it
corrected the formalization census, which had us down as conformant by
fall-through. Measured here it is `400 bad_request`: the raise passes a message
only, and `ConnectError` defaults `code` to `bad_request`.

**The relayed fix was `code="invalid_nonce"` on that raise, described as
carrying a 401. In this tree it does not.** The wire boundary
(`Peer._handle_connect_execute`'s `except ConnectError`) called
`ExecuteResponse.bad_request(..., code=...)`, and `bad_request` hardcodes
`status=400` — the `code` keyword was only ever a *code* keyword. Applying the
relay as written yields `400 invalid_nonce`, which is in no §4.7 row either: a
non-conformant pair that reads as fixed, on a surface whose whole defect was a
non-conformant pair. So the status is asserted here beside the code, and the
refusal carries its status out of `ConnectError` rather than being re-derived
at the boundary.

Both are pinned because neither alone discriminates: a 401 alone does not
separate this from a post-hello nonce mismatch, and `invalid_nonce` alone is
what the incomplete fix produces.
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import Peer, PeerBuilder
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import ExecuteResponse
from tests.dial import accept_any_peer
from tests.session_helpers import open_channel, open_established

PORT = 19083


@pytest.fixture
async def server_peer():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT)
    yield peer
    await peer.stop()


async def _first_frame_authenticate() -> ExecuteResponse:
    """An `authenticate` as the first frame after the channel — which is now
    **the conformant shape**, not the hostile one.

    ⛔ **FM-1's whole input is gone.** It sent an `authenticate` with no
    preceding `hello`, so there was no issued nonce to match, and §4.7 row 6
    pinned `401 invalid_nonce`. 0.8.3.26 deletes the hello operation and the
    nonce: *"having authenticated the responder (§4.7), the initiator sends
    `authenticate`"*, which is exactly this frame. The code is **retired**.

    ⭐ **FM-1's finding is what survives, and it was never about the nonce.**
    It was that the wire boundary collapsed every `ConnectError` to one
    `(status, code)` pair — *"§4.7's table is a list of triples and three of
    its ten rows are 401"* — so a refusal's status was as wrong as its code.
    That boundary still carries each raise's own status, and
    `test_connect_error_table_4_7.py` is where the triples are asserted.
    """
    from entity_core.handlers.connect import create_connect_authenticate_execute

    client_keypair = Keypair.generate()
    session = await open_channel("127.0.0.1", PORT)
    try:
        execute, included = create_connect_authenticate_execute(
            client_keypair, session.binding,
        )
        await session.send(
            Envelope(root=execute.to_entity(), included=included),
        )
        return ExecuteResponse.from_entity((await session.recv()).root)
    finally:
        await session.aclose()


@pytest.mark.asyncio
async def test_an_authenticate_as_the_first_frame_is_the_conformant_shape(
    server_peer: Peer,
):
    """The inversion of the headline row, and the reason it is kept.

    FM-1's input is 0.8.3.26's happy path: the channel comes up, the
    responder declares and proves itself unprompted, and the initiator's
    **first** frame is `authenticate`. A peer that still refused it — for a
    missing hello, a missing nonce, or a phase — would be unable to complete
    a conformant handshake at all, which is the one regression this row can
    catch and nothing else in the suite would.
    """
    response = await _first_frame_authenticate()

    assert int(response.status) == 200, (
        f"an `authenticate` as the first frame after the channel answered "
        f"{int(response.status)} "
        f"{(response.result or {}).get('data', {}).get('code', '')!r}; §4.6 "
        f"makes this the handshake's only request"
    )


@pytest.mark.asyncio
async def test_neither_retired_code_appears_on_this_surface(
    server_peer: Peer,
):
    """`invalid_nonce` and `connection_sequence_error` are retired (§4.7).

    The census that holds this tree-wide is in
    `test_connect_error_table_4_7.py`; this row holds the **behaviour** on
    the one surface FM-1 measured, because a code can be removed from a
    source file and re-introduced by a helper's default — which is how FM-1's
    own defect arrived (`ExecuteResponse.forbidden` hardcoding both halves).
    """
    response = await _first_frame_authenticate()
    code = (response.result or {}).get("data", {}).get("code", "")
    assert code not in ("invalid_nonce", "connection_sequence_error"), (
        f"this surface answered {code!r}, which §4.7 retires"
    )


@pytest.mark.asyncio
async def test_the_ordinary_handshake_still_completes(server_peer: Peer):
    """Teeth control. Without it, a peer that refuses every `authenticate`
    with 401 scores the rows above green."""
    from entity_core.peer.connection import Connection

    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer)
    try:
        assert conn.session.remote_peer_id == server_peer.peer_id
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_an_unknown_connect_operation_is_501_on_an_established_session(
    server_peer: Peer,
):
    """The other discriminator, on the surface that still answers.

    **This row's pair moved three times**, which is why it is worth keeping
    and worth stating: `400 bad_request` (a code in no §4.7 row) → arch's
    FM-2 Edit D split row 10 in two, so not `connection_sequence_error`
    either → `0.8.3.10` ruled `501 unsupported_operation`, because the
    connect handler is registered at this path and does not implement the
    name, which is §3.3's 501 row.

    ⚠ **And its surface moved with §4.2**: *"before establishment the
    responder accepts only `authenticate`"*, so the pre-handshake version of
    this input is a close with no frame (C-4 narrows step 2's *"in any
    state"* to *"on an established session"* for exactly this reason). The
    discriminator FM-1 cared about survives in a stronger form: the
    conformant `authenticate` establishes, and an unimplemented operation on
    the same session is refused — two inputs, two answers, one session.

    ⚠ **The row asserts the PAIR.** It was written `status != 401`, which is
    the shape that keeps passing while the thing it watches goes empty: `!=
    401` was satisfied by the non-conformant code it was written over, and
    would have been satisfied by both later rulings too. Twice this one
    row's negativity hid a change.
    """
    from entity_core.protocol.messages import Execute

    session, first = await open_established("127.0.0.1", PORT)
    try:
        assert int(ExecuteResponse.from_entity(first.root).status) == 200
        await session.send(Envelope(root=Execute(
            request_id="fm1-unknown-op",
            uri="system/protocol/connect",
            operation="not-a-real-connect-operation",
            params={},
        ).to_entity()))
        response = ExecuteResponse.from_entity((await session.recv()).root)
    finally:
        await session.aclose()

    assert int(response.status) == 501, (
        f"an unimplemented connect operation answered "
        f"{int(response.status)}; §4.7 step 2 pins 501 (0.8.3.10)"
    )
    assert response.result["data"]["code"] == "unsupported_operation"
