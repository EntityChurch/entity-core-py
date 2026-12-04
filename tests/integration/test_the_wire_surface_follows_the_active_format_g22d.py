"""§4.5a items 1/1b and §4.7 step 4 on a connection that negotiated BELOW the home.

go `ROUTING-2026-11-22-d-entity-core-rust-entity-core-py-the-wire-surface-follows-the-active-format-all-three-seats-authored-it-under-the-home-new-freeze-at-6bd9be7f`
(G-22d-2) measured py `a3fdf4a` red on two of PASS 9's `active_format` rows,
and py's SHA-384 runs red wherever py dials a go peer:

- ``response_framing_under_the_active_format`` — a SHA-384 home answering on a
  SHA-256 connection framed its EXECUTE_RESPONSE root and §3a signature at
  ``0x01``: ``sign_response_envelope`` re-encoded under the process default.
- ``authenticate_outside_the_floor_is_invalid_request`` — a ``0x01``
  authenticate was answered 200.
- py's own authenticate: the params entity was floor-authored and the EXECUTE
  ROOT was not, so a SHA-384 py dialing go reached step 4 at ``0x01``.

Every single-format run has home = active = floor, where these are one byte
and none of this can fail. So every row here runs the responder at a
SHA-384 home against an initiator that declares SHA-256 only, over a real
socket: §4.7's status half is applied at the wire boundary.
"""

from __future__ import annotations

import asyncio
import contextlib

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.connect import create_connect_authenticate_execute
from entity_core.peer import PeerBuilder
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import Execute, compute_content_hash
from entity_core.utils.ecf import (
    ALG_ECFV1_SHA256,
    ALG_ECFV1_SHA384,
    get_default_hash_algorithm,
    set_default_hash_algorithm,
)
from tests.session_helpers import open_channel

_PORT = 19461


@contextlib.contextmanager
def _home(code: int):
    prev = get_default_hash_algorithm()
    set_default_hash_algorithm(code)
    try:
        yield
    finally:
        set_default_hash_algorithm(prev)


def _authenticate_frame(kp: Keypair, binding: bytes, root_format: int) -> Envelope:
    """A SHA-256-only initiator's authenticate, its ROOT re-hashed under
    ``root_format`` — params, proof and signature as built, as go's
    ``sessionAuthenticateAt`` does: the root is what step 4 judges."""
    execute, included = create_connect_authenticate_execute(
        kp, binding, hash_formats=["ecfv1-sha256"],
    )
    root = execute.to_entity()
    root["content_hash"] = compute_content_hash(Execute.TYPE, root["data"], root_format)
    return Envelope(root=root, included=included)


def _status_code(env: Envelope) -> tuple[int, str]:
    body = env.root["data"]
    result = body.get("result") or {}
    return int(body["status"]), (result.get("data") or {}).get("code", "")


def _framing_formats(env: Envelope) -> list[int]:
    """The root's format, then every signature over the root's."""
    target = env.root["content_hash"]
    sigs = [
        e["content_hash"][0] for e in env.included
        if e.get("type") == "system/signature" and e["data"].get("target") == target
    ]
    return [target[0], *sigs]


@pytest.fixture
async def sha384_home():
    with _home(ALG_ECFV1_SHA384):
        peer = PeerBuilder().with_keypair(Keypair.generate()).with_default_handlers().build()
        await peer.start("127.0.0.1", _PORT)
        try:
            yield peer
        finally:
            await peer.stop()


def test_the_authenticate_root_is_floor_authored_under_any_home():
    """§4.5a item 1b, at the builder: pinned on the Execute, so neither a
    caller's bare ``to_entity()`` nor one passing the active format moves it."""
    with _home(ALG_ECFV1_SHA384):
        execute, _ = create_connect_authenticate_execute(Keypair.generate(), bytes(32))
        assert execute.to_entity()["content_hash"][0] == ALG_ECFV1_SHA256
        assert execute.to_entity(ALG_ECFV1_SHA384)["content_hash"][0] == ALG_ECFV1_SHA256


@pytest.mark.asyncio
async def test_a_non_floor_authenticate_is_400_invalid_request_and_the_floor_control_is_200(sha384_home):
    """§4.7 step 4: a supported non-floor authenticate is ``400
    invalid_request``. The floor control is 200, so the refusal is the
    format's and nothing else's."""
    for root_format, want in (
        (ALG_ECFV1_SHA384, (400, "invalid_request")),
        (ALG_ECFV1_SHA256, (200, "")),
    ):
        session = await open_channel("127.0.0.1", _PORT)
        try:
            await session.send(_authenticate_frame(Keypair.generate(), session.binding, root_format))
            resp = await asyncio.wait_for(session.recv(), timeout=5.0)
            assert _status_code(resp) == want, root_format
        finally:
            await session.aclose()


@pytest.mark.asyncio
async def test_responses_are_framed_under_the_active_format_not_the_home(sha384_home):
    """§4.5a item 1: the authenticate response, and a response after it, on a
    connection that negotiated SHA-256 below a SHA-384 home — root and §3a
    signature at ``0x00``. The second authenticate is also step 3 before
    step 4: a ``0x01`` one on an established session is 409, not 400."""
    session = await open_channel("127.0.0.1", _PORT)
    try:
        await session.send(_authenticate_frame(Keypair.generate(), session.binding, ALG_ECFV1_SHA256))
        established = await asyncio.wait_for(session.recv(), timeout=5.0)
        assert _status_code(established)[0] == 200
        assert _framing_formats(established) == [ALG_ECFV1_SHA256, ALG_ECFV1_SHA256]

        await session.send(_authenticate_frame(Keypair.generate(), session.binding, ALG_ECFV1_SHA384))
        second = await asyncio.wait_for(session.recv(), timeout=5.0)
        assert _status_code(second) == (409, "connection_already_established")
        assert _framing_formats(second) == [ALG_ECFV1_SHA256, ALG_ECFV1_SHA256]
    finally:
        await session.aclose()
