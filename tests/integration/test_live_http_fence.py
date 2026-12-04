"""Live ``http`` is fenced: every POST to the live route answers ``501``.

arch ``ROUTING-2026-11-16-h-entity-core-go-entity-core-keystone-the-sender-checks-only-that-the-target-minted-a-credential-and-live-http-is-fenced-at-all-three``
§2, relayed by go ``ROUTING-2026-11-16-i-entity-core-rust-entity-core-py-relay-the-sender-stops-judging-the-target-s-credential-and-live-http-is-fenced-at-all-three``
§2. Core §4.0 runs every session over an ordered byte stream and NETWORK §6.5.2c
never says how a binding's flights cross separate POSTs, so landed text gives live
``http`` no handshake. One behaviour at all three seats: **every POST, whatever its
operation, is answered with an envelope carrying ``501 unsupported_operation``.**

go's fence row measured this seat answering the pre-session ``hello`` 501 (connect's
own unimplemented-operation row, by accident) and an authored EXECUTE **401
authentication_failed**: two answers for one fenced surface. Each row below is one
shape the row sends, or one this seat used to answer differently.
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.http_client import _body_to_envelope, _envelope_to_body, http_post
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import Execute, ExecuteResponse


@pytest.fixture
async def live_url():
    peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
    server = await peer.start_http("127.0.0.1", 0)
    bind = server.bound_socket()
    assert bind is not None
    try:
        yield peer, f"http://{bind[0]}:{bind[1]}/entity"
    finally:
        await server.stop()


async def _post(url: str, root: dict) -> ExecuteResponse:
    status, _headers, body = await http_post(
        url, _envelope_to_body(Envelope(root=root)),
        headers={"content-type": "application/cbor"},
    )
    assert status == 200, "the refusal rides in the EXECUTE_RESPONSE body"
    return ExecuteResponse.from_entity(_body_to_envelope(body).root)


def _assert_fenced(response: ExecuteResponse) -> None:
    assert (int(response.status), response.result["data"]["code"]) == (
        501, "unsupported_operation",
    ), response


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["hello", "authenticate", "renew"])
async def test_a_connect_operation_is_fenced(live_url, operation) -> None:
    peer, url = live_url
    execute = Execute.create(uri=f"entity://{peer.peer_id}/system/connect", operation=operation)
    response = await _post(url, execute.to_entity())
    _assert_fenced(response)
    assert response.request_id == execute.request_id


@pytest.mark.asyncio
async def test_a_sessionless_execute_is_fenced_not_401(live_url) -> None:
    """The row go's fence measured at 401 here."""
    peer, url = live_url
    execute = Execute.create(
        uri=f"entity://{peer.peer_id}/system/tree", operation="get",
        params={"data": {"path": "app/x"}},
    )
    _assert_fenced(await _post(url, execute.to_entity()))


@pytest.mark.asyncio
async def test_a_foreign_address_is_fenced_too(live_url) -> None:
    """Nothing is dispatched, so no refusal row of the session path is reached:
    not the address gate, not the path gate, not authentication."""
    _peer, url = live_url
    execute = Execute.create(uri="entity://not-a-peer/system/status", operation="get")
    _assert_fenced(await _post(url, execute.to_entity()))


@pytest.mark.asyncio
async def test_a_non_execute_envelope_is_fenced(live_url) -> None:
    _peer, url = live_url
    root = Entity(type="system/protocol/frobnicate", data={}).to_dict()
    _assert_fenced(await _post(url, root))
