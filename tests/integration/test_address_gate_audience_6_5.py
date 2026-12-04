"""§6.5's address gate: a request executes only at its `audience`.

> *"**`audience` names the peer the request is for `[MUST]`** and is required
> on every EXECUTE that carries `author`. It is inside the signed entity, so
> a request taken off its session is valid at no other peer; §6.5's address
> gate refuses `audience` ≠ the local peer **`400 invalid_request`**."*
> (§3.2, and its own row in §4.7's table)

.. rubric:: Why a row here and not only in the unit suite

⛔ **The emission was built, the ABSENCE was checked, and the VALUE was never
compared** — so a request signed for another peer was served, with `200`, by
a peer it did not name. That is the portability §3.2 exists to remove, and no
unit assertion could see it: the field was present, well-typed and correct at
every site that *wrote* it. go's `session_request_audience_other_400` read it
in one line (*"answered 200/'', want 400/invalid_request"*).

⚠ **The refusal is PRE-AUTHZ** (§4.7): it fires before `verify_request`,
before handler resolution and before `check_permission`, *"so it is neither
auth-class nor authz-class — there is no verdict to map"*. A peer answering
`404 handler_not_found` or `403 capability_denied` here is non-conformant by
that table's own words, which is why the rows below assert the code and not
merely a refusal.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.protocol.auth import create_authenticated_request
from entity_core.protocol.entity import Entity
from entity_core.protocol.messages import Execute
from tests.session_helpers import open_established

PORT = 19422


@pytest.fixture
async def peer():
    p = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_all_handlers().debug_mode(True).build()
    )
    await p.start("127.0.0.1", PORT)
    try:
        yield p
    finally:
        await p.stop()


async def _authored_request(session, response, keypair, *, audience: str):
    """One signed EXECUTE on an established session, with `audience` chosen.

    The handshake's own grant is what authorizes it: `authenticate` answers
    with the token in `included`, and a caller adopts the whole map — the
    token plus its signature and granter identity — because a chain missing
    its signature cannot be verified and the row would then measure the
    chain rather than the address gate.
    """
    body = response.root["data"]
    assert int(body["status"]) == 200, body
    token_hash = bytes(body["result"]["data"]["token"])
    included = list(response.included or [])
    token = next(
        e for e in included
        if Entity.from_dict(e).compute_hash() == token_hash
    )
    chain = [e for e in included if e is not token]

    execute = Execute.create(
        uri=f"entity://{audience}/system/tree/{keypair.peer_id}",
        operation="get",
    )
    auth = create_authenticated_request(
        keypair, execute, token, chain, audience=audience,
    )
    await session.send(auth.to_envelope())
    answer = await asyncio.wait_for(session.recv(), timeout=5.0)
    data = answer.root["data"]
    result = data.get("result") or {}
    return int(data["status"]), (result.get("data") or {}).get("code", "")


@pytest.mark.asyncio
async def test_a_request_for_another_peer_is_400_invalid_request(peer) -> None:
    """⭐ The refusal, with its code — `audience` names somebody else."""
    keypair = Keypair.generate()
    session, response = await open_established("127.0.0.1", PORT, keypair)
    try:
        stranger = Keypair.generate().peer_id
        status, code = await _authored_request(
            session, response, keypair, audience=stranger,
        )
    finally:
        await session.aclose()

    assert (status, code) == (400, "invalid_request"), (
        f"a request whose `audience` is another peer answered "
        f"{status}/{code!r}; §6.5's address gate refuses it `400 "
        f"invalid_request`, and a `403`/`404` here would claim an "
        f"authorization decision or a missing handler instead"
    )


@pytest.mark.asyncio
async def test_a_request_for_this_peer_passes_the_gate(peer) -> None:
    """The control, and it is about the GATE rather than the outcome.

    What follows the gate — scope, handler, store — is other rows' business,
    so this one asserts only that the address gate did not fire: whatever
    answer comes back, it is not the `audience` refusal. A control that
    demanded `200` would be asserting the handshake grant's scope, and would
    go red for reasons that have nothing to do with §6.5.
    """
    keypair = Keypair.generate()
    session, response = await open_established("127.0.0.1", PORT, keypair)
    try:
        status, code = await _authored_request(
            session, response, keypair, audience=peer.keypair.peer_id,
        )
    finally:
        await session.aclose()

    assert (status, code) != (400, "invalid_request"), (
        "a request addressed to this peer was refused by the address gate; "
        "the comparison is against our own `peer_id`"
    )
