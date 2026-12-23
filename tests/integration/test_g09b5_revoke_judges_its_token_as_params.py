"""G-09b-5: ``revoke``'s ``token`` is ``params.data``, the handler's to judge.

§4.11 *How deep member types goes* `[MUST]`: member types *"stops at
`params.data`, whose type is the operation's `input_type` and is the
handler's to judge (`400 invalid_params`)"*. ``put``'s ``expected_hash``
grammar spells out the same judgement of a ``system/hash``: one that does not
decode (*"an empty byte string, a truncated varint, an empty digest"*) or
whose length does not match a format code the peer runs is ``400
invalid_params``; one under a format code the peer does not run is ``400
unsupported_content_hash_format``; malformed wins. §1.2: *"No other byte
string is the zero hash"*.

py answered ``400 invalid_request`` for an empty token and for ANY run of
zero bytes. go's oracle row
``capability.revoke_token_other_zero_spellings_400_invalid_params`` sends
the four spellings below and wants ``invalid_params`` for each; its control,
a well-formed SHA-256 token naming nothing, is ``200``.

Driven over a socket, under a root this peer signed that covers ``revoke``
on the marker namespace, so the only thing judged is the token.
"""

from __future__ import annotations

import os
import time
from typing import Any

import pytest

from entity_core.capability.issuance import issuance_record_path
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.utils.ecf import ZERO_HASH
from tests.dial import accept_any_peer

CAP = "system/capability"


async def _revoke(token: Any, *, resources: str = "system/capability/revocations/*"):
    server = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
    await server.start("127.0.0.1", 0)
    port = server._server.sockets[0].getsockname()[1]
    client = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", port, client, accept_identity=accept_any_peer)
    s_ident = create_identity_entity(server.keypair).to_dict(include_hash=True)
    root = Entity(type="system/capability/token", data={
        "grants": [{
            "handlers": {"include": [CAP]},
            "resources": {"include": [resources]},
            "operations": {"include": ["revoke"]},
        }],
        "granter": s_ident["content_hash"],
        "grantee": create_identity_entity(client).compute_hash(),
        "created_at": int(time.time() * 1000) - 60_000,
    }).to_dict(include_hash=True)
    tree = server.entity_tree
    server.content_store.put(Entity.from_dict(root))
    tree.set(tree.normalize_uri(issuance_record_path(root["content_hash"])),
             root["content_hash"])
    sig = create_signature_entity(
        server.keypair, root["content_hash"], s_ident["content_hash"],
    ).to_dict(include_hash=True)
    try:
        resp = await conn.execute(
            f"entity://{server.peer_id}/{CAP}", "revoke", {"token": token},
            capability_override=root, capability_chain_override=[s_ident, sig],
        )
    finally:
        conn.close()
        await conn.wait_closed()
        await server.stop()
    data = resp.result.get("data", {}) if isinstance(resp.result, dict) else {}
    return int(resp.status), data.get("code")


ZERO_SPELLINGS = [
    pytest.param(b"", id="empty"),
    pytest.param(b"\x00", id="format-code-only"),
    pytest.param(b"\x00" + bytes(31), id="0x00-and-31-zeros"),
    pytest.param(b"\x00" + bytes(33), id="0x00-and-33-zeros"),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("token", ZERO_SPELLINGS)
async def test_another_zero_spelling_is_a_malformed_hash_400_invalid_params(token):
    assert await _revoke(token) == (400, "invalid_params")


@pytest.mark.asyncio
async def test_zero_hash_itself_is_400_invalid_params():
    """Aligned with go's ``handleRevoke``; arch has the question open."""
    assert await _revoke(ZERO_HASH) == (400, "invalid_params")


@pytest.mark.asyncio
async def test_a_token_under_a_format_this_peer_does_not_run_is_named():
    """``0x02`` (ECFv1-SHA-512) at its own width: it decodes, under a code
    py does not run."""
    assert await _revoke(b"\x02" + os.urandom(64)) == (
        400, "unsupported_content_hash_format",
    )


@pytest.mark.asyncio
async def test_a_token_that_is_not_bytes_is_400_invalid_params():
    assert await _revoke("not-a-hash") == (400, "invalid_params")


@pytest.mark.asyncio
async def test_the_token_is_judged_before_the_marker_path_is_authorized():
    """A token that does not decode names no marker, so the caller's own
    bytes answer before authority does (§6.2's order for ``configure``):
    ``400``, not the ``403`` a grant missing the marker path would earn."""
    assert await _revoke(b"", resources="app/only/*") == (400, "invalid_params")
    assert await _revoke(b"\x00" + os.urandom(32), resources="app/only/*") == (
        403, "capability_denied",
    )


@pytest.mark.asyncio
async def test_control_a_well_formed_token_naming_nothing_is_200():
    status, code = await _revoke(b"\x00" + os.urandom(32))
    assert status == 200, code
