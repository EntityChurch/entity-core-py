"""arch ``-08-r`` §3 (py): ``revoke`` under an entry with an undeclared
constraint answered ``200``.

§5.6: *"A `constraints` key the target handler does not declare makes that
grant entry unreadable for that handler … **The skip is in every function
that decides from a grant entry for a handler** `[MUST]`"*. ``revoke`` and
``configure`` decide from grant entries for ``system/capability`` twice: the
dispatcher's ``check_permission`` (which skipped) and the handler's own
check on the path it writes (§6.2 *"authorized on the path they write"*),
which passed no ``declared_constraint_keys`` — and ``None`` means *do not
skip*.

The discriminating input has two entries. One, unconstrained, covers the
operation and not the path written, so the dispatcher admits the request on
it; the other covers the path and carries a constraint ``system/capability``
does not declare. Skipped, nothing covers the path: ``403
capability_denied``. Read, it covers it: ``200``. The control drops the
constraint.
"""

from __future__ import annotations

import time
from typing import Any

import pytest

from entity_core.capability.issuance import issuance_record_path
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from tests.dial import accept_any_peer

CAP = "system/capability"


def _grants(op: str, written: str, *, constrained: bool) -> list[dict[str, Any]]:
    # Covers the dispatch, and nothing it writes: a path no operation here
    # touches.
    reach = {
        "handlers": {"include": [CAP]},
        "resources": {"include": ["app/elsewhere/*"]},
        "operations": {"include": [op]},
    }
    path = {
        "handlers": {"include": [CAP]},
        "resources": {"include": [written]},
        "operations": {"include": [op]},
    }
    if constrained:
        path["constraints"] = {"k_undeclared": 1}
    return [reach, path]


async def _drive(op: str, written: str, params: dict[str, Any], *, constrained: bool):
    server = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_all_handlers().build()
    )
    await server.start("127.0.0.1", 0)
    port = server._server.sockets[0].getsockname()[1]
    client = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", port, client, accept_identity=accept_any_peer)
    # A root this peer grants the client, signed and recorded: exactly the
    # two entries under test, presented on the request.
    s_ident = create_identity_entity(server.keypair).to_dict(include_hash=True)
    c_hash = create_identity_entity(client).compute_hash()
    root = Entity(type="system/capability/token", data={
        "grants": _grants(op, written, constrained=constrained),
        "granter": s_ident["content_hash"], "grantee": c_hash,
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
            f"entity://{server.peer_id}/{CAP}", op, params,
            capability_override=root, capability_chain_override=[s_ident, sig],
        )
    finally:
        conn.close()
        await conn.wait_closed()
        await server.stop()
    data = resp.result.get("data", {}) if isinstance(resp.result, dict) else {}
    return int(resp.status), data.get("code"), data.get("message")


TARGET = b"\x00" + b"\x42" * 32


class TestRevoke:
    @pytest.mark.asyncio
    async def test_an_entry_with_an_undeclared_constraint_does_not_cover_the_marker(self):
        got = await _drive(
            "revoke", "system/capability/revocations/*", {"token": TARGET},
            constrained=True,
        )
        assert got[:2] == (403, "capability_denied"), got

    @pytest.mark.asyncio
    async def test_control_the_same_entry_unconstrained_covers_it(self):
        got = await _drive(
            "revoke", "system/capability/revocations/*", {"token": TARGET},
            constrained=False,
        )
        assert got[0] == 200, got


class TestConfigure:
    """The same omission at ``configure``'s F2 path check, which arch's
    table did not list."""

    PARAMS = {"peer_pattern": "default", "grants": []}

    @pytest.mark.asyncio
    async def test_an_entry_with_an_undeclared_constraint_does_not_cover_the_policy(self):
        got = await _drive(
            "configure", "system/capability/policy/*", self.PARAMS,
            constrained=True,
        )
        assert got[:2] == (403, "capability_denied"), got

    @pytest.mark.asyncio
    async def test_control_the_same_entry_unconstrained_covers_it(self):
        got = await _drive(
            "configure", "system/capability/policy/*", self.PARAMS,
            constrained=False,
        )
        assert got[0] == 200, got
