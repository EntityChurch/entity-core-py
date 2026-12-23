"""§5.6's undeclared-constraint skip at the handler-side readers that omitted it.

§5.6: *"A `constraints` key the target handler does not declare
(`constraint_keys`, §3.7) makes that grant entry unreadable for that handler
… **The skip is in every function that decides from a grant entry for a
handler** `[MUST]`"*. arch ``-08-r`` §3 found ``revoke`` passing no
``declared_constraint_keys`` (``None``: *do not skip*); ``d5f4f30`` fixed it
and ``configure``. The same omission sat at every other handler-side reader
that decides from a caller's grant entry on its own, after dispatch.

The wire rows here are the two such readers a peer at the other end can
reach. Each presents a root with two entries: one, unconstrained, covers the
dispatch and not the second decision; the other covers the second decision
and carries a constraint its target handler does not declare. Skipped,
nothing covers the second decision; read, it does. The control drops the
constraint.

The readers no wire request can isolate — because dispatch's own skip
shadows them, or because they run at load or in a listener — are pinned
in-process in ``tests/unit/test_handler_readers_skip_an_undeclared_constraint.py``.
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

UNDECLARED = {"k_undeclared": 1}


async def _drive(
    handler: str, op: str, params: dict[str, Any], grants: list[dict[str, Any]],
) -> tuple[int, Any, Any]:
    server = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_all_handlers().build()
    )
    await server.start("127.0.0.1", 0)
    port = server._server.sockets[0].getsockname()[1]
    client = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", port, client, accept_identity=accept_any_peer)
    s_ident = create_identity_entity(server.keypair).to_dict(include_hash=True)
    c_hash = create_identity_entity(client).compute_hash()
    root = Entity(type="system/capability/token", data={
        "grants": grants,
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
            f"entity://{server.peer_id}/{handler}", op, params,
            capability_override=root, capability_chain_override=[s_ident, sig],
        )
    finally:
        conn.close()
        await conn.wait_closed()
        await server.stop()
    data = resp.result.get("data", {}) if isinstance(resp.result, dict) else {}
    return int(resp.status), data.get("code"), data.get("message")


def _entry(handler: str, ops: list[str], resources: list[str], *,
           constraints: dict[str, Any] | None = None) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "handlers": {"include": [handler]},
        "resources": {"include": resources},
        "operations": {"include": ops},
    }
    if constraints is not None:
        entry["constraints"] = constraints
    return entry


class TestRevisionHistoryGate:
    """``revision._history_refusal``: *"a history is readable only under
    `get` of the prefix itself"* (A-67 §15.3), decided from the caller's
    entries in ``system/tree``'s frame — which declares no constraint key.
    Dispatch and the handler's own ``log`` check are satisfied by the
    ``system/revision`` entry; only the ``system/tree`` entry grants ``get``.
    """

    PREFIX = "app/"

    def _grants(self, *, constrained: bool) -> list[dict[str, Any]]:
        return [
            _entry("system/revision", ["log"], [self.PREFIX, f"{self.PREFIX}*"]),
            _entry("system/tree", ["get"], [self.PREFIX, f"{self.PREFIX}*"],
                   constraints=UNDECLARED if constrained else None),
        ]

    @pytest.mark.asyncio
    async def test_a_get_entry_with_an_undeclared_constraint_reads_no_history(self):
        got = await _drive("system/revision", "log", {"prefix": self.PREFIX},
                           self._grants(constrained=True))
        assert got[:2] == (403, "capability_denied"), got
        assert "history" in (got[2] or ""), got

    @pytest.mark.asyncio
    async def test_control_the_same_entry_unconstrained_reads_it(self):
        got = await _drive("system/revision", "log", {"prefix": self.PREFIX},
                           self._grants(constrained=False))
        assert got[:2] != (403, "capability_denied"), got


class TestRegistryPinDelta:
    """``registry._handle_set_resolver_config``'s pin-delta check (§4.3
    `[MUST, v1.19]`): a change to ``pinned_bindings`` additionally needs the
    ``pin-bindings`` operation on ``system/registry``, decided from the
    caller's entries — and ``system/registry`` declares no constraint key.
    """

    @staticmethod
    def _grants(*, constrained: bool) -> list[dict[str, Any]]:
        return [
            _entry("system/registry", ["set-resolver-config"], ["*"]),
            _entry("system/registry", ["pin-bindings"], ["*"],
                   constraints=UNDECLARED if constrained else None),
        ]

    @staticmethod
    def _params() -> dict[str, Any]:
        cfg = Entity(type="system/registry/resolver-config", data={
            "resolver_chain": [{"backend_kind": "local-name", "priority": 0}],
            "pinned_bindings": [
                {"name": "alice", "target_peer_id": Keypair.generate().peer_id},
            ],
            "name_format_dispatch": [],
        })
        return {"config": cfg.to_dict(include_hash=False)}

    @pytest.mark.asyncio
    async def test_a_pin_entry_with_an_undeclared_constraint_mints_no_pin(self):
        got = await _drive("system/registry", "set-resolver-config", self._params(),
                           self._grants(constrained=True))
        assert got[:2] == (403, "not_entitled"), got

    @pytest.mark.asyncio
    async def test_control_the_same_entry_unconstrained_mints_it(self):
        got = await _drive("system/registry", "set-resolver-config", self._params(),
                           self._grants(constrained=False))
        assert got[0] == 200, got
