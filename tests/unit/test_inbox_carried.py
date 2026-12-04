"""`entity_handlers.inbox_carried` — §3.2a steps 1–4, at the handler.

The wire rows (status/code at the socket, step 5 through the real dispatcher)
are `tests/integration/test_inbox_carried_admission.py`. These pin what only
the handler can show: what step 4 writes, what step 5 is handed, where the
horizon comes from, what a prune removes, and the inner-envelope form.
``admit_carried`` here is a recorder, because the assertion is about what the
handler passes, not about the dispatcher.
"""

from __future__ import annotations

import time
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitContext, EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_handlers.inbox import inbox_handler
from entity_handlers.inbox_carried import (
    ADMITTED_PREFIX,
    DEFAULT_CARRIED_HORIZON_MS,
    carried_horizon_ms,
    prune_admitted,
)
from entity_handlers.relay import inbox_relay_storage_path, make_inbox_relay


def _now() -> int:
    return int(time.time() * 1000)


def _wire(entity: Entity) -> dict[str, Any]:
    return entity.to_dict(include_hash=True)


class _Fixture:
    def __init__(self) -> None:
        self.local = Keypair.generate()
        self.author = Keypair.generate()
        self.author_identity = create_identity_entity(self.author)
        self.author_hash = self.author_identity.compute_hash()
        self.pathway = EmitPathway(ContentStore(), EntityTree(self.local.peer_id))
        self.handed: list[Any] = []

    def execute(self) -> Entity:
        return Entity(
            type="system/protocol/execute",
            data={
                "request_id": f"r-{time.monotonic_ns()}",
                "uri": f"entity://{self.local.peer_id}/system/tree",
                "operation": "get",
                "params": {"type": "primitive/any", "data": {}},
                "author": self.author_hash,
                "capability": b"\x00" + b"\x11" * 32,
                "audience": self.local.peer_id,
                "expires_at": _now() + 60_000,
                "deliver_to": {"uri": f"entity://{self.local.peer_id}/system/inbox/r"},
            },
        )

    def carried(self, exec_entity: Entity, **over: Any) -> Entity:
        data = {
            "audience": self.local.peer_id,
            "expires_at": _now() + 60_000,
            "request": exec_entity.compute_hash(),
        }
        data.update(over)
        return Entity(type="system/inbox/carried", data=data)

    def included(self, *entities: Entity) -> dict[bytes, dict[str, Any]]:
        out: dict[bytes, dict[str, Any]] = {}
        for e in entities:
            out[e.compute_hash()] = _wire(e)
            sig = create_signature_entity(self.author, e.compute_hash(), self.author_hash)
            out[sig.compute_hash()] = _wire(sig)
        out[self.author_hash] = _wire(self.author_identity)
        return out

    def ctx(self, included: dict[bytes, dict[str, Any]], *, wired: bool = True) -> HandlerContext:
        async def admit(envelope: Any, **kwargs: Any) -> int:
            self.handed.append(envelope)
            return 202

        return HandlerContext(
            local_peer_id=self.local.peer_id,
            remote_peer_id="depositor",
            handler_grant={},
            caller_capability={},
            emit_pathway=self.pathway,
            included=included,
            admit_carried=admit if wired else None,
        )


@pytest.mark.asyncio
async def test_step_4_writes_the_record_and_step_5_gets_the_execute_alone():
    f = _Fixture()
    exec_entity = f.execute()
    carried = f.carried(exec_entity)
    resp = await inbox_handler(
        "system/inbox/x", "receive", _wire(carried), f.ctx(f.included(exec_entity, carried)),
    )
    assert resp["status"] == 202 and resp["result"]["data"] == {"admitted": True}

    tree = f.pathway.entity_tree
    record = tree.get(tree.normalize_uri(f"{ADMITTED_PREFIX}/{carried.compute_hash().hex()}"))
    assert record is not None, "§3.2a step 4: no admission record"
    stored = f.pathway.content_store.get(record)
    assert stored.type == "system/inbox/carried"
    assert stored.data["expires_at"] == carried.data["expires_at"]

    assert len(f.handed) == 1
    handed = f.handed[0]
    assert handed.root["content_hash"] == exec_entity.compute_hash()
    hashes = {e["content_hash"] for e in handed.included}
    assert carried.compute_hash() not in hashes and exec_entity.compute_hash() not in hashes
    assert f.author_hash in hashes, "step 5 needs the author's identity to verify"


@pytest.mark.asyncio
async def test_a_carried_deposit_is_never_filed_as_mail():
    """The defect this module closes: the mailbox branch filed it and answered 200."""
    f = _Fixture()
    exec_entity = f.execute()
    carried = f.carried(exec_entity)
    await inbox_handler(
        "system/inbox/x", "receive", _wire(carried), f.ctx(f.included(exec_entity, carried)),
    )
    tree = f.pathway.entity_tree
    assert tree.list_prefix(tree.normalize_uri("system/inbox/x") + "/") == []


@pytest.mark.asyncio
async def test_an_unwired_context_refuses_rather_than_admitting_silently():
    f = _Fixture()
    exec_entity = f.execute()
    carried = f.carried(exec_entity)
    resp = await inbox_handler(
        "system/inbox/x", "receive", _wire(carried),
        f.ctx(f.included(exec_entity, carried), wired=False),
    )
    assert resp["status"] == 500


@pytest.mark.asyncio
async def test_the_inner_envelope_form_is_admitted():
    """RELAY §3.1.1: the inner envelope, rooted at the carried entity."""
    f = _Fixture()
    exec_entity = f.execute()
    carried = f.carried(exec_entity)
    inner = Entity(
        type="system/envelope",
        data={"root": _wire(carried), "included": f.included(exec_entity, carried)},
    )
    resp = await inbox_handler("system/inbox/x", "receive", _wire(inner), f.ctx({}))
    assert resp["status"] == 202, resp
    assert len(f.handed) == 1


@pytest.mark.asyncio
async def test_an_inner_envelope_with_a_miskeyed_entry_is_400():
    f = _Fixture()
    exec_entity = f.execute()
    carried = f.carried(exec_entity)
    included = f.included(exec_entity, carried)
    included[b"\x00" + b"\x22" * 32] = included.pop(exec_entity.compute_hash())
    inner = Entity(type="system/envelope", data={"root": _wire(carried), "included": included})
    resp = await inbox_handler("system/inbox/x", "receive", _wire(inner), f.ctx({}))
    assert resp["status"] == 400
    assert f.handed == []


@pytest.mark.asyncio
async def test_an_inner_envelope_not_rooted_at_a_carried_entity_is_400():
    f = _Fixture()
    exec_entity = f.execute()
    inner = Entity(
        type="system/envelope",
        data={"root": _wire(exec_entity), "included": f.included(exec_entity)},
    )
    resp = await inbox_handler("system/inbox/x", "receive", _wire(inner), f.ctx({}))
    assert resp["status"] == 400
    assert f.handed == []


@pytest.mark.asyncio
async def test_an_execute_signed_by_someone_else_is_401():
    """Both signatures are the author's — the wrapper's AND the EXECUTE's."""
    f = _Fixture()
    exec_entity = f.execute()
    carried = f.carried(exec_entity)
    included = f.included(carried)
    included[exec_entity.compute_hash()] = _wire(exec_entity)
    other = Keypair.generate()
    sig = create_signature_entity(other, exec_entity.compute_hash())
    included[sig.compute_hash()] = _wire(sig)
    resp = await inbox_handler("system/inbox/x", "receive", _wire(carried), f.ctx(included))
    assert (resp["status"], resp["result"]["data"]["code"]) == (401, "authentication_failed")
    assert f.handed == []


@pytest.mark.asyncio
async def test_an_execute_audience_naming_another_peer_is_400():
    f = _Fixture()
    exec_entity = f.execute()
    exec_entity = Entity(
        type=exec_entity.type,
        data={**exec_entity.data, "audience": Keypair.generate().peer_id},
    )
    carried = f.carried(exec_entity)
    resp = await inbox_handler(
        "system/inbox/x", "receive", _wire(carried), f.ctx(f.included(exec_entity, carried)),
    )
    assert (resp["status"], resp["result"]["data"]["code"]) == (400, "invalid_request"), resp


def test_the_horizon_is_the_declarations_else_the_default():
    f = _Fixture()
    ctx = f.ctx({})
    assert carried_horizon_ms(ctx) == DEFAULT_CARRIED_HORIZON_MS
    decl = make_inbox_relay(relays=[], inbox="system/inbox/relayed", carried_horizon_ms=5_000)
    tree = f.pathway.entity_tree
    f.pathway.emit(
        tree.normalize_uri(inbox_relay_storage_path(f.local.peer_id)), decl,
        EmitContext.bootstrap(),
    )
    assert carried_horizon_ms(ctx) == 5_000


@pytest.mark.asyncio
async def test_a_declared_horizon_binds_step_2():
    f = _Fixture()
    decl = make_inbox_relay(relays=[], inbox="system/inbox/relayed", carried_horizon_ms=5_000)
    tree = f.pathway.entity_tree
    f.pathway.emit(
        tree.normalize_uri(inbox_relay_storage_path(f.local.peer_id)), decl,
        EmitContext.bootstrap(),
    )
    exec_entity = f.execute()
    carried = f.carried(exec_entity)  # 60 s ahead, past a 5 s horizon
    resp = await inbox_handler(
        "system/inbox/x", "receive", _wire(carried), f.ctx(f.included(exec_entity, carried)),
    )
    assert (resp["status"], resp["result"]["data"]["code"]) == (400, "invalid_request"), resp


def test_a_prune_removes_only_records_past_expires_at_plus_skew():
    f = _Fixture()
    ctx = f.ctx({})
    tree = f.pathway.entity_tree
    live = Entity(type="system/inbox/carried", data={"expires_at": _now() + 60_000})
    dead = Entity(type="system/inbox/carried", data={"expires_at": _now() - 120_000})
    for e in (live, dead):
        f.pathway.emit(
            tree.normalize_uri(f"{ADMITTED_PREFIX}/{e.compute_hash().hex()}"), e,
            EmitContext.bootstrap(),
        )
    assert prune_admitted(ctx, _now(), EmitContext.bootstrap()) == 1
    left = tree.list_prefix(tree.normalize_uri(ADMITTED_PREFIX) + "/")
    assert left == [tree.normalize_uri(f"{ADMITTED_PREFIX}/{live.compute_hash().hex()}")]


def test_the_inbox_manifest_declares_put_on_the_admission_record():
    """§3.1: *"The inbox handler's manifest declares `put` on
    `system/inbox/admitted/*`."*"""
    from entity_handlers.manifest import INBOX_HANDLER_MANIFEST

    scope = INBOX_HANDLER_MANIFEST.data["internal_scope"]
    assert any(
        "system/inbox/admitted/*" in g["resources"]["include"]
        and "put" in g["operations"]["include"]
        for g in scope
    )
