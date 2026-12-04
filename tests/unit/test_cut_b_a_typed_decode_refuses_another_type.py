"""Cut B, B-5 (track T10): a typed decode refuses an entity of another type.

workbench-go `ROUTING-2026-11-06-e` (no spec change: it is the record's own
type), relayed by go `ROUTING-2026-11-07-d-…` §1. go's note: *"If your merge
unwraps any typed entity, it has the same mask."* It did.

- **`tree:merge`.** A continuation step with no `on_error` forwards an error
  result (CONTINUATION §3.4). Forwarded as `source` it resolved to nothing and
  answered `404 snapshot_not_found`; as `source_envelope` it answered `missing
  root`. Both hid the upstream refusal. An envelope whose root was not a
  snapshot was ingested, `included` and all, and only then refused.
- **Chunks.** A blob's `chunks` were decoded without a type check, so another
  entity's `payload` reached disk.

The answers match go's (`2dd8606`): `400 invalid_params`, naming what arrived.
"""

from __future__ import annotations

import pytest

from entity_core.handlers.context import HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.tree_registry import TreeRegistry
from entity_handlers.content.chunking import (
    ContentReassemblyError,
    ContentVerificationError,
    build_fixed_size,
    persist,
    reassemble_content,
    verify_content,
)
from entity_handlers.tree import tree_handler

_PERMISSIVE = {"grants": [{
    "handlers": {"include": ["*"]},
    "resources": {"include": ["*"]},
    "operations": {"include": ["*"]},
}]}

_UPSTREAM_403 = {
    "type": "system/protocol/error",
    "data": {"code": "capability_denied", "message": "extract refused"},
}


@pytest.fixture
def ctx() -> HandlerContext:
    store = ContentStore()
    tree = EntityTree("test-peer")
    return HandlerContext(
        local_peer_id="test-peer",
        remote_peer_id="remote-peer",
        handler_grant=_PERMISSIVE,
        caller_capability=_PERMISSIVE,
        emit_pathway=EmitPathway(store, tree),
        tree_registry=TreeRegistry(tree, store),
        handler_pattern="system/tree",
    )


async def _merge(ctx, data: dict) -> dict:
    return await tree_handler("system/tree", "merge", {"data": data}, ctx)


def _code(result: dict) -> str | None:
    return result["result"]["data"].get("code")


class TestMergeRefusesWhatIsNotItsSource:
    @pytest.mark.asyncio
    async def test_a_forwarded_error_as_source_is_not_snapshot_not_found(self, ctx):
        result = await _merge(ctx, {"source": _UPSTREAM_403})
        assert result["status"] == 400, result
        assert _code(result) == "invalid_params"
        assert "capability_denied" in result["result"]["data"]["message"]

    @pytest.mark.asyncio
    async def test_a_forwarded_error_as_source_envelope_names_the_upstream(self, ctx):
        result = await _merge(ctx, {"source_envelope": _UPSTREAM_403})
        assert result["status"] == 400, result
        assert _code(result) == "invalid_params"
        assert "capability_denied" in result["result"]["data"]["message"]

    @pytest.mark.asyncio
    async def test_an_envelope_whose_root_is_not_a_snapshot_ingests_nothing(self, ctx):
        member = Entity(type="app/x", data={"v": 1})
        before = len(ctx.emit_pathway.content_store)
        result = await _merge(ctx, {"source_envelope": {
            "type": "system/protocol/envelope",
            "data": {
                "root": Entity(type="app/not-a-snapshot", data={}).to_dict(include_hash=True),
                "included": {member.compute_hash(): member.to_dict(include_hash=True)},
            },
        }})
        assert result["status"] == 400, result
        assert _code(result) == "invalid_params"
        assert len(ctx.emit_pathway.content_store) == before, "refused, but ingested"

    @pytest.mark.asyncio
    async def test_control_a_raw_envelope_with_a_snapshot_root_passes_admission(self, ctx):
        """§5.4 admits a raw `{root, included}`. Past admission it is judged as
        a snapshot (here: no such target tree)."""
        snap = Entity(type="system/tree/snapshot", data={"root": b"\x00" + b"\x01" * 32})
        result = await _merge(ctx, {
            "source_envelope": {"root": snap.to_dict(include_hash=True), "included": {}},
            "target_tree": "absent",
        })
        assert _code(result) != "invalid_params", result


class TestAChunkIsAChunk:
    def _blob_naming(self, impostor: Entity):
        store = ContentStore()
        built = build_fixed_size(b"hello world")
        persist(built, store)
        blob = built.blob
        store.put(impostor)
        forged = Entity(type="system/content/blob", data={
            **blob.data, "chunks": [impostor.compute_hash()],
        })
        store.put(forged)
        return store, forged

    def test_reassembly_refuses_an_entity_that_is_not_a_chunk(self):
        impostor = Entity(type="app/secret", data={"payload": b"hello world"})
        store, forged = self._blob_naming(impostor)
        with pytest.raises(ContentReassemblyError) as exc:
            reassemble_content(forged.compute_hash(), store)
        assert exc.value.reason == "not_a_chunk"

    def test_verification_refuses_it_too(self):
        impostor = Entity(type="app/secret", data={"payload": b"hello world"})
        store, forged = self._blob_naming(impostor)
        with pytest.raises(ContentVerificationError) as exc:
            verify_content(forged, store)
        assert exc.value.reason == "not_a_chunk"
