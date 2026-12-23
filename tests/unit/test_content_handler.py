"""Tests for the ``system/content`` handler per EXTENSION-CONTENT v3.5 §6.

Three classes:

1. **path_required gate** (§6.2 / §6.3, behavior change from v3.4) —
   both ``get`` and ``ingest`` MUST return ``path_required`` without a
   resource target.

2. **get** (§6.2) — hash → entity resolution with ``found`` / ``missing``
   semantics; §4.3 small-content inline-include at the 64 KiB boundary
   (the load-bearing 65535 / 65536 / 65537 edge cases).

3. **ingest** (§6.3) — both modes (envelope, entity), exactly-one
   enforcement, hash-mismatch rejection per §6.3 hash validation, and
   the §11.1 MUST ``root`` pass-through in envelope mode.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import DispatchOrigin, HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_handlers.content import (
    CHUNKING_FIXED_SIZE,
    CONTENT_HANDLER_PATTERN,
    build_blob,
    content_handler,
    persist,
    recompute_blob,
)


# -----------------------------------------------------------------------------
# Fixtures
# -----------------------------------------------------------------------------


@dataclass
class Ctx:
    keypair: Keypair
    pathway: EmitPathway
    handler: HandlerContext

    @property
    def store(self) -> ContentStore:
        return self.pathway.content_store


def _make_ctx(
    *,
    resource_targets: list[str] | None = None,
    caller_grants: list[dict] | None = None,
) -> Ctx:
    """``caller_grants=None`` is the peer's own act (no capability presented).

    With grants, the caller is a principal and the handler's own grant is the
    §6.3 serve bound — the default self-grant, which every grant fits under.
    """
    kp = Keypair.generate()
    content_store = ContentStore()
    entity_tree = EntityTree(kp.peer_id)
    pathway = EmitPathway(content_store, entity_tree)
    handler = HandlerContext(
        local_peer_id=kp.peer_id,
        remote_peer_id=kp.peer_id,
        handler_grant=(
            {} if caller_grants is None else {"grants": [_grant("*", "/*/*")]}
        ),
        caller_capability={} if caller_grants is None else {"grants": caller_grants},
        origin=DispatchOrigin.PEER,  # the peer's own act (core -C Am. 1)
        emit_pathway=pathway,
        handler_pattern=CONTENT_HANDLER_PATTERN,
        resource_targets=resource_targets,
        keypair=kp,
    )
    return Ctx(keypair=kp, pathway=pathway, handler=handler)


def _run(coro):
    return asyncio.run(coro)


def _grant(op: str, resource: str, *, exclude: list[str] | None = None) -> dict:
    resources: dict = {"include": [resource]}
    if exclude:
        resources["exclude"] = exclude
    return {
        "handlers": {"include": [CONTENT_HANDLER_PATTERN]},
        "operations": {"include": [op]},
        "resources": resources,
    }


def _ingest(ctx: Ctx, entity: Entity) -> bytes:
    """Seed the way a wire caller does: ``ingest`` stores AND binds (§6.4.2)."""
    r = _run(content_handler(
        CONTENT_HANDLER_PATTERN, "ingest",
        {"data": {"entity": {"type": entity.type, "data": entity.data}}},
        ctx.handler,
    ))
    assert r["status"] == 200, r
    return r["result"]["data"]["root_hash"]


def _bind(ctx: Ctx, namespace: str, h: bytes) -> None:
    """The §6.4.2 binding alone, for a hash already in the store."""
    ctx.pathway.emit_hash(f"{namespace}/{bytes(h).hex()}", h)


def _get(ctx: Ctx, hashes: list) -> dict:
    return _run(content_handler(
        CONTENT_HANDLER_PATTERN, "get", {"data": {"hashes": hashes}}, ctx.handler,
    ))


# -----------------------------------------------------------------------------
# path_required gate (§6.2 / §6.3 — v3.5 behavior change)
# -----------------------------------------------------------------------------


class TestPathRequired:
    def test_get_without_resource_target_rejected(self):
        ctx = _make_ctx()  # no resource_targets
        result = _run(
            content_handler(
                CONTENT_HANDLER_PATTERN, "get",
                {"data": {"hashes": []}}, ctx.handler,
            )
        )
        assert result["status"] == 400
        assert result["result"]["data"]["code"] == "path_required"

    def test_ingest_without_resource_target_rejected(self):
        ctx = _make_ctx()  # no resource_targets
        result = _run(
            content_handler(
                CONTENT_HANDLER_PATTERN, "ingest",
                {"data": {"entity": {"type": "x", "data": {}}}},
                ctx.handler,
            )
        )
        assert result["status"] == 400
        assert result["result"]["data"]["code"] == "path_required"


# -----------------------------------------------------------------------------
# get (§6.2)
# -----------------------------------------------------------------------------


class TestGet:
    def test_returns_found_and_included(self):
        """v3.6 F4 wire shape: result is the content-response entity
        directly; entities ride in `envelope_included` (drained by
        peer.py to the outer wire envelope at send time). Match Go's
        shape on the entity-delivery channel.
        """
        ctx = _make_ctx(resource_targets=["system/content"])
        e1 = Entity(type="custom/thing", data={"x": 1})
        e2 = Entity(type="custom/thing", data={"x": 2})
        h1 = _ingest(ctx, e1)
        h2 = _ingest(ctx, e2)
        result = _run(
            content_handler(
                CONTENT_HANDLER_PATTERN, "get",
                {"data": {"hashes": [h1, h2]}}, ctx.handler,
            )
        )
        assert result["status"] == 200
        resp = result["result"]
        assert resp["type"] == "system/content/content-response"
        # Python's shape: found + missing are arrays of hashes (push-
        # back on §8.3's `found: uint64` — array is strictly more
        # informative than counter; consumers otherwise have to
        # set-difference against the request to recover the same info).
        assert set(resp["data"]["found"]) == {h1, h2}
        assert resp["data"]["missing"] == []
        included = result["envelope_included"]
        assert h1 in included
        assert h2 in included

    def test_unresolved_hashes_go_to_missing(self):
        ctx = _make_ctx(resource_targets=["system/content"])
        fake = b"\x00" + b"\xff" * 32
        result = _run(
            content_handler(
                CONTENT_HANDLER_PATTERN, "get",
                {"data": {"hashes": [fake]}}, ctx.handler,
            )
        )
        assert result["status"] == 200
        resp = result["result"]
        assert resp["data"]["found"] == []
        assert resp["data"]["missing"] == [fake]
        assert result["envelope_included"] == {}

    def test_invalid_hashes_param_400s(self):
        ctx = _make_ctx(resource_targets=["system/content"])
        result = _run(
            content_handler(
                CONTENT_HANDLER_PATTERN, "get",
                {"data": {"hashes": "not-a-list"}}, ctx.handler,
            )
        )
        assert result["status"] == 400
        assert result["result"]["data"]["code"] == "invalid_params"


# -----------------------------------------------------------------------------
# -L: a hash the caller names is authority to nothing (CONTENT §6.2 / §6.4.2)
# -----------------------------------------------------------------------------


class TestGetAdmitsOnlyWhatIsBoundUnderTheNamespace:
    """Core -L L1-L3 and its CONTENT instance — arch
    ``PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ``
    §3 row *CONTENT §6.2 get* and DRAFT 3 §12.3 row *CONTENT §4.3 inline
    include*: ``get`` under N serves H only when ``{N}/{hex(H)}`` binds H.
    Anything else — held for another namespace, held loose, bound to another
    hash — is ``missing``, **byte-identical** to a hash the peer never held (L2).
    """

    NS = "system/content/alice"

    def _unheld_answer(self, ctx: Ctx) -> dict:
        never = Entity(type="custom/thing", data={"never": "held"})
        r = _get(ctx, [never.compute_hash()])
        return {"r": r, "h": never.compute_hash()}

    def _assert_answers_as_not_held(self, ctx: Ctx, h: bytes) -> None:
        held = _get(ctx, [h])
        unheld = self._unheld_answer(ctx)
        assert held["status"] == unheld["r"]["status"] == 200
        assert held["result"]["data"] == {"found": [], "missing": [h]}
        assert held["envelope_included"] == {} == unheld["r"]["envelope_included"]
        assert unheld["r"]["result"]["data"] == {"found": [], "missing": [unheld["h"]]}

    def test_held_but_unbound_is_missing_as_unheld(self):
        ctx = _make_ctx(resource_targets=[self.NS])
        h = ctx.store.put(Entity(type="custom/thing", data={"secret": 1}))
        self._assert_answers_as_not_held(ctx, h)

    def test_bound_under_another_namespace_is_missing_as_unheld(self):
        ctx = _make_ctx(resource_targets=["system/content/bob"])
        h = _ingest(ctx, Entity(type="custom/thing", data={"bobs": 1}))
        ctx.handler.resource_targets = [self.NS]
        self._assert_answers_as_not_held(ctx, h)

    def test_a_binding_naming_another_hash_admits_nothing(self):
        ctx = _make_ctx(resource_targets=[self.NS])
        h = ctx.store.put(Entity(type="custom/thing", data={"target": 1}))
        other = ctx.store.put(Entity(type="custom/thing", data={"other": 1}))
        ctx.pathway.emit_hash(f"{self.NS}/{h.hex()}", other)
        self._assert_answers_as_not_held(ctx, h)

    def test_ingested_into_the_namespace_is_found(self):
        ctx = _make_ctx(resource_targets=[self.NS])
        h = _ingest(ctx, Entity(type="custom/thing", data={"mine": 1}))
        r = _get(ctx, [h])
        assert r["result"]["data"] == {"found": [h], "missing": []}
        assert h in r["envelope_included"]

    def test_inline_chunks_are_admitted_like_the_blob(self):
        """§12.3: a caller's own blob carries out no chunk it could not read."""
        ctx = _make_ctx(resource_targets=[self.NS])
        # Two chunks of a small blob: a fixture, so a recompute at a declared pair.
        built = recompute_blob(b"Y" * 100 + b"Z" * 100, chunking=CHUNKING_FIXED_SIZE, chunk_size=100)
        persist(built, ctx.store)
        chunks = [c.compute_hash() for c in built.chunks]
        assert len(chunks) == 2 and chunks[0] != chunks[1]
        _bind(ctx, self.NS, built.blob_hash)
        _bind(ctx, self.NS, chunks[0])  # chunks[1] is held, not bound here
        r = _get(ctx, [built.blob_hash])
        assert r["result"]["data"]["found"] == [built.blob_hash]
        assert chunks[0] in r["envelope_included"]
        assert chunks[1] not in r["envelope_included"]

    def test_a_principal_reads_a_binding_its_get_covers(self):
        ctx = _make_ctx(
            resource_targets=[self.NS], caller_grants=[_grant("*", f"{self.NS}/*")],
        )
        h = _ingest(ctx, Entity(type="custom/thing", data={"mine": 2}))
        assert _get(ctx, [h])["result"]["data"]["found"] == [h]

    def test_a_binding_the_principals_get_excludes_is_missing(self):
        """*Readable* is a ``get`` of ``{N}/{hex(H)}`` passing ``check_caller_path``
        (core §6.3, the content handler's own frame) — not the namespace dispatch
        alone. An exclude over the leaf answers as not held."""
        ctx = _make_ctx(resource_targets=[self.NS])
        h = _ingest(ctx, Entity(type="custom/thing", data={"fenced": 1}))
        leaf = f"{self.NS}/{h.hex()}"
        ctx.handler.caller_capability = {"grants": [
            _grant("*", f"{self.NS}/*", exclude=[leaf]),
        ]}
        ctx.handler.handler_grant = {"grants": [_grant("*", "/*/*")]}
        self._assert_answers_as_not_held(ctx, h)


# -----------------------------------------------------------------------------
# §4.3 small-content inline-include — the 64 KiB boundary edges
# -----------------------------------------------------------------------------


class TestInlineInclude64KiB:
    """§4.3 + §10.1 pin: inline-include the chunks when the resolved
    blob's ``total_size`` is ``<= INLINE_THRESHOLD`` (65536). Above 65536
    the chunks are NOT inline-included; the caller follows up with a
    second EXECUTE.

    The three boundary tests guard the inclusive ``<=`` discipline.
    """

    @staticmethod
    def _persist_blob_of(ctx: Ctx, total_size: int):
        # The producer's blob: one chunk, every size here being below
        # FastCDC's 256 KiB minimum.
        data = b"X" * total_size
        result = build_blob(data)
        persist(result, ctx.store)
        chunk_hashes = [c.compute_hash() for c in result.chunks]
        for h in [result.blob_hash, *chunk_hashes]:
            _bind(ctx, "system/content", h)
        return result.blob_hash, chunk_hashes

    def test_inline_at_below_threshold(self):
        ctx = _make_ctx(resource_targets=["system/content"])
        blob_hash, chunk_hashes = self._persist_blob_of(ctx, 65535)
        result = _run(
            content_handler(
                CONTENT_HANDLER_PATTERN, "get",
                {"data": {"hashes": [blob_hash]}}, ctx.handler,
            )
        )
        included = result["envelope_included"]
        assert blob_hash in included
        for ch in chunk_hashes:
            assert ch in included, "chunk MUST be inline-included below 64 KiB"

    def test_inline_at_exact_threshold(self):
        """The pin is ``<=`` 65536 — equal-to-boundary STILL inlines."""
        ctx = _make_ctx(resource_targets=["system/content"])
        blob_hash, chunk_hashes = self._persist_blob_of(ctx, 65536)
        result = _run(
            content_handler(
                CONTENT_HANDLER_PATTERN, "get",
                {"data": {"hashes": [blob_hash]}}, ctx.handler,
            )
        )
        included = result["envelope_included"]
        for ch in chunk_hashes:
            assert ch in included

    def test_no_inline_above_threshold(self):
        ctx = _make_ctx(resource_targets=["system/content"])
        blob_hash, chunk_hashes = self._persist_blob_of(ctx, 65537)
        result = _run(
            content_handler(
                CONTENT_HANDLER_PATTERN, "get",
                {"data": {"hashes": [blob_hash]}}, ctx.handler,
            )
        )
        included = result["envelope_included"]
        # Blob itself is included (it was requested); chunks are NOT.
        assert blob_hash in included
        for ch in chunk_hashes:
            assert ch not in included


# -----------------------------------------------------------------------------
# ingest (§6.3)
# -----------------------------------------------------------------------------


class TestIngest:
    def test_entity_mode_stores_and_returns_root_hash(self):
        ctx = _make_ctx(resource_targets=["system/content"])
        e = Entity(type="custom/thing", data={"x": 42})
        expected = e.compute_hash()
        result = _run(
            content_handler(
                CONTENT_HANDLER_PATTERN, "ingest",
                {"data": {"entity": {"type": e.type, "data": e.data}}},
                ctx.handler,
            )
        )
        assert result["status"] == 200
        assert result["result"]["type"] == "system/content/ingest-result"
        body = result["result"]["data"]
        assert body["root_hash"] == expected
        assert body["ingested_count"] == 1
        # Entity mode: no `root` field per §6.3
        assert "root" not in body
        # And the entity is now in the store.
        assert ctx.store.get(expected) is not None

    def test_envelope_mode_returns_root_passthrough_MUST(self):
        """§11.1 MUST: envelope mode with non-null root MUST include the
        inlined `root`. This is the §6.3 chain-composition enabler.
        """
        ctx = _make_ctx(resource_targets=["system/content"])
        root = Entity(type="custom/wrapper", data={"head": b"\x00" + b"H" * 32})
        included_entity = Entity(type="custom/leaf", data={"value": 7})
        included_hash = included_entity.compute_hash()

        envelope = {
            "data": {
                "root": {"type": root.type, "data": root.data},
                "included": {
                    included_hash: {
                        "type": included_entity.type,
                        "data": included_entity.data,
                    }
                },
            }
        }
        result = _run(
            content_handler(
                CONTENT_HANDLER_PATTERN, "ingest",
                {"data": {"envelope": envelope}}, ctx.handler,
            )
        )
        assert result["status"] == 200
        body = result["result"]["data"]
        assert body["ingested_count"] == 2  # root + 1 included
        assert body["root_hash"] == root.compute_hash()
        # The MUST-pass-through:
        assert "root" in body
        assert body["root"]["type"] == "custom/wrapper"
        assert body["root"]["data"] == {"head": b"\x00" + b"H" * 32}
        # Both stored
        assert ctx.store.get(root.compute_hash()) is not None
        assert ctx.store.get(included_hash) is not None

    def test_envelope_mode_hash_mismatch_rejected(self):
        """§6.3: each included entry's content hash MUST be recomputed
        against its key; mismatch is a 400 ``hash_mismatch``.
        """
        ctx = _make_ctx(resource_targets=["system/content"])
        included_entity = Entity(type="custom/leaf", data={"value": 7})
        wrong_key = b"\x00" + b"Z" * 32  # not the entity's actual hash
        envelope = {
            "data": {
                "root": None,
                "included": {
                    wrong_key: {
                        "type": included_entity.type,
                        "data": included_entity.data,
                    }
                },
            }
        }
        result = _run(
            content_handler(
                CONTENT_HANDLER_PATTERN, "ingest",
                {"data": {"envelope": envelope}}, ctx.handler,
            )
        )
        assert result["status"] == 400
        assert result["result"]["data"]["code"] == "hash_mismatch"

    def test_envelope_mode_with_null_root_omits_root_field(self):
        """When ``envelope.root`` is null, ``root`` is absent from the
        result per the §6.3 / §11.1 phrasing (MUST is conditional on
        non-null root).
        """
        ctx = _make_ctx(resource_targets=["system/content"])
        envelope = {"data": {"root": None, "included": {}}}
        result = _run(
            content_handler(
                CONTENT_HANDLER_PATTERN, "ingest",
                {"data": {"envelope": envelope}}, ctx.handler,
            )
        )
        assert result["status"] == 200
        body = result["result"]["data"]
        assert "root" not in body
        assert body["ingested_count"] == 0

    def test_ambiguous_input_rejected(self):
        ctx = _make_ctx(resource_targets=["system/content"])
        result = _run(
            content_handler(
                CONTENT_HANDLER_PATTERN, "ingest",
                {
                    "data": {
                        "envelope": {"data": {"root": None, "included": {}}},
                        "entity": {"type": "x", "data": {}},
                    }
                },
                ctx.handler,
            )
        )
        assert result["status"] == 400
        assert result["result"]["data"]["code"] == "ambiguous_input"

    def test_missing_input_rejected(self):
        ctx = _make_ctx(resource_targets=["system/content"])
        result = _run(
            content_handler(
                CONTENT_HANDLER_PATTERN, "ingest", {"data": {}}, ctx.handler,
            )
        )
        assert result["status"] == 400
        assert result["result"]["data"]["code"] == "missing_input"

    def test_idempotency(self):
        """Content-addressed storage is inherently idempotent — re-
        ingesting the same entity is a no-op.
        """
        ctx = _make_ctx(resource_targets=["system/content"])
        e = Entity(type="custom/thing", data={"x": "stable"})
        params = {"data": {"entity": {"type": e.type, "data": e.data}}}

        r1 = _run(
            content_handler(CONTENT_HANDLER_PATTERN, "ingest", params, ctx.handler)
        )
        r2 = _run(
            content_handler(CONTENT_HANDLER_PATTERN, "ingest", params, ctx.handler)
        )
        assert r1["result"]["data"]["root_hash"] == r2["result"]["data"]["root_hash"]
        assert len(ctx.store) == 1


# -----------------------------------------------------------------------------
# Hash Tree Presence binding (CONTENT §6.4.2 MUST)
# -----------------------------------------------------------------------------


class TestHashTreePresence:
    """CONTENT §6.4.2 Hash Tree Presence MUST: every ingested entity
    gets a binding at `{namespace}/{hex(H)} → H` in the entity tree.

    Per the arch serving-mode content-scope ruling
    follow-up §2.3: this was the cohort-wide gap blocking namespace-
    scoped serving (`system/peer/transport/http-poll` content-get).
    Python landed it here; Rust+Go follow per ruling §4.
    """

    def test_entity_mode_writes_binding(self):
        namespace = "system/content/public"
        ctx = _make_ctx(resource_targets=[namespace])
        e = Entity(type="custom/thing", data={"x": 42})
        h = e.compute_hash()
        _run(
            content_handler(
                CONTENT_HANDLER_PATTERN, "ingest",
                {"data": {"entity": {"type": e.type, "data": e.data}}},
                ctx.handler,
            )
        )
        leaf = f"{namespace}/{h.hex()}"
        bound = ctx.pathway.entity_tree.get(leaf)
        assert bound == h, (
            f"missing §6.4.2 binding at {leaf!r}: got {bound!r}, expected {h.hex()!r}"
        )

    def test_envelope_mode_writes_binding_for_root_and_included(self):
        namespace = "system/content/public"
        ctx = _make_ctx(resource_targets=[namespace])
        root = Entity(type="custom/wrapper", data={"head": b"\x00" + b"H" * 32})
        leaf_entity = Entity(type="custom/leaf", data={"value": 7})
        root_h = root.compute_hash()
        leaf_h = leaf_entity.compute_hash()
        envelope = {
            "data": {
                "root": {"type": root.type, "data": root.data},
                "included": {
                    leaf_h: {"type": leaf_entity.type, "data": leaf_entity.data},
                },
            }
        }
        _run(
            content_handler(
                CONTENT_HANDLER_PATTERN, "ingest",
                {"data": {"envelope": envelope}}, ctx.handler,
            )
        )
        # Both root and included entry get bindings.
        for h in (root_h, leaf_h):
            leaf = f"{namespace}/{h.hex()}"
            assert ctx.pathway.entity_tree.get(leaf) == h, (
                f"missing §6.4.2 binding for {h.hex()} at {leaf!r}"
            )

    def test_binding_uses_caller_namespace_not_handler_prefix(self):
        """The binding sits under the *caller's resource target*, not the
        handler's `system/content` prefix. An operator publishing into
        `system/content/shared` gets bindings under `.../shared/...`,
        which is what NamespaceScope(namespace='system/content/shared')
        reads."""
        namespace = "system/content/shared"
        ctx = _make_ctx(resource_targets=[namespace])
        e = Entity(type="custom/thing", data={"label": "shared"})
        h = e.compute_hash()
        _run(
            content_handler(
                CONTENT_HANDLER_PATTERN, "ingest",
                {"data": {"entity": {"type": e.type, "data": e.data}}},
                ctx.handler,
            )
        )
        assert ctx.pathway.entity_tree.get(f"{namespace}/{h.hex()}") == h
        # NOT bound at the handler-prefix path.
        assert ctx.pathway.entity_tree.get(f"system/content/{h.hex()}") is None


# -----------------------------------------------------------------------------
# Unsupported operation
# -----------------------------------------------------------------------------


class TestUnsupportedOperation:
    def test_returns_501(self):
        ctx = _make_ctx(resource_targets=["system/content"])
        result = _run(
            content_handler(
                CONTENT_HANDLER_PATTERN, "vacuum", {"data": {}}, ctx.handler,
            )
        )
        assert result["status"] == 501
        assert result["result"]["data"]["code"] == "unsupported_operation"
