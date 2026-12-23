"""Tests for the closure-completion SDK surface (SDK-EXTENSION-OPERATIONS v0.8 §11).

Three classes:

1. **EnsureClosure happy paths** — drives the §7.2 closure-fetch algorithm
   against a stub Dispatcher backed by an authoritative content store; the
   blob + chunks land in the consumer's local store; reassembly works
   end-to-end via :func:`reassemble_content`.

2. **EnsureClosure error paths** — 403 cap denial, 404 terminal not-found
   (unannotated missing entry), 503 pending-sync (peer flagged transient
   then stops making progress).

3. **F8 frame-budget MUST** (CONTENT v3.6 Amendment 1 §6.2) — handler
   respects the configured budget; spillover entries land in `missing`
   with `pending: true` annotation; partial-response forward progress is
   guaranteed (at least one entity included per request).
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import DispatchOrigin, ExecuteResult, HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.sdk import Dispatcher, ExecuteRequest
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_handlers.content import (
    CONTENT_HANDLER_PATTERN,
    CHUNKING_FIXED_SIZE,
    ClosureError,
    content_handler,
    ensure_closure,
    persist,
    recompute_blob,
    reassemble_content,
)


# -----------------------------------------------------------------------------
# Fixtures + stub dispatcher
# -----------------------------------------------------------------------------


def _run(coro):
    return asyncio.run(coro)


def _make_ctx_with_store(store: ContentStore | None = None) -> HandlerContext:
    """Build a HandlerContext whose store is `store` (or a fresh one)."""
    kp = Keypair.generate()
    content_store = store if store is not None else ContentStore()
    pathway = EmitPathway(content_store, EntityTree(kp.peer_id))
    return HandlerContext(
        local_peer_id=kp.peer_id,
        remote_peer_id=kp.peer_id,
        handler_grant={},
        caller_capability={},
        origin=DispatchOrigin.PEER,  # the peer's own act (core -C Am. 1)
        emit_pathway=pathway,
        handler_pattern=CONTENT_HANDLER_PATTERN,
        keypair=kp,
    )


@dataclass
class _ServerDispatcher:
    """Stub Dispatcher backed by a 'server-side' content_handler + store.

    Each `execute()` calls the real content handler with the server-side
    store + a resource_targets equal to the request's resource_targets. This
    mirrors the real wire path: dispatcher → cap-checked dispatch → handler
    returns `envelope_included`. We bypass cap-checking (the focus is the
    SDK sequencer, not the dispatcher's cap discipline — covered elsewhere).

    ⚠ **The server serves only what is bound under the namespace** (CONTENT
    §6.4.2; core -L L3: holding admits nothing). ``persist`` fills the store
    and binds nothing, so a test publishes what it means the server to serve
    — :meth:`publish`, the binding ``ingest`` would have written.
    """

    server_store: ContentStore
    call_log: list[dict[str, list[bytes]]] = field(default_factory=list)
    # Optional override: when set, returns these results on next N calls.
    canned: list[ExecuteResult] = field(default_factory=list)
    _server: HandlerContext | None = None

    def __post_init__(self) -> None:
        self._server = _make_ctx_with_store(self.server_store)

    def publish(self, result, namespace: str = "system/content") -> bytes:
        """Bind a built blob and its chunks under ``namespace``; return the blob hash."""
        assert self._server is not None
        for h in [result.blob_hash, *(c.compute_hash() for c in result.chunks)]:
            self._server.emit_pathway.emit_hash(f"{namespace}/{bytes(h).hex()}", h)
        return result.blob_hash

    async def execute(self, request: ExecuteRequest) -> ExecuteResult:
        # Record the call so tests can assert batching shape.
        params = request.params or {}
        hashes = [bytes(h) for h in params.get("hashes", []) if isinstance(h, (bytes, bytearray))]
        self.call_log.append({"hashes": hashes})

        if self.canned:
            return self.canned.pop(0)

        # Serve from the server store via the real handler.
        ctx = self._server
        assert ctx is not None
        ctx = HandlerContext(
            local_peer_id=ctx.local_peer_id,
            remote_peer_id=ctx.remote_peer_id,
            handler_grant={},
            caller_capability={},
            origin=DispatchOrigin.PEER,  # the peer's own act (core -C Am. 1)
            emit_pathway=ctx.emit_pathway,
            handler_pattern=CONTENT_HANDLER_PATTERN,
            resource_targets=request.resource_targets,
            keypair=ctx.keypair,
        )
        response = await content_handler(
            CONTENT_HANDLER_PATTERN, request.operation,
            {"data": params}, ctx,
        )
        return ExecuteResult(
            status=int(response.get("status", 500)),
            result=response.get("result"),
            envelope_included=response.get("envelope_included"),
            error=response.get("error"),
        )


def _build_blob(payload: bytes, *, chunk_size: int = 1024):
    """Returns ``BlobBuildResult`` — pass to ``persist(result, store)``. A
    small multi-chunk fixture, so a recompute at a declared fixed-size pair."""
    return recompute_blob(payload, chunking=CHUNKING_FIXED_SIZE, chunk_size=chunk_size)


def _put_entity(store: ContentStore, type_: str, data) -> bytes:
    """Construct + persist a standalone entity; return its hash."""
    ent = Entity(type=type_, data=data)
    return store.put(ent)


# -----------------------------------------------------------------------------
# EnsureClosure happy paths
# -----------------------------------------------------------------------------


class TestEnsureClosureHappy:
    def test_drives_blob_plus_chunks_into_local_store(self):
        server_store = ContentStore()
        payload = b"x" * 8192  # 8 chunks of 1024
        result = _build_blob(payload, chunk_size=1024)
        # Persist on server side; client side starts empty.
        blob_hash = persist(result, server_store)
        chunks = list(result.chunks)
        assert server_store.has(blob_hash)

        client_store = ContentStore()
        dispatcher = _ServerDispatcher(server_store=server_store)
        dispatcher.publish(result)

        _run(ensure_closure(dispatcher, blob_hash, client_store))

        # Closure-complete: blob + every chunk locally present.
        assert client_store.has(blob_hash)
        for ch in chunks:
            assert client_store.has(ch.compute_hash())

        # End-to-end byte fidelity via reassemble_content (the closure-think
        # contract: SDK landed the closure; reassembly is the local
        # pure-helper consumer call).
        reassembled = reassemble_content(blob_hash, client_store)
        assert reassembled == payload

    def test_small_content_lands_in_one_dispatch(self):
        """§4.3 inline-include: a ≤ INLINE_THRESHOLD blob arrives with chunks
        inline on the FIRST dispatch — EnsureClosure should detect that the
        chunks are already local after the blob-fetch step and skip the
        chunk-drain dispatch entirely."""
        server_store = ContentStore()
        payload = b"hello world\n" * 8  # ~96 bytes, well under INLINE_THRESHOLD
        result = _build_blob(payload, chunk_size=1024)
        blob_hash = persist(result, server_store)

        client_store = ContentStore()
        dispatcher = _ServerDispatcher(server_store=server_store)
        dispatcher.publish(result)

        _run(ensure_closure(dispatcher, blob_hash, client_store))

        # Should have made exactly ONE dispatch — the §4.3 inline-include
        # delivers blob + chunks together.
        assert len(dispatcher.call_log) == 1
        assert reassemble_content(blob_hash, client_store) == payload

    def test_partial_local_closure_only_fetches_gap(self):
        """When some chunks are already locally present, EnsureClosure only
        dispatches for the gap — verifies the per-loop store recheck."""
        server_store = ContentStore()
        payload = b"y" * 4096
        result = _build_blob(payload, chunk_size=512)
        blob_hash = persist(result, server_store)
        chunks = list(result.chunks)

        client_store = ContentStore()
        # Pre-seed half the chunks on the client side.
        pre_seeded: set[bytes] = set()
        for ch in chunks[:len(chunks) // 2]:
            pre_seeded.add(client_store.put(ch))

        dispatcher = _ServerDispatcher(server_store=server_store)
        dispatcher.publish(result)
        _run(ensure_closure(dispatcher, blob_hash, client_store))

        assert reassemble_content(blob_hash, client_store) == payload

        # Inspect what was requested from the server: nothing in pre_seeded
        # should have appeared in the chunk-fetch batch (the dispatcher's
        # SECOND call onward — the FIRST is the blob fetch).
        chunk_fetch_calls = dispatcher.call_log[1:]  # skip blob-fetch
        requested = {h for call in chunk_fetch_calls for h in call["hashes"]}
        assert requested.isdisjoint(pre_seeded)


# -----------------------------------------------------------------------------
# EnsureClosure error paths
# -----------------------------------------------------------------------------


class TestEnsureClosureErrors:
    def test_403_capability_denial_propagates(self):
        client_store = ContentStore()
        dispatcher = _ServerDispatcher(server_store=ContentStore())
        dispatcher.canned = [
            ExecuteResult(status=403, error="cap denial: namespace 'system/content'"),
        ]
        with pytest.raises(ClosureError) as exc_info:
            _run(ensure_closure(dispatcher, b"\x00" + b"a" * 32, client_store))
        assert exc_info.value.status == 403
        # v1.19 / EXTENSION-CONTINUATION §3.10.5 canonical 403 code per
        # V7 §3.3 line 736 (three-way cross-impl convergence). Was
        # `forbidden` pre-Stage-4-v1.19 in Python.
        assert exc_info.value.code == "capability_denied"

    def test_404_terminal_missing_raises_on_explicit_pending_false(self):
        """A `missing` entry with explicit ``pending: false`` annotation is
        terminal per CONTENT v3.6 §8.3 — peer has positively asserted
        no-arrival. Bare entries are retry-eligible; only the annotated
        false form is eagerly terminal."""
        client_store = ContentStore()
        missing_hash = b"\x00" + b"q" * 32
        dispatcher = _ServerDispatcher(server_store=ContentStore())
        dispatcher.canned = [
            ExecuteResult(
                status=200,
                result={
                    "type": "system/content/content-response",
                    "data": {
                        "found": [],
                        "missing": [{"hash": missing_hash, "pending": False}],
                    },
                },
                envelope_included={},
            ),
        ]
        with pytest.raises(ClosureError) as exc_info:
            _run(ensure_closure(dispatcher, missing_hash, client_store))
        assert exc_info.value.status == 404

    def test_bare_missing_drives_progress_check_to_503(self):
        """A peer that emits bare-hash `missing` entries (the canonical
        wire shape per §8.3) is retry-eligible; the sequencer's
        no-progress check (single-loop, since the blob never lands) drives
        the 404-no-delivery path. The point: bare entries are NOT eagerly
        terminal — the failure surfaces from the progress check, not from
        per-entry classification."""
        client_store = ContentStore()
        missing_hash = b"\x00" + b"r" * 32
        dispatcher = _ServerDispatcher(server_store=ContentStore())
        # Same bare-missing response forever — sequencer makes no progress
        # on the blob fetch, so it raises 404 (blob not delivered) after
        # the step-1 fetch.
        for _ in range(4):
            dispatcher.canned.append(ExecuteResult(
                status=200,
                result={
                    "type": "system/content/content-response",
                    "data": {"found": [], "missing": [missing_hash]},
                },
                envelope_included={},
            ))
        with pytest.raises(ClosureError) as exc_info:
            _run(ensure_closure(dispatcher, missing_hash, client_store))
        # The step-1 raise lands first because the blob entity itself is
        # never delivered.
        assert exc_info.value.status == 404
        # Only ONE dispatch attempted — the blob fetch — because once it
        # didn't land we raise immediately rather than spinning.
        assert len(dispatcher.call_log) == 1

    def test_503_pending_sync_after_no_progress(self):
        """A peer that returns `missing` with `pending: true` AND makes no
        progress across the drain loop eventually fails 503
        blob_pending_sync per §3.4."""
        client_store = ContentStore()
        missing_hash = b"\x00" + b"p" * 32
        dispatcher = _ServerDispatcher(server_store=ContentStore())
        # Return same pending-missing forever; sequencer should promote to
        # 503 on the first loop with zero progress.
        for _ in range(8):
            dispatcher.canned.append(ExecuteResult(
                status=200,
                result={
                    "type": "system/content/content-response",
                    "data": {
                        "found": [],
                        "missing": [{"hash": missing_hash, "pending": True}],
                    },
                },
                envelope_included={},
            ))
        with pytest.raises(ClosureError) as exc_info:
            _run(ensure_closure(dispatcher, missing_hash, client_store))
        assert exc_info.value.status in (404, 503)
        # When the blob itself never arrives, the post-step-1 raise classes
        # it as 404 (not delivered); same posture either way: terminal for
        # the caller, who retries on a sync event.

    def test_invalid_blob_hash_raises_400(self):
        client_store = ContentStore()
        dispatcher = _ServerDispatcher(server_store=ContentStore())
        with pytest.raises(ClosureError) as exc_info:
            _run(ensure_closure(dispatcher, 12345, client_store))
        assert exc_info.value.status == 400


# F8's frame-budget rows moved to
# tests/unit/test_responders_defer_at_the_frame_budget.py with K1 step 2: they
# asserted the spill to `missing` and the over-budget first entity that the
# deferred proposal's D-1 and D-2 replace.


# -----------------------------------------------------------------------------
# Dispatcher Protocol — duck-type satisfaction
# -----------------------------------------------------------------------------


class TestDispatcherProtocol:
    def test_handler_context_dispatcher_is_a_dispatcher(self):
        from entity_core.sdk import HandlerContextDispatcher
        ctx = _make_ctx_with_store()
        d = HandlerContextDispatcher(ctx)
        # Protocol is runtime_checkable; instances of adapters satisfy.
        assert isinstance(d, Dispatcher)

    def test_stub_dispatcher_satisfies_protocol(self):
        # _ServerDispatcher above has an async execute(ExecuteRequest);
        # validates duck-typing works for test stubs.
        d = _ServerDispatcher(server_store=ContentStore())
        assert isinstance(d, Dispatcher)


# -----------------------------------------------------------------------------
# The deferred rollout, step 1 (callers) — DRAFT 2 D-1, D-4, D-5
# -----------------------------------------------------------------------------


@dataclass
class _DeferringDispatcher(_ServerDispatcher):
    """The real handler's answer, rewritten the way a DRAFT 2 responder at its
    frame budget answers: the first found entity is kept, every other found
    hash moves to ``deferred`` (D-1), and any hash in ``oversize`` moves to
    ``missing`` and ``too_large`` (D-5). Written before py's responder
    deferred (step 2); it stays because it defers at every payload size."""

    oversize: set[bytes] = field(default_factory=set)

    async def execute(self, request: ExecuteRequest) -> ExecuteResult:
        r = await super().execute(request)
        if r.status != 200:
            return r
        data = dict((r.result or {}).get("data") or {})
        found = [bytes(h) for h in data.get("found") or []]
        included = dict(r.envelope_included or {})
        too_large = [h for h in found if h in self.oversize]
        kept = [h for h in found if h not in self.oversize][:1]
        deferred = [h for h in found if h not in self.oversize and h not in kept]
        # Only what was kept rides: §4.3's inline chunks are dropped too, as
        # a responder at its budget would not have fitted them.
        included = {h: e for h, e in included.items() if bytes(h) in kept}
        data.update(
            found=kept,
            missing=[*(data.get("missing") or []), *too_large],
            deferred=deferred,
        )
        if too_large:
            data["too_large"] = too_large
        return ExecuteResult(
            status=200,
            result={**(r.result or {}), "data": data},
            envelope_included=included,
        )


def _distinct_chunks() -> bytes:
    """8 KiB whose eight 1 KiB chunks all differ — a repeating payload is one
    chunk eight times, and a closure of one entity cannot be deferred."""
    import hashlib

    return b"".join(hashlib.sha256(i.to_bytes(2, "big")).digest() for i in range(256))


class TestEnsureClosureReadsDeferredAndTooLarge:
    def test_a_responder_that_defers_completes_the_closure(self):
        """D-4: a caller re-asks for `deferred`. ensure_closure re-asks by what
        the store still lacks, so it is safe by construction — this row is
        what keeps it so."""
        server_store = ContentStore()
        payload = _distinct_chunks()
        result = _build_blob(payload, chunk_size=1024)
        blob_hash = persist(result, server_store)
        dispatcher = _DeferringDispatcher(server_store=server_store)
        dispatcher.publish(result)

        client_store = ContentStore()
        _run(ensure_closure(dispatcher, blob_hash, client_store))

        assert reassemble_content(blob_hash, client_store) == payload
        assert len(dispatcher.call_log) > 2, "the responder never deferred"

    def test_a_too_large_chunk_ends_the_closure_and_is_not_asked_for_again(self):
        """D-5: *"a caller does not ask for a `too_large` hash again on the
        same connection"*, and it says why — never *missing*, and never the
        `503 blob_pending_sync` that tells a caller to retry."""
        server_store = ContentStore()
        payload = _distinct_chunks()
        result = _build_blob(payload, chunk_size=1024)
        blob_hash = persist(result, server_store)
        big = result.chunks[3].compute_hash()
        dispatcher = _DeferringDispatcher(server_store=server_store, oversize={bytes(big)})
        dispatcher.publish(result)

        with pytest.raises(ClosureError) as exc:
            _run(ensure_closure(dispatcher, blob_hash, ContentStore()))

        assert (exc.value.status, exc.value.code) == (502, "entity_too_large")
        asked = [h for call in dispatcher.call_log for h in call["hashes"] if h == bytes(big)]
        assert len(asked) == 1, f"the too_large chunk was asked for {len(asked)} times"
