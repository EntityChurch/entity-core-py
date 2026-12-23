"""Blob + chunk entity construction, verification, selection and reassembly
per EXTENSION-CONTENT v3.9: §2.1 (the blob, with ``sizes``), §3.3 (verify),
§3.4 (reassemble), §3.6 (FastCDC, via :mod:`entity_handlers.content.fastcdc`)
and §3.8 (``chunks_covering``).

**One producer.** v3.9 (`PROPOSAL-ONE-CHUNKER-FOR-ALL-CONTENT-…` OC1/OC2,
shipped as one cutover with `PROPOSAL-THE-BLOB-CARRIES-ITS-CHUNK-SIZES-…` R1):
every blob this peer writes is the content's **canonical blob**, FastCDC/NC2
at the one 1 MiB target, carrying each chunk's length in ``sizes``.
:func:`build_blob` and :func:`build_blob_streaming` take no chunking
parameters, so no caller can choose another pair. Fixed-size production and
§3.5's size tiers are retired.

**One recompute.** A reader that compares bytes with a received blob by
chunking them again must reproduce the blob's *declared* pair, which is the
sender's claim (chunk-size proposal C2-C4). :func:`recompute_blob` is that
reader's tool, and the only place §3.2's fixed-size algorithm survives.

Pure-ish: the builders return entity objects without touching any content
store; the caller persists. ``verify_content`` and ``reassemble_content`` take
a content-store reference because they read chunks back.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.utils.ecf import Hash

from entity_handlers.content import fastcdc

# -----------------------------------------------------------------------------
# Chunking algorithm identifiers (§2.1 standardized values)
# -----------------------------------------------------------------------------

CHUNKING_FIXED_SIZE: int = 0
"""Fixed-size chunking per §3.2. **Read only: no producer writes it** (v3.9
§1.3); a reader that chunks again meets it as a declared claim."""

CHUNKING_FASTCDC_NC2: int = 1
"""FastCDC with the §3.6.1 gear table, NC=2, min=target/4, max=target*2."""


# -----------------------------------------------------------------------------
# Constants per §10 (v3.9)
# -----------------------------------------------------------------------------

CHUNK_SIZE: int = 1 * 1024 * 1024
"""The one target (v3.9 §1.3, §10.1): every producer writes ``chunking: 1`` at
``chunk_size: 1048576``. ``MIN_CHUNK_SIZE`` and ``MAX_CHUNK_SIZE`` left §10.1
with the size table: FastCDC's own bounds (256 KiB, 2 MiB) are the only ones a
producer meets, and a reader never checks a chunk against a constant."""

INLINE_THRESHOLD: int = 64 * 1024
"""§4.3: a blob whose ``total_size`` is at most 64 KiB has its chunks
inline-included. Pinned by §4.3 itself, no longer read off a chunk constant."""

GET_BATCH_SIZE: int = 64  # §10.2


# -----------------------------------------------------------------------------
# Build result
# -----------------------------------------------------------------------------


@dataclass(frozen=True)
class BlobBuildResult:
    """Result of a build: the blob, its chunk entities, and the blob's hash.
    Pure values; the caller chooses where to persist.
    """

    blob: Entity
    """The ``system/content/blob`` manifest entity (§2.1)."""

    chunks: list[Entity]
    """The ``system/content/chunk`` payload entities in order (§2.2).
    Index-aligned with ``blob.data["chunks"]`` and ``blob.data["sizes"]``.
    """

    blob_hash: Hash
    """Content hash of the blob entity; equal to ``blob.compute_hash()``."""


# -----------------------------------------------------------------------------
# Construction
# -----------------------------------------------------------------------------


#: B-5: a blob's `chunks` name entities of this type, and a decode refuses
#: any other — whose `payload` would otherwise be written to disk.
CHUNK_TYPE = "system/content/chunk"

BLOB_TYPE = "system/content/blob"


def _chunk_entity(payload: bytes) -> Entity:
    """Construct a ``system/content/chunk`` entity."""
    return Entity(type=CHUNK_TYPE, data={"payload": payload})


def _blob_entity(
    *,
    total_size: int,
    chunk_size: int,
    chunking: int,
    chunk_hashes: list[Hash],
    sizes: list[int],
) -> Entity:
    """Construct a ``system/content/blob`` entity per §2.1 (v3.9). `chunks` is
    a flat list of `system/hash` byte strings; ``sizes[i]`` is the byte length
    of the chunk ``chunks[i]`` names (R1).
    """
    return Entity(
        type=BLOB_TYPE,
        data={
            "total_size": total_size,
            "chunk_size": chunk_size,
            "chunking": chunking,
            "chunks": list(chunk_hashes),
            "sizes": list(sizes),
        },
    )


class _Collector:
    """Accumulates chunks as they are cut, and makes the blob listing them."""

    def __init__(self, store: ContentStore | None = None) -> None:
        self.store = store
        self.chunks: list[Entity] = []
        self.hashes: list[Hash] = []
        self.sizes: list[int] = []

    def add(self, piece: bytes) -> None:
        chunk = _chunk_entity(piece)
        if self.store is not None:
            self.store.put(chunk)
        else:
            self.chunks.append(chunk)
        self.hashes.append(chunk.compute_hash())
        self.sizes.append(len(piece))

    def blob(self, *, chunking: int, chunk_size: int) -> Entity:
        return _blob_entity(
            total_size=sum(self.sizes), chunk_size=chunk_size, chunking=chunking,
            chunk_hashes=self.hashes, sizes=self.sizes,
        )


def _build(pieces: Iterable[bytes], *, chunking: int, chunk_size: int) -> BlobBuildResult:
    out = _Collector()
    for piece in pieces:
        out.add(piece)
    blob = out.blob(chunking=chunking, chunk_size=chunk_size)
    return BlobBuildResult(blob=blob, chunks=out.chunks, blob_hash=blob.compute_hash())


def build_blob(data: bytes) -> BlobBuildResult:
    """The producer: ``data``'s **canonical blob** (v3.9 §1.3, OC1).

    FastCDC/NC2 (§3.6) at :data:`CHUNK_SIZE`, whatever the content's size,
    kind or handler, so the same bytes are the same blob whoever wrote them.
    Empty content is a blob with no chunks (OC4): ``chunks: []``, ``sizes: []``.
    """
    return _build(
        fastcdc.chunks_of(data, CHUNK_SIZE),
        chunking=CHUNKING_FASTCDC_NC2, chunk_size=CHUNK_SIZE,
    )


def _fixed_pieces(data: bytes, chunk_size: int) -> Iterator[bytes]:
    """§3.2: every piece ``chunk_size`` bytes but possibly the final one."""
    for start in range(0, len(data), chunk_size):
        yield data[start:start + chunk_size]


def recompute_blob(data: bytes, *, chunking: Any, chunk_size: Any) -> BlobBuildResult:
    """Chunk ``data`` again at a received blob's **declared** pair, to compare.

    For a reader only (chunk-size proposal C2-C4; v3.9 §3.2's lead sentence):
    LOCAL-FILES §5.5's circuit breaker and the bound record's unchanged-bytes
    check. Never a producer: what it returns is the blob the claim describes,
    not this peer's blob of ``data``.

    Raises ``ValueError`` for a pair it cannot chunk at (C1: fixed-size needs
    ``chunk_size >= 1``, FastCDC ``4 <= target_size < 2**62``, and any other
    ``chunking`` is unknown here). The caller answers *differs* (C3).
    """
    if isinstance(chunking, bool) or chunking not in (CHUNKING_FIXED_SIZE, CHUNKING_FASTCDC_NC2):
        raise ValueError(f"cannot chunk at chunking {chunking!r} (only 0 and 1 are defined)")
    if chunking == CHUNKING_FIXED_SIZE:
        # C1, before any input is read: 0 never advances the offset.
        if not isinstance(chunk_size, int) or isinstance(chunk_size, bool) or chunk_size < 1:
            raise ValueError(f"fixed-size chunk_size {chunk_size!r} is below 1 (CONTENT §3.2)")
        return _build(_fixed_pieces(data, chunk_size), chunking=chunking, chunk_size=chunk_size)
    # C1, before any input is read: empty input never reaches the derivation.
    fastcdc.check_target_size(chunk_size)
    return _build(fastcdc.chunks_of(data, chunk_size), chunking=chunking, chunk_size=chunk_size)


def persist(result: BlobBuildResult, store: ContentStore) -> Hash:
    """Persist a build result to a content store. Returns the blob hash.

    Idempotent: the content store is content-addressed and append-only.
    """
    for chunk in result.chunks:
        store.put(chunk)
    store.put(result.blob)
    return result.blob_hash


# -----------------------------------------------------------------------------
# Well-formedness (§2.1 v3.9, R1)
# -----------------------------------------------------------------------------


def _is_uint(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def blob_defect(data: Mapping[str, Any] | None) -> str | None:
    """Why a blob's ``data`` is malformed (§2.1 v3.9), or ``None`` if it is not.

    Well-formed: ``chunks`` and ``sizes`` are lists of one length, every size
    is at least 1, ``sum(sizes) == total_size``, and a fixed-size blob's every
    non-final size equals its ``chunk_size``. **A blob without ``sizes`` is not
    a v3.9 blob.** A consumer MUST NOT use a malformed blob for chunk selection
    or reassembly. ``chunk_size`` is otherwise never read: it is a claim (C2).
    """
    if not isinstance(data, Mapping):
        return "the blob has no data"
    chunks, sizes, total = data.get("chunks"), data.get("sizes"), data.get("total_size")
    if not isinstance(chunks, list):
        return "`chunks` is not a list"
    if not isinstance(sizes, list):
        return "the blob carries no `sizes` (v3.9 R1: required)"
    if len(sizes) != len(chunks):
        return f"{len(sizes)} sizes for {len(chunks)} chunks"
    if not all(_is_uint(s) and s >= 1 for s in sizes):
        return "a size is not an unsigned integer of at least 1"
    if not _is_uint(total) or sum(sizes) != total:
        return f"the sizes sum to {sum(sizes)}, the blob declares total_size {total!r}"
    if data.get("chunking") == CHUNKING_FIXED_SIZE and any(
        s != data.get("chunk_size") for s in sizes[:-1]
    ):
        return "a fixed-size blob's non-final size is not its chunk_size"
    return None


# -----------------------------------------------------------------------------
# Verification (§3.3)
# -----------------------------------------------------------------------------


class ContentVerificationError(Exception):
    """Raised when a blob fails the §3.3 verification gate.

    ``reason`` is one of: ``"malformed_blob"``, ``"missing_chunk"``,
    ``"not_a_chunk"``, ``"size_mismatch"``; all internal predicates, never
    wire codes. ``chunk_hash`` identifies the offending chunk where there is one.
    """

    def __init__(self, reason: str, *, chunk_hash: Hash | None = None) -> None:
        msg = f"content verification failed: {reason}"
        if chunk_hash is not None:
            msg += f" (chunk_hash={chunk_hash.hex()})"
        super().__init__(msg)
        self.reason = reason
        self.chunk_hash = chunk_hash


def verify_content(blob: Entity, store: ContentStore) -> None:
    """Run the §3.3 verification gate: the blob is well-formed (v3.9 §2.1),
    every chunk is present, is a chunk, and is exactly ``sizes[i]`` bytes
    (``size_mismatch``, R1's per-chunk check). With a well-formed blob the
    per-chunk check also gives the total and refuses an empty chunk.

    Per-chunk entity-hash verification is the receiver's responsibility
    on receipt (V7 §1.8 entity fidelity) — not re-run here.
    """
    if blob.type != BLOB_TYPE:
        raise ContentVerificationError(
            f"verify_content called on non-blob entity (type={blob.type})"
        )
    if blob_defect(blob.data) is not None:
        raise ContentVerificationError("malformed_blob")
    for chunk_hash, size in zip(blob.data["chunks"], blob.data["sizes"], strict=True):
        chunk = store.get(chunk_hash)
        if chunk is None:
            raise ContentVerificationError("missing_chunk", chunk_hash=chunk_hash)
        if chunk.type != CHUNK_TYPE:
            raise ContentVerificationError("not_a_chunk", chunk_hash=chunk_hash)
        payload = chunk.data.get("payload", b"")
        if not isinstance(payload, (bytes, bytearray)) or len(payload) != size:
            raise ContentVerificationError("size_mismatch", chunk_hash=chunk_hash)


# -----------------------------------------------------------------------------
# Selection (§3.8, Reference) and reassembly (§3.4)
# -----------------------------------------------------------------------------


class ContentReassemblyError(Exception):
    """Raised when content cannot be reassembled: the blob or a chunk is
    missing (``missing_hash`` carries it), the blob is malformed, or a chunk is
    not the length the blob's ``sizes`` names.
    """

    def __init__(self, reason: str, *, missing_hash: Hash | None = None) -> None:
        msg = f"content reassembly failed: {reason}"
        if missing_hash is not None:
            msg += f" (hash={missing_hash.hex()})"
        super().__init__(msg)
        self.reason = reason
        self.missing_hash = missing_hash


def chunks_covering(blob: Entity, offset: int, length: int) -> list[tuple[int, int]]:
    """§3.8 ``chunks_covering``: ``(index, start)`` for every chunk that
    overlaps ``[offset, min(offset + length, total_size))``.

    A zero-length range, or one starting at or past the end, selects none; a
    range past the end is clamped. Offsets come from ``sizes``, which the blob
    hash covers (R1), so they are the only range a reader can trust. The
    reader then checks each chunk it receives against ``sizes[i]``.

    Raises :class:`ContentReassemblyError` (``malformed_blob``, an internal
    predicate) for a blob :func:`blob_defect` refuses.
    """
    if blob.type != BLOB_TYPE or blob_defect(blob.data) is not None:
        raise ContentReassemblyError("malformed_blob")
    total = blob.data["total_size"]
    if length <= 0 or offset >= total:
        return []
    stop = min(offset + length, total)
    out: list[tuple[int, int]] = []
    start = 0
    for i, size in enumerate(blob.data["sizes"]):
        end = start + size
        if start >= stop:
            break
        if end > offset:
            out.append((i, start))
        start = end
    return out


def _readable_blob(blob_hash: Hash, store: ContentStore) -> Entity:
    """The blob at ``blob_hash``, refused unless it is a well-formed blob."""
    blob = store.get(blob_hash)
    if blob is None:
        raise ContentReassemblyError("blob_not_found", missing_hash=blob_hash)
    if blob.type != BLOB_TYPE:
        raise ContentReassemblyError(
            f"hash resolves to non-blob entity (type={blob.type})"
        )
    # v3.9 R1: a consumer MUST NOT use a malformed blob for reassembly.
    if blob_defect(blob.data) is not None:
        raise ContentReassemblyError("malformed_blob")
    return blob


def _payloads(blob: Entity, store: ContentStore) -> Iterator[bytes]:
    for chunk_hash, size in zip(blob.data["chunks"], blob.data["sizes"], strict=True):
        chunk = store.get(chunk_hash)
        if chunk is None:
            raise ContentReassemblyError("missing_chunk", missing_hash=chunk_hash)
        if chunk.type != CHUNK_TYPE:
            raise ContentReassemblyError("not_a_chunk", missing_hash=chunk_hash)
        payload = chunk.data.get("payload")
        # R1: every chunk is the length `sizes` names, checked as it is used.
        if not isinstance(payload, (bytes, bytearray)) or len(payload) != size:
            raise ContentReassemblyError("size_mismatch", missing_hash=chunk_hash)
        yield bytes(payload)


def reassemble_content(blob_hash: Hash, store: ContentStore) -> bytes:
    """Reassemble raw content bytes from a blob hash per §3.4.

    Concatenates chunk payloads in the order recorded by the blob's
    ``chunks`` list. Raises :class:`ContentReassemblyError` if the blob is
    missing or malformed, or a chunk is missing or not its declared size.

    For blobs ≥ 64 MiB DOMAIN-LOCAL-FILES v1.3 §5.3 SHOULD a streaming
    consumer instead — see :func:`stream_reassemble`.
    """
    blob = _readable_blob(blob_hash, store)
    return b"".join(_payloads(blob, store))


def stream_reassemble(
    blob_hash: Hash, store: ContentStore
) -> Iterator[bytes]:
    """Yield chunk payloads in order for streaming reassembly per §3.4.

    DOMAIN-LOCAL-FILES v1.3 §5.3 L4 SHOULD: for blob sizes ≥ 64 MiB,
    consume this iterator directly into the FS write pipeline.

    The blob itself is checked **now**, before anything is yielded: a missing
    or malformed blob raises :class:`ContentReassemblyError` from this call. A
    missing or wrongly sized chunk raises lazily, when it is reached.
    """
    blob = _readable_blob(blob_hash, store)
    return _payloads(blob, store)


# -----------------------------------------------------------------------------
# Streaming ingest — feed an input stream through FastCDC, persist chunks
# as they're produced, return the blob at the end. DOMAIN-LOCAL-FILES v1.3
# §4.3 L4 SHOULD; the boundaries are the in-memory producer's.
# -----------------------------------------------------------------------------


def build_blob_streaming(
    blocks: Iterator[bytes],
    store: ContentStore,
) -> tuple[Entity, Hash, int]:
    """Stream ``blocks`` through the producer, persist each chunk as it is
    cut, and return ``(blob_entity, blob_hash, total_size)``.

    The canonical blob, as :func:`build_blob` makes it of
    ``b"".join(blocks)``: FastCDC at :data:`CHUNK_SIZE`, the same boundaries,
    the same blob hash. Memory bound: about one ``max_size`` chunk plus the
    sliding buffer, whatever the input's size.
    """
    out = _Collector(store)
    for piece in fastcdc.stream_chunks(blocks, CHUNK_SIZE):
        out.add(piece)
    blob = out.blob(chunking=CHUNKING_FASTCDC_NC2, chunk_size=CHUNK_SIZE)
    store.put(blob)
    return blob, blob.compute_hash(), blob.data["total_size"]


__all__ = [
    "BLOB_TYPE",
    "BlobBuildResult",
    "CHUNKING_FIXED_SIZE",
    "CHUNKING_FASTCDC_NC2",
    "CHUNK_SIZE",
    "CHUNK_TYPE",
    "INLINE_THRESHOLD",
    "GET_BATCH_SIZE",
    "ContentVerificationError",
    "ContentReassemblyError",
    "blob_defect",
    "build_blob",
    "build_blob_streaming",
    "chunks_covering",
    "persist",
    "recompute_blob",
    "verify_content",
    "reassemble_content",
    "stream_reassemble",
]
