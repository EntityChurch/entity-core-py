"""Blob + chunk construction, well-formedness, verification, selection and
reassembly per EXTENSION-CONTENT v3.9.

v3.9 is one cutover of two drafts, so every blob hash changes once:

* `PROPOSAL-ONE-CHUNKER-FOR-ALL-CONTENT-SO-THE-SAME-BYTES-ARE-ONE-BLOB-WHOEVER-
  WROTE-THEM` (OC1-OC4): the producer writes FastCDC/NC2 at 1 MiB and nothing
  else; empty content is a blob with no chunks. Fixed-size survives only as
  the reader's recompute at a declared pair (§3.2's lead sentence).
* `PROPOSAL-THE-BLOB-CARRIES-ITS-CHUNK-SIZES-SO-A-READER-CAN-SEEK-AND-A-
  HANDLER-SERVES-ONLY-WHAT-THE-REQUEST-NAMES` R1: the blob carries ``sizes``;
  a malformed blob is never selected from or reassembled (CT-SIZES), and §3.8
  ``chunks_covering`` selects by it (CT-RANGE).

The byte-for-byte chunker rows (OC-1…OC-8) are
``tests/conformance/test_content_chunker_oc.py``.
"""

from __future__ import annotations

import inspect
import random

import pytest

from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_handlers.content import chunking
from entity_handlers.content.chunking import (
    CHUNK_SIZE,
    CHUNKING_FASTCDC_NC2,
    CHUNKING_FIXED_SIZE,
    ContentReassemblyError,
    ContentVerificationError,
    blob_defect,
    build_blob,
    build_blob_streaming,
    chunks_covering,
    persist,
    reassemble_content,
    recompute_blob,
    stream_reassemble,
    verify_content,
)


def _seeded_bytes(n: int, seed: int = 0xC0FFEE) -> bytes:
    return random.Random(seed).randbytes(n)


def _blob(chunk_payloads: list[bytes], **override) -> tuple[Entity, list[Entity]]:
    """A blob over ``chunk_payloads`` (its own sizes), any member overridden;
    an override of ``None`` removes the member."""
    chunks = [Entity(type="system/content/chunk", data={"payload": p}) for p in chunk_payloads]
    data = {
        "total_size": sum(map(len, chunk_payloads)),
        "chunk_size": CHUNK_SIZE,
        "chunking": CHUNKING_FASTCDC_NC2,
        "chunks": [c.compute_hash() for c in chunks],
        "sizes": [len(p) for p in chunk_payloads],
    }
    for k, v in override.items():
        if v is None:
            data.pop(k)
        else:
            data[k] = v
    return Entity(type="system/content/blob", data=data), chunks


def _stored(blob: Entity, chunks: list[Entity]) -> ContentStore:
    store = ContentStore()
    for c in chunks:
        store.put(c)
    store.put(blob)
    return store


# -----------------------------------------------------------------------------
# The producer (OC1, OC4, R1)
# -----------------------------------------------------------------------------


class TestTheProducer:
    def test_it_writes_fastcdc_at_the_one_target(self):
        result = build_blob(_seeded_bytes(3 * CHUNK_SIZE, seed=7))
        assert result.blob.data["chunking"] == CHUNKING_FASTCDC_NC2
        assert result.blob.data["chunk_size"] == CHUNK_SIZE == 1048576

    def test_it_takes_no_chunking_parameters(self):
        """OC1: no caller can choose another pair: the producer has no knob."""
        assert list(inspect.signature(build_blob).parameters) == ["data"]
        assert list(inspect.signature(build_blob_streaming).parameters) == ["blocks", "store"]
        with pytest.raises(TypeError):
            build_blob(b"x", chunk_size=4)  # type: ignore[call-arg]

    def test_sizes_are_each_chunks_length(self):
        data = _seeded_bytes(5 * CHUNK_SIZE, seed=11)
        result = build_blob(data)
        sizes = result.blob.data["sizes"]
        assert sizes == [len(c.data["payload"]) for c in result.chunks]
        assert len(sizes) == len(result.blob.data["chunks"]) > 1
        assert sum(sizes) == result.blob.data["total_size"] == len(data)
        assert blob_defect(result.blob.data) is None

    def test_the_blob_has_exactly_the_five_v3_9_members(self):
        assert set(build_blob(b"abc").blob.data) == {
            "total_size", "chunk_size", "chunking", "chunks", "sizes",
        }

    def test_empty_content_is_a_blob_with_no_chunks(self):
        """OC4: `total_size: 0`, `chunks: []`, `sizes: []`."""
        result = build_blob(b"")
        assert result.blob.data == {
            "total_size": 0, "chunk_size": CHUNK_SIZE, "chunking": CHUNKING_FASTCDC_NC2,
            "chunks": [], "sizes": [],
        }
        assert result.chunks == []
        assert blob_defect(result.blob.data) is None
        assert reassemble_content(persist(result, ContentStore()), _stored(result.blob, [])) == b""

    def test_content_below_min_size_is_one_chunk(self):
        result = build_blob(b"hello world")
        assert result.blob.data["sizes"] == [11]

    def test_the_same_bytes_are_one_blob(self):
        data = _seeded_bytes(2 * CHUNK_SIZE + 17, seed=42)
        assert build_blob(data).blob_hash == build_blob(bytes(data)).blob_hash

    def test_round_trips_via_persistence(self):
        data = _seeded_bytes(3 * CHUNK_SIZE, seed=0xAB)
        result = build_blob(data)
        store = ContentStore()
        assert persist(result, store) == result.blob_hash
        verify_content(result.blob, store)
        assert reassemble_content(result.blob_hash, store) == data


class TestStreamingIngest:
    """`build_blob_streaming` is the producer, fed in blocks: the same blob."""

    @pytest.mark.parametrize("size", [0, 128 * 1024, 4 * 1024 * 1024 + 3])
    def test_it_is_the_in_memory_producers_blob(self, size):
        data = _seeded_bytes(size, seed=42)
        block = 64 * 1024 + 7  # an awkward size to stress the buffer
        store = ContentStore()
        blob, blob_hash, total = build_blob_streaming(
            (data[i:i + block] for i in range(0, len(data), block)), store,
        )
        ref = build_blob(data)
        assert blob_hash == ref.blob_hash
        assert blob.data == ref.blob.data
        assert total == size
        assert reassemble_content(blob_hash, store) == data

    def test_stream_reassemble_matches_buffered(self):
        data = _seeded_bytes(3 * CHUNK_SIZE, seed=99)
        store = ContentStore()
        result = build_blob(data)
        persist(result, store)
        streamed = b"".join(stream_reassemble(result.blob_hash, store))
        assert streamed == reassemble_content(result.blob_hash, store) == data


# -----------------------------------------------------------------------------
# The reader's recompute at a declared pair (chunk-size proposal C2-C4)
# -----------------------------------------------------------------------------


class TestRecomputeAtADeclaredPair:
    """§3.2 stays only so a reader that chunks again can reproduce a declared
    `chunking: 0`. What it builds is the claim's blob, in the v3.9 shape."""

    def test_fixed_size_boundaries(self):
        data = b"A" * 1024 + b"B" * 1024 + b"C" * 500
        result = recompute_blob(data, chunking=CHUNKING_FIXED_SIZE, chunk_size=1024)
        assert [c.data["payload"] for c in result.chunks] == [b"A" * 1024, b"B" * 1024, b"C" * 500]
        assert result.blob.data["sizes"] == [1024, 1024, 500]
        assert result.blob.data["chunking"] == CHUNKING_FIXED_SIZE
        assert result.blob.data["chunk_size"] == 1024
        assert blob_defect(result.blob.data) is None

    def test_fixed_size_empty(self):
        result = recompute_blob(b"", chunking=CHUNKING_FIXED_SIZE, chunk_size=1024)
        assert result.blob.data["chunks"] == result.blob.data["sizes"] == []

    def test_fastcdc_at_the_canonical_pair_is_the_producers_blob(self):
        data = _seeded_bytes(3 * CHUNK_SIZE, seed=5)
        again = recompute_blob(data, chunking=CHUNKING_FASTCDC_NC2, chunk_size=CHUNK_SIZE)
        assert again.blob_hash == build_blob(data).blob_hash

    def test_another_pair_is_another_blob(self):
        """§2.1's dedup identity: the declared pair is in the blob."""
        data = _seeded_bytes(32 * 1024, seed=42)
        canonical = build_blob(data).blob_hash
        assert recompute_blob(data, chunking=CHUNKING_FASTCDC_NC2, chunk_size=64 * 1024).blob_hash != canonical
        assert recompute_blob(data, chunking=CHUNKING_FIXED_SIZE, chunk_size=CHUNK_SIZE).blob_hash != canonical

    @pytest.mark.parametrize("chunking_id", [2, 99, None, True, "1"])
    def test_an_unknown_chunking_is_an_error(self, chunking_id):
        with pytest.raises(ValueError, match="cannot chunk at chunking"):
            recompute_blob(b"x", chunking=chunking_id, chunk_size=CHUNK_SIZE)


# -----------------------------------------------------------------------------
# Well-formedness (R1, CT-SIZES)
# -----------------------------------------------------------------------------


class TestWellFormed:
    PAYLOADS = [b"CT-SIZES: the first chunk, 34 b", b"and a second"]

    def test_a_produced_blob_is_well_formed(self):
        blob, _ = _blob(self.PAYLOADS)
        assert blob_defect(blob.data) is None

    @pytest.mark.parametrize(
        "override",
        [
            pytest.param({"sizes": None}, id="no sizes"),
            pytest.param({"sizes": [43]}, id="a size missing"),
            pytest.param({"sizes": [31, 13]}, id="a wrong sum"),
            pytest.param({"sizes": [43, 0]}, id="a size of zero"),
            pytest.param({"sizes": [31, -1]}, id="a negative size"),
            pytest.param({"sizes": [31, True]}, id="a bool size"),
            pytest.param({"sizes": "31,12"}, id="sizes not a list"),
            pytest.param({"total_size": None}, id="no total_size"),
        ],
    )
    def test_a_malformed_blob_is_named(self, override):
        blob, _ = _blob(self.PAYLOADS, **override)
        assert blob_defect(blob.data) is not None

    def test_a_fixed_size_blobs_non_final_sizes_are_its_chunk_size(self):
        good, _ = _blob([b"abcd", b"efgh", b"ij"], chunking=CHUNKING_FIXED_SIZE, chunk_size=4)
        bad, _ = _blob([b"abc", b"defgh", b"ij"], chunking=CHUNKING_FIXED_SIZE, chunk_size=4)
        assert blob_defect(good.data) is None
        assert "fixed-size" in blob_defect(bad.data)

    def test_a_fastcdc_blobs_sizes_are_not_held_to_chunk_size(self):
        """C2: `chunk_size` is a claim; only a fixed-size blob binds sizes to it."""
        blob, _ = _blob([b"abc", b"defgh"], chunk_size=0)
        assert blob_defect(blob.data) is None


# -----------------------------------------------------------------------------
# Verification (§3.3)
# -----------------------------------------------------------------------------


class TestVerification:
    def test_complete_blob_passes(self):
        blob, chunks = _blob([b"one", b"two two"])
        verify_content(blob, _stored(blob, chunks))

    def test_missing_chunk(self):
        blob, chunks = _blob([b"A" * 10, b"B" * 10])
        store = _stored(blob, chunks[:1])
        with pytest.raises(ContentVerificationError) as ei:
            verify_content(blob, store)
        assert ei.value.reason == "missing_chunk"
        assert ei.value.chunk_hash == blob.data["chunks"][1]

    def test_a_chunk_of_another_length_than_its_size(self):
        """R1's per-chunk check: the sum is right and each length is wrong."""
        blob, chunks = _blob([b"A" * 10, b"B" * 4], sizes=[4, 10])
        with pytest.raises(ContentVerificationError) as ei:
            verify_content(blob, _stored(blob, chunks))
        assert ei.value.reason == "size_mismatch"
        assert ei.value.chunk_hash == blob.data["chunks"][0]

    def test_a_wrong_total_is_malformed(self):
        blob, chunks = _blob([b"X" * 10], total_size=9999)
        with pytest.raises(ContentVerificationError) as ei:
            verify_content(blob, _stored(blob, chunks))
        assert ei.value.reason == "malformed_blob"

    def test_a_blob_without_sizes_is_malformed(self):
        blob, chunks = _blob([b"X" * 10], sizes=None)
        with pytest.raises(ContentVerificationError) as ei:
            verify_content(blob, _stored(blob, chunks))
        assert ei.value.reason == "malformed_blob"

    def test_non_blob_entity_rejected(self):
        not_a_blob = Entity(type="system/content/chunk", data={"payload": b"x"})
        with pytest.raises(ContentVerificationError):
            verify_content(not_a_blob, ContentStore())


# -----------------------------------------------------------------------------
# Reassembly (§3.4) — a malformed blob is never reassembled (R1)
# -----------------------------------------------------------------------------


class TestReassembly:
    def test_blob_not_found(self):
        with pytest.raises(ContentReassemblyError) as ei:
            reassemble_content(b"\x00" + b"\xab" * 32, ContentStore())
        assert ei.value.reason == "blob_not_found"

    def test_missing_chunk_raises(self):
        blob, chunks = _blob([b"A" * 4, b"B" * 4, b"C" * 4])
        with pytest.raises(ContentReassemblyError) as ei:
            reassemble_content(blob.compute_hash(), _stored(blob, chunks[:1]))
        assert ei.value.reason == "missing_chunk"

    @pytest.mark.parametrize(
        "override",
        [{"sizes": None}, {"sizes": [8]}, {"sizes": [4, 5]}, {"sizes": [8, 0]}],
        ids=["no sizes", "a size missing", "a wrong sum", "a size of zero"],
    )
    @pytest.mark.parametrize("read", [reassemble_content, stream_reassemble])
    def test_a_malformed_blob_is_refused_before_a_byte(self, override, read):
        """`stream_reassemble` refuses at the call, before it yields anything."""
        blob, chunks = _blob([b"A" * 4, b"B" * 4], **override)
        with pytest.raises(ContentReassemblyError) as ei:
            read(blob.compute_hash(), _stored(blob, chunks))
        assert ei.value.reason == "malformed_blob"

    @pytest.mark.parametrize("read", [reassemble_content, lambda h, s: b"".join(stream_reassemble(h, s))])
    def test_a_chunk_of_another_length_is_refused(self, read):
        blob, chunks = _blob([b"A" * 6, b"B" * 2], sizes=[2, 6])
        with pytest.raises(ContentReassemblyError) as ei:
            read(blob.compute_hash(), _stored(blob, chunks))
        assert ei.value.reason == "size_mismatch"


# -----------------------------------------------------------------------------
# Selection (§3.8, CT-RANGE)
# -----------------------------------------------------------------------------


class TestChunksCovering:
    #  chunk:   0        1        2
    #  bytes: [0, 10) [10, 15) [15, 30)
    BLOB, _ = _blob([b"a" * 10, b"b" * 5, b"c" * 15])

    @pytest.mark.parametrize(
        "offset,length,want",
        [
            (0, 30, [(0, 0), (1, 10), (2, 15)]),
            (0, 10, [(0, 0)]),             # ends exactly on a boundary
            (10, 5, [(1, 10)]),            # starts and ends on boundaries
            (9, 2, [(0, 0), (1, 10)]),     # straddles one
            (14, 1, [(1, 10)]),
            (15, 1, [(2, 15)]),
            (20, 0, []),                   # zero length: none
            (29, 100, [(2, 15)]),          # past the end: clamped
            (30, 1, []),                   # starts at the end: none
            (31, 5, []),
        ],
    )
    def test_ranges(self, offset, length, want):
        assert chunks_covering(self.BLOB, offset, length) == want

    def test_the_selected_chunks_hold_the_range(self):
        data = _seeded_bytes(3 * CHUNK_SIZE, seed=3)
        result = build_blob(data)
        offset, length = CHUNK_SIZE + 12345, CHUNK_SIZE
        picked = chunks_covering(result.blob, offset, length)
        joined = b"".join(result.chunks[i].data["payload"] for i, _ in picked)
        first = picked[0][1]
        assert joined[offset - first:offset - first + length] == data[offset:offset + length]

    def test_a_malformed_blob_selects_nothing(self):
        blob, _ = _blob([b"a" * 10, b"b" * 5], sizes=[10, 6])
        with pytest.raises(ContentReassemblyError) as ei:
            chunks_covering(blob, 0, 1)
        assert ei.value.reason == "malformed_blob"


# -----------------------------------------------------------------------------
# Constants (§10, v3.9)
# -----------------------------------------------------------------------------


class TestConstants:
    def test_the_one_chunk_size_is_1_mib(self):
        assert chunking.CHUNK_SIZE == 1048576

    def test_min_and_max_chunk_size_left_10_1(self):
        """C2 §3: `MIN_CHUNK_SIZE` and `MAX_CHUNK_SIZE` leave §10.1."""
        for gone in ("MIN_CHUNK_SIZE", "MAX_CHUNK_SIZE", "DEFAULT_CHUNK_SIZE",
                     "build_fixed_size", "build_fastcdc"):
            assert not hasattr(chunking, gone), gone

    def test_the_inline_threshold_is_64_kib(self):
        assert chunking.INLINE_THRESHOLD == 65536

    def test_get_batch_size_is_64(self):
        assert chunking.GET_BATCH_SIZE == 64


class TestAChunkerRefusesWhatItCannotCompute:
    """Chunk-size proposal C1/C2 (`PROPOSAL-A-CHUNK-SIZE-IS-THE-SENDER-S-CLAIM-…`,
    DRAFT 1). Each chunker has a stated domain and refuses outside it,
    promptly: CS-1 (FastCDC), CS-2 (fixed-size). The producer never meets
    either: only a recompute at a claimed pair does. CS-5: a blob declaring a
    size outside the domain still reassembles."""

    @pytest.mark.parametrize("target", [0, 1, 2, 3, 2**62, 2**64 - 1, -1])
    @pytest.mark.parametrize("data", [b"", b"x" * 5000])
    def test_cs_1_fastcdc_outside_4_to_2_62_is_an_error(self, target, data):
        with pytest.raises(ValueError, match="CONTENT §3.6.2"):
            recompute_blob(data, chunking=CHUNKING_FASTCDC_NC2, chunk_size=target)

    @pytest.mark.parametrize("target", [4, 5, 2**62 - 1])
    def test_cs_1_control_the_domain_edges_chunk(self, target):
        result = recompute_blob(b"y" * 64, chunking=CHUNKING_FASTCDC_NC2, chunk_size=target)
        assert b"".join(c.data["payload"] for c in result.chunks) == b"y" * 64

    def test_cs_1_bits_is_exact_just_below_a_large_power_of_two(self):
        """A float `log2(2**53 - 1)` rounds to 53.0; `floor` is 52."""
        from entity_handlers.content.fastcdc import derive_params

        _, _, mask_s, mask_l = derive_params(2**53 - 1)
        assert (mask_s, mask_l) == ((1 << 54) - 1, (1 << 50) - 1)

    @pytest.mark.parametrize("size", [0, -1, True])
    def test_cs_2_fixed_size_below_1_is_an_error(self, size):
        with pytest.raises(ValueError, match="CONTENT §3.2"):
            recompute_blob(b"x" * 10, chunking=CHUNKING_FIXED_SIZE, chunk_size=size)

    def test_cs_5_a_blob_declaring_chunk_size_0_reassembles(self):
        body = b"the chunk list is authoritative\n" * 10
        blob, chunks = _blob([body[:64], body[64:]], chunk_size=0)
        store = _stored(blob, chunks)
        verify_content(blob, store)
        assert reassemble_content(blob.compute_hash(), store) == body
