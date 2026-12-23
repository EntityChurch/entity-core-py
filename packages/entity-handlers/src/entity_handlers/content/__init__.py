"""EXTENSION-CONTENT v3.9 — content extension implementation.

Modules:

* :mod:`entity_handlers.content.fastcdc` — gear table + boundary
  algorithm per §3.6 (pure functions).
* :mod:`entity_handlers.content.chunking` — the one producer (FastCDC at
  1 MiB), the reader's recompute at a declared pair, well-formedness,
  verification, §3.8 selection and reassembly.
* :mod:`entity_handlers.content.descriptor` — descriptor integrity
  check + §5.3 invariant-path lookup.
* :mod:`entity_handlers.content.handler` — async ``system/content``
  handler (``get`` + ``ingest``) with the §6.2 / §6.3 ``path_required``
  discipline.
"""

from __future__ import annotations

from entity_handlers.content.fastcdc import (
    GEAR_TABLE,
    chunk_offsets,
    chunks_of,
    derive_params,
    find_boundary,
)
from entity_handlers.content.handler import (
    CONTENT_HANDLER_PATTERN,
    content_handler,
)
from entity_handlers.content.sdk import (
    DEFAULT_NAMESPACE,
    ClosureError,
    at_peer,
    ensure_closure,
)
from entity_handlers.content.chunking import (
    BlobBuildResult,
    CHUNKING_FASTCDC_NC2,
    CHUNKING_FIXED_SIZE,
    CHUNK_SIZE,
    ContentReassemblyError,
    ContentVerificationError,
    GET_BATCH_SIZE,
    INLINE_THRESHOLD,
    blob_defect,
    build_blob,
    chunks_covering,
    persist,
    recompute_blob,
    reassemble_content,
    verify_content,
)

__all__ = [
    # handler
    "CONTENT_HANDLER_PATTERN",
    "content_handler",
    # SDK closure-completion surface (SDK-EXTENSION-OPERATIONS v0.8 §11)
    "ensure_closure",
    "at_peer",
    "ClosureError",
    "DEFAULT_NAMESPACE",
    # fastcdc
    "GEAR_TABLE",
    "chunk_offsets",
    "chunks_of",
    "derive_params",
    "find_boundary",
    # chunking — algorithms
    "BlobBuildResult",
    "build_blob",
    "recompute_blob",
    "blob_defect",
    "chunks_covering",
    "persist",
    # chunking — verify / reassemble
    "verify_content",
    "reassemble_content",
    "ContentVerificationError",
    "ContentReassemblyError",
    # chunking — constants
    "CHUNKING_FIXED_SIZE",
    "CHUNKING_FASTCDC_NC2",
    "CHUNK_SIZE",
    "INLINE_THRESHOLD",
    "GET_BATCH_SIZE",
]
