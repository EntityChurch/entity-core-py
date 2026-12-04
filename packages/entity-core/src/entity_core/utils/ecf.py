"""Entity Canonical Form (ECF) encoding.

ECF is CBOR deterministic encoding per RFC 8949 Section 4.2.
Used for content-addressable hashing.

Rules per RFC 8949 §4.2:
- Map keys sorted by encoded byte length, then lexicographically
- Minimal integer encoding
- Shortest float encoding preserving value
- Definite lengths only

V4 Hash Format:
- Hash is flat bytes: algorithm (1 byte) + digest (N bytes)
- For SHA-256: 33 bytes total (1 + 32)
- Algorithm identifiers:
  - 0x00 = ECFv1-SHA-256 (32-byte digest)
  - 0x01 = ECFv1-SHA-384 (48-byte digest)
  - 0x02 = ECFv1-SHA-512 (64-byte digest)
"""

from __future__ import annotations

import hashlib
import io
import threading
from typing import Any

# The pure-Python encoder only registers its own `cbor2._types.CBORTag` /
# `CBORSimpleValue` / `undefined` classes. The C-extension decoder returns
# instances of the *C-extension's* `_cbor2.CBORTag` / `CBORSimpleValue` /
# `undefined` — distinct classes the pure-Python encoder rejects with
# "cannot serialize type CBORTag". The two share their public shape
# (.tag / .value attributes), so we register adapters mapping the C-ext
# types to the existing pure-Python encode methods. This is what lets a
# decode-then-encode round-trip stay byte-faithful for tagged data on the
# wire.
import _cbor2 as _cext_types  # noqa: E402
import cbor2._decoder as _cbor2_dec
import cbor2._types as _cbor2_types

# cbor2's C extension (the default backing of cbor2.dumps) does NOT minimize
# float16-representable values at |x| >= 2**15 (e.g. 32768.0, 65504.0) — it
# emits float32. That violates RFC 8949 §4.2 Rule 4 ("shortest float encoding
# preserving value") / ENTITY-CBOR-ENCODING §3.2 Rule 4, and creates a latent
# hash divergence with Rust/Go (both of which minimize properly: Rust via a
# hand-written `try_encode_half`, Go via fxamacker's CoreDetEncOptions).
#
# The pure-Python encoder shipped in `cbor2._encoder` implements Rule 4
# correctly (its `encode_minimal_float` tries f64→f32→f16 and keeps the
# shortest that round-trips). It is byte-identical to the C extension on
# every non-float shape the protocol exchanges (verified across the
# canonical-encoding test matrix). We use it for ECF emit; decode stays on
# the C extension since canonical-form choices do not apply on decode.
#
# Trade-off: ~8× slower than the C extension. Still ~1000+ envelope encodes
# per second on a realistic 30-entity merge-request shape — not the
# bottleneck. If encode throughput ever matters, the right replacement is a
# hand-rolled encoder mirroring Rust's `core/ecf/src/encoder.rs`, not a
# return to the buggy C path.
from cbor2._encoder import CBOREncoder as _PyCBOREncoder


def _register_cext_type_adapters(encoder: _PyCBOREncoder) -> None:
    encoder._encoders[_cext_types.CBORTag] = _PyCBOREncoder.encode_semantic
    encoder._encoders[_cext_types.CBORSimpleValue] = _PyCBOREncoder.encode_simple_value
    encoder._encoders[type(_cext_types.undefined)] = _PyCBOREncoder.encode_undefined

# Algorithm identifiers per ENTITY-CBOR-ENCODING §8.2 / §1.2's registry.
#
# ⚠ **A name here is an earmark, not a licence.** §1.2's `Status` column has
# normative force (`[MUST]`, 0.8.3.8) and `0x02` is **Reserved** — held, not
# allocated, and the earmark may be withdrawn. A peer MUST NOT emit a
# reserved code. The constant stays because the registry entry exists and
# code that reasons about the registry should name it rather than spell
# `0x02`; what enforces the rule is
# :data:`SUPPORTED_CONTENT_HASH_FORMATS`, which every mint and every
# dispatch consults.
ALG_ECFV1_SHA256: int = 0x00  # Production — every peer MUST support it
ALG_ECFV1_SHA384: int = 0x01  # Validated — cross-impl byte equality established
ALG_ECFV1_SHA512: int = 0x02  # **Reserved** — never minted, never dispatched on

# Expected digest sizes per format code. A transcription of §1.2's table,
# **including reserved codes**, so a reader can size a value it is about to
# refuse. Never use this as a support predicate — see :func:`is_hash_ref`,
# which did, and so treated a reserved-code blob as a live reference.
DIGEST_SIZES: dict[int, int] = {
    ALG_ECFV1_SHA256: 32,
    ALG_ECFV1_SHA384: 48,
    ALG_ECFV1_SHA512: 64,
}

#: ``ZERO_HASH`` `[MUST]` (post-`0.8.3.41` -A Z1, §1.2): ``0x00`` followed by 32
#: zero bytes. Never a content hash; recognized by value wherever the text
#: names it, before any format test, whatever formats the peer runs.
ZERO_HASH: bytes = b"\x00" * 33

# Human-readable algorithm names (for display/logging only)
ALGORITHM_NAMES: dict[int, str] = {
    ALG_ECFV1_SHA256: "ecfv1-sha256",
    ALG_ECFV1_SHA384: "ecfv1-sha384",
    ALG_ECFV1_SHA512: "ecfv1-sha512",
}

# Type alias: Hash is bytes (algorithm byte + digest)
# For SHA-256: 33 bytes (1 + 32)
Hash = bytes


class RawDict(dict):
    """A decoded CBOR map that remembers the bytes it arrived as (§1.8).

    ``ENTITY-CORE-PROTOCOL`` §1.8 is strict entity fidelity: on receipt,
    validate the hash *and then trust it*; **store the original bytes** and
    **forward them as-is — MUST NOT re-serialize.** go and rust get the
    original bytes for free (both decode an entity's ``data`` into a raw
    byte slice and keep it); ``cbor2`` hands back a native mapping, so this
    seat is the one where *"the bytes"* has to be carried deliberately.

    It is a ``dict`` **subclass** on purpose, and that is the whole design:
    every handler, index, matcher and test that reads an entity's ``data``
    keeps working unchanged, because this *is* a dict. Only two places know
    the difference — :func:`ecf_decode`, which creates it, and
    :func:`ecf_encode`, which writes :attr:`raw_cbor` verbatim instead of
    re-encoding. Hashing goes through the encoder, so
    :func:`compute_ecf_hash` reproduces the sender's digest over the
    sender's bytes without a second code path.

    ⚠ **Mutating a received entity's data invalidates these bytes**, and the
    encoder would then emit the pre-mutation form. §1.8 forbids that mutation
    outright (*"do not mutate a received entity's data"*), so the wrapper does
    not defend against it; :meth:`plain` is the escape hatch for code that
    genuinely wants to build a new value from a received one.
    """

    __slots__ = ("raw_cbor",)

    def __init__(self, mapping: Any = (), raw_cbor: bytes = b"") -> None:
        super().__init__(mapping)
        self.raw_cbor = raw_cbor

    def plain(self) -> dict:
        """A plain ``dict`` copy, with the byte provenance dropped."""
        return dict(self)

    # `copy`/`deepcopy`/pickle all reconstruct a dict subclass from its items
    # by default, which silently drops a `__slots__` attribute — and a dropped
    # `raw_cbor` is not an error, it is a byte-fidelity loss that only shows up
    # as a hash mismatch at the far peer. Carry it explicitly.
    def __reduce__(self) -> tuple:
        return (self.__class__, (dict(self), self.raw_cbor))

    def __copy__(self) -> RawDict:
        return self.__class__(dict(self), self.raw_cbor)

    def __deepcopy__(self, memo: dict) -> RawDict:
        import copy as _copy

        return self.__class__(
            {k: _copy.deepcopy(v, memo) for k, v in self.items()},
            self.raw_cbor,
        )


class RawList(list):
    """The array form of :class:`RawDict` — an entity whose ``data`` is a
    CBOR array still owns its original bytes."""

    __slots__ = ("raw_cbor",)

    def __init__(self, iterable: Any = (), raw_cbor: bytes = b"") -> None:
        super().__init__(iterable)
        self.raw_cbor = raw_cbor

    def plain(self) -> list:
        return list(self)

    def __reduce__(self) -> tuple:
        return (self.__class__, (list(self), self.raw_cbor))

    def __copy__(self) -> RawList:
        return self.__class__(list(self), self.raw_cbor)

    def __deepcopy__(self, memo: dict) -> RawList:
        import copy as _copy

        return self.__class__(
            [_copy.deepcopy(v, memo) for v in self], self.raw_cbor,
        )


#: The wrappers, as one tuple, so a predicate cannot be written against one
#: of them and silently pass the other.
RAW_CBOR_TYPES: tuple[type, ...] = (RawDict, RawList)


def _encode_raw_cbor(encoder: Any, value: Any) -> None:
    """Write a :class:`RawDict` / :class:`RawList` as the bytes it arrived as.

    Falls back to a canonical encode when the provenance is empty, so a
    wrapper built by hand (or one whose bytes were dropped by a copy that
    predates ``__reduce__``) still encodes to *something valid* rather than
    to a zero-length member.
    """
    raw = getattr(value, "raw_cbor", b"")
    if raw:
        encoder.write(raw)
        return
    if isinstance(value, dict):
        encoder.encode_map(dict(value))
    else:
        encoder.encode_array(list(value))


def ecf_encode(obj: Any) -> bytes:
    """Encode to Entity Canonical Form (deterministic CBOR).

    Args:
        obj: Any CBOR-serializable object.

    Returns:
        Deterministic CBOR bytes.

    Rules per RFC 8949 §4.2:
    - Map keys sorted by encoded byte length, then lexicographically
    - Minimal integer encoding
    - Shortest float encoding preserving value (Rule 4 — see module note
      on why this goes through the pure-Python encoder, not cbor2.dumps)
    - Definite lengths only

    **Except** for a :class:`RawDict` / :class:`RawList`, whose original wire
    bytes are written verbatim (§1.8). That is not a hole in the canonical
    guarantee — it is §1.8 outranking it for data this peer did not author:
    a received entity's bytes are the sender's, and canonicalizing them
    changes its content hash.
    """
    buf = io.BytesIO()
    encoder = _PyCBOREncoder(buf, canonical=True)
    _register_cext_type_adapters(encoder)
    # Exact-type lookup wins in `_encode_value`, so these two beat the
    # `dict`/`list` encoders a subclass would otherwise inherit.
    encoder._encoders[RawDict] = _encode_raw_cbor
    encoder._encoders[RawList] = _encode_raw_cbor
    encoder.encode(obj)
    return buf.getvalue()


# Lock guarding the cbor2.semantic_decoders monkey-patch in ecf_decode.
# asyncio is single-threaded so contention is essentially nil, but the lock
# keeps the swap safe if user code ever calls ecf_decode from a thread pool
# (e.g. asyncio.to_thread). Patch is held for ~microseconds per call.
_ECF_DECODE_LOCK = threading.Lock()


def ecf_decode(data: bytes) -> Any:
    """Decode CBOR bytes with byte-fidelity for entity data fields.

    All CBOR semantic tags (tag-55799 self-describe, tag-0/1 datetimes,
    tag-2/3 big-ints, tag-37 UUID, …) are preserved as ``CBORTag`` instances
    rather than transformed/stripped. This lets ``ecf_encode`` round-trip
    the bytes verbatim, which V7 §1.8 byte-fidelity (and downstream hash
    verification) requires.

    Without this, cbor2's default ``loads`` silently strips tag-55799 —
    breaking hash check on any entity whose ``data`` field carries that
    marker (surfaced by ``tag_reject.4`` in the v1 conformance corpus).

    Implementation: cbor2's pure-Python decoder dispatches tags via a
    module-level ``semantic_decoders`` table; the fall-through path already
    wraps as ``CBORTag``. Swap the table to empty for the duration of the
    call so every tag falls through. (Goes through the pure-Py decoder —
    cbor2's C extension has its own hard-coded tag dispatch we can't
    intercept.)

    .. rubric:: And the ``data`` of every entity-shaped map keeps its bytes

    Tag preservation was only *half* of §1.8 byte-fidelity, and the half that
    happened to have a corpus row. The other half is every canonical-form rule
    the decode silently normalizes: a non-minimally-encoded integer, a
    non-canonical map key order, an indefinite-length string. ``cbor2`` decodes
    all of them to the same native value a canonical encoder would produce,
    so a re-encode changes the bytes and therefore the content hash — and the
    peer that computes a hash that way answers ``400 hash_mismatch`` to a
    conformant sender and **closes the connection**. That is one remote-DoS
    defect, and 842 cascaded FAILs on the cohort gate, from one decode.

    So every map carrying both ``type`` and ``data`` has its ``data`` value
    wrapped in a :class:`RawDict` / :class:`RawList` holding the exact bytes it
    arrived as. Nothing downstream needs to know: the wrappers are ``dict`` /
    ``list`` subclasses and :func:`ecf_encode` writes their provenance back out
    verbatim, so *validate-on-receipt* and *forward-as-is* both become the
    sender's bytes without a second entity model.

    The wrap is keyed on the **shape** (``type`` + ``data``), not on a known
    list of positions, because the positions are the part that is open-ended:
    the frame's root and ``included`` are entity-shaped, and so is a
    ``source_envelope`` nested inside a ``params`` field — the ingress a
    census of decoder call sites cannot see (`DR-5`).
    """
    original = _cbor2_dec.semantic_decoders
    with _ECF_DECODE_LOCK:
        _cbor2_dec.semantic_decoders = {}
        try:
            decoder = _RangeRecordingDecoder(io.BytesIO(data))
            value = decoder.decode()
        finally:
            _cbor2_dec.semantic_decoders = original
    return _attach_raw_entity_data(value, decoder.ranges, data)


class _RangeRecordingDecoder(_cbor2_dec.CBORDecoder):  # type: ignore[misc,name-defined]
    """cbor2's pure-Python decoder, recording where each container's bytes are.

    One override, and it is deliberately the *generic* one: ``_decode`` is the
    single funnel every value passes through, so a container cannot be reached
    by a path this misses. Overriding ``decode_map`` instead would mean
    copying cbor2's shareable/object-hook/indefinite-length loop into this
    repo, where it would be a second implementation of someone else's
    decoder — and the copy, not the rule, is what would rot on the next
    ``cbor2`` release.

    Ranges are keyed by ``id()``, which is exact for containers **and only
    while they are alive** — so every recorded object is also held in
    ``_keepalive``. Without that, a map decoded as an immutable key gets
    replaced by a ``FrozenDict`` and freed, its address is reused by the next
    allocation, and the range table starts answering confidently about the
    wrong bytes. Scalars are not recorded at all: equal small ints and
    interned strings share an address, so an ``id`` key would be ambiguous
    rather than merely absent.
    """

    def __init__(self, fp: Any, **kwargs: Any) -> None:
        super().__init__(fp, **kwargs)
        self.ranges: dict[int, tuple[int, int]] = {}
        self._keepalive: list[Any] = []

    def _decode(self, immutable: bool = False, unshared: bool = False) -> Any:
        start = self._fp.tell()
        value = super()._decode(immutable=immutable, unshared=unshared)
        if type(value) in (dict, list):
            self.ranges[id(value)] = (start, self._fp.tell())
            self._keepalive.append(value)
        return value


def _attach_raw_entity_data(value: Any, ranges: dict, payload: bytes) -> Any:
    """Wrap the ``data`` of every entity-shaped map in its original bytes.

    Walks the decoded frame once, iteratively (a frame's nesting depth is
    caller-controlled, so recursion here is a stack-overflow surface a remote
    peer picks the depth of). Returns ``value``, mutated in place — the caller
    owns it and nothing else has seen it yet.
    """
    stack: list[Any] = [value]
    # `seen` is id-keyed, so every object it answers for has to outlive the
    # walk — the wrappers replace containers that would otherwise be freed
    # mid-walk, and a reused address reads as "already visited" and skips a
    # subtree. The decoder's own keepalive covers the originals; this covers
    # the wrappers.
    seen: set[int] = set()
    alive: list[Any] = []
    while stack:
        cur = stack.pop()
        if isinstance(cur, (dict, list)):
            if id(cur) in seen:
                continue
            seen.add(id(cur))
            alive.append(cur)
        if isinstance(cur, dict):
            if "type" in cur and "data" in cur:
                cur["data"] = _wrap_raw(cur["data"], ranges, payload)
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
    return value


def _wrap_raw(data: Any, ranges: dict, payload: bytes) -> Any:
    """``data`` carrying its wire bytes, or ``data`` unchanged.

    Unchanged is the right answer for a scalar (nothing was recorded for it)
    and for a value already wrapped — the walk can reach one map twice.
    """
    if isinstance(data, RAW_CBOR_TYPES):
        return data
    span = ranges.get(id(data))
    if span is None:
        return data
    raw = payload[span[0]:span[1]]
    if type(data) is dict:
        return RawDict(data, raw)
    if type(data) is list:
        return RawList(data, raw)
    return data


#: BOTH spellings of ``CBORTag``, and the public name is NOT the one that
#: matters here.
#:
#: ⛔ ``cbor2.CBORTag`` **is** ``_cbor2.CBORTag`` — the C extension's class.
#: :func:`ecf_decode` deliberately goes through the **pure-Python** decoder
#: (the C extension's tag dispatch cannot be intercepted), and that decoder
#: mints ``cbor2._types.CBORTag``, a *distinct class*. So a detector written
#: against the public, obvious, documented name is blind on **exactly the
#: path it exists to guard**, and correct-looking everywhere else.
#:
#: The first draft of :func:`contains_cbor_tag` was ``(cbor2.CBORTag,
#: _cext_types.CBORTag)`` — which names one class twice. It was caught by the
#: row asserting the byte-walker and the object-walker agree, not by the wire
#: rows, which a blind detector leaves looking exactly like an unfixed peer.
#:
#: This is the same hazard ``_register_cext_type_adapters`` above was written
#: for, arriving from the decode side: the two classes share a public shape
#: and nothing about either name says which one your codec produces.
_CBOR_TAG_TYPES: tuple[type, ...] = (_cbor2_types.CBORTag, _cext_types.CBORTag)


def contains_cbor_tag(obj: Any) -> bool:
    """True iff ``obj`` carries a CBOR major-type-6 item at any depth.

    ``ENTITY-CBOR-ENCODING`` §5.4 / §6.3: **no tags in a data-field
    position**, at any depth. The refusal is ``400 non_canonical_ecf``, and
    ``ENTITY-CORE-PROTOCOL`` §4.11 row (5a) (0.8.2.26) makes it a
    **pre-admission refusal** — a coded frame is owed before any close.

    .. rubric:: Why this is a walk of the DECODED object and not of the bytes

    This repo already owns a byte-level strict validator,
    :func:`entity_core.conformance.is_canonical_ecf`, and it carries this
    exact arm. It is the wrong instrument *here* for two reasons, and both
    are worth stating because the tempting fix is to call it:

    * it answers **canonical-or-not**, folding six independent rules into one
      bool, so a frame refused by it could not name its own cause — and
      §4.11's whole content is that *the code belongs to the cause*. Only the
      tag arm is a `non_canonical_ecf` refusal;
    * it re-parses the payload from bytes, a second full walk of every
      inbound frame on the hot path, where the decode has already built the
      structure this function reads.

    The two derivations are pinned against each other by
    ``test_tag_policy_preadmission_5a.py::TestTheTwoDerivationsAgree`` — the
    standing two-representations discipline, since a rule with two
    implementations in one process is one refactor from disagreeing.

    .. rubric:: Scope

    Deliberately **only** the tag arm. The other five canonical-form rules
    (indefinite lengths, non-minimal arguments, float minimization, map key
    order, ``undefined``) are not enforced on receipt: §1.8 requires storing
    and forwarding the original bytes, and a peer that refuses them has no
    corpus row telling it which code to use. Adding an arm here is a wire
    decision and needs its own §4.11 row first.
    """
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, _CBOR_TAG_TYPES):
            return True
        if isinstance(cur, dict):
            # Keys as well as values: a tagged map KEY is still a
            # major-type-6 item in a data-field position, and it is the one
            # a value-only walk would miss.
            stack.extend(cur.keys())
            stack.extend(cur.values())
        elif isinstance(cur, (list, tuple, set, frozenset)):
            stack.extend(cur)
    return False


class UnsupportedContentHashFormatError(ValueError):
    """V7 v7.67 §2.3 / FORMAT-CODE-INTERPRETATION-1 (renamed from v7.66
    PREFIX-DISPATCH-1) — content_hash format-code interpretation saw an
    unrecognized leading varint of a ``content_hash``. Subclass of
    ValueError for back-compat with callers that catch ValueError;
    protocol boundary maps to ``400 unsupported_content_hash_format``
    (V7 §4.7, added per v7.66 §7.1)."""


def content_hash_format(content_hash: Hash) -> int:
    """V7 v7.67 §2.3 — interpret the leading varint of a ``content_hash``
    as the ``content_hash_format`` code.

    Today every allocated format code is single-byte (< 0x80) so the
    leading byte IS the code; multi-byte LEB128 decode is mandatory per
    v7.67 §5.4 for forward-compat. Use ``decode_content_hash_format`` for
    the full LEB128-aware decode that also returns the digest offset.

    Raises ``ValueError`` on empty input.
    """
    if not content_hash:
        raise ValueError("content_hash is empty; no format-code byte")
    return content_hash[0]


def decode_content_hash_format(content_hash: Hash) -> tuple[int, int]:
    """V7 v7.67 §5.4 — decode the leading multi-byte LEB128 varint of a
    ``content_hash`` per V7 §7.3 and return ``(format_code, digest_offset)``.

    The single-byte happy path returns ``(content_hash[0], 1)``;
    multi-byte sequences (leading byte ≥ 0x80) walk the LEB128 chain.
    Raises :class:`UnsupportedContentHashFormatError` if the decoded
    value is 255 (v7.67 §5.3 reserved) or not in
    :data:`SUPPORTED_CONTENT_HASH_FORMATS`. Raises ``ValueError`` on
    truncated input.
    """
    from entity_core.utils.varint import decode_leb128

    code, n = decode_leb128(content_hash)
    if code == 0xFF:
        raise UnsupportedContentHashFormatError(
            "content_hash_format value 0xFF is reserved (v7.67 §5.3); "
            "SHALL NOT be allocated as an algorithm code"
        )
    if code not in SUPPORTED_CONTENT_HASH_FORMATS:
        # The message carries the wire code string because this is now the
        # single decoder behind `validate_hash` too, and that function's
        # message was the one callers and tests grep for. Two wordings for one
        # refusal is how a merged predicate grows a second behaviour.
        raise UnsupportedContentHashFormatError(
            f"unsupported_content_hash_format: format-code {code:#x} "
            f"not in supported set {sorted(SUPPORTED_CONTENT_HASH_FORMATS)}"
        )
    return code, n


# V7 v7.67 §4.1 — supported format-code set. Production: 0x00 (ECFv1-SHA-256,
# validated since v7.0). VALIDATE at v7.67: 0x01 (ECFv1-SHA-384), 0x03
# (ECFv1-BLAKE3-256, Phase 3a). The 0x01 slot is wired here; the BLAKE3
# allocation lands at Phase 3a (gated on Phase 1 + 2). Update this set
# when promoting a reserved slot to validated.
SUPPORTED_CONTENT_HASH_FORMATS: frozenset[int] = frozenset({
    ALG_ECFV1_SHA256,
    ALG_ECFV1_SHA384,
})


def validate_supported_content_hash_format(content_hash: Hash) -> int:
    """V7 v7.67 §2.3 — validate the leading varint is a supported format code.

    Returns the format code on success; raises
    :class:`UnsupportedContentHashFormatError` otherwise. Used by
    content-store lookup, cap-chain verification, and any other read
    path that needs to interpret the format code (FORMAT-CODE-INTERPRETATION-1,
    renamed from v7.66 PREFIX-DISPATCH-1).
    """
    code, _ = decode_content_hash_format(content_hash)
    return code


def validate_content_hash_format_code(code: int) -> int:
    """V7 v7.67 §5.3 — validate a bare ``content_hash_format`` integer
    value (already decoded from varint or supplied by an entity-data field).

    Rejects the reserved value 255 per §5.3 and any code not in
    :data:`SUPPORTED_CONTENT_HASH_FORMATS`. Raises
    :class:`UnsupportedContentHashFormatError`.
    """
    if code == 0xFF:
        raise UnsupportedContentHashFormatError(
            "content_hash_format value 0xFF is reserved (v7.67 §5.3); "
            "SHALL NOT be allocated as an algorithm code"
        )
    if code not in SUPPORTED_CONTENT_HASH_FORMATS:
        raise UnsupportedContentHashFormatError(
            f"unsupported content_hash_format {code:#x}; "
            f"supported: {sorted(SUPPORTED_CONTENT_HASH_FORMATS)}"
        )
    return code


# ---------------------------------------------------------------------------
# V7 v7.69 §4.5 — content_hash_format negotiation primitives
#
# The negotiated format is the connection's single active value (§4.5a): both
# peers author every transmitted entity under it. These helpers translate
# between the entity-data/hello string surface (``"ecfv1-sha256"``) and the
# wire format-code byte (``0x00``), expose a process-global default for
# non-connection-bound authoring (peer-startup one-shot mints), and compute
# the deterministic first-match-in-initiator-order intersection.
# ---------------------------------------------------------------------------

# Inverse of ALGORITHM_NAMES, restricted to formats this impl can author.
ALGORITHM_CODES: dict[str, int] = {
    ALGORITHM_NAMES[code]: code for code in SUPPORTED_CONTENT_HASH_FORMATS
}

# Process-global default hash algorithm. Used by ``Entity.compute_hash`` and
# ``compute_content_hash`` when no explicit per-entity/per-connection algorithm
# is threaded — i.e. for peer-startup local state and other non-connection-
# bound authoring (the Go analog is ``entity.DefaultHashAlgorithm()``). The
# §4.5a per-connection active format is threaded EXPLICITLY (the ``algorithm``
# parameter on the authoring entry points); it never mutates this global, so
# concurrent connections negotiating different formats don't race.
_DEFAULT_HASH_ALGORITHM: int = ALG_ECFV1_SHA256


def get_default_hash_algorithm() -> int:
    """Return the process-global default content_hash_format code."""
    return _DEFAULT_HASH_ALGORITHM


def set_default_hash_algorithm(code: int) -> None:
    """Set the process-global default content_hash_format (e.g. a peer booted
    with ``--hash-type sha384``). Validated against the supported set.

    This is the non-connection-bound default ONLY. Connection-bound authoring
    (handshake caps/signatures/identities, ongoing authenticated EXECUTEs)
    threads the negotiated active format explicitly and ignores this global.
    """
    global _DEFAULT_HASH_ALGORITHM
    _DEFAULT_HASH_ALGORITHM = validate_content_hash_format_code(code)


def hash_format_name(code: int) -> str:
    """Map a format code to its hello/entity-data string (``0x00`` → ``"ecfv1-sha256"``)."""
    return ALGORITHM_NAMES.get(code, f"unknown-{code}")


def hash_format_code(name: str) -> int | None:
    """Map a hello/entity-data string to its format code, or None if unsupported."""
    return ALGORITHM_CODES.get(name)


# V7 v7.69 §4.2 (handoff) — key_types is an accept-set, identity-bound: each
# peer advertises every key_type it can VERIFY. Matches Go DefaultAdvertisedKeyTypes().
DEFAULT_ADVERTISED_KEY_TYPES: list[str] = ["ed25519", "ed448"]


def default_advertised_hash_formats(default: int | None = None) -> list[str]:
    """Preference-ordered hash_formats this peer advertises in its hello.

    Matches Go ``DefaultAdvertisedHashFormats()`` exactly: the peer's home
    format first, then the SHA-256 floor as a downgrade target (only if the
    home format isn't already SHA-256). SHA-384 peer → ``["ecfv1-sha384",
    "ecfv1-sha256"]``; SHA-256 peer → ``["ecfv1-sha256"]``.

    A home peer advertises only its home format + the universal SHA-256 floor,
    NOT every format it could technically author. This keeps a SHA-256 peer
    purely SHA-256 unless explicitly booted under another format, and makes
    SHA-256 the deterministic common downgrade for cross-impl convergence.
    """
    if default is None:
        default = get_default_hash_algorithm()
    ordered: list[int] = [default]
    if default != ALG_ECFV1_SHA256:
        ordered.append(ALG_ECFV1_SHA256)
    return [hash_format_name(c) for c in ordered]


def negotiate_active_hash_format(
    initiator_formats: list[str], responder_formats: list[str],
) -> int | None:
    """V7 v7.69 §4.5 single-active-value negotiation.

    Returns the format CODE of the first entry in the **initiator's**
    preference order that the responder also advertises and this impl
    supports, or ``None`` if the intersection is empty (caller maps to
    ``400 incompatible_hash_format``). Both peers run this identically
    (initiator over its own list, responder over the received list) and
    converge on the same active value.
    """
    responder_set = set(responder_formats)
    for name in initiator_formats:
        if name in responder_set:
            code = hash_format_code(name)
            if code is not None:
                return code
    return None


def compute_ecf_hash(obj: Any, algorithm: int = ALG_ECFV1_SHA256) -> Hash:
    """Compute ECF hash: algorithm byte + SHA-256 of ECF-encoded bytes.

    Args:
        obj: Object to hash (typically {"type": ..., "data": ...}).
        algorithm: Hash algorithm to use (default: ECFv1-SHA-256).

    Returns:
        Hash as bytes: algorithm (1 byte) + digest (N bytes).

    Raises:
        ValueError: If algorithm is not supported.
    """
    # **A Reserved code is held, not allocated, and MUST NOT be emitted**
    # (§1.2's Status column, `[MUST]` at 0.8.3.8; scope pinned 0.8.3.12).
    # *"Emitting is minting or transmitting under the code, wherever the
    # value sits."* This function is the mint, so this is the gate.
    #
    # ⚠ **The SHA-512 branch below used to exist**, and `0x02` is
    # **Reserved** — *"an algorithm may be earmarked for the code, and the
    # earmark may be withdrawn."* So this peer would mint a permanent
    # content address under a code whose meaning is not final, on request,
    # and every other peer would then have to read that name. The verify
    # path already refused `0x02` (`SUPPORTED_CONTENT_HASH_FORMATS`), which
    # is the asymmetry that let it survive: we could not read what we could
    # write, so no round-trip test could see it.
    #
    # The gate is the supported set rather than a branch list, so promoting
    # a reserved slot is one edit in one place and cannot half-land.
    if algorithm not in SUPPORTED_CONTENT_HASH_FORMATS:
        raise UnsupportedContentHashFormatError(
            f"refusing to mint under content_hash_format {algorithm:#x}: not "
            f"in this peer's supported set "
            f"{sorted(SUPPORTED_CONTENT_HASH_FORMATS)}. A Reserved code "
            f"(§1.2) is held, not allocated, and MUST NOT be emitted"
        )

    ecf_bytes = ecf_encode(obj)

    if algorithm == ALG_ECFV1_SHA256:
        digest = hashlib.sha256(ecf_bytes).digest()
    elif algorithm == ALG_ECFV1_SHA384:
        digest = hashlib.sha384(ecf_bytes).digest()
    else:  # pragma: no cover — unreachable while the guard above holds
        raise UnsupportedContentHashFormatError(
            f"content_hash_format {algorithm:#x} is in the supported set but "
            f"has no digest implementation here — the set and the branches "
            f"below it have drifted"
        )

    return bytes([algorithm]) + digest


def hash_equals(a: Hash | None, b: Hash | None) -> bool:
    """Compare two hashes for equality.

    Args:
        a: First hash (or None).
        b: Second hash (or None).

    Returns:
        True if hashes are equal.
    """
    return a == b


def get_hash_algorithm(h: Hash) -> int:
    """Get the algorithm byte from a hash.

    Args:
        h: Hash bytes.

    Returns:
        Algorithm identifier (first byte).
    """
    if len(h) < 1:
        raise ValueError("Hash too short")
    return h[0]


def get_hash_digest(h: Hash) -> bytes:
    """Get the digest bytes from a hash.

    Args:
        h: Hash bytes.

    Returns:
        Digest bytes (everything after algorithm byte).
    """
    if len(h) < 1:
        raise ValueError("Hash too short")
    return h[1:]


def hash_to_display(h: Hash) -> str:
    """Convert hash to human-readable display string.

    For logging and debugging only - never used on wire.

    Args:
        h: Hash bytes.

    Returns:
        Human-readable string like "ecfv1-sha256:abcd1234...".
    """
    if len(h) < 1:
        return "invalid:empty"
    algorithm = h[0]
    digest = h[1:]
    alg_name = ALGORITHM_NAMES.get(algorithm, f"unknown-{algorithm}")
    return f"{alg_name}:{digest.hex()}"


def hash_to_short(h: Hash, length: int = 8) -> str:
    """Convert hash to short display string.

    For compact logging - shows only first N hex characters.

    Args:
        h: Hash bytes.
        length: Number of hex characters to show.

    Returns:
        Short string like "abcd1234...".
    """
    if len(h) < 2:
        return "..."
    digest = h[1:]
    hex_digest = digest.hex()
    return f"{hex_digest[:length]}..."


def validate_hash(h: Hash) -> None:
    """Validate hash structure and algorithm.

    V7 v7.66 §5.2 — format-code dispatch contract. The leading byte
    selects the format-specific decoder/verifier; unsupported format
    codes raise :class:`UnsupportedContentHashFormatError` (subclass of
    ValueError; protocol boundary maps to
    ``400 unsupported_content_hash_format``).

    .. rubric:: Y-2 — this reads the varint, it no longer reads byte 0

    It read ``h[0]`` as the format code. That is correct for every allocated
    code (all are < `0x80`) and it gave the **wrong refusal class** for a
    multi-byte leading varint, which is the half Y-2 (post-`0.8.3.25`) pins:

    * a **non-minimal** varint — `0x80 0x00`, `0xFF 0x00` — *is not a hash*,
      so `400 invalid_request`. Byte-0 reading answered
      `unsupported_content_hash_format` (byte `0x80` is in no supported set),
      which tells the caller *this peer cannot speak your format* about bytes
      that named no format.
    * a **minimal** multi-byte varint naming an unallocated code — `0xFF
      0x01`, value 255 — really is `unsupported_content_hash_format`, and
      byte-0 reading reached that verdict by accident, on the byte `0xFF`
      rather than on the value 255. ⛔ The test that claimed to assert the
      255 reservation sent `0xFF ‖ 32 zeros` and measured **127**, because
      `0xFF` has its continuation bit set and the first zero of the digest
      terminated the chain.

    Routing both through :func:`decode_content_hash_format` makes the two
    codes fall out of the decode instead of out of a byte, and the digest
    length is then measured from the varint's end rather than from offset 1 —
    which is what v7.67 §5.4 asked for and what a future multi-byte
    allocation needs.

    Raises:
        ValueError: hash too short, non-minimal leading varint (Y-2), or
            digest-length mismatch. Each is `400 invalid_request` at the
            framing boundary.
        UnsupportedContentHashFormatError: the decoded format code is
            reserved or not in :data:`SUPPORTED_CONTENT_HASH_FORMATS`.
    """
    if len(h) < 1:
        raise ValueError("Hash too short")

    # ⭐ **Malformed wins, whatever the code** (post-`0.8.3.41` -C G9, -B G4
    # DRAFT 6, §4.11). A value that does not decode — a truncated or
    # non-minimal varint, or a format code with no digest after it (`h'02'`)
    # — is `400 invalid_request` before any question of which formats this
    # peer runs. This tested the format first, so `h'02'` answered
    # `unsupported_content_hash_format`: a claim about a format, made of bytes
    # that named no hash.
    from entity_core.utils.varint import decode_leb128

    _code, varint_len = decode_leb128(bytes(h))
    if len(h) <= varint_len:
        raise ValueError(
            "hash does not decode: a format code with no digest after it "
            "(malformed wins over the format code, §4.11)"
        )

    algorithm, digest_offset = decode_content_hash_format(bytes(h))
    digest = h[digest_offset:]

    expected_size = DIGEST_SIZES[algorithm]
    if len(digest) != expected_size:
        raise ValueError(
            f"Invalid digest length for algorithm {algorithm}: "
            f"expected {expected_size}, got {len(digest)}"
        )


HASH_OK = "ok"
HASH_MALFORMED = "malformed"
HASH_UNSUPPORTED = "unsupported"


def hash_form(h: object) -> str:
    """Judge a value read as a ``system/hash`` address, malformed first.

    ``HASH_MALFORMED`` — not bytes, or does not decode (a truncated or
    non-minimal varint, a format code with no digest), or a run format at
    the wrong width. ``HASH_UNSUPPORTED`` — decodes, under a format code this
    peer does not run, whatever its length. ``HASH_OK`` otherwise.

    post-`0.8.3.41` -B G4 (DRAFT 6): an address under an unrun format is
    refused **named** where it is resolved, never looked up or read as a
    miss; and malformed wins over the code at every G4 site.
    """
    if not isinstance(h, (bytes, bytearray)):
        return HASH_MALFORMED
    try:
        validate_hash(bytes(h))
    except UnsupportedContentHashFormatError:
        return HASH_UNSUPPORTED
    except ValueError:
        return HASH_MALFORMED
    return HASH_OK


def is_zero_hash(h: object) -> bool:
    """True for ``ZERO_HASH`` and nothing else (post-`0.8.3.41` -A Z1, §1.2).

    ``ZERO_HASH`` is exactly the 33 bytes ``0x00 ‖ 0x00×32``. It is
    recognized by value, before any test of the format code. **No other byte
    string is the zero hash**: an empty value, a shorter or longer run of
    zeros, or an all-zero digest under another format code is judged as any
    other ``system/hash`` is at that site.

    ⛔ This read *"empty, or all zeros of any length"*, and ``None`` as zero
    too. Three spellings of one sentinel meant ``h''`` was CAS-create here and
    ``400`` elsewhere (go `-29-c` Z-d). ``None`` is not a hash: a caller that
    gives absence or null a meaning (``put``'s ``expected_hash``, revision's
    ``base``) says so itself.
    """
    return isinstance(h, (bytes, bytearray)) and bytes(h) == ZERO_HASH


def is_hash_ref(val: object) -> bool:
    """True if ``val`` is a flat hash reference (algorithm byte + digest).

    A hash reference is bytes whose leading format byte names a format **this
    peer supports** and whose length matches that format's digest size (33
    bytes for ECFv1-SHA-256, 49 for SHA-384). This is the crypto-agile way to
    recognize an embedded reference in entity data — prefer it over a fixed
    ``len(val) == 33`` check, which silently fails to spot a reference once a
    digest of a different length is in use.

    **The predicate is `SUPPORTED_CONTENT_HASH_FORMATS`, not `DIGEST_SIZES`,
    and the difference is a Reserved code** (0.8.3.12/0.8.3.16).
    `DIGEST_SIZES` is a registry transcription and carries earmarks; this
    function is a **dispatch** predicate — saying *yes* to a value is what
    makes something go and resolve it. §1.2: *"refusing happens where the
    receiver dispatches on the value."* Keying it off the registry made a
    65-byte `0x02`-prefixed blob a live reference that nothing downstream
    could then read, because every reader consults the supported set.
    """
    if not isinstance(val, (bytes, bytearray)) or len(val) < 1:
        return False
    if val[0] not in SUPPORTED_CONTENT_HASH_FORMATS:
        return False
    expected_size = DIGEST_SIZES.get(val[0])
    return expected_size is not None and len(val) == 1 + expected_size


# Wire format functions - simplified since hash IS bytes now

def hash_to_wire(h: Hash) -> bytes:
    """Convert hash to wire format (identity — hash is already bytes)."""
    return h


def wire_to_hash(wire: bytes) -> Hash:
    """Validate a wire-format hash (algorithm byte + digest) and return it.

    Args:
        wire: Raw hash bytes.

    Returns:
        Hash bytes.

    Raises:
        ValueError: If wire format is invalid.
    """
    if not isinstance(wire, bytes):
        raise ValueError(f"Invalid wire hash format: {type(wire)}")
    validate_hash(wire)
    return wire


def hash_to_string(h: Hash) -> str:
    """Convert hash to a human-readable string (for CLI display).

    Args:
        h: Hash bytes.

    Returns:
        String like "ecf-sha256:<hex>".
    """
    if len(h) < 1:
        raise ValueError("Hash too short")
    algorithm = h[0]
    digest = h[1:]

    if algorithm == ALG_ECFV1_SHA256:
        return f"ecf-sha256:{digest.hex()}"
    elif algorithm == ALG_ECFV1_SHA384:
        return f"ecf-sha384:{digest.hex()}"
    elif algorithm == ALG_ECFV1_SHA512:
        return f"ecf-sha512:{digest.hex()}"
    else:
        raise ValueError(f"Unknown algorithm: {algorithm}")


def normalize_hash(h: Any) -> Hash | None:
    """Return h if it is a bytes hash, else None.

    Args:
        h: A candidate hash value.

    Returns:
        The bytes hash, or None if h is None or not bytes.
    """
    if isinstance(h, bytes):
        return h
    return None
