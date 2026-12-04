"""Ed25519 keypair and peer ID derivation.

V7 v7.65 §1.5 / §7.4 — PeerID := Base58(varint(key_type) || varint(hash_type) || digest).

**Two `key_type` surfaces (V7 v7.66 §2 errata — DO NOT CONFLATE):**

This module deals with the *binary peer_id wire-format prefix* surface only:
``key_type`` here is a ``uint8`` varint byte (``0x01`` for Ed25519,
``0xFE`` for the test-synthetic experimental cryptosystem). The
*entity-data field* surface lives on ``system/peer.data.key_type``
and is a ``primitive/string`` (lowercase ASCII: ``"ed25519"``,
``"experimental-test"``); see ``protocol/auth.py:create_peer_entity``.
The two surfaces share a name but encode separately, occupy separate
namespaces, and SHALL NOT be conflated.

**ONE form per key_type `[MUST]` (§1.5, 0.8.3.21):**
- ``key_type = 0x01`` (Ed25519) → the only ``hash_type`` is ``0x00`` (identity multihash).
- ``key_type = 0x02`` (Ed448) → ``0x01`` (SHA-256-form), forced by size (the raw
  57-byte key exceeds the §10 informative floor).
- ``key_type = 0xFE`` (experimental-test, 64-byte pubkey) → ``0x01``, same reason.

A value decoding with any **other** ``hash_type`` — notably the SHA-256 form of
an Ed25519 key — **is not a peer-id**. It is refused wherever a peer-id is
presented, and in a received signed capability it makes its grant satisfy
nothing. :func:`is_canonical_peer_id` is the predicate; comparison of peer-ids
is **byte equality** and needs no public key.

**There is no wire-acceptance carve-out.** Until `.21` §1.5 admitted the second
spelling *"for backwards compatibility with older implementations"* and
required canonicalizing it on acceptance; there are no older implementations,
and the key lookups that permission forced were the source of every `peers`
defect ruled at `0.8.2.29` and `0.8.3.20`. What is left of the old shape:
- ``decode_peer_id`` is still **form-agnostic** by design (§7.4: *"It does NOT
  check the form"*) — it is the inverse of the encoding and nothing more, so
  that a non-canonical string can be *recognized* in order to be refused. The
  form question is :func:`is_canonical_peer_id`'s alone.
- ``derive_peer_from_peer_id`` still returns ``None`` for a SHA-256-form input,
  which is now simply *"not a peer-id"* rather than *"resolve it out-of-band"*.

Per §4: digest forms by hash_type —
- ``hash_type = 0x00`` (identity): ``digest = public_key`` (raw key bytes).
  Self-resolving; ``derive_peer_from_peer_id`` extracts pubkey directly.
- ``hash_type = 0x01`` (SHA-256): ``digest = SHA-256(public_key)``. Not
  self-resolving; pubkey must be obtained out-of-band.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

import base58
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

# Peer ID algorithm identifiers (V7 v7.67 §3.1 seed table).
# Production / VALIDATE allocations:
KEY_TYPE_ED25519 = 0x01  # PRODUCTION (v7.65 validated)
KEY_TYPE_ED448 = 0x02    # VALIDATE at v7.67 Phase 1 (pubkey 57 B, sig 114 B)
# 0x03 ML-DSA-65 — VALIDATE at v7.67 Phase 3b (conditional)
# 0x04-0x0A — RESERVE (per §3.1 seed table: SLH-DSA, ML-DSA-44/-87, FALCON-512, secp256k1, P-256)
# 0x0B-0xEF reserved (future); 0xF0-0xFD experimental range.
KEY_TYPE_TEST_SYNTHETIC = 0xFE  # V7 v7.66 §4 — test-only experimental cryptosystem.
                                # Wire/path/canonical-form test type; NO sign/verify semantics.
                                # 64-byte synthetic public_key (e.g., 0xAA × 64 fixture per §7).
# V7 v7.67 §5.3 — value 255 (0xFF) reserved on the key_type axis; SHALL
# NOT be allocated as an algorithm code. Defensive: many codebases sentinel
# 0xFF for "invalid"/"uninitialized"; mirror reservation on
# content_hash_format axis (see utils.ecf.validate_content_hash_format_code).

HASH_TYPE_IDENTITY = 0x00  # identity multihash; digest IS the public_key
HASH_TYPE_SHA256 = 0x01    # SHA-256 fingerprint of the public_key

# Per-key-type identity-form digest length (§2.3 length validation).
# Validated by derive_peer_from_peer_id; length mismatch → None.
_IDENTITY_DIGEST_LEN = {
    KEY_TYPE_ED25519: 32,
    KEY_TYPE_ED448: 57,  # v7.67 §3.2 — Ed448 raw pubkey is 57 B (canonical
                        # form is SHA-256-form per the size-cutoff; identity-form
                        # support here is for wire-acceptance decode of any
                        # non-canonical legacy bytestrings, per v7.65 §5).
}

# V7 v7.67 §3.2 — canonical (key_type, hash_type) pair per key_type.
# Read by canonical_hash_type() / is_canonical_peer_id() — the one place the
# form question is answered, with no Ed25519-specific short-circuit. Update
# this table when a new key_type is allocated, per the §4 size-cutoff
# principle: a key whose raw form fits the §10 floor takes identity-multihash,
# one that exceeds it takes SHA-256-form. **Adding a row here allocates a new
# peer-id form, so it is a wire change, not a local one.**
CANONICAL_HASH_TYPE_FOR_KEY_TYPE: dict[int, int] = {
    KEY_TYPE_ED25519: HASH_TYPE_IDENTITY,       # (0x01, 0x00) — identity multihash (32 B fits floor)
    KEY_TYPE_ED448: HASH_TYPE_SHA256,           # (0x02, 0x01) — SHA-256-form (57 B exceeds floor)
    KEY_TYPE_TEST_SYNTHETIC: HASH_TYPE_SHA256,  # (0xFE, 0x01) — SHA-256-form (size-forced)
}

#: §1.5's **canonical-form table**, entire — ``key_type -> (hash_type, digest
#: length in bytes)`` (0.8.3.24).
#:
#: ⛔ **This is a fact about the PROTOCOL VERSION, not about which algorithms
#: this peer can sign or verify**, and conflating the two is the defect
#: 0.8.3.24 names. §1.5: *"`has_declared_form` is true exactly for the codes in
#: §1.5's canonical-form table of the protocol version implemented — reserved
#: codes included, since the table fixes their form in advance."*
#:
#: ``CANONICAL_HASH_TYPE_FOR_KEY_TYPE`` above is the **implementable** set (three
#: rows); this is the **declared** set (eleven). The two were one table until
#: 0.8.3.24, and the §5.4 path guard read the short one — so a non-canonical
#: spelling under `0x03`–`0x0A` had no declared form to depart from and stayed
#: addressable. `entity-core-go` found the identical gap in its own guard and
#: routed it (`ROUTING-2026-10-05-a` §3 item 5).
#:
#: The digest length is what the row's `hash_type` fixes (§1.5, 0.8.3.24): the
#: **public-key size** for identity-multihash (`0x00`), and **32 bytes** for
#: SHA-256-form (`0x01`) whatever the key's own size. So Ed448 declares 32 and
#: not 57 — its raw key is 57 B, which is exactly why the table forces it to
#: the hash form.
DECLARED_FORM_FOR_KEY_TYPE: dict[int, tuple[int, int]] = {
    0x01: (HASH_TYPE_IDENTITY, 32),  # Ed25519            — pubkey 32 B
    0x02: (HASH_TYPE_SHA256, 32),    # Ed448              — pubkey 57 B, hashed
    0x03: (HASH_TYPE_SHA256, 32),    # ML-DSA-65          — pubkey 1952 B, hashed
    0x04: (HASH_TYPE_IDENTITY, 32),  # SLH-DSA-SHA2-128s  — pubkey 32 B
    0x05: (HASH_TYPE_SHA256, 32),    # ML-DSA-44          — pubkey 1312 B, hashed
    0x06: (HASH_TYPE_SHA256, 32),    # ML-DSA-87          — pubkey 2592 B, hashed
    0x07: (HASH_TYPE_SHA256, 32),    # FALCON-512         — pubkey 897 B, hashed
    0x08: (HASH_TYPE_SHA256, 32),    # SLH-DSA-SHA2-192s  — pubkey 48 B, hashed
    0x09: (HASH_TYPE_IDENTITY, 33),  # secp256k1          — compressed pubkey 33 B
    0x0A: (HASH_TYPE_IDENTITY, 33),  # P-256 (secp256r1)  — compressed pubkey 33 B
    0xFE: (HASH_TYPE_SHA256, 32),    # experimental-test  — synthetic pubkey 64 B, hashed
}

#: §1.5's seed table, restricted to **ALLOCATED** codes — *"listed in §1.5's
#: seed table with a status other than Reserved, so experimental codes, `0xFE`
#: included, are allocated; a peer that does not implement one still refuses
#: it"* (0.8.3.24).
#:
#: ⚠ **Allocated and declared-form are different questions and they gate
#: different rules.** `is_canonical_peer_id` needs *allocated* — an unallocated
#: `key_type` names no peer at all. The §5.4 path guard needs *declared form* —
#: a code whose form the table fixes is refused when spelled wrong, and one
#: with no declared form is left addressable, because §1.4's universal address
#: space addresses identities this peer cannot verify. `0x04`–`0x0A` are
#: Reserved: they have a declared form and are not allocated, which is the pair
#: that makes the two sets observably different.
ALLOCATED_KEY_TYPES: frozenset[int] = frozenset({
    0x01,  # Ed25519           — Production
    0x02,  # Ed448             — Validated
    0x03,  # ML-DSA-65         — Allocated (cross-impl validation deferred)
    0xFE,  # experimental-test — Experimental
})

# V7 v7.67 §3.3 — entity-data `system/peer.data.key_type` field is a
# primitive/string. This table maps the canonical lowercase ASCII name to
# the binary wire-format prefix byte. Allocated entries (per v7.67 §3.3):
#   "ed25519"           ↔ 0x01  (production; V7 §1.5)
#   "ed448"             ↔ 0x02  (v7.67 Phase 1)
#   "experimental-test" ↔ 0xFE  (V7 v7.66 §4 stub)
ENTITY_DATA_KEY_TYPE_TO_BYTE: dict[str, int] = {
    "ed25519": KEY_TYPE_ED25519,
    "ed448": KEY_TYPE_ED448,
    "experimental-test": KEY_TYPE_TEST_SYNTHETIC,
}
KEY_TYPE_BYTE_TO_ENTITY_DATA: dict[int, str] = {
    v: k for k, v in ENTITY_DATA_KEY_TYPE_TO_BYTE.items()
}


def is_canonical_pair(key_type: int, hash_type: int) -> bool:
    """V7 v7.66 §4.4 surface 3 — is this (key_type, hash_type) the canonical pair?

    True iff the pair matches the canonical entry in
    ``CANONICAL_HASH_TYPE_FOR_KEY_TYPE``. Unknown key_types return False
    (caller treats as non-canonical, falling to lazy-canon per v7.65 §6).
    """
    canonical = CANONICAL_HASH_TYPE_FOR_KEY_TYPE.get(key_type)
    return canonical is not None and canonical == hash_type


def key_type_byte_from_entity_data(key_type_str: str) -> int:
    """V7 v7.66 §2 errata — map entity-data string to wire-prefix byte.

    Raises :class:`UnsupportedKeyTypeError` for unknown strings; impls
    surface this as `400 unsupported_key_type` (V7 §4.7) at the
    protocol boundary.
    """
    byte = ENTITY_DATA_KEY_TYPE_TO_BYTE.get(key_type_str)
    if byte is None:
        raise UnsupportedKeyTypeError(
            f"unsupported key_type string {key_type_str!r}; "
            f"allocated: {sorted(ENTITY_DATA_KEY_TYPE_TO_BYTE.keys())}"
        )
    return byte


class UnsupportedKeyTypeError(ValueError):
    """V7 v7.66 §4.4 surface 6 / AGILITY-UNKNOWN-1 — receipt-side reject for
    unknown ``key_type``. Subclass of ValueError for back-compat with
    callers that catch ValueError; protocol boundary maps to
    `400 unsupported_key_type` (V7 §4.7)."""


#: §1.5's `hash_type` registry — the **allocated** set, and nothing else
#: (0.8.3.16). `0x00` is the identity multihash and `0x01` the SHA-256
#: fingerprint; every other value is unallocated.
#:
#: This set exists because a `peer_id`'s code is **two** codes — its
#: `key_type` and its `hash_type` — and only the first had a gate. A
#: `peer_id` carrying `hash_type = 0x02` decoded cleanly here, carried a
#: digest of whatever length it liked, and reached the identity binding,
#: where it failed as `401 identity_mismatch`: an authentication verdict on a
#: caller whose key material was never in question, naming a remedy (*use the
#: right key*) that is not the one it needs (*use an allocated hash_type*).
ALLOCATED_HASH_TYPES: frozenset[int] = frozenset({HASH_TYPE_IDENTITY, HASH_TYPE_SHA256})


def canonical_hash_type(key_type: int) -> int | None:
    """§1.5 — the ONE `hash_type` a peer-id of this `key_type` may carry.

    ``None`` for a `key_type` §1.5 does not allocate. Public since 0.8.3.21,
    where *"the only one a peer-id may carry"* became the rule rather than a
    mint-side preference: :func:`is_canonical_peer_id` is the single reader.
    """
    return CANONICAL_HASH_TYPE_FOR_KEY_TYPE.get(key_type)


def has_declared_form(key_type: int) -> bool:
    """§1.5 `has_declared_form` — does §1.5's table fix a form for this code?

    *"True exactly for the codes in §1.5's canonical-form table of the protocol
    version implemented — reserved codes included, since the table fixes their
    form in advance. A fact about the protocol version, not about which
    algorithms this peer can sign or verify."* (0.8.3.24)

    This is the **§5.4 path guard's** predicate, and it is deliberately wider
    than :data:`CANONICAL_HASH_TYPE_FOR_KEY_TYPE`. A guard keyed on the key
    types this peer implements leaves a non-canonical spelling under
    `0x03`–`0x0A` addressable — the gap `entity-core-go` found in its own guard
    and routed in `ROUTING-2026-10-05-a` §3 item 5.
    """
    return key_type in DECLARED_FORM_FOR_KEY_TYPE


def declared_digest_length(key_type: int) -> int | None:
    """The digest length §1.5's table fixes for ``key_type``, or ``None``.

    *"The public-key size for identity-multihash (`0x00`), 32 bytes for
    SHA-256-form (`0x01`)."* (0.8.3.24) ``None`` for a code the table does not
    list.
    """
    row = DECLARED_FORM_FOR_KEY_TYPE.get(key_type)
    return None if row is None else row[1]


def in_declared_form(key_type: int, hash_type: int, digest: bytes) -> bool:
    """§1.5 / §5.2 `in_declared_form` — the one form §1.5 declares (0.8.3.24).

    *"The one form §1.5's canonical-form table declares for `key_type`: its
    canonical `hash_type`, and the digest length that `hash_type` fixes. A
    digest of any other length names no key."*

    .. rubric:: ⛔ The LENGTH half is new at 0.8.3.24 and it was a real hole

    `0.8.3.21` made the `hash_type` the whole question, so a value carrying the
    **right** `hash_type` and a digest of any length it liked was a peer-id
    here: a 1-byte or 200-byte "Ed25519 identity-form" digest decoded, passed
    the form check, and was then compared by byte equality against real
    peer-ids — matching nothing, which is fail-closed at the matcher and
    fail-**open** through an `exclude`, since an exclude that matches nothing
    carves out nothing. That is the same mechanism `.21` closed on the
    `hash_type` axis, surviving on the axis `.21` did not name. This is go's
    **U-1**, and the table is the fix (`DECLARED_FORM_FOR_KEY_TYPE`).
    """
    row = DECLARED_FORM_FOR_KEY_TYPE.get(key_type)
    if row is None:
        return False
    declared_hash_type, declared_length = row
    return hash_type == declared_hash_type and len(digest) == declared_length


def is_canonical_peer_id(peer_id: str) -> bool:
    """§1.5 / §5.2 `is_canonical_peer_id` — is this string a peer-id at all?

    0.8.3.21: *"For each `key_type` the canonical `hash_type` in the table is
    the only one a peer-id may carry: a value that decodes with any other
    `hash_type` — for example the SHA-256 form of an Ed25519 key — is **not a
    peer-id**."*

    True iff ``peer_id`` decodes (§7.4 `decode_peer_id`), its `key_type` is
    allocated, and its `hash_type` is that `key_type`'s canonical one. False
    is not *"unknown"* — it is *"this names no peer"*, and every caller fails
    closed on it.

    .. rubric:: Why this replaced a canonicalizer rather than joining it

    Until `.21` §1.5 admitted a **second spelling** of an Ed25519 identity,
    its SHA-256 form, and this repo carried the machinery that implied: a
    `canonicalize_peer_id`, a `peer_canon` module with a
    ``pending-canonicalization`` state, and a lazy rewrite on first contact.
    A hash-form spelling cannot be turned back into the key, so **every
    comparison against it needed a key lookup** — and the lookups were the
    source of the `peers` defects ruled at `0.8.2.29` and `0.8.3.20`. `.21`
    deletes the permission, and with it all four canonicalization rules.

    What remains is this predicate and byte equality. Each identity has
    exactly one peer-id string, so equal identities are equal strings and **no
    comparison needs a public key**.

    .. rubric:: 0.8.3.24 split the question in two, and the split is the fix

    §5.2's pseudocode is now ``if p does not decode, or key_type is not
    allocated: return false`` then ``return in_declared_form(...)``:

    * **allocated** (:data:`ALLOCATED_KEY_TYPES`) — §1.5's seed table with a
      status other than Reserved. `0xFE` is allocated; `0x04`–`0x0A` are not.
    * **in declared form** (:func:`in_declared_form`) — the canonical
      `hash_type` **and** the digest length that `hash_type` fixes.

    The predicate read ``canonical_hash_type(key_type) is not None``, which
    conflated *allocated* with *this peer implements it* (the three-row table)
    and checked no length at all.
    """
    try:
        key_type, hash_type, digest = decode_peer_id(peer_id)
    except Exception:
        return False
    if not digest:
        # §7.4: "if either varint is malformed, or digest is empty: return
        # does-not-decode". `decode_peer_id` is length-agnostic (PIM-5) and
        # answers the empty digest structurally rather than by raising.
        return False
    if key_type not in ALLOCATED_KEY_TYPES:
        return False
    return in_declared_form(key_type, hash_type, digest)


def validate_supported_hash_type(hash_type: int, key_type: int) -> None:
    """§1.5 / §4.7 step 7 — reject a `peer_id` whose form §1.5 does not admit.

    *"Implementations MUST NOT construct one and MUST refuse one wherever a
    peer-id is presented: in a `peer_id` field (§4.6, §4.7 step 7) … the
    refusal is `400 unsupported_key_type`."* (0.8.3.21)

    .. rubric:: 0.8.3.21 made this ONE rule, and the generalization is the fix

    `0.8.3.16` wrote two arms here — **unallocated** `hash_type`, and
    **allocated-but-not-implemented-for-this-`key_type`** (Ed448's identity
    form, 57 bytes, above the floor). The second arm was a per-key-type
    carve-out spelled as a special case, and it left the symmetric input —
    an **Ed25519 key in SHA-256 form** — accepted, because §1.5 still
    admitted it as a legal second spelling.

    ⛔ **That acceptance was measured at this seat** (arch's `2026-10-02-a`
    §5, py column: *"accepts → refuse"*). The single `.21` rule covers all
    three inputs: the `hash_type` must be the canonical one for the
    `key_type`, and nothing else is a peer-id. Ed448-identity is still
    refused, for the same reason, by the general rule rather than by its name.

    Raises :class:`UnsupportedKeyTypeError` — one exception type for one wire
    code, because §4.7 gives these inputs one row and `hash_type` has no code
    of its own. Ordered at §4.7 step 7 with the key types, never at step 4:
    *"a value that decodes but names a value the protocol version does not
    allocate is not structure"*.
    """
    if hash_type not in ALLOCATED_HASH_TYPES:
        raise UnsupportedKeyTypeError(
            f"unallocated hash_type {hash_type:#x} in peer_id; "
            f"§1.5 allocates {sorted(ALLOCATED_HASH_TYPES)}"
        )
    canonical = canonical_hash_type(key_type)
    if canonical is None:
        raise UnsupportedKeyTypeError(
            f"key_type {key_type:#x} is not allocated by §1.5, so no "
            "hash_type makes this string a peer-id"
        )
    if hash_type != canonical:
        raise UnsupportedKeyTypeError(
            f"hash_type {hash_type:#x} is not the one form §1.5 admits for "
            f"key_type {key_type:#x} (canonical is {canonical:#x}): a value "
            "that decodes with any other hash_type is not a peer-id "
            "(§1.5, 0.8.3.21)"
        )


def validate_supported_key_type(key_type: int) -> None:
    """V7 v7.66 §4.4 surface 6 — reject unallocated/unsupported key_type bytes.

    Supported set is exactly ``ENTITY_DATA_KEY_TYPE_TO_BYTE.values()``
    (currently Ed25519 ``0x01`` + experimental-test ``0xFE``). Anything
    else — including unallocated experimental (e.g. ``0xFD``),
    production-reserved (``0x02-0xEF``), or protocol-reserved (``0xFF``)
    — raises :class:`UnsupportedKeyTypeError`.
    """
    if key_type not in KEY_TYPE_BYTE_TO_ENTITY_DATA:
        raise UnsupportedKeyTypeError(
            f"unsupported key_type {key_type:#x}; "
            f"allocated: {sorted(KEY_TYPE_BYTE_TO_ENTITY_DATA.keys())}"
        )


@dataclass
class Keypair:
    """Ed25519 keypair with derived peer ID.

    Attributes:
        private_key: The Ed25519 private key.
        public_key: The Ed25519 public key.
        peer_id: The derived peer ID (Base58 encoded).
    """

    private_key: Ed25519PrivateKey
    public_key: Ed25519PublicKey
    peer_id: str

    # Entity-data `key_type` string (v7.66 §2 errata — primitive/string
    # surface, NOT the binary wire byte). Single source of truth for every
    # system/peer / authenticate entity this keypair authors, so handshake
    # and signing code never hardcode "ed25519".
    key_type: str = "ed25519"

    @classmethod
    def generate(cls) -> Keypair:
        """Generate a new random keypair.

        V7 v7.65 §4: Ed25519's canonical wire form is identity-multihash
        (hash_type=0x00). Construction mints canonical form only; the
        SHA-256 form mint path is removed (decoders still accept it per
        §5 wire-acceptance carve-out).
        """
        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key()
        peer_id = derive_peer_id(public_key)
        return cls(private_key, public_key, peer_id)

    @classmethod
    def from_seed(cls, seed: bytes) -> Keypair:
        """Generate keypair from 32-byte seed (deterministic).

        V7 v7.65 §4: canonical-only construction (identity-multihash for Ed25519).
        """
        if len(seed) != 32:
            raise ValueError(f"Seed must be 32 bytes, got {len(seed)}")
        private_key = Ed25519PrivateKey.from_private_bytes(seed)
        public_key = private_key.public_key()
        peer_id = derive_peer_id(public_key)
        return cls(private_key, public_key, peer_id)

    def public_key_bytes(self) -> bytes:
        """Get raw public key bytes (32 bytes)."""
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def sign(self, message: bytes) -> bytes:
        return self.private_key.sign(message)


def derive_peer_id(
    public_key: Ed25519PublicKey,
    *,
    key_type: int = KEY_TYPE_ED25519,
) -> str:
    """Derive canonical peer ID from public key (V7 v7.66 §3 — canonical-only mint).

    Public mint API mints canonical form only: ``hash_type`` is selected
    from ``CANONICAL_HASH_TYPE_FOR_KEY_TYPE`` and is NOT a caller-tunable
    parameter (the legacy v7.65 ``hash_type`` kwarg was dropped at v7.66).

    For ``key_type = KEY_TYPE_ED25519`` (0x01): canonical
    ``hash_type = HASH_TYPE_IDENTITY`` (0x00). Pubkey-resolving form.
    """
    raw_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return _peer_id_from_bytes(
        raw_bytes,
        key_type=key_type,
        hash_type=_canonical_hash_type(key_type),
    )


def peer_id_from_public_key_bytes(
    public_key_bytes: bytes,
    *,
    key_type: int = KEY_TYPE_ED25519,
) -> str:
    """Derive canonical peer ID from raw public-key bytes (V7 v7.66 §3 — canonical-only mint).

    Public mint API mints canonical form only. See :func:`derive_peer_id`
    for the contract; this overload accepts raw bytes for callers that
    have decoded a pubkey out-of-band (e.g., from a remote handshake).
    """
    return _peer_id_from_bytes(
        public_key_bytes,
        key_type=key_type,
        hash_type=_canonical_hash_type(key_type),
    )


def _canonical_hash_type(key_type: int) -> int:
    canonical = CANONICAL_HASH_TYPE_FOR_KEY_TYPE.get(key_type)
    if canonical is None:
        raise ValueError(
            f"no canonical hash_type registered for key_type {key_type:#x}; "
            "production allocations need an entry in CANONICAL_HASH_TYPE_FOR_KEY_TYPE"
        )
    return canonical


def _peer_id_from_bytes(
    public_key_bytes: bytes, *, key_type: int, hash_type: int,
) -> str:
    """Internal peer_id assembly helper.

    Used by:
      - canonical mint paths (:func:`derive_peer_id`,
        :func:`peer_id_from_public_key_bytes`) — these compute the
        canonical ``hash_type`` from the key_type table;
      - wire-acceptance binding-verification (v7.65 §5 carve-out;
        ``handlers/connect.py``) — re-derives the presented
        ``(key_type, hash_type)`` pair to verify pubkey binding;
      - conformance-corpus authoring — produces legacy-form opaque
        bytestrings (v7.66 §3.4) for fixtures that exercise the §5
        wire-acceptance decode path.

    NOT a public mint API. Production callers MUST go through
    :func:`derive_peer_id` / :func:`peer_id_from_public_key_bytes`
    (canonical-only per v7.66 §3).
    """
    if hash_type == HASH_TYPE_IDENTITY:
        digest = public_key_bytes
    elif hash_type == HASH_TYPE_SHA256:
        digest = hashlib.sha256(public_key_bytes).digest()
    else:
        raise ValueError(f"unsupported hash_type: {hash_type:#x}")
    data = encode_peer_id_varint(key_type) + encode_peer_id_varint(hash_type) + digest
    return base58.b58encode(data).decode("ascii")


def encode_peer_id_varint(value: int) -> bytes:
    """§7.4 ``varint(code)`` — the LEB128 encoding of a peer-id code.

    ⛔ **This existed nowhere and both halves of §7.4 were written as fixed
    bytes.** §7.4's encoding is ``Base58(varint(key_type) || varint(hash_type)
    || digest)``, and this module assembled ``bytes([key_type, hash_type])``
    instead. The two agree on every code below `0x80` and disagree on every
    code above it — so the defect was invisible for the whole Ed25519 /
    Ed448 line and became observable the moment a peer-id named `0xFE`, whose
    varint is **two** bytes (`0xFE 0x01`).

    What it cost, measured: `entity-core-go`'s `C-15`
    (`peers_exclude_experimental_id_readable`) sends a declared-form `0xFE`
    id in a received grant's `peers.exclude`. go and rust read it as a
    peer-id; py decoded it as ``(0xFE, 0x01, 0x01‖digest)`` — a 33-byte digest
    where §1.5 declares 32 — so `is_canonical_peer_id` was false, the scope
    was unreadable and **the whole grant was voided**: `403` where the cohort
    answers `200`. That is a cross-peer authority split on one signed grant,
    which is the exact harm X-5 exists to remove, arriving through the
    encoding rather than through the predicate.

    ⚠ **The conformance emitter had this right the whole time**
    (`conformance/emit.py:_multicodec_varint`, authored for §7.3's format
    codes). One repo, two derivations of one encoding, and the one that no
    cohort probe drove is the one that drifted — the emitter's vectors never
    reached the peer's decoder.

    Codes are `uint8` at this surface (§1.5), so the encoding is one byte
    below `0x80` and two above it; the second byte is `0x01`.
    """
    if not 0 <= value <= 0xFF:
        raise ValueError(
            f"peer-id code {value} is out of the uint8 range §1.5 allocates",
        )
    if value < 0x80:
        return bytes([value])
    return bytes([(value & 0x7F) | 0x80, value >> 7])


def _read_peer_id_varint(data: bytes, pos: int) -> tuple[int, int]:
    """Read one §7.4 varint at ``pos``; return ``(value, next_pos)``.

    Raises ``ValueError`` for *"the varint is malformed"* — §7.4's own
    does-not-decode condition. Malformed here means: nothing to read, a
    continuation bit with no following byte, or a value that does not fit the
    `uint8` range §1.5 allocates (a continuation past the second byte, or a
    second byte above `0x01`).

    ⚠ **A non-minimal two-byte encoding (`0x80 0x00` for `0`) is now
    REFUSED (post-`0.8.3.25` Y-2).** It was accepted here, deliberately and
    on the record, because `entity-core-go`'s `readVarintU8` accepted it and
    §7.4 did not name minimality among its malformed cases — so a stricter
    decoder would have refused a string a sibling peer admits. Y-2 settles it
    the other way for the whole cohort, and go fixed its own decoder in the
    same round: *"an encoder emits the minimal encoding and a decoder refuses
    any other."* The observation we filed rather than settled is what the
    rule now says.
    """
    if pos >= len(data):
        raise ValueError("peer_id varint is empty (§7.4: does not decode)")
    first = data[pos]
    if first < 0x80:
        return first, pos + 1
    if pos + 1 >= len(data):
        raise ValueError(
            "peer_id varint is truncated: the continuation bit is set and no "
            "byte follows (§7.4: does not decode)",
        )
    second = data[pos + 1]
    if second >= 0x80:
        raise ValueError(
            "peer_id varint continues past the second byte; §1.5's codes are "
            "uint8 (§7.4: does not decode)",
        )
    if second > 0x01:
        raise ValueError(
            f"peer_id varint second byte {second:#04x} exceeds the uint8 "
            "range §1.5 allocates (§7.4: does not decode)",
        )
    if second == 0x00:
        # Y-2. `0x80 0x00` and `0x00` both carry 0; two strings for one
        # identity is the split this refusal closes. `0x81 0x00` carries 1,
        # which `0x01` already carried — same case, which is why the test is
        # on the terminating byte and not on the value.
        raise ValueError(
            f"peer_id varint {first:#04x} {second:#04x} is non-minimal: it "
            f"encodes {first & 0x7F}, which one byte already encodes "
            "(Y-2: one encoding per varint; §7.4: does not decode)",
        )
    return (first & 0x7F) | (second << 7), pos + 2


def decode_peer_id(peer_id: str) -> tuple[int, int, bytes]:
    """Decode a Base58 PeerID into ``(key_type, hash_type, digest)`` per §7.4.

    *"``bytes = base58_decode(p)``; ``(key_type, rest) = read_varint(bytes)``;
    ``(hash_type, digest) = read_varint(rest)``; if either varint is
    malformed, or digest is empty: return does-not-decode."*

    Raises ``ValueError`` on Base58-decode failure, a malformed varint, **or
    an empty digest**. Does NOT validate the digest *length* against the
    key_type — that is `is_canonical_peer_id` / `in_declared_form`'s job
    (§7.4: *"It does NOT check the form"*).

    .. rubric:: The empty digest is does-not-decode, and the code it reaches
       is the whole point

    It was returned as ``b""``, structurally, on the reasoning that every form
    predicate fails closed on it — which is true, and **reaches the wrong
    refusal**. §7.4's own list is *"if either varint is malformed, **or digest
    is empty**: return does-not-decode"*, so the empty digest belongs with the
    malformed varints, at §4.7 **step 4** (`400 invalid_request`). Falling
    through to a form predicate put it at **step 0/7**
    (`400 unsupported_key_type`) instead: a caller whose bytes named no key at
    all was told its *algorithm* was unsupported, and the remedy that names
    (*use another key type*) is not the one it needs (*send a digest*).
    Measured at `entity-core-go`'s validator as
    `connect_hello_undecodable_peer_id_invalid_request`, py-only
    (`ROUTING-2026-10-06-c` §3).

    Both `peer_id` fields are fixed by fixing this one function: `hello` and
    `authenticate` each run their step-4 decode before any key-type check, so
    a raise here lands on the right row at both without a second edit. The
    ``if not digest`` guards left standing in `is_canonical_peer_id`,
    `derive_peer_from_peer_id` and `validate_absolute_path` are now
    unreachable, and they stay: each is a *different* function's fail-closed
    default, and a later caller that decodes by some other route still meets
    one.
    """
    data = base58.b58decode(peer_id)
    key_type, pos = _read_peer_id_varint(data, 0)
    hash_type, pos = _read_peer_id_varint(data, pos)
    digest = data[pos:]
    if not digest:
        raise ValueError(
            f"peer_id {peer_id!r} decodes to key_type {key_type:#04x} / "
            f"hash_type {hash_type:#04x} with an EMPTY digest; §7.4: "
            "does not decode",
        )
    return key_type, hash_type, digest


def peer_id_from_identity_entity(id_ent: dict) -> str:
    """V7 v7.65 §2/§3 + V7 v7.66 §4 — derive canonical wire peer_id from a system/peer entity.

    Under v7.65 the system/peer entity carries only (public_key, key_type);
    the wire peer_id is a presentation handle derived from the public_key
    under the canonical hash_type per key_type (v7.65 §4 / v7.66 §4.4).

    The entity-data ``key_type`` field (a primitive/string per v7.66 §2
    errata) selects the binary wire-format prefix and the canonical
    hash_type. Defaults to ``"ed25519"`` for entities that omit it
    (v7.64-shape pre-errata).

    Returns the canonical peer_id string. Returns ``""`` when the entity's
    ``data.public_key`` is missing/not bytes, or ``data.key_type`` is an
    unknown string — caller decides whether to treat as a malformed entity.
    """
    data = id_ent.get("data", {})
    pkey = data.get("public_key")
    if not isinstance(pkey, (bytes, bytearray)):
        return ""
    kt_str = data.get("key_type", "ed25519")
    try:
        kt_byte = key_type_byte_from_entity_data(kt_str)
    except ValueError:
        return ""
    return peer_id_from_public_key_bytes(bytes(pkey), key_type=kt_byte)


#: ⛔ **`canonicalize_peer_id` is DELETED (0.8.3.21) and is not coming back.**
#:
#: It mapped a second spelling of an identity onto the first, returning
#: ``None`` when it had no public key to do it with — which is why its callers
#: needed a third state (`peer_canon.PolicyEntryCanonState.PENDING`, also
#: deleted) and why `0.8.3.20` had to say what *"recorded"* meant. §1.5 now
#: admits one form per `key_type`, so there is nothing to map **from**:
#: :func:`is_canonical_peer_id` answers *"is this a peer-id"* and comparison is
#: byte equality. A reintroduction would need §1.5 to re-admit the second
#: spelling first, and the proposal that removed it recorded that its only
#: stated justification — compatibility with older implementations — had no
#: referent.


def derive_peer_from_peer_id(
    peer_id: str,
) -> tuple[bytes, int] | None:
    """Extract ``(public_key, key_type)`` from a Base58 PeerID (V7 v7.64 §7.4).

    Returns ``Some((public_key, key_type))`` when the PeerID is
    identity-multihash form (``hash_type == 0x00``) and the digest length
    matches the key type. Returns ``None`` for SHA-256-form PeerIDs (the
    public_key must be obtained out-of-band) and for length-mismatched
    identity-form PeerIDs of known key types.

    For unknown key types in identity form, returns the raw digest as
    public_key (length-agnostic) so PIM-5 round-trips. Callers that need
    strict per-key-type validation should compare key_type against an
    allowlist after the call.
    """
    try:
        key_type, hash_type, digest = decode_peer_id(peer_id)
    except (ValueError, Exception):
        return None
    if hash_type != HASH_TYPE_IDENTITY:
        return None
    expected = _IDENTITY_DIGEST_LEN.get(key_type)
    if expected is not None and len(digest) != expected:
        return None
    return digest, key_type
