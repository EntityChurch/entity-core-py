"""V7 v7.66 format-agility validation + cleanup conformance vectors.

Per `proposals/implemented/PROPOSAL-V7-V7.66-FORMAT-AGILITY-VALIDATION-AND-CLEANUP.md` §7:

- KEY-TYPE-STRING-1   — entity-data key_type field is string "ed25519"
- KEY-TYPE-PREFIX-1   — binary peer_id prefix is varint(0x01) for Ed25519
- LEGACY-MINT-1       — no live mint API path produces legacy SHA-256-form Ed25519 peer_id
- AGILITY-DECODE-1    — wire decoder accepts key_type=0xFE first byte
- AGILITY-ENTITY-1    — system/peer({0xAA×64, 0xFE}) constructs + content_hash cross-impl byte-equal
- AGILITY-CANONICAL-1 — canonical form for 0xFE is SHA-256-form (hash_type=0x01)
- AGILITY-PATTERN-1   — cap pattern with 0xFE peer ref canonicalizes per v7.65 §6 (no Ed25519 hardcode)
- AGILITY-UNKNOWN-1   — unallocated 0xFD raises unsupported_key_type (NOT 0xFF — that's protocol-reserved)
- FORMAT-CODE-INTERPRETATION-1  — content_hash format-code interpretation by leading
                        varint; unsupported format raises unsupported_content_hash_format.
                        Renamed from v7.66 PREFIX-DISPATCH-1 per v7.67 §2.3 errata
                        (semantics unchanged; framing aligned to "system property").
- CAP-FREEZE-1        — cap-chain verifier refuses chains spanning format-code boundaries (Reading A)

Per §7.2 corpus-authoring discipline: pinned bytestrings derive from the
spec algorithm, not from a first-mover impl. Cross-impl convergence on
the same bytes IS the validation. The 0xFE fixture is the canonical
``public_key = 0xAA × 64``.
"""

from __future__ import annotations

import hashlib

import base58
import pytest

from entity_core.capability.delegation import (
    DelegationResult,
    _check_chain_format_code_freeze,
    _link_content_hash,
)
from entity_core.crypto.identity import (
    CANONICAL_HASH_TYPE_FOR_KEY_TYPE,
    ENTITY_DATA_KEY_TYPE_TO_BYTE,
    HASH_TYPE_IDENTITY,
    HASH_TYPE_SHA256,
    KEY_TYPE_ED25519,
    KEY_TYPE_TEST_SYNTHETIC,
    Keypair,
    UnsupportedKeyTypeError,
    _peer_id_from_bytes,
    canonical_hash_type,
    decode_peer_id,
    derive_peer_id,
    is_canonical_pair,
    is_canonical_peer_id,
    key_type_byte_from_entity_data,
    peer_id_from_public_key_bytes,
    validate_supported_key_type,
)
from entity_core.protocol.auth import create_peer_entity
from entity_core.protocol.entity import Entity
from entity_core.utils.ecf import (
    ALG_ECFV1_SHA256,
    SUPPORTED_CONTENT_HASH_FORMATS,
    UnsupportedContentHashFormatError,
    compute_ecf_hash,
    content_hash_format,
    validate_hash,
    validate_supported_content_hash_format,
)
from entity_core.utils.path import validate_absolute_path

# ---------- §7 corpus fixture: experimental-test cryptosystem ----------

EXPERIMENTAL_TEST_PUBKEY: bytes = b"\xaa" * 64  # canonical fixture per §7
SEED_X = b"\xa0" * 32


# ============================================================================
# KEY-TYPE-STRING-1 / KEY-TYPE-PREFIX-1 — v7.65 errata pin
# ============================================================================

def test_key_type_string_1_entity_data_field_is_string() -> None:
    """V7 v7.66 §2.2 — system/peer.data.key_type encodes as primitive/string
    ("ed25519"), NOT int (1). The string is the entity-data surface; the
    int is the binary peer_id wire-format prefix (different surface)."""
    kp = Keypair.from_seed(SEED_X)
    ent = create_peer_entity(kp.public_key_bytes())
    kt = ent.data.get("key_type") if hasattr(ent, "data") else ent.to_dict()["data"]["key_type"]
    assert isinstance(kt, str), f"key_type must be string, got {type(kt).__name__}"
    assert kt == "ed25519"
    # Mapping table corroborates the entity-data string is registered.
    assert "ed25519" in ENTITY_DATA_KEY_TYPE_TO_BYTE
    assert ENTITY_DATA_KEY_TYPE_TO_BYTE["ed25519"] == KEY_TYPE_ED25519


def test_key_type_prefix_1_binary_wire_prefix_is_varint_byte() -> None:
    """V7 v7.66 §2.2 — binary peer_id wire-format prefix is varint(uint8).
    For Ed25519: 0x01. This is the wire-form surface, separate from the
    entity-data string surface."""
    kp = Keypair.from_seed(SEED_X)
    raw = base58.b58decode(kp.peer_id)
    assert len(raw) >= 2
    assert raw[0] == KEY_TYPE_ED25519 == 0x01
    # Round-trip via decoder.
    kt, ht, _digest = decode_peer_id(kp.peer_id)
    assert kt == 0x01
    assert ht == HASH_TYPE_IDENTITY  # canonical pair for Ed25519


# ============================================================================
# LEGACY-MINT-1 — no live mint API path for legacy SHA-256-form Ed25519
# ============================================================================

def test_legacy_mint_1_no_live_api_path_for_legacy_sha256_form() -> None:
    """V7 v7.66 §3 / LEGACY-MINT-1 — public mint API is canonical-only.

    Calling derive_peer_id() or peer_id_from_public_key_bytes() with the
    legacy ``hash_type`` kwarg MUST fail at the API surface (TypeError on
    Python; symbol-not-found on Go/Rust; equivalent runtime error
    elsewhere). The §3.4 wire-acceptance corpus may still hold opaque
    legacy-form bytestrings — but those are corpus fixtures, not the
    output of a live mint API.
    """
    kp = Keypair.from_seed(SEED_X)

    # Canonical-only output via the public API.
    assert derive_peer_id(kp.public_key) == kp.peer_id
    assert peer_id_from_public_key_bytes(kp.public_key_bytes()) == kp.peer_id

    # Public mint API refuses the legacy kwarg.
    with pytest.raises(TypeError):
        derive_peer_id(kp.public_key, hash_type=HASH_TYPE_SHA256)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        peer_id_from_public_key_bytes(  # type: ignore[call-arg]
            kp.public_key_bytes(), hash_type=HASH_TYPE_SHA256,
        )

    # Decode side is preserved per §5 wire-acceptance carve-out: a
    # legacy-form bytestring is still parseable (corpus-authoring helper
    # produces it for fixture exercise).
    legacy_bytes = _peer_id_from_bytes(
        kp.public_key_bytes(), key_type=KEY_TYPE_ED25519, hash_type=HASH_TYPE_SHA256,
    )
    kt, ht, _ = decode_peer_id(legacy_bytes)
    assert kt == KEY_TYPE_ED25519
    assert ht == HASH_TYPE_SHA256


# ============================================================================
# AGILITY-DECODE-1 — wire-format decoder accepts 0xFE first byte
# ============================================================================

def test_agility_decode_1_decoder_accepts_0xfe_first_byte() -> None:
    """V7 v7.66 §4.4 surface 1 — wire-format multikey decoder accepts
    key_type=0xFE first byte without panic or hardcoded-Ed25519 reject.

    ⛔ **This vector asserted the wrong BYTES until the post-`0.8.3.24`
    round.** It framed the prefix as ``bytes([0xFE, 0x01])``, and §7.4's
    framing is ``varint(key_type) || varint(hash_type)`` — for `0xFE` that is
    the three bytes `FE 01 01`. The assertion passed because the decoder had
    the same defect, which is what a test written from the implementation
    rather than from the text buys. `entity-core-go` measured the
    consequence on the wire (`C-15`); see
    `tests/unit/test_peer_id_varint_7_4.py`.
    """
    raw = (
        bytes([0xFE, 0x01])                      # varint(0xFE)
        + bytes([HASH_TYPE_SHA256])              # varint(0x01)
        + hashlib.sha256(EXPERIMENTAL_TEST_PUBKEY).digest()
    )
    pid = base58.b58encode(raw).decode("ascii")

    kt, ht, digest = decode_peer_id(pid)
    assert kt == KEY_TYPE_TEST_SYNTHETIC == 0xFE
    assert ht == HASH_TYPE_SHA256 == 0x01
    assert digest == hashlib.sha256(EXPERIMENTAL_TEST_PUBKEY).digest()


# ============================================================================
# AGILITY-ENTITY-1 — system/peer construction + content_hash cross-impl
# ============================================================================

def test_agility_entity_1_system_peer_constructs_with_experimental_test() -> None:
    """V7 v7.66 §4.4 surfaces 2+4 — system/peer({0xAA×64, key_type="experimental-test"})
    constructs with data.key_type=="experimental-test" string, and
    content_hash is reproducible/deterministic from the spec algorithm
    (cross-impl byte-equality via §7.2 corpus-authoring discipline)."""
    ent = create_peer_entity(EXPERIMENTAL_TEST_PUBKEY, key_type="experimental-test")
    d = ent.to_dict()
    assert d["data"]["key_type"] == "experimental-test"
    assert d["data"]["public_key"] == EXPERIMENTAL_TEST_PUBKEY
    assert d["type"] == "system/peer"

    # content_hash is a deterministic function of (type, data) per V7 §1.2.
    h1 = ent.compute_hash()
    h2 = create_peer_entity(EXPERIMENTAL_TEST_PUBKEY, key_type="experimental-test").compute_hash()
    assert h1 == h2
    # Leading byte is the format-code (0x00 ECFv1-SHA-256 today).
    assert h1[0] == ALG_ECFV1_SHA256
    assert len(h1) == 33  # 1 format-code + 32 SHA-256 digest


# ============================================================================
# AGILITY-CANONICAL-1 — canonical form for 0xFE is SHA-256-form
# ============================================================================

def test_agility_canonical_1_canonical_form_for_0xfe_is_sha256_form() -> None:
    """V7 v7.66 §4.4 surface 3 — canonical-form selection for key_type=0xFE
    returns SHA-256-form (hash_type=0x01); identity-form is non-canonical
    (size 66-byte raw segment exceeds v7.65 §10 informative floor)."""
    # Table-driven canonical-pair check.
    assert CANONICAL_HASH_TYPE_FOR_KEY_TYPE[KEY_TYPE_TEST_SYNTHETIC] == HASH_TYPE_SHA256
    assert is_canonical_pair(KEY_TYPE_TEST_SYNTHETIC, HASH_TYPE_SHA256)
    assert not is_canonical_pair(KEY_TYPE_TEST_SYNTHETIC, HASH_TYPE_IDENTITY)

    # Public mint API produces canonical (0xFE, 0x01) for 0xFE.
    pid = peer_id_from_public_key_bytes(
        EXPERIMENTAL_TEST_PUBKEY, key_type=KEY_TYPE_TEST_SYNTHETIC,
    )
    kt, ht, digest = decode_peer_id(pid)
    assert kt == KEY_TYPE_TEST_SYNTHETIC
    assert ht == HASH_TYPE_SHA256
    # Digest algorithm pin per §4.2: H(public_key) := SHA-256(public_key_bytes).
    assert digest == hashlib.sha256(EXPERIMENTAL_TEST_PUBKEY).digest()


# ============================================================================
# AGILITY-PATTERN-1 — the per-key_type form rule, now as a REFUSAL (0.8.3.21)
# ============================================================================

def test_agility_pattern_1_the_0xfe_form_rule_is_per_key_type_and_refuses() -> None:
    """§1.5 / §5.4 — the agility point survives `.21`; the disposition inverts.

    This vector's subject was never canonicalization — it was the **per-key_type**
    form question. An impl with an Ed25519-specific short-circuit (a hardcoded
    ``key_type == 0x01 and hash_type == 0x00``) fails it in both directions:
    it calls canonical ``(0xFE, 0x01)`` non-canonical, and it calls
    non-canonical ``(0xFE, 0x00)`` fine. That hazard is unchanged, and
    ``canonical_hash_type`` is the table that answers it.

    ⛔ **What `0.8.3.21` withdrew is the remedy, not the question.** The vector
    asserted that a non-canonical ``(0xFE, 0x00)`` reference was *rewritten*
    to ``(0xFE, 0x01)`` — identity-form being self-resolving, the rewrite
    needed no out-of-band pubkey. §1.5 now admits one form per `key_type`
    full stop, so there is nothing to rewrite to: the canonical reference is
    accepted and the non-canonical one **names no peer**.
    """
    canonical_0xfe_pid = peer_id_from_public_key_bytes(
        EXPERIMENTAL_TEST_PUBKEY, key_type=KEY_TYPE_TEST_SYNTHETIC,
    )
    assert canonical_hash_type(KEY_TYPE_TEST_SYNTHETIC) == HASH_TYPE_SHA256, (
        "0xFE's canonical form is SHA-256-form, forced by the 64-byte key "
        "size — an Ed25519 short-circuit would answer identity-form here"
    )
    assert is_canonical_peer_id(canonical_0xfe_pid), (
        "canonical 0xFE peer-id wrongly rejected — Ed25519 short-circuit "
        "likely still present"
    )
    assert validate_absolute_path(f"/{canonical_0xfe_pid}/system/files") is None

    # Non-canonical (0xFE, 0x00): identity-form, 64-byte digest. Still
    # self-resolving, and that no longer buys it anything — self-resolving was
    # the premise of the rewrite, and the rewrite is gone.
    noncanon_0xfe = _peer_id_from_bytes(
        EXPERIMENTAL_TEST_PUBKEY,
        key_type=KEY_TYPE_TEST_SYNTHETIC,
        hash_type=HASH_TYPE_IDENTITY,
    )
    assert not is_canonical_peer_id(noncanon_0xfe), (
        "non-canonical 0xFE identity-form must not be read as a peer-id"
    )
    err = validate_absolute_path(f"/{noncanon_0xfe}/system/files")
    assert err is not None and "non-canonical peer_id segment" in err


# ============================================================================
# AGILITY-UNKNOWN-1 — unallocated 0xFD raises unsupported_key_type
# ============================================================================

def test_agility_unknown_1_unallocated_0xfd_rejected() -> None:
    """V7 v7.66 §4.4 surface 6 — impl that does NOT support key_type=0xFD
    (unallocated experimental within 0xF0–0xFE; NOT 0xFF which is
    protocol-reserved) returns 400 unsupported_key_type. Python's
    supported set is exactly {0x01, 0xFE}; 0xFD is in the experimental
    range but not allocated.

    Verifies both the helper-level raise AND the wire-level response
    code: the §4.7 contract is the response code string
    ``"unsupported_key_type"``, NOT the generic ``"bad_request"``."""
    assert 0xFD not in ENTITY_DATA_KEY_TYPE_TO_BYTE.values()
    assert 0xFF not in ENTITY_DATA_KEY_TYPE_TO_BYTE.values()

    with pytest.raises(UnsupportedKeyTypeError):
        validate_supported_key_type(0xFD)
    with pytest.raises(UnsupportedKeyTypeError):
        validate_supported_key_type(0xFF)  # protocol-reserved, also rejected
    with pytest.raises(UnsupportedKeyTypeError):
        validate_supported_key_type(0x05)  # production-reserved (unallocated;
                                           # 0x02 was promoted to Ed448 at v7.67)

    # Entity-data string-side: unknown strings rejected with same error.
    with pytest.raises(UnsupportedKeyTypeError):
        key_type_byte_from_entity_data("unknown-test")

    # Allocated types pass.
    validate_supported_key_type(KEY_TYPE_ED25519)  # 0x01
    validate_supported_key_type(KEY_TYPE_TEST_SYNTHETIC)  # 0xFE


def test_agility_unknown_1_wire_response_code_is_unsupported_key_type() -> None:
    """V7 §4.7 wire-code contract — the connect handler emits an
    ExecuteResponse with ``result.code = "unsupported_key_type"`` (NOT
    the generic ``"bad_request"``) when an unallocated key_type is
    presented in the binary peer_id prefix.

    This was the cross-impl convergence regression caught in the
    cohort sweep: Python returned 400 with the generic
    ``code="bad_request"`` because ``ConnectError`` collapsed every
    failure mode at the wire boundary."""
    from entity_core.handlers.connect import ConnectError
    from entity_core.protocol.messages import ExecuteResponse

    # Construct a ConnectError raised from the §4.4 surface 6 path.
    exc = ConnectError(
        "unsupported key_type 0xfd; allocated: [1, 2, 254]",
        code="unsupported_key_type",
    )
    assert exc.code == "unsupported_key_type"

    # Wire emission goes through ExecuteResponse.bad_request(code=...);
    # verify the body carries the canonical V7 §4.7 identifier.
    resp = ExecuteResponse.bad_request(
        request_id="r0", message=str(exc), code=exc.code,
    )
    body = resp.result if isinstance(resp.result, dict) else {}
    assert int(resp.status) == 400
    assert body.get("code") == "unsupported_key_type", (
        f"wire code must be canonical 'unsupported_key_type' per V7 §4.7, "
        f"got {body.get('code')!r}"
    )


# ============================================================================
# FORMAT-CODE-INTERPRETATION-1 — content_hash format-code interpretation
# (renamed from v7.66 PREFIX-DISPATCH-1 per v7.67 §2.3 errata; semantics
# unchanged. The "dispatch" framing was reframed to "system property" —
# the format code is intrinsic to the hash, not a separate routing layer.)
# ============================================================================

def test_format_code_interpretation_1_content_hash_format_code_interpretation() -> None:
    """V7 v7.67 §2.3 (renamed from v7.66 PREFIX-DISPATCH-1) — the leading
    varint of a content_hash IS the content_hash_format code; impls
    interpret it when decoding/verifying/matching. An unsupported format
    code surfaces as ``unsupported_content_hash_format``."""
    # v7.67 §4 promotes 0x01 (SHA-384) to validated; production set is now
    # {0x00 SHA-256, 0x01 SHA-384}. BLAKE3 (0x03) lands at Phase 3a.
    assert ALG_ECFV1_SHA256 in SUPPORTED_CONTENT_HASH_FORMATS

    # Compute a real ECFv1-SHA-256 hash; format-code is the first byte.
    real_hash = compute_ecf_hash({"type": "x", "data": {}})
    assert content_hash_format(real_hash) == ALG_ECFV1_SHA256
    assert validate_supported_content_hash_format(real_hash) == ALG_ECFV1_SHA256

    # Unsupported format-code at the wire: leading byte 0x77 (single-byte;
    # in the reserved-future range, not the v7.67 §5.3 0xFF reservation).
    bogus = bytes([0x77]) + b"\x00" * 32
    with pytest.raises(UnsupportedContentHashFormatError):
        validate_supported_content_hash_format(bogus)
    with pytest.raises(UnsupportedContentHashFormatError):
        validate_hash(bogus)

    # Format-code introspection is non-throwing — the format code is the
    # leading byte (single-byte happy path; multi-byte LEB128 chains are
    # handled by decode_content_hash_format per v7.67 §5.4).
    assert content_hash_format(bogus) == 0x77


# ============================================================================
# CAP-FREEZE-1 — cap-chain verifier refuses cross-format chains (Reading A)
# ============================================================================

def test_cap_freeze_1_chain_spanning_format_codes_refused() -> None:
    """V7 v7.66 §5.3 — cap chain verifier refuses to verify a chain
    whose own link content_hashes cross format-code boundaries
    without a continuous re-signing event. Reading A: chain's own
    link hashes, not signed targets."""
    # Synthesize a 2-link chain: root link with content_hash_format=0x00
    # (real ECFv1-SHA-256), child link with content_hash_format=0x99
    # (synthetic; cross-format boundary).
    root_link = {
        "type": "system/capability/token",
        "data": {},
        "content_hash": bytes([0x00]) + b"\x01" * 32,
    }
    child_link = {
        "type": "system/capability/token",
        "data": {},
        "content_hash": bytes([0x99]) + b"\x02" * 32,
    }

    result = _check_chain_format_code_freeze([root_link, child_link])
    assert result is not None
    assert isinstance(result, DelegationResult)
    assert result.valid is False
    assert result.error_code == "cap_chain_format_code_freeze"
    assert "0x0" in (result.error or "") or "0x99" in (result.error or "")

    # Same-format chain is accepted.
    same_format_chain = [
        {
            "type": "system/capability/token",
            "data": {},
            "content_hash": bytes([0x00]) + b"\xaa" * 32,
        },
        {
            "type": "system/capability/token",
            "data": {},
            "content_hash": bytes([0x00]) + b"\xbb" * 32,
        },
    ]
    assert _check_chain_format_code_freeze(same_format_chain) is None


def test_cap_freeze_1_link_without_content_hash_recomputes_rather_than_abstaining() -> None:
    """V7 v7.66 §5.3 — a link that omits ``content_hash`` gets its hash
    recomputed (``Entity.compute_hash``, format 0x00); it is not malformed.

    Regression: ``_link_content_hash``'s documented recompute branch named an
    ``Entity`` the module never imported, so every such link raised
    ``NameError`` straight into the function's own ``except Exception`` and
    returned ``None``. The freeze check then *abstained* on exactly the links
    whose format code it had to derive itself — a security check silently not
    running, with no moment at which it looked wrong.

    It survived because every other test in this file hands the checker an
    explicit ``content_hash``, which takes the ``_normalize_hash`` branch
    above the recompute. The uncovered branch was the one that ran in the
    field.
    """
    bare_link = {"type": "system/capability/token", "data": {}}

    h = _link_content_hash(bare_link)
    assert h is not None, "recompute fallback must produce a hash, not abstain"
    assert len(h) == 33
    assert h[0] == 0x00, "recompute yields ECFv1-SHA256"
    assert h == Entity(type="system/capability/token", data={}).compute_hash()

    # And the freeze check must now *see* that link: paired with a 0x99 link
    # this is a cross-format chain, which §5.3 refuses. Before the fix this
    # returned None — the chain passed.
    result = _check_chain_format_code_freeze([
        bare_link,
        {
            "type": "system/capability/token",
            "data": {},
            "content_hash": bytes([0x99]) + b"\x02" * 32,
        },
    ])
    assert result is not None
    assert result.valid is False
    assert result.error_code == "cap_chain_format_code_freeze"

    # A genuinely malformed link still abstains rather than raising.
    assert _link_content_hash({"no": "type-or-data"}) is None


# ============================================================================
# The §6.2 policy `peer_pattern` surface — 0.8.3.21 reaches it (the gate said so)
# ============================================================================

class TestThePolicyPeerPatternSurface:
    """⭐ `.21` reaches the §6.2 policy table, and the CHECK SET is what settled it.

    §1.5 says a non-canonical peer-id is refused *"wherever a peer-id is
    presented"* and then enumerates four surfaces — a `peer_id` field, a
    `peers` value at mint, an absolute path's first segment, a received signed
    capability. The §6.2 policy table is **not** among them, so we **held**
    when `entity-core-go` routed their fail-closed reading to arch for
    confirmation.

    ⛔ Holding was wrong, and `validate-complete.sh python` said so:
    `policy_dual_form.poldf_configure_sha256_form_peer_pattern_rejected`
    **FAILED** — *"a SHA-256-form peer_pattern was accepted at configure; it
    MUST be refused 400 invalid_peer_pattern"*. The reading is already in the
    check set, which is the contract. **An unruled packet and an asserted
    check are not the same weight of evidence**, and we had read only the
    former.
    """

    def test_a_sha256_form_ed25519_peer_pattern_is_not_valid(self):
        from entity_handlers.capability import _valid_peer_pattern

        kp = Keypair.from_seed(SEED_X)
        sha_form = _peer_id_from_bytes(
            kp.public_key_bytes(),
            key_type=KEY_TYPE_ED25519,
            hash_type=HASH_TYPE_SHA256,
        )
        assert not _valid_peer_pattern(sha_form), (
            "a SHA-256-form Ed25519 peer_pattern was accepted at configure; "
            "§1.5/§3.6 (0.8.3.21) makes it not a peer-id and the cohort check "
            "set asserts `400 invalid_peer_pattern`"
        )

    def test_the_canonical_form_is_still_valid(self):
        """The positive control — otherwise the row above passes by refusing
        every Base58 pattern, which would break the §2.4 affordance entirely."""
        from entity_handlers.capability import _valid_peer_pattern

        kp = Keypair.from_seed(SEED_X)
        assert _valid_peer_pattern(kp.peer_id)

    def test_the_0xfe_canonical_form_is_valid_and_its_identity_form_is_not(self):
        """Per-key_type, not an Ed25519 hardcode — 0xFE's canonical is SHA-256-form."""
        from entity_handlers.capability import _valid_peer_pattern

        canonical_0xfe = peer_id_from_public_key_bytes(
            EXPERIMENTAL_TEST_PUBKEY, key_type=KEY_TYPE_TEST_SYNTHETIC,
        )
        noncanon_0xfe = _peer_id_from_bytes(
            EXPERIMENTAL_TEST_PUBKEY,
            key_type=KEY_TYPE_TEST_SYNTHETIC,
            hash_type=HASH_TYPE_IDENTITY,
        )
        assert _valid_peer_pattern(canonical_0xfe)
        assert not _valid_peer_pattern(noncanon_0xfe)

    def test_the_hex_and_default_forms_are_untouched(self):
        """⚠ This is NOT py's hex-vs-Base58 dual-form axis.

        §6.2 v7.64 §2.4 admits three forms: a canonical content-hash hex, a
        Base58 peer-id, and the literal `default`. `.21` is about the
        `hash_type` INSIDE the Base58 form and says nothing about the other
        two — so a narrowing that caught them would break the policy table's
        primary (hex) form.
        """
        from entity_handlers.capability import _valid_peer_pattern

        assert _valid_peer_pattern("default")
        kp = Keypair.from_seed(SEED_X)
        hex_form = create_peer_entity(kp.public_key_bytes()).compute_hash().hex()
        assert _valid_peer_pattern(hex_form), (
            "the canonical identity-hash HEX form must stay valid — it is the "
            "policy table's primary form (§3.5 / §3.6 grantee convention)"
        )
