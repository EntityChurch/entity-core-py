"""§1.5 — one `key_type`, one peer-id form (0.8.3.21), and what survived it.

This file was `PROPOSAL-V7-PEER-ENTITY-CANONICALIZATION`'s vector set, and
**`0.8.3.21` withdrew half of it**. The proposal's §5 wire-acceptance carve-out
and §6 lazy-canonicalization were premised on §1.5 admitting a *second
spelling* of an Ed25519 identity — its SHA-256 form — which a peer had to
accept and then canonicalize. §1.5 no longer admits it:

    *"For each `key_type` the canonical `hash_type` in the table above is the
    only one a peer-id may carry: a value that decodes with any other
    `hash_type` — for example the SHA-256 form of an Ed25519 key — is **not a
    peer-id**."*

⛔ **Four tests here asserted the acceptance and are inverted, not deleted.**
That distinction is the point of keeping them in place: `PEER-CANON-2` and
`PEER-PATTERN-1/-2` were green against a rule that has since been withdrawn,
and a check asserting an accepted non-canonical form now asserts a
**non-conformance** (arch `2026-10-02-a` §1: *"Checks that assert acceptance of
a non-canonical form now assert a non-conformance and are withdrawn"*). Left
deleted, the next reader has no record that this seat ever accepted it; left
green, the seat is measurably wrong. So each one keeps its id and tests the
refusal.

What survives untouched, because it was never about the second spelling:

- **PEER-CANON-1** — `content_hash(system/peer)` is invariant under wire-form
  choice (§2.1: `peer_id` is not in the hashable basis). Still true, and now
  for a stronger reason: there is only one form to be invariant across.
- **PEER-MUT-1** — construction mints canonical form only, no kwarg, no opt-out.
- **PEER-MUT-2** — distinct pubkeys never auto-correlate (§8 norm 5, T1 floor).
- **COMPOSITION-1** — v7.64-shape and v7.65-shape entities coexist by hash.
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import (
    HASH_TYPE_IDENTITY,
    HASH_TYPE_SHA256,
    KEY_TYPE_ED25519,
    Keypair,
    UnsupportedKeyTypeError,
    _peer_id_from_bytes,
    canonical_hash_type,
    derive_peer_from_peer_id,
    is_canonical_peer_id,
    peer_id_from_identity_entity,
    validate_supported_hash_type,
)
from entity_core.protocol.auth import (
    compute_peer_identity_hash,
    create_identity_entity,
    create_peer_entity,
)
from entity_core.protocol.entity import Entity

SEED_X = b"\xa0" * 32
SEED_Y = b"\xb0" * 32


def _sha256_form(pubkey_bytes: bytes) -> str:
    """The string that WAS a second spelling of an Ed25519 identity.

    Minted through the private assembly helper on purpose: no public API
    produces this any more (§1.5 *"Implementations MUST NOT construct one"*),
    so a test that needs the input has to reach past the mint surface to get
    it. That it is awkward to obtain is the API doing its job.
    """
    return _peer_id_from_bytes(
        pubkey_bytes, key_type=KEY_TYPE_ED25519, hash_type=HASH_TYPE_SHA256,
    )


# ---------- PEER-CANON-1: content_hash invariance (survives) ----------

def test_peer_canon_1_content_hash_invariant_under_wire_form_choice() -> None:
    """For any keypair K, content_hash(system/peer({pubkey, key_type})) is
    invariant — `peer_id` is not in the hashable basis (§2.1)."""
    kp = Keypair.from_seed(SEED_X)
    pubkey = kp.public_key_bytes()

    h_via_create = create_identity_entity(kp).compute_hash()
    h_via_func = compute_peer_identity_hash(public_key=pubkey)
    h_via_peer_entity = create_peer_entity(pubkey).compute_hash()
    h_via_canonical_pid = compute_peer_identity_hash(peer_id=kp.peer_id)

    assert h_via_create == h_via_func == h_via_peer_entity == h_via_canonical_pid

    # The hashable basis is (public_key, key_type) only — handing the hasher a
    # SHA-256-form string alongside the same pubkey must not change the hash.
    # This stays green under `.21` because the identity entity never carried
    # the form: that is why §2.1 took `peer_id` out of the basis.
    h_via_sha_pid_input = compute_peer_identity_hash(
        peer_id=_sha256_form(pubkey), public_key=pubkey,
    )
    assert h_via_sha_pid_input == h_via_create


# ---------- PEER-CANON-2: INVERTED — the form is refused, not mapped ----------

def test_peer_canon_2_sha256_form_of_an_ed25519_key_is_not_a_peer_id() -> None:
    """§1.5 (0.8.3.21) — the string decodes, and it is still not a peer-id.

    ⚠ *Decodes* and *is a peer-id* are different questions, and §7.4 says so
    in terms: `decode_peer_id` *"does NOT check the form"*. So the refusal
    cannot be a decode failure — a peer that only catches decode errors admits
    this input, which is exactly what this seat did.
    """
    kp = Keypair.from_seed(SEED_X)
    sha_pid = _sha256_form(kp.public_key_bytes())

    from entity_core.crypto.identity import decode_peer_id

    key_type, hash_type, digest = decode_peer_id(sha_pid)
    assert (key_type, hash_type) == (KEY_TYPE_ED25519, HASH_TYPE_SHA256)
    assert len(digest) == 32  # a perfectly well-formed triple

    assert not is_canonical_peer_id(sha_pid)
    assert is_canonical_peer_id(kp.peer_id)
    assert canonical_hash_type(KEY_TYPE_ED25519) == HASH_TYPE_IDENTITY


def test_peer_canon_2_hash_type_gate_refuses_the_second_spelling() -> None:
    """§4.7 step 7 — the refusal is `unsupported_key_type`, by one rule.

    `0.8.3.16` wrote this gate with an Ed448-identity special case and left the
    symmetric Ed25519/SHA-256 input accepted. The generalized rule refuses
    both, and the Ed448 arm is now a consequence rather than a named case.
    """
    # The input this seat accepted.
    with pytest.raises(UnsupportedKeyTypeError):
        validate_supported_hash_type(HASH_TYPE_SHA256, KEY_TYPE_ED25519)

    # The canonical pair still passes.
    validate_supported_hash_type(HASH_TYPE_IDENTITY, KEY_TYPE_ED25519)

    # The 0.8.3.16 case keeps its behaviour under the general rule.
    from entity_core.crypto.identity import KEY_TYPE_ED448

    with pytest.raises(UnsupportedKeyTypeError):
        validate_supported_hash_type(HASH_TYPE_IDENTITY, KEY_TYPE_ED448)
    validate_supported_hash_type(HASH_TYPE_SHA256, KEY_TYPE_ED448)

    # An unallocated key_type has no canonical form, so no hash_type makes it
    # a peer-id — same code, because it is the same fact.
    with pytest.raises(UnsupportedKeyTypeError):
        validate_supported_hash_type(HASH_TYPE_IDENTITY, 0x7A)


def test_peer_canon_2_no_canonicalizer_remains_to_call() -> None:
    """The deleted surface is asserted absent, not merely unused.

    `canonicalize_peer_id` returning ``None`` for an unresolvable input is
    what forced a third state on every caller — and a third state is where the
    `exclude` fail-open lived. An import that still resolves is an invitation
    to re-add the caller, so the absence is a test.
    """
    import entity_core.crypto.identity as identity_mod

    assert not hasattr(identity_mod, "canonicalize_peer_id")

    with pytest.raises(ImportError):
        from entity_core.capability.peer_canon import (  # noqa: F401
            canonicalize_cap_pattern_peer_refs,
        )


# ---------- PEER-MUT-1: canonical-only mint (survives) ----------

def test_peer_mut_1_keypair_generate_yields_only_canonical_form() -> None:
    """§4 MUST + §8 norm 1: construction mints canonical form only."""
    kp = Keypair.generate()
    kt, ht, _digest = _decode(kp.peer_id)
    assert kt == KEY_TYPE_ED25519
    assert ht == HASH_TYPE_IDENTITY
    assert is_canonical_peer_id(kp.peer_id)

    with pytest.raises(TypeError):
        Keypair.generate(hash_type=HASH_TYPE_SHA256)  # type: ignore[call-arg]


# ---------- PEER-MUT-2: T1 floor — no cross-form auto-correlation ----------

def test_peer_mut_2_distinct_pubkeys_under_arbitrary_forms_stay_distinct() -> None:
    """§8 norm 5: arrivals under unrelated forms MUST NOT be auto-correlated."""
    kp_x = Keypair.from_seed(SEED_X)
    kp_y = Keypair.from_seed(SEED_Y)
    assert kp_x.public_key_bytes() != kp_y.public_key_bytes()

    h_x = create_identity_entity(kp_x).compute_hash()
    h_y = create_identity_entity(kp_y).compute_hash()
    assert h_x != h_y

    sha_x = _sha256_form(kp_x.public_key_bytes())
    sha_y = _sha256_form(kp_y.public_key_bytes())
    assert kp_x.peer_id != kp_y.peer_id
    assert sha_x != sha_y
    assert kp_x.peer_id != sha_y
    assert kp_y.peer_id != sha_x

    # And a SHA-256-form string is no longer resolvable to its key at all —
    # which under `.21` is the whole reason the form is not an address: the
    # correlation this test forbids is now structurally unavailable.
    assert derive_peer_from_peer_id(sha_x) is None


# ---------- COMPOSITION-1: v7.64-shape + v7.65-shape interleaving ----------

def test_composition_1_v7_64_shape_and_v7_65_shape_entities_coexist() -> None:
    """§2.4: pre-v7.65 entities (peer_id in data) and v7.65 entities coexist
    via distinct content_hashes — both verifiable, no hard fork."""
    kp = Keypair.from_seed(SEED_X)

    v7_64_shape = Entity(
        type="system/peer",
        data={
            "peer_id": kp.peer_id,
            "public_key": kp.public_key_bytes(),
            "key_type": "ed25519",
        },
    )
    v7_65_shape = create_identity_entity(kp)

    assert v7_64_shape.compute_hash() != v7_65_shape.compute_hash()
    assert v7_64_shape.to_dict()["data"]["public_key"] == kp.public_key_bytes()
    assert v7_65_shape.to_dict()["data"]["public_key"] == kp.public_key_bytes()

    # Pubkey extraction from either shape yields the same canonical peer_id —
    # the helper derives from `data.public_key`, so it mints rather than
    # echoing, and `.21` makes that the only possible answer.
    assert peer_id_from_identity_entity(v7_64_shape.to_dict()) == kp.peer_id
    assert peer_id_from_identity_entity(v7_65_shape.to_dict()) == kp.peer_id


# ---------- PEER-PATTERN-1 / -2: INVERTED — no pattern is canonicalized ----------

def test_peer_pattern_1_a_canonical_peer_ref_in_a_path_is_accepted() -> None:
    """§5.4 — the canonical form is what a path's first segment must carry."""
    from entity_core.utils.path import validate_absolute_path

    kp = Keypair.from_seed(SEED_X)
    assert validate_absolute_path(f"/{kp.peer_id}/system/files") is None


def test_peer_pattern_2_lazy_canonicalization_is_gone_the_path_is_refused() -> None:
    """§5.4 / §1.5 (0.8.3.21) — *"a segment that decodes as a peer-id in a
    form §1.5 does not admit names no peer."*

    This replaces `PEER-PATTERN-2`, which asserted the opposite: that such a
    path was stored as ``pending-canonicalization`` and rewritten on first
    contact. There is no pending state and no rewrite — the path is refused,
    `400 invalid_path`.
    """
    from entity_core.utils.path import validate_absolute_path

    kp = Keypair.from_seed(SEED_X)
    sha_pid = _sha256_form(kp.public_key_bytes())

    err = validate_absolute_path(f"/{sha_pid}/system/files")
    assert err is not None
    assert "non-canonical peer_id segment" in err

    # ⚠ The segment passes §5.4's SHAPE check — ≥46 chars, Base58 alphabet —
    # so the shape gate cannot be what refuses it. A peer that implements only
    # `is_peer_id` admits this path.
    from entity_core.utils.identity import is_peer_id

    assert is_peer_id(sha_pid)


# ---------- Helpers ----------

def _decode(pid: str) -> tuple[int, int, bytes]:
    from entity_core.crypto.identity import decode_peer_id
    return decode_peer_id(pid)


# ---------- The narrowing the COHORT GATE caught (SA-PY-69) ----------

class TestTheScopeOfTheSection54PathArm:
    """⛔ `is_canonical_peer_id` is false for TWO inputs, and §5.4 is about one.

    The §5.4 pseudocode guard reads *"decodes and not `is_canonical_peer_id`"*.
    Taken literally — and `decode_peer_id` is deliberately form-agnostic, so it
    accepts any ≥2-byte Base58 string — that refuses **every** first path
    segment that is not a canonical peer-id of an **allocated** algorithm.

    **The cohort's own check set addresses foreign namespaces with SYNTHETIC
    peer-ids**, and `validate-complete.sh python` measured the cost of the wide
    reading: 8 failures, including
    `universal_address_space.foreign_namespace_publish_lands_at_absolute_path`
    (*"universal address space not addressable"*),
    `serving_mode.multi_peer_publish_via_tree_put`, and a **code regression**
    on `authz.dispatch_inbound_foreign_namespace_refused`, which wants
    `invalid_request` at canonicalization and got `invalid_path` from this arm
    firing first.

    §1.4's universal address space *depends* on the shape check: a peer-id slot
    this peer has never met is addressable by shape alone, because nothing
    local can decide whether a stranger's identifier is real. Routed as
    `SA-PY-69`.

    ⚠ These rows are the regression guard. The wide reading is the natural
    transcription of the pseudocode and passed the entire local suite.
    """

    #: The oracle's own synthetic foreign peer-id, verbatim from
    #: `validate-complete.sh`'s universal-address-space family. 46 Base58
    #: characters, hand-made (note the run of `o`s), and no algorithm's key.
    ORACLE_SYNTHETIC = "1HtVqLgPqkScVxjVN8VFGFiH7T2P3aSDwJxQ8DGEoooo2z"

    def test_the_oracle_synthetic_peer_id_is_not_canonical(self):
        """Precondition: it really does fail `is_canonical_peer_id`.

        Without this the rows below could pass because the string happens to
        be canonical, which would make them measure nothing.
        """
        from entity_core.utils.identity import is_peer_id

        assert is_peer_id(self.ORACLE_SYNTHETIC), (
            "precondition: it satisfies §5.4's SHAPE check"
        )
        assert not is_canonical_peer_id(self.ORACLE_SYNTHETIC), (
            "precondition: it is not a canonical peer-id — so a wide reading "
            "of §5.4's arm refuses it"
        )

    def test_a_synthetic_foreign_peer_id_path_is_accepted(self):
        """⭐ The universal address space stays addressable (§1.4)."""
        from entity_core.utils.path import validate_absolute_path

        assert validate_absolute_path(
            f"/{self.ORACLE_SYNTHETIC}/system/validate/uas/probe-1"
        ) is None, (
            "a synthetic foreign peer-id was refused as a path segment. §1.4's "
            "universal address space requires the slot be addressable, and no "
            "local fact can decide whether a stranger's identifier is real — "
            "this is the 8-failure regression the cohort gate caught"
        )

    def test_an_unallocated_key_type_is_left_to_the_shape_check(self):
        """The general form of the row above, stated on the key_type axis."""
        from entity_core.crypto.identity import canonical_hash_type
        from entity_core.utils.path import validate_absolute_path

        key_type, _hash_type, _digest = _decode(self.ORACLE_SYNTHETIC)
        assert canonical_hash_type(key_type) is None, (
            f"key_type {key_type:#x} is allocated, so this fixture no longer "
            "exercises the unallocated arm — pick another synthetic string"
        )
        assert validate_absolute_path(f"/{self.ORACLE_SYNTHETIC}/x") is None

    def test_an_allocated_key_type_in_the_wrong_form_is_still_refused(self):
        """And the security property `.21` exists for is untouched.

        This is §1.5's own example — the SHA-256 form of an Ed25519 key — and
        it must still be refused in a path, exactly as in a `peer_id` field.
        A narrowing that lost this would have traded a conformance failure for
        the defect `.21` was written to close.
        """
        from entity_core.utils.path import validate_absolute_path

        kp = Keypair.from_seed(SEED_X)
        sha_pid = _sha256_form(kp.public_key_bytes())
        err = validate_absolute_path(f"/{sha_pid}/system/files")
        assert err is not None and "non-canonical peer_id segment" in err, (
            "the SHA-256 form of an Ed25519 key must still be refused as a "
            f"path segment; got {err!r}"
        )

    def test_the_0xfe_identity_form_is_still_refused_too(self):
        """Allocated-but-wrong-form on a non-Ed25519 key_type."""
        from entity_core.crypto.identity import (
            HASH_TYPE_IDENTITY,
            KEY_TYPE_TEST_SYNTHETIC,
            _peer_id_from_bytes,
        )
        from entity_core.utils.path import validate_absolute_path

        noncanon = _peer_id_from_bytes(
            b"\xaa" * 64,
            key_type=KEY_TYPE_TEST_SYNTHETIC,
            hash_type=HASH_TYPE_IDENTITY,
        )
        err = validate_absolute_path(f"/{noncanon}/x")
        assert err is not None and "non-canonical peer_id segment" in err
