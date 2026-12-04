"""Canonical peer-ids for fixtures — because a made-up string is not one.

§1.5 admits **one `hash_type` per `key_type`** (0.8.3.21), so a peer-id is no
longer *"≥46 Base58 characters"* — it is a string that decodes to a
`(key_type, hash_type, digest)` triple whose `hash_type` is that `key_type`'s
canonical one. `is_canonical_peer_id` answers that question, and three gates
now ask it: `validate_absolute_path` (§5.4), the `peers` scope readability
check and the dispatch **target** check (§5.2).

⛔ **This module exists because `.21` broke 26 tests at this seat, and not one
of them was testing peer-ids.** They were testing authorization, path
validation, compute and dispatch, using hand-typed placeholders like
``"2KTestComputePeerJdaaaaaaaaaaaaaaaaaaaaaaaaaaa"`` and ``"peer123"``. Those
satisfied the old shape check — length and alphabet — and satisfied nothing
else. `entity-core-go` hit the same wall and migrated placeholders across six
packages; its heads-up (`ROUTING-2026-10-02-d` §2) is what told us to expect it.

⚠ **The failure mode is a DENY, which reads like a bug in the thing under
test.** A fixture peer-id that is not canonical makes
`grant_allows_peer` fail its target predicate, so a test asserting *"this
grant covers this peer"* fails with no mention of peer-ids anywhere. Mint
fixtures here instead of typing them:

    from tests.peer_ids import fixture_peer_id

    PEER = fixture_peer_id("compute-q23-target")

The value is canonical, deterministic across runs (so a recorded hash or a
golden file stays stable), and distinct per label — which matters, because two
fixtures sharing a peer-id turn a *foreign*-namespace test into a local one
and it still passes.
"""

from __future__ import annotations

import hashlib
from functools import cache

from entity_core.crypto.identity import Keypair, is_canonical_peer_id


@cache
def fixture_keypair(label: str) -> Keypair:
    """A deterministic keypair for ``label``.

    The seed is ``SHA-256(label)`` rather than a padded literal: any label
    length works, and two labels cannot collide by accident of padding.
    Cached because Ed25519 key derivation is not free and fixtures ask for the
    same label repeatedly.
    """
    return Keypair.from_seed(hashlib.sha256(label.encode("utf-8")).digest())


def fixture_peer_id(label: str) -> str:
    """The canonical peer-id of ``label``'s keypair.

    Asserts its own output. A minted id is canonical by construction, so the
    check can only fire if the mint path itself regresses — which is precisely
    the regression that would make every gate in this repo permissive while
    leaving the suite green.
    """
    peer_id = fixture_keypair(label).peer_id
    assert is_canonical_peer_id(peer_id), (
        f"fixture mint produced a non-canonical peer-id for {label!r}: "
        f"{peer_id!r} — the mint path regressed, not the fixture"
    )
    return peer_id


def longer_than_46_peer_id() -> str:
    """A canonical peer-id of **48** characters, for §5.4's floor-not-equality.

    §5.4 sets 46 as a *minimum*: *"Future algorithms (larger keys, longer
    hashes) produce longer peer IDs. 46 is the minimum — no supported algorithm
    produces fewer bytes."* A test of that sentence needs a longer id that is
    genuinely valid.

    ⚠ **It can no longer be built by appending a character to a real one.**
    That was the old fixture (`PEER + "a"`), and under §1.5 (0.8.3.21) the
    result decodes to a different `(key_type, hash_type, digest)` triple whose
    `hash_type` is not canonical — so the string is not a peer-id at all, and
    a test using it measures the refusal rather than the length rule.

    ⚠ **And it cannot be an Ed25519 key.** Every canonical Ed25519 peer-id is
    exactly 46 characters: 34 bytes with a leading ``0x01``. So the only way to
    witness §5.4's floor under the current allocations is a **different
    `key_type`** — here the experimental-test cryptosystem (``0xFE``), whose
    §7.4 varint is **two** bytes, making 35 bytes in all and 48 Base58
    characters. It was 47 until the varint defect behind go's `C-15` was
    fixed (`tests/unit/test_peer_id_varint_7_4.py`), which is a second, quiet
    witness to the same bug: this fixture's own length constant was measuring
    the wrong encoding. That the witness must change `key_type` to exist is
    worth knowing — a seat with no non-Ed25519 allocation cannot test this
    rule at all.
    """
    from entity_core.crypto.identity import (
        KEY_TYPE_TEST_SYNTHETIC,
        peer_id_from_public_key_bytes,
    )

    peer_id = peer_id_from_public_key_bytes(
        b"\xaa" * 64, key_type=KEY_TYPE_TEST_SYNTHETIC,
    )
    assert len(peer_id) == 48, f"expected a 48-char id, got {len(peer_id)}"
    assert is_canonical_peer_id(peer_id)
    return peer_id
