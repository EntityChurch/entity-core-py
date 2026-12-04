"""V7 v7.77 §4.5a item 1a — the ``system/peer`` identity entity is pinned to
the ECFv1-SHA-256 floor unconditionally.

The exception this file guards: §1.2 says a peer's persistent state is
*uniformly* its home format, and §4.5a item 1 says the wire/identity surface
is authored under the connection's *active* format. The identity entity obeys
neither. Its data is wholly recoverable from the public peer-id, so every
consumer **derives** its hash rather than fetching it (``[derive-to-meet]``,
``SPECIFICATION-FORMAT.md`` §8.4.6) — pinning makes the derived form and the
authored form one value on every connection in the network, instead of two
that coincide only while the active format happens to be the floor.

Item 4 names the failure mode precisely: *two* derivation functions. So the
structural half of this file matters as much as the value half — there is one
constructor, and it takes no format parameter to disagree about.
"""

from __future__ import annotations

import contextlib

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.protocol.auth import (
    compute_peer_identity_hash,
    create_identity_entity,
    create_peer_entity,
)
from entity_core.protocol.entity import Entity
from entity_core.utils.ecf import (
    ALG_ECFV1_SHA256,
    ALG_ECFV1_SHA384,
    get_default_hash_algorithm,
    set_default_hash_algorithm,
)


@contextlib.contextmanager
def _home_format(code: int):
    """Boot the process under a non-floor home format and restore after."""
    prev = get_default_hash_algorithm()
    set_default_hash_algorithm(code)
    try:
        yield
    finally:
        set_default_hash_algorithm(prev)


def test_identity_entity_is_floor_under_a_sha384_home():
    """A SHA-384-home peer authors its own ``system/peer`` at 0x00."""
    kp = Keypair.generate()
    with _home_format(ALG_ECFV1_SHA384):
        # Guard: the home format really is non-floor in this block, so a
        # passing assertion below cannot be the floor default sneaking through.
        assert get_default_hash_algorithm() == ALG_ECFV1_SHA384
        h = create_identity_entity(kp).compute_hash()
    assert h[0] == ALG_ECFV1_SHA256
    assert len(h) == 33


def test_identity_hash_is_invariant_across_home_formats():
    """One identity, one hash — the whole point of item 1a. The bytes a
    SHA-384 peer authors are the bytes a SHA-256 peer derives."""
    kp = Keypair.generate()
    with _home_format(ALG_ECFV1_SHA384):
        under_384 = create_identity_entity(kp).compute_hash()
    with _home_format(ALG_ECFV1_SHA256):
        under_256 = create_identity_entity(kp).compute_hash()
    assert under_384 == under_256


def test_peer_entity_from_pubkey_is_floor_pinned():
    """The remote-peer constructor (pubkey in hand, no Keypair) is pinned too —
    this is the reconstruct-a-grantee path in the connect handler."""
    kp = Keypair.generate()
    with _home_format(ALG_ECFV1_SHA384):
        ent = create_peer_entity(kp.public_key_bytes(), kp.key_type)
        assert ent.compute_hash()[0] == ALG_ECFV1_SHA256
    # …and it agrees with the keypair-side constructor, byte for byte.
    assert ent.compute_hash() == create_identity_entity(kp).compute_hash()


def test_derive_to_meet_and_author_are_one_function():
    """§4.5a item 4: *an implementation that derives an identity hash for a
    path segment and compares an authored identity hash is using one function,
    and that is the conformant shape — two functions is the defect.*"""
    kp = Keypair.generate()
    authored = create_identity_entity(kp).compute_hash()
    derived_from_pubkey = compute_peer_identity_hash(
        public_key=kp.public_key_bytes(), key_type=kp.key_type,
    )
    derived_from_peer_id = compute_peer_identity_hash(
        peer_id=kp.peer_id, key_type=kp.key_type,
    )
    assert authored == derived_from_pubkey == derived_from_peer_id
    with _home_format(ALG_ECFV1_SHA384):
        assert compute_peer_identity_hash(peer_id=kp.peer_id) == authored


def test_identity_constructor_takes_no_format_parameter():
    """The parameter was **deleted**, not defaulted. Defaulting it would leave
    every old call site a silent no-op; deleting it made each one a hard
    failure that had to be read and re-decided. This test keeps it deleted —
    a well-meant ``algorithm=`` kwarg re-added here would reopen the two-value
    split without failing anything else."""
    kp = Keypair.generate()
    with pytest.raises(TypeError):
        create_identity_entity(kp, algorithm=ALG_ECFV1_SHA384)  # type: ignore[call-arg]


# ---------------------------------------------------------------------------
# The path this file did NOT guard, and it was the SHA-384 gate's red
# ---------------------------------------------------------------------------


def test_every_construction_path_for_a_system_peer_is_pinned():
    """⛔ **`create_peer_entity` was pinned and every other path was not.**

    This file guarded *the constructor* and read item 4's warning — *two
    derivation functions* — as being about a second **function**. It was
    also about a second **route**: `Entity(type="system/peer", …)` and
    `Entity.from_dict({"type": "system/peer", …})` leave `hash_algorithm`
    unset, which resolves to the **process-global default**, and on a
    SHA-384 home that is a 49-byte hash for an entity the spec pins at 33.

    Those routes are not exotic. They are how an identity arrives from an
    envelope's `included` and gets **keyed in the index a carried peer
    revocation is looked up in**, and how a withdrawal's `{signer}` path
    segment is computed. The measured symptoms were exactly those two: three
    carried peer revocations not enforced, and four withdrawal records naming
    a different hash for the constituent.

    go called it without reading our tree (`-08-g` §4: *"check whether any
    `system/peer` you author or look up is hashed under your home
    format"*), and arch withdrew revision 8's local-format rule as its own
    error because landed §4.5a 1a already decided it. **The rule was never
    the problem; this code path was.**

    The pin now lives in `Entity.__post_init__`, so a route added later is
    pinned without anyone remembering to pin it.
    """
    kp = Keypair.generate()
    pinned = create_identity_entity(kp).compute_hash()
    peer_dict = create_peer_entity(
        kp.public_key_bytes(), kp.key_type,
    ).to_dict(include_hash=False)

    with _home_format(ALG_ECFV1_SHA384):
        assert get_default_hash_algorithm() == ALG_ECFV1_SHA384

        direct = Entity(type="system/peer", data=dict(peer_dict["data"]))
        from_dict = Entity.from_dict(peer_dict)

        for label, entity in (("Entity(...)", direct), ("from_dict", from_dict)):
            h = entity.compute_hash()
            assert h[0] == ALG_ECFV1_SHA256, (
                f"{label} authored a `system/peer` under the home format; "
                "§4.5a item 1a pins it to 0x00 unconditionally"
            )
            assert len(h) == 33, f"{label}: {len(h)} bytes"
            assert h == pinned, (
                f"{label} and the constructor disagree about one identity's "
                "hash — which is item 4's 'two derivation functions' exactly"
            )


def test_a_carried_content_hash_is_still_trusted_verbatim():
    """§1.8 wins over the pin, and that is not a conflict.

    *"On receipt, validate the hash … and then **trust it: MUST NOT
    recompute**."* The pin decides what **we author**; a received entity's
    hash is whatever the framing layer validated, and a peer that
    re-derived it under its own rule would break byte fidelity against
    every sibling. So `from_wire_dict` must be untouched by the pin — and
    this row is here because a pin written in `compute_hash` instead of the
    constructor would have broken it silently.
    """
    kp = Keypair.generate()
    wire = create_peer_entity(kp.public_key_bytes(), kp.key_type).to_dict()
    # A hash the entity's bytes do not produce: if it is recomputed, this
    # fails. Validation is the framing layer's job, not this constructor's.
    claimed = bytes([ALG_ECFV1_SHA384]) + bytes(range(48))
    wire["content_hash"] = claimed

    with _home_format(ALG_ECFV1_SHA384):
        entity, carried = Entity.from_wire_dict(wire)
    assert carried == claimed
    assert entity.compute_hash() == claimed
