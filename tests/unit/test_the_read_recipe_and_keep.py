"""Core §3.5's read recipe and §6.2's `keep` — post-`0.8.3.30` C.

**Replaces `test_s10_verify_before_bind.py`, which pinned a model that is
gone.** Every row there asserted some part of the signature-slot stack —
verify-then-bind, *a verified binding is never displaced*, the reclaim of an
unverified incumbent, a write rule answering `400 signature_path_conflict`, a
held pointer — and C §6 retires that whole set in terms: *"Retired: every row
asserting `400 signature_path_conflict`, a held pointer, or that a carried
signature is bound by the operation that carries it."*

⛔ **The reason the rows go rather than get tightened is the history they
record.** Each rule in the stack answered a real finding and each assumed the
rule before it; F173 is what the stack produced. Three successive drafts of
*fix what a pointer may hold* each closed one free field and the next review
found another, because the predicate was defending a permanence rule that
should not exist. With nothing compared at a pointer, **F173 has no effect left
to mitigate**: a relabel of B's own bytes at B's pointer simply *is* B's
signature over H.

So what is asserted here is the pair that replaces it:

* **the fields locate, the math judges** — at a pointer the path is the
  locator and no field is compared, its `type` included; in `included` the
  fields are the locator and nothing else carried is a candidate;
* **`keep`** — the one way a party other than the peer stores a signature:
  verify first, in a stated order, and only then look at the peer's own state.
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.crypto.strict import ED25519_L
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.protocol.signature_binding import (
    keep_signature,
    pointer_candidate,
    signed_by,
)
from entity_core.storage.content_store import ContentStore
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.retention import Effect, Retentions
from entity_core.utils.path import invariant_signature_path


class _Peer:
    """A tree, a store, retentions and an `is_held` — the inputs `keep` takes.

    Deliberately not a `Peer`: these are unit rows about one rule, and the
    integration half (a `tree:put` at a pointer under a capability, carrying
    persisting nothing over a real socket) lives where a socket does.
    """

    def __init__(self, local_peer_id: str) -> None:
        self.store = ContentStore()
        self.tree = EntityTree(local_peer_id)
        self.retentions = Retentions()

    def is_held(self, content_hash: bytes) -> bool:
        if self.tree.paths_for_hash(bytes(content_hash)):
            return True
        return self.retentions.is_retained(bytes(content_hash))

    def identity_for(self, h: bytes):
        stored = self.store.get(bytes(h))
        return stored.to_dict() if stored is not None else None


@pytest.fixture
def signer():
    """A key, its identity entity, and a target entity the peer holds."""
    keypair = Keypair.from_seed(b"g" * 32)
    identity = create_identity_entity(keypair)
    peer = _Peer(keypair.peer_id)
    peer.store.put(identity)

    target = Entity(type="system/type/test", data={"name": "the signed thing"})
    peer.store.put(target)
    peer.tree.set("app/thing", target.compute_hash())
    return keypair, identity, target, peer


def _signature(keypair, identity, target_hash):
    return create_signature_entity(
        keypair, target_hash=target_hash, signer_identity_hash=identity.compute_hash(),
    )


def _relabel(entity: Entity, **overrides) -> Entity:
    """The same signature BYTES under rewritten unsigned fields.

    This is F173's input, and the properties it must carry are asserted by
    `test_a_relabel_carries_the_genuine_bytes` before any row uses it: an
    adversarial input carries every property but the one under test, and a
    relabel whose bytes were also altered proves nothing.
    """
    return Entity(
        type="system/signature", data={**(entity.data or {}), **overrides},
    )


def _junk(identity, target_hash) -> Entity:
    """A signature entity NAMING the genuine signer, with garbage bytes.

    Naming a signer needs no key, and the pointer is derived from the name —
    which is why *"what sits at a pointer"* was never a trustworthy question.
    """
    return Entity(
        type="system/signature",
        data={
            "target": target_hash,
            "signer": identity.compute_hash(),
            "signature": b"\x00" * 64,
        },
    )


# ---------------------------------------------------------------------------
# The read recipe: the fields locate, the math judges
# ---------------------------------------------------------------------------


def test_a_relabel_carries_the_genuine_bytes(signer) -> None:
    """The precondition for every F173 row below."""
    keypair, identity, target, _peer = signer
    genuine = _signature(keypair, identity, target.compute_hash())
    relabelled = _relabel(genuine, signer=b"\x00" + b"\xff" * 32)

    assert relabelled.data["signature"] == genuine.data["signature"]
    assert relabelled.data["signer"] != genuine.data["signer"]
    assert relabelled.compute_hash() != genuine.compute_hash()


def test_a_relabel_at_the_pointer_is_the_signers_signature(signer) -> None:
    """⛔ **F173, and it is now a non-event.**

    B's genuine signature over T, with its unsigned `signer` rewritten by a
    passer-by, sitting at B's pointer for T. The old recipe compared the field
    and answered *"B did not sign T"* — a remote denial anyone could mount, and
    under *never displaced* a permanent one.

    The bytes cover H and nothing else, so **a comparison against a field a
    third party controls can only refuse a genuine signature and can never
    admit a false one.** The math already refuses the false ones.
    """
    keypair, identity, target, peer = signer
    target_hash = target.compute_hash()
    relabelled = _relabel(
        _signature(keypair, identity, target_hash),
        signer=b"\x00" + b"\xff" * 32,
        target=b"\x00" + b"\xee" * 32,
    )
    peer.store.put(relabelled)
    peer.tree.set(
        invariant_signature_path(keypair.peer_id, target_hash),
        relabelled.compute_hash(),
    )

    assert signed_by(
        target_hash,
        identity.compute_hash(),
        peer.identity_for,
        entity_tree=peer.tree,
        content_store=peer.store,
    )


def test_not_even_the_type_is_compared_at_a_pointer(signer) -> None:
    """*"At a pointer no field of the entity is compared, **its `type`
    included**"* (C DRAFT 7, item 2).

    The path names B and H; an entity there whose `type` was rewritten still
    verifies or does not. ⚠ **An entity with no `signature` bytes at all is
    *not B's signature found there*** — which is the same outcome as an empty
    path, and is not a finding that B did not sign.
    """
    keypair, identity, target, peer = signer
    target_hash = target.compute_hash()
    genuine = _signature(keypair, identity, target_hash)
    mistyped = Entity(type="system/type/test", data=dict(genuine.data or {}))
    peer.store.put(mistyped)
    path = invariant_signature_path(keypair.peer_id, target_hash)
    peer.tree.set(path, mistyped.compute_hash())

    assert pointer_candidate(target_hash, keypair.peer_id, peer.tree, peer.store)
    assert signed_by(
        target_hash, identity.compute_hash(), peer.identity_for,
        entity_tree=peer.tree, content_store=peer.store,
    )

    no_bytes = Entity(
        type="system/signature",
        data={"target": target_hash, "signer": identity.compute_hash()},
    )
    peer.store.put(no_bytes)
    peer.tree.set(path, no_bytes.compute_hash())
    assert not signed_by(
        target_hash, identity.compute_hash(), peer.identity_for,
        entity_tree=peer.tree, content_store=peer.store,
    )


def test_junk_at_the_pointer_suppresses_nothing(signer) -> None:
    """*"Not found is not unsigned."* Junk at B's pointer, genuine carried.

    ⭐ **This is the row the whole permanence rule existed for, and it passes
    with no permanence at all.** Under first-writer-wins, junk planted at the
    signer's pointer suppressed the genuine signature arriving afterwards. The
    answer is not a write rule: it is that a reader which finds junk treats it
    as *not found here* and looks further.
    """
    keypair, identity, target, peer = signer
    target_hash = target.compute_hash()
    junk = _junk(identity, target_hash)
    peer.store.put(junk)
    peer.tree.set(
        invariant_signature_path(keypair.peer_id, target_hash), junk.compute_hash(),
    )
    genuine = _signature(keypair, identity, target_hash)

    assert signed_by(
        target_hash, identity.compute_hash(), peer.identity_for,
        included={genuine.compute_hash(): genuine.to_dict()},
        entity_tree=peer.tree, content_store=peer.store,
    )
    # Control: junk alone is not found.
    assert not signed_by(
        target_hash, identity.compute_hash(), peer.identity_for,
        entity_tree=peer.tree, content_store=peer.store,
    )


def test_a_carried_relabel_is_not_located(signer) -> None:
    """⚠ **The direction that is NOT symmetric, and C says why.**

    In `included` there is no path, so the fields **are** the locator — and a
    relabel carried there is a signature filed under the wrong name, not one
    the reader must find. A reader that instead verified every carried
    signature against every key it needs would find a relabel a
    field-filtering reader does not, and the two would answer one chain `200`
    and `403`; it would also verify a number of pairs the caller chooses.

    Neither reading admits a false signature. Locating by the fields is the one
    that is bounded, and the holder that has the relabel can carry the honest
    copy.
    """
    keypair, identity, target, peer = signer
    target_hash = target.compute_hash()
    relabelled = _relabel(
        _signature(keypair, identity, target_hash), signer=b"\x00" + b"\xff" * 32,
    )

    assert not signed_by(
        target_hash, identity.compute_hash(), peer.identity_for,
        included={relabelled.compute_hash(): relabelled.to_dict()},
    )
    # Control: the same signature with its fields intact is located.
    genuine = _signature(keypair, identity, target_hash)
    assert signed_by(
        target_hash, identity.compute_hash(), peer.identity_for,
        included={genuine.compute_hash(): genuine.to_dict()},
    )


def test_a_decoy_carried_first_does_not_deny_the_genuine_signature(signer) -> None:
    """F159, and at this seat it is deterministic rather than a coin.

    `included` preserves the wire map's order (ECF §1.3 key order), so an
    attacker who grinds a decoy whose `content_hash` sorts below the real
    signature's wins **every** time — where a randomized map order makes the
    same defect intermittent. A locator that returns one candidate cannot be
    used correctly.
    """
    keypair, identity, target, peer = signer
    target_hash = target.compute_hash()
    genuine = _signature(keypair, identity, target_hash)
    decoy = _junk(identity, target_hash)

    carried = {
        decoy.compute_hash(): decoy.to_dict(),
        genuine.compute_hash(): genuine.to_dict(),
    }
    assert signed_by(
        target_hash, identity.compute_hash(), peer.identity_for, included=carried,
    )


def test_the_key_is_the_expected_signers_and_not_one_the_entity_names(signer) -> None:
    """C item 2a: *"The key is the expected signer's."*

    A signature by a **different** key, with `signer` rewritten to name the
    expected identity, is located in `included` by that field and then fails:
    the verifier is the expected identity's key, never one the entity names or
    carries.
    """
    _keypair, identity, target, peer = signer
    target_hash = target.compute_hash()
    stranger = Keypair.from_seed(b"s" * 32)
    stranger_identity = create_identity_entity(stranger)
    peer.store.put(stranger_identity)
    forged = _relabel(
        _signature(stranger, stranger_identity, target_hash),
        signer=identity.compute_hash(),
    )

    assert not signed_by(
        target_hash, identity.compute_hash(), peer.identity_for,
        included={forged.compute_hash(): forged.to_dict()},
    )
    # ⚠ **And it is not located as the STRANGER'S either**, which is the
    # bounded half of the same rule: `included` locates by the fields, and the
    # relabel's `signer` names the expected identity, not the stranger. Both
    # answers are *not found*; neither is a claim about who signed what. The
    # honest copy, with its fields intact, is located under its own signer.
    honest = _signature(stranger, stranger_identity, target_hash)
    assert signed_by(
        target_hash, stranger_identity.compute_hash(), peer.identity_for,
        included={honest.compute_hash(): honest.to_dict()},
    )


# ---------------------------------------------------------------------------
# `keep` — the one way a party other than the peer stores a signature
# ---------------------------------------------------------------------------


def test_keep_stores_what_verifies(signer) -> None:
    keypair, identity, target, peer = signer
    target_hash = target.compute_hash()
    genuine = _signature(keypair, identity, target_hash)

    outcome = keep_signature(
        genuine, dict(identity.data), peer.tree, peer.store, is_held=peer.is_held,
    )
    assert outcome.ok and outcome.stored
    path = invariant_signature_path(keypair.peer_id, target_hash)
    assert peer.tree.get(path) == genuine.compute_hash()
    # The identity is stored too: a reader at the pointer verifies under the
    # key the pointer names, and for a SHA-256-form key type the identity is
    # the only source of it.
    assert peer.store.has(identity.compute_hash())


@pytest.mark.parametrize("mutation", ["s_plus_l", "wrong_target"])
def test_keep_refuses_a_signature_that_does_not_verify(signer, mutation) -> None:
    """Controls for the row above, and the pointer is unchanged either way."""
    keypair, identity, target, peer = signer
    target_hash = target.compute_hash()
    genuine = _signature(keypair, identity, target_hash)

    if mutation == "s_plus_l":
        raw = genuine.data["signature"]
        s = int.from_bytes(raw[32:], "little") + ED25519_L
        candidate = _relabel(genuine, signature=raw[:32] + s.to_bytes(32, "little"))
    else:
        other = Entity(type="system/type/test", data={"name": "something else"})
        peer.store.put(other)
        peer.tree.set("app/other", other.compute_hash())
        candidate = _signature(keypair, identity, other.compute_hash())
        candidate = _relabel(candidate, target=target_hash)

    outcome = keep_signature(
        candidate, dict(identity.data), peer.tree, peer.store, is_held=peer.is_held,
    )
    assert outcome.code == "signature_unverified"
    assert peer.tree.get(invariant_signature_path(keypair.peer_id, target_hash)) is None


def test_keep_repairs_junk_and_leaves_a_verifying_signature_alone(signer) -> None:
    """Junk at the pointer → `keep` replaces it. A verifier there → unchanged.

    ⚠ **`stored: false` is a SUCCESS**, not a refusal: nothing in this protocol
    reads a difference between two signatures at a pointer that both verify,
    so the operation happened and changed nothing. `outcome.ok` is what
    separates it from a refusal.
    """
    keypair, identity, target, peer = signer
    target_hash = target.compute_hash()
    path = invariant_signature_path(keypair.peer_id, target_hash)

    junk = _junk(identity, target_hash)
    peer.store.put(junk)
    peer.tree.set(path, junk.compute_hash())

    genuine = _signature(keypair, identity, target_hash)
    first = keep_signature(
        genuine, dict(identity.data), peer.tree, peer.store, is_held=peer.is_held,
    )
    assert first.ok and first.stored
    assert peer.tree.get(path) == genuine.compute_hash()

    again = keep_signature(
        genuine, dict(identity.data), peer.tree, peer.store, is_held=peer.is_held,
    )
    assert again.ok and not again.stored
    assert peer.tree.get(path) == genuine.compute_hash()


def test_keep_locates_by_the_fields_so_a_relabel_is_refused(signer) -> None:
    """⚠ **The one place reading the entity's own fields is the RULE.**

    C item 3c: *"The fields locate: the pointer and the key are the ones
    `signer` and `target` name."* A caller asking the peer to store a
    signature is **naming which signature**; a reader asking whether B signed
    H is not. So `keep` of a relabel answers `400 signature_unverified`, while
    the same relabel at a pointer *is* B's signature — and both are right,
    because the two operations ask different questions.
    """
    keypair, identity, target, peer = signer
    target_hash = target.compute_hash()
    relabelled = _relabel(
        _signature(keypair, identity, target_hash), signer=b"\x00" + b"\xff" * 32,
    )
    outcome = keep_signature(
        relabelled, dict(identity.data), peer.tree, peer.store, is_held=peer.is_held,
    )
    assert outcome.code == "signature_unverified"


def test_keep_is_decided_by_the_request_and_never_by_what_the_peer_has_met(
    signer,
) -> None:
    """`identity` is required, and the request must carry it.

    Without it the handler could only look the signer up in what the peer
    happens to hold, so one request would be kept at a peer that had met the
    signer and refused at one that had not. With it, every peer scores the
    same bytes the same way.
    """
    keypair, identity, target, peer = signer
    genuine = _signature(keypair, identity, target.compute_hash())

    assert keep_signature(
        genuine, None, peer.tree, peer.store, is_held=peer.is_held,
    ).code == "invalid_params"
    assert keep_signature(
        genuine, {"public_key": identity.data["public_key"]},
        peer.tree, peer.store, is_held=peer.is_held,
    ).code == "invalid_params"


def test_the_identity_is_judged_as_carried(signer) -> None:
    """⛔ **A third member fails, and the reason is the whole of DRAFT 7's
    item 3c.**

    `identity` is a data map inside `params`, not an entity the request binds,
    so nothing upstream preserves its members. **A handler that decodes it into
    a fixed shape, drops the member it does not model, rebuilds the two-member
    identity and hashes that gets `signer`** — and accepts what a handler
    reading the map refuses. The identity it would then store is not the one
    that arrived.

    So both checks are on the map as received: its `content_hash` *and* its
    member set.
    """
    keypair, identity, target, peer = signer
    genuine = _signature(keypair, identity, target.compute_hash())

    with_extra = {**identity.data, "nickname": "alice"}
    # The trap made concrete: rebuilding the floor shape from this map DOES
    # hash to `signer`, so a decoding handler would admit it.
    rebuilt = Entity(
        type="system/peer",
        data={
            "public_key": with_extra["public_key"],
            "key_type": with_extra["key_type"],
        },
    )
    assert rebuilt.compute_hash() == genuine.data["signer"]

    outcome = keep_signature(
        genuine, with_extra, peer.tree, peer.store, is_held=peer.is_held,
    )
    assert outcome.code == "signature_unverified"

    # And an identity that simply is not the signer's.
    stranger = create_identity_entity(Keypair.from_seed(b"s" * 32))
    assert keep_signature(
        genuine, dict(stranger.data), peer.tree, peer.store, is_held=peer.is_held,
    ).code == "signature_unverified"


def test_an_unverifiable_key_type_answers_its_own_code(signer) -> None:
    """§1.5's `400 unsupported_key_type`, not a verification failure.

    And the ORDER matters: `identity` must be the signer's **first**, so an
    identity that both fails to hash to `signer` and names an unsupported key
    type answers `signature_unverified`.
    """
    keypair, _identity, target, peer = signer
    target_hash = target.compute_hash()
    synthetic = Entity(
        type="system/peer",
        data={"public_key": b"\xaa" * 64, "key_type": "experimental-test"},
    )
    peer.store.put(synthetic)
    candidate = Entity(
        type="system/signature",
        data={
            "target": target_hash,
            "signer": synthetic.compute_hash(),
            "signature": b"\x00" * 64,
        },
    )
    assert keep_signature(
        candidate, dict(synthetic.data), peer.tree, peer.store, is_held=peer.is_held,
    ).code == "unsupported_key_type"

    # Fails the identity check too → the earlier code wins.
    genuine = _signature(keypair, create_identity_entity(keypair), target_hash)
    assert keep_signature(
        genuine, dict(synthetic.data), peer.tree, peer.store, is_held=peer.is_held,
    ).code == "signature_unverified"


# ---------------------------------------------------------------------------
# Held — a binding or a declared retention, never content-store presence
# ---------------------------------------------------------------------------


def test_held_is_a_binding_and_a_delete_unholds_it(signer) -> None:
    """*"T bound at a path, then the binding deleted, then `keep` → `404
    target_not_held` at every peer, collected or not."*

    ⛔ **Content-store presence would have answered `200` here**, and that is
    why it is not *held*: collection is implementation-defined (§6.3), so two
    conformant peers would score one request `200` and `404` depending on when
    their collector last ran.
    """
    keypair, identity, target, peer = signer
    target_hash = target.compute_hash()
    genuine = _signature(keypair, identity, target_hash)

    peer.tree.remove("app/thing")
    assert peer.store.has(target_hash)  # still in the store, and not held
    assert keep_signature(
        genuine, dict(identity.data), peer.tree, peer.store, is_held=peer.is_held,
    ).code == "target_not_held"

    # Control: bound at a second path as well → `200`.
    peer.tree.set("app/thing-again", target_hash)
    assert keep_signature(
        genuine, dict(identity.data), peer.tree, peer.store, is_held=peer.is_held,
    ).ok


def test_keeps_order_puts_every_request_only_check_before_the_state_check(
    signer,
) -> None:
    """*"Only a caller holding a genuine signature over T learns whether the
    peer holds T."*

    A relabel whose rewritten `target` the peer does not hold answers `400
    signature_unverified`, **not** `404`. Checking *held* first is cheaper and
    hands a caller with a junk signature a probe of the peer's tree.
    """
    keypair, identity, target, peer = signer
    relabelled = _relabel(
        _signature(keypair, identity, target.compute_hash()),
        target=b"\x00" + b"\xcd" * 32,
    )
    outcome = keep_signature(
        relabelled, dict(identity.data), peer.tree, peer.store, is_held=peer.is_held,
    )
    assert outcome.code == "signature_unverified"


def test_a_declared_retention_holds_and_two_keepers_both_have_to_end(
    signer,
) -> None:
    """⭐ **Two keepers, one signature** (companion §4).

    A COMPUTE install and a SUBSCRIPTION subscribe can rely on the same
    delegated link; removing the installation must leave the subscription's
    next delivery verifying. So retention is keyed by **effect**, not counted:
    a count cannot tell a re-install from a second keeper, and the first
    release would then unhold a link a live subscription still needs.
    """
    keypair, identity, target, peer = signer
    target_hash = target.compute_hash()
    peer.tree.remove("app/thing")
    assert not peer.is_held(target_hash)

    compute = Effect("compute", "system/compute/install/x")
    subscription = Effect("subscription", "system/subscription/y")
    peer.retentions.retain(target_hash, compute)
    peer.retentions.retain(target_hash, subscription)

    genuine = _signature(keypair, identity, target_hash)
    assert keep_signature(
        genuine, dict(identity.data), peer.tree, peer.store, is_held=peer.is_held,
    ).ok

    peer.retentions.release(compute)
    assert peer.is_held(target_hash), "the subscription still keeps it"
    peer.retentions.release(subscription)
    assert not peer.is_held(target_hash)


def test_a_reinstall_adds_to_its_effect_rather_than_releasing_first(signer) -> None:
    """*"A re-install adds to its path's effect rather than releasing first, so
    a failed write never leaves a bound authority holding nothing."*"""
    _keypair, _identity, target, peer = signer
    target_hash = target.compute_hash()
    effect = Effect("continuation", "system/continuation/z")
    peer.retentions.retain(target_hash, effect)
    peer.retentions.retain(target_hash, effect)
    assert peer.retentions.effects_for(target_hash) == frozenset({effect})
    peer.retentions.release(effect)
    assert not peer.retentions.is_retained(target_hash)
