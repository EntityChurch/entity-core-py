"""S-10 — a signature is bound only after it verifies.

> *"A signature is bound at its invariant pointer only after it verifies. A
> slot holding a signature that does not verify is reclaimed by one that does;
> a verified binding is never displaced."*

K-28, and `security.signature_junk_does_not_suppress_genuine`, which go
measured red here: *"junk bound, genuine bound, then junk displaced the
verified one (`200`)"*.

.. rubric:: The attack in four lines

1. A `system/peer` is public, so `/{signer}/system/signature/{target}` is
   **constructible by anyone** who knows a target hash.
2. Envelope ingest bound first-writer-wins and verified nothing.
3. An attacker plants junk in the genuine signer's slot.
4. The genuine signature arrives, the slot is occupied, and ingest logged
   `signature_path_conflict` and **kept the junk**.

Once statements count only when signed (S-10's other half), step 4 applied to
a signed **revocation** revives what it revoked. That is why this sits beside
S-7 and not under storage hygiene.

.. rubric:: Why first-seen and last-seen are both wrong

The conflict arm needs a decision procedure, and arrival order cannot be it:
first-writer is the defect, last-writer hands the slot to whoever speaks
last. *Verified beats unverified* makes the slot a function of the signatures
themselves — the same property S-10's equivocation rule buys for `seq` by
ordering an equal `seq` on the lower content hash rather than on first-seen,
*"which would leave consumers that saw them in different orders
disagreeing"*.
"""

from __future__ import annotations

import inspect

from entity_core.crypto.identity import Keypair
from entity_core.protocol.auth import (
    create_identity_entity,
    create_signature_entity,
)
from entity_core.protocol.entity import Entity
from entity_core.protocol.signature_binding import (
    bind_verified_signature,
    signature_entity_verifies,
)
from entity_core.storage.content_store import ContentStore
from entity_core.storage.entity_tree import EntityTree
from entity_core.utils.path import invariant_signature_path

TARGET = bytes([0x00]) + b"\xab" * 32


def _setup():
    genuine = Keypair.from_seed(b"g" * 32)
    identity = create_identity_entity(genuine)
    store = ContentStore()
    tree = EntityTree(genuine.peer_id)
    store.put(identity)

    def identity_for(h: bytes):
        stored = store.get(h)
        return stored.to_dict() if stored is not None else None

    return genuine, identity, store, tree, identity_for


def _genuine_signature(keypair, identity):
    return create_signature_entity(
        keypair, target_hash=TARGET, signer_identity_hash=identity.compute_hash(),
    )


def _junk_signature(identity):
    """A signature entity claiming the genuine signer, with garbage bytes.

    The `signer` is the real identity's hash — that is the point. An attacker
    does not need the key to *name* it, and the path is derived from the name.
    """
    return Entity(
        type="system/signature",
        data={
            "target": TARGET,
            "signer": identity.compute_hash(),
            "signature": b"\x00" * 64,
            "algorithm": "ed25519",
        },
    )


def test_a_junk_signature_is_never_bound():
    genuine, identity, store, tree, identity_for = _setup()
    junk = _junk_signature(identity)
    store.put(junk)

    outcome = bind_verified_signature(
        junk, genuine.peer_id, TARGET, tree, store, identity_for,
    )
    assert not outcome.bound
    assert "does not verify" in outcome.reason
    assert tree.get(invariant_signature_path(genuine.peer_id, TARGET)) is None


def test_junk_delivered_first_does_not_suppress_the_genuine_signature():
    """⛔ The row, in its measured order: junk first, genuine second.

    The order is the whole test. Verifying only **on conflict** would bind the
    junk into an empty slot and pass a test that delivers the genuine one
    first — and the attacker chooses when to send.
    """
    genuine, identity, store, tree, identity_for = _setup()
    junk = _junk_signature(identity)
    store.put(junk)
    real = _genuine_signature(genuine, identity)
    store.put(real)

    bind_verified_signature(junk, genuine.peer_id, TARGET, tree, store, identity_for)
    outcome = bind_verified_signature(
        real, genuine.peer_id, TARGET, tree, store, identity_for,
    )
    assert outcome.bound, outcome.reason
    bound = tree.get(invariant_signature_path(genuine.peer_id, TARGET))
    assert bound == real.compute_hash()


def test_a_verified_binding_is_never_displaced():
    """The other half of the pair. Genuine first, then a different signature
    by the same signer over the same target — which is only producible by the
    key itself, and even then does not get the slot."""
    genuine, identity, store, tree, identity_for = _setup()
    real = _genuine_signature(genuine, identity)
    store.put(real)
    bind_verified_signature(real, genuine.peer_id, TARGET, tree, store, identity_for)

    junk = _junk_signature(identity)
    store.put(junk)
    outcome = bind_verified_signature(
        junk, genuine.peer_id, TARGET, tree, store, identity_for,
    )
    assert not outcome.bound
    assert tree.get(invariant_signature_path(genuine.peer_id, TARGET)) == real.compute_hash()


def test_an_unverified_incumbent_is_reclaimed_even_when_it_cannot_be_read():
    """A slot bound to a hash the content store does not hold.

    The conflict arm re-verifies the incumbent, and an incumbent it cannot
    resolve has not verified — so the slot is reclaimable. Failing closed here
    instead would let an attacker **permanently** squat a slot by binding a
    hash nobody can produce.
    """
    genuine, identity, store, tree, identity_for = _setup()
    tree.set_reclaiming_reserved(
        invariant_signature_path(genuine.peer_id, TARGET),
        bytes([0x00]) + b"\xff" * 32,
    )
    real = _genuine_signature(genuine, identity)
    store.put(real)
    outcome = bind_verified_signature(
        real, genuine.peer_id, TARGET, tree, store, identity_for,
    )
    assert outcome.bound, outcome.reason
    assert "reclaimed" in outcome.reason


def test_a_verified_signature_at_another_peers_slot_does_not_protect_it():
    """⭐ **go's P-3: verifying is not occupying.**

    > *"Your occupant judgment uses the occupant's own signer (good), but
    > never checks that signer derives the slot's peer_id. Worth one line."*

    The incumbent here is a **stranger's valid** signature over the same
    target, bound at the genuine signer's slot — which nothing can produce
    through `bind_verified_signature` (it derives the slot) but which a
    restored tree, a migration or a future handler can leave behind, and
    which this seat's own `tree:put` answered `200` for until `odr3`.

    Before the line: the conflict arm asked *"does the incumbent verify?"*,
    the answer was yes, and *"a verified binding is never displaced"*
    protected it — **locking the genuine signer out of its own slot
    permanently**, which is the F173-shaped consequence keystone drove on
    go★'s store. A signature that verifies is a verified signature at **its
    own** slot, and this is not it.
    """
    genuine, identity, store, tree, identity_for = _setup()
    stranger = Keypair.from_seed(b"s" * 32)
    stranger_identity = create_identity_entity(stranger)
    store.put(stranger_identity)
    squatter = create_signature_entity(
        stranger,
        target_hash=TARGET,
        signer_identity_hash=stranger_identity.compute_hash(),
    )
    store.put(squatter)
    # It verifies — asserted, so the row cannot pass because the squatter was
    # refused by the clause above the one under test.
    assert signature_entity_verifies(squatter.to_dict(), identity_for) is True
    tree.set_reclaiming_reserved(
        invariant_signature_path(genuine.peer_id, TARGET),
        squatter.compute_hash(),
    )

    real = _genuine_signature(genuine, identity)
    store.put(real)
    outcome = bind_verified_signature(
        real, genuine.peer_id, TARGET, tree, store, identity_for,
    )

    assert outcome.bound, (
        f"the genuine signer could not bind at its own slot ({outcome.reason}) "
        f"— the slot was held by a signature that verifies under a key that "
        f"does not derive this slot's peer, so S-10's never-displaced rule "
        f"was protecting a binding that was never valid at this path"
    )
    assert tree.get(
        invariant_signature_path(genuine.peer_id, TARGET),
    ) == real.compute_hash()


def test_and_the_slots_own_verified_occupant_still_stands():
    """The teeth control for the row above (F165).

    The one line must not degrade *"never displaced"* into *"displaced by
    whoever asks next"*: an occupant whose own signer **does** derive this
    slot's peer keeps it. `test_a_verified_binding_is_never_displaced` is the
    same property via the by-key path; this row names the discriminator the
    P-3 line added, so a mutation that drops the check entirely reddens one
    of the two whichever direction it goes.
    """
    genuine, identity, store, tree, identity_for = _setup()
    real = _genuine_signature(genuine, identity)
    store.put(real)
    bind_verified_signature(real, genuine.peer_id, TARGET, tree, store, identity_for)

    other_stranger = Keypair.from_seed(b"o" * 32)
    other_identity = create_identity_entity(other_stranger)
    store.put(other_identity)
    challenger = create_signature_entity(
        other_stranger,
        target_hash=TARGET,
        signer_identity_hash=other_identity.compute_hash(),
    )
    store.put(challenger)

    outcome = bind_verified_signature(
        challenger, genuine.peer_id, TARGET, tree, store, identity_for,
    )
    assert not outcome.bound, outcome.reason
    assert tree.get(
        invariant_signature_path(genuine.peer_id, TARGET),
    ) == real.compute_hash()


def test_the_identical_signature_twice_is_idempotent():
    """A revocation can arrive in two envelopes' `included`. A second
    delivery must not be an error, and must not count as a displacement."""
    genuine, identity, store, tree, identity_for = _setup()
    real = _genuine_signature(genuine, identity)
    store.put(real)
    first = bind_verified_signature(
        real, genuine.peer_id, TARGET, tree, store, identity_for,
    )
    second = bind_verified_signature(
        real, genuine.peer_id, TARGET, tree, store, identity_for,
    )
    assert first.bound and second.bound
    assert second.reason == "idempotent"


def test_the_key_type_comes_from_the_key_and_not_from_the_signature():
    """go wrote the identity entity's *type* (`"system/peer"`) into a
    signature's `algorithm` at seven sites, including a fixture generator
    (`-06-g` §2.4). A verifier that dispatches on that field trusts a value
    the signer chose; dispatching on the resolved identity's `key_type`
    removes the field from the trust path entirely.
    """
    genuine, identity, store, tree, identity_for = _setup()
    real = _genuine_signature(genuine, identity)
    lying = real.to_dict()
    lying["data"] = dict(lying["data"])
    lying["data"]["algorithm"] = "system/peer"
    # Still verifies: `algorithm` is not read.
    assert signature_entity_verifies(lying, identity_for) is True


def test_set_reclaiming_reserved_has_exactly_the_s10_callers():
    """The reservation's escape hatch, counted.

    `EntityTree.set_reclaiming_reserved` bypasses the S-7 grow-only check. Two
    uses are legitimate (S-10's first binding and its reclaim), and a third
    is how the reservation stops meaning anything — so the caller list is a
    gate rather than a comment.
    """
    from entity_core.protocol import signature_binding
    from entity_core.storage import entity_tree as tree_module

    hits: dict[str, int] = {}
    for name, module in (
        ("signature_binding", signature_binding),
        ("entity_tree", tree_module),
    ):
        hits[name] = inspect.getsource(module).count("set_reclaiming_reserved")

    # `entity_tree` holds the definition (1) plus the docstring mention (1).
    assert hits["signature_binding"] == 2, (
        "S-10's bind path is the only sanctioned caller, and it has exactly "
        f"two uses (first binding, reclaim); found {hits['signature_binding']}"
    )

    # And nowhere else in `packages/` — the whole production surface, not
    # just the two modules above. Scoped to `packages/` deliberately: a test
    # that fabricates a hostile store state is a declared, visible use (see
    # `test_http_poll_outbound.test_unsigned_root_rejected`), and sweeping
    # `tests/` would make this gate fire on itself.
    import pathlib

    packages = pathlib.Path(signature_binding.__file__).parents[4]
    assert packages.name == "packages", packages
    offenders = sorted(
        str(f.relative_to(packages))
        for f in packages.rglob("*.py")
        if "set_reclaiming_reserved" in f.read_text()
        and f.name not in ("signature_binding.py", "entity_tree.py")
    )
    assert not offenders, (
        "every use of the reservation's escape hatch outside S-10's bind "
        f"path is a hole in the grow-only set: {offenders}"
    )


# ===========================================================================
# The slot the CALLER names (S-10 × §4658), at the `tree:put` boundary
#
# Everything above drives `bind_verified_signature`, which derives the slot
# and therefore cannot disagree with one. The disagreement is only
# representable one level up, where a caller names a path — and there this
# peer bound at the derived slot and answered `200`, i.e. reported success
# for a path that stayed empty. Measured by go's `odr3`.
# ===========================================================================


async def _tree_put_signature(peer, path, signature, identity):
    """Drive `system/tree:put` of `signature` at `path`, carrying `identity`
    in `included` so the peer can resolve the signer (S-10: verify first)."""
    from entity_core.handlers.context import HandlerContext

    blanket = {
        "grants": [{
            "handlers": {"include": ["*"]},
            "resources": {"include": ["*"]},
            "operations": {"include": ["*"]},
        }]
    }
    ctx = HandlerContext(
        local_peer_id=peer.keypair.peer_id,
        remote_peer_id=peer.keypair.peer_id,
        handler_grant=blanket,
        caller_capability=blanket,
        emit_pathway=peer.emit_pathway,
        handler_pattern="system/tree",
        included={identity.compute_hash(): identity.to_dict()},
    )
    handler = peer.handlers.find_handler("system/tree")
    return await handler(
        f"system/tree/{path.lstrip('/')}", "put",
        {"data": {"path": path, "entity": signature.to_dict()}},
        ctx,
    )


def _stranger_signature_over(target):
    """A stranger's VALID signature over `target` — the forgery S-10 leaves
    an attacker, who needs no key of the destination's to make one."""
    stranger = Keypair.from_seed(b"s" * 32)
    identity = create_identity_entity(stranger)
    signature = create_signature_entity(
        stranger, target_hash=target, signer_identity_hash=identity.compute_hash(),
    )
    return stranger, identity, signature


import pytest  # noqa: E402  (the rows below are the file's only async ones)


@pytest.mark.asyncio
async def test_a_strangers_signature_is_refused_at_another_peers_slot():
    """⛔ **The forged-redirection half.** A stranger's valid signature over a
    target, filed at the DESTINATION's slot, must be refused — it binds only
    at its signer's. This peer bound it (at the signer's slot, correctly) and
    answered `200`, so the caller was told a write succeeded at a path that
    holds nothing.
    """
    from entity_core.peer import PeerBuilder

    peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
    destination = Keypair.from_seed(b"d" * 32)
    _stranger, identity, signature = _stranger_signature_over(TARGET)

    res = await _tree_put_signature(
        peer, invariant_signature_path(destination.peer_id, TARGET),
        signature, identity,
    )

    # D-17 (post-0.8.3.29 DRAFT 2, F166): `400 signature_path_conflict`, not
    # `403 permission_denied` — §3.3 reserves that code for the executing
    # handler's own grant, and nothing about the grant failed here. The
    # ruling asserts the PAIR, not the status: a peer answering `400
    # invalid_request` is non-conformant and passes a status-only row.
    assert (res["status"], res["result"]["data"]["code"]) == (
        400, "signature_path_conflict",
    ), res
    # And nothing was bound under the path's spelling.
    tree = peer.emit_pathway.entity_tree
    assert tree.get(tree.normalize_uri(
        invariant_signature_path(destination.peer_id, TARGET),
    )) is None


@pytest.mark.asyncio
async def test_the_same_signature_binds_at_its_own_slot():
    """The admitted twin (F165): the refusal above is about the SLOT, not
    about the signature, so the identical bytes at the signer's own slot bind.

    Without this row the check above is satisfied by a peer that refuses
    every signature write, which is the failure mode a refusal-only row
    cannot see.
    """
    from entity_core.peer import PeerBuilder

    peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
    stranger, identity, signature = _stranger_signature_over(TARGET)
    path = invariant_signature_path(stranger.peer_id, TARGET)

    res = await _tree_put_signature(peer, path, signature, identity)

    assert res["status"] == 200, res
    assert res["result"]["data"]["status"] == "bound"
    tree = peer.emit_pathway.entity_tree
    assert tree.get(tree.normalize_uri(path)) == signature.compute_hash()


# ---------------------------------------------------------------------------
# D-17 (post-0.8.3.29 DRAFT 2, F166) — the WHOLE class, one input per cause
# ---------------------------------------------------------------------------
#
# ⛔ **The behaviour was right and three of the four causes had no row.** The
# two rows above drive one cause (a wrong SIGNER segment) and the whole-path
# comparison that fixed it covers the other three for free — which is exactly
# why nobody wrote them. A fix that generalizes to a class is not a row for
# the class, and the next edit to that comparison has three unwatched inputs.
#
# D-17's own statement is the table, so it is walked one input per cause:
#
#   *"Otherwise — a different signer or target, a signature that does not
#   verify, an entity that is not a `system/signature`, or a slot already
#   holding a different signature that verifies — the operation binds
#   nothing, at that path or any other, and answers
#   `400 signature_path_conflict`."*
#
# Every row asserts the `(status, code)` PAIR, which D-17 item 3 requires by
# name: this peer answered `403 permission_denied` and `400 invalid_request`
# across these inputs, and a status-only row passes two of the three answers.

TARGET_OTHER = bytes([0x00]) + b"\xcd" * 32


@pytest.mark.asyncio
async def test_a_signature_over_one_target_is_refused_at_another_targets_slot():
    """D-17 cause 1, the TARGET half: the signer segment is right and the
    target segment is not.

    The smuggle the peer-segment comparison could not see. `TARGET_OTHER`'s
    slot under the signer's own namespace is a path the signer is entitled to
    write at — so this input passes every check that asks *"whose slot is
    this?"* and fails only the one that asks *"which target does this slot
    hold?"*.
    """
    from entity_core.peer import PeerBuilder

    peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
    stranger, identity, signature = _stranger_signature_over(TARGET)
    wrong_slot = invariant_signature_path(stranger.peer_id, TARGET_OTHER)

    res = await _tree_put_signature(peer, wrong_slot, signature, identity)

    assert (res["status"], res["result"]["data"]["code"]) == (
        400, "signature_path_conflict",
    ), res
    tree = peer.emit_pathway.entity_tree
    assert tree.get(tree.normalize_uri(wrong_slot)) is None
    # "binds nothing, at that path OR ANY OTHER" — the slot it *would* derive
    # stays empty too, so the refusal is not a redirect reported as one.
    assert tree.get(tree.normalize_uri(
        invariant_signature_path(stranger.peer_id, TARGET),
    )) is None


@pytest.mark.asyncio
async def test_the_same_signature_binds_at_its_own_targets_slot():
    """The admitted twin (F165) for the row above — same bytes, right slot."""
    from entity_core.peer import PeerBuilder

    peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
    stranger, identity, signature = _stranger_signature_over(TARGET_OTHER)
    path = invariant_signature_path(stranger.peer_id, TARGET_OTHER)

    res = await _tree_put_signature(peer, path, signature, identity)

    assert res["status"] == 200, res
    tree = peer.emit_pathway.entity_tree
    assert tree.get(tree.normalize_uri(path)) == signature.compute_hash()


@pytest.mark.asyncio
async def test_an_entity_that_is_not_a_signature_is_refused_at_a_slot():
    """D-17 cause 3: *"an entity that is not a `system/signature`"*.

    This answered `403 permission_denied` — the reading that a slot is a
    namespace you need rights to. It is not: the handler's grant is fine and
    the caller's bytes are wrong.
    """
    from entity_core.peer import PeerBuilder

    peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
    stranger, identity, _signature = _stranger_signature_over(TARGET)
    path = invariant_signature_path(stranger.peer_id, TARGET)
    impostor = Entity(type="test/not-a-signature", data={"target": TARGET})

    res = await _tree_put_signature(peer, path, impostor, identity)

    assert (res["status"], res["result"]["data"]["code"]) == (
        400, "signature_path_conflict",
    ), res
    tree = peer.emit_pathway.entity_tree
    assert tree.get(tree.normalize_uri(path)) is None


@pytest.mark.asyncio
async def test_a_signature_with_no_target_is_refused_at_a_slot():
    """D-17 cause 1 again, by OMISSION — and the row whose code is the
    arguable one.

    A missing `target` reads as structurally invalid, which is §3.3's
    `invalid_request`, and that is what this peer answered. D-17 states its
    rule as one positive condition — a slot takes the signature only when
    `target` *is* `t` — with a single `Otherwise`, so an absent `target`
    fails it like any other value that is not `t`. One class, one code.
    Recorded here as a deliberate reading rather than an obvious one: if the
    cohort splits it, this is the row that moves.
    """
    from entity_core.peer import PeerBuilder

    peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
    stranger, identity, _signature = _stranger_signature_over(TARGET)
    path = invariant_signature_path(stranger.peer_id, TARGET)
    no_target = Entity(
        type="system/signature",
        data={"signer": identity.compute_hash(), "signature": b"\x00" * 64},
    )

    res = await _tree_put_signature(peer, path, no_target, identity)

    assert (res["status"], res["result"]["data"]["code"]) == (
        400, "signature_path_conflict",
    ), res
    tree = peer.emit_pathway.entity_tree
    assert tree.get(tree.normalize_uri(path)) is None


# ---------------------------------------------------------------------------
# F167 (DRAFT 3, post-`0.8.3.29`) — ingestion SKIPS a held slot and refuses
# nothing; a write that NAMES it is `400` and is never relocated
# ---------------------------------------------------------------------------
#
# ⭐ **D-17's ingestion sentence is deleted, and this is the pair that says
# so.** go's C-1 to arch: a carried signature whose slot already holds a
# different verifying one *"is not bound, and the operation is not refused for
# it"* (§3.5; §6.5 *Signature binding* is scoped to ingestion and **never
# relocates a write**). The two halves are one wire answer apart and only a
# pair can tell them from each other: a peer that refuses the ingestion passes
# a row that checks only the slot, and a peer that relocates the named write
# passes a row that checks only the status.
#
# ⚠ **The input is only constructible as a RELABEL, and that is keystone's
# F173.** Under Ed25519 and the four-field `system/signature`, two *different*
# verifying signatures by one signer hash over one target cannot exist — the
# bytes are deterministic. So *"a different verifying signature by the same
# signer"* means one whose `signer` names a **second `system/peer` carrying
# the same key**: the signature bytes cover `target` only, so `signer` can be
# rewritten by anyone holding the original, with no key. go built its own row
# exactly this way.
#
# ⛔ **Which is why the FIRST-arrival order of this input is NOT asserted
# here.** S2 reaching an empty slot binds, and *"a verified binding is never
# displaced"* then keeps the genuine S1 out for good — a permanent
# third-party denial of a signature statement. That is F173, keystone drove it
# on go★'s store, and arch has not ruled it: the remedy on the table is to
# extend F170's *"the identity entity"* definition to §3.5's binding, which
# this seat supports and has routed. **A row asserting today's answer there
# would pin the defect as behaviour**, so the gap is carried in
# `SPEC-AMBIGUITIES.md` and named in the packet instead.


def _relabelled_signature(keypair, genuine_signature):
    """``genuine_signature`` with its `signer` pointing at a same-key decoy.

    Verifies (the key is the same), derives the same slot (the decoy carries
    the same `public_key`), and has a different content hash. Needs no key:
    the signature bytes cover `target` alone.
    """
    decoy_identity = Entity(
        type="system/peer",
        data={
            "public_key": keypair.public_key_bytes(),
            "key_type": keypair.key_type,
            "note": "same key, one more member",
        },
    )
    relabelled = Entity(
        type="system/signature",
        data={
            **dict(genuine_signature.data),
            "signer": decoy_identity.compute_hash(),
        },
    )
    return decoy_identity, relabelled


@pytest.mark.asyncio
async def test_ingestion_skips_a_held_slot_and_does_not_refuse_the_operation():
    """⭐ **F167 item 1 — the operation succeeds and the slot is unchanged.**"""
    from entity_core.peer import PeerBuilder
    from entity_core.protocol.envelope import Envelope

    genuine = Keypair.from_seed(b"g" * 32)
    identity = create_identity_entity(genuine)
    peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
    slot = invariant_signature_path(genuine.peer_id, TARGET)
    tree = peer.emit_pathway.entity_tree

    real = _genuine_signature(genuine, identity)
    peer._bind_envelope_signatures(
        Envelope(root={}, included=[identity.to_dict(), real.to_dict()]),
    )
    assert tree.get(tree.normalize_uri(slot)) == real.compute_hash()

    decoy_identity, relabelled = _relabelled_signature(genuine, real)
    # The preconditions: it verifies, and it derives the same slot.
    assert signature_entity_verifies(
        relabelled.to_dict(), lambda h: decoy_identity.to_dict(),
    )
    assert relabelled.compute_hash() != real.compute_hash()

    # Ingestion is not an operation of its own — it runs under whatever
    # request carried the entities — so *"the operation is not refused"* is
    # observable here as: this raises nothing, and the slot does not move.
    peer._bind_envelope_signatures(
        Envelope(
            root={},
            included=[decoy_identity.to_dict(), relabelled.to_dict()],
        ),
    )

    assert tree.get(tree.normalize_uri(slot)) == real.compute_hash(), (
        "ingesting a second verifying signature for a held slot displaced the "
        "incumbent; §3.5: a verified binding is never displaced"
    )


@pytest.mark.asyncio
async def test_a_write_that_names_a_held_slot_is_refused_and_not_relocated():
    """⭐ **F167 item 2a / D-17's fourth cause — the half with a status.**

    > *"A write that **names** the slot stays `400 signature_path_conflict`
    > and is never relocated."*

    `409` was argued for and rejected: that code is for a binding a change of
    state could clear, and *"a verified signature in its slot is never
    displaced, so no change of state lets the write succeed"* (C-2).

    This is the fourth cause of D-17's four, and the one that had no row —
    the three above it walk a wrong signer, a wrong target, a non-signature
    and a missing target, all of which the whole-path comparison answers
    before the slot is ever read.
    """
    from entity_core.peer import PeerBuilder
    from entity_core.protocol.envelope import Envelope

    genuine = Keypair.from_seed(b"g" * 32)
    identity = create_identity_entity(genuine)
    peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
    slot = invariant_signature_path(genuine.peer_id, TARGET)
    tree = peer.emit_pathway.entity_tree

    real = _genuine_signature(genuine, identity)
    peer._bind_envelope_signatures(
        Envelope(root={}, included=[identity.to_dict(), real.to_dict()]),
    )
    assert tree.get(tree.normalize_uri(slot)) == real.compute_hash()

    decoy_identity, relabelled = _relabelled_signature(genuine, real)
    res = await _tree_put_signature(peer, slot, relabelled, decoy_identity)

    assert (res["status"], res["result"]["data"]["code"]) == (
        400, "signature_path_conflict",
    ), res
    assert tree.get(tree.normalize_uri(slot)) == real.compute_hash()
    # "never relocated" — and the slot the relabelled signature's own signer
    # derives is this same slot, so the thing to check is that no OTHER path
    # gained a binding. The decoy's identity hash is not a peer-id segment,
    # and nothing indexes by it.
    assert tree.get(tree.normalize_uri(
        invariant_signature_path(peer.keypair.peer_id, TARGET),
    )) is None
