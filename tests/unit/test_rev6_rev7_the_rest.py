"""The rev-6/rev-7 items whose enforcement point is not a wire row.

Four things, each a different kind of claim, and each here because a cohort
probe cannot reach it:

* **G-4's two codes** — which refusal a multi-granter root gets depends on
  *why* it failed, and the two reasons sit in different steps of S-5's order.
* **Rev 6 #10** — revision operations leave every reserved subtree alone.
  Measurable in-process; the validator drives it through `tree:put` plus a
  checkout, which needs two peers and a branch.
* **Rev 6 #5** — the durable-write count rebuilds from `charged_to`. The
  point of the field is *surviving a restart*, which a live probe cannot see
  at all.
* **Rev 6 #1 / #9** — two items this seat carries as **vocabulary without a
  producer**, and the rows say so rather than letting a green suite imply
  otherwise.
"""

from __future__ import annotations

import pytest

from entity_core.capability.clock import ValidityClock
from entity_core.capability.multi_granter import (
    group_entity_for,
    group_path,
    peer_holds_group,
)
from entity_core.capability.token import MultiGranter
from entity_core.crypto.identity import Keypair
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitContext, EmitPathway
from entity_core.storage.entity_tree import EntityTree

# ---------------------------------------------------------------------------
# G-4 — a root killed by withdrawals vs one that never reached threshold
# ---------------------------------------------------------------------------


def _world():
    kp = Keypair.generate()
    store = ContentStore()
    tree = EntityTree(kp.peer_id)
    return kp, store, tree, EmitPathway(store, tree)


def test_a_root_killed_by_a_withdrawal_fails_the_live_count():
    """G-4: *"a root killed by withdrawals or by a revoked constituent key is
    `403 capability_revoked`: it fails `is_revoked`'s count."*

    The two refusals are distinguished by **which step** fails, and the step
    is what chooses the code (rev 7 G-1's total order):

    * a root whose verified signatures never reached `threshold` fails §5.5
      M4 — the **chain** step — and is `capability_denied`;
    * a root that *did* reach it and was then withdrawn from fails the
      **revocation** step and is `capability_revoked`.

    A peer that collapsed them would tell a caller to re-sign when the right
    answer is *"this grant is gone"*, and vice versa.
    """
    from entity_core.capability.multi_granter import (
        root_signature_count_is_met,
        withdrawal_path,
    )
    from entity_core.protocol.auth import (
        create_identity_entity,
        create_signature_entity,
    )

    a, store, tree, pathway = _world()
    b, c = Keypair.generate(), Keypair.generate()
    ids = {}
    for name, kp in (("a", a), ("b", b), ("c", c)):
        identity = create_identity_entity(kp)
        ids[name] = identity.compute_hash()
        store.put(identity)

    root = Entity(
        type="system/capability/token",
        data={
            "grants": [],
            "granter": MultiGranter(
                signers=sorted([ids["a"], ids["b"], ids["c"]]),
                threshold=2,
                audience=ids["a"],
            ).to_dict(),
            "grantee": ids["c"],
            "created_at": 1_700_000_000_000,
        },
    )
    root_hash = root.compute_hash()
    included = {}
    for name, kp in (("a", a), ("b", b)):
        sig = create_signature_entity(
            kp, target_hash=root_hash, signer_identity_hash=ids[name],
        )
        included[sig.compute_hash()] = sig.to_dict(include_hash=True)

    root_dict = root.to_dict(include_hash=True)
    assert root_signature_count_is_met(
        root_dict, tree, store, None, included,
    ), "2 of 3 signed and nothing is withdrawn: the live count is met"

    # a withdraws. The root was signed by exactly `threshold`, so it dies.
    pathway.emit(
        withdrawal_path(root_hash, ids["a"]),
        Entity(
            type="system/capability/withdrawal",
            data={
                "token": root_hash, "signer": ids["a"],
                "revoked_at": 1, "charged_to": ids["a"],
            },
        ),
        EmitContext.bootstrap(),
    )
    assert not root_signature_count_is_met(
        root_dict, tree, store, None, included,
    ), (
        "one withdrawal from a root signed by exactly `threshold` kills it — "
        "and it dies at the REVOCATION step, which is what makes it "
        "`capability_revoked` rather than `capability_denied`"
    )


def test_a_root_signed_by_one_never_meets_the_count():
    """The other arm, measured at the same predicate.

    A root signed by one of three never reached `threshold`, so the live
    count is unmet for a reason that has nothing to do with revocation —
    which is why the chain walk's M4 must refuse it first and the dispatcher
    must answer `capability_denied`.
    """
    from entity_core.capability.multi_granter import root_signature_count_is_met
    from entity_core.protocol.auth import (
        create_identity_entity,
        create_signature_entity,
    )

    a, store, tree, _ = _world()
    b, c = Keypair.generate(), Keypair.generate()
    ids = {}
    for name, kp in (("a", a), ("b", b), ("c", c)):
        identity = create_identity_entity(kp)
        ids[name] = identity.compute_hash()
        store.put(identity)
    root = Entity(
        type="system/capability/token",
        data={
            "grants": [],
            "granter": MultiGranter(
                signers=sorted([ids["a"], ids["b"], ids["c"]]),
                threshold=2, audience=ids["a"],
            ).to_dict(),
            "grantee": ids["c"],
            "created_at": 1_700_000_000_000,
        },
    )
    sig = create_signature_entity(
        a, target_hash=root.compute_hash(), signer_identity_hash=ids["a"],
    )
    included = {sig.compute_hash(): sig.to_dict(include_hash=True)}
    assert not root_signature_count_is_met(
        root.to_dict(include_hash=True), tree, store, None, included,
    )


def test_the_count_reads_the_signatures_this_request_carried():
    """Rev 6, rust's §2.1 — and it is why the old reading was a liveness bug.

    > *"The signatures counted are the ones §5.5 M4 verified for this
    > request, located as `find_signature_by_signer` locates them, in
    > `included`: a count that reads only signatures already bound in the
    > store refuses a valid root on its first use, because the envelope's
    > signatures are bound after `verify_request`, not before."*

    Revision 7's R-1 makes it unconditional: for a caller the operator did
    not choose nothing is **ever** bound, so a pointer-only count is
    permanently zero. Here nothing is bound at all and the count is still
    met, which is the whole of the change.
    """
    from entity_core.capability.multi_granter import root_signature_count_is_met
    from entity_core.protocol.auth import (
        create_identity_entity,
        create_signature_entity,
    )

    a, store, tree, _ = _world()
    b = Keypair.generate()
    ids = {}
    for name, kp in (("a", a), ("b", b)):
        identity = create_identity_entity(kp)
        ids[name] = identity.compute_hash()
        store.put(identity)
    root = Entity(
        type="system/capability/token",
        data={
            "grants": [],
            "granter": MultiGranter(
                signers=sorted([ids["a"], ids["b"]]), threshold=2, audience=ids["a"],
            ).to_dict(),
            "grantee": ids["b"],
            "created_at": 1_700_000_000_000,
        },
    )
    root_hash = root.compute_hash()
    included = {}
    for name, kp in (("a", a), ("b", b)):
        sig = create_signature_entity(
            kp, target_hash=root_hash, signer_identity_hash=ids[name],
        )
        included[sig.compute_hash()] = sig.to_dict(include_hash=True)

    assert len(tree) == 0, "nothing is bound: this is the root's FIRST use"
    assert root_signature_count_is_met(
        root.to_dict(include_hash=True), tree, store, None, included,
    ), (
        "a valid root was refused on its first use — the defect rust "
        "reported, and the one R-1 makes permanent if it is not fixed"
    )
    # And with nothing carried, nothing counts: the widening is about where
    # the signatures are *found*, never about trusting them unverified.
    assert not root_signature_count_is_met(
        root.to_dict(include_hash=True), tree, store, None, {},
    )


# ---------------------------------------------------------------------------
# Rev 6 #2 / rev 7 — the held group
# ---------------------------------------------------------------------------


def test_a_group_is_found_from_a_root_by_one_hash_and_no_scan():
    """Rev 6 #2: *"a root's group is found by sorting the root's `signers` the
    same way and hashing `{signers, threshold}` as that entity: one lookup,
    no scan."*

    The sort is what makes the lookup possible: two roots naming the same set
    in different orders are the same group, and a scan over the subtree would
    be the alternative.
    """
    _, _, tree, pathway = _world()
    s1, s2, s3 = (bytes([0, i]) + b"\x00" * 31 for i in (3, 1, 2))
    root_granter = MultiGranter(
        signers=[s1, s2, s3], threshold=2, audience=s1,
    )
    group = group_entity_for(root_granter)
    assert group is not None
    assert group.data["signers"] == sorted([s1, s2, s3])
    assert "audience" not in group.data, (
        "the group is the SET; a root names its set and its audience, and a "
        "group carrying one would be unfindable from a root with a different "
        "audience"
    )

    assert not peer_holds_group(tree, root_granter)
    pathway.emit(
        group_path(group.compute_hash()), group, EmitContext.bootstrap(),
    )
    assert peer_holds_group(tree, root_granter)

    # Order-independence, stated: the same set in another order is the same
    # group and needs no second binding.
    assert peer_holds_group(
        tree, MultiGranter(signers=[s3, s1, s2], threshold=2, audience=s3),
    )
    # A different threshold is a different group.
    assert not peer_holds_group(
        tree, MultiGranter(signers=[s1, s2, s3], threshold=3, audience=s1),
    )


def test_an_entity_whose_hash_is_not_its_paths_is_no_group():
    """Rev 7, the minor ruling: *"the group lookup re-checks what it found."*

    The path is hex of a content hash and a caller holding a capability on
    the path can bind something else there. go's validator drives exactly
    this: bind a **different** group at the right path, and the withdrawal is
    still `403`.
    """
    _, _, tree, pathway = _world()
    s1, s2, s3 = (bytes([0, i]) + b"\x00" * 31 for i in (1, 2, 3))
    real = MultiGranter(signers=[s1, s2, s3], threshold=2, audience=s1)
    real_group = group_entity_for(real)
    other_group = group_entity_for(MultiGranter(signers=[s1, s2], threshold=2))
    pathway.emit(
        group_path(real_group.compute_hash()),
        other_group,
        EmitContext.bootstrap(),
    )
    assert not peer_holds_group(tree, real)


def test_a_malformed_group_is_no_group_at_all():
    """§5.5 M3 is part of the re-check: N ≥ 2, K ∈ [2, N], signers distinct."""
    s1 = bytes([0, 1]) + b"\x00" * 31
    assert group_entity_for(MultiGranter(signers=[s1], threshold=1)) is None
    assert group_entity_for(
        MultiGranter(signers=[s1, s1], threshold=2),
    ) is None, "duplicate signers do not sort to a distinct list"
    assert group_entity_for(
        MultiGranter(signers=[s1, bytes([0, 2]) + b"\x00" * 31], threshold=3),
    ) is None, "K > N"


# ---------------------------------------------------------------------------
# Rev 9 — what the quota's removal takes with it
# ---------------------------------------------------------------------------


def test_the_quota_and_its_module_are_gone():
    """Revision 9 withdraws the quota, so its tests go in the same unit.

    §5 of the proposal: *"A removal deletes its tests in the same unit … A
    seat searches for tests asserting each."* Three tests lived here — the
    count rebuilding from `charged_to`, the refusal past the declared limit,
    and the declared number itself — and all three asserted a mechanism that
    no longer exists.

    **This row replaces them rather than leaving a gap**, because the
    quota's removal is itself a claim worth holding: a seat that merely
    stopped charging, and left `QuotaLedger` importable, would still have a
    bound a later caller could reach.
    """
    import entity_core.capability as capability_pkg

    with pytest.raises(ModuleNotFoundError):
        import entity_core.capability.durable_write  # noqa: F401

    from entity_core.capability import record_lifetime

    assert not hasattr(record_lifetime, "QuotaLedger")
    assert not hasattr(record_lifetime, "chain_payer")
    assert "revocation_lifetime_known" in record_lifetime.__all__
    assert capability_pkg is not None


# ---------------------------------------------------------------------------
# The clock, and what it honestly does not do
# ---------------------------------------------------------------------------


def test_d_does_not_follow_a_clock_step_and_r_never_moves_without_a_discard():
    """S-5, and keystone's Q-3/Q-4 is why both halves matter.

    Revision 4 put the **discard guard** `D` in the validity predicate, and
    `D` advances toward the wall clock whether or not anything was discarded
    — so after a forward step it overshoots true time and refuses every
    request for the overshoot *even once the clock is corrected*. K-21
    asserted the opposite, so a correct implementation failed it. Revision 5
    moved the predicate to `max(F, R)`.

    So: `step` moves `F` and not `D`; `elapse` moves both; and `R` rises only
    when something is actually given up.
    """
    clock = ValidityClock()
    f0, d0, r0 = clock.f(), clock.d(), clock.r()

    clock.step(10 * 365 * 24 * 3_600_000)      # ten years forward
    assert clock.f() >= f0 + 10 * 365 * 24 * 3_600_000 - 1_000
    assert clock.d() < d0 + 5_000, (
        "`D` followed a clock step: it advances with MONOTONIC time, which is "
        "the whole of keystone's Q-3/Q-4"
    )
    assert clock.r() == r0

    clock.step(-10 * 365 * 24 * 3_600_000)      # corrected
    assert abs(clock.f() - f0) < 5_000, "a corrected clock serves at once"

    discarded, r = clock.discard()
    assert (discarded, r) == (0, 0), (
        "nothing is discarded at this seat yet — there are no request records "
        "and no marker-discard pass — and a seam reporting otherwise would "
        "be a seam that lies"
    )
    clock.note_discard(99_000)
    assert clock.r() == 99_000
    clock.note_discard(50_000)
    assert clock.r() == 99_000, "`R` is a high-water mark and never decreases"


def test_elapse_moves_both_clocks_because_elapsing_is_time_passing():
    clock = ValidityClock()
    f0, d0 = clock.f(), clock.d()
    clock.elapse(60_000)
    assert clock.f() >= f0 + 60_000 - 1_000
    assert clock.d() >= d0 + 60_000 - 1_000


# ---------------------------------------------------------------------------
# Vocabulary without a producer — stated, not implied
# ---------------------------------------------------------------------------


def test_stale_request_carries_now_and_bound_in_the_published_type():
    """Rev 6 #1 (our §2.1): the two fields, both `primitive/uint`, both
    optional, on `system/protocol/error`.

    ⚠ **Declared here and emitted nowhere**, and the row says so. This seat
    has no request-freshness surface at all — S-5's `(author, request_id)`
    records are the session work, step 2 — so there is no `401
    stale_request` to carry them. The type is the cohort's shared vocabulary
    and a census compares **definitions**, so publishing it is what lets
    another seat's refusal be read here the day one arrives. A row that
    asserted an emission would be asserting a thing this peer cannot do.
    """
    from entity_core.types.definitions import type_system_protocol_error

    fields = type_system_protocol_error().data["fields"]
    assert fields["now"] == {"type_ref": "primitive/uint", "optional": True}
    assert fields["bound"] == {"type_ref": "primitive/uint", "optional": True}

    import inspect

    from entity_core.peer import peer as peer_module

    assert "stale_request" not in inspect.getsource(peer_module), (
        "a `stale_request` emission appeared without this row being "
        "re-pointed: once there IS a freshness surface, assert that every "
        "refusal carries `now` and that only a lifetime refusal carries "
        "`bound` (which is how a sender tells the two apart)"
    )


def test_the_revoke_result_type_is_published():
    """Rev 7 G-3. `types_all_present` compares go's registry against ours, so
    a type we emit and do not publish is a red row even when the behaviour is
    right — the shape that made `audience` a finding no behavioural test
    could catch (*"the peer behaved correctly and described itself
    wrongly"*)."""
    from entity_core.types.definitions import (
        type_system_capability_revoke_result,
    )

    definition = type_system_capability_revoke_result().data
    assert definition["name"] == "system/capability/revoke-result"
    # Rev 10: `cached` is withdrawn with the bounded cache, and `path` and
    # `record` are **required** — a `200` always means a record is bound. go
    # compares its declared shape against ours
    # (`type_system_capability_revoke_result_match`), so a seat that keeps
    # revision 9's shape warns until it changes its declaration.
    assert definition["fields"] == {
        "path": {"type_ref": "primitive/string"},
        "record": {"type_ref": "system/hash"},
    }


def test_charged_to_is_published_nowhere_and_revoked_by_is_required():
    """Rev 9 withdraws `charged_to`; rev 8 (R-h) makes `revoked_by` required.

    Both halves matter and they pull in opposite directions, which is why
    they are one row. The field that recorded **who paid** is gone from both
    record types, because nothing pays any more. The field that records
    **who revoked** became mandatory — and this seat argued against that,
    on the premise that a marker the peer writes on its own decision has no
    caller to name. Arch answered by naming the peer, and the answer is
    better than the premise: optional meant a reader could not tell *"the
    revoker is unknown"* from *"the revoker is this peer."*

    Still **not** on `system/peer/revocation`, and the reason is unchanged:
    that record is the revoked key's own signed statement, and it cannot
    carry a field its signer did not sign.
    """
    from entity_core.types.definitions import (
        type_system_capability_revocation,
        type_system_capability_withdrawal,
        type_system_peer_revocation,
    )

    marker_fields = type_system_capability_revocation().data["fields"]
    withdrawal_fields = type_system_capability_withdrawal().data["fields"]

    assert "charged_to" not in marker_fields
    assert "charged_to" not in withdrawal_fields
    assert "charged_to" not in type_system_peer_revocation().data["fields"]

    assert marker_fields["revoked_by"] == {"type_ref": "system/hash"}
    assert "revoked_by" not in type_system_peer_revocation().data["fields"]


@pytest.mark.parametrize(
    "unbuilt,why",
    [
        (
            "the record bounds (rev 6 #9: 65,536 per author, 262,144 total)",
            "there are no `(author, request_id)` records to bound — S-5's "
            "replay store is the session work, step 2",
        ),
        (
            "K-21's discard, restart and crash-loop arms",
            "they need the record store above, and `R` rises only when "
            "something is actually given up",
        ),
        (
            "rev 9's `seq`-floor eviction MAY and the full-floor-store "
            "refusal it removes (§7.8)",
            "there is no `seq` floor store at this seat — §7.8's superseding"
            "-statement machinery is unbuilt, so there is nothing to remove "
            "and nothing to evict. Recorded because 'we complied' and 'the "
            "subject does not exist here' are different claims",
        ),
        (
            "rev 9's WebSocket receive bound (MUST -> SHOULD) and K-36's "
            "carrier-boundary arms",
            "this peer has no WebSocket transport — `websocket` is a profile "
            "name in `transport_ops`, not a carrier — so reassembly by "
            "`len16` is vacuous here and the read limit has nothing to bound",
        ),
        (
            "`connect:renew` (S-6) under rev 9's expiring handshake tokens",
            "renew is part of the unbuilt session unit (step 2). The "
            "consequence is real and local: a handshake capability now dies "
            "after 24 h and the only remedy at this seat is to reconnect, "
            "which R3a's half-life guard makes mint a fresh one",
        ),
    ],
)
def test_what_is_carried_but_not_built(unbuilt: str, why: str) -> None:
    """A row that passes by stating an absence — on purpose.

    *"A skip counts as a failure"*, and the inverse hazard is a green suite
    that implies coverage it does not have. These two rev-6/rev-7 items have
    **no producer at this seat**, and the honest place to say so is beside
    the rows that do pass. The next session reading a green gate should read
    this list too.
    """
    assert unbuilt and why


# ---------------------------------------------------------------------------
# Rev 6 #10 — a revision operation leaves every reserved subtree as it is
# ---------------------------------------------------------------------------


def test_a_revision_apply_skips_every_reserved_subtree():
    """Rev 6 #10 (rust's A-1, widened by arch to all five subtrees).

    > *"A revision snapshot is not a delivery path for a statement. A
    > signature arrives through §3.5's verify-then-bind, and a checkout that
    > restored an older slot would displace a verified binding (S-10)."*

    ⚠ **The failure mode without the skip is not a bypass, it is a FAILED
    OPERATION.** The grow-only reservation's choke point already refuses an
    overwrite or an unbind under these paths, so a checkout whose snapshot
    spans one would blow up rather than quietly displace. *Excluded* and
    *refused* are different answers, and only one of them is *"leave it as it
    is."*

    Arch also said why rust's narrower proposal was not enough: routing these
    writes through the tree handler instead would let **a merge bind the
    other branch's signatures**, so two peers would hold different slots
    after the same merge.
    """
    from unittest.mock import MagicMock

    from entity_handlers.revision import _apply_bindings_to_tree

    _, store, tree, pathway = _world()
    ctx = MagicMock()
    ctx.emit_pathway = pathway

    token = b"\x00" + b"\x01" * 32
    marker = Entity(
        type="system/capability/revocation",
        data={"token": token, "revoked_at": 1},
    )
    marker_path = "system/capability/revocations/" + token.hex()
    pathway.emit(marker_path, marker, EmitContext.bootstrap())
    bound_before = tree.get(marker_path)
    assert bound_before is not None

    other = Entity(type="test/thing", data={"v": 1})
    store.put(other)

    # A snapshot that would overwrite the marker and bind a signature slot,
    # alongside one ordinary path.
    result = _apply_bindings_to_tree(
        ctx,
        {
            "system/capability/revocations/" + token.hex(): other.compute_hash(),
            "some-peer/system/signature/abcd": other.compute_hash(),
            "data/ordinary": other.compute_hash(),
        },
        "",
        EmitContext.bootstrap(),
        preserve_unknown=True,
    )

    assert result["reserved_skipped"] == 2, result
    assert result["applied"] == 1, (
        "the ordinary path is still applied — the skip is scoped to the "
        "reserved subtrees, not to the operation"
    )
    assert tree.get(marker_path) == bound_before, (
        "a revision apply displaced a revocation marker"
    )
    assert tree.get(tree.normalize_uri("some-peer/system/signature/abcd")) is None, (
        "a revision apply bound a signature slot — the slot is S-10's, and "
        "a snapshot is not a delivery path for a statement"
    )
    assert tree.get(tree.normalize_uri("data/ordinary")) is not None


def test_every_live_tree_write_loop_in_revision_carries_the_skip():
    """The enforcement point for *"six loops across three functions"*.

    `_apply_bindings_to_tree` is checkout's and merge's path; **revert and
    cherry-pick each write the live tree with three inline loops of their
    own**, and a skip added to some of them is the
    five-copies-of-one-predicate shape this repo keeps finding. Counted as
    source, because the property is *"every one of them"* and no single
    input demonstrates it.
    """
    import inspect

    from entity_handlers import revision as revision_module

    source = inspect.getsource(revision_module)
    loops = source.count("uri = emit.entity_tree.normalize_uri(prefix + path)")
    skips = source.count("if _is_reserved(uri):")
    assert loops == 6, (
        f"revision has {loops} inline live-tree write loops, not 6 — "
        "re-point this row and give the new one its skip"
    )
    assert skips == loops + 2, (
        f"{skips} reserved-subtree skips for {loops} inline loops plus "
        "`_apply_bindings_to_tree`'s two: a loop without one is a revision "
        "operation that displaces a statement (rev 6 #10)"
    )
