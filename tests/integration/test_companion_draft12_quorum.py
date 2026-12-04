"""Companion DRAFT 12 — items 32 through 40, and F200's `tree:put` order.

Built from the proposal's items 32–40 (arch
`PROPOSAL-A-READER-THAT-DOES-NOT-FIND-A-SIGNATURE-ASKS-FOR-IT-AND-THE-VERIFIER-IS-THE-SIGNER-S-KEY-TYPE.md`
@ `69ff517`, routed as arch `ROUTING-2026-11-02-b`), relayed to this seat with a
per-seat column as go `ROUTING-2026-11-02-e` (S-42).

Row names match go's so a cross-impl report lines up. **The last column is what
a mutation measured, not what the row looks like it covers** — each fix was
reverted in turn and the suite re-run:

| row | item | state on arrival | reddens on the old code? |
|---|---|---|---|
| `quorum_chain_of_three_walked_to_its_head` | 32 | green | **no — see the note** |
| `quorum_retired_set_cannot_roll_the_chain_back` | 32 | green | yes, on the branch pass-through |
| `quorum_own_revocation_is_final` | 33 | green in its answer | yes |
| `quorum_own_revocation_resolves_no_set_to_judge_it` | 33 | **the construction** | yes |
| `quorum_sync_keeper_keeps_for_the_resolved_set` | 34 | **red** (go's S-39) | yes |
| `identity_configure_ignores_an_unverified_controller` | 36 | green | **no — see the note** |
| `the_403_is_retired_from_the_source` | 36 | **red** | yes, with the 403 census |
| `quorum_fork_answer_on_the_wire` | 38 | **red** | yes |
| `identity_resolved_quorum_verifies_once_resolved` | 39 | green (fixed last round) | — |
| `a_peer_is_judged_by_its_key` | 40 | green **by construction** | — |
| `admission_precedes_the_expected_hash_precondition` | F200 | **red** | yes |
| `the_path_check_comes_before_admission` | D 3 | a declared **hold**, now the rule | yes, on the control |

⛔ **Two rows do not discriminate at this seat, and saying so is the point.**
A row that passes under the mutation it names is not evidence about the rule —
it is a row whose premise is another seat's history.

- **`quorum_chain_of_three_walked_to_its_head`.** Installing §5.3's landed
  live-only filter in the quorum walk changes **nothing** here, because
  `is_attestation_live(U2)` asks whether a live *admissible* successor
  supersedes it — and `default_admissible` asks *"is U3 verified as Q's
  statement?"*, which re-enters `current_signer_set` for the walk already in
  progress. The guard falls back to the single-signature form against a quorum,
  which has no key, so **U3 is never admissible as a superseding statement and
  U2 is therefore never *not* live.** The filter go's row discriminates cannot
  fire inside a quorum walk at all. Item 32 is still the right text and this
  seat still conforms to it; the row is just not what establishes that.

  ⭐ **SUPERSEDED BY THE DRAFT 13 CUT, and the note above was the symptom of a
  defect rather than a property of §5.3.** Arch's §2b: the re-entry is
  `verified_as_party` judging a quorum's **own** event over
  `current_signer_set`, which item 26 forbids — so it was never needed. With
  `verified_as_party` reading item 26's branch (companion item 43), nothing
  re-enters, `is_attestation_live(U2)` is **False** on this very chain, and
  §5.3's filter fires. Arch predicted exactly that (*"after the fix, this row
  should discriminate at py"*). The fact that moved is pinned by
  `test_the_5_3_liveness_filter_now_fires_inside_a_quorum_chain` in
  `test_companion_draft13_quorum.py`, because a row asserting only the walk's
  **answer** still cannot tell *the filter is satisfied* from *the filter is
  inert*.
- **`identity_configure_ignores_an_unverified_controller`.** Restoring phase 3
  leaves this row green: phase 2's enumeration has applied identity's
  `admissible` since the DRAFT 11 cut, so an unsigned cert never reached phase
  3 to be refused by it. **The observable answer never changes at this seat**,
  which go's own column predicted (*"your phase 2 already excludes"*). What
  item 36 lands here is the removal of an unreachable check and its code, so
  the discriminators are the source gate and the 403 census — both of which
  do redden.

⚠ **Item 33 is the other one to read the note on.** Its visible answer was
already right, because the recursion that would have reversed a revocation
opened with `_set_in_effect(rev)` — `None` for anything that is not a quorum
event — and returned `False` before looking anything up. **A wire row cannot
tell that from *final by construction*.** Item 33 asks for the construction
(*"no verifier runs for one"*), so
`test_quorum_own_revocation_resolves_no_set_to_judge_it` asserts it in-process,
which is the shape go used (`-11-02-e` §3).

⚠ **Each row builds its own fixture**, for the reason the DRAFT 11 module gives:
a red row that poisons shared state reports a second failure that is not a
second defect.
"""

from __future__ import annotations

import ast
import asyncio
import inspect
import textwrap
from dataclasses import dataclass
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import DispatchOrigin, HandlerContext
from entity_core.peer.extensions import ExtensionContext
from entity_core.protocol.auth import (
    create_identity_entity,
    create_signature_entity,
)
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitContext, EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_handlers import quorum as quorum_module
from entity_handlers.attestation import (
    KIND_REVOCATION,
    entitled_signers_for,
    make_attestation,
)
from entity_handlers.identity import (
    FUNCTION_CONTROLLER,
    KIND_IDENTITY_CERT,
    MODE_PUBLIC,
    RESOLUTION_IDENTITY_RESOLVED,
    cert_public_path,
    identity_handler,
    register_identity_resolved_resolver,
)
from entity_handlers.quorum import (
    KIND_QUORUM_UPDATE,
    QUORUM_TYPE,
    QuorumChainForked,
    QuorumExtension,
    current_signer_set,
    quorum_entity_path,
    quorum_event_path,
    quorum_handler,
)

# ---------------------------------------------------------------------------
# Fixture plumbing — the DRAFT 11 module's, so a row reads the same at both
# ---------------------------------------------------------------------------


@dataclass
class Ctx:
    keypair: Keypair
    pathway: EmitPathway
    handler: HandlerContext
    quorum_ext: QuorumExtension


def _make_ctx(*, pattern: str = "system/quorum") -> Ctx:
    keypair = Keypair.generate()
    content_store = ContentStore()
    entity_tree = EntityTree(keypair.peer_id)
    pathway = EmitPathway(content_store, entity_tree)
    handler = HandlerContext(
        local_peer_id=keypair.peer_id,
        remote_peer_id=keypair.peer_id,
        handler_grant={},
        caller_capability={},
        origin=DispatchOrigin.PEER,  # the peer's own act (core -C Am. 1)
        emit_pathway=pathway,
        handler_pattern=pattern,
        keypair=keypair,
    )
    quorum_ext = QuorumExtension()
    quorum_ext.initialize(ExtensionContext(keypair=keypair, emit_pathway=pathway))
    return Ctx(keypair=keypair, pathway=pathway, handler=handler, quorum_ext=quorum_ext)


def _bootstrap(pathway: EmitPathway, path: str, entity: Entity) -> bytes:
    return pathway.emit(path, entity, EmitContext.bootstrap()).hash


def _signer(seed: int) -> tuple[Keypair, bytes]:
    kp = Keypair.from_seed(seed.to_bytes(32, "little"))
    return kp, create_identity_entity(kp).compute_hash()


def _bind_peer(pathway: EmitPathway, kp: Keypair) -> bytes:
    identity = create_identity_entity(kp)
    _bootstrap(pathway, f"system/peer/identity/{kp.peer_id}", identity)
    return identity.compute_hash()


def _sign(
    pathway: EmitPathway, kp: Keypair, signer_hash: bytes, target_hash: bytes,
) -> bytes:
    sig = create_signature_entity(kp, target_hash, signer_hash)
    _bootstrap(
        pathway, f"/{kp.peer_id}/system/signature/{target_hash.hex()}", sig,
    )
    return sig.compute_hash()


def _quorum(
    pathway: EmitPathway, signers: list[bytes], threshold: int,
    *, signer_resolution: str | None = None, salt: int | None = None,
) -> bytes:
    data: dict[str, Any] = {"signers": signers, "threshold": threshold}
    if signer_resolution is not None:
        data["signer_resolution"] = signer_resolution
    if salt is not None:
        data["name"] = f"q{salt}"
    quorum = Entity(type=QUORUM_TYPE, data=data)
    q_id = quorum.compute_hash()
    _bootstrap(pathway, quorum_entity_path(q_id), quorum)
    return q_id


def _update(
    pathway: EmitPathway, quorum_id: bytes,
    new_signers: list[bytes], new_threshold: int,
    *, supersedes: bytes | None = None, not_before: int | None = None,
) -> Entity:
    att = make_attestation(
        attesting=quorum_id, attested=quorum_id,
        properties={
            "kind": KIND_QUORUM_UPDATE,
            "new_signers": new_signers,
            "new_threshold": new_threshold,
        },
        supersedes=supersedes,
        not_before=not_before,
    )
    _bootstrap(pathway, quorum_event_path(quorum_id, att.compute_hash()), att)
    return att


def _revocation(
    pathway: EmitPathway, quorum_id: bytes, target: bytes,
) -> Entity:
    att = make_attestation(
        attesting=quorum_id, attested=target,
        properties={"kind": KIND_REVOCATION},
    )
    _bootstrap(pathway, quorum_event_path(quorum_id, att.compute_hash()), att)
    return att


def _subject(pathway: EmitPathway, tag: bytes) -> bytes:
    e = Entity(type="system/data", data={"tag": tag})
    pathway.content_store.put(e)
    return e.compute_hash()


def _body(result: dict[str, Any]) -> dict[str, Any]:
    return (result.get("result") or {}).get("data") or {}


def _verify(ctx: Ctx, entity_hash: bytes, quorum_id: bytes) -> dict[str, Any]:
    return asyncio.run(
        quorum_handler(
            "system/quorum", "verify",
            {"data": {"entity_hash": entity_hash, "quorum_id": quorum_id}},
            ctx.handler,
        ),
    )


def _publish(
    ctx: Ctx, quorum_id: bytes, signers: list[bytes], threshold: int,
) -> dict[str, Any]:
    """`quorum:publish`, with the resource target item 44 requires.

    ⚠ The target is the **quorum's own path**, which is the one a caller can
    compute before the call. This docstring used to say the target was
    *"pre-computed by mirroring the handler's canonicalization, which is the
    established shape here"* — and it was the established shape, at all three
    seats, which is why item 44 had to rule it out explicitly rather than
    anyone reporting it. A substrate op still refuses without a target, so a
    row that forgets one reports `400 path_required`.
    """
    ctx.handler.resource_targets = [quorum_entity_path(quorum_id)]
    return asyncio.run(
        quorum_handler(
            "system/quorum", "publish",
            {"data": {
                "quorum_id": quorum_id,
                "signers": signers,
                "threshold": threshold,
            }},
            ctx.handler,
        ),
    )


def _chain_of_three(
    ctx: Ctx, salt: int,
) -> tuple[bytes, list[tuple[Keypair, bytes]], list[Entity]]:
    """Q = [S0], then U1 → [S1], U2 → [S2], U3 → [S3], each signed by the set
    before it. Returns ``(quorum_id, [(kp, hash)] for S0..S3, [U1, U2, U3])``.
    """
    sets = [_signer(salt + i) for i in range(4)]
    for kp, _ in sets:
        _bind_peer(ctx.pathway, kp)
    q = _quorum(ctx.pathway, [sets[0][1]], 1, salt=salt)

    updates: list[Entity] = []
    previous: bytes | None = None
    for i in range(1, 4):
        u = _update(
            ctx.pathway, q, [sets[i][1]], 1, supersedes=previous,
        )
        # Signed by the set the PREVIOUS event put in effect (item 29a).
        signer_kp, signer_h = sets[i - 1]
        _sign(ctx.pathway, signer_kp, signer_h, u.compute_hash())
        updates.append(u)
        previous = u.compute_hash()
    return q, sets, updates


# ---------------------------------------------------------------------------
# Item 32 — `find_live_head` follows a successor that heads a branch
# ---------------------------------------------------------------------------


class TestTheWalkFollowsABranch:
    """Item 32 `[MUST]`. ⭐ **Both rows were green on arrival here**, because
    this seat built the quorum walk as a branch recursion in the DRAFT 11 cut —
    from go's *"an update is a link only if its predecessor is itself a link"*
    rather than from §5.3's filter, which is the half arch's text had not yet
    restated. go asked us to check rather than build (`-11-02-e` §1).
    """

    def test_quorum_chain_of_three_walked_to_its_head(self):
        """S3's statement verifies as Q's; S0's, S1's and S2's do not.

        ⛔ **On §5.3's landed filter, read as written, this answers the quorum
        ENTITY's set** with no revocation anywhere: `is_attestation_live` is
        false for U1 and U2 (each has a live successor, §4.3's transitive
        limb), so a walk keeping only live successors drops every link but the
        last, finds the chain's start not live, and falls back to S0. Any chain
        of three rolled a quorum back to the set it was created with, and TV-A4
        has been unsatisfiable on the literal text since §4.3 became
        transitive.

        ⚠ **But that mutation is INERT at this seat, so this row is not
        evidence** — the module docstring says why: `default_admissible` cannot
        find a quorum update admissible from inside the quorum walk, so U2 is
        never *not* live and the filter never fires. Kept as the positive
        statement of item 32's answer, not as its discriminator. The row that
        discriminates is `test_quorum_retired_set_cannot_roll_the_chain_back`.
        """
        ctx = _make_ctx()
        q, sets, _updates = _chain_of_three(ctx, 5001)

        assert current_signer_set(q, ctx.handler)[0] == [sets[3][1]]

        for idx, (kp, h) in enumerate(sets):
            subject = _subject(ctx.pathway, f"three-{idx}".encode())
            _sign(ctx.pathway, kp, h, subject)
            result = _verify(ctx, subject, q)
            assert _body(result).get("valid") is (idx == 3), (
                f"S{idx}'s statement: only the head's set verifies as Q's"
            )

    def test_quorum_retired_set_cannot_roll_the_chain_back(self):
        """A revocation of U2 signed by **S2** leaves S3 holding the quorum.

        The walk passes *through* U2 because U3 heads a live branch above it
        (item 32), so a revocation by a set that no longer holds the quorum
        changes nothing. Item 29 already said the replaced set cannot revoke;
        this is the other half — the *installed* set's revocation is verified
        and still moves nothing while a later set holds the quorum.
        """
        ctx = _make_ctx()
        q, sets, updates = _chain_of_three(ctx, 5011)
        s2_kp, s2_h = sets[2]

        rev = _revocation(ctx.pathway, q, updates[1].compute_hash())
        _sign(ctx.pathway, s2_kp, s2_h, rev.compute_hash())

        assert current_signer_set(q, ctx.handler)[0] == [sets[3][1]]

    def test_the_control_runs_on_its_own_chain_and_gives_s2(self):
        """⚠ **go's trap, and it is worth the row on its own** (`-11-02-e` §2).

        The control for the row above is *S3 revokes U3 → S2 holds*, and it
        **MUST run on a fresh chain.** On the chain the previous row built,
        S2's revocation of U2 is still there and item 33 makes it final — so
        once S3 hands back past U3, S2's revocation takes effect too and the
        correct answer is **S1, not S2.** go's first test made exactly that
        mistake and go's code was right.

        So this row builds its own chain, and the row below asserts the
        same-chain answer, which is the one a shared fixture would have
        reported as a defect.
        """
        ctx = _make_ctx()
        q, sets, updates = _chain_of_three(ctx, 5021)
        s3_kp, s3_h = sets[3]

        rev = _revocation(ctx.pathway, q, updates[2].compute_hash())
        _sign(ctx.pathway, s3_kp, s3_h, rev.compute_hash())

        assert current_signer_set(q, ctx.handler)[0] == [sets[2][1]]

    def test_two_handbacks_on_one_chain_land_on_s1(self):
        """The same chain carrying **both** revocations answers S1.

        Not a separate ruling — it is items 32 and 33 composed, and it is here
        because it is the answer a reader expects to be S2. S3 hands back past
        U3; U2's own handback by S2 is final and already in the graph; so the
        walk settles on U1, and S1 holds.
        """
        ctx = _make_ctx()
        q, sets, updates = _chain_of_three(ctx, 5031)

        rev2 = _revocation(ctx.pathway, q, updates[1].compute_hash())
        _sign(ctx.pathway, sets[2][0], sets[2][1], rev2.compute_hash())
        rev3 = _revocation(ctx.pathway, q, updates[2].compute_hash())
        _sign(ctx.pathway, sets[3][0], sets[3][1], rev3.compute_hash())

        assert current_signer_set(q, ctx.handler)[0] == [sets[1][1]]


# ---------------------------------------------------------------------------
# Item 33 — a quorum's revocation of its own event is final
# ---------------------------------------------------------------------------


class TestAQuorumsOwnRevocationIsFinal:
    """Item 33 `[MUST]`: R counts by its own `not_before`/`expires_at` alone.
    **No statement about R counts, and no verifier runs for one.**
    """

    def test_quorum_own_revocation_is_final(self):
        """Q = [F], U to [N], R of U signed by N → F holds. A revocation of R
        signed by N leaves F holding, **not** N.

        ⛔ **Reversing R hands the quorum to a set its own members
        withdrew.** N revoked its own update, which is N handing control back,
        and the usual reason to hand back is that N's keys are no longer
        trusted. A statement that reverses it is item 31's takeover by another
        road. The set that holds the quorum after R reaches any set it wants by
        a **successor**, which it is entitled to sign.
        """
        ctx = _make_ctx()
        f_kp, f_h = _signer(6001)
        n_kp, n_h = _signer(6002)
        for kp in (f_kp, n_kp):
            _bind_peer(ctx.pathway, kp)
        q = _quorum(ctx.pathway, [f_h], 1, salt=6001)

        u = _update(ctx.pathway, q, [n_h], 1)
        _sign(ctx.pathway, f_kp, f_h, u.compute_hash())
        assert current_signer_set(q, ctx.handler)[0] == [n_h]

        r = _revocation(ctx.pathway, q, u.compute_hash())
        _sign(ctx.pathway, n_kp, n_h, r.compute_hash())
        assert current_signer_set(q, ctx.handler)[0] == [f_h]

        # R′ — a revocation of R, correctly signed by N, the set that holds
        # the quorum nowhere now. It is not a candidate for anything.
        r_prime = _revocation(ctx.pathway, q, r.compute_hash())
        _sign(ctx.pathway, n_kp, n_h, r_prime.compute_hash())

        assert current_signer_set(q, ctx.handler)[0] == [f_h], (
            "item 33: no statement about a quorum's own revocation counts"
        )

    def test_quorum_own_revocation_resolves_no_set_to_judge_it(self):
        """⭐ **The construction, not the answer** — go `-11-02-e` §3.

        At this seat the row above passed *before* item 33 was built, because
        the recursion that would have judged R′ opened with
        `_set_in_effect(R)`, which is `None` for anything whose `kind` is not a
        quorum event, and returned `False` before looking anything up. **The
        row cannot tell that from finality.** So this one asserts what item 33
        actually requires: **no verifier runs for a statement about R.**

        ⚠ The distinction is not academic. *Answered correctly by a helper two
        call sites away* survives until someone makes that helper more
        general — and a `_set_in_effect` that learned to read one more kind
        would have silently reopened the takeover.
        """
        ctx = _make_ctx()
        f_kp, f_h = _signer(6011)
        n_kp, n_h = _signer(6012)
        for kp in (f_kp, n_kp):
            _bind_peer(ctx.pathway, kp)
        q = _quorum(ctx.pathway, [f_h], 1, salt=6011)

        u = _update(ctx.pathway, q, [n_h], 1)
        _sign(ctx.pathway, f_kp, f_h, u.compute_hash())
        r = _revocation(ctx.pathway, q, u.compute_hash())
        _sign(ctx.pathway, n_kp, n_h, r.compute_hash())
        r_prime = _revocation(ctx.pathway, q, r.compute_hash())
        _sign(ctx.pathway, n_kp, n_h, r_prime.compute_hash())

        judged: list[bytes] = []
        original = quorum_module._verifies_over

        def _spy(event, ctx_, judging_set, **kwargs):
            judged.append(event.compute_hash())
            return original(event, ctx_, judging_set, **kwargs)

        quorum_module._verifies_over = _spy
        try:
            assert current_signer_set(q, ctx.handler)[0] == [f_h]
        finally:
            quorum_module._verifies_over = original

        assert r.compute_hash() in judged, (
            "the control: R itself IS judged, over the set U installed"
        )
        assert r_prime.compute_hash() not in judged, (
            "item 33: no verifier runs for a statement about R, so the set "
            "that would judge R′ is never resolved"
        )

    def test_an_expired_revocation_does_not_kill_its_event(self):
        """R counts by **its own fields**, which is the other half of item 33.

        `not_before` in the future is R not yet in force, so U stands and N
        holds. A row that only pinned *nothing reverses R* would pass over an
        implementation that ignored R's temporal fields entirely.
        """
        ctx = _make_ctx()
        f_kp, f_h = _signer(6021)
        n_kp, n_h = _signer(6022)
        for kp in (f_kp, n_kp):
            _bind_peer(ctx.pathway, kp)
        q = _quorum(ctx.pathway, [f_h], 1, salt=6021)

        u = _update(ctx.pathway, q, [n_h], 1)
        _sign(ctx.pathway, f_kp, f_h, u.compute_hash())

        future = make_attestation(
            attesting=q, attested=u.compute_hash(),
            properties={"kind": KIND_REVOCATION},
            not_before=2_000_000_000_000,
        )
        _bootstrap(
            ctx.pathway, quorum_event_path(q, future.compute_hash()), future,
        )
        _sign(ctx.pathway, n_kp, n_h, future.compute_hash())

        assert current_signer_set(q, ctx.handler)[0] == [n_h]


# ---------------------------------------------------------------------------
# Item 34 — the keeper on the sync path keeps for the RESOLVED set
# ---------------------------------------------------------------------------


def _identity_resolved_member(
    ctx: Ctx, *, salt: int,
) -> tuple[bytes, Keypair, bytes]:
    """A member reference I — a 1-of-1 quorum — resolving through a signed
    controller cert to controller key ``ctrl``.

    Returns ``(member_quorum_id, ctrl_kp, ctrl_hash)``.
    """
    member_kp, member_h = _signer(salt)
    _bind_peer(ctx.pathway, member_kp)
    member_quorum = _quorum(ctx.pathway, [member_h], 1, salt=salt)

    ctrl_kp, ctrl_h = _signer(salt + 1)
    _bind_peer(ctx.pathway, ctrl_kp)
    cert = make_attestation(
        attesting=member_quorum, attested=ctrl_h,
        properties={
            "kind": KIND_IDENTITY_CERT,
            "function": FUNCTION_CONTROLLER,
            "mode": MODE_PUBLIC,
        },
    )
    _bootstrap(ctx.pathway, cert_public_path(cert.compute_hash()), cert)
    _sign(ctx.pathway, member_kp, member_h, cert.compute_hash())
    return member_quorum, ctrl_kp, ctrl_h


def _identity_resolved_group(
    ctx: Ctx, *, salt: int,
) -> tuple[bytes, Keypair, bytes, bytes]:
    """G = [I] in `identity-resolved` mode, I resolving to controller `ctrl`.

    Returns ``(group_id, ctrl_kp, ctrl_hash, member_quorum_id)``.
    """
    member_quorum, ctrl_kp, ctrl_h = _identity_resolved_member(ctx, salt=salt)
    group = _quorum(
        ctx.pathway, [member_quorum], 1,
        signer_resolution=RESOLUTION_IDENTITY_RESOLVED, salt=salt + 2,
    )
    register_identity_resolved_resolver(ctx.handler)
    return group, ctrl_kp, ctrl_h, member_quorum


class TestTheKeeperKeepsForTheResolvedSet:
    """Item 34 `[MUST]`, and go's **S-39**, which asked this seat for one grep:
    *"what set does your sync-path keeper for a quorum-update keep for under
    identity-resolved?"*

    ⛔ **The answer was the member REFERENCES, and that is a defect** — the
    mirror of the one go found at itself (`199e390`). The reader resolves and
    looks for signatures by the resolved controller keys; the keeper kept for
    the unresolved members; so nothing a reader counts was kept and **a signed
    update of an identity-resolved group silently never took effect.**

    ⚠ **No wire row at any seat can see it.** Every passing identity-resolved
    check verifies an *ordinary* attestation, which goes through
    `current_signer_set` and therefore resolves. Only a quorum's **own event**
    takes item 29's read-from-fields branch, and only a non-`concrete` mode
    makes the two sets differ.
    """

    def test_quorum_sync_keeper_keeps_for_the_resolved_set(self):
        """The entitled signers of a group's own `quorum-update` are the
        members' **controllers**, not the member references."""
        ctx = _make_ctx()
        group, _ctrl_kp, ctrl_h, member_quorum = _identity_resolved_group(
            ctx, salt=7001,
        )
        _, new_h = _signer(7011)

        update = _update(ctx.pathway, group, [new_h], 1)
        entitled = entitled_signers_for(ctx.handler, update)

        assert ctrl_h in entitled, (
            "item 34: the keeper keeps for the set resolved by the quorum's "
            "mode — the controller's key is what a reader counts"
        )
        assert member_quorum not in entitled, (
            "the member REFERENCE signs nothing and holds no key; keeping for "
            "it keeps nothing"
        )

    def test_a_signed_update_of_an_identity_resolved_group_takes_effect(self):
        """The behavioural half: the update's signature survives the request
        that carried it, so the walk finds it at read time and the group
        rotates.

        ⭐ **This is the row that fails when the keeper keeps for the wrong
        set**, and it fails as *the group never rotated* — a silence, not a
        refusal, which is why it needed a grep to find.

        ⚠ **The NEW set is a member reference too**, because the group's mode
        resolves whatever set is in effect. A first draft of this row named a
        bare peer hash as the new signer and the group rotated to the **empty**
        set — the update had taken effect and the row still read red, which is
        the fixture reporting a defect that is not there.
        """
        ctx = _make_ctx()
        group, ctrl_kp, ctrl_h, _member_quorum = _identity_resolved_group(
            ctx, salt=7021,
        )
        new_member, _new_ctrl_kp, new_ctrl_h = _identity_resolved_member(
            ctx, salt=7031,
        )

        update = make_attestation(
            attesting=group, attested=group,
            properties={
                "kind": KIND_QUORUM_UPDATE,
                "new_signers": [new_member],
                "new_threshold": 1,
            },
        )
        signature = create_signature_entity(
            ctrl_kp, update.compute_hash(), ctrl_h,
        )

        # Item 44: the resource names the quorum, never the derived event path.
        ctx.handler.resource_targets = [quorum_entity_path(group)]
        result = asyncio.run(
            quorum_handler(
                "system/quorum", "update",
                {"data": {
                    "quorum_id": group,
                    "new_signers": [new_member],
                    "new_threshold": 1,
                    "included": [signature.to_dict()],
                }},
                ctx.handler,
            ),
        )
        assert result["status"] == 200, result
        assert current_signer_set(group, ctx.handler)[0] == [new_ctrl_h], (
            "the kept signature must be the one the walk counts at read time"
        )

    def test_concrete_mode_is_unchanged_by_the_resolution(self):
        """The control that says the fix is not a rewrite: under `concrete`
        the resolver is the identity function, so the entitled set is the
        member list exactly as before.
        """
        ctx = _make_ctx()
        f_kp, f_h = _signer(7041)
        _bind_peer(ctx.pathway, f_kp)
        q = _quorum(ctx.pathway, [f_h], 1, salt=7041)
        _, new_h = _signer(7051)

        update = _update(ctx.pathway, q, [new_h], 1)
        assert entitled_signers_for(ctx.handler, update) == [f_h, q]


# ---------------------------------------------------------------------------
# Item 36 — `configure` ignores an unverified controller
# ---------------------------------------------------------------------------


class TestConfigureIgnoresAnUnverifiedController:
    """Item 36 `[MUST]`: phase 2 enumerates **verified** live controllers;
    phase 3 and `403 controller_invalid` are retired.
    """

    def test_identity_configure_ignores_an_unverified_controller(self):
        """A genuine controller cert and an unsigned one under the trusted
        quorum → `200`, with a capability for the **genuine** controller only.

        ⚠ **This row was GREEN on arrival here, and it stays green under the
        mutation that restores phase 3** — so it is not what establishes item
        36 at this seat. Phase 2's enumeration has applied identity's
        `admissible` since the DRAFT 11 cut, so the unsigned cert never reached
        phase 3 to be refused by it.

        ⛔ **The defect item 36 describes was real and it is go's measurement,
        not ours.** Phase 3 iterated the enumeration and aborted the whole call
        on the first cert that failed, so under a liveness-only enumeration one
        unsigned attestation — which anyone able to write where the index looks
        can bind — refused `configure` for every genuine controller too: a
        presence-based veto, no caps issued, no peer-config persisted, and the
        error naming the attacker's own junk. The row is kept because it pins
        the *answer* item 36 requires; `test_the_403_is_retired_from_the_source`
        is what pins the retirement.
        """
        ctx = _make_ctx(pattern="system/identity")
        q_kp, q_h = _signer(8001)
        _bind_peer(ctx.pathway, q_kp)
        quorum_id = _quorum(ctx.pathway, [q_h], 1, salt=8001)

        genuine_kp, genuine_h = _signer(8002)
        _bind_peer(ctx.pathway, genuine_kp)
        genuine = make_attestation(
            attesting=quorum_id, attested=genuine_h,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_PUBLIC,
            },
        )
        _bootstrap(ctx.pathway, cert_public_path(genuine.compute_hash()), genuine)
        _sign(ctx.pathway, q_kp, q_h, genuine.compute_hash())

        forged_kp, forged_h = _signer(8003)
        _bind_peer(ctx.pathway, forged_kp)
        unsigned = make_attestation(
            attesting=quorum_id, attested=forged_h,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_PUBLIC,
            },
        )
        _bootstrap(ctx.pathway, cert_public_path(unsigned.compute_hash()), unsigned)
        # No signature bound for `unsigned`.

        result = asyncio.run(
            identity_handler(
                "system/identity", "configure",
                {"data": {
                    "trusts_quorum": quorum_id,
                    "controller_grants": [{"path": "*", "ops": ["*"]}],
                }},
                ctx.handler,
            ),
        )
        assert result["status"] == 200, result
        data = _body(result)
        assert data.get("peer_config") is not None

        minted = data.get("local_peer_to_controller_caps") or []
        assert len(minted) == 1, (
            f"one cap, for the genuine controller only: {minted}"
        )

        # And the key nobody vouched for holds nothing.
        cap_prefix = "system/capability/grants/identity/peer-to-controller/"
        bound = list(ctx.pathway.entity_tree.list_prefix(cap_prefix))
        assert len(bound) == 1, bound

    def test_the_403_is_retired_from_the_source(self):
        """⚠ **The retirement is a negative, so a behavioural row cannot pin
        it.** Every input that used to reach `403 controller_invalid` is now
        excluded by phase 2, so no request can distinguish *the phase is gone*
        from *the phase is unreachable today* — and an unreachable check is
        exactly what a later seat restores as "defense in depth".
        """
        from entity_handlers import identity as identity_module

        source = inspect.getsource(identity_module.handle_configure)
        assert '403, "controller_invalid"' not in source, (
            "item 36 retires phase 3 and the code with it; the enumeration in "
            "phase 2 is the whole of the check"
        )


# ---------------------------------------------------------------------------
# Item 38 — a forked chain's answer on the wire
# ---------------------------------------------------------------------------


class TestTheForkAnswerOnTheWire:
    """Item 38 `[MUST]`: QUORUM gains §6.6 with one row, `409
    quorum_chain_forked`. `:verify` answers a read, not a refusal.
    """

    def _forked(self, ctx: Ctx, salt: int) -> tuple[bytes, bytes, int]:
        f_kp, f_h = _signer(salt)
        _, a_h = _signer(salt + 1)
        _, b_h = _signer(salt + 2)
        _bind_peer(ctx.pathway, f_kp)
        q = _quorum(ctx.pathway, [f_h], 1, salt=salt)
        for other in (a_h, b_h):
            u = _update(ctx.pathway, q, [other], 1)
            _sign(ctx.pathway, f_kp, f_h, u.compute_hash())
        return q, f_h, 1

    def test_quorum_fork_answer_on_the_wire(self):
        """`:verify` → `200 {valid: false, signed_by: [], reason}`, and an
        initial `:publish` → `409 quorum_chain_forked`.

        ⚠ **The `409` is the half that moved here.** This seat answered `400
        current_signer_set_failed`, deliberately, because `quorum_chain_forked`
        was in no specification's code set and core §3.3's *Default-code force*
        makes an undefined spelling non-conformant. The ask was routed as
        SA-PY-101 rather than the code invented, and item 38 pinned both the
        status and the spelling — which is also why the three seats answered
        this one write three different ways until now.
        """
        ctx = _make_ctx()
        q, f_h, threshold = self._forked(ctx, 9001)

        verified = _verify(ctx, _subject(ctx.pathway, b"fork"), q)
        assert verified["status"] == 200
        assert _body(verified).get("valid") is False
        assert _body(verified).get("signed_by") == []
        assert _body(verified).get("reason") == "quorum_chain_forked"

        published = _publish(ctx, q, [f_h], threshold)
        assert published["status"] == 409, published
        assert _body(published).get("code") == "quorum_chain_forked"
        assert _body(published).get("quorum_id") == q

    def test_the_control_an_unforked_chain_publishes_and_verifies(self):
        """Control: one update, no fork → `:verify` is `valid: true` **with no
        `reason`**, and the initial `:publish` is `200`.

        ⭐ `reason` is *"present only when no set is determined"* (item 38), so
        a peer that attached it unconditionally would pass the row above and
        fail here.
        """
        ctx = _make_ctx()
        f_kp, f_h = _signer(9011)
        n_kp, n_h = _signer(9012)
        for kp in (f_kp, n_kp):
            _bind_peer(ctx.pathway, kp)
        q = _quorum(ctx.pathway, [f_h], 1, salt=9011)

        u = _update(ctx.pathway, q, [n_h], 1)
        _sign(ctx.pathway, f_kp, f_h, u.compute_hash())

        subject = _subject(ctx.pathway, b"control")
        _sign(ctx.pathway, n_kp, n_h, subject)
        verified = _verify(ctx, subject, q)
        assert verified["status"] == 200
        assert _body(verified).get("valid") is True
        assert "reason" not in _body(verified)
        assert _body(verified).get("signed_by") == [n_h]

        assert _publish(ctx, q, [n_h], 1)["status"] == 200

    def test_signed_by_is_present_on_every_answer(self):
        """§6.4 requires `signed_by` on the result; go had omitted it when
        empty (`-11-02-e` §1). `[]` is an answer; absent is not.
        """
        ctx = _make_ctx()
        f_kp, f_h = _signer(9021)
        _bind_peer(ctx.pathway, f_kp)
        q = _quorum(ctx.pathway, [f_h], 1, salt=9021)

        # Nothing signed the subject at all — valid: false, with the field.
        verified = _verify(ctx, _subject(ctx.pathway, b"unsigned"), q)
        assert verified["status"] == 200
        assert _body(verified).get("valid") is False
        assert _body(verified).get("signed_by") == []


# ---------------------------------------------------------------------------
# Item 39 — a signer set is resolved once
# ---------------------------------------------------------------------------


class TestASignerSetIsResolvedOnce:
    """Item 39 `[MUST]`. Fixed at this seat last round — it was the blocker
    that made every identity-resolved row fail at its *signed* control — and
    the row is here so the DRAFT 12 module measures its own column.
    """

    def test_identity_resolved_quorum_verifies_once_resolved(self):
        """K controllers' signatures verify; K − 1 do not."""
        ctx = _make_ctx()
        group, ctrl_kp, ctrl_h, _ = _identity_resolved_group(ctx, salt=10_001)

        signed = _subject(ctx.pathway, b"resolved-once")
        _sign(ctx.pathway, ctrl_kp, ctrl_h, signed)
        assert _body(_verify(ctx, signed, group)).get("valid") is True

        # K − 1 = 0 signatures.
        unsigned = _subject(ctx.pathway, b"resolved-none")
        assert _body(_verify(ctx, unsigned, group)).get("valid") is False

    def test_verify_k_of_n_resolves_nothing_of_its_own(self):
        """⭐ **The construction.** `verify_k_of_n_signatures` takes a resolved
        set; a caller that hands it `current_signer_set`'s output *and* the
        resolver asks for the controller **of a controller's peer hash**, finds
        none, and drops every slot. Under `concrete` the resolver returns its
        input, so the defect looked like an identity one.

        ⚠ **Walked over the AST, keyed to the CALLEE.** A grep for
        `resolver=resolver` reddens on `_resolve_slots(…, resolver=resolver)`,
        which is the resolution itself and is exactly right — *"a gate must be
        able to tell a sanctioned call from a smuggled one"*, and the
        discriminator here is which function is being called, not which keyword
        appears.
        """
        signature = inspect.signature(quorum_module.verify_k_of_n_signatures)
        assert "resolver" in signature.parameters, (
            "the parameter still exists for callers holding an UNRESOLVED set"
        )

        smuggled: list[int] = []
        tree = ast.parse(textwrap.dedent(
            inspect.getsource(quorum_module._verifies_over)
        ))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            callee = getattr(node.func, "id", None) or getattr(
                node.func, "attr", None
            )
            if callee != "verify_k_of_n_signatures":
                continue
            if any(kw.arg == "resolver" for kw in node.keywords):
                smuggled.append(node.lineno)
        assert not smuggled, (
            f"item 39: `_verifies_over` hands a set already resolved by "
            f"`_resolve_slots` to `verify_k_of_n_signatures` at line(s) "
            f"{smuggled} together with the resolver, which resolves every "
            "member a second time — the controller OF a controller's peer "
            "hash, which is nothing, so every slot drops"
        )


# ---------------------------------------------------------------------------
# Item 40 — what an ambiguously claimed party decides
# ---------------------------------------------------------------------------


class TestAPeerIsJudgedByItsKey:
    """Item 40 `[MUST]`. ⭐ **Conformant by construction at this seat, and the
    reason is that the mechanism item 40 constrains does not exist here.**

    Item 40 orders item 26's reading: a party `resolve_peer` resolves is
    verified single-sig and **no verifier's `claims` is consulted for it**; a
    party two verifiers claim is undecidable and nothing tracing to it
    verifies. This peer has **no verifier-claims registry**: `verified_as_party`
    asks `is_quorum_id`, which requires a `system/quorum` entity bound at the
    hash's own canonical path. A hash names one entity, so the two arms are
    disjoint by construction and no party can be claimed twice.

    ⚠ **Declared rather than left implied.** *No registry* and *a registry
    that happens to agree today* are the same on every wire row, and the next
    seat to add an extension-registered verifier here is the one who needs to
    know item 40 is the rule it has to meet.
    """

    def test_a_plain_peer_is_judged_single_sig(self):
        """A peer's own statement verifies by its key, with QUORUM installed
        and resolvers registered."""
        ctx = _make_ctx()
        peer_kp, peer_h = _signer(11_001)
        _bind_peer(ctx.pathway, peer_kp)
        register_identity_resolved_resolver(ctx.handler)

        statement = make_attestation(
            attesting=peer_h, attested=peer_h,
            properties={"kind": "test-claim"},
        )
        _bootstrap(
            ctx.pathway,
            f"system/attestation/{statement.compute_hash().hex()}",
            statement,
        )
        _sign(ctx.pathway, peer_kp, peer_h, statement.compute_hash())

        from entity_handlers.attestation import verify_attestation_signature

        assert verify_attestation_signature(statement, ctx.handler) is True

    def test_a_peer_hash_is_not_a_quorum_id(self):
        """The disjointness, asserted: `is_quorum_id` is false for a bound
        peer identity, so the K-of-N arm is unreachable for a peer and no
        `claims` lookup stands between them.
        """
        ctx = _make_ctx()
        peer_kp, peer_h = _signer(11_011)
        _bind_peer(ctx.pathway, peer_kp)
        q = _quorum(ctx.pathway, [peer_h], 1, salt=11_011)

        from entity_handlers.quorum import is_quorum_id

        assert is_quorum_id(q, ctx.handler) is True
        assert is_quorum_id(peer_h, ctx.handler) is False

    def test_no_claims_registry_exists_to_consult(self):
        """The negative, over the source — the only form this can take.

        A `claims`-based dispatch is what item 40 orders; if one is ever added
        here it must read `resolve_peer` first, and this row is what fails to
        say so.
        """
        source = inspect.getsource(quorum_module)
        assert "def claims" not in source
        from entity_handlers import attestation as attestation_module

        assert "claims" not in inspect.getsource(
            attestation_module.verified_as_party
        ), (
            "item 40: no verifier's `claims` is consulted for a peer — a "
            "peer's statement is judged by its key, and a verifier cannot "
            "take that over"
        )


# ---------------------------------------------------------------------------
# F200 — `tree:put` admits before it checks a precondition
# ---------------------------------------------------------------------------


class TestAdmissionPrecedesThePreconditions:
    """arch's **F200**, carried as DRAFT 12's `tree:put` row: *"admission first
    (a check on the request alone: decode, `content_hash` present, hash
    matches), **then** the path check (403), **then** `expected_hash` (409),
    then for a removal whether a binding exists (404)."*
    """

    def _put(
        self, ctx: Ctx, path: str, entity_data: Any, **extra: Any,
    ) -> dict[str, Any]:
        from entity_handlers.tree import tree_handler

        return asyncio.run(
            tree_handler(
                "system/tree", "put",
                {"data": {"path": path, "entity": entity_data, **extra}},
                ctx.handler,
            ),
        )

    def _writable_ctx(self) -> Ctx:
        """A ctx whose caller may write — the rows below are about the order of
        the checks AFTER authorization, so the `403` must not be in the way."""
        ctx = _make_ctx(pattern="system/tree")
        permissive = {
            "grants": [{
                "handlers": {"include": ["*"]},
                "resources": {"include": ["*"]},
                "operations": {"include": ["*"]},
            }],
        }
        ctx.handler.handler_grant = permissive
        ctx.handler.caller_capability = permissive
        return ctx

    def test_admission_precedes_the_expected_hash_precondition(self):
        """A tampered entity with a **stale** `expected_hash` is `400`, not
        `409`.

        ⛔ **Both refusals carry the token `hash_mismatch`, and they are
        different rows** — Appendix A's row 2 and row 3. Answering `409` told
        the caller *you lost a CAS race, retry* about a submission that was
        never admissible and fails identically on every retry. Admission is a
        question about the **request alone**; it reads no tree state, so
        nothing about the receiver's state can legitimately answer first.
        """
        ctx = self._writable_ctx()
        path = f"/{ctx.keypair.peer_id}/app/f200"

        seed = Entity(type="app/probe", data={"v": "seed"})
        assert self._put(ctx, path, seed.to_dict())["status"] == 200

        tampered = seed.to_dict()
        tampered["data"] = {"v": "tampered"}  # hash now describes nothing

        stale = Entity(type="app/probe", data={"v": "stale"}).compute_hash()
        result = self._put(ctx, path, tampered, expected_hash=stale)

        assert result["status"] == 400, result
        assert _body(result).get("code") == "hash_mismatch"

    def test_the_two_rows_stay_distinct(self):
        """The discriminating pair. A peer that answered `400` to everything
        would pass the row above and fail here: a **well-formed** entity with a
        stale `expected_hash` is still Appendix A row 3's `409`.
        """
        ctx = self._writable_ctx()
        path = f"/{ctx.keypair.peer_id}/app/f200b"

        seed = Entity(type="app/probe", data={"v": "seed"})
        assert self._put(ctx, path, seed.to_dict())["status"] == 200

        update = Entity(type="app/probe", data={"v": "update"})
        stale = Entity(type="app/probe", data={"v": "stale"}).compute_hash()
        result = self._put(
            ctx, path, update.to_dict(), expected_hash=stale,
        )

        assert result["status"] == 409, result
        assert _body(result).get("code") == "hash_mismatch"

    def test_a_malformed_entity_is_refused_before_a_cas_create_conflict(self):
        """The zero-hash arm of the same ordering: a CAS-create against a
        **bound** path is `409`, but a non-decoding entity is `400` first.
        """
        ctx = self._writable_ctx()
        path = f"/{ctx.keypair.peer_id}/app/f200c"

        seed = Entity(type="app/probe", data={"v": "seed"})
        assert self._put(ctx, path, seed.to_dict())["status"] == 200

        result = self._put(
            ctx, path, {"type": "app/probe"},  # no data, no content_hash
            expected_hash=b"\x00" * 33,
        )
        assert result["status"] == 400, result
        assert _body(result).get("code") == "invalid_request"

    def test_the_path_check_comes_before_admission(self):
        """⭐ **RULED, and this seat's hold row became the rule's row** — core
        D DRAFT 3 item 2: *"the path check (§5.4), then, for a write, `put`
        admission, then the `expected_hash` precondition, then, for a removal,
        whether a binding is at the path."*

        This row was `test_the_path_check_deliberately_stays_above_admission`,
        a declared position on an unruled question, and arch's `A-G-02f-1` /
        `PY-42` closed it **our way** — then withdrew the F200 ruling that had
        read *"After admission"* as admission-first, which go had followed and
        has since moved back.

        ⚠ **Arch's reason is not the one we argued, and the difference is worth
        keeping.** We argued a leak (a caller that may not write `P` learns
        whether `P` is bound). Arch: *"py's reachability argument is not the
        reason: a caller refused at the path has already passed dispatch scope,
        so a `400` tells it nothing it lacked. The reason is the order"* —
        core §5.2 runs every authority step before the handler judges
        `params.data`, the path check is the handler's authority step (§6.3,
        *not a secondary check*), and it reads no part of `entity`. **We were
        right about the answer and wrong about why**, which is the shape to
        notice: a position defended on a property the rule does not turn on
        survives only as long as the answers coincide.

        ⚠ **Not on the wire, at any seat.** go's §4: the row needs a caller
        whose dispatch grant covers `P` while the tree handler's serve bound
        does not, and a stock peer exposes no way to narrow `system/tree`'s
        serve bound — so a wire row would pass everywhere whichever order the
        handler used. go drives it in-process and asked arch how a check set
        should reach it. Here §6.7 makes the handler's own check *the*
        enforcement, so this in-process row is the enforcement point itself.
        """
        ctx = _make_ctx(pattern="system/tree")
        tampered = Entity(type="app/probe", data={"v": "seed"}).to_dict()
        tampered["data"] = {"v": "tampered"}

        result = self._put(ctx, "someone-else/app/f200d", tampered)
        assert result["status"] == 403, result
        assert _body(result).get("code") == "capability_denied"

        # **Control** (D §4): the same submission from a caller that MAY write
        # the path is `400 hash_mismatch`. Without it the row above passes on a
        # peer that answers `403` to every tampered entity.
        writable = self._writable_ctx()
        control = self._put(
            writable, f"/{writable.keypair.peer_id}/app/f200e", tampered,
        )
        assert control["status"] == 400, control
        assert _body(control).get("code") == "hash_mismatch"


# ---------------------------------------------------------------------------
# Item 37 — a cache is permitted, not required
# ---------------------------------------------------------------------------


def test_a_cached_answer_is_what_a_fresh_walk_returns():
    """Item 37 `[MUST]`: *"An implementation MAY cache `current_signer_set`; a
    cached answer MUST be what a fresh walk returns at that call."*

    ⭐ Nothing to build — item 37 relaxes a *"MUST cache"* to a MAY, and this
    seat's cache already holds the **unresolved** pair (item 27), so the
    resolver runs at every call. The row is here because *the contract is on
    answers* is the property a cache can silently break: a late-signed update
    must take effect without anything invalidating the entry.
    """
    ctx = _make_ctx()
    f_kp, f_h = _signer(12_001)
    n_kp, n_h = _signer(12_002)
    for kp in (f_kp, n_kp):
        _bind_peer(ctx.pathway, kp)
    q = _quorum(ctx.pathway, [f_h], 1, salt=12_001)

    u = _update(ctx.pathway, q, [n_h], 1)
    # Read first, so an entry exists for the pre-signature answer.
    assert current_signer_set(q, ctx.handler)[0] == [f_h]

    _sign(ctx.pathway, f_kp, f_h, u.compute_hash())
    assert current_signer_set(q, ctx.handler)[0] == [n_h], (
        "a cached answer must be what a fresh walk returns at that call"
    )


def test_a_forked_chain_raises_rather_than_answering():
    """QuorumChainForked is still the internal signal item 31 named; item 38
    only pins what the *wire* says about it."""
    ctx = _make_ctx()
    f_kp, f_h = _signer(12_011)
    _, a_h = _signer(12_012)
    _, b_h = _signer(12_013)
    _bind_peer(ctx.pathway, f_kp)
    q = _quorum(ctx.pathway, [f_h], 1, salt=12_011)
    for other in (a_h, b_h):
        u = _update(ctx.pathway, q, [other], 1)
        _sign(ctx.pathway, f_kp, f_h, u.compute_hash())

    with pytest.raises(QuorumChainForked) as exc:
        current_signer_set(q, ctx.handler)
    assert exc.value.quorum_id == q


# ---------------------------------------------------------------------------
# T-1b (POST-0.8.3.31-A §4, E8/E9) — case 3 judges only an own event's
# successor or revocation, and the walk reads only `quorum-update`
# ---------------------------------------------------------------------------


class TestT1bARetiredSetCannotSignAsTheQuorum:
    """Q{a} → U₁{b} → U₂{c}. ⭐ **Green on arrival** — go's 11-06-b class 1 and
    DRAFT 2's T-1b, checked here rather than built: `is_quorum_own_event`
    already admits only `quorum-update`/`quorum-publish` naming Q, and a
    revocation is judged by `attested`'s set. These rows hold it, including the
    E9 shape go's wire row does not drive yet.
    """

    def _chain(self, salt: int):
        ctx = _make_ctx()
        (a_kp, a), (b_kp, b), (c_kp, c) = (_signer(salt + i) for i in range(3))
        for kp in (a_kp, b_kp, c_kp):
            _bind_peer(ctx.pathway, kp)
        q = _quorum(ctx.pathway, [a], 1, salt=salt)
        u1 = _update(ctx.pathway, q, [b], 1)
        _sign(ctx.pathway, a_kp, a, u1.compute_hash())
        u2 = _update(ctx.pathway, q, [c], 1, supersedes=u1.compute_hash())
        _sign(ctx.pathway, b_kp, b, u2.compute_hash())
        ctx.quorum_ext.invalidate(q)
        assert current_signer_set(q, ctx.handler)[0] == [c]
        return ctx, q, (b_kp, b), (c_kp, c), u1, u2

    def test_an_app_kind_statement_naming_u1_is_not_the_quorums(self):
        """E8: *"Any other statement is the quorum's current statement and is
        judged by its current set (case 5), whatever its `supersedes` names."*"""
        from entity_handlers.attestation import verified_as_party

        ctx, q, (b_kp, b), _c, u1, _u2 = self._chain(19001)
        stmt = make_attestation(
            attesting=q, attested=q,
            properties={"kind": "app/claim"}, supersedes=u1.compute_hash(),
        )
        ctx.pathway.content_store.put(stmt)
        _sign(ctx.pathway, b_kp, b, stmt.compute_hash())
        assert verified_as_party(stmt, q, ctx.handler) is False

    def test_a_retired_sets_revocation_of_u2_naming_u1_is_refused(self):
        """A revocation is judged by `attested` (U₂'s set, [c]), never by its
        `supersedes` — else b rolls the quorum back, permanently (item 33)."""
        ctx, q, (b_kp, b), (_c_kp, c), u1, u2 = self._chain(19011)
        rev = make_attestation(
            attesting=q, attested=u2.compute_hash(),
            properties={"kind": KIND_REVOCATION}, supersedes=u1.compute_hash(),
        )
        _bootstrap(ctx.pathway, quorum_event_path(q, rev.compute_hash()), rev)
        _sign(ctx.pathway, b_kp, b, rev.compute_hash())
        ctx.quorum_ext.invalidate(q)
        assert current_signer_set(q, ctx.handler)[0] == [c]

    def test_the_control_cs_revocation_of_u2_hands_back_to_b(self):
        ctx, q, (_b_kp, b), (c_kp, c), u1, u2 = self._chain(19021)
        rev = make_attestation(
            attesting=q, attested=u2.compute_hash(),
            properties={"kind": KIND_REVOCATION}, supersedes=u1.compute_hash(),
        )
        _bootstrap(ctx.pathway, quorum_event_path(q, rev.compute_hash()), rev)
        _sign(ctx.pathway, c_kp, c, rev.compute_hash())
        ctx.quorum_ext.invalidate(q)
        assert current_signer_set(q, ctx.handler)[0] == [b]

    def test_e9_a_junk_kind_statement_attesting_u2_is_never_verified_by_the_walk(
        self, monkeypatch,
    ):
        """E9, in the shape DRAFT 2 §5 asks for: the junk statement **attests
        U₂** (the update the walk is at) and names U₁ in `supersedes`, so only
        the kind filter can exclude it. No verifier may run for it."""
        ctx, q, (b_kp, b), (_c_kp, c), u1, u2 = self._chain(19031)
        junk = make_attestation(
            attesting=q, attested=u2.compute_hash(),
            properties={"kind": "app/junk", "new_signers": [b], "new_threshold": 1},
            supersedes=u1.compute_hash(),
        )
        junk_hash = junk.compute_hash()
        _bootstrap(ctx.pathway, quorum_event_path(q, junk_hash), junk)
        _sign(ctx.pathway, b_kp, b, junk_hash)

        seen: list[bytes] = []
        real = quorum_module._verifies_over

        def spy(att, *args, **kwargs):
            seen.append(att.compute_hash())
            return real(att, *args, **kwargs)

        monkeypatch.setattr(quorum_module, "_verifies_over", spy)
        ctx.quorum_ext.invalidate(q)
        assert current_signer_set(q, ctx.handler)[0] == [c]
        assert seen, "teeth: the spy must see the walk's own verifications"
        assert junk_hash not in seen

    def test_e9_at_this_seat_a_junk_kind_statement_attesting_q_is_never_verified(
        self, monkeypatch,
    ):
        """⚠ **The row above cannot isolate the kind filter HERE**, and this
        one is why it is kept beside it. This seat's walk draws candidates from
        statements that attest Q (`find_attestations_targeting(q)`) and links
        them by `supersedes`, so a junk statement attesting U₂ is excluded by
        `attested` before the filter runs — mutating the filter leaves that row
        green. Attesting Q and superseding U₂ leaves kind as the only
        exclusion.

        ⚠ **Kind is gated TWICE here** — the walk's candidate filter and
        `_set_in_effect`, which returns no set for any kind but update and
        publish — so removing either one alone leaves this row green. Removing
        both turns it red (checked 2026-11-07). E9's MUST is met by the first."""
        ctx, q, (b_kp, b), (_c_kp, c), _u1, u2 = self._chain(19041)
        junk = make_attestation(
            attesting=q, attested=q,
            properties={"kind": "app/junk", "new_signers": [b], "new_threshold": 1},
            supersedes=u2.compute_hash(),
        )
        junk_hash = junk.compute_hash()
        _bootstrap(ctx.pathway, quorum_event_path(q, junk_hash), junk)
        _sign(ctx.pathway, _c_kp, c, junk_hash)  # signed by the CURRENT set

        seen: list[bytes] = []
        real = quorum_module._verifies_over

        def spy(att, *args, **kwargs):
            seen.append(att.compute_hash())
            return real(att, *args, **kwargs)

        monkeypatch.setattr(quorum_module, "_verifies_over", spy)
        ctx.quorum_ext.invalidate(q)
        assert current_signer_set(q, ctx.handler)[0] == [c]
        assert seen
        assert junk_hash not in seen
