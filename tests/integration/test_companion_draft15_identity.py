"""Companion DRAFT 15 — items 49, 54 and 55.

Built from arch's items 49–55 (`PROPOSAL-A-READER-THAT-DOES-NOT-FIND-A-
SIGNATURE-ASKS-FOR-IT-AND-THE-VERIFIER-IS-THE-SIGNER-S-KEY-TYPE.md` @
`5517333`, routed as arch `ROUTING-2026-11-04-a`), relayed to this seat as go
`ROUTING-2026-11-04-c` (`P-G-04c-1`, `P-G-04c-2`).

Row names match arch's §4 and go's §5 so a cross-impl report lines up.

⛔ **Items 54 and 55 are pre-existing holes in the LANDED IDENTITY text**,
found by adversarially reviewing this round's own draft rulings — twice, with
the second review breaking the first review's fix. Item 55 was live at every
seat, and measured live at this one from outside: go's row
`identity_d15_a_retirement_by_another_quorum_revokes_no_cap` revoked this
peer's local peer→controller cap with a retirement by a quorum that has no
authority over this identity.

⚠ **Item 49's row is here because this seat did NOT have item 49 built** while
reporting that it did. §9.4's check sat in front of an early `return True`, so
it **replaced** the current-set K-of-N rather than being added to it. Arch's
ruling table records *"py concurs as built"*, and we did, and we were wrong
about our own control flow.

⚠ **Each row builds its own fixture**: a red row that poisons shared state
reports a second failure that is not a second defect.
"""

from __future__ import annotations

import asyncio

from entity_handlers.attestation import make_attestation
from entity_handlers.identity import (
    FUNCTION_AGENT,
    FUNCTION_CONTROLLER,
    KIND_IDENTITY_CERT,
    KIND_RETIREMENT,
    KIND_ROTATION_HANDOFF,
    KIND_ROTATION_RECOVERY,
    MODE_INTERNAL,
    MODE_PUBLIC,
    cert_internal_path,
    cert_public_path,
    contacts_quorum_publish_path,
    identity_handler,
    identity_verify_cert,
)
from entity_handlers.quorum import publish_chain_head, quorum_event_path
from tests.identity_round_helpers import (
    bind_peer,
    bind_publish,
    body,
    bootstrap,
    cert,
    configure,
    grant,
    handler_ctx,
    lifecycle,
    make_ctx,
    process,
    quorum,
    revoke_event,
    sign,
    signer,
    update,
)


def _seed(ctx, q, handle, members, threshold, h_kp, *, salt=None):
    """A cached anchor for ``handle``, seeded the way item 54 requires: a
    publish by ``q`` that ``handle`` itself signed."""
    publish = bind_publish(
        ctx.pathway, q, [m[1] for m in members], threshold,
        published_handle=handle, salt=salt,
    )
    for kp, h in members:
        sign(ctx.pathway, kp, h, publish.compute_hash())
    sign(ctx.pathway, h_kp, handle, publish.compute_hash())
    assert process(ctx, publish)["status"] == 200
    tree = ctx.pathway.entity_tree
    assert tree.get(
        tree.normalize_uri(contacts_quorum_publish_path(handle)),
    ) == publish.compute_hash(), "the fixture's anchor must actually seed"
    return publish


# ===========================================================================
# Item 49 — a recovery passes BOTH anchors
# ===========================================================================


class TestARecoveryPassesBothAnchors:
    """Item 49: *"§9.4 is added to phase 1. It does not replace it."*"""

    def test_a_recovery_signed_only_by_the_cached_set_is_refused(self):
        """arch §4: *"A contact holding U, S → [N], and a cached publish naming
        S, receives a recovery signed by S only → refused."*

        ⛔⛔ **This is item 41's retired-set attack, moved to §9.4, and it was
        live here.** The old arm ran §9.4's K-of-N over the **cached** snapshot
        and then `return True`, so a contact that still caches a publish naming
        a set the quorum has since retired accepted that set's recovery of the
        handle. The current-set check is the only thing that refuses it, and it
        sat one line below an early return.
        """
        ctx = make_ctx()
        s_kp, s = signer(15_001)
        n_kp, n = signer(15_002)
        bind_peer(ctx.pathway, s_kp)
        bind_peer(ctx.pathway, n_kp)
        h_kp, handle = signer(15_003)
        bind_peer(ctx.pathway, h_kp)

        q = quorum(ctx.pathway, [s], 1, salt=15_001)
        # The cached anchor names S.
        _seed(ctx, q, handle, [(s_kp, s)], 1, h_kp)

        # The quorum then retires S for N.
        u = update(ctx.pathway, q, [n], 1)
        sign(ctx.pathway, s_kp, s, u.compute_hash())

        # The target cert, and S's recovery of it.
        old_cert = cert(
            ctx.pathway,
            attesting=q, attested=handle,
            function=FUNCTION_CONTROLLER, mode=MODE_PUBLIC,
            path=cert_public_path(
                make_attestation(
                    attesting=q, attested=handle,
                    properties={
                        "kind": KIND_IDENTITY_CERT,
                        "function": FUNCTION_CONTROLLER,
                        "mode": MODE_PUBLIC,
                    },
                ).compute_hash(),
            ),
            signers=[(s_kp, s)],
        )
        new_kp, new_key = signer(15_004)
        bind_peer(ctx.pathway, new_kp)
        recovery = lifecycle(
            ctx.pathway,
            kind=KIND_ROTATION_RECOVERY,
            attesting=q, attested=new_key,
            target_cert=old_cert, old_handle=handle,
            signers=[(s_kp, s)],
        )

        valid, reason = identity_verify_cert(recovery, ctx.handler)
        assert valid is False, (
            "a recovery signed only by the retired set the cached publish "
            "names must fail the CURRENT-set check"
        )
        assert reason == "k_of_n_failed", reason

    def test_a_recovery_signed_by_both_sets_is_accepted(self):
        """The control, and item 49's stated SHOULD: *"a recovery's signers
        SHOULD include K of the current set and K of the last published
        snapshot, so that it passes at either contact."*"""
        ctx = make_ctx()
        s_kp, s = signer(15_011)
        n_kp, n = signer(15_012)
        bind_peer(ctx.pathway, s_kp)
        bind_peer(ctx.pathway, n_kp)
        h_kp, handle = signer(15_013)
        bind_peer(ctx.pathway, h_kp)

        q = quorum(ctx.pathway, [s], 1, salt=15_011)
        _seed(ctx, q, handle, [(s_kp, s)], 1, h_kp)
        u = update(ctx.pathway, q, [n], 1)
        sign(ctx.pathway, s_kp, s, u.compute_hash())

        old_cert = cert(
            ctx.pathway,
            attesting=q, attested=handle,
            function=FUNCTION_CONTROLLER, mode=MODE_PUBLIC,
            path=cert_public_path(
                make_attestation(
                    attesting=q, attested=handle,
                    properties={
                        "kind": KIND_IDENTITY_CERT,
                        "function": FUNCTION_CONTROLLER,
                        "mode": MODE_PUBLIC,
                    },
                ).compute_hash(),
            ),
            signers=[(s_kp, s)],
        )
        new_kp, new_key = signer(15_014)
        bind_peer(ctx.pathway, new_kp)
        recovery = lifecycle(
            ctx.pathway,
            kind=KIND_ROTATION_RECOVERY,
            attesting=q, attested=new_key,
            target_cert=old_cert, old_handle=handle,
            # K of the current set (N) AND K of the cached snapshot (S).
            signers=[(n_kp, n), (s_kp, s)],
        )
        valid, reason = identity_verify_cert(recovery, ctx.handler)
        assert valid is True, reason


# ===========================================================================
# Item 55 — a lifecycle event answers to the reader's own anchor
# ===========================================================================


class TestALifecycleEventAnswersToTheReadersAnchor:
    """Item 55 — the security item, and the one that reached an identity's own
    agents."""

    def _victim(self, ctx, *, seed: int):
        """Quorum Q, handle h, Q's controller cert over h, configured."""
        q_kp, q_h = signer(seed)
        bind_peer(ctx.pathway, q_kp)
        q = quorum(ctx.pathway, [q_h], 1, salt=seed)
        h_kp, handle = signer(seed + 1)
        bind_peer(ctx.pathway, h_kp)
        probe = make_attestation(
            attesting=q, attested=handle,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_PUBLIC,
            },
        )
        ctrl_cert = cert(
            ctx.pathway,
            attesting=q, attested=handle,
            function=FUNCTION_CONTROLLER, mode=MODE_PUBLIC,
            path=cert_public_path(probe.compute_hash()),
            signers=[(q_kp, q_h)],
        )
        assert configure(ctx, q)["status"] == 200
        return q_kp, q_h, q, h_kp, handle, ctrl_cert

    def test_a_retirement_by_another_quorum_is_not_applied(self):
        """go's `identity_d15_a_retirement_by_another_quorum_revokes_no_cap`,
        in process.

        ⛔⛔ **Measured live at this seat from go's tree.** Q′ signs a
        retirement naming the victim's controller cert. It verified K-of-N over
        **Q′'s own** set, nothing tied `target_cert` to Q′, and the side effect
        revoked this peer's local peer→controller cap for the victim's key.
        """
        ctx = make_ctx()
        q_kp, q_h, q, h_kp, handle, ctrl_cert = self._victim(ctx, seed=15_101)

        # Q′ shares Q's signer, so K-of-N passes for it and only the anchor
        # can discriminate — go's §2 trap, stated for this row.
        rogue = quorum(ctx.pathway, [q_h], 1, salt=99_101)
        assert rogue != q
        retirement = lifecycle(
            ctx.pathway,
            kind=KIND_RETIREMENT,
            attesting=rogue, attested=handle,
            target_cert=ctrl_cert,
            signers=[(q_kp, q_h)],
        )
        valid, reason = identity_verify_cert(retirement, ctx.handler)
        assert valid is False
        assert reason == "not_this_readers_anchor", reason

        # Control: Q's own retirement of the same cert IS applied.
        own = lifecycle(
            ctx.pathway,
            kind=KIND_RETIREMENT,
            attesting=q, attested=handle,
            target_cert=ctrl_cert,
            signers=[(q_kp, q_h)],
        )
        valid, reason = identity_verify_cert(own, ctx.handler)
        assert valid is True, reason

    def test_the_root_grinding_control(self):
        """arch §4: *"**The root-grinding control:** Q′ also certifies the
        target's issuing key as its own controller, so a chain from the target
        ends at Q′ → still refused."*

        ⭐ **This is the row that fails an implementation of the WITHDRAWN
        rule**, which was arch's own first form and which this seat would have
        built if the second review had not broken it: *"the quorum at the root
        of the target's chain."* A quorum can certify any key, so the root is a
        claim anyone can add to.
        """
        ctx = make_ctx()
        q_kp, q_h, q, h_kp, handle, ctrl_cert = self._victim(ctx, seed=15_111)
        rogue = quorum(ctx.pathway, [q_h], 1, salt=99_111)

        # Q′ certifies the victim's handle as ITS controller, so a walk from
        # the target can terminate at Q′.
        rogue_probe = make_attestation(
            attesting=rogue, attested=handle,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_PUBLIC,
            },
        )
        cert(
            ctx.pathway,
            attesting=rogue, attested=handle,
            function=FUNCTION_CONTROLLER, mode=MODE_PUBLIC,
            path=cert_public_path(rogue_probe.compute_hash()),
            signers=[(q_kp, q_h)],
        )

        retirement = lifecycle(
            ctx.pathway,
            kind=KIND_RETIREMENT,
            attesting=rogue, attested=handle,
            target_cert=ctrl_cert,
            signers=[(q_kp, q_h)],
        )
        valid, reason = identity_verify_cert(retirement, ctx.handler)
        assert valid is False, (
            "a chain's root is not an authority: Q′ certifying the target's "
            "key must not make Q′ the anchor"
        )
        assert reason == "not_this_readers_anchor", reason

    def test_a_recovery_whose_old_handle_is_not_the_targets_attested(self):
        """arch §4: *"A recovery whose `old_handle` is not `target_cert`'s
        `attested` → `400`."*"""
        ctx = make_ctx()
        q_kp, q_h, q, h_kp, handle, ctrl_cert = self._victim(ctx, seed=15_121)
        _seed(ctx, q, handle, [(q_kp, q_h)], 1, h_kp)

        other_kp, other = signer(15_129)
        bind_peer(ctx.pathway, other_kp)
        new_kp, new_key = signer(15_128)
        bind_peer(ctx.pathway, new_kp)
        recovery = lifecycle(
            ctx.pathway,
            kind=KIND_ROTATION_RECOVERY,
            attesting=q, attested=new_key,
            target_cert=ctrl_cert,
            old_handle=other,  # NOT the target's `attested`
            signers=[(q_kp, q_h)],
        )
        valid, reason = identity_verify_cert(recovery, ctx.handler)
        assert valid is False
        assert reason == "old_handle_is_not_the_targets_attested", reason

    def test_an_absent_target_is_attestation_not_found(self):
        """Item 55: *"One that is not found is `404
        attestation_not_found`, and the event is not applied."* A different
        code from a verification failure, because the event is about an
        attestation this reader does not have."""
        ctx = make_ctx()
        q_kp, q_h, q, h_kp, handle, _ctrl = self._victim(ctx, seed=15_131)
        absent = make_attestation(
            attesting=q, attested=handle,
            properties={
                "kind": KIND_RETIREMENT,
                "target_cert": b"\x00" + b"Z" * 32,
            },
        )
        ctx.pathway.content_store.put(absent)
        sign(ctx.pathway, q_kp, q_h, absent.compute_hash())
        valid, reason = identity_verify_cert(absent, ctx.handler)
        assert valid is False
        assert reason == "attestation_not_found", reason

    def test_a_handoff_binds_its_attesting_to_the_targets_attested(self):
        """Item 55: *"A handoff's `attesting` MUST equal `target_cert`'s
        `attested`. The dual signature already requires that key, and the
        field is then not a second, unchecked claim."*"""
        ctx = make_ctx()
        q_kp, q_h, q, h_kp, handle, ctrl_cert = self._victim(ctx, seed=15_141)
        new_kp, new_key = signer(15_142)
        bind_peer(ctx.pathway, new_kp)
        stranger_kp, stranger = signer(15_143)
        bind_peer(ctx.pathway, stranger_kp)

        bad = lifecycle(
            ctx.pathway,
            kind=KIND_ROTATION_HANDOFF,
            attesting=stranger, attested=new_key,  # attesting is not h
            target_cert=ctrl_cert,
            signers=[(stranger_kp, stranger), (new_kp, new_key)],
        )
        valid, reason = identity_verify_cert(bad, ctx.handler)
        assert valid is False
        assert reason == "handoff_attesting_is_not_the_targets_attested", reason

        good = lifecycle(
            ctx.pathway,
            kind=KIND_ROTATION_HANDOFF,
            attesting=handle, attested=new_key,
            target_cert=ctrl_cert,
            signers=[(h_kp, handle), (new_kp, new_key)],
        )
        valid, reason = identity_verify_cert(good, ctx.handler)
        assert valid is True, reason

    def test_a_handoff_of_a_retired_target_is_not_applied(self):
        """Item 55: *"A handoff whose target has been recovered or retired is
        not applied. The recovery exists because the old key is not trusted,
        and a handoff by that key would undo it."*"""
        ctx = make_ctx()
        q_kp, q_h, q, h_kp, handle, ctrl_cert = self._victim(ctx, seed=15_151)
        retirement = lifecycle(
            ctx.pathway,
            kind=KIND_RETIREMENT,
            attesting=q, attested=handle,
            target_cert=ctrl_cert,
            signers=[(q_kp, q_h)],
        )
        assert identity_verify_cert(retirement, ctx.handler)[0] is True

        new_kp, new_key = signer(15_152)
        bind_peer(ctx.pathway, new_kp)
        handoff = lifecycle(
            ctx.pathway,
            kind=KIND_ROTATION_HANDOFF,
            attesting=handle, attested=new_key,
            target_cert=ctrl_cert,
            signers=[(h_kp, handle), (new_kp, new_key)],
        )
        valid, reason = identity_verify_cert(handoff, ctx.handler)
        assert valid is False
        assert reason == "handoff_of_an_ended_target", reason


# ===========================================================================
# Item 54 — the entry follows its handle, only where the new handle signed
# ===========================================================================


class TestTheEntryFollowsItsHandle:
    """Item 54's move, which was **never built here**:
    `HANDLER_ID_UPDATE_HANDLE_CACHE_TO` was a constant nothing called."""

    def _anchored_identity(self, ctx, *, seed: int):
        q_kp, q_h = signer(seed)
        bind_peer(ctx.pathway, q_kp)
        q = quorum(ctx.pathway, [q_h], 1, salt=seed)
        h_kp, handle = signer(seed + 1)
        bind_peer(ctx.pathway, h_kp)
        probe = make_attestation(
            attesting=q, attested=handle,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_PUBLIC,
            },
        )
        ctrl_cert = cert(
            ctx.pathway,
            attesting=q, attested=handle,
            function=FUNCTION_CONTROLLER, mode=MODE_PUBLIC,
            path=cert_public_path(probe.compute_hash()),
            signers=[(q_kp, q_h)],
        )
        publish = _seed(ctx, q, handle, [(q_kp, q_h)], 1, h_kp)
        return q_kp, q_h, q, h_kp, handle, ctrl_cert, publish

    def _cached(self, ctx, handle):
        tree = ctx.pathway.entity_tree
        return tree.get(
            tree.normalize_uri(contacts_quorum_publish_path(handle)),
        )

    def test_a_verified_handoff_moves_the_entry(self):
        """arch §4: *"After a verified handoff k0 → k1 at a contact with Q's
        publish cached for k0, Q's recovery naming `old_handle` = k1 →
        accepted."* The move is what makes that recovery findable at all."""
        ctx = make_ctx()
        (
            q_kp, q_h, q, h_kp, handle, ctrl_cert, publish,
        ) = self._anchored_identity(ctx, seed=15_201)
        k1_kp, k1 = signer(15_209)
        bind_peer(ctx.pathway, k1_kp)

        handoff = lifecycle(
            ctx.pathway,
            kind=KIND_ROTATION_HANDOFF,
            attesting=handle, attested=k1,
            target_cert=ctrl_cert,
            signers=[(h_kp, handle), (k1_kp, k1)],
        )
        assert process(ctx, handoff)["status"] == 200
        assert self._cached(ctx, k1) == publish.compute_hash(), (
            "item 54: the entry follows the handle the handoff hands to"
        )
        # The old entry is KEPT (item 54, §5.1's cache-lifetime rule).
        assert self._cached(ctx, handle) == publish.compute_hash()

    def test_a_recovery_moves_the_entry_only_if_the_new_key_signed(self):
        """⛔ **Item 54's hole entered by the other door**, found by arch's
        third review: *"Without h′'s signature, Q′ recovers a cert of its own
        onto the victim's key v, and an empty `contacts/{hex(v)}` takes Q′'s
        publish."*

        So the row drives both arms: a recovery the new key did not sign moves
        nothing, and one it did sign moves the entry.
        """
        ctx = make_ctx()
        (
            q_kp, q_h, q, h_kp, handle, ctrl_cert, publish,
        ) = self._anchored_identity(ctx, seed=15_211)
        v_kp, v = signer(15_219)
        bind_peer(ctx.pathway, v_kp)

        # No signature by v.
        recovery = lifecycle(
            ctx.pathway,
            kind=KIND_ROTATION_RECOVERY,
            attesting=q, attested=v,
            target_cert=ctrl_cert, old_handle=handle,
            signers=[(q_kp, q_h)],
        )
        assert process(ctx, recovery)["status"] == 200, (
            "the recovery itself is applied — it is the ENTRY MOVE that needs "
            "the new key's consent"
        )
        assert self._cached(ctx, v) is None, (
            "item 54: without the new key's signature the entry does not move"
        )

        # The same recovery, with v's signature over it.
        signed = lifecycle(
            ctx.pathway,
            kind=KIND_ROTATION_RECOVERY,
            attesting=q, attested=v,
            target_cert=ctrl_cert, old_handle=handle,
            signers=[(q_kp, q_h), (v_kp, v)],
        )
        assert process(ctx, signed)["status"] == 200
        assert self._cached(ctx, v) == publish.compute_hash()


# ===========================================================================
# Item 54's seeding, in the four-key shape
# ===========================================================================


class TestAFourKeyIdentityCanSeed:
    """Item 54: *"Item 46's cert condition is withdrawn, and seeding works the
    same in the three-key and the four-key shapes. **Four-key identities can
    now seed.**"*

    ⭐ **The withdrawn condition was simultaneously too weak and too strong**,
    and this row is the *too strong* half: in the four-key shape the identifier
    cert is `internal`, so **no contact ever holds it**, and item 46's
    condition could never hold at a contact at all. A row for the attack alone
    would have left that invisible.
    """

    def test_a_publish_signed_by_the_identifier_seeds_with_no_cert_held(self):
        ctx = make_ctx()
        q_kp, q_h = signer(15_301)
        bind_peer(ctx.pathway, q_kp)
        q = quorum(ctx.pathway, [q_h], 1, salt=15_301)
        id_kp, identifier = signer(15_302)
        bind_peer(ctx.pathway, id_kp)

        # The identifier cert exists at the IDENTITY, under internal/ — which
        # is what a contact does not have. The fixture binds it nowhere.
        internal_probe = make_attestation(
            attesting=q, attested=identifier,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": "identifier",
                "mode": MODE_INTERNAL,
            },
        )
        tree = ctx.pathway.entity_tree
        assert tree.get(
            tree.normalize_uri(
                cert_internal_path(internal_probe.compute_hash()),
            ),
        ) is None, "the contact must hold no cert for the identifier"

        publish = bind_publish(
            ctx.pathway, q, [q_h], 1, published_handle=identifier,
        )
        sign(ctx.pathway, q_kp, q_h, publish.compute_hash())
        sign(ctx.pathway, id_kp, identifier, publish.compute_hash())
        assert process(ctx, publish)["status"] == 200
        assert tree.get(
            tree.normalize_uri(contacts_quorum_publish_path(identifier)),
        ) == publish.compute_hash()


# ===========================================================================
# Item 54's keeper half
# ===========================================================================


class TestAPublishKeepsItsHandlesSignature:
    """Item 54's *"Who keeps it"*: *"The publishing side carries h's signature
    with the publish, and a seeding contact keeps it (item 22)."*

    ⚠ **Without this the ownership proof ends with the request**, and a
    publish that a conforming peer sent correctly can never seed — silently,
    which is the failure mode this companion keeps finding. The keeper's answer
    lives in `entitled_signers_for`, which did not count `published_handle`.
    """

    def test_the_handle_is_an_entitled_signer_of_its_publish(self):
        from entity_handlers.attestation import entitled_signers_for

        ctx = make_ctx()
        q_kp, q_h = signer(15_401)
        bind_peer(ctx.pathway, q_kp)
        q = quorum(ctx.pathway, [q_h], 1, salt=15_401)
        h_kp, handle = signer(15_402)
        bind_peer(ctx.pathway, h_kp)
        publish = bind_publish(
            ctx.pathway, q, [q_h], 1, published_handle=handle,
        )
        entitled = entitled_signers_for(ctx.handler, publish)
        assert handle in entitled, (
            "item 54: a publish's `published_handle` is entitled to sign it, "
            "or the keeper drops the only proof the anchor is h's"
        )
        assert q in entitled


# ===========================================================================
# Item 50 — a revoked publish is not a head, and a revoked anchor is dead
# ===========================================================================


class TestARevokedPublishIsNoHead:
    """Item 50, which is go's reading ruled in as a security gap: *"a revoked
    publish could seed a fresh contact."*

    ⚠ **go's §6 trap, one level down, and this file's `salt` note:** *"P3
    'continuing P1' with P2's exact content IS P2. Name a different set."*
    Every publish below that must be a distinct entity carries a salt.
    """

    def test_a_revoked_head_leaves_the_chain_with_no_head(self):
        """arch §4: *"P1 ← P2, P2 revoked by the quorum → no head; P1 does not
        seed."*

        ⭐ **And P1 stays superseded**, which is the half a naive fix breaks:
        dropping the revoked publish before supersession is computed would
        revive its predecessor, which is the predecessor-revival shape item 33
        already ruled against for the update chain.
        """
        ctx = make_ctx()
        k_kp, k = signer(15_501)
        bind_peer(ctx.pathway, k_kp)
        h_kp, handle = signer(15_502)
        bind_peer(ctx.pathway, h_kp)
        q = quorum(ctx.pathway, [k], 1, salt=15_501)

        p1 = bind_publish(
            ctx.pathway, q, [k], 1, published_handle=handle, salt=1,
        )
        sign(ctx.pathway, k_kp, k, p1.compute_hash())
        sign(ctx.pathway, h_kp, handle, p1.compute_hash())
        p2 = bind_publish(
            ctx.pathway, q, [k], 1, published_handle=handle,
            supersedes=p1.compute_hash(), salt=2,
        )
        sign(ctx.pathway, k_kp, k, p2.compute_hash())
        sign(ctx.pathway, h_kp, handle, p2.compute_hash())
        assert publish_chain_head(q, ctx.handler).compute_hash() == (
            p2.compute_hash()
        )

        revoke_event(ctx.pathway, p2, q, signers=[(k_kp, k)])
        assert publish_chain_head(q, ctx.handler) is None, (
            "the only candidate is revoked, so the chain has no head"
        )

        # And a fresh contact seeds nothing from either of them.
        fresh = make_ctx()
        k2 = bind_peer(fresh.pathway, k_kp)
        bind_peer(fresh.pathway, h_kp)
        quorum(fresh.pathway, [k], 1, salt=15_501)
        for p in (p1, p2):
            bootstrap(
                fresh.pathway, quorum_event_path(q, p.compute_hash()), p,
            )
            sign(fresh.pathway, k_kp, k, p.compute_hash())
            sign(fresh.pathway, h_kp, handle, p.compute_hash())
        revoke_event(fresh.pathway, p2, q, signers=[(k_kp, k)])
        assert process(fresh, p1)["status"] == 200
        tree = fresh.pathway.entity_tree
        assert tree.get(
            tree.normalize_uri(contacts_quorum_publish_path(handle)),
        ) is None, (
            "item 50: P1 stays superseded by the revoked P2, so it is not the "
            "head and seeds nothing"
        )
        assert k2 is not None

    def test_a_publish_continuing_the_revoked_ones_predecessor_is_the_head(
        self,
    ):
        """arch §4's control: *"P3 continuing P1 → P3 is the head, and no
        fork."* It is not a fork **because the revoked one is not a head**, so
        a peer that keeps revoked publishes in the head set reads two heads
        here and determines nothing."""
        ctx = make_ctx()
        k_kp, k = signer(15_511)
        bind_peer(ctx.pathway, k_kp)
        h_kp, handle = signer(15_512)
        bind_peer(ctx.pathway, h_kp)
        q = quorum(ctx.pathway, [k], 1, salt=15_511)

        p1 = bind_publish(
            ctx.pathway, q, [k], 1, published_handle=handle, salt=1,
        )
        sign(ctx.pathway, k_kp, k, p1.compute_hash())
        p2 = bind_publish(
            ctx.pathway, q, [k], 1, published_handle=handle,
            supersedes=p1.compute_hash(), salt=2,
        )
        sign(ctx.pathway, k_kp, k, p2.compute_hash())
        revoke_event(ctx.pathway, p2, q, signers=[(k_kp, k)])

        # P3 continues P1 — a DIFFERENT entity from P2 (go's trap).
        p3 = bind_publish(
            ctx.pathway, q, [k], 1, published_handle=handle,
            supersedes=p1.compute_hash(), salt=3,
        )
        sign(ctx.pathway, k_kp, k, p3.compute_hash())
        assert p3.compute_hash() != p2.compute_hash(), (
            "P3 must differ from P2, or 'continuing P1' IS P2 and the row "
            "tests nothing"
        )
        head = publish_chain_head(q, ctx.handler)
        assert head is not None, (
            "two heads only if the revoked P2 still counts as one"
        )
        assert head.compute_hash() == p3.compute_hash()

    def test_a_dead_anchor_refuses_every_recovery_and_is_not_re_seeded(self):
        """arch §4: *"A contact whose cached P2 is revoked → every recovery
        refused, and a first publish by the same quorum, anchored at C but
        without the handle's signature, does not replace it."*"""
        ctx = make_ctx()
        k_kp, k = signer(15_521)
        bind_peer(ctx.pathway, k_kp)
        h_kp, handle = signer(15_522)
        bind_peer(ctx.pathway, h_kp)
        q = quorum(ctx.pathway, [k], 1, salt=15_521)

        anchor = _seed(ctx, q, handle, [(k_kp, k)], 1, h_kp, salt=1)
        revoke_event(ctx.pathway, anchor, q, signers=[(k_kp, k)])

        ctrl_cert = cert(
            ctx.pathway,
            attesting=q, attested=handle,
            function=FUNCTION_CONTROLLER, mode=MODE_PUBLIC,
            path=cert_public_path(
                make_attestation(
                    attesting=q, attested=handle,
                    properties={
                        "kind": KIND_IDENTITY_CERT,
                        "function": FUNCTION_CONTROLLER,
                        "mode": MODE_PUBLIC,
                    },
                ).compute_hash(),
            ),
            signers=[(k_kp, k)],
        )
        new_kp, new_key = signer(15_523)
        bind_peer(ctx.pathway, new_kp)
        recovery = lifecycle(
            ctx.pathway,
            kind=KIND_ROTATION_RECOVERY,
            attesting=q, attested=new_key,
            target_cert=ctrl_cert, old_handle=handle,
            signers=[(k_kp, k), (new_kp, new_key)],
        )
        valid, reason = identity_verify_cert(recovery, ctx.handler)
        assert valid is False
        assert reason == "the_cached_anchor_is_dead", reason

        # A fresh first publish, unsigned by h, does not replace the dead
        # entry — a dead entry read as EMPTY would reopen the first-seed race.
        intruder = bind_publish(
            ctx.pathway, q, [k], 1, published_handle=handle, salt=9,
        )
        sign(ctx.pathway, k_kp, k, intruder.compute_hash())
        assert process(ctx, intruder)["status"] == 200
        tree = ctx.pathway.entity_tree
        assert tree.get(
            tree.normalize_uri(contacts_quorum_publish_path(handle)),
        ) == anchor.compute_hash(), (
            "item 50: a dead entry is kept, and only a linked successor or a "
            "head h has signed replaces it"
        )

    def test_a_retirement_at_a_dead_entry_is_applied(self):
        """Item 59: *"A retirement or revocation whose named entry is dead is
        **applied** when it names the entry's quorum."*

        ⭐ **The asymmetry is the whole point**, and a peer that treats a dead
        entry as simply *refuse everything* fails this row: a removal grants
        nothing, and refusing it *"would keep trusted a cert its own quorum
        wants dead."*
        """
        ctx = make_ctx()
        k_kp, k = signer(15_531)
        bind_peer(ctx.pathway, k_kp)
        h_kp, handle = signer(15_532)
        bind_peer(ctx.pathway, h_kp)
        q = quorum(ctx.pathway, [k], 1, salt=15_531)
        anchor = _seed(ctx, q, handle, [(k_kp, k)], 1, h_kp, salt=1)
        revoke_event(ctx.pathway, anchor, q, signers=[(k_kp, k)])

        ctrl_cert = cert(
            ctx.pathway,
            attesting=q, attested=handle,
            function=FUNCTION_CONTROLLER, mode=MODE_PUBLIC,
            path=cert_public_path(
                make_attestation(
                    attesting=q, attested=handle,
                    properties={
                        "kind": KIND_IDENTITY_CERT,
                        "function": FUNCTION_CONTROLLER,
                        "mode": MODE_PUBLIC,
                    },
                ).compute_hash(),
            ),
            signers=[(k_kp, k)],
        )
        retirement = lifecycle(
            ctx.pathway,
            kind=KIND_RETIREMENT,
            attesting=q, attested=handle,
            target_cert=ctrl_cert,
            signers=[(k_kp, k)],
        )
        valid, reason = identity_verify_cert(retirement, ctx.handler)
        assert valid is True, (
            f"a removal is applied at a dead entry that names its quorum "
            f"({reason})"
        )


# ===========================================================================
# Item 51 — a move checks the path it leaves
# ===========================================================================


class TestAMoveChecksThePathItLeaves:
    """Item 51: *"`unbind(old_path)` is a write the caller's request decides as
    much as `bind(new_path)`, and `old_path` contains the hash of the
    attestation, so the caller does not name it."*"""

    def _agent_cert_at(self, ctx, *, seed: int, mode: str):
        ctrl_kp, ctrl = signer(seed)
        bind_peer(ctx.pathway, ctrl_kp)
        agent_kp, agent = signer(seed + 1)
        bind_peer(ctx.pathway, agent_kp)
        probe = make_attestation(
            attesting=ctrl, attested=agent,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_AGENT,
                "mode": mode,
            },
        )
        path = (
            cert_internal_path(probe.compute_hash())
            if mode == MODE_INTERNAL
            else cert_public_path(probe.compute_hash())
        )
        att = cert(
            ctx.pathway,
            attesting=ctrl, attested=agent,
            function=FUNCTION_AGENT, mode=mode,
            path=path, signers=[(ctrl_kp, ctrl)],
        )
        return att, path

    def _publish(self, ctx, att, new_mode, grant_spec):
        hc = handler_ctx(ctx, grant_spec=grant_spec)
        return asyncio.run(identity_handler(
            "system/identity", "publish_attestation",
            {"data": {
                "attestation_hash": att.compute_hash(),
                "new_mode": new_mode,
            }},
            hc,
        ))

    def test_a_grant_covering_only_the_target_tier_is_refused(self):
        """arch §4: *"→ `403 capability_denied`, and the attestation is bound
        at its old path only."*"""
        ctx = make_ctx()
        att, old_path = self._agent_cert_at(
            ctx, seed=15_601, mode=MODE_INTERNAL,
        )
        target_only = grant(
            ["system/identity"], ["publish_attestation"],
            ["system/identity/public/*"],
        )
        result = self._publish(ctx, att, MODE_PUBLIC, target_only)
        assert result["status"] == 403, result
        assert body(result)["code"] == "capability_denied"
        tree = ctx.pathway.entity_tree
        assert tree.get(tree.normalize_uri(old_path)) == att.compute_hash(), (
            "a refusal leaves BOTH paths as they were"
        )
        assert tree.get(
            tree.normalize_uri(cert_public_path(att.compute_hash())),
        ) is None

    def test_a_grant_covering_both_tiers_moves_it(self):
        """The control: *"`200`, bound at the new path only."*"""
        ctx = make_ctx()
        att, old_path = self._agent_cert_at(
            ctx, seed=15_611, mode=MODE_INTERNAL,
        )
        both = grant(
            ["system/identity"], ["publish_attestation"],
            ["system/identity/*"],
        )
        result = self._publish(ctx, att, MODE_PUBLIC, both)
        assert result["status"] == 200, result
        tree = ctx.pathway.entity_tree
        assert tree.get(tree.normalize_uri(old_path)) is None
        assert tree.get(
            tree.normalize_uri(cert_public_path(att.compute_hash())),
        ) == att.compute_hash()

    def test_the_target_tier_is_refused_before_the_attestation_is_looked_up(
        self,
    ):
        """Item 51's ordering: *"`new_path` is computable from
        `attestation_hash` and `target_mode`, so it is checked before phase 1
        answers. A caller whose grant does not reach the target tier gets
        `403` whether or not the attestation exists."*

        ⭐ **Checking it after the lookup leaks existence**: `404` for an
        absent attestation and `403` for a present one tells a caller with no
        authority over the tier which certs this peer holds.
        """
        ctx = make_ctx()
        absent = b"\x00" + b"N" * 32
        internal_only = grant(
            ["system/identity"], ["publish_attestation"],
            ["system/identity/internal/*"],
        )
        hc = handler_ctx(ctx, grant_spec=internal_only)
        result = asyncio.run(identity_handler(
            "system/identity", "publish_attestation",
            {"data": {
                "attestation_hash": absent, "new_mode": MODE_PUBLIC,
            }},
            hc,
        ))
        assert result["status"] == 403, result
        assert body(result)["code"] == "capability_denied"

    def test_a_move_to_the_current_mode_is_a_no_op(self):
        """Item 51: *"When `target_mode` is the attestation's current mode,
        `old_path` equals `new_path`, and phase 3 as written binds the path and
        then unbinds it, **removing the attestation**. The operation is then a
        no-op: `200`, and nothing bound or unbound."*

        ⚠ **The destructive behaviour this item describes was never reachable
        at this seat, and this row pins the outcome rather than the
        mechanism.** Phase 3 here already guarded its unbind with `old_path !=
        new_path`, and `EmitPathway.emit` suppresses the change event for a
        same-hash write at the same path (SYSTEM-COMPOSITION §1.1) — so
        *"nothing bound or unbound"* was already true, and a planted removal
        of the explicit short-circuit leaves this row green. **Stated, because
        a row that cannot see its own subject is worth knowing about**: the
        short-circuit is kept because it is what the item says and because it
        stops a future phase-3 edit from losing the guard silently, not
        because this row proves it is there.
        """
        ctx = make_ctx()
        att, old_path = self._agent_cert_at(
            ctx, seed=15_621, mode=MODE_INTERNAL,
        )
        both = grant(
            ["system/identity"], ["publish_attestation"],
            ["system/identity/*"],
        )
        result = self._publish(ctx, att, MODE_INTERNAL, both)
        assert result["status"] == 200, result
        tree = ctx.pathway.entity_tree
        assert tree.get(tree.normalize_uri(old_path)) == att.compute_hash(), (
            "the attestation survives a same-mode move"
        )

    def test_the_old_path_is_where_it_is_bound_not_its_declared_mode(self):
        """go's §4 third finding, at this seat: *"go read
        `publish_attestation`'s `old_path` from the cert's `mode` property, not
        from where it is bound. … Read where it is bound."*

        ⛔ **A cert's `properties.mode` is where it STARTED.** A move does not
        rewrite it, so after one move the declared mode names a tier the cert
        has left — and a second move then computes an `old_path` that binds
        nothing, leaving the entity bound at **two** tiers at once.
        """
        ctx = make_ctx()
        att, internal_path = self._agent_cert_at(
            ctx, seed=15_631, mode=MODE_INTERNAL,
        )
        both = grant(
            ["system/identity"], ["publish_attestation"],
            ["system/identity/*"],
        )
        assert self._publish(ctx, att, MODE_PUBLIC, both)["status"] == 200
        # Its declared mode still says `internal`; it is bound at public.
        assert att.data["properties"]["mode"] == MODE_INTERNAL
        public_path = cert_public_path(att.compute_hash())
        tree = ctx.pathway.entity_tree
        assert tree.get(tree.normalize_uri(public_path)) == att.compute_hash()

        # Move it back. A peer reading the declared mode computes
        # old_path == new_path here and answers a no-op, leaving the cert at
        # the PUBLIC tier it was asked to leave.
        assert self._publish(ctx, att, MODE_INTERNAL, both)["status"] == 200
        assert tree.get(tree.normalize_uri(public_path)) is None, (
            "the public binding is what the move leaves, and it must go"
        )
        assert tree.get(
            tree.normalize_uri(internal_path),
        ) == att.compute_hash()


# ===========================================================================
# Item 53 — `configure` names an absent quorum
# ===========================================================================


class TestConfigureNamesAnAbsentQuorum:
    """Item 53: *"`:configure` whose `trusts_quorum` resolves to no
    `system/quorum` entity → `404 quorum_not_found`."*

    This seat already emitted it, and filed the judgement call as `SA-PY-107`;
    arch ruled it into IDENTITY's table alongside rust's `A-R35-1` and go's
    `A-G-03h-4` — the same question from all three seats. The row is here so
    the answer has an enforcement point rather than a changelog line.
    """

    def test_an_absent_quorum_is_404_quorum_not_found(self):
        ctx = make_ctx()
        result = configure(ctx, b"\x00" + b"Q" * 32)
        assert result["status"] == 404, result
        assert body(result)["code"] == "quorum_not_found"


# ===========================================================================
# Items 55 × 60 — when the named handle IS the quorum
# ===========================================================================


class TestATopLevelInternalControllerCertCanStillBeRetired:
    """⛔⛔ **Items 55 and 60 compose into *no anchor exists* for a top-level
    controller cert in `internal` mode, and a literal implementation refuses
    its own quorum's retirement of its own controller.**

    Item 55's retirement rule names the entry for `target_cert.attesting` when
    the target is not handle-bearing; item 60 makes a `controller` cert bound
    under `internal/cert/` not handle-bearing. For a **top-level** cert that
    `attesting` is **the quorum**, which is not a handle — no contacts entry
    can be keyed by it, and it does not certify itself.

    ⭐ **Measured, not inferred.** `entity-core-go`'s gate row
    `identity_d15_a_retirement_by_another_quorum_revokes_no_cap` builds its
    controller cert with `Mode: ModeInternal`, and its **control** — Q's own
    retirement, which must be applied — was refused at this seat for exactly
    this reason, while the adversarial half passed. *A row whose control fails
    cannot tell a conformant peer from one that applies no retirement at all*,
    which is what go's harness says in those words.

    **Resolved by reading item 55's own first row as unconditional**: at the
    identity's agents the anchor **is** `trusts_quorum`. Item 58 is a
    precedence rule — *"no contacts entry is consulted for it"* — not a gate on
    whether `trusts_quorum` is an anchor. The first build here read it as a
    gate.
    """

    def _victim(self, ctx, *, seed: int, mode: str):
        q_kp, q_h = signer(seed)
        bind_peer(ctx.pathway, q_kp)
        q = quorum(ctx.pathway, [q_h], 1, salt=seed)
        c_kp, c = signer(seed + 1)
        bind_peer(ctx.pathway, c_kp)
        probe = make_attestation(
            attesting=q, attested=c,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": mode,
            },
        )
        path = (
            cert_internal_path(probe.compute_hash())
            if mode == MODE_INTERNAL
            else cert_public_path(probe.compute_hash())
        )
        ctrl = cert(
            ctx.pathway,
            attesting=q, attested=c,
            function=FUNCTION_CONTROLLER, mode=mode,
            path=path, signers=[(q_kp, q_h)],
        )
        assert configure(ctx, q)["status"] == 200
        return q_kp, q_h, q, c, ctrl

    def test_its_own_quorums_retirement_of_an_internal_controller_applies(
        self,
    ):
        ctx = make_ctx()
        q_kp, q_h, q, c, ctrl = self._victim(
            ctx, seed=15_701, mode=MODE_INTERNAL,
        )
        retirement = lifecycle(
            ctx.pathway,
            kind=KIND_RETIREMENT,
            attesting=q, attested=c,
            target_cert=ctrl,
            signers=[(q_kp, q_h)],
        )
        valid, reason = identity_verify_cert(retirement, ctx.handler)
        assert valid is True, (
            "an agent of Q must apply Q's retirement of the controller cert Q "
            f"issued, whatever tier it is bound in ({reason})"
        )

    def test_another_quorums_retirement_of_it_is_still_refused(self):
        """The adversarial half, which must keep failing — the fix widens
        *which quorum is the anchor*, and must not widen *who may act*."""
        ctx = make_ctx()
        q_kp, q_h, q, c, ctrl = self._victim(
            ctx, seed=15_711, mode=MODE_INTERNAL,
        )
        rogue = quorum(ctx.pathway, [q_h], 1, salt=95_711)
        assert rogue != q
        retirement = lifecycle(
            ctx.pathway,
            kind=KIND_RETIREMENT,
            attesting=rogue, attested=c,
            target_cert=ctrl,
            signers=[(q_kp, q_h)],
        )
        valid, reason = identity_verify_cert(retirement, ctx.handler)
        assert valid is False
        assert reason == "not_this_readers_anchor", reason

    def test_a_cert_that_merely_names_the_quorum_grants_nothing(self):
        """The control that makes the widening safe.

        Anybody may *name* Q as a cert's `attesting` — that is item 54's
        premise. So the anchor rule must not become *"the handle is Q,
        therefore applied"*: the event still has to verify K-of-N over Q's
        current set, and an attacker cannot sign as Q.
        """
        ctx = make_ctx()
        q_kp, q_h, q, c, ctrl = self._victim(
            ctx, seed=15_721, mode=MODE_INTERNAL,
        )
        stranger_kp, stranger = signer(15_729)
        bind_peer(ctx.pathway, stranger_kp)
        # An unsigned cert claiming Q certified the stranger.
        forged = make_attestation(
            attesting=q, attested=stranger,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_INTERNAL,
            },
        )
        bootstrap(
            ctx.pathway, cert_internal_path(forged.compute_hash()), forged,
        )
        # A retirement of it, signed by the stranger rather than by Q.
        retirement = lifecycle(
            ctx.pathway,
            kind=KIND_RETIREMENT,
            attesting=q, attested=stranger,
            target_cert=forged,
            signers=[(stranger_kp, stranger)],
        )
        valid, reason = identity_verify_cert(retirement, ctx.handler)
        assert valid is False, (
            "the anchor matching is not authority — K-of-N over Q's set is"
        )
        assert reason == "k_of_n_failed", reason
