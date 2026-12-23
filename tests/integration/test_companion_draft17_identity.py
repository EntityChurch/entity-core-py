"""Companion DRAFT 17 — §6.3's convergence point on the **sync path**.

DRAFT 17 adds no item. What it adds is a **satisfaction mode**: items 49, 50,
54 and 58 are *"satisfied only where the publish reaches the reader by sync
from the identity's peer, and the event arrives the same way … an in-process
row is the implementation's own reading of the item, so it cannot show that
reading is wrong"* (arch `ROUTING-2026-11-05-a` §1, proposal §4).

⛔⛔ **That rule found a hole here within hours of being written, and it is the
one the rule exists for.** This seat had **no sync-path convergence point**:
`identity_verify_cert` was reached from the local create and from an invoked
`:process_attestation`, and from nowhere else. A `system/tree:merge` bound an
arriving cert, publish or lifecycle event and **nothing judged it.** go's five
DRAFT 17 rows against this peer:

- four red because *"the identity's publish, signed by its quorum and its
  handle, did not seed the reader's entry for the handle"* — the arriving
  publish seeded nothing, so every verdict those rows read was read off an
  empty entry;
- one red as a **fail-OPEN**: *"Q′'s recovery of h, a handle Q′ certified
  without h's signature, was applied at a contact with no entry for h."*

**Every local row of ours passed throughout**, including the ones named after
these items, because each drove the invoked operation — the one source that
was built. Filed as `SA-PY-114`.

⚠ **These rows do not satisfy DRAFT 17 §4 and are not offered as doing so.**
They are the build's own evidence, each one red against the convergence call
removed. The satisfying measurement is go's gate.
"""

from __future__ import annotations

import asyncio
from typing import Any

from entity_core.handlers.context import HandlerContext
from entity_core.protocol.auth import create_signature_entity
from entity_core.protocol.entity import Entity
from entity_handlers.attestation import make_attestation
from entity_handlers.identity import (
    FUNCTION_CONTROLLER,
    KIND_IDENTITY_CERT,
    KIND_RETIREMENT,
    MODE_PUBLIC,
    cert_public_path,
    contacts_quorum_publish_path,
)
from entity_handlers.tree import tree_handler
from tests.identity_round_helpers import (
    bind_peer,
    cert,
    configure,
    make_ctx,
    publish_entity,
    quorum,
    quorum_event_path,
    signer,
)
from tests.trie_envelopes import snapshot_envelope

#: Wide enough to reach every path these rows merge into. The rows are about
#: what the arrival CONVERGENCE does, not about authorization, and a narrower
#: grant refuses the merge before the convergence runs at all.
_OPEN = {"grants": [{
    "handlers": {"include": ["*"]},
    "operations": {"include": ["*"]},
    "resources": {"include": ["*"]},
}]}


def _arrive(
    ctx, bindings: dict[str, bytes], carried: list[Entity],
) -> dict[str, Any]:
    """**The arrival**: one `system/tree:merge` that binds ``bindings`` at
    their spec paths and carries ``carried`` in `source_envelope.included`.

    This is go's `xp.sync` in-process: the statement binds where the spec puts
    it, its signatures and their signers' identities ride along, and nothing
    else is written at the reader. ⚠ **`resource_targets` is left at the
    default** — an empty list reads as *"you named a target and excluded it"*
    and answers `400 path_required`, which looks exactly like the defect under
    test.
    """
    tree_ctx = HandlerContext(
        local_peer_id=ctx.keypair.peer_id,
        remote_peer_id=ctx.keypair.peer_id,
        handler_grant=_OPEN,
        caller_capability=_OPEN,
        emit_pathway=ctx.pathway,
        handler_pattern="system/tree",
        keypair=ctx.keypair,
    )
    return asyncio.run(tree_handler(
        "system/tree", "merge",
        {"data": {"source_envelope": snapshot_envelope(bindings, carried)}},
        tree_ctx,
    ))


def _bootstrap_ctx():
    from entity_core.storage.emit import EmitContext
    return EmitContext.bootstrap()


def _bound(ctx, path: str) -> bytes | None:
    tree = ctx.pathway.entity_tree
    return tree.get(tree.normalize_uri(path))


def _sig(kp, signer_hash: bytes, target: bytes) -> Entity:
    return create_signature_entity(kp, target, signer_hash)


def _identity_of(ctx, kp) -> Entity:
    from entity_core.protocol.auth import create_identity_entity
    return create_identity_entity(kp)


# ===========================================================================
# The arrival half of phase 2a, and the seeding that depends on it
# ===========================================================================


class TestAnArrivingPublishSeedsTheEntry:
    """Items 46/50/54 through §6.3: a `quorum-publish` that reaches the reader
    by sync, signed by its quorum **and by the handle**, seeds
    `contacts/{hex(h)}/quorum-publish`.

    ⛔ **This is the row four of go's five failed on**, and the failure message
    is the one to keep: *"the identity's publish, signed by its quorum and its
    handle, did not seed the reader's entry for the handle … every other
    verdict in this row reads that entry."* A row whose fixture step silently
    does nothing reports a defect in whatever it checks next.
    """

    def _arriving_publish(self, seed: int, *, handle_signs: bool):
        ctx = make_ctx()
        k_kp, k = signer(seed)
        h_kp, h = signer(seed + 1)
        bind_peer(ctx.pathway, k_kp)
        bind_peer(ctx.pathway, h_kp)
        q = quorum(ctx.pathway, [k], 1, salt=seed)

        pub = publish_entity(q, [k], 1, published_handle=h, salt=seed)
        ph = pub.compute_hash()
        carried = [
            _sig(k_kp, k, ph), _identity_of(ctx, k_kp),
        ]
        if handle_signs:
            carried += [_sig(h_kp, h, ph), _identity_of(ctx, h_kp)]

        result = _arrive(
            ctx, {quorum_event_path(q, ph): ph}, [pub, *carried],
        )
        assert result["status"] == 200, result
        return ctx, q, h, pub

    def test_a_publish_the_handle_signed_seeds_on_arrival(self):
        ctx, _q, h, pub = self._arriving_publish(17_101, handle_signs=True)
        assert _bound(ctx, contacts_quorum_publish_path(h)) == (
            pub.compute_hash()
        ), (
            "a publish arriving by sync, signed by its quorum and its handle, "
            "did not seed the reader's entry — §6.3's convergence point is "
            "not reached on the sync path (SA-PY-114)"
        )

    def test_a_publish_the_handle_did_not_sign_seeds_nothing(self):
        """Item 54's subject, and the control that keeps the row above
        honest: a peer that seeds every arriving publish passes the row above
        and hands every handle away."""
        ctx, _q, h, _pub = self._arriving_publish(17_111, handle_signs=False)
        assert _bound(ctx, contacts_quorum_publish_path(h)) is None, (
            "item 54: an empty entry is seeded only by a publish the handle "
            "itself signed"
        )


class TestAnArrivalThatDoesNotVerifyIsUnbound:
    """§6.3 phase 2a, the half item 59 scopes it to: *"a binding that a sync
    or other non-local path produces"*.

    ⚠ **go's fixture reads the verdict off the binding**: *"an event the
    reader applies stays bound at its path and one it refuses is unbound."* So
    at this seat, before the convergence existed, **every** arriving event
    read as applied — including an attacker's.
    """

    def test_an_unsigned_cert_arriving_is_unbound(self):
        ctx = make_ctx()
        k_kp, k = signer(17_201)
        bind_peer(ctx.pathway, k_kp)
        q = quorum(ctx.pathway, [k], 1, salt=17_201)

        att = make_attestation(
            attesting=q, attested=b"\x00" + b"X" * 32,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_PUBLIC,
            },
        )
        path = cert_public_path(att.compute_hash())
        # Nobody signed it, and nothing is carried.
        result = _arrive(ctx, {path: att.compute_hash()}, [att])
        assert result["status"] == 200, result

        assert _bound(ctx, path) is None, (
            "phase 2a: an arriving statement that does not verify is "
            "unbound, or a reader that reads the binding as the verdict "
            "reads every arrival as applied"
        )

    def test_a_cert_arriving_with_its_signature_stays_bound(self):
        """The control. Without it, a peer that unbinds every arrival passes
        the row above — and that peer accepts nothing at all.

        ⚠ **It also pins the ORDER the convergence runs in.** The signature
        rides in `included`; the merge's keeper is what puts it at the §3.5
        pointer the verifier reads. Converging inside the bind loop refuses
        this cert and unbinds it.
        """
        ctx = make_ctx()
        k_kp, k = signer(17_211)
        bind_peer(ctx.pathway, k_kp)
        q = quorum(ctx.pathway, [k], 1, salt=17_211)

        att = make_attestation(
            attesting=q, attested=b"\x00" + b"Y" * 32,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_PUBLIC,
            },
        )
        ah = att.compute_hash()
        path = cert_public_path(ah)
        result = _arrive(ctx, {path: ah}, [
            att, _sig(k_kp, k, ah), _identity_of(ctx, k_kp),
        ])
        assert result["status"] == 200, result

        assert _bound(ctx, path) == ah, (
            "a correctly signed arrival was unbound — the convergence ran "
            "before the merge's keeper stored its carried signature"
        )

    def test_a_quorum_publish_that_does_not_verify_stays_bound_and_seeds_nothing(self):
        """binding-admits §23.5 (arch `-11-o` §1.1): IDENTITY seeds only from
        a `quorum-publish` that verifies and **never unbinds one**. The check
        on what it reads is the protection; the unbind was a write in the
        quorum's namespace, triggered by data that party sent, which protects
        nothing — the record can be bound again at once — and destroys one
        that may verify once the identity it names arrives. py unbound it, in
        any namespace, under a grant naming `/*/system/quorum/*`."""
        ctx = make_ctx()
        k_kp, k = signer(17_221)
        h_kp, h = signer(17_222)
        bind_peer(ctx.pathway, k_kp)
        bind_peer(ctx.pathway, h_kp)
        q = quorum(ctx.pathway, [k], 1, salt=17_221)

        pub = publish_entity(q, [k], 1, published_handle=h, salt=17_221)
        ph = pub.compute_hash()
        path = quorum_event_path(q, ph)
        # The handle signs; the quorum does not, so it does not verify.
        result = _arrive(ctx, {path: ph}, [
            pub, _sig(h_kp, h, ph), _identity_of(ctx, h_kp),
        ])
        assert result["status"] == 200, result

        assert _bound(ctx, contacts_quorum_publish_path(h)) is None, (
            "a publish its quorum did not sign seeded the handle's entry"
        )
        assert _bound(ctx, path) == ph, (
            "§23.5: IDENTITY unbound a quorum's `quorum-publish` that did not "
            "verify. It reads that record; it does not remove it"
        )


class TestALocalCreateIsNotAnArrival:
    """Item 52 against the new arrival half: the two must not collide.

    **A local create that does not verify keeps its binding** so the caller can
    re-submit with signatures; an arrival that does not verify is unbound. Both
    are now implemented at this seat, in one body with one argument, and this
    row is what stops the arrival half from eating item 52.
    """

    def test_a_failed_local_create_keeps_its_binding(self):
        from entity_handlers.identity import identity_handler
        from tests.identity_round_helpers import body, handler_ctx

        ctx = make_ctx()
        k_kp, k = signer(17_301)
        bind_peer(ctx.pathway, k_kp)
        q = quorum(ctx.pathway, [k], 1, salt=17_301)

        properties = {
            "kind": KIND_IDENTITY_CERT,
            "function": FUNCTION_CONTROLLER,
            "mode": MODE_PUBLIC,
        }
        probe = make_attestation(
            attesting=q, attested=b"\x00" + b"L" * 32, properties=properties,
        )
        path = cert_public_path(probe.compute_hash())
        hc = handler_ctx(ctx, resource_targets=[path])
        result = asyncio.run(identity_handler(
            "system/identity", "create_attestation",
            {"data": {
                "attesting": q,
                "attested": b"\x00" + b"L" * 32,
                "properties": properties,
            }},
            hc,
        ))
        assert result["status"] == 400, result
        assert body(result)["code"] == "attestation_not_verified"
        assert _bound(ctx, path) == probe.compute_hash(), (
            "item 52: a local create's binding stays. The arrival half of "
            "phase 2a must not reach a write identity's own operation made"
        )


class TestARetirementByAnotherQuorumArrivingIsRefused:
    """The attack the arrival half closes, driven the way it actually
    arrives — item 55 at the sync surface.

    Before the convergence existed, a retirement authored by **any** quorum
    could reach this peer by merge and sit bound at its spec path, and go's
    `applied()` reads a bound event as applied. The anchor check that refuses
    it lives inside `identity_verify_cert`, which nothing on this path called.
    """

    def test_a_retirement_by_a_quorum_the_reader_does_not_anchor_is_unbound(
        self,
    ):
        ctx = make_ctx()
        # The reader trusts Q.
        k_kp, k = signer(17_401)
        bind_peer(ctx.pathway, k_kp)
        q = quorum(ctx.pathway, [k], 1, salt=17_401)
        assert configure(ctx, q)["status"] == 200

        # Q's controller cert, the target.
        ctrl = b"\x00" + b"C" * 32
        target = cert(
            ctx.pathway,
            attesting=q, attested=ctrl,
            function=FUNCTION_CONTROLLER, mode=MODE_PUBLIC,
            path=cert_public_path(make_attestation(
                attesting=q, attested=ctrl,
                properties={
                    "kind": KIND_IDENTITY_CERT,
                    "function": FUNCTION_CONTROLLER,
                    "mode": MODE_PUBLIC,
                },
            ).compute_hash()),
            signers=[(k_kp, k)],
        )

        # Q′: another quorum entirely, with its own key, K-of-N over itself.
        a_kp, a = signer(17_402)
        bind_peer(ctx.pathway, a_kp)
        q_prime = quorum(ctx.pathway, [a], 1, salt=17_402)
        ret = make_attestation(
            attesting=q_prime, attested=ctrl,
            properties={
                "kind": KIND_RETIREMENT,
                "target_cert": target.compute_hash(),
            },
        )
        rh = ret.compute_hash()
        path = cert_public_path(rh)
        result = _arrive(ctx, {path: rh}, [
            ret, _sig(a_kp, a, rh), _identity_of(ctx, a_kp),
        ])
        assert result["status"] == 200, result

        assert _bound(ctx, path) is None, (
            "item 55: a lifecycle event answers to the READER's anchor. Q′'s "
            "retirement arrived, verified over Q′'s own set, and stayed bound "
            "— which go's gate reads as applied"
        )


class TestTheConvergenceIsNotReentrant:
    """Teeth on the mechanism rather than the rule.

    The convergence unbinds through `emit_pathway.delete`, and seeds and moves
    through `emit_hash` — all writes, all of which emit change events. If the
    arrival filter keyed on the path alone rather than on **who wrote it**, the
    unbind would re-enter the convergence for the path it just cleared, and a
    seeded entry would re-enter it for the entry.

    The filter is `system/tree`'s writes: identity's own writes carry
    `handler_pattern = system/identity` and are never arrivals.
    """

    def test_an_unbind_does_not_re_enter_the_convergence(self):
        ctx = make_ctx()
        k_kp, k = signer(17_501)
        bind_peer(ctx.pathway, k_kp)
        q = quorum(ctx.pathway, [k], 1, salt=17_501)
        att = make_attestation(
            attesting=q, attested=b"\x00" + b"R" * 32,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_PUBLIC,
            },
        )
        path = cert_public_path(att.compute_hash())
        # A merge whose statement will be refused: this must terminate.
        result = _arrive(ctx, {path: att.compute_hash()}, [att])
        assert result["status"] == 200, result
        assert _bound(ctx, path) is None

    def test_a_seeded_entry_does_not_re_enter_the_convergence(self):
        ctx = make_ctx()
        k_kp, k = signer(17_511)
        h_kp, h = signer(17_512)
        bind_peer(ctx.pathway, k_kp)
        bind_peer(ctx.pathway, h_kp)
        q = quorum(ctx.pathway, [k], 1, salt=17_511)
        pub = publish_entity(q, [k], 1, published_handle=h, salt=17_511)
        ph = pub.compute_hash()
        result = _arrive(ctx, {quorum_event_path(q, ph): ph}, [
            pub,
            _sig(k_kp, k, ph), _identity_of(ctx, k_kp),
            _sig(h_kp, h, ph), _identity_of(ctx, h_kp),
        ])
        assert result["status"] == 200, result
        assert _bound(ctx, contacts_quorum_publish_path(h)) == ph


class TestOnlyTheSyncSurfaceConverges:
    """The filter, asserted directly — because its two halves failed in
    opposite directions when it was written.

    A filter built from the handler's own name covers
    `system/identity/**/cert/` and **silently drops the quorum event subtree**,
    where a `quorum-publish` actually arrives. That is four of go's five rows.
    A filter that covered signature siblings would judge a signature as a cert
    and refuse every arrival that carries its own proof.
    """

    def test_the_surfaces_the_convergence_judges(self):
        from entity_handlers.identity import _is_identity_sync_surface as f

        assert f("system/identity/public/cert/aa")
        assert f("system/identity/internal/cert/aa")
        assert f("system/identity/relationships/bb/cert/aa")
        assert f("system/quorum/bb/event/aa")

        assert not f("system/identity/public/cert/aa/signature")
        assert not f("2Kpeer/system/signature/aa")
        assert not f("system/identity/contacts/bb/quorum-publish")
        assert not f("system/quorum/bb/entity")
        assert not f("data/anything")


# ===========================================================================
# The keeper's entitled set for a rotation — go's §2 shapes 1, 2 and 3
# ===========================================================================


class TestARotationsEntitledSignersAreEveryKeyItsTypeNames:
    """go `ROUTING-2026-11-05-d` §2 and §3: building the contact rows found
    three defects at go *"that no in-process row could see, because those rows
    wrote signatures straight into the store and so never exercised the
    keeper"*, and §3 asked us to check the same shapes here.

    ⛔ **Two of the three were live at this seat**, exactly as go read them off
    our source. `entitled_signers_for` answered a quorum's current set, or
    `[attesting]` when `attesting` is not a quorum, so:

    - a **handoff** kept only k0's signature, though `TOPOLOGY_DUAL` requires
      both — so the entry never followed its handle (item 54);
    - a **recovery** kept only the current set, though §9.4 also judges it
      against the **cached publish's** set — so a recovery after an update was
      refused at every contact (item 49).

    ⚠ **Both are silences.** The dropped signature ends with the request, and
    the reader that needs it finds nothing — indistinguishable from a statement
    nobody signed. **Neither is visible to a fixture that writes signatures
    into the store directly**, which is what every local row of ours did, and
    that is the finding rather than the fix.
    """

    def test_a_handoffs_new_key_is_entitled(self):
        from entity_handlers.attestation import entitled_signers_for
        from entity_handlers.identity import KIND_ROTATION_HANDOFF

        ctx = make_ctx()
        k0_kp, k0 = signer(17_601)
        k1_kp, k1 = signer(17_602)
        bind_peer(ctx.pathway, k0_kp)
        bind_peer(ctx.pathway, k1_kp)

        handoff = make_attestation(
            attesting=k0, attested=k1,
            properties={
                "kind": KIND_ROTATION_HANDOFF,
                "target_cert": b"\x00" + b"T" * 32,
            },
        )
        entitled = entitled_signers_for(ctx.handler, handoff)
        assert k0 in entitled, "the old key is the attesting party"
        assert k1 in entitled, (
            "item 54: a handoff is DUAL-signed, so its attested key is an "
            "entitled signer — a keeper that drops it leaves a handoff that "
            "verifies nowhere and an entry that never follows its handle"
        )

    def test_a_recoverys_entitled_set_spans_both_anchors(self):
        """Item 49's two anchors, from the keeper's side: the current set
        **and** the set the cached publish names, plus the key being recovered
        onto."""
        from entity_handlers.attestation import entitled_signers_for
        from entity_handlers.identity import KIND_ROTATION_RECOVERY

        ctx = make_ctx()
        old_kp, old = signer(17_611)     # the cached publish's set
        new_kp, new = signer(17_612)     # the current set
        h_kp, h = signer(17_613)         # the handle
        onto_kp, onto = signer(17_614)   # the key recovered onto
        for kp in (old_kp, new_kp, h_kp, onto_kp):
            bind_peer(ctx.pathway, kp)

        q = quorum(ctx.pathway, [new], 1, salt=17_611)
        # The cached anchor names the PREVIOUS set, which is the whole point:
        # after an update the two sets differ, and §9.4 wants K of each.
        pub = publish_entity(q, [old], 1, published_handle=h, salt=17_611)
        ph = pub.compute_hash()
        bootstrap_path = contacts_quorum_publish_path(h)
        ctx.pathway.emit(
            quorum_event_path(q, ph), pub, _bootstrap_ctx(),
        )
        ctx.pathway.emit_hash(bootstrap_path, ph, _bootstrap_ctx())

        recovery = make_attestation(
            attesting=q, attested=onto,
            properties={
                "kind": KIND_ROTATION_RECOVERY,
                "target_cert": b"\x00" + b"T" * 32,
                "old_handle": h,
            },
        )
        entitled = entitled_signers_for(ctx.handler, recovery)
        assert new in entitled, "the quorum's current set"
        assert old in entitled, (
            "item 49: §9.4 judges a recovery against the CACHED publish's "
            "set too, so that set is entitled — without it a recovery after "
            "an update is refused at every contact, fail-closed, silently"
        )
        assert onto in entitled, (
            "the key being recovered onto signs: it must consent to receive "
            "the authority"
        )

    def test_a_cached_anchor_of_another_quorum_entitles_nobody(self):
        """The control that bounds the arm above. The keeper reads the cached
        entry, so an entry **another** quorum put there must not widen whose
        signatures this recovery may keep — the same condition
        `_verify_recovery_against_cached_publish` enforces, in the one place
        the verifier never looks."""
        from entity_handlers.attestation import entitled_signers_for
        from entity_handlers.identity import KIND_ROTATION_RECOVERY

        ctx = make_ctx()
        mine_kp, mine = signer(17_621)
        theirs_kp, theirs = signer(17_622)
        h_kp, h = signer(17_623)
        for kp in (mine_kp, theirs_kp, h_kp):
            bind_peer(ctx.pathway, kp)

        q = quorum(ctx.pathway, [mine], 1, salt=17_621)
        q_other = quorum(ctx.pathway, [theirs], 1, salt=17_622)
        pub = publish_entity(
            q_other, [theirs], 1, published_handle=h, salt=17_622,
        )
        ph = pub.compute_hash()
        ctx.pathway.emit(quorum_event_path(q_other, ph), pub, _bootstrap_ctx())
        ctx.pathway.emit_hash(
            contacts_quorum_publish_path(h), ph, _bootstrap_ctx(),
        )

        recovery = make_attestation(
            attesting=q, attested=b"\x00" + b"O" * 32,
            properties={
                "kind": KIND_ROTATION_RECOVERY,
                "target_cert": b"\x00" + b"T" * 32,
                "old_handle": h,
            },
        )
        assert theirs not in entitled_signers_for(ctx.handler, recovery), (
            "an entry another quorum seeded must not entitle its set for this "
            "quorum's recovery"
        )


class TestARecoveryOfAHandoffHasAPath:
    """go's §2 shape 3, which §5.3 does not answer: a lifecycle event takes
    its target's tier, a rotation **has no `mode`**, and a recovery may target
    a handoff.

    ⛔ **Live here too, in the same shape go describes**: path resolution read
    `properties.mode` off the target, a handoff has none, so a recovery of a
    handoff resolved to no path and `create_attestation` answered `400` with
    nothing to say why. The tier is now the one the cert at the end of the
    rotation chain sits in.
    """

    def test_the_tier_comes_from_the_cert_at_the_end_of_the_chain(self):
        from entity_handlers.identity import (
            KIND_ROTATION_HANDOFF,
            KIND_ROTATION_RECOVERY,
            canonical_storage_path,
        )

        ctx = make_ctx()
        k_kp, k = signer(17_701)
        bind_peer(ctx.pathway, k_kp)
        q = quorum(ctx.pathway, [k], 1, salt=17_701)

        base = make_attestation(
            attesting=q, attested=b"\x00" + b"B" * 32,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_PUBLIC,
            },
        )
        ctx.pathway.content_store.put(base)
        handoff = make_attestation(
            attesting=b"\x00" + b"0" * 32, attested=b"\x00" + b"1" * 32,
            properties={
                "kind": KIND_ROTATION_HANDOFF,
                "target_cert": base.compute_hash(),
            },
        )
        ctx.pathway.content_store.put(handoff)
        recovery = make_attestation(
            attesting=q, attested=b"\x00" + b"2" * 32,
            properties={
                "kind": KIND_ROTATION_RECOVERY,
                "target_cert": handoff.compute_hash(),
                "old_handle": b"\x00" + b"1" * 32,
            },
        )

        path = canonical_storage_path(recovery, ctx.handler)
        assert path is not None, (
            "a recovery of a handoff resolved to no path — §5.3's tier comes "
            "from the target, and a rotation has no mode of its own"
        )
        assert path.startswith("system/identity/public/cert/"), path

    def test_a_chain_that_names_no_cert_resolves_to_nothing(self):
        """The control, and the fail-closed direction: a rotation chain that
        ends in something that is not a cert has no tier to inherit, and
        guessing one would bind an identity statement at a tier nobody
        chose."""
        from entity_handlers.identity import (
            KIND_ROTATION_RECOVERY,
            canonical_storage_path,
        )

        ctx = make_ctx()
        k_kp, k = signer(17_711)
        bind_peer(ctx.pathway, k_kp)
        q = quorum(ctx.pathway, [k], 1, salt=17_711)
        recovery = make_attestation(
            attesting=q, attested=b"\x00" + b"2" * 32,
            properties={
                "kind": KIND_ROTATION_RECOVERY,
                "target_cert": b"\x00" + b"Z" * 32,  # nothing is stored here
                "old_handle": b"\x00" + b"1" * 32,
            },
        )
        assert canonical_storage_path(recovery, ctx.handler) is None
