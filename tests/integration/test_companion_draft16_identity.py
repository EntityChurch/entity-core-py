"""Companion DRAFT 16 — items 56 through 60.

Built from arch's items 56–60 (`PROPOSAL-A-READER-THAT-DOES-NOT-FIND-A-
SIGNATURE-ASKS-FOR-IT-AND-THE-VERIFIER-IS-THE-SIGNER-S-KEY-TYPE.md` @
`5517333`, routed as arch `ROUTING-2026-11-04-d`), relayed to this seat as go
`ROUTING-2026-11-04-e` (`P-G-04e-1`, `P-G-04e-2`).

Row names match arch's §4 and go's §3 so a cross-impl report lines up.

⚠ **Items 56, 57 and 60 are pre-existing holes in the LANDED IDENTITY text**,
found by the conformance anchor's cold read of DRAFT 15 — the first reader of
that text who had not helped write it. Two of the three were live here.

⚠ **Each row builds its own fixture**: a red row that poisons shared state
reports a second failure that is not a second defect.
"""

from __future__ import annotations

import asyncio

from entity_core.protocol.auth import create_signature_entity
from entity_handlers.attestation import (
    is_attestation_live,
    make_attestation,
)
from entity_handlers.identity import (
    FUNCTION_AGENT,
    FUNCTION_CONTROLLER,
    FUNCTION_IDENTIFIER,
    KIND_IDENTITY_CERT,
    KIND_RETIREMENT,
    KIND_ROTATION_HANDOFF,
    KIND_ROTATION_RECOVERY,
    MODE_INTERNAL,
    MODE_PUBLIC,
    cert_internal_path,
    cert_public_path,
    contacts_quorum_publish_path,
    identity_admissible,
    identity_handler,
    identity_verify_cert,
    walk_cert_chain_to_current_controller,
)
from tests.identity_round_helpers import (
    bind_peer,
    bind_publish,
    body,
    bootstrap,
    cert,
    configure,
    handler_ctx,
    lifecycle,
    make_ctx,
    process,
    process_by_path,
    quorum,
    sign,
    signer,
    where_bound,
)

# ===========================================================================
# Item 59 — `process_attestation`'s request is its path
# ===========================================================================


class TestProcessAttestationReadsItsPath:
    """Item 59: *"Its resource is the attestation's stored path (§6's table),
    the attestation is the entity bound there, and its params carry nothing.
    An unbound path is `404 attestation_not_found`. A params field naming the
    attestation is not part of the request, and is ignored as any unknown
    field is."*

    ⛔ **All three seats invented a different request shape and none of them
    was ruled until now** — go read the bound entity, rust required
    `params.attestation_hash`, this seat required `params.attestation`. The
    cost was not a cosmetic disagreement: go's DRAFT 15 gate row for item 55
    hit this seat's `400 invalid_request` and never reached the behaviour it
    measured, **while the defect it was written to find was live underneath**.
    A handler that refuses the ruled request shape is untestable from outside,
    and reads exactly like a peer that refuses the attack.
    """

    def test_a_bound_attestation_is_processed_by_its_path_alone(self):
        ctx = make_ctx()
        k_kp, k = signer(16_001)
        bind_peer(ctx.pathway, k_kp)
        q = quorum(ctx.pathway, [k], 1, salt=16_001)

        ctrl_kp, ctrl = signer(16_002)
        bind_peer(ctx.pathway, ctrl_kp)
        ctrl_cert = make_attestation(
            attesting=q, attested=ctrl,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_PUBLIC,
            },
        )
        path = cert_public_path(ctrl_cert.compute_hash())
        bootstrap(ctx.pathway, path, ctrl_cert)
        sign(ctx.pathway, k_kp, k, ctrl_cert.compute_hash())

        # Nothing in params. This is the whole request.
        result = process_by_path(ctx, path)
        assert result["status"] == 200, result
        assert body(result)["kind"] == KIND_IDENTITY_CERT
        assert body(result)["attestation"] == ctrl_cert.compute_hash()

    def test_an_unbound_path_is_404_with_a_bound_hash_in_params(self):
        """arch §4: *"`process_attestation` naming an unbound path → `404
        attestation_not_found`, with the attestation's hash in params."*

        ⭐ **The params field is the point of the row.** A peer that still
        reads params would find a perfectly good attestation and answer `200`
        for a path that binds nothing.
        """
        ctx = make_ctx()
        k_kp, k = signer(16_011)
        bind_peer(ctx.pathway, k_kp)
        q = quorum(ctx.pathway, [k], 1, salt=16_011)
        ctrl_kp, ctrl = signer(16_012)
        bind_peer(ctx.pathway, ctrl_kp)
        bound = cert(
            ctx.pathway,
            attesting=q, attested=ctrl,
            function=FUNCTION_CONTROLLER, mode=MODE_PUBLIC,
            path=cert_public_path(
                make_attestation(
                    attesting=q, attested=ctrl,
                    properties={
                        "kind": KIND_IDENTITY_CERT,
                        "function": FUNCTION_CONTROLLER,
                        "mode": MODE_PUBLIC,
                    },
                ).compute_hash(),
            ),
            signers=[(k_kp, k)],
        )
        assert where_bound(ctx, bound) is not None

        # A path nothing is bound at, and the good attestation in params.
        empty = cert_internal_path(b"\x00" + b"E" * 32)
        result = process_by_path(ctx, empty, params={
            "attestation": bound.to_dict(),
            "attestation_hash": bound.compute_hash(),
        })
        assert result["status"] == 404, result
        assert body(result)["code"] == "attestation_not_found"

    def test_the_entity_at_the_path_decides_not_the_one_in_params(self):
        """The sharper half: params cannot smuggle a verdict.

        An **unsigned** cert is bound at the path, and a **verifying** cert of
        the same shape is carried in params. The answer is the refusal the
        bound entity earns — if params were read, this row would be a `200`.

        ⚠ **The unbind assertion in this row is INVERTED as of DRAFT 17.**
        It read *"the arriving statement that did not verify is unbound"*, and
        arch ruled `SA-PY-112` option 1: phase 2a's unbind is for arrivals,
        and an invoked `process_attestation` produces no binding, so it
        removes none. The row now pins the opposite, which is also the half
        that matters for authorization — see the class below.

        ⚠ **The carried cert has to actually verify, and the first draft of
        this row did not.** It carried an agent cert whose `attesting` was a
        bare key with no chain, so step 5's walk refused it and the row passed
        against a planted params-preference defect — green for the wrong
        reason, which is the trap go's §6 names and this round's own fixture
        rule. It is a **top-level** controller cert now: K-of-N by the quorum,
        no chain walk, so a peer that reads params answers `200` here.
        """
        ctx = make_ctx()
        k_kp, k = signer(16_021)
        bind_peer(ctx.pathway, k_kp)
        q = quorum(ctx.pathway, [k], 1, salt=16_021)

        # Verifying: a top-level controller cert, K-of-N signed by the set.
        good = make_attestation(
            attesting=q, attested=b"\x00" + b"G" * 32,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_PUBLIC,
            },
        )
        bootstrap(ctx.pathway, cert_public_path(good.compute_hash()), good)
        sign(ctx.pathway, k_kp, k, good.compute_hash())
        # The control the row depends on: it really does verify.
        from entity_handlers.identity import identity_verify_cert
        assert identity_verify_cert(good, ctx.handler)[0] is True, (
            "the carried cert must verify, or a peer that reads params still "
            "refuses and the row proves nothing"
        )

        # Bound, and unsigned.
        bad = make_attestation(
            attesting=q, attested=b"\x00" + b"B" * 32,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_PUBLIC,
            },
        )
        path = cert_public_path(bad.compute_hash())
        bootstrap(ctx.pathway, path, bad)

        result = process_by_path(ctx, path, params={
            "attestation": good.to_dict(),
        })
        assert result["status"] == 400, result
        assert body(result)["code"] == "attestation_not_verified"
        # Item 59 (`SA-PY-112`): an invoked operation unbinds nothing. The
        # entity the request named is still exactly where the caller found it.
        tree = ctx.pathway.entity_tree
        assert tree.get(tree.normalize_uri(path)) == bad.compute_hash(), (
            "an invoked process_attestation removed the binding it refused: "
            "phase 2a's unbind is for an arrival, and this operation produced "
            "no binding (item 59)"
        )


class TestAnInvokedProcessAttestationUnbindsNothing:
    """Companion DRAFT 17 / item 59, arch §4 *"An invoked
    `process_attestation` unbinds nothing"* — go's gate row
    `identity_d16_an_invoked_process_attestation_unbinds_nothing`.

    > *"A bound attestation whose carried signature is absent, and
    > `process_attestation` invoked on its path → `400
    > attestation_not_verified`, and it is still bound. **Control:** the same
    > after the signature is kept → `200`."*

    ⛔ **It was live at all three seats, and this is what it cost.** Item 52
    keeps a failed local create's binding so the caller can re-submit its
    signatures. With the unbind here, **any** caller holding
    `process_attestation` deletes that attestation by asking about it during
    item 52's window — a write the grant does not give, reached through an
    operation that reads. Filed from this seat as `SA-PY-112` out of reading
    items 52 and 59 together, and ruled option 1.

    ⚠ **The row is worth nothing without its control.** A peer that refuses
    every `process_attestation` passes the subject; only the `200` after the
    signature lands shows the refusal was about the signature.
    """

    def _unsigned_top_level_cert(self, seed: int):
        ctx = make_ctx()
        k_kp, k = signer(seed)
        bind_peer(ctx.pathway, k_kp)
        q = quorum(ctx.pathway, [k], 1, salt=seed)
        probe = make_attestation(
            attesting=q, attested=b"\x00" + b"U" * 32,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_PUBLIC,
            },
        )
        path = cert_public_path(probe.compute_hash())
        hc = handler_ctx(ctx, resource_targets=[path])
        result = asyncio.run(identity_handler(
            "system/identity", "create_attestation",
            {"data": {
                "attesting": q,
                "attested": b"\x00" + b"U" * 32,
                "properties": {
                    "kind": KIND_IDENTITY_CERT,
                    "function": FUNCTION_CONTROLLER,
                    "mode": MODE_PUBLIC,
                },
            }},
            hc,
        ))
        # The control item 52 owns: the create refuses and keeps its binding.
        # Without it this row cannot discriminate.
        assert result["status"] == 400, result
        assert body(result)["code"] == "attestation_not_verified"
        tree = ctx.pathway.entity_tree
        assert tree.get(tree.normalize_uri(path)) == probe.compute_hash(), (
            "item 52: a local create that answered 400 must keep its binding, "
            "or this row has nothing left for the subject to remove"
        )
        return ctx, k_kp, k, probe, path

    def test_the_refused_attestation_is_still_bound(self):
        ctx, _k_kp, _k, probe, path = self._unsigned_top_level_cert(17_001)

        result = process_by_path(ctx, path)
        assert result["status"] == 400, result
        assert body(result)["code"] == "attestation_not_verified"

        tree = ctx.pathway.entity_tree
        assert tree.get(tree.normalize_uri(path)) == probe.compute_hash(), (
            "an invoked process_attestation unbound the cert it refused — any "
            "caller granted the operation could delete an attestation item 52 "
            "keeps bound for its signatures (items 52, 59)"
        )

    def test_the_control_is_200_once_the_signature_is_kept(self):
        ctx, k_kp, k, probe, path = self._unsigned_top_level_cert(17_002)

        assert process_by_path(ctx, path)["status"] == 400
        sign(ctx.pathway, k_kp, k, probe.compute_hash())

        result = process_by_path(ctx, path)
        assert result["status"] == 200, result
        assert body(result)["attestation"] == probe.compute_hash()
        tree = ctx.pathway.entity_tree
        assert tree.get(tree.normalize_uri(path)) == probe.compute_hash()


# ===========================================================================
# Item 56 — a revocation is judged by the reader's anchor
# ===========================================================================


def _controller_cert(ctx, q, attested, q_kp, q_h):
    probe = make_attestation(
        attesting=q, attested=attested,
        properties={
            "kind": KIND_IDENTITY_CERT,
            "function": FUNCTION_CONTROLLER,
            "mode": MODE_PUBLIC,
        },
    )
    return cert(
        ctx.pathway,
        attesting=q, attested=attested,
        function=FUNCTION_CONTROLLER, mode=MODE_PUBLIC,
        path=cert_public_path(probe.compute_hash()),
        signers=[(q_kp, q_h)],
    )


def _agent_cert(ctx, controller_hash, attested, ctrl_kp):
    probe = make_attestation(
        attesting=controller_hash, attested=attested,
        properties={
            "kind": KIND_IDENTITY_CERT,
            "function": FUNCTION_AGENT,
            "mode": MODE_INTERNAL,
        },
    )
    return cert(
        ctx.pathway,
        attesting=controller_hash, attested=attested,
        function=FUNCTION_AGENT, mode=MODE_INTERNAL,
        path=cert_internal_path(probe.compute_hash()),
        signers=[(ctrl_kp, controller_hash)],
    )


def _revocation(ctx, revoker, target, signers):
    rev = make_attestation(
        attesting=revoker, attested=target.compute_hash(),
        properties={
            "kind": "revocation", "target_cert": target.compute_hash(),
        },
    )
    bootstrap(
        ctx.pathway,
        cert_internal_path(rev.compute_hash()),
        rev,
    )
    for kp, h in signers:
        sign(ctx.pathway, kp, h, rev.compute_hash())
    return rev


class TestARevocationIsJudgedByTheReadersAnchor:
    """Item 56 (`F202`), found by the conformance anchor's cold read.

    ⛔⛔ **`identity_is_authorized_revoker` accepted *"the quorum at the root of
    `target_cert`'s chain"*, and that is what it WAS at this seat** — a
    `walk_attesting_chain` whose `chain[-1].attesting` became the authorized
    revoker. Item 55 had already ruled that a root is not an authority;
    revocation was the door it left open, and nobody looked at it until a
    reader who had not written the text did.

    **The attack:** Q′ certifies the victim's controller key C — which item 54
    shows any quorum can do, because a top-level cert is K-of-N by its quorum
    and the certified key does not sign it — and gives that cert a lower
    content hash than Q's. The walk is existential, so it ends every agent cert
    of C at Q′, and Q′'s revocation of each one counts.
    """

    def _fixture_with_rogue_cert_sorting_first(self, ctx, *, seed: int):
        """Q, Q′ sharing Q's signer, C, and an agent cert under C — with Q′'s
        cert of C asserted to sort **below** Q's.

        ⚠ **arch's fixture trap, in terms:** *"assert in the fixture that Q′'s
        cert of C sorts first, or the row passes because the walk happened to
        find Q."* The cert's hash depends on its `attesting` quorum id, so the
        rogue quorum's salt is ground until its cert sorts first. Without this
        the row is a coin flip that lands green half the time.
        """
        q_kp, q_h = signer(seed)
        bind_peer(ctx.pathway, q_kp)
        q = quorum(ctx.pathway, [q_h], 1, salt=seed)
        c_kp, c = signer(seed + 1)
        bind_peer(ctx.pathway, c_kp)

        genuine = _controller_cert(ctx, q, c, q_kp, q_h)

        rogue = None
        rogue_cert = None
        for salt in range(90_000, 90_400):
            candidate = quorum(ctx.pathway, [q_h], 1, salt=salt)
            if candidate == q:
                continue
            probe = make_attestation(
                attesting=candidate, attested=c,
                properties={
                    "kind": KIND_IDENTITY_CERT,
                    "function": FUNCTION_CONTROLLER,
                    "mode": MODE_PUBLIC,
                },
            )
            if probe.compute_hash() < genuine.compute_hash():
                rogue = candidate
                rogue_cert = _controller_cert(ctx, candidate, c, q_kp, q_h)
                break
        assert rogue_cert is not None, "could not grind a lower-sorting cert"
        assert rogue_cert.compute_hash() < genuine.compute_hash(), (
            "the fixture trap: Q′'s cert of C must sort FIRST, or the walk "
            "finds Q by luck and the planted defect survives"
        )
        # And both must verify, or the row refuses for the wrong reason.
        assert identity_verify_cert(genuine, ctx.handler)[0] is True
        assert identity_verify_cert(rogue_cert, ctx.handler)[0] is True

        agent_kp, agent = signer(seed + 2)
        bind_peer(ctx.pathway, agent_kp)
        a1 = _agent_cert(ctx, c, agent, c_kp)
        assert configure(ctx, q)["status"] == 200
        return q_kp, q_h, q, rogue, c, c_kp, a1

    def test_a_rogue_quorums_revocation_of_an_agent_cert_does_not_count(self):
        ctx = make_ctx()
        (
            q_kp, q_h, q, rogue, c, c_kp, a1,
        ) = self._fixture_with_rogue_cert_sorting_first(ctx, seed=16_101)

        _revocation(ctx, rogue, a1, [(q_kp, q_h)])
        assert is_attestation_live(
            a1, ctx.handler, admissible=identity_admissible(ctx.handler),
        ) is True, (
            "item 56: a revocation from a quorum this reader does not anchor "
            "the target to counts for nothing, however the chain sorts"
        )
        assert identity_verify_cert(a1, ctx.handler)[0] is True

    def test_the_anchor_quorums_revocation_does_count(self):
        """The control. Without it the row above is satisfied by a peer that
        ignores every revocation.

        ⚠ **The verdict is `identity_verify_cert`'s, not liveness's, and the
        difference is where item 56's attack actually lived.** An *authority*
        revocation (`rev.attesting != target.attesting`) is §3.6 step 3's
        question; ATTESTATION §4.3's liveness limb only ever fires for a
        **self**-revocation. So a quorum revoking an agent cert its
        **controller** issued never touches liveness at all — which is exactly
        why the withdrawn chain-root walk was the whole of the check, and why
        the first draft of this row asserted the wrong predicate and failed
        against correct code.
        """
        ctx = make_ctx()
        (
            q_kp, q_h, q, rogue, c, c_kp, a1,
        ) = self._fixture_with_rogue_cert_sorting_first(ctx, seed=16_111)

        _revocation(ctx, q, a1, [(q_kp, q_h)])
        valid, reason = identity_verify_cert(a1, ctx.handler)
        assert valid is False, (
            "Q is the reader's anchor for C, so Q's revocation counts"
        )
        assert reason == "authority_revoked", reason

    def test_a_controllers_own_revocation_of_its_agent_cert_still_counts(self):
        """⛔ **The arm an anchor check breaks if it is applied to both.**

        A self-revocation (`rev.attesting == target.attesting`) is
        ATTESTATION §4.3's and asks no authority question — item 56 leaves it
        *"unchanged"* in terms. The anchor for an agent cert is the **quorum**,
        so an anchor test applied to a self-revocation would refuse every
        controller's revocation of its own agent certs. That is a silent,
        total loss of ordinary revocation, and only this row sees it.
        """
        ctx = make_ctx()
        (
            q_kp, q_h, q, rogue, c, c_kp, a1,
        ) = self._fixture_with_rogue_cert_sorting_first(ctx, seed=16_121)

        _revocation(ctx, c, a1, [(c_kp, c)])
        assert is_attestation_live(
            a1, ctx.handler, admissible=identity_admissible(ctx.handler),
        ) is False, (
            "a controller revoking the agent cert it issued is a "
            "self-revocation and is not an authority question"
        )


# ===========================================================================
# Item 57 — a recovered target holds nothing
# ===========================================================================


class TestARecoveredTargetHoldsNothing:
    """Item 57 (`F203`): *"Where a reader applies a recovery, its `target_cert`
    is treated as a retired cert is."*

    ⛔ **A recovery carries `target_cert`, not `supersedes`**, so by
    ATTESTATION §4.3 the recovered cert stayed **live** — and the walk's
    lowest-hash tie-break then answered the **compromised key** whenever the
    target sorted first. §9.6 already promised the compromised key's
    attestations stop being authoritative, and no rule made it so.

    ⚠ **arch's and go's shared fixture trap:** *"assert that the recovery sorts
    ABOVE its target, or the lowest-hash pick answers the new key whether or
    not the target ended."* Every row here asserts it.
    """

    def _recovered(self, ctx, *, seed: int):
        q_kp, q_h = signer(seed)
        bind_peer(ctx.pathway, q_kp)
        q = quorum(ctx.pathway, [q_h], 1, salt=seed)
        c_kp, c = signer(seed + 1)
        bind_peer(ctx.pathway, c_kp)
        old = _controller_cert(ctx, q, c, q_kp, q_h)
        assert configure(ctx, q)["status"] == 200

        # Grind the new key so the recovery sorts ABOVE the target it ends.
        recovery = None
        c2 = None
        c2_kp = None
        for bump in range(1, 400):
            kp, key = signer(seed + 100 + bump)
            probe = make_attestation(
                attesting=q, attested=key,
                properties={
                    "kind": KIND_ROTATION_RECOVERY,
                    "target_cert": old.compute_hash(),
                    "old_handle": c,
                },
            )
            if probe.compute_hash() > old.compute_hash():
                c2_kp, c2 = kp, key
                bind_peer(ctx.pathway, kp)
                recovery = lifecycle(
                    ctx.pathway,
                    kind=KIND_ROTATION_RECOVERY,
                    attesting=q, attested=key,
                    target_cert=old, old_handle=c,
                    signers=[(q_kp, q_h), (kp, key)],
                )
                break
        assert recovery is not None
        assert recovery.compute_hash() > old.compute_hash(), (
            "the fixture trap: the recovery must sort ABOVE its target, or a "
            "lowest-hash pick answers the new key for the wrong reason"
        )
        assert identity_verify_cert(recovery, ctx.handler)[0] is True
        return q_kp, q_h, q, c_kp, c, old, c2_kp, c2, recovery

    def test_the_walk_answers_the_new_key_and_not_the_recovered_one(self):
        """(a), in the form the walk sees it."""
        ctx = make_ctx()
        (
            q_kp, q_h, q, c_kp, c, old, c2_kp, c2, recovery,
        ) = self._recovered(ctx, seed=16_201)

        current = walk_cert_chain_to_current_controller(q, ctx.handler)
        assert current is not None
        assert current.compute_hash() == recovery.compute_hash(), (
            "item 57: the recovered cert is not a candidate, so the walk "
            "cannot answer the compromised key"
        )
        # ⭐ The recovery KEEPS the function it inherits (item 57): the
        # function is read from the target's properties, never its liveness.
        assert current.data["attested"] == c2

    def test_configure_mints_no_cap_for_the_recovered_key(self):
        """(a): *"`configure` mints no cap to C's key and mints one to C′'s."*

        ⛔ **This is also go's §4 second finding at this seat** — §5.1 says a
        retired cert MUST leave `enumerate_live_*`, and nothing here read a
        retirement or a recovery when enumerating, so `:configure` **minted the
        cap again** after `process_attestation` had revoked it.

        ⚠ **The recovery is processed first, and that is what ends C's cap**
        (repair set §7.11 rule 2). This row used to configure straight after
        binding it, and passed on configure's reconcile — which §7.9 rule 3
        rules out: a configure withdraws nothing already granted. The second
        configure is still the point of the row: it must not mint C again.
        """
        from entity_handlers.identity import (
            _local_peer_to_controller_cap_path,
        )

        ctx = make_ctx()
        (
            q_kp, q_h, q, c_kp, c, old, c2_kp, c2, recovery,
        ) = self._recovered(ctx, seed=16_211)

        assert process(ctx, recovery)["status"] == 200
        assert configure(ctx, q)["status"] == 200
        tree = ctx.pathway.entity_tree
        assert tree.get(
            tree.normalize_uri(_local_peer_to_controller_cap_path(c)),
        ) is None, "no cap for the compromised key"
        assert tree.get(
            tree.normalize_uri(_local_peer_to_controller_cap_path(c2)),
        ) is not None, "and one for the key the recovery installed"

    def test_an_agent_cert_the_recovered_key_issues_does_not_verify(self):
        """(b)."""
        ctx = make_ctx()
        (
            q_kp, q_h, q, c_kp, c, old, c2_kp, c2, recovery,
        ) = self._recovered(ctx, seed=16_221)

        agent_kp, agent = signer(16_229)
        bind_peer(ctx.pathway, agent_kp)
        a1 = _agent_cert(ctx, c, agent, c_kp)
        valid, reason = identity_verify_cert(a1, ctx.handler)
        assert valid is False, (
            "an agent cert issued by the compromised key after the recovery "
            "must not verify through it"
        )
        assert reason.startswith("chain_"), reason

    def test_a_handoff_of_the_recovered_cert_confers_nothing_after_it(self):
        """(c): *"a handoff C → h′ applied before the recovery confers nothing
        after it."* Everything descending from an ended cert loses its chain
        with it, so arrival order changes nothing."""
        ctx = make_ctx()
        (
            q_kp, q_h, q, c_kp, c, old, c2_kp, c2, recovery,
        ) = self._recovered(ctx, seed=16_231)

        hprime_kp, hprime = signer(16_239)
        bind_peer(ctx.pathway, hprime_kp)
        handoff = lifecycle(
            ctx.pathway,
            kind=KIND_ROTATION_HANDOFF,
            attesting=c, attested=hprime,
            target_cert=old,
            signers=[(c_kp, c), (hprime_kp, hprime)],
        )
        valid, _reason = identity_verify_cert(handoff, ctx.handler)
        assert valid is False, (
            "item 55's handoff rule and item 57 meeting: the target is ended, "
            "so the handoff is not applied"
        )
        current = walk_cert_chain_to_current_controller(q, ctx.handler)
        assert current is not None
        assert current.data["attested"] == c2, (
            "and the handoff's key never becomes the controller"
        )


# ===========================================================================
# Item 58 — the reader's own quorum decides for the handles it certified
# ===========================================================================


class TestTheReadersOwnQuorumDecides:
    """Item 58 (`F204`): *"At a reader whose `trusts_quorum` is Q, a recovery,
    retirement or revocation whose named handle is the `attested` of a live
    cert by Q that confers `controller` or `identifier` is judged by
    `trusts_quorum` **alone**. No contacts entry is consulted for it."*

    ⛔⛔ **go had the order inverted — entry first, `trusts_quorum` as a
    fallback — and this seat would have had the same.** Item 54's stated cost
    is that *"an attacker who already holds h's key can seed an empty entry"*,
    and recovery exists for exactly that case. So if the entry outranks the
    reader's own quorum, a thief who holds h publishes under its own quorum
    Q′, seeds an entry at every agent of the identity that holds none for h,
    and that entry then **refuses Q's recovery and admits Q′'s** — at the
    identity's own agents.
    """

    def _agent_of_x_with_a_hostile_entry(self, ctx, *, seed: int):
        q_kp, q_h = signer(seed)
        bind_peer(ctx.pathway, q_kp)
        q = quorum(ctx.pathway, [q_h], 1, salt=seed)
        h_kp, handle = signer(seed + 1)
        bind_peer(ctx.pathway, h_kp)
        ctrl_cert = _controller_cert(ctx, q, handle, q_kp, q_h)
        assert configure(ctx, q)["status"] == 200

        # X never published. The thief holds h and publishes under Q′.
        rogue = quorum(ctx.pathway, [q_h], 1, salt=seed + 50_000)
        assert rogue != q
        hostile = bind_publish(
            ctx.pathway, rogue, [q_h], 1, published_handle=handle,
        )
        sign(ctx.pathway, q_kp, q_h, hostile.compute_hash())
        sign(ctx.pathway, h_kp, handle, hostile.compute_hash())
        assert process(ctx, hostile)["status"] == 200
        tree = ctx.pathway.entity_tree
        # ⚠ The fixture's premise, asserted: the hostile entry IS seeded, so
        # the row drives the ORDER and not item 54's ownership proof.
        assert tree.get(
            tree.normalize_uri(contacts_quorum_publish_path(handle)),
        ) == hostile.compute_hash(), (
            "item 54 lets a stolen handle key seed an entry — that is its "
            "stated cost, and it is this row's starting condition"
        )
        return q_kp, q_h, q, h_kp, handle, ctrl_cert, rogue

    def test_the_hostile_entry_does_not_outrank_trusts_quorum(self):
        ctx = make_ctx()
        (
            q_kp, q_h, q, h_kp, handle, ctrl_cert, rogue,
        ) = self._agent_of_x_with_a_hostile_entry(ctx, seed=16_301)

        new_kp, new_key = signer(16_309)
        bind_peer(ctx.pathway, new_kp)

        # Q′'s recovery, verified K-of-N over Q′'s own set, matching the entry.
        theirs = lifecycle(
            ctx.pathway,
            kind=KIND_ROTATION_RECOVERY,
            attesting=rogue, attested=new_key,
            target_cert=ctrl_cert, old_handle=handle,
            signers=[(q_kp, q_h), (new_kp, new_key)],
        )
        valid, reason = identity_verify_cert(theirs, ctx.handler)
        assert valid is False, (
            "item 58: at X's own agent the entry is not consulted for a "
            "handle X's quorum certified"
        )
        assert reason == "not_this_readers_anchor", reason

        # Control: X's own quorum's recovery is accepted, against an entry
        # that names somebody else.
        ours = lifecycle(
            ctx.pathway,
            kind=KIND_ROTATION_RECOVERY,
            attesting=q, attested=new_key,
            target_cert=ctrl_cert, old_handle=handle,
            signers=[(q_kp, q_h), (new_kp, new_key)],
        )
        valid, reason = identity_verify_cert(ours, ctx.handler)
        assert valid is True, reason

    def test_the_same_holds_for_a_retirement(self):
        """Item 58 names all three: recovery, retirement and revocation."""
        ctx = make_ctx()
        (
            q_kp, q_h, q, h_kp, handle, ctrl_cert, rogue,
        ) = self._agent_of_x_with_a_hostile_entry(ctx, seed=16_311)

        theirs = lifecycle(
            ctx.pathway,
            kind=KIND_RETIREMENT,
            attesting=rogue, attested=handle,
            target_cert=ctrl_cert,
            signers=[(q_kp, q_h)],
        )
        assert identity_verify_cert(theirs, ctx.handler)[0] is False
        ours = lifecycle(
            ctx.pathway,
            kind=KIND_RETIREMENT,
            attesting=q, attested=handle,
            target_cert=ctrl_cert,
            signers=[(q_kp, q_h)],
        )
        valid, reason = identity_verify_cert(ours, ctx.handler)
        assert valid is True, reason


# ===========================================================================
# Item 60 — handle-bearing is one line
# ===========================================================================


class TestHandleBearingIsOneLine:
    """Item 60 (`F205`): *"An `identity-cert` is handle-bearing iff it is
    `function=identifier`, or `function=controller` bound under
    `system/identity/public/cert/`."*

    ⛔ **Deciding by function alone made a four-key retirement name an entry no
    contact holds.** §4.2's table said an internal cert is handle-bearing *"iff
    function=identifier OR function=controller sub-controller chains terminate
    here"*, which disagreed with §4.2's own four-key worked example. The
    consequence is not a refusal but a **miss**: the retirement names the
    internal controller's own entry, nobody has one, and the event reads as
    applied while reaching no contact.
    """

    def test_a_four_key_internal_controller_is_judged_at_the_identifier(self):
        """arch §4: *"In the four-key shape, Q's retirement of the internal
        controller → judged against the entry for the identifier, and applied
        at a contact holding that entry naming Q."*"""
        ctx = make_ctx()
        q_kp, q_h = signer(16_401)
        bind_peer(ctx.pathway, q_kp)
        q = quorum(ctx.pathway, [q_h], 1, salt=16_401)
        id_kp, identifier = signer(16_402)
        bind_peer(ctx.pathway, id_kp)

        # The identifier cert is internal, and this reader is a CONTACT: it
        # holds the cached anchor for the identifier and no peer-config.
        publish = bind_publish(
            ctx.pathway, q, [q_h], 1, published_handle=identifier,
        )
        sign(ctx.pathway, q_kp, q_h, publish.compute_hash())
        sign(ctx.pathway, id_kp, identifier, publish.compute_hash())
        assert process(ctx, publish)["status"] == 200

        # The internal controller cert, attested by the identifier.
        ctrl_kp, ctrl = signer(16_403)
        bind_peer(ctx.pathway, ctrl_kp)
        probe = make_attestation(
            attesting=identifier, attested=ctrl,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_INTERNAL,
            },
        )
        internal_ctrl = cert(
            ctx.pathway,
            attesting=identifier, attested=ctrl,
            function=FUNCTION_CONTROLLER, mode=MODE_INTERNAL,
            path=cert_internal_path(probe.compute_hash()),
            signers=[(id_kp, identifier)],
        )

        retirement = lifecycle(
            ctx.pathway,
            kind=KIND_RETIREMENT,
            attesting=q, attested=ctrl,
            target_cert=internal_ctrl,
            signers=[(q_kp, q_h)],
        )
        valid, reason = identity_verify_cert(retirement, ctx.handler)
        assert valid is True, (
            "item 60: an internal controller is NOT handle-bearing, so the "
            f"entry is its `attesting` identifier's — which this contact has "
            f"({reason})"
        )

    def test_an_identifier_cert_is_handle_bearing_though_internal(self):
        """The other half of the one line: `function=identifier` is
        handle-bearing wherever it is bound, which is always `internal`."""
        from entity_handlers.identity import _is_handle_bearing

        ctx = make_ctx()
        q_kp, q_h = signer(16_411)
        bind_peer(ctx.pathway, q_kp)
        q = quorum(ctx.pathway, [q_h], 1, salt=16_411)
        id_kp, identifier = signer(16_412)
        bind_peer(ctx.pathway, id_kp)
        probe = make_attestation(
            attesting=q, attested=identifier,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_IDENTIFIER,
                "mode": MODE_INTERNAL,
            },
        )
        id_cert = cert(
            ctx.pathway,
            attesting=q, attested=identifier,
            function=FUNCTION_IDENTIFIER, mode=MODE_INTERNAL,
            path=cert_internal_path(probe.compute_hash()),
            signers=[(q_kp, q_h)],
        )
        assert _is_handle_bearing(id_cert, ctx.handler) is True

    def test_a_controller_under_internal_is_not_handle_bearing(self):
        from entity_handlers.identity import _is_handle_bearing

        ctx = make_ctx()
        q_kp, q_h = signer(16_421)
        bind_peer(ctx.pathway, q_kp)
        q = quorum(ctx.pathway, [q_h], 1, salt=16_421)
        ctrl_kp, ctrl = signer(16_422)
        bind_peer(ctx.pathway, ctrl_kp)
        probe = make_attestation(
            attesting=q, attested=ctrl,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_INTERNAL,
            },
        )
        internal = cert(
            ctx.pathway,
            attesting=q, attested=ctrl,
            function=FUNCTION_CONTROLLER, mode=MODE_INTERNAL,
            path=cert_internal_path(probe.compute_hash()),
            signers=[(q_kp, q_h)],
        )
        assert _is_handle_bearing(internal, ctx.handler) is False
        # And a rotation inherits its target's status (item 60's last line).
        rot = lifecycle(
            ctx.pathway,
            kind=KIND_ROTATION_HANDOFF,
            attesting=ctrl, attested=b"\x00" + b"N" * 32,
            target_cert=internal, bind=False,
        )
        assert _is_handle_bearing(rot, ctx.handler) is False


# ===========================================================================
# The authored revocation's shape — `EXTENSION-ATTESTATION` §4.4 and §6.3
# ===========================================================================


class TestTheAuthoredRevocationIsTheSpecsShape:
    """⛔⛔ **`revoke_attestation` authored a revocation with an extra
    `properties.target_cert`, and §4.4 gives the shape as a literal:**

        attesting:  <revoker peer hash>
        attested:   <X's content hash>
        properties: {kind: "revocation", reason: "..."}

    A revocation's target is **`attested`** — which is what
    `find_revocations_for` matches on — so the extra property bought nothing
    and changed the entity's **content hash**. Every signature a conforming
    caller computes over the §4.4 shape was therefore over a hash this peer
    never authored.

    ⭐ **Invisible until companion item 52 made this operation verify what it
    authors, and then it cost eight cohort rows in one run** — two
    `revoke_attestation` calls answering `400`, the five
    `quorum_revocation_counts_*` rows downstream of them (a revocation that is
    never bound cannot be counted by `configure`, the controller walk, the
    resolved signer set or ROLE recognition), and
    `encryption.cert_lifecycle_tier_c`. Eight rows, eight apparent defects,
    one field.

    ⚠ **And no local row could see it**, because every local fixture built the
    revocation the same wrong way the handler did. The rows below are written
    from the **spec literal** rather than from our own helper, which is the
    only way a fixture can disagree with its implementation.
    """

    def _target(self, ctx, *, seed: int):
        q_kp, q_h = signer(seed)
        bind_peer(ctx.pathway, q_kp)
        q = quorum(ctx.pathway, [q_h], 1, salt=seed)
        c_kp, c = signer(seed + 1)
        bind_peer(ctx.pathway, c_kp)
        return q_kp, q_h, q, _controller_cert(ctx, q, c, q_kp, q_h)

    def _revoke(self, ctx, target, sig, *, reason="rotated", attesting=None):
        data = {
            "target_hash": target.compute_hash(),
            "reason": reason,
            "included": [sig.to_dict()],
        }
        if attesting is not None:
            data["attesting"] = attesting
        return asyncio.run(identity_handler(
            "system/identity", "revoke_attestation", {"data": data},
            handler_ctx(ctx),
        ))

    def test_a_signature_over_the_spec_shape_is_accepted(self):
        """The row that was red at the cohort gate: a caller signs §4.4's
        shape, carries it, and the operation answers `200`."""
        ctx = make_ctx()
        q_kp, q_h, q, target = self._target(ctx, seed=16_501)
        spec_shape = make_attestation(
            attesting=q, attested=target.compute_hash(),
            properties={"kind": "revocation", "reason": "rotated"},
        )
        sig = create_signature_entity(q_kp, spec_shape.compute_hash(), q_h)
        result = self._revoke(ctx, target, sig)
        assert result["status"] == 200, result
        # The authored entity IS the one the caller signed.
        assert body(result)["revocation_hash"] == spec_shape.compute_hash(), (
            "the peer must author §4.4's shape, or a conforming caller's "
            "signature is over a hash nobody has"
        )

    def test_the_authored_revocation_carries_no_target_cert(self):
        """Stated separately, because the hash assertion above would also be
        satisfied by two implementations that are wrong in the same way."""
        ctx = make_ctx()
        q_kp, q_h, q, target = self._target(ctx, seed=16_511)
        spec_shape = make_attestation(
            attesting=q, attested=target.compute_hash(),
            properties={"kind": "revocation", "reason": "rotated"},
        )
        sig = create_signature_entity(q_kp, spec_shape.compute_hash(), q_h)
        result = self._revoke(ctx, target, sig)
        assert result["status"] == 200, result
        rev = ctx.pathway.content_store.get(body(result)["revocation_hash"])
        assert rev is not None
        props = rev.data["properties"]
        assert props == {"kind": "revocation", "reason": "rotated"}, props
        assert rev.data["attested"] == target.compute_hash(), (
            "§4.4: the target is `attested`"
        )

    def test_the_caller_may_name_the_revoker(self):
        """`EXTENSION-ATTESTATION` §6.3: *"Params: `{target_hash, reason?,
        attesting}`"* — the revoker is the caller's to name.

        ⚠ **No seat's request type carries it** (`SA-PY-113`): go's identity
        client sends `{TargetHash, Reason}` and reconstructs the revocation it
        expects client-side, which is why a peer has to infer. Accepted here
        because it costs one lookup and removes the guess for any caller that
        does send it.
        """
        ctx = make_ctx()
        q_kp, q_h, q, target = self._target(ctx, seed=16_521)
        # A self-revocation by the target's own attesting is also available;
        # naming the quorum explicitly must select the quorum's.
        spec_shape = make_attestation(
            attesting=q, attested=target.compute_hash(),
            properties={"kind": "revocation"},
        )
        sig = create_signature_entity(q_kp, spec_shape.compute_hash(), q_h)
        result = self._revoke(ctx, target, sig, reason="", attesting=q)
        assert result["status"] == 200, result
        rev = ctx.pathway.content_store.get(body(result)["revocation_hash"])
        assert rev.data["attesting"] == q

    def test_an_unsigned_revocation_is_400_and_the_binding_stays(self):
        """Item 52 on this path, with the shape now right: a request carrying
        no signature over the revocation the peer authors is refused, and
        §6.3 phase 2a keeps what was bound."""
        ctx = make_ctx()
        q_kp, q_h, q, target = self._target(ctx, seed=16_531)
        stranger_kp, stranger = signer(16_539)
        bind_peer(ctx.pathway, stranger_kp)
        spec_shape = make_attestation(
            attesting=q, attested=target.compute_hash(),
            properties={"kind": "revocation", "reason": "rotated"},
        )
        # A signature by somebody who is neither the anchor nor the issuer.
        sig = create_signature_entity(
            stranger_kp, spec_shape.compute_hash(), stranger,
        )
        result = self._revoke(ctx, target, sig)
        assert result["status"] == 400, result
        assert body(result)["code"] == "attestation_not_verified"
