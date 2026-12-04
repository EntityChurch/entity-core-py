"""Companion DRAFT 18 — a merge is judged ONCE, and §9.2 confines the
controllers that are not the handle.

Four rulings arrived together (arch `ROUTING-2026-11-05-b`, repair set §7) and
go measured each of them against this tree from outside
(`ROUTING-2026-11-05-f` §4/§5, `-h` §3/§4/§5):

- **R-3 / `P-G-05f-1`** — *"one write is judged once, after its last binding,
  and the order in which the write binds them MUST NOT change any verdict **or
  any side effect**."* The arrival convergence here ran **one pass in bind
  order**, so a recovery that bound before the publish it answers to was
  refused and unbound. Red at this seat, arm 2, round 1.
- **R-3's second row / `P-G-05h-1`** — two statements in one merge that both
  read h's contacts entry, one of which **moves** it (item 54). Re-judging only
  what was refused is not enough: accepting a statement can change what another
  one's verdict reads. go's verdict for this seat was *"varies between rounds in
  the same path order."*
- **`P-G-05f-2`** — a recovery **created** with its K-of-N signature carried,
  at a peer trusting its quorum, answered `400 attestation_not_verified` with
  the binding kept. Items 52 and 58 say `200`.
- **§9.2 / `P-G-05h-2`** — refuse an attestation under
  `system/identity/public/` whose **entitled signers** include a key attested
  by a controller cert that is not handle-bearing and that verifies to the
  reader's own anchor. The four-key arm was red here: an internal controller's
  public agent cert was kept, and stayed kept after its controller retired.
- **R-5 / `P-G-05h-2`** — a remote `system/tree:put` is an arrival too
  (§6.3's *"regardless of source"*), which this seat had filed as
  `SA-PY-114`'s residue and left unbuilt.

⚠ **These rows are the build's own evidence and do not satisfy DRAFT 17 §4.**
Every statement below is authored in this process, so each row is this
implementation's reading of the item. The satisfying measurement is go's gate
driving this peer from outside; the rows exist so a regression is caught here
first.
"""

from __future__ import annotations

import asyncio
from typing import Any

from entity_core.handlers.context import HandlerContext
from entity_core.protocol.auth import (
    create_identity_entity,
    create_signature_entity,
)
from entity_core.protocol.entity import Entity
from entity_handlers.attestation import make_attestation
from entity_handlers.identity import (
    FUNCTION_AGENT,
    FUNCTION_CONTROLLER,
    KIND_IDENTITY_CERT,
    KIND_ROTATION_RECOVERY,
    MODE_INTERNAL,
    MODE_PUBLIC,
    cert_internal_path,
    cert_public_path,
    contacts_quorum_publish_path,
    identity_handler,
)
from entity_handlers.tree import tree_handler
from tests.identity_round_helpers import (
    bind_peer,
    body,
    cert,
    configure,
    handler_ctx,
    make_ctx,
    publish_entity,
    quorum,
    quorum_event_path,
    signer,
)

_OPEN = {"grants": [{
    "handlers": {"include": ["*"]},
    "operations": {"include": ["*"]},
    "resources": {"include": ["*"]},
}]}


def _sig(kp, signer_hash: bytes, target: bytes) -> Entity:
    return create_signature_entity(kp, target, signer_hash)


def _snapshot(bindings: dict[str, bytes]) -> Entity:
    return Entity(
        type="system/tree/snapshot", data={"bindings": dict(bindings)},
    )


def _tree_ctx(ctx) -> HandlerContext:
    return HandlerContext(
        local_peer_id=ctx.keypair.peer_id,
        remote_peer_id=ctx.keypair.peer_id,
        handler_grant=_OPEN,
        caller_capability=_OPEN,
        emit_pathway=ctx.pathway,
        handler_pattern="system/tree",
        keypair=ctx.keypair,
    )


def _arrive(
    ctx, bindings: dict[str, bytes], carried: list[Entity],
) -> dict[str, Any]:
    """One `system/tree:merge` binding ``bindings``, carrying ``carried``."""
    return asyncio.run(tree_handler(
        "system/tree", "merge",
        {"data": {"source_envelope": {
            "root": _snapshot(bindings).to_dict(include_hash=True),
            "included": {
                e.compute_hash().hex(): e.to_dict(include_hash=True)
                for e in carried
            },
        }}},
        _tree_ctx(ctx),
    ))


def _put(ctx, path: str, entity: Entity, carried: list[Entity]) -> dict[str, Any]:
    """A remote `system/tree:put` of one statement — R-5's shape."""
    return asyncio.run(tree_handler(
        "system/tree", "put",
        {"data": {
            "path": path,
            "entity": entity.to_dict(include_hash=True),
            "included": {
                e.compute_hash().hex(): e.to_dict(include_hash=True)
                for e in carried
            },
        }},
        _tree_ctx(ctx),
    ))


def _bound(ctx, path: str) -> bytes | None:
    tree = ctx.pathway.entity_tree
    return tree.get(tree.normalize_uri(path))


def _create(ctx, att: Entity, carried: list[Entity]) -> dict[str, Any]:
    """`create_attestation` of ``att``, carrying ``carried`` in `included`.

    ⭐ The statement is built locally first so the fixture can sign **its**
    content hash — which is go's client shape and the only way a carried
    signature can exist before the create.
    """
    return asyncio.run(identity_handler(
        "system/identity", "create_attestation",
        {"data": {
            "attesting": att.data["attesting"],
            "attested": att.data["attested"],
            "properties": att.data["properties"],
            "included": {
                e.compute_hash().hex(): e.to_dict(include_hash=True)
                for e in carried
            },
        }},
        handler_ctx(ctx),
    ))


# ===========================================================================
# P-G-05f-2 — a recovery created with its signature carried is 200
# ===========================================================================


class TestARecoveryCreatedWithItsSignatureCarriedIs200:
    """Items 52 and 58 at a peer trusting Q = [m], 1-of-1.

    go's row `identity_d17_a_recovery_created_with_its_signature_carried_is_200`,
    which answered `400 attestation_not_verified` here with the binding kept —
    while its **control**, a controller cert created exactly the same way,
    answered `200`. So the shape of the request and the keeper were both fine
    and the recovery's own verdict was not.
    """

    def _fixture(self, seed: int):
        ctx = make_ctx()
        m_kp, m = signer(seed)
        c_kp, c = signer(seed + 1)
        bind_peer(ctx.pathway, m_kp)
        bind_peer(ctx.pathway, c_kp)
        q = quorum(ctx.pathway, [m], 1, salt=seed)
        configure(ctx, q)
        # Q's controller cert C, bound and signed by m.
        c_cert = make_attestation(
            attesting=q, attested=c,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_INTERNAL,
            },
        )
        res = _create(ctx, c_cert, [
            _sig(m_kp, m, c_cert.compute_hash()),
            create_identity_entity(m_kp),
        ])
        assert res["status"] == 200, (
            f"control: Q's controller cert created with m's signature carried "
            f"answered {res['status']}, so the row cannot isolate the "
            f"recovery: {body(res)}"
        )
        return ctx, m_kp, m, q, c_cert

    def test_a_recovery_created_with_its_k_of_n_signature_carried_is_200(self):
        ctx, m_kp, m, q, c_cert = self._fixture(18_101)
        new_kp, new_key = signer(18_109)
        bind_peer(ctx.pathway, new_kp)
        rec = make_attestation(
            attesting=q, attested=new_key,
            properties={
                "kind": KIND_ROTATION_RECOVERY,
                "target_cert": c_cert.compute_hash(),
            },
        )
        res = _create(ctx, rec, [
            _sig(m_kp, m, rec.compute_hash()),
            create_identity_entity(m_kp),
            _sig(new_kp, new_key, rec.compute_hash()),
            create_identity_entity(new_kp),
        ])
        assert res["status"] == 200, (
            "items 52, 58: a recovery created with its K-of-N signature "
            "carried, at a peer trusting its quorum, is 200 — the create "
            f"keeps what it carries and the recovery verifies over the "
            f"reader's own quorum. Got {res['status']}: {body(res)}"
        )


# ===========================================================================
# P-G-05f-1 — one merge is judged after its last binding
# ===========================================================================


class TestOneMergeIsJudgedAfterItsLastBinding:
    """Repair set §7.2: *"phase 1 runs for them after the write's last
    binding, and the order in which the write binds them MUST NOT change any
    verdict **or any side effect**."*

    ⛔ **The arrival convergence here was one pass in bind order.** Item 42
    made what is *kept* independent of bind order; this is the same for what is
    *judged*. A merge binding a recovery before the publish that seeds the
    entry it answers to refused the recovery and unbound it.

    ⭐ **Both arms drive BOTH bind orders, deterministically.** The bind loop
    walks `snapshot.bindings` in order, so a row that builds one dict is
    testing whichever order it happened to get — go's row runs four rounds over
    fresh identities precisely because its order is hash-derived and it cannot
    choose. In-process we can, so `reverse` is a parameter and *"the order MUST
    NOT change the verdict"* is measured rather than sampled.
    """

    def test_a_quorum_its_cert_and_its_publish_in_one_merge(self):
        """Arm 1 — the cert verifies over Q, which binds in the same merge."""
        for reverse in (False, True):
            seed = 18_200 + (10 if reverse else 0)
            ctx = make_ctx()
            m_kp, m = signer(seed)
            h_kp, h = signer(seed + 1)
            bind_peer(ctx.pathway, m_kp)
            bind_peer(ctx.pathway, h_kp)
            q_ent = Entity(
                type="system/quorum",
                data={"signers": [m], "threshold": 1, "name": f"q{seed}"},
            )
            q = q_ent.compute_hash()
            from entity_handlers.quorum import quorum_entity_path

            c_cert = make_attestation(
                attesting=q, attested=h,
                properties={
                    "kind": KIND_IDENTITY_CERT,
                    "function": FUNCTION_CONTROLLER,
                    "mode": MODE_INTERNAL,
                },
            )
            ch = c_cert.compute_hash()
            pub = publish_entity(q, [m], 1, published_handle=h, salt=seed)
            ph = pub.compute_hash()
            order = [
                (quorum_entity_path(q), q),
                (cert_internal_path(ch), ch),
                (quorum_event_path(q, ph), ph),
            ]
            if reverse:
                order.reverse()
            res = _arrive(
                ctx, dict(order),
                [
                    q_ent, c_cert, pub,
                    _sig(m_kp, m, ch), create_identity_entity(m_kp),
                    _sig(m_kp, m, ph),
                    _sig(h_kp, h, ph), create_identity_entity(h_kp),
                ],
            )
            assert res["status"] == 200, res
            assert _bound(ctx, cert_internal_path(ch)) == ch, (
                f"reverse={reverse}: Q, Q's controller cert and Q's publish "
                "in one merge — the cert, which verifies over Q, was unbound: "
                "the merge's order decided its verdict (§6.3, item 42)"
            )
            assert _bound(ctx, contacts_quorum_publish_path(h)) == ph, (
                f"reverse={reverse}: the publish signed by h did not seed "
                "the entry for h (item 54)"
            )

    def test_a_publish_and_a_recovery_of_its_handle_in_one_merge(self):
        """Arm 2 — `P-G-05f-1`, the one that was red at this seat.

        Q and Q's controller cert for h arrive first, each in their own merge.
        Then the publish that seeds the entry for h and Q's recovery of h
        arrive **together**: the recovery is judged by item 49 against the
        cached publish, which the same merge installs.
        """
        for reverse in (False, True):
            seed = 18_300 + (10 if reverse else 0)
            ctx = make_ctx()
            m_kp, m = signer(seed)
            h_kp, h = signer(seed + 1)
            to_kp, to = signer(seed + 2)
            for kp in (m_kp, h_kp, to_kp):
                bind_peer(ctx.pathway, kp)
            q = quorum(ctx.pathway, [m], 1, salt=seed)
            c_cert = cert(
                ctx.pathway,
                attesting=q, attested=h,
                function=FUNCTION_CONTROLLER, mode=MODE_INTERNAL,
                path=cert_internal_path(
                    make_attestation(
                        attesting=q, attested=h,
                        properties={
                            "kind": KIND_IDENTITY_CERT,
                            "function": FUNCTION_CONTROLLER,
                            "mode": MODE_INTERNAL,
                        },
                    ).compute_hash(),
                ),
                signers=[(m_kp, m)],
            )
            pub = publish_entity(q, [m], 1, published_handle=h, salt=seed)
            ph = pub.compute_hash()
            rec = make_attestation(
                attesting=q, attested=to,
                properties={
                    "kind": KIND_ROTATION_RECOVERY,
                    "target_cert": c_cert.compute_hash(),
                    "old_handle": h,
                },
            )
            rh = rec.compute_hash()
            order = [
                (quorum_event_path(q, ph), ph),
                (cert_internal_path(rh), rh),
            ]
            if reverse:
                order.reverse()
            res = _arrive(
                ctx, dict(order),
                [
                    pub, rec,
                    _sig(m_kp, m, ph), create_identity_entity(m_kp),
                    _sig(h_kp, h, ph), create_identity_entity(h_kp),
                    _sig(m_kp, m, rh),
                    _sig(to_kp, to, rh), create_identity_entity(to_kp),
                ],
            )
            assert res["status"] == 200, res
            assert _bound(ctx, contacts_quorum_publish_path(h)) == ph, (
                f"reverse={reverse}: the publish signed by h, in one merge "
                "with a recovery, did not seed the entry for h"
            )
            assert _bound(ctx, cert_internal_path(rh)) == rh, (
                f"reverse={reverse}: Q's publish and Q's correct recovery of "
                "h in one merge — the recovery was unbound though the publish "
                "seeded its anchor: it was judged before the publish it "
                "answers to (§6.3, items 49, 54)"
            )


# ===========================================================================
# P-G-05h-1 — two statements reading one contacts entry, in both orders
# ===========================================================================


class TestTwoStatementsReadingOneContactsEntry:
    """Repair set §7.5, and arch's §3.1 addition to R-3.

    > *"Re-judging only what was refused … reaches one answer only while
    > accepting a statement never changes what another statement's verdict
    > reads. Item 54's entry move changes exactly that."*

    One merge carries two recoveries, and the entry for `k1` is what joins
    them:

    - **R**, Q's recovery of Q's own cert for h **onto `k1`**, signed by Q's
      member and by `k1`. Accepted against the entry for h, it **moves the
      entry for `k1`** to Q's publish — item 54's *"it replaces any entry for
      h′, because h′ has consented."*
    - **X**, Q′'s recovery of Q′'s own cert for `k1`, judged against the entry
      for `k1` that Q′'s publish seeded before the merge.

    Judged X first, X passes against Q′'s entry and nothing judges it again
    after R moves it. Judged R first, X is refused. **X must be refused in both
    orders**, because the state the reader ends in is the same state.

    ⚠ **The two controls are the whole row.** A reader that refuses every
    arriving recovery passes the X arm and accepts nothing at all, so R's own
    verdict is asserted in both orders too — and so is where the entry for
    `k1` ends up, which is repair set §7.2's *"or any side effect."*
    """

    def _round(self, seed: int, *, reverse: bool):
        ctx = make_ctx()
        m_kp, m = signer(seed)            # Q's member
        m2_kp, m2 = signer(seed + 1)      # Q′'s member
        h_kp, h = signer(seed + 2)        # Q's handle, which R recovers
        k1_kp, k1 = signer(seed + 3)      # R's new handle, and Q′'s handle
        to2_kp, to2 = signer(seed + 4)    # X's new handle
        for kp in (m_kp, m2_kp, h_kp, k1_kp, to2_kp):
            bind_peer(ctx.pathway, kp)
        q = quorum(ctx.pathway, [m], 1, salt=seed)
        q2 = quorum(ctx.pathway, [m2], 1, salt=seed + 500)

        def _handle_cert(attesting: bytes, kp, signer_hash: bytes,
                         subject: bytes) -> Entity:
            """A bound, signed, handle-bearing (public controller) cert."""
            probe = make_attestation(
                attesting=attesting, attested=subject,
                properties={
                    "kind": KIND_IDENTITY_CERT,
                    "function": FUNCTION_CONTROLLER,
                    "mode": MODE_PUBLIC,
                },
            )
            return cert(
                ctx.pathway,
                attesting=attesting, attested=subject,
                function=FUNCTION_CONTROLLER, mode=MODE_PUBLIC,
                path=cert_public_path(probe.compute_hash()),
                signers=[(kp, signer_hash)],
            )

        c_q_h = _handle_cert(q, m_kp, m, h)       # Q's cert for h
        c_q2_k1 = _handle_cert(q2, m2_kp, m2, k1)  # Q′'s cert for k1

        def _seed(quorum_id, member_kp, member, handle_kp, handle, salt):
            pub = publish_entity(
                quorum_id, [member], 1, published_handle=handle, salt=salt,
            )
            ph = pub.compute_hash()
            res = _arrive(
                ctx, {quorum_event_path(quorum_id, ph): ph},
                [
                    pub,
                    _sig(member_kp, member, ph),
                    create_identity_entity(member_kp),
                    _sig(handle_kp, handle, ph),
                    create_identity_entity(handle_kp),
                ],
            )
            assert res["status"] == 200, res
            assert _bound(ctx, contacts_quorum_publish_path(handle)) == ph, (
                "fixture: the publish did not seed the entry it is the whole "
                "premise of, so this row measures nothing"
            )
            return pub

        # Both entries exist before the merge: h's is Q's, k1's is Q′'s.
        pub_q = _seed(q, m_kp, m, h_kp, h, seed)
        pub_q2 = _seed(q2, m2_kp, m2, k1_kp, k1, seed + 1)

        # R: Q's recovery of its cert for h, onto k1. k1's signature is what
        # lets it move the entry for k1 (item 54).
        r = make_attestation(
            attesting=q, attested=k1,
            properties={
                "kind": KIND_ROTATION_RECOVERY,
                "target_cert": c_q_h.compute_hash(),
                "old_handle": h,
            },
        )
        rh = r.compute_hash()
        # X: Q′'s recovery of its own cert for k1.
        x = make_attestation(
            attesting=q2, attested=to2,
            properties={
                "kind": KIND_ROTATION_RECOVERY,
                "target_cert": c_q2_k1.compute_hash(),
                "old_handle": k1,
            },
        )
        xh = x.compute_hash()

        order = [(cert_public_path(rh), rh), (cert_public_path(xh), xh)]
        if reverse:
            order.reverse()
        res = _arrive(
            ctx, dict(order),
            [
                r, x,
                _sig(m_kp, m, rh), create_identity_entity(m_kp),
                _sig(k1_kp, k1, rh), create_identity_entity(k1_kp),
                _sig(m2_kp, m2, xh), create_identity_entity(m2_kp),
                _sig(to2_kp, to2, xh), create_identity_entity(to2_kp),
            ],
        )
        assert res["status"] == 200, res
        return ctx, rh, xh, k1, pub_q, pub_q2

    def test_the_moved_entry_refuses_the_other_statement_in_both_orders(self):
        for reverse in (False, True):
            ctx, _rh, xh, _k1, _pq, _pq2 = self._round(
                18_400 + (100 if reverse else 0), reverse=reverse,
            )
            assert _bound(ctx, cert_public_path(xh)) is None, (
                f"reverse={reverse}: Q′'s recovery of k1 stayed bound. Q's "
                "recovery in the same merge moved the entry for k1 to Q's "
                "publish (item 54), so Q′ is no longer this reader's anchor "
                "for k1 — a convergence that stops re-judging an ACCEPTED "
                "statement keeps a verdict its own state no longer supports "
                "(repair set §7.2, arch §3.1)"
            )

    def test_the_control_q_s_own_recovery_is_applied_in_both_orders(self):
        for reverse in (False, True):
            ctx, rh, _xh, _k1, _pq, _pq2 = self._round(
                18_600 + (100 if reverse else 0), reverse=reverse,
            )
            assert _bound(ctx, cert_public_path(rh)) == rh, (
                f"reverse={reverse}: Q's own correct recovery of h onto k1 "
                "was unbound. Without this arm a reader that refuses every "
                "arriving recovery passes the row above"
            )

    def test_the_entry_for_the_new_handle_is_the_same_in_both_orders(self):
        """Repair set §7.2's *"or any side effect"*, as its own arm."""
        for reverse in (False, True):
            ctx, _rh, _xh, k1, pub_q, _pq2 = self._round(
                18_800 + (100 if reverse else 0), reverse=reverse,
            )
            assert _bound(ctx, contacts_quorum_publish_path(k1)) == (
                pub_q.compute_hash()
            ), (
                f"reverse={reverse}: the entry for k1 is not Q's publish. "
                "R was applied, so item 54 moved it; the merge's bind order "
                "decided where it landed"
            )


# ===========================================================================
# R-5 / P-G-05h-2 — a remote `system/tree:put` is an arrival
# ===========================================================================


class TestARemotePutIsAnArrival:
    """Repair set §7.3, from §6.3's *"regardless of source"*.

    ⛔ **An operation that is not judged is a bypass of the one that is.** This
    seat judged `merge` and not `put`, so the same unverifiable cert was
    unbound when it arrived in a snapshot and kept when it arrived as a single
    write — and `enumerate_live_*` reads the index, not a verdict.
    """

    def test_an_unsigned_cert_put_remotely_is_unbound(self):
        ctx = make_ctx()
        m_kp, m = signer(18_701)
        bind_peer(ctx.pathway, m_kp)
        q = quorum(ctx.pathway, [m], 1, salt=18_701)

        att = make_attestation(
            attesting=q, attested=b"\x00" + b"P" * 32,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_PUBLIC,
            },
        )
        ah = att.compute_hash()
        path = cert_public_path(ah)
        res = _put(ctx, path, att, [])
        assert res["status"] == 200, res
        assert _bound(ctx, path) is None, (
            "R-5: a cert written remotely at a cert path that verifies for "
            "nobody stayed bound — `put` is an arrival too (§6.3, repair "
            "set §7.3)"
        )

    def test_a_signed_cert_put_remotely_stays_bound(self):
        """The control, and it is what proves the keeper runs on this path
        too: the signature arrives in the put's own `included`, and only the
        keeper puts it where the verifier looks."""
        ctx = make_ctx()
        m_kp, m = signer(18_711)
        bind_peer(ctx.pathway, m_kp)
        q = quorum(ctx.pathway, [m], 1, salt=18_711)

        att = make_attestation(
            attesting=q, attested=b"\x00" + b"Q" * 32,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_PUBLIC,
            },
        )
        ah = att.compute_hash()
        path = cert_public_path(ah)
        res = _put(ctx, path, att, [
            _sig(m_kp, m, ah), create_identity_entity(m_kp),
        ])
        assert res["status"] == 200, res
        assert _bound(ctx, path) == ah, (
            "a correctly signed cert put remotely was unbound — the keeper "
            "does not run on the put path, or it runs after the convergence"
        )


# ===========================================================================
# §9.2 / P-G-05h-2 — confinement is a FOUR-key property
# ===========================================================================


class TestOpConfinementConfinesWhatIsNotTheHandle:
    """Repair set §7.1, and the row go's gate reddened at this seat.

    ⛔ **Read literally, §9.2 refuses the three-key default's own voice** —
    there the controller IS the public handle, and public agent certs and
    handle handoffs carry its signature. `GUIDE-IDENTITY` §8.3 says
    confinement is a four-key property; the repair set filed the contradiction
    on 2026-09-09 and nobody re-read it; go found it building the rule and
    arch confirmed the reading.

    ⛔⛔ **This seat had the mirror of go's problem, in both directions at
    once.** Its §9.2 ran only in `create_attestation`, as a scan over *bound*
    signatures — so on a fresh create, where nothing is signed yet, it was a
    **no-op**, and for an arrival it never ran at all (go: *"at both of you,
    the four-key arm FAILs"*). Meanwhile its set was every **live top-level**
    controller, handle-bearing ones included, so the two rows that did fire
    asserted a refusal this ruling forbids. Both are inverted in
    `tests/integration/test_identity_v32.py` with the reason recorded there.
    """

    def _four_key(self, seed: int):
        """A four-key identity at its own agent: Q, an INTERNAL controller
        under Q, and the identifier that is the public handle."""
        ctx = make_ctx()
        m_kp, m = signer(seed)
        ctrl_kp, ctrl = signer(seed + 1)
        ident_kp, ident = signer(seed + 2)
        for kp in (m_kp, ctrl_kp, ident_kp):
            bind_peer(ctx.pathway, kp)
        q = quorum(ctx.pathway, [m], 1, salt=seed)
        configure(ctx, q)

        probe_c = make_attestation(
            attesting=q, attested=ctrl,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_INTERNAL,
            },
        )
        c_internal = cert(
            ctx.pathway,
            attesting=q, attested=ctrl,
            function=FUNCTION_CONTROLLER, mode=MODE_INTERNAL,
            path=cert_internal_path(probe_c.compute_hash()),
            signers=[(m_kp, m)],
        )
        return ctx, (m_kp, m), (ctrl_kp, ctrl), (ident_kp, ident), q, c_internal

    def _public_agent_cert(self, ctx, issuer: bytes, issuer_kp, issuer_h,
                           subject: bytes) -> Entity:
        probe = make_attestation(
            attesting=issuer, attested=subject,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_AGENT,
                "mode": MODE_PUBLIC,
            },
        )
        return cert(
            ctx.pathway,
            attesting=issuer, attested=subject,
            function=FUNCTION_AGENT, mode=MODE_PUBLIC,
            path=cert_public_path(probe.compute_hash()),
            signers=[(issuer_kp, issuer_h)],
        )

    def test_an_internal_controllers_public_agent_cert_is_refused(self):
        ctx, _mem, (ctrl_kp, ctrl), _ident, _q, _ci = self._four_key(18_901)
        subj_kp, subj = signer(18_908)
        bind_peer(ctx.pathway, subj_kp)
        agent = self._public_agent_cert(ctx, ctrl, ctrl_kp, ctrl, subj)

        from entity_handlers.identity import identity_verify_cert
        valid, reason = identity_verify_cert(agent, ctx.handler)
        assert not valid and reason == (
            "controller_signature_forbidden_under_public"
        ), (
            "§9.2: a public agent cert whose entitled signer is an internal "
            f"controller of the reader's own anchor must be refused. "
            f"Got valid={valid} reason={reason!r}"
        )

    def test_it_is_still_refused_after_the_controller_is_retired(self):
        """*"An ended controller stays in the set."* Confinement only
        refuses, so a set that only grows gives two readers either side of a
        retirement's arrival the same verdict."""
        ctx, (m_kp, m), (ctrl_kp, ctrl), _ident, q, c_internal = (
            self._four_key(18_911)
        )
        subj_kp, subj = signer(18_918)
        bind_peer(ctx.pathway, subj_kp)
        agent = self._public_agent_cert(ctx, ctrl, ctrl_kp, ctrl, subj)

        # Q retires its internal controller.
        from entity_handlers.identity import KIND_RETIREMENT
        from tests.identity_round_helpers import lifecycle
        lifecycle(
            ctx.pathway,
            kind=KIND_RETIREMENT, attesting=q, attested=ctrl,
            target_cert=c_internal, signers=[(m_kp, m)],
        )

        from entity_handlers.identity import identity_verify_cert
        valid, reason = identity_verify_cert(agent, ctx.handler)
        assert not valid and reason == (
            "controller_signature_forbidden_under_public"
        ), (
            "repair set §7.1: an ENDED controller stays in the confined set, "
            f"so the cert it signed stays refused. Got {reason!r}"
        )

    def test_the_identifiers_public_agent_cert_is_kept(self):
        """The control, and it is the half that stops §9.2 from eating the
        identity's own voice: the **handle** signs under `public/` and is
        never in the set (item 60)."""
        ctx, (m_kp, m), _ctrl, (ident_kp, ident), q, _ci = self._four_key(
            18_921,
        )
        # The identifier is handle-bearing by function, wherever it is bound.
        probe = make_attestation(
            attesting=q, attested=ident,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": "identifier",
                "mode": MODE_PUBLIC,
            },
        )
        cert(
            ctx.pathway,
            attesting=q, attested=ident,
            function="identifier", mode=MODE_PUBLIC,
            path=cert_public_path(probe.compute_hash()),
            signers=[(m_kp, m)],
        )
        subj_kp, subj = signer(18_928)
        bind_peer(ctx.pathway, subj_kp)
        agent = self._public_agent_cert(ctx, ident, ident_kp, ident, subj)

        from entity_handlers.identity import identity_verify_cert
        valid, reason = identity_verify_cert(agent, ctx.handler)
        assert valid, (
            "item 60: the identifier is handle-bearing, so it is not in §9.2's "
            f"set and its public agent cert is kept. Refused with {reason!r}"
        )

    def test_the_three_key_default_is_unaffected(self):
        """The row the ruling exists for. In the three-key shape the
        controller IS the public handle, so its public agent cert is kept —
        a §9.2 built literally refuses this and refuses every handoff of the
        handle with it."""
        ctx = make_ctx()
        m_kp, m = signer(18_931)
        ctrl_kp, ctrl = signer(18_932)
        subj_kp, subj = signer(18_933)
        for kp in (m_kp, ctrl_kp, subj_kp):
            bind_peer(ctx.pathway, kp)
        q = quorum(ctx.pathway, [m], 1, salt=18_931)
        configure(ctx, q)

        probe_c = make_attestation(
            attesting=q, attested=ctrl,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_PUBLIC,
            },
        )
        cert(
            ctx.pathway,
            attesting=q, attested=ctrl,
            function=FUNCTION_CONTROLLER, mode=MODE_PUBLIC,
            path=cert_public_path(probe_c.compute_hash()),
            signers=[(m_kp, m)],
        )
        agent = self._public_agent_cert(ctx, ctrl, ctrl_kp, ctrl, subj)

        from entity_handlers.identity import identity_verify_cert
        valid, reason = identity_verify_cert(agent, ctx.handler)
        assert valid, (
            "§9.2 must not refuse the three-key default's own public agent "
            f"cert: the controller there is the handle (item 60). Got {reason!r}"
        )

    def test_a_contact_confines_nothing(self):
        """*"A contact holds no internal cert, so §9.2 refuses nothing
        there."* Stated as a cost, not a guarantee — and the mechanism is that
        a reader with no `peer-config` has no anchor to measure a cert
        against, so the set is empty by construction."""
        from entity_handlers.identity import confined_controller_keys

        ctx, _mem, _ctrl, _ident, _q, _ci = self._four_key(18_941)
        contact = make_ctx()
        assert confined_controller_keys(contact.handler) == set(), (
            "a reader with no peer-config has no anchor, so §9.2's set is "
            "empty at a contact"
        )
        assert confined_controller_keys(ctx.handler), (
            "the control: at the identity's own agent the set is NOT empty, "
            "or the row above passes for the wrong reason"
        )


# ===========================================================================
# P-G-05h-3 — R-1's keeper, confirmed at this seat
# ===========================================================================


class TestARotationsEntitledSignersAreEveryKeyItsRulesName:
    """DRAFT 18 §0 (R-1), confirmed rather than built.

    > *"For a rotation, the entitled signers are every signer its own rules
    > require: both keys of an `identity-rotation-handoff`, and for an
    > `identity-rotation-recovery` the current set, the signers of the cached
    > publish it is also judged by (item 49), and its `attested` key (item
    > 54)."*

    ⭐ **Arch added an in-round keeper item for this seat from reading our
    code** — *"`entitled_signers_for` has no identity arm, per go's read"* —
    and go then **measured** it: the new row
    `identity_d17_two_peer_a_rotations_entitled_signers_by_sync` PASSes here on
    all five arms. The arm go's read was about was built last round, as
    `identity_entitled_signers`, which is why the measurement and the read
    disagree. This row is the local half of that confirmation, in the one form
    a future session can re-derive: **all three sets, named, from one
    recovery.**

    ⚠ **It asserts the keeper's answer, not a verdict**, because that is where
    R-1 lives: a keeper that drops an entitled signature leaves a statement
    verifying nowhere, and the reader cannot tell *not kept* from *not signed*.
    """

    def test_a_recoverys_entitled_signers_are_all_three_sets(self):
        from entity_handlers.attestation import entitled_signers_for

        ctx = make_ctx()
        now_kp, now = signer(19_001)       # Q's set NOW
        was_kp, was = signer(19_002)       # the cached publish's set
        h_kp, h = signer(19_003)           # the old handle
        to_kp, to = signer(19_004)         # the recovery's `attested`
        for kp in (now_kp, was_kp, h_kp, to_kp):
            bind_peer(ctx.pathway, kp)

        # Q's set is [was] at the publish and [now] afterwards, so the two
        # sets are distinguishable — a quorum whose set never changed cannot
        # show that both are kept for.
        q = quorum(ctx.pathway, [was], 1, salt=19_001)
        from tests.identity_round_helpers import bind_publish, sign, update

        upd = update(ctx.pathway, q, [now], 1)
        sign(ctx.pathway, was_kp, was, upd.compute_hash())

        pub = bind_publish(
            ctx.pathway, q, [was], 1, published_handle=h, salt=19_001,
        )
        sign(ctx.pathway, was_kp, was, pub.compute_hash())
        sign(ctx.pathway, h_kp, h, pub.compute_hash())
        # Seed the entry for h, which is the cached publish item 49 reads.
        from entity_core.storage.emit import EmitContext
        from entity_handlers.identity import contacts_quorum_publish_path
        ctx.pathway.emit_hash(
            contacts_quorum_publish_path(h), pub.compute_hash(),
            EmitContext.bootstrap(),
        )

        c_cert = cert(
            ctx.pathway,
            attesting=q, attested=h,
            function=FUNCTION_CONTROLLER, mode=MODE_PUBLIC,
            path=cert_public_path(
                make_attestation(
                    attesting=q, attested=h,
                    properties={
                        "kind": KIND_IDENTITY_CERT,
                        "function": FUNCTION_CONTROLLER,
                        "mode": MODE_PUBLIC,
                    },
                ).compute_hash(),
            ),
            signers=[(was_kp, was)],
        )
        rec = make_attestation(
            attesting=q, attested=to,
            properties={
                "kind": KIND_ROTATION_RECOVERY,
                "target_cert": c_cert.compute_hash(),
                "old_handle": h,
            },
        )

        entitled = set(entitled_signers_for(ctx.handler, rec))
        assert now in entitled, (
            "the CURRENT set is entitled (§9.4's first K-of-N)"
        )
        assert was in entitled, (
            "item 49: the signers of the CACHED PUBLISH are entitled too, or "
            "a recovery after an update is refused at every contact — and "
            "silently, because the dropped signature ends with the request"
        )
        assert to in entitled, (
            "item 54: the recovery's `attested` key is entitled — its "
            "signature is what lets the entry follow the handle"
        )


# ===========================================================================
# R-6 — a revocation ahead of its chain keeps its binding
# ===========================================================================


class TestARevocationAheadOfItsChainStaysBound:
    """Repair set §7.4 (R-6), confirmed. **go changes; we already conform.**

    > *"Unbinding fails closed for a statement that grants and fails open for
    > one that removes."*

    An arriving revocation that does not verify yet is **kept**, so a later
    sync carrying its revoker's chain can make it count. go was the only seat
    that unbound one, and its own argument is what arch ruled on.

    ⚠ **This row exists because the convergence rewrite is what keeps it
    true.** A revocation is not in `IDENTITY_LIFECYCLE_KINDS`, so `_judge`
    answers *not handled* and the loop records no verdict for it — and
    *no verdict* is what the unbind at the fixed point skips. A rewrite that
    treated *not handled* as *refused* would unbind every arriving revocation
    and nothing else in the suite would say so.
    """

    def test_an_unverifiable_revocation_arriving_by_merge_is_kept(self):
        from entity_handlers.attestation import KIND_REVOCATION

        ctx = make_ctx()
        m_kp, m = signer(19_101)
        bind_peer(ctx.pathway, m_kp)
        q = quorum(ctx.pathway, [m], 1, salt=19_101)
        c_cert = cert(
            ctx.pathway,
            attesting=q, attested=b"\x00" + b"R" * 32,
            function=FUNCTION_CONTROLLER, mode=MODE_PUBLIC,
            path=cert_public_path(
                make_attestation(
                    attesting=q, attested=b"\x00" + b"R" * 32,
                    properties={
                        "kind": KIND_IDENTITY_CERT,
                        "function": FUNCTION_CONTROLLER,
                        "mode": MODE_PUBLIC,
                    },
                ).compute_hash(),
            ),
            signers=[(m_kp, m)],
        )

        # A revocation by a quorum this reader cannot resolve at all: it
        # verifies for nobody today, and the chain that would let it verify
        # has not arrived.
        ahead = b"\x00" + b"Z" * 32
        rev = make_attestation(
            attesting=ahead, attested=c_cert.compute_hash(),
            properties={"kind": KIND_REVOCATION},
        )
        rh = rev.compute_hash()
        path = cert_public_path(rh)
        res = _arrive(ctx, {path: rh}, [rev])
        assert res["status"] == 200, res
        assert _bound(ctx, path) == rh, (
            "R-6: an arriving revocation that cannot verify yet is KEPT. "
            "Unbinding it is fail-OPEN: if its revoker's chain arrives in a "
            "later sync the revocation is gone and the target stays live "
            "(repair set §7.4)"
        )

    def test_the_control_an_unverifiable_cert_arriving_is_still_unbound(self):
        """Without this, a reader that unbinds nothing at all passes the row
        above — and that reader has no phase 2a."""
        ctx = make_ctx()
        m_kp, m = signer(19_111)
        bind_peer(ctx.pathway, m_kp)
        q = quorum(ctx.pathway, [m], 1, salt=19_111)
        att = make_attestation(
            attesting=q, attested=b"\x00" + b"S" * 32,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_PUBLIC,
            },
        )
        ah = att.compute_hash()
        path = cert_public_path(ah)
        res = _arrive(ctx, {path: ah}, [att])
        assert res["status"] == 200, res
        assert _bound(ctx, path) is None, (
            "phase 2a still unbinds an arriving CERT that does not verify"
        )


# ===========================================================================
# A-R38-1 — a local cap effect waits for the fixed point
# ===========================================================================


class TestACapEffectWaitsForTheFixedPoint:
    """Repair set §7.2's *"or any side effect"*, in the one class where the
    iteration can leak — and this is **`entity-core-rust`'s finding**, not
    ours (rust `ROUTING-2026-11-05-d` §2, its `A-R38-1`).

    A statement accepted on an early pass and **refused at the fixed point**
    has already run its side effects. For the effects another verdict reads
    that is unavoidable and is what makes the loop converge. For a local
    **capability** effect it is avoidable, because no verdict reads a cap — so
    running one on first acceptance means a bind order decides whether a cap
    exists.

    ⛔ **And the direction matters: a cap REVOKE has no compensating action.**
    An issued cap is withdrawn by a later refusal; nothing un-revokes one.
    That asymmetry is item 52's own, and it is why this row revokes.

    **The shape, which is intricate because the transition has to be real:**

    - the reader is an agent of an unrelated `Q0`, so it holds `peer-config`
      and `controller_grants` (the cap effects need both) but anchors nothing
      of Q's or Q′'s — item 55's step 1 therefore does not answer and the
      **contacts entry decides**, which is the only way a verdict can change
      mid-iteration;
    - Q certifies `c`, so the reader issues a local peer→controller cap for
      `c`;
    - Q′'s publish seeds the entry for `c`, making **Q′** the anchor for `c`;
    - one merge carries **X**, Q′'s retirement of Q's cert for `c` — accepted
      against Q′'s entry, and its effect is to revoke the cap for `c` — and
      **R**, Q's recovery of its cert for `h` onto `c`, whose acceptance moves
      the entry for `c` to **Q's** publish (item 54).

    At the fixed point X's anchor is Q, not Q′, so **X is refused and
    unbound** — and the cap must still be there.
    """

    def _round(self, seed: int, *, x_first: bool):
        from entity_handlers.identity import (
            KIND_RETIREMENT,
            _local_peer_to_controller_cap_path,
        )
        from tests.identity_round_helpers import lifecycle

        ctx = make_ctx()
        m_kp, m = signer(seed)          # Q's member
        m2_kp, m2 = signer(seed + 1)    # Q′'s member
        m0_kp, m0 = signer(seed + 2)    # Q0's member — the reader's own anchor
        h_kp, h = signer(seed + 3)      # Q's handle, which R recovers
        c_kp, c = signer(seed + 4)      # the key with the local cap
        for kp in (m_kp, m2_kp, m0_kp, h_kp, c_kp):
            bind_peer(ctx.pathway, kp)
        q = quorum(ctx.pathway, [m], 1, salt=seed)
        q2 = quorum(ctx.pathway, [m2], 1, salt=seed + 500)
        q0 = quorum(ctx.pathway, [m0], 1, salt=seed + 900)
        configure(ctx, q0)

        def _handle_cert(attesting, kp, signer_hash, subject) -> Entity:
            probe = make_attestation(
                attesting=attesting, attested=subject,
                properties={
                    "kind": KIND_IDENTITY_CERT,
                    "function": FUNCTION_CONTROLLER,
                    "mode": MODE_PUBLIC,
                },
            )
            return cert(
                ctx.pathway,
                attesting=attesting, attested=subject,
                function=FUNCTION_CONTROLLER, mode=MODE_PUBLIC,
                path=cert_public_path(probe.compute_hash()),
                signers=[(kp, signer_hash)],
            )

        c_h = _handle_cert(q, m_kp, m, h)    # Q's cert for h — R's target
        c_c = _handle_cert(q, m_kp, m, c)    # Q's cert for c — X's target

        def _seed(quorum_id, member_kp, member, handle_kp, handle, salt):
            pub = publish_entity(
                quorum_id, [member], 1, published_handle=handle, salt=salt,
            )
            ph = pub.compute_hash()
            res = _arrive(
                ctx, {quorum_event_path(quorum_id, ph): ph},
                [
                    pub,
                    _sig(member_kp, member, ph),
                    create_identity_entity(member_kp),
                    _sig(handle_kp, handle, ph),
                    create_identity_entity(handle_kp),
                ],
            )
            assert res["status"] == 200, res
            assert _bound(ctx, contacts_quorum_publish_path(handle)) == ph, (
                "fixture: the publish seeded no entry, so no verdict in this "
                "row can change mid-iteration and it measures nothing"
            )
            return pub

        pub_q = _seed(q, m_kp, m, h_kp, h, seed)        # anchor for h → Q
        _seed(q2, m2_kp, m2, c_kp, c, seed + 1)         # anchor for c → Q′

        # The local cap for c. ⛔ This came from an invoked convergence over
        # Q's cert for c while the reader anchored Q0, and the comment here
        # read *"they do NOT consult the anchor"*: the fixture stood on the
        # hole repair set §7.11 rule 1 closes (go `-09-k` §1). A cap for c
        # under a reader that anchors nothing of c's is still reachable by
        # landed text: the reader was configured at Q, minted c's cap there,
        # and moved to Q0 — and a configure withdraws nothing already granted
        # (§7.9 rule 3). Q0 must stay unrelated to c, or item 55's step 1
        # answers and no verdict can change mid-iteration.
        assert configure(ctx, q)["status"] == 200
        assert configure(ctx, q0)["status"] == 200
        cap_path = _local_peer_to_controller_cap_path(c)
        assert _bound(ctx, cap_path) is not None, (
            "fixture: no local peer→controller cap for c, so the effect this "
            "row is about cannot be observed"
        )

        # X: Q′'s retirement of Q's cert for c. Accepted against Q′'s entry.
        x = lifecycle(
            ctx.pathway,
            kind=KIND_RETIREMENT, attesting=q2, attested=c,
            target_cert=c_c, bind=False,
        )
        xh = x.compute_hash()
        # R: Q's recovery of its cert for h, onto c.
        r = make_attestation(
            attesting=q, attested=c,
            properties={
                "kind": KIND_ROTATION_RECOVERY,
                "target_cert": c_h.compute_hash(),
                "old_handle": h,
            },
        )
        rh = r.compute_hash()

        order = [(cert_public_path(xh), xh), (cert_public_path(rh), rh)]
        if not x_first:
            order.reverse()
        res = _arrive(
            ctx, dict(order),
            [
                x, r,
                _sig(m2_kp, m2, xh), create_identity_entity(m2_kp),
                _sig(m_kp, m, rh), create_identity_entity(m_kp),
                _sig(c_kp, c, rh), create_identity_entity(c_kp),
            ],
        )
        assert res["status"] == 200, res
        return ctx, xh, rh, c, cap_path, pub_q

    def test_a_retirement_refused_at_the_fixed_point_revoked_no_cap(self):
        for x_first in (True, False):
            ctx, xh, _rh, c, cap_path, pub_q = self._round(
                19_200 + (100 if x_first else 0), x_first=x_first,
            )
            # The entry for c moved, so X's anchor is Q and X is refused.
            assert _bound(ctx, contacts_quorum_publish_path(c)) == (
                pub_q.compute_hash()
            ), (
                f"x_first={x_first}: R was not applied, so the entry for c "
                "never moved and X's verdict never changed — the row "
                "measures nothing"
            )
            assert _bound(ctx, cert_public_path(xh)) is None, (
                f"x_first={x_first}: Q′'s retirement stayed bound after the "
                "entry for c moved to Q's publish (item 55)"
            )
            assert _bound(ctx, cap_path) is not None, (
                f"x_first={x_first}: the local peer→controller cap for c was "
                "REVOKED by a retirement this reader refuses at the fixed "
                "point. A cap effect must wait for the fixed point — nothing "
                "un-revokes a cap, so the bind order decided whether the "
                "reader kept its own capability (repair set §7.2, rust's "
                "A-R38-1)"
            )
