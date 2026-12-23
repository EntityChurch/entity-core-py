"""Companion DRAFT 11 — items 29, 30 and 31, plus the *liveness is not
validity* class go swept at its own seat.

Built from arch `ROUTING-2026-11-02-a` §1 and the proposal's items 29–31
(`PROPOSAL-A-READER-THAT-DOES-NOT-FIND-A-SIGNATURE-ASKS-FOR-IT-AND-THE-VERIFIER-IS-THE-SIGNER-S-KEY-TYPE.md`,
arch `a8afe65`), relayed to this seat as go `ROUTING-2026-11-02-b`.

Every row here was **red at this seat** when the module was written, measured by
go's gate at `2147728`. The row names match go's so a cross-impl report lines up:

| row | what it pins |
|---|---|
| `identity_resolved_group_signed_control` | **py's own blocker.** The signed control of every identity-resolved row |
| `identity_resolved_unsigned_controller_cert_controls_nothing` | item 15 at IDENTITY §3.6's walk (go `-11-02-b` §3) |
| `quorum_unsigned_update_changes_nothing` | item 30: the walk counts only a verified update |
| `quorum_late_signed_update_takes_effect` | item 30: the cache answers what a fresh walk would |
| `quorum_unverified_link_carries_nothing_above_it` | go `-11-02-b` §2: the two-write takeover |
| `quorum_successor_of_own_update_judged_by_its_set` | item 29a: the set is read from the event |
| `quorum_revokes_its_own_update` | item 29: the installed set may hand back; the replaced set may not |
| `quorum_fork_determines_no_set` | item 31: `quorum_chain_forked` |
| `quorum_failing_member_voids_its_slot` | item 29: a void slot, never an error at the set |
| `role_recognition_counts_only_signed_certs` | ROLE §4.7 (go `-11-02-b` §3a) |

⚠ **Each row builds its own fixture**, because a red row that poisons shared
state reports a second failure that is not a second defect — keystone's note on
go's M1 decoys, carried in `TRACKER-entity-core-go.md`.
"""

from __future__ import annotations

import asyncio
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
from entity_handlers.attestation import (
    KIND_REVOCATION,
    make_attestation,
)
from entity_handlers.identity import (
    FUNCTION_AGENT,
    FUNCTION_CONTROLLER,
    KIND_IDENTITY_CERT,
    MODE_INTERNAL,
    MODE_PUBLIC,
    RESOLUTION_IDENTITY_RESOLVED,
    cert_internal_path,
    cert_public_path,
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
from tests.identity_round_helpers import mark_configured

# ---------------------------------------------------------------------------
# Fixture plumbing
# ---------------------------------------------------------------------------


@dataclass
class Ctx:
    keypair: Keypair
    pathway: EmitPathway
    handler: HandlerContext
    quorum_ext: QuorumExtension


def _make_ctx() -> Ctx:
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
        handler_pattern="system/quorum",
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
    """Bind ``kp``'s signature over ``target_hash`` at ``kp``'s own pointer."""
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
        # Two quorums over the same members must be distinct entities, and
        # `name` is the field the spec already carries for it (§3.1).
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
    """Bind a `quorum-update` at its canonical event path, unsigned.

    §6.2 binds unsigned and leaves gathering to the caller, so this is the
    ordinary shape and not an adversarial one.
    """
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
    """A plain entity for a quorum to make a statement about."""
    e = Entity(type="system/data", data={"tag": tag})
    pathway.content_store.put(e)
    return e.compute_hash()


def _verify(ctx: Ctx, entity_hash: bytes, quorum_id: bytes) -> dict[str, Any]:
    return asyncio.run(
        quorum_handler(
            "system/quorum", "verify",
            {"data": {"entity_hash": entity_hash, "quorum_id": quorum_id}},
            ctx.handler,
        ),
    )


def _body(result: dict[str, Any]) -> dict[str, Any]:
    """The `data` map out of a handler response envelope.

    ⚠ `_ok`/`_error` both wrap in `{"status", "result": {"type", "data"}}`.
    Reading `result["data"]` instead silently answers `{}`, which made a
    **passing** row read as red while the fixture was fine — the shape of
    mistake the keep handler already paid for once (`4b8e4b6`).
    """
    return (result.get("result") or {}).get("data") or {}


def _valid(result: dict[str, Any]) -> bool:
    """`quorum:verify`'s answer, read the way go's rows read it.

    A refusal naming `quorum_chain_forked` and `200 valid: false` are both
    *nothing verifies* — arch has not pinned which (A-G-02a-4), so a row that
    only cares *"not valid"* accepts either.
    """
    if result.get("status") != 200:
        return False
    return bool(_body(result).get("valid"))


# ---------------------------------------------------------------------------
# An identity-resolved group, with its signed control
# ---------------------------------------------------------------------------


def _identity_resolved_group(
    ctx: Ctx, *, sign_controller_cert: bool, salt: int,
) -> tuple[bytes, Keypair, bytes]:
    """Build G = [I] in `identity-resolved` mode, where member identity I
    resolves through a controller cert to controller key ``ctrl``.

    Returns ``(group_id, ctrl_kp, member_quorum_id)``.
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
    if sign_controller_cert:
        # K-of-N as member_quorum's statement: its one member signs.
        _sign(ctx.pathway, member_kp, member_h, cert.compute_hash())

    group = _quorum(
        ctx.pathway, [member_quorum], 1,
        signer_resolution=RESOLUTION_IDENTITY_RESOLVED, salt=salt + 2,
    )
    register_identity_resolved_resolver(ctx.handler)
    return group, ctrl_kp, member_quorum


class TestIdentityResolvedGroup:
    """⛔ **The control is the finding.** go measured five fresh
    identity-resolved fixtures red *at their signed controls* — so no row in
    that family could measure items 29–31 here until this passed. A control
    failing is a report about the fixture or the substrate, never about the
    rule under test.
    """

    def test_identity_resolved_group_signed_control(self):
        """A genuine controller's statement IS the group's statement."""
        ctx = _make_ctx()
        group, ctrl_kp, _ = _identity_resolved_group(
            ctx, sign_controller_cert=True, salt=1001,
        )
        ctrl_h = create_identity_entity(ctrl_kp).compute_hash()

        subject = _subject(ctx.pathway, b"control")
        _sign(ctx.pathway, ctrl_kp, ctrl_h, subject)

        assert _valid(_verify(ctx, subject, group)) is True

    def test_identity_resolved_set_resolves_to_the_controller(self):
        """`current_signer_set` answers the controller's peer hash, once.

        ⚠ The root cause of the row above was a **double resolution**: the
        resolved set was handed back to `verify_k_of_n_signatures` together
        with the resolver, which resolved the controller hash a second time
        and found nothing. `concrete` mode hid it, because its resolver is the
        identity function.
        """
        ctx = _make_ctx()
        group, ctrl_kp, _ = _identity_resolved_group(
            ctx, sign_controller_cert=True, salt=1011,
        )
        ctrl_h = create_identity_entity(ctrl_kp).compute_hash()

        signers, threshold, mode = current_signer_set(group, ctx.handler)
        assert mode == RESOLUTION_IDENTITY_RESOLVED
        assert threshold == 1
        assert signers == [ctrl_h]

    def test_identity_resolved_unsigned_controller_cert_controls_nothing(self):
        """go `-11-02-b` §3 — IDENTITY §3.6 kept a candidate on `attesting`
        and liveness alone, and liveness never checks a statement's own
        signature. One unsigned cert made any key the member's controller.
        """
        ctx = _make_ctx()
        group, ctrl_kp, _ = _identity_resolved_group(
            ctx, sign_controller_cert=False, salt=1021,
        )
        ctrl_h = create_identity_entity(ctrl_kp).compute_hash()

        subject = _subject(ctx.pathway, b"forged")
        _sign(ctx.pathway, ctrl_kp, ctrl_h, subject)

        assert _valid(_verify(ctx, subject, group)) is False

    def test_quorum_foreign_successor_of_a_members_cert_denies_nothing(self):
        """⛔ **One unsigned attestation denied a whole group**, and the cause
        is the order of two checks.

        Item 29's case (2): an unsigned `{attesting: G, supersedes: C}`, where
        C is identity-resolved member I's controller cert. Entitlement — a
        **field comparison** against C's own `attesting` — excludes it before
        any verifier runs. Verify first instead, and asking *"is this verified
        as G's statement?"* resolves G, which resolves I, which runs liveness
        on C: the chain the outer call is already walking. The bound fires, I's
        slot voids, G resolves to nothing, and the **genuine** controller's
        statement stops being valid as its group's.

        ⚠ So this row's assertion is about the **honest** party: a denial, not
        a forgery. That is what made it hard to see from the fix's own side —
        the junk never became valid, it made something valid stop being so.
        """
        ctx = _make_ctx()
        group, ctrl_kp, member_quorum = _identity_resolved_group(
            ctx, sign_controller_cert=True, salt=1041,
        )
        ctrl_h = create_identity_entity(ctrl_kp).compute_hash()

        # The control: before the junk, the controller's statement is G's.
        control = _subject(ctx.pathway, b"before")
        _sign(ctx.pathway, ctrl_kp, ctrl_h, control)
        assert _valid(_verify(ctx, control, group)) is True

        # The junk: unsigned, attesting G, superseding the member's cert.
        from entity_handlers.attestation import find_attestations_by

        certs = find_attestations_by(member_quorum, lambda _a, _c: True, ctx.handler)
        assert len(certs) == 1, "the fixture should hold exactly I's controller cert"
        junk = make_attestation(
            attesting=group, attested=group,
            properties={"kind": "quorum-update", "new_signers": [ctrl_h],
                        "new_threshold": 1},
            supersedes=certs[0].compute_hash(),
        )
        _bootstrap(
            ctx.pathway, quorum_event_path(group, junk.compute_hash()), junk,
        )

        # The group still resolves, and the honest controller is still its
        # signer. Nothing the junk names was entitled to name it.
        signers, _t, _m = current_signer_set(group, ctx.handler)
        assert signers == [ctrl_h]
        after = _subject(ctx.pathway, b"after")
        _sign(ctx.pathway, ctrl_kp, ctrl_h, after)
        assert _valid(_verify(ctx, after, group)) is True

    def test_quorum_failing_member_voids_its_slot(self):
        """Item 29: a member that resolves to nothing **contributes no
        signer, and the set still resolves.**

        An error at the set would give one member a veto over its whole
        quorum — including the `quorum-update` that removes it, because that
        update is judged over a set containing it.
        """
        ctx = _make_ctx()
        # Slot A: a member quorum with no controller cert at all → voids.
        dead_kp, dead_h = _signer(1031)
        _bind_peer(ctx.pathway, dead_kp)
        void_member = _quorum(ctx.pathway, [dead_h], 1, salt=1031)

        # Slot B: a member that resolves, and whose controller signs.
        live_kp, live_h = _signer(1032)
        _bind_peer(ctx.pathway, live_kp)
        live_member = _quorum(ctx.pathway, [live_h], 1, salt=1032)
        ctrl_kp, ctrl_h = _signer(1033)
        _bind_peer(ctx.pathway, ctrl_kp)
        cert = make_attestation(
            attesting=live_member, attested=ctrl_h,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_PUBLIC,
            },
        )
        _bootstrap(ctx.pathway, cert_public_path(cert.compute_hash()), cert)
        _sign(ctx.pathway, live_kp, live_h, cert.compute_hash())

        group = _quorum(
            ctx.pathway, [void_member, live_member], 1,
            signer_resolution=RESOLUTION_IDENTITY_RESOLVED, salt=1034,
        )
        register_identity_resolved_resolver(ctx.handler)

        # The set resolves — it does not raise — and B's slot is in it.
        signers, threshold, _mode = current_signer_set(group, ctx.handler)
        assert threshold == 1
        assert ctrl_h in signers

        subject = _subject(ctx.pathway, b"void-slot")
        _sign(ctx.pathway, ctrl_kp, ctrl_h, subject)
        assert _valid(_verify(ctx, subject, group)) is True


# ---------------------------------------------------------------------------
# Item 30 — the walk counts only a verified update
# ---------------------------------------------------------------------------


class TestVerifiedUpdateWalk:
    def test_quorum_unsigned_update_changes_nothing(self):
        """Q = [F]; an unsigned `quorum-update` to [N] is **not a link**.

        Measured live on three independent wires: N's statements verified as
        the quorum's and F's did not. §4.2's *Trust model* premise — that a
        bound update was validated on arrival — was simply false.
        """
        ctx = _make_ctx()
        f_kp, f_h = _signer(2001)
        n_kp, n_h = _signer(2002)
        _bind_peer(ctx.pathway, f_kp)
        _bind_peer(ctx.pathway, n_kp)
        q = _quorum(ctx.pathway, [f_h], 1, salt=2001)
        _update(ctx.pathway, q, [n_h], 1)

        sub_n = _subject(ctx.pathway, b"n")
        _sign(ctx.pathway, n_kp, n_h, sub_n)
        assert _valid(_verify(ctx, sub_n, q)) is False

        sub_f = _subject(ctx.pathway, b"f")
        _sign(ctx.pathway, f_kp, f_h, sub_f)
        assert _valid(_verify(ctx, sub_f, q)) is True

    def test_quorum_signed_update_counts(self):
        """The control: the same update, signed by F, installs [N]."""
        ctx = _make_ctx()
        f_kp, f_h = _signer(2011)
        n_kp, n_h = _signer(2012)
        _bind_peer(ctx.pathway, f_kp)
        _bind_peer(ctx.pathway, n_kp)
        q = _quorum(ctx.pathway, [f_h], 1, salt=2011)
        u = _update(ctx.pathway, q, [n_h], 1)
        _sign(ctx.pathway, f_kp, f_h, u.compute_hash())

        signers, _t, _m = current_signer_set(q, ctx.handler)
        assert signers == [n_h]

        sub_n = _subject(ctx.pathway, b"n")
        _sign(ctx.pathway, n_kp, n_h, sub_n)
        assert _valid(_verify(ctx, sub_n, q)) is True

    def test_quorum_late_signed_update_takes_effect(self):
        """Item 30's cache clause: **a cached entry MUST be what a fresh walk
        returns at that call.**

        §6.2 binds an unsigned update and leaves gathering to the caller, so
        signing after the binding is the ordinary road. The update takes
        effect at the first call after its K-th signature is findable, with no
        other write — and a cache primed by the earlier call must not answer
        the old set.
        """
        ctx = _make_ctx()
        f_kp, f_h = _signer(2021)
        n_kp, n_h = _signer(2022)
        _bind_peer(ctx.pathway, f_kp)
        _bind_peer(ctx.pathway, n_kp)
        q = _quorum(ctx.pathway, [f_h], 1, salt=2021)
        u = _update(ctx.pathway, q, [n_h], 1)

        # Prime: the unsigned update is not a link.
        assert current_signer_set(q, ctx.handler)[0] == [f_h]

        # The K-th signature becomes findable, and nothing else is written.
        _sign(ctx.pathway, f_kp, f_h, u.compute_hash())

        assert current_signer_set(q, ctx.handler)[0] == [n_h]

    def test_quorum_update_keeps_the_signature_carried_with_it(self):
        """⛔ **A correctly signed `quorum:update` must TAKE EFFECT**, and it
        did not: the operation bound the update and kept nothing, so the
        signature ended with the request.

        Two rules meeting: §6.2 binds the update and leaves the caller to carry
        its signature, while item 30 makes the walk verify at **read** time. A
        signature that only ever existed in one request's `included` is gone by
        the next call — so the update is not a link and the quorum silently
        never rotates. Companion items 2 and 23 put the duty on the creating
        operation, and QUORUM's own `:update` owes it exactly as
        `attestation:create` does.

        ⚠ **go's row caught this at its CONTROL, which is the lesson.** Its
        adversarial arm — *an unsigned update changes nothing* — passed, and
        its control — *the same update, signature carried, takes effect* —
        did not: *"so the refusal above proves nothing."* **A one-sided row is
        satisfied by a peer that refuses everything.**
        """
        from entity_core.protocol.auth import create_signature_entity

        ctx = _make_ctx()
        f_kp, f_h = _signer(2051)
        n_kp, n_h = _signer(2052)
        _bind_peer(ctx.pathway, f_kp)
        _bind_peer(ctx.pathway, n_kp)
        q = _quorum(ctx.pathway, [f_h], 1, salt=2051)

        # The update the handler will build, so its signature can be carried
        # with the request that creates it.
        expected = make_attestation(
            attesting=q, attested=q,
            properties={
                "kind": KIND_QUORUM_UPDATE,
                "new_signers": [n_h],
                "new_threshold": 1,
            },
        )
        sig = create_signature_entity(f_kp, expected.compute_hash(), f_h)

        # The request's own view, as the dispatcher presents it — carried,
        # verified for this dispatch, and persisted nowhere unless kept.
        ctx.handler.included = {sig.compute_hash(): sig.to_dict()}
        # Item 44: the resource names the quorum, never the derived event path.
        ctx.handler.resource_targets = [quorum_entity_path(q)]
        result = asyncio.run(
            quorum_handler(
                "system/quorum", "update",
                {"data": {
                    "quorum_id": q, "new_signers": [n_h], "new_threshold": 1,
                }},
                ctx.handler,
            ),
        )
        assert result["status"] == 200, result

        # A later call — with no request view at all — still finds the
        # signature, because the operation kept it.
        ctx.handler.included = {}
        assert current_signer_set(q, ctx.handler)[0] == [n_h]

        subject = _subject(ctx.pathway, b"rotated")
        _sign(ctx.pathway, n_kp, n_h, subject)
        assert _valid(_verify(ctx, subject, q)) is True

    def test_quorum_update_with_no_signature_carried_keeps_nothing(self):
        """The mutation: the same operation with nothing carried changes no
        set. Without this arm, the row above passes on a peer that keeps any
        signature it is handed — which is the auto-binding core C removed."""
        ctx = _make_ctx()
        f_kp, f_h = _signer(2061)
        _, n_h = _signer(2062)
        _bind_peer(ctx.pathway, f_kp)
        q = _quorum(ctx.pathway, [f_h], 1, salt=2061)

        ctx.handler.included = {}
        # Item 44: the resource names the quorum, never the derived event path.
        # ⚠ The `expected` attestation this row used to build has gone with it:
        # it existed only to pre-compute the event path, which is the mirroring
        # of the handler's construction item 44 says no caller can be asked to
        # do.
        ctx.handler.resource_targets = [quorum_entity_path(q)]
        result = asyncio.run(
            quorum_handler(
                "system/quorum", "update",
                {"data": {
                    "quorum_id": q, "new_signers": [n_h], "new_threshold": 1,
                }},
                ctx.handler,
            ),
        )
        assert result["status"] == 200, result  # §6.2 binds without verifying
        assert current_signer_set(q, ctx.handler)[0] == [f_h]

    def test_quorum_resolved_signer_set_is_not_cached(self):
        """Item 27: the cache holds the **unresolved** `(signers, threshold)`
        and the resolver runs at every call, so a controller rotation is
        visible without a quorum-level write."""
        ctx = _make_ctx()
        member_kp, member_h = _signer(2031)
        _bind_peer(ctx.pathway, member_kp)
        member_quorum = _quorum(ctx.pathway, [member_h], 1, salt=2031)

        first_kp, first_h = _signer(2032)
        _bind_peer(ctx.pathway, first_kp)
        cert = make_attestation(
            attesting=member_quorum, attested=first_h,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_PUBLIC,
            },
        )
        _bootstrap(ctx.pathway, cert_public_path(cert.compute_hash()), cert)
        _sign(ctx.pathway, member_kp, member_h, cert.compute_hash())

        group = _quorum(
            ctx.pathway, [member_quorum], 1,
            signer_resolution=RESOLUTION_IDENTITY_RESOLVED, salt=2033,
        )
        register_identity_resolved_resolver(ctx.handler)

        assert current_signer_set(group, ctx.handler)[0] == [first_h]

        # Rotate: a successor cert naming a second controller, signed.
        second_kp, second_h = _signer(2034)
        _bind_peer(ctx.pathway, second_kp)
        rotated = make_attestation(
            attesting=member_quorum, attested=second_h,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_PUBLIC,
            },
            supersedes=cert.compute_hash(),
        )
        _bootstrap(ctx.pathway, cert_public_path(rotated.compute_hash()), rotated)
        _sign(ctx.pathway, member_kp, member_h, rotated.compute_hash())

        # No write under system/quorum/ at all, and the next call follows.
        assert current_signer_set(group, ctx.handler)[0] == [second_h]

    def test_quorum_unverified_link_carries_nothing_above_it(self):
        """go `-11-02-b` §2 — **the half go's own first fix missed.**

        Q = [F]; an unsigned U1 → [X]; then U2 `{supersedes: U1}` → [X],
        signed by X. U2 verifies over U1's `new_signers` = [X], so checking
        each update in isolation makes X the quorum in two writes, with F
        never signing anything. An update is a link only if it verifies **and
        its predecessor is a link**, with the quorum entity at the root.
        """
        ctx = _make_ctx()
        f_kp, f_h = _signer(2041)
        x_kp, x_h = _signer(2042)
        _bind_peer(ctx.pathway, f_kp)
        _bind_peer(ctx.pathway, x_kp)
        q = _quorum(ctx.pathway, [f_h], 1, salt=2041)

        u1 = _update(ctx.pathway, q, [x_h], 1)
        u2 = _update(ctx.pathway, q, [x_h], 1, supersedes=u1.compute_hash())
        _sign(ctx.pathway, x_kp, x_h, u2.compute_hash())

        assert current_signer_set(q, ctx.handler)[0] == [f_h]

        sub_x = _subject(ctx.pathway, b"x")
        _sign(ctx.pathway, x_kp, x_h, sub_x)
        assert _valid(_verify(ctx, sub_x, q)) is False


# ---------------------------------------------------------------------------
# Item 29 — the set that judges a statement about a quorum's own event
# ---------------------------------------------------------------------------


class TestEventJudgedByItsOwnSet:
    def test_quorum_successor_of_own_update_judged_by_its_set(self):
        """A successor of update U is judged over **U's** `new_signers`.

        The control go measured red here: a successor signed by U's installed
        set did not count, because py judged it over `current_signer_set` —
        whose answer depends on whether the successor counts.
        """
        ctx = _make_ctx()
        f_kp, f_h = _signer(3001)
        n_kp, n_h = _signer(3002)
        m_kp, m_h = _signer(3003)
        for kp in (f_kp, n_kp, m_kp):
            _bind_peer(ctx.pathway, kp)
        q = _quorum(ctx.pathway, [f_h], 1, salt=3001)

        u = _update(ctx.pathway, q, [n_h], 1)
        _sign(ctx.pathway, f_kp, f_h, u.compute_hash())
        assert current_signer_set(q, ctx.handler)[0] == [n_h]

        # The control: U's own installed set (N) signs the successor.
        u2 = _update(
            ctx.pathway, q, [m_h], 1, supersedes=u.compute_hash(),
        )
        _sign(ctx.pathway, n_kp, n_h, u2.compute_hash())
        assert current_signer_set(q, ctx.handler)[0] == [m_h]

    def test_quorum_unsigned_successor_moves_no_set(self):
        """The adversarial arm of the row above: an unsigned successor of a
        genuine update moves nothing."""
        ctx = _make_ctx()
        f_kp, f_h = _signer(3011)
        n_kp, n_h = _signer(3012)
        _, attacker_h = _signer(3013)
        for kp in (f_kp, n_kp):
            _bind_peer(ctx.pathway, kp)
        q = _quorum(ctx.pathway, [f_h], 1, salt=3011)

        u = _update(ctx.pathway, q, [n_h], 1)
        _sign(ctx.pathway, f_kp, f_h, u.compute_hash())

        _update(ctx.pathway, q, [attacker_h], 1, supersedes=u.compute_hash())
        assert current_signer_set(q, ctx.handler)[0] == [n_h]

    def test_quorum_revokes_its_own_update(self):
        """Item 29 — the set an update **installed** may revoke it, and
        predecessor revival then restores the set before it.

        That is the current members handing control back, a power they already
        hold by signing a successor. This is S-33 at this seat: a second,
        single-signer check ran after the K-of-N one, and a quorum has no key,
        so **no** quorum self-revocation ever counted.
        """
        ctx = _make_ctx()
        f_kp, f_h = _signer(3021)
        n_kp, n_h = _signer(3022)
        _bind_peer(ctx.pathway, f_kp)
        _bind_peer(ctx.pathway, n_kp)
        q = _quorum(ctx.pathway, [f_h], 1, salt=3021)

        u = _update(ctx.pathway, q, [n_h], 1)
        _sign(ctx.pathway, f_kp, f_h, u.compute_hash())
        assert current_signer_set(q, ctx.handler)[0] == [n_h]

        rev = _revocation(ctx.pathway, q, u.compute_hash())
        _sign(ctx.pathway, n_kp, n_h, rev.compute_hash())

        assert current_signer_set(q, ctx.handler)[0] == [f_h]

    def test_quorum_replaced_set_cannot_revoke_the_update(self):
        """**The set an update replaced cannot revoke it** (item 29).

        A retired set, removed because its keys leaked, does not get the
        quorum back by revoking the update that retired it. go routed the
        chain-walk shape that leaks this as A-G-02a-1.
        """
        ctx = _make_ctx()
        f_kp, f_h = _signer(3031)
        n_kp, n_h = _signer(3032)
        _bind_peer(ctx.pathway, f_kp)
        _bind_peer(ctx.pathway, n_kp)
        q = _quorum(ctx.pathway, [f_h], 1, salt=3031)

        u = _update(ctx.pathway, q, [n_h], 1)
        _sign(ctx.pathway, f_kp, f_h, u.compute_hash())
        assert current_signer_set(q, ctx.handler)[0] == [n_h]

        # F — the replaced set — signs a revocation of U.
        rev = _revocation(ctx.pathway, q, u.compute_hash())
        _sign(ctx.pathway, f_kp, f_h, rev.compute_hash())

        assert current_signer_set(q, ctx.handler)[0] == [n_h]

    def test_quorum_foreign_successor_not_judged(self):
        """Entitlement first (item 29b): a successor whose `attesting` is not
        the entitled party is discarded **before any verifier runs**."""
        ctx = _make_ctx()
        f_kp, f_h = _signer(3041)
        n_kp, n_h = _signer(3042)
        _bind_peer(ctx.pathway, f_kp)
        _bind_peer(ctx.pathway, n_kp)
        q = _quorum(ctx.pathway, [f_h], 1, salt=3041)
        other = _quorum(ctx.pathway, [n_h], 1, salt=3042)

        u = _update(ctx.pathway, q, [f_h], 1)
        _sign(ctx.pathway, f_kp, f_h, u.compute_hash())

        # A correctly signed statement by `other`, naming U as superseded.
        foreign = make_attestation(
            attesting=other, attested=other,
            properties={
                "kind": KIND_QUORUM_UPDATE,
                "new_signers": [n_h],
                "new_threshold": 1,
            },
            supersedes=u.compute_hash(),
        )
        _bootstrap(
            ctx.pathway,
            quorum_event_path(other, foreign.compute_hash()), foreign,
        )
        _sign(ctx.pathway, n_kp, n_h, foreign.compute_hash())

        assert current_signer_set(q, ctx.handler)[0] == [f_h]


# ---------------------------------------------------------------------------
# Item 31 — a forked chain determines no set
# ---------------------------------------------------------------------------


class TestForkDeterminesNoSet:
    def test_quorum_fork_determines_no_set(self):
        """Two verified live successors of one event → `quorum_chain_forked`.

        Both of ATTESTATION §5.3's tie-break fields are chosen by whoever
        signs, so the landed default hands the quorum to the branch that
        picked the larger value. After a key compromise that branch is the
        attacker's. Failing closed turns a takeover into a denial.
        """
        ctx = _make_ctx()
        f_kp, f_h = _signer(4001)
        a_kp, a_h = _signer(4002)
        b_kp, b_h = _signer(4003)
        for kp in (f_kp, a_kp, b_kp):
            _bind_peer(ctx.pathway, kp)
        q = _quorum(ctx.pathway, [f_h], 1, salt=4001)

        u_a = _update(ctx.pathway, q, [a_h], 1, not_before=1)
        u_b = _update(ctx.pathway, q, [b_h], 1, not_before=2)
        _sign(ctx.pathway, f_kp, f_h, u_a.compute_hash())
        _sign(ctx.pathway, f_kp, f_h, u_b.compute_hash())

        with pytest.raises(QuorumChainForked) as exc:
            current_signer_set(q, ctx.handler)
        assert exc.value.quorum_id == q

        # And nothing verifies as the quorum at that `as_of` — on either
        # branch, including the one the old tie-break would have picked.
        for kp, h in ((a_kp, a_h), (b_kp, b_h), (f_kp, f_h)):
            sub = _subject(ctx.pathway, bytes(h[:4]))
            _sign(ctx.pathway, kp, h, sub)
            assert _valid(_verify(ctx, sub, q)) is False

    def test_quorum_fork_answer_names_the_reason(self):
        """`quorum:verify` says *why*, so a peer can tell a fork from a
        statement that merely does not verify.

        ⚠ **It answers `200 valid: false` with a `reason`, not a `409
        quorum_chain_forked`.** arch names `quorum_chain_forked` as
        `current_signer_set`'s error and has not pinned `:verify`'s wire answer
        (A-G-02a-4), so as a status `code` the spelling is in no
        specification's code set — and core §3.3's Default-code force would
        fall it back to `409 conflict`, which says less. Filed as SA-PY-101. go's
        row accepts either form.
        """
        ctx = _make_ctx()
        f_kp, f_h = _signer(4011)
        _, a_h = _signer(4012)
        _, b_h = _signer(4013)
        _bind_peer(ctx.pathway, f_kp)
        q = _quorum(ctx.pathway, [f_h], 1, salt=4011)

        u_a = _update(ctx.pathway, q, [a_h], 1)
        u_b = _update(ctx.pathway, q, [b_h], 1)
        _sign(ctx.pathway, f_kp, f_h, u_a.compute_hash())
        _sign(ctx.pathway, f_kp, f_h, u_b.compute_hash())

        result = _verify(ctx, _subject(ctx.pathway, b"fork"), q)
        assert result["status"] == 200
        assert _body(result).get("valid") is False
        assert _body(result).get("reason") == "quorum_chain_forked"
        assert _body(result).get("fork_point") is None  # two first updates

    def test_quorum_diamond_is_not_a_fork(self):
        """A diamond — two successors of one event that themselves have a
        common live successor — is not a fork of the *head*.

        ⚠ Only one branch has a head, so the walk has one answer. Reading
        *two successors* as *a fork* would refuse a chain that converged.
        """
        ctx = _make_ctx()
        f_kp, f_h = _signer(4021)
        a_kp, a_h = _signer(4022)
        _bind_peer(ctx.pathway, f_kp)
        _bind_peer(ctx.pathway, a_kp)
        q = _quorum(ctx.pathway, [f_h], 1, salt=4021)

        u1 = _update(ctx.pathway, q, [a_h], 1)
        _sign(ctx.pathway, f_kp, f_h, u1.compute_hash())
        # A second, *unsigned* successor of the quorum entity is not a link
        # at all, so it cannot fork anything.
        _update(ctx.pathway, q, [f_h], 1)

        assert current_signer_set(q, ctx.handler)[0] == [a_h]


# ---------------------------------------------------------------------------
# §3a — the same class, at this seat's other authority sites
# ---------------------------------------------------------------------------


class TestRoleRecognitionCountsOnlySignedCerts:
    """go `-11-02-b` §3a, measured red here: `identity_required` was bypassed
    by binding one unsigned attestation. ROLE §4.7 already says *signed*.
    """

    def _recognition_fixture(
        self, *, sign_agent_cert: bool, sign_controller_cert: bool,
    ):
        from entity_handlers.identity import PEER_CONFIG_PATH, PEER_CONFIG_TYPE
        from entity_handlers.role_policy import recognize_identity_cert

        ctx = _make_ctx()
        q_kp, q_h = _signer(5001)
        _bind_peer(ctx.pathway, q_kp)
        trusted = _quorum(ctx.pathway, [q_h], 1, salt=5001)

        _bootstrap(
            ctx.pathway, PEER_CONFIG_PATH,
            Entity(
                type=PEER_CONFIG_TYPE,
                data={"trusts_quorum": trusted, "controller_grants": []},
            ),
        )
        mark_configured(ctx.pathway)

        ctrl_kp, ctrl_h = _signer(5002)
        _bind_peer(ctx.pathway, ctrl_kp)
        ctrl_cert = make_attestation(
            attesting=trusted, attested=ctrl_h,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_PUBLIC,
            },
        )
        _bootstrap(
            ctx.pathway, cert_public_path(ctrl_cert.compute_hash()), ctrl_cert,
        )
        if sign_controller_cert:
            _sign(ctx.pathway, q_kp, q_h, ctrl_cert.compute_hash())

        agent_kp, agent_h = _signer(5003)
        _bind_peer(ctx.pathway, agent_kp)
        agent_cert = make_attestation(
            attesting=ctrl_h, attested=agent_h,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_AGENT,
                "mode": MODE_INTERNAL,
            },
        )
        _bootstrap(
            ctx.pathway,
            cert_internal_path(agent_cert.compute_hash()), agent_cert,
        )
        if sign_agent_cert:
            _sign(ctx.pathway, ctrl_kp, ctrl_h, agent_cert.compute_hash())

        return recognize_identity_cert(ctx.pathway, agent_h)

    def test_signed_control_is_recognized(self):
        recognized, root = self._recognition_fixture(
            sign_agent_cert=True, sign_controller_cert=True,
        )
        assert recognized is True
        assert root is not None

    def test_a_quorums_k_of_n_revocation_of_the_controller_ends_recognition(self):
        """⛔ **The companion row to the unsigned-cert fix, and the one that
        caught that fix going too far.**

        `convergence.quorum_revocation_counts_role_recognition` went red at
        this seat the moment recognition started verifying: the verifier handed
        to `is_attestation_live` was identity's narrowing, **a revocation is
        not an identity kind**, so `_identity_structure_ok` refused it and the
        revoked controller cert read as live. An agent under a revoked
        controller kept its `default_role` grant.

        ⚠ **A fail-open introduced by a fail-closed fix** — and `admissible`
        is exactly where that is easy, because the predicate decides which
        statements may *change* liveness's answer. `identity_admissible` now
        dispatches on kind: identity kinds by identity's narrowing, everything
        else by the substrate default, which is K-of-N for a quorum.
        """
        from entity_handlers.identity import PEER_CONFIG_PATH, PEER_CONFIG_TYPE
        from entity_handlers.role_policy import recognize_identity_cert

        ctx = _make_ctx()
        # A 2-of-3 quorum, so the revocation is genuinely K-of-N and no
        # single-signature check could ever discharge it.
        members = [_signer(6001 + i) for i in range(3)]
        for kp, _h in members:
            _bind_peer(ctx.pathway, kp)
        trusted = _quorum(
            ctx.pathway, [h for _kp, h in members], 2, salt=6001,
        )
        _bootstrap(
            ctx.pathway, PEER_CONFIG_PATH,
            Entity(
                type=PEER_CONFIG_TYPE,
                data={"trusts_quorum": trusted, "controller_grants": []},
            ),
        )
        mark_configured(ctx.pathway)

        ctrl_kp, ctrl_h = _signer(6010)
        _bind_peer(ctx.pathway, ctrl_kp)
        ctrl_cert = make_attestation(
            attesting=trusted, attested=ctrl_h,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_PUBLIC,
            },
        )
        _bootstrap(
            ctx.pathway, cert_public_path(ctrl_cert.compute_hash()), ctrl_cert,
        )
        for kp, h in members[:2]:
            _sign(ctx.pathway, kp, h, ctrl_cert.compute_hash())

        agent_kp, agent_h = _signer(6020)
        _bind_peer(ctx.pathway, agent_kp)
        agent_cert = make_attestation(
            attesting=ctrl_h, attested=agent_h,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_AGENT,
                "mode": MODE_INTERNAL,
            },
        )
        _bootstrap(
            ctx.pathway,
            cert_internal_path(agent_cert.compute_hash()), agent_cert,
        )
        _sign(ctx.pathway, ctrl_kp, ctrl_h, agent_cert.compute_hash())

        # The control first: recognized while the controller cert is live.
        assert recognize_identity_cert(ctx.pathway, agent_h)[0] is True

        # The quorum revokes its controller cert, K-of-N with 2 signatures.
        rev = make_attestation(
            attesting=trusted, attested=ctrl_cert.compute_hash(),
            properties={"kind": KIND_REVOCATION},
        )
        _bootstrap(
            ctx.pathway,
            f"test/attestation/{rev.compute_hash().hex()}", rev,
        )
        for kp, h in members[:2]:
            _sign(ctx.pathway, kp, h, rev.compute_hash())

        assert recognize_identity_cert(ctx.pathway, agent_h)[0] is False

    def test_a_k_minus_one_revocation_does_not_end_recognition(self):
        """The K−1 control for the row above: one signature on a 2-of-3
        revocation is not a revocation, and recognition survives.

        Without this, the row above passes on a reader that counts **any**
        revocation — which is the hole item 15 closed, re-opened from the other
        side.
        """
        from entity_handlers.identity import PEER_CONFIG_PATH, PEER_CONFIG_TYPE
        from entity_handlers.role_policy import recognize_identity_cert

        ctx = _make_ctx()
        members = [_signer(6101 + i) for i in range(3)]
        for kp, _h in members:
            _bind_peer(ctx.pathway, kp)
        trusted = _quorum(
            ctx.pathway, [h for _kp, h in members], 2, salt=6101,
        )
        _bootstrap(
            ctx.pathway, PEER_CONFIG_PATH,
            Entity(
                type=PEER_CONFIG_TYPE,
                data={"trusts_quorum": trusted, "controller_grants": []},
            ),
        )
        mark_configured(ctx.pathway)
        ctrl_kp, ctrl_h = _signer(6110)
        _bind_peer(ctx.pathway, ctrl_kp)
        ctrl_cert = make_attestation(
            attesting=trusted, attested=ctrl_h,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_CONTROLLER,
                "mode": MODE_PUBLIC,
            },
        )
        _bootstrap(
            ctx.pathway, cert_public_path(ctrl_cert.compute_hash()), ctrl_cert,
        )
        for kp, h in members[:2]:
            _sign(ctx.pathway, kp, h, ctrl_cert.compute_hash())

        agent_kp, agent_h = _signer(6120)
        _bind_peer(ctx.pathway, agent_kp)
        agent_cert = make_attestation(
            attesting=ctrl_h, attested=agent_h,
            properties={
                "kind": KIND_IDENTITY_CERT,
                "function": FUNCTION_AGENT,
                "mode": MODE_INTERNAL,
            },
        )
        _bootstrap(
            ctx.pathway,
            cert_internal_path(agent_cert.compute_hash()), agent_cert,
        )
        _sign(ctx.pathway, ctrl_kp, ctrl_h, agent_cert.compute_hash())

        rev = make_attestation(
            attesting=trusted, attested=ctrl_cert.compute_hash(),
            properties={"kind": KIND_REVOCATION},
        )
        _bootstrap(
            ctx.pathway,
            f"test/attestation/{rev.compute_hash().hex()}", rev,
        )
        # ONE signature, on a threshold of two.
        _sign(ctx.pathway, members[0][0], members[0][1], rev.compute_hash())

        assert recognize_identity_cert(ctx.pathway, agent_h)[0] is True

    def test_unsigned_agent_cert_recognizes_nothing(self):
        recognized, _root = self._recognition_fixture(
            sign_agent_cert=False, sign_controller_cert=True,
        )
        assert recognized is False

    def test_unsigned_controller_cert_recognizes_nothing(self):
        recognized, _root = self._recognition_fixture(
            sign_agent_cert=True, sign_controller_cert=False,
        )
        assert recognized is False
