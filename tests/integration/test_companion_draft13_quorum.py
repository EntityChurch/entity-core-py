"""Companion DRAFT 13 — items 41 through 43, core C DRAFT 10 item 3c, D DRAFT 3.

Built from arch's items 41–43 (`PROPOSAL-A-READER-THAT-DOES-NOT-FIND-A-SIGNATURE-
ASKS-FOR-IT-AND-THE-VERIFIER-IS-THE-SIGNER-S-KEY-TYPE.md` @ `f2d3f9c`, routed as
arch `ROUTING-2026-11-03-a`), relayed to this seat with a per-seat column as go
`ROUTING-2026-11-03-c` (P-G-03c-1, G-03c-1).

Row names match go's §4 so a cross-impl report lines up.

⚠ **Each row builds its own fixture.** A red row that poisons shared state
reports a second failure that is not a second defect.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any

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
    entitled_signers_for,
    make_attestation,
    verified_as_party,
)
from entity_handlers.identity import (
    FUNCTION_CONTROLLER,
    KIND_IDENTITY_CERT,
    MODE_PUBLIC,
    RESOLUTION_IDENTITY_RESOLVED,
    cert_public_path,
    register_identity_resolved_resolver,
)
from entity_handlers.quorum import (
    KIND_QUORUM_PUBLISH,
    KIND_QUORUM_UPDATE,
    QUORUM_TYPE,
    QuorumExtension,
    current_signer_set,
    process_quorum_attestation,
    quorum_entity_path,
    quorum_event_path,
    quorum_handler,
)
from entity_handlers.tree import tree_handler
from tests.own_code_grants import grant_own_code
from tests.trie_envelopes import snapshot_envelope

# ---------------------------------------------------------------------------
# Fixture plumbing — the DRAFT 12 module's, so a row reads the same at both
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
    # A merge runs IDENTITY's arrival pass, its own code, under its grant
    # (core -C Am. 8 §14); a peer mints it at build.
    grant_own_code(pathway, keypair, "system/identity")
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


def _quorum_entity(
    signers: list[bytes], threshold: int,
    *, signer_resolution: str | None = None, salt: int | None = None,
) -> Entity:
    data: dict[str, Any] = {"signers": signers, "threshold": threshold}
    if signer_resolution is not None:
        data["signer_resolution"] = signer_resolution
    if salt is not None:
        data["name"] = f"q{salt}"
    return Entity(type=QUORUM_TYPE, data=data)


def _quorum(
    pathway: EmitPathway, signers: list[bytes], threshold: int,
    *, signer_resolution: str | None = None, salt: int | None = None,
) -> bytes:
    quorum = _quorum_entity(
        signers, threshold, signer_resolution=signer_resolution, salt=salt,
    )
    q_id = quorum.compute_hash()
    _bootstrap(pathway, quorum_entity_path(q_id), quorum)
    return q_id


def _update_entity(
    quorum_id: bytes, new_signers: list[bytes], new_threshold: int,
    *, supersedes: bytes | None = None,
) -> Entity:
    return make_attestation(
        attesting=quorum_id, attested=quorum_id,
        properties={
            "kind": KIND_QUORUM_UPDATE,
            "new_signers": new_signers,
            "new_threshold": new_threshold,
        },
        supersedes=supersedes,
    )


def _update(
    pathway: EmitPathway, quorum_id: bytes,
    new_signers: list[bytes], new_threshold: int,
    *, supersedes: bytes | None = None,
) -> Entity:
    att = _update_entity(
        quorum_id, new_signers, new_threshold, supersedes=supersedes,
    )
    _bootstrap(pathway, quorum_event_path(quorum_id, att.compute_hash()), att)
    return att


def _publish_entity(
    quorum_id: bytes, signers: list[bytes], threshold: int,
    *, supersedes: bytes | None = None,
) -> Entity:
    return make_attestation(
        attesting=quorum_id, attested=quorum_id,
        properties={
            "kind": KIND_QUORUM_PUBLISH,
            "signers": signers,
            "threshold": threshold,
        },
        supersedes=supersedes,
    )


def _bind_publish(
    pathway: EmitPathway, quorum_id: bytes,
    signers: list[bytes], threshold: int,
    *, supersedes: bytes | None = None,
) -> Entity:
    att = _publish_entity(
        quorum_id, signers, threshold, supersedes=supersedes,
    )
    _bootstrap(pathway, quorum_event_path(quorum_id, att.compute_hash()), att)
    return att


def _body(result: dict[str, Any]) -> dict[str, Any]:
    return (result.get("result") or {}).get("data") or {}


def _publish_op(
    ctx: Ctx, quorum_id: bytes, signers: list[bytes], threshold: int,
    *, supersedes: bytes | None = None,
) -> dict[str, Any]:
    """`quorum:publish`, with the resource target item 44 requires — the
    **quorum's** path, which is the one a caller can compute."""
    ctx.handler.resource_targets = [quorum_entity_path(quorum_id)]
    data: dict[str, Any] = {
        "quorum_id": quorum_id, "signers": signers, "threshold": threshold,
    }
    if supersedes is not None:
        data["supersedes"] = supersedes
    return asyncio.run(
        quorum_handler("system/quorum", "publish", {"data": data}, ctx.handler),
    )


#: A capability wide enough to reach every path a merge row writes. The rows
#: are about what a keeper *selects* from, not about authorization, and a
#: narrower grant would refuse the merge before the keeper ran at all.
_OPEN = {"grants": [{
    "handlers": {"include": ["*"]},
    "operations": {"include": ["*"]},
    "resources": {"include": ["*"]},
}]}


def _merge(
    ctx: Ctx, bindings: dict[str, bytes], carried: list[Entity],
) -> dict[str, Any]:
    """One `tree:merge` whose `source_envelope` carries ``carried`` and whose
    snapshot **binds** exactly ``bindings``.

    The split is item 42's: `included` is what the write *carries*, the
    snapshot's bindings are what it *binds*.
    """
    # ⚠ **`resource_targets` is left at the default, not set to `[]`.**
    # `system/tree:merge` reads *"you named a target and excluded it"* from an
    # empty list and answers `400 path_required` — a fixture failure that looks
    # exactly like the defect under test.
    tree_ctx = HandlerContext(
        local_peer_id=ctx.keypair.peer_id,
        remote_peer_id=ctx.keypair.peer_id,
        handler_grant=_OPEN,
        caller_capability=_OPEN,
        emit_pathway=ctx.pathway,
        handler_pattern="system/tree",
        keypair=ctx.keypair,
    )
    return asyncio.run(
        tree_handler(
            "system/tree", "merge",
            {"data": {"source_envelope": snapshot_envelope(bindings, carried)}},
            tree_ctx,
        ),
    )


# ---------------------------------------------------------------------------
# Item 42 — a keeper selects from what the write BINDS
# ---------------------------------------------------------------------------


class TestAKeeperDoesNotDependOnBindOrder:
    """Item 42 `[MUST]`: *"A keeper selects the entitled set from the bound
    state together with the entities the same write binds … **Binds, not
    carries.**"*
    """

    def test_a_keeper_selects_from_a_bound_predecessor(self):
        """The positive half: a predecessor that IS bound entitles its set."""
        ctx = _make_ctx()
        s0_kp, s0 = _signer(13001)
        s1_kp, s1 = _signer(13002)
        _bind_peer(ctx.pathway, s0_kp)
        _bind_peer(ctx.pathway, s1_kp)

        q = _quorum(ctx.pathway, [s0], 1, salt=13001)
        u1 = _update(ctx.pathway, q, [s1], 1)
        u2 = _update_entity(q, [s0], 1, supersedes=u1.compute_hash())

        assert s1 in entitled_signers_for(ctx.handler, u2)

    def test_a_keeper_keeps_nothing_for_a_carried_unbound_predecessor(self):
        """⛔ **The control, and the one item 42 rewords for.**

        A predecessor the write only *carries* is under no authority at this
        peer. If the keeper selected from it, a caller could choose whose
        signatures are kept by carrying a predecessor it never binds.
        """
        ctx = _make_ctx()
        s0_kp, s0 = _signer(13011)
        x_kp, x = _signer(13012)
        _bind_peer(ctx.pathway, s0_kp)
        _bind_peer(ctx.pathway, x_kp)

        q = _quorum(ctx.pathway, [s0], 1, salt=13011)

        # U1 names X and is CARRIED only — in the content store, bound nowhere.
        u1 = _update_entity(q, [x], 1)
        ctx.pathway.content_store.put(u1)

        u2 = _update_entity(q, [x], 1, supersedes=u1.compute_hash())
        entitled = entitled_signers_for(ctx.handler, u2)

        assert x not in entitled, (
            "item 42: the keeper selected from an entity the write only "
            "carried, so a caller chose whose signatures get kept"
        )

    def test_a_keeper_keeps_nothing_for_a_carried_unbound_quorum(self):
        """The same for a *first* event: the quorum entity must be bound."""
        ctx = _make_ctx()
        x_kp, x = _signer(13021)
        _bind_peer(ctx.pathway, x_kp)

        # A quorum entity in the content store and bound at no path.
        quorum = _quorum_entity([x], 1, salt=13021)
        ctx.pathway.content_store.put(quorum)
        q = quorum.compute_hash()

        u1 = _update_entity(q, [x], 1)
        assert x not in entitled_signers_for(ctx.handler, u1), (
            "item 42: a first event's quorum entity was read from what the "
            "write carries rather than from bound state"
        )

    def test_quorum_keeper_selects_from_what_the_merge_binds(self):
        """go's §4 row. One `tree:merge` binds Q and its first update U1, with
        U1's signature **carried** → afterwards a statement by U1's set
        verifies as Q's, with nothing carried.

        ⚠ This is the row that measures whether this seat keeps on the sync
        path at all (item 22, item 34).
        """
        ctx = _make_ctx()
        s0_kp, s0 = _signer(13031)
        s1_kp, s1 = _signer(13032)
        s0_identity = create_identity_entity(s0_kp)
        s1_identity = create_identity_entity(s1_kp)
        _bind_peer(ctx.pathway, s0_kp)
        _bind_peer(ctx.pathway, s1_kp)

        quorum = _quorum_entity([s0], 1, salt=13031)
        q = quorum.compute_hash()
        u1 = _update_entity(q, [s1], 1)
        signature = create_signature_entity(
            s0_kp, u1.compute_hash(), s0,
        )

        result = _merge(
            ctx,
            {
                quorum_entity_path(q): q,
                quorum_event_path(q, u1.compute_hash()): u1.compute_hash(),
            },
            [quorum, u1, signature, s0_identity, s1_identity],
        )
        assert result["status"] == 200, _body(result)

        # A reader, in a later request that carries nothing.
        ctx.handler.included = {}
        assert current_signer_set(q, ctx.handler)[0] == [s1], (
            "item 34: no reader sees a synced statement before its entitled "
            "signers' signatures are kept — the merge bound U1 and the "
            "signature it carried was never kept, so U1 counts for nothing "
            "and the quorum never rotated"
        )

    def test_quorum_keeper_keeps_nothing_for_a_predecessor_only_carried(self):
        """go's §4 control: a merge that binds U2 and only **carries** its
        predecessor U1, with X's signature carried → nothing is kept at X's
        pointer for U2.
        """
        ctx = _make_ctx()
        s0_kp, s0 = _signer(13041)
        x_kp, x = _signer(13042)
        _bind_peer(ctx.pathway, s0_kp)
        _bind_peer(ctx.pathway, x_kp)

        quorum = _quorum_entity([s0], 1, salt=13041)
        q = quorum.compute_hash()
        u1 = _update_entity(q, [x], 1)
        u2 = _update_entity(q, [x], 1, supersedes=u1.compute_hash())
        x_signature = create_signature_entity(x_kp, u2.compute_hash(), x)

        result = _merge(
            ctx,
            {
                quorum_entity_path(q): q,
                quorum_event_path(q, u2.compute_hash()): u2.compute_hash(),
            },
            [quorum, u1, u2, x_signature, create_identity_entity(x_kp)],
        )
        assert result["status"] == 200, _body(result)

        pointer = ctx.pathway.entity_tree.normalize_uri(
            f"/{x_kp.peer_id}/system/signature/{u2.compute_hash().hex()}",
        )
        assert ctx.pathway.entity_tree.get(pointer) is None, (
            "item 42: the merge kept a signature selected by a predecessor it "
            "only carried"
        )

    def test_the_merge_keeper_runs_with_no_suspension_point_before_it(self):
        """⭐ **The mechanism, pinned.** Item 42 holds at this seat because
        `_handle_merge` applies every binding and *then* selects, so selection
        cannot observe a partial bind set — no carried view, no per-hook
        ordering. **That is only true while there is no `await` between the
        bind loop and the keeper**, because an `await` lets another request
        read the tree in between and the property is gone silently.

        Statement order by AST, inside the function, which is the only form
        that can fail: *"both appear in this file"* is not the claim.

        ⚠ **This gate was keyed to the CALL SITE and went red when the call
        moved one level down**, into `_keep_and_converge` — which `put` now
        shares for R-5. The property was untouched; the instrument could not
        see it. So it follows the indirection instead: the caller's statement
        order, and then *"the callee cannot suspend at all"*, which is the
        property and is stronger than the old form. **A gate that fails on a
        refactor it should not care about is a gate you will be tempted to
        delete.**
        """
        import ast
        import inspect
        import textwrap

        from entity_handlers import tree as tree_module

        source = textwrap.dedent(inspect.getsource(tree_module._handle_merge))
        func = ast.parse(source).body[0]

        bind_loop_end = keeper_at = None
        for index, stmt in enumerate(func.body):
            text = ast.unparse(stmt)
            if "_apply_binding(uri, h)" in text and isinstance(stmt, ast.For):
                bind_loop_end = index
            if "_keep_and_converge(" in text:
                keeper_at = index
        assert bind_loop_end is not None, "the bind loop moved"
        assert keeper_at is not None and keeper_at > bind_loop_end, (
            "the sync keeper must run after the whole bind loop (item 42)"
        )

        for stmt in func.body[bind_loop_end + 1:keeper_at + 1]:
            for node in ast.walk(stmt):
                assert not isinstance(node, (ast.Await, ast.Yield)), (
                    "a suspension point between the merge's bindings and its "
                    "keeper lets a reader interleave, which is exactly what "
                    "items 22 and 42 forbid — and nothing else in the suite "
                    "would notice"
                )

        # The callee: a plain `def` with no `await` anywhere in it. A sync
        # function cannot yield to the loop, so no reader can interleave
        # between a write's last binding and its whole keep-then-converge —
        # which is the property, for `merge` and for `put` alike.
        keeper_src = textwrap.dedent(
            inspect.getsource(tree_module._keep_and_converge),
        )
        keeper_fn = ast.parse(keeper_src).body[0]
        assert isinstance(keeper_fn, ast.FunctionDef), (
            "_keep_and_converge became a coroutine: awaiting it reintroduces "
            "the suspension point this gate exists to forbid"
        )
        for node in ast.walk(keeper_fn):
            assert not isinstance(node, (ast.Await, ast.Yield)), (
                "an await inside the keeper/convergence body lets a reader "
                "observe the tree part-way through the keep"
            )

        # And `keep_arriving_signatures` runs before the convergence inside
        # it — the convergence verifies against the §3.5 pointer the keeper
        # writes, so the other order refuses every correctly signed arrival.
        order = [
            ast.unparse(stmt) for stmt in keeper_fn.body
            if isinstance(stmt, ast.Expr)
        ]
        kept = next(
            (i for i, t in enumerate(order)
             if "keep_arriving_signatures(" in t),
            None,
        )
        converged = next(
            (i for i, t in enumerate(order)
             if "converge_arriving_attestations(" in t),
            None,
        )
        assert kept is not None and converged is not None, (
            "the keeper or the convergence left _keep_and_converge"
        )
        assert kept < converged, (
            "the convergence ran before the keeper: a carried signature is "
            "not yet at the pointer the verifier reads, so every correctly "
            "signed arrival is refused and then unbound"
        )


# ---------------------------------------------------------------------------
# Item 41 — a `quorum-publish` names keys, and nothing resolves it
# ---------------------------------------------------------------------------


class TestAPublishNamesKeys:
    """Item 41 `[MUST]`, in its four parts: a first publish is judged by the
    current set; the initial publish compares sets; a publish's `signers` are
    never resolved again; and §9.4's anchor therefore needs no mode.
    """

    def test_quorum_first_publish_judged_by_the_current_set(self):
        """go's §4 row. Q = [F], U → [N] signed by F; a first `quorum:publish`
        naming [N], signed by N → valid. **Control:** signed by F → not.

        ⛔ **This was live here and it fails CLOSED**, which is why nothing saw
        it: `judging_set_for_own_event` gave every statement with no
        `supersedes` the quorum **entity's** set, so once a quorum had been
        updated, `attestation:verify` refused every correctly signed first
        publish. Item 29's *"a first `quorum-update` is judged over the quorum
        entity's own `signers`"* names updates only.
        """
        ctx = _make_ctx()
        f_kp, f = _signer(14001)
        n_kp, n = _signer(14002)
        _bind_peer(ctx.pathway, f_kp)
        _bind_peer(ctx.pathway, n_kp)

        q = _quorum(ctx.pathway, [f], 1, salt=14001)
        u = _update(ctx.pathway, q, [n], 1)
        _sign(ctx.pathway, f_kp, f, u.compute_hash())
        assert current_signer_set(q, ctx.handler)[0] == [n]

        publish = _bind_publish(ctx.pathway, q, [n], 1)
        _sign(ctx.pathway, n_kp, n, publish.compute_hash())
        assert process_quorum_attestation(publish, ctx.handler) is True, (
            "item 41: a first publish is judged by `current_signer_set`, not "
            "by the quorum entity's original set"
        )

        # Control: the same publish signed by F, the retired set.
        ctx2 = _make_ctx()
        _bind_peer(ctx2.pathway, f_kp)
        _bind_peer(ctx2.pathway, n_kp)
        q2 = _quorum(ctx2.pathway, [f], 1, salt=14001)
        u2 = _update(ctx2.pathway, q2, [n], 1)
        _sign(ctx2.pathway, f_kp, f, u2.compute_hash())
        publish2 = _bind_publish(ctx2.pathway, q2, [n], 1)
        _sign(ctx2.pathway, f_kp, f, publish2.compute_hash())
        assert process_quorum_attestation(publish2, ctx2.handler) is False

    def test_quorum_initial_publish_compares_sets(self):
        """go's §4 row. Q = [A, B], K = 2; `[B, A]` → `200`. **Control:**
        `[A]` → `400` with its default code.

        ⚠ **This seat compared sets already** (arch's §4 reads it as *check*),
        so the discriminator here is the **code**: item 38 puts every QUORUM
        400 that no table defines on `invalid_request`, and
        `publish_mismatch` was one of five such spellings in this handler's
        400 slot.
        """
        ctx = _make_ctx()
        a_kp, a = _signer(14011)
        b_kp, b = _signer(14012)
        _bind_peer(ctx.pathway, a_kp)
        _bind_peer(ctx.pathway, b_kp)
        q = _quorum(ctx.pathway, [a, b], 2, salt=14011)

        reordered = _publish_op(ctx, q, [b, a], 2)
        assert reordered["status"] == 200, _body(reordered)

        short = _publish_op(ctx, q, [a], 2)
        assert short["status"] == 400, _body(short)
        assert _body(short)["code"] == "invalid_request", (
            "item 38: `publish_mismatch` is in no code set, so 400's default "
            "spelling is what a caller can branch on"
        )

    def test_a_superseding_publish_is_judged_over_the_snapshot_as_written(self):
        """A superseding publish is judged K-of-N over its predecessor's
        `signers` **as written** (§3.3's pinning) — *"independent of
        intervening `quorum-update` events."*

        ⚠ **AMENDED for DRAFT 14, and this row is where the one changed wire
        verdict shows.** DRAFT 13 made the snapshot's signature *sufficient*:
        clause 2 as it then stood judged a successor over its predecessor's
        snapshot **whether or not the predecessor verified**. DRAFT 14 adds
        *"a publish that verifies"*, and once U retires A the predecessor
        stops verifying — so the link alone no longer carries the successor.
        §3.3's republish is signed by **both** sets: the old snapshot (the
        link) and C (the anchor). The old assertion is kept, inverted, as the
        second control below, because it is the input whose answer moved.
        """
        ctx = _make_ctx()
        a_kp, a = _signer(14021)
        z_kp, z = _signer(14022)
        _bind_peer(ctx.pathway, a_kp)
        _bind_peer(ctx.pathway, z_kp)

        q = _quorum(ctx.pathway, [a], 1, salt=14021)
        first = _bind_publish(ctx.pathway, q, [a], 1)
        _sign(ctx.pathway, a_kp, a, first.compute_hash())

        # The quorum moves on to Z, and the successor publish is still A's.
        u = _update(ctx.pathway, q, [z], 1)
        _sign(ctx.pathway, a_kp, a, u.compute_hash())
        assert current_signer_set(q, ctx.handler)[0] == [z]

        second = _bind_publish(
            ctx.pathway, q, [z], 1, supersedes=first.compute_hash(),
        )
        _sign(ctx.pathway, a_kp, a, second.compute_hash())
        assert process_quorum_attestation(second, ctx.handler) is False, (
            "DRAFT 14 clause 2: the predecessor must itself VERIFY, and after "
            "U the first publish does not — the link alone is not enough"
        )

        # The republish §3.3 requires: the link AND the anchor.
        _sign(ctx.pathway, z_kp, z, second.compute_hash())
        assert process_quorum_attestation(second, ctx.handler) is True, (
            "DRAFT 14 clause 1: it names C and C signs it, so it is anchored"
        )

        # Control: signed by the current set instead of the snapshot's.
        ctx2 = _make_ctx()
        _bind_peer(ctx2.pathway, a_kp)
        _bind_peer(ctx2.pathway, z_kp)
        q2 = _quorum(ctx2.pathway, [a], 1, salt=14021)
        first2 = _bind_publish(ctx2.pathway, q2, [a], 1)
        _sign(ctx2.pathway, a_kp, a, first2.compute_hash())
        second2 = _bind_publish(
            ctx2.pathway, q2, [z], 1, supersedes=first2.compute_hash(),
        )
        _sign(ctx2.pathway, z_kp, z, second2.compute_hash())
        assert process_quorum_attestation(second2, ctx2.handler) is False

    def test_a_publish_does_not_change_the_current_signer_set(self):
        """§4.2's walk is `kind == "quorum-update"` and nothing else.

        ⛔ **A publish in that walk is what makes item 41 unbuildable.** A
        first publish is judged by `current_signer_set`; if the publish is in
        the chain that walk computes, the judge is inside its own walk, the
        `_RESOLVING` guard raises, and every correctly signed first publish is
        refused. It also made the publish's **already-resolved** `signers` the
        walk's answer, which `_current_signer_set` then resolved a second time
        — item 39's failure.
        """
        ctx = _make_ctx()
        a_kp, a = _signer(14031)
        z_kp, z = _signer(14032)
        _bind_peer(ctx.pathway, a_kp)
        _bind_peer(ctx.pathway, z_kp)

        q = _quorum(ctx.pathway, [a], 1, salt=14031)
        publish = _bind_publish(ctx.pathway, q, [z], 1)
        _sign(ctx.pathway, a_kp, a, publish.compute_hash())

        assert current_signer_set(q, ctx.handler)[0] == [a], (
            "a publish is a snapshot of the set, not a change to it (§3.3, "
            "§4.2)"
        )


# ---------------------------------------------------------------------------
# Item 41, the resolution half — only an identity-resolved quorum can see it
# ---------------------------------------------------------------------------


def _identity_resolved_member(
    ctx: Ctx, *, salt: int,
) -> tuple[bytes, Keypair, bytes]:
    """A member reference I — a 1-of-1 quorum — resolving through a signed
    controller cert to controller key ``ctrl``. The DRAFT 12 module's helper.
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


class TestAPublishIsNotResolvedAgain:
    """go's §4 row `quorum_publish_is_not_resolved_again`, item 41.

    ⚠ **Only an `identity-resolved` quorum can discriminate this**, and that
    is the whole reason it needed finding by reading rather than by running:
    `concrete`'s resolver is the identity function, so under `concrete` a
    second resolution is a no-op and every row stays green either way. Under
    `identity-resolved` the publish's `signers` are already **controller
    keys**, and a controller key resolves to **nothing** — so a second
    resolution empties every slot and refuses a genuine signature.
    """

    def test_quorum_publish_is_not_resolved_again(self):
        """G = [I1, I2], K = 2, controllers C1 and C2; a first publish naming
        [C1, C2], then a superseding publish signed by C1 **and** C2 →
        valid. **Control:** signed by C1 alone → not valid.
        """
        ctx = _make_ctx()
        m1, c1_kp, c1 = _identity_resolved_member(ctx, salt=15001)
        m2, c2_kp, c2 = _identity_resolved_member(ctx, salt=15011)
        group = _quorum(
            ctx.pathway, [m1, m2], 2,
            signer_resolution=RESOLUTION_IDENTITY_RESOLVED, salt=15021,
        )
        register_identity_resolved_resolver(ctx.handler)
        assert set(current_signer_set(group, ctx.handler)[0]) == {c1, c2}

        # The snapshot names the resolved controller KEYS, which is what
        # `current_signer_set` returns at publication.
        first = _bind_publish(ctx.pathway, group, [c1, c2], 2)
        _sign(ctx.pathway, c1_kp, c1, first.compute_hash())
        _sign(ctx.pathway, c2_kp, c2, first.compute_hash())
        assert process_quorum_attestation(first, ctx.handler) is True

        second = _bind_publish(
            ctx.pathway, group, [c1, c2], 2, supersedes=first.compute_hash(),
        )
        _sign(ctx.pathway, c1_kp, c1, second.compute_hash())
        _sign(ctx.pathway, c2_kp, c2, second.compute_hash())
        assert process_quorum_attestation(second, ctx.handler) is True, (
            "item 41: the predecessor publish's `signers` are keys and are "
            "used as written — resolving them a second time empties every "
            "slot, so a genuine controller's signature is refused"
        )

        # Control: one of two.
        ctx2 = _make_ctx()
        n1, d1_kp, d1 = _identity_resolved_member(ctx2, salt=15001)
        n2, _d2_kp, d2 = _identity_resolved_member(ctx2, salt=15011)
        group2 = _quorum(
            ctx2.pathway, [n1, n2], 2,
            signer_resolution=RESOLUTION_IDENTITY_RESOLVED, salt=15021,
        )
        register_identity_resolved_resolver(ctx2.handler)
        first2 = _bind_publish(ctx2.pathway, group2, [d1, d2], 2)
        _sign(ctx2.pathway, d1_kp, d1, first2.compute_hash())
        second2 = _bind_publish(
            ctx2.pathway, group2, [d1, d2], 2, supersedes=first2.compute_hash(),
        )
        _sign(ctx2.pathway, d1_kp, d1, second2.compute_hash())
        assert process_quorum_attestation(second2, ctx2.handler) is False

    def test_the_keeper_keeps_a_publishs_signers_unresolved(self):
        """The keeper's half: the entitled signers of a superseding publish are
        the predecessor's `signers` **as written**, not those run through the
        mode again.
        """
        ctx = _make_ctx()
        m1, _c1_kp, c1 = _identity_resolved_member(ctx, salt=15101)
        group = _quorum(
            ctx.pathway, [m1], 1,
            signer_resolution=RESOLUTION_IDENTITY_RESOLVED, salt=15121,
        )
        register_identity_resolved_resolver(ctx.handler)

        first = _bind_publish(ctx.pathway, group, [c1], 1)
        second = _publish_entity(
            group, [c1], 1, supersedes=first.compute_hash(),
        )
        entitled = entitled_signers_for(ctx.handler, second)
        assert c1 in entitled, (
            "item 41: the controller key the snapshot names is the entitled "
            "signer. Resolving it again yields nothing, and the keeper then "
            "keeps nothing a reader counts"
        )


# ---------------------------------------------------------------------------
# Item 43 — a quorum's successor is judged inside the walk without walking
# ---------------------------------------------------------------------------


class TestTheWalksVerifierDoesNotWalk:
    """Item 43 (informative; the rule is item 26's), and arch's §2b, which is
    a **py defect**: `attestation.verified_as_party` judged a quorum's own
    successor over `current_signer_set`.
    """

    def test_attestation_verify_of_an_own_event_agrees_with_the_walk(self):
        """⛔ **Two answers for one chain.** Q = [S0], U1 → [S1] signed by S0.
        The walk judges U1 over Q's set and accepts it; `verified_as_party`
        judged it over `current_signer_set(Q)` — which, once U1 counts, is
        **[S1]** — so the same statement was *not* its quorum's.
        """
        ctx = _make_ctx()
        s0_kp, s0 = _signer(16001)
        s1_kp, s1 = _signer(16002)
        _bind_peer(ctx.pathway, s0_kp)
        _bind_peer(ctx.pathway, s1_kp)

        q = _quorum(ctx.pathway, [s0], 1, salt=16001)
        u1 = _update(ctx.pathway, q, [s1], 1)
        _sign(ctx.pathway, s0_kp, s0, u1.compute_hash())

        # The walk's answer.
        assert current_signer_set(q, ctx.handler)[0] == [s1]
        # The generic verifier's answer, which must be the same.
        assert verified_as_party(u1, q, ctx.handler) is True, (
            "item 26: a quorum's own successor is judged over the set its "
            "PREDECESSOR puts in effect, read from fields — never over "
            "`current_signer_set`, which is the set this very event installs"
        )

        # Control: U1 signed by S1, the set it installs. A quorum must not
        # authorise its own replacement.
        ctx2 = _make_ctx()
        _bind_peer(ctx2.pathway, s0_kp)
        _bind_peer(ctx2.pathway, s1_kp)
        q2 = _quorum(ctx2.pathway, [s0], 1, salt=16001)
        u1b = _update(ctx2.pathway, q2, [s1], 1)
        _sign(ctx2.pathway, s1_kp, s1, u1b.compute_hash())
        assert verified_as_party(u1b, q2, ctx2.handler) is False

    def test_the_verifier_needs_no_reentrancy_guard_for_an_own_event(self):
        """Item 43: *"the predicate answers the same inside the walk and
        outside it."*

        ⭐ **The guard firing WAS the defect's signature.** With
        `verified_as_party` reaching `current_signer_set`, §5.3's
        `heads_a_branch` asked for the set its own walk was computing, the
        `_VERIFYING` guard caught the re-entry, and the fallback judged a
        **quorum** — which holds no key — by the single-signature form. So no
        successor was ever admissible and §5.3's live-only filter could not
        fire inside a quorum walk at all. This row asserts the guard is not
        reached, which is a stronger claim than *the answer is right*.
        """
        ctx = _make_ctx()
        s0_kp, s0 = _signer(16011)
        s1_kp, s1 = _signer(16012)
        _bind_peer(ctx.pathway, s0_kp)
        _bind_peer(ctx.pathway, s1_kp)
        q = _quorum(ctx.pathway, [s0], 1, salt=16011)
        u1 = _update(ctx.pathway, q, [s1], 1)
        _sign(ctx.pathway, s0_kp, s0, u1.compute_hash())

        import entity_handlers.attestation as attestation_module

        entered: list[bytes] = []
        original = attestation_module.verify_specific_signer

        def _record(statement, expected_signer, handler_ctx, **kwargs):
            entered.append(bytes(expected_signer))
            return original(statement, expected_signer, handler_ctx, **kwargs)

        attestation_module.verify_specific_signer = _record
        try:
            assert verified_as_party(u1, q, ctx.handler) is True
        finally:
            attestation_module.verify_specific_signer = original

        assert q not in entered, (
            "item 43: the single-signature fallback was reached for a quorum "
            "party, which means the own-event branch re-entered the walk"
        )

    def test_the_5_3_liveness_filter_now_fires_inside_a_quorum_chain(self):
        """⭐ **Arch predicted this, and it is the one row whose VALUE changed
        rather than whose answer did.**

        > *"After the fix, `quorum_chain_of_three_walked_to_its_head` should
        > discriminate at py."* (arch's §2b)

        The DRAFT 12 module records that row as unable to discriminate, and the
        reason it gave was exact: `is_attestation_live(U2)` asks whether a live
        **admissible** successor supersedes it, `default_admissible` is
        `verified_as_party`, and that re-entered the walk and fell back to the
        single-signature form against a keyless quorum. So U3 was never
        admissible, U2 was never *not* live, and §5.3's filter could not fire
        inside a quorum walk **at all**.

        This row asserts the predicate itself, which is the fact that moved:
        on a chain U1 → U2 → U3, U2 **is** superseded and U3 is the head. A row
        asserting only the walk's answer cannot tell *the filter is satisfied*
        from *the filter is inert*.
        """
        from entity_handlers.attestation import is_attestation_live

        ctx = _make_ctx()
        sets = [_signer(16021 + i) for i in range(4)]
        for kp, _ in sets:
            _bind_peer(ctx.pathway, kp)
        q = _quorum(ctx.pathway, [sets[0][1]], 1, salt=16021)

        updates: list[Entity] = []
        previous: bytes | None = None
        for i in range(1, 4):
            u = _update(ctx.pathway, q, [sets[i][1]], 1, supersedes=previous)
            _sign(ctx.pathway, sets[i - 1][0], sets[i - 1][1], u.compute_hash())
            updates.append(u)
            previous = u.compute_hash()

        u1, u2, u3 = updates
        assert is_attestation_live(u3, ctx.handler) is True, "the head is live"
        assert is_attestation_live(u2, ctx.handler) is False, (
            "item 43: U3 is an admissible successor of U2, so §5.3's filter "
            "fires — which it could not while `admissible` re-entered the walk"
        )
        assert is_attestation_live(u1, ctx.handler) is False
        # And item 32's branch pass-through still gives the chain's head.
        assert current_signer_set(q, ctx.handler)[0] == [sets[3][1]]


# ---------------------------------------------------------------------------
# Core C DRAFT 10 item 3c — a core retention ends at its event
# ---------------------------------------------------------------------------


#: A fixed mint time for the capability fixtures below. ⚠ **Not
#: `time.time()`**: see `_plain_caller`.
_FIXED_CREATED_AT = 1_762_000_000_000


def _delegated_caller(
    pathway: EmitPathway, kp: Keypair,
) -> tuple[Entity, Entity, bytes]:
    """A two-link chain: root L (the peer → alice) and the token the caller
    presents, whose `parent` is L.

    Returns ``(presented, link_L, L_hash)``. **L is the link nothing else
    holds**, which is what makes it the probe for item 3c: it is in the
    content store and bound at no path, so it is *held* only while some
    retention says so.
    """
    identity = create_identity_entity(kp)
    pathway.content_store.put(identity)
    wide = [{
        "handlers": {"include": ["*"]},
        "operations": {"include": ["*"]},
        "resources": {"include": ["/*/*"]},
    }]
    now = _FIXED_CREATED_AT
    link = Entity(type="system/capability/token", data={
        "grants": wide,
        "granter": identity.compute_hash(),
        "grantee": identity.compute_hash(),
        "created_at": now,
    })
    pathway.content_store.put(link)
    presented = Entity(type="system/capability/token", data={
        "grants": wide,
        "granter": identity.compute_hash(),
        "grantee": identity.compute_hash(),
        "created_at": now,
        "parent": link.compute_hash(),
    })
    pathway.content_store.put(presented)
    return presented, link, link.compute_hash()


def _plain_caller(pathway: EmitPathway, kp: Keypair) -> Entity:
    """A one-link chain — a presented token with no `parent`, so the chain it
    keeps does **not** contain L.

    ⛔ **`created_at` is an explicit, DIFFERENT constant from `L`'s, and that
    is a fixture defect paid for once.** Both helpers stamped
    `int(time.time() * 1000) - 1_000`, and this token differs from `L` in no
    other field — so whenever the two calls landed in the same millisecond the
    hashes **coincided**, the *plain* chain WAS `[L]`, and L stayed held. The
    row then reported *"a replacement did not release"* — a real-looking
    defect, from a fixture. It passed alone and failed in the full suite,
    which is the signature of this class.
    """
    identity = create_identity_entity(kp)
    pathway.content_store.put(identity)
    token = Entity(type="system/capability/token", data={
        "grants": [{
            "handlers": {"include": ["*"]},
            "operations": {"include": ["*"]},
            "resources": {"include": ["/*/*"]},
        }],
        "granter": identity.compute_hash(),
        "grantee": identity.compute_hash(),
        "created_at": _FIXED_CREATED_AT - 500,
    })
    pathway.content_store.put(token)
    return token


def _core_ctx(ctx: Ctx, presented: Entity, *, pattern: str, targets):
    return HandlerContext(
        emit_pathway=ctx.pathway,
        local_peer_id=ctx.keypair.peer_id,
        remote_peer_id=ctx.keypair.peer_id,
        caller_capability=presented.to_dict(),
        handler_grant={"grants": []},
        keypair=ctx.keypair,
        resource_targets=targets,
        handler_pattern=pattern,
        caller_capability_hash=presented.compute_hash(),
    )


class TestACoreRetentionEndsAtItsEvent:
    """Core C DRAFT 10 item 3c `[MUST]`, from the conformance anchor's F199:
    *"item 3c counted the authority `register` and `configure` store (§6.5) as
    held, and nothing said when it stopped, so every re-registration grew what
    the peer holds and the signatures `keep` accepts over it."*

    ⚠ **`is_held` is the probe, and it is the same predicate `keep` reads** —
    `keep_signature` takes `is_held=pathway.is_held`, so `200` / `404
    target_not_held` is this function's answer wearing a status code.
    """

    def test_signature_keep_core_retention_ends_at_unregister_or_replacement(
        self,
    ):
        """go's §6 row, for `register`: held after `register`, not held after
        `unregister`, not held after a re-`register` whose chain omits L, held
        again after one whose chain contains it.
        """
        from entity_handlers.handlers import handlers_handler

        ctx = _make_ctx()
        presented, _link, link_hash = _delegated_caller(
            ctx.pathway, ctx.keypair,
        )
        manifest = {
            "pattern": "app/c3c",
            "name": "app-c3c",
            "operations": {"do": {
                "input_type": "primitive/any",
                "output_type": "primitive/any",
            }},
        }

        def _register(cap: Entity):
            return asyncio.run(handlers_handler(
                "system/handler", "register",
                {"data": {"manifest": manifest}},
                _core_ctx(
                    ctx, cap, pattern="system/handler",
                    targets=["system/handler/app/c3c"],
                ),
            ))

        assert _register(presented)["status"] == 200
        assert ctx.pathway.is_held(link_hash) is True, (
            "item 20: `register` at a caller's request retains the presented "
            "token's chain, or S-15 rule 3's `minted_under` is unresolvable "
            "after the request"
        )

        result = asyncio.run(handlers_handler(
            "system/handler", "unregister", {"data": {}},
            _core_ctx(
                ctx, presented, pattern="system/handler",
                targets=["system/handler/app/c3c"],
            ),
        ))
        assert result["status"] == 200, _body(result)
        assert ctx.pathway.is_held(link_hash) is False, (
            "item 3c: the retention ends when the authority it serves is no "
            "longer bound — `unregister` unbinds the grant"
        )

        # Replacement that does NOT rely on L.
        plain = _plain_caller(ctx.pathway, ctx.keypair)
        assert _register(plain)["status"] == 200
        assert ctx.pathway.is_held(link_hash) is False, (
            "item 3c: *a write that replaces it* — a re-`register` at the "
            "same pattern whose chain does not contain L releases L"
        )

        # Replacement that does rely on L: *a link the new chain also holds
        # stays held.*
        assert _register(presented)["status"] == 200
        assert ctx.pathway.is_held(link_hash) is True

        # And a plain removal of the grant binding — not this handler's
        # operation at all, which is why the end is a read-time condition.
        grant_uri = ctx.pathway.entity_tree.normalize_uri(
            "system/capability/grants/app/c3c",
        )
        assert ctx.pathway.entity_tree.get(grant_uri) is not None
        ctx.pathway.entity_tree.remove(grant_uri)
        assert ctx.pathway.is_held(link_hash) is False, (
            "item 3c: *a plain removal of the binding* ends it too, and this "
            "one reaches no hook of `system/handler`"
        )

    def test_signature_keep_core_retention_ends_at_removal_or_replacement(self):
        """go's §6 row, for `configure` at one policy key.

        ⛔ **This half had NO END AT ALL here**, and it was written down as an
        accepted state: `test_every_retention_names_the_event_that_ends_it`
        declared `capability-policy` under *"nothing in this tree removes a
        policy entry, so there is no end event to attach a release to."* That
        is true of the **operation** and false of the **condition**, which is
        exactly what item 3c rules.
        """
        from entity_handlers.capability import capability_handler

        ctx = _make_ctx()
        presented, _link, link_hash = _delegated_caller(
            ctx.pathway, ctx.keypair,
        )
        peer_pattern = "default"

        def _configure(cap: Entity):
            return asyncio.run(capability_handler(
                "system/capability", "configure",
                {"data": {
                    "peer_pattern": peer_pattern,
                    "grants": [{
                        "handlers": {"include": ["system/tree"]},
                        "operations": {"include": ["get"]},
                        "resources": {"include": ["app/foo/*"]},
                    }],
                }},
                _core_ctx(
                    ctx, cap, pattern="system/capability", targets=None,
                ),
            ))

        assert _configure(presented)["status"] == 200
        assert ctx.pathway.is_held(link_hash) is True

        # The ending operation: the entry's removal by a plain `tree:put`.
        entry_uri = ctx.pathway.entity_tree.normalize_uri(
            f"system/capability/policy/{peer_pattern}",
        )
        assert ctx.pathway.entity_tree.get(entry_uri) is not None
        ctx.pathway.entity_tree.remove(entry_uri)
        assert ctx.pathway.is_held(link_hash) is False, (
            "item 3c: the entry's removal (CAP-3) ends the retention"
        )

        # A re-`configure` without L releases it; with L it stays.
        plain = _plain_caller(ctx.pathway, ctx.keypair)
        assert _configure(presented)["status"] == 200
        assert ctx.pathway.is_held(link_hash) is True
        assert _configure(plain)["status"] == 200
        assert ctx.pathway.is_held(link_hash) is False, (
            "item 3c: a `configure` at the same key is a replacement, and a "
            "link the new chain does not hold is released"
        )


# ---------------------------------------------------------------------------
# Item 41, the anchor — IDENTITY §9.4 needs no resolution mode
# ---------------------------------------------------------------------------


def test_the_9_4_recovery_anchor_reads_the_snapshot_as_written():
    """Item 41: *"IDENTITY §9.4 checks a recovery K-of-N over the cached
    publish's `signers` as written: **the anchor needs no resolution mode,
    because it holds keys.**"*

    ⭐ **Already right here, and the row is what makes *already right* a
    claim.** `_verify_recovery_against_cached_publish` reads the cached
    publish's `signers` and hands them to `verify_k_of_n_signatures` with **no
    resolver** — so an identity-resolved contact's anchor verifies at a reader
    holding the publish and not the chain. This seat never shipped rust's
    `identity-resolved` fail-closed interim, so item 41 removes nothing here.

    ⚠ **Arch's *why* is the part to carry, not the code**: a publish exists for
    a reader that holds the publish and not the chain, and resolving a member
    needs that member's controller state — which such a reader does not have.
    *An anchor that has to be resolved is not an anchor.*
    """
    from entity_handlers.identity import (
        KIND_ROTATION_RECOVERY,
        _verify_recovery_against_cached_publish,
        contacts_quorum_publish_path,
    )

    ctx = _make_ctx()
    m1, c1_kp, c1 = _identity_resolved_member(ctx, salt=17001)
    group = _quorum(
        ctx.pathway, [m1], 1,
        signer_resolution=RESOLUTION_IDENTITY_RESOLVED, salt=17011,
    )
    register_identity_resolved_resolver(ctx.handler)

    handle_kp, handle = _signer(17021)
    _bind_peer(ctx.pathway, handle_kp)

    # The snapshot names the resolved controller KEY, and is cached by handle.
    publish = make_attestation(
        attesting=group, attested=group,
        properties={
            "kind": KIND_QUORUM_PUBLISH,
            "signers": [c1],
            "threshold": 1,
            "published_handle": handle,
        },
    )
    ctx.pathway.content_store.put(publish)
    _bootstrap(
        ctx.pathway, contacts_quorum_publish_path(handle), publish,
    )

    recovery = make_attestation(
        attesting=group, attested=group,
        properties={
            "kind": KIND_ROTATION_RECOVERY,
            "old_handle": handle,
        },
    )
    _sign(ctx.pathway, c1_kp, c1, recovery.compute_hash())
    assert _verify_recovery_against_cached_publish(recovery, ctx.handler) is True, (
        "item 41: the cached publish's `signers` are keys, verified as "
        "written — resolving them again empties the slot and the anchor "
        "fails closed for a genuine recovery"
    )

    # Control: unsigned — the anchor must not admit on cache presence alone.
    unsigned = make_attestation(
        attesting=group, attested=group,
        properties={
            "kind": KIND_ROTATION_RECOVERY,
            "old_handle": handle,
            "nonce": 1,
        },
    )
    assert _verify_recovery_against_cached_publish(unsigned, ctx.handler) is False


def test_a_first_publish_stops_verifying_once_the_quorum_updates():
    """⚠ **go's §5, open at arch, reproduced at this seat — and it is a
    property of the rule, not of either implementation.**

    > *"A first publish judged by `current_signer_set` at the reader's `as_of`
    > stops verifying once the quorum updates. … A contact that walks a publish
    > chain from its first link fails at that link."* (go `-11-03-c` §5)

    Measured here after building item 41 as written: P is signed by F, the
    signers of its day, and verifies. After U → [N], the same P does not. The
    DRAFT 12 reading — the quorum **entity's** set — had the mirror failure: a
    correctly signed first publish *after* an update was refused. Neither
    reading judges a first publish at its own time.

    ⭐ **This row is deliberately a CHARACTERIZATION, not an assertion that the
    answer is right.** It is built as ruled, and if arch amends which `as_of`
    judges a first publish, this is the row that moves. Recording it as the
    behaviour we ship is what makes the amendment cheap.
    """
    ctx = _make_ctx()
    f_kp, f = _signer(18001)
    n_kp, n = _signer(18002)
    _bind_peer(ctx.pathway, f_kp)
    _bind_peer(ctx.pathway, n_kp)

    q = _quorum(ctx.pathway, [f], 1, salt=18001)
    publish = _bind_publish(ctx.pathway, q, [f], 1)
    _sign(ctx.pathway, f_kp, f, publish.compute_hash())
    assert process_quorum_attestation(publish, ctx.handler) is True, (
        "a first publish signed by the signers of its day verifies"
    )

    u = _update(ctx.pathway, q, [n], 1)
    _sign(ctx.pathway, f_kp, f, u.compute_hash())
    assert current_signer_set(q, ctx.handler)[0] == [n]

    assert process_quorum_attestation(publish, ctx.handler) is False, (
        "item 41 as ruled: the same publish, unchanged and correctly signed, "
        "no longer verifies — this is go's §5 and it is open at arch"
    )


# ---------------------------------------------------------------------------
# What go's new C 3c row found: a resource target has three valid spellings
# ---------------------------------------------------------------------------


class TestRegisterAcceptsEverySpellingOfItsTarget:
    """⛔ **`register` and `unregister` accepted ONE of §3.6's three spellings
    of their resource target, and answered `400 malformed_resource` to the
    other two.**

    Found by go's C DRAFT 10 gate row, which addresses `register` with
    `/{peer_id}/system/handler/test/c10/{ns}` — the fully-qualified form its
    harness builds for every delegated call. *"That is not a handler pattern"*
    about a target that is one.

    ⚠ **Nothing in this tree could see it**, because every local row spells the
    target peer-relative, which is the spelling the inline `startswith`
    happened to accept. *A prefix test on a path with three valid spellings is
    a one-in-three check* — and the one it covers is whichever one the fixtures
    use.
    """

    @staticmethod
    def _register(ctx: Ctx, target: str) -> dict[str, Any]:
        from entity_handlers.handlers import handlers_handler

        return asyncio.run(handlers_handler(
            "system/handler", "register",
            {"data": {"manifest": {
                "pattern": "app/spelling",
                "name": "app-spelling",
                "operations": {"do": {
                    "input_type": "primitive/any",
                    "output_type": "primitive/any",
                }},
            }}},
            HandlerContext(
                emit_pathway=ctx.pathway,
                local_peer_id=ctx.keypair.peer_id,
                remote_peer_id=ctx.keypair.peer_id,
                caller_capability={},
                origin=DispatchOrigin.PEER,  # the peer's own act (core -C Am. 1)
                handler_grant={"grants": []},
                keypair=ctx.keypair,
                resource_targets=[target],
                handler_pattern="system/handler",
            ),
        ))

    def test_every_spelling_of_the_register_target_is_accepted(self):
        for spelling in (
            "system/handler/app/spelling",
            "/{peer}/system/handler/app/spelling",
            "entity://{peer}/system/handler/app/spelling",
        ):
            ctx = _make_ctx()
            target = spelling.format(peer=ctx.keypair.peer_id)
            result = self._register(ctx, target)
            assert result["status"] == 200, (
                f"{target!r} names the same path as the other two spellings; "
                f"answered {_body(result)}"
            )
            assert _body(result)["pattern"] == "app/spelling"

    def test_a_target_outside_system_handler_is_still_refused(self):
        """The control. A normalizing test must not become a vacuous one: a
        target that is not under `system/handler/` — in any spelling — is
        `400 malformed_resource`, and so is another peer's.
        """
        ctx = _make_ctx()
        for target in (
            "app/not-a-handler",
            f"/{ctx.keypair.peer_id}/app/not-a-handler",
            "/some-other-peer/system/handler/app/spelling",
        ):
            result = self._register(ctx, target)
            assert result["status"] == 400, (f"{target!r}: {_body(result)}")
            assert _body(result)["code"] == "malformed_resource"


# ---------------------------------------------------------------------------
# The event binding is DERIVED, so the caller's authority over it is checked
# ---------------------------------------------------------------------------


class TestTheEventBindingIsDerivedNotNamed:
    """⛔ **`quorum:publish` refused every wire call, and the target it was
    refusing is the only one a caller can construct.**

    §6's *Path-as-resource* says *"the operation's resource targets the tree
    binding location"*, and for `:publish` that is
    `system/quorum/{hex(q)}/event/{hex(att)}` (§7) — **a path containing the
    hash of the attestation the handler is about to author.** A caller can only
    name it by reproducing `make_attestation` byte for byte. go's validator and
    rust's own SDK both send the **quorum's** path, which is what `params`
    already carries a `quorum_id` for.

    ⭐ **rust reached the same answer independently and had a worse bug**: rust
    bound the event *at* `resource.targets[0]`, so the event **replaced the
    quorum entity**, `is_quorum_id` turned false, and nothing verified as Q
    again. Found by the same two DRAFT 13 rows — the first to publish through
    the operation rather than through `attestation:create`.

    ⚠ **Dropping the comparison alone would be a fail-open**, which is why
    both halves are pinned here: the write lands where dispatch never looked.
    """

    @staticmethod
    def _publish_with_target(
        ctx: Ctx, quorum_id: bytes, signers: list[bytes], threshold: int,
        *, target: str, caller: dict[str, Any] | None,
        origin: DispatchOrigin = DispatchOrigin.REQUEST,
    ) -> dict[str, Any]:
        handler = HandlerContext(
            local_peer_id=ctx.keypair.peer_id,
            remote_peer_id=ctx.keypair.peer_id,
            handler_grant=_OPEN,
            caller_capability=caller if caller is not None else {},
            origin=origin,
            emit_pathway=ctx.pathway,
            handler_pattern="system/quorum",
            keypair=ctx.keypair,
            resource_targets=[target],
        )
        return asyncio.run(quorum_handler(
            "system/quorum", "publish",
            {"data": {
                "quorum_id": quorum_id,
                "signers": signers,
                "threshold": threshold,
            }},
            handler,
        ))

    def _world(self, salt: int) -> tuple[Ctx, bytes, list[bytes]]:
        ctx = _make_ctx()
        a_kp, a = _signer(salt)
        _bind_peer(ctx.pathway, a_kp)
        return ctx, _quorum(ctx.pathway, [a], 1, salt=salt), [a]

    def test_the_quorums_own_path_is_an_accepted_target(self):
        """go's and rust's SDK's spelling. The target is required and its
        value is **not** compared against the derived event path."""
        ctx, q, signers = self._world(19001)
        result = self._publish_with_target(
            ctx, q, signers, 1,
            target=quorum_entity_path(q), caller=_OPEN,
        )
        assert result["status"] == 200, _body(result)

    def test_a_caller_without_authority_over_the_event_path_is_refused(self):
        """**The half that keeps it from being a fail-open.** The dispatcher
        authorized the quorum's path; the write lands one segment below it, and
        §6.8 row 1 is what covers a path the handler derives.
        """
        ctx, q, signers = self._world(19011)
        narrow = {"grants": [{
            "handlers": {"include": ["*"]},
            "operations": {"include": ["*"]},
            # Exactly the quorum's own path, and nothing under it.
            "resources": {"include": [quorum_entity_path(q)]},
        }]}
        result = self._publish_with_target(
            ctx, q, signers, 1,
            target=quorum_entity_path(q), caller=narrow,
        )
        assert result["status"] == 403, _body(result)
        assert _body(result)["code"] == "capability_denied"

    def test_a_missing_target_is_still_path_required(self):
        """§6 keeps the resource **requirement** even though its value is not
        compared: *"calling `:publish` without a resource MUST return `400
        path_required`."* A relaxation of the comparison is not a relaxation
        of the requirement.
        """
        ctx, q, signers = self._world(19021)
        handler = HandlerContext(
            local_peer_id=ctx.keypair.peer_id,
            remote_peer_id=ctx.keypair.peer_id,
            handler_grant=_OPEN,
            caller_capability=_OPEN,
            emit_pathway=ctx.pathway,
            handler_pattern="system/quorum",
            keypair=ctx.keypair,
        )
        result = asyncio.run(quorum_handler(
            "system/quorum", "publish",
            {"data": {"quorum_id": q, "signers": signers, "threshold": 1}},
            handler,
        ))
        assert result["status"] == 400, _body(result)
        assert _body(result)["code"] == "path_required"

    def test_the_peers_own_act_needs_no_caller_authority(self):
        """rust's `peer_root`, and S-15's *"not at a caller's request"*.
        An in-process call presents no capability, so there is no caller whose
        authority could be the bound — and refusing would `403` with nobody to
        deny. ⛔ Without this, every in-process `update` and `publish` refuses,
        which is how rust's first build read.
        """
        ctx, q, signers = self._world(19031)
        result = self._publish_with_target(
            ctx, q, signers, 1,
            target=quorum_entity_path(q), caller=None,
            origin=DispatchOrigin.PEER,
        )
        assert result["status"] == 200, _body(result)

    def test_no_capability_that_is_not_the_peers_own_act_is_refused(self):
        """Core -C Amendment 1: *"That origin is a property the dispatch
        carries, never one inferred from a capability being absent."* The
        same publish with no capability, on a dispatch NOT marked the peer's
        own, serves no principal and has no authority: ``403``, and nothing
        is bound. ⛔ This published until 2026-11-23."""
        ctx, q, signers = self._world(19032)
        before = set(ctx.pathway.entity_tree.list_prefix(""))
        result = self._publish_with_target(
            ctx, q, signers, 1,
            target=quorum_entity_path(q), caller=None,
        )
        assert result["status"] == 403, _body(result)
        assert _body(result)["code"] == "capability_denied"
        assert set(ctx.pathway.entity_tree.list_prefix("")) == before
