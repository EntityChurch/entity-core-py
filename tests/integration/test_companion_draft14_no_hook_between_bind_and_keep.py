"""Item 48 — no hook the bindings trigger reads between bind and keep.

Companion DRAFT 14 item 48 `[MUST]`: *"A merge that applies every binding and
then selects and keeps, within one invocation, satisfies item 22 only if
nothing reads this peer's tree between the first of those bindings and the
keep. That means no suspension point, and **no hook the bindings trigger that
reads a bound statement**: IDENTITY §6.3's `process_attestation`, a
subscription's delivery, or an emit a reader can see. A hook that runs on a
binding is a reader. Run before the keep, `process_attestation` judges a synced
statement unsigned and, on the cross-peer path, unbinds it (§6.3 phase 1)."*

arch asked this seat to **check this before anything else** in the round
(`ROUTING-2026-11-03-g` §5b), and go asked for the same (`P-G-03g-1`).

.. rubric:: What the check found, traced rather than reasoned about

`_handle_merge`'s bind loop calls `EmitPathway.emit_hash`, which calls
`_dispatch`. `_dispatch` has two phases:

- **Phase 1 — internal hooks, SYNCHRONOUS.** These genuinely run between a
  bind and the keep, so they are item 48's exposure. Seven are registered with
  **no pattern**, which matches every URI.
- **Phase 2 — subscriptions, `loop.create_task(...)`.** A task is *scheduled*
  and does not run until the current coroutine yields, and
  `test_the_merge_keeper_runs_with_no_suspension_point_before_it` (DRAFT 13)
  holds that there is no `await` between the bind loop and the keeper. So a
  subscription's delivery **cannot** run before the keep.

**`process_attestation` is not reachable from a bind at this seat.** It is
dispatched only as an explicit `system/identity` operation
(`identity.py`'s operation router); no internal hook and no subscription calls
it. So item 48's named attack is not open here — unlike §9.4 and item 46's
seeding, where the equivalent check found a live hole.

.. rubric:: Why this is a gate and not a note in a handoff

⚠ **The property holds by the REGISTRATION SET, not by construction.** Any
extension may call `_add_internal_hook` with no pattern, and the hook then runs
inside every merge binding. A hook that read a statement's signatures would
re-open item 48 silently — the failure mode is a synced statement judged
unsigned and unbound, which is a **silence**, not a refusal. So the hooks are
ledgered below with a reason each, and a new one fails this gate until someone
writes down why it is not a reader.

That is this repo's standing rule applied one level up: *an entry that could
become a check should become one.* The check is the ledger.
"""

from __future__ import annotations

import asyncio

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.peer.builder import PeerBuilder
from entity_core.protocol.auth import (
    create_identity_entity,
    create_signature_entity,
)
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_handlers.attestation import make_attestation
from entity_handlers.identity import identity_handler
from entity_handlers.quorum import (
    KIND_QUORUM_UPDATE,
    QUORUM_TYPE,
    current_signer_set,
    quorum_entity_path,
    quorum_event_path,
)
from entity_handlers.tree import tree_handler

#: ``hook name -> why it is not a reader of a bound statement``.
#:
#: Every entry is a **phase-1 (synchronous) hook**, so every entry genuinely
#: runs between a merge's first binding and its keeper. The reason each is
#: admissible is that it is keyed to its own entity type or path and consults
#: no signature state — so it cannot judge a synced statement unsigned, which
#: is the harm item 48 names.
#:
#: ⚠ **An entry is not a permission to read.** It is a record that someone
#: opened the hook and checked. A hook that later starts reading signature
#: state must leave this ledger, not keep its entry.
NOT_READERS_OF_A_BOUND_STATEMENT = {
    "identity/peer-config-link-cascade":
        "repair set §7.6 item 4: on a revocation marker it re-reads "
        "`peer_config` and asks `policy_entry_is_live`, which reads markers, "
        "content and the clock and never a signature; so a keeper that has "
        "not run yet cannot make it see a live link as dead.",
    "query/index-manager":
        "indexes by entity type and field value; it never asks whether a "
        "statement verifies, and an index is rebuilt from the post-commit "
        "tree anyway (I1/I2).",
    "history/transition-recorder":
        "appends a transition record keyed to the URI that changed.",
    "history/config-watcher":
        "pattern-scoped to `system/history/config/*`.",
    "tree/root-tracker/root-updater":
        "recomputes a tracked subtree's root hash.",
    "tree/root-tracker/config-watcher":
        "pattern-scoped to the tracking-config prefix.",
    "revision/auto-version/tree-write":
        "snapshots a tracked path on write.",
    "revision/auto-version/config-watcher":
        "pattern-scoped to the tracking-config prefix.",
    "revision/auto-version/revision-config-watcher":
        "acts only on `system/revision/{H}/config` writes, and reads the "
        "revision config there; it reads no signature and no attestation.",
    "clock/advancement":
        "advances the logical clock; it reads no entity content.",
    "subscription/index-updater":
        "pattern-scoped to `system/subscription/*`.",
    "role/exclusion-sweep":
        "type-scoped to a role-exclusion entity, and it skips a write the "
        "role handler itself made. ⚠ **The closest call in this ledger**: it "
        "reacts to a TREE-SYNCED entity by deleting role-derived caps, so it "
        "is a hook that acts on arrival. It stays because a role exclusion is "
        "not a statement `keep_arriving_signatures` keeps for — the keeper "
        "selects `system/attestation` entities only — so there is no window "
        "in which this hook sees an exclusion whose signatures are pending.",
    "role/definition-cascade":
        "type-scoped to a role-definition entity, same reasoning.",
    "quorum/cache-invalidation":
        "⭐ **The entry worth reading, because this hook DOES fire on a merged "
        "`quorum-update` and is admissible anyway.** It invalidates the "
        "per-quorum signer-set cache and does nothing else: under item 30 the "
        "cache is a contract on answers, so the hook *"
        "\"no longer validates anything and no longer asks where a write came "
        "from — it invalidates, and the walk decides what counts.\"* ⛔ This "
        "hook is the one that USED to validate, and *\"failed validation MUST "
        "NOT invalidate\"* is precisely the reader item 48 forbids: run on the "
        "bind, before the keep, it would have judged the synced update "
        "unsigned. Item 30 removed that judgement a round before item 48 named "
        "the hazard, so this seat is clear here by an earlier ruling rather "
        "than by having thought of it.",
    "compute/reactive":
        "re-evaluates a reactive subgraph whose dependency index matches the "
        "changed URI; it reads the URI and the subgraph's own status, never a "
        "statement's signatures. ⚠ **The widest-reaching entry**: it is the "
        "one hook whose behaviour is caller-extensible, since an installed "
        "subgraph decides what it recomputes. It cannot unbind a statement or "
        "judge one, so it is not the reader item 48 names — but a future "
        "reactive op that read signature state would re-open the item from "
        "here, and this sentence is where the next person looks.",
}


def _peer():
    return (
        PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
    )


class TestNoHookBetweenBindAndKeep:
    """Item 48, checked first in the round as arch and go both asked."""

    def test_every_synchronous_hook_is_ledgered_as_a_non_reader(self):
        """The ledger, and it is the whole of this check's durability.

        ⛔ **Phase-1 hooks run INSIDE `_apply_binding`**, so an unledgered one
        is an unexamined reader sitting between a merge's bindings and its
        keeper. Seven of the eleven are registered with `pattern=None`, which
        matches every URI a merge binds.
        """
        peer = _peer()
        registered = {
            entry.name for entry in peer.emit_pathway._internal_hooks
        }
        assert registered, "no hooks found — the attribute moved"
        unledgered = sorted(registered - set(NOT_READERS_OF_A_BOUND_STATEMENT))
        assert not unledgered, (
            "a synchronous emit hook runs between a merge's first binding and "
            "its keeper (companion item 48). Open it, confirm it reads no "
            "signature state, and add it to "
            f"NOT_READERS_OF_A_BOUND_STATEMENT with the reason: {unledgered}"
        )

    def test_the_ledger_does_not_overstate_reality(self):
        """Monotone in both directions, like the code-slot censuses: an entry
        for a hook nobody registers is permanent cover for the next one that
        takes its name."""
        peer = _peer()
        registered = {
            entry.name for entry in peer.emit_pathway._internal_hooks
        }
        stale = sorted(set(NOT_READERS_OF_A_BOUND_STATEMENT) - registered)
        assert not stale, (
            f"ledgered hooks nobody registers — delete the entries: {stale}"
        )

    def test_process_attestation_is_not_reachable_from_a_bind(self):
        """Item 48's named attack: *"Run before the keep,
        `process_attestation` judges a synced statement unsigned and, on the
        cross-peer path, unbinds it."*

        It is reachable only as an explicit operation here. The check is on
        the **call graph**, not on a run: a row that merges and observes
        nothing proves only that this fixture did not trigger it.
        """
        import ast
        import inspect
        import textwrap

        from entity_handlers import identity as identity_module

        callers: list[str] = []
        source = textwrap.dedent(inspect.getsource(identity_module))
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            body = ast.unparse(node)
            if "handle_process_attestation(" not in body:
                continue
            callers.append(node.name)

        # `identity_handler` is the operation router — the sanctioned caller.
        # `handle_process_attestation` names itself in its own `def`.
        assert set(callers) <= {
            "identity_handler", "handle_process_attestation",
        }, (
            "`process_attestation` gained a caller other than the operation "
            "router. If that caller is an emit hook or a subscription "
            "listener, item 48 is re-opened and a synced statement is unbound "
            f"before its signatures are kept: {sorted(callers)}"
        )

        # And no hook class in the handlers package calls it.
        for name in ("on_change_sync", "on_change"):
            assert "handle_process_attestation" not in _bodies_of(name), (
                f"an emit {name} listener calls process_attestation"
            )


def _bodies_of(method_name: str) -> str:
    """Every `def <method_name>` body across the handlers package, as text."""
    import ast
    import pathlib

    root = (
        pathlib.Path(__file__).resolve().parents[2]
        / "packages" / "entity-handlers" / "src" / "entity_handlers"
    )
    out: list[str] = []
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if (
                isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and node.name == method_name
            ):
                out.append(ast.unparse(node))
    return "\n".join(out)


class TestTheKeepersOrderInsideOneMerge:
    """arch §4: *"A merge of a correctly signed `quorum-update` into an
    IDENTITY sync surface → `process_attestation` sees it verified, and it
    stays bound. The mutation runs the hook before the keep."*"""

    def test_a_synced_signed_update_is_verified_and_stays_bound(self):
        peer = _peer()
        pathway = peer.emit_pathway
        kp = peer.keypair

        signer_kp = Keypair.from_seed((14211).to_bytes(32, "little"))
        signer_identity = create_identity_entity(signer_kp)
        signer_hash = signer_identity.compute_hash()
        pathway.emit(
            f"system/peer/identity/{signer_kp.peer_id}",
            signer_identity, EmitContext.bootstrap(),
        )

        quorum = Entity(type=QUORUM_TYPE, data={
            "signers": [signer_hash], "threshold": 1, "name": "q14211",
        })
        q = quorum.compute_hash()
        update = make_attestation(
            attesting=q, attested=q,
            properties={
                "kind": KIND_QUORUM_UPDATE,
                "new_signers": [signer_hash],
                "new_threshold": 1,
            },
        )
        signature = create_signature_entity(
            signer_kp, update.compute_hash(), signer_hash,
        )

        # The quorum and its update arrive together, in ONE merge, with the
        # signature CARRIED and bound nowhere. Item 42's split: `included` is
        # what the write carries, the snapshot's bindings are what it binds.
        for entity in (quorum, update, signature, signer_identity):
            pathway.content_store.put(entity)
        snapshot = Entity(type="system/tree/snapshot", data={"bindings": {
            quorum_entity_path(q): q,
            quorum_event_path(q, update.compute_hash()): update.compute_hash(),
        }})
        pathway.content_store.put(snapshot)

        wide = {"grants": [{
            "handlers": {"include": ["*"]},
            "operations": {"include": ["*"]},
            "resources": {"include": ["*"]},
        }]}
        tree_ctx = HandlerContext(
            local_peer_id=kp.peer_id, remote_peer_id=kp.peer_id,
            handler_grant=wide, caller_capability=wide,
            emit_pathway=pathway, handler_pattern="system/tree", keypair=kp,
        )
        merged = asyncio.run(tree_handler(
            "system/tree", "merge",
            {"data": {"source_envelope": {
                "root": snapshot.to_dict(include_hash=True),
                "included": {
                    e.compute_hash().hex(): e.to_dict(include_hash=True)
                    for e in (
                        quorum, update, signature, signer_identity,
                    )
                },
            }}},
            tree_ctx,
        ))
        assert merged["status"] == 200, merged

        event_uri = pathway.entity_tree.normalize_uri(
            quorum_event_path(q, update.compute_hash()),
        )
        assert pathway.entity_tree.get(event_uri) is not None, (
            "the synced update is bound"
        )

        # `process_attestation` now sees it VERIFIED — which it can only do
        # because the merge's keeper kept the carried signature at the
        # signer's invariant pointer (items 22, 34, 42).
        ident_ctx = HandlerContext(
            local_peer_id=kp.peer_id, remote_peer_id=kp.peer_id,
            handler_grant=wide, caller_capability=wide,
            emit_pathway=pathway, handler_pattern="system/identity", keypair=kp,
        )
        ident_ctx.resource_targets = [
            quorum_event_path(q, update.compute_hash()),
        ]
        processed = asyncio.run(identity_handler(
            "system/identity", "process_attestation",
            {"data": {"attestation": update.to_dict()}},
            ident_ctx,
        ))
        assert processed["status"] == 200, processed
        assert pathway.entity_tree.get(event_uri) is not None, (
            "it STAYS bound — a `process_attestation` that judged it unsigned "
            "would fail-closed unbind it (§6.3 phase 1), which is item 48's "
            "harm and is a silence rather than a refusal"
        )
        assert current_signer_set(q, ident_ctx)[0] == [signer_hash]
