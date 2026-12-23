"""Revision 15's rulings, the ones with a behaviour at this seat.

arch `ROUTING-2026-10-13-a-entity-core-go-revision-15-is-the-last-one-eight-
rulings-in-one-batch-and-everything-else-goes-to-proposal-b` §1, folded into
`ENTITY-CORE-PROTOCOL` **0.8.3.26**. **The authority rules no longer move**:
the proposal's scope closed at this revision, and anything found from here is
an amendment against the landed text.

Eight rulings; this file holds the five that changed code or needed pinning
here. The other three:

* **ruling 1 (F98)** — a dead policy entry still matches — is structural
  enough to have its own file, `test_f98_a_dead_policy_entry_still_matches`;
* **ruling 7 (`⊆`)** was editorial at this seat (the matcher always admitted
  equality; only `grant_subset`'s docstring said *proper*), and
  :func:`test_delegating_the_same_scope_is_admitted` pins the behaviour so
  the wording cannot drift back into the code;
* **ruling 8 (carried admission)** is INBOX/RELAY's and is not built at any
  seat yet — go owes the whole of it too.

.. rubric:: What each row would catch

Every row here was red before the change, except where it says otherwise:

* **ruling 5** (:func:`test_register_under_a_capability_expiring_now_is_refused`,
  :func:`test_configure_under_a_capability_expiring_now_is_refused`) — the
  mint wrote a grant on an empty interval, so the handler registered `200`
  and then every operation on it answered `403` with nothing saying why.
* **ruling 4** (:func:`test_unregister_at_a_path_holding_no_handler_is_404`)
  — an **arbitrary unbind**: everything after `system/handler/` was taken as
  the pattern, so a resource naming a revocation marker's path unbound the
  marker and restored a revoked capability.
* **ruling 2 / F99** (:func:`test_a_failed_parent_is_permission_denied`) — the
  code was the parent's own (`capability_revoked` / `capability_expired`),
  which tells a caller to re-authenticate when nothing it can present would
  help.
* **ruling 6** (:func:`test_a_stored_grants_parent_is_not_a_chain_link`) — a
  pin, not a change. Nothing here walked linkage across `parent`, and the row
  exists because C-10 is about to rename the field and the rename must not
  bring a linkage check with it.
* **ruling 3** (:func:`test_resume_runs_on_the_resumers_capability`) — the
  resumed dispatch ran on the **continuation handler's** grant. Nothing in
  either suite went red when it was fixed, which is why this row exists.
"""

from __future__ import annotations

import time

import pytest

from entity_core.capability.grant import Grant
from entity_core.capability.grant_signing import (
    build_signed_handler_grant,
    grant_signature_path,
)
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import DispatchOrigin, HandlerContext
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitContext, EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_handlers.capability import capability_handler
from entity_handlers.handlers import HANDLERS_HANDLER_PATTERN, handlers_handler

_NOW = int(time.time() * 1000)
_HOUR = 3_600_000

_NARROW = [Grant.create(
    handlers=["system/tree"], operations=["get"], resources=["app/foo/*"],
)]

#: F2 (post-0.8.3.41 -C, §6.2): `configure` is authorized on the entry it
#: writes, so a configurer holds `configure` over `policy/*` — what these rows
#: test is the bound on what the entry may GRANT, which comes after.
_CONFIGURE_POLICY = [Grant.create(
    handlers=["system/capability"], operations=["configure"],
    resources=["system/capability/policy/*"],
)]


def _record_issued(peer, token) -> None:
    """This peer minted ``token``, so it holds its issuance record (-K), as a
    root this peer issued does. Dispatch does not read it (§5.1, SA-PY-150)."""
    from entity_core.capability.issuance import record_issuance
    from entity_core.storage.emit import EmitContext

    record_issuance(peer.emit_pathway, token, EmitContext.bootstrap())



def _world() -> tuple[Keypair, ContentStore, EntityTree, EmitPathway]:
    kp = Keypair.generate()
    store = ContentStore()
    tree = EntityTree(kp.peer_id)
    return kp, store, tree, EmitPathway(store, tree)


def _caller_token(
    kp: Keypair,
    store: ContentStore,
    grants: list[Grant],
    *,
    expires_at: int | None = None,
) -> Entity:
    identity = create_identity_entity(kp)
    store.put(identity)
    data: dict = {
        "grants": [g.to_dict() for g in grants],
        "granter": identity.compute_hash(),
        "grantee": identity.compute_hash(),
        "created_at": _NOW - 1_000,
    }
    if expires_at is not None:
        data["expires_at"] = expires_at
    token = Entity(type="system/capability/token", data=data)
    store.put(token)
    return token


def _ctx(
    ep: EmitPathway,
    kp: Keypair,
    caller: Entity | None,
    *,
    targets: list[str],
    pattern: str = HANDLERS_HANDLER_PATTERN,
) -> HandlerContext:
    return HandlerContext(
        emit_pathway=ep,
        local_peer_id=kp.peer_id,
        remote_peer_id=kp.peer_id,
        caller_capability=caller.to_dict() if caller is not None else {},
        handler_grant={"grants": []},
        keypair=kp,
        resource_targets=targets,
        handler_pattern=pattern,
        caller_capability_hash=(
            caller.compute_hash() if caller is not None else None
        ),
    )


def _manifest(pattern: str, scope: list[Grant] | None) -> dict:
    m: dict = {
        "pattern": pattern,
        "name": pattern.replace("/", "-"),
        "operations": {"do": {"input_type": "primitive/any",
                              "output_type": "primitive/any"}},
    }
    if scope is not None:
        m["internal_scope"] = [g.to_dict() for g in scope]
    return m


# ---------------------------------------------------------------------------
# Ruling 5 — a mint born on an empty interval is refused, and stores nothing
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_register_under_a_capability_expiring_now_is_refused() -> None:
    """`403 capability_expired`, and **none of the four writes lands**.

    Rule 2 copies the presented capability's `expires_at` onto the grant, so
    a token expiring this instant produces a grant valid at no instant. The
    refusal has to precede the first `emit`: the manifest, the interface
    entity and the type definitions are written before the grant, so a
    refusal that only skipped the grant would leave a **registered handler
    that can never act**, which is harder to diagnose than either outcome.
    """
    kp, store, tree, ep = _world()
    caller = _caller_token(kp, store, _NARROW, expires_at=_NOW - 1)

    resp = await handlers_handler(
        HANDLERS_HANDLER_PATTERN, "register",
        {"data": {"manifest": _manifest("app/stale", _NARROW)}},
        _ctx(ep, kp, caller, targets=["system/handler/app/stale"]),
    )

    assert resp["status"] == 403, resp
    assert resp["result"]["data"]["code"] == "capability_expired", resp
    assert tree.get("system/capability/grants/app/stale") is None
    assert tree.get("app/stale") is None, (
        "the handler was bound anyway: a registration refused by rule 2 "
        "must leave nothing behind"
    )
    assert tree.get("system/handler/app/stale") is None


@pytest.mark.asyncio
async def test_register_under_a_live_capability_still_registers() -> None:
    """The admit twin. Without it, ruling 5 could be *refuse everything*."""
    kp, store, tree, ep = _world()
    caller = _caller_token(kp, store, _NARROW, expires_at=_NOW + _HOUR)

    resp = await handlers_handler(
        HANDLERS_HANDLER_PATTERN, "register",
        {"data": {"manifest": _manifest("app/fresh", _NARROW)}},
        _ctx(ep, kp, caller, targets=["system/handler/app/fresh"]),
    )

    assert resp["status"] == 200, resp
    assert tree.get("system/capability/grants/app/fresh") is not None


@pytest.mark.asyncio
async def test_configure_under_a_capability_expiring_now_is_refused() -> None:
    """The same rule at `configure`, where the consequence is worse.

    Rule 2 copies the configurer's `expires_at` onto the **entry**, and
    under F98 an entry that is already expired *matches and grants nothing*
    — so writing it would silently **withdraw** this peer's `default` for
    that pattern instead of configuring it. Refusing is the only answer that
    tells the operator their token was too old.
    """
    kp, store, tree, ep = _world()
    caller = _caller_token(kp, store, _NARROW + _CONFIGURE_POLICY, expires_at=_NOW - 1)

    resp = await capability_handler(
        "system/capability", "configure",
        {"data": {
            "peer_pattern": "default",
            "grants": [g.to_dict() for g in _NARROW],
        }},
        _ctx(
            ep, kp, caller,
            targets=["system/capability/policy/default"],
            pattern="system/capability",
        ),
    )

    assert resp["status"] == 403, resp
    assert resp["result"]["data"]["code"] == "capability_expired", resp
    assert tree.get("system/capability/policy/default") is None, (
        "the entry was written dead, which withdraws `default` rather than "
        "configuring it"
    )


@pytest.mark.asyncio
async def test_the_peers_own_registrations_are_not_rule_2s_business() -> None:
    """A register with **no** presented capability is the peer's own act.

    *"The peer's own acts — startup, local configuration, the handlers it
    registers itself — are not at a caller's request, carry no `parent`, and
    are bounded by what they declare."* Rule 2 has no presented capability to
    read, so applying it here would refuse the peer's own boot.
    """
    kp, store, tree, ep = _world()

    ctx = _ctx(ep, kp, None, targets=["system/handler/app/own"])
    ctx.origin = DispatchOrigin.PEER  # core -C Amendment 1: stated, not inferred
    resp = await handlers_handler(
        HANDLERS_HANDLER_PATTERN, "register",
        {"data": {"manifest": _manifest("app/own", _NARROW)}},
        ctx,
    )

    assert resp["status"] == 200, resp


@pytest.mark.asyncio
async def test_a_register_with_no_capability_not_marked_the_peers_own_is_refused() -> None:
    """Core -C Amendment 1: the same register, the dispatch NOT marked the
    peer's own act, serves no principal — ``403``, and no handler is bound.
    ⛔ Until 2026-11-23 the absence alone made it the peer's own boot."""
    kp, store, tree, ep = _world()

    resp = await handlers_handler(
        HANDLERS_HANDLER_PATTERN, "register",
        {"data": {"manifest": _manifest("app/own", _NARROW)}},
        _ctx(ep, kp, None, targets=["system/handler/app/own"]),
    )

    assert resp["status"] == 403, resp
    assert tree.get(tree.normalize_uri("system/handler/app/own")) is None


# ---------------------------------------------------------------------------
# Ruling 4 — `unregister` at a path holding no handler unbinds nothing
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_unregister_at_a_path_holding_no_handler_is_404() -> None:
    """⛔ **This was an arbitrary unbind, and the reachable target was a
    revocation marker.**

    `unregister` takes everything after `system/handler/` as the pattern and
    deleted three paths derived from it, with no check that a handler was
    ever there. So a resource of
    `system/handler/system/capability/revocations/{hex}` unbound the
    **marker** — and *"unbinding a marker restores what it revoked"* (S-7),
    so a caller holding `system/handler:unregister` could un-revoke any
    capability on the peer.

    ⚠ **The S-7 grow-only reservation is not a defence here and never was.**
    Revisions 12/14 deleted it (`entity_core.storage.reserved`), and while it
    existed it lived in the *tree handler* — this path writes through the
    emit pathway directly. The authority the caller presents is over
    `system/handler/*`; it is not the administration-grade write authority
    over the revocation store that A-52 describes.
    """
    kp, store, tree, ep = _world()
    caller = _caller_token(kp, store, [Grant.create(
        handlers=["system/handler"], operations=["unregister"],
        resources=["/*/*"],
    )])

    victim = b"\x00" + b"\x5a" * 32
    marker = Entity(
        type="system/capability/revocation",
        data={"token": victim, "revoked_at": _NOW - 10},
    )
    store.put(marker)
    marker_path = f"system/capability/revocations/{victim.hex()}"
    tree.set(tree.normalize_uri(marker_path), marker.compute_hash())

    resp = await handlers_handler(
        HANDLERS_HANDLER_PATTERN, "unregister", {"data": {}},
        _ctx(ep, kp, caller, targets=[f"system/handler/{marker_path}"]),
    )

    assert resp["status"] == 404, resp
    assert resp["result"]["data"]["code"] == "not_registered", resp
    assert tree.get(tree.normalize_uri(marker_path)) is not None, (
        "the revocation marker was unbound by an `unregister` — the revoked "
        "capability is live again"
    )


@pytest.mark.asyncio
async def test_unregister_of_a_registered_handler_still_works() -> None:
    """The admit twin: ruling 4 must not refuse a real unregistration."""
    kp, store, tree, ep = _world()
    caller = _caller_token(kp, store, _NARROW, expires_at=_NOW + _HOUR)

    registered = await handlers_handler(
        HANDLERS_HANDLER_PATTERN, "register",
        {"data": {"manifest": _manifest("app/goes", _NARROW)}},
        _ctx(ep, kp, caller, targets=["system/handler/app/goes"]),
    )
    assert registered["status"] == 200, registered
    assert tree.get("app/goes") is not None

    resp = await handlers_handler(
        HANDLERS_HANDLER_PATTERN, "unregister", {"data": {}},
        _ctx(ep, kp, caller, targets=["system/handler/app/goes"]),
    )

    assert resp["status"] == 200, resp
    assert tree.get("app/goes") is None
    assert tree.get("system/capability/grants/app/goes") is None


# ---------------------------------------------------------------------------
# Ruling 2 / F99 — the executing handler's own grant fails `permission_denied`
# ---------------------------------------------------------------------------


def test_a_failed_parent_is_permission_denied() -> None:
    """**F99: landed §6.8 stands.** K-38's codes were the caller's, not the
    handler's.

    The parent-link codes — `capability_revoked`, `capability_expired` —
    apply when the **caller's presented chain** fails (§5.2 steps 4–5).
    `permission_denied` is for the executing handler's own grant. The
    distinction is whose credential failed, and the remedies are opposite:
    *present a fresh token* versus *nothing you present will help*.
    """
    from entity_core.peer import PeerBuilder

    async def _noop(path, operation, params, ctx):  # pragma: no cover
        return {"status": 200, "result": {}}

    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_handler("app/under-token", _noop)
        .build()
    )
    caller = _caller_token(peer.keypair, peer.content_store, _NARROW)
    _record_issued(peer, caller)
    grant_entity, sig_entity, identity = build_signed_handler_grant(
        peer.keypair,
        [g.to_dict() for g in _NARROW],
        minted_under=caller.compute_hash(),
    )
    emit_ctx = EmitContext.bootstrap()
    peer.content_store.put(identity)
    peer.emit_pathway.emit(
        "system/capability/grants/app/under-token", grant_entity, emit_ctx,
    )
    peer.emit_pathway.emit(
        grant_signature_path(grant_entity.compute_hash()), sig_entity, emit_ctx,
    )

    grant, code = peer._resolve_handler_grant("app/under-token")
    assert grant is not None and code is None, (
        "positive control: the grant must resolve before the revoke"
    )

    marker = Entity(
        type="system/capability/revocation",
        data={"token": caller.compute_hash(), "revoked_at": 1},
    )
    peer.content_store.put(marker)
    peer.entity_tree.set(
        peer.entity_tree.normalize_uri(
            f"system/capability/revocations/{caller.compute_hash().hex()}",
        ),
        marker.compute_hash(),
    )

    grant, code = peer._resolve_handler_grant("app/under-token")
    assert grant is None
    assert code == "permission_denied", (
        f"the refusal carried {code!r}: F99 rules this one code for the "
        f"executing handler's own grant, and the parent-link spellings "
        f"belong to the caller's presented chain"
    )


def test_a_stored_grants_parent_is_not_a_chain_link() -> None:
    """Ruling 6 — a pin, not a change: **no linkage across `parent`.**

    > *"`parent` here is not a §5.5 chain link: no linkage is checked across
    > it."*

    The grant below grants **more** than the capability it names as `parent`.
    Under §5.5 that is an attenuation failure and the link would be refused;
    under rule 3 the `parent` is a revocation and validity handle only, so
    the grant stands. Rule 1 is what bounds the scope, at the mint, once —
    and it is checked against the caller's capability at `register`, not
    re-derived at every dispatch.

    ⭐ **C-10 has since renamed this field to `minted_under`** (proposal B
    DRAFT 3, built 2026-10-15), and this row is what says the rename brought
    §5.5's **linkage check** along with it or not: it did not. A rename that
    had would refuse every handler grant whose scope is not an attenuation of
    its registrant's token — which is most of them. The grant below grants
    strictly more than the token it names, and it still resolves.
    """
    from entity_core.peer import PeerBuilder

    async def _noop(path, operation, params, ctx):  # pragma: no cover
        return {"status": 200, "result": {}}

    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_handler("app/wider", _noop)
        .build()
    )
    narrow_parent = _caller_token(peer.keypair, peer.content_store, _NARROW)
    _record_issued(peer, narrow_parent)
    wider = [Grant.create(
        handlers=["*"], operations=["*"], resources=["/*/*"],
    )]
    grant_entity, sig_entity, identity = build_signed_handler_grant(
        peer.keypair,
        [g.to_dict() for g in wider],
        minted_under=narrow_parent.compute_hash(),
    )
    emit_ctx = EmitContext.bootstrap()
    peer.content_store.put(identity)
    peer.emit_pathway.emit(
        "system/capability/grants/app/wider", grant_entity, emit_ctx,
    )
    peer.emit_pathway.emit(
        grant_signature_path(grant_entity.compute_hash()), sig_entity, emit_ctx,
    )

    grant, code = peer._resolve_handler_grant("app/wider")
    assert grant is not None and code is None, (
        "linkage was checked across `parent`, which ruling 6 forbids"
    )


# ---------------------------------------------------------------------------
# Ruling 7 — `⊆`, equality included
# ---------------------------------------------------------------------------


def test_delegating_the_same_scope_is_admitted() -> None:
    """A delegation that narrows nothing is valid.

    Landed text said *"proper subset"* and revision 15 corrects it to `⊆`.
    The matcher here always admitted equality — only `grant_subset`'s
    docstring claimed otherwise — so this row pins the behaviour against the
    wording, which is the direction the drift would travel.
    """
    from entity_core.capability.delegation import grant_subset

    same = _NARROW[0].to_dict()
    assert grant_subset(same, same, "peer") is True, (
        "re-delegating the identical scope was refused: `⊆` admits equality"
    )


# ---------------------------------------------------------------------------
# Ruling 3 — `resume` runs on the resumer's presented capability
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_resume_runs_on_the_resumers_capability() -> None:
    """⭐ **The resumed dispatch ran on the continuation handler's grant.**

    > *"Work a handler does for a caller runs on authority the caller
    > supplies, never on the handler's grant."* — `EXTENSION-CONTINUATION`
    > §3.7, arch ruling 3

    The confused deputy in its purest form: §3.7 has this handler declare
    the whole dispatch space, so resuming re-ran a suspended request under
    **the handler's** authority. It was invisible while §6.2's default
    self-grant existed, because then every authority was the same one.

    Driven at the context, because that is where the authority is chosen: the
    row records which capability the resume dispatched with, and requires it
    to be the resumer's. Asserting a `403` instead would pass against a peer
    that refused for any of four other reasons.
    """
    from entity_core.types.registry import register_types
    from entity_handlers.continuation import (
        CONTINUATION_HANDLER_PATTERN,
        CONTINUATION_SUSPENDED_TYPE,
        continuation_handler,
    )

    kp, store, tree, ep = _world()
    # `resume` judges its request against the `resume-request` this peer
    # publishes (CONTINUATION resume draft R1), so the world carries the
    # built-in types a peer registers at startup.
    register_types(ep)
    resumer_cap = _caller_token(kp, store, _NARROW)

    suspended = Entity(
        type=CONTINUATION_SUSPENDED_TYPE,
        data={
            "target": "app/target",
            "operation": "do",
            "params": {"data": {}},
            "suspended_at": _NOW - 10,
            "reason": "bounds_exceeded",
            # §2.4 requires both, and a resume refuses an entry without them
            # (CONTINUATION resume draft Am. 1 §9.2).
            "chain_id": "s1-chain",
            "original_author": create_identity_entity(kp).compute_hash(),
        },
    )
    store.put(suspended)
    path = "system/continuation/suspended/s1"
    tree.set(tree.normalize_uri(path), suspended.compute_hash())

    seen: dict[str, object] = {}

    async def _record_dispatch(
        uri, operation, params, capability, *args, **kwargs,
    ):
        seen["capability"] = capability
        seen["propagated"] = kwargs.get("propagated_caller_capability")
        from entity_core.handlers.context import ExecuteResult

        return ExecuteResult(status=200, result={})

    ctx = HandlerContext(
        emit_pathway=ep,
        local_peer_id=kp.peer_id,
        remote_peer_id=kp.peer_id,
        caller_capability=resumer_cap.to_dict(),
        handler_grant={"grants": [
            g.to_dict() for g in [Grant.create(
                handlers=["*"], operations=["*"], resources=["/*/*"],
            )]
        ]},
        keypair=kp,
        resource_targets=[path],
        handler_pattern=CONTINUATION_HANDLER_PATTERN,
        caller_capability_hash=resumer_cap.compute_hash(),
        _execute_dispatcher=_record_dispatch,
    )

    resp = await continuation_handler(
        CONTINUATION_HANDLER_PATTERN, "resume", {"data": {}}, ctx,
    )

    assert resp["status"] == 200, resp
    assert seen, "the resume did not dispatch at all"
    assert seen["capability"] == resumer_cap.to_dict(), (
        "the resume dispatched under the continuation handler's own grant "
        "rather than under the resumer's presented capability (ruling 3)"
    )
    assert seen["propagated"] == resumer_cap.to_dict(), (
        "the resumer's capability did not propagate, so a handler downstream "
        "of the resume sees this peer as the caller (§6.8)"
    )
