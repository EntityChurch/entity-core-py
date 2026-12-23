"""S-15's three rules at `register` and `configure` — K-37 and K-38.

> *"Whenever a peer creates or signs authority **because a caller asked** — a
> handler's grant at `register`, a policy entry at `configure`, a token an
> extension mints on the caller's behalf — it is attenuated from the caller's
> presented capability."*
>
> 1. **Scope.** What it grants ⊆ what the presented capability covers;
>    beyond it, `403 scope_exceeds_authority`.
> 2. **Time.** It carries `expires_at` no later than the presented
>    capability's. The peer sets it, the caller does not.
> 3. **Revocation.** It records the presented capability's content hash as
>    `parent`, and whatever reads it checks that link's validity and
>    revocation. **Revoking the caller's token revokes what it minted.**

.. rubric:: The confused deputy, stated once

An operator grants Alice `system/handler:register` on `app/foo` and nothing
else. She registers a handler whose code she wrote, with any
`requested_scope` — compared with **nothing** — or with none at all, which
fell to a wildcard; and the peer runs her code under it. *"A one-hour token
leaves a permanent handler, and revoking the token leaves the handler
running."* Without S-15, **P-6 fails through every mint but `request`: a
`register` token is an administrator token.**

.. rubric:: Mutation-checked, executed rather than described

Each rule was disabled and the rows that hold it went red:

* **rule 1 off** (the `_grants_subset` arm at both sites) →
  `test_register_beyond_the_caller_is_refused` and
  `test_configure_beyond_the_caller_is_refused` fail;
* **rules 2 and 3 off at the mint** (`expires_at=None`, `parent=None`) →
  `test_register_within_the_caller_is_that_grant` fails, which is why that
  row asserts all three and not just the status;
* **rule 3's READER off** (dispatch no longer checks the grant's `parent`) →
  `test_a_handler_grant_whose_parent_is_revoked_is_refused` and
  `..._is_unresolvable_is_refused` fail. The mint and the reader are separate
  halves and a test suite can pass with either one missing.
"""

from __future__ import annotations

import time

import pytest

from entity_core.capability.grant import Grant
from entity_core.capability.grant_signing import build_signed_handler_grant
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitContext, EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_handlers.capability import capability_handler
from entity_handlers.handlers import HANDLERS_HANDLER_PATTERN, handlers_handler


def _record_issued(peer, token) -> None:
    """This peer minted ``token``, so it holds its issuance record (-K), as a
    root this peer issued does. Dispatch does not read it (§5.1, SA-PY-150)."""
    from entity_core.capability.issuance import record_issuance
    from entity_core.storage.emit import EmitContext

    record_issuance(peer.emit_pathway, token, EmitContext.bootstrap())



def _world():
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
    """A capability the caller presents, persisted so `parent` resolves."""
    identity = create_identity_entity(kp)
    store.put(identity)
    data = {
        "grants": [g.to_dict() for g in grants],
        "granter": identity.compute_hash(),
        "grantee": identity.compute_hash(),
        "created_at": int(time.time() * 1000) - 1_000,
    }
    if expires_at is not None:
        data["expires_at"] = expires_at
    token = Entity(type="system/capability/token", data=data)
    store.put(token)
    return token


def _ctx(ep, kp, caller_token: Entity | None, *, targets):
    cap = caller_token.to_dict() if caller_token is not None else {}
    return HandlerContext(
        emit_pathway=ep,
        local_peer_id=kp.peer_id,
        remote_peer_id=kp.peer_id,
        caller_capability=cap,
        handler_grant={"grants": []},
        keypair=kp,
        resource_targets=targets,
        handler_pattern=HANDLERS_HANDLER_PATTERN,
        caller_capability_hash=(
            caller_token.compute_hash() if caller_token is not None else None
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
_WIDE = [Grant.create(
    handlers=["*"], operations=["*"], resources=["/*/*"],
)]


# ---------------------------------------------------------------------------
# K-37 — register and configure are bounded by the caller
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_register_beyond_the_caller_is_refused() -> None:
    """K-37: `register` with a scope the caller's token does not cover →
    **`403 scope_exceeds_authority`**."""
    kp, store, tree, ep = _world()
    caller = _caller_token(kp, store, _NARROW)

    resp = await handlers_handler(
        HANDLERS_HANDLER_PATTERN, "register",
        {"data": {"manifest": _manifest("app/foo", _WIDE)}},
        _ctx(ep, kp, caller, targets=["system/handler/app/foo"]),
    )
    assert resp["status"] == 403, resp
    assert resp["result"]["data"]["code"] == "scope_exceeds_authority", resp
    assert tree.get("system/capability/grants/app/foo") is None, (
        "the grant was written anyway — the refusal must precede the write"
    )


@pytest.mark.asyncio
async def test_register_within_the_caller_is_that_grant() -> None:
    """K-37's admit twin, and it asserts **rules 2 and 3 as well**.

    go's row *"now also asserts `expires_at` and `parent`"* — a positive
    control that only checked the status would pass against a peer that
    minted the right scope with no lifetime and no parent, which is two
    thirds of S-15 missing.
    """
    kp, store, tree, ep = _world()
    expiry = int(time.time() * 1000) + 3_600_000
    caller = _caller_token(kp, store, _NARROW, expires_at=expiry)

    resp = await handlers_handler(
        HANDLERS_HANDLER_PATTERN, "register",
        {"data": {"manifest": _manifest("app/foo", _NARROW)}},
        _ctx(ep, kp, caller, targets=["system/handler/app/foo"]),
    )
    assert resp["status"] == 200, resp

    bound = tree.get("system/capability/grants/app/foo")
    assert bound is not None
    grant = store.get(bound)
    assert grant is not None
    assert grant.data["grants"] == [g.to_dict() for g in _NARROW], (
        "the minted grant is not the scope that was asked for"
    )
    # Rule 2 — the peer sets `expires_at` to the presented capability's.
    assert grant.data.get("expires_at") == expiry, (
        "the handler grant outlives the token that caused it (S-15 rule 2)"
    )
    # Rule 3 — `parent` is that capability's hash.
    assert grant.data.get("minted_under") == caller.compute_hash(), (
        "the handler grant records no `parent`, so revoking the caller's "
        "token would leave the handler running (S-15 rule 3)"
    )


@pytest.mark.asyncio
async def test_a_manifest_declaring_no_scope_gets_an_empty_grant() -> None:
    """K-37: *"any handler declaring no scope, the peer's own included → an
    empty grant."*"""
    kp, store, tree, ep = _world()
    caller = _caller_token(kp, store, _NARROW)

    resp = await handlers_handler(
        HANDLERS_HANDLER_PATTERN, "register",
        {"data": {"manifest": _manifest("app/bare", None)}},
        _ctx(ep, kp, caller, targets=["system/handler/app/bare"]),
    )
    assert resp["status"] == 200, resp
    grant = store.get(tree.get("system/capability/grants/app/bare"))
    assert grant.data["grants"] == []


@pytest.mark.asyncio
async def test_configure_beyond_the_caller_is_refused() -> None:
    """K-37: `configure` beyond the caller → `403 scope_exceeds_authority`.

    ⚠ **This mint's reach is longer than `register`'s.** A policy entry is
    consulted at **every** authenticate-response (§6.9a.2), so an entry
    written beyond the configurer's own authority grants that authority to
    every connection matching its pattern, for as long as it stands. §6.2
    now states the parallel in terms — *"write authority over
    `system/capability/policy/` is authority over everything an entry there
    can grant"* — and asks operators to grant it as they would grant
    administration.
    """
    kp, store, tree, ep = _world()
    caller = _caller_token(kp, store, _NARROW + _CONFIGURE_POLICY)
    pattern = "default"

    ctx = HandlerContext(
        emit_pathway=ep,
        local_peer_id=kp.peer_id,
        remote_peer_id=kp.peer_id,
        caller_capability=caller.to_dict(),
        handler_grant={"grants": []},
        keypair=kp,
        resource_targets=[f"system/capability/policy/{pattern}"],
        handler_pattern="system/capability",
        caller_capability_hash=caller.compute_hash(),
    )
    resp = await capability_handler(
        "system/capability", "configure",
        {"data": {
            "peer_pattern": pattern,
            "grants": [g.to_dict() for g in _WIDE],
        }},
        ctx,
    )
    assert resp["status"] == 403, resp
    assert resp["result"]["data"]["code"] == "scope_exceeds_authority", resp
    assert tree.get(f"system/capability/policy/{pattern}") is None


async def _configure_as(kp, store, ep, caller, pattern, resource_pattern):
    ctx = HandlerContext(
        emit_pathway=ep,
        local_peer_id=kp.peer_id,
        remote_peer_id=kp.peer_id,
        caller_capability=caller.to_dict(),
        handler_grant={"grants": []},
        keypair=kp,
        resource_targets=[f"system/capability/policy/{resource_pattern}"],
        handler_pattern="system/capability",
        caller_capability_hash=caller.compute_hash(),
    )
    return await capability_handler(
        "system/capability", "configure",
        {"data": {"peer_pattern": pattern, "grants": [g.to_dict() for g in _NARROW]}},
        ctx,
    )


@pytest.mark.asyncio
async def test_configure_is_authorized_on_the_entry_it_writes() -> None:
    """F2-b (post-0.8.3.41 -C, §6.2 `[MUST]`, a new rule).

    ⛔ A caller holding `configure` over `policy/{X}` wrote `policy/{Y}`
    (go `-30-d`, `200`): nothing tied the configurer to an entry, and the
    dispatcher's check read `resource`, which the caller chooses. Then a
    pattern classification refuses is `400` first; the control writes X.
    """
    kp, store, tree, ep = _world()
    x = Keypair.generate().peer_id
    y = Keypair.generate().peer_id
    caller = _caller_token(kp, store, _NARROW + [Grant.create(
        handlers=["system/capability"], operations=["configure"],
        resources=[f"system/capability/policy/{x}"],
    )])
    resp = await _configure_as(kp, store, ep, caller, y, x)
    assert (resp["status"], resp["result"]["data"]["code"]) == (403, "capability_denied"), resp
    assert tree.get(f"system/capability/policy/{y}") is None

    resp = await _configure_as(kp, store, ep, caller, "00abc*", x)
    assert (resp["status"], resp["result"]["data"]["code"]) == (400, "invalid_request"), resp

    resp = await _configure_as(kp, store, ep, caller, x, x)
    assert resp["status"] == 200, resp
    assert tree.get(f"system/capability/policy/{x}") is not None


# ---------------------------------------------------------------------------
# K-38 — revoking the caller's token revokes what it minted
# ---------------------------------------------------------------------------


def test_a_handler_grant_whose_parent_is_revoked_is_refused() -> None:
    """⭐ **K-38, and it is what makes S-15 more than a scope check.**

    Register under a token, `revoke` the token, and the handler's next
    impure operation is refused. Before rule 3, *"revoking the token left
    the handler running"* — the grant was signed by this peer, valid on its
    own interval, and nothing connected it to the authority that caused it.

    Driven through `_get_handler_grant`, which is the dispatch-time
    validation site, because the wire arm needs a handler registered under a
    caller's token and then a revoke of it; this asserts the predicate the
    wire arm would exercise.

    ⚠ **The order is K-38's: `parent` before the grant's own interval.** A
    handler whose registrant's token was revoked answers `capability_revoked`
    rather than being refused on its own (valid) interval. go holds **F99**
    open on whether these are the right codes; we follow K-38 as go and M1
    do, so the cohort is not split on an unruled point.
    """
    from entity_core.peer import PeerBuilder

    async def _noop(path, operation, params, ctx):  # pragma: no cover
        return {"status": 200, "result": {}}

    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_handler("app/under-token", _noop)
        .build()
    )
    # A caller token, persisted, and a handler grant minted under it.
    caller = _caller_token(peer.keypair, peer.content_store, _NARROW)
    _record_issued(peer, caller)
    grant_entity, sig_entity, identity = build_signed_handler_grant(
        peer.keypair,
        [g.to_dict() for g in _NARROW],
        minted_under=caller.compute_hash(),
    )
    from entity_core.capability.grant_signing import grant_signature_path

    emit_ctx = EmitContext.bootstrap()
    peer.content_store.put(identity)
    peer.emit_pathway.emit(
        "system/capability/grants/app/under-token", grant_entity, emit_ctx,
    )
    peer.emit_pathway.emit(
        grant_signature_path(grant_entity.compute_hash()), sig_entity, emit_ctx,
    )

    assert peer._get_handler_grant("app/under-token") is not None, (
        "positive control: the grant must validate before the revoke, or "
        "the row below cannot attribute"
    )

    # Revoke the caller's token: a marker at its hash.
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

    assert peer._get_handler_grant("app/under-token") is None, (
        "the handler's grant still validates after its registrant's token "
        "was revoked — S-15 rule 3's whole point is that it must not"
    )


def test_a_handler_grant_whose_parent_is_unresolvable_is_refused() -> None:
    """Unresolvable is treated as revoked — S-7's `is_revoked` arm.

    *"A chain whose ancestry cannot be read cannot be shown to be
    unrevoked, and admitting it would make 'hide the parent' a way to skip
    every marker above the link you present."*
    """
    from entity_core.capability.grant_signing import grant_signature_path
    from entity_core.peer import PeerBuilder

    async def _noop(path, operation, params, ctx):  # pragma: no cover
        return {"status": 200, "result": {}}

    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_handler("app/orphan", _noop)
        .build()
    )
    grant_entity, sig_entity, identity = build_signed_handler_grant(
        peer.keypair,
        [g.to_dict() for g in _NARROW],
        minted_under=b"\x00" + b"\xab" * 32,  # never stored
    )
    emit_ctx = EmitContext.bootstrap()
    peer.content_store.put(identity)
    peer.emit_pathway.emit(
        "system/capability/grants/app/orphan", grant_entity, emit_ctx,
    )
    peer.emit_pathway.emit(
        grant_signature_path(grant_entity.compute_hash()), sig_entity, emit_ctx,
    )

    assert peer._get_handler_grant("app/orphan") is None


def test_the_peers_own_registrations_carry_no_parent() -> None:
    """S-15's exemption, and it has to be asserted or it is indistinguishable
    from the rule not being built.

    > *"The peer's own acts — startup, local configuration, the handlers it
    > registers itself — are not at a caller's request, carry no `parent`,
    > and are bounded by what they declare."*

    If the builder's own registrations carried a `parent`, every built-in
    would depend on a capability that does not exist and the peer would
    refuse to dispatch anything.

    ⚠ **Read off `system/subscription`, not `system/tree`, since B-2.** The
    tree declares `max_scope` alone, and under F107 `max_scope` is not a
    declaration of scope — so the tree has **no grant** to inspect. The
    subscription handler declares an `internal_scope` (it presents its own
    grant when dispatching `receive` at a subscriber's handler), so it is a
    built-in whose grant exists and must still carry no `parent`.
    """
    from entity_core.peer import PeerBuilder

    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_all_handlers()
        .build()
    )
    assert peer._get_handler_grant("system/tree") is None, (
        "the tree declares only `max_scope`, which F107 rules is not a "
        "declaration of scope — so it holds no grant (B-2)"
    )
    grant = peer._get_handler_grant("system/subscription")
    assert grant is not None, (
        "a built-in that declares an `internal_scope` must still hold a "
        "grant; B-2 removes only the empty ones"
    )
    assert "minted_under" not in grant, (
        "a built-in's own grant records a `parent`, but the peer registering "
        "its own handlers is not a mint at a caller's request"
    )


# ---------------------------------------------------------------------------
# The wire shape: the caller's token is PRESENTED, not persisted
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_register_persists_the_callers_chain_so_parent_resolves_later(
) -> None:
    """⛔ **The half the local suite could not see, and the cohort gate did.**

    S-15 rule 3 has two halves and they fail independently:

    * the **mint** records `parent` — covered above;
    * the **reader** resolves it *from durable state* at the next dispatch.

    An inbound EXECUTE's `included` is request-scoped and persists nothing
    (S-10), so a caller's presented token is gone the moment the request
    ends. If `register` does not persist it, the next dispatch finds the
    `parent` unresolvable, treats it as revoked (S-7's arm), and **the
    handler never runs again** — the rule enforces and the feature is inert.
    go's §2.2 names the remedy in one clause: *"the token's chain is
    persisted so the reader can answer after the request (S-10)."*

    ⚠ **Every row above would pass with this broken**, because each builds
    its caller token with `store.put(...)` to make the fixture. **A fixture
    that establishes the durable state the behaviour is supposed to establish
    cannot test whether the behaviour establishes it** — which is exactly how
    both K-38 rows failed on their *positive controls* (`403
    permission_denied` before the revoke, want `200`) while the local suite
    was green.

    So this row presents a token that is deliberately **not** in the store.
    """
    kp, store, tree, ep = _world()

    # Build the caller token WITHOUT persisting it, and hand it over the way
    # a wire request does: resolvable through `included` for this dispatch
    # only.
    identity = create_identity_entity(kp)
    token = Entity(
        type="system/capability/token",
        data={
            "grants": [g.to_dict() for g in _NARROW],
            "granter": identity.compute_hash(),
            "grantee": identity.compute_hash(),
            "created_at": int(time.time() * 1000) - 1_000,
        },
    )
    assert store.get(token.compute_hash()) is None, "fixture must not pre-store it"

    ctx = HandlerContext(
        emit_pathway=ep,
        local_peer_id=kp.peer_id,
        remote_peer_id=kp.peer_id,
        # ⚠ **The BARE DATA DICT, as the dispatcher passes it.**
        # `peer.py` sets `caller_capability = verification.capability_entity
        # .data` — not `{type, data}`. Handing an entity-shaped value here is
        # what made the first version of this row pass while the gate stayed
        # red: the wire's shape has no `data` key and no `type`, so anything
        # that walks or re-hashes it behaves differently.
        caller_capability=token.data,
        handler_grant={"grants": []},
        keypair=kp,
        resource_targets=["system/handler/app/wire"],
        handler_pattern=HANDLERS_HANDLER_PATTERN,
        caller_capability_hash=token.compute_hash(),
        included={
            token.compute_hash(): token.to_dict(include_hash=True),
            identity.compute_hash(): identity.to_dict(include_hash=True),
        },
    )
    resp = await handlers_handler(
        HANDLERS_HANDLER_PATTERN, "register",
        {"data": {"manifest": _manifest("app/wire", _NARROW)}},
        ctx,
    )
    assert resp["status"] == 200, resp

    grant = store.get(tree.get("system/capability/grants/app/wire"))
    assert grant.data.get("minted_under") == token.compute_hash()

    assert store.get(token.compute_hash()) is not None, (
        "the caller's token was NOT persisted, so the `parent` it is recorded "
        "as will not resolve at the next dispatch — S-15 rule 3 would refuse "
        "the handler forever instead of only after a revoke"
    )


# ---------------------------------------------------------------------------
# -41-C F9 (DRAFT 5) — the dispatch check re-reads every mutable fact
# ---------------------------------------------------------------------------


def _f9_peer_with_grant_under(build_chain):
    """A peer with a handler grant minted under the leaf ``build_chain`` returns."""
    from entity_core.capability.grant_signing import grant_signature_path
    from entity_core.peer import PeerBuilder

    async def _noop(path, operation, params, ctx):  # pragma: no cover
        return {"status": 200, "result": {}}

    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_handler("app/f9", _noop)
        .build()
    )
    root, leaf = build_chain(peer)
    grant_entity, sig_entity, identity = build_signed_handler_grant(
        peer.keypair, [g.to_dict() for g in _NARROW], minted_under=leaf.compute_hash(),
    )
    emit_ctx = EmitContext.bootstrap()
    peer.content_store.put(identity)
    peer.emit_pathway.emit("system/capability/grants/app/f9", grant_entity, emit_ctx)
    peer.emit_pathway.emit(
        grant_signature_path(grant_entity.compute_hash()), sig_entity, emit_ctx,
    )
    return peer, root


def _two_link_chain(peer, *, root_expires_at: int | None = None):
    """An issued root and a leaf delegated from it; the leaf's own interval is open."""
    root = _caller_token(peer.keypair, peer.content_store, _NARROW, expires_at=root_expires_at)
    _record_issued(peer, root)
    leaf = Entity(type="system/capability/token", data={
        **root.data,
        "parent": root.compute_hash(),
        "created_at": int(time.time() * 1000) - 500,
    })
    leaf.data.pop("expires_at", None)
    peer.content_store.put(leaf)
    return root, leaf


def test_f9_control_a_live_two_link_chain_dispatches() -> None:
    peer, _root = _f9_peer_with_grant_under(_two_link_chain)
    assert peer._get_handler_grant("app/f9") is not None


def test_f9_an_expired_ancestor_refuses_the_grant() -> None:
    """Every link's interval, not only the `minted_under` link's own.

    Mutation-red: read `temporal_validity` of the leaf alone (the build before
    F9) and this grant dispatches under an expired root.
    """
    peer, _root = _f9_peer_with_grant_under(
        lambda p: _two_link_chain(p, root_expires_at=int(time.time() * 1000) - 600_000),
    )
    assert peer._get_handler_grant("app/f9") is None


def test_a_dropped_root_issuance_record_leaves_the_grant_dispatching() -> None:
    """§5.1: *"A stored entry carrying `minted_under` (§6.2) does not read its
    root's record."* A drop ends the root at this peer; a `revoke` ends both
    (arch `-07-a` §6, core `-F` §5).

    ⛔ **Inverted.** This row was ``test_f9_a_dropped_root_issuance_record_
    refuses_the_grant``, built from §6.7 item 5, which lists the record among
    what the check re-reads. The two sentences contradict (SA-PY-150), and
    py's policy entries already took §5.1's reading. Control: a revoked root
    refuses the grant.
    """
    from entity_core.capability.issuance import issuance_record_path
    from entity_core.capability.revocation import write_revocation_marker

    peer, root = _f9_peer_with_grant_under(_two_link_chain)
    assert peer._get_handler_grant("app/f9") is not None, "control"
    peer.entity_tree.remove(
        peer.entity_tree.normalize_uri(issuance_record_path(root.compute_hash())),
    )
    assert peer._get_handler_grant("app/f9") is not None, "a dropped record ended the grant"
    write_revocation_marker(
        peer.emit_pathway, root.compute_hash(),
        emit_ctx=EmitContext.bootstrap(), revoked_at=int(time.time() * 1000),
    )
    assert peer._get_handler_grant("app/f9") is None


def test_both_minted_under_readers_agree_on_a_dropped_root_record() -> None:
    """SA-PY-150's enforcement point: the two readers of `minted_under` answer
    a dropped root record the same way, and a `revoke` the same way.

    py had built §6.7 item 5's reading at handler-grant dispatch and §5.1's at
    a policy entry, so a dropped handshake-token record ended the handlers
    registered under it and left the entries configured under it. A reader
    that reads the record again at one site fails here.
    """
    from entity_core.capability.issuance import issuance_record_path
    from entity_core.capability.record_lifetime import policy_entry_is_live
    from entity_core.capability.revocation import write_revocation_marker

    peer, root = _f9_peer_with_grant_under(_two_link_chain)
    tree = peer.entity_tree
    grant = peer.content_store.get(bytes(tree.get(tree.normalize_uri("system/capability/grants/app/f9"))))
    leaf_hash = grant.data["minted_under"]
    entry = {"grants": [g.to_dict() for g in _NARROW], "minted_under": leaf_hash}

    def both() -> tuple[bool, bool]:
        return (
            peer._get_handler_grant("app/f9") is not None,
            policy_entry_is_live(entry, peer.entity_tree, peer.content_store),
        )

    assert both() == (True, True), "control"
    peer.entity_tree.remove(
        peer.entity_tree.normalize_uri(issuance_record_path(root.compute_hash())),
    )
    assert both() == (True, True), "a dropped root record ended one reader and not the other"
    write_revocation_marker(
        peer.emit_pathway, root.compute_hash(),
        emit_ctx=EmitContext.bootstrap(), revoked_at=int(time.time() * 1000),
    )
    assert both() == (False, False)


# ---------------------------------------------------------------------------
# core `-F` Amendments 1 and 2 — one `minted_under` predicate, and a withdrawal
# that reaches what a dropped record leaves (go `-07-f` R-07f-1, -2, -4)
# ---------------------------------------------------------------------------


def _policy_entry_under(peer, leaf_hash: bytes) -> dict:
    """A policy entry `configure`d under ``leaf_hash``, bound where the naming
    reads stored entries."""
    entry = {"grants": [g.to_dict() for g in _NARROW], "minted_under": leaf_hash}
    peer.emit_pathway.emit(
        "system/capability/policy/f-rows",
        Entity(type="system/capability/policy-entry", data=entry),
        EmitContext.bootstrap(),
    )
    return entry


def _leaf_of(peer) -> bytes:
    tree = peer.entity_tree
    grant = peer.content_store.get(
        bytes(tree.get(tree.normalize_uri("system/capability/grants/app/f9"))),
    )
    return grant.data["minted_under"]


def _drop_record(peer, root) -> None:
    from entity_core.capability.issuance import issuance_record_path

    peer.entity_tree.remove(
        peer.entity_tree.normalize_uri(issuance_record_path(root.compute_hash())),
    )


def _grantee(peer) -> bytes:
    return create_identity_entity(peer.keypair).compute_hash()


def test_f8_a_policy_entry_reads_every_links_interval() -> None:
    """`-F` F8 (§11.2): both readers judge every link of the `minted_under`
    chain, not the named link alone. The policy reader checked the named
    link's interval only, so an entry minted under a leaf whose root had
    expired stayed live while the handler grant beside it was refused.

    Mutation-red: judge the named link's interval alone in
    ``minted_under_is_live`` and the entry reads live.
    """
    from entity_core.capability.record_lifetime import policy_entry_is_live

    peer, _root = _f9_peer_with_grant_under(
        lambda p: _two_link_chain(p, root_expires_at=int(time.time() * 1000) - 600_000),
    )
    entry = {"grants": [g.to_dict() for g in _NARROW], "minted_under": _leaf_of(peer)}
    assert peer._get_handler_grant("app/f9") is None
    assert policy_entry_is_live(entry, peer.entity_tree, peer.content_store) is False


def test_f8_control_both_readers_admit_a_live_chain() -> None:
    from entity_core.capability.record_lifetime import policy_entry_is_live

    peer, _root = _f9_peer_with_grant_under(_two_link_chain)
    entry = {"grants": [g.to_dict() for g in _NARROW], "minted_under": _leaf_of(peer)}
    assert peer._get_handler_grant("app/f9") is not None
    assert policy_entry_is_live(entry, peer.entity_tree, peer.content_store) is True


def test_f_8_a_withdrawal_reaches_what_a_dropped_record_leaves() -> None:
    """go's F-8 (`-F` §10.3), in process: under T1, a handler is registered
    and a policy entry configured; T1's record is dropped; the identity is
    withdrawn through the peer's own naming.

    Before Amendment 1 the naming read the records alone, so it could not
    name T1 once its record was gone, and what was built under T1 outlived a
    complete withdrawal.
    """
    from entity_core.capability.record_lifetime import policy_entry_is_live
    from entity_core.capability.revocation import write_revocation_marker

    peer, root = _f9_peer_with_grant_under(_two_link_chain)
    entry = _policy_entry_under(peer, _leaf_of(peer))
    _drop_record(peer, root)
    # F-7, the precondition: a drop ends nothing built under the token.
    assert peer._get_handler_grant("app/f9") is not None
    assert policy_entry_is_live(entry, peer.entity_tree, peer.content_store) is True

    named = peer.issued_roots_for(_grantee(peer)).roots
    assert root.compute_hash() in named, "the naming missed a root a stored entry rests on"
    for h in named:
        write_revocation_marker(
            peer.emit_pathway, h,
            emit_ctx=EmitContext.bootstrap(), revoked_at=int(time.time() * 1000),
        )
    _code = peer._resolve_handler_grant("app/f9")[1]
    assert _code == "permission_denied"
    assert policy_entry_is_live(entry, peer.entity_tree, peer.content_store) is False


def test_f_10_the_naming_counts_an_entry_its_readers_refuse() -> None:
    """go's F-10 (`-F` §11.3, F9): a link between the stored entry and T1 is
    revoked and T1's record dropped; the naming still names T1. Its only
    filter is the root's own state.

    Mutation-red: filter stored entries through ``minted_under_is_live``.
    """
    from entity_core.capability.revocation import write_revocation_marker

    peer, root = _f9_peer_with_grant_under(_two_link_chain)
    leaf = _leaf_of(peer)
    _policy_entry_under(peer, leaf)
    _drop_record(peer, root)
    assert root.compute_hash() in peer.issued_roots_for(_grantee(peer)).roots, "control"
    write_revocation_marker(
        peer.emit_pathway, leaf,
        emit_ctx=EmitContext.bootstrap(), revoked_at=int(time.time() * 1000),
    )
    assert peer._get_handler_grant("app/f9") is None, "premise: its readers refuse it"
    assert root.compute_hash() in peer.issued_roots_for(_grantee(peer)).roots


def test_f3_a_stored_chain_the_naming_cannot_resolve_makes_it_incomplete() -> None:
    """`-F` F3 as F14 restates §11.3: an authority entry whose chain does not
    resolve is unjudged — the naming reports itself incomplete, and names
    every root it could judge."""
    peer, root = _f9_peer_with_grant_under(_two_link_chain)
    _policy_entry_under(peer, b"\x00" + b"\x42" * 32)
    named = peer.issued_roots_for(_grantee(peer))
    assert not named.complete
    assert root.compute_hash() in named.roots
