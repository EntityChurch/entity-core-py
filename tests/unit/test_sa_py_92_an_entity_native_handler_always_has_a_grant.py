"""SA-PY-92, ruled: B-2's no-grant case is a **compiled** own handler only.

> **Proposal B DRAFT 4**, from our own `SA-PY-92`, confirming go's
> `entity_native.missing_grant_fail_closed`: *"An entity-native handler always
> receives its grant, empty or not, and **dispatch refuses an entity-native
> handler whose grant is absent, `403 permission_denied`**. §6.8 becomes: a
> handler grant is mandatory at every dispatch, **except for a compiled
> handler the peer installed itself with an empty grant scope**, whose absence
> admits nothing."*

.. rubric:: The property, and why the line falls where it does

**Installing code is a different authority from writing data.** A party
holding tree write at `app/foo` — and *not* `system/handler:register` — can
write a `system/handler` entity there with an `expression_path`. Without this
refusal that code becomes dispatchable and runs with **each caller's**
authority, up to its own `max_scope`. The grant is the only evidence the code
arrived through `register`, so its absence is the one observable that tells
the two authorities apart.

.. rubric:: The reading that was rejected, recorded because we built it

`SA-PY-92` offered a reconciliation keyed on **who installed the handler** —
B-2's no-grant case is an *own* handler, §7.1's is a *caller-installed* one.
Arch rejected it for the reason we filed: *"nothing in the entity records
it."* `register` writes the handler entity and the grant; a direct tree write
produces the same handler entity with no grant. **A rule whose discriminator
is not in the state cannot be checked**, so the discriminator is
`expression_path`, which is.

.. rubric:: Mutation-checked

* drop the ``_handler_is_entity_native`` arm in ``_authorize_handler_grant`` →
  :func:`test_an_entity_native_handler_with_no_grant_is_refused` fails, and
  the tree-write-to-code-install path is open;
* widen it to every handler (read the field as always-true) →
  :func:`test_a_compiled_own_handler_with_no_grant_still_admits_nothing`
  fails, which is the 311-row regression B-2's exception exists to prevent.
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
from entity_core.peer import PeerBuilder
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext


async def _noop(path, operation, params, ctx):  # pragma: no cover - never run
    return {"status": 200, "result": {}}


def _record_issued(peer, token) -> None:
    """This peer minted ``token``, so it holds its issuance record (-K) —
    which `-41-C` F9's dispatch check re-reads at the root."""
    from entity_core.capability.issuance import record_issuance
    from entity_core.storage.emit import EmitContext

    record_issuance(peer.emit_pathway, token, EmitContext.bootstrap())



@pytest.fixture
def peer():
    return (
        PeerBuilder()
        .with_keypair(Keypair.generate())
        .with_handlers_handler()
        .with_compute_handler()
        .build()
    )


def _bind_handler(peer, pattern: str, *, expression_path: str | None) -> None:
    """Write a `system/handler` at `pattern`, as a tree write would.

    ⚠ **No grant is written**, which is the whole point: this is what a party
    with tree write at the path produces, and it is byte-identical to what
    `register` produces apart from the grant beside it.
    """
    data = {"interface": f"system/handler/{pattern}"}
    if expression_path is not None:
        data["expression_path"] = expression_path
    peer.emit_pathway.emit(
        pattern, Entity(type="system/handler", data=data),
        EmitContext.bootstrap(),
    )


def test_an_entity_native_handler_with_no_grant_is_refused(peer) -> None:
    """The row go's check set scored red here, and it was right.

    *"expected 403 with no handler grant, got status 200."* We had built
    §7.1's gate, then deleted it on 2026-10-14 under B-2 — correctly, for the
    handler class B-2 names, and too widely.
    """
    _bind_handler(peer, "app/native", expression_path="app/native/expr")

    authorized = peer._authorize_handler_grant("app/native")

    assert not isinstance(authorized, tuple), (
        "an entity-native handler with no grant entity was admitted with an "
        "empty authority. Being able to write a tree path would then mean "
        "being able to install code that runs with every caller's authority "
        "(SA-PY-92, B DRAFT 4)"
    )
    assert authorized.status == 403
    assert authorized.code == "permission_denied", (
        f"the refusal carries {authorized.code!r}; §6.8's landed *absent or "
        f"invalid is `permission_denied`* is kept for this class"
    )


def test_a_compiled_own_handler_with_no_grant_still_admits_nothing(peer) -> None:
    """B-2's exception, undisturbed — and this is the half that bites.

    ⛔ **Removing the empty own-handler grant without this arm took 311
    integration rows down at this seat**, the same shape as revision 14's 174
    and go's 56: `system/tree`, `system/query` and `system/type` declare a
    `max_scope` and nothing else, so under F107 they get **no grant**, and a
    refusal here refuses the peer's own built-ins.

    The authority returned is empty — never a wildcard — so what still works
    is exactly what §6.8 says should: the serve bound, intersected with the
    caller's own capability.
    """
    _bind_handler(peer, "app/compiled", expression_path=None)

    authorized = peer._authorize_handler_grant("app/compiled")

    assert isinstance(authorized, tuple), (
        f"a compiled own handler with no grant was refused ({authorized}); "
        f"B-2's exception is what makes the no-grant rule survivable"
    )
    grant, _grant_hash = authorized
    assert grant == {"grants": []}, (
        f"the absent grant resolved to {grant!r} rather than the empty "
        f"authority — a fallback grant handed over because the entity was "
        f"absent inverts the security model"
    )


def test_an_entity_native_handler_with_its_grant_dispatches(peer) -> None:
    """The positive control: `register` writes the grant, and it is admitted.

    Without this row the one above is satisfied by a peer that refuses every
    entity-native handler, which would make `register` useless rather than
    safe.
    """
    _bind_handler(peer, "app/native", expression_path="app/native/expr")
    token = Entity(
        type="system/capability/token",
        data={
            "grants": [g.to_dict() for g in [
                Grant.create(handlers=["*"], operations=["*"], resources=["/*/*"]),
            ]],
            "granter": peer._get_local_identity_hash(),
            "grantee": peer._get_local_identity_hash(),
            "created_at": int(time.time() * 1000) - 1_000,
        },
    )
    peer.content_store.put(token)
    _record_issued(peer, token)
    grant_entity, sig_entity, identity = build_signed_handler_grant(
        peer.keypair,
        [],  # an empty scope is legitimate; §6.8's pure-functional handler
        expires_at=int(time.time() * 1000) + 3_600_000,
        minted_under=token.compute_hash(),
    )
    emit_ctx = EmitContext.bootstrap()
    peer.content_store.put(identity)
    peer.emit_pathway.emit(
        "system/capability/grants/app/native", grant_entity, emit_ctx,
    )
    peer.emit_pathway.emit(
        grant_signature_path(grant_entity.compute_hash()), sig_entity, emit_ctx,
    )

    authorized = peer._authorize_handler_grant("app/native")

    assert isinstance(authorized, tuple), (
        f"an entity-native handler WITH its grant was refused "
        f"({authorized}) — the refusal is about absence, not about the class"
    )


def test_the_discriminator_reads_the_tree_not_the_registry(peer) -> None:
    """A compiled handler bound in the registry and absent from the tree.

    ⚠ The discriminator has to be durable state. A party writing a handler
    entity into the tree appears in **no** registry, so a check that consulted
    the registry would answer *"not entity-native"* for exactly the installs
    it exists to catch.
    """
    peer.handlers.register("app/registry-only", _noop)

    assert peer._handler_is_entity_native("app/registry-only") is False
    assert peer._handler_is_entity_native("app/nothing-here") is False

    _bind_handler(peer, "app/native", expression_path="app/native/expr")
    assert peer._handler_is_entity_native("app/native") is True
