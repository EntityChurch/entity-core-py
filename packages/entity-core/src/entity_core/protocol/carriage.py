"""S-10 rev 9 — **an operation that binds an entity binds the signatures
carried over it**, and carrying alone binds nothing.

> *"Carrying a thing persists nothing `[MUST]`. … **A signature is persisted
> only as part of an effect:** an operation that binds an entity also binds
> the verified signatures its `included` carries over that entity — the
> caller's capability for the operation authorizes both, and the statement
> goes on counting (§7.8 (a))."*

.. rubric:: Why this needs a seam at all

Before revision 9 the question did not arise: landed §6.5 bound **every**
signature in any received envelope's `included` *"before any handler is
selected"*, so a signature's binding had nothing to do with any operation.
That was the R-1 hole — a durable write per signature for any authenticated
caller — and revisions 7 and 8 narrowed it with a condition (a chain rooted
at a party the operator chose, a quota, a reference bound for solicited
envelopes). Revision 9 removes the unconditional write instead, and
reattaches signature persistence to **the effect that justifies it**.

So the binding has to happen where an entity is bound, and in `entity-core`
that is :meth:`EmitPathway.emit` — reached by every handler, the tree handler
included, and by merge and revision. go put the same rule at
`HandlerContext.TreeSet` → `bindCarriedSignatures`.

.. rubric:: Why a context variable and not a parameter

An `EmitPathway` is shared by every request on a peer, and `emit()` is called
from deep inside handler code that has no idea a request's `included` exists.
Threading the map through every write path would mean touching every handler
— and **missing one would be silent**, which is the failure mode this whole
area keeps producing. A contextvar set once around the handler call covers
every write the handler makes, including writes made by handlers it
sub-dispatches to, and it is correct under `asyncio` because a task inherits
its creator's context and each request runs in its own task.

⚠ **Only the scope is in the contextvar, never a decision.** The hook asks
*"was an entity bound, and does this request carry a verified signature over
it"*; the verification is still
:func:`~entity_core.protocol.signature_binding.bind_verified_signature`'s,
so S-10's verify-then-bind order and *"a verified binding is never
displaced"* are untouched.
"""

from __future__ import annotations

import logging
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any, Iterator

logger = logging.getLogger(__name__)

__all__ = [
    "CarriageBindingHook",
    "CarriageScope",
    "carriage_scope",
    "current_carriage",
]

SIGNATURE_TYPE = "system/signature"
PEER_TYPE = "system/peer"


@dataclass
class CarriageScope:
    """One request's carried entities, and the re-entrancy guard."""

    #: content hash → entity dict, as the request carried it.
    included: dict[bytes, dict[str, Any]]
    #: Set while the hook is binding, so the binds it makes do not recurse.
    binding: bool = False
    #: Targets already bound in this request, so a handler that writes the
    #: same entity twice does not re-walk `included` per write.
    done: set[bytes] = field(default_factory=set)


_CURRENT: ContextVar[CarriageScope | None] = ContextVar(
    "entity_core_carriage_scope", default=None,
)


def current_carriage() -> CarriageScope | None:
    """The carriage scope of the request being dispatched, if any."""
    return _CURRENT.get()


@contextmanager
def carriage_scope(
    included: dict[bytes, dict[str, Any]] | None,
) -> Iterator[CarriageScope | None]:
    """Make ``included`` the carriage scope for the duration of the block.

    A scope is installed even for an **empty** `included`, so that the hook's
    *"is there a request in front of me"* test and its *"does it carry
    anything"* test stay separate questions: an internally-synthesised
    dispatch has no scope at all, and a request that simply carried nothing
    has an empty one.
    """
    if included is None:
        yield None
        return
    scope = CarriageScope(included=included)
    token = _CURRENT.set(scope)
    try:
        yield scope
    finally:
        _CURRENT.reset(token)


class CarriageBindingHook:
    """Internal emit hook: bind the carried signatures over a bound entity.

    Registered once per peer, inline on `emit()`. The first two tests are a
    contextvar read and a set membership, so a peer with no request in flight
    — startup, a republish, an internal dispatch — pays almost nothing.
    """

    def __init__(self, peer: Any) -> None:
        self._peer = peer

    def on_change_sync(self, event: Any) -> int | None:
        scope = _CURRENT.get()
        if scope is None or scope.binding or not scope.included:
            return None

        bound_hash = getattr(event, "hash", None)
        if not isinstance(bound_hash, (bytes, bytearray)) or not bound_hash:
            return None
        target = bytes(bound_hash)
        if target in scope.done:
            return None

        entity = getattr(event, "entity", None)
        etype = getattr(entity, "type", None)
        if etype in (SIGNATURE_TYPE, PEER_TYPE):
            # A signature's own binding is this hook's output, and a
            # `system/peer` bound as an operation's effect is the party
            # record, not a statement about one. Neither is a target that
            # carried signatures attach to.
            return None

        carried = self._signatures_over(scope, target)
        if not carried:
            scope.done.add(target)
            return None

        scope.binding = True
        try:
            for sig_dict in carried:
                self._bind_one(scope, sig_dict, target)
        finally:
            scope.binding = False
            scope.done.add(target)
        return None

    @staticmethod
    def _signatures_over(
        scope: CarriageScope, target: bytes,
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for entity_dict in scope.included.values():
            if not isinstance(entity_dict, dict):
                continue
            if entity_dict.get("type") != SIGNATURE_TYPE:
                continue
            sig_target = (entity_dict.get("data") or {}).get("target")
            if (
                isinstance(sig_target, (bytes, bytearray))
                and bytes(sig_target) == target
            ):
                out.append(entity_dict)
        return out

    def _bind_one(
        self, scope: CarriageScope, sig_dict: dict[str, Any], target: bytes,
    ) -> None:
        from entity_core.crypto.identity import peer_id_from_identity_entity
        from entity_core.protocol.entity import Entity
        from entity_core.protocol.signature_binding import (
            bind_verified_signature,
        )

        try:
            sig_entity = Entity.from_dict(sig_dict)
        except (KeyError, TypeError):
            return
        signer = (sig_dict.get("data") or {}).get("signer")
        if not isinstance(signer, (bytes, bytearray)) or not signer:
            return
        signer = bytes(signer)

        def _identity_for(signer_hash: bytes) -> dict[str, Any] | None:
            """The signer's identity, **request first, then the store.**

            Request first because under rev 9 the identity a signature is by
            is usually carried beside it and is nowhere else: carriage stores
            nothing, so a store-only resolution of a first-contact signer
            fails and the statement the operation just authorized would not
            be bound.
            """
            carried = scope.included.get(bytes(signer_hash))
            if isinstance(carried, dict) and carried.get("type") == PEER_TYPE:
                return {"data": carried.get("data")}
            stored = self._peer.content_store.get(bytes(signer_hash))
            if stored is not None and stored.type == PEER_TYPE:
                return {"data": stored.data}
            return None

        identity = _identity_for(signer)
        if identity is None:
            return
        signer_peer_id = peer_id_from_identity_entity(identity)
        if not signer_peer_id:
            return

        outcome = bind_verified_signature(
            sig_entity,
            signer_peer_id,
            target,
            self._peer.emit_pathway.entity_tree,
            self._peer.content_store,
            _identity_for,
        )
        if not outcome.bound:
            # Not an error: a carried signature that does not verify, or one
            # whose slot already holds a verified binding, is exactly what
            # S-10 says to leave alone. Logged at debug because on a busy
            # connection the common case is a **re-carry** of a signature
            # already bound, which K-34 requires to leave the slot
            # unchanged.
            logger.debug(
                "S-10: carried signature not bound at %s: %s",
                outcome.path, outcome.reason,
            )
