"""S-10's *"a handler that stores authority for later"* — shared.

> *"A handler that stores authority for later **persists exactly what
> verifying it later needs** — each link, each link's verified signature, and
> the `system/peer` of each granter and grantee — and nothing else from
> `included`, decided against **durable state**, not the request's view."*

.. rubric:: Why this is shared rather than one handler's private helper

S-10 named `EXTENSION-CONTINUATION`'s `install` as *"the first"* such handler,
with SUBSCRIPTION's and COMPUTE's as the companions. **Revision 14 adds two
more and they are not extensions:** S-15 rule 3 records the caller's presented
capability as a handler grant's (or a policy entry's) `parent`, and *"the
token's chain is persisted so the reader can answer after the request"*.
Dispatch then reads that `parent` from **durable state** — a `parent` a caller
could satisfy by carrying it is a parent that bounds nothing.

So `register` and `configure` are now storing authority for later, in exactly
S-10's sense, and this was `continuation._persist_chain_proof`.

⚠ **Three handlers, one implementation, deliberately.** The decision of *what
to keep* has two traps and go paid for both:

1. **It reads the DURABLE store, never the request's view.** go's first fix
   bound nothing, because it asked *"already bound?"* through the request's own
   view — where the request's own request-scoped signatures read as already
   bound. :func:`request_entity` is for **resolving** what the caller
   supplied; `content_store.has` is for deciding what we have already
   committed to. Confusing the two is silent.
2. **A signature is bound only after it verifies** (S-10 again), which is why
   this goes through `bind_verified_signature` rather than writing the slot.

A second copy of this logic is a second chance to get either wrong.
"""

from __future__ import annotations

import logging
from typing import Any

from entity_core.handlers.context import HandlerContext
from entity_core.protocol.entity import Entity

logger = logging.getLogger(__name__)

Hash = bytes

__all__ = [
    "find_request_signature",
    "persist_chain_proof",
    "request_entity",
]


def request_entity(ctx: HandlerContext, h: Hash) -> Entity | None:
    """An entity by hash: this **request's view** first, then the store.

    Under core rev 7 R-1 an inbound EXECUTE's `included` is request-scoped —
    verified, resolvable for this dispatch, and persisted nowhere — so the
    content store alone no longer answers *"did the caller supply this"*. A
    store-only read reports a well-formed cross-peer install as
    *"capability not found"*, which reads as a caller error on a request
    nobody got wrong.
    """
    key = bytes(h)
    carried = (ctx.included or {}).get(key)
    if isinstance(carried, dict):
        try:
            return Entity.from_dict(carried)
        except Exception:
            pass
    return ctx.emit_pathway.content_store.get(key)


def persist_chain_proof(
    ctx: HandlerContext, chain: list[dict[str, Any]],
) -> None:
    """Keep what a **deferred** verification of ``chain`` will need (rev 7 R-1).

    For every link: the `system/peer` of each party it names (its granter or
    granters, and its grantee), and the granter's signature over the link —
    **verified before it binds** (S-10). The signature goes through
    :func:`bind_verified_signature`, which is also what stores its signer's
    identity, so the same rule applies here as at ingestion.

    ⭐ **And the decision of what to keep reads the DURABLE store, never the
    request's view.** This is go's second trap and the one that cost them a
    run: their first fix bound nothing, because it asked *"already bound?"*
    through the request's own view, where the request's request-scoped
    signatures read as bound. ``request_entity`` is for *resolving* what the
    caller supplied; ``content_store.has`` is for deciding what we have
    already committed to, and the two must not be confused.
    """
    from entity_core.capability.token import get_multi_granter
    from entity_core.crypto.identity import peer_id_from_identity_entity
    from entity_core.protocol.signature_binding import bind_verified_signature

    store = ctx.emit_pathway.content_store
    tree = ctx.emit_pathway.entity_tree

    def _identity_for(hash_value: bytes) -> dict[str, Any] | None:
        ent = request_entity(ctx, hash_value)
        if ent is None or ent.type != "system/peer":
            return None
        return {"data": ent.data}

    for link_dict in chain:
        try:
            link = Entity.from_dict(link_dict)
        except Exception:
            continue
        link_hash = link.compute_hash()
        link_data = link.data or {}

        signers: list[bytes] = []
        granter = link_data.get("granter")
        multi = get_multi_granter(granter)
        if multi is not None:
            signers = [
                bytes(s) for s in multi.signers
                if isinstance(s, (bytes, bytearray)) and s
            ]
        elif isinstance(granter, (bytes, bytearray)) and granter:
            signers = [bytes(granter)]

        named = list(signers)
        grantee = link_data.get("grantee")
        if isinstance(grantee, (bytes, bytearray)) and grantee:
            named.append(bytes(grantee))

        for party in named:
            # Durable store, deliberately: *"do we already hold it"*.
            if store.has(party):
                continue
            identity = request_entity(ctx, party)
            if identity is not None and identity.type == "system/peer":
                ctx.emit_pathway.put_content_only(identity)

        for signer in signers:
            identity = _identity_for(signer)
            if identity is None:
                continue
            signer_peer_id = peer_id_from_identity_entity(identity)
            if not signer_peer_id:
                continue
            signature = find_request_signature(ctx, link_hash, signer)
            if signature is None:
                continue
            outcome = bind_verified_signature(
                signature, signer_peer_id, link_hash, tree, store,
                _identity_for,
            )
            if not outcome.bound:
                logger.debug(
                    "continuation install did not keep a chain signature at "
                    "%s: %s", outcome.path, outcome.reason,
                )


def find_request_signature(
    ctx: HandlerContext, target_hash: bytes, signer_hash: bytes,
) -> Entity | None:
    """A `system/signature` over ``target_hash`` by ``signer_hash``.

    The request's view first, then the signer's invariant pointer — the
    order `find_signature_by_signer` uses, and the only order that works
    while a chain's signatures are request-scoped.
    """
    from entity_core.capability.delegation import find_signature_by_signer
    from entity_core.crypto.identity import peer_id_from_identity_entity
    from entity_core.utils.path import invariant_signature_path

    carried = find_signature_by_signer(
        target_hash, signer_hash, ctx.included or {},
    )
    if isinstance(carried, dict):
        try:
            return Entity.from_dict(carried)
        except Exception:
            pass
    identity = request_entity(ctx, signer_hash)
    if identity is None or identity.type != "system/peer":
        return None
    signer_peer_id = peer_id_from_identity_entity({"data": identity.data})
    if not signer_peer_id:
        return None
    bound = ctx.emit_pathway.entity_tree.get(
        invariant_signature_path(signer_peer_id, target_hash),
    )
    if not isinstance(bound, (bytes, bytearray)) or not bound:
        return None
    return ctx.emit_pathway.content_store.get(bytes(bound))
