"""A handler's own grant, on a pathway with no peer behind it.

Core `-C` Am. 8 §14 (G-10c-R1): a hook, sweep, timer or recovery writes under
its handler's grant, judged by :mod:`entity_core.storage.own_code`. A built
peer installs its dispatch resolver on the pathway at build; a fixture that
drives an extension over a bare ``EmitPathway`` has none, so the extension's
own code writes nothing — which is the point, and why such a fixture must say
what grant the handler holds.

:func:`grant_own_code` mints the grant the peer would (the built-in's declared
``internal_scope`` unless ``grants`` names another), binds it and its signature
where ``Peer._create_handler_grants`` binds them, and installs a resolver that
verifies it as dispatch does (``verify_handler_grant``).
"""

from __future__ import annotations

from typing import Any

from entity_core.capability.builtin_scopes import declared_scopes_for
from entity_core.capability.grant_signing import (
    GrantValidationError,
    build_signed_handler_grant,
    grant_signature_path,
    verify_handler_grant,
)
from entity_core.crypto.identity import Keypair
from entity_core.storage.emit import EmitContext, EmitPathway
from entity_core.storage.own_code import grant_path


def _resolver(pathway: EmitPathway, local_identity_hash: bytes):
    def resolve(pattern: str) -> dict[str, Any] | None:
        tree, store = pathway.entity_tree, pathway.content_store
        h = tree.get(tree.normalize_uri(grant_path(pattern)))
        grant = store.get(h) if h else None
        if grant is None:
            return None
        sig_h = tree.get(tree.normalize_uri(grant_signature_path(h)))
        granter = grant.data.get("granter")
        try:
            verify_handler_grant(
                grant, store.get(sig_h) if sig_h else None,
                store.get(granter) if isinstance(granter, bytes) else None,
                local_identity_hash,
            )
        except GrantValidationError:
            return None
        return grant.data
    return resolve


def grant_own_code(
    pathway: EmitPathway,
    keypair: Keypair,
    pattern: str,
    grants: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Bind ``pattern``'s own grant on ``pathway`` and return its data."""
    if grants is None:
        found = declared_scopes_for(pattern)
        own = found[1] if found else None
        grants = [g.to_dict() for g in own or []]
    grant, signature, identity = build_signed_handler_grant(keypair, grants)
    ctx = EmitContext.bootstrap()
    pathway.content_store.put(identity)
    pathway.emit(grant_signature_path(grant.compute_hash()), signature, ctx)
    pathway.emit(grant_path(pattern), grant, ctx)
    pathway.handler_grant_resolver = _resolver(pathway, identity.compute_hash())
    return grant.data
