"""A ``dispatch_capability`` that verifies at the host which stores it.

EXTENSION-CONTINUATION §3.6 step 5, §4.2, §4.3: a continuation's stored
dispatch capability is verified at install and at every advance — chain,
signatures, a root this peer recognizes, validity, revocation — and its
grantee is the host that dispatches it (§4.2 (iii)). Before T8 the handler
verified nothing, and fixtures across the suite stored an unsigned token with
no granter and no grantee, which is exactly the shape the fix now refuses.

These helpers mint what a legitimate local continuation holds, and put it
where install would have kept it: each link and each party's identity in the
content store, each link's signature at its invariant pointer.
"""

from __future__ import annotations

from typing import Any

from entity_core.capability.issuance import issuance_record_path
from entity_core.crypto.identity import Keypair
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.utils.path import invariant_signature_path

#: Every handler, every operation, every path in the HOST's namespace — the
#: permissive grant most fixtures used, kept local rather than ``/*/*``.
ALL_LOCAL = [{
    "handlers": {"include": ["*"]},
    "resources": {"include": ["*"]},
    "operations": {"include": ["*"]},
}]


def host_grants(host: Keypair) -> list[dict]:
    """``ALL_LOCAL`` spelled absolutely. A delegated link's bare patterns are
    read in ITS granter's frame (§PR-8), so a chain through an installer
    names the host's namespace explicitly or its leaf is not an attenuation."""
    return [{
        "handlers": {"include": ["*"]},
        "resources": {"include": [f"/{host.peer_id}/*"]},
        "operations": {"include": ["*"]},
    }]


def identity_hash(keypair: Keypair) -> bytes:
    return create_identity_entity(keypair).compute_hash()


def put_signed_cap(
    emit_pathway: Any,
    signer: Keypair,
    *,
    grantee: bytes,
    grants: list[dict] | None = None,
    parent: bytes | None = None,
    **extra: Any,
) -> bytes:
    """A capability granted by ``signer``, kept as install keeps one."""
    data: dict[str, Any] = {
        "grants": ALL_LOCAL if grants is None else grants,
        "granter": identity_hash(signer),
        "grantee": grantee,
        "created_at": 0,
        **extra,
    }
    if parent is not None:
        data["parent"] = parent
    cap = Entity(type="system/capability/token", data=data)
    store = emit_pathway.content_store
    tree = emit_pathway.entity_tree
    cap_hash = store.put(cap)
    store.put(create_identity_entity(signer))
    sig = create_signature_entity(signer, cap_hash, identity_hash(signer))
    tree.set(
        tree.normalize_uri(invariant_signature_path(signer.peer_id, cap_hash)),
        store.put(sig),
    )
    if parent is None:
        # -K §5.1: a root is honored only while its issuer holds its record,
        # and the operation that signs it writes one. A fixture that signs a
        # root by hand stands in for that operation, so it writes the record
        # too (go's `recordLocalRoots`). A record of a root this peer did not
        # sign authorizes nothing, so recording a foreign root here changes
        # no verdict.
        tree.set(tree.normalize_uri(issuance_record_path(cap_hash)), cap_hash)
    return cap_hash


def host_dispatch_cap(
    emit_pathway: Any, host: Keypair, grants: list[dict] | None = None, **extra: Any,
) -> bytes:
    """Rooted at the host and granted to it: a system-created continuation's
    capability (§3.2), whose writer is the host itself."""
    return put_signed_cap(
        emit_pathway, host, grantee=identity_hash(host), grants=grants, **extra,
    )


def delegated_dispatch_cap(
    emit_pathway: Any, host: Keypair, installer: Keypair, grants: list[dict] | None = None,
) -> bytes:
    """§4.2's local shape: rooted at the host, the installer in-chain as the
    leaf granter, granted back to the host that dispatches it."""
    grants = host_grants(host) if grants is None else grants
    root = put_signed_cap(
        emit_pathway, host, grantee=identity_hash(installer), grants=grants,
    )
    return put_signed_cap(
        emit_pathway, installer, grantee=identity_hash(host), grants=grants, parent=root,
    )


def carry(ctx: Any, emit_pathway: Any, cap_hash: bytes) -> bytes:
    """Carry a capability in the request, as a wire installer must.

    Core §6.5, restated by -L L5: *"a capability that is not carried and is
    named only by hash is not presented"* — so ``install`` admits its
    ``dispatch_capability`` from ``included`` only, and a fixture that only
    *holds* it is installing a capability nobody presented.
    """
    entity = emit_pathway.content_store.get(cap_hash)
    assert entity is not None, "carry() needs the capability minted first"
    ctx.included = {**(ctx.included or {}), cap_hash: entity.to_dict()}
    return cap_hash


def bind_as_installed(emit_pathway: Any, uri: str, entity: Entity, emit_ctx: Any) -> Any:
    """Bind a continuation as ``install`` would: the record AND its proof.

    binding-admits Am. 7 §20.1: an advance arms only a record its validating
    operation wrote. A fixture that binds a continuation directly stands in for
    an install whose checks passed, so it records the same proof; a row whose
    point is a PLANTED record binds with a plain ``emit`` instead.
    """
    from entity_handlers._armed import arm_continuation

    full_uri = emit_pathway.entity_tree.normalize_uri(uri)
    result = emit_pathway.emit(full_uri, entity, emit_ctx)
    arm_continuation(emit_pathway, full_uri, entity)
    return result
