"""Fixture plumbing for the IDENTITY/QUORUM companion rounds.

⚠ **This exists because the DRAFT 13 and DRAFT 14 row files each carry their
own copy of it**, with a header saying so (*"the DRAFT 13 module's, so a row
reads the same at both"*). DRAFT 15 and 16 would have been the third and fourth
copies, and four copies of a quorum builder is four places for a fixture to
drift from the thing it is supposed to reproduce. The older files are left
alone — rewriting a passing row file to prove a point is how a round loses a
day — and every new row file imports from here.

What a caller gets: a context, the bootstrap/sign/bind primitives, quorum and
publish builders, and the two request helpers for the operations this round
changes (`process_attestation` by path, per item 59).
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
from entity_handlers.attestation import make_attestation
from entity_handlers.identity import (
    KIND_IDENTITY_CERT,
    identity_handler,
)
from entity_handlers.quorum import (
    KIND_QUORUM_PUBLISH,
    KIND_QUORUM_UPDATE,
    QUORUM_TYPE,
    QuorumExtension,
    quorum_entity_path,
    quorum_event_path,
)
from tests.own_code_grants import grant_own_code

__all__ = [
    "Ctx",
    "bind_peer",
    "bind_publish",
    "body",
    "bootstrap",
    "cert",
    "configure",
    "grant",
    "lifecycle",
    "handler_ctx",
    "make_ctx",
    "process",
    "process_by_path",
    "publish_entity",
    "quorum",
    "revoke_event",
    "sign",
    "signer",
    "update",
    "where_bound",
]


@dataclass
class Ctx:
    keypair: Keypair
    pathway: EmitPathway
    handler: HandlerContext
    quorum_ext: QuorumExtension


def make_ctx(*, pattern: str = "system/identity") -> Ctx:
    keypair = Keypair.generate()
    pathway = EmitPathway(ContentStore(), EntityTree(keypair.peer_id))
    # IDENTITY's own code (arrival pass, sweeps, cascades) writes under
    # IDENTITY's grant (core -C Am. 8 §14); a peer mints it at build.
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
    quorum_ext.initialize(
        ExtensionContext(keypair=keypair, emit_pathway=pathway),
    )
    return Ctx(
        keypair=keypair, pathway=pathway, handler=handler,
        quorum_ext=quorum_ext,
    )


def handler_ctx(
    ctx: Ctx, *, pattern: str = "system/identity",
    grant_spec: dict[str, Any] | None = None,
    resource_targets: list[str] | None = None,
) -> HandlerContext:
    """A second handler context over the same pathway — a different caller."""
    hc = HandlerContext(
        local_peer_id=ctx.keypair.peer_id,
        remote_peer_id=ctx.keypair.peer_id,
        handler_grant=grant_spec or {},
        caller_capability=grant_spec or {},
        # With no grant_spec this context presents nothing, and the rows that
        # build it so mean the peer's own act (core -C Amendment 1).
        origin=DispatchOrigin.PEER,
        emit_pathway=ctx.pathway,
        handler_pattern=pattern,
        keypair=ctx.keypair,
    )
    if resource_targets is not None:
        hc.resource_targets = resource_targets
    return hc


def bootstrap(pathway: EmitPathway, path: str, entity: Entity) -> bytes:
    return pathway.emit(path, entity, EmitContext.bootstrap()).hash


def signer(seed: int) -> tuple[Keypair, bytes]:
    kp = Keypair.from_seed(seed.to_bytes(32, "little"))
    return kp, create_identity_entity(kp).compute_hash()


def bind_peer(pathway: EmitPathway, kp: Keypair) -> bytes:
    identity = create_identity_entity(kp)
    bootstrap(pathway, f"system/peer/identity/{kp.peer_id}", identity)
    return identity.compute_hash()


def sign(
    pathway: EmitPathway, kp: Keypair, signer_hash: bytes, target_hash: bytes,
) -> bytes:
    """Bind ``kp``'s signature over ``target_hash`` at the §3.5 pointer."""
    sig = create_signature_entity(kp, target_hash, signer_hash)
    bootstrap(
        pathway, f"/{kp.peer_id}/system/signature/{target_hash.hex()}", sig,
    )
    return sig.compute_hash()


def quorum(
    pathway: EmitPathway, signers: list[bytes], threshold: int,
    *, salt: int | None = None,
) -> bytes:
    data: dict[str, Any] = {"signers": signers, "threshold": threshold}
    if salt is not None:
        data["name"] = f"q{salt}"
    entity = Entity(type=QUORUM_TYPE, data=data)
    q_id = entity.compute_hash()
    bootstrap(pathway, quorum_entity_path(q_id), entity)
    return q_id


def update(
    pathway: EmitPathway, quorum_id: bytes,
    new_signers: list[bytes], new_threshold: int,
    *, supersedes: bytes | None = None,
) -> Entity:
    att = make_attestation(
        attesting=quorum_id, attested=quorum_id,
        properties={
            "kind": KIND_QUORUM_UPDATE,
            "new_signers": new_signers,
            "new_threshold": new_threshold,
        },
        supersedes=supersedes,
    )
    bootstrap(pathway, quorum_event_path(quorum_id, att.compute_hash()), att)
    return att


def publish_entity(
    quorum_id: bytes, signers: list[bytes], threshold: int,
    *, supersedes: bytes | None = None, published_handle: bytes | None = None,
    salt: int | None = None,
) -> Entity:
    props: dict[str, Any] = {
        "kind": KIND_QUORUM_PUBLISH,
        "signers": signers,
        "threshold": threshold,
    }
    if published_handle is not None:
        props["published_handle"] = published_handle
    if salt is not None:
        # A distinct payload, so two publishes naming the same set are two
        # entities. ⚠ go's §6 trap, twice over: *"a first publish with the
        # same quorum, signers, threshold and handle as the cached one IS the
        # cached one"* — same content, same hash — so a row that cannot build
        # two distinct same-set publishes cannot see what it is testing.
        props["consumer_tag"] = f"t{salt}"
    return make_attestation(
        attesting=quorum_id, attested=quorum_id,
        properties=props, supersedes=supersedes,
    )


def bind_publish(
    pathway: EmitPathway, quorum_id: bytes,
    signers: list[bytes], threshold: int,
    *, supersedes: bytes | None = None, published_handle: bytes | None = None,
    salt: int | None = None,
) -> Entity:
    att = publish_entity(
        quorum_id, signers, threshold, supersedes=supersedes,
        published_handle=published_handle, salt=salt,
    )
    bootstrap(pathway, quorum_event_path(quorum_id, att.compute_hash()), att)
    return att


def cert(
    pathway: EmitPathway,
    *,
    attesting: bytes,
    attested: bytes,
    function: str,
    mode: str,
    path: str,
    signers: list[tuple[Keypair, bytes]] | None = None,
    supersedes: bytes | None = None,
) -> Entity:
    """A bound `identity-cert`, signed by each ``(keypair, signer_hash)``."""
    att = make_attestation(
        attesting=attesting, attested=attested,
        properties={
            "kind": KIND_IDENTITY_CERT,
            "function": function,
            "mode": mode,
        },
        supersedes=supersedes,
    )
    bootstrap(pathway, path, att)
    for kp, signer_hash in signers or []:
        sign(pathway, kp, signer_hash, att.compute_hash())
    return att


def where_bound(ctx: Ctx, att: Entity) -> str | None:
    """Where ``att`` is bound, or None.

    ⭐ **Companion item 59 makes this the request.** `process_attestation`'s
    resource is *"the attestation's stored path"*, and the attestation is the
    entity bound there — so a fixture holding an entity and no path has nothing
    to ask with.
    """
    h = att.compute_hash()
    for uri, bound in ctx.pathway.entity_tree.all_bindings():
        if bound == h:
            return uri
    return None


def process_by_path(
    ctx: Ctx, path: str, *, params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """`process_attestation` as item 59 rules it: the path is the request.

    ``params`` is for rows that assert params are **ignored**; it defaults to
    empty, which is what a conforming caller sends.
    """
    hc = handler_ctx(ctx, resource_targets=[path])
    return asyncio.run(identity_handler(
        "system/identity", "process_attestation",
        {"data": params or {}}, hc,
    ))


def process(ctx: Ctx, att: Entity) -> dict[str, Any]:
    """`process_attestation` for an attestation the fixture has bound."""
    path = where_bound(ctx, att)
    assert path is not None, (
        "item 59: process_attestation names a bound path, so the fixture must "
        "bind the attestation before asking"
    )
    return process_by_path(ctx, path)


def configure(
    ctx: Ctx, trusts_quorum: bytes,
    *, controller_grants: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """`:configure`, which is how a fixture gets a `trusts_quorum`.

    ⚠ **A reader with no `peer-config` is not an agent of any identity**, so
    item 55's first anchor row does not exist for it and every lifecycle event
    falls through to the contacts entry. A row that means *"at the identity's
    own agents"* must configure, or it is testing the contact case.
    """
    return asyncio.run(identity_handler(
        "system/identity", "configure",
        {"data": {
            "trusts_quorum": trusts_quorum,
            "controller_grants": controller_grants
            if controller_grants is not None
            else [{"path": "test/*", "ops": ["read", "write"]}],
        }},
        handler_ctx(ctx),
    ))


def lifecycle(
    pathway: EmitPathway,
    *,
    kind: str,
    attesting: bytes,
    attested: bytes,
    target_cert: Entity,
    old_handle: bytes | None = None,
    signers: list[tuple[Keypair, bytes]] | None = None,
    bind: bool = True,
) -> Entity:
    """A lifecycle event (recovery / retirement / handoff) over ``target_cert``.

    Bound at the target's own audience tier, leaf-keyed by its own hash, which
    is what `canonical_storage_path` resolves for a lifecycle kind.
    """
    props: dict[str, Any] = {
        "kind": kind, "target_cert": target_cert.compute_hash(),
    }
    if old_handle is not None:
        props["old_handle"] = old_handle
    att = make_attestation(
        attesting=attesting, attested=attested, properties=props,
    )
    if bind:
        from entity_handlers.identity import (
            CERT_SEGMENT,
            cert_internal_path,
            cert_public_path,
            encode_hash_segment,
        )
        target_h = target_cert.compute_hash()
        tree_target = (
            cert_public_path(target_h)
            if (target_cert.data.get("properties") or {}).get("mode")
            == "public"
            else cert_internal_path(target_h)
        )
        prefix = tree_target.rsplit(f"/{CERT_SEGMENT}/", 1)[0]
        bootstrap(
            pathway,
            f"{prefix}/{CERT_SEGMENT}/"
            f"{encode_hash_segment(att.compute_hash())}",
            att,
        )
    for kp, signer_hash in signers or []:
        sign(pathway, kp, signer_hash, att.compute_hash())
    return att


def revoke_event(
    pathway: EmitPathway, event: Entity, quorum_id: bytes,
    *, signers: list[tuple[Keypair, bytes]],
) -> Entity:
    """A bound revocation of a quorum's own event, signed by the set that
    event installed.

    ⚠ **Item 29: a revocation of event E is judged over E's OWN set** — *"the
    set that update installed. The set an update replaced cannot revoke it."*
    So the signers here are the publish's own `signers`, not the quorum's
    current set, and a fixture that signs with the wrong one is testing
    nothing.
    """
    rev = make_attestation(
        attesting=quorum_id, attested=event.compute_hash(),
        properties={
            "kind": "revocation", "target_cert": event.compute_hash(),
        },
    )
    bootstrap(
        pathway, quorum_event_path(quorum_id, rev.compute_hash()), rev,
    )
    for kp, h in signers:
        sign(pathway, kp, h, rev.compute_hash())
    return rev


def body(result: dict[str, Any]) -> dict[str, Any]:
    return (result.get("result") or {}).get("data") or {}


def grant(
    handlers: list[str], operations: list[str], resources: list[str],
) -> dict[str, Any]:
    return {"grants": [{
        "handlers": {"include": handlers},
        "operations": {"include": operations},
        "resources": {"include": resources},
    }]}


def mark_configured(pathway: Any) -> None:
    """Leave ``configure``'s proof on the `peer_config` bound now.

    binding-admits Am. 9 §22.2 (IDENTITY-CONFIG-PLANT-1): only a record
    ``configure`` wrote arms the mint or anchors recognition. A fixture that
    binds a `peer_config` directly stands in for a configure, so it records the
    same proof; a row whose point is a PLANTED record does not call this.
    """
    from entity_handlers.identity import (
        _PEER_CONFIG_ARMED_KIND,
        PEER_CONFIG_PATH,
        _peer_config_generation,
    )

    tree = pathway.entity_tree
    full = tree.normalize_uri(PEER_CONFIG_PATH)
    config = pathway.content_store.get(tree.get(full))
    pathway.armed_records.arm(_PEER_CONFIG_ARMED_KIND, full, _peer_config_generation(config))
