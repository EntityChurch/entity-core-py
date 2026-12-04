"""Carrying persists nothing, without exception — core §6.5, C item 3.

**Replaces `test_si11_dispatcher.py`**, which asserted IDENTITY §6.2's SI-11
*dispatcher-level signature ingestion*: *"signatures from `envelope.included`
MUST be bound at V7 invariant pointer paths before any handler body
executes."* Post-`0.8.3.30` C removes that bullet outright — not to a MAY —
and the reason is not storage hygiene:

> *"Auto-binding wrote at paths the caller's capability does not cover. A
> carried signature by signer S lands at `/{S}/system/signature/…`, in **S's
> namespace, for any S the caller can mint a key for**, outside every bound
> keyed to the caller's grant. A `put` of the same bytes is bounded by the
> capability that admits it; auto-binding had no capability behind it at all."*

Scoping it to signatures over the entity the operation binds does not help,
because the caller picks both the entity and the signers. And a fresh key per
signature makes the growth unbounded.

⭐ **The row the old file was protecting still passes, and that is the point.**
SI-11 existed so that a substrate `:verify` could see a signature the request
was carrying — and a reader does not need a signature *bound* to find it. The
read recipe looks in the request's `included` first (companion §0), so the
behaviour SI-11 bought survives the removal of the mechanism.

**What the core still keeps is one row** (C §3a, §3b): the holder of a
capability keeps its links' signatures while it holds the capability, so it can
bundle them when the chain leaves it. That is asserted here too, with its
control.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.storage.emit import EmitContext
from entity_handlers.attestation import attestation_handler, make_attestation


def _build_peer():
    kp = Keypair.generate()
    return PeerBuilder().with_keypair(kp).with_all_handlers().build(), kp


def _signature_paths(peer) -> set[str]:
    """Every signature pointer in the tree.

    Snapshotted rather than asserted absolutely, because a built peer already
    holds its own handler-grant signatures at the §3.5 pointer — so a row that
    asserted *no signature paths exist* would be asserting the bootstrap away.
    """
    tree = peer.emit_pathway.entity_tree
    return {
        u for u in tree.list_prefix(tree.normalize_uri("/"))
        if "/system/signature/" in u
    }


def _receive(peer, envelope) -> None:
    """What a solicited envelope's arrival runs, exactly."""
    peer._store_included_entities(envelope)
    peer._keep_received_capability_chains(envelope)


@pytest.fixture
def signed_attestation():
    peer, kp = _build_peer()
    identity = create_identity_entity(kp)
    signer_hash = identity.compute_hash()
    att = make_attestation(
        attesting=signer_hash,
        attested=b"\x00" + b"P" * 32,
        properties={"kind": "x"},
    )
    sig = create_signature_entity(kp, att.compute_hash(), signer_hash)
    return peer, kp, identity, att, sig


def test_a_carried_signature_reaches_no_pointer(signed_attestation) -> None:
    """⛔ **The inversion.** This file's predecessor asserted the opposite, at
    the exact same path, and called it *"the core invariant"*."""
    peer, kp, identity, att, sig = signed_attestation
    before = _signature_paths(peer)

    _receive(peer, Envelope(
        root={"type": "primitive/any", "data": {}},
        included=[identity.to_dict(), sig.to_dict()],
    ))

    assert _signature_paths(peer) == before
    pointer = peer.emit_pathway.entity_tree.normalize_uri(
        f"/{kp.peer_id}/system/signature/{att.compute_hash().hex()}",
    )
    assert peer.emit_pathway.entity_tree.get(pointer) is None


def test_the_identities_are_stored_and_that_is_a_different_question(
    signed_attestation,
) -> None:
    """Content, not a pointer write — and content-store presence is **not**
    *held* (C item 3c), so it confers nothing and holds nothing."""
    peer, _kp, identity, _att, _sig = signed_attestation
    _receive(peer, Envelope(
        root={"type": "primitive/any", "data": {}},
        included=[identity.to_dict()],
    ))
    assert peer.content_store.has(identity.compute_hash())
    assert not peer.emit_pathway.is_held(identity.compute_hash())


def test_a_reader_finds_a_carried_signature_without_any_binding(
    signed_attestation,
) -> None:
    """⭐ **The behaviour SI-11 bought, surviving the removal of SI-11.**

    `system/attestation:verify` over an attestation whose signature is only in
    the request's `included` → valid. The read recipe looks there first
    (companion §0: *"a reader finds candidates in the request's `included` …
    then at S's invariant pointer for H, then by asking S"*), so the signature
    never needed to be bound for a substrate operation to see it.
    """
    peer, _kp, identity, att, sig = signed_attestation
    att_hash = att.compute_hash()
    peer.emit_pathway.emit(
        f"test/attestation/{att_hash.hex()}", att, EmitContext.bootstrap(),
    )

    ctx = HandlerContext(
        local_peer_id=peer.keypair.peer_id,
        remote_peer_id=peer.keypair.peer_id,
        handler_grant={},
        caller_capability={},
        emit_pathway=peer.emit_pathway,
        handler_pattern="system/attestation",
        keypair=peer.keypair,
        included={
            identity.compute_hash(): identity.to_dict(),
            sig.compute_hash(): sig.to_dict(),
        },
    )
    result = asyncio.run(attestation_handler(
        "system/attestation", "verify",
        {"data": {"attestation_hash": att_hash}},
        ctx,
    ))
    assert result["status"] == 200
    assert result["result"]["data"]["valid"] is True


def test_the_control_neither_carried_nor_stored_is_not_verified(
    signed_attestation,
) -> None:
    """Companion §4's *Carried, not stored* row needs its other half, or the
    row above is satisfied by a verifier that answers `valid` to everything."""
    peer, _kp, identity, att, _sig = signed_attestation
    att_hash = att.compute_hash()
    peer.content_store.put(identity)
    peer.emit_pathway.emit(
        f"test/attestation/{att_hash.hex()}", att, EmitContext.bootstrap(),
    )

    ctx = HandlerContext(
        local_peer_id=peer.keypair.peer_id,
        remote_peer_id=peer.keypair.peer_id,
        handler_grant={},
        caller_capability={},
        emit_pathway=peer.emit_pathway,
        handler_pattern="system/attestation",
        keypair=peer.keypair,
    )
    result = asyncio.run(attestation_handler(
        "system/attestation", "verify",
        {"data": {"attestation_hash": att_hash}},
        ctx,
    ))
    assert result["status"] == 200
    assert result["result"]["data"]["valid"] is False


def test_a_signature_by_a_key_this_peer_never_met_reaches_no_pointer() -> None:
    """⛔ **The unbounded write, made concrete.**

    A caller mints a fresh key, signs anything, and carries the signature. Under
    auto-binding that landed at `/{fresh key}/system/signature/{anything}` — a
    write into a namespace the caller's capability has nothing to do with, one
    tree entry per signature, with a fresh key available for each.
    """
    peer, _kp = _build_peer()
    stranger = Keypair.generate()
    stranger_identity = create_identity_entity(stranger)
    target = b"\x00" + b"T" * 32
    sig = create_signature_entity(
        stranger, target, stranger_identity.compute_hash(),
    )
    before = _signature_paths(peer)

    _receive(peer, Envelope(
        root={"type": "primitive/any", "data": {}},
        included=[stranger_identity.to_dict(), sig.to_dict()],
    ))

    assert _signature_paths(peer) == before
    assert peer.emit_pathway.entity_tree.get(
        peer.emit_pathway.entity_tree.normalize_uri(
            f"/{stranger.peer_id}/system/signature/{target.hex()}",
        ),
    ) is None


def test_a_signature_naming_an_unknown_signer_reaches_no_pointer() -> None:
    """Previously *"skipped because the peer_id could not be recovered"* — now
    skipped because nothing carried is kept at all. Same observable, and the
    reason is the one that generalizes."""
    peer, _kp = _build_peer()
    sig = Entity(
        type="system/signature",
        data={
            "target": b"\x00" + b"T" * 32,
            "signer": b"\x00" + b"\xff" * 32,
            "signature": b"\x00" * 64,
        },
    )
    before = _signature_paths(peer)
    _receive(peer, Envelope(
        root={"type": "primitive/any", "data": {}},
        included=[sig.to_dict()],
    ))
    assert _signature_paths(peer) == before


def test_the_holder_of_a_capability_keeps_its_links_signatures() -> None:
    """⭐ **The ONE row the core still keeps** — C §3a, §3b.

    > *"The holder of a capability keeps its links' signatures while it holds
    > the capability, so that it can bundle them when the chain leaves it."*
    > *"A peer that receives such a capability and will present it onward keeps
    > its links' signatures itself: carrying them persisted nothing."*

    So a **solicited** envelope carrying a capability this peer now holds does
    keep that capability's granter signature — through `keep`, which verifies
    first — while the rows above show that nothing else carried is kept. The
    discriminator is not *where it came from* (C item 2: where a signature came
    from confers nothing) but *what this peer now holds*.
    """
    peer, _kp = _build_peer()
    granter = Keypair.generate()
    grantee = Keypair.generate()
    granter_identity = create_identity_entity(granter)
    grantee_identity = create_identity_entity(grantee)

    token = Entity(type="system/capability", data={
        "granter": granter_identity.compute_hash(),
        "grantee": grantee_identity.compute_hash(),
        "grants": [{"handlers": {"include": ["system/tree"]},
                    "operations": {"include": ["get"]},
                    "resources": {"include": ["app/*"]}}],
        "created_at": 1,
    })
    token_hash = token.compute_hash()
    link_sig = create_signature_entity(
        granter, token_hash, granter_identity.compute_hash(),
    )

    _receive(peer, Envelope(
        root={"type": "primitive/any", "data": {}},
        included=[
            granter_identity.to_dict(),
            grantee_identity.to_dict(),
            token.to_dict(),
            link_sig.to_dict(),
        ],
    ))

    pointer = peer.emit_pathway.entity_tree.normalize_uri(
        f"/{granter.peer_id}/system/signature/{token_hash.hex()}",
    )
    assert peer.emit_pathway.entity_tree.get(pointer) == link_sig.compute_hash()
    # The link is retained, which is what makes the signature's lifetime the
    # capability's — and what let `keep` run at all, since `keep` refuses a
    # target that is not held.
    assert peer.emit_pathway.is_held(token_hash)


def test_a_capability_whose_link_signature_does_not_verify_keeps_nothing() -> None:
    """The control for the row above: `keep` verifies before it stores, so a
    junk signature over a held capability still reaches no pointer."""
    peer, _kp = _build_peer()
    granter = Keypair.generate()
    granter_identity = create_identity_entity(granter)
    token = Entity(type="system/capability", data={
        "granter": granter_identity.compute_hash(),
        "grantee": granter_identity.compute_hash(),
        "grants": [],
        "created_at": 1,
    })
    token_hash = token.compute_hash()
    junk = Entity(type="system/signature", data={
        "target": token_hash,
        "signer": granter_identity.compute_hash(),
        "signature": b"\x00" * 64,
    })

    _receive(peer, Envelope(
        root={"type": "primitive/any", "data": {}},
        included=[granter_identity.to_dict(), token.to_dict(), junk.to_dict()],
    ))

    pointer = peer.emit_pathway.entity_tree.normalize_uri(
        f"/{granter.peer_id}/system/signature/{token_hash.hex()}",
    )
    assert peer.emit_pathway.entity_tree.get(pointer) is None
