"""Companion DRAFT 14 — items 41 and 44 through 48.

Built from arch's items 41–48 (`PROPOSAL-A-READER-THAT-DOES-NOT-FIND-A-
SIGNATURE-ASKS-FOR-IT-AND-THE-VERIFIER-IS-THE-SIGNER-S-KEY-TYPE.md` @
`3f1cd64`, routed as arch `ROUTING-2026-11-03-g`), relayed to this seat with a
per-seat worklist as go `ROUTING-2026-11-03-g` (`P-G-03g-1`, `P-G-03g-2`).

Row names match arch's §4 and go's §4 so a cross-impl report lines up.

⚠ **Each row builds its own fixture.** A red row that poisons shared state
reports a second failure that is not a second defect.

⛔ **Two of these rows cover a security hole that was LIVE at this seat**, not
a rule we were already keeping: item 46's `seed_contacts_cache` checked nothing
about whose handle it was caching, so any quorum could seed any handle a
contact had not cached yet. Arch found it by reviewing item 41; no
implementation reported it.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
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
    FUNCTION_AGENT,
    FUNCTION_IDENTIFIER,
    KIND_IDENTITY_CERT,
    MODE_PUBLIC,
    cert_public_path,
    contacts_quorum_publish_path,
    identity_handler,
)
from entity_handlers.quorum import (
    KIND_QUORUM_PUBLISH,
    KIND_QUORUM_UPDATE,
    QUORUM_TYPE,
    QuorumExtension,
    current_signer_set,
    publish_chain_head,
    publish_verifies,
    quorum_entity_path,
    quorum_event_path,
    quorum_handler,
)

# ---------------------------------------------------------------------------
# Fixture plumbing — the DRAFT 13 module's, so a row reads the same at both
# ---------------------------------------------------------------------------


@dataclass
class Ctx:
    keypair: Keypair
    pathway: EmitPathway
    handler: HandlerContext
    quorum_ext: QuorumExtension


def _make_ctx(*, pattern: str = "system/quorum") -> Ctx:
    keypair = Keypair.generate()
    pathway = EmitPathway(ContentStore(), EntityTree(keypair.peer_id))
    handler = HandlerContext(
        local_peer_id=keypair.peer_id,
        remote_peer_id=keypair.peer_id,
        handler_grant={},
        caller_capability={},
        emit_pathway=pathway,
        handler_pattern=pattern,
        keypair=keypair,
    )
    quorum_ext = QuorumExtension()
    quorum_ext.initialize(ExtensionContext(keypair=keypair, emit_pathway=pathway))
    return Ctx(keypair=keypair, pathway=pathway, handler=handler, quorum_ext=quorum_ext)


def _bootstrap(pathway: EmitPathway, path: str, entity: Entity) -> bytes:
    return pathway.emit(path, entity, EmitContext.bootstrap()).hash


def _signer(seed: int) -> tuple[Keypair, bytes]:
    kp = Keypair.from_seed(seed.to_bytes(32, "little"))
    return kp, create_identity_entity(kp).compute_hash()


def _bind_peer(pathway: EmitPathway, kp: Keypair) -> bytes:
    identity = create_identity_entity(kp)
    _bootstrap(pathway, f"system/peer/identity/{kp.peer_id}", identity)
    return identity.compute_hash()


def _sign(
    pathway: EmitPathway, kp: Keypair, signer_hash: bytes, target_hash: bytes,
) -> bytes:
    sig = create_signature_entity(kp, target_hash, signer_hash)
    _bootstrap(
        pathway, f"/{kp.peer_id}/system/signature/{target_hash.hex()}", sig,
    )
    return sig.compute_hash()


def _quorum(
    pathway: EmitPathway, signers: list[bytes], threshold: int,
    *, salt: int | None = None,
) -> bytes:
    data: dict[str, Any] = {"signers": signers, "threshold": threshold}
    if salt is not None:
        data["name"] = f"q{salt}"
    quorum = Entity(type=QUORUM_TYPE, data=data)
    q_id = quorum.compute_hash()
    _bootstrap(pathway, quorum_entity_path(q_id), quorum)
    return q_id


def _update(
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
    _bootstrap(pathway, quorum_event_path(quorum_id, att.compute_hash()), att)
    return att


def _publish_entity(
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
        # entities. Item 41's fork rule fires on two HEADS, not on two sets,
        # and a row that cannot build two distinct same-set publishes cannot
        # see the difference.
        props["consumer_tag"] = f"t{salt}"
    return make_attestation(
        attesting=quorum_id, attested=quorum_id,
        properties=props, supersedes=supersedes,
    )


def _bind_publish(
    pathway: EmitPathway, quorum_id: bytes,
    signers: list[bytes], threshold: int,
    *, supersedes: bytes | None = None, published_handle: bytes | None = None,
    salt: int | None = None,
) -> Entity:
    att = _publish_entity(
        quorum_id, signers, threshold, supersedes=supersedes,
        published_handle=published_handle, salt=salt,
    )
    _bootstrap(pathway, quorum_event_path(quorum_id, att.compute_hash()), att)
    return att


def _body(result: dict[str, Any]) -> dict[str, Any]:
    return (result.get("result") or {}).get("data") or {}


def _grant(handlers: list[str], operations: list[str], resources: list[str]):
    return {"grants": [{
        "handlers": {"include": handlers},
        "operations": {"include": operations},
        "resources": {"include": resources},
    }]}


# ===========================================================================
# Item 41 — what judges a publish
# ===========================================================================


class TestWhatJudgesAPublish:
    """Item 41 (DRAFT 14): a publish verifies iff **anchored** or
    **continuing**, and two heads are a fork."""

    def test_a_first_publish_after_an_update(self):
        """arch §4: *"Q = [F], first publish P naming [F] and signed by F →
        verifies. U → [N], signed by F → P does not verify at a reader that
        holds U. P′ superseding P, naming [N], signed by F and by N → verifies,
        and is the head. **Control:** P″ superseding P, naming [N] with a
        different `published_handle`, signed by F only → does not verify."*

        ⭐ **The control is the row that discriminates, and arch says so:
        *"that row fails a peer that compares C's fields without C's
        signatures."*** It is the reviewer's hole (A) — a retired set signing a
        successor that names C perfectly and carries its own payload.
        """
        ctx = _make_ctx()
        f_kp, f = _signer(14101)
        n_kp, n = _signer(14102)
        _bind_peer(ctx.pathway, f_kp)
        _bind_peer(ctx.pathway, n_kp)

        q = _quorum(ctx.pathway, [f], 1, salt=14101)
        p = _bind_publish(ctx.pathway, q, [f], 1)
        _sign(ctx.pathway, f_kp, f, p.compute_hash())
        assert publish_verifies(p, ctx.handler, quorum_id=q) is True, (
            "clause 1: P names C = [F] and F signs it"
        )

        u = _update(ctx.pathway, q, [n], 1)
        _sign(ctx.pathway, f_kp, f, u.compute_hash())
        ctx.quorum_ext.invalidate(q)
        assert current_signer_set(q, ctx.handler)[0] == [n]
        assert publish_verifies(p, ctx.handler, quorum_id=q) is False, (
            "P names [F], C is now [N], and P continues nothing"
        )

        # P′ — the republish §3.3 requires: the link (F) and the anchor (N).
        p_prime = _bind_publish(
            ctx.pathway, q, [n], 1, supersedes=p.compute_hash(),
        )
        _sign(ctx.pathway, f_kp, f, p_prime.compute_hash())
        _sign(ctx.pathway, n_kp, n, p_prime.compute_hash())
        assert publish_verifies(p_prime, ctx.handler, quorum_id=q) is True
        head = publish_chain_head(q, ctx.handler)
        assert head is not None
        assert head.compute_hash() == p_prime.compute_hash(), (
            "P′ verifies and nothing verifying supersedes it, so it is the head"
        )

        # Control: P″ names C's fields with a payload of its own and only the
        # RETIRED set signs it.
        ctx2 = _make_ctx()
        _bind_peer(ctx2.pathway, f_kp)
        _bind_peer(ctx2.pathway, n_kp)
        q2 = _quorum(ctx2.pathway, [f], 1, salt=14101)
        p2 = _bind_publish(ctx2.pathway, q2, [f], 1)
        _sign(ctx2.pathway, f_kp, f, p2.compute_hash())
        u2 = _update(ctx2.pathway, q2, [n], 1)
        _sign(ctx2.pathway, f_kp, f, u2.compute_hash())
        ctx2.quorum_ext.invalidate(q2)
        p_double_prime = _bind_publish(
            ctx2.pathway, q2, [n], 1,
            supersedes=p2.compute_hash(), published_handle=b"\x00" + b"M" * 32,
        )
        _sign(ctx2.pathway, f_kp, f, p_double_prime.compute_hash())
        assert publish_verifies(
            p_double_prime, ctx2.handler, quorum_id=q2,
        ) is False, (
            "clause 1 needs C's SIGNATURES, not only C's fields; clause 2 "
            "needs a predecessor that VERIFIES, and P2 no longer does"
        )

    def test_a_retired_sets_chain_does_not_verify(self):
        """arch §4: *"After U → [N], F signs a first publish naming [F] and
        then a successor of it naming [X] → neither verifies at a reader that
        holds U. **Control:** at a reader that holds no update, both verify.
        That is first-contact trust, and the row pins it rather than hiding
        it."*

        ⛔ **This is the takeover DRAFT 13 was open to.** Its clause 2 judged a
        successor over its predecessor's snapshot whether or not the
        predecessor verified, so the forged parent was rejected and the forged
        **child accepted**.
        """
        ctx = _make_ctx()
        f_kp, f = _signer(14111)
        n_kp, n = _signer(14112)
        _, x = _signer(14113)
        _bind_peer(ctx.pathway, f_kp)
        _bind_peer(ctx.pathway, n_kp)

        q = _quorum(ctx.pathway, [f], 1, salt=14111)
        u = _update(ctx.pathway, q, [n], 1)
        _sign(ctx.pathway, f_kp, f, u.compute_hash())
        ctx.quorum_ext.invalidate(q)
        assert current_signer_set(q, ctx.handler)[0] == [n]

        forged = _bind_publish(ctx.pathway, q, [f], 1)
        _sign(ctx.pathway, f_kp, f, forged.compute_hash())
        child = _bind_publish(
            ctx.pathway, q, [x], 1, supersedes=forged.compute_hash(),
        )
        _sign(ctx.pathway, f_kp, f, child.compute_hash())

        assert publish_verifies(forged, ctx.handler, quorum_id=q) is False
        assert publish_verifies(child, ctx.handler, quorum_id=q) is False, (
            "DRAFT 13 accepted this one: the forged parent's snapshot signed "
            "it, and nothing asked whether the parent verified"
        )
        assert publish_chain_head(q, ctx.handler) is None

        # Control: a reader holding no update takes the entity's set as C.
        ctx2 = _make_ctx()
        _bind_peer(ctx2.pathway, f_kp)
        q2 = _quorum(ctx2.pathway, [f], 1, salt=14111)
        first = _bind_publish(ctx2.pathway, q2, [f], 1)
        _sign(ctx2.pathway, f_kp, f, first.compute_hash())
        second = _bind_publish(
            ctx2.pathway, q2, [x], 1, supersedes=first.compute_hash(),
        )
        _sign(ctx2.pathway, f_kp, f, second.compute_hash())
        assert publish_verifies(first, ctx2.handler, quorum_id=q2) is True
        assert publish_verifies(second, ctx2.handler, quorum_id=q2) is True, (
            "first-contact trust in whatever state reached the reader — "
            "pinned deliberately, because it is a cost of the rule and not a "
            "defect to be hidden"
        )

    def test_two_heads_determine_nothing(self):
        """arch §4: *"Two publishes that both verify and supersede one publish
        → the publish chain has no head, **including when both name the same
        set**."*

        ⚠ **The *same set* clause is the reviewer's hole (B).** The rule's
        first form fired only on two different sets, so two heads naming the
        same set read as agreement — and this row is built with both heads
        naming the same set for exactly that reason.
        """
        ctx = _make_ctx()
        f_kp, f = _signer(14121)
        _bind_peer(ctx.pathway, f_kp)

        q = _quorum(ctx.pathway, [f], 1, salt=14121)
        root = _bind_publish(ctx.pathway, q, [f], 1)
        _sign(ctx.pathway, f_kp, f, root.compute_hash())
        assert publish_chain_head(q, ctx.handler) is not None

        # Two successors, both naming C, both signed by C, distinguished only
        # by their own payload.
        a = _bind_publish(
            ctx.pathway, q, [f], 1, supersedes=root.compute_hash(), salt=1,
        )
        b = _bind_publish(
            ctx.pathway, q, [f], 1, supersedes=root.compute_hash(), salt=2,
        )
        _sign(ctx.pathway, f_kp, f, a.compute_hash())
        _sign(ctx.pathway, f_kp, f, b.compute_hash())
        assert a.compute_hash() != b.compute_hash()
        assert publish_verifies(a, ctx.handler, quorum_id=q) is True
        assert publish_verifies(b, ctx.handler, quorum_id=q) is True
        assert publish_chain_head(q, ctx.handler) is None, (
            "two heads are a fork of the publish chain and it determines "
            "nothing, whether or not they name the same set"
        )


# ===========================================================================
# Item 46 — a cached anchor is its handle's
# ===========================================================================


def _handle_cert(
    pathway: EmitPathway, quorum_id: bytes, handle: bytes,
    signer_kp: Keypair, signer_hash: bytes,
) -> Entity:
    """A live `identity-cert`, verified as the quorum's, attesting ``handle``
    as `identifier` — item 46's *whose* evidence."""
    cert = make_attestation(
        attesting=quorum_id, attested=handle,
        properties={
            "kind": KIND_IDENTITY_CERT,
            "function": FUNCTION_IDENTIFIER,
            "mode": MODE_PUBLIC,
        },
    )
    _bootstrap(pathway, cert_public_path(cert.compute_hash()), cert)
    _sign(pathway, signer_kp, signer_hash, cert.compute_hash())
    return cert


def _bound_at(ctx: Ctx, att: Entity) -> str | None:
    """Where ``att`` is bound, or None.

    ⭐ **Companion item 59 makes this the request.** `process_attestation`'s
    resource is *"the attestation's stored path"* and the attestation is the
    entity bound there — so a fixture that holds an entity and not a path has
    nothing to ask with. Every publish and cert in this file is already bound
    by its own helper, so the path exists; the reverse lookup is here rather
    than threaded through eight call sites.
    """
    h = att.compute_hash()
    for uri, bound in ctx.pathway.entity_tree.all_bindings():
        if bound == h:
            return uri
    return None


def _process(ctx: Ctx, att: Entity) -> dict[str, Any]:
    ident = HandlerContext(
        local_peer_id=ctx.keypair.peer_id,
        remote_peer_id=ctx.keypair.peer_id,
        handler_grant={},
        caller_capability={},
        emit_pathway=ctx.pathway,
        handler_pattern="system/identity",
        keypair=ctx.keypair,
    )
    # Item 59: the path IS the request. These rows used to carry
    # `{"attestation": att.to_dict()}`, which is not the ruled shape and is
    # the one go's gate could not drive at this seat.
    path = _bound_at(ctx, att)
    assert path is not None, (
        "item 59: process_attestation names a bound path, so the fixture must "
        "bind the attestation before asking"
    )
    ident.resource_targets = [path]
    return asyncio.run(identity_handler(
        "system/identity", "process_attestation", {"data": {}}, ident,
    ))


def _cached(ctx: Ctx, handle: bytes) -> bytes | None:
    tree = ctx.pathway.entity_tree
    return tree.get(tree.normalize_uri(contacts_quorum_publish_path(handle)))


class TestACachedAnchorIsItsHandles:
    """Item 46 — the security item. All three conditions were missing here."""

    def test_a_publish_seeds_only_its_own_handle(self):
        """arch §4: *"A publish by Q′ naming the handle of an identity whose
        controller cert is Q's → nothing is seeded at `contacts/{hex(h)}`.
        **Control:** Q's publish → seeded. A recovery by Q′ against Q's cached
        publish → refused."*

        ⛔ **This was LIVE at this seat.** `_seed_quorum_publish_cache` keyed
        its entry by the publish's own `published_handle` and checked nothing
        else, so Mallory's quorum seeded Alice's slot at any contact that had
        not cached Alice yet — and §9.4 then validated Mallory's recovery
        rotation of Alice's handle against it. The anchor that exists to stop a
        takeover performed one.

        ⚠ **The adversary SHARES Q's key**, which is go's §2 trap stated for
        this row: *"go's first test for §9.4's `attesting` comparison used
        another quorum with a different key. Its recovery failed K-of-N first,
        and the planted defect survived."* With a shared key the only thing
        that can refuse the seed is the `whose` comparison.

        ⚠ **Item 54 moved what refuses the hostile publish, and the row keeps
        both.** Item 46's cert condition is withdrawn: what seeds is now h's
        **own signature** over the publish. The hostile arm is unchanged in
        what it drives — Qm names Alice's handle and must seed nothing — but it
        now fails for the reason that cannot be forged rather than for one Qm
        could satisfy about itself.
        """
        ctx = _make_ctx()
        k_kp, k = _signer(14131)
        _bind_peer(ctx.pathway, k_kp)

        # Item 54: a handle is a key that can sign, not a constant.
        h_kp, handle = _signer(14132)
        _bind_peer(ctx.pathway, h_kp)
        # Q and Qm share the signer K, and differ only in their name — so
        # K-of-N passes for both and only the ownership proof can discriminate.
        q = _quorum(ctx.pathway, [k], 1, salt=14131)
        qm = _quorum(ctx.pathway, [k], 1, salt=99131)
        assert q != qm
        _handle_cert(ctx.pathway, q, handle, k_kp, k)

        # Qm publishes, naming Alice's handle — and Alice does not sign it.
        hostile = _bind_publish(
            ctx.pathway, qm, [k], 1, published_handle=handle,
        )
        _sign(ctx.pathway, k_kp, k, hostile.compute_hash())
        assert publish_verifies(hostile, ctx.handler, quorum_id=qm) is True, (
            "the hostile publish must VERIFY as Qm's, or the row refuses it "
            "for the wrong reason and the planted defect survives"
        )
        assert _process(ctx, hostile)["status"] == 200
        assert _cached(ctx, handle) is None, (
            "item 54: only a publish h signed seeds h's empty entry"
        )

        # Control: Q's own publish, signed by the handle, seeds.
        own = _bind_publish(ctx.pathway, q, [k], 1, published_handle=handle)
        _sign(ctx.pathway, k_kp, k, own.compute_hash())
        _sign(ctx.pathway, h_kp, handle, own.compute_hash())
        assert _process(ctx, own)["status"] == 200
        assert _cached(ctx, handle) == own.compute_hash()

        # ⭐ **And the hostile publish stays refused even if Qm re-sends it
        # after the control** — the entry is set, and an anchor moves only
        # along its own chain.
        assert _process(ctx, hostile)["status"] == 200
        assert _cached(ctx, handle) == own.compute_hash()

    def test_a_cached_anchor_is_not_overwritten(self):
        """arch §4: *"A contact with P cached receives a publish that verifies
        by agreement with its current set and does not supersede P → the cache
        still holds P. **Control:** a successor of P whose link verifies → it
        replaces P."*

        ⚠ **The reviewer's hole (D).** *"A contact's current set is whatever
        state reached it, and an anchor that a stale read can overwrite turns a
        stale acceptance into a permanent one."*
        """
        ctx = _make_ctx()
        k_kp, k = _signer(14141)
        _bind_peer(ctx.pathway, k_kp)
        h_kp, handle = _signer(14142)  # item 54: a handle signs
        _bind_peer(ctx.pathway, h_kp)
        q = _quorum(ctx.pathway, [k], 1, salt=14141)
        _handle_cert(ctx.pathway, q, handle, k_kp, k)

        p = _bind_publish(ctx.pathway, q, [k], 1, published_handle=handle)
        _sign(ctx.pathway, k_kp, k, p.compute_hash())
        _sign(ctx.pathway, h_kp, handle, p.compute_hash())
        assert _process(ctx, p)["status"] == 200
        assert _cached(ctx, handle) == p.compute_hash()

        # A rival first publish: it agrees with C and supersedes nothing. It
        # carries h's signature too, so the row drives the *overwrite* rule
        # and not item 54's ownership proof.
        rival = _bind_publish(
            ctx.pathway, q, [k], 1, published_handle=handle, salt=7,
        )
        _sign(ctx.pathway, k_kp, k, rival.compute_hash())
        _sign(ctx.pathway, h_kp, handle, rival.compute_hash())
        _process(ctx, rival)
        assert _cached(ctx, handle) == p.compute_hash(), (
            "agreement with the contact's current set never replaces an entry"
        )

        # Control: a successor whose link verifies does replace it.
        successor = _bind_publish(
            ctx.pathway, q, [k], 1,
            supersedes=p.compute_hash(), published_handle=handle,
        )
        _sign(ctx.pathway, k_kp, k, successor.compute_hash())
        assert _process(ctx, successor)["status"] == 200
        assert _cached(ctx, handle) == successor.compute_hash(), (
            "an entry moves along its own chain, and only along it"
        )

    def test_a_cert_is_no_longer_the_evidence_and_a_signature_is(self):
        """⭐ **This row asserted item 46's *either order*, and item 54
        withdrew the condition it was ordering.** It is kept, inverted, because
        the withdrawal is worth pinning in both directions:

        - a publish h signed seeds **with no cert for h anywhere**, which is
          the four-key shape item 54 deliberately unblocks (*"Four-key
          identities can now seed"*) — the identifier cert is internal and no
          contact ever holds it, so under item 46's condition a four-key
          identity could **never** seed at a contact;
        - a publish h did **not** sign seeds nothing **even with the cert
          present and verified**, which is the arm that used to pass.

        ⚠ **The ordering problem did not vanish with the condition, it
        moved.** What seeds is now a signature, and a signature that arrives
        *after* its publish has no trigger of its own — so the keeper is the
        mechanism (`entitled_signers_for` counts a publish's `published_handle`
        among its entitled signers) and the cert-arrival retry is the
        fallback. Stated and routed, not papered over.
        """
        ctx = _make_ctx()
        k_kp, k = _signer(14151)
        _bind_peer(ctx.pathway, k_kp)
        h_kp, handle = _signer(14152)
        _bind_peer(ctx.pathway, h_kp)
        q = _quorum(ctx.pathway, [k], 1, salt=14151)

        # No cert for the handle, anywhere — and h signs the publish.
        p = _bind_publish(ctx.pathway, q, [k], 1, published_handle=handle)
        _sign(ctx.pathway, k_kp, k, p.compute_hash())
        _sign(ctx.pathway, h_kp, handle, p.compute_hash())
        assert _process(ctx, p)["status"] == 200
        assert _cached(ctx, handle) == p.compute_hash(), (
            "item 54: h's own signature is the whole ownership proof, so a "
            "four-key identity whose cert no contact holds can seed"
        )

        # The other direction: a second handle, a verified cert, no signature.
        #
        # ⚠ **`p2` SUPERSEDES `p`, and that detail is the row working.** Two
        # unlinked first publishes by one quorum are two heads, which item 41
        # makes a fork that seeds nothing — so with `p2` as a sibling this arm
        # passed against a planted *"seed without the handle's signature"*
        # defect, refusing for the fork rule instead of for item 54. Linking it
        # makes `p2` the head, which leaves the missing signature as the only
        # thing that can refuse it. Caught by planting the defect; it is the
        # same class as go's §6 trap and as this file's own `salt` note.
        h2_kp, handle2 = _signer(14153)
        _bind_peer(ctx.pathway, h2_kp)
        _handle_cert(ctx.pathway, q, handle2, k_kp, k)
        p2 = _bind_publish(
            ctx.pathway, q, [k], 1, published_handle=handle2,
            supersedes=p.compute_hash(), salt=2,
        )
        _sign(ctx.pathway, k_kp, k, p2.compute_hash())
        assert publish_chain_head(q, ctx.handler) is not None, (
            "p2 must be the head, or the fork rule refuses it before item 54"
        )
        assert _process(ctx, p2)["status"] == 200
        assert _cached(ctx, handle2) is None, (
            "the cert proves Q's claim about h and nothing about h, which is "
            "why item 46's condition is withdrawn rather than added to"
        )

    def test_only_the_head_seeds_an_empty_slot(self):
        """Item 46's *set once*: *"With no entry for h, **the head** of the
        publish chain (item 41) seeds it."*

        So a forked publish chain seeds nothing: two heads determine nothing,
        and a contact with no anchor falls back to §9.4's out-of-band
        re-establishment, as a contact with no publish does today.
        """
        ctx = _make_ctx()
        k_kp, k = _signer(14161)
        _bind_peer(ctx.pathway, k_kp)
        handle = b"\x00" + b"D" * 32
        q = _quorum(ctx.pathway, [k], 1, salt=14161)
        _handle_cert(ctx.pathway, q, handle, k_kp, k)

        root = _bind_publish(
            ctx.pathway, q, [k], 1, published_handle=handle,
        )
        _sign(ctx.pathway, k_kp, k, root.compute_hash())
        a = _bind_publish(
            ctx.pathway, q, [k], 1, supersedes=root.compute_hash(),
            published_handle=handle, salt=1,
        )
        b = _bind_publish(
            ctx.pathway, q, [k], 1, supersedes=root.compute_hash(),
            published_handle=handle, salt=2,
        )
        _sign(ctx.pathway, k_kp, k, a.compute_hash())
        _sign(ctx.pathway, k_kp, k, b.compute_hash())
        assert publish_chain_head(q, ctx.handler) is None

        assert _process(ctx, a)["status"] == 200
        assert _cached(ctx, handle) is None, (
            "a forked publish chain has no head, so nothing seeds"
        )


# ===========================================================================
# Item 44 — what an operation names
# ===========================================================================


class TestWhatAnOperationNames:
    """Item 44: `:update`/`:publish` name the quorum, and the handler compares."""

    def test_what_publish_names(self):
        """arch §4: *"`:publish` whose resource names a different quorum than
        `params.quorum_id` → `400 invalid_request`. A caller whose grant covers
        `system/quorum/{q}` and not its event subtree → `403
        capability_denied`, and nothing is bound. **Control:** a grant covering
        both → `200`."*
        """
        ctx = _make_ctx()
        k_kp, k = _signer(14171)
        _bind_peer(ctx.pathway, k_kp)
        q = _quorum(ctx.pathway, [k], 1, salt=14171)
        other = _quorum(ctx.pathway, [k], 1, salt=94171)

        open_grant = _grant(["*"], ["*"], ["*"])
        ctx.handler.caller_capability = open_grant
        ctx.handler.handler_grant = open_grant

        # The resource names a DIFFERENT quorum than `params.quorum_id`.
        ctx.handler.resource_targets = [quorum_entity_path(other)]
        mismatch = asyncio.run(quorum_handler(
            "system/quorum", "publish",
            {"data": {"quorum_id": q, "signers": [k], "threshold": 1}},
            ctx.handler,
        ))
        assert mismatch["status"] == 400, mismatch
        assert _body(mismatch)["code"] == "invalid_request", (
            "item 44's new comparison, at 400's default spelling"
        )

        # A grant covering the quorum's path and NOT its event subtree.
        narrow = _grant(
            ["system/quorum"], ["publish"], [quorum_entity_path(q)],
        )
        ctx.handler.caller_capability = narrow
        ctx.handler.handler_grant = narrow
        ctx.handler.resource_targets = [quorum_entity_path(q)]
        denied = asyncio.run(quorum_handler(
            "system/quorum", "publish",
            {"data": {"quorum_id": q, "signers": [k], "threshold": 1}},
            ctx.handler,
        ))
        assert denied["status"] == 403, denied
        assert _body(denied)["code"] == "capability_denied"
        assert not [
            uri for uri, _h in ctx.pathway.entity_tree.all_bindings()
            if "/event/" in uri
        ], "nothing is bound when the derived path is refused"

        # Control: a grant covering the quorum AND its event subtree.
        wide = _grant(
            ["system/quorum"], ["publish"],
            [quorum_entity_path(q), f"{quorum_entity_path(q)}/event/*"],
        )
        ctx.handler.caller_capability = wide
        ctx.handler.handler_grant = wide
        ctx.handler.resource_targets = [quorum_entity_path(q)]
        allowed = asyncio.run(quorum_handler(
            "system/quorum", "publish",
            {"data": {"quorum_id": q, "signers": [k], "threshold": 1}},
            ctx.handler,
        ))
        assert allowed["status"] == 200, allowed


# ===========================================================================
# Item 45 — the frame of a composed write
# ===========================================================================


class TestTheFrameOfAComposedWrite:
    """Item 45: a derived path is checked in the frame of the namespace owner."""

    def _create_quorum(self, ctx: Ctx, cap, signers, threshold, *, name):
        ident = HandlerContext(
            local_peer_id=ctx.keypair.peer_id,
            remote_peer_id=ctx.keypair.peer_id,
            handler_grant=cap,
            caller_capability=cap,
            emit_pathway=ctx.pathway,
            handler_pattern="system/identity",
            keypair=ctx.keypair,
        )
        quorum = Entity(type=QUORUM_TYPE, data={
            "signers": signers, "threshold": threshold, "name": name,
        })
        ident.resource_targets = [quorum_entity_path(quorum.compute_hash())]
        return quorum.compute_hash(), asyncio.run(identity_handler(
            "system/identity", "create_quorum",
            {"data": {
                "signers": signers, "threshold": threshold, "name": name,
            }},
            ident,
        ))

    def test_the_frame_of_a_composed_write(self):
        """arch §4: *"IDENTITY `create_quorum` by a caller whose grant names
        `system/identity` `create_quorum` over `system/quorum/*` and no
        `system/quorum` `create` → `403`, and no quorum is bound. **Control:**
        with `system/quorum` `create` over the same path → `200`."*

        ⚠ **The frame is the namespace OWNER's, not the serving handler's.**
        *"IDENTITY's surface is a route to QUORUM's authority, not a second
        grant of it. Otherwise a grant on an IDENTITY operation would create
        quorums that QUORUM's own grants do not reach."* go shipped the other
        reading at `06dc70d` and arch corrected it; this seat shipped **no
        check at all**, which is the same hole with no fix to correct.
        """
        ctx = _make_ctx()
        _, k = _signer(14181)

        # A grant on IDENTITY's own operation, over the quorum namespace.
        identity_only = _grant(
            ["system/identity"], ["create_quorum"], ["system/quorum/*"],
        )
        q_id, denied = self._create_quorum(
            ctx, identity_only, [k], 1, name="q14181",
        )
        assert denied["status"] == 403, denied
        assert _body(denied)["code"] == "capability_denied"
        tree = ctx.pathway.entity_tree
        assert tree.get(tree.normalize_uri(quorum_entity_path(q_id))) is None, (
            "no quorum is bound when the composed frame refuses"
        )

        # Control: the same path, under QUORUM's own operation.
        quorum_create = _grant(
            ["system/identity", "system/quorum"],
            ["create_quorum", "create"],
            ["system/quorum/*"],
        )
        q_id2, allowed = self._create_quorum(
            ctx, quorum_create, [k], 1, name="q14181",
        )
        assert allowed["status"] == 200, allowed
        assert q_id2 == q_id
        assert tree.get(tree.normalize_uri(quorum_entity_path(q_id2))) is not None

    def test_a_derived_tier_path_is_the_callers_access(self):
        """arch §4: *"A `create_attestation` by a caller whose grant does not
        cover the derived tier path → `403`."*

        ⛔ **IDENTITY had ZERO `check_caller_permission` call sites**, so every
        path it derived was bound with the caller's authority never consulted —
        a fail-open against landed core §6.8 row 1, which go found at its own
        seat and arch asked rust and py to check.
        """
        ctx = _make_ctx()
        narrow = _grant(
            ["system/identity"], ["create_attestation"],
            ["system/identity/relationships/*"],
        )
        # ⚠ `agent` + `public`, because `identifier` allows only
        # `mode=internal` and the mode check runs FIRST: a row whose fixture
        # is refused for its mode never reaches the item-45 check and the
        # planted defect survives. go's §2 names this trap for item 46; it is
        # the same shape one item over.
        ident = HandlerContext(
            local_peer_id=ctx.keypair.peer_id,
            remote_peer_id=ctx.keypair.peer_id,
            handler_grant=narrow,
            caller_capability=narrow,
            emit_pathway=ctx.pathway,
            handler_pattern="system/identity",
            keypair=ctx.keypair,
        )
        denied = asyncio.run(identity_handler(
            "system/identity", "create_attestation",
            {"data": {
                "attesting": b"\x00" + b"Q" * 32,
                "attested": b"\x00" + b"P" * 32,
                "properties": {
                    "kind": KIND_IDENTITY_CERT,
                    "function": FUNCTION_AGENT,
                    "mode": MODE_PUBLIC,
                },
            }},
            ident,
        ))
        assert denied["status"] == 403, denied
        assert _body(denied)["code"] == "capability_denied"
        assert not [
            uri for uri, _h in ctx.pathway.entity_tree.all_bindings()
            if "/public/cert/" in uri
        ], "nothing is bound when the derived tier path is refused"

        # Control: a grant that covers the public tier.
        wide = _grant(
            ["system/identity"], ["create_attestation"],
            ["system/identity/public/*"],
        )
        ident.handler_grant = wide
        ident.caller_capability = wide
        allowed = asyncio.run(identity_handler(
            "system/identity", "create_attestation",
            {"data": {
                "attesting": b"\x00" + b"Q" * 32,
                "attested": b"\x00" + b"P" * 32,
                "properties": {
                    "kind": KIND_IDENTITY_CERT,
                    "function": FUNCTION_AGENT,
                    "mode": MODE_PUBLIC,
                },
            }},
            ident,
        ))
        # ⚠ **The control asserts the WRITE, not the status, and that is the
        # sharper assertion of this row's subject.** Companion item 52 now runs
        # phase 1 on a local create, so this deliberately-unsigned fixture
        # answers `400 attestation_not_verified` — a refusal of the
        # *statement*, which is a different question from the refusal of the
        # *path* this row measures. §6.3 phase 2a keeps the binding on that
        # `400`, so *"did the derived path get written"* stays observable and
        # separates the two cleanly. A row that accepted *"200 or 400"* would
        # read green for a peer that refused the path too.
        assert allowed["status"] != 403, allowed
        assert [
            uri for uri, _h in ctx.pathway.entity_tree.all_bindings()
            if "/public/cert/" in uri
        ], "the derived tier path is bound once the grant covers it"


# ===========================================================================
# Item 47 — the codes
# ===========================================================================


class TestQuorumsCodes:
    """Item 47: QUORUM's two new rows."""

    def test_update_naming_an_absent_quorum_is_404_quorum_not_found(self):
        ctx = _make_ctx()
        _, k = _signer(14191)
        absent = b"\x00" + b"Z" * 32
        ctx.handler.resource_targets = [quorum_entity_path(absent)]
        result = asyncio.run(quorum_handler(
            "system/quorum", "update",
            {"data": {
                "quorum_id": absent, "new_signers": [k], "new_threshold": 1,
            }},
            ctx.handler,
        ))
        assert result["status"] == 404, result
        assert _body(result)["code"] == "quorum_not_found", (
            "404's default names a missing HANDLER, which is a different "
            "remedy; a handler-internal 404 carries the domain's own code"
        )

    def test_an_unregistered_mode_refuses_publish_and_reads_at_verify(self):
        """arch §4: *"A quorum in an unregistered mode: `:publish` → `400
        quorum_resolver_unavailable`, `:verify` → `200 {valid: false, reason:
        "quorum_resolver_unavailable"}`."*

        ⛔ **`:verify` answered `400` here and go's gate measured it.** Two
        operations, two answers, one condition — the shape item 38 set for
        `quorum_chain_forked`, now with a second member.
        """
        ctx = _make_ctx()
        _, k = _signer(14201)
        quorum = Entity(type=QUORUM_TYPE, data={
            "signers": [k], "threshold": 1,
            "signer_resolution": "a-mode-nobody-registered",
        })
        q = quorum.compute_hash()
        _bootstrap(ctx.pathway, quorum_entity_path(q), quorum)

        ctx.handler.resource_targets = [quorum_entity_path(q)]
        published = asyncio.run(quorum_handler(
            "system/quorum", "publish",
            {"data": {"quorum_id": q, "signers": [k], "threshold": 1}},
            ctx.handler,
        ))
        assert published["status"] == 400, published
        assert _body(published)["code"] == "quorum_resolver_unavailable"

        verified = asyncio.run(quorum_handler(
            "system/quorum", "verify",
            {"data": {"entity_hash": b"\x00" + b"T" * 32, "quorum_id": q}},
            ctx.handler,
        ))
        assert verified["status"] == 200, verified
        body = _body(verified)
        assert body["valid"] is False
        assert body["signed_by"] == []
        assert body["reason"] == "quorum_resolver_unavailable"
