"""S-7/S-10's durable-write rule, over a real wire — K-34, K-33 (rev 9).

> *"A request causes a durable write only as (i) its operation's own
> authorized effect, or (ii) a record whose lifetime is bounded by the
> authority or request it records. **Carrying a thing persists nothing.**"*

⛔ **The quota and the chosen set these rows were written for are
withdrawn** (rev 9, §15.1). What replaced them is simpler and makes the
negative rows *stronger*: carriage persists nothing **for every caller**, so
the old positive control — *"the same signature binds under an
operator-chosen chain"* — asserted a binding that no longer happens. It is
replaced here by rev 9's own positive control: a `tree:put` that binds an
entity binds the signature carried over it, which is the effect that
justifies the write.

.. rubric:: Why these rows exist, and why none of them is a unit test

The hole they close (R-1) is **landed text**: §6.5 binds every
`system/signature` in any received envelope's `included`, *"before any
handler is selected"*, and has since `0.8.3.18`. On an inbound EXECUTE that
is a durable write per signature for any authenticated caller — a fresh
identity signs N targets of its choosing, carries them on a floor request,
and N bindings are permanent, with no quota and no way to remove them. It
also undid revision 6's held group: the attacker whose withdrawal revision 6
had just refused had its signature on its own root bound at unwrap anyway.

**A unit test cannot see any of that.** The property is *"after the request,
nothing is bound"*, and the request has to be a real inbound EXECUTE from a
real fresh identity for the question to mean anything — a synthesized
`HandlerContext` has no ingestion step to skip. So these rows drive the peer
over a socket, exactly as go's validator does.

The positive controls are not decoration. *"Nothing is bound"* passes
trivially on a peer that binds nothing ever, and *"the handler found the
signature"* passes trivially on a handler that answers `valid` without
looking — so each row is paired with the arm that fails if the other half
broke.
"""

from __future__ import annotations

import asyncio
import time

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.utils.path import invariant_signature_path

_PORT = 19363


@pytest.fixture
async def peer():
    p = (
        PeerBuilder()
        .with_keypair(Keypair.generate())
        .with_all_handlers()
        .debug_mode(True)
        .build()
    )
    await p.start("127.0.0.1", _PORT)
    try:
        yield p
    finally:
        await p.stop()


async def _connect() -> Connection:
    return await Connection.connect("127.0.0.1", _PORT, Keypair.generate())


def _signed_target(kp: Keypair, nonce: int) -> tuple[Entity, dict, dict]:
    """A fresh entity and a signature over it by ``kp`` — a target of the
    signer's **own choosing**, which is the whole point: the attacker picks
    what it signs, so the store it grows is unbounded in content as well as
    in size."""
    identity = create_identity_entity(kp)
    target = Entity(type="test/k34-target", data={"k34": nonce, "at": time.time_ns()})
    sig = create_signature_entity(
        kp,
        target_hash=target.compute_hash(),
        signer_identity_hash=identity.compute_hash(),
    )
    return target, sig.to_dict(), identity.to_dict()


def _bound(peer, kp: Keypair, target_hash: bytes) -> bool:
    return peer.entity_tree.get(
        invariant_signature_path(kp.peer_id, target_hash),
    ) is not None


async def _carry_on_tree_get(peer, conn: Connection, included: list[dict]) -> int:
    """An ordinary request that happens to carry ``included``."""
    resp = await asyncio.wait_for(
        conn.execute(
            uri=f"entity://{peer.keypair.peer_id}/system/tree",
            operation="get",
            params={
                "type": "primitive/any",
                "data": {"path": "system/type/system/peer"},
            },
            resource={"targets": ["system/type/system/peer"]},
            included=included,
        ),
        timeout=5.0,
    )
    return resp.status


async def _make_operator_chosen(peer, conn: Connection) -> None:
    """Write an **exact-match** policy entry with non-empty grants for the
    caller — S-7's first kind of operator-chosen grantee.

    This is what go's harness does before its *positive* K-34 rows
    (`ensureOperatorChosen`), and the asymmetry is the finding: the floor and
    the `default` entry name no one, so being *connected* — even in debug
    mode, with maximal grants — is **not** being chosen. Only an entry the
    operator wrote is.
    """
    identity_hash = create_identity_entity(conn.keypair).compute_hash()
    pattern = identity_hash.hex()
    grants = [{
        "handlers": {"include": ["*"]},
        "resources": {"include": ["*", "/*/*"]},
        "operations": {"include": ["*"]},
        "peers": {"include": ["*"]},
    }]
    resp = await asyncio.wait_for(
        conn.execute(
            uri=f"entity://{peer.keypair.peer_id}/system/capability",
            operation="configure",
            params={
                "type": "system/capability/policy-entry",
                "data": {"peer_pattern": pattern, "grants": grants},
            },
            resource={"targets": [f"system/capability/policy/{pattern}"]},
        ),
        timeout=5.0,
    )
    assert resp.status == 200, f"configure answered {resp.status}: {resp.result}"


# ---------------------------------------------------------------------------
# K-34 — the bound itself
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_floor_identitys_signatures_are_bound_nowhere(peer):
    """R-1's negative half: a fresh identity on the floor writes **nothing**.

    Three signatures over targets of its own choosing, carried in `included`
    on an ordinary `tree:get`. Under landed §6.5 all three were bound at
    their invariant pointers, permanently, with no quota — *"a durable write
    any fresh identity can make"*.
    """
    conn = await _connect()
    try:
        included: list[dict] = []
        targets: list[bytes] = []
        for n in range(3):
            target, sig, identity = _signed_target(conn.keypair, n)
            included.extend([target.to_dict(), sig, identity])
            targets.append(target.compute_hash())

        assert await _carry_on_tree_get(peer, conn, included) == 200

        for target_hash in targets:
            assert not _bound(peer, conn.keypair, target_hash), (
                "a floor identity's signature over a target of its choosing "
                "is bound after the request — the durable write rev 7 R-1 "
                "closes"
            )
            assert not peer.content_store.has(target_hash), (
                "request-scoped means the content store too: *"
                '"nothing reaches the content store or the tree"*'
            )
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_a_tree_put_binds_the_entity_and_its_carried_signature(peer):
    """Rev 9's positive control — K-34's new arm, and go's
    `carriage_tree_put_binds_signed_entity`.

    *"Nothing is bound"* passes trivially on a peer that binds nothing ever,
    so the negative rows need an arm that fails if the mechanism is simply
    absent. Under revisions 7 and 8 that arm was *"the same signature binds
    under a chain the operator chose"*; revision 9 withdrew the chosen set,
    and the arm with it.

    The replacement is the rule that **replaced** it: *"an operation that
    binds an entity also binds the verified signatures its `included` carries
    over that entity — the caller's capability for the operation authorizes
    both."* So a `tree:put` of a signed entity, carrying its signature, binds
    both; and **a re-carry leaves the slot unchanged**, which is the half that
    keeps a busy connection from rewriting a slot per request.
    """
    conn = await _connect()
    try:
        target, sig, identity = _signed_target(conn.keypair, 77)
        target_hash = target.compute_hash()
        path = "app/k34/signed-entity"

        put = await asyncio.wait_for(
            conn.execute(
                uri=f"entity://{peer.keypair.peer_id}/system/tree",
                operation="put",
                params={
                    "type": "primitive/any",
                    "data": {"path": path, "entity": target.to_dict()},
                },
                resource={"targets": [path]},
                included=[sig, identity],
            ),
            timeout=5.0,
        )
        assert put.status == 200, f"{put.status}: {put.result}"

        assert _bound(peer, conn.keypair, target_hash), (
            "a `tree:put` bound the entity, so the signature its `included` "
            "carried over that entity is bound too (S-10, rev 9): the "
            "caller's capability for `put` authorizes both"
        )

        slot = peer.entity_tree.get(
            invariant_signature_path(
                conn.keypair.peer_id, target_hash,
            ),
        )

        # A re-carry is not a write: the slot is unchanged.
        again = await asyncio.wait_for(
            conn.execute(
                uri=f"entity://{peer.keypair.peer_id}/system/tree",
                operation="put",
                params={
                    "type": "primitive/any",
                    "data": {"path": path, "entity": target.to_dict()},
                },
                resource={"targets": [path]},
                included=[sig, identity],
            ),
            timeout=5.0,
        )
        assert again.status == 200, f"{again.status}: {again.result}"
        assert peer.entity_tree.get(
            invariant_signature_path(conn.keypair.peer_id, target_hash),
        ) == slot, (
            "a re-carried signature already bound must leave the slot "
            "unchanged (K-34): a verified binding is never displaced"
        )
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_a_handler_in_the_request_still_finds_a_request_scoped_signature(peer):
    """R-1's other half, and the one a *"persist nothing"* fix breaks.

    > *"Request-scoped means a handler in the same request still finds them
    > at the pointer (through `ctx`)."*

    That is landed §6.5's own promise, and R-1 keeps it while removing the
    permanent binding. `attestation:verify` is the probe go uses: it resolves
    the attestation and its signature, and a tree-only lookup answers *"no
    signature supplied"* for one the request is carrying — so the caller sees
    an attestation it just signed reported invalid.
    """
    conn = await _connect()
    try:
        identity = create_identity_entity(conn.keypair)
        identity_hash = identity.compute_hash()
        att = Entity(
            type="system/attestation",
            data={
                "attesting": identity_hash,
                "attested": identity_hash,
                "properties": {"k34": time.time_ns()},
            },
        )
        att_sig = create_signature_entity(
            conn.keypair,
            target_hash=att.compute_hash(),
            signer_identity_hash=identity_hash,
        )
        resp = await asyncio.wait_for(
            conn.execute(
                uri=f"entity://{peer.keypair.peer_id}/system/attestation",
                operation="verify",
                params={
                    "type": "system/attestation/verify-request",
                    "data": {"attestation_hash": att.compute_hash()},
                },
                included=[
                    identity.to_dict(), att.to_dict(), att_sig.to_dict(),
                ],
            ),
            timeout=5.0,
        )
        assert resp.status == 200, resp.result
        assert (resp.result.get("data") or {}).get("valid") is True, (
            "the handler did not find the request-scoped signature at its "
            f"pointer: {resp.result}"
        )
        # …and it is still bound nowhere afterwards. Both halves in one row,
        # because a fix that satisfies either alone is wrong.
        assert not _bound(peer, conn.keypair, att.compute_hash())
    finally:
        conn.close()
        await conn.wait_closed()


# ---------------------------------------------------------------------------
# K-33 — private state
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_floor_request_carrying_signatures_writes_nothing_to_the_tree(peer):
    """K-33 (rev 6 #3, extended by rev 7): *"the published root is unchanged
    across admitted requests whose operations write nothing to the tree —
    including one whose `included` carries foreign signatures."*

    Measured here as the tree's own size rather than a published root, which
    this peer does not maintain in-process: the question is whether an
    admitted request that writes nothing **grows the tree**, and that is the
    same question one level down.
    """
    conn = await _connect()
    try:
        before = len(peer.entity_tree)
        for n in range(3):
            target, sig, identity = _signed_target(conn.keypair, 1000 + n)
            assert await _carry_on_tree_get(
                peer, conn, [target.to_dict(), sig, identity],
            ) == 200
        assert len(peer.entity_tree) == before, (
            "the tree grew across admitted requests that write nothing — a "
            "record, a count or a request-scoped signature reached it"
        )
    finally:
        conn.close()
        await conn.wait_closed()


# ---------------------------------------------------------------------------
# K-23 (rev 9) — a record is bound when its LIFETIME is known, cached when not
# ---------------------------------------------------------------------------


def _mint_child(
    kp: Keypair, parent_hash: bytes, parent_expires_at: int | None = None,
) -> tuple[Entity, dict, dict]:
    """A self-delegated link under ``parent_hash``, signed by ``kp``."""
    identity = create_identity_entity(kp)
    identity_hash = identity.compute_hash()
    token = Entity(
        type="system/capability/token",
        data={
            "grants": [{
                "handlers": {"include": ["*"]},
                "resources": {"include": ["/*/*"]},
                "operations": {"include": ["*"]},
                "peers": {"include": ["*"]},
            }],
            "granter": identity_hash,
            "grantee": identity_hash,
            "created_at": int(time.time() * 1000) - 1000,
            "parent": parent_hash,
            # S-7 rev 9: the connection capability expires, so a child with
            # no `expires_at` is a widening (§5.6, nil under finite) and is
            # refused before this row can measure anything.
            **(
                {"expires_at": parent_expires_at}
                if parent_expires_at is not None
                else {}
            ),
        },
    )
    sig = create_signature_entity(
        kp,
        target_hash=token.compute_hash(),
        signer_identity_hash=identity_hash,
    )
    return token, sig.to_dict(), identity.to_dict()


# ⚠ **Three rows stood here and are GONE** (revisions 12/13):
#
# * `test_a_case_b_revoke_binds_with_the_chains_earliest_expiry` — S-7 case
#   (b), a granter revoking what it granted with no token at the root peer,
#   writing a marker whose `expires_at` was the chain's earliest. §0.4: *"a
#   record at the root peer caused by a party holding no token there is a
#   record nothing bounds."* Both the case and the marker's `expires_at` are
#   deleted.
# * `test_a_case_a_revoke_of_an_unresolvable_hash_is_404` — `404
#   target_unresolved`, revision 10's answer to the floodable cache tier we
#   filed as `SA-PY-82`. Revision 12 withdraws the refusal as well as the
#   cache: a bare-hash revoke of an unknown link is **`200`** with a marker
#   carrying no `expires_at`.
# * `test_an_unresolvable_revoke_records_nothing_then_the_chain_binds` — the
#   pair of the above.
#
# The S-10 rows in this file (carriage persists nothing; a `tree:put` binds a
# carried signature; a handler finds a request-scoped signature during the
# request) are untouched: S-10 stands.
