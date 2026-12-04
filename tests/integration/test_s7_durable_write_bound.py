"""S-7's durable-write bound, over a real wire — K-34, K-33 (core rev 7).

> *"Every durable write a request causes **beyond its operation's own
> authorized effect** is made only **on behalf of a party the operator
> chose**, and is counted against that party's declared quota. For anyone
> else the state is request-scoped or held in S-9's bounded cache, and never
> bound."*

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
async def test_the_same_signature_binds_under_an_operator_chosen_chain(peer):
    """The positive control, and it is what makes the row above mean something.

    *"Nothing is bound"* passes trivially on a peer that binds nothing ever.
    Here the **same** shape, under a chain whose root grantee the operator
    chose by writing an exact-match policy entry, binds at the pointer — so
    the negative row is measuring the bound and not the absence of the
    mechanism.
    """
    kp = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", _PORT, kp)
    try:
        await _make_operator_chosen(peer, conn)
    finally:
        conn.close()
        await conn.wait_closed()

    # Re-handshake, so the connection capability is the one minted under the
    # entry the operator just wrote. go's harness does the same, for the same
    # reason: the chain's root is decided at `authenticate`.
    conn = await Connection.connect("127.0.0.1", _PORT, kp)
    try:
        target, sig, identity = _signed_target(conn.keypair, 99)
        assert await _carry_on_tree_get(
            peer, conn, [target.to_dict(), sig, identity],
        ) == 200
        assert _bound(peer, conn.keypair, target.compute_hash()), (
            "a signature carried on a chain rooted at an operator-chosen "
            "grantee IS bound at its invariant pointer, charged to that "
            "grantee (rev 7 R-1)"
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
# K-34 — a floor-rooted chain's case-(b) revoke is CACHED, not bound
# ---------------------------------------------------------------------------


def _mint_child(kp: Keypair, parent_hash: bytes) -> tuple[Entity, dict, dict]:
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
        },
    )
    sig = create_signature_entity(
        kp,
        target_hash=token.compute_hash(),
        signer_identity_hash=identity_hash,
    )
    return token, sig.to_dict(), identity.to_dict()


@pytest.mark.asyncio
async def test_a_floor_rooted_case_b_revoke_is_cached_and_still_refuses(peer):
    """R-2: *"a chain whose root is floor-minted makes no durable write."*

    Revision 5 charged every case-(b) write to the chain's root grantee, on
    the premise that *"every chain rooted at this peer starts with a link
    this peer granted to a grantee it chose."* **The floor and the `default`
    entry name no one**, so for a floor-minted root the root grantee is
    whoever authenticated and each fresh identity arrived with its own fresh
    quota of permanent markers. Keystone found it adversarially.

    Three things have to hold together, and a fix that gets two of them is
    wrong:

    * the revoke is **accepted** (`200`) — it is a legitimate act;
    * its `revoke-result` says `cached: true`, with **no** `path` and **no**
      `record`, because nothing was bound and claiming otherwise is the one
      thing that result exists to prevent;
    * the link is **still refused** afterwards — the cache is *"consulted
      wherever the marker subtree is"*, and a revoke that answers `200` and
      cancels nothing is the shape S-7 deletes `supports_revocation` for.
    """
    conn = await _connect()
    try:
        child, child_sig, identity = _mint_child(
            conn.keypair, conn.capability["content_hash"],
        )
        child_dict = child.to_dict()
        child_hash = child.compute_hash()
        chain = [child_sig, conn.capability, *(conn.capability_chain or [])]

        # Positive control: the link works before any revoke. Without it a
        # peer that refuses the link for an unrelated reason would make the
        # third assertion below pass for nothing.
        before = await asyncio.wait_for(
            conn.execute(
                uri=f"entity://{peer.keypair.peer_id}/system/tree",
                operation="get",
                params={
                    "type": "primitive/any",
                    "data": {"path": "system/type/system/peer"},
                },
                resource={"targets": ["system/type/system/peer"]},
                capability_override=child_dict,
                capability_chain_override=chain,
            ),
            timeout=5.0,
        )
        assert before.status == 200, (
            f"positive control: the floor identity's own link answered "
            f"{before.status} before any revoke, so the row cannot "
            f"discriminate: {before.result}"
        )

        # The case-(b) form: `capability` **is** the target.
        revoke = await asyncio.wait_for(
            conn.execute(
                uri=f"entity://{peer.keypair.peer_id}/system/capability",
                operation="revoke",
                params={
                    "type": "system/capability/revoke-request",
                    "data": {"token": child_hash, "reason": "k34"},
                },
                capability_override=child_dict,
                capability_chain_override=chain,
            ),
            timeout=5.0,
        )
        assert revoke.status == 200, f"{revoke.status}: {revoke.result}"
        assert revoke.result["type"] == "system/capability/revoke-result", (
            f"rev 7 G-3 types `revoke`'s answer: {revoke.result}"
        )
        result = revoke.result["data"]
        assert result.get("cached") is True, result
        assert "record" not in result and "path" not in result, (
            "a floor-rooted revoke bound nothing, and the result must not "
            f"name a record or a path: {result}"
        )
        assert peer.entity_tree.get(
            f"system/capability/revocations/{child_hash.hex()}",
        ) is None, "a marker for the floor-rooted link reached the grow-only subtree"

        after = await asyncio.wait_for(
            conn.execute(
                uri=f"entity://{peer.keypair.peer_id}/system/tree",
                operation="get",
                params={
                    "type": "primitive/any",
                    "data": {"path": "system/type/system/peer"},
                },
                resource={"targets": ["system/type/system/peer"]},
                capability_override=child_dict,
                capability_chain_override=chain,
            ),
            timeout=5.0,
        )
        assert after.status == 403, (
            "the cached revoke did not refuse the link it cancels — the cache "
            "must be consulted wherever the marker subtree is (rev 7 R-2): "
            f"{after.status} {after.result}"
        )
    finally:
        conn.close()
        await conn.wait_closed()
