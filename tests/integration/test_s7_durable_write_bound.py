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


@pytest.mark.asyncio
async def test_a_case_b_revoke_binds_with_the_chains_earliest_expiry(peer):
    """Rev 9: **case (b) always binds**, and the marker's `expires_at` is the
    chain's earliest.

    ⛔ **This row asserted the opposite until revision 9**, and the inversion
    is the whole of §15.1. It read *"a chain whose root is floor-minted makes
    no durable write"* — because revision 5 charged every case-(b) write to
    the chain's root grantee, the floor and the `default` entry name no one,
    and so each fresh identity arrived with its own quota of permanent
    markers. The bound was *who pays*. Keystone found it leaked and
    revisions 6 to 8 patched it three more times.

    Revision 9 bounds the store by **lifetime** instead, and then a
    floor-rooted chain is no longer a special case: the connection
    capability expires (S-7), so every marker beneath it expires, so there
    is nothing to ration. Case (b) *always* presents the chain and the chain
    verifies here, so the lifetime is always known and the record is always
    bound.

    Three things still have to hold together:

    * the revoke is accepted (`200`) — and **never refused for a budget**;
    * the record is **bound**, named by `path` and `record`, `cached: false`;
    * its `expires_at` is the **chain's earliest**, not the target's own.
    """
    conn = await _connect()
    try:
        child, child_sig, identity = _mint_child(
            conn.keypair,
            conn.capability["content_hash"],
            conn.capability["data"].get("expires_at"),
        )
        child_dict = child.to_dict()
        child_hash = child.compute_hash()
        chain = [child_sig, conn.capability, *(conn.capability_chain or [])]

        # Positive control: the link works before any revoke.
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
            f"positive control: the link answered {before.status} before any "
            f"revoke, so the row cannot discriminate: {before.result}"
        )

        # The case-(b) form: `capability` **is** the target.
        revoke = await asyncio.wait_for(
            conn.execute(
                uri=f"entity://{peer.keypair.peer_id}/system/capability",
                operation="revoke",
                params={
                    "type": "system/capability/revoke-request",
                    "data": {"token": child_hash, "reason": "k23"},
                },
                capability_override=child_dict,
                capability_chain_override=chain,
            ),
            timeout=5.0,
        )
        assert revoke.status == 200, f"{revoke.status}: {revoke.result}"
        assert revoke.result["type"] == "system/capability/revoke-result"
        result = revoke.result["data"]
        assert result.get("cached") is False, result
        assert result.get("path"), result
        assert result.get("record"), result

        marker_hash = peer.entity_tree.get(
            f"system/capability/revocations/{child_hash.hex()}",
        )
        assert marker_hash is not None, (
            "case (b) presents a chain that verifies here, so the record's "
            "lifetime is known and the marker is bound (S-7, rev 9)"
        )
        marker = peer.content_store.get(bytes(marker_hash))
        assert marker is not None

        expected = min(
            v for v in (
                child.data.get("expires_at"),
                conn.capability["data"].get("expires_at"),
            ) if isinstance(v, int)
        )
        assert marker.data.get("expires_at") == expected, (
            "the marker's `expires_at` is the **earliest** on the target's "
            "chain, because the chain dies when its first link does — a "
            "marker carrying the target's own expiry outlives the chain "
            f"whenever an ancestor expires sooner: {marker.data}"
        )
        assert marker.data.get("revoked_by"), (
            "`revoked_by` is required (rev 8, R-h)"
        )
        assert "charged_to" not in marker.data, (
            "`charged_to` is withdrawn with the quota (rev 9)"
        )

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
            f"the bound marker did not refuse the link it cancels: "
            f"{after.status} {after.result}"
        )
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_a_case_a_revoke_of_an_unresolvable_hash_is_cached_and_refuses(peer):
    """Rev 9: a hash that resolves to no chain here → `cached: true`.

    This is the arm that replaces the floor-rooted one, and it is the arm
    arch asked a seat to come back about (§15.4): *"an operator tool
    revoking a token by hash, without the chain, gets `cached: true` unless
    the token is in the store. The remedy is to present the chain. If a real
    tool cannot, revisit."*

    The three properties are the same three, with the verdict inverted:
    accepted, **not** bound and saying so, and **still refusing** — because
    the cache is *"consulted wherever the marker subtree is"*, and a revoke
    that answers `200` and cancels nothing is the shape S-7 deletes
    `supports_revocation` for.
    """
    conn = await _connect()
    try:
        # A well-formed hash this peer has never seen: no chain resolves, so
        # no lifetime is knowable, so a bound record would be a record that
        # never expires.
        unknown = bytes([0x00]) + bytes((0x5A ^ i) & 0xFF for i in range(32))

        revoke = await asyncio.wait_for(
            conn.execute(
                uri=f"entity://{peer.keypair.peer_id}/system/capability",
                operation="revoke",
                params={
                    "type": "system/capability/revoke-request",
                    "data": {"token": unknown, "reason": "k23-cached"},
                },
            ),
            timeout=5.0,
        )
        assert revoke.status == 200, f"{revoke.status}: {revoke.result}"
        result = revoke.result["data"]
        assert result.get("cached") is True, result
        assert "record" not in result and "path" not in result, (
            "nothing was bound, and the result must not name a record or a "
            f"path: {result}"
        )
        assert peer.entity_tree.get(
            f"system/capability/revocations/{unknown.hex()}",
        ) is None, (
            "a record of unknown lifetime reached the grow-only subtree — it "
            "would be a record that never expires"
        )
        assert peer.marker_cache.get(unknown) is not None, (
            "the revoke was accepted and dropped: the cache is what keeps "
            "the link refused, and refusing to record a revocation is the "
            "fail-open direction"
        )
    finally:
        conn.close()
        await conn.wait_closed()


# ---------------------------------------------------------------------------
# OUR finding against revision 9 — the cache tier is floodable by a third party
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_cached_record_is_promoted_when_its_targets_chain_resolves(peer):
    """⭐ **Revision 9 leaves a cheap fail-open, and this row is the fix.**

    S-7 sends a revoke whose target *the revoker* cannot resolve to a chain
    rooted here into a **bounded LRU**. The holder's view is not the
    revoker's: a holder presents the whole chain, which is how it gets
    authorized at all. So a token can be unresolvable at revoke time and
    fully resolvable at use time — and the record that cancels it sits in an
    evictable cache while the authority it cancels is live.

    **A revoke is "never refused for want of a budget"** (F-5, upheld), so
    any authenticated identity can send `declared_size` revokes of hashes
    that resolve to nothing, each answered `200 cached: true`, and evict the
    operator's genuine record. The holder then presents its chain, nothing
    names it, and the revoked authority is **honoured again**.

    Arch flagged the cache tier as *"where revision 9 could be wrong"*
    (§15.4) and read it as merely *honest*. It is worse than honest: it is
    defeasible by a third party who holds nothing.

    The remedy is in revision 9's own vocabulary one section over — S-9 says
    a cached **key** revocation is *"bound if the key gains authority while
    cached"*, and the same sentence is simply missing for markers. Here the
    trigger is better than "gains authority": **the chain walk that resolves
    the link is the proof its lifetime is knowable**, and acting on it costs
    nothing extra.

    This row drives the whole thing: revoke by bare hash → cached; use the
    token → refused **and promoted**; then flood the cache past its declared
    size → the record is still there, because it is bound.
    """
    conn = await _connect()
    try:
        child, child_sig, identity = _mint_child(
            conn.keypair,
            conn.capability["content_hash"],
            conn.capability["data"].get("expires_at"),
        )
        child_dict = child.to_dict()
        child_hash = child.compute_hash()
        chain = [child_sig, conn.capability, *(conn.capability_chain or [])]
        marker_path = f"system/capability/revocations/{child_hash.hex()}"

        # Revoke by **bare hash**, carrying no chain: the operator-tool case.
        # `capability` is the connection cap, so this is case (a).
        revoke = await asyncio.wait_for(
            conn.execute(
                uri=f"entity://{peer.keypair.peer_id}/system/capability",
                operation="revoke",
                params={
                    "type": "system/capability/revoke-request",
                    "data": {"token": child_hash, "reason": "by-hash"},
                },
            ),
            timeout=5.0,
        )
        assert revoke.status == 200, f"{revoke.status}: {revoke.result}"
        assert revoke.result["data"].get("cached") is True, (
            "the target resolves from the store here, so this row is not "
            f"measuring the cache tier at all: {revoke.result['data']}"
        )
        assert peer.entity_tree.get(marker_path) is None

        # Use the token. It must be refused — and the chain it presents is
        # the proof the record's lifetime is knowable.
        used = await asyncio.wait_for(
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
        assert used.status == 403, (
            f"the cached revoke did not refuse the link it cancels: "
            f"{used.status} {used.result}"
        )

        marker_hash = peer.entity_tree.get(marker_path)
        assert marker_hash is not None, (
            "the record is still only cached after its target's chain "
            "resolved here — so a flood of unrelated revokes evicts it and "
            "the revoked authority revives"
        )
        marker = peer.content_store.get(bytes(marker_hash))
        assert marker is not None
        assert marker.data.get("expires_at") is not None, (
            "a promoted record with no expiry is PERMANENT, which is the "
            "thing the cache tier exists to prevent: the lifetime comes from "
            "the chain the walk just resolved"
        )

        # The flood that would have evicted it. Past the declared size by a
        # margin, every one accepted, and the bound record is untouched.
        for i in range(1, peer.marker_cache.declared_size + 9):
            # From 1: the zero hash is refused `400` by its own guard, which
            # is not a budget refusal and not what this loop is measuring.
            junk = bytes([0x00]) + (i).to_bytes(32, "big")
            flood = await asyncio.wait_for(
                conn.execute(
                    uri=f"entity://{peer.keypair.peer_id}/system/capability",
                    operation="revoke",
                    params={
                        "type": "system/capability/revoke-request",
                        "data": {"token": junk},
                    },
                ),
                timeout=5.0,
            )
            assert flood.status == 200, (
                "a revocation was refused for want of a budget (F-5): "
                f"{flood.status} {flood.result}"
            )

        assert peer.entity_tree.get(marker_path) == marker_hash, (
            "the flood displaced the record — which is the attack this row "
            "exists for"
        )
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
            "the revoked link is honoured again after a flood of unrelated "
            f"revokes: {after.status} {after.result}"
        )
    finally:
        conn.close()
        await conn.wait_closed()
