"""S-6 — capabilities are renewed on the live session (`connect:renew`), K-8.

> *"New operation `system/protocol/connect:renew`. On an established session
> only (before: **409 `connection_sequence_error`**). It needs neither
> `author` nor `capability`: it is the session's own (S-12). It returns what
> the authenticate exchange would deliver now, and counts against §4.10(h)."*

.. rubric:: Why this landed in revision 10 and not revision 1

S-6 has been in the proposal since revision 1 with the build order putting it
last, and that was defensible while nothing expired: a holder whose
capability died could reconnect. **Revision 9 made every handshake mint
expire**, and reconnecting is not a remedy for one case in particular — a
caller that has stepped the declared clock seam past its own token's
lifetime, because re-handshaking on a stepped clock mints a token that is not
valid on the corrected one. We filed that as `SA-PY-84`; revision 10 ruled
**S-6 builds with S-7** — *"S-7 makes a stranger's authority expire, and
renewal is how a live holder keeps it"* — and a seat with S-7 and no S-6 is
conformant only *"in the interim"*.

.. rubric:: What these rows drive, and where the rest of K-8 is

K-8: *"`connect:renew` returns a fresh grant; before establishment `409
connection_sequence_error`; after a policy write withdrawing a scope plus
`revoke`, renew does not return it; after `revoke` alone, renew returns a
**new** token (rev 4); expired → `403 capability_expired`; not yet valid →
`403 capability_not_yet_valid`; renew from a revoked key → `401
peer_revoked`."*

The state arm is in `test_connect_error_table_4_7.py`, with §4.7's other
rows, because that is where the set that decides it lives. The two validity
codes are a property of the **chain walk** and are driven in
`tests/unit/test_rev7_s8_validity.py`; they are not renewal's to re-prove.
Everything else is here, over a socket — a renewal is a wire answer with an
`included` the caller has to be able to adopt, and an in-process assertion
about the mint cannot see whether the token reached the response.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity

# ⚠ **19371 is `test_rev9_carried_deliver_token.py`'s.** A duplicated port
# between two modules in one suite is a flake that only appears under
# parallel or interleaved runs, and this repo has paid for the port hazard
# seven times — see `docs/agents/memory/PEERS-PORTS-AND-THE-VALIDATOR.md`.
_PORT = 19391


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


async def _connect(keypair: Keypair | None = None) -> Connection:
    return await Connection.connect(
        "127.0.0.1", _PORT, keypair or Keypair.generate(),
    )


async def _renew(peer, conn: Connection):
    """`connect:renew`, carrying **neither author nor capability** (S-12).

    ``authenticated=False`` is the assertion, not a shortcut: the renewal has
    to work for the holder whose capability has expired, so a surface that
    needed one would be unreachable exactly when it is needed.
    """
    return await asyncio.wait_for(
        conn.execute(
            uri=f"entity://{peer.keypair.peer_id}/system/protocol/connect",
            operation="renew",
            params={"type": "primitive/any", "data": {}},
            authenticated=False,
        ),
        timeout=5.0,
    )


def _adopt(response) -> tuple[Entity, list[dict]]:
    """``(token, chain)`` — what a holder has to take out of a renewal.

    The chain is the rest of the response's `included`: the granter identity
    and the signature over the token. A caller that reads only the token
    cannot present a verifiable chain, which is what go's own client does
    (`Renew` adopts the whole included map), so the row that uses the token
    has to adopt the same way or it measures the wrong thing.
    """
    token = _token_from(response)
    token_hash = token.compute_hash()
    chain = [
        ent for h, ent in (response.envelope_included or {}).items()
        if bytes(h) != token_hash
    ]
    return token, chain


def _token_from(response) -> Entity:
    """The renewed token, read out of the response's `included`.

    The grant result names a hash; a caller that cannot resolve it cannot
    adopt the token, so *"renew's grant names a token its response does not
    carry"* is a failure of the operation and not of the caller.
    """
    assert response.result["type"] == "system/capability/grant", response.result
    token_hash = response.result["data"].get("token")
    assert isinstance(token_hash, (bytes, bytearray)) and token_hash, (
        response.result
    )
    included = response.envelope_included or {}
    carried = included.get(bytes(token_hash))
    assert carried is not None, (
        "renew's grant names a token its response does not carry, so the "
        f"holder cannot adopt it: {sorted(h.hex()[:12] for h in included)}"
    )
    entity, _ = Entity.from_wire_dict(carried)
    assert entity.compute_hash() == bytes(token_hash), (
        "the carried token does not rehash to the hash the grant names"
    )
    return entity


# ---------------------------------------------------------------------------
# K-8 — renew returns the current grant, and the holder can use it
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_renew_returns_a_fresh_usable_grant(peer):
    """The positive control, and it is two claims, not one.

    *"It returns what the authenticate exchange would deliver now."* So the
    token must be **fresh** — a renewal that handed back the same token would
    answer K-8's *"after `revoke` alone, renew returns a new token"* with the
    revoked one — and it must be **authority**, which only a request made
    under it can show.
    """
    conn = await _connect()
    try:
        original = bytes(conn.capability["content_hash"])

        response = await _renew(peer, conn)
        assert response.status == 200, f"{response.status}: {response.result}"
        token, chain = _adopt(response)
        assert token.compute_hash() != original, (
            "renew handed back the token the handshake minted; policy is the "
            "authority and a token is its instance, so each renewal mints"
        )

        # It is authority: drive an ordinary request under it.
        used = await asyncio.wait_for(
            conn.execute(
                uri=f"entity://{peer.keypair.peer_id}/system/tree",
                operation="get",
                params={
                    "type": "primitive/any",
                    "data": {"path": "system/type/system/peer"},
                },
                resource={"targets": ["system/type/system/peer"]},
                capability_override=token.to_dict(),
                capability_chain_override=chain,
            ),
            timeout=5.0,
        )
        assert used.status == 200, (
            f"the renewed token authorized nothing: {used.status} "
            f"{used.result}"
        )
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_renew_mints_the_lifetime_policy_gives_this_key(peer):
    """S-7 rev 10 reaches renewal too, and by the same lookup.

    *"Every capability the handshake **or `connect:renew`** mints for a key
    that no policy entry names … carries `expires_at`."* A renewal that read
    a fixed default would quietly undo the scoping for every long-lived
    client of a key the operator named — which is the population renewal
    exists for, so the divergence would be invisible to a short test and
    permanent in a deployment.
    """
    keypair = Keypair.generate()
    conn = await _connect(keypair)
    try:
        stranger = _token_from(await _renew(peer, conn))
        created = stranger.data["created_at"]
        assert stranger.data.get("expires_at") is not None, (
            "a key no policy entry names renewed into non-expiring authority"
        )
        assert stranger.data["expires_at"] > created

        # Name the key, with no `ttl_ms`: its authority is durable here.
        identity_hash = create_identity_entity(keypair).compute_hash()
        pattern = identity_hash.hex()
        configured = await asyncio.wait_for(
            conn.execute(
                uri=f"entity://{peer.keypair.peer_id}/system/capability",
                operation="configure",
                params={
                    "type": "system/capability/policy-entry",
                    "data": {
                        "peer_pattern": pattern,
                        "grants": [{
                            "handlers": {"include": ["system/tree"]},
                            "resources": {"include": ["/*/*"]},
                            "operations": {"include": ["get"]},
                        }],
                    },
                },
                resource={"targets": [f"system/capability/policy/{pattern}"]},
            ),
            timeout=5.0,
        )
        assert configured.status == 200, configured.result

        named = _token_from(await _renew(peer, conn))
        assert named.data.get("expires_at") is None, (
            "a key the operator named by a policy entry with no `ttl_ms` "
            "renewed into a token that still expires: its lifetime is the "
            f"entry's, and none when the entry sets none: {named.data}"
        )

        # And with a `ttl_ms`, the entry's value is the lifetime.
        configured = await asyncio.wait_for(
            conn.execute(
                uri=f"entity://{peer.keypair.peer_id}/system/capability",
                operation="configure",
                params={
                    "type": "system/capability/policy-entry",
                    "data": {
                        "peer_pattern": pattern,
                        "ttl_ms": 7_200_000,
                        "grants": [{
                            "handlers": {"include": ["system/tree"]},
                            "resources": {"include": ["/*/*"]},
                            "operations": {"include": ["get"]},
                        }],
                    },
                },
                resource={"targets": [f"system/capability/policy/{pattern}"]},
            ),
            timeout=5.0,
        )
        assert configured.status == 200, configured.result

        bounded = _token_from(await _renew(peer, conn))
        assert (
            bounded.data["expires_at"] - bounded.data["created_at"]
            == 7_200_000
        ), bounded.data
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_revoke_alone_does_not_withdraw_the_scope_renew_mints(peer):
    """Rev 4's correction, and the half that is easy to get backwards.

    *"`revoke` alone withdraws the tokens it names and nothing else: the next
    renewal mints a new token from unchanged policy, because policy is the
    authority and a token is its instance."* Revision 3 required a peer to
    **not** re-mint a revoked scope until policy changed, which needed
    durable per-identity state nothing declared and was undefined for floor
    grants; it was deleted.

    So this row asserts a *positive*: the revoked token dies, and renewal
    still works. A peer that answered 403 here would be implementing the
    deleted rule.
    """
    conn = await _connect()
    try:
        first, first_chain = _adopt(await _renew(peer, conn))

        revoke = await asyncio.wait_for(
            conn.execute(
                uri=f"entity://{peer.keypair.peer_id}/system/capability",
                operation="revoke",
                params={
                    "type": "system/capability/revoke-request",
                    "data": {"token": first.compute_hash(), "reason": "k8"},
                },
                included=[first.to_dict(), *first_chain],
            ),
            timeout=5.0,
        )
        assert revoke.status == 200, f"{revoke.status}: {revoke.result}"

        again = await _renew(peer, conn)
        assert again.status == 200, (
            f"renewal after a bare `revoke` was refused: {again.status} "
            f"{again.result} — revision 3's sticky withdrawal is deleted"
        )
        second, second_chain = _adopt(again)
        assert second.compute_hash() != first.compute_hash(), (
            "renewal handed back the token just revoked"
        )

        used = await asyncio.wait_for(
            conn.execute(
                uri=f"entity://{peer.keypair.peer_id}/system/tree",
                operation="get",
                params={
                    "type": "primitive/any",
                    "data": {"path": "system/type/system/peer"},
                },
                resource={"targets": ["system/type/system/peer"]},
                capability_override=second.to_dict(),
                capability_chain_override=second_chain,
            ),
            timeout=5.0,
        )
        assert used.status == 200, (
            f"the re-minted token authorized nothing: {used.status} "
            f"{used.result}"
        )
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_renew_from_a_revoked_key_is_401_peer_revoked(peer):
    """S-9 names this surface in terms: *"a `connect:renew` from it is 401
    `peer_revoked`."*

    ⚠ **401, not 403**, and the pair is deliberate: at `authenticate` and
    `connect:renew` there is no authorization question yet, so a revoked key
    fails *authentication*. A request authored by a revoked key is `403
    peer_revoked` — same code, different status, and the status is what tells
    a caller which remedy it needs.
    """
    keypair = Keypair.generate()
    conn = await _connect(keypair)
    try:
        assert (await _renew(peer, conn)).status == 200, (
            "positive control: renewal must work before the revocation, or "
            "the row below cannot attribute"
        )

        # The key's own signed self-revocation, bound here. Writing it
        # directly is the shortest honest route: the carriage path is S-9's
        # and is driven in `test_s9_peer_key_revocation.py`.
        identity = create_identity_entity(keypair)
        identity_hash = identity.compute_hash()
        revocation = Entity(
            type="system/peer/revocation",
            data={"peer": identity_hash, "revoked_at": 1},
        )
        peer.content_store.put(revocation)
        peer.entity_tree.set(
            peer.entity_tree.normalize_uri(
                f"system/peer/revocations/{identity_hash.hex()}",
            ),
            revocation.compute_hash(),
        )

        refused = await _renew(peer, conn)
        assert refused.status == 401, (
            f"renewal from a revoked key answered {refused.status}: "
            f"{refused.result}"
        )
        assert refused.result["data"].get("code") == "peer_revoked", (
            refused.result
        )
    finally:
        conn.close()
        await conn.wait_closed()
