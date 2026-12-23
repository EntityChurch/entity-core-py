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
from tests.dial import accept_any_peer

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
        "127.0.0.1", _PORT, keypair or Keypair.generate(), accept_identity=accept_any_peer,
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


def _adopt_on(conn: Connection, response) -> tuple[Entity, list[dict]]:
    """Adopt the renewal ON the connection, as a holder must.

    -P §4.2: *"When … `connect:renew` delivers a freshly minted token … the
    granter revokes the previous token when it records the new one."* So the
    token the connection was using is revoked by the renewal, and a holder
    that keeps presenting it is refused `capability_revoked`.
    """
    token, chain = _adopt(response)
    conn.capability = token.to_dict(include_hash=True)
    conn.capability_chain = chain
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
async def test_renew_returns_the_current_usable_grant(peer):
    """The positive control, and it is two claims, not one.

    *"It returns what the authenticate exchange would deliver now."* Under
    unchanged policy that is the **held** token — §4.2's reuse rule, the one
    authenticate runs — and it must be **authority**, which only a request
    made under it can show.

    ⛔ **This row asserted the opposite** (*"each renewal mints"*), reading
    K-8's *"after `revoke` alone, renew returns a new token"* as *"never a
    reuse"*. The reuse rule refuses a revoked token, so K-8 is held by
    `test_revoke_alone_does_not_withdraw_the_scope_renew_mints` without it.
    Under -P a fresh mint revokes what it replaces, so a renewal that always
    minted revoked the token its holder was using, and every delegation
    rooted at it (validator pass 7b). go reuses here.
    """
    conn = await _connect()
    try:
        original = bytes(conn.capability["content_hash"])

        response = await _renew(peer, conn)
        assert response.status == 200, f"{response.status}: {response.result}"
        token, chain = _adopt(response)
        assert token.compute_hash() == original, (
            "renew minted fresh under unchanged policy; authenticate would "
            "hand back the held token (§4.2), and -P then revokes the one "
            "the holder is using"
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
    """**A handshake or `renew` mint's lifetime is its policy entry's `ttl_ms`
    — and with no entry, there is none** (S-6).

    > *"A token the handshake or `renew` mints under a policy entry —
    > `default` included — carries that entry's `ttl_ms`; absent, no
    > `expires_at`."*

    A renewal that read a fixed default instead would quietly undo the
    operator's scoping for every long-lived client — which is the population
    renewal exists for, so the divergence would be invisible to a short test
    and permanent in a deployment. That is why the lookup is the same one at
    both surfaces.

    ⚠ **The stranger arm is inverted from revision 10.** S-7 rev 9/10 made
    *every* mint for a key no policy entry names carry `expires_at`, so this
    row asserted the opposite of what it asserts now. Revision 12 deletes the
    floor's forced expiry: there is no longer a stranger/named-key
    distinction, only *"is there an entry, and does it set `ttl_ms`"*.
    """
    keypair = Keypair.generate()
    conn = await _connect(keypair)
    # The operator writes policy on its own session: under -P each renewal
    # revokes the token it replaces, so the renewing key's connection holds
    # only what its policy entry now grants.
    operator = await _connect()
    try:
        unnamed, _ = _adopt_on(conn, await _renew(peer, conn))
        assert unnamed.data.get("expires_at") is None, (
            "a key no policy entry names was renewed into a token with a "
            "forced `expires_at`: the floor is minted as landed §4.4 says, "
            f"and nothing forces a lifetime on it: {unnamed.data}"
        )
        assert "created_at" in unnamed.data

        # Name the key, with no `ttl_ms`: its authority is durable here.
        identity_hash = create_identity_entity(keypair).compute_hash()
        pattern = identity_hash.hex()
        configured = await asyncio.wait_for(
            operator.execute(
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
            operator.execute(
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
        for c in (conn, operator):
            c.close()
            await c.wait_closed()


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
        first, first_chain = _adopt_on(conn, await _renew(peer, conn))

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


# ⚠ **`test_renew_from_a_revoked_key_is_401_peer_revoked` is GONE**
# (revision 12). S-9 named this surface in terms — *"a `connect:renew` from
# it is 401 `peer_revoked`"* — and the 401/403 pair was deliberate: at
# `authenticate` and `renew` there is no authorization question yet, so a
# revoked key failed *authentication*, while a request authored by one was
# `403 peer_revoked`. Same code, different status, and the status told a
# caller which remedy it needed.
#
# S-9 is withdrawn (§0.4): **a stolen identity key is that identity**, and to
# whoever dials its `peer_id` the thief *is* that peer until each
# counterparty's operator withdraws what its policy and tokens grant. So a
# renewal is never refused on account of the caller's key — only on what
# policy grants it, which `test_revoke_alone_does_not_withdraw_the_scope_
# renew_mints` above covers.
