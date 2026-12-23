"""`connect:renew` — S-6's renewal on the live session, signed since core `-E` E1.

> *"`renew` is proved as `authenticate` is `[MUST]`. Its params are a
> `system/protocol/connect/renew` entity and its `included` carries the
> sender's `system/peer`, one `session-proof` with `role: "renew"`, and the
> signature over it."* (core `PROPOSAL-POST-0.8.4-E` DRAFT 2 §1, with
> Amendment 1 §12.)

.. rubric:: Why it is signed now

A `renew` mints a handshake token, and a fresh handshake token revokes every
earlier one the identity holds (§4.2) — on every session, not just this one.
Unsigned, one session's `renew` ended what the identity held everywhere,
which §4.0's *"a `connect` operation has no effect beyond its own session"*
forbids. The proof's `binding` makes a `renew` valid on its own session only,
and `replaces` makes it single-use.

.. rubric:: What changed in these rows, and why each flip is right

* **A `renew` always mints** (Amendment 1 ruling 1). These rows used to
  assert the held token came back under unchanged policy (§4.2's reuse); that
  *MAY* is now `authenticate`'s only, or the same `renew` would pass step 3
  twice.
* **A `renew` naming a revoked token is `403 capability_revoked`.** K-8 rev 4
  had *"after `revoke` alone, renew returns a new token"*; step 3 refuses
  revocation, so the holder re-establishes instead, and the new session's
  `authenticate` mints.

The rows `-E` §9 owes are all here, over a socket: signed and accepted, an
expired unrevoked `replaces` accepted, a second presentation refused, a
`ZERO_HASH` renewal after delivery refused, a reflected or foreign-session
proof refused, and Amendment 1's order — params that are not a `renew` are
`400` **before** a bad proof can answer `401`.
"""

from __future__ import annotations

import asyncio
import time

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.connect import RENEW_TYPE, create_connect_renew_execute
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import (
    create_identity_entity,
    create_peer_entity,
    create_signature_entity,
)
from entity_core.protocol.entity import Entity
from entity_core.protocol.session_proof import PROOF_TYPE
from entity_core.utils.ecf import ZERO_HASH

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


async def _renew(conn: Connection):
    """The session's own signed `renew`, adopted on a `200` (``Connection.renew``)."""
    return await conn.renew(timeout=5.0)


async def _send_renew(conn: Connection, params: dict, included: list[dict]):
    """A `renew` built by hand: whatever params and `included` the row needs."""
    return await asyncio.wait_for(
        conn.execute(
            uri="system/protocol/connect",
            operation="renew",
            params=params,
            authenticated=False,
            included=included,
        ),
        timeout=5.0,
    )


def _honest_parts(conn: Connection, replaces: bytes | None = None):
    """``(params, included)`` of the session's honest `renew`."""
    held = conn.capability["content_hash"]
    execute, included = create_connect_renew_execute(
        conn.keypair,
        conn.binding,
        channel=conn.channel,
        replaces=bytes(held) if replaces is None else replaces,
        algorithm=conn.active_hash_format,
    )
    return execute.params, included


def _proof_over(
    conn: Connection,
    params: dict,
    *,
    role: str = "renew",
    binding: bytes | None = None,
) -> list[dict]:
    """A proof over ``params`` with one member changed, signed honestly.

    Built here rather than by ``build_session_proof``, which refuses a role
    it does not know — the row has to be able to send one.
    """
    fmt = conn.active_hash_format
    params_hash = Entity(
        type=params["type"], data=params["data"], hash_algorithm=fmt,
    ).compute_hash()
    proof = Entity(
        type=PROOF_TYPE,
        data={
            "role": role,
            "peer_id": conn.keypair.peer_id,
            "binding": bytes(conn.binding if binding is None else binding),
            "channel": conn.channel,
            "declarations": params_hash,
        },
        hash_algorithm=fmt,
    )
    identity = create_peer_entity(conn.keypair.public_key_bytes(), conn.keypair.key_type)
    sig = create_signature_entity(
        conn.keypair, proof.compute_hash(), identity.compute_hash(), algorithm=fmt,
    )
    return [identity.to_dict(), proof.to_dict(), sig.to_dict()]


def _code(response) -> tuple[int, str | None]:
    result = response.result or {}
    return int(response.status), (result.get("data") or {}).get("code")


def _token_from(response) -> Entity:
    """The renewed token, read out of the response's `included`."""
    assert response.result["type"] == "system/capability/grant", response.result
    token_hash = response.result["data"].get("token")
    assert isinstance(token_hash, (bytes, bytearray)) and token_hash, response.result
    carried = (response.envelope_included or {}).get(bytes(token_hash))
    assert carried is not None, (
        "renew's grant names a token its response does not carry, so the "
        "holder cannot adopt it"
    )
    entity, _ = Entity.from_wire_dict(carried)
    assert entity.compute_hash() == bytes(token_hash)
    return entity


async def _read_under(peer, conn: Connection, token: dict | None = None, chain=None):
    """An ordinary request under ``token`` (the connection's own by default)."""
    return await asyncio.wait_for(
        conn.execute(
            uri=f"entity://{peer.keypair.peer_id}/system/tree",
            operation="get",
            params={"type": "primitive/any", "data": {"path": "system/type/system/peer"}},
            resource={"targets": ["system/type/system/peer"]},
            capability_override=token,
            capability_chain_override=chain,
        ),
        timeout=5.0,
    )


async def _control(conn: Connection) -> None:
    """Every refusal row's last step: the honest `renew` is still `200`.

    A refused `renew` changes nothing and leaves the session established.
    """
    response = await _renew(conn)
    assert response.status == 200, (
        f"after the refusal the session's honest renew answered "
        f"{response.status} {response.result} — a refused renew changes nothing"
    )


# ---------------------------------------------------------------------------
# Accepted
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_signed_renew_mints_a_fresh_token_and_revokes_the_one_it_replaces(peer):
    """`renew_signed_accepted`, and both halves of what it delivers.

    Fresh (Amendment 1 ruling 1), usable, and the token it replaces is
    revoked (§4.2), so the holder has to adopt the new one.
    """
    conn = await _connect()
    try:
        original, original_chain = conn.capability, conn.capability_chain
        response = await _renew(conn)
        assert response.status == 200, f"{response.status}: {response.result}"
        token = _token_from(response)
        assert token.compute_hash() != bytes(original["content_hash"]), (
            "renew handed back the token it names as replaced: the same renew "
            "would then pass step 3 again (Amendment 1 ruling 1)"
        )
        assert (await _read_under(peer, conn)).status == 200, (
            "the renewed token, adopted, authorized nothing"
        )
        refused = await _read_under(peer, conn, original, original_chain)
        assert _code(refused) == (403, "capability_revoked"), (
            f"the replaced token still authorizes: {refused.status} {refused.result}"
        )
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_renew_mints_the_lifetime_policy_gives_this_key(peer):
    """**A handshake or `renew` mint's lifetime is its policy entry's `ttl_ms`
    — and with no entry, there is none** (S-6).

    A renewal that read a fixed default would quietly undo the operator's
    scoping for every long-lived client — the population renewal exists for.
    """
    keypair = Keypair.generate()
    conn = await _connect(keypair)
    operator = await _connect()
    try:
        unnamed = _token_from(await _renew(conn))
        assert unnamed.data.get("expires_at") is None, unnamed.data
        assert "created_at" in unnamed.data

        identity_hash = create_identity_entity(keypair).compute_hash()
        pattern = identity_hash.hex()

        async def configure(entry: dict) -> None:
            configured = await asyncio.wait_for(
                operator.execute(
                    uri=f"entity://{peer.keypair.peer_id}/system/capability",
                    operation="configure",
                    params={"type": "system/capability/policy-entry", "data": entry},
                    resource={"targets": [f"system/capability/policy/{pattern}"]},
                ),
                timeout=5.0,
            )
            assert configured.status == 200, configured.result

        grants = [{
            "handlers": {"include": ["system/tree"]},
            "resources": {"include": ["/*/*"]},
            "operations": {"include": ["get"]},
        }]
        await configure({"peer_pattern": pattern, "grants": grants})
        named = _token_from(await _renew(conn))
        assert named.data.get("expires_at") is None, named.data

        await configure({"peer_pattern": pattern, "ttl_ms": 7_200_000, "grants": grants})
        bounded = _token_from(await _renew(conn))
        assert bounded.data["expires_at"] - bounded.data["created_at"] == 7_200_000
    finally:
        for c in (conn, operator):
            c.close()
            await c.wait_closed()


@pytest.mark.asyncio
async def test_an_expired_unrevoked_replaces_is_renewed(peer):
    """`renew_expired_replaces_accepted`: expiry is what `renew` is for.

    Step 3 refuses revocation and nothing else, and it reads the
    last-delivered record, which outlives the token's expiry — a reader gated
    on expiry would see *"delivered none"* here and refuse.
    """
    keypair = Keypair.generate()
    operator = await _connect()
    pattern = create_identity_entity(keypair).compute_hash().hex()
    try:
        configured = await asyncio.wait_for(
            operator.execute(
                uri=f"entity://{peer.keypair.peer_id}/system/capability",
                operation="configure",
                params={
                    "type": "system/capability/policy-entry",
                    "data": {
                        "peer_pattern": pattern,
                        "ttl_ms": 1_000,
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
    finally:
        operator.close()
        await operator.wait_closed()

    conn = await _connect(keypair)
    try:
        expires_at = conn.capability["data"]["expires_at"]
        wait = expires_at / 1000 - time.time() + 0.25
        assert wait < 5, f"the token expires {wait:.1f}s out under ttl_ms 1000"
        if wait > 0:
            await asyncio.sleep(wait)
        response = await _renew(conn)
        assert response.status == 200, (
            f"a renew naming the delivered token past its expires_at, "
            f"unrevoked, answered {response.status} {response.result}"
        )
    finally:
        conn.close()
        await conn.wait_closed()


# ---------------------------------------------------------------------------
# Step 3 — the token replaced
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_served_renew_presented_again_is_403_revoked(peer):
    """`renew_second_presentation_403_revoked`: `replaces` makes it single-use."""
    conn = await _connect()
    try:
        params, included = _honest_parts(conn)
        first = await _send_renew(conn, params, included)
        assert first.status == 200, first.result
        again = await _send_renew(conn, params, included)
        assert _code(again) == (403, "capability_revoked"), again.result
        conn.capability = (first.envelope_included or {})[
            bytes(first.result["data"]["token"])
        ]
        await _control(conn)
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_zero_hash_after_a_delivery_is_403_revoked(peer):
    """`renew_zero_hash_after_delivery_403_revoked`.

    The authenticate delivered a token, so *"none delivered"* is false.
    """
    conn = await _connect()
    try:
        params, included = _honest_parts(conn, replaces=ZERO_HASH)
        refused = await _send_renew(conn, params, included)
        assert _code(refused) == (403, "capability_revoked"), refused.result
        await _control(conn)
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_a_renew_naming_a_revoked_token_is_403_and_a_new_session_mints(peer):
    """Step 3 refuses revocation, so a bare `revoke` ends renewal of that token.

    ⛔ **This row asserted the opposite** (K-8 rev 4: *"after `revoke` alone,
    renew returns a new token"*). Under E1 the remedy is the one `-E` names
    for a token another session replaced: re-establish. The new session's
    `authenticate` mints, because §4.2's reuse refuses a revoked token, and
    its renew is served.
    """
    keypair = Keypair.generate()
    conn = await _connect(keypair)
    try:
        held, chain = conn.capability, conn.capability_chain
        revoke = await asyncio.wait_for(
            conn.execute(
                uri=f"entity://{peer.keypair.peer_id}/system/capability",
                operation="revoke",
                params={
                    "type": "system/capability/revoke-request",
                    "data": {"token": bytes(held["content_hash"]), "reason": "k8"},
                },
                included=[held, *chain],
            ),
            timeout=5.0,
        )
        assert revoke.status == 200, f"{revoke.status}: {revoke.result}"
        refused = await _renew(conn)
        assert _code(refused) == (403, "capability_revoked"), refused.result
    finally:
        conn.close()
        await conn.wait_closed()

    again = await _connect(keypair)
    try:
        assert again.capability["content_hash"] != held["content_hash"]
        assert (await _renew(again)).status == 200
    finally:
        again.close()
        await again.wait_closed()


# ---------------------------------------------------------------------------
# Steps 1–2 — the proof
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("role", ["initiator", "responder", "authenticate"])
async def test_a_proof_whose_role_is_not_renew_is_401(peer, role):
    """`renew_proof_role_not_renew_401`: `role` keeps a renew proof from being
    read as an authenticate proof, and the reverse."""
    conn = await _connect()
    try:
        params, _ = _honest_parts(conn)
        refused = await _send_renew(conn, params, _proof_over(conn, params, role=role))
        assert _code(refused) == (401, "authentication_failed"), refused.result
        await _control(conn)
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_a_proof_over_another_sessions_binding_is_401(peer):
    """`renew_proof_other_session_binding_401`: a captured `renew` is valid on
    its own session only."""
    conn = await _connect()
    other = await _connect()
    try:
        assert other.binding != conn.binding
        params, _ = _honest_parts(conn)
        refused = await _send_renew(
            conn, params, _proof_over(conn, params, binding=other.binding),
        )
        assert _code(refused) == (401, "authentication_failed"), refused.result
        await _control(conn)
    finally:
        for c in (conn, other):
            c.close()
            await c.wait_closed()


@pytest.mark.asyncio
async def test_a_typed_renew_with_no_proof_is_401(peer):
    """`renew_unsigned_401`, its first arm: the params pass step 4, the proof
    is absent."""
    conn = await _connect()
    try:
        params, _ = _honest_parts(conn)
        refused = await _send_renew(conn, params, [])
        assert _code(refused) == (401, "authentication_failed"), refused.result
        await _control(conn)
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_a_proof_whose_declarations_is_not_the_params_hash_is_401(peer):
    """Step 1's `declarations` clause: the proof covers the params it travels
    with, so it cannot be moved onto another `replaces`."""
    conn = await _connect()
    try:
        params, _ = _honest_parts(conn)
        _, other_included = _honest_parts(conn, replaces=ZERO_HASH)
        refused = await _send_renew(conn, params, other_included)
        assert _code(refused) == (401, "authentication_failed"), refused.result
        await _control(conn)
    finally:
        conn.close()
        await conn.wait_closed()


# ---------------------------------------------------------------------------
# §4.7 step 4 — the params, before the proof (Amendment 1 ruling 3)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_pre_e1_renew_is_400_invalid_request(peer):
    """The old empty `primitive/any` params, no proof → `400`, not `401`."""
    conn = await _connect()
    try:
        refused = await _send_renew(conn, {"type": "primitive/any", "data": {}}, [])
        assert _code(refused) == (400, "invalid_request"), refused.result
        await _control(conn)
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_params_not_a_renew_are_400_before_a_bad_proof_is_401(peer):
    """The order check: wrong-typed params **and** a wrong-role proof.

    §4.7 step 4 judges the params before §4.6's proof steps, so a peer that
    checked the proof first answers `401` here and fails.
    """
    conn = await _connect()
    try:
        params = {"type": "primitive/any", "data": {}}
        refused = await _send_renew(
            conn, params, _proof_over(conn, params, role="initiator"),
        )
        assert _code(refused) == (400, "invalid_request"), refused.result
        await _control(conn)
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "data",
    [{}, {"replaces": 5}, {"replaces": b""}, {"replaces": b"\x00" * 32}],
    ids=["absent", "not-bytes", "empty", "short-zero-run"],
)
async def test_a_replaces_that_is_not_a_system_hash_is_400(peer, data):
    """`replaces` absent or not a `system/hash` → `400 invalid_request`, under
    an honest proof over the params. Only `ZERO_HASH`'s one spelling is the
    zero hash (`0.8.3.41` -A Z1); a shorter run of zeros is not."""
    conn = await _connect()
    try:
        params = Entity(
            type=RENEW_TYPE, data=data, hash_algorithm=conn.active_hash_format,
        ).to_dict()
        refused = await _send_renew(conn, params, _proof_over(conn, params))
        assert _code(refused) == (400, "invalid_request"), refused.result
        await _control(conn)
    finally:
        conn.close()
        await conn.wait_closed()


# ⚠ **`test_renew_from_a_revoked_key_is_401_peer_revoked` is GONE**
# (revision 12). S-9 is withdrawn (§0.4): **a stolen identity key is that
# identity**, so a renewal is never refused on account of the caller's key —
# only on what policy grants it and on the token it names.
