"""V7 v7.71 §3.3 authorization error-code contract — verdict-to-status pins.

The §5.2 verify_request DENY discriminator splits along a single line
(v7.71 §A4-AUTHZ):

  - step-1/step-2 (content hash + signature/author/identity resolution —
    the wire-side authentication half) → ``error_code="authentication_failed"``
    which the dispatcher maps to **401** (Class B-Common).
  - leaf-cap grantee that does not resolve → ``error_code="unresolvable_grantee"``
    → **401** (PR-3 single 401 carve-out; Class B-Python-1). This MUST win
    over the 403 grantee/author-mismatch verdict — an unresolvable grantee
    is not the same as a resolvable-but-wrong one.
  - revoked cap (the verifier KNOWS) → ``error_code="revoked"`` → the
    dispatcher emits **403 capability_revoked** (Class C / RULING-CLASS-C).
  - everything else (authorization domain) → 403 capability_denied default.

These pins assert at the ``verify_request_integrity`` layer (where the
error_code is decided); the dispatcher status mapping is covered by the
connection-level test in test_authenticated.py.
"""

from __future__ import annotations

import copy

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.protocol.auth import (
    create_authenticated_request,
    create_identity_entity,
    verify_request_integrity,
)
from entity_core.protocol.entity import Entity
from entity_core.protocol.messages import Execute

from entity_handlers.capability import (
    CAPABILITY_HANDLER_PATTERN,
    capability_handler,
)


@pytest.fixture
def peer():
    return PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()


def _full_access_cap() -> dict[str, object]:
    return {
        "grants": [{
            "handlers": {"include": ["*"]},
            "resources": {"include": ["*", "/*/*"]},
            "operations": {"include": ["*"]},
            "peers": {"include": ["*"]},
        }]
    }


async def _mint_cap(peer, caller_kp):
    """Mint a peer-rooted cap for caller_kp and persist its chain.

    Returns (cap_dict, chain_entities)."""
    requested = [{
        "handlers": {"include": ["system/tree"]},
        "resources": {"include": ["app/*"]},
        "operations": {"include": ["get"]},
    }]
    caller_identity = create_identity_entity(caller_kp)
    ctx = HandlerContext(
        local_peer_id=peer.keypair.peer_id,
        remote_peer_id=caller_kp.peer_id,
        handler_grant=_full_access_cap(),
        caller_capability=_full_access_cap(),
        emit_pathway=peer.emit_pathway,
        keypair=peer.keypair,
        included={},
        author_identity_hash=caller_identity.compute_hash(),
        remote_identity_hash=caller_identity.compute_hash(),
    )
    mint = await capability_handler(
        CAPABILITY_HANDLER_PATTERN, "request",
        {"data": {"grants": requested}}, ctx,
    )
    assert mint["status"] == 200, mint
    cap_hash = mint["result"]["data"]["token"]
    cap_dict = mint["envelope_included"][cap_hash]
    chain_entities: list[dict] = []
    for h, ent in mint["envelope_included"].items():
        if h == cap_hash:
            continue
        chain_entities.append(ent)
        peer.content_store.put(Entity.from_dict(ent))
    peer.content_store.put(Entity.from_dict(cap_dict))
    return cap_dict, chain_entities


async def _valid_envelope(peer, caller_kp):
    cap_dict, chain = await _mint_cap(peer, caller_kp)
    execute = Execute.create(
        uri=f"entity://{peer.keypair.peer_id}/app/anything",
        operation="get",
    )
    auth = create_authenticated_request(
        keypair=caller_kp, execute=execute,
        capability_dict=cap_dict, capability_chain=chain,
    )
    return auth.to_envelope()


def _sig_entity_index(envelope) -> int:
    for i, ent in enumerate(envelope.included):
        if ent.get("type") == "system/signature":
            # The execute signature targets the execute root.
            if ent.get("data", {}).get("target") == envelope.root.get("content_hash"):
                return i
    raise AssertionError("execute signature not found in included")


# --- Baseline: the new grantee-resolution check is a no-op for valid requests ---

@pytest.mark.asyncio
async def test_valid_request_still_passes(peer) -> None:
    envelope = await _valid_envelope(peer, peer.keypair)
    result = verify_request_integrity(envelope, local_peer_id=peer.peer_id, holds_issuance_record=None)
    assert result.valid is True, result.error


# --- Class B-Common: auth-class failures carry authentication_failed (→ 401) ---

@pytest.mark.asyncio
async def test_author_not_in_included_is_authentication_failed(peer) -> None:
    envelope = await _valid_envelope(peer, peer.keypair)
    author_hash = envelope.root["data"]["author"]
    envelope.included = [
        e for e in envelope.included if e.get("content_hash") != author_hash
    ]
    result = verify_request_integrity(envelope, local_peer_id=peer.peer_id, holds_issuance_record=None)
    assert result.valid is False
    assert result.error_code == "authentication_failed", result.error


@pytest.mark.asyncio
async def test_no_signature_is_authentication_failed(peer) -> None:
    envelope = await _valid_envelope(peer, peer.keypair)
    idx = _sig_entity_index(envelope)
    del envelope.included[idx]
    result = verify_request_integrity(envelope, local_peer_id=peer.peer_id, holds_issuance_record=None)
    assert result.valid is False
    assert result.error_code == "authentication_failed", result.error


@pytest.mark.asyncio
async def test_tampered_signature_is_authentication_failed(peer) -> None:
    envelope = await _valid_envelope(peer, peer.keypair)
    idx = _sig_entity_index(envelope)
    sig = copy.deepcopy(envelope.included[idx])
    raw = bytearray(sig["data"]["signature"])
    raw[0] ^= 0xFF  # flip a byte → signature no longer verifies
    sig["data"]["signature"] = bytes(raw)
    envelope.included[idx] = sig
    result = verify_request_integrity(envelope, local_peer_id=peer.peer_id, holds_issuance_record=None)
    assert result.valid is False
    assert result.error_code == "authentication_failed", result.error


# --- AUTHZ-GRANTEE-1, re-read against rev 8's R-i ----------------------------
#
# ⭐ **The vector flipped, and it flipped on OUR filing.** `SA-PY-81` reported
# that S-7's prose named `403 capability_denied` for a refusal this vector
# pinned at `401 unresolvable_grantee`, and that two rules collided with only
# one of them normative. Arch ruled R-i in our favour: *"the leaf grantee is
# matched by hash **before** it is resolved. Mismatch → `403
# capability_denied`; `401 unresolvable_grantee` only for an absent, zero or
# malformed grantee, or the author's own that does not resolve."*
#
# So the vector is not deleted, it is **split**: it was asserting one code
# for two different questions. The arch reasoning is what the split records
# — under request scoping, resolution-first made the status depend on whether
# some other party's identity happened to be carried.


@pytest.mark.asyncio
async def test_a_grantee_that_is_not_the_author_is_403_without_resolution(
    peer,
) -> None:
    """Well-formed, not the author → **403**, and nothing is resolved.

    This is the arm that moved. The grantee below is a perfectly well-formed
    hash that resolves to nothing, and that no longer decides the code:
    *"resolving a grantee that is about to be refused for not being the
    author is work with no verdict in it."*
    """
    cap_dict, chain = await _mint_cap(peer, peer.keypair)

    # A fresh, well-formed, unresolvable hash (33-byte ECFv1-SHA256 form:
    # 0x00 format byte + non-zero digest).
    bogus_grantee = bytes([0x00]) + bytes((0xC0 ^ i) & 0xFF for i in range(32))
    cap_entity = Entity(type=cap_dict["type"], data=dict(cap_dict["data"]))
    cap_entity.data["grantee"] = bogus_grantee
    cap_dict2 = cap_entity.to_dict()
    cap_dict2["content_hash"] = cap_entity.compute_hash()

    execute = Execute.create(
        uri=f"entity://{peer.keypair.peer_id}/app/anything",
        operation="get",
    )
    auth = create_authenticated_request(
        keypair=peer.keypair, execute=execute,
        capability_dict=cap_dict2, capability_chain=chain,
    )
    result = verify_request_integrity(
        auth.to_envelope(), local_peer_id=peer.peer_id, holds_issuance_record=None,
    )
    assert result.valid is False
    assert result.error_code == "capability_denied", result.error


@pytest.mark.asyncio
async def test_an_absent_or_malformed_grantee_is_still_401(peer) -> None:
    """Absent, zero, or not a well-formed hash → **401**, as it always was.

    Nothing to compare against the author, so the fault really is in the
    chain and `unresolvable_grantee` is the honest code. This half of the
    vector did not move.
    """
    cap_dict, chain = await _mint_cap(peer, peer.keypair)

    for broken in (None, bytes(33), b"\x00\x01\x02"):
        cap_entity = Entity(type=cap_dict["type"], data=dict(cap_dict["data"]))
        if broken is None:
            cap_entity.data.pop("grantee", None)
        else:
            cap_entity.data["grantee"] = broken
        cap_dict2 = cap_entity.to_dict()
        cap_dict2["content_hash"] = cap_entity.compute_hash()

        execute = Execute.create(
            uri=f"entity://{peer.keypair.peer_id}/app/anything",
            operation="get",
        )
        auth = create_authenticated_request(
            keypair=peer.keypair, execute=execute,
            capability_dict=cap_dict2, capability_chain=chain,
        )
        result = verify_request_integrity(
            auth.to_envelope(), local_peer_id=peer.peer_id, holds_issuance_record=None,
        )
        assert result.valid is False
        assert result.error_code == "unresolvable_grantee", (
            f"grantee={broken!r}: {result.error}"
        )


# --- post-0.8.3.41 -B G4 (DRAFT 6): an address under an unrun format is named ---

UNRUN = b"\x02" + b"\xab" * 64  # 0x02 is Reserved: every peer refuses it (§1.2)


async def _envelope_with(peer, *, capability_hash=None):
    cap_dict, chain = await _mint_cap(peer, peer.keypair)
    if capability_hash is not None:
        cap_dict = {**cap_dict, "content_hash": capability_hash}
    execute = Execute.create(
        uri=f"entity://{peer.keypair.peer_id}/app/anything", operation="get",
    )
    return create_authenticated_request(
        keypair=peer.keypair, execute=execute,
        capability_dict=cap_dict, capability_chain=chain,
    ).to_envelope()


@pytest.mark.asyncio
async def test_an_unrun_format_author_is_400_unsupported_at_the_signature_step(peer) -> None:
    """G4-a (a): this answered `401 authentication_failed` — a lookup miss."""
    envelope = await _valid_envelope(peer, peer.keypair)
    envelope.root["data"]["author"] = UNRUN
    result = verify_request_integrity(envelope, local_peer_id=peer.peer_id, holds_issuance_record=None)
    assert result.error_code == "unsupported_content_hash_format", result.error


@pytest.mark.asyncio
async def test_an_unrun_format_capability_is_400_unsupported_at_the_chain_step(peer) -> None:
    """G4-a (b): this answered `403 capability_denied`."""
    envelope = await _envelope_with(peer, capability_hash=UNRUN)
    result = verify_request_integrity(envelope, local_peer_id=peer.peer_id, holds_issuance_record=None)
    assert result.error_code == "unsupported_content_hash_format", result.error


def test_an_unrun_format_parent_is_named_where_collection_reaches_it() -> None:
    """G4-a (c): a `parent` under an unrun format is never looked up."""
    from entity_core.capability.delegation import (
        ChainCollectStatus,
        collect_authority_chain,
    )

    looked_up: list[bytes] = []
    leaf = {"data": {"parent": UNRUN}}
    result = collect_authority_chain(leaf, lambda h: looked_up.append(h))
    assert result.status == ChainCollectStatus.UNSUPPORTED_FORMAT
    assert looked_up == []
    # Malformed wins: `h'02'` (a code with no digest) is unreachable, not
    # unsupported — the chain step's `403` (G4-a arm (e)).
    assert collect_authority_chain(
        {"data": {"parent": b"\x02"}}, lambda h: None,
    ).status == ChainCollectStatus.UNREACHABLE


def test_member_types_refuse_an_author_or_capability_that_does_not_decode() -> None:
    """G4 DRAFT 6: `h'02'` at `author`/`capability` is `400 invalid_request`."""
    from entity_core.protocol.messages import execute_root_decode_defect

    base = Execute.create(uri="entity://x/app/a", operation="get").to_entity()
    for member in ("author", "capability"):
        data = copy.deepcopy(base["data"])
        data[member] = b"\x02"
        assert execute_root_decode_defect(data) is not None, member
        data[member] = UNRUN  # decodes: judged where it is resolved
        assert execute_root_decode_defect(data) is None, member
