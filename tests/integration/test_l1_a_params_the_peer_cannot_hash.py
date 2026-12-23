"""Core `-L` L1 — a `params` whose hash the peer cannot compute, on the wire.

`PROPOSAL-POST-0.8.4-L` §4, §5.2 *How deep member types goes*:

> *"A `params` whose `content_hash` is under a format the peer does not run
> cannot be bound, and is refused here, **`400
> unsupported_content_hash_format`** (§1.2), never as a hash that does not
> bind. **Malformed wins `[MUST]`:** member types judges every member's type
> first, a `content_hash` that does not decode included, and only a request
> whose members all have their declared types reaches this test, so its code
> does not depend on which formats a peer runs."*

⛔ This peer answered `400 invalid_request`: `_params_defect` recomputed the
hash under the format it named, the recompute raised, and the refusal read
*"cannot be checked"* — the remedy *fix your bytes* for bytes that may be
right. go's row `format_agility.params_content_hash_unrun_format_400_
unsupported_content_hash_format` (PARAMS-FMT-1) measured it.

⚠ **The ordering half is the half a one-line fix breaks.** Member types
judged `params` BEFORE `resource` and `bounds`, so a fix that refused the
unrun format where the binding was checked would answer a request with a
mistyped `resource.targets` beside it `unsupported_content_hash_format` at
this peer and `invalid_request` at a peer running that format. The
PARAMS-FMT-2 rows drive a malformed member on both sides of `params` in the
judging order.

Every row is over the wire, because §5.2a's rows are `(status, code)` pairs
and the status half is applied at the wire boundary.
"""

from __future__ import annotations

import asyncio
import os
import time
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.connect import CONNECT_URI
from entity_core.peer.builder import PeerBuilder
from entity_core.protocol.auth import (
    create_identity_entity,
    create_signature_entity,
)
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import Execute, ExecuteResponse
from entity_core.protocol.request_name import request_name
from tests.session_helpers import SessionUnderTest, open_established

PORT = 19761

#: Three ways to be under a format this peer does not run (§1.2): the
#: Reserved `0x02` at its own width, an unallocated single-byte code, and
#: the reserved value 255 as a minimal two-byte varint (`0xFF 0x01`).
UNRUN_FORMAT_HASHES = {
    "reserved_0x02": bytes([0x02]) + b"\x5a" * 64,
    "unallocated_0x05": bytes([0x05]) + b"\x5a" * 32,
    "reserved_255": bytes([0xFF, 0x01]) + b"\x5a" * 32,
}


@pytest.fixture
async def server_peer():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT)
    yield peer
    await peer.stop()


async def _established(keypair: Keypair) -> tuple[SessionUnderTest, dict, list[dict]]:
    """An established session plus the capability its `authenticate` granted."""
    session, response_env = await open_established("127.0.0.1", PORT, keypair)
    response = ExecuteResponse.from_entity(response_env.root)
    assert int(response.status) == 200, response.result
    token_hash = (response.result.get("data") or {}).get("token")
    capability = response_env.find_included(token_hash)
    assert capability is not None, "the authenticate response carried no token"
    chain: list[dict] = []
    cap_sig = response_env.find_signature_for_target(capability["content_hash"])
    if cap_sig:
        chain.append(cap_sig)
    granter = (capability.get("data") or {}).get("granter")
    if granter:
        granter_identity = response_env.find_included(granter)
        if granter_identity:
            chain.append(granter_identity)
    return session, capability, chain


async def _send(
    session: SessionUnderTest, envelope: Envelope,
) -> tuple[int, str, dict[str, Any]]:
    await session.send(envelope)
    response_env = await asyncio.wait_for(session.recv(), timeout=5)
    response = ExecuteResponse.from_entity(response_env.root)
    data = response.result.get("data", {}) if isinstance(response.result, dict) else {}
    return int(response.status), str(data.get("code", "")), response_env.root["data"]


def _params_under(content_hash: bytes) -> dict[str, Any]:
    params = Entity(
        type="system/protocol/params", data={"path": "data/probe"},
    ).to_dict(include_hash=True)
    params["content_hash"] = content_hash
    return params


def _raw_request(
    peer, author: Keypair, capability: dict, chain: list[dict], **overrides: Any,
) -> Envelope:
    """A signed EXECUTE whose `data` is built by hand.

    ⚠ Hand-built on purpose: `Execute` would recompute `params`'s hash under
    a format this peer runs and the row would measure the constructor.
    """
    identity = create_identity_entity(author)
    identity_hash = identity.compute_hash()
    data: dict[str, Any] = {
        "request_id": "l1-probe",
        "uri": f"entity://{peer.peer_id}/system/tree",
        "operation": "get",
        "params": Entity(
            type="system/protocol/params", data={"path": "data/probe"},
        ).to_dict(include_hash=True),
        "author": identity_hash,
        "capability": capability["content_hash"],
        "audience": peer.peer_id,
    }
    data.update(overrides)
    root = Entity(type=Execute.TYPE, data=data)
    signature = create_signature_entity(
        author, target_hash=root.compute_hash(), signer_identity_hash=identity_hash,
    )
    return Envelope(
        root=root.to_dict(include_hash=True),
        included=[
            identity.to_dict(include_hash=True),
            capability,
            signature.to_dict(include_hash=True),
            *chain,
        ],
    )


@pytest.mark.asyncio
class TestParamsFmt1:
    """PARAMS-FMT-1 and its control (`-L` §6)."""

    @pytest.mark.parametrize("label", sorted(UNRUN_FORMAT_HASHES))
    async def test_a_params_under_an_unrun_format_is_400_unsupported_content_hash_format(
        self, server_peer, label,
    ):
        """`400 unsupported_content_hash_format`, carrying `request` (§5.2a)."""
        kp = Keypair.generate()
        session, cap, chain = await _established(kp)
        try:
            envelope = _raw_request(
                server_peer, kp, cap, chain,
                params=_params_under(UNRUN_FORMAT_HASHES[label]),
            )
            status, code, data = await _send(session, envelope)
            assert (status, code) == (400, "unsupported_content_hash_format"), (
                label, status, code, data,
            )
            assert data.get("request") == request_name(envelope.to_dict()), (
                "the refusal is at member types, after the boundary admitted "
                "the frame, so it names the envelope (§5.2a)"
            )
        finally:
            session.close()

    async def test_control_a_sha256_params_that_does_not_bind_is_invalid_request(
        self, server_peer,
    ):
        """The control: a hash this peer CAN compute, and it does not bind."""
        kp = Keypair.generate()
        session, cap, chain = await _established(kp)
        try:
            status, code, _data = await _send(session, _raw_request(
                server_peer, kp, cap, chain,
                params=_params_under(bytes([0x00]) + b"\x5a" * 32),
            ))
            assert (status, code) == (400, "invalid_request"), (status, code)
        finally:
            session.close()


#: A mistyped member on each side of `params` in member types' judging
#: order: `uri` is judged before `params`, `resource` and `bounds` after it.
MALFORMED_BESIDE = {
    "uri_not_text": {"uri": 5},
    "resource_targets_not_a_list": {"resource": {"targets": 5}},
    "bounds_ttl_not_a_uint": {"bounds": {"ttl": "soon"}},
}


@pytest.mark.asyncio
class TestParamsFmt2:
    """PARAMS-FMT-2 and its control: malformed wins inside member types."""

    @pytest.mark.parametrize("label", sorted(MALFORMED_BESIDE))
    async def test_an_unrun_params_beside_a_mistyped_member_is_invalid_request(
        self, server_peer, label,
    ):
        kp = Keypair.generate()
        session, cap, chain = await _established(kp)
        try:
            status, code, _data = await _send(session, _raw_request(
                server_peer, kp, cap, chain,
                params=_params_under(UNRUN_FORMAT_HASHES["reserved_0x02"]),
                **MALFORMED_BESIDE[label],
            ))
            assert (status, code) == (400, "invalid_request"), (
                label, status, code,
                "a mistyped member is refused whatever formats a peer runs; "
                "the format test is reached only once every member typed",
            )
        finally:
            session.close()

    async def test_control_with_every_member_typed_the_answer_is_params_fmt_1s(
        self, server_peer,
    ):
        kp = Keypair.generate()
        session, cap, chain = await _established(kp)
        try:
            status, code, _data = await _send(session, _raw_request(
                server_peer, kp, cap, chain,
                params=_params_under(UNRUN_FORMAT_HASHES["reserved_0x02"]),
                resource={"targets": [f"/{server_peer.peer_id}/data/probe"]},
                bounds={"ttl": 5},
            ))
            assert (status, code) == (400, "unsupported_content_hash_format"), (
                status, code,
            )
        finally:
            session.close()

    async def test_a_params_hash_that_does_not_decode_is_invalid_request(
        self, server_peer,
    ):
        """*"a `content_hash` that does not decode included"*: `h'02'` is a
        format code with no digest — malformed, whatever the code names."""
        kp = Keypair.generate()
        session, cap, chain = await _established(kp)
        try:
            status, code, _data = await _send(session, _raw_request(
                server_peer, kp, cap, chain, params=_params_under(b"\x02"),
            ))
            assert (status, code) == (400, "invalid_request"), (status, code)
        finally:
            session.close()


@pytest.mark.asyncio
async def test_the_connect_path_judges_member_types_the_same_way(server_peer):
    """§4.7 step 1a is §5.2's member types *"here too"* — one rule for every
    EXECUTE path — so an unrun-format `params` on a second `authenticate` is
    refused at step 1a with L1's code, ahead of step 3's `409`.

    ⚠ `-L` amends §5.2 and not §4.7, whose step 1a names `invalid_request`
    for *"a member that does not have its declared type"*; this row pins the
    reading that the step is §5.2's, entire (SA-PY-NEXT in the -L report).
    """
    kp = Keypair.generate()
    session, cap, _chain = await _established(kp)
    try:
        identity = create_identity_entity(kp)
        identity_hash = identity.compute_hash()
        root = Entity(type=Execute.TYPE, data={
            "request_id": "l1-connect",
            "uri": f"entity://{server_peer.peer_id}/{CONNECT_URI}",
            "operation": "authenticate",
            "params": _params_under(UNRUN_FORMAT_HASHES["reserved_0x02"]),
        })
        signature = create_signature_entity(
            kp, target_hash=root.compute_hash(), signer_identity_hash=identity_hash,
        )
        status, code, _data = await _send(session, Envelope(
            root=root.to_dict(include_hash=True),
            included=[
                identity.to_dict(include_hash=True),
                signature.to_dict(include_hash=True),
            ],
        ))
        assert (status, code) == (400, "unsupported_content_hash_format"), (
            status, code,
        )
    finally:
        session.close()


def _renew(peer, params: dict[str, Any]) -> Envelope:
    """The session's bare `connect:renew` (§4.2a: no author, no signature),
    its `params` replaced — go's row builds it the same way."""
    root = Entity(type=Execute.TYPE, data={
        "request_id": f"l1-renew-{time.time_ns()}",
        "uri": f"entity://{peer.peer_id}/{CONNECT_URI}",
        "operation": "renew",
        "params": params,
    })
    return Envelope(root=root.to_dict(include_hash=True))


@pytest.mark.asyncio
class TestConnectRenewParamsFmt:
    """`-L` step 1a on the connect path — go's row `format_agility.connect_
    params_unrun_format_400_unsupported_content_hash_format` (arch `-09-i`).

    > §4.7 step 1a inherits L1's code (`-L` Am. 1, folded at 0.8.4.14): *"a
    > format the peer runs is its own set, never what a session advertised or
    > negotiated"* (our SA-PY-157 (a), (c)).
    """

    @pytest.mark.parametrize("label", sorted(UNRUN_FORMAT_HASHES))
    async def test_a_renew_whose_params_is_under_an_unrun_format(self, server_peer, label):
        session, _cap, _chain = await _established(Keypair.generate())
        try:
            sent = _renew(server_peer, {
                "type": "primitive/any", "data": {},
                "content_hash": UNRUN_FORMAT_HASHES[label],
            })
            status, code, data = await _send(session, sent)
            assert (status, code) == (400, "unsupported_content_hash_format"), (
                label, status, code, data,
            )
            assert data.get("request") == request_name(sent.to_dict())
        finally:
            session.close()

    async def test_control_a_sha256_params_that_does_not_bind_is_invalid_request(
        self, server_peer,
    ):
        session, _cap, _chain = await _established(Keypair.generate())
        try:
            sent = _renew(server_peer, {
                "type": "primitive/any", "data": {},
                "content_hash": bytes([0x00]) + b"\x5a" * 32,
            })
            status, code, data = await _send(session, sent)
            assert (status, code) == (400, "invalid_request"), (status, code)
            assert data.get("request") == request_name(sent.to_dict())
        finally:
            session.close()

    async def test_control_a_format_the_peer_runs_and_did_not_negotiate_is_served(
        self, server_peer,
    ):
        """The peer's OWN set: SHA-384 is a format this SHA-256-home peer runs
        though its hello does not list it and the session negotiated SHA-256,
        and content travels under its own format (§4.5a item 2) — so a
        `params` authored under it binds, and the renew is served."""
        session, _cap, _chain = await _established(Keypair.generate())
        try:
            params = Entity(
                type="primitive/any", data={}, hash_algorithm=0x01,
            ).to_dict(include_hash=True)
            assert params["content_hash"][0] == 0x01
            status, code, data = await _send(session, _renew(server_peer, params))
            assert status == 200, (status, code, data)
        finally:
            session.close()


# ---------------------------------------------------------------------------
# KEYTYPE-AUTHOR-1 (`-L` L2), on the wire — the arm is `verify_request_integrity`'s
# `key_type_unverifiable(identity_dict)`; its in-process pins are in
# `tests/unit/test_chain_step_codes_c4_c21.py` and
# `tests/unit/test_l2_a_key_the_peer_cannot_verify.py`.
# ---------------------------------------------------------------------------


def _ml_dsa_65_authored(
    peer, capability: dict, chain: list[dict], *, carry_author: bool,
    key_type: object = "ml-dsa-65",
) -> Envelope:
    """A request authored by an ML-DSA-65 `system/peer`, signed under it.

    §7.3: ML-DSA-65 is allocated and verified nowhere, so its signature is
    random bytes of its width — no peer can tell, which is the point. It
    carries `expires_at`: its author is not the session's peer, so it is an
    unprotected request and must bound its own replay (§4.2a).
    """
    peer_data: dict = {"public_key": os.urandom(1952)}
    if key_type is not _ABSENT:
        peer_data["key_type"] = key_type
    identity = Entity(type="system/peer", data=peer_data).to_dict(include_hash=True)
    identity_hash = identity["content_hash"]
    root = Entity(type=Execute.TYPE, data={
        "request_id": "l2-author",
        "uri": f"entity://{peer.peer_id}/system/tree",
        "operation": "get",
        "params": Entity(
            type="system/protocol/params", data={"path": "data/probe"},
        ).to_dict(include_hash=True),
        "author": identity_hash,
        "capability": capability["content_hash"],
        "audience": peer.peer_id,
        "expires_at": int(time.time() * 1000) + 60_000,
    }).to_dict(include_hash=True)
    signature = Entity(type="system/signature", data={
        "target": root["content_hash"],
        "signer": identity_hash,
        "signature": os.urandom(3309),
    }).to_dict(include_hash=True)
    included = [capability, signature, *chain]
    if carry_author:
        included.insert(0, identity)
    return Envelope(root=root, included=included)


#: An author whose `system/peer` carries no `key_type` member at all.
_ABSENT = object()


@pytest.mark.asyncio
class TestKeytypeAuthor1:
    async def test_an_ml_dsa_65_author_is_400_unsupported_key_type(self, server_peer):
        kp = Keypair.generate()
        session, cap, chain = await _established(kp)
        try:
            envelope = _ml_dsa_65_authored(server_peer, cap, chain, carry_author=True)
            status, code, data = await _send(session, envelope)
            assert (status, code) == (400, "unsupported_key_type"), (status, code)
            assert data.get("request") == request_name(envelope.to_dict())
        finally:
            session.close()

    @pytest.mark.parametrize("key_type", ["rsa-4096", "x-not-a-key-type", "ED25519"])
    async def test_a_key_type_string_section_1_5_does_not_list_is_400_unsupported_key_type(
        self, server_peer, key_type,
    ):
        """Arm b (`-L` Amendment 1 §9.3; go's KEYTYPE-AUTHOR-1 arm b at oracle
        `5796d722`): a string §1.5 does not list is refused as one it lists and
        the peer does not verify. ``ED25519`` is not ``ed25519``: the list is of
        exact strings."""
        kp = Keypair.generate()
        session, cap, chain = await _established(kp)
        try:
            envelope = _ml_dsa_65_authored(
                server_peer, cap, chain, carry_author=True, key_type=key_type,
            )
            status, code, data = await _send(session, envelope)
            assert (status, code) == (400, "unsupported_key_type"), (status, code)
            assert data.get("request") == request_name(envelope.to_dict())
        finally:
            session.close()

    @pytest.mark.parametrize("key_type", [_ABSENT, 5, b"ed25519"], ids=["absent", "uint", "bytes"])
    async def test_c_row_69_an_author_naming_no_key_type_string_is_401(
        self, server_peer, key_type,
    ):
        """Core `-C` Am. 9 row 69: an identity that names no `key_type`
        STRING names no algorithm, so it is not refused for its key type —
        it verifies nothing, and the request has no verified signer: `401`.
        Never `400 unsupported_key_type` (the control above: a string §1.5
        does not list)."""
        kp = Keypair.generate()
        session, cap, chain = await _established(kp)
        try:
            envelope = _ml_dsa_65_authored(
                server_peer, cap, chain, carry_author=True, key_type=key_type,
            )
            status, code, _data = await _send(session, envelope)
            assert status == 401, (status, code)
        finally:
            session.close()

    async def test_control_the_author_absent_from_included_is_401(self, server_peer):
        kp = Keypair.generate()
        session, cap, chain = await _established(kp)
        try:
            status, code, data = await _send(session, _ml_dsa_65_authored(
                server_peer, cap, chain, carry_author=False,
            ))
            assert (status, code) == (401, "authentication_failed"), (status, code, data)
        finally:
            session.close()
