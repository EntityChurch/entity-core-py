"""End-to-end test for EXTENSION-ROLE §4.7 initial-grant-policy
resolver, mirroring the cross-impl validator's TV-RV-2.7 fixture
(`role_stage2_recognize_on_attest_*`).

Drives a real connection through `Connection.connect`, exercising:
- the connect handler reading the peer's installed grant resolver,
- the resolver consulting the policy entity at AUTHENTICATE,
- recognition of an agent-cert chain to the trusted quorum,
- the resulting capability carrying the policy's role grants on
  the wire (NOT the static fallback / connect-scope grants).

Sanity check that --debug doesn't short-circuit a bound policy
(otherwise cross-impl runs that start the peer with --debug for
verbose logging would never hit the resolver).
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import Peer, PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_handlers import PolicyGrantResolver
from entity_handlers.attestation import make_attestation
from entity_handlers.identity import (
    FUNCTION_AGENT,
    FUNCTION_CONTROLLER,
    KIND_IDENTITY_CERT,
    MODE_INTERNAL,
    MODE_PUBLIC,
    PEER_CONFIG_PATH,
    PEER_CONFIG_TYPE,
)
from entity_handlers.quorum import QUORUM_TYPE, quorum_entity_path
from entity_handlers.role import (
    INITIAL_GRANT_MODE_RECOGNIZE_ON_ATTESTATION,
    INITIAL_GRANT_POLICY_PATH,
    INITIAL_GRANT_POLICY_TYPE,
    role_definition_path,
)
from tests.dial import accept_any_peer
from tests.identity_round_helpers import mark_configured

CTX_NAME = "validate/stage2-policy/e2e"
ROLE_NAME = "guest"
GUEST_RESOURCES = [f"shared/{CTX_NAME}/*"]
PORT = 19101


def _emit(peer: Peer, path: str, entity: Entity) -> bytes:
    return peer.emit_pathway.emit(
        path, entity, EmitContext.bootstrap(),
    ).hash


def _bind_peer(peer: Peer, kp: Keypair) -> bytes:
    # v7.65 §2: system/peer data = (public_key, key_type) only
    entity = Entity(
        type="system/peer",
        data={
            "public_key": kp.public_key_bytes(),
            "key_type": "ed25519",
        },
    )
    h = entity.compute_hash()
    _emit(peer, f"system/peer/identity/{kp.peer_id}", entity)
    return h


def _bind_signature(
    peer: Peer, kp: Keypair, signer_hash: bytes, target_hash: bytes,
) -> None:
    _emit(
        peer,
        f"/{kp.peer_id}/system/signature/{target_hash.hex()}",
        create_signature_entity(kp, target_hash, signer_hash),
    )


def _stage_recognize_on_attestation(peer: Peer) -> tuple[bytes, Keypair]:
    """Set up trusted-quorum, controller cert, role def, policy. Returns
    `(controller_peer_hash, controller_keypair)` — the hash is `attesting`
    on the agent-cert minted per-connection, and the keypair signs it.

    ⛔ **The fixture needed two corrections once recognition started
    verifying** (go `ROUTING-2026-11-02-b` §3a), and both were under-
    specifications rather than inconveniences:

    1. **The trusted quorum is a real bound `system/quorum`.** It was the
       opaque `b"\\x00" + b"Q" * 32`, which `is_quorum_id` answers False for —
       so the controller cert dispatched to the single-signature topology
       against a peer entity that does not exist, and nothing could ever verify
       as it.
    2. **Both certs are signed**, and they carry `mode`, which IDENTITY §3.6's
       structure check requires and which the old liveness-only predicate never
       asked about.

    ⚠ This is the e2e twin of the unit row, and it matters that both exist: the
    unit row proves the predicate, this one proves the **wire** — that an
    unsigned chain no longer gets `guest` grants onto a real connection cap.
    """
    member_kp = Keypair.from_seed(b"\xd0" * 32)
    member_hash = _bind_peer(peer, member_kp)
    quorum = Entity(
        type=QUORUM_TYPE,
        data={"signers": [member_hash], "threshold": 1},
    )
    trusted_quorum = quorum.compute_hash()
    _emit(peer, quorum_entity_path(trusted_quorum), quorum)
    _emit(
        peer, PEER_CONFIG_PATH,
        Entity(
            type=PEER_CONFIG_TYPE,
            data={"trusts_quorum": trusted_quorum, "bindings": []},
        ),
    )
    mark_configured(peer.emit_pathway)
    controller_kp = Keypair.from_seed(b"\xc0" * 32)
    controller_hash = _bind_peer(peer, controller_kp)
    ctrl_cert = make_attestation(
        attesting=trusted_quorum,
        attested=controller_hash,
        properties={
            "kind": KIND_IDENTITY_CERT,
            "function": FUNCTION_CONTROLLER,
            "mode": MODE_PUBLIC,
        },
    )
    _emit(
        peer,
        f"test/attestation/{ctrl_cert.compute_hash().hex()}",
        ctrl_cert,
    )
    # K-of-N as the trusted quorum's statement: its one member signs.
    _bind_signature(peer, member_kp, member_hash, ctrl_cert.compute_hash())

    _emit(
        peer, role_definition_path(CTX_NAME, ROLE_NAME),
        Entity(
            type="system/role",
            data={
                "name": ROLE_NAME,
                "grants": [
                    {
                        "handlers": {"include": ["system/tree"]},
                        "resources": {"include": GUEST_RESOURCES},
                        "operations": {"include": ["get"]},
                    }
                ],
            },
        ),
    )
    _emit(
        peer, INITIAL_GRANT_POLICY_PATH,
        Entity(
            type=INITIAL_GRANT_POLICY_TYPE,
            data={
                "unknown_peer": INITIAL_GRANT_MODE_RECOGNIZE_ON_ATTESTATION,
                "default_role": ROLE_NAME,
                "default_context": CTX_NAME,
                "identity_required": True,
            },
        ),
    )
    return controller_hash, controller_kp


def _bind_agent_cert(
    peer: Peer, controller_hash: bytes, kp: Keypair,
    *, controller_kp: Keypair | None = None,
) -> None:
    """Bind an agent-cert for `kp` under `controller_hash`. The peer-
    entity is also bound so the connecting peer's content hash matches
    the `attested` field on the cert.

    ``controller_kp`` signs it — `None` leaves the cert **unsigned**, which is
    the adversarial arm: ROLE §4.7 says *signed*, and an unsigned agent cert
    under a genuine controller is one of the two writes that bypassed
    `identity_required`.
    """
    agent_hash = _bind_peer(peer, kp)
    agent_cert = make_attestation(
        attesting=controller_hash,
        attested=agent_hash,
        properties={
            "kind": KIND_IDENTITY_CERT,
            "function": FUNCTION_AGENT,
            "mode": MODE_INTERNAL,
        },
    )
    _emit(
        peer,
        f"test/attestation/{agent_cert.compute_hash().hex()}",
        agent_cert,
    )
    if controller_kp is not None:
        _bind_signature(
            peer, controller_kp, controller_hash, agent_cert.compute_hash(),
        )


@pytest.fixture
async def policy_peer():
    """Server peer with the policy resolver wired and the
    recognize-on-attestation policy bound. NOT in debug_mode by default
    so the connect-scope fallback fires for unrecognized peers."""
    keypair = Keypair.generate()
    peer = (
        PeerBuilder()
        .with_keypair(keypair)
        .with_all_handlers()
        .build()
    )
    controller_hash, controller_kp = _stage_recognize_on_attestation(peer)
    peer.set_grant_resolver(
        PolicyGrantResolver(
            peer.emit_pathway, local_peer_id=keypair.peer_id,
        )
    )
    peer._policy_controller_hash = controller_hash  # ad-hoc test handle
    peer._policy_controller_kp = controller_kp
    await peer.start("127.0.0.1", PORT)
    yield peer
    await peer.stop()


def _grants_match_guest(cap_dict: dict) -> bool:
    """Return True iff the capability's grants exactly match the
    `guest` role's grants. Tolerates both dict-of-scope and legacy-list
    grant encodings (the role def stores scope dicts)."""
    grants = cap_dict.get("data", {}).get("grants", [])
    if len(grants) != 1:
        return False
    g = grants[0]
    handlers = g.get("handlers")
    resources = g.get("resources")
    operations = g.get("operations")

    def _include(scope):
        if isinstance(scope, dict):
            return scope.get("include")
        return scope

    return (
        _include(handlers) == ["system/tree"]
        and _include(resources) == GUEST_RESOURCES
        and _include(operations) == ["get"]
    )


@pytest.mark.asyncio
async def test_recognize_on_attest_positive_e2e(policy_peer: Peer):
    """TV-RV-2.7 positive: K's agent-cert chains to the trusted
    controller → connection cap carries `guest` grants."""
    k_kp = Keypair.generate()
    _bind_agent_cert(
        policy_peer, policy_peer._policy_controller_hash, k_kp,
        controller_kp=policy_peer._policy_controller_kp,
    )

    conn = await Connection.connect("127.0.0.1", PORT, k_kp, accept_identity=accept_any_peer)
    try:
        assert conn.capability is not None
        assert _grants_match_guest(conn.capability), (
            f"RA-6 VIOLATION: expected guest grants, got "
            f"{conn.capability['data'].get('grants')}"
        )
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_recognize_on_attest_unsigned_agent_cert_e2e(policy_peer: Peer):
    """⛔ **`identity_required` was bypassed by binding ONE unsigned
    attestation**, measured on this wire by go's gate at `2147728`
    (`role_recognition_counts_only_signed_certs`, pass 7b).

    An agent cert under the **genuine** controller, with no signature at all,
    got the connecting peer the `default_role` grant. ROLE §4.7 already says
    *signed*, so nothing was owed from arch — this was simply our bug.

    ⚠ The positive row above is not evidence on its own: it passed for months
    against a predicate that verified nothing. This is its mutation, and it is
    the row that makes the pair mean something.
    """
    k_kp = Keypair.generate()
    _bind_agent_cert(
        policy_peer, policy_peer._policy_controller_hash, k_kp,
        controller_kp=None,  # unsigned
    )

    conn = await Connection.connect("127.0.0.1", PORT, k_kp, accept_identity=accept_any_peer)
    try:
        assert conn.capability is not None
        assert not _grants_match_guest(conn.capability), (
            "an unsigned agent cert was recognized and received guest grants"
        )
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_recognize_on_attest_bare_keypair_e2e(policy_peer: Peer):
    """TV-RV-2.7 negative: bare keypair (no agent-cert) →
    identity_required=true falls back to connect-scope, NOT guest."""
    bare_kp = Keypair.generate()

    conn = await Connection.connect("127.0.0.1", PORT, bare_kp, accept_identity=accept_any_peer)
    try:
        assert conn.capability is not None
        assert not _grants_match_guest(conn.capability), (
            "RA-6 VIOLATION: bare keypair received guest grants"
        )
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_recognize_on_attest_unrelated_controller_e2e(
    policy_peer: Peer,
):
    """TV-RV-2.7 negative: agent-cert under a rogue controller (under
    a different quorum) → not recognized, falls back per identity_required."""
    rogue_controller_kp = Keypair.from_seed(b"\xc2" * 32)
    rogue_controller_hash = _bind_peer(policy_peer, rogue_controller_kp)
    rogue_quorum = b"\x00" + b"R" * 32
    rogue_ctrl_cert = make_attestation(
        attesting=rogue_quorum,
        attested=rogue_controller_hash,
        properties={"kind": KIND_IDENTITY_CERT, "function": FUNCTION_CONTROLLER},
    )
    _emit(
        policy_peer,
        f"test/attestation/{rogue_ctrl_cert.compute_hash().hex()}",
        rogue_ctrl_cert,
    )

    n_kp = Keypair.generate()
    _bind_agent_cert(policy_peer, rogue_controller_hash, n_kp)

    conn = await Connection.connect("127.0.0.1", PORT, n_kp, accept_identity=accept_any_peer)
    try:
        assert conn.capability is not None
        assert not _grants_match_guest(conn.capability), (
            "RA-6 VIOLATION: rogue-controller agent received guest grants"
        )
    finally:
        conn.close()
        await conn.wait_closed()
