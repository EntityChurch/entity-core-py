"""V7 v7.69 — content_hash_format negotiation conformance + mixed-mode interop.

Covers the cohort handoff's two conformance vectors and the M3 end-to-end
guard:

- ``NEGOTIATE-FORMAT-1`` — ``hash_formats`` is a §4.5 single active value:
  the responder advertises a non-empty preference list including the
  ``ecfv1-sha256`` floor, computes the first-match-in-initiator-order
  intersection, and rejects a disjoint set with ``400 incompatible_hash_format``.

- ``NEGOTIATE-KEYTYPE-1`` — ``key_types`` is a §4.5 accept-set: the responder
  advertises a non-empty verify-set including the ``ed25519`` floor and rejects
  an initiator whose set omits the responder's own key_type with
  ``400 unsupported_key_type`` (mutual-verifiability gate at hello).

- Mixed-format interop (§4.5a): two peers negotiate to a single active format
  and author every connection-bound entity under it, so ``grantee == author``
  holds (§5.2) and an authenticated EXECUTE succeeds. This is the regression
  guard for the M3 ``403 capability_denied`` cross-format mismatch.
"""

from __future__ import annotations

import contextlib

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.connect import (
    ADVERTISED_PROTOCOLS,
    DEFAULT_ADVERTISED_KEY_TYPES,
    ConnectError,
    ConnectState,
    check_declarations,
)
from entity_core.peer import Peer, PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.primitives import Uint
from entity_core.protocol.entity import Entity
from entity_core.protocol.first_frame import build_responder_first_frame
from entity_core.utils.ecf import (
    ALG_ECFV1_SHA256,
    ALG_ECFV1_SHA384,
    default_advertised_hash_formats,
    get_default_hash_algorithm,
    set_default_hash_algorithm,
)
from tests.dial import accept_any_peer


@contextlib.contextmanager
def _default_format(code: int):
    """Temporarily set the process-global default content_hash_format,
    simulating a peer booted under ``--hash-type``. Restored on exit."""
    prev = get_default_hash_algorithm()
    set_default_hash_algorithm(code)
    try:
        yield
    finally:
        set_default_hash_algorithm(prev)


def _hello_params(
    keypair: Keypair,
    *,
    hash_formats: list[str] | None = None,
    key_types: list[str] | None = None,
) -> dict:
    """Build a hello EXECUTE params entity (the initiator's hello) with
    optional advertised-set overrides for the disjoint-reject vectors."""
    data: dict = {
        "peer_id": keypair.peer_id,
        "nonce": b"\x01" * 32,
        "protocols": list(ADVERTISED_PROTOCOLS),
        # §3.8 requires `timestamp`; §4.6 forbids refusing a hello for its
        # VALUE — `Uint(0)` is the epoch and is accepted, which is the point.
        "timestamp": Uint(0),
    }
    if hash_formats is not None:
        data["hash_formats"] = hash_formats
    if key_types is not None:
        data["key_types"] = key_types
    # Authored at the FLOOR, explicitly, because these vectors run under
    # `_default_format(ALG_ECFV1_SHA384)` and this entity used to take the
    # process-global default — which made the fixture a hello authored under
    # SHA-384, i.e. the input 0.8.3.14 refuses `400 invalid_request` at §4.7
    # step 4. *"Both legs of `hello` are authored under the floor,
    # ECFv1-SHA-256"*: there is no active format yet, so the value every party
    # must read first is pinned, and `hash_formats` is how a peer says it can
    # do better. Pinning it here keeps the fixture a conformant initiator;
    # what these vectors exercise is the format of everything **after** the
    # hello, which is the part negotiation decides.
    # ⚠ **An `authenticate` entity, not a `hello`.** §4.5: the negotiation
    # is computed from the responder's first-frame hello and the
    # **initiator's `authenticate`**, so the declaration under test is this
    # type. The fields and their rules are identical; only the carrier moved.
    data.setdefault("public_key", b"\x01" * 32)
    data.setdefault("key_type", "ed25519")
    return Entity(
        type="system/protocol/connect/authenticate",
        data=data,
        hash_algorithm=ALG_ECFV1_SHA256,
    ).to_dict()


# ---------------------------------------------------------------------------
# NEGOTIATE-FORMAT-1 / NEGOTIATE-KEYTYPE-1 (in-process responder hello)
# ---------------------------------------------------------------------------


def test_negotiate_format_advertised():
    """format_advertised: the responder's advertisement is non-empty + has the floor.

    ⚠ **Read off the FIRST FRAME now** (§4.1), not off a hello response:
    the responder declares unprompted at establishment, so what it
    advertises is built by `build_responder_first_frame` and the
    negotiation function only ever *consumes* a declaration.
    """
    responder = Keypair.generate()
    frame = build_responder_first_frame(
        responder, bytes(32),
        protocols=list(ADVERTISED_PROTOCOLS),
        hash_formats=default_advertised_hash_formats(),
        key_types=list(DEFAULT_ADVERTISED_KEY_TYPES),
        now_ms=1_700_000_000_000,
    )
    advertised = frame.root["data"]["hash_formats"]
    assert advertised, "responder MUST advertise hash_formats"
    assert "ecfv1-sha256" in advertised, "ecfv1-sha256 is the §4.5 floor"
    assert advertised == ["ecfv1-sha256"]  # SHA-256 home peer advertises floor only


def test_negotiate_keytype_advertised():
    """keytype_advertised: the responder's advertised verify-set has the floor."""
    responder = Keypair.generate()
    frame = build_responder_first_frame(
        responder, bytes(32),
        protocols=list(ADVERTISED_PROTOCOLS),
        hash_formats=default_advertised_hash_formats(),
        key_types=list(DEFAULT_ADVERTISED_KEY_TYPES),
        now_ms=1_700_000_000_000,
    )
    advertised = frame.root["data"]["key_types"]
    assert advertised, "responder MUST advertise key_types"
    assert "ed25519" in advertised, "ed25519 is the §4.5 floor"


def test_negotiate_format_disjoint_reject():
    """format_disjoint_reject: disjoint hash_formats → 400 incompatible_hash_format."""
    responder = Keypair.generate()
    initiator = Keypair.generate()
    params = _hello_params(initiator, hash_formats=["ecfv1-fake-disjoint-format"])
    with pytest.raises(ConnectError) as exc:
        check_declarations(ConnectState(), params, responder)
    assert exc.value.code == "incompatible_hash_format"


def test_negotiate_keytype_disjoint_reject():
    """keytype_disjoint_reject: responder's key_type absent from initiator
    verify-set → 400 unsupported_key_type (mutual-verifiability gate)."""
    responder = Keypair.generate()  # ed25519
    initiator = Keypair.generate()
    params = _hello_params(initiator, key_types=["fake-disjoint-key-type"])
    with pytest.raises(ConnectError) as exc:
        check_declarations(ConnectState(), params, responder)
    assert exc.value.code == "unsupported_key_type"


def test_negotiate_active_format_first_match_initiator_order():
    """The active format is the first initiator preference the responder also
    advertises. A SHA-256 responder pins SHA-256 even if the initiator prefers
    SHA-384; a SHA-384 responder honors a SHA-384-first initiator."""
    initiator = Keypair.generate()
    # SHA-256 responder, initiator prefers SHA-384 → down to SHA-256.
    responder = Keypair.generate()
    state = ConnectState()
    check_declarations(
        state,
        _hello_params(initiator, hash_formats=["ecfv1-sha384", "ecfv1-sha256"]),
        responder,
    )
    assert state.active_hash_format == ALG_ECFV1_SHA256

    # SHA-384 responder, same initiator → SHA-384 (first match in initiator order).
    with _default_format(ALG_ECFV1_SHA384):
        assert default_advertised_hash_formats() == ["ecfv1-sha384", "ecfv1-sha256"]
        state2 = ConnectState()
        check_declarations(
            state2,
            _hello_params(initiator, hash_formats=["ecfv1-sha384", "ecfv1-sha256"]),
            responder,
        )
        assert state2.active_hash_format == ALG_ECFV1_SHA384


def test_pre_v7_69_initiator_defaults_to_sha256():
    """A pre-v7.69 initiator that advertises no hash_formats/key_types takes
    the §4.5 floor defaults and still negotiates (back-compat)."""
    responder = Keypair.generate()
    initiator = Keypair.generate()
    params = _hello_params(initiator)  # no hash_formats / key_types
    # strip the fields entirely to model a legacy peer
    params["data"].pop("hash_formats", None)
    params["data"].pop("key_types", None)
    state = ConnectState()
    check_declarations(state, params, responder)
    assert state.active_hash_format == ALG_ECFV1_SHA256


# ---------------------------------------------------------------------------
# Mixed-format interop (real wire) — the M3 regression guard
# ---------------------------------------------------------------------------


async def _assert_authenticated_execute_ok(peer: Peer, conn: Connection) -> None:
    """An authenticated EXECUTE succeeds only if grantee == author under the
    connection's active format (§5.2). This is the M3 cross-format guard."""
    response = await conn.execute(
        uri=f"entity://{peer.peer_id}/system/status",
        operation="get",
        authenticated=True,
    )
    assert response.status == 200, response.result
    assert response.result["type"] == "status"


@pytest.mark.asyncio
async def test_both_sha384_authors_under_sha384():
    """Both peers SHA-384 → active SHA-384; handshake + authenticated EXECUTE
    succeed with the **cap** authored under SHA-384 (format byte 0x01) and the
    **grantee identity pinned to the floor** (0x00).

    v7.77 §4.5a item 1a: ``system/peer`` is the one entity on the wire/identity
    surface that does not follow the active format. This test is the split —
    two different format bytes in one cap, on one connection, deliberately."""
    with _default_format(ALG_ECFV1_SHA384):
        server_kp = Keypair.generate()
        peer = (
            PeerBuilder()
            .with_keypair(server_kp)
            .with_default_handlers()
            .debug_mode(True)
            .build()
        )
        await peer.start("127.0.0.1", 19111)
        try:
            client_kp = Keypair.generate()
            conn = await Connection.connect("127.0.0.1", 19111, client_kp, accept_identity=accept_any_peer)
            try:
                assert conn.active_hash_format == ALG_ECFV1_SHA384
                assert conn.capability is not None
                # The cap itself follows the active format (0x01 = SHA-384)…
                assert conn.capability["content_hash"][0] == ALG_ECFV1_SHA384
                # …but both identity references in it are floor-pinned (0x00),
                # §4.5a item 1a. Asserting the granter too is the point: it is
                # authored locally by the SHA-384 responder, so a home-format
                # leak would show up here and not in the grantee.
                assert conn.capability["data"]["grantee"][0] == ALG_ECFV1_SHA256
                assert conn.capability["data"]["granter"][0] == ALG_ECFV1_SHA256
                await _assert_authenticated_execute_ok(peer, conn)
            finally:
                conn.close()
                await conn.wait_closed()
        finally:
            await peer.stop()


def test_sha384_home_responder_authors_downgraded_handshake_under_sha256():
    """§4.5a downgrade authoring: a SHA-384 *home* responder that negotiates
    down to SHA-256 for a SHA-256-only initiator authors its cap/identity/
    signature under SHA-256, not its home format — so ``grantee == author``
    holds on that connection.

    This is the precise per-connection-authoring guarantee, exercised through
    the connect handler directly. (The full cross-format two-peer wire path is
    a two-process / cross-impl scenario — the Go validate-peer `-category
    negotiation` gate — because one Python process holds a single home format
    global: a SHA-384 server's own internal non-connection-bound state is
    authored under and validated under SHA-384, so flipping the one global to
    fake a SHA-256 client in-process would corrupt that internal state.)
    """
    from entity_core.capability.grant import create_full_access_grant
    from entity_core.handlers.connect import (
    create_connect_authenticate_execute,
        handle_connect_authenticate,
    )
    from entity_core.protocol.envelope import Envelope

    with _default_format(ALG_ECFV1_SHA384):
        responder = Keypair.generate()  # home format SHA-384
        client = Keypair.generate()

        # Hello: SHA-256-only initiator → active SHA-256 (downgrade from the
        # responder's SHA-384 home).
        state = ConnectState(binding=bytes(32))
        check_declarations(
            state,
            _hello_params(client, hash_formats=["ecfv1-sha256"]),
            responder,
        )
        assert state.active_hash_format == ALG_ECFV1_SHA256

        # Client authenticates under the negotiated active format (SHA-256).
        # ⚠ **`authenticate` is authored at the FLOOR**, not under the
        # negotiated active format (§4.5a item 1b): it crosses before the
        # negotiation it carries has been evaluated. What the active format
        # governs is everything **after** establishment — the grant the
        # response mints, and its signature — which is what this row is
        # actually about.
        # The client is SHA-256-ONLY, and it has to say so **in this
        # frame**: its declaration is the authenticate's, so a fixture that
        # let the builder advertise this process's default would make the
        # client a SHA-384 peer and negotiate no downgrade at all. That is
        # the whole input of the row.
        auth_exec, proof_included = create_connect_authenticate_execute(
            client, state.binding,
            algorithm=ALG_ECFV1_SHA256,
            hash_formats=["ecfv1-sha256"],
        )
        params = auth_exec.params  # the authenticate entity dict (floor)
        env = Envelope(
            root=auth_exec.to_entity(),
            included=proof_included,
        )

        _state2, _resp, _resp_env, (cap, granter_id, cap_sig), minted = (
            handle_connect_authenticate(
                state, params, env, responder, create_full_access_grant(),
                holds_issuance_record=lambda _h: False, record_issuance=lambda _t: None,
            )
        )
        assert minted is True
        # Responder's home is SHA-384, but EVERY authored entity on this
        # connection is SHA-256 (format byte 0x00) — the §4.5a downgrade.
        assert cap.compute_hash()[0] == ALG_ECFV1_SHA256
        assert cap_sig.compute_hash()[0] == ALG_ECFV1_SHA256
        # The identities here are floor-pinned by §4.5a item 1a rather than by
        # the downgrade — on this connection the two rules agree on 0x00, which
        # is why the sha384-active test above is the one that separates them.
        assert granter_id.compute_hash()[0] == ALG_ECFV1_SHA256
        assert cap.data["granter"][0] == ALG_ECFV1_SHA256
        # Grantee is the client's wire-authored identity, used verbatim per
        # §1.8 — never re-hashed under the responder's home format.
        # The client's identity is the one it carried in `included` — the
        # proof's `signer` — read back rather than reconstructed, which is
        # the §1.8 rail itself.
        from entity_core.protocol.auth import create_peer_entity
        assert cap.data["grantee"] == create_peer_entity(
            client.public_key_bytes(), client.key_type,
        ).compute_hash()
        assert cap.data["grantee"][0] == ALG_ECFV1_SHA256


@pytest.mark.asyncio
async def test_sha256_baseline_active_is_sha256():
    """Default SHA-256 peers negotiate SHA-256 (explicit baseline assertion)."""
    server_kp = Keypair.generate()
    peer = (
        PeerBuilder()
        .with_keypair(server_kp)
        .with_default_handlers()
        .debug_mode(True)
        .build()
    )
    await peer.start("127.0.0.1", 19113)
    try:
        client_kp = Keypair.generate()
        conn = await Connection.connect("127.0.0.1", 19113, client_kp, accept_identity=accept_any_peer)
        try:
            assert conn.active_hash_format == ALG_ECFV1_SHA256
            assert conn.capability["data"]["grantee"][0] == ALG_ECFV1_SHA256
            await _assert_authenticated_execute_ok(peer, conn)
        finally:
            conn.close()
            await conn.wait_closed()
    finally:
        await peer.stop()


@pytest.mark.parametrize("held_format,reused", [
    (ALG_ECFV1_SHA256, True),   # control: a held token of the active format is reused
    (ALG_ECFV1_SHA384, False),  # §4.5a item 5: never across a format change
])
def test_a_held_handshake_token_is_reused_only_under_the_negotiated_format(held_format, reused):
    """§4.5a item 5, decided where the format is negotiated. The peer read the
    connection's active format before `handle_connect_authenticate` had
    negotiated it — the SHA-256 default — so a SHA-384 connection never
    reused its own token (the cohort's R3a rows at SHA-384). The guard now
    sits inside the handler; this row pins its downgrade side."""
    from entity_core.capability.grant import create_capability_token, create_full_access_grant
    from entity_core.handlers.connect import (
        DEFAULT_HANDSHAKE_TTL_MS,
        create_connect_authenticate_execute,
        handle_connect_authenticate,
    )
    from entity_core.protocol.auth import create_peer_entity
    from entity_core.protocol.envelope import Envelope

    with _default_format(ALG_ECFV1_SHA384):
        responder, client = Keypair.generate(), Keypair.generate()
        state = ConnectState(binding=bytes(32))
        auth_exec, proof_included = create_connect_authenticate_execute(
            client, state.binding, algorithm=ALG_ECFV1_SHA256, hash_formats=["ecfv1-sha256"],
        )
        grants = create_full_access_grant()
        held = create_capability_token(
            responder, create_peer_entity(client.public_key_bytes(), client.key_type),
            grants, DEFAULT_HANDSHAKE_TTL_MS, algorithm=held_format,
        )
        _s, _r, _e, (cap, _g, _sig), minted = handle_connect_authenticate(
            state, auth_exec.params,
            Envelope(root=auth_exec.to_entity(), included=proof_included),
            responder, grants, held_capability=held,
            holds_issuance_record=lambda _h: True, record_issuance=lambda _t: None,
        )
        assert state.active_hash_format == ALG_ECFV1_SHA256
        assert minted is (not reused)
        assert (cap.compute_hash() == held[0].compute_hash()) is reused
        assert cap.compute_hash()[0] == ALG_ECFV1_SHA256
