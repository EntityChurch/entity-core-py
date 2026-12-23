"""Tests for V7 EXECUTE-based connect between two Python peers."""

import asyncio

import pytest

from entity_core.channel.ecs import EcsHandshake, build_offer
from entity_core.crypto.identity import Keypair
from entity_core.handlers.connect import (
    ADVERTISED_PROTOCOLS,
    ConnectError,
    create_connect_authenticate_execute,
)
from entity_core.peer import Peer, PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.first_frame import build_responder_first_frame
from entity_core.protocol.framing import recv_envelope, send_envelope
from entity_core.protocol.messages import Execute, ExecuteResponse
from entity_core.protocol.session_transport import SessionStream
from tests.dial import accept_any_peer
from tests.session_helpers import open_channel, open_established


@pytest.fixture
async def server_peer():
    """Create and start a server peer."""
    keypair = Keypair.generate()
    # debug_mode=True grants full capabilities to all connecting peers (for testing)
    peer = PeerBuilder().with_keypair(keypair).with_default_handlers().debug_mode(True).build()
    await peer.start("127.0.0.1", 19000)
    yield peer
    await peer.stop()


@pytest.mark.asyncio
async def test_python_to_python_connect(server_peer: Peer):
    """Two Python peers can complete connect via EXECUTE messages."""
    client_keypair = Keypair.generate()

    conn = await Connection.connect("127.0.0.1", 19000, client_keypair, accept_identity=accept_any_peer)

    # Verify connection was established
    assert conn.session.local_peer_id == client_keypair.peer_id
    assert conn.session.remote_peer_id == server_peer.peer_id

    conn.close()
    await conn.wait_closed()


@pytest.mark.asyncio
async def test_expected_peer_id_verification(server_peer: Peer):
    """A dial that named another peer fails — and now fails EARLIER.

    §4.7's ordered checks put *"the proof's `peer_id` is the peer it
    dialed"* **second**, right after the root type, so the dial is refused
    from the responder's first frame — before this peer has sent a single
    identifying byte. It used to be refused after the hello exchange, by a
    comparison in the dialer.

    ⭐ **That ordering is the privacy property §4.1 exists for**: *"the
    initiator authenticates the responder before it identifies itself."*
    Under the old flow a wrong-peer dial still told the far end who was
    dialing; now it does not.
    """
    client_keypair = Keypair.generate()

    with pytest.raises(ConnectError, match="this dial named"):
        await Connection.connect(
            "127.0.0.1",
            19000,
            client_keypair,
            expected_peer_id="wrong-peer-id",
        )


@pytest.mark.asyncio
async def test_correct_expected_peer_id(server_peer: Peer):
    """Connection with correct expected peer ID succeeds."""
    client_keypair = Keypair.generate()

    conn = await Connection.connect(
        "127.0.0.1",
        19000,
        client_keypair,
        expected_peer_id=server_peer.peer_id,
    )

    assert conn.session.remote_peer_id == server_peer.peer_id

    conn.close()
    await conn.wait_closed()


@pytest.mark.asyncio
async def test_capability_received_via_connect(server_peer: Peer):
    """Client receives capability via connect authenticate response."""
    client_keypair = Keypair.generate()

    conn = await Connection.connect("127.0.0.1", 19000, client_keypair, accept_identity=accept_any_peer)

    try:
        # Should have received a capability from connect
        assert conn.capability is not None
        assert conn.capability["type"] == "system/capability/token"
        assert "content_hash" in conn.capability

        # Capability should have grants
        grants = conn.capability["data"].get("grants", [])
        assert len(grants) > 0
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_connect_hello_on_an_established_session_is_501(
    server_peer: Peer,
):
    """⛔ **This row sent `connect:hello` and expected `409`.**

    It is `501 unsupported_operation` now, and the change is the deletion
    rather than a reclassification: §4.7 step 2 is *"a well-formed connect
    operation the responder does not implement"*, and **`hello` is not an
    operation any more** — §9's floor names the connection handler with
    *"`authenticate` and `renew`"*. A `409` would say *"not in this
    state"*, which is false: there is no state in which this peer serves
    it.

    ⚠ **C-4 narrows step 2's own wording** (proposal B): *"in any state"*
    becomes *"on an established session"*, because before establishment
    nothing can be answered as a request at all. This row drives the
    established side, which is the half that keeps a code.
    """
    client_keypair = Keypair.generate()

    conn = await Connection.connect("127.0.0.1", 19000, client_keypair, accept_identity=accept_any_peer)

    try:
        execute = Execute.create(
            uri="system/protocol/connect",
            operation="hello",
            params={
                "peer_id": client_keypair.peer_id,
                "protocols": list(ADVERTISED_PROTOCOLS),
                "timestamp": 12345,
            },
        )
        await conn.send(Envelope(root=execute.to_entity()))

        response_env = await conn.recv()
        response = ExecuteResponse.from_entity(response_env.root)
        assert response.status == 501
        assert response.result["data"]["code"] == "unsupported_operation"
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_a_second_authenticate_is_409_not_a_nonce_failure(server_peer: Peer):
    """⛔ **This row asserted `401 invalid_nonce` and that code is RETIRED.**

    It was 0.8.1 RT-6: the issued handshake nonce was single-use, so a
    replayed `authenticate` was a *nonce* failure rather than a state
    conflict, and the distinction was load-bearing because a `409`
    *"under-signals a replay"* (§4.6 Hardening).

    0.8.3.26 removes the nonce — *"freshness of the exchange is `h`"* — and
    **retires both `invalid_nonce` and `connection_sequence_error`:
    implementations MUST NOT emit either.** With no nonce there is no
    consumed-nonce state, so the two states collapse into one and §4.7 step
    3 is the single answer: **`409 connection_already_established`**.

    ⚠ **And the replay the old code half was protecting against is gone by
    construction, not by a code.** The identical `authenticate` cannot be
    replayed onto another session at all: its proof names *this* channel's
    binding, and no other channel has that value. What is left here is only
    the state conflict, which is what `409` is for.
    """
    session, first = await open_established(
        "127.0.0.1", 19000, Keypair.generate(),
    )
    try:
        assert ExecuteResponse.from_entity(first.root).status == 200

        # The identical frame again, on the established session.
        execute, included = create_connect_authenticate_execute(
            Keypair.generate(), session.binding,
        )
        await session.send(
            Envelope(root=execute.to_entity(), included=included),
        )
        replay = ExecuteResponse.from_entity((await session.recv()).root)

        assert replay.status == 409
        assert replay.result["data"]["code"] == "connection_already_established"
    finally:
        await session.aclose()


@pytest.mark.asyncio
async def test_dialer_refusal_carries_the_remotes_code_not_just_prose():
    """R-7 — the dialer-side extractor, one layer below the checks.

    The responder side of this was fixed once already (the cohort sweep
    caught `ConnectError` collapsing every failure mode to a generic
    `bad_request` at the wire boundary). The **dialer** side was still
    collapsing: `Connection.connect` folded a refusal into a message string
    and dropped the remote's `code` and `status`, so a check of a pinned
    handshake-refusal row could only ever assert that *something* raised.

    Why nothing here saw it: `test_replayed_authenticate_rejected_401_
    invalid_nonce` above — the one check that does assert a handshake
    refusal code — drives a **raw socket** and reads the `ExecuteResponse`
    itself, so it never touches the extractor. Auditing the checks does not
    reach a layer the checks route around. That is core-go's R-7 lesson
    landing on our own tree, on the opposite side of the same seam.

    The stub responder is the point: only a *remote* refusal exercises the
    extractor, and the peer under test refuses nothing at authenticate
    without a replay it cannot be made to perform through this API.
    """
    responder_kp = Keypair.generate()

    async def refuse_at_authenticate(reader, writer):
        """A responder that completes the channel and then refuses.

        ⚠ **It has to do the whole §4.0 exchange**, because a dialer now
        refuses anything else before it ever sends `authenticate` — so a
        stub that skipped the channel would exercise the dialer's
        *first-frame* refusal rather than its refusal **extractor**, which
        is what this row is about. That is the same shape as R-7 itself: the
        instrument routing around the layer under test.
        """
        try:
            handshake = EcsHandshake(initiator=False, offer=build_offer())
            head = await reader.readexactly(5)
            body = bytearray()
            for _ in range(head[4]):
                ln = await reader.readexactly(1)
                body += ln + await reader.readexactly(ln[0])
            offer = bytes(head) + bytes(body)
            handshake = EcsHandshake(initiator=False, offer=offer)
            m1_len = int.from_bytes(await reader.readexactly(2), "big")
            handshake.read_m1(await reader.readexactly(m1_len))
            m2 = handshake.write_m2()
            writer.write(b"\x00" + len(m2).to_bytes(2, "big") + m2)
            await writer.drain()

            stream = SessionStream(reader, writer, handshake)
            await send_envelope(stream, build_responder_first_frame(
                responder_kp, handshake.binding,
                protocols=list(ADVERTISED_PROTOCOLS),
                now_ms=1_700_000_000_000,
            ))
            await stream.drain()

            auth_env = await recv_envelope(stream)
            auth = Execute.from_entity(auth_env.root)
            # ⚠ **The refusal is SIGNED and names the envelope it answers**
            # (§3.3/§3a, folded at 0.8.3.27). This stub sent it bare, and
            # the held arm heard it over `ecs`; since the fold a conformant
            # dialer discards an unsigned response, so a bare refusal would
            # make this row measure the discard rather than the extractor.
            # A refusal is a response.
            from entity_core.protocol.auth import create_identity_entity
            from entity_core.protocol.request_name import request_name
            from entity_core.protocol.signed_response import (
                sign_response_envelope,
            )

            await send_envelope(stream, sign_response_envelope(
                responder_kp,
                create_identity_entity(responder_kp).compute_hash(),
                Envelope(
                    root=ExecuteResponse.unauthorized(
                        auth.request_id,
                        "the proof did not verify",
                        code="authentication_failed",
                    ).to_entity(),
                ),
                request_name(auth_env.to_dict()),
            ))
            await stream.drain()
        except Exception:
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(refuse_at_authenticate, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        with pytest.raises(ConnectError) as exc:
            await Connection.connect("127.0.0.1", port, Keypair.generate(), accept_identity=accept_any_peer)
        # The attributes a check can assert on...
        assert exc.value.code == "authentication_failed"
        assert exc.value.status == 401
        # ...and the message, so `match=` sees it without reaching in.
        assert "authentication_failed" in str(exc.value)
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_an_execute_before_establishment_ends_the_session_with_no_frame(
    server_peer: Peer,
):
    """⛔ **This row asserted `401 authentication_failed` and §4.2 withdrew
    the answer.**

    CE-1 was ruled at 0.8.2.5 and measured three-way on the wire: an EXECUTE
    with no verified signer took §5.2a's **auth** class, `401`, replacing an
    earlier blanket `403`. The session fold replaces the whole question:

    > *"Before establishment the responder accepts only `authenticate` and
    > what is pipelined behind it (0.8.3.26). **Anything else ends the
    > session with no frame.**"*

    And §4.11 narrows its own coded-frame obligation to match — *"this
    section's coded-frame obligation applies on an established session, and
    to `authenticate` and what is pipelined behind it"* — because before the
    responder's first frame nothing can be authenticated, and after it a
    frame that is not `authenticate` is not a request this responder can
    answer as one.

    ⚠ **The channel still has to be established for this row to mean
    anything.** Writing this frame to a bare socket would be an invalid
    flight 1, and the peer would close with no byte for an entirely
    different reason — passing the assertion while measuring nothing. That
    is why `open_channel` exists.
    """
    session = await open_channel("127.0.0.1", 19000)
    try:
        execute = Execute.create(
            uri=f"entity://{server_peer.peer_id}/system/status",
            operation="get",
        )
        await session.send(Envelope(root=execute.to_entity()))

        # No byte comes back — not a frame and not a `CLOSE` — and the
        # session ends (post-0.8.3.41 -B G1). ⛔ `session.recv()` cannot tell
        # the two apart: it raises on a `CLOSE` too, and this row passed
        # while the peer sent one (go `-30-d` G1-a: 19 bytes).
        assert await _bytes_until_eof(session) == b""
    finally:
        await session.aclose()


async def _bytes_until_eof(session) -> bytes:
    """Every raw byte the responder sends until it ends the transport."""
    return await asyncio.wait_for(session.stream._reader.read(), timeout=3.0)


@pytest.mark.asyncio
async def test_a_response_root_before_establishment_ends_with_no_byte(
    server_peer: Peer,
):
    """G1-b: an EXECUTE_RESPONSE root before establishment ends the session
    with no byte. ⛔ It was logged and the session KEPT, after its `included`
    had been ingested (go `-30-d` G1-b)."""
    from entity_core.protocol.messages import ExecuteResponse

    session = await open_channel("127.0.0.1", 19000)
    try:
        response = ExecuteResponse.success("unsolicited", {"ok": True})
        await session.send(Envelope(root=response.to_entity()))
        assert await _bytes_until_eof(session) == b""
    finally:
        await session.aclose()


def _forged_authenticate(
    victim_peer_id, signing_keypair, presented_pubkey, binding,
):
    """A forged `authenticate`: claim ``victim_peer_id``, present
    ``presented_pubkey``, and sign the proof with ``signing_keypair``.

    Returns ``(params_dict, envelope)`` ready to feed
    `handle_connect_authenticate`.

    ⚠ **The forgery signs the PROOF now, not the authenticate entity**
    (§4.6 step 2), and it claims the victim's id in the proof as well — so
    every §4.6 check except step 3's derivation passes. That is what makes
    it the right negative: a forgery that failed step 1 or 2 would be
    refused for a reason that has nothing to do with the binding this row is
    about.
    """
    from entity_core.protocol.auth import create_peer_entity, create_signature_entity
    from entity_core.protocol.entity import Entity
    from entity_core.protocol.session_proof import PROOF_TYPE, ROLE_INITIATOR
    from entity_core.utils.ecf import ALG_ECFV1_SHA256

    auth_entity = Entity(
        type="system/protocol/connect/authenticate",
        data={
            "peer_id": victim_peer_id,
            "public_key": presented_pubkey,
            "key_type": "ed25519",
            "protocols": list(ADVERTISED_PROTOCOLS),
            "timestamp": 1_700_000_000_000,
        },
        hash_algorithm=ALG_ECFV1_SHA256,
    )
    proof = Entity(
        type=PROOF_TYPE,
        data={
            "role": ROLE_INITIATOR,
            "peer_id": victim_peer_id,
            "binding": bytes(binding),
            "channel": "ecs",
            # **K-2** (0.8.3.27, folded): the proof covers the declaration it
            # rides with. Omitting it was conformant to the landed §3.8 and
            # the held arm accepted it; since the fold an absent
            # `declarations` is a failed proof on every binding.
            "declarations": auth_entity.compute_hash(),
        },
        hash_algorithm=ALG_ECFV1_SHA256,
    )
    identity = create_peer_entity(presented_pubkey, "ed25519")
    sig_entity = create_signature_entity(
        signing_keypair,
        proof.compute_hash(),
        identity.compute_hash(),
        algorithm=ALG_ECFV1_SHA256,
    )
    envelope = Envelope(
        root=auth_entity.to_dict(),
        included=[
            identity.to_dict(), proof.to_dict(), sig_entity.to_dict(),
        ],
    )
    return auth_entity.to_dict(), envelope


@pytest.mark.asyncio
async def test_authenticate_rejects_peer_id_pubkey_spoof():
    """G-A (HANDSHAKE-POP advisory): an attacker who claims a
    victim's peer_id but presents their OWN public_key — echoing the nonce and
    signing with their own key — must be rejected. Without the §1.5 binding
    check (peer_id == derive(public_key)) self-consistency + nonce + signature
    all pass and Python mints a connection authorized as the victim. Go and Rust
    reject here; this pins the Python-only fix. ACCEPTED 200 → ❌ before the fix."""
    from entity_core.handlers.connect import (
        ConnectState,
        handle_connect_authenticate,
    )

    server_keypair = Keypair.generate()
    victim_keypair = Keypair.generate()
    attacker_keypair = Keypair.generate()
    binding = bytes(range(32))

    state = ConnectState(binding=binding)

    # Forged: claim victim's peer_id, present attacker's pubkey, sign the
    # proof with the attacker's key.
    params, envelope = _forged_authenticate(
        victim_keypair.peer_id,
        attacker_keypair,
        attacker_keypair.public_key_bytes(),
        binding,
    )

    with pytest.raises(ConnectError, match="identity_mismatch"):
        handle_connect_authenticate(
            state, params, envelope, server_keypair, grants=[],
            holds_issuance_record=lambda _h: False, record_issuance=lambda _t: None,
        )


@pytest.mark.asyncio
async def test_authenticate_accepts_bound_peer_id():
    """Positive control: an honest authenticate whose peer_id derives from the
    presented public_key passes the §1.5 binding check (does not raise
    identity_mismatch). Guards against the fix over-rejecting valid handshakes."""
    from entity_core.handlers.connect import (
        ConnectState,
        handle_connect_authenticate,
    )

    server_keypair = Keypair.generate()
    client_keypair = Keypair.generate()
    binding = bytes(range(32))

    state = ConnectState(binding=binding)
    params, envelope = _forged_authenticate(
        client_keypair.peer_id,
        client_keypair,
        client_keypair.public_key_bytes(),
        binding,
    )

    # Honest, properly-bound handshake completes without an identity_mismatch.
    state, _resp, _env, _cap, _fresh = handle_connect_authenticate(
        state, params, envelope, server_keypair, grants=[],
        holds_issuance_record=lambda _h: False, record_issuance=lambda _t: None,
    )
    assert state.is_complete


@pytest.mark.asyncio
async def test_malformed_request_path_rejected_400_not_dropped(server_peer: Peer):
    """V7 §5.4: a reserved/ambiguous request path (`../`, `*/`) is rejected with
    a clean 400 by validate_absolute_path AFTER canonicalize (which is now a
    pure transform, no longer the rejection point). The connection MUST stay
    answerable — this is the request-path half of the fail-closed fix; the
    grant-pattern half is in test_capability.py.

    Driven through ``conn.execute`` rather than raw ``send``/``recv``:
    ``Connection.connect`` starts the demux reader task, so a bare
    ``conn.recv()`` afterwards is a second coroutine reading one StreamReader.
    That raced rather than asserted — ``readexactly() called while another
    coroutine is already waiting``. The authenticated caller is the point of
    the check: unauthenticated, the same URIs stop at ``403
    capability_denied`` and never reach the path validator, so the 400 this
    test exists to pin would go unmeasured."""
    client_keypair = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", 19000, client_keypair, accept_identity=accept_any_peer)
    try:
        for bad_uri in ("../secret", "*/host/filesystem/x"):
            response = await asyncio.wait_for(
                conn.execute(uri=bad_uri, operation="get"), timeout=2.0,
            )
            assert response.status == 400, f"{bad_uri!r} should 400, got {response.status}"
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_invalid_message_type_responds_400_and_keeps_socket(
    server_peer: Peer,
):
    """Gap B (PROPOSAL §8.6): an unknown root message type MUST be answered
    with a clean `ExecuteResponse` 400 and the connection MUST stay open —
    the pre-fix behaviour (silent close) presented as a broken pipe to
    cross-impl validators and is the gap-B fingerprint.

    ⚠ **It is driven ON AN ESTABLISHED SESSION now, and that is §4.11's own
    narrowing** (0.8.3.26): *"this section's coded-frame obligation applies
    on an established session, and to `authenticate` and what is pipelined
    behind it. Before the responder's first frame has been sent no frame can
    be authenticated, so a refusal there is a close with no byte."*

    So the pre-establishment version of this row no longer asserts a
    conformant behaviour — it would assert the opposite of §4.2 — while the
    **property** it was written for is unchanged and still a MUST: a
    pre-admission refusal keeps the connection, because closing destroys
    every admitted request multiplexed on it.
    """
    session, response = await open_established(
        "127.0.0.1", 19000, Keypair.generate(),
    )
    try:
        assert ExecuteResponse.from_entity(response.root).status == 200

        from entity_core.protocol.messages import compute_content_hash
        real_hash = compute_content_hash("system/unknown/type", {"foo": "bar"})
        # ⚠ No `refs` key. This fixture carried one — a field V4 **removed**
        # (the refless architecture) — and under carried-request DRAFT 7 the
        # frame's entity maps are closed to `{type, data, content_hash}`, so it
        # made the frame illegal for a reason that has nothing to do with the
        # unknown root TYPE this row is about. Our own `send_envelope` now
        # refuses to put it on the wire, which is how it surfaced.
        bad_entity = {
            "type": "system/unknown/type",
            "data": {"foo": "bar"},
            "content_hash": real_hash,
        }
        await session.send(Envelope(root=bad_entity))

        refusal = ExecuteResponse.from_entity(
            (await asyncio.wait_for(session.recv(), timeout=2.0)).root,
        )
        assert refusal.status == 400

        # …and the session is still usable, which is the half the status
        # alone cannot show.
        execute = Execute.create(
            uri=f"entity://{server_peer.peer_id}/system/status",
            operation="get",
        )
        await session.send(Envelope(root=execute.to_entity()))
        after = await asyncio.wait_for(session.recv(), timeout=2.0)
        assert after.root.get("type") == ExecuteResponse.TYPE
    finally:
        await session.aclose()


@pytest.mark.asyncio
async def test_a_dial_that_names_no_peer_and_decides_nothing_is_refused():
    """Core §4.7, go ``-13-e`` §2 item 1: a dial names its peer
    (``expected_peer_id``) or makes a discovery dial's decision
    (``accept_identity``). With neither it is refused **before anything is
    dialed** — a closed port shows it: the refusal is ``ValueError``, not
    the ``ConnectionRefusedError`` a dial would meet.

    Mutation-red: move the check below ``open_connection`` and this raises
    ``ConnectionRefusedError``."""
    import socket

    from entity_core.crypto.identity import Keypair
    from entity_core.peer.connection import Connection

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        closed = s.getsockname()[1]
    with pytest.raises(ValueError, match="names|expected_peer_id"):
        await Connection.connect("127.0.0.1", closed, Keypair.generate())
    with pytest.raises(OSError):
        await Connection.connect("127.0.0.1", closed, Keypair.generate(),
                                 accept_identity=lambda _p: True)
