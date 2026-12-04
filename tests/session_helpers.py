"""Driving a session by hand, for tests that need the wire and not the SDK.

`Connection.connect` is the ordinary way in. A row that needs to send
something a conformant initiator would never send — an EXECUTE before
establishment, a second `authenticate`, a spoofed proof — needs the channel
established and then raw frame access, and that is what this module is for.

⚠ **Before 0.8.3.26 these rows opened a socket and sent a frame.** There is no
such thing any more: *"every connection begins with a key exchange, and
nothing crosses it in the clear."* A test that writes a frame to a bare socket
is now writing an invalid flight 1, and the peer closes with no byte — which
looks exactly like the refusal many of those rows were asserting, for an
entirely different reason. **That is the trap this module exists to remove**:
every such row would otherwise keep passing while measuring nothing.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

from entity_core.channel.ecs import EcsHandshake, build_offer
from entity_core.crypto.identity import Keypair
from entity_core.handlers.connect import create_connect_authenticate_execute
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.framing import recv_envelope, send_envelope
from entity_core.protocol.session_transport import SessionStream

__all__ = [
    "SessionUnderTest",
    "declare_over_the_wire",
    "open_channel",
    "open_established",
]


@dataclass
class SessionUnderTest:
    """An established `ecs` channel, plus what the first frame carried."""

    stream: SessionStream
    handshake: EcsHandshake
    first_frame: Envelope

    @property
    def binding(self) -> bytes:
        """The channel's binding value, which every proof must name."""
        return self.handshake.binding

    @property
    def responder_peer_id(self) -> str:
        return (self.first_frame.root.get("data") or {}).get("peer_id", "")

    async def send(self, envelope: Envelope) -> None:
        await send_envelope(self.stream, envelope)
        await self.stream.drain()

    async def recv(self) -> Envelope:
        return await recv_envelope(self.stream)

    async def send_raw(self, frame_bytes: bytes) -> None:
        """Put **frame-stream bytes** on the wire, verbatim, in one `DATA`.

        For the pre-admission rows, which are about bytes rather than about
        envelopes — a truncated frame, a bare CBOR break, a non-canonical
        integer. The §1.6 length prefix is the caller's to write, because
        several of those rows are *about* the length prefix.

        ⚠ **This is not a hole in the channel.** The bytes are protected and
        delimited like any other transport message; what is hostile about
        them is their content, which is exactly the population §4.11
        governs.
        """
        self.stream.write(frame_bytes)
        await self.stream.drain()

    async def read_raw_frame(self, timeout: float = 2.0) -> bytes | None:
        """One §1.6 frame's payload bytes, or ``None`` at end of stream."""
        try:
            header = await asyncio.wait_for(
                self.stream.readexactly(4), timeout=timeout,
            )
            length = int.from_bytes(header, "big")
            return await asyncio.wait_for(
                self.stream.readexactly(length), timeout=timeout,
            )
        except (asyncio.IncompleteReadError, asyncio.TimeoutError):
            return None
        except Exception:
            return None

    def close(self) -> None:
        self.stream.close()

    async def aclose(self) -> None:
        self.stream.close()
        await self.stream.wait_closed()


async def open_channel(host: str, port: int) -> SessionUnderTest:
    """TCP, then §4.0's exchange, then read the responder's first frame.

    Stops short of `authenticate`, so a caller can drive the
    pre-establishment surface: §4.2's *"before establishment the responder
    accepts only `authenticate` and what is pipelined behind it"*.
    """
    reader, writer = await asyncio.open_connection(host, port)
    offer = build_offer()
    handshake = EcsHandshake(initiator=True, offer=offer)
    m1 = handshake.write_m1()
    writer.write(offer + len(m1).to_bytes(2, "big") + m1)
    await writer.drain()

    lead = await reader.readexactly(1)
    assert lead[0] == 0x00, (
        f"the responder answered flight 2 with {lead[0]:#04x}; this helper "
        f"offers the one registered suite, so a retry or `0xFF` means the "
        f"peer under test does not support it"
    )
    m2_len = int.from_bytes(await reader.readexactly(2), "big")
    handshake.read_m2(await reader.readexactly(m2_len))

    stream = SessionStream(reader, writer, handshake)
    first = await recv_envelope(stream)
    return SessionUnderTest(stream=stream, handshake=handshake, first_frame=first)


_ABSENT = object()


async def declare_over_the_wire(
    host: str,
    port: int,
    *,
    protocols=_ABSENT,
    hash_formats=_ABSENT,
    key_types=_ABSENT,
    timestamp=_ABSENT,
    claimed_peer_id: str | None = None,
    keypair: Keypair | None = None,
    declarations=_ABSENT,
    extra: dict | None = None,
) -> tuple[int, str]:
    """Drive one declaration and return the responder's `(status, code)`.

    §4.6 **step 0**'s surface. Before the fold this was a `connect:hello`
    EXECUTE; §4.5 now computes the negotiation *"from the two declarations:
    the responder's `hello`, in its first frame, and the initiator's
    `authenticate`"*, so the fields under test ride on `authenticate` and
    the channel has to be up first.

    ⚠ **Over a real socket, deliberately.** §4.7 is a table of `(failure,
    code, status)` **triples** and the status half is applied at the wire
    boundary, so a row driven in-process can only ever assert the code —
    which is how a peer ships two thirds of a row (FM-1, and again at
    G-28).

    ⚠ **The proof is built for the CLAIMED peer-id**, not for the signing
    key, so a row testing a malformed `peer_id` reaches step 0 rather than
    being refused at §4.6 step 2 for a reason it is not about. §4.7's order
    is what makes that sound: all of step 4 and the three negotiation rows
    precede the proof.

    Pass ``...``-style sentinels by omitting an argument; pass ``None`` or a
    list to set the member explicitly (an *absent* member and an *empty* one
    are different inputs, and §4.5 answers them differently).

    ``extra`` sets any other member §3.8 declares — `grant`, `once_max_ms` —
    merged into the declaration **after** the named arguments, so a row can
    drive a member this helper has no parameter for without hand-building
    the frame and losing K-2's coverage.
    """
    from entity_core.handlers.connect import (
        ADVERTISED_PROTOCOLS,
        CONNECT_URI,
        DEFAULT_ADVERTISED_KEY_TYPES,
    )
    from entity_core.protocol.auth import (
        create_peer_entity,
        create_signature_entity,
    )
    from entity_core.protocol.entity import Entity
    from entity_core.protocol.messages import Execute
    from entity_core.protocol.session_proof import PROOF_TYPE, ROLE_INITIATOR
    from entity_core.utils.ecf import (
        ALG_ECFV1_SHA256,
        default_advertised_hash_formats,
    )

    kp = keypair or Keypair.generate()
    peer_id = claimed_peer_id if claimed_peer_id is not None else kp.peer_id

    data: dict = {
        "peer_id": peer_id,
        "public_key": kp.public_key_bytes(),
        "key_type": kp.key_type,
    }
    data["protocols"] = (
        list(ADVERTISED_PROTOCOLS) if protocols is _ABSENT else protocols
    )
    if data["protocols"] is None:
        del data["protocols"]
    data["timestamp"] = 1_700_000_000_000 if timestamp is _ABSENT else timestamp
    if data["timestamp"] is None:
        del data["timestamp"]
    data["hash_formats"] = (
        default_advertised_hash_formats() if hash_formats is _ABSENT
        else hash_formats
    )
    if data["hash_formats"] is None:
        del data["hash_formats"]
    data["key_types"] = (
        list(DEFAULT_ADVERTISED_KEY_TYPES) if key_types is _ABSENT else key_types
    )
    if data["key_types"] is None:
        del data["key_types"]

    if extra:
        data.update(extra)

    session = await open_channel(host, port)
    try:
        authenticate = Entity(
            type="system/protocol/connect/authenticate",
            data=data,
            hash_algorithm=ALG_ECFV1_SHA256,
        )
        # **K-2**: the proof covers the declaration it rides with. Built from
        # the `authenticate` entity above by default, so the helper stays
        # conformant and no row accidentally drives K-2's mismatch arm while
        # claiming to drive step 0. ``declarations=<bytes>`` is the override a
        # K-2 row uses to drive that arm **deliberately**, and
        # ``declarations=None`` omits the field, which is a pre-K-2 peer.
        proof_data: dict = {
            "role": ROLE_INITIATOR,
            "peer_id": peer_id,
            "binding": session.binding,
            "channel": "ecs",
            "declarations": (
                authenticate.compute_hash() if declarations is _ABSENT
                else declarations
            ),
        }
        if proof_data["declarations"] is None:
            del proof_data["declarations"]
        proof = Entity(
            type=PROOF_TYPE,
            data=proof_data,
            hash_algorithm=ALG_ECFV1_SHA256,
        )
        identity = create_peer_entity(kp.public_key_bytes(), kp.key_type)
        signature = create_signature_entity(
            kp, proof.compute_hash(), identity.compute_hash(),
            algorithm=ALG_ECFV1_SHA256,
        )
        await session.send(Envelope(
            root=Execute.create(
                uri=CONNECT_URI,
                operation="authenticate",
                params=authenticate.to_dict(),
            # The ROOT at the floor too (§4.5a item 1b): under a non-floor
            # test default a bare `to_entity()` is a 0x01 authenticate, and
            # every row would measure §4.7 step 4's refusal, not its own.
            ).to_entity(ALG_ECFV1_SHA256),
            included=[
                identity.to_dict(), proof.to_dict(), signature.to_dict(),
            ],
        ))
        response = await asyncio.wait_for(session.recv(), timeout=5.0)
        body = response.root["data"]
        result = body.get("result") or {}
        code = (result.get("data") or {}).get("code", "")
        return int(body["status"]), code
    finally:
        await session.aclose()


async def open_established(
    host: str, port: int, keypair: Keypair | None = None,
) -> tuple[SessionUnderTest, Envelope]:
    """`open_channel`, then a conformant `authenticate`.

    Returns the session and the authenticate **response**, so a caller can
    assert on the grant or simply proceed to send authenticated frames.
    """
    session = await open_channel(host, port)
    kp = keypair or Keypair.generate()
    execute, included = create_connect_authenticate_execute(
        kp, session.binding,
    )
    await session.send(
        Envelope(root=execute.to_entity(), included=included),
    )
    return session, await session.recv()
