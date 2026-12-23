"""A `peer_id` field carries a peer-id, on BOTH legs of the handshake.

Proposal `POST-0.8.3.24` items **X-6** (the responder) and **X-4** (the
initiator). One rule — §1.5's *"MUST refuse one **wherever a peer-id is
presented**"* — and this peer enforced it at neither end of the connect path.

.. rubric:: X-6 / C-16 — the responder completed the handshake

`entity-core-go`'s `C-16` row sends
``hello.peer_id = Base58(varint(0x01) ‖ varint(0x00) ‖ 33 B)``: a value that
**decodes** (§7.4's decode is form-agnostic by design) and whose digest is
one byte longer than §1.5's declared form for Ed25519. Measured against a py
peer built from `dev` @ `0625978`: **`200` — the handshake completed.** go
had the same defect and refused at `400 invalid_request`; keystone's five
answer `invalid_request` too. X-6 rules it **§4.7 step 7,
`400 unsupported_key_type`**: the value is not structure, it is a key-type
fact about a value that decoded.

⛔ **The reason this peer had it is worth more than the row.** `0.8.3.24`
added the digest-LENGTH half to `in_declared_form` (go's U-1) and wired that
predicate into `is_canonical_peer_id` and the §5.4 path guard. The handshake
— the most literal *"a peer-id is presented"* site in the protocol — kept the
two **code** checks it already had and never called the predicate. *A rule
added to a predicate does not reach a call site that does not call it*, and
the code checks sitting right there is what makes the gap read as covered.

The consequence is not only a wrong code: a 33-byte "Ed25519 identity"
digest is not a public key, so the connection recorded a remote identity
naming no peer, and every later byte-equality comparison against it — the
`peers` dimension, grant targets, §4.6's identity binding — was made against
a string §1.5 says is not a peer-id.

.. rubric:: X-4 — the initiator accepted one

The symmetric half, and the one **no probe in this cohort can reach**: every
prober dials, so our initiator is never the thing under test. P-4 (0.8.3.24)
brought the response `hello` under §3.8's *membership* rules and left its
*form* unchecked. C-8 is the vector for it and needs a responder-side harness
nobody has built, so these rows are the only thing holding it.
"""

from __future__ import annotations

import asyncio
import hashlib

import base58
import pytest

from entity_core.crypto.identity import (
    HASH_TYPE_IDENTITY,
    HASH_TYPE_SHA256,
    KEY_TYPE_ED25519,
    Keypair,
    is_canonical_peer_id,
)
from entity_core.handlers.connect import (
    ADVERTISED_PROTOCOLS,
    DEFAULT_ADVERTISED_KEY_TYPES,
    ConnectError,
)
from entity_core.peer import Peer, PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.primitives import Uint
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.framing import recv_envelope, send_envelope
from entity_core.protocol.messages import Execute, ExecuteResponse
from entity_core.utils.ecf import ALG_ECFV1_SHA256, default_advertised_hash_formats
from tests.dial import accept_any_peer
from tests.session_helpers import declare_over_the_wire, open_channel

RESPONDER_PORT = 19121
ROGUE_PORT = 19122
CONNECT_URI_PATH = "system/protocol/connect"


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
async def server_peer():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", RESPONDER_PORT)
    yield peer
    await peer.stop()


def _pair(response: ExecuteResponse) -> tuple[int, str]:
    body = response.result or {}
    data = body.get("data") if isinstance(body.get("data"), dict) else body
    return int(response.status), data.get("code", "")


def _wrong_length_peer_id(digest_length: int = 33) -> str:
    """go's C-16 input: a declared `key_type`, an undeclared digest length."""
    return base58.b58encode(
        bytes([KEY_TYPE_ED25519, HASH_TYPE_IDENTITY]) + bytes(digest_length),
    ).decode("ascii")


def _hello_execute(target_peer_id: str, claimed_peer_id: str) -> Execute:
    """The declaration presenting `claimed_peer_id`.

    ⚠ **An `authenticate`, not a `hello`** (§4.5, 0.8.3.26). X-6's finding is
    unchanged and its surface is the same one: *"the handshake, where a
    `peer_id` is most literally presented"* — which is now this frame. The
    `nonce` is gone, and the uri is peer-relative per §4.3.
    """
    return Execute.create(
        uri=CONNECT_URI_PATH,
        operation="authenticate",
        params=Entity(
            type="system/protocol/connect/authenticate",
            data={
                "peer_id": claimed_peer_id,
                "public_key": b"\x01" * 32,
                "key_type": "ed25519",
                "timestamp": 1760000000000,
                "protocols": list(ADVERTISED_PROTOCOLS),
                "hash_formats": default_advertised_hash_formats(),
                "key_types": list(DEFAULT_ADVERTISED_KEY_TYPES),
            },
            hash_algorithm=ALG_ECFV1_SHA256,
        ).to_dict(),
    )


async def _send(session, execute: Execute, included: list[dict]):
    await session.send(Envelope(root=execute.to_entity(), included=included))
    return ExecuteResponse.from_entity((await session.recv()).root)


# ---------------------------------------------------------------------------
# X-6 — the responder
# ---------------------------------------------------------------------------


class TestTheResponderRefusesAWrongLengthPeerId:

    @pytest.mark.asyncio
    async def test_hello_with_a_33_byte_digest_is_unsupported_key_type(
        self, server_peer: Peer,
    ) -> None:
        """C-16, verbatim. This peer answered `200` and established."""
        session = await open_channel("127.0.0.1", RESPONDER_PORT)
        try:
            response = await _send(
                session,
                _hello_execute(server_peer.peer_id, _wrong_length_peer_id(33)),
                [],
            )
        finally:
            await session.aclose()
        assert _pair(response) == (400, "unsupported_key_type"), (
            f"a hello carrying a 33-byte Ed25519 digest answered "
            f"{_pair(response)}; X-6 makes it §4.7 step 7 "
            f"`400 unsupported_key_type` — and `200` means the connection "
            f"recorded a remote identity that names no peer"
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize("digest_length", [1, 31, 33, 64])
    async def test_every_wrong_length_takes_the_same_row(
        self, server_peer: Peer, digest_length: int,
    ) -> None:
        """§1.5 fixes ONE length per form; *"any other length names no key."*

        Driven at four lengths rather than go's one because the defect was
        the **absence of a length check**, not a wrong constant — a row at
        33 alone passes against a peer that hardcodes `!= 33`.
        """
        session = await open_channel("127.0.0.1", RESPONDER_PORT)
        try:
            response = await _send(
                session,
                _hello_execute(
                    server_peer.peer_id, _wrong_length_peer_id(digest_length),
                ),
                [],
            )
        finally:
            await session.aclose()
        assert _pair(response) == (400, "unsupported_key_type")

    @pytest.mark.asyncio
    @pytest.mark.parametrize("key_type_varint", [
        bytes([0x80, 0x80, 0x01]),        # 16384, three bytes
        bytes([0xFE, 0x02]),              # 382, two bytes above 0xFF
        bytes([0x80] * 8 + [0x01]),       # 2**56, nine bytes
    ])
    async def test_a_minimal_multi_byte_key_type_is_unsupported_key_type(
        self, server_peer: Peer, key_type_varint: bytes,
    ) -> None:
        """§7.3 *One encoding*: only a non-minimal varint or one of more than
        nine bytes is malformed. These decode, name no allocated key type,
        and take §4.7 step 7's `400 unsupported_key_type`.

        py answered `400 invalid_request` (does not decode): its peer-id
        reader read two bytes at most, the twin of the `content_hash` reader
        G-09b-3 fixed. rust found the same at its seat (rust `-09-b` §2
        item 1); no row of go's sends one."""
        claimed = base58.b58encode(
            key_type_varint + bytes([HASH_TYPE_IDENTITY]) + bytes(32),
        ).decode("ascii")
        session = await open_channel("127.0.0.1", RESPONDER_PORT)
        try:
            response = await _send(
                session, _hello_execute(server_peer.peer_id, claimed), [],
            )
        finally:
            await session.aclose()
        assert _pair(response) == (400, "unsupported_key_type")

    @pytest.mark.asyncio
    async def test_a_conformant_declaration_still_establishes(
        self, server_peer: Peer,
    ) -> None:
        """The positive control. A length gate with no control is a gate that
        might be refusing everything, and the rows above would not know.

        ⚠ **It goes through the shared helper, which signs a real proof**:
        `200` now needs §4.6 steps 1-3 as well as the declaration, so a
        fixture with a placeholder `public_key` would answer `401` for every
        input and the length rows above would all pass against a peer that
        refuses everything — which is the exact failure a control exists to
        catch.
        """
        status, code = await declare_over_the_wire(
            "127.0.0.1", RESPONDER_PORT,
        )
        assert status == 200, (
            f"a conformant declaration was refused ({status}, {code!r})"
        )

    @pytest.mark.asyncio
    async def test_a_wrong_length_peer_id_in_the_declaration_is_refused(
        self, server_peer: Peer,
    ) -> None:
        """⚠ **The two `peer_id` fields §1.5 named have become one.**

        X-6 drove *both* legs — the `hello`'s `peer_id` and the
        `authenticate`'s — because *"a rule added to a predicate does not
        reach a call site that never called the predicate"* and the two legs
        were two call sites. The initiator sends no hello, so there is one
        field left on this surface, and the rows above are it.

        **The finding's other half is still live and is still driven**: the
        responder's own `peer_id`, in its first frame, is checked by the
        *initiator* (§4.7), and
        `test_session_proof_and_first_frame.py` holds that leg. So the
        predicate still has two call sites; what changed is which side of
        the wire each one is on.
        """
        status, code = await declare_over_the_wire(
            "127.0.0.1", RESPONDER_PORT,
            claimed_peer_id=_wrong_length_peer_id(33),
        )
        assert (status, code) == (400, "unsupported_key_type"), (
            f"a declaration whose `peer_id` carries a 33-byte digest "
            f"answered ({status}, {code!r}); §1.5's declared form fixes the "
            f"length and X-6 pins the step"
        )


# ---------------------------------------------------------------------------
# X-4 — the initiator
# ---------------------------------------------------------------------------


class _RogueResponder:
    """Answers one `hello` with a payload we choose, then listens.

    Not a `Peer`: the point is to emit a response this implementation would
    never author. ``saw_second_frame`` is the witness that matters — a
    conformant initiator sends no `authenticate` after a failed handshake.
    """

    def __init__(self, hello_data: dict, keypair: Keypair | None = None) -> None:
        self.hello_data = hello_data
        self.keypair = keypair or Keypair.generate()
        self.server: asyncio.Server | None = None
        self.saw_second_frame = False

    async def start(self) -> None:
        self.server = await asyncio.start_server(self._serve, "127.0.0.1", ROGUE_PORT)

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()

    async def _serve(self, reader, writer) -> None:
        """Complete §4.0's exchange, then send a rogue **first frame**.

        ⚠ **The channel has to be real** (0.8.3.26): a dialer refuses
        anything that is not a conformant flight 2 before it looks at a
        hello, so a rogue that skipped the exchange would exercise the
        channel's refusal and `saw_second_frame` would be False for a reason
        that has nothing to do with X-4.
        """
        from entity_core.channel.ecs import EcsHandshake
        from entity_core.protocol.session_proof import (
            ROLE_RESPONDER,
            build_session_proof,
        )
        from entity_core.protocol.session_transport import SessionStream

        try:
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

            # The rogue part: a hello whose `peer_id` is under test, with an
            # otherwise sound proof over this channel — so the only thing
            # wrong with the frame is the form of the id. K-2 means the proof
            # has to cover THIS hello, or the refusal attributes to a
            # `declarations` mismatch instead of to the id's form.
            hello_entity = Entity(
                type="system/protocol/connect/hello",
                data=self.hello_data,
                hash_algorithm=ALG_ECFV1_SHA256,
            )
            proof = build_session_proof(
                self.keypair, ROLE_RESPONDER, handshake.binding, "ecs",
                hello_entity.compute_hash(),
            )
            await send_envelope(stream, Envelope(
                root=hello_entity.to_dict(),
                included=proof.included(),
            ))
            await stream.drain()
            try:
                await asyncio.wait_for(recv_envelope(stream), timeout=1.0)
                self.saw_second_frame = True
            except Exception:
                pass
        except Exception:
            pass
        finally:
            writer.close()


def _rogue_hello(peer_id: str) -> dict:
    return {
        "peer_id": peer_id,
        "nonce": b"\xab" * 32,
        "protocols": ["entity-core/1.0"],
        "timestamp": Uint(1_700_000_000_000),
        "hash_formats": ["ecfv1-sha256"],
        "key_types": ["ed25519"],
    }


def _sha256_form_of_an_ed25519_key(keypair: Keypair) -> str:
    """A peer-id spelling §1.5 deleted at `0.8.3.21`: right key, wrong form."""
    return base58.b58encode(
        bytes([KEY_TYPE_ED25519, HASH_TYPE_SHA256])
        + hashlib.sha256(keypair.public_key_bytes()).digest(),
    ).decode("ascii")


class TestTheInitiatorRefusesANonCanonicalResponsePeerId:

    @pytest.mark.asyncio
    @pytest.mark.parametrize("label", ["wrong_length", "sha256_form"])
    async def test_the_handshake_fails_and_no_authenticate_is_sent(
        self, label: str,
    ) -> None:
        """X-4: *"an initiator that receives a `peer_id` that
        `is_canonical_peer_id` rejects MUST treat the handshake as failed."*

        Both inputs **decode**, so the membership check P-4 added passes them
        — `peer_id` is present and is a text string. Only the form predicate
        separates them from a conformant hello.
        """
        victim = Keypair.generate()
        bad_peer_id = (
            _wrong_length_peer_id(33) if label == "wrong_length"
            else _sha256_form_of_an_ed25519_key(victim)
        )
        assert not is_canonical_peer_id(bad_peer_id)

        rogue = _RogueResponder(_rogue_hello(bad_peer_id))
        await rogue.start()
        try:
            with pytest.raises(ConnectError) as excinfo:
                await Connection.connect(
                    "127.0.0.1", ROGUE_PORT, Keypair.generate(), accept_identity=accept_any_peer,
                )
            # §4.7's ordered checks reach the form arm by way of the
            # derivation: an id whose digest length §1.5 does not admit does
            # not derive from the included identity either, so the message
            # names whichever of the two the ordering reaches first. Both are
            # the same refusal — *"it names no peer"* — and both end the
            # session with no frame, which is what the witness below holds.
            assert "peer-id" in str(excinfo.value) or "peer_id" in str(
                excinfo.value,
            )
            await asyncio.sleep(0.05)
            assert not rogue.saw_second_frame, (
                "the initiator sent `authenticate` after a response hello "
                "whose peer_id names no peer — the handshake was already "
                "failed (X-4)"
            )
        finally:
            await rogue.stop()

    @pytest.mark.asyncio
    async def test_a_canonical_response_peer_id_is_not_refused_for_its_form(
        self,
    ) -> None:
        """The positive control, and it is load-bearing here.

        A form check on the initiator is one line away from refusing every
        handshake this peer dials, and **no probe in this cohort would see
        that either** — the blindness is symmetric. The rogue responder never
        completes the exchange, so what this asserts is that the failure is
        not the form arm.
        """
        rogue = _RogueResponder(_rogue_hello(Keypair.generate().peer_id))
        await rogue.start()
        try:
            try:
                await asyncio.wait_for(
                    Connection.connect(
                        "127.0.0.1", ROGUE_PORT, Keypair.generate(), accept_identity=accept_any_peer,
                    ),
                    timeout=5,
                )
            except Exception as exc:  # the rogue never answers `authenticate`
                assert "peer-id" not in str(exc), (
                    f"a canonical response peer_id was refused for its form: "
                    f"{exc}"
                )
        finally:
            await rogue.stop()
