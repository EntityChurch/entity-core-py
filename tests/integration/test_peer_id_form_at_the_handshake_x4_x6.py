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
import os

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
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.framing import recv_envelope, send_envelope
from entity_core.protocol.messages import Execute, ExecuteResponse
from entity_core.utils.ecf import ALG_ECFV1_SHA256, default_advertised_hash_formats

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
    return Execute.create(
        uri=f"entity://{target_peer_id}/{CONNECT_URI_PATH}",
        operation="hello",
        params=Entity(
            type="system/protocol/connect/hello",
            data={
                "peer_id": claimed_peer_id,
                "nonce": os.urandom(32),
                "timestamp": 1760000000000,
                "protocols": list(ADVERTISED_PROTOCOLS),
                "hash_formats": default_advertised_hash_formats(),
                "key_types": list(DEFAULT_ADVERTISED_KEY_TYPES),
            },
        ).to_dict(),
    )


async def _send(writer, reader, execute: Execute, included: list[dict]):
    await send_envelope(writer, Envelope(root=execute.to_entity(), included=included))
    return ExecuteResponse.from_entity((await recv_envelope(reader)).root)


# ---------------------------------------------------------------------------
# X-6 — the responder
# ---------------------------------------------------------------------------


class TestTheResponderRefusesAWrongLengthPeerId:

    @pytest.mark.asyncio
    async def test_hello_with_a_33_byte_digest_is_unsupported_key_type(
        self, server_peer: Peer,
    ) -> None:
        """C-16, verbatim. This peer answered `200` and established."""
        reader, writer = await asyncio.open_connection("127.0.0.1", RESPONDER_PORT)
        try:
            response = await _send(
                writer, reader,
                _hello_execute(server_peer.peer_id, _wrong_length_peer_id(33)),
                [],
            )
        finally:
            writer.close()
            await writer.wait_closed()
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
        reader, writer = await asyncio.open_connection("127.0.0.1", RESPONDER_PORT)
        try:
            response = await _send(
                writer, reader,
                _hello_execute(
                    server_peer.peer_id, _wrong_length_peer_id(digest_length),
                ),
                [],
            )
        finally:
            writer.close()
            await writer.wait_closed()
        assert _pair(response) == (400, "unsupported_key_type")

    @pytest.mark.asyncio
    async def test_a_conformant_hello_still_establishes(
        self, server_peer: Peer,
    ) -> None:
        """The positive control. A length gate with no control is a gate that
        might be refusing everything, and the row above would not know."""
        keypair = Keypair.generate()
        reader, writer = await asyncio.open_connection("127.0.0.1", RESPONDER_PORT)
        try:
            response = await _send(
                writer, reader,
                _hello_execute(server_peer.peer_id, keypair.peer_id),
                [],
            )
        finally:
            writer.close()
            await writer.wait_closed()
        assert int(response.status) == 200, (
            f"a conformant hello was refused {_pair(response)}"
        )

    @pytest.mark.asyncio
    async def test_authenticate_with_a_wrong_length_peer_id_is_refused(
        self, server_peer: Peer,
    ) -> None:
        """The other `peer_id` field §1.5 names (§4.6, step 0).

        Not driven by any cohort row — C-16 is the `hello` leg only — and it
        is the leg where a bad value reaches the identity binding.
        """
        keypair = Keypair.generate()
        reader, writer = await asyncio.open_connection("127.0.0.1", RESPONDER_PORT)
        try:
            hello = await _send(
                writer, reader,
                _hello_execute(server_peer.peer_id, keypair.peer_id),
                [],
            )
            assert int(hello.status) == 200
            nonce = hello.result["data"]["nonce"]

            authenticate = Entity(
                type="system/protocol/connect/authenticate",
                data={
                    "peer_id": _wrong_length_peer_id(33),
                    "public_key": keypair.public_key_bytes(),
                    "key_type": keypair.key_type,
                    "nonce": nonce,
                },
            )
            identity = create_identity_entity(keypair)
            signature = create_signature_entity(
                keypair, authenticate.compute_hash(), identity.compute_hash(),
            )
            response = await _send(
                writer, reader,
                Execute.create(
                    uri=f"entity://{server_peer.peer_id}/{CONNECT_URI_PATH}",
                    operation="authenticate",
                    params=authenticate.to_dict(),
                ),
                [signature.to_dict(), identity.to_dict()],
            )
        finally:
            writer.close()
            await writer.wait_closed()
        assert _pair(response) == (400, "unsupported_key_type"), (
            f"an authenticate carrying a 33-byte digest answered "
            f"{_pair(response)}; it is a key-type fact at §4.6 step 0, ahead "
            f"of the nonce and the signature"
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

    def __init__(self, hello_data: dict) -> None:
        self.hello_data = hello_data
        self.server: asyncio.Server | None = None
        self.saw_second_frame = False

    async def start(self) -> None:
        self.server = await asyncio.start_server(self._serve, "127.0.0.1", ROGUE_PORT)

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()

    async def _serve(self, reader, writer) -> None:
        try:
            envelope = await recv_envelope(reader)
            request_id = envelope.root.get("data", {}).get("request_id", "")
            response = ExecuteResponse(
                request_id=request_id,
                status=Uint(200),
                result=Entity(
                    type="system/protocol/connect/hello",
                    data=self.hello_data,
                    hash_algorithm=ALG_ECFV1_SHA256,
                ).to_dict(),
            )
            await send_envelope(writer, Envelope(root=response.to_entity()))
            try:
                await asyncio.wait_for(recv_envelope(reader), timeout=1.0)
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
                    "127.0.0.1", ROGUE_PORT, Keypair.generate(),
                )
            assert "peer-id" in str(excinfo.value)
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
                        "127.0.0.1", ROGUE_PORT, Keypair.generate(),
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
