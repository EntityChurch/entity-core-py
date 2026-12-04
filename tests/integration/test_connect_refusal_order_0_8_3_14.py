"""§4.7's refusal order, made total at `0.8.3.14`, driven as `(status, code)`.

`0.8.3.5` declared the order and `0.8.3.10` corrected it; `0.8.3.14` closed the
remaining gaps and made §4.7 **total** — every input has exactly one row, and
an input failing several is refused by the first the responder can know:

    1 pre-admission · 2 operation · 3 state · 4 structure · 5 `protocols`
    · 6 `hash_formats` · 7 key types

and, for `authenticate` after step 4, §4.6's proof-of-possession steps
**0 → 1 → 2 → 3** in that order.

.. rubric:: Why these rows did not exist

Every row in this file drives an input the existing `§4.7` family cannot
reach, and they divide into three kinds, each with its own reason for having
been invisible:

* **Inputs that fail two dimensions at once.** `test_connect_error_table_4_7`
  is a row-per-failure file, and a well-built row-per-failure file presents a
  hello that fails *that dimension only* — which 0.8.3.10 now requires of such
  a check. A total order is not observable from any of them. It is observable
  only from the doubly-failing frames below, which no fixture writes by
  accident.
* **State the responder has to be *driven into*.** The consumed-nonce arm
  needs a refused `authenticate` first. Nothing refused one and then kept
  talking, so the state had no name and no probe.
* **Our own frames.** The non-floor `hello` row refuses an input this peer
  *emitted* under any non-floor default. A test whose two ends share a default
  cannot see it; see `test_v7_69_negotiation._hello_params`, which was that
  input until this revision landed.

.. rubric:: The two the nonce rule changed

`0.8.3.14`'s Hardening rule — *"every admitted `authenticate` on a connection
holding a live nonce consumes it, whether it is accepted or refused at any
later step"* — is one sentence and it closes an unbounded retry: before it, a
caller got as many signature attempts as it liked against one issued
challenge, because nothing consumed the nonce on a refusal. Its two observable
consequences are `TestARefusedAuthenticateConsumesTheNonce`, and they are the
reason the state arm of §4.6 step 1 is phrased over *the nonce* rather than
over the connection's phase.
"""

from __future__ import annotations

import asyncio
import hashlib
import os

import base58
import pytest

from entity_core.crypto.identity import (
    HASH_TYPE_SHA256,
    Keypair,
    encode_peer_id_varint,
)
from entity_core.handlers.connect import ADVERTISED_PROTOCOLS
from entity_core.peer import Peer, PeerBuilder
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.framing import recv_envelope, send_envelope
from entity_core.protocol.messages import Execute, ExecuteResponse
from entity_core.utils.ecf import (
    ALG_ECFV1_SHA384,
    DEFAULT_ADVERTISED_KEY_TYPES,
    default_advertised_hash_formats,
)

PORT = 19093
CONNECT_URI_PATH = "system/protocol/connect"


@pytest.fixture
async def server_peer():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT)
    yield peer
    await peer.stop()


def _pair(response: ExecuteResponse) -> tuple[int, str]:
    body = response.result or {}
    data = body.get("data") if isinstance(body.get("data"), dict) else body
    return int(response.status), data.get("code", "")


def _hello_execute(
    peer_id: str,
    nonce: bytes,
    *,
    protocols: list[str] | None = None,
    hash_algorithm: int | None = None,
) -> Execute:
    return Execute.create(
        uri=f"entity://{peer_id}/{CONNECT_URI_PATH}",
        operation="hello",
        params=Entity(
            type="system/protocol/connect/hello",
            data={
                "peer_id": peer_id,
                "nonce": nonce,
                # §3.8 requires `timestamp`; §4.6 forbids refusing a hello for
                # its VALUE, so a fixed past instant is the correct fixture.
                "timestamp": 1760000000000,
                "protocols": (
                    list(ADVERTISED_PROTOCOLS) if protocols is None else protocols
                ),
                "hash_formats": default_advertised_hash_formats(),
                "key_types": list(DEFAULT_ADVERTISED_KEY_TYPES),
            },
            hash_algorithm=hash_algorithm,
        ).to_dict(),
    )


def _authenticate_execute(
    keypair: Keypair,
    nonce: bytes | None,
    *,
    claimed_peer_id: str | None = None,
    key_type_override: str | None = None,
    corrupt_signature: bool = False,
) -> tuple[Execute, list[dict]]:
    """An `authenticate` plus its `included`.

    ``nonce=None`` **omits the field entirely**, which is the input 0.8.3.14
    moves to structure — distinct from a wrong nonce, and not reachable by
    passing an empty value, because an empty value is a value.
    """
    data: dict = {
        "peer_id": claimed_peer_id or keypair.peer_id,
        "public_key": keypair.public_key_bytes(),
        "key_type": key_type_override or keypair.key_type,
    }
    if nonce is not None:
        data["nonce"] = nonce
    authenticate = Entity(type="system/protocol/connect/authenticate", data=data)
    auth_hash = authenticate.compute_hash()
    identity = create_identity_entity(keypair)
    signature = create_signature_entity(keypair, auth_hash, identity.compute_hash())
    if corrupt_signature:
        raw = bytearray(signature.data["signature"])
        raw[0] ^= 0xFF
        signature = Entity(
            type=signature.type,
            data={**signature.data, "signature": bytes(raw)},
        )
    execute = Execute.create(
        uri=f"entity://{keypair.peer_id}/{CONNECT_URI_PATH}",
        operation="authenticate",
        params=authenticate.to_dict(),
    )
    return execute, [signature.to_dict(), identity.to_dict()]


async def _open_and_hello(peer_id: str) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, bytes]:
    reader, writer = await asyncio.open_connection("127.0.0.1", PORT)
    await send_envelope(
        writer, Envelope(root=_hello_execute(peer_id, os.urandom(32)).to_entity())
    )
    hello_response = await recv_envelope(reader)
    return reader, writer, hello_response.root["data"]["result"]["data"]["nonce"]


async def _send(writer, reader, execute: Execute, included: list[dict]) -> ExecuteResponse:
    await send_envelope(writer, Envelope(root=execute.to_entity(), included=included))
    return ExecuteResponse.from_entity((await recv_envelope(reader)).root)


# ===========================================================================
# §4.7 step 4 — structure
# ===========================================================================


class TestStructureIsStepFour:
    """`400 invalid_request`, and the two members 0.8.3.14 added to it."""

    @pytest.mark.asyncio
    async def test_a_hello_peer_id_that_does_not_decode_is_invalid_request(
        self, server_peer: Peer
    ) -> None:
        """*"A `peer_id` that does not decode as a peer-id"* is structure.

        This peer **admitted** such a hello. The decode was wrapped in a bare
        `except: _hello_key_type = None`, on the reasoning that an undecodable
        peer_id is §4.6 step 3's identity binding — but step 3 is an
        **`authenticate`** step, so on a connection that never sent one the
        refusal simply never happened: the hello answered `200` and the
        unreadable string was recorded as the connection's remote identity.
        0.8.3.16 draws the boundary explicitly — `invalid_request` *"only if it
        does not decode"*, and anything that decodes to an unallocated value is
        step 7's.
        """
        reader, writer = await asyncio.open_connection("127.0.0.1", PORT)
        try:
            # Base58 rejects `0`, `O`, `I` and `l`; this decodes as nothing.
            response = await _send(
                writer, reader, _hello_execute("0OIl-not-base58", os.urandom(32)), []
            )
        finally:
            writer.close()
            await writer.wait_closed()
        assert _pair(response) == (400, "invalid_request"), (
            f"an undecodable hello peer_id answered {_pair(response)}; §4.7 "
            f"step 4 makes it structure"
        )

    @pytest.mark.asyncio
    async def test_a_supported_non_floor_hello_is_invalid_request(
        self, server_peer: Peer
    ) -> None:
        """*"Both legs of `hello` are authored at the floor (`0x00`)"* — and a
        hello in a **supported** non-floor format is `400 invalid_request` at
        step 4 (§4.5a, 0.8.3.14).

        There is no active format yet, so the value every party must read
        first is pinned, exactly as §4.5a item 1a pins the identity entity. A
        hello in a format the responder does **not** support is a different
        row — step 1's `unsupported_content_hash_format` — which is why this
        row uses SHA-384, a format this peer supports and must still refuse
        here.

        It is the row our own fixtures were the input to: a peer whose
        process-global default is SHA-384 authored its hello under SHA-384,
        and no test whose two ends share a default can see it.
        """
        keypair = Keypair.generate()
        reader, writer = await asyncio.open_connection("127.0.0.1", PORT)
        try:
            response = await _send(
                writer,
                reader,
                _hello_execute(
                    keypair.peer_id, os.urandom(32), hash_algorithm=ALG_ECFV1_SHA384,
                ),
                [],
            )
        finally:
            writer.close()
            await writer.wait_closed()
        assert _pair(response) == (400, "invalid_request"), (
            f"a SHA-384-authored hello answered {_pair(response)}; both legs "
            f"of hello MUST be authored at the floor"
        )

    @pytest.mark.asyncio
    async def test_an_absent_nonce_field_is_invalid_request_not_invalid_nonce(
        self, server_peer: Peer
    ) -> None:
        """§4.7's `invalid_nonce` row now says it in the row: *"an absent
        `nonce` field is structure, step 4"* (0.8.3.14).

        This peer defaulted the field to `b""` and dropped it into the
        mismatch comparison, answering `401 invalid_nonce`: a caller that
        forgot a required field was told its **authentication** failed, and
        the remedy that selects (*get a fresh nonce and retry*) is not the one
        it needs (*send the field*).
        """
        keypair = Keypair.generate()
        reader, writer, _issued = await _open_and_hello(keypair.peer_id)
        try:
            execute, included = _authenticate_execute(keypair, None)
            response = await _send(writer, reader, execute, included)
        finally:
            writer.close()
            await writer.wait_closed()
        assert _pair(response) == (400, "invalid_request"), (
            f"an authenticate with no `nonce` field answered {_pair(response)}; "
            f"an absent field is structure, not a nonce failure"
        )


# ===========================================================================
# §4.7 step 7 — key types, and the `hash_type` half 0.8.3.16 added
# ===========================================================================


class TestKeyTypesAreStepSeven:
    @pytest.mark.asyncio
    async def test_an_unallocated_hash_type_is_unsupported_key_type(
        self, server_peer: Peer
    ) -> None:
        """0.8.3.16 — *"a `peer_id` whose `hash_type` is unallocated … is
        refused `400 unsupported_key_type`"*.

        **A `peer_id`'s code is two codes** and only `key_type` had a gate.
        §1.5's `hash_type` registry allocates `0x00` and `0x01` and nothing
        else; a `0x02` decoded cleanly here, carried a digest of whatever
        length it liked, and reached the identity binding — where it failed
        `401 identity_mismatch`, an authentication verdict on a caller whose
        key material was never in question.
        """
        keypair = Keypair.generate()
        digest = hashlib.sha256(keypair.public_key_bytes()).digest()
        bad_peer_id = base58.b58encode(bytes([0x01, 0x02]) + digest).decode()

        reader, writer = await asyncio.open_connection("127.0.0.1", PORT)
        try:
            response = await _send(
                writer, reader, _hello_execute(bad_peer_id, os.urandom(32)), []
            )
        finally:
            writer.close()
            await writer.wait_closed()
        assert _pair(response) == (400, "unsupported_key_type"), (
            f"a peer_id with hash_type 0x02 answered {_pair(response)}; the "
            f"value decodes, so it is not structure — it names something §1.5 "
            f"does not allocate"
        )

    @pytest.mark.asyncio
    async def test_a_bad_key_type_with_a_bad_hash_format_reports_the_hash_format(
        self, server_peer: Peer
    ) -> None:
        """Steps 6 and 7 are **ordered although neither depends on the other**
        (0.8.3.10).

        Leaving them free lets one conformant responder answer
        `incompatible_hash_format` and another `unsupported_key_type` to the
        same hello — the cross-peer divergence §4.6's step order is pinned to
        prevent, in a table clients key error handling off. Nothing but a
        doubly-failing frame can observe it, which is why no row drove it.
        """
        keypair = Keypair.generate()
        digest = hashlib.sha256(keypair.public_key_bytes()).digest()
        # §7.4 framing: `varint(0xFD)` is TWO bytes. Spelled fixed-width
        # (`bytes([0xFD, 0x01])`) this value does not decode at all and the
        # row measures step 4 instead of steps 6/7 — see
        # `tests/unit/test_peer_id_varint_7_4.py`.
        bad_peer_id = base58.b58encode(
            encode_peer_id_varint(0xFD)
            + encode_peer_id_varint(HASH_TYPE_SHA256)
            + digest
        ).decode()

        reader, writer = await asyncio.open_connection("127.0.0.1", PORT)
        try:
            execute = Execute.create(
                uri=f"entity://{bad_peer_id}/{CONNECT_URI_PATH}",
                operation="hello",
                params=Entity(
                    type="system/protocol/connect/hello",
                    data={
                        "peer_id": bad_peer_id,
                        "nonce": os.urandom(32),
                        # §3.8 requires `timestamp`; §4.6 forbids refusing a hello for
                        # its VALUE, so a fixed past instant is the correct fixture.
                        "timestamp": 1760000000000,
                        "protocols": list(ADVERTISED_PROTOCOLS),
                        "hash_formats": ["ecfv1-nonesuch"],
                        "key_types": list(DEFAULT_ADVERTISED_KEY_TYPES),
                    },
                ).to_dict(),
            )
            response = await _send(writer, reader, execute, [])
        finally:
            writer.close()
            await writer.wait_closed()
        assert _pair(response) == (400, "incompatible_hash_format"), (
            f"a hello failing both hash_formats and key types answered "
            f"{_pair(response)}; `hash_formats` is step 6 and key types step 7"
        )


# ===========================================================================
# §4.6's steps 0 → 1 → 2 → 3, and the nonce that is consumed either way
# ===========================================================================


class TestTheProofOfPossessionStepsAreOrdered:
    """*"For an input that fails more than one step the responder MUST emit
    the code of the lowest-numbered failing step."*

    This block used to run **3 → 0 → 3 → 1 → 2**: conformant on every input
    failing exactly one step, wrong on every input failing two. Only the rows
    below can tell.
    """

    @pytest.mark.asyncio
    async def test_an_unsupported_key_type_with_a_bad_signature_is_step_zero(
        self, server_peer: Peer
    ) -> None:
        """0.8.3.14 §8.9's vector. Step 0 outranks step 2.

        The frame fails both: its `key_type` is unallocated and its signature
        does not verify. `400 unsupported_key_type`.
        """
        keypair = Keypair.generate()
        digest = hashlib.sha256(keypair.public_key_bytes()).digest()
        # §7.4 framing: `varint(0xFD)` is TWO bytes. Spelled fixed-width
        # (`bytes([0xFD, 0x01])`) this value does not decode at all and the
        # row measures step 4 instead of steps 6/7 — see
        # `tests/unit/test_peer_id_varint_7_4.py`.
        bad_peer_id = base58.b58encode(
            encode_peer_id_varint(0xFD)
            + encode_peer_id_varint(HASH_TYPE_SHA256)
            + digest
        ).decode()

        # The hello must be admitted, so it carries a conformant peer_id; the
        # claim moves on the `authenticate`, which is where step 0 lives.
        reader, writer, issued = await _open_and_hello(keypair.peer_id)
        try:
            execute, included = _authenticate_execute(
                keypair, issued, claimed_peer_id=bad_peer_id, corrupt_signature=True,
            )
            response = await _send(writer, reader, execute, included)
        finally:
            writer.close()
            await writer.wait_closed()
        assert _pair(response) == (400, "unsupported_key_type"), (
            f"an authenticate failing step 0 and step 2 answered "
            f"{_pair(response)}; the lowest-numbered failing step is 0"
        )

    @pytest.mark.asyncio
    async def test_a_stale_nonce_with_a_bad_signature_is_step_one(
        self, server_peer: Peer
    ) -> None:
        """Step 1 outranks step 2. The control for the row above: without it,
        a peer that simply answered step 0's code for everything scores green.
        """
        keypair = Keypair.generate()
        reader, writer, _issued = await _open_and_hello(keypair.peer_id)
        try:
            execute, included = _authenticate_execute(
                keypair, os.urandom(32), corrupt_signature=True,
            )
            response = await _send(writer, reader, execute, included)
        finally:
            writer.close()
            await writer.wait_closed()
        assert _pair(response) == (401, "invalid_nonce"), (
            f"an authenticate failing step 1 and step 2 answered "
            f"{_pair(response)}; the lowest-numbered failing step is 1"
        )

    @pytest.mark.asyncio
    async def test_a_bad_signature_with_a_mismatched_identity_is_step_two(
        self, server_peer: Peer
    ) -> None:
        """Step 2 outranks step 3 — the arm that was actually inverted.

        The frame claims another peer's `peer_id` (step 3) **and** carries a
        signature that does not verify (step 2). This peer answered
        `identity_mismatch`, because the identity checks ran first.
        """
        keypair = Keypair.generate()
        other = Keypair.generate()
        reader, writer, issued = await _open_and_hello(keypair.peer_id)
        try:
            execute, included = _authenticate_execute(
                keypair, issued, claimed_peer_id=other.peer_id,
                corrupt_signature=True,
            )
            response = await _send(writer, reader, execute, included)
        finally:
            writer.close()
            await writer.wait_closed()
        assert _pair(response) == (401, "authentication_failed"), (
            f"an authenticate failing step 2 and step 3 answered "
            f"{_pair(response)}; the lowest-numbered failing step is 2"
        )


class TestARefusedAuthenticateConsumesTheNonce:
    """*"Every admitted `authenticate` on a connection holding a live nonce
    consumes it, whether it is accepted or refused at any later step"*
    `[MUST]` (0.8.3.14).

    One proof attempt per issued challenge. Before this, nothing consumed a
    nonce on a refusal, so a caller had unlimited signature attempts against
    one challenge — and the state the rule creates (*admitted, nonce gone, not
    established*) had no name, so neither of its two exits had a probe.
    """

    @pytest.mark.asyncio
    async def test_a_valid_authenticate_after_a_refused_one_is_invalid_nonce(
        self, server_peer: Peer
    ) -> None:
        """The headline vector. The second frame is **correct in every
        respect** and is refused, because the challenge it answers is spent.

        It is also why §4.6 step 1's state arm is phrased over *the nonce* and
        not over the connection's phase: the phase is unchanged between the
        two frames.
        """
        keypair = Keypair.generate()
        reader, writer, issued = await _open_and_hello(keypair.peer_id)
        try:
            bad, bad_included = _authenticate_execute(
                keypair, issued, corrupt_signature=True,
            )
            first = await _send(writer, reader, bad, bad_included)
            assert _pair(first) == (401, "authentication_failed"), (
                f"the refusal that is supposed to consume the nonce answered "
                f"{_pair(first)}; the row below means nothing if this one is "
                f"not step 2"
            )

            good, good_included = _authenticate_execute(keypair, issued)
            second = await _send(writer, reader, good, good_included)
        finally:
            writer.close()
            await writer.wait_closed()
        assert _pair(second) == (401, "invalid_nonce"), (
            f"a valid authenticate after a refused one answered "
            f"{_pair(second)}; the refusal consumed the nonce, so the "
            f"connection holds none and §4.6 step 1's state arm applies"
        )

    @pytest.mark.asyncio
    async def test_a_second_hello_after_a_refused_authenticate_is_sequence_error(
        self, server_peer: Peer
    ) -> None:
        """§4.7's out-of-order row names this state in so many words:
        *"a second `hello` … after a refused `authenticate` consumed the
        nonce"* → `409 connection_sequence_error`.

        The discriminator against row 9 is that the connection is **not
        established** — nothing ever authenticated on it.
        """
        keypair = Keypair.generate()
        reader, writer, issued = await _open_and_hello(keypair.peer_id)
        try:
            bad, bad_included = _authenticate_execute(
                keypair, issued, corrupt_signature=True,
            )
            await _send(writer, reader, bad, bad_included)
            response = await _send(
                writer, reader, _hello_execute(keypair.peer_id, os.urandom(32)), [],
            )
        finally:
            writer.close()
            await writer.wait_closed()
        assert _pair(response) == (409, "connection_sequence_error"), (
            f"a second hello after a refused authenticate answered "
            f"{_pair(response)}; the connection is not established, so it is "
            f"the out-of-order row and not `connection_already_established`"
        )

    @pytest.mark.asyncio
    async def test_the_unspent_nonce_still_establishes(
        self, server_peer: Peer
    ) -> None:
        """The control. Both rows above are satisfied by a peer that refuses
        every `authenticate`; this one is not.
        """
        keypair = Keypair.generate()
        reader, writer, issued = await _open_and_hello(keypair.peer_id)
        try:
            execute, included = _authenticate_execute(keypair, issued)
            response = await _send(writer, reader, execute, included)
        finally:
            writer.close()
            await writer.wait_closed()
        assert int(response.status) == 200, (
            f"a valid authenticate against a live nonce answered "
            f"{_pair(response)}; consuming the nonce on admission must not "
            f"consume it before the frame that spends it legitimately"
        )
