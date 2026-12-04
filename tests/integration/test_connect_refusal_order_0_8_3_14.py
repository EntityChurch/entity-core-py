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
from entity_core.protocol.messages import Execute, ExecuteResponse
from entity_core.protocol.session_proof import PROOF_TYPE, ROLE_INITIATOR
from entity_core.protocol.session_transport import (
    SessionTransportError,
    TruncatedSessionError,
)
from entity_core.utils.ecf import (
    ALG_ECFV1_SHA256,
    ALG_ECFV1_SHA384,
    DEFAULT_ADVERTISED_KEY_TYPES,
    default_advertised_hash_formats,
)
from tests.session_helpers import open_channel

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


def _declaration_execute(
    peer_id: str,
    *,
    protocols: list[str] | None = None,
    hash_formats: list[str] | None = None,
    key_types: list[str] | None = None,
    key_type: str = "ed25519",
    hash_algorithm: int | None = None,
) -> Execute:
    """A declaration whose §4.7 step is under test.

    ⚠ **`authenticate`, not `hello`** (§4.5, 0.8.3.26): the initiator sends
    no hello, so the declaration whose refusal ORDER this file is about rides
    on `authenticate`. `nonce` is gone with the same revision.

    It carries no proof deliberately: every row here is refused at step 4, 5,
    6 or 7, all of which precede §4.6 steps 1-3 — so a proof would be
    unreachable scenery, and leaving it out keeps the fixture honest about
    which steps the row can possibly measure.
    """
    return Execute.create(
        uri=CONNECT_URI_PATH,
        operation="authenticate",
        params=Entity(
            type="system/protocol/connect/authenticate",
            data={
                "peer_id": peer_id,
                "public_key": b"\x01" * 32,
                "key_type": key_type,
                # §3.8 requires `timestamp`; §4.6 forbids refusing for its
                # VALUE, so a fixed past instant is the correct fixture.
                "timestamp": 1760000000000,
                "protocols": (
                    list(ADVERTISED_PROTOCOLS) if protocols is None else protocols
                ),
                "hash_formats": (
                    default_advertised_hash_formats()
                    if hash_formats is None else hash_formats
                ),
                "key_types": (
                    list(DEFAULT_ADVERTISED_KEY_TYPES)
                    if key_types is None else key_types
                ),
            },
            hash_algorithm=hash_algorithm,
        ).to_dict(),
    )


def _authenticate_execute(
    keypair: Keypair,
    binding: bytes,
    *,
    claimed_peer_id: str | None = None,
    key_type_override: str | None = None,
    corrupt_signature: bool = False,
    omit_protocols: bool = False,
) -> tuple[Execute, list[dict]]:
    """An `authenticate` plus its `included`, for the refusal-order rows.

    ⚠ **`nonce` is gone** (0.8.3.26), and with it the input `0.8.3.14` moved
    to structure. The equivalent structural input on this frame is an
    **omitted declaration member** — `omit_protocols` — which is step 4 for
    the same reason the absent nonce was: *"a missing field is structure,
    whatever the field's subject matter."*

    The signature covers the **session proof** (§4.6 step 2), and the proof
    claims whatever `claimed_peer_id` claims, so a spoof row reaches step 3
    rather than failing step 1 on a mismatch it is not about.
    """
    claimed = claimed_peer_id or keypair.peer_id
    data: dict = {
        "peer_id": claimed,
        "public_key": keypair.public_key_bytes(),
        "key_type": key_type_override or keypair.key_type,
        "timestamp": 1760000000000,
        "hash_formats": default_advertised_hash_formats(),
        "key_types": list(DEFAULT_ADVERTISED_KEY_TYPES),
    }
    if not omit_protocols:
        data["protocols"] = list(ADVERTISED_PROTOCOLS)
    authenticate = Entity(
        type="system/protocol/connect/authenticate",
        data=data,
        hash_algorithm=ALG_ECFV1_SHA256,
    )
    proof = Entity(
        type=PROOF_TYPE,
        data={
            "role": ROLE_INITIATOR,
            "peer_id": claimed,
            "binding": bytes(binding),
            "channel": "ecs",
            # **K-2** (0.8.3.27, folded): the proof covers the declaration it
            # rides with. Omitting it was conformant to the landed §3.8 and
            # the held arm accepted it; since the fold an absent
            # `declarations` is a failed proof on every binding.
            "declarations": authenticate.compute_hash(),
        },
        hash_algorithm=ALG_ECFV1_SHA256,
    )
    identity = create_identity_entity(keypair)
    signature = create_signature_entity(
        keypair, proof.compute_hash(), identity.compute_hash(),
        algorithm=ALG_ECFV1_SHA256,
    )
    if corrupt_signature:
        raw = bytearray(signature.data["signature"])
        raw[0] ^= 0xFF
        signature = Entity(
            type=signature.type,
            data={**signature.data, "signature": bytes(raw)},
            hash_algorithm=ALG_ECFV1_SHA256,
        )
    execute = Execute.create(
        uri=CONNECT_URI_PATH,
        operation="authenticate",
        params=authenticate.to_dict(),
    )
    return execute, [signature.to_dict(), identity.to_dict(), proof.to_dict()]


async def _open_and_hello(peer_id: str):
    """An established channel, and the binding every proof must name.

    ⚠ **There is no initiator hello and no issued nonce** (0.8.3.26). What
    the handshake's first leg supplies now is the channel's binding value,
    which the responder's first frame is signed over and which every
    `authenticate` carries.
    """
    session = await open_channel("127.0.0.1", PORT)
    return session, session.binding


async def _send(session, execute: Execute, included: list[dict]) -> ExecuteResponse:
    await session.send(Envelope(root=execute.to_entity(), included=included))
    return ExecuteResponse.from_entity((await session.recv()).root)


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
        session = await open_channel("127.0.0.1", PORT)
        try:
            # Base58 rejects `0`, `O`, `I` and `l`; this decodes as nothing.
            response = await _send(
                session, _declaration_execute("0OIl-not-base58"), []
            )
        finally:
            await session.aclose()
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
        session = await open_channel("127.0.0.1", PORT)
        try:
            response = await _send(
                session,
                _declaration_execute(keypair.peer_id, hash_algorithm=ALG_ECFV1_SHA384,
                ),
                [],
            )
        finally:
            await session.aclose()
        assert _pair(response) == (400, "invalid_request"), (
            f"a SHA-384-authored hello answered {_pair(response)}; both legs "
            f"of hello MUST be authored at the floor"
        )

    @pytest.mark.asyncio
    async def test_an_absent_declaration_member_is_invalid_request(
        self, server_peer: Peer
    ) -> None:
        """⚠ **This was the absent `nonce` field, and the rule outlived it.**

        `0.8.3.14` put an absent `nonce` on step 4 rather than on step 1,
        because *"a caller that forgot a required field was told its
        **authentication** failed, and the remedy that selects (get a fresh
        nonce and retry) is not the one it needs (send the field)."* The
        nonce is gone; **the rule is general** — a missing field is
        structure, whatever the field's subject matter — so the row drives
        the member that is still required, `protocols`.
        """
        keypair = Keypair.generate()
        session, binding = await _open_and_hello(keypair.peer_id)
        try:
            execute, included = _authenticate_execute(keypair, binding, omit_protocols=True)
            response = await _send(session, execute, included)
        finally:
            await session.aclose()
        assert _pair(response) == (400, "invalid_request"), (
            f"an authenticate with no `protocols` member answered "
            f"{_pair(response)}; an absent field is structure (§4.7 step 4), "
            f"not a negotiation failure"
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

        session = await open_channel("127.0.0.1", PORT)
        try:
            response = await _send(
                session, _declaration_execute(bad_peer_id), []
            )
        finally:
            await session.aclose()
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

        session = await open_channel("127.0.0.1", PORT)
        try:
            response = await _send(
                session,
                _declaration_execute(
                    bad_peer_id, hash_formats=["ecfv1-nonesuch"],
                ),
                [],
            )
        finally:
            await session.aclose()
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
        session, binding = await _open_and_hello(keypair.peer_id)
        try:
            execute, included = _authenticate_execute(
                keypair, binding, claimed_peer_id=bad_peer_id, corrupt_signature=True,
            )
            response = await _send(session, execute, included)
        finally:
            await session.aclose()
        assert _pair(response) == (400, "unsupported_key_type"), (
            f"an authenticate failing step 0 and step 2 answered "
            f"{_pair(response)}; the lowest-numbered failing step is 0"
        )

    @pytest.mark.asyncio
    async def test_a_foreign_binding_with_a_bad_signature_is_step_one(
        self, server_peer: Peer
    ) -> None:
        """Step 1 outranks step 2, and the step-1 input changed shape.

        It was a **stale nonce**; it is now a proof naming **another
        session's binding**, which is what a captured frame replayed onto a
        fresh channel carries. The ordering claim is unchanged and so is the
        control's job: without it, a peer answering step 0's code for
        everything scores the row above green.

        ⚠ **Steps 1 and 2 share one code** (`authentication_failed`), by
        design — §4.6 gives them one so a verifier cannot tell a caller
        *which half* of its proof failed. So this row asserts the pair and
        its sibling asserts the same pair; what they separate is step 0's
        code from theirs, and step 3's from both.
        """
        keypair = Keypair.generate()
        session, binding = await _open_and_hello(keypair.peer_id)
        try:
            execute, included = _authenticate_execute(
                keypair, b"\x5a" * 32, corrupt_signature=True,
            )
            response = await _send(session, execute, included)
        finally:
            await session.aclose()
        assert _pair(response) == (401, "authentication_failed"), (
            f"an authenticate failing step 1 and step 2 answered "
            f"{_pair(response)}; both are `authentication_failed`, and a "
            f"different code here would mean a step above them answered"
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
        session, binding = await _open_and_hello(keypair.peer_id)
        try:
            execute, included = _authenticate_execute(
                keypair, binding, claimed_peer_id=other.peer_id,
                corrupt_signature=True,
            )
            response = await _send(session, execute, included)
        finally:
            await session.aclose()
        assert _pair(response) == (401, "authentication_failed"), (
            f"an authenticate failing step 2 and step 3 answered "
            f"{_pair(response)}; the lowest-numbered failing step is 2"
        )


class TestTheNonceConsumptionRuleIsRetired:
    """⛔ **`0.8.3.14`'s consumption rule is gone with the nonce** (0.8.3.26).

    It read: *"every admitted `authenticate` on a connection holding a live
    nonce consumes it, whether it is accepted or refused at any later
    step"* — one proof attempt per issued challenge, so a refused
    `authenticate` followed by a valid one answered `401 invalid_nonce`, and
    a second hello after it answered `409 connection_sequence_error`. **Both
    codes are retired and both inputs are unreachable**: there is no issued
    nonce to consume and no `hello` operation to send.

    ⚠ **One property was lost and it is worth being explicit about, because
    nothing replaces it directly**: the consumption rule bounded proof
    attempts per connection. §4.6 does not reinstate a bound, and it does
    not need to — a proof that does not verify cannot be made to verify by
    retrying, since `h` is fixed for the channel's lifetime.

    ⛔ **And the RETRY IS NOT ON THE SAME SESSION, which these two rows had
    wrong.** They drove a second `authenticate` down the refused session and
    asserted an answer — but §4.2 says *"a refused `authenticate` is
    answered, then the responder **drains and closes**"*, and §4.6's status
    paragraph says the same (*"the responder MUST emit the coded 401 … before
    it drains and closes"*). A peer that answers a second proof on a refused
    session is non-conformant, and at this seat it did, because the close was
    the one half of §4.2 the session build left out — found by go's check
    set, seven rows reading *"answered 401/… but then: the session stayed
    open past 5 s"*.
    **So a retry costs a fresh channel**, which also moves what bounds the
    attempts: not §4.10 (f)/(g) — a new channel resets both — but **(h)**,
    the handshake rate. The rows below drive the retry the conformant way
    and the property they were written for survives it: there is no
    consumed-challenge state, so a bad proof is refused on its own merits
    every time and a corrected one establishes.
    """

    @pytest.mark.asyncio
    async def test_a_refused_authenticate_is_retried_on_a_fresh_session(
        self, server_peer: Peer
    ) -> None:
        """No consumption, and no second chance on that session either.

        The same corrupt frame on two sessions: both refused on their own
        merits, identically. Under the old rule the second answered
        `invalid_nonce` — a *different* refusal, which told the caller its
        challenge was spent rather than that its proof was wrong.
        """
        keypair = Keypair.generate()
        pairs = []
        for _ in range(2):
            session, binding = await _open_and_hello(keypair.peer_id)
            try:
                execute, included = _authenticate_execute(
                    keypair, binding, corrupt_signature=True,
                )
                pairs.append(_pair(await _send(session, execute, included)))
            finally:
                await session.aclose()

        assert pairs[0] == (401, "authentication_failed")
        assert pairs[1] == pairs[0], (
            f"the retry answered {pairs[1]} where the first answered "
            f"{pairs[0]}; with no nonce to consume, a bad proof is bad "
            f"for the same reason every time"
        )

    @pytest.mark.asyncio
    async def test_a_refused_session_is_closed_and_answers_nothing_more(
        self, server_peer: Peer
    ) -> None:
        """§4.2's *"drains and closes"*, and the retry that follows it.

        Two halves, and the first is the one that was missing: after the
        coded refusal the responder **ends the session**, so a second proof
        on it is answered by nothing at all. The caller's remedy is a new
        channel — and there it establishes, which is the no-consumed-state
        property the old rule's retirement was about.
        """
        keypair = Keypair.generate()
        session, binding = await _open_and_hello(keypair.peer_id)
        try:
            bad_execute, bad_included = _authenticate_execute(
                keypair, binding, corrupt_signature=True,
            )
            refused = await _send(session, bad_execute, bad_included)
            assert _pair(refused) == (401, "authentication_failed")

            good_execute, good_included = _authenticate_execute(
                keypair, binding,
            )
            # The expected set is the transport's end-of-direction errors:
            # the responder closed, so this is a dead direction rather than
            # a refusal. Naming them is what stops the row passing on a
            # timeout from a session that is still open — which is the state
            # it exists to catch.
            # ⚠ **`TimeoutError` is NOT in the set, deliberately**: `_send`
            # has no deadline, so a session that stayed open hangs this row
            # rather than passing it. Admitting a timeout here would make
            # the one state the row exists to catch indistinguishable from
            # the close it asserts.
            with pytest.raises((
                TruncatedSessionError,
                SessionTransportError,
                asyncio.IncompleteReadError,
                ConnectionError,
                EOFError,
            )):
                await _send(session, good_execute, good_included)
        finally:
            await session.aclose()

        session, binding = await _open_and_hello(keypair.peer_id)
        try:
            good_execute, good_included = _authenticate_execute(
                keypair, binding,
            )
            accepted = await _send(session, good_execute, good_included)
        finally:
            await session.aclose()

        assert int(accepted.status) == 200, (
            f"a correct `authenticate` on a fresh session after a refused "
            f"one answered {int(accepted.status)}; with the nonce gone there "
            f"is no consumed-challenge state to refuse it with"
        )
