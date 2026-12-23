"""§4.7's connect-error rows, driven as `(status, code)` pairs on the wire.

`entity-core-go`'s G-28/FM-1g probe family measured this peer at `bac0244` and
found rows 7 and 8 — an invalid authenticate signature, and a `peer_id` not
derived from its `public_key` — both answering **`400 bad_request`**. Verified
here before acting (a routed report's claims about our repo are hearsay): the
raises in `handle_connect_authenticate` passed a message only, and
`ConnectError` defaults `code` to `bad_request` at the §4.7 400 class. So the
measurement was right, and the same read found **rows go's probes never
drove**, because a probe family is evidence about the rows it seeds:

* **row 6's mismatch arm** — FM-1 fixed the *pre-hello* input of "Nonce
  mismatch / absent / pre-hello"; a post-hello nonce mismatch is the same row
  and was still a generic 400.
* **row 8's second input** — the row names *"`peer_id` not derived from
  `public_key`, **or** `hello`/`authenticate` peer_id mismatch"*. Only the
  first was probed.
* **step 2's absent-signature arm** — §4.6 step 2 pins absent and invalid to
  one pair; go's probe drives the invalid one.
* **row 10** — `connection_sequence_error`, which this peer emitted for
  neither of the row's two named inputs.

.. rubric:: What is asserted, and what is deliberately not

§4.7 is a MUST-emit contract on the **pair** — *"an impl that collapses several
of these to one code, or returns a different status, is non-conformant"* — so
every row here asserts `(status, code)` together. A status-only assertion does
not separate row 6 from row 8, and a code-only assertion is satisfied by the
half-fix FM-1 already documented (`400 invalid_nonce`, a pair in no row).

`TestTheRowsDoNotCollapse` is the row that survives a lazy fix: three inputs
that a peer answering "401 authentication_failed for anything that fails after
hello" would score green on individually.

Row 10's status was contested when this file was written and is now **ruled**
(0.8.2.4, folding FM-2 Edit D): the row is two failures, a state conflict at
`409 connection_sequence_error` and an unknown operation at `400
invalid_request`, and the discriminator is *does the responder implement this
operation*. `TestTheSplitIsClassifiedByWhatWeImplement` is that predicate
driven at both wire boundaries — the second pass over the same row, which
found a pre-handshake `ping` on the unknown-operation arm (routed) and an
established-connection unknown operation on the state-conflict arm (nobody's
probe reaches it). **A row is not closed by fixing the input a report names**;
the same read, one paragraph wider, is where the unnamed arms are.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.connect import ADVERTISED_PROTOCOLS, CONNECT_URI
from entity_core.peer import Peer, PeerBuilder
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import Execute, ExecuteResponse
from entity_core.protocol.session_proof import PROOF_TYPE, ROLE_INITIATOR
from entity_core.protocol.session_transport import TruncatedSessionError
from entity_core.utils.ecf import (
    ALG_ECFV1_SHA256,
    DEFAULT_ADVERTISED_KEY_TYPES,
    default_advertised_hash_formats,
)
from tests.dial import accept_any_peer
from tests.session_helpers import open_channel, open_established

PORT = 19087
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


# --------------------------------------------------------------------------
# Frame construction — built here rather than through
# `create_connect_{hello,authenticate}_execute` because every row below is a
# frame those helpers cannot produce by construction. A probe that can only
# send well-formed frames cannot reach a single row of this table.
# --------------------------------------------------------------------------


def _authenticate_frames(
    keypair: Keypair,
    binding: bytes,
    *,
    claimed_peer_id: str | None = None,
    corrupt_signature: bool = False,
) -> tuple[Execute, list[dict]]:
    """An `authenticate` EXECUTE plus its `included` set.

    ``claimed_peer_id`` overrides the peer_id the frame claims while the
    `public_key` stays ``keypair``'s — the identity-spoofing shape §4.6 step 3
    exists to refuse. ``corrupt_signature`` flips a byte of the signature so it
    is well-formed and does not verify (step 2's *invalid* arm, distinct from
    its *absent* arm, which is built by dropping the signature from `included`).

    ⚠ **The signature covers the PROOF, not the authenticate entity** (§4.6
    step 2, 0.8.3.26), and the proof claims the same `peer_id` the frame
    does — so a spoof row reaches **step 3** rather than being refused at
    step 1 for a mismatch it is not about.
    """
    claimed = claimed_peer_id or keypair.peer_id
    authenticate = Entity(
        type="system/protocol/connect/authenticate",
        data={
            "peer_id": claimed,
            "public_key": keypair.public_key_bytes(),
            "key_type": keypair.key_type,
            # §3.8 requires both; §4.6 forbids refusing for `timestamp`'s
            # VALUE, so a fixed past instant is the correct fixture.
            "protocols": list(ADVERTISED_PROTOCOLS),
            "timestamp": 1760000000000,
            "hash_formats": default_advertised_hash_formats(),
            "key_types": list(DEFAULT_ADVERTISED_KEY_TYPES),
        },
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

    # ⚠ **Peer-relative, per §4.3** — *"during connection setup, URIs are
    # peer-relative because the remote peer's ID is not yet known."* This
    # fixture addressed `entity://{OUR OWN peer_id}/…`, which names a
    # **foreign namespace** to the responder: tolerated before
    # establishment, and refused `400 invalid_request` by §4.7's address
    # table on an established session. So the same frame meant two things
    # depending on when it arrived, and only the established rows could see
    # it.
    execute = Execute.create(
        uri=CONNECT_URI,
        operation="authenticate",
        params=authenticate.to_dict(),
    )
    return execute, [signature.to_dict(), identity.to_dict(), proof.to_dict()]


async def _drive(*frames) -> ExecuteResponse:
    """Establish the channel, send each `(execute, included)`, return the
    response to the LAST one.

    ⚠ **The `hello` parameter is gone.** It sent a `connect:hello` EXECUTE
    and read its response for the nonce; there is no such operation and no
    nonce. The channel is established instead, and the responder's first
    frame — which is where its declaration now lives — is read by
    `open_channel`.
    """
    session = await open_channel("127.0.0.1", PORT)
    try:
        response = None
        for execute, included in frames:
            await session.send(
                Envelope(root=execute.to_entity(), included=included),
            )
            response = ExecuteResponse.from_entity((await session.recv()).root)
        assert response is not None
        return response
    finally:
        await session.aclose()


async def _drive_established(*frames) -> ExecuteResponse:
    """`_drive`, on a session an `authenticate` has established."""
    session, _ = await open_established("127.0.0.1", PORT, Keypair.generate())
    try:
        response = None
        for execute, included in frames:
            await session.send(
                Envelope(root=execute.to_entity(), included=included),
            )
            response = ExecuteResponse.from_entity((await session.recv()).root)
        assert response is not None
        return response
    finally:
        await session.aclose()


async def _pre_establishment_ends_with_no_byte(execute: Execute) -> bool:
    """§4.2: before establishment anything but an `authenticate` ends the
    session with no byte, neither a frame nor a `CLOSE`."""
    session = await open_channel("127.0.0.1", PORT)
    try:
        await session.send(Envelope(root=execute.to_entity()))
        try:
            await asyncio.wait_for(session.stream.readexactly(1), timeout=5.0)
        except asyncio.IncompleteReadError:
            return not session.stream.close_received
        except TruncatedSessionError:
            return True
        return False
    finally:
        await session.aclose()


async def _authenticate_after_hello(
    keypair: Keypair,
    *,
    hello_peer_id: str | None = None,
    claimed_peer_id: str | None = None,
    corrupt_signature: bool = False,
    omit_signature: bool = False,
    nonce_override: bytes | None = None,
) -> ExecuteResponse:
    """One `authenticate` on an established channel.

    ``hello_peer_id`` and ``nonce_override`` are accepted and **ignored**:
    there is no initiator hello to carry a peer-id, and no issued nonce to
    override. They are kept so the row that passed `nonce_override` still
    reads as the row it is — see its own docstring for why it is now a
    duplicate of the binding row.
    """
    session = await open_channel("127.0.0.1", PORT)
    try:
        execute, included = _authenticate_frames(
            keypair,
            session.binding,
            claimed_peer_id=claimed_peer_id,
            corrupt_signature=corrupt_signature,
        )
        if omit_signature:
            # Keep the identity and the proof: dropping all three would make
            # this a frame with nothing in `included` at all, and the row is
            # about a missing SIGNATURE specifically.
            included = [e for e in included if e.get("type") != "system/signature"]
        await session.send(
            Envelope(root=execute.to_entity(), included=included),
        )
        return ExecuteResponse.from_entity((await session.recv()).root)
    finally:
        await session.aclose()


def _pair(response: ExecuteResponse) -> tuple[int, str]:
    return int(response.status), response.result["data"]["code"]


def _connect_execute(peer_id: str, operation: str, request_id: str) -> Execute:
    """A well-formed connect-URI EXECUTE for an arbitrary operation.

    `params` is a `ping` body throughout: §5.3's `timestamp`/`sequence` are what
    the keepalive rows need, and for the unknown-operation rows the body is
    irrelevant by construction — row 10 keys on the NAME, so a frame that could
    be faulted for its params instead would not attribute.
    """
    return Execute(
        request_id=request_id,
        uri=f"entity://{peer_id}/{CONNECT_URI_PATH}",
        operation=operation,
        params=Entity(
            type="system/network/ping",
            data={"timestamp": 1, "sequence": 1},
        ).to_dict(),
    )


async def _established(keypair: Keypair):
    """A completed handshake, session left open, so the rows below can drive
    connect operations in the ESTABLISHED state — which is the **only** state
    §4.7's operation rows still answer in (§4.2 ends the session with no frame
    before establishment, and C-4 narrows step 2's *"in any state"* to match).
    """
    session, first = await open_established("127.0.0.1", PORT, keypair)
    response = ExecuteResponse.from_entity(first.root)
    assert int(response.status) == 200, (
        f"the handshake these rows stand on did not complete: {_pair(response)}"
    )
    return session


# --------------------------------------------------------------------------
# Row 7 — §4.6 step 2: absent OR invalid authenticate signature
# --------------------------------------------------------------------------


class TestRow7AuthenticationFailed:
    """`401 authentication_failed`. §4.7 records that `invalid_signature` (the
    pre-v7.61 spelling) is superseded here — this peer has never emitted it on
    this surface and the rows below would fail if it started."""

    @pytest.mark.asyncio
    async def test_an_invalid_signature_is_401_authentication_failed(self, server_peer: Peer):
        """go's `connect_authenticate_bad_signature` probe, in-tree. Measured
        `400 bad_request` at `bac0244`."""
        response = await _authenticate_after_hello(
            Keypair.generate(), corrupt_signature=True
        )
        assert _pair(response) == (401, "authentication_failed"), (
            f"an authenticate whose signature does not verify answered "
            f"{_pair(response)}; §4.7 row 7 / §4.6 step 2 pin "
            f"(401, 'authentication_failed')"
        )

    @pytest.mark.asyncio
    async def test_an_absent_signature_takes_the_same_pair(self, server_peer: Peer):
        """The arm go's probe does not drive. §4.6 step 2 is explicit that an
        **absent** signature and an **invalid** one are one row — a peer that
        codes the invalid arm and leaves the absent arm at 400 passes the
        cross-impl check and is still non-conformant."""
        response = await _authenticate_after_hello(
            Keypair.generate(), omit_signature=True
        )
        assert _pair(response) == (401, "authentication_failed"), (
            f"an authenticate carrying no system/signature answered "
            f"{_pair(response)}; §4.6 step 2 pins the absent arm to the same "
            f"(401, 'authentication_failed') as the invalid arm"
        )


# --------------------------------------------------------------------------
# Row 8 — §4.6 step 3: identity binding, both named inputs
# --------------------------------------------------------------------------


class TestRow8IdentityMismatch:
    """`401 identity_mismatch`, for both inputs §4.7 row 8 names."""

    @pytest.mark.asyncio
    async def test_a_peer_id_not_derived_from_the_public_key(self, server_peer: Peer):
        """go's `connect_authenticate_identity_mismatch` probe, in-tree.

        The hello carries the SAME claimed peer_id, so the hello/authenticate
        equality check passes and the failure is attributable to the derivation
        check — without that, this row would be measuring row 8's other input
        and the derivation check could be deleted with the row still green.
        """
        attacker = Keypair.generate()
        victim = Keypair.generate()
        response = await _authenticate_after_hello(
            attacker,
            hello_peer_id=victim.peer_id,
            claimed_peer_id=victim.peer_id,
        )
        assert _pair(response) == (401, "identity_mismatch"), (
            f"an authenticate claiming a peer_id not derived from its "
            f"public_key answered {_pair(response)}; §4.6 step 3 pins "
            f"(401, 'identity_mismatch') — this is the check that binds the "
            f"step-2 proof to the identity the caller claims"
        )

    # ⛔ **Row 8's SECOND named input is gone** (0.8.3.26), and it is gone
    # because the frame that carried the other half of the comparison is.
    # *"`hello`/`authenticate` peer_id mismatch"* needed an initiator hello
    # to disagree with; the initiator sends none, so `authenticate` is the
    # first and only place it names itself and there is no earlier claim.
    #
    # ⚠ **Nothing is unguarded by the removal.** What tied the handshake to
    # one key was the comparison *plus* the derivation; the derivation is
    # above, and the proof's `binding` ties the frame to this channel. A
    # peer that kept the comparison would be checking a field against a
    # value it had just assigned from that same field — a tautology that
    # reads like a check, which is worse than no check because it occupies
    # the place one would go looking.


# --------------------------------------------------------------------------
# Row 6 — §4.6 step 1: nonce mismatch (the arm FM-1 did not reach)
# --------------------------------------------------------------------------


class TestRow6IsRetired:
    """⛔ **Row 6 — `401 invalid_nonce` — is RETIRED** (§4.7, 0.8.3.26):
    *"the session's binding `h` replaces the issued nonce … implementations
    **MUST NOT emit** either."* (`connection_sequence_error` goes with it.)

    The row it replaced is above, at `TestRow7AuthenticationFailed`: a
    captured `authenticate` replayed against another session carries that
    session's `binding` and fails §4.6 **step 1**. So the *input* row 6
    existed for still has an answer, and it is a stronger one — the old
    nonce bounded proof attempts per connection, while `h` makes the frame
    unusable anywhere else at all.

    These rows assert the **absence** of the codes, which is the only thing
    a retirement can be measured by: a peer that still emits one is
    non-conformant, and no positive row anywhere would notice.
    """

    def test_neither_retired_code_is_emitted_anywhere(self):
        """A source census, because an absence has no wire witness.

        Both spellings had **two** emission sites each in this tree — the
        connect handler and the wire boundary — so a check that found one
        would have left the peer answering two different codes to one input
        depending on which boundary read the frame.
        """
        import pathlib
        import re

        root = (
            pathlib.Path(__file__).resolve().parents[2]
            / "packages" / "entity-core" / "src" / "entity_core"
        )
        offenders = []
        for path in root.rglob("*.py"):
            for line_no, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), 1,
            ):
                # A mention in prose is how the retirement is explained; an
                # emission is `code="…"` or a quoted value in a response.
                if re.search(
                    r'code\s*=\s*"(invalid_nonce|connection_sequence_error)"',
                    line,
                ):
                    offenders.append(f"{path.relative_to(root)}:{line_no}")
        assert not offenders, (
            f"§4.7 retires `invalid_nonce` and `connection_sequence_error` "
            f"and says implementations MUST NOT emit either; found "
            f"{offenders}"
        )

    @pytest.mark.asyncio
    async def test_a_proof_from_another_session_is_step_1_not_a_nonce_row(
        self, server_peer: Peer,
    ):
        """The input row 6 was for, answered by the rule that replaced it.

        The proof is built for a **different** binding — which is what a
        captured frame replayed onto a fresh channel carries — and §4.6
        step 1 refuses it as `401 authentication_failed`.
        """
        keypair = Keypair.generate()
        session = await open_channel("127.0.0.1", PORT)
        try:
            execute, included = _authenticate_frames(
                keypair, b"\x5a" * 32,  # not this channel's binding
            )
            await session.send(
                Envelope(root=execute.to_entity(), included=included),
            )
            response = ExecuteResponse.from_entity((await session.recv()).root)
        finally:
            await session.aclose()

        assert _pair(response) == (401, "authentication_failed"), (
            f"a proof naming another session's binding answered "
            f"{_pair(response)}; §4.6 step 1 pins "
            f"(401, 'authentication_failed')"
        )


# --------------------------------------------------------------------------
# Row 10 — out-of-order operation (code settled, status contested)
# --------------------------------------------------------------------------


class TestRow10ConnectionSequenceError:
    """**Row 10 is two failures, not one** — arch's 2026-09-01 ruling (FM-2
    Edit D), implemented here.

    The landed table gives one code and one status to two different inputs, and
    asking *"400 or 409?"* as a single question is what makes either answer
    wrong:

    | input | nature | code | status |
    |---|---|---|---|
    | second `hello` mid-handshake | state conflict | `connection_sequence_error` | **409** |
    | unknown connect operation | invalid request | `invalid_request` | **400** |

    The derivation for 409 is row 9's precedent (`connection_already_established`
    is already 409 for the same class) plus §4.6's Hardening block, which
    presumes 409 is what a state conflict gets. The derivation for
    `invalid_request` is that nothing is out of order when the operation does not
    exist in any state — and §4.7 exists so clients key handling off the code, so
    one that misdirects the remedy fails its own contract.

    **Both are landed ahead of the FM-2 fold**, matching `entity-core-go` and
    `entity-core-rust` so all three seats reach the ruled behaviour before
    ratification rather than after. The rows below are the two halves, and they
    are separate rows because the whole finding is that they are separate
    failures.
    """

    # ⛔ **The state-conflict half of row 10 has no input left.** It was a
    # *second `hello` mid-handshake*, and both halves of that phrase are
    # gone: `hello` is not an operation, and there is no mid-handshake state
    # for one to arrive in (a connection is `awaiting_authenticate` from the
    # moment its channel is up). `connection_sequence_error` is retired with
    # it — see `TestRow6IsRetired`, which censuses both spellings.
    #
    # ⚠ **The surviving state row is §4.7 step 3's `409
    # connection_already_established`**, driven in `test_connect.py`. The
    # ruling this class carried — *"row 10 was one row describing two
    # failures"* — still holds and is still worth having: the unimplemented
    # half below is a `501`, and the state half is a `409`, which is exactly
    # the split the merge would undo.

    @pytest.mark.asyncio
    async def test_an_unimplemented_connect_operation_is_501(
        self, server_peer: Peer
    ):
        """The unimplemented-operation half, and the one that moved twice.

        It was pinned only by a `!= 401` assertion in the FM-1 file — a negative
        assertion that stayed green while the code was `bad_request`, and would
        have stayed green through the move to `invalid_request` too. That is
        why the pair is asserted positively here.

        **And then the pair itself moved: 0.8.3.10 took it off
        `400 invalid_request` and onto `501 unsupported_operation`.** The
        reasoning is §4.7's own: `invalid_request` names the remedy *fix your
        request*, and a well-formed call to an operation that exists in no
        state does not have that remedy. The connect handler IS registered at
        this path and does not implement the named operation, which is §3.3's
        501 row.

        ⛔ **And it was driven BEFORE establishment**, where §4.7 step 2 has
        said since 0.8.3.27 that *"no operation but `authenticate` is
        answered"*. It passed because py judged `501` ahead of the
        pre-establishment gate, the same misplacement that answered `-42-A`
        P3-a's mistyped `renew` with a `400`. The `501` is an
        established-session answer; before establishment the session ends
        with no byte.
        """
        execute = Execute(
            request_id="row10-unknown-op",
            uri=f"entity://{server_peer.peer_id}/{CONNECT_URI_PATH}",
            operation="not-a-connect-operation",
            params={},
        )
        response = await _drive_established((execute, []))
        assert await _pre_establishment_ends_with_no_byte(execute)
        assert _pair(response) == (501, "unsupported_operation"), (
            f"an unimplemented connect operation answered {_pair(response)}; "
            f"the ruled pair is (501, 'unsupported_operation') (0.8.3.10) — "
            f"the operation name exists in no state, so nothing is out of "
            f"ORDER and nothing about the request is malformed"
        )

    @pytest.mark.asyncio
    async def test_the_two_halves_still_do_not_answer_the_same_thing(
        self, server_peer: Peer,
    ):
        """The row that carries the ruling rather than either half.

        The *inputs* moved — the state conflict is now a second
        `authenticate` on an established session rather than a second hello
        mid-handshake — and the finding did not: row 10 described two
        failures, and a seat that re-merges them satisfies half the table
        and fails this row.
        """
        unknown = _pair(
            await _drive_established(
                (
                    Execute(
                        request_id="row10-split",
                        uri=f"entity://{server_peer.peer_id}/{CONNECT_URI_PATH}",
                        operation="not-a-connect-operation",
                        params={},
                    ),
                    [],
                ),
            )
        )

        session, first = await open_established(
            "127.0.0.1", PORT, Keypair.generate(),
        )
        try:
            execute, included = _authenticate_frames(
                Keypair.generate(), session.binding,
            )
            await session.send(
                Envelope(root=execute.to_entity(), included=included),
            )
            state_conflict = _pair(
                ExecuteResponse.from_entity((await session.recv()).root),
            )
        finally:
            await session.aclose()

        assert state_conflict == (409, "connection_already_established")
        assert unknown == (501, "unsupported_operation")
        assert state_conflict != unknown, (
            f"both inputs answered {state_conflict}; row 10 names two "
            f"distinct failures and collapsing them is what the ruling undid"
        )


# --------------------------------------------------------------------------
# The discriminators
# --------------------------------------------------------------------------


class TestTheRowsDoNotCollapse:
    """§4.7's MUST is about the table as a whole: *"an impl that collapses
    several of these to one code … is non-conformant."* Each row above passes
    against a peer that answers one blanket 401 for every post-hello failure;
    this one does not.

    **What it does NOT catch, recorded because the prediction was wrong.**
    Mutation-verifying the three arms (invalid signature, identity derivation,
    absent signature) reddened exactly one per-row assertion each and left this
    row GREEN every time — the prediction said it would fall with them. It does
    not: a reverted arm answers `bad_request`, which is *wrong* but still
    *distinct* from `identity_mismatch` and `invalid_nonce`, so three inputs
    still produce three codes. This row discriminates collapse and nothing
    else; the per-row pairs are what catch a wrong code. Deleting one of them
    on the strength of this row would leave its arm unwatched.
    """

    @pytest.mark.asyncio
    async def test_distinct_failures_keep_distinct_codes(
        self, server_peer: Peer,
    ):
        """⚠ **Three inputs became two, and the third's absence is the
        finding rather than a gap.**

        The retired third input was a nonce mismatch (`401 invalid_nonce`).
        Its replacement — a proof naming another session's binding — is
        §4.6 **step 1**, which shares `authentication_failed` with step 2 by
        design: §4.6 gives steps 1 and 2 one code on purpose, because a
        verifier that distinguished them would tell a caller *which* half of
        its proof failed.
        
        So what this row can still assert is what it was always for: the
        codes do not **collapse**. A peer that answered one code to every
        §4.6 failure would satisfy each row above and fail this one.
        """
        bad_sig = await _authenticate_after_hello(
            Keypair.generate(), corrupt_signature=True
        )
        attacker, victim = Keypair.generate(), Keypair.generate()
        bad_identity = await _authenticate_after_hello(
            attacker, claimed_peer_id=victim.peer_id
        )
        codes = [_pair(r)[1] for r in (bad_sig, bad_identity)]
        assert codes == ["authentication_failed", "identity_mismatch"], (
            f"two distinct §4.6 failures produced codes {codes}; clients key "
            f"error handling off result.data.code, so collapsing them is the "
            f"exact non-conformance §4.7's preamble names"
        )

    @pytest.mark.asyncio
    async def test_a_structurally_malformed_authenticate_stays_in_the_400_class(
        self, server_peer: Peer
    ):
        """The boundary the 401 rows must not swallow.

        An authenticate with no `public_key` cannot reach a numbered §4.6 step
        — there is nothing to verify a signature against and nothing to derive
        a peer_id from — so it is not any row of §4.7 and takes the table's 400
        default. A fix that routed every authenticate failure to 401 would hand
        an authentication verdict to a caller who never presented a claim.
        """
        keypair = Keypair.generate()
        session = await open_channel("127.0.0.1", PORT)
        try:
            execute = Execute.create(
                uri=f"entity://{keypair.peer_id}/{CONNECT_URI_PATH}",
                operation="authenticate",
                params=Entity(
                    type="system/protocol/connect/authenticate",
                    data={"peer_id": keypair.peer_id},
                    hash_algorithm=ALG_ECFV1_SHA256,
                ).to_dict(),
            )
            await session.send(Envelope(root=execute.to_entity()))
            response = ExecuteResponse.from_entity((await session.recv()).root)
        finally:
            await session.aclose()
        assert int(response.status) == 400, (
            f"a structurally undecodable authenticate answered status "
            f"{int(response.status)}; §4.7 has no row for a frame that cannot "
            f"be read far enough to reach a §4.6 step, and its default class "
            f"is 400"
        )

    @pytest.mark.asyncio
    async def test_the_ordinary_handshake_still_completes(self, server_peer: Peer):
        """Teeth. Without it a peer that refuses every authenticate scores
        every row in this file green."""
        from entity_core.peer.connection import Connection

        conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer)
        try:
            assert conn.session.remote_peer_id == server_peer.peer_id
        finally:
            conn.close()
            await conn.wait_closed()


# --------------------------------------------------------------------------
# The row-10 split, applied to the operation this peer implements and to the
# state nobody drove
# --------------------------------------------------------------------------


class TestTheSplitIsClassifiedByWhatWeImplement:
    """0.8.2.4 settles both halves of row 10 on ONE predicate — *does the
    responder implement this operation* — and this peer read it two different
    ways at its two wire boundaries.

    * `_handle_connect` (pre-established) knew `hello` and `authenticate` and
      called everything else unknown, so a **pre-handshake `ping`** answered
      `400 invalid_request` — the row for an operation we do not implement,
      about the one operation `_handle_execute` serves on this URI. Routed by
      `entity-core-go` as `connect_ping_before_hello` (ROUTING-2026-09-02-e),
      where the same defect wore a different costume: `403
      connection_required`, a code in no spec.
    * `_handle_execute` (established) knew `ping` and `authenticate` and called
      everything else a **state conflict**, so `frobnicate` on a live
      connection answered `409 connection_already_established` — the mirror
      error, and the arm row 10's *"in any state"* clause exists for. **No
      probe drives it**, in any seat: go's `connect_unknown_operation` sends
      pre-hello. Found by walking the row rather than the report.

    Both boundaries now classify on `IMPLEMENTED_CONNECT_OPERATIONS`, which is
    why these two rows sit together: they are one finding.
    """

    # ⛔ **The three pre-establishment rows are gone, and §4.2 is why.**
    # They drove `ping` before hello, `ping` mid-handshake and `renew`
    # before establishment, and each asserted `409
    # connection_sequence_error` — a code that is retired, for a state that
    # no longer answers anything: *"before establishment the responder
    # accepts only `authenticate` and what is pipelined behind it. Anything
    # else ends the session with no frame."*
    #
    # ⚠ **The FINDING this class carries survives all of that**, and it is
    # worth restating because the rows that demonstrated it are gone: the
    # two wire boundaries classified *"does this responder implement the
    # operation"* two different ways, so one input got two codes depending
    # on which boundary read it. Both still classify on
    # `IMPLEMENTED_CONNECT_OPERATIONS`, and
    # `test_the_two_boundaries_agree_on_which_operations_exist` below is the
    # row that holds it — it is a source-level check, which is the only kind
    # that can still see the agreement now that one of the two boundaries
    # answers nothing.
    #
    # §4.2's silent close is driven in `test_connect.py`
    # (`test_an_execute_before_establishment_ends_the_session_with_no_frame`)
    # and in `test_pre_establishment_execute_ce1.py`.

    @pytest.mark.asyncio
    async def test_the_peer_actually_serves_ping_once_established(
        self, server_peer: Peer
    ):
        """The control that makes the two rows above attributable, and it is
        load-bearing rather than decorative.

        409-vs-400 here is decided entirely by whether this peer implements
        `ping`: for a peer that does not, `400 invalid_request` is the
        *conformant* answer and the rows above assert non-conformance. go's
        probe carries the same caveat in prose; this asserts it. If §5.1
        keepalive is ever removed from this peer, this row fails first and says
        so, instead of the two above quietly asserting the wrong pair.
        """
        keypair = Keypair.generate()
        session = await _established(keypair)
        try:
            await session.send(
                Envelope(
                    root=_connect_execute(
                        server_peer.peer_id, "ping", "ping-established"
                    ).to_entity()
                ),
            )
            response = ExecuteResponse.from_entity((await session.recv()).root)
        finally:
            await session.aclose()
        assert int(response.status) == 200, (
            f"ping on an established connection answered "
            f"{int(response.status)}; the 409 rows above are only correct for a "
            f"peer that implements §5.1 keepalive"
        )
        assert response.result["type"] == "system/network/pong", (
            f"ping answered 200 with result type {response.result['type']!r} — "
            f"the rows above rest on this being a served operation, not on a "
            f"200 from somewhere else"
        )

    @pytest.mark.asyncio
    async def test_an_unimplemented_operation_on_an_established_connection_is_501(
        self, server_peer: Peer
    ):
        """The *"in any state"* clause, on the state no probe reaches.

        This peer answered `409 connection_already_established` — which is not
        merely the wrong pair, it is the precise misdirection the 0.8.2.4 split
        removed: it tells the caller its frame was refused for the connection's
        STATE when the defect is its NAME, and re-handshaking (the remedy that
        code selects) cannot help. 0.8.3.10 then moved the pair itself to
        `501 unsupported_operation`, and the "in any state" clause is why this
        row exists: the two wire boundaries read one shared set, so they
        cannot disagree about which operations exist — or now, about the code.
        """
        keypair = Keypair.generate()
        session = await _established(keypair)
        try:
            await session.send(
                Envelope(
                    root=_connect_execute(
                        server_peer.peer_id, "not-a-connect-operation", "unknown-established"
                    ).to_entity()
                ),
            )
            response = ExecuteResponse.from_entity((await session.recv()).root)
        finally:
            await session.aclose()
        assert _pair(response) == (501, "unsupported_operation"), (
            f"an unimplemented connect operation on an established connection "
            f"answered {_pair(response)}; the row says 'in any state' and the "
            f"pre-hello input of the same frame answers "
            f"(501, 'unsupported_operation') (0.8.3.10)"
        )

    @pytest.mark.asyncio
    async def test_a_second_authenticate_on_an_established_session_is_row_9(
        self, server_peer: Peer
    ):
        """Teeth for the row above, and the only drive of row 9 in-tree.

        `connection_already_established` is what the established branch is
        FOR; routing unknown operations away from it must not empty it. A fix
        that moved the whole established branch to 501 passes the row above
        and fails this one — and nothing else in the suite watches row 9 on
        the wire.

        ⚠ **The input is a second `authenticate`, not a second `hello`.**
        `hello` is not an operation (so it is the `501` row above), and the
        mid-handshake re-hello this row was once distinguished from is a
        state that no longer exists. Row 9 now has exactly one input, which
        is what §4.7 step 3 names.
        """
        keypair = Keypair.generate()
        session = await _established(keypair)
        try:
            execute, included = _authenticate_frames(keypair, session.binding)
            await session.send(
                Envelope(root=execute.to_entity(), included=included),
            )
            response = ExecuteResponse.from_entity((await session.recv()).root)
        finally:
            await session.aclose()
        assert _pair(response) == (409, "connection_already_established"), (
            f"a second `authenticate` on an established session answered "
            f"{_pair(response)}; §4.7 step 3 pins "
            f"(409, 'connection_already_established')"
        )

    @pytest.mark.asyncio
    async def test_the_two_boundaries_agree_on_which_operations_exist(
        self, server_peer: Peer
    ):
        """The row that carries the finding rather than either symptom.

        Both boundaries were individually defensible and disagreed about the
        SET; each of the four rows above passes against a peer that still holds
        two lists as long as the lists happen to be right. This one reads the
        classifier both call sites use and fails a seat that re-introduces a
        second inventory — which is how a pre-handshake ping and an established
        `frobnicate` came to be classified by different code in the first place.
        """
        import inspect

        from entity_core.handlers.connect import IMPLEMENTED_CONNECT_OPERATIONS
        from entity_core.peer import peer as peer_module

        # ⛔ **`hello` LEFT this set** (0.8.3.26): the hello is the
        # responder's first frame, not an operation, and §9's floor names the
        # connection handler with *"`authenticate` and `renew`"*. A peer that
        # kept serving it would offer a second, nonce-shaped authentication
        # path beside the proof.
        assert IMPLEMENTED_CONNECT_OPERATIONS == {
            "authenticate", "ping", "renew",
        }, (
            "the connect surface changed; classify the new operation by adding "
            "it to IMPLEMENTED_CONNECT_OPERATIONS and give it a row here"
        )
        source = inspect.getsource(peer_module)
        assert source.count("not in IMPLEMENTED_CONNECT_OPERATIONS") == 2, (
            "both connect boundaries (`_handle_connect` pre-established, "
            "`_handle_execute` established) must classify row 10 off the same "
            "set; a hand-rolled comparison at either one is the two-inventories "
            "bug this class exists for"
        )
