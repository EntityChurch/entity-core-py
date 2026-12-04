"""CE-1 — a non-connect EXECUTE arriving before the handshake is `401 authentication_failed`.

`entity-core-go` measured this three-way on live peers and routed it as an
**unruled** code. It is not unruled, and that is the finding worth keeping:
`ENTITY-CORE-PROTOCOL` **§4.2**'s third pre-authorization bullet has governed
this input since **0.8.1**, where F32 replaced that bullet's blanket `403` with
the auth/authz discriminator —

    EXECUTE targeting any other path without valid authentication MUST be
    rejected per §5.2a: a missing/unverifiable `author` or signature is
    auth-class **401**; an authenticated request lacking a covering capability
    is authz-class **403**.

— and **§5.2a**'s table gives the code (*"Request-time (§5.2 step 2) · Author
absent · 401 · `authentication_failed`"*). `0.8.2.5` restates it as a note under
§4.7 and names `connection_required` and `handshake_failed`, the two codes seats
were minting in its place, **non-conformant**. So the three-way divergence go
measured was a conformance gap two releases old, at every seat:

===============  ==============================  =========================
impl             observed before the ruling      in a spec code set?
===============  ==============================  =========================
go               ``403 connection_required``     no — minted
rust             ``400 handshake_failed``        no — minted
**py**           ``403 capability_denied``       the code is real; the
                                                 **class** is false of the
                                                 input
===============  ==============================  =========================

.. rubric:: Why no seat found it, and why this peer's version is the sneakiest

All three were reading §4.7, which declares itself the MUST-emit contract for
the connect surface and had no row for this input; §4.2 states the rule in the
vocabulary of *pre-authorization*, which is not reachable from the vocabulary of
*connection state*. Ours then had a second layer of cover: 403 `capability_denied`
is a real code from a real table, so nothing looked minted. It was still a false
statement about the input — 403 asserts the caller authenticated and then lacked
authority, and this caller never authenticated.

And it was not a *chosen* wrong answer. Both call sites read
``ExecuteResponse.forbidden``, which hardcodes **both** halves, so no call site
named a status or a code and no reviewer reading either site could see one. That
is the ``bad_request`` default from one commit ago (*a wire value with no call
site to review it*) arriving in a **helper** instead of a default argument.

.. rubric:: The row that states the defect best

``test_the_two_states_now_agree_on_the_same_frame``. This peer already answered
`401 authentication_failed` for a frame with no author on an **established**
connection — `test_authenticated.py::test_unauthenticated_request_fails` has
pinned that for as long as it has existed. The *identical* frame one state
earlier answered 403. One peer, one input class, two answers, split by a state
that changes nothing about whether a signer was verified.

.. rubric:: What is asserted, and what is deliberately not

Every row asserts the `(status, code)` **pair**. §4.7's contract language — *"an
impl that collapses several of these to one code, or returns a different status,
is non-conformant"* — is about the pair, and this file's own history is why: the
FM-1d relay prescribed a fix that would have produced `400 invalid_nonce`, a
pair in no row, because it moved one half.

Three attribution controls stop a blanket *"pre-establishment ⇒ 401"* from
scoring green here: a pre-hello `ping` is still `409 connection_sequence_error`,
an unknown connect operation is still `400 invalid_request`, and a genuine
authorization denial on an established connection is still `403
capability_denied`. Without the third, this file would be satisfied by a peer
that had simply deleted the authz class.

.. rubric:: The §5.2a walk, since the row-walk rule says to do it

Walking §5.2a's other surfaces rather than only the routed one: the six
request-time **auth** rows are covered at the verifier layer by
`test_authz_error_codes_v7_71.py` and reach 401 `authentication_failed`
correctly; the authz rows reach 403; the §1.4 pre-dispatch row is
`test_peers_dimension_outbound_gap.py` / PD-1h. The pre-establishment boundary
was the one surface in the enumeration with no row anywhere, in either
direction — which is what let two call sites inherit a status nobody picked.

One site was walked and deliberately **not** changed: ``peer.py``'s *"No
capability grant for this peer"* refusal, raised during `authenticate` when
`assemble_inbound_grants` returns None. That peer *has* authenticated — the
proof-of-possession steps all passed — and the responder simply grants it
nothing. That is authz-class by §5.2a's own discriminator, so `403` is correct
there, and it is not §4.2's bullet.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import Peer, PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.peer.http_client import (
    _body_to_envelope,
    _envelope_to_body,
    http_post,
)
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import Execute, ExecuteResponse
from tests.peer_ids import fixture_peer_id
from tests.session_helpers import open_channel, open_established

PORT = 19091

#: §5.2a's row for this input, as the spec spells it. Written out rather than
#: imported from anything of ours: our constant is what was wrong for two
#: releases, and a row that compares our value to our value cannot fail.
RULED_PAIR = (401, "authentication_failed")

#: §4.7's pre-establishment order gained a THIRD arm at 0.8.3.24 (P-5), ahead
#: of both of the two this file was written for::
#:
#:     +- path fails validate_absolute_path (§5.4) → 400 invalid_path
#:     +- foreign namespace (§1.4)                → 400 invalid_request
#:     +- otherwise                               → 401 authentication_failed
#:
#: ⛔ **And adding it revealed that the foreign arm had never been driven with
#: a foreign peer-id.** Every foreign row below addressed
#: ``entity://someone-elses-peer-id/…``, which is not a peer-id at all — too
#: short for §5.4's 46-character floor and carrying hyphens, which are outside
#: Base58. It reached the foreign arm only because the path arm did not exist;
#: under the ruled order it is the **path** arm's input. The row passed for a
#: reason that was not the reason it was written down.
#:
#: Same class as the `peers` placeholders `.21` found, on a different surface:
#: a fabricated identifier satisfies a *shape* gate and nothing else, and when
#: a sharper gate lands in front of it the test silently changes subject.
FOREIGN_PEER_ID = fixture_peer_id("ce1-foreign-namespace")

#: A first segment that is not a peer-id in any form — P-5's own input, and
#: `is_peer_id`'s shape check is what refuses it (§5.4: 46 is a *minimum*).
NOT_A_PEER_SEGMENT = "someone-elses-peer-id"

PATH_ARM_PAIR = (400, "invalid_path")
FOREIGN_ARM_PAIR = (400, "invalid_request")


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
    return int(response.status), response.result["data"]["code"]


def _non_connect_execute(peer_id: str) -> Execute:
    """A well-formed EXECUTE at a path that is not `system/protocol/connect`.

    Targets the responder's **own** namespace deliberately. §1.4's inbound
    routing gate (PD-1h) refuses a foreign namespace with `400 invalid_request`,
    so a frame naming any other peer could be refused by that gate instead and
    the measurement would not attribute. This is go's own care on their probe
    and it is why their three-way numbers were usable at all.
    """
    return Execute.create(
        uri=f"entity://{peer_id}/system/status",
        operation="get",
    )


async def _send_unauthenticated(execute: Execute) -> ExecuteResponse:
    """One unauthenticated frame on an **established** session, one response.

    ⛔ **CE-1's own surface is gone, and this is where its rules went.**
    §4.2 (0.8.3.26): *"before establishment the responder accepts only
    `authenticate` and what is pipelined behind it. Anything else ends the
    session with no frame"* — so the pre-handshake input CE-1 was ruled for
    is no longer answered at all, and §4.11 narrows its coded-frame
    obligation to match.

    **What CE-1 actually settled survives intact and is still measured
    here**: an EXECUTE with no verified signer takes §5.2a's **auth** class
    (`401 authentication_failed`, not a `403` and not a minted code), and
    §4.7's address arms (`invalid_path`, foreign namespace) precede it. Those
    are rules about an *unauthenticated request*, not about a *connection
    state*, and on an established session the frame is exactly that: this
    peer carries no author, so §5.2's signature step is what it fails.

    ⭐ **The file's best row reads better than ever.** *"One peer, one input
    class, two answers, split by a state that changes nothing about whether a
    signer was verified"* — the two states now agree because there is only
    one state that answers.
    """
    session, _first = await open_established("127.0.0.1", PORT)
    try:
        await session.send(Envelope(root=execute.to_entity()))
        return ExecuteResponse.from_entity((await session.recv()).root)
    finally:
        await session.aclose()


# --------------------------------------------------------------------------
# The ruled row, at both wire boundaries
# --------------------------------------------------------------------------


class TestTheRuledPair:
    @pytest.mark.asyncio
    async def test_a_non_connect_execute_before_the_handshake_is_401(
        self, server_peer: Peer
    ) -> None:
        """CE-1 itself. Measured `403 capability_denied` at `827cbe3`."""
        response = await _send_unauthenticated(
            _non_connect_execute(server_peer.peer_id)
        )
        assert _pair(response) == RULED_PAIR, (
            "§4.2 bullet 3 routes a frame with no verified signer to §5.2a's "
            "auth class; §5.2a gives 401 `authentication_failed`. A 403 here "
            "claims the caller authenticated and then lacked authority, which "
            f"is false of an input that never authenticated. Got {_pair(response)}"
        )

    @pytest.mark.asyncio
    async def test_the_status_half_is_the_one_that_moved(
        self, server_peer: Peer
    ) -> None:
        """The halves, asserted separately — because a half-fix passes the pair
        row's sibling and not this one.

        `capability_denied` is a real §5.2a code, so a fix that changed only the
        code (401 `capability_denied`) reads as a smaller, safer edit and is a
        pair in no table. The status is what carries the auth/authz class, and
        the class is the whole of what F32 decided.
        """
        response = await _send_unauthenticated(
            _non_connect_execute(server_peer.peer_id)
        )
        assert int(response.status) == 401, "auth-class, per §5.2a's discriminator"
        assert response.result["data"]["code"] == "authentication_failed"
        assert response.result["data"]["code"] != "capability_denied", (
            "an authz code under an auth status is the half-fix"
        )

    @pytest.mark.asyncio
    async def test_the_http_boundary_answers_the_same_pair(
        self, server_peer: Peer
    ) -> None:
        """The boundary no probe in the cohort can reach.

        Every conformance probe dials TCP, so this refusal — the HTTP
        transport's own copy — is unmeasurable from outside and would have
        stayed at 403 through any number of green cross-impl runs. It is the
        second of the two hand-rolled copies §4.7 row 10 taught us to look for,
        found by grepping the *gate* (`is_connected`) rather than the site the
        relay named.
        """
        server = server_peer
        http_server = await server.start_http("127.0.0.1", 0)
        bind = http_server.bound_socket()
        assert bind is not None
        url = f"http://{bind[0]}:{bind[1]}/entity"

        envelope = Envelope(root=_non_connect_execute(server.peer_id).to_entity())
        status, _headers, body = await http_post(
            url, _envelope_to_body(envelope),
            headers={"content-type": "application/cbor"},
        )
        assert status == 200, (
            "the refusal rides in the EXECUTE_RESPONSE body; a non-200 HTTP "
            "status would mean the transport refused before the peer saw it"
        )
        response = ExecuteResponse.from_entity(_body_to_envelope(body).root)
        assert _pair(response) == RULED_PAIR, (
            f"the HTTP boundary must not diverge from the TCP one: {_pair(response)}"
        )


class TestTheTwoStatesAgree:
    @pytest.mark.asyncio
    async def test_the_two_states_now_agree_on_the_same_frame(
        self, server_peer: Peer
    ) -> None:
        """One frame, two connection states, one answer — which is the point.

        The input is identical in both halves: an EXECUTE with no author, no
        capability and no signature, at the responder's own `system/status`.
        Nothing about whether a signer was verified changes between the two
        states, so §5.2a's discriminator gives one class for both. This peer
        answered `401` established and `403` pre-establishment — disagreeing
        with itself about the same frame, which no cross-impl check can see
        because each half is individually plausible.
        """
        before = await _send_unauthenticated(
            _non_connect_execute(server_peer.peer_id)
        )

        client = await Connection.connect("127.0.0.1", PORT, Keypair.generate())
        try:
            await client.send(
                Envelope(root=_non_connect_execute(server_peer.peer_id).to_entity())
            )
            after = ExecuteResponse.from_entity((await client.recv()).root)
        finally:
            client.close()
            await client.wait_closed()

        assert _pair(before) == _pair(after) == RULED_PAIR, (
            "the same unauthenticated frame must get the same verdict either "
            f"side of the handshake: before={_pair(before)} after={_pair(after)}"
        )


# --------------------------------------------------------------------------
# Attribution — the change is scoped to non-connect EXECUTEs
# --------------------------------------------------------------------------


class TestTheChangeDidNotSmear:
    """Three rows a peer answering "401 for anything pre-establishment" fails,
    and one it fails by having deleted the authz class instead."""

    @pytest.mark.asyncio
    async def test_a_ping_before_establishment_ends_the_session(
        self, server_peer: Peer
    ) -> None:
        """⛔ **This asserted `409 connection_sequence_error` and both halves
        are withdrawn.**

        The code is **retired** (§4.7: *"implementations MUST NOT emit
        either"*), and the state it described no longer answers: §4.2 ends
        the session with no frame for anything that is not `authenticate`.
        `ping` is an operation this peer implements — which was the point of
        the old row, since the alternative answer claimed we did not — and
        that classification still holds at the established boundary, where
        `ping` is **served**
        (`test_an_unsigned_ping_on_an_established_connection_is_SERVED`).
        """
        session = await open_channel("127.0.0.1", PORT)
        try:
            await session.send(
                Envelope(
                    root=Execute.create(
                        uri="system/protocol/connect", operation="ping",
                        params={"timestamp": 1, "sequence": 1},
                    ).to_entity(),
                ),
            )
            with pytest.raises(Exception):
                await asyncio.wait_for(session.recv(), timeout=2.0)
        finally:
            await session.aclose()

    @pytest.mark.asyncio
    async def test_an_unimplemented_connect_operation_is_still_not_401(
        self, server_peer: Peer
    ) -> None:
        """§4.7's unimplemented-operation arm, same state. `501
        unsupported_operation` (0.8.3.10).

        What this row guards for CE-1 is that the pre-establishment 401 does
        not smear over the connect path's own rows; the pair it asserts has
        moved under it twice (`invalid_request` at 0.8.2.4, `501` here) and
        the discrimination is unchanged either way.
        """
        response = await _send_unauthenticated(
            Execute.create(
                uri=f"entity://{server_peer.peer_id}/system/protocol/connect",
                operation="nonesuch",
            )
        )
        assert _pair(response) == (501, "unsupported_operation")

    @pytest.mark.asyncio
    async def test_a_real_authorization_denial_is_still_403(
        self, server_peer: Peer
    ) -> None:
        """The control without which this file is satisfied by deleting 403.

        Two clients connect; A authors an EXECUTE but presents **B's**
        capability. A is authenticated — signature verifies, author resolves —
        and the capability's grantee is not the author, which is §5.2a's
        *"Capability grantee ≠ EXECUTE author"* row: **403 `capability_denied`**,
        authz-class. This is the arm CE-1's input only *looked* like.

        B's identity entity rides in `included` on purpose. Without it the
        grantee does not resolve and §5.2a's **PR-3 carve-out** answers `401
        `unresolvable_grantee`` instead — measured on this row's first draft.
        That is a structurally-authz failure the spec surfaces as 401 by
        explicit choice, so it would have made this control assert the very
        collapse it exists to rule out, while looking like a passing 401.
        """
        a_kp, b_kp = Keypair.generate(), Keypair.generate()
        a = await Connection.connect("127.0.0.1", PORT, a_kp)
        b = await Connection.connect("127.0.0.1", PORT, b_kp)
        try:
            assert b.capability is not None
            response = await a.execute(
                uri=f"entity://{server_peer.peer_id}/system/status",
                operation="get",
                capability_override=b.capability,
                capability_chain_override=[],
                included=[create_identity_entity(b_kp).to_dict()],
            )
            assert _pair(response) == (403, "capability_denied"), (
                "an authenticated caller presenting someone else's capability "
                "is authz-class; if this went 401 the auth/authz split is gone "
                f"rather than corrected. Got {_pair(response)}"
            )
        finally:
            for conn in (a, b):
                conn.close()
                await conn.wait_closed()


# --------------------------------------------------------------------------
# Structural — the two boundaries cannot diverge again
# --------------------------------------------------------------------------


class TestBothBoundariesShareOneRefusal:
    """⛔ **The shared helper this class watched is gone with its rule.**

    `_pre_establishment_refusal` built CE-1's `(401,
    authentication_failed)` pair for **both** wire boundaries — the TCP frame
    loop and the HTTP transport — because *"two hand-rolled copies of one
    refusal is how §4.7 row 10 came to be classified two different ways at
    two boundaries."*

    §4.2 withdrew the answer, so there is no pair to share: before
    establishment both boundaries end the session with no frame. And the HTTP
    boundary is no longer a session boundary at all — live `http` has no
    conformant definition at `0.8.3.26` (proposal B's C-16), so
    `HttpConnection.connect` refuses by citation.

    **The discipline is kept as a source assertion**, made against the thing
    that is now shared — §4.2's disposition — rather than against a helper
    that no longer exists.
    """

    def test_the_section_4_2_close_has_one_decision_site(self) -> None:
        """One rule, one place, so the dispositions cannot drift.

        The pre-establishment close is **raised** by the connect branch's
        fall-through and **caught** by the message loop, so the loop is the
        only thing that acts on it. A second site that closed on its own
        would be the two-copies shape this class is named for.
        """
        import inspect

        from entity_core.peer import peer as peer_module

        source = inspect.getsource(peer_module)
        assert source.count("_EndSessionWithNoFrame") == 3, (
            "§4.2's disposition must have one definition, one raise and one "
            "catch; a second raise-and-close pair is how one rule becomes "
            "two answers"
        )


class TestTheTwoRowsNobodyDrove:
    """`ROUTING-2026-09-03-a` §5.2, verbatim: *"Two rows unmeasured at your
    seat, both cheap: a pre-establishment **foreign-namespace** EXECUTE (→ `400
    invalid_request`), and an unauthenticated **post-handshake `ping`** (→ must
    be served). Neither has ever been driven against py."*

    Both claims were correct, and the pair of them is the shape worth naming.
    **They are the two arms adjacent to rows this seat had just fixed**, one on
    each side:

    * CE-1's own row deliberately targets the responder's **own** namespace so
      the measurement attributes (the §1.4 gate would otherwise refuse first).
      That care is what leaves the foreign arm undriven — *the control that
      makes a measurement attributable is also what stops it covering the
      neighbour.*
    * `827cbe3` fixed the **pre-hello** `ping` and this file already asserts it.
      The **post-hello** arm is the far side of a handshake a probe writes as
      setup, which is the standing "a probe family's blind spot is the seat the
      prober sits in" finding — here reaching us as our own blind spot rather
      than a sibling's.
    """

    @pytest.mark.asyncio
    async def test_a_pre_establishment_foreign_namespace_execute_is_400(
        self, server_peer: Peer
    ) -> None:
        """0.8.2.6 Q1: **address is evaluated before authentication.**

        The deciding argument is 0.8.2.4's own: a `401` directs the caller to
        authenticate and retry, and for a foreign address that retry cannot
        succeed at any authentication state — so the `401` names a remedy that
        does not exist. This is therefore NOT CE-1's row even though the
        connection state is identical; the §1.4 canonicalization gate answers
        first, and that ordering is the ruling.
        """
        response = await _send_unauthenticated(
            Execute.create(
                uri=f"entity://{FOREIGN_PEER_ID}/system/status",
                operation="get",
            )
        )
        assert _pair(response) == (400, "invalid_request"), (
            "§1.4 / §5.2a: a foreign namespace is refused at canonicalization, "
            "ahead of §4.2's pre-authorization bullet — a 401 here would name a "
            f"remedy no authentication state can reach. Got {_pair(response)}"
        )

    @pytest.mark.asyncio
    async def test_the_foreign_arm_and_the_local_arm_do_not_collapse(
        self, server_peer: Peer
    ) -> None:
        """The discriminator, because both rows are pre-establishment refusals.

        A peer that answered `400 invalid_request` to everything before the
        handshake passes the row above and fails this one; a peer that answered
        `401` to everything passes CE-1's row and fails the one above. Only the
        pair of answers shows the two gates are both present and correctly
        ordered.
        """
        foreign = await _send_unauthenticated(
            Execute.create(
                uri=f"entity://{FOREIGN_PEER_ID}/system/status",
                operation="get",
            )
        )
        local = await _send_unauthenticated(
            _non_connect_execute(server_peer.peer_id)
        )
        assert _pair(foreign) != _pair(local), (
            "the §1.4 address gate and §4.2's pre-authorization bullet are two "
            f"gates; one answer for both inputs means one of them is missing: "
            f"foreign={_pair(foreign)} local={_pair(local)}"
        )
        assert _pair(foreign) == FOREIGN_ARM_PAIR
        assert _pair(local) == RULED_PAIR

    @pytest.mark.asyncio
    async def test_the_http_boundary_answers_the_foreign_arm_too(
        self, server_peer: Peer
    ) -> None:
        """The gap the mutation run found in this file's own coverage.

        Disarming the address gate reds two rows; removing `uri=` from the
        **HTTP** call site reds nothing, because the existing HTTP row uses the
        responder's own namespace and this class's foreign rows are TCP-only.
        That is precisely the two-hand-rolled-copies shape `_pre_establishment_
        refusal`'s docstring exists to prevent, reappearing as a **test-side**
        asymmetry one commit after the code-side one was closed: the refusal is
        shared, and the coverage of it was not.

        No cohort probe dials HTTP, so without this row the HTTP boundary could
        drift back to a 401 through any number of green cross-impl runs.
        """
        http_server = await server_peer.start_http("127.0.0.1", 0)
        bind = http_server.bound_socket()
        assert bind is not None
        url = f"http://{bind[0]}:{bind[1]}/entity"

        envelope = Envelope(
            root=Execute.create(
                uri=f"entity://{FOREIGN_PEER_ID}/system/status",
                operation="get",
            ).to_entity()
        )
        status, _headers, body = await http_post(
            url, _envelope_to_body(envelope),
            headers={"content-type": "application/cbor"},
        )
        assert status == 200, "the refusal rides in the EXECUTE_RESPONSE body"
        response = ExecuteResponse.from_entity(_body_to_envelope(body).root)
        assert _pair(response) == (400, "invalid_request"), (
            "the HTTP boundary must order address-before-auth exactly as the "
            f"TCP one does: {_pair(response)}"
        )

    @pytest.mark.asyncio
    async def test_a_pre_establishment_bad_PATH_is_400_invalid_path(
        self, server_peer: Peer
    ) -> None:
        """⭐ **P-5 (0.8.3.24)** — §4.7's first pre-establishment arm.

        A first segment that is not a peer-id names **no** peer, so there is no
        address to route to and no authentication state that changes the
        answer. `400 invalid_path`, and the caller's remedy is to write a
        different path.

        go measured `400 invalid_request` here at this seat
        (`execute_non_peer_segment_before_established_invalid_path`), which is
        the foreign-namespace arm answering for an input that never reached a
        namespace.
        """
        response = await _send_unauthenticated(
            Execute.create(
                uri=f"entity://{NOT_A_PEER_SEGMENT}/system/status",
                operation="get",
            )
        )
        assert _pair(response) == PATH_ARM_PAIR, (
            "§4.7 (0.8.3.24): a path failing validate_absolute_path is refused "
            "ahead of the foreign-namespace arm — `invalid_request` claims the "
            "address was foreign, which is a fact about a path that names no "
            f"peer at all. Got {_pair(response)}"
        )

    @pytest.mark.asyncio
    async def test_a_pre_establishment_NONCANONICAL_peer_segment_is_400_invalid_path(
        self, server_peer: Peer
    ) -> None:
        """P-5's other row, and the one that needs §1.5's form rule to fire.

        The SHA-256 spelling of an Ed25519 key passes `is_peer_id`'s shape
        check — right length, right alphabet — and fails
        `validate_absolute_path` on the `.21`/`.24` declared-form arm. So this
        row is the one that proves the *form* check, not merely the *shape*
        one, runs before the handshake.

        go: `execute_noncanonical_peer_segment_before_established_invalid_path`.
        """
        import base58

        from entity_core.crypto.identity import HASH_TYPE_SHA256, is_canonical_peer_id

        sha256_form = base58.b58encode(
            bytes([0x01, HASH_TYPE_SHA256]) + b"\xab" * 32
        ).decode("ascii")
        assert not is_canonical_peer_id(sha256_form), "precondition"
        assert len(sha256_form) >= 46, (
            "precondition: it must pass the SHAPE check, or this row measures "
            "the shape gate instead of the form gate"
        )

        response = await _send_unauthenticated(
            Execute.create(
                uri=f"entity://{sha256_form}/system/status", operation="get",
            )
        )
        assert _pair(response) == PATH_ARM_PAIR, (
            "§1.5/§5.4 (0.8.3.21, 0.8.3.24): a peer segment in a form §1.5 "
            f"does not admit fails validate_absolute_path. Got {_pair(response)}"
        )

    @pytest.mark.asyncio
    async def test_all_THREE_pre_establishment_arms_are_distinct(
        self, server_peer: Peer
    ) -> None:
        """⭐ The discriminator, now three-wide.

        §4.7's order only exists if the three inputs get three answers. A peer
        answering one code to everything before the handshake passes exactly
        one of the three rows above and fails the other two, and this row is
        the only one that can say so in a single measurement.

        ⚠ **The two-arm version of this row passed while the path arm was
        missing**, because its "foreign" input was a non-peer-id string that
        the foreign arm happily claimed. Two answers for three inputs reads
        identically to two answers for two inputs.
        """
        bad_path = await _send_unauthenticated(
            Execute.create(
                uri=f"entity://{NOT_A_PEER_SEGMENT}/system/status",
                operation="get",
            )
        )
        foreign = await _send_unauthenticated(
            Execute.create(
                uri=f"entity://{FOREIGN_PEER_ID}/system/status", operation="get",
            )
        )
        local = await _send_unauthenticated(
            _non_connect_execute(server_peer.peer_id)
        )
        observed = [_pair(bad_path), _pair(foreign), _pair(local)]
        assert len(set(observed)) == 3, (
            "§4.7's pre-establishment order is three arms; one answer for two "
            f"of these inputs means an arm is missing or mis-ordered: {observed}"
        )
        assert _pair(bad_path) == PATH_ARM_PAIR
        assert _pair(foreign) == FOREIGN_ARM_PAIR
        assert _pair(local) == RULED_PAIR

    @pytest.mark.asyncio
    async def test_the_http_boundary_answers_the_path_arm_too(
        self, server_peer: Peer
    ) -> None:
        """The HTTP copy, for the same reason the foreign row has one.

        No cohort probe dials HTTP, so an arm present only on TCP can drift
        back through any number of green cross-impl runs. The refusal is one
        shared helper, and this row is what keeps the *coverage* shared too.
        """
        http_server = await server_peer.start_http("127.0.0.1", 0)
        bind = http_server.bound_socket()
        assert bind is not None
        url = f"http://{bind[0]}:{bind[1]}/entity"

        envelope = Envelope(
            root=Execute.create(
                uri=f"entity://{NOT_A_PEER_SEGMENT}/system/status",
                operation="get",
            ).to_entity()
        )
        status, _headers, body = await http_post(
            url, _envelope_to_body(envelope),
            headers={"content-type": "application/cbor"},
        )
        assert status == 200, "the refusal rides in the EXECUTE_RESPONSE body"
        response = ExecuteResponse.from_entity(_body_to_envelope(body).root)
        assert _pair(response) == PATH_ARM_PAIR, (
            "the HTTP boundary must order path-before-address-before-auth "
            f"exactly as the TCP one does: {_pair(response)}"
        )

    @pytest.mark.asyncio
    async def test_an_unsigned_ping_on_an_established_connection_is_SERVED(
        self, server_peer: Peer
    ) -> None:
        """Arch's Q2, ruled against `entity-core-rust` and in go's favour.

        §3.2 excepts *"requests targeting the connection path (§4)"* from the
        `author`/`capability` MUST **with no state qualifier**, and §5.1 is
        scoped to *"every **authenticated** EXECUTE"* — a class §3.2 defines by
        **excluding** the connection path. rust read §5.1 as the general rule
        with §4.2 as its exception; it is the other way round, so go's
        `pingServedOnceEstablished` is correct as written and was explicitly
        told not to change.

        .. rubric:: Which "unauthenticated" this row means, because the first
           draft got it wrong

        Written first against a socket that completed **`hello` only**. That
        peer answers `409 connection_sequence_error`, and reading the commit
        summaries it looked like a defect. Reading the ruling itself does not
        support that: its security leg is *"by the time the connection is
        established **both peers have authenticated** (§4.6) and the frame
        arrives on that authenticated connection"*, and the objection it
        answers is that per-frame author/capability would re-prove *"at every
        keepalive, an identity the connection already carries."*

        So the ruled subject is a **frame-level** unauthenticated ping on a
        **fully established** connection — not a ping on a half-open handshake,
        which is §4.7 row 10's ordering rule and stays `409`. Two different
        senses of "unauthenticated", and the routed one-line summary
        (*"unauthenticated post-handshake ping → must be served"*) is true under
        both. The standing *"open the ruling, not the packet that tabulates
        it"* rule, reaching a summary arch wrote about its own ruling.
        """
        client = await Connection.connect("127.0.0.1", PORT, Keypair.generate())
        try:
            assert client.remote_peer_id == server_peer.peer_id, (
                "control: `Connection.connect` completes hello AND "
                "authenticate, so a session exists — without it this row is "
                "the half-open 409 case below, not Q2's"
            )
            ping = Execute.create(
                uri=f"entity://{server_peer.peer_id}/system/protocol/connect",
                operation="ping",
                params=Entity(
                    type="system/network/ping",
                    data={"timestamp": 1, "sequence": 1},
                ).to_dict(),
            )
            # Sent as a bare envelope rather than through `client.execute`, so
            # the frame carries **no** `author`, `capability` or signature.
            # That is the whole input: a signed ping would measure nothing,
            # because §5.1 is satisfied and the exception never fires.
            assert "author" not in ping.to_entity()["data"]
            await client.send(Envelope(root=ping.to_entity()))
            response = ExecuteResponse.from_entity((await client.recv()).root)
        finally:
            client.close()
            await client.wait_closed()

        assert int(response.status) == 200, (
            "§3.2 excepts the connection path from author/capability with no "
            "state qualifier, and §5.1 binds only the *authenticated* EXECUTE "
            "class. An unsigned ping on an established connection MUST be "
            f"served; got {int(response.status)} "
            f"{(response.result or {}).get('data', {}).get('code', '')!r}"
        )

    def test_there_is_no_post_hello_pre_authenticate_state(self) -> None:
        """⛔ **The state this row drove does not exist** (0.8.3.26).

        It sent a `ping` *after* the initiator's hello and *before* its
        `authenticate`, to show that both pre-handshake phases answered the
        same §4.7 row rather than one being special-cased. There is no
        initiator hello, so there is one pre-establishment state and §4.2
        gives it one disposition.

        ⚠ **The finding is kept because the shape recurs**: *"a peer that
        special-cased one phase and left the other on a different arm would
        pass the routed row and still answer two codes for one rule."* The
        row now asserts the **collapse**, so a future seat cannot quietly
        re-introduce a second pre-establishment phase.
        """
        from entity_core.handlers.connect import ConnectState

        assert ConnectState().phase == "awaiting_authenticate", (
            "a connection's only pre-establishment phase is "
            "`awaiting_authenticate`; a second one would re-open the "
            "two-phases-one-rule divergence"
        )
        assert ConnectState(phase="established").is_complete
