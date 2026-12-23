"""0.8.3.24 — both legs of `hello`: the initiator checks it (P-4), and both
legs are authored at the floor (go's item 7).

Two rules about the same entity from the two directions, and the reason they
belong in one file is the reason either is a rule at all: **a handshake
obligation only one end carries is not an obligation.**

.. rubric:: P-4 — the initiator checks the response `hello`

§4.7 (0.8.3.24): *"Both legs of `hello` are `hello` entities and §3.8 binds
each, so the responder's `hello` carries every member §3.8 declares without
`optional: true`, `timestamp` included. An initiator that receives a `hello`
response failing §3.8's declarations MUST treat the handshake as failed and
close. No coded frame is owed: it is answering no request. **A rule only one
end of a handshake checks lets two permissive peers agree on a defect.**"*

⛔ **This seat is the worked example of that last sentence.** `0.8.3.22` found
the **responder** defaulting an absent `timestamp` to `0` — *"a default on a
required field"* — and fixed that leg. The **initiator** leg had no check of
any kind: it read `peer_id` and `nonce`, the two values it needed for its own
next step, and nothing else. So after `.22` this peer refused a bad inbound
hello and accepted a bad outbound one, and no conformance probe could see the
second half, because every probe in the cohort **dials**: it is the initiator,
so our initiator is never the thing under test.

.. rubric:: go's item 7 — both legs at the floor, and we do not have the defect

go found, outside `0.8.3.24`, that *"a go peer configured for SHA-384 couldn't
complete any handshake, because it encoded its greeting in SHA-384 instead of
the base format the spec requires"* — its outbound `hello` read the **process
default** format, and its responder authored the response under the
**negotiated** format. §4.7: *"The one format rule on the connect path is that
both legs of `hello` are authored under the floor, ECFv1-SHA-256."*

go asked both siblings to grep: *"If your `hello` construction reads a global
default, you have the same defect."* It does not here — both sites pass
`hash_algorithm=ALG_ECFV1_SHA256` as a literal — and the rows below are what
make that a measurement rather than a reading, because the claim is about a
configuration this suite does not otherwise exercise.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.connect import (
    ConnectError,
    create_connect_authenticate_execute,
)
from entity_core.peer.connection import Connection
from entity_core.primitives import Uint
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.first_frame import (
    HELLO_REQUIRED_MEMBERS,
    hello_membership_defect,
)
from entity_core.protocol.framing import recv_envelope, send_envelope
from entity_core.utils.ecf import ALG_ECFV1_SHA256
from tests.dial import accept_any_peer

PORT = 19099


def _hello_data(**overrides) -> dict:
    """A conformant responder `hello` payload, before mutation."""
    data = {
        "peer_id": Keypair.generate().peer_id,
        "nonce": b"\xab" * 32,
        "protocols": ["entity-core/1.0"],
        "timestamp": Uint(1_700_000_000_000),
        "hash_formats": ["ecfv1-sha256"],
        "key_types": ["ed25519"],
    }
    for key, value in overrides.items():
        if value is _ABSENT:
            data.pop(key, None)
        else:
            data[key] = value
    return data


class _Absent:
    def __repr__(self) -> str:
        return "<absent>"


_ABSENT = _Absent()


class _RogueResponder:
    """A socket server that answers one `hello` with a payload we choose.

    Not a `Peer`: the whole point is to emit a `hello` response this
    implementation would never author, which is what a non-conformant
    counterpart does. Building it from our own responder would make the fixture
    agree with the code under test by construction.
    """

    def __init__(self, hello_data: dict, keypair: Keypair | None = None) -> None:
        self.keypair = keypair or Keypair.generate()
        # §4.7 checks the proof's `peer_id` against the hello's, and both
        # against the included identity, BEFORE §3.8 membership — so a rogue
        # whose hello named someone else would be refused for that instead,
        # and the membership row would pass having measured the wrong rule.
        self.hello_data = {**hello_data}
        if self.hello_data.get("peer_id") not in (None, _ABSENT):
            self.hello_data["peer_id"] = self.keypair.peer_id
        self.server: asyncio.Server | None = None
        self.saw_second_frame = False

    async def start(self) -> None:
        self.server = await asyncio.start_server(
            self._serve, "127.0.0.1", PORT,
        )

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()

    async def _serve(self, reader, writer) -> None:
        """Complete §4.0's exchange, then send a rogue **first frame**.

        ⚠ **The channel has to be real.** The rogue used to answer a `hello`
        EXECUTE on a bare socket; a dialer now refuses anything that is not
        a conformant flight 2 long before it looks at a hello, so a rogue
        that skipped the exchange would exercise the channel's refusal and
        this class would measure nothing while staying green.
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

            # The rogue part: a hello whose membership is under test, with an
            # otherwise **sound** proof — so the only thing wrong with the
            # frame is the declaration, and the refusal attributes.
            hello_entity = Entity(
                type="system/protocol/connect/hello",
                data=self.hello_data,
                hash_algorithm=ALG_ECFV1_SHA256,
            )
            # K-2: the proof covers THIS hello, rogue membership included, so
            # the frame's only defect is still the declaration's content and
            # the refusal attributes to it rather than to a `declarations`
            # mismatch the rogue did not mean to introduce.
            proof = build_session_proof(
                self.keypair, ROLE_RESPONDER, handshake.binding, "ecs",
                hello_entity.compute_hash(),
            )
            await send_envelope(stream, Envelope(
                root=hello_entity.to_dict(), included=proof.included(),
            ))
            await stream.drain()

            # If the initiator kept going it would send `authenticate` here.
            # A conformant initiator must NOT: the handshake is already
            # failed.
            try:
                await asyncio.wait_for(recv_envelope(stream), timeout=1.0)
                self.saw_second_frame = True
            except Exception:
                pass
        except Exception:
            pass
        finally:
            writer.close()


# --------------------------------------------------------------------------
# P-4 — the predicate
# --------------------------------------------------------------------------


class TestTheMembershipPredicate:
    """§3.8's four non-optional members, and the four that are optional."""

    def test_the_required_set_is_exactly_3_8s(self):
        """A member added or dropped here changes both legs at once, which is
        the reason the list has one home."""
        # ⚠ **`nonce` LEFT this list with the session fold**, and the row
        # is kept pinned to the exact tuple for that reason: a membership
        # list that still required a field §3.8 no longer declares would
        # refuse every conformant 0.8.3.26 responder while looking like a
        # correctness check — a false *negative* on the strictest-looking
        # predicate in the handshake.
        assert HELLO_REQUIRED_MEMBERS == ("peer_id", "protocols", "timestamp")

    def test_a_conformant_hello_has_no_defect(self):
        assert hello_membership_defect(_hello_data()) is None

    @pytest.mark.parametrize("member", ["peer_id", "protocols", "timestamp"])
    def test_each_required_member_is_required(self, member):
        defect = hello_membership_defect(_hello_data(**{member: _ABSENT}))
        assert defect is not None and member in defect

    @pytest.mark.parametrize("member", [
        "nonce", "hash_formats", "key_types", "compression", "encryption",
    ])
    def test_the_optional_members_are_absent_legal(self, member):
        """§3.8 marks all four ``optional: true``. Requiring one would refuse a
        conformant counterpart — the opposite failure, and just as wire-visible."""
        assert hello_membership_defect(_hello_data(**{member: _ABSENT})) is None

    @pytest.mark.parametrize("timestamp", [True, False, "1700000000000", -1, 1.5, None])
    def test_the_timestamp_must_be_an_unsigned_INTEGER(self, timestamp):
        """⚠ `bool` is an `int` subclass in Python and `True` is not a
        `primitive/uint` on any other peer's reading of the wire — the same
        obvious-predicate-wrong-on-one-input hazard the responder's arm names.
        """
        defect = hello_membership_defect(_hello_data(timestamp=timestamp))
        assert defect is not None, f"{timestamp!r} is not a primitive/uint"

    def test_zero_is_a_legal_timestamp_value(self):
        """⚠ The subtlety `.22` turned on. `0` is a perfectly good
        `primitive/uint`; what was wrong was *substituting* it for an absent
        field. So the check is on **membership and type**, never on the value —
        §4.6: *"its value is informational: a responder MUST NOT refuse a
        `hello` for its value, including for clock skew."*
        """
        assert hello_membership_defect(_hello_data(timestamp=Uint(0))) is None

    @pytest.mark.parametrize("protocols", [[], "entity-core/1.0", {}, None])
    def test_protocols_must_be_a_non_empty_array(self, protocols):
        """§4.5 rules absent and empty as **one** input."""
        assert hello_membership_defect(_hello_data(protocols=protocols)) is not None

    @pytest.mark.parametrize("data", [None, "hello", [], 7])
    def test_a_non_map_result_data_is_a_defect(self, data):
        assert hello_membership_defect(data) is not None


# --------------------------------------------------------------------------
# P-4 — on the wire, against a rogue responder
# --------------------------------------------------------------------------


class TestTheInitiatorRefusesOverTheWire:

    @pytest.mark.asyncio
    async def test_a_hello_response_with_no_timestamp_fails_the_handshake(self):
        """⭐ The row `0.8.3.22` could not have: it fixed the responder leg.

        Driven against a rogue counterpart rather than against ourselves,
        because our own responder authors a conformant `hello` and cannot
        produce this input.
        """
        rogue = _RogueResponder(_hello_data(timestamp=_ABSENT))
        await rogue.start()
        try:
            with pytest.raises(ConnectError) as caught:
                await Connection.connect(
                    "127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer,
                )
            # §4.7's own wording now, since the refusal moved from a P-4
            # check on a hello *response* to the ordered first-frame checks.
            assert "§4.7" in str(caught.value)
            assert "timestamp" in str(caught.value)
        finally:
            await rogue.stop()

    @pytest.mark.asyncio
    async def test_the_initiator_sends_NO_further_frame(self):
        """*"MUST treat the handshake as failed and close."*

        The observable that separates a real refusal from a logged warning: a
        peer that noticed and carried on would send `authenticate` next, and
        from the counterpart's side that is indistinguishable from not having
        checked at all.
        """
        rogue = _RogueResponder(_hello_data(timestamp=_ABSENT))
        await rogue.start()
        try:
            with pytest.raises(ConnectError):
                await Connection.connect("127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer)
            await asyncio.sleep(0.1)
            assert rogue.saw_second_frame is False, (
                "the initiator continued the handshake after a §3.8 failure"
            )
        finally:
            await rogue.stop()

    @pytest.mark.asyncio
    async def test_NO_coded_frame_is_sent_back(self):
        """§4.7: *"No coded frame is owed: it is answering no request."*

        An EXECUTE_RESPONSE here would be a response to a response. This is the
        one pre-admission-shaped refusal in the protocol that owes **silence**,
        and the reason is structural rather than a concession: §4.11's
        obligation attaches to refusing an inbound *request*, and a `hello`
        response is not one.

        Asserted through the same channel as the row above — the rogue sees no
        second frame of any kind, coded or otherwise.
        """
        rogue = _RogueResponder(_hello_data(protocols=[]))
        await rogue.start()
        try:
            with pytest.raises(ConnectError):
                await Connection.connect("127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer)
            await asyncio.sleep(0.1)
            assert rogue.saw_second_frame is False
        finally:
            await rogue.stop()

    @pytest.mark.asyncio
    async def test_a_CONFORMANT_rogue_hello_gets_past_this_check(self):
        """The control, and it is doing real work.

        A check that refused every rogue hello would pass all three rows above
        while being a blanket *"reject anything not from ourselves"*. This
        payload is §3.8-conformant, so the handshake must proceed past the P-4
        gate and fail **later**, at `authenticate` — the rogue answers nothing
        there, so the initiator times out or errors on a different cause.
        """
        rogue = _RogueResponder(_hello_data())
        await rogue.start()
        try:
            with pytest.raises(Exception) as caught:
                await asyncio.wait_for(
                    Connection.connect("127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer),
                    timeout=5,
                )
            assert "malformed" not in str(caught.value), (
                "a conformant first frame must pass the membership gate; "
                f"this failed at it instead: {caught.value}"
            )
            assert rogue.saw_second_frame is True, (
                "the initiator must have gone on to send `authenticate`"
            )
        finally:
            await rogue.stop()


# --------------------------------------------------------------------------
# go's item 7 — both legs at the floor
# --------------------------------------------------------------------------


class TestBothLegsAreFloorAuthored:
    """§4.5a item 1b `[MUST]`: *"the responder's first frame and
    `authenticate` cross before a format is negotiated, and are encoded
    under ECFv1-SHA-256 for the same reason."*

    go's item 7, answered from our own build. go's defect was a **global
    default** read at construction time; ours is a literal at both sites,
    and these rows are what turn that reading into a measurement.

    ⚠ **"Both legs of `hello`" is no longer the shape of the rule**, because
    only the responder sends a hello. The two legs that must be floor-
    authored are now the **first frame** and **`authenticate`** — which is
    what 0.8.3.26 renumbered item 1b to say, and the property is identical:
    the value every party must read first is pinned.
    """

    def test_the_initiators_authenticate_is_floor_authored(self):
        execute, _included = create_connect_authenticate_execute(
            Keypair.generate(), bytes(32),
        )
        assert execute.params["content_hash"][0] == ALG_ECFV1_SHA256, (
            "the outbound `authenticate`'s format code must be the floor "
            "whatever this peer's home format is"
        )

    def test_the_initiators_leg_IGNORES_the_process_default(self):
        """⭐ go's exact defect, reproduced as a hostile condition.

        go authored its greeting at the **process default**, so a go peer
        started `--hash-type sha384` was refused by every `0.8.3.14`
        responder, its own included — and the SHA-384 gate would have caught
        it, but nobody had run that gate since the rule landed. A row that
        moves the default and re-reads the format is the cheap standing
        version of that gate.
        """
        from entity_core.utils import ecf

        original = ecf._DEFAULT_HASH_ALGORITHM
        try:
            ecf._DEFAULT_HASH_ALGORITHM = 0x01  # a SHA-384 home
            execute, _included = create_connect_authenticate_execute(
                Keypair.generate(), bytes(32),
            )
            assert execute.params["content_hash"][0] == ALG_ECFV1_SHA256, (
                "the `authenticate` followed the process default — this is "
                "go's item 7 at this seat, and it makes the peer undialable"
            )
        finally:
            ecf._DEFAULT_HASH_ALGORITHM = original

    def test_both_authoring_sites_pass_the_floor_as_a_LITERAL(self):
        """A source assertion, because the property is about the *absence* of
        a default read and no value can witness an absence.

        `Entity`'s own `hash_algorithm` default is the process default, so
        **omitting** the argument is precisely go's bug — and omission is
        what a source check can see and a behavioural one cannot (on a
        SHA-256 home the two are identical).

        ⚠ **The two sites moved with the rule.** The responder's hello is
        built in `protocol/first_frame.py` and the initiator's
        `authenticate` in `handlers/connect.py`, so this row reads both
        files; a version that kept reading one would score a floor-authored
        half as the whole.
        """
        import pathlib
        import re

        root = (
            pathlib.Path(__file__).resolve().parents[2]
            / "packages" / "entity-core" / "src" / "entity_core"
        )
        sites = 0
        for rel, pattern in (
            ("protocol/first_frame.py", r"type=HELLO_TYPE"),
            (
                "handlers/connect.py",
                r'type="system/protocol/connect/authenticate"',
            ),
        ):
            source = (root / rel).read_text(encoding="utf-8")
            blocks = re.findall(
                r"Entity\(\s*" + pattern + r".*?\n    \)",
                source,
                re.DOTALL,
            )
            assert blocks, f"no floor-authored entity found in {rel}"
            for block in blocks:
                assert "hash_algorithm=ALG_ECFV1_SHA256" in block, (
                    f"an entity in {rel} is authored without an explicit "
                    f"floor, so it inherits the process default — go's item 7"
                )
                sites += 1
        assert sites >= 2, (
            f"expected at least the two pre-negotiation authoring sites; "
            f"found {sites}"
        )

    @pytest.mark.asyncio
    async def test_the_responders_first_frame_is_floor_authored_on_the_wire(
        self,
    ):
        """The responder leg, measured rather than read.

        go's responder *also* authored its greeting under the negotiated
        format. Here the frame is read straight off a session and its format
        byte inspected, so the claim does not depend on reading the right
        constant at the right call site.
        """
        from entity_core.peer.builder import PeerBuilder
        from tests.session_helpers import open_channel

        peer = (
            PeerBuilder().with_keypair(Keypair.generate())
            .with_default_handlers().debug_mode(True).build()
        )
        await peer.start("127.0.0.1", PORT + 1)
        try:
            session = await open_channel("127.0.0.1", PORT + 1)
            try:
                assert session.first_frame.root["content_hash"][0] == (
                    ALG_ECFV1_SHA256
                ), (
                    "the responder's first frame is not floor-authored, so an "
                    "initiator cannot read it before negotiating"
                )
            finally:
                await session.aclose()
        finally:
            await peer.stop()
