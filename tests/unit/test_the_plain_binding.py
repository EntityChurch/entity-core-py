"""`ENTITY-CHANNEL-PLAIN` 1.1 — the bytes, the binding value, and the rules.

§7: *"A peer that implements this binding implements §2 to §4."* These rows
drive §2's bytes and §3's binding value in-process; the wire half (a
responder that has not enabled `plain` closing with no byte, a foreign
opening closed at the first byte) is in
`tests/integration/test_the_plain_binding_on_the_wire.py`.

.. rubric:: The known-answer vector is the row that cannot pass by accident

§2 publishes one: SHA-256(`"entity-core-plain/1"` ‖ `00`×32 ‖ `01`×32) =
`917fd699…`. It pins the label's bytes, the concatenation order and the
absence of any separator all at once — three things a reimplementation gets
wrong independently, and none of which a round trip against ourselves can
detect, because both ends would be wrong together.

.. rubric:: ⚠ What this binding does NOT provide, asserted rather than noted

`plain` is C-0 and C-5 only, and the rows at the end hold the two negative
claims that matter: it is **not** in `SECURE_BINDINGS` (so §4.2a requires
`expires_at` and §1.12's P-2/P-5 answer honestly), and the binding value is
**C-0 and not C-3** — *"a party on the path who relays both halves unchanged
leaves both proofs valid."* A reader who assumed C-3 from the mere presence
of a binding value would conclude more than this binding gives, so the
non-exclusivity is driven as a row.
"""

from __future__ import annotations

import pytest

from entity_core.channel import SECURE_BINDINGS
from entity_core.channel.plain import (
    INITIATOR_OPENING_LEN,
    LARGEST_DATA_BODY,
    PLAIN_BINDING_LABEL,
    PLAIN_MAGIC,
    PLAIN_NAME,
    PLAIN_VERSION,
    RESPONDER_OPENING_LEN,
    PlainError,
    PlainHandshake,
    plain_binding_value,
    protect,
    unprotect,
)

#: §2's known-answer vector, verbatim from the specification.
KAV_R_I = b"\x00" * 32
KAV_R_R = b"\x01" * 32
KAV_BINDING = bytes.fromhex(
    "917fd699dcdbc1a6859d60c57d76af31237ff191ecf8a9603929992367b323b5",
)


def _crossed() -> tuple[PlainHandshake, PlainHandshake]:
    """One completed opening, both ends established."""
    initiator = PlainHandshake(initiator=True)
    responder = PlainHandshake(initiator=False)
    responder.read_opening(initiator.write_opening())
    initiator.read_opening(responder.write_opening())
    return initiator, responder


# ---------------------------------------------------------------------------
# §2 — the bytes
# ---------------------------------------------------------------------------


def test_the_known_answer_vector() -> None:
    """⭐ §2's published value, and the one row a round trip cannot replace."""
    assert plain_binding_value(KAV_R_I, KAV_R_R) == KAV_BINDING, (
        "the `plain` binding value does not match §2's known-answer "
        "vector; check the label bytes, the concatenation order, and that "
        "no separator was introduced"
    )


def test_the_label_is_the_specs_bytes() -> None:
    """Pinned separately, so a label typo names itself in the failure."""
    assert PLAIN_BINDING_LABEL == b"entity-core-plain/1"


def test_the_openings_are_the_declared_lengths() -> None:
    """§1: *"one round trip and 69 bytes."*"""
    initiator = PlainHandshake(initiator=True)
    opening = initiator.write_opening()
    assert len(opening) == INITIATOR_OPENING_LEN == 36
    assert opening[:3] == PLAIN_MAGIC == b"ECP"
    assert opening[3] == PLAIN_VERSION == 0x01

    responder = PlainHandshake(initiator=False)
    responder.read_opening(opening)
    reply = responder.write_opening()
    assert len(reply) == RESPONDER_OPENING_LEN == 33
    assert reply[0] == 0x00
    assert INITIATOR_OPENING_LEN + RESPONDER_OPENING_LEN == 69


def test_both_ends_settle_on_the_same_binding_value() -> None:
    initiator, responder = _crossed()
    assert initiator.established and responder.established
    assert initiator.binding == responder.binding
    assert len(initiator.binding) == 32


def test_the_binding_value_is_the_vector_when_both_draws_are_fixed() -> None:
    """The vector again, through the handshake rather than the function.

    ⚠ **Both routes, deliberately.** A binding value computed correctly by
    a helper and assembled in the wrong order by the handshake is a real
    defect, and only this row sees it: `r_i` and `r_r` are not symmetric in
    the hash.
    """
    initiator = PlainHandshake(initiator=True, random=KAV_R_I)
    responder = PlainHandshake(initiator=False, random=KAV_R_R)
    responder.read_opening(initiator.write_opening())
    initiator.read_opening(responder.write_opening())
    assert initiator.binding == KAV_BINDING
    assert responder.binding == KAV_BINDING


def test_the_argument_order_is_not_symmetric() -> None:
    """Which is why the row above is worth having."""
    assert plain_binding_value(KAV_R_R, KAV_R_I) != KAV_BINDING


# ---------------------------------------------------------------------------
# §2 — a stream that is not this binding
# ---------------------------------------------------------------------------


def test_a_foreign_magic_is_refused() -> None:
    """*"An `ecs` responder refuses `"ECP"` as a stream that is not its
    protocol"* — and the inverse holds here."""
    responder = PlainHandshake(initiator=False)
    with pytest.raises(PlainError, match="ECP"):
        responder.read_opening(b"ECS" + bytes([0x01]) + b"\x00" * 32)


def test_a_tls_client_hello_is_refused() -> None:
    """`0x16` is TLS, and it differs from `"ECP"` at the first byte."""
    responder = PlainHandshake(initiator=False)
    with pytest.raises(PlainError):
        responder.read_opening(bytes([0x16, 0x03, 0x01]) + b"\x00" * 33)


def test_an_unnegotiated_version_byte_is_refused() -> None:
    """§4.0a: the version byte **is never negotiated**."""
    responder = PlainHandshake(initiator=False)
    with pytest.raises(PlainError, match="never"):
        responder.read_opening(PLAIN_MAGIC + bytes([0x02]) + b"\x00" * 32)


@pytest.mark.parametrize("length", [0, 1, 35, 37, 69])
def test_an_opening_of_the_wrong_length_is_refused(length: int) -> None:
    responder = PlainHandshake(initiator=False)
    with pytest.raises(PlainError):
        responder.read_opening(b"ECP\x01" + b"\x00" * max(0, length - 4))


def test_a_responder_will_not_write_before_it_reads() -> None:
    """§2 is responder-second: its random value answers the initiator's."""
    responder = PlainHandshake(initiator=False)
    with pytest.raises(PlainError, match="only after"):
        responder.write_opening()


def test_nothing_is_protected_before_establishment() -> None:
    initiator = PlainHandshake(initiator=True)
    with pytest.raises(PlainError, match="not established"):
        initiator.protect(b"\x00payload")
    with pytest.raises(PlainError, match="not established"):
        initiator.unprotect(b"\x00payload")
    with pytest.raises(PlainError, match="not established"):
        _ = initiator.binding


# ---------------------------------------------------------------------------
# §2 — transport messages
# ---------------------------------------------------------------------------


def test_a_transport_message_is_len16_then_the_message() -> None:
    initiator, _responder = _crossed()
    out = initiator.protect(b"\x00hello")
    assert out == (6).to_bytes(2, "big") + b"\x00hello"


def test_the_round_trip_is_the_identity() -> None:
    initiator, responder = _crossed()
    message = b"\x00" + bytes(range(256)) * 4
    wire = initiator.protect(message)
    assert responder.unprotect(wire[2:]) == message


def test_an_empty_message_is_malformed() -> None:
    """§2: `1 ≤ len`. An empty body has no type byte."""
    initiator, _responder = _crossed()
    with pytest.raises(PlainError, match="type byte"):
        initiator.protect(b"")
    with pytest.raises(PlainError, match="type"):
        unprotect(b"")


def test_a_message_over_the_len16_bound_is_refused() -> None:
    with pytest.raises(PlainError, match="len16"):
        protect(b"\x00" * 65_536)


def test_the_largest_data_body_is_65534_and_differs_from_ecs() -> None:
    """§1: *"65,534 bytes. Fixed: a receiver cannot lower it."*

    ⚠ **And it differs from `ecs`'s 65,518** — the same `len16` bound less
    a 16-byte AEAD tag. That the two numbers differ is exactly why the
    channel proposal puts this in the binding's declaration list instead of
    in the core, and a core constant here would be wrong for one binding.
    """
    from entity_core.channel.ecs import LARGEST_DATA_BODY as ECS_BODY

    initiator, _responder = _crossed()
    assert initiator.largest_data_body == LARGEST_DATA_BODY == 65_534
    assert ECS_BODY == 65_518
    assert LARGEST_DATA_BODY != ECS_BODY


# ---------------------------------------------------------------------------
# §3, §4 — what it is and is not
# ---------------------------------------------------------------------------


def test_plain_is_not_a_secure_binding() -> None:
    """The load-bearing negative.

    `SECURE_BINDINGS` is what §4.2a reads (*"a request on its author's own
    session needs no `expires_at` only over a secure binding"*) and what
    §1.12's P-2/P-5 rows read. Listing `plain` there would exempt every
    authored request over it from its own replay bound.
    """
    assert PLAIN_NAME not in SECURE_BINDINGS
    assert "ecs" in SECURE_BINDINGS


def test_the_binding_value_is_c0_and_not_c3() -> None:
    """⛔ §3's honest clause, driven.

    > *"It is not exclusive: a party on the path who relays both halves
    > unchanged leaves both proofs valid. **That party gains a seat on the
    > connection and no identity.**"*

    Modelled exactly as §3 describes: a relay sits between two ends and
    passes both openings through untouched. Both sides establish, and both
    hold the **same** binding value — which is what makes each proof valid
    at the other end and is why this value discharges C-0 and not C-3.

    ⚠ **The row asserts the weakness on purpose.** A later session that
    "fixed" this by deriving something exclusive would be writing a
    different binding under this name, which §4.0a forbids in terms.
    """
    initiator = PlainHandshake(initiator=True)
    responder = PlainHandshake(initiator=False)

    # The relay copies bytes and alters nothing.
    initiator_opening = initiator.write_opening()
    responder.read_opening(bytes(initiator_opening))
    responder_opening = responder.write_opening()
    initiator.read_opening(bytes(responder_opening))

    assert initiator.binding == responder.binding, (
        "a pass-through relay left the two ends with different binding "
        "values, so this binding is claiming C-3 — §3 says it provides "
        "C-0 only, and a different derivation is a different binding (§4.0a)"
    )


def test_two_connections_never_share_a_binding_value() -> None:
    """C-0 itself: *"no recorded proof is ever valid on a later connection."*"""
    first, _ = _crossed()
    second, _ = _crossed()
    assert first.binding != second.binding


def test_each_end_draws_its_own_randomness() -> None:
    """Both halves contribute, so one end cannot fix the value alone."""
    fixed_initiator = PlainHandshake(initiator=True, random=KAV_R_I)
    seen = set()
    for _ in range(8):
        responder = PlainHandshake(initiator=False)
        responder.read_opening(
            PLAIN_MAGIC + bytes([PLAIN_VERSION]) + KAV_R_I,
        )
        responder.write_opening()
        seen.add(responder.binding)
    assert len(seen) == 8, (
        "a responder facing a fixed initiator draw produced a repeated "
        "binding value, so its own randomness is not entering the hash"
    )
    assert fixed_initiator.write_opening()[4:] == KAV_R_I


def test_the_binding_is_recorded_in_exactly_one_field() -> None:
    """⛔ **The `plain` red was a DUPLICATED field, and it failed open.**

    `PeerConnectionState` carried a second `channel: str = "ecs"` that
    nothing ever wrote. The handshake set `conn_state.connect.channel`;
    §4.2a's `_request_is_unprotected` read `conn_state.channel`. So every
    connection looked like `ecs` to the one predicate that decides whether
    the channel protects a request against replay, and an own-session
    request over `plain` with no `expires_at` answered `200` where §4.2a
    requires `400 invalid_request` (go's
    `session_own_request_without_expires_at`).

    ⚠ **Nothing could fail while one binding was registered**: the dead
    field and the live one agreed on every connection. The comment that
    defended the duplicate argued it was safe *because* only `ecs` existed —
    the condition that stopped holding the day `plain` landed.

    This row is the enforcement point: the binding has **one** home, and a
    second field with the same name on the connection state is refused here
    rather than at a counterpart's gate.
    """
    import dataclasses

    from entity_core.peer.peer import PeerConnectionState

    own = {f.name for f in dataclasses.fields(PeerConnectionState)}
    assert "channel" not in own, (
        "`PeerConnectionState` has its own `channel` field again. The "
        "binding lives on `conn_state.connect.channel`, which the "
        "`_establish_*` methods write; a duplicate here defaults to `ecs` "
        "and makes every §4.2a and §1.12 reader answer `secure` for a "
        "`plain` connection"
    )


def test_an_own_session_request_over_plain_is_unprotected() -> None:
    """§4.2a over the predicate itself, both bindings, one assertion each.

    > *"A request whose `author` is the session's peer, **on a session whose
    > binding is secure**, is protected by the channel … **any authored
    > request on a session whose binding is not secure** is unprotected."*

    The admitted/refused pair (F165) in predicate form: the SAME author on
    the SAME session is protected over `ecs` and unprotected over `plain`,
    so the row cannot pass by the predicate answering one way always.
    """
    from entity_core.channel import ECS_NAME
    from entity_core.channel.plain import PLAIN_NAME
    from entity_core.peer.peer import Peer, PeerConnectionState

    author_hash = bytes(range(32))

    def _state(channel: str) -> PeerConnectionState:
        state = PeerConnectionState()
        state.connect.channel = channel
        # A minimal established session whose peer IS the author.
        state.session = type(
            "_S", (), {"remote_identity_hash": author_hash},
        )()
        return state

    data = {"author": author_hash}
    unprotected = Peer._request_is_unprotected

    assert unprotected(None, data, _state(ECS_NAME)) is False, (
        "an own-session request over `ecs` is channel-protected and needs "
        "no `expires_at` (§4.2a)"
    )
    assert unprotected(None, data, _state(PLAIN_NAME)) is True, (
        "an own-session request over `plain` is UNPROTECTED — `plain` is "
        "not in SECURE_BINDINGS, so the request must carry its own deadline"
    )
