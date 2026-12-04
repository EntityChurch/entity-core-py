"""`plain` — `ENTITY-CHANNEL-PLAIN` 1.1, the session with no channel protection.

> *"It provides only what `ENTITY-CORE-PROTOCOL.md` §4.0 requires of **every**
> binding — a fresh binding value (C-0) and whole transport messages (C-5) —
> and **no confidentiality and no integrity of its own.** It is sound because
> no guarantee of the core rests on the binding: each end's identity, the
> declarations, authority and responses verify by their own signatures."*

.. rubric:: Why a binding that protects nothing is worth implementing

Because it is the **measurement** of that claim. `ecs` and `plain` differ in
exactly one place — these three methods — and everything above them is
byte-identical, so a session that works over `plain` is a session none of
whose properties were resting on the channel. Any that was shows up here as
a failure, and nowhere else.

⚠ **And it is the binding on which this seat's F159 exposure became
reachable.** Six sites took the first signature they found in `included`;
over `ecs` the channel keeps a path attacker out of `included` entirely,
over `plain` it does not. The session proof's own verification was one of
them, so `plain` would have shipped with a one-packet handshake denial. That
is the argument for building the unprotected binding *before* trusting the
object-level protections, rather than after.

.. rubric:: What this module is NOT

It is **not** a fallback and **not** a default, and §4's four rules are
enforced outside this module because that is where the decisions are:

* **named, never negotiated** — a dialer reads `system/transport.channel`;
* **never a fallback** — no dial path retries with `plain`;
* **accepted only by configuration** — `PeerBuilder.accept_plain()`, off by
  default, and a responder that has not enabled it closes with no byte;
* **recorded** — both proofs carry `channel: "plain"` and
  `system/connection.parameters.channel` records it.

:func:`entity_core.channel.SECURE_BINDINGS` deliberately does **not** list
`plain`, which is what makes §4.2a require `expires_at` on every authored
request over it and §1.12's P-2/P-5 answer honestly for it.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass

from entity_core.protocol.session_transport import SessionTransportError

__all__ = [
    "LARGEST_DATA_BODY",
    "PLAIN_BINDING_LABEL",
    "PLAIN_MAGIC",
    "PLAIN_NAME",
    "PLAIN_VERSION",
    "PlainError",
    "PlainHandshake",
    "plain_binding_value",
    "protect",
    "unprotect",
]

#: The binding's registered name (`ENTITY-CORE-PROTOCOL` §4.0a).
PLAIN_NAME = "plain"

#: `"ECP" 0x01` — §2's opening. ⭐ **The three bytes are the binding
#: discriminator**: *"`0x16` is TLS, and `"ECS"` and `"ECP"` differ at the
#: third"*, so a listener serving several bindings tells them apart inside
#: the first three bytes and **closes at the first byte that fits no binding
#: it serves**, without waiting for a whole opening.
PLAIN_MAGIC = b"ECP"
PLAIN_VERSION = 0x01

#: §2's domain label for the binding value. The `/1` is the binding's own
#: version and is never negotiated.
PLAIN_BINDING_LABEL = b"entity-core-plain/1"

#: 32 random bytes from each end (§2).
RANDOM_LEN = 32

#: `"ECP" 0x01 ‖ r_i` — 36 bytes.
INITIATOR_OPENING_LEN = len(PLAIN_MAGIC) + 1 + RANDOM_LEN

#: `0x00 ‖ r_r` — 33 bytes. §1's *"one round trip and 69 bytes"* is the sum.
RESPONDER_OPENING_LEN = 1 + RANDOM_LEN

#: The responder's opening begins `0x00`, as `ecs`'s `M2` flight does.
RESPONDER_PREFIX = 0x00

#: A `len16` is two bytes big-endian.
LEN16_MAX = 0xFFFF

#: ⭐ **This binding's largest `DATA` body: 65,534** — `len16`'s maximum less
#: the one type byte, and *"fixed: a receiver cannot lower it"* (§1).
#:
#: ⚠ **It differs from `ecs`'s 65,518**, which is the same bound less a
#: 16-byte AEAD tag. That the two numbers differ is the reason the channel
#: proposal puts this in the **binding's** declaration list rather than in
#: the core: layer S reads it to split the frame stream, and a core constant
#: would be wrong for one binding or the other.
LARGEST_DATA_BODY = LEN16_MAX - 1


class PlainError(SessionTransportError):
    """A defect in this binding's own bytes.

    §2: *"a malformed message ends the session with no byte sent"*
    (`ENTITY-CORE-PROTOCOL` §4.0) — so every raise here is a close, never a
    coded frame. The channel is beneath the layer that can answer.

    ⛔ **It said so here and nowhere the serve loop could read.** As a bare
    ``Exception``, an empty body (``len16 = 0``) fell to the loop's generic
    arm, which answers a coded ``400 invalid_request`` and then sends
    ``CLOSE`` (conformance ``ROUTING-2026-11-28-f-entity-core-py-five-session-rules-the-peer-breaks-at-0-8-3-40``,
    ``CORE-PLAIN-DELIMIT-1``). Being a :class:`SessionTransportError` puts it
    in the no-byte arm at both ends.
    """


def plain_binding_value(r_i: bytes, r_r: bytes) -> bytes:
    """§2: `SHA-256("entity-core-plain/1" ‖ r_i ‖ r_r)`.

    ⚠ **The label is inside the hash, and that is C-0's whole content
    here.** Each end's random value makes the other's proof fresh, so no
    recorded proof is valid on a later connection.

    ⛔ **It is C-0 and NOT C-3** (§3), and the distinction is the honest
    part of this binding: *"it is not exclusive: a party on the path who
    relays both halves unchanged leaves both proofs valid. **That party
    gains a seat on the connection and no identity** — either end is still
    the peer it proved to be."* A reader who assumed C-3 from the presence
    of a binding value would conclude more than this binding gives.
    """
    if len(r_i) != RANDOM_LEN or len(r_r) != RANDOM_LEN:
        raise PlainError(
            f"a `plain` opening carries {RANDOM_LEN} random bytes from each "
            f"end; got {len(r_i)} and {len(r_r)} (§2)"
        )
    return hashlib.sha256(PLAIN_BINDING_LABEL + bytes(r_i) + bytes(r_r)).digest()


def protect(plaintext: bytes) -> bytes:
    """One transport message out: `len16 ‖ message` (§2).

    **No protection**, which is the binding. The signature matches `ecs`'s
    module-level :func:`entity_core.channel.ecs.protect` so layer S can ask
    a binding to delimit a message without knowing which one it is.
    """
    if not plaintext:
        raise PlainError("a transport message carries at least a type byte")
    if len(plaintext) > LEN16_MAX:
        raise PlainError(
            f"transport message is {len(plaintext)} bytes, over the "
            f"{LEN16_MAX}-byte `len16` bound (§2)"
        )
    return len(plaintext).to_bytes(2, "big") + bytes(plaintext)


def unprotect(message: bytes) -> bytes:
    """The plaintext of one received message body — itself (§2).

    The `len16` has already been read by the caller, as it is for `ecs`.
    §2's bound is `1 ≤ len`, so an empty body is a malformed message and
    ends the session.
    """
    if not message:
        raise PlainError(
            "a transport message body is at least one byte — its type (§2)"
        )
    return bytes(message)


@dataclass
class PlainHandshake:
    """One side of §2's one-round-trip opening.

    The same shape as :class:`entity_core.channel.ecs.EcsHandshake` — and
    the same three-member :class:`~entity_core.protocol.session_transport.ChannelBinding`
    surface — so nothing above layer S distinguishes the two.

    ``random`` exists for §2's known-answer vector and for nothing else; a
    live handshake leaves it ``None`` and draws fresh bytes.
    """

    initiator: bool
    #: Test vectors only (§2's known-answer row).
    random: bytes | None = None

    def __post_init__(self) -> None:
        self._own = (
            bytes(self.random) if self.random is not None
            else os.urandom(RANDOM_LEN)
        )
        if len(self._own) != RANDOM_LEN:
            raise PlainError(
                f"a `plain` end draws {RANDOM_LEN} random bytes, not "
                f"{len(self._own)}"
            )
        self._peer: bytes | None = None
        self._binding: bytes | None = None

    # -- the binding value ------------------------------------------------

    @property
    def binding(self) -> bytes:
        """The channel's binding value (§3), once both openings have crossed."""
        if self._binding is None:
            raise PlainError("the channel is not established")
        return self._binding

    @property
    def established(self) -> bool:
        """§2: *"established when the responder's opening is sent and received."*"""
        return self._binding is not None

    # -- the opening ------------------------------------------------------

    def write_opening(self) -> bytes:
        """This end's opening — 36 bytes at the initiator, 33 at the responder."""
        if self.initiator:
            return PLAIN_MAGIC + bytes([PLAIN_VERSION]) + self._own
        if self._peer is None:
            raise PlainError(
                "a responder writes its opening only after reading the "
                "initiator's (§2)"
            )
        opening = bytes([RESPONDER_PREFIX]) + self._own
        self._settle(r_i=self._peer, r_r=self._own)
        return opening

    def read_opening(self, opening: bytes) -> None:
        """The other end's opening.

        ⚠ **Each byte is checked as it arrives at the listener**, not here:
        §2 requires a responder to close *"at the first byte that fits no
        binding it serves, without waiting for a whole opening"*, and this
        method is handed a complete one. The per-byte discrimination is the
        listener's and lives with the accept path. What this does is refuse
        a complete opening that is not this binding's.
        """
        data = bytes(opening)
        if self.initiator:
            if len(data) != RESPONDER_OPENING_LEN:
                raise PlainError(
                    f"a responder's `plain` opening is "
                    f"{RESPONDER_OPENING_LEN} bytes, got {len(data)} (§2)"
                )
            if data[0] != RESPONDER_PREFIX:
                raise PlainError(
                    f"a responder's `plain` opening begins "
                    f"{RESPONDER_PREFIX:#04x}, got {data[0]:#04x} (§2)"
                )
            self._peer = data[1:]
            self._settle(r_i=self._own, r_r=self._peer)
            return

        if len(data) != INITIATOR_OPENING_LEN:
            raise PlainError(
                f"an initiator's `plain` opening is {INITIATOR_OPENING_LEN} "
                f"bytes, got {len(data)} (§2)"
            )
        if data[: len(PLAIN_MAGIC)] != PLAIN_MAGIC:
            raise PlainError(
                f"a `plain` opening names {PLAIN_MAGIC!r}; got "
                f"{data[: len(PLAIN_MAGIC)]!r} — a stream that is not this "
                f"binding (§2)"
            )
        if data[len(PLAIN_MAGIC)] != PLAIN_VERSION:
            # §4.0a: the version byte **is never negotiated**.
            raise PlainError(
                f"`plain` version {data[len(PLAIN_MAGIC)]:#04x} is not "
                f"{PLAIN_VERSION:#04x}, and the version byte is never "
                f"negotiated (§2, §4.0a)"
            )
        self._peer = data[len(PLAIN_MAGIC) + 1:]

    def _settle(self, *, r_i: bytes, r_r: bytes) -> None:
        self._binding = plain_binding_value(r_i, r_r)

    # -- transport ---------------------------------------------------------

    def protect(self, plaintext: bytes) -> bytes:
        """One transport message out. Established-only, as `ecs` is."""
        if self._binding is None:
            raise PlainError("the channel is not established")
        return protect(plaintext)

    def unprotect(self, message: bytes) -> bytes:
        """One transport message in."""
        if self._binding is None:
            raise PlainError("the channel is not established")
        return unprotect(message)

    @property
    def largest_data_body(self) -> int:
        """**65,534** — this binding's declaration (§1)."""
        return LARGEST_DATA_BODY
