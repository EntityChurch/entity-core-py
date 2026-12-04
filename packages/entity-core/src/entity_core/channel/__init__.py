"""The secure channel — core §4.0's contract, and the bindings under it.

> *"Every connection runs over a secure channel provided by a registered
> channel binding. Nothing crosses a transport outside one."*

The channel protects bytes; the **session** is what this protocol does over
those bytes — who the two peers are, what they declare, what they grant, and
how they close. The channel touches the session at **exactly one value**: the
binding value a session proof signs. Nothing above this package reads a Noise
message, a KEM ciphertext or a cipher state.

.. rubric:: Why this is a package and not three functions in the peer

The channel proposal (`PROPOSAL-POST-0.8.3.26-THE-SESSION-IS-A-CORE-CONTRACT-
AND-THE-SECURE-CHANNEL-UNDER-IT-IS-A-BINDING`, DRAFT 2) separates the two
layers in the text because the coupling was only ever **textual**: §4.0 wrote
one point-in-time exchange into core as structure, which
`SYSTEM-ARCHITECTURE` §13.5a forbids (*"Regime III complexity is kept out of
Regime I and II structure"*). go's packet asks this seat for the same
separation in code — *"keep everything above the channel ignorant of which
channel it is; then `tls13` is a second implementation of one interface, not
a rewrite"* — and that instruction is the shape of this package:

* :mod:`entity_core.channel.ecs` is the mandatory binding,
  `ENTITY-CHANNEL-ECS` 1.1 byte for byte;
* :mod:`entity_core.channel.plain` is `ENTITY-CHANNEL-PLAIN` 1.1 — **the
  claim's measurement.** It differs from `ecs` in exactly three methods and
  protects nothing, so a session that works over it is a session none of
  whose properties were resting on the channel. Any that was shows up there
  and nowhere else;
* :mod:`entity_core.channel.transport` is **layer S and belongs to the
  core**: the plaintext `type ‖ body`, `DATA`/`CLOSE`, the
  malformed-message rules and the close/drain semantics, on every binding.

⭐ **`plain` arriving cost three methods and a per-byte discriminator**, and
nothing above layer S changed — which is the proposal's claim (*"keep
everything above the channel ignorant of which channel it is"*) landing as a
measurement rather than as an intention.

.. rubric:: The contract, as the five properties a binding provides

Stated so a second binding can be checked against it rather than against
`ecs`'s bytes:

* **C-1 confidentiality and integrity** under keys from a fresh exchange,
  such that learning one channel's keys exposes no other;
* **C-2 order and no replay** within the channel;
* **C-3 a binding value** — unique to this channel, and such that a party
  completing each half separately cannot make it equal at both ends. **It is
  the only value layer A reads.**
* **C-4 a protected negotiation** — whatever the binding negotiates is bound
  into the binding value;
* **C-5 whole transport messages**, delivered whole under C-1 and C-2. **The
  authenticated end of a direction is the core's `CLOSE`, never the
  binding's own close signal** — a direction that ends without a received
  `CLOSE` was truncated, whatever the binding reports.

**A binding authenticates no identity.** Whatever authentication it carries
of its own is never an input to §4.6. That is what §1.12's *"MUST NOT rely on
TLS"* was protecting, and the narrowed form keeps it exactly: no property
rests on a channel's own identity claims.

⛔ **`tls13` is NOT built at this seat, and the blocker is the SUBSTRATE.**
go's packet named the two things to check in a TLS stack before planning the
work — the RFC 9266 exporter, and the negotiated group being readable after
the handshake — and **Python's `ssl` has neither.** `ssl.CHANNEL_BINDING_TYPES`
offers `tls-unique` alone, which is RFC 5929's TLS 1.2 binding and is not
defined for TLS 1.3 at all; no `SSLContext.set_groups`; no way to read the
group that was negotiated. The OpenSSL beneath this host is **3.5.4** and has
all three, so the gap is the binding layer, not the library — the same shape
as S-12, where OpenSSL had ML-KEM-768 and `cryptography` 46.0.3 exposed none
of it.

`ENTITY-CHANNEL-TLS13` §4 is explicit about what that means: *"a stack that
cannot produce it does not implement this binding; a different way to derive
the binding value is a different binding, never a second method under this
name."* So the honest state is **absence**. Measured in
`tests/unit/test_the_tls13_binding_substrate.py`, whose rows fail the day the
substrate gains any of it, and filed as `SA-PY-97`.
"""

from __future__ import annotations

from entity_core.channel.ecs import (
    ECS_NAME,
    LARGEST_DATA_BODY,
    EcsError,
    EcsHandshake,
)
from entity_core.channel.noise import NoiseError
from entity_core.channel.plain import (
    PLAIN_NAME,
    PlainError,
    PlainHandshake,
)

__all__ = [
    "DEFAULT_CHANNEL",
    "ECS_NAME",
    "PLAIN_NAME",
    "PlainError",
    "PlainHandshake",
    "LARGEST_DATA_BODY",
    "SECURE_BINDINGS",
    "UNBOUND_POST",
    "EcsError",
    "EcsHandshake",
    "NoiseError",
    "REGISTERED_BINDINGS",
]

#: §3.13 `system/transport.channel`, where **absent means `ecs`** (channel
#: proposal §4.3 / Q-3, ruled DRAFT 2) — so every bare `host:port` address in
#: use today keeps its meaning.
DEFAULT_CHANNEL = ECS_NAME

#: The bindings this peer can complete. A name here is a claim that layer A
#: and S run over it unchanged, which is the only thing the registry means.
#:
#: ⭐ **`plain` joins `ecs` here, and `tls13` does not** (§4.0a registers
#: three). `tls13` is blocked on the **substrate**, not on this repo: the
#: RFC 9266 exporter `ENTITY-CHANNEL-TLS13` §4 names as the binding value is
#: not reachable from Python's `ssl`, and neither is the negotiated group
#: §2 requires each end to **verify** after the handshake. Measured in
#: `tests/unit/test_the_tls13_binding_substrate.py` and filed as
#: `SA-PY-97`; §4 is explicit that *"a stack that cannot produce it does not
#: implement this binding"*, so the honest state is absence rather than a
#: binding that derives its value another way — which §4 calls *"a different
#: binding, never a second method under this name."*
#:
#: ⚠ **Being registered here is not the same as being accepted.** `plain` is
#: served only when the operator enables it (`PeerBuilder.accept_plain()`,
#: `ENTITY-CHANNEL-PLAIN` §4 rule 3) and dialed only when an address names
#: it (rule 1). This tuple says *"layer A and S run over it"*, nothing more.
REGISTERED_BINDINGS = (ECS_NAME, PLAIN_NAME)

#: ⭐ **NOT a registered binding, and the name says so.** `EXTENSION-NETWORK`
#: §6.5.2c's live `http` is a POST per request, and **a POST is not a
#: channel** (channel proposal §6; keystone D-3 found it *"has no conformant
#: definition"* at `0.8.3.26`). What a POSTed request IS has an answer, from
#: the sibling: *"a POST of one signed request is a **carried request**,
#: verified on its own, protected hop by hop by HTTPS."*
#:
#: ⛔ **So this constant exists to stop a default from making a claim.** The
#: HTTP serving path holds a `PeerConnectionState`, and that type's `channel`
#: defaults to `ecs` — which would have every authored HTTP request read as
#: *"on its author's own session over a secure binding"* and therefore exempt
#: from `expires_at`. It is exempt from nothing: no key exchange ran, there is
#: no binding value, and C-1 to C-4 are provided by nothing this protocol can
#: see. A name outside `SECURE_BINDINGS` is what makes §4.2a answer honestly
#: for it.
UNBOUND_POST = "http-post"

#: The registered bindings that provide **C-1 to C-4** as well as C-0 and C-5
#: (channel §3, DRAFT 3's split contract). Every binding provides C-0 and C-5;
#: only a *secure* one adds confidentiality, no-replay, an exclusive binding
#: value and a protected negotiation.
#:
#: ⚠ **The core reads *secure* in exactly THREE places** (channel §3, DRAFT 3),
#: and a proposal that adds a fourth has to say so and why (DC-3): the
#: sibling's §4.2a (a request on its author's own session needs no `expires_at`
#: only over a secure binding); what a received `CLOSE` proves; and §1.12's
#: rows P-2, P-3 and P-5. The transition's own reader —
#: `enforce_object_protection` — was a fourth *reader* and never a fourth
#: place; **it is gone, at the fold, as it said it would be** (0.8.3.27).
SECURE_BINDINGS = frozenset({ECS_NAME})

# ⭐ **THE ONE FLAG IS GONE, WHICH IS WHAT IT WAS FOR.**
#
# `OBJECT_PROTECTION_FOLD_LANDED` and `enforce_object_protection` held channel
# DRAFT 4's *emit first, enforce second* trigger for three rules at once — K-1
# (`channel` in the proof), K-2 (`declarations` in the proof) and the
# sibling's §3a (every response signed, naming its request):
#
# > *"On a secure binding it refuses their absence **from the fold**, and
# > hears it until then, since the channel protects them and the seats that
# > have not built them are still conformant to the landed text."*
#
# `0.8.3.27` is folded, so all three refuse absence on every binding and
# there is nothing left to ask. **Emission was never gated**, so flipping it
# changed nothing this peer sends and no counterpart ever saw two shapes from
# us — which is why one flag was the whole cost, as this comment claimed it
# would be. The three refusal sites are now unconditional:
# `session_proof.verify_session_proof` (K-1, K-2) and
# `signed_response.verify_response` (§3a).
