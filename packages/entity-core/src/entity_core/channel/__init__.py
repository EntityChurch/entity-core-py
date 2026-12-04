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

* :mod:`entity_core.channel.ecs` is the mandatory binding, byte-identical to
  landed §4.0;
* :mod:`entity_core.channel.transport` is **layer S and belongs to the
  core**: the plaintext `type ‖ body`, `DATA`/`CLOSE`, the
  malformed-message rules and the close/drain semantics, on every binding;
* a second binding (`tls13`) would be a module beside `ecs` with the same
  five properties and nothing else to change.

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

⚠ **`tls13` is NOT built at this seat**, and the floor is `ecs`, so nothing
here is conditional on a second binding existing. Two things to check in a
TLS stack *before* planning that work, both from go's packet: it must expose
the RFC 9266 exporter (several common stacks do not), and the negotiated
group must be readable after the handshake, because each end ends the
connection unless it is `X25519MLKEM768`.
"""

from __future__ import annotations

from entity_core.channel.ecs import (
    ECS_NAME,
    LARGEST_DATA_BODY,
    EcsError,
    EcsHandshake,
)
from entity_core.channel.noise import NoiseError

__all__ = [
    "DEFAULT_CHANNEL",
    "ECS_NAME",
    "LARGEST_DATA_BODY",
    "OBJECT_PROTECTION_FOLD_LANDED",
    "SECURE_BINDINGS",
    "UNBOUND_POST",
    "EcsError",
    "EcsHandshake",
    "NoiseError",
    "REGISTERED_BINDINGS",
    "enforce_object_protection",
]

#: §3.13 `system/transport.channel`, where **absent means `ecs`** (channel
#: proposal §4.3 / Q-3, ruled DRAFT 2) — so every bare `host:port` address in
#: use today keeps its meaning.
DEFAULT_CHANNEL = ECS_NAME

#: The bindings this peer can complete. A name here is a claim that layer A
#: and S run over it unchanged, which is the only thing the registry means.
REGISTERED_BINDINGS = (ECS_NAME,)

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
#: see. A name outside `SECURE_BINDINGS` is what makes
#: :func:`enforce_object_protection` and §4.2a answer honestly for it.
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
#: rows P-2, P-3 and P-5. :func:`enforce_object_protection` below is the
#: fourth *reader* and is **not** a fourth place — it is the transition's, and
#: it is gone at the fold.
SECURE_BINDINGS = frozenset({ECS_NAME})

#: ⛔ **ONE FLAG FOR *emit first, enforce second*, and flipping it is the whole
#: of the fold's cost at this seat.**
#:
#: The trigger was unnamed until channel DRAFT 4 / carried-request DRAFT 3
#: (go A-79, A-82; F113). It is now one rule for **three** changes — K-1
#: (`channel` in the proof), K-2 (`declarations` in the proof) and the
#: sibling's §3a (every response signed, naming its request):
#:
#: > *"A peer signs every response, and sets `request`, and sends `channel`
#: > and `declarations`, **as soon as it builds them**. On a binding that is
#: > not secure it refuses their absence **from its first build**, since no
#: > peer runs such a binding without them. On a secure binding it refuses
#: > their absence **from the fold**, and hears it until then, since the
#: > channel protects them and the seats that have not built them are still
#: > conformant to the landed text."*
#:
#: ⚠ **Emission is never gated.** One shape is emitted — the final one — so no
#: counterpart ever sees two shapes from us. What this gates is one
#: *verification* clause per rule, and that distinction is why this is not the
#: dual-format path `AGENTS.md` forbids.
#:
#: ⚠ **A WRONG field is refused from the start, on every binding, and the
#: asymmetry is the point.** A proof naming another binding, or
#: `declarations` naming another hash, or a response carrying a signature
#: that does not verify, is a peer making a false statement — and no
#: conformant peer sends one. An *absent* field is a peer built to the landed
#: text. Only absence is held.
OBJECT_PROTECTION_FOLD_LANDED = False


def enforce_object_protection(channel: str) -> bool:
    """Is the ABSENCE of K-1, K-2 or §3a a refusal on this binding, today?

    The channel DRAFT 4 trigger, in one predicate so the three rules cannot
    drift apart about when they bind. ``True`` means refuse an absent
    `channel`, an absent `declarations`, or an unsigned response.

    ⚠ **An unregistered binding name counts as not secure**, which is the
    fail-closed direction: a binding this peer does not know cannot be
    asserted to provide C-1 to C-4, and the object protections are then the
    only thing standing.
    """
    return channel not in SECURE_BINDINGS or OBJECT_PROTECTION_FOLD_LANDED
