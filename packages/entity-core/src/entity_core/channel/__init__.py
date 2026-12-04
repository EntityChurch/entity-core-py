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
REGISTERED_BINDINGS = (ECS_NAME,)
