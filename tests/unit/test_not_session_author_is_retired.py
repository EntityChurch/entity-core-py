"""`401 not_session_author` is retired, and a POST is not a channel.

Two consequences of the carried-request proposal that are **absences**, and an
absence needs a gate or it comes back.

.. rubric:: The code, and what went with it

> *"**Overturns:** `0.8.3.26` §4.2a's *'a session carries only frames its
> authenticated peer authored'* and `401 not_session_author`. … With it, the
> extension text that existed only to repair its consequences: INBOX 5.10
> §3.2a as the **only** executor of a carried request, and RELAY 1.6 §3.1.1's
> terminal hop."*

⚠ **Nothing in this repo's suite ever drove the code**, which is why it is
gated by source rather than by behaviour: there was no row to delete and
therefore no row that would have gone red if the arm had been left in. A
grep is the honest instrument for *"this string no longer exists"*.

.. rubric:: The POST, and the default that would have made a claim

The HTTP serving path holds a `PeerConnectionState`, whose `channel` defaults
to `ecs`. Left at the default, every authored HTTP request would read as *"on
its author's own session over a secure binding"* and be **exempt from
`expires_at`** — when no key exchange ran, there is no binding value, and C-1
to C-4 are provided by nothing this protocol can see.

> *"A POST per request is not a channel"* (channel §6, keystone D-3) and *"a
> POST of one signed request is a **carried request**, verified on its own,
> protected hop by hop by HTTPS"* (the sibling's §8).
"""

from __future__ import annotations

import pathlib

CORE = (
    pathlib.Path(__file__).resolve().parents[2]
    / "packages/entity-core/src/entity_core"
)


def test_the_code_string_is_gone_from_every_emission_site() -> None:
    """A retired code is retired in the source or it is not retired.

    ⚠ **Prose mentions are allowed and counted separately**: the comment
    recording *why* the arm went is worth keeping, and a gate that could not
    tell a `code=` from a sentence would force the history out of the file to
    stay green. The discriminator is the keyword — the same one the
    presentation-tier gate uses on `uri=` for the same reason.
    """
    offenders: list[str] = []
    for path in sorted(CORE.rglob("*.py")):
        for number, line in enumerate(path.read_text().split("\n"), start=1):
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith("*"):
                continue
            if 'code="not_session_author"' in line or (
                "'not_session_author'" in line and "code=" in line
            ):
                offenders.append(f"{path.name}:{number}")
    assert offenders == [], (
        "`401 not_session_author` is emitted again. The carried-request "
        "proposal retires it: a session carries frames 'whoever sent it', "
        "and what bounds the replay is the author's own `expires_at`.\n  "
        + "\n  ".join(offenders)
    )


def test_a_posted_request_is_not_on_a_secure_binding() -> None:
    """The HTTP session's binding name is outside `SECURE_BINDINGS`.

    ⚠ **This row used to drive `enforce_object_protection(UNBOUND_POST)`**,
    the predicate §4.2a and §3a both asked. The fold removed it — §3a now
    refuses an unsigned response on every binding, so there is no predicate
    left to answer *"may a POSTed response go unsigned?"* with. What still
    matters, and what remains asserted, is the membership itself: §4.2a
    reads `SECURE_BINDINGS` directly, and a POST that claimed membership
    would be exempt from `expires_at` on the strength of a key exchange
    that never ran.
    """
    from entity_core.channel import SECURE_BINDINGS, UNBOUND_POST

    assert UNBOUND_POST not in SECURE_BINDINGS, (
        "a POSTed request claimed a secure binding: no key exchange ran, "
        "there is no binding value, and C-1 to C-4 are provided by nothing "
        "this protocol can see"
    )


def test_the_http_session_carries_that_name() -> None:
    """And the serving path actually sets it, rather than taking the default.

    ⛔ **The default is `ecs`**, so this row is the whole of the change: a
    `PeerConnectionState()` built with no argument on the HTTP path claims a
    key exchange that never happened.

    ⚠ **The field moved, and the move is the `plain` fix.** It was
    `PeerConnectionState.channel`, a second home for the binding beside
    `connect.channel`, which the `_establish_*` handshakes write. §4.2a read
    the former, so it saw `http-post` here correctly and `ecs` for every TCP
    connection — including `plain`. One home now; this row asserts the
    binding is recorded, not which field records it.
    """
    from entity_core.channel import DEFAULT_CHANNEL, UNBOUND_POST
    from entity_core.peer.http_server import _HttpSession
    from entity_core.peer.peer import PeerConnectionState

    assert PeerConnectionState().connect.channel == DEFAULT_CHANNEL
    assert _HttpSession().conn_state.connect.channel == UNBOUND_POST
