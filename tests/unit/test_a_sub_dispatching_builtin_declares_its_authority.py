"""A built-in that sub-dispatches declares the authority for it (S-15 × §1.4).

.. rubric:: The defect this exists to make visible

`system/relay` declared an **empty** own grant for as long as S-15 has
existed, on a reason that was true of one of its two hops — *"the terminal
hop re-enters the destination's own inbound EXECUTE entrypoint; it authors
nothing."* The **intermediate** hop (RELAY §3.1.1) authors a new
forward-request EXECUTE naming the next relay and sends it with
`ctx.execute`, so §1.4 PD-2 reads that grant as the authority for it. An
empty grant supplies Dimensions 1-3 with nothing, so **every intermediate
hop was refused `403` before the dial** — and the handler could not tell
that refusal from an unreachable next hop, so it answered `200
queued-fallback`.

Five of PASS 7's six reds were that one line. Nothing local could see it:
every in-tree row for the hop stubs `ctx.execute`.

.. rubric:: Why it is checkable, and what makes it sound

`ctx.execute(...)` spends **`ctx.handler_grant`** — the handler's own
declared grant — as the authority (`Peer._make_execute_dispatcher` passes
it, and §6.8 makes it the decision). So a handler with a **bare**
`ctx.execute(` site and an empty declaration is a contradiction on its
face, whatever the dispatch targets, and it is one a reader can find
without running a peer.

⚠ **`execute_with_capability` is deliberately NOT counted.** It dispatches
under a capability the caller supplies, and §6.2's own note says such a
handler's grant *"authorizes nothing by itself, because every such dispatch
also presents a capability."* `system/compute` is exactly that shape — one
`execute_with_capability` site, an empty own grant, and green on the cohort
gate — so counting the two forms together would flag it and the check would
need an exception on its first run. **A check whose first run needs an
allowlist is measuring the wrong predicate.**

The pattern → module mapping is taken from the **built peer's registry**
rather than written down here, so a handler added or moved cannot drift out
of coverage.
"""

from __future__ import annotations

import inspect
import re

import pytest

from entity_core.capability.builtin_scopes import (
    BUILTIN_SCOPE_REASONS,
    declared_scopes_for,
)
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder

#: A dispatch that spends the handler's OWN grant. `execute_with_capability`
#: spends a presented one and is excluded by the negative lookbehind — see the
#: module docstring for why that is the sound predicate rather than the
#: convenient one.
_BARE_SUB_DISPATCH = re.compile(
    r"(?<!_with_capability)\bctx\.execute\(|\bhandler_ctx\.execute\(",
)


@pytest.fixture(scope="module")
def census():
    """``pattern -> (bare sub-dispatch site count, declares an own grant)``.

    Built from a real peer's handler registry, so the set of patterns under
    test is whatever `with_all_handlers()` actually registers.
    """
    peer = (
        PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
    )
    out: dict[str, tuple[int, bool]] = {}
    for pattern in BUILTIN_SCOPE_REASONS:
        handler = peer.handlers.find_handler(pattern)
        if handler is None:
            continue
        source_file = inspect.getsourcefile(inspect.unwrap(handler))
        assert source_file is not None, (
            f"{pattern}: handler source is unreadable, so this check cannot "
            f"speak for it — that is a gap, not a pass"
        )
        with open(source_file) as fh:
            source = fh.read()
        out[pattern] = (
            len(_BARE_SUB_DISPATCH.findall(source)),
            bool(declared_scopes_for(pattern)[1]),
        )
    return out


def test_every_sub_dispatching_builtin_declares_an_own_grant(census):
    """The rule: a bare `ctx.execute(` site and an empty declaration cannot
    both be true. S-15 — *"exactly the scope it declares"* — makes the
    declaration the authority, and §1.4 PD-2 reads it before the dispatch
    leaves the peer.
    """
    contradictions = {
        pattern: sites
        for pattern, (sites, declares) in census.items()
        if sites and not declares
    }
    assert not contradictions, (
        "these built-ins sub-dispatch under their own grant and declare "
        f"nothing, so every such dispatch is refused 403: {contradictions}. "
        "Declare what the handler reaches in "
        "`entity_core.capability.builtin_scopes`, with the reason."
    )


def test_the_census_is_live(census):
    """The teeth. Every assertion above is vacuous if the pattern stops
    matching — a renamed dispatch helper, a moved module, a regex that no
    longer fires — and a vacuous census reads exactly like a clean one.

    `system/relay` is named explicitly because it is the instance this file
    was written for: it must show a site AND a declaration.
    """
    # 7: `system/network` left the census on 2026-12-13, when its one bare
    # site — the retired `connect:close` EXECUTE (NETWORK revision 4) — went;
    # what it still dispatches goes through `execute_with_capability`.
    with_sites = {p for p, (sites, _d) in census.items() if sites}
    assert len(with_sites) >= 7, (
        f"only {len(with_sites)} built-ins show a sub-dispatch site "
        f"({sorted(with_sites)}) — the census has gone blind rather than clean"
    )
    assert "system/relay" in census, "system/relay is not registered"
    sites, declares = census["system/relay"]
    assert sites >= 1, (
        "system/relay shows no sub-dispatch site — RELAY §3.1.1's "
        "intermediate hop is a `ctx.execute`, so either it moved or the "
        "pattern stopped matching it"
    )
    assert declares, "system/relay sub-dispatches and declares nothing"
