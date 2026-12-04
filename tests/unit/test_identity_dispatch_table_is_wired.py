"""Every §6.3 dispatch-table handler id is wired to a call site, or ledgered.

⭐⭐ **This gate exists because a requirement read as built for three rounds on
the strength of being named.** `HANDLER_ID_UPDATE_HANDLE_CACHE_TO` sat in
`identity.py` as a module constant, was named in `EXTENSION-IDENTITY` §6.3's
phase-2 dispatch table, appeared in this project's own prose — and **nothing
called it.** So companion item 54's *"the entry follows its handle"* was
unbuilt: after a verified handoff or an applied recovery the contacts entry
stayed keyed to the **old** handle, every later lifecycle event for the new one
found no anchor, and each was refused fail-closed. A silent denial, found by
building item 54 rather than by any instrument.

**The class, named:** *a requirement can read as built because something is
named after it.* It is the third shape of one failure this companion keeps
turning up, after `entity-core-go`'s *"there was none — a TODO, and two
comments claimed it was validated"* and this seat's own half-built §9.4, where
the row covered the half it named.

**What this gate does:** every `HANDLER_ID_*` constant in `identity.py` is
either referenced somewhere other than its own definition, or carries a
`NOT_WIRED` entry saying why. The ledger is a **ratchet in both directions** —
an entry for a constant that *is* now wired fails too, so it can never become
permanent cover for a side effect somebody built.

⚠ **An absent entry is a hard zero, not an unwatched constant.** Adding one is
a deliberate act to be argued for in the commit that adds it.
"""

from __future__ import annotations

import ast
from pathlib import Path

HANDLERS = (
    Path(__file__).resolve().parents[2]
    / "packages" / "entity-handlers" / "src" / "entity_handlers"
)
IDENTITY = HANDLERS / "identity.py"

#: Handler ids with no call site, each with what is actually true of it.
#:
#: ⚠ **Two kinds of entry, and the difference is the point.** The first two are
#: side effects that ARE implemented under a function name of their own, where
#: the id would only ever be used to label a failure event. The last two are
#: **not known to be implemented at all**, and are the open instances of the
#: class this file is named for — found by the sweep that followed item 54,
#: not by anything that was looking for them.
NOT_WIRED = {
    "HANDLER_ID_SEED_CONTACTS_CACHE": (
        "Implemented as `_seed_quorum_publish_cache` (items 46, 50, 54), "
        "called from `process_attestation`'s quorum-publish arm. The id is "
        "unused because that function has no failure path that emits a "
        "controller event — a seeding condition that does not hold is a "
        "no-op, not a failure. Wiring it would mean emitting an event for "
        "every publish that correctly seeds nothing, which is most of them."
    ),
    "HANDLER_ID_HANDLE_DUAL_SIG_HANDOFF": (
        "Implemented across `identity_topology_for`'s TOPOLOGY_DUAL arm (the "
        "dual signature), `lifecycle_applies` (item 55's `attesting` binding "
        "and the refusal of a handoff whose target is ended) and "
        "`_move_handle_entry` (item 54's move). Three functions, no single "
        "call site to name, and the move's own failure event is emitted under "
        "`HANDLER_ID_UPDATE_HANDLE_CACHE_TO`."
    ),
    "HANDLER_ID_MAYBE_ISSUE_LOCAL_CAP": (
        "⚠ OPEN. No implementation found at this seat. §6.3's table names it "
        "beside `maybe_issue_local_controller_cap`, which IS built "
        "(`_issue_local_peer_to_controller_cap`, for a top-level controller "
        "cert). What the unqualified form covers — an agent cert's own local "
        "cap — is not implemented here and has no row. Routed as a question "
        "rather than claimed as a defect: the two ids may name one side "
        "effect in the text."
    ),
    "HANDLER_ID_MAYBE_UPDATE_IDENTIFIER_HANDLE": (
        "⚠ OPEN. No implementation found at this seat. In the four-key shape "
        "the identifier is the handle contacts hold, so this plausibly names "
        "what `_move_handle_entry` now does for a rotation — but nothing here "
        "updates an identifier handle under its own trigger, and item 60's "
        "four-key rows do not reach it. Routed with the entry above."
    ),
}


#: Module-private functions in `identity.py` that nothing calls, each with
#: why. ⚠ **Expected to be EMPTY**, and an entry is a deliberate act.
NOT_CALLED: dict[str, str] = {}


def _private_functions_and_uses() -> tuple[set[str], set[str]]:
    """Module-level `_name()` functions defined in `identity.py`, and which
    of those names are referenced anywhere else in the repo's source or
    tests."""
    tree = ast.parse(IDENTITY.read_text())
    defined: dict[str, int] = {}
    for node in tree.body:
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name.startswith("_")
            and not node.name.startswith("__")
        ):
            defined[node.name] = node.lineno

    roots = [
        Path(__file__).resolve().parents[2] / "packages",
        Path(__file__).resolve().parents[2] / "tests",
    ]
    used: set[str] = set()
    for root in roots:
        for py in root.rglob("*.py"):
            text = py.read_text()
            own = py.resolve() == IDENTITY.resolve()
            for name in defined:
                if name in used:
                    continue
                # A `def name(` line is the definition, not a use.
                for line in text.splitlines():
                    if name not in line:
                        continue
                    if own and line.lstrip().startswith(
                        ("def " + name, "async def " + name),
                    ):
                        continue
                    used.add(name)
                    break
    return set(defined), used


def _constants_and_uses() -> tuple[set[str], set[str]]:
    """Handler-id constants defined in `identity.py`, and the names used
    anywhere in it other than at their own assignment."""
    tree = ast.parse(IDENTITY.read_text())
    defined: set[str] = set()
    assigned_at: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if (
                    isinstance(target, ast.Name)
                    and target.id.startswith("HANDLER_ID_")
                ):
                    defined.add(target.id)
                    assigned_at.add(target.lineno)
    used: set[str] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Name)
            and node.id.startswith("HANDLER_ID_")
            and node.lineno not in assigned_at
        ):
            used.add(node.id)
    return defined, used


class TestEveryDispatchHandlerIdIsWiredOrLedgered:
    def test_no_handler_id_is_unwired_and_undeclared(self) -> None:
        defined, used = _constants_and_uses()
        unwired = sorted(defined - used - set(NOT_WIRED))
        assert not unwired, (
            "§6.3 dispatch handler id(s) with no call site and no ledger "
            f"entry: {unwired}. A constant named after a side effect is not "
            "the side effect — item 54's entry move read as built for three "
            "rounds on exactly this. Either wire it, or add a NOT_WIRED entry "
            "saying what is true of it."
        )

    def test_the_ledger_does_not_overstate_reality(self) -> None:
        """The other direction, which is what keeps the ledger honest.

        An entry for a constant that **is** wired would be permanent cover for
        a side effect somebody has since built, and would read to the next
        seat as an open gap.
        """
        defined, used = _constants_and_uses()
        stale = sorted(set(NOT_WIRED) & used)
        assert not stale, (
            "ledgered as unwired but now used — delete the entry in the "
            f"commit that wires it: {stale}"
        )

    def test_the_ledger_names_only_constants_that_exist(self) -> None:
        defined, _used = _constants_and_uses()
        phantom = sorted(set(NOT_WIRED) - defined)
        assert not phantom, (
            f"ledger entries for constants that no longer exist: {phantom}"
        )

    def test_the_sweep_found_something_so_the_zero_is_not_a_deletion(
        self,
    ) -> None:
        """Teeth. A green here is satisfied by deleting every constant as
        well as by wiring them, and only one of those is the fix."""
        defined, used = _constants_and_uses()
        assert len(defined) >= 9, (
            f"expected §6.3's dispatch ids to still be declared; found "
            f"{len(defined)}"
        )
        assert "HANDLER_ID_UPDATE_HANDLE_CACHE_TO" in used, (
            "the instance this gate was written for must stay wired"
        )


class TestNoPrivateHelperOutlivesItsLastCaller:
    """The same class, one level down: **a function named for a rule, with no
    caller, reads as the rule being implemented.**

    ⭐⭐ **Written the session `_fail_closed_unbind` lost its last caller.**
    Companion item 59 ruled that an invoked `process_attestation` must not
    unbind, and that handler was `_fail_closed_unbind`'s *only* call site — so
    the correct fix left a function named for `EXTENSION-IDENTITY` §6.3 phase
    2a's fail-closed unbind behind, with nothing calling it, in the one module
    where a reader looks to find out whether phase 2a is built.

    ⛔⛔ **And that orphan was the whole finding.** The reason phase 2a had
    only one caller is that this seat had **no sync-path convergence point**
    (`SA-PY-114`): §6.3's *"regardless of source"* covered the local create
    and the invoked operation, and an arriving statement was never judged. go's
    gate reddened five two-peer rows on it in the same session, one of them a
    fail-open. The unbind is back, with the caller it belongs to
    (`converge_arriving_attestations`), and the last row below pins that it is
    **the arrival** which calls it.

    ⭐ **Its first run found a SECOND orphan nobody was looking for:**
    `_extract_attestation`, left behind by the PREVIOUS round's item-59 build
    (`f368d42`) — which had survived a full suite, a `make test` and a cohort
    gate run.

    ⚠ **The ledger above catches a NAME that was never wired. This catches a
    name that STOPS being wired**, which is the harder direction: nothing in a
    diff says *"this function now has no callers"*, and the orphan carries a
    docstring quoting a MUST.

    The sweep is deliberately coarse — a bare name match across `packages/`
    and `tests/` — so it can only ever under-report. An orphan it finds is
    real.
    """

    def test_no_private_identity_helper_is_uncalled(self) -> None:
        defined, used = _private_functions_and_uses()
        orphans = sorted(defined - used - set(NOT_CALLED))
        assert not orphans, (
            "module-private function(s) in identity.py with no caller "
            f"anywhere in packages/ or tests/: {orphans}. A helper named "
            "after a spec rule, with nothing calling it, is how a reader "
            "concludes the rule is implemented — delete it and file the gap, "
            "or add a NOT_CALLED entry saying what is true of it."
        )

    def test_the_ledger_does_not_overstate_reality(self) -> None:
        defined, used = _private_functions_and_uses()
        stale = sorted(set(NOT_CALLED) & used)
        assert not stale, (
            f"ledgered as uncalled but now called: {stale}"
        )

    def test_the_ledger_names_only_functions_that_exist(self) -> None:
        defined, _used = _private_functions_and_uses()
        phantom = sorted(set(NOT_CALLED) - defined)
        assert not phantom, (
            f"ledger entries for functions that no longer exist: {phantom}"
        )

    def test_the_sweep_sees_the_module_so_a_green_is_not_an_empty_scan(
        self,
    ) -> None:
        """Teeth. An empty `defined` set passes every assertion above."""
        defined, used = _private_functions_and_uses()
        assert len(defined) >= 40, (
            f"identity.py's private helpers should be in the dozens; the "
            f"sweep found {len(defined)}, so it is not reading the module"
        )
        assert "_fail_closed_unbind" in used, (
            "phase 2a's unbind must have a caller — it is the instance this "
            "class was written for, and the caller is the ARRIVAL "
            "convergence (`converge_arriving_attestations`), never the "
            "invoked operation (item 59)"
        )
