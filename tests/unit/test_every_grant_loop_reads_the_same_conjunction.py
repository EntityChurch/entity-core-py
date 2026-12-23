"""Every site that decides from a grant applies the same per-grant conjunction.

**The enforcement point for a class that has now bitten three times, each in a
different dimension:**

1. §3.6 readability (`0.8.3.24`): ``grant_readable`` was the precondition at
   four sites of five, and the fifth's callers bypassed it.
2. Core `-G` (2026-12-07): ``check_path_permission`` matched three dimensions
   of four and never ``peers``, so a grant scoped to another peer authorized
   this peer's paths whenever a sibling grant passed dispatch.
3. The same round: query's ``find_matching_grant`` and substitute's consult
   selector, which each pick a grant for a handler, matched neither ``peers``
   nor S-13's undeclared-constraint skip, and the substitute selector read raw
   ``grants`` (SA-PY-151).

Each was one predicate wired at most sites and missed at one, and no
behavioural row saw it, because every row drove a dimension the site did
match. So this census is structural: **a function that reads a grant's
``operations`` is deciding authority from that grant**, and it must, in the
same function, iterate ``readable_grants``, match ``peers``, and skip an entry
with an undeclared constraint key. A site that legitimately differs is a
ledger entry with its reason; an unlisted site fails, and so does a ledger
entry for a site that now complies or no longer exists.
"""

from __future__ import annotations

import ast
from pathlib import Path

from tests.source_index import cached_walk, source_ast

ROOT = Path(__file__).resolve().parents[2] / "packages"

#: ``(relative path, function)`` → why this site does not take the conjunction.
LEDGER: dict[tuple[str, str], str] = {
    ("entity-core/src/entity_core/capability/token.py", "from_dict"):
        "the Grant decoder: it reads the fields and decides nothing",
    ("entity-core/src/entity_core/capability/delegation.py", "grant_subset"):
        "§5.6 attenuation compares a child grant to a parent grant dimension by dimension "
        "(peers included, as a subset), never a grant to a request; readability and S-13 are "
        "applied by its callers per pair (TestG5PerPairAttenuation)",
}

_UNDECLARED = {"_entry_has_undeclared_constraint", "entry_has_undeclared_constraint"}


def _reads_operations(fn: ast.AST) -> bool:
    """``get_scope(<grant>, "operations")``: the accessor every authorization
    site reads a grant's dimension through. ``.get("operations")`` is not the
    trigger: manifests and interfaces carry the same key and decide nothing.
    A grant loop reading the raw field would escape this census, and is a
    defect of its own (``get_scope`` is what applies §3.6's scope shape)."""
    for node in cached_walk(fn):
        if isinstance(node, ast.Call):
            name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
            args = [a.value for a in node.args if isinstance(a, ast.Constant)]
            if name == "get_scope" and "operations" in args:
                return True
    return False


def _calls(fn: ast.AST) -> set[str]:
    out: set[str] = set()
    for node in cached_walk(fn):
        if isinstance(node, ast.Call):
            name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
            if name:
                out.add(name)
    return out


def _reads_peers(fn: ast.AST) -> bool:
    if "grant_allows_peer" in _calls(fn):
        return True
    return any(
        isinstance(node, ast.Constant) and node.value == "peers" for node in cached_walk(fn)
    )


def _sites() -> dict[tuple[str, str], list[str]]:
    """Every function reading a grant's ``operations``, with what it is missing."""
    sites: dict[tuple[str, str], list[str]] = {}
    for path in sorted(ROOT.rglob("*.py")):
        tree = source_ast(path)
        for fn in cached_walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            # The innermost function owns the read: skip a function whose read
            # is entirely inside a nested one.
            own = [n for n in fn.body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
            if not any(_reads_operations(n) for n in own):
                continue
            calls = _calls(fn)
            missing = []
            if "readable_grants" not in calls:
                missing.append("readable_grants")
            if not _reads_peers(fn):
                missing.append("peers")
            if not calls & _UNDECLARED:
                missing.append("undeclared constraint skip")
            sites[(str(path.relative_to(ROOT)), fn.name)] = missing
    return sites


def test_every_grant_loop_takes_the_conjunction() -> None:
    offenders = {
        site: missing for site, missing in _sites().items()
        if missing and site not in LEDGER
    }
    assert not offenders, (
        "a function reads a grant's `operations` and so decides authority from "
        "that grant, but does not apply the whole per-grant conjunction "
        f"(readable_grants, peers, S-13): {offenders}. Wire the missing "
        "predicate, or add a LEDGER entry that says why this site differs"
    )


def test_the_ledger_overstates_nothing() -> None:
    sites = _sites()
    stale = {
        site: why for site, why in LEDGER.items()
        if site not in sites or not sites[site]
    }
    assert not stale, f"ledger entries for sites that comply or no longer exist: {stale}"


def test_the_census_sees_the_known_sites() -> None:
    """Teeth: a census that matched nothing would pass both rows above.

    ``_find_consult_grants`` left the census on purpose (core `-G` G4): a
    consult is decided by the shared loop, never by a selector of its own, so
    it no longer reads a grant's ``operations``. Under core `-P` that loop is
    ``find_passing_grants`` (``find_matching_grant`` takes its first entry)."""
    names = {fn for _path, fn in _sites()}
    assert {"check_path_permission", "find_passing_grants"} <= names
    assert "_find_consult_grants" not in names
