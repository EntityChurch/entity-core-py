"""Every call of a grant-entry reader names the declarations §5.6 skips by.

§5.6 `[MUST]`: *"The skip is in every function that decides from a grant
entry for a handler."* The four readers here —
``check_path_permission``, ``check_handler_scope``, ``check_resource_scope``
and ``find_matching_grant`` — take ``declared_constraint_keys`` and read
``None`` as *do not skip* (``UNRESOLVED_CONSTRAINT_KEYS``). That default is
the defect's whole mechanism: arch ``-08-r`` §3 found it at ``revoke``
(``d5f4f30``), and the sweep after found it at twelve more call sites in
seven files outside ``compute.py`` and ten inside it — each a call that
simply did not name the argument.

``test_s13_restrictions_fail_closed.py`` counted the dispatch sites in
``peer.py`` only. This census is every call in ``packages/``: each must pass
``declared_constraint_keys=`` with something other than a literal ``None``,
or carry a LEDGER entry saying why it may not. The ledger is two-way — an
entry for a site that now complies, or no longer exists, fails too.
"""

from __future__ import annotations

import ast
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2] / "packages"

READERS = {
    "check_path_permission",
    "check_handler_scope",
    "check_resource_scope",
    "find_matching_grant",
}

#: ``(relative path, enclosing function)`` → (count, why it may omit them).
LEDGER: dict[tuple[str, str], tuple[int, str]] = {
    # Empty, and an absent entry is a hard zero: every reader call names the
    # handler whose declarations it skips by. compute's ten sites were owed
    # here until the -08-u pass's compute work landed beside this gate.
}


def _names_declarations(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg == "declared_constraint_keys":
            return not (isinstance(kw.value, ast.Constant) and kw.value.value is None)
    return False


def _walk(node: ast.AST, owner: str, rel: str, out: Counter[tuple[str, str]]) -> None:
    """Count omitting calls by their innermost enclosing function."""
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _walk(child, child.name, rel, out)
            continue
        if isinstance(child, ast.Call):
            f = child.func
            name = getattr(f, "id", None) or getattr(f, "attr", None)
            if name in READERS and not _names_declarations(child):
                out[(rel, owner)] += 1
        _walk(child, owner, rel, out)


def _omissions() -> Counter[tuple[str, str]]:
    out: Counter[tuple[str, str]] = Counter()
    for path in sorted(ROOT.rglob("*.py")):
        tree = ast.parse(path.read_text(), filename=str(path))
        _walk(tree, "<module>", str(path.relative_to(ROOT)), out)
    return out


def test_every_reader_call_names_its_declarations() -> None:
    omitted = _omissions()
    unledgered = {
        site: n for site, n in omitted.items()
        if site not in LEDGER or n > LEDGER[site][0]
    }
    assert not unledgered, (
        "a grant-entry reader is called without `declared_constraint_keys`, and "
        "`None` means do not skip (§5.6): pass "
        "`constraint_keys_declared(ctx, <the handler the frame names>)`, or add a "
        f"LEDGER entry that says why this site may not: {unledgered}"
    )


def test_the_ledger_overstates_nothing() -> None:
    omitted = _omissions()
    stale = {
        site: (n, omitted.get(site, 0)) for site, (n, _why) in LEDGER.items()
        if omitted.get(site, 0) < n
    }
    assert not stale, (
        "ledger entries (expected, found) for sites that now name their "
        f"declarations or no longer exist — shrink or delete them: {stale}"
    )


def test_the_census_sees_the_readers() -> None:
    """Teeth: a census that matched no call would pass both rows above.

    Every call in ``peer.py`` names its declarations, so the census must see
    them as calls first — count the calls, not the omissions."""
    calls = 0
    for path in sorted(ROOT.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Call):
                name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
                calls += name in READERS
    assert calls >= 30, calls
