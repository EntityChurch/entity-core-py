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


def _is_none(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


def _names_declarations(call: ast.Call) -> bool:
    """Passes ``declared_constraint_keys=``, and not as ``None`` — neither the
    literal nor a conditional with a ``None`` arm (``f(p) if f else None``,
    the shape query.py and the substitute consult carried)."""
    for kw in call.keywords:
        if kw.arg == "declared_constraint_keys":
            value = kw.value
            if isinstance(value, ast.IfExp):
                return not (_is_none(value.body) or _is_none(value.orelse))
            return not _is_none(value)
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


# ---------------------------------------------------------------------------
# The resolver is read through one function
# ---------------------------------------------------------------------------

#: The one function that may read a context's ``constraint_keys_for``: it
#: answers the empty set when there is none (fail closed).
HELPER = ("entity-core/src/entity_core/handlers/context.py", "constraint_keys_declared")
RESOLVER = "constraint_keys_for"


def _resolver_reads(node: ast.AST) -> bool:
    """A call of the resolver (``ctx.constraint_keys_for(p)``), a ``getattr``
    of it, or a test of it against ``None`` — each the start of a private
    *no resolver* answer. Passing it along (``constraint_keys_for=ctx.…``) is
    not a read."""
    if isinstance(node, ast.Call):
        f = node.func
        if isinstance(f, ast.Attribute) and f.attr == RESOLVER:
            return True
        if (isinstance(f, ast.Name) and f.id == "getattr" and len(node.args) >= 2
                and isinstance(node.args[1], ast.Constant) and node.args[1].value == RESOLVER):
            return True
    if isinstance(node, ast.Compare):
        sides = [node.left, *node.comparators]
        return (any(isinstance(x, ast.Attribute) and x.attr == RESOLVER for x in sides)
                and any(_is_none(x) for x in sides))
    return False


def _resolver_read_sites() -> Counter[tuple[str, str]]:
    out: Counter[tuple[str, str]] = Counter()

    def walk(node: ast.AST, owner: str, rel: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                walk(child, child.name, rel)
                continue
            if _resolver_reads(child):
                out[(rel, owner)] += 1
            walk(child, owner, rel)

    for path in sorted(ROOT.rglob("*.py")):
        walk(ast.parse(path.read_text()), "<module>", str(path.relative_to(ROOT)))
    return out


def test_the_resolver_is_read_only_through_the_helper() -> None:
    """§5.6's skip fails closed only if *no resolver* means *nothing
    declared* everywhere. ``query.py`` and the substitute consult each read
    ``ctx.constraint_keys_for`` themselves and answered ``None`` — *do not
    skip* — when it was absent, and the reader census above passed both,
    because both named ``declared_constraint_keys``. It now sees query.py's
    inline conditional; the consult's, through a local name, it cannot. Read
    the resolver through ``constraint_keys_declared``, which answers the
    empty set."""
    sites = {site: n for site, n in _resolver_read_sites().items() if site != HELPER}
    assert not sites, (
        "a context's `constraint_keys_for` is read outside "
        f"`constraint_keys_declared` — call that instead: {sites}"
    )


def test_the_resolver_census_sees_the_helper() -> None:
    """Teeth: a census that matched nothing would pass the row above."""
    assert _resolver_read_sites()[HELPER] >= 1
