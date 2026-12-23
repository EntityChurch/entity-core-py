"""A sub-dispatch armed with the CALLER's capability refuses when there is none.

``HandlerContext.execute_with_capability`` reads ``capability_data=None`` as
the calling handler's own grant. A handler that passes
``capability_data=ctx.caller_capability`` means *"run this on the caller's
authority"*, and on a dispatch that presents no capability and is not the
peer's own act (core ``-C`` Amendment 1, ``no_authority``) that silently
becomes *"run this on mine"*: the confused deputy the argument exists to close.

Found twice in one round (2026-12-09): ``continuation._handle_resume`` ran a
suspended request under the continuation handler's whole-store grant (rust
found its twin, rust ``-09-b`` §2 item 3), and the audit of every such call
found ``revision._dispatch_merge_handler`` running a configured merge handler
under the revision handler's grant, which its own docstring forbids.

The census: every function that passes ``ctx.caller_capability`` as
``capability_data`` also calls ``no_authority`` or ``caller_authority_refusal``.
A new site fails here until it does, or until it is ledgered with the reason
its caller can never be without authority.
"""

from __future__ import annotations

import ast
from pathlib import Path

from tests.source_index import cached_walk, source_ast

PACKAGES = Path(__file__).resolve().parents[2] / "packages"
GUARDS = {"no_authority", "caller_authority_refusal"}

# (file name, function) -> why the guard is not needed. Empty: a new entry is a
# deliberate act to be argued for.
LEDGER: dict[tuple[str, str], str] = {}


def _passes_caller_capability(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg != "capability_data":
            continue
        v = kw.value
        if isinstance(v, ast.Attribute) and v.attr == "caller_capability":
            return True
    return False


def _calls_guard(fn: ast.AST) -> bool:
    for n in cached_walk(fn):
        if isinstance(n, ast.Call):
            f = n.func
            name = f.id if isinstance(f, ast.Name) else getattr(f, "attr", None)
            if name in GUARDS:
                return True
    return False


def _sites() -> dict[tuple[str, str], bool]:
    found: dict[tuple[str, str], bool] = {}
    for path in PACKAGES.rglob("*.py"):
        tree = source_ast(path)
        for fn in cached_walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            arms = any(
                isinstance(n, ast.Call)
                and getattr(n.func, "attr", None) == "execute_with_capability"
                and _passes_caller_capability(n)
                for n in cached_walk(fn)
            )
            if arms:
                found[(path.name, fn.name)] = _calls_guard(fn)
    return found


def test_the_census_finds_the_known_sites() -> None:
    """The scan is live: it sees the two sites that motivated it."""
    sites = _sites()
    assert ("continuation.py", "_handle_resume") in sites
    assert ("revision.py", "_dispatch_merge_handler") in sites


def test_every_site_guards_no_authority() -> None:
    unguarded = sorted(
        k for k, guarded in _sites().items() if not guarded and k not in LEDGER
    )
    assert unguarded == [], (
        f"a sub-dispatch armed with ctx.caller_capability and no no_authority "
        f"guard: {unguarded}. execute_with_capability reads None as the "
        f"handler's own grant (core -C Amendment 1)"
    )


def test_the_ledger_does_not_overstate() -> None:
    sites = _sites()
    stale = sorted(k for k in LEDGER if k not in sites or sites[k])
    assert stale == [], f"ledger entries no longer needed: {stale}"
