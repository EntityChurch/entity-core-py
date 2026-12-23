"""Core ``-C`` Amendment 6 row 64's enforcement point: the propagated caller
capability is attribution, and nothing else reads it.

*"Every check the serving handler runs at an in-process sub-dispatch is judged
under the sub-dispatch's authority: §5.2 state (b), the dispatching handler's
grant, and never the propagated caller capability."* §6.8: *"The propagated
`caller_capability` exists for exactly two purposes"* — the deputy's own row-1
check of its own verified caller (that deputy's ``ctx.caller_capability``), and
history attribution.

⛔ Until 2026-12-09 the child context's ``caller_capability`` WAS the
propagated value, so every handler-side check (revoke's marker, configure's
policy path, register's install, ``check_caller_permission``, …) ran under the
chain initiator's authority at a sub-dispatch — the confused deputy, and
wire-invisible. The value now rides as ``propagated_caller_capability_hash``
(read through ``attribution_capability_hash``), and the child's
``caller_capability`` is the sub-dispatch's authority.

Two gates, both fail-closed (go's twin: ``TestNoCheckReadsThePropagatedCallerCapability``):

1. **The census.** Every function that reads the propagated value — the
   ``propagated_caller_capability`` parameter, the context's hash field, or its
   accessor, as an attribute, a name or a ``getattr`` string — is listed below
   with a reason that is not authorization. A new reader fails until it is.
   Passing the value as a keyword (setting attribution) is not a read.
2. **The construction.** The child context's ``caller_capability`` is built
   from the dispatch's authority alone, never from the propagated value.
"""

from __future__ import annotations

import ast
from pathlib import Path

from tests.source_index import source_ast

PACKAGES = Path(__file__).resolve().parents[2] / "packages"
PROPAGATED = {
    "propagated_caller_capability",
    "propagated_caller_capability_hash",
    "attribution_capability_hash",
}

# (file name, qualified function) -> why it may read the propagated value.
ALLOWED: dict[tuple[str, str], str] = {
    ("context.py", "HandlerContext.attribution_capability_hash"):
        "the accessor",
    ("context.py", "HandlerContext.execute_with_capability"):
        "forwards a handler's attribution argument to the dispatcher",
    ("emit.py", "_initiator_if_different"):
        "attribution: history's caller_capability (W6, §6.8 Context propagation)",
    ("peer.py", "Peer._make_execute_dispatcher.execute_dispatcher"):
        "propagates the initiator to the child, unchanged",
    ("peer.py", "Peer._dispatch_local_execute"):
        "builds the child's attribution; and -C Am. 1's no-principal refusal, "
        "which can only refuse — the child's authority is `caller_capability`",
}


def _is_read(n: ast.AST) -> bool:
    if isinstance(n, ast.Attribute) and n.attr in PROPAGATED and isinstance(n.ctx, ast.Load):
        return True
    if isinstance(n, ast.Name) and n.id in PROPAGATED and isinstance(n.ctx, ast.Load):
        return True
    return (
        isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id == "getattr"
        and len(n.args) >= 2
        and isinstance(n.args[1], ast.Constant)
        and n.args[1].value in PROPAGATED
    )


def _direct_body(fn: ast.AST) -> list[ast.AST]:
    """``fn``'s own statements, nested functions and classes excluded (they
    are their own census entries)."""
    out: list[ast.AST] = []
    stack = list(ast.iter_child_nodes(fn))
    while stack:
        n = stack.pop()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        out.append(n)
        stack.extend(ast.iter_child_nodes(n))
    return out


def _readers() -> set[tuple[str, str]]:
    found: set[tuple[str, str]] = set()

    def visit(node: ast.AST, path: Path, prefix: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                visit(child, path, f"{prefix}{child.name}.")
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = f"{prefix}{child.name}"
                if any(_is_read(n) for n in _direct_body(child)):
                    found.add((path.name, qual))
                visit(child, path, f"{qual}.")
            else:
                visit(child, path, prefix)

    for path in PACKAGES.rglob("*.py"):
        visit(source_ast(path), path, "")
    return found


def test_the_census_is_live() -> None:
    """Fail closed on its own input: every allowlisted reader is found."""
    readers = _readers()
    stale = sorted(k for k in ALLOWED if k not in readers)
    assert stale == [], (
        f"allowlisted readers not found — the scan did not run, or a reader "
        f"moved or stopped reading: {stale}"
    )


def test_no_unlisted_function_reads_the_propagated_capability() -> None:
    hits = sorted(k for k in _readers() if k not in ALLOWED)
    assert hits == [], (
        f"a read of the propagated caller capability outside the allowlist: "
        f"{hits}. It serves attribution only; every check at a sub-dispatch "
        f"reads ctx.caller_capability, the sub-dispatch's authority (core -C "
        f"Amendment 6 row 64). If this read is attribution, list it with why."
    )


def _dispatch_local_execute() -> ast.AsyncFunctionDef:
    tree = source_ast(PACKAGES / "entity-core/src/entity_core/peer/peer.py")
    for cls in tree.body:
        if isinstance(cls, ast.ClassDef) and cls.name == "Peer":
            for fn in cls.body:
                if isinstance(fn, ast.AsyncFunctionDef) and fn.name == "_dispatch_local_execute":
                    return fn
    raise AssertionError("Peer._dispatch_local_execute not found")


def test_the_child_context_is_handed_the_dispatch_authority_only() -> None:
    """The ``HandlerContext(...)`` the dispatcher builds takes
    ``caller_capability=child_caller_capability``, and every assignment to that
    name reads neither the propagated value nor the attribution built from it."""
    fn = _dispatch_local_execute()
    ctx_calls = [
        n for n in ast.walk(fn)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name) and n.func.id == "HandlerContext"
    ]
    assert len(ctx_calls) == 1, "expected the one child-context construction"
    (kw,) = [k for k in ctx_calls[0].keywords if k.arg == "caller_capability"]
    assert isinstance(kw.value, ast.Name) and kw.value.id == "child_caller_capability", (
        "the child's caller_capability must be `child_caller_capability`, the "
        "dispatch's authority (row 64)"
    )
    assignments = [
        n for n in ast.walk(fn)
        if isinstance(n, (ast.Assign, ast.AnnAssign))
        and any(
            isinstance(t, ast.Name) and t.id == "child_caller_capability"
            for t in (n.targets if isinstance(n, ast.Assign) else [n.target])
        )
    ]
    assert assignments, "child_caller_capability is never assigned"
    tainted = {"propagated_caller_capability", "attribution_capability", "principal"}
    for a in assignments:
        names = {x.id for x in ast.walk(a.value) if isinstance(x, ast.Name)}
        assert not names & tainted, (
            f"child_caller_capability is built from {sorted(names & tainted)} at "
            f"line {a.lineno}: the propagated initiator is attribution, never the "
            f"child's authority (core -C Amendment 6 row 64)"
        )
