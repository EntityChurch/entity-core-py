"""Every operation this peer's own code dispatches to a `system/…` handler is one a manifest declares.

⛔ **REVISION's `push` sent `receive-version` and `update-head`** to the remote's
`system/revision`. No revision handler answers either, this peer's own
included, so every send failed. `push` counted none as sent and answered `200
pushed` (FOLLOWING DRAFT 2 Am. 2, R-8). Nothing caught it because a dispatch to an
undeclared operation fails at the far end, and the code treated failure as
best-effort.

The census reads every `execute`-family call whose target names a `system/…`
handler by literal and whose operation is a literal. It checks the pair against
the operations the handler manifests declare. ``LEDGER`` holds the pairs that are
dispatched and declared nowhere, each with its reason. It is exact in both
directions, and the census has a floor, so a census that stops seeing sites fails
rather than passing (`docs/agents/memory/TESTING-FIXTURES-AND-MUTATION.md`).
"""

from __future__ import annotations

import ast
import pathlib
import re

from entity_handlers.manifest import ALL_HANDLER_MANIFESTS
from tests.source_index import source_nodes

PACKAGES = pathlib.Path(__file__).resolve().parents[2] / "packages"

#: The calls that dispatch an operation at a target.
_DISPATCHERS = frozenset({"execute", "execute_with_capability", "dispatch", "extension_execute"})
_SYSTEM_PATTERN = re.compile(r"(system/[a-z][a-z0-9/-]*)")

#: (handler pattern, operation) dispatched here and declared by no manifest.
LEDGER = {
    ("system/protocol/connect", "close"):
        "EXTENSION-NETWORK §9.2 names `connect/close`; core's connect declares no `close` and no peer here "
        "serves it. Best-effort: `close` ignores its failure. Asked of arch in py's -11-c packet",
}

#: The census saw this many sites when it was written. Fewer means it stopped seeing them.
FLOOR = 11


def _literal(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) else "{}" for v in node.values)
    return None


def _dispatched() -> list[tuple[str, str, str]]:
    sites = []
    for path in sorted(PACKAGES.glob("*/src/**/*.py")):
        for node in source_nodes(path):
            if not (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in _DISPATCHERS
            ):
                continue
            keywords = {k.arg: k.value for k in node.keywords}
            target = _literal(node.args[0] if node.args else keywords.get("uri") or keywords.get("target"))
            operation = _literal(node.args[1] if len(node.args) > 1 else keywords.get("operation"))
            if target is None or operation is None:
                continue
            if (match := _SYSTEM_PATTERN.search(target)) is not None:
                where = f"{path.relative_to(PACKAGES).as_posix()}:{node.lineno}"
                sites.append((match.group(1), operation, where))
    return sites


def _declared() -> dict[str, set[str]]:
    declared: dict[str, set[str]] = {}
    for manifest in ALL_HANDLER_MANIFESTS:
        data = manifest.data if hasattr(manifest, "data") else manifest
        declared.setdefault(data["pattern"], set()).update((data.get("operations") or {}).keys())
    return declared


def test_the_census_still_sees_the_sites_it_knows() -> None:
    assert len(_dispatched()) >= FLOOR, (
        f"the census sees {len(_dispatched())} dispatch sites, fewer than {FLOOR}: "
        "a call form changed and it stopped reading them"
    )


def test_no_undeclared_operation_is_dispatched_outside_the_ledger() -> None:
    declared = _declared()
    undeclared = sorted(
        (pattern, op, where) for pattern, op, where in _dispatched()
        if op not in declared.get(pattern, set()) and (pattern, op) not in LEDGER
    )
    assert not undeclared, (
        f"own code dispatches operations no manifest declares: {undeclared}. A dispatch to an "
        "operation nobody serves fails at the far end, every time"
    )


def test_every_ledger_entry_is_still_dispatched_and_still_undeclared() -> None:
    declared = _declared()
    dispatched = {(p, o) for p, o, _ in _dispatched()}
    stale = sorted(k for k in LEDGER if k not in dispatched or k[1] in declared.get(k[0], set()))
    assert not stale, f"ledger entries that no longer describe the tree — drop them: {stale}"
