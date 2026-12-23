"""State keyed by pathway IDENTITY keys on the real pathway, never a view of it.

Own code writes through an :class:`~entity_core.storage.own_code.OwnCodePathway`
(core `-C` Am. 8 §14), which is a different object from the pathway it views.
⛔ A ``WeakKeyDictionary`` read through one misses the pathway's entry, and an
entry written through one dies with the proxy: auto-version under its own-code
pathway read the root tracker's ``_WRITTEN`` as empty and logged
*"tracking-config missing"* on a peer that had one.

The check: every module-level ``WeakKeyDictionary`` in ``entity_handlers`` is
subscripted, ``.get``-ed, ``.setdefault``-ed or ``.pop``-ed only with
``real_pathway(...)`` as its key. It parses; it does not grep. The census
floor keeps a scan that stops seeing registries from passing.
"""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCES = sorted((ROOT / "packages/entity-handlers/src/entity_handlers").rglob("*.py"))

#: The registries this was written against. A smaller count means the scan
#: stopped seeing them, never that they went away unnoticed.
FLOOR = 5


def _registries(tree: ast.Module) -> set[str]:
    names: set[str] = set()
    for node in tree.body:
        targets, value = [], None
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        if isinstance(value, ast.Call) and ast.unparse(value.func).endswith("WeakKeyDictionary"):
            names.update(t.id for t in targets if isinstance(t, ast.Name))
    return names


def _keyed_on_the_real_pathway(key: ast.AST) -> bool:
    return isinstance(key, ast.Call) and ast.unparse(key.func) == "real_pathway"


def _violations() -> tuple[int, list[str]]:
    seen, bad = 0, []
    for path in SOURCES:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        registries = _registries(tree)
        seen += len(registries)
        for node in ast.walk(tree):
            key = None
            if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) \
                    and node.value.id in registries:
                key = node.slice
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and isinstance(node.func.value, ast.Name) \
                    and node.func.value.id in registries \
                    and node.func.attr in ("get", "setdefault", "pop") and node.args:
                key = node.args[0]
            if key is not None and not _keyed_on_the_real_pathway(key):
                bad.append(f"{path.relative_to(ROOT)}:{node.lineno}: {ast.unparse(node)}")
    return seen, bad


def test_every_pathway_keyed_registry_keys_on_the_real_pathway() -> None:
    seen, bad = _violations()
    assert seen >= FLOOR, f"the scan saw {seen} registries; it was written against {FLOOR}"
    assert not bad, "keyed on a pathway that may be a view:\n" + "\n".join(bad)


def test_the_scan_sees_a_registry_keyed_on_a_view() -> None:
    """The check reads what it claims to: a fixture keyed on the bare name fails."""
    tree = ast.parse(
        "import weakref\n_R = weakref.WeakKeyDictionary()\n"
        "def f(emit):\n    return _R.get(emit)\n"
    )
    assert _registries(tree) == {"_R"}
    call = next(n for n in ast.walk(tree) if isinstance(n, ast.Call) and
                isinstance(n.func, ast.Attribute) and n.func.attr == "get")
    assert not _keyed_on_the_real_pathway(call.args[0])
