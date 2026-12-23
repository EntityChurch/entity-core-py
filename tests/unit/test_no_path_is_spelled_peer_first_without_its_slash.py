"""No source spells a path as ``{peer…}/…`` without its leading slash.

Cut D item D-5 (arch `ROUTING-2026-11-09-a-entity-core-go-cut-b-is-closed-eight-readings-are-ruled-create-quorum-loses-its-seed-and-the-chain-check-walks-once`
§2.7): *a path is absolute iff it begins with `/`.* ``EntityTree.normalize_uri``
used to decode a peer-id-shaped first segment as a namespace, and **three
runtime sites and twenty-two test fixtures** were written against that guess —
the §3.5 signature pointer builder among them, so removing the guess put every
pointer under the local namespace. A suite run caught them only because each
one happened to be on a tested path.

So the shape is a gate rather than a memory entry: an f-string whose first
part interpolates a name containing ``peer`` (or ``signer``/``granter``) and
whose next literal starts with ``/`` is a path spelled peer-first with no
slash. Under the ruled rule it means ``/{local}/{peer}/…``, which is almost
never what its author meant.

The ledger is two-directional: an entry for a site that no longer exists
fails too.
"""

from __future__ import annotations

import ast
from pathlib import Path

from tests.source_index import cached_walk, source_ast

_PACKAGES = Path(__file__).resolve().parents[2] / "packages"
_NAMES = ("peer", "signer", "granter")

#: ``(relative file, enclosing function) -> why the slashless prefix is right``
_LEDGER: dict[tuple[str, str], str] = {
    ("entity-handlers/src/entity_handlers/role.py", "_peer_relative"): (
        "a startswith() test on a path whose leading `/` was removed two lines "
        "earlier, only for an absolute input — the prefix is compared, never "
        "resolved"
    ),
    ("entity-handlers/src/entity_handlers/identity.py", "_bare_path"): (
        "a startswith() test on `normalize_uri(uri).lstrip('/')`, which is "
        "absolute before the strip — compared, never resolved"
    ),
}


def _is_peer_name(node: ast.AST) -> bool:
    """A value that names a peer — not a path constant that mentions one
    (``PEER_STATUS_PATH_PREFIX`` is a relative path, rightly slashless)."""
    text = ast.unparse(node).lower()
    if any(word in text for word in ("prefix", "root", "path")):
        return False
    return any(n in text for n in _NAMES)


def _sites() -> set[tuple[str, str, int]]:
    found: set[tuple[str, str, int]] = set()
    for path in sorted(_PACKAGES.rglob("*.py")):
        rel = str(path.relative_to(_PACKAGES))
        tree = source_ast(path)
        for func in cached_walk(tree):
            if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for node in cached_walk(func):
                if not isinstance(node, ast.JoinedStr) or len(node.values) < 2:
                    continue
                head, nxt = node.values[0], node.values[1]
                if (
                    isinstance(head, ast.FormattedValue)
                    and _is_peer_name(head.value)
                    and isinstance(nxt, ast.Constant)
                    and isinstance(nxt.value, str)
                    and nxt.value.startswith("/")
                ):
                    found.add((rel, func.name, node.lineno))
    return found


def test_no_path_is_spelled_peer_first_without_its_slash():
    unledgered = sorted(
        s for s in _sites() if (s[0], s[1]) not in _LEDGER
    )
    assert not unledgered, (
        "a path is spelled `{peer}/…` with no leading `/`, which now means "
        "`/{local}/{peer}/…` (D-5). Write `/{peer}/…`, or ledger the site with "
        f"the reason the prefix is only compared: {unledgered}"
    )


def test_the_ledger_does_not_overstate_reality():
    present = {(s[0], s[1]) for s in _sites()}
    stale = sorted(set(_LEDGER) - present)
    assert not stale, f"ledgered sites nobody has any more: {stale}"
