"""B-466's gate: no site decides the peer's own act from who the author is.

Core §5.2: the dispatch's authority is three-valued and *"supplied
explicitly, never inferred"*; §6.2: the peer's own acts *"are an explicit
state of the dispatch, never a null capability"*. py reads that state through
:func:`entity_core.handlers.context.peer_own_act` (no capability **and**
``origin=PEER``). The defect B-466 names at every site is one shape — **an
act taken as the peer's own because its AUTHOR is the local peer** — and py
had it twice: ``registry._is_operator`` (``remote_peer_id ==
local_peer_id``) and ``signature._is_the_peers_own`` (``author_identity_hash
== create_identity_entity(keypair)…``, written across three lines).

Modelled on go's ``TestNoNewOwnActIsReadFromTheAuthor``
(``cmd/internal/hygiene/absent_principal_test.go``), read for its contract
and not copied: a list of the sites that compare an author with the local
peer, each with the reason it is not an own-act decision, which **fails on a
new one** and **fails on a listed one that no longer compares** (a ledger
that can only shrink).

⚠ **It parses, it does not grep.** signature.py's shape spanned three lines,
and a line scan reads none of them as a comparison. Two forms are matched:

- **inline** — a ``==``/``!=`` whose one side names an author (``author…``,
  ``remote_peer_id``, ``remote_identity…``) and whose other side names this
  peer (``local_peer_id``, ``local_identity…``, ``self.peer_id``,
  ``keypair``, ``_get_local_identity_hash``);
- **helper** — a call whose *positional* arguments name both, as go's
  ``AtCallersRequest(hctx.AuthorHash, hctx.LocalIdentityHash)``. Keyword
  arguments are not read: every context constructor passes
  ``local_peer_id=`` beside ``remote_peer_id=``, and naming fields is not
  comparing them.

Both forms are proven on fixtures first, so a scan that stops matching fails
rather than reporting clean.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from tests.source_index import source_ast

ROOT = Path(__file__).resolve().parents[2]
SOURCES = sorted((ROOT / "packages").glob("*/src/**/*.py"))

AUTHOR = re.compile(r"\b(author\w*|remote_peer_id|remote_identity\w*)\b")
LOCAL = re.compile(
    r"\b(local_peer_id|local_identity\w*|_get_local_identity_hash|_?keypair)\b"
    r"|\bself\.peer_id\b",
)

#: ``path:function`` → why the comparison there is not the peer's own act.
#: Each is a ratchet: remove it when the site stops comparing.
LISTED: dict[str, str] = {
    "entity_handlers/capability.py:_handle_delegate": (
        "§6.2 `delegate` is same-peer only: a remote caller is answered "
        "`501 unsupported_operation`. Not a skipped bound — `delegate` always "
        "runs under the caller's presented capability (the parent it holds "
        "directly, the subset check), whoever the author is. go lists its "
        "`delegate` gate for the same reason."
    ),
    "entity_core/peer/liveness.py:write_peer_status": (
        "§9.1 R6-f: no liveness entity keyed by this peer's own id. "
        "Observability, decides no authority."
    ),
    "entity_core/peer/remote.py:_persist_session": (
        "§9.1 R6-f: no session record for a connection to this peer itself. "
        "Observability, decides no authority."
    ),
}


def _names_author(node: ast.AST) -> bool:
    return bool(AUTHOR.search(ast.unparse(node)))


def _names_local(node: ast.AST) -> bool:
    return bool(LOCAL.search(ast.unparse(node)))


def _pairs(nodes: list[ast.AST]) -> bool:
    return any(
        _names_author(a) and _names_local(b) and not _names_local(a)
        for a in nodes for b in nodes if a is not b
    )


def author_keyed(tree: ast.AST) -> list[tuple[int, str]]:
    """Every ``(line, function)`` in ``tree`` that compares an author with the
    local peer, inline or through a helper's positional arguments."""
    hits: list[tuple[int, str]] = []

    def walk(node: ast.AST, fn: str) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn = node.name
        if isinstance(node, ast.Compare) and any(
            isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops
        ):
            if _pairs([node.left, *node.comparators]):
                hits.append((node.lineno, fn))
        elif isinstance(node, ast.Call) and len(node.args) >= 2:
            if _pairs(list(node.args)):
                hits.append((node.lineno, fn))
        for child in ast.iter_child_nodes(node):
            walk(child, fn)

    walk(tree, "<module>")
    return hits


def _key(path: Path, fn: str) -> str:
    rel = path.relative_to(ROOT / "packages")
    # packages/<dist>/src/<import_name>/… → <import_name>/…
    parts = rel.parts[2:]
    return "/".join(parts) + f":{fn}"


def test_the_shapes_match_their_own_fixtures() -> None:
    """If a shape stops matching here, the scan below cannot see a site."""
    for src in (
        "if ctx.remote_peer_id == ctx.local_peer_id:\n    pass",
        "def _is_operator(ctx):\n    return ctx.remote_peer_id == ctx.local_peer_id",
        # signature.py's shape, three lines.
        "x = bytes(ctx.author_identity_hash) == (\n"
        "    create_identity_entity(ctx.keypair).compute_hash()\n)",
        "if author_peer_id != self.peer_id:\n    pass",
        "if session.remote_peer_id == self._keypair.peer_id:\n    pass",
        # The helper form.
        "if at_callers_request(ctx.author_identity_hash, ctx.local_identity_hash):\n    pass",
        "own = hash_equals(author_hash, local_identity_hash)",
    ):
        assert author_keyed(ast.parse(src)), src
    for src in (
        "if peer_own_act(ctx):\n    pass",
        "if hash_equals(signer, author_hash):\n    pass",
        "if grantee_peer != self.peer_id:\n    pass",
        "if target_peer != local_peer_id:\n    pass",
        "ctx = HandlerContext(local_peer_id=self.peer_id, remote_peer_id=author)",
    ):
        assert not author_keyed(ast.parse(src)), src


def test_no_new_own_act_is_read_from_the_author() -> None:
    assert SOURCES, "scanned no files: the scan did not run"
    seen: dict[str, list[int]] = {}
    for path in SOURCES:
        for line, fn in author_keyed(source_ast(path)):
            seen.setdefault(_key(path, fn), []).append(line)

    new = sorted(f"{k} (line {', '.join(map(str, v))})" for k, v in seen.items() if k not in LISTED)
    stale = sorted(k for k in LISTED if k not in seen)
    assert not new, (
        "the peer's own act read from the author — read it from the dispatch "
        "(`peer_own_act(ctx)`) and bound the act unless that state holds "
        "(B-466, core §5.2, §6.2); or, if the comparison decides no own act, "
        "list it with its reason:\n  " + "\n  ".join(new)
    )
    assert not stale, (
        "listed sites that no longer compare an author with this peer — "
        "remove them:\n  " + "\n  ".join(stale)
    )
