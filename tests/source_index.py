"""One cached view of this repo's source, shared by every census test in a run.

**Use this instead of ``ast.parse(path.read_text())`` in a census test.** Some
thirty tests here read `packages/`, and most of them parsed and walked every
file in it independently — 193 files, ~5.6 MB, ~1 s per whole-tree pass — so
the suite's cost grew with *tests × code*. Through this module each file is
read, parsed and walked **once per session**, whichever test asks first:

    from tests.source_index import cached_walk, source_ast, source_nodes, source_text

    for path in sorted(PACKAGES.rglob("*.py")):
        for node in source_nodes(path):      # == ast.walk(ast.parse(text))
            ...

| instead of                                  | call                             |
|---------------------------------------------|----------------------------------|
| ``path.read_text()``                        | ``source_text(path)``            |
| ``ast.parse(path.read_text())``             | ``source_ast(path)``             |
| ``ast.walk(ast.parse(path.read_text()))``   | ``source_nodes(path)``           |
| ``ast.parse(text)`` of a file's text        | ``parse_source(text)``           |
| ``ast.walk(node)``                          | ``cached_walk(node)``            |
| ``ast.get_source_segment(text, node)``      | ``source_segment(path, node)``   |

What it does **not** change, on purpose:

* **The census still reads the tree as it is now.** Nothing is precomputed at
  import or collection; a file is read the first time a test asks for it, and
  a cached text is re-validated against the file's ``(mtime_ns, size)`` on
  every call, so an edit made mid-run is re-read rather than served stale.
* **Only files inside this repository are cached by path.** A path elsewhere —
  a ``tmp_path`` tree a test plants a violation in — is re-read on every call,
  so a test that rewrites its own fixture file sees the rewrite.
* **A parse is keyed by the TEXT, not by the path**, so two files (or a file
  and a planted copy) with different text can never share a tree.
* **The globbing stays in the test.** Which files a census reads is part of
  what it asserts; this module only answers "what does this file say".

⛔ **The returned objects are SHARED. Never mutate them** — no attribute
writes on a node, no ``NodeTransformer``, no edits to a ``body`` list. A
mutation would be seen by every later census in the run. If a test must
rewrite a tree, ``copy.deepcopy(source_ast(path))`` first.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKAGES = REPO_ROOT / "packages"

# resolved path -> ((mtime_ns, size), text)
_TEXT: dict[Path, tuple[tuple[int, int], str]] = {}
# text -> tree / lines. Keyed by the text itself, so a stale entry is impossible.
_AST: dict[str, ast.Module] = {}
_LINES: dict[str, list[str]] = {}
# id(node) -> (node, every node under it in ast.walk order). The entry holds the
# node itself, so its id cannot be reused while the entry exists.
_WALKED: dict[int, tuple[ast.AST, tuple[ast.AST, ...]]] = {}
_MEMO_KINDS = (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)


def source_text(path: Path) -> str:
    """``path.read_text(encoding="utf-8")``, cached for files in this repo."""
    resolved = path.resolve()
    if not resolved.is_relative_to(REPO_ROOT):
        return path.read_text(encoding="utf-8")
    st = resolved.stat()
    stamp = (st.st_mtime_ns, st.st_size)
    hit = _TEXT.get(resolved)
    if hit is None or hit[0] != stamp:
        hit = (stamp, resolved.read_text(encoding="utf-8"))
        _TEXT[resolved] = hit
    return hit[1]


def parse_source(text: str) -> ast.Module:
    """``ast.parse(text)``, cached by the text. A ``SyntaxError`` is raised, not
    cached. **Do not mutate the result.**"""
    tree = _AST.get(text)
    if tree is None:
        tree = ast.parse(text)
        _AST[text] = tree
    return tree


def source_ast(path: Path) -> ast.Module:
    """``ast.parse(path.read_text())``, cached. **Do not mutate the result.**"""
    return parse_source(source_text(path))


def source_nodes(path: Path) -> tuple[ast.AST, ...]:
    """Every node of the file, in ``ast.walk`` order, cached."""
    return _walked(source_ast(path))


def _walked(node: ast.AST) -> tuple[ast.AST, ...]:
    hit = _WALKED.get(id(node))
    if hit is None or hit[0] is not node:
        hit = (node, tuple(ast.walk(node)))
        _WALKED[id(node)] = hit
    return hit[1]


def cached_walk(node: ast.AST) -> Iterator[ast.AST]:
    """A drop-in for ``ast.walk``: the same nodes, in the same order.

    A module, class or function is walked once and the result kept — census
    tests walk the same function bodies over and over, one predicate each. Any
    other node is walked live, exactly as ``ast.walk`` would (memoising every
    expression would cost memory for no gain). **Do not mutate the tree.**"""
    if isinstance(node, _MEMO_KINDS):
        return iter(_walked(node))
    return ast.walk(node)


def source_segment(path: Path, node: ast.AST) -> str | None:
    """``ast.get_source_segment(source_text(path), node)`` without re-splitting
    the whole file on every call, which made it the third-largest cost in a
    census profile. Same result, including ``None`` for a node with no
    location; the logic is the stdlib's, ``padded=False``."""
    try:
        if node.end_lineno is None or node.end_col_offset is None:  # type: ignore[attr-defined]
            return None
        lineno = node.lineno - 1  # type: ignore[attr-defined]
        end_lineno = node.end_lineno - 1  # type: ignore[attr-defined]
        col_offset = node.col_offset  # type: ignore[attr-defined]
        end_col_offset = node.end_col_offset  # type: ignore[attr-defined]
    except AttributeError:
        return None
    lines = _lines(source_text(path))
    if end_lineno == lineno:
        return lines[lineno].encode()[col_offset:end_col_offset].decode()
    first = lines[lineno].encode()[col_offset:].decode()
    last = lines[end_lineno].encode()[:end_col_offset].decode()
    return "".join([first, *lines[lineno + 1:end_lineno], last])


# The split `ast.get_source_segment` performs (the stdlib's `_splitlines_no_ff`,
# same pattern): keep line endings, split on \r\n, \r and \n, but not on \f.
_LINE = re.compile(r"(.*?(?:\r\n|\n|\r|$))")


def _lines(text: str) -> list[str]:
    lines = _LINES.get(text)
    if lines is None:
        lines = [m[0] for m in _LINE.finditer(text)]
        _LINES[text] = lines
    return lines
