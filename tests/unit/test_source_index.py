"""`tests/source_index.py` answers exactly what the calls it replaces answered.

Thirty census tests read the source tree through it, so a divergence here
would not show as one red row: it would show as every census going quietly
blind, or quietly stale. Each row pins one equivalence against the stdlib, or
one way a cache could serve an answer the file no longer gives.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from tests import source_index
from tests.source_index import (
    PACKAGES,
    cached_walk,
    parse_source,
    source_ast,
    source_nodes,
    source_segment,
    source_text,
)

#: The largest file in the tree, plus one from each package. Not every file:
#: re-parsing the whole tree here would spend the time this module saves.
SAMPLES = [
    PACKAGES / "entity-core" / "src" / "entity_core" / "peer" / "peer.py",
    PACKAGES / "entity-handlers" / "src" / "entity_handlers" / "tree.py",
    PACKAGES / "entity-sdk" / "src" / "entity_sdk" / "client.py",
    PACKAGES / "entity-cli" / "src" / "entity_cli" / "main.py",
]

#: A source whose line structure the segment split must get right: CRLF, a
#: lone CR, a form feed (not a line break to the parser) and non-ASCII text
#: (columns are UTF-8 byte offsets).
AWKWARD = (
    'def f(a):\r\n    return "é" + a\r\n'
    "\x0c\n"
    "def g(\n    b,\n):\r    return [b,\n            'ü']\n"
    "x = {'k': 'ß', 'v': g(f('z'))}\n"
)


@pytest.mark.parametrize("path", SAMPLES, ids=lambda p: p.name)
def test_the_tree_is_the_stdlib_tree(path: Path) -> None:
    fresh = ast.parse(path.read_text(encoding="utf-8"))
    assert ast.dump(source_ast(path), include_attributes=True) == ast.dump(
        fresh, include_attributes=True
    )


@pytest.mark.parametrize("path", SAMPLES, ids=lambda p: p.name)
def test_the_nodes_are_ast_walk_in_ast_walk_order(path: Path) -> None:
    tree = source_ast(path)
    assert source_nodes(path) == tuple(ast.walk(tree))
    assert list(cached_walk(tree)) == list(ast.walk(tree))
    for fn in (n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)):
        assert list(cached_walk(fn)) == list(ast.walk(fn))
        break


def test_cached_walk_of_an_expression_is_ast_walk() -> None:
    expr = ast.parse("a + f(b, [c])").body[0]
    assert [type(n) for n in cached_walk(expr)] == [type(n) for n in ast.walk(expr)]


def test_the_segment_is_get_source_segment(tmp_path: Path) -> None:
    awkward = tmp_path / "awkward.py"
    awkward.write_bytes(AWKWARD.encode())
    # Every node of the awkward source; only the definitions of a real file
    # (the stdlib re-splits the whole file per call, which is the cost replaced).
    defs = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    for path, wanted in ((awkward, ast.AST), (SAMPLES[1], defs)):
        text = source_text(path)
        for node in ast.walk(parse_source(text)):
            if not isinstance(node, wanted):
                continue
            assert source_segment(path, node) == ast.get_source_segment(text, node), (
                f"{path.name}: {type(node).__name__} at {getattr(node, 'lineno', None)}"
            )


def test_a_node_with_no_location_has_no_segment() -> None:
    assert source_segment(SAMPLES[1], ast.Name(id="x")) is None


def test_an_edit_inside_the_repo_is_read_not_served_stale(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cached file that changes is re-read: the cache key includes the size,
    so a rewrite of a different length can never be served from a stale entry."""
    monkeypatch.setattr(source_index, "REPO_ROOT", tmp_path.resolve())
    f = tmp_path / "m.py"
    f.write_text("A = 1\n")
    assert source_text(f) == "A = 1\n"
    assert f.resolve() in source_index._TEXT, "a file inside the root is cached"
    f.write_text("A = 1\nB = 2\n")
    assert source_text(f) == "A = 1\nB = 2\n"
    assert [t.id for t in ast.walk(source_ast(f)) if isinstance(t, ast.Name)] == ["A", "B"]


def test_a_file_outside_the_repo_is_never_cached(tmp_path: Path) -> None:
    f = tmp_path / "planted.py"
    f.write_text("X = 1\n")
    assert source_text(f) == "X = 1\n"
    assert f.resolve() not in source_index._TEXT
    f.write_text("Y = 2\n")  # same length: a stat-keyed cache could miss this
    assert source_text(f) == "Y = 2\n"


def test_a_syntax_error_is_raised_and_not_cached() -> None:
    with pytest.raises(SyntaxError):
        parse_source("def (:\n")
    assert "def (:\n" not in source_index._AST
