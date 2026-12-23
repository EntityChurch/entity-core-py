"""Only `accept_response` may end a wait on a response (§3.3).

py waited on responses in two places. The dialer's reader loop ran §3.3's caller
test; the serving loop's reentry demux, one module away, popped its slot by
`request_id` and resolved the Future with whatever arrived, so an unsigned forgery
ended the wait (go `-09-b` G-09b-4). The test was right where it existed; the
defect was a second place that resolved a wait without it.

So the census is of the act, not of the test: a Future resolved with a value
anywhere in the packages outside `entity_core.protocol.signed_response` is a
second road to an accepted response, and fails here. A Future failed with an
exception (`set_exception`, a connection that closed) is not an acceptance and is
not counted.
"""

from __future__ import annotations

import ast
from pathlib import Path

from tests.source_index import cached_walk, source_ast

PACKAGES = Path(__file__).resolve().parents[2] / "packages"
THE_ONE = "entity-core/src/entity_core/protocol/signed_response.py"


def _set_result_calls() -> list[str]:
    found = []
    for path in sorted(PACKAGES.glob("*/src/**/*.py")):
        tree = source_ast(path)
        for node in cached_walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "set_result"
            ):
                found.append(f"{path.relative_to(PACKAGES)}:{node.lineno}")
    return found


def test_only_accept_response_resolves_a_wait() -> None:
    calls = _set_result_calls()
    assert any(c.startswith(THE_ONE + ":") for c in calls), (
        "the census does not see accept_response's own set_result, so it "
        f"cannot see anything: {calls}"
    )
    others = [c for c in calls if not c.startswith(THE_ONE + ":")]
    assert not others, (
        f"{others} resolve a Future outside signed_response.accept_response. "
        "If it ends a wait on a response, route it through accept_response, "
        "which runs §3.3's caller test; the serving loop's reentry demux was "
        "this shape and accepted an unsigned forgery (go -09-b G-09b-4). If it "
        "is not a response wait, narrow this census to say why, by name."
    )
