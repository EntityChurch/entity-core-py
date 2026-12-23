"""`entity-core start` installs its stop handlers before the listener opens.

A signal that arrives once the port answers and before the handlers are
installed meets Python's default SIGINT disposition, and the peer dies `-2`
with nothing stopped. `test_sigint_still_shuts_down_cleanly` sends SIGINT the
moment the port answers and hit that window twice (2026-12-01, 2026-12-11)
while the handlers sat about 250 lines below `peer.start`. A timing row cannot
show a window is gone; the order in `cmd_start` can.
"""

from __future__ import annotations

import ast
from pathlib import Path

MAIN = Path(__file__).resolve().parents[2] / "packages/entity-cli/src/entity_cli/main.py"

#: Every call in `cmd_start` that opens a listener.
LISTENERS = {"start", "start_websocket", "start_http", "start_http_poll"}


def _cmd_start() -> ast.AsyncFunctionDef:
    tree = ast.parse(MAIN.read_text(encoding="utf-8"))
    return next(
        n for n in ast.walk(tree)
        if isinstance(n, ast.AsyncFunctionDef) and n.name == "cmd_start"
    )


def _lines(fn: ast.AST, attr_names: set[str], owner: str | None = None) -> list[int]:
    out = []
    for n in ast.walk(fn):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) \
                and n.func.attr in attr_names \
                and (owner is None or ast.unparse(n.func.value) == owner):
            out.append(n.lineno)
    return out


def test_the_stop_handlers_are_installed_before_any_listener_opens() -> None:
    fn = _cmd_start()
    handlers = _lines(fn, {"add_signal_handler"})
    listeners = _lines(fn, LISTENERS, owner="peer")
    assert handlers, "cmd_start installs no signal handler"
    assert listeners, "the scan found no listener in cmd_start"
    assert max(handlers) < min(listeners), (
        f"a signal handler is installed at line {max(handlers)}, after the first "
        f"listener opens at line {min(listeners)}"
    )
