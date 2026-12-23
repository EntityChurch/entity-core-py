"""Gate: every subset check in the handler tier names its frames, or is ledgered.

⛔ **X-12 was six sites each choosing a frame** (POST-0.8.3.31-A §1): `request`
read both sides locally, `configure` and `register` both in the caller's
granter's frame, ROLE's RL2 both locally, IDENTITY `configure` compared nothing.
Every one called a correct primitive — :func:`is_attenuated` already took
per-side frames — and omitted the arguments, which defaulted to the local
frame without a word. A default that is right for one caller and an escalation
for the next is not a default; it is a decision nobody made.

So a call in `entity_handlers` either passes ``parent_granter_peer_id`` (and so
says whose frame the parent is read in), goes through
:func:`mint_within_presented` (§5.5a surface 4), or sits in the ledger below
with the rule that makes local-both correct there. The ledger is a ratchet in
both directions: an entry that no longer matches a call fails too.
"""

from __future__ import annotations

import ast
from pathlib import Path

from tests.source_index import source_ast

ROOT = Path(__file__).resolve().parents[2] / "packages" / "entity-handlers" / "src"

#: (module, enclosing function) -> why both sides are read in the local frame.
LEDGER = {
    ("entity_handlers/capability.py", "_grants_subset"):
        "delegate (bounded by its parent link, §5.5a surface 2 — not a mint "
        "under surface 4, E3) and the policy ceiling (the peer's own stored "
        "authority, read locally, §1.3 item 6)",
    ("entity_handlers/role.py", "_handle_delegate"):
        "ROLE delegate compares a role scope with the delegator's ROLE-DERIVED "
        "grants, which this peer signed: local on both sides",
}

_CHECKED = {"is_attenuated", "grant_covered_by", "grant_subset"}


def _calls():
    for path in sorted(ROOT.rglob("*.py")):
        rel = path.relative_to(ROOT).as_posix()
        tree = source_ast(path)
        stack: list[str] = []

        def visit(node, stack=stack, rel=rel):
            is_fn = isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            if is_fn:
                stack.append(node.name)
            if isinstance(node, ast.Call):
                name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
                if name in _CHECKED:
                    kws = {k.arg for k in node.keywords}
                    yield rel, (stack[0] if stack else "<module>"), node.lineno, kws
            for child in ast.iter_child_nodes(node):
                yield from visit(child)
            if is_fn:
                stack.pop()

        yield from visit(tree)


def test_every_subset_check_names_its_frames_or_is_ledgered() -> None:
    unframed = [
        (rel, fn, line) for rel, fn, line, kws in _calls()
        if "parent_granter_peer_id" not in kws and (rel, fn) not in LEDGER
    ]
    assert not unframed, (
        "a subset check that names no frame reads the parent locally by default "
        "— X-12's defect. Pass child/parent_granter_peer_id, use "
        f"mint_within_presented, or ledger it with its rule: {unframed}"
    )


def test_every_ledger_entry_still_matches_an_unframed_call() -> None:
    live = {
        (rel, fn) for rel, fn, _line, kws in _calls()
        if "parent_granter_peer_id" not in kws
    }
    stale = set(LEDGER) - live
    assert not stale, f"ledger entries with no unframed call left — delete them: {stale}"
