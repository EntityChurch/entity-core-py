"""`entity_handlers.type_analysis` — the analysis operations' `extends` walk.

go `-10-b` §5 item 1: a stored `extends` cycle ended go's peer, because a
walk over `extends` had no seen-set and no bound. The walk here had a
seen-set, keyed on each definition's own ``data.name`` — which a stored
definition need not carry, or carry as text. A cycle of such definitions
was a loop with nothing to stop it: ``compare``, ``compatible``, ``converge``
and ``reconcile`` never returned, and the walk is synchronous, so the peer's
event loop stopped with it.

The rows drive the walk with a resolver that counts its lookups and refuses
past a ceiling no terminating walk reaches, so a walk that does not end fails
here instead of hanging the suite.
"""

from __future__ import annotations

from typing import Any

import pytest

from entity_handlers.type_analysis import (
    _effective_fields,
    op_compare,
    op_compatible,
    op_converge,
    op_reconcile,
)

#: No walk over a handful of stored definitions needs this many lookups.
CEILING = 10_000


def _resolver(store: dict[str, dict[str, Any]]):
    calls = {"n": 0}

    def resolve(name: str) -> dict[str, Any] | None:
        calls["n"] += 1
        if calls["n"] > CEILING:
            raise AssertionError(
                f"{CEILING} lookups: the `extends` walk does not terminate on a stored cycle"
            )
        return store.get(name)

    return resolve


#: Two definitions extending each other, neither carrying a text `name`.
NAMELESS_CYCLE = {
    "app/a": {"extends": "app/b", "fields": {"x": {"type_ref": "primitive/uint"}}},
    "app/b": {"name": 7, "extends": "app/a", "fields": {"y": {"type_ref": "primitive/string"}}},
}


def test_the_walk_terminates_on_a_cycle_of_definitions_with_no_text_name() -> None:
    fields = _effective_fields(NAMELESS_CYCLE["app/a"], _resolver(NAMELESS_CYCLE))
    assert set(fields) == {"x", "y"}


@pytest.mark.parametrize("op", [
    lambda r: op_compare("app/a", "app/b", resolve=r),
    lambda r: op_compatible("app/a", "app/b", "bidirectional", resolve=r),
    lambda r: op_converge(["app/a", "app/b"], resolve=r),
    lambda r: op_reconcile(["app/a", "app/b"], strategy="union", resolve=r),
], ids=["compare", "compatible", "converge", "reconcile"])
def test_every_analysis_operation_answers_over_the_cycle(op) -> None:
    assert op(_resolver(NAMELESS_CYCLE)) is not None


def test_control_a_named_chain_unions_parent_to_child() -> None:
    store = {
        "app/base": {"name": "app/base", "fields": {"x": {"type_ref": "primitive/uint"}}},
        "app/child": {
            "name": "app/child", "extends": "app/base",
            "fields": {"x": {"type_ref": "primitive/int"}, "y": {"type_ref": "primitive/bool"}},
        },
    }
    fields = _effective_fields(store["app/child"], _resolver(store))
    assert fields == {
        "x": {"type_ref": "primitive/int"},  # the child's spec wins
        "y": {"type_ref": "primitive/bool"},
    }
