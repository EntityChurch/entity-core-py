"""§5.6's undeclared-constraint skip at compute's grant-entry readers.

*"The skip is in every function that decides from a grant entry for a handler
`[MUST]`"*. compute's tree read and write (`EvalContext._check_caller_path`,
the principal and the serve bound), `compute/apply`'s target check and
`install`'s audit passed no `declared_constraint_keys`, and `None` means *do
not skip*, so an entry carrying a constraint its target handler does not
declare was read as unconstrained. Found by the -08-u pass's sweep, which left
these ten sites owed in `test_every_grant_entry_reader_names_its_declarations`
while compute was being changed; that gate now holds every call site, and these
rows hold the behaviour.
"""

from __future__ import annotations

from typing import Any

from entity_core.crypto.identity import Keypair
from entity_core.storage.content_store import ContentStore
from entity_core.storage.entity_tree import EntityTree
from entity_handlers.compute import EvalContext, _target_declarations

K = "k_undeclared"
LOCAL = Keypair.generate().peer_id
REMOTE = Keypair.generate().peer_id


def _cap(*, constrained: bool) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "handlers": {"include": ["system/tree"]},
        "resources": {"include": ["data/*"]},
        "operations": {"include": ["get", "put"]},
    }
    if constrained:
        entry["constraints"] = {K: 1}
    return {"grants": [entry]}


def _ctx(capability: dict, resolver: Any) -> EvalContext:
    return EvalContext(
        content_store=ContentStore(),
        entity_tree=EntityTree(local_peer_id=LOCAL),
        local_peer_id=LOCAL,
        capability=capability,
        constraint_keys_for=resolver,
    )


def _declares(pattern: str):
    return lambda p: frozenset({K}) if p == pattern else frozenset()


def test_an_entry_with_an_undeclared_constraint_reads_and_writes_nothing():
    ctx = _ctx(_cap(constrained=True), lambda _p: frozenset())
    assert not ctx.check_read_permission("data/x")
    assert not ctx.check_write_permission("data/x")


def test_no_resolver_fails_closed():
    ctx = _ctx(_cap(constrained=True), None)
    assert not ctx.check_read_permission("data/x")


def test_control_the_tree_handler_declaring_the_key_admits_it():
    ctx = _ctx(_cap(constrained=True), _declares("system/tree"))
    assert ctx.check_read_permission("data/x")
    assert ctx.check_write_permission("data/x")


def test_control_compute_declaring_it_does_not_admit_a_tree_read():
    """The declarations are the target's (`system/tree`), not compute's own."""
    ctx = _ctx(_cap(constrained=True), _declares("system/compute"))
    assert not ctx.check_read_permission("data/x")


def test_control_an_unconstrained_entry_is_unaffected():
    ctx = _ctx(_cap(constrained=False), lambda _p: frozenset())
    assert ctx.check_read_permission("data/x")


def test_the_serve_bound_skips_too():
    ctx = _ctx(_cap(constrained=False), lambda _p: frozenset())
    ctx.serve_bound = _cap(constrained=True)
    assert not ctx.check_read_permission("data/x")


def test_a_target_declares_its_own_keys_and_a_remote_one_none():
    ctx = _ctx(_cap(constrained=False), _declares("system/tree"))
    assert _target_declarations(ctx, "system/tree") == frozenset({K})
    assert _target_declarations(ctx, f"/{LOCAL}/system/tree") == frozenset({K})
    assert _target_declarations(ctx, f"/{REMOTE}/system/tree") == frozenset()
