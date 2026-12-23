"""Core `-G` Amendment 1, G4, at the substitute consult: the consult is
decided by ``check_permission``'s loop, and the matched entry's constraints
are applied to it — never a selector of the handler's own.

``PROPOSAL-POST-0.8.4-G-A-GRANT-SCOPED-AWAY-FROM-THIS-PEER-AUTHORIZES-NONE-OF-ITS-PATHS``
§10.2: *"Any further decision a handler makes from the caller's grants — … a
secondary operation such as a consult — is made by `check_permission`,
`check_grant_covers` or `check_path_permission`, never by matching grant
fields itself."*

``_find_consult_grants`` returned every matching entry, selected entries by
their ``source_peer_id`` constraint, and the chain unioned their
``substitute_types``. Not reachable on py's wire (the content handler does not
invoke the chain), so these rows are in process. Found by the independent
review of arch ``ROUTING-2026-12-07-f``'s pass at py.
"""

from __future__ import annotations

from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.peer import PeerBuilder
from entity_handlers.substitute.chain import (
    _find_consult_grants,
    _grant_permits_substitute_type,
)
from tests.substitute_declarations import consult_declarations

CLAIMED = b"\x00" + b"\x11" * 32
OTHER = b"\x00" + b"\x22" * 32


@pytest.fixture
def peer():
    return PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()


def _entry(**constraints: Any) -> dict[str, Any]:
    g: dict[str, Any] = {"handlers": {"include": ["system/substitute/sources"]},
                         "operations": {"include": ["consult"]},
                         "resources": {"include": ["*"]}}
    if constraints:
        g["constraints"] = constraints
    return g


def _consult(peer, grants: list[dict[str, Any]]) -> list[dict[str, Any]]:
    ctx = HandlerContext(
        local_peer_id=peer.peer_id,
        remote_peer_id=peer.peer_id,
        handler_grant={"grants": []},
        caller_capability={"type": "system/capability/token", "data": {"grants": grants}},
        handler_pattern="system/content",
        emit_pathway=peer.emit_pathway,
        resource_targets=["app/x"],
        caller_capability_granter_peer_id=peer.peer_id,
        # Not the built peer's resolver: it declares neither key for the
        # consult's handler (tests/substitute_declarations.py).
        constraint_keys_for=consult_declarations,
    )
    return _find_consult_grants(ctx, CLAIMED, now_ms=0)


def _permits(matched: list[dict[str, Any]], substitute_type: str) -> bool:
    return any(_grant_permits_substitute_type(g, substitute_type) for g in matched)


def test_the_consult_applies_one_entry_never_a_union(peer) -> None:
    """A (first) permits type ``x``; B permits ``y``. The consult matched A,
    so ``y`` is not permitted. Red against the old selector, which returned
    both entries and permitted their union."""
    matched = _consult(peer, [_entry(substitute_types=["x"]),
                              _entry(substitute_types=["y"])])
    assert len(matched) == 1
    assert _permits(matched, "x")
    assert not _permits(matched, "y")


def test_control_the_first_entry_decides(peer) -> None:
    matched = _consult(peer, [_entry(substitute_types=["y"]),
                              _entry(substitute_types=["x"])])
    assert _permits(matched, "y") and not _permits(matched, "x")


def test_the_matched_entrys_source_constraint_is_applied_not_selected_on(peer) -> None:
    """A (first) is constrained to another source; B is unconstrained. The
    entry the consult matched is A, and its constraint refuses the claimed
    source. The old selector skipped A on its constraint and consulted
    under B."""
    assert _consult(peer, [_entry(source_peer_id=OTHER), _entry()]) == []


def test_control_the_matched_entry_names_the_claimed_source(peer) -> None:
    assert len(_consult(peer, [_entry(source_peer_id=CLAIMED), _entry()])) == 1
    assert len(_consult(peer, [_entry(), _entry(source_peer_id=OTHER)])) == 1
