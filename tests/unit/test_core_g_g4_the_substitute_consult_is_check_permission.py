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

**Core `-P` DRAFT 4 / SUBSTITUTE 1.6 §8 move what these measure.** Each source
the chain consults is its own access; its authorizing entry is the first
PASSING entry that ADMITS its publisher and its type. ``_find_consult_grants``
now returns the passing entries that admit the publisher, and
``_consult_entry`` picks one per source. G4's *"one entry, never a union"*
stands; its *"the first entry decides"* control is what `-P` overturns.
"""

from __future__ import annotations

from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.peer import PeerBuilder
from entity_handlers.substitute.chain import (
    _consult_entry,
    _find_consult_grants,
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


def _authorizes(passing: list[dict[str, Any]], substitute_type: str,
                publisher: bytes = CLAIMED) -> dict[str, Any] | None:
    return _consult_entry(passing, publisher, substitute_type)


def test_the_consult_applies_one_entry_never_a_union(peer) -> None:
    """A names the claimed publisher and type ``x``; B names another
    publisher and type ``y``. A source of type ``y`` for the claimed
    publisher is admitted by NEITHER: A refuses the type, B the publisher.
    Red against a union of terms across entries, which paired A's publisher
    with B's type — an authority no granter signed (`-P` §0 item 4)."""
    passing = _consult(peer, [_entry(source_peer_id=CLAIMED, substitute_types=["x"]),
                              _entry(source_peer_id=OTHER, substitute_types=["y"])])
    assert _authorizes(passing, "x") is not None
    assert _authorizes(passing, "y") is None


def test_sub_p_2_each_source_is_its_own_access_in_either_order(peer) -> None:
    """SUBSTITUTE 1.6 §8: each consulted source asks for its own type, and
    its authorizing entry is the first that admits it. A permits ``x``, B
    ``y``: both sources are consulted, each under its own entry, in either
    order. Under first-wins (`-G` G4) only the first entry's type was."""
    for grants in ([_entry(substitute_types=["x"]), _entry(substitute_types=["y"])],
                   [_entry(substitute_types=["y"]), _entry(substitute_types=["x"])]):
        passing = _consult(peer, grants)
        assert _authorizes(passing, "x")["constraints"]["substitute_types"] == ["x"]
        assert _authorizes(passing, "y")["constraints"]["substitute_types"] == ["y"]
        assert _authorizes(passing, "z") is None


def test_sub_p_1_an_entry_naming_another_publisher_does_not_hide_one_that_names_this(peer) -> None:
    """SUB-P-1: A (first) is constrained to another publisher; B is
    unconstrained. B admits the consult, whatever A says. Under `-G` G4's
    first matched entry A decided and the consult was refused."""
    passing = _consult(peer, [_entry(source_peer_id=OTHER), _entry()])
    assert len(passing) == 1 and _authorizes(passing, "x") is not None
    passing = _consult(peer, [_entry(source_peer_id=OTHER), _entry(source_peer_id=CLAIMED)])
    assert _authorizes(passing, "x")["constraints"]["source_peer_id"] == CLAIMED


def test_sub_p_1_control_no_entry_names_the_publisher(peer) -> None:
    """The control: the second entry removed → no entry admits the claimed
    publisher, and nothing is consulted."""
    assert _consult(peer, [_entry(source_peer_id=OTHER)]) == []


def test_control_the_matched_entry_names_the_claimed_source(peer) -> None:
    assert len(_consult(peer, [_entry(source_peer_id=CLAIMED), _entry()])) == 2
    assert len(_consult(peer, [_entry(), _entry(source_peer_id=OTHER)])) == 1
