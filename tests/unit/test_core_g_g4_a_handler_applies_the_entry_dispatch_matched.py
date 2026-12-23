"""Core `-G` Amendment 1, G4: a handler decides from the grant entry dispatch
matched — the first entry of the presented capability's `grants`, in order,
that passes every test of `check_permission`'s loop.

``PROPOSAL-POST-0.8.4-G-A-GRANT-SCOPED-AWAY-FROM-THIS-PEER-AUTHORIZES-NONE-OF-ITS-PATHS``
§10.2, relayed by arch ``ROUTING-2026-12-07-f`` (py's column of §3).

Row **G-5** (§10.3) is in process, through ``system/query``'s own grant
application (``_resolve_grant_fields``), the function every query operation
reads its `constraints` and `allowances` from. The other two classes pin the
two halves of *"every test of its loop"*: the order, and the resources
dimension, which py's selector did not run until this amendment.
"""

from __future__ import annotations

from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.peer import PeerBuilder
from entity_handlers.query import QUERY_HANDLER_PATTERN, _resolve_grant_fields
from tests.peer_ids import fixture_peer_id

Q = fixture_peer_id("core-g5-the-other-peer")
_ABSENT = object()


def _grant(*, resources: list[str] | None = None, peers: Any = _ABSENT,
           allowances: dict | None = None) -> dict[str, Any]:
    g: dict[str, Any] = {"handlers": {"include": [QUERY_HANDLER_PATTERN]},
                         "operations": {"include": ["find"]},
                         "resources": {"include": resources or ["*"]}}
    if peers is not _ABSENT:
        g["peers"] = {"include": peers}
    if allowances is not None:
        g["allowances"] = allowances
    return g


@pytest.fixture
def peer():
    return PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()


def _applied(peer, grants: list[dict[str, Any]], targets: list[str] | None = None) -> dict:
    ctx = HandlerContext(
        local_peer_id=peer.peer_id,
        remote_peer_id="test-remote",
        handler_grant={"grants": []},
        caller_capability={"grants": grants},
        emit_pathway=peer.emit_pathway,
        handler_pattern=QUERY_HANDLER_PATTERN,
        resource_targets=targets,
        caller_capability_granter_peer_id=peer.peer_id,
        constraint_keys_for=peer._declared_constraint_keys,
    )
    _constraints, allowances, refusal = _resolve_grant_fields(ctx, "find")
    assert refusal is None, refusal
    return allowances


_CONTENT_STORE = {"scope": "content_store"}


def test_g_5_the_handler_applies_the_entry_dispatch_matched(peer) -> None:
    """`-G` §10.3 G-5: A passes dispatch with no `allowances`; B, scoped to Q,
    carries `allowances.scope: content_store`. The handler applies A's — its
    most restricted mode (§3.6)."""
    a = _grant()
    b = _grant(peers=[Q], allowances=_CONTENT_STORE)
    assert _applied(peer, [a, b]) == {}
    assert _applied(peer, [b, a]) == {}, "B is scoped away whatever its position"


def test_g_5_control_b_first_and_not_scoped_away_applies_b(peer) -> None:
    """G-5's control: B's `peers` absent and B first in `grants` → B's
    `allowances` apply. The first entry that matches, in signed order."""
    a = _grant()
    b = _grant(allowances=_CONTENT_STORE)
    assert _applied(peer, [b, a]) == _CONTENT_STORE
    assert _applied(peer, [a, b]) == {}, "first in `grants` order, not the widest"


def test_g4_the_entry_must_cover_the_requests_resource(peer) -> None:
    """G4's *"every test of its loop"* includes `resources` when the request
    carries one. A covers ``app/a/*`` with `content_store`; B covers
    ``app/b/*`` with none. A request on ``app/b/x`` matched B at dispatch.

    Mutation-red: drop the resources test from ``find_matching_grant`` and
    A's `content_store` is applied to a request A does not cover.
    """
    a = _grant(resources=["app/a/*"], allowances=_CONTENT_STORE)
    b = _grant(resources=["app/b/*"])
    assert _applied(peer, [a, b], targets=["app/b/x"]) == {}


def test_g4_control_the_resource_a_covers_applies_a(peer) -> None:
    a = _grant(resources=["app/a/*"], allowances=_CONTENT_STORE)
    b = _grant(resources=["app/b/*"])
    assert _applied(peer, [a, b], targets=["app/a/x"]) == _CONTENT_STORE
    # No resource on the request: §5.2 leaves the dimension unchecked.
    assert _applied(peer, [a, b]) == _CONTENT_STORE
