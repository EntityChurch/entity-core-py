"""Core `-G` Amendment 1, G4: a handler decides from the grant entry dispatch
matched — the first entry of the presented capability's `grants`, in order,
that passes every test of `check_permission`'s loop.

``PROPOSAL-POST-0.8.4-G-A-GRANT-SCOPED-AWAY-FROM-THIS-PEER-AUTHORIZES-NONE-OF-ITS-PATHS``
§10.2, relayed by arch ``ROUTING-2026-12-07-f`` (py's column of §3).

Row **G-5** (§10.3) is in process, through ``system/query``'s own grant
selection (``_authorizing_entry``), the function every query operation reads
its authorizing entry from. The other two classes pin the two halves of
*"every test of its loop"*: the order, and the resources dimension, which
py's selector did not run until this amendment.

**Core `-P` DRAFT 4 moves what these measure.** The authorizing entry is now
the first PASSING entry that ADMITS the request, so the question each row asks
is whether a query naming ``scope: "content_store"`` is admitted — which needs
an entry that passes. An entry scoped away, or not covering the request's
resource, never passes, whatever its position; that is G's principle and it
stands. What `-P` overturns is G-5's control *"first in `grants` order, not
the widest"*: both orders now admit (`-P` P-2).
"""

from __future__ import annotations

from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.peer import PeerBuilder
from entity_handlers.query import QUERY_HANDLER_PATTERN, _authorizing_entry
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
    _entry, refusal = _authorizing_entry(
        ctx, "find", {"type_filter": "app/user", "scope": "content_store"},
    )
    code = refusal["result"]["data"]["code"] if refusal is not None else None
    # QUERY 1.13 §5.2 (SA-PY-182): py keeps no content-store index, so an
    # admitted content-store query is 501 unsupported_scope, after admission.
    return "admitted" if code in (None, "unsupported_scope") else code


_CONTENT_STORE = {"scope": "content_store", "content_store_types": {"include": ["*"]}}


def test_g_5_the_handler_applies_the_entry_dispatch_matched(peer) -> None:
    """`-G` §10.3 G-5: A passes dispatch with no `allowances`; B, scoped to Q,
    carries `allowances.scope: content_store`. The handler applies A's — its
    most restricted mode (§3.6)."""
    a = _grant()
    b = _grant(peers=[Q], allowances=_CONTENT_STORE)
    assert _applied(peer, [a, b]) == "scope_not_authorized"
    assert _applied(peer, [b, a]) == "scope_not_authorized", (
        "B is scoped away whatever its position"
    )


def test_g_5_control_b_first_and_not_scoped_away_applies_b(peer) -> None:
    """G-5's control: B's `peers` absent → B passes and admits, in either
    order. Before core `-P` the second order was refused: A passed first and
    granted nothing for the content store (`-P` P-1, P-2)."""
    a = _grant()
    b = _grant(allowances=_CONTENT_STORE)
    assert _applied(peer, [b, a]) == "admitted"
    assert _applied(peer, [a, b]) == "admitted", "-P P-2: order does not decide admission"


def test_g4_the_entry_must_cover_the_requests_resource(peer) -> None:
    """G4's *"every test of its loop"* includes `resources` when the request
    carries one. A covers ``app/a/*`` with `content_store`; B covers
    ``app/b/*`` with none. A request on ``app/b/x`` matched B at dispatch.

    Mutation-red: drop the resources test from ``find_passing_grants`` and
    A's `content_store` admits a request A does not cover.
    """
    a = _grant(resources=["app/a/*"], allowances=_CONTENT_STORE)
    b = _grant(resources=["app/b/*"])
    assert _applied(peer, [a, b], targets=["app/b/x"]) == "scope_not_authorized"


def test_g4_control_the_resource_a_covers_applies_a(peer) -> None:
    a = _grant(resources=["app/a/*"], allowances=_CONTENT_STORE)
    b = _grant(resources=["app/b/*"])
    assert _applied(peer, [a, b], targets=["app/a/x"]) == "admitted"
    # No resource on the request: §5.2 leaves the dimension unchecked.
    assert _applied(peer, [a, b]) == "admitted"
