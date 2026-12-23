"""Core `-G` Amendment 1, G4, at ``system/compute``: the handler applies the
`allowances` and `constraints` of the grant ENTRY dispatch matched.

``PROPOSAL-POST-0.8.4-G-A-GRANT-SCOPED-AWAY-FROM-THIS-PEER-AUTHORIZES-NONE-OF-ITS-PATHS``
§10.2: *"A handler that applies a grant's `allowances` or `constraints` to the
request applies that entry's."* `allowances` and `constraints` are grant-entry
fields (``ENTITY-CORE-PROTOCOL`` §3.6, ``system/capability/grant-entry``); a
``system/capability/token`` defines neither at its top level.

⛔ **Until this file, compute read both off the TOKEN's top level** — in
``_handle_eval``, in ``_re_evaluate`` and in the entity-native body. So a
matched entry's ``system/compute`` limits were never applied (the default
budget ran: fail open), and ``content_store_access`` was granted by a
top-level field §5.6 never compares across a delegation. Found by the
independent review of arch ``ROUTING-2026-12-07-f``'s pass at py.

Every row here is red against the top-level read; each has its control.

**COMPUTE 3.42 (companion to core `-P`) moves what these measure.** The
content-store tier now runs only when the request NAMES
``content_store_access: true``, and that term REFUSES: an eval naming it whose
no passing entry carries the allowance is ``403``, where under G4's first
matched entry it ran without the tier and the lookup answered ``not_found``.
So each probe names it, and the rows whose matched entry lacked the allowance
now read ``403``; the not-named arm (``not_found``, whatever the entry
carries) is pinned beside them.
"""

from __future__ import annotations

from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.protocol.entity import Entity
from entity_handlers.compute import (
    COMPUTE_HANDLER_PATTERN,
    _ComputeState,
    _handle_eval,
    _narrowest_compute_entry,
)
from tests.peer_ids import fixture_peer_id

Q = fixture_peer_id("core-g4-compute-the-other-peer")
_ABSENT = object()
_CS = {"content_store_access": True}


def _entry(*, resources: list[str] | None = None, peers: Any = _ABSENT,
           allowances: dict | None = None, constraints: dict | None = None) -> dict[str, Any]:
    g: dict[str, Any] = {"handlers": {"include": ["*"]},
                         "operations": {"include": ["*"]},
                         "resources": {"include": resources or ["*"]}}
    if peers is not _ABSENT:
        g["peers"] = {"include": peers}
    if allowances is not None:
        g["allowances"] = allowances
    if constraints is not None:
        g["constraints"] = constraints
    return g


@pytest.fixture
def peer():
    return PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()


def _bind_index_expression(peer, path: str) -> None:
    """``compute/index([10, 20], 0)`` at ``path``. Its two child literals are
    referenced by hash and bound nowhere, so they resolve only under §4.2
    tier 0 (``content_store_access``); and it takes three evaluation steps."""
    cs = peer.emit_pathway.content_store
    arr = cs.put(Entity(type="compute/literal", data={"value": [10, 20]}))
    idx = cs.put(Entity(type="compute/literal", data={"value": 0}))
    h = cs.put(Entity(type="compute/index", data={"array": arr, "index": idx}))
    peer.emit_pathway.entity_tree.set(path, h)


async def _eval(peer, capability: dict[str, Any], path: str, *,
                asks_cs: bool = True) -> dict[str, Any]:
    ctx = HandlerContext(
        local_peer_id=peer.peer_id,
        remote_peer_id="test-remote",
        handler_grant={"grants": []},
        caller_capability=capability,
        emit_pathway=peer.emit_pathway,
        handler_pattern=COMPUTE_HANDLER_PATTERN,
        resource_targets=[path],
        caller_capability_granter_peer_id=peer.peer_id,
        constraint_keys_for=peer._declared_constraint_keys,
    )
    state = _ComputeState()
    state.emit_pathway = peer.emit_pathway
    params = {"content_store_access": True} if asks_cs else {}
    return await _handle_eval(params, ctx, state)


def _value(response: dict[str, Any]) -> Any:
    assert response["status"] == 200, response
    result = response["result"]
    if result.get("type") == "compute/error":
        return ("error", result["data"]["code"])
    return result["data"]["value"]


# --- allowances: content_store_access ------------------------------------------


@pytest.mark.asyncio
async def test_g4_compute_applies_the_matched_entrys_allowances(peer) -> None:
    """G-5's shape at compute: A passes dispatch with no `allowances`; B,
    scoped to Q, carries `content_store_access`. B never passes, so an eval
    naming the tier is refused; one not naming it runs without it."""
    _bind_index_expression(peer, "app/expr")
    cap = {"grants": [_entry(), _entry(peers=[Q], allowances=_CS)]}
    assert (await _eval(peer, cap, "app/expr"))["status"] == 403
    assert _value(await _eval(peer, cap, "app/expr", asks_cs=False)) == ("error", "not_found")


@pytest.mark.asyncio
async def test_g4_compute_control_the_matched_entry_carries_it(peer) -> None:
    """Control: B not scoped away → B's `content_store_access` applies, in
    either order (core `-P` P-2; C-P-2). Red against the top-level read,
    which found no allowance at all. Not named: no tier, whatever B carries."""
    _bind_index_expression(peer, "app/expr")
    cap = {"grants": [_entry(allowances=_CS), _entry()]}
    assert _value(await _eval(peer, cap, "app/expr")) == 10
    cap = {"grants": [_entry(), _entry(allowances=_CS)]}
    assert _value(await _eval(peer, cap, "app/expr")) == 10
    assert _value(await _eval(peer, cap, "app/expr", asks_cs=False)) == ("error", "not_found")


@pytest.mark.asyncio
async def test_g4_a_top_level_allowances_on_the_token_grants_nothing(peer) -> None:
    """The widening the top-level read allowed: ``allowances`` beside
    ``grants`` is no field of a token (§3.6), and §5.6 never compares it, so a
    delegate could add one. It grants nothing."""
    _bind_index_expression(peer, "app/expr")
    cap = {"grants": [_entry()], "allowances": _CS}
    assert (await _eval(peer, cap, "app/expr"))["status"] == 403


@pytest.mark.asyncio
async def test_g4_compute_the_entry_must_cover_the_requests_resource(peer) -> None:
    """*Every test of its loop* includes `resources`: A covers ``app/a/*`` with
    `content_store_access`, B covers ``app/b/*`` with none; an eval of
    ``app/b/expr`` passes only B, which does not grant the tier it names.
    Control: ``app/a/expr`` passes A."""
    _bind_index_expression(peer, "app/a/expr")
    _bind_index_expression(peer, "app/b/expr")
    cap = {"grants": [_entry(resources=["app/a/*"], allowances=_CS),
                      _entry(resources=["app/b/*"])]}
    assert (await _eval(peer, cap, "app/b/expr"))["status"] == 403
    assert _value(await _eval(peer, cap, "app/a/expr")) == 10


# --- constraints: system/compute limits ----------------------------------------


@pytest.mark.asyncio
async def test_g4_compute_applies_the_matched_entrys_constraints(peer) -> None:
    """A matched entry's ``system/compute.max_compute_operations`` bounds the
    evaluation. Red against the top-level read: the limit was dropped and the
    default budget ran (fail open)."""
    _bind_index_expression(peer, "app/expr")
    narrow = {"system/compute": {"max_compute_operations": 1}}
    cap = {"grants": [_entry(allowances=_CS, constraints=narrow)]}
    assert _value(await _eval(peer, cap, "app/expr")) == ("error", "budget_exhausted")


@pytest.mark.asyncio
async def test_g4_compute_control_no_constraint_runs(peer) -> None:
    _bind_index_expression(peer, "app/expr")
    cap = {"grants": [_entry(allowances=_CS)]}
    assert _value(await _eval(peer, cap, "app/expr")) == 10


@pytest.mark.asyncio
async def test_g4_compute_no_entry_authorizes_is_refused(peer) -> None:
    """A present capability with no entry that authorizes this eval: dispatch
    would not have admitted it, and applying another entry's fields is the
    defect G4 closes. ``403 capability_denied``."""
    _bind_index_expression(peer, "app/expr")
    cap = {"grants": [_entry(resources=["app/other/*"], allowances=_CS)]}
    response = await _eval(peer, cap, "app/expr")
    assert response["status"] == 403
    assert response["result"]["data"]["code"] == "capability_denied"


# --- no dispatch matched an entry: reactive and entity-native --------------------


def test_narrowest_view_reads_entries_never_the_top_level() -> None:
    """§7.4's reactive re-evaluation and §6.6's entity-native body apply a
    stored capability with no request in hand. The view only narrows: the
    tightest limit any entry carries, and `content_store_access` only when
    every entry carries it. A top-level field contributes nothing."""
    top_level_only = {
        "grants": [_entry()],
        "allowances": _CS,
        "constraints": {"system/compute": {"max_compute_operations": 5}},
    }
    view = _narrowest_compute_entry(top_level_only)
    assert "allowances" not in view
    assert view["constraints"] == {}

    two = {"grants": [
        _entry(allowances=_CS, constraints={"system/compute": {"max_compute_operations": 50}}),
        _entry(allowances=_CS, constraints={"system/compute": {"max_compute_operations": 7,
                                                               "max_compute_depth": 3}}),
    ]}
    view = _narrowest_compute_entry(two)
    assert view["allowances"] == _CS
    assert view["constraints"] == {"system/compute": {"max_compute_operations": 7,
                                                      "max_compute_depth": 3}}

    one_without = {"grants": [_entry(allowances=_CS), _entry()]}
    assert "allowances" not in _narrowest_compute_entry(one_without)
