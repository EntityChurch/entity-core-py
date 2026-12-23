"""Core post-0.8.4 ``-N`` DRAFT 1 N1 — §5.7 ``mint_caveats``, the arithmetic.

``PROPOSAL-POST-0.8.4-N-A-MINT-AT-A-CALLER-S-REQUEST-PASSES-ON-NO-MORE-THAN-
THE-CAPABILITY-COULD`` rule 4: a mint at a caller's request is judged as a
delegation from the presented leaf. ``check_delegation_caveats(chain[j],
minted, j)`` runs for every link; where it denies, the mint is refused; else
the minted authority carries ``min over j of (D_j − (j + 1))`` and its
lifetime is clamped within the least ``max_delegation_ttl``.

The depth arithmetic lives in ONE function
(:func:`entity_core.capability.delegation.mint_caveats`). §9 item 1 names the
two off-by-one candidates — ``D_j − j`` and ``D_j − (j + 2)`` — and
CAVEAT-MINT-3 and -5 are the rows where they show; this file pins all three
boundaries at ``j = 0`` and ``j = 1``. The wire rows are
``tests/integration/test_n_caveat_mint_rows.py``.
"""

from __future__ import annotations

import pytest

from entity_core.capability.delegation import (
    MintCarry,
    chain_of,
    mint_caveats,
    mint_caveats_for,
)
from entity_core.protocol.entity import Entity

TOKEN = "system/capability/token"
T0 = 1_700_000_000_000


def _link(parent: bytes | None = None, **extra) -> dict:
    data: dict = {
        "grants": [],
        "granter": b"\x00" + b"\x01" * 32,
        "grantee": b"\x00" + b"\x02" * 32,
        "created_at": T0 - 60_000,
    }
    if parent is not None:
        data["parent"] = parent
    data.update(extra)
    return Entity(type=TOKEN, data=data).to_dict(include_hash=True)


def _chain(*caveats) -> list[dict]:
    """``[leaf, …, root]`` with ``caveats[j]`` on link ``j`` (``None``: none)."""
    out: list[dict] = []
    parent = None
    for c in reversed(caveats):
        extra = {} if c is None else {"delegation_caveats": c}
        link = _link(parent, **extra)
        out.insert(0, link)
        parent = link["content_hash"]
    return out


def test_a_chain_with_no_caveats_imposes_none() -> None:
    carry = mint_caveats(_chain(None, None), T0)
    assert carry == MintCarry()
    assert carry.caveats() is None
    assert carry.clamp_expiry(T0, None) is None
    assert carry.clamp_lifetime(5) == 5


def test_no_delegation_on_the_leaf_denies() -> None:
    """CAVEAT-MINT-1's arithmetic."""
    assert mint_caveats(_chain({"no_delegation": True}, None), T0).denied


def test_no_delegation_false_imposes_nothing() -> None:
    carry = mint_caveats(_chain({"no_delegation": False}, None), T0)
    assert carry.denied is None and carry.caveats() is None


# (caveats per link, expected carried depth or "deny")
#
# ⭐ The rows that tell D − (j+1) from its two neighbours. At j = 0 (the
# leaf), D − j would carry 2 for D = 2 and admit D = 0; D − (j+2) would carry
# 0 for D = 2 and deny D = 1. At j = 1, D − j would carry 1 and admit D = 1;
# D − (j+2) would deny D = 2 outright.
_DEPTH = [
    pytest.param([{"max_delegation_depth": 2}, None], 1, id="mint3-leaf-D2-carries-1"),
    pytest.param([{"max_delegation_depth": 1}, None], 0, id="mint3-leaf-D1-carries-0"),
    pytest.param([{"max_delegation_depth": 0}, None], "deny", id="leaf-D0-denies"),
    pytest.param([None, {"max_delegation_depth": 2}, None], 0, id="mint5-j1-D2-carries-0"),
    pytest.param([None, {"max_delegation_depth": 1}, None], "deny", id="mint5-j1-D1-denies"),
    pytest.param([None, {"max_delegation_depth": 3}, None], 1, id="j1-D3-carries-1"),
    pytest.param(
        [{"max_delegation_depth": 5}, {"max_delegation_depth": 3}, None], 1,
        id="the-least-over-the-chain",
    ),
    pytest.param(
        [{"max_delegation_depth": 1}, {"max_delegation_depth": 9}, None], 0,
        id="the-leaf-binds-tighter",
    ),
]


@pytest.mark.parametrize("caveats,want", _DEPTH)
def test_the_depth_that_remains(caveats, want) -> None:
    carry = mint_caveats(_chain(*caveats), T0)
    if want == "deny":
        assert carry.denied, carry
        return
    assert carry.denied is None, carry.denied
    assert carry.depth == want
    assert carry.caveats() == {"max_delegation_depth": want}


@pytest.mark.parametrize("caveats", [
    pytest.param([{"max_delegation_depth": 0}, None], id="leaf-D0"),
    pytest.param([None, {"max_delegation_depth": 1}, None], id="j1-D1"),
    pytest.param([{"no_delegation": True}, None], id="no-delegation"),
    pytest.param(
        [{"no_delegation": True}, {"max_delegation_depth": 9}, None],
        id="no-delegation-under-a-deep-ancestor",
    ),
    pytest.param([{"k_unknown": True}, None], id="not-understood"),
    pytest.param(
        [{"max_delegation_depth": 5}, {"max_delegation_depth": 1}, None],
        id="a-passing-leaf-over-a-denying-link",
    ),
])
def test_a_denying_chain_carries_depth_zero(caveats) -> None:
    """Core 0.8.4.18 §5.7 (``-N`` Am. 5, go G-20i-1): where the chain denies,
    ``mint_caveats`` gives ``{max_delegation_depth: 0}``, so a mint that does
    not refuse (an empty ``grants``, a handshake) passes on nothing further.
    It carried the least over the links that *passed* — ``None`` under
    ``no_delegation``, ``4`` from a passing leaf over a denying link — so an
    empty ``request`` under ``no_delegation`` minted a token free to delegate."""
    carry = mint_caveats(_chain(*caveats), T0)
    assert carry.denied
    assert carry.depth == 0, carry
    assert carry.caveats() == {"max_delegation_depth": 0}


def test_a_denying_chain_still_clamps_by_its_least_ttl() -> None:
    """Core 0.8.4.18 §5.7: the denial's answer carries the ttl in force, so a
    caller that does not refuse clamps the lifetime as an admitted mint does."""
    carry = mint_caveats(
        _chain({"no_delegation": True, "max_delegation_ttl": 30_000},
               {"max_delegation_ttl": 60_000}, None),
        T0,
    )
    assert carry.denied
    assert carry.ttl == 30_000
    assert carry.clamp_expiry(T0, None) == T0 + 30_000


def test_the_least_ttl_clamps_and_is_not_carried() -> None:
    """CAVEAT-MINT-4's arithmetic and ``-N`` §9 item 4: the ttl is a clamp."""
    carry = mint_caveats(
        _chain({"max_delegation_ttl": 60_000}, {"max_delegation_ttl": 30_000}, None),
        T0,
    )
    assert carry.denied is None
    assert carry.ttl == 30_000
    assert carry.caveats() is None, "max_delegation_ttl is never carried"
    assert carry.clamp_expiry(T0, T0 + 3_600_000) == T0 + 30_000
    assert carry.clamp_expiry(T0, None) == T0 + 30_000
    assert carry.clamp_expiry(T0, T0 + 10) == T0 + 10
    assert carry.clamp_lifetime(None) == 30_000
    assert carry.clamp_lifetime(3_600_000) == 30_000


def test_a_ttl_of_zero_clamps_to_the_mint_time() -> None:
    """``-N`` §2 item 5: an ``expires_at`` equal to ``created_at``, which rule 2
    already refuses — never a refusal by rule 4 itself."""
    carry = mint_caveats(_chain({"max_delegation_ttl": 0}, None), T0)
    assert carry.denied is None
    assert carry.clamp_expiry(T0, None) == T0


@pytest.mark.parametrize("caveats", [
    pytest.param({"k_unknown": True}, id="unknown-key"),
    pytest.param(5, id="not-a-map"),
    pytest.param({"no_delegation": 1}, id="mistyped"),
])
@pytest.mark.parametrize("at", [0, 1])
def test_a_caveat_not_understood_on_any_link_denies(caveats, at) -> None:
    """``-N`` §1 (K1's reach): an unreadable caveat on the leaf now reaches a
    mint, and ``check_delegation_caveats`` denies it as a parent."""
    links: list = [None, None, None]
    links[at] = caveats
    assert mint_caveats(_chain(*links), T0).denied


# ---------------------------------------------------------------------------
# chain_of — stored authority reads the chain its minted_under names
# ---------------------------------------------------------------------------


def _lookup_over(*entities: dict):
    by_hash = {e["content_hash"]: e for e in entities}
    return lambda h: by_hash.get(bytes(h))


def test_chain_of_follows_minted_under_from_the_root() -> None:
    """A handler's grant: ``[grant, leaf, …, root]`` — the grant stands where a
    child of the registrant's leaf would, and its mint where a grandchild
    would."""
    leaf, root = _chain({"max_delegation_depth": 2}, None)
    grant = _link(minted_under=leaf["content_hash"])
    chain = chain_of(grant, _lookup_over(leaf, root))
    assert [c["content_hash"] for c in chain] == [
        grant["content_hash"], leaf["content_hash"], root["content_hash"],
    ]
    carry = mint_caveats_for(grant, _lookup_over(leaf, root), T0)
    assert carry.denied is None and carry.depth == 0  # 2 − (1 + 1)


def test_a_grant_under_an_exhausted_leaf_mints_nothing() -> None:
    leaf, root = _chain({"max_delegation_depth": 1}, None)
    grant = _link(minted_under=leaf["content_hash"])
    assert mint_caveats_for(grant, _lookup_over(leaf, root), T0).denied


@pytest.mark.parametrize("under", [b"\x00" + b"\x09" * 32, "not-a-hash"])
def test_an_unresolvable_minted_under_refuses(under) -> None:
    grant = _link(minted_under=under)
    assert chain_of(grant, _lookup_over()) is None
    assert mint_caveats_for(grant, _lookup_over(), T0).denied


def test_an_unresolvable_parent_refuses() -> None:
    leaf, _root = _chain(None, None)
    assert mint_caveats_for(leaf, _lookup_over(), T0).denied
