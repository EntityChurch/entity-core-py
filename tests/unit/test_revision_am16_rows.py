"""FOLLOWING Amendment 16's `fetch` rows (§28.4), in process.

§28.1: behind `since` is each member and every version reachable from one by
parent links, never a version placed under a member by the content versions
beneath it. §28.2: a version listed in `frontier` is returned even when it is
behind `since`, and the walk from it still stops at `since`; `has_more`
counts it.

⛔ py withheld a listed version behind `since` and answered `[]`, so a caller
holding a version without its history could recover an unheld ancestor only
by a deepen (go `-17-d` §2: `REV-FRONTIER-BEHIND-SINCE` was py's one F).

The fixture is §28.4's: content versions `A`, `B`, `C` with one root, each by
its own history; `X` = {A, B}, `X2` = {A, B, C}; the responder's head `W` is
a commit on `X`, and `M`, a commit on `X2`, is under its remote pointer, so
`M` is a `since` member it can place. `REV-CHECKOUT-LEAVES-A-LIVE-WRITE` is
`TestRevCheckoutLeavesALiveWrite` in `test_revision_3_21_rows.py`.
"""

from __future__ import annotations

from typing import Any

import pytest

from entity_core.storage.content_store import ContentStore
from entity_handlers.revision import revision_handler
from tests.unit.test_revision_3_21_rows import (
    PREFIX,
    REMOTE_PEER,
    _cross_link,
    _doc,
    _fetched,
    _peer,
    _set_head,
    _version,
)


def _history(cs: ContentStore) -> dict[str, Any]:
    r0 = _version(cs, {"f": _doc(cs, c="am16-r0")}, [])
    one = {"f": _doc(cs, c="am16-one")}
    a = _version(cs, one, [r0])
    b_parent = _version(cs, {"f": _doc(cs, c="am16-b")}, [r0])
    b = _version(cs, one, [b_parent])
    c_parent = _version(cs, {"f": _doc(cs, c="am16-c")}, [r0])
    c = _version(cs, one, [c_parent])
    x, x2 = _cross_link(cs, a, b), _cross_link(cs, a, b, c)
    w = _version(cs, {"f": _doc(cs, c="am16-w")}, [x])
    m = _version(cs, {"f": _doc(cs, c="am16-m")}, [x2])
    responder = _peer(cs, REMOTE_PEER)
    _set_head(responder, w)
    _fetched(responder, m)
    return {"peer": responder, "R0": r0, "A": a, "B": b, "B_parent": b_parent, "C": c,
            "C_parent": c_parent, "X": x, "X2": x2, "W": w, "M": m}


async def _fetch(peer: Any, **data: Any) -> dict[str, Any]:
    r = await revision_handler("system/revision", "fetch", {"data": {"prefix": PREFIX, **data}}, peer)
    assert r["status"] == 200, r
    return r["result"]["data"]["root"]["data"]


class TestRevSinceBehind:
    """`REV-SINCE-BEHIND` (§28.1): `since` [M] returns exactly {W, X}. `X` is
    under `M` by cover and is no ancestor of it. Red under *at or behind*:
    `X` withheld, and a `frontier` page at `X` answered nothing."""

    @pytest.mark.asyncio
    async def test_a_cross_link_under_a_member_by_cover_is_served(self) -> None:
        h = _history(ContentStore())
        assert h["X"] not in h["peer"].emit_pathway.content_store.get(h["X2"]).data["parents"]
        page = await _fetch(h["peer"], since=[h["M"]])
        assert set(page["versions"]) == {h["W"], h["X"]}
        assert page["has_more"] is False

    @pytest.mark.asyncio
    async def test_a_frontier_page_at_it_under_the_same_since(self) -> None:
        h = _history(ContentStore())
        page = await _fetch(h["peer"], since=[h["M"]], frontier=[h["X"]])
        assert page["versions"] == [h["X"]]


class TestRevFrontierBehindSince:
    """`REV-FRONTIER-BEHIND-SINCE` (§28.2): a version listed in `frontier` is
    returned even when it is behind `since`, and no ancestor of it is. Red
    under a listed version behind `since` skipped: `[]`, `has_more` false."""

    @pytest.mark.asyncio
    async def test_the_member_s_own_parent_is_served(self) -> None:
        h = _history(ContentStore())
        page = await _fetch(h["peer"], since=[h["M"]], frontier=[h["X2"]])
        assert page["versions"] == [h["X2"]]
        assert page["has_more"] is False

    @pytest.mark.asyncio
    async def test_a_strict_ancestor_deeper_down_is_served_alone(self) -> None:
        h = _history(ContentStore())
        page = await _fetch(h["peer"], since=[h["M"]], frontier=[h["C"]])
        assert page["versions"] == [h["C"]]

    @pytest.mark.asyncio
    async def test_two_listed_versions_one_a_parent_of_the_other(self) -> None:
        """The walk from `X2` stops at `since`, so `A` comes only because it is
        listed; `B` and `C`, also parents of `X2`, do not."""
        h = _history(ContentStore())
        page = await _fetch(h["peer"], since=[h["M"]], frontier=[h["X2"], h["A"]])
        assert page["versions"] == [h["X2"], h["A"]]

    @pytest.mark.asyncio
    async def test_has_more_counts_a_listed_version(self) -> None:
        h = _history(ContentStore())
        page = await _fetch(h["peer"], since=[h["M"]], frontier=[h["X2"], h["A"]], depth=1)
        assert page["versions"] == [h["X2"]]
        assert page["has_more"] is True

    @pytest.mark.asyncio
    async def test_the_head_is_not_a_listed_start(self) -> None:
        """With no `frontier` the walk starts at the head, which is behind
        nothing here; a member itself is still never served unasked."""
        h = _history(ContentStore())
        page = await _fetch(h["peer"], since=[h["W"]])
        assert page["versions"] == []
        assert page["has_more"] is False

    @pytest.mark.asyncio
    async def test_a_listed_version_outside_the_history_is_still_not_found(self) -> None:
        cs = ContentStore()
        h = _history(cs)
        stranger = _version(cs, {"f": _doc(cs, c="am16-stranger")}, [])
        r = await revision_handler(
            "system/revision", "fetch",
            {"data": {"prefix": PREFIX, "since": [h["M"]], "frontier": [stranger]}}, h["peer"],
        )
        assert (r["status"], r["result"]["data"]["code"]) == (404, "version_not_found")
