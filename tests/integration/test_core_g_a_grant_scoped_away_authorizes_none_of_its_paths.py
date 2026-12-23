"""Core `-G`: a grant scoped away from this peer authorizes none of its paths.

``PROPOSAL-POST-0.8.4-G-A-GRANT-SCOPED-AWAY-FROM-THIS-PEER-AUTHORIZES-NONE-OF-ITS-PATHS``
DRAFT 1, relayed by go ``ROUTING-2026-12-07-f`` (R-07f-3, R-07f-4).

§6.3's grant loop matched ``handlers``, ``operations`` and ``resources`` and
never ``peers``; ``check_permission`` (§5.2) matches all four on one grant. So
a token whose grants split the dimensions passes dispatch on one grant and has
the path check admit through the other:

* **A** covers ``app/*`` except ``app/secret``, ``peers`` absent (here only);
* **B** covers ``app/secret`` alone, ``peers: {include: [Q]}``.

The granter wrote *"``app/secret`` at Q, and not here."* Before G1 this peer
listed it, returned it through ``extract`` and wrote it through ``merge``, each
with ``resource`` absent, where the path check is the sole enforcement.

The rows are go's oracle rows G-1 to G-4, driven in process through the real
tree handler. G-2 and G-3 are ``extract`` and ``merge`` rather than `-G` §6's
``get`` and ``put`` with ``resource`` omitted: a tree ``get`` without
``resource`` is the root listing and ``put`` requires one (go ``-07-g``).
Every row has the control `-G` §6 names: B's ``peers`` absent, which proves the
input reaches the path check.

The last two classes are the same defect at two grant **selectors** `-G` does
not name, each of which its own extension says must pick the grant
``check_permission`` would.
"""

from __future__ import annotations

from typing import Any

import pytest

from entity_core.capability.checking import check_path_permission, find_matching_grant
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from tests.peer_ids import fixture_peer_id

#: The other peer B is scoped to. Canonical, so B is readable and the rows
#: measure the MATCH, not §3.6's readability (row 30 is that).
Q = fixture_peer_id("core-g-the-other-peer")

OPEN = {"grants": [{"handlers": {"include": ["*"]},
                    "resources": {"include": ["*"]},
                    "operations": {"include": ["*"]}}]}

_ABSENT = object()


def _token(b_peers: Any = _ABSENT) -> dict[str, Any]:
    """`-G` §1's token. ``b_peers`` is B's ``peers.include``; absent by default
    only in the controls."""
    a = {"handlers": {"include": ["system/tree"]}, "operations": {"include": ["*"]},
         "resources": {"include": ["app/*"], "exclude": ["app/secret"]}}
    b = {"handlers": {"include": ["system/tree"]}, "operations": {"include": ["*"]},
         "resources": {"include": ["app/secret"]}}
    if b_peers is not _ABSENT:
        b["peers"] = {"include": b_peers}
    return {"grants": [a, b]}


SCOPED_AWAY = _token([Q])


@pytest.fixture
def peer():
    p = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
    for path, v in (("app/secret", "old"), ("app/public", "pub"),
                    ("src/secret", "new"), ("src/public", "pub2")):
        p.emit_pathway.emit(path, Entity(type="t/d", data={"v": v}), EmitContext.bootstrap())
    return p


def _ctx(peer, caller: dict[str, Any]) -> HandlerContext:
    return HandlerContext(
        local_peer_id=peer.keypair.peer_id,
        remote_peer_id="test-remote",
        handler_grant=OPEN,
        caller_capability=caller,
        handler_pattern="system/tree",
        emit_pathway=peer.emit_pathway,
    )


async def _tree(peer, operation: str, data: dict[str, Any], caller: dict[str, Any]) -> dict:
    handler = peer.handlers.find_handler("system/tree")
    return await handler("system/tree", operation, {"data": data}, _ctx(peer, caller))


def _bound(peer, path: str) -> Any:
    tree = peer.entity_tree
    h = tree.get(tree.normalize_uri(path))
    return peer.content_store.get(h).data["v"] if h else None


class TestG1ThePathCheckReadsPeers:

    @pytest.mark.asyncio
    async def test_g1_a_listing_omits_an_entry_only_a_grant_scoped_away_covers(self, peer):
        r = await _tree(peer, "get", {"path": "app/"}, SCOPED_AWAY)
        assert r["status"] == 200, r
        data = r["result"]["data"]
        assert "secret" not in data["entries"], (
            "`-G` G-1: listed under a grant whose `peers` scope is another peer"
        )
        assert "public" in data["entries"]
        assert data["count"] == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize("b_peers", [_ABSENT, ["*"]], ids=["absent", "star"])
    async def test_g1_control(self, peer, b_peers):
        r = await _tree(peer, "get", {"path": "app/"}, _token(b_peers))
        assert set(r["result"]["data"]["entries"]) == {"secret", "public"}

    @pytest.mark.asyncio
    async def test_g2_extract_with_resource_absent_carries_no_entity_scoped_away(self, peer):
        r = await _tree(peer, "extract",
                        {"prefix": "app/", "paths": ["secret", "public"]}, SCOPED_AWAY)
        carried = {e.get("data", {}).get("v") for e in r["result"]["data"]["included"].values()}
        assert "old" not in carried, "`-G` G-2: extracted a path scoped to another peer"
        assert "pub" in carried

    @pytest.mark.asyncio
    async def test_g2_control(self, peer):
        r = await _tree(peer, "extract",
                        {"prefix": "app/", "paths": ["secret", "public"]}, _token())
        carried = {e.get("data", {}).get("v") for e in r["result"]["data"]["included"].values()}
        assert {"old", "pub"} <= carried

    async def _merge_secret(self, peer, caller: dict[str, Any]) -> dict:
        ex = await _tree(peer, "extract", {"prefix": "src/", "paths": ["secret"]}, OPEN)
        assert ex["status"] == 200, ex
        return await _tree(peer, "merge", {
            "source_envelope": ex["result"], "source_prefix": "src/",
            "target_prefix": "app/", "strategy": "source-wins",
        }, caller)

    @pytest.mark.asyncio
    async def test_g3_merge_with_resource_absent_writes_nothing_scoped_away(self, peer):
        r = await self._merge_secret(peer, SCOPED_AWAY)
        assert (r["status"], r["result"]["data"]["code"]) == (403, "capability_denied"), r
        assert _bound(peer, "app/secret") == "old", "`-G` G-3: written"

    @pytest.mark.asyncio
    async def test_g3_control(self, peer):
        r = await self._merge_secret(peer, _token())
        assert r["status"] == 200, r
        assert _bound(peer, "app/secret") == "new"


class TestG4RowTwoInProcess:
    """`-G` G-4: ``check_path_permission`` with a handler's own grant (row 2)."""

    @pytest.mark.parametrize("peers,allowed", [
        (_ABSENT, True),                       # control: absent is the local peer
        (["*"], True),
        ("LOCAL", True),
        ([Q], False),                          # the row
        ({"include": ["*"], "exclude": ["LOCAL"]}, False),
    ], ids=["absent", "star", "local", "scoped-away", "star-except-local"])
    def test_g4(self, peers, allowed):
        local = fixture_peer_id("core-g-local")
        grant: dict[str, Any] = {"handlers": {"include": ["system/tree"]},
                                 "operations": {"include": ["get"]},
                                 "resources": {"include": ["app/*"]}}
        if peers == "LOCAL":
            grant["peers"] = {"include": [local]}
        elif isinstance(peers, dict):
            grant["peers"] = {"include": peers["include"], "exclude": [local]}
        elif peers is not _ABSENT:
            grant["peers"] = {"include": peers}
        assert check_path_permission(
            {"grants": [grant]}, "get", "app/x", local, "system/tree",
        ) is allowed


class TestTheQuerySelectorPicksAGrantDispatchWouldMatch:
    """`EXTENSION-QUERY` §656: the handler's own re-match *"is the same since
    the same grant must match"*. It read ``operations`` and ``handlers`` only,
    so it could hand the handler the ``allowances`` of a grant dispatch never
    admitted: ``scope: content_store`` serves entities with no path filter."""

    LOCAL = fixture_peer_id("core-g-query-local")

    @staticmethod
    def _grant(**extra: Any) -> dict[str, Any]:
        return {"handlers": {"include": ["system/query"]},
                "operations": {"include": ["find"]},
                "resources": {"include": ["*"]},
                "constraints": {"type_scope": {"include": ["app/user"]}}, **extra}

    def test_a_grant_scoped_away_is_not_selected(self):
        away = self._grant(peers={"include": [Q]}, allowances={"scope": "content_store"},
                           constraints={"type_scope": {"include": ["*"]}})
        here = self._grant()
        assert find_matching_grant({"grants": [away, here]}, "find", "system/query",
                                   self.LOCAL) is here
        assert find_matching_grant({"grants": [away]}, "find", "system/query",
                                   self.LOCAL) is None

    def test_an_entry_with_an_undeclared_constraint_is_not_selected(self):
        """§3.6 / S-13: an entry whose constraints carry a key the handler does
        not declare is unreadable for it, and `check_permission` skips it."""
        unreadable = self._grant(allowances={"scope": "content_store"},
                                 constraints={"type_scope": {"include": ["*"]}, "later": 1})
        here = self._grant()
        declared = frozenset({"type_scope", "max_results"})
        cap = {"grants": [unreadable, here]}
        assert find_matching_grant(cap, "find", "system/query", self.LOCAL,
                                   declared_constraint_keys=declared) is here
        # Control: the input reaches the filter. With nothing declared the
        # first entry is selected, as at every site that resolves no keys.
        assert find_matching_grant(cap, "find", "system/query", self.LOCAL) is unreadable


class TestTheSubstituteSelectorMatchesWhatCheckPermissionWould:
    """`EXTENSION-SUBSTITUTE` §382: the consult grant is one *"checked by V7
    §5.2 `check_permission`"*. py's consult is an SDK primitive the content
    handler does not invoke, so this is not reachable on py's wire."""

    @staticmethod
    def _consult(peer, grant: dict[str, Any]) -> list:
        from entity_handlers.substitute.chain import _find_consult_grants

        ctx = HandlerContext(
            local_peer_id=peer.keypair.peer_id,
            remote_peer_id=peer.keypair.peer_id,
            handler_grant=OPEN,
            caller_capability={"type": "system/capability/token",
                               "data": {"grants": [grant]}},
            handler_pattern="system/content",
            emit_pathway=peer.emit_pathway,
            resource_targets=["app/x"],
        )
        return _find_consult_grants(ctx, b"\x00" + b"\x11" * 32, now_ms=0)

    @staticmethod
    def _grant(**extra: Any) -> dict[str, Any]:
        return {"handlers": {"include": ["system/substitute/sources"]},
                "operations": {"include": ["consult"]},
                "resources": {"include": ["*"]}, **extra}

    def test_a_grant_scoped_away_consults_nothing(self, peer):
        assert self._consult(peer, self._grant(peers={"include": [Q]})) == []

    def test_an_unreadable_grant_consults_nothing(self, peer):
        assert self._consult(peer, self._grant(peers={"include": ["not-a-peer"]})) == []

    def test_control(self, peer):
        assert len(self._consult(peer, self._grant())) == 1
