"""§3.3's cardinality binds `system/tree:put`, which writes at its resource.

*"An operation that requires a resource resolves it through `effective_targets`
(§5.2) and answers from THAT list … more than one entry with
`ambiguous_resource`"*, and `malformed_resource` is *"a pattern where a concrete
path is required"*.

⛔ **What py did** (go `ROUTING-2026-11-28-a-entity-core-py-tree-put-answers-two-targets-and-a-pattern-200-and-k-27a-2-s-twelve-core-rows-are-built`,
G-28a-1): `_handle_put` read `resource_targets[0]`. Two targets wrote the first,
and `…/card/*` bound a literal pattern key, `200` both times. go's
`tree_operations.core_effective_put_two_targets_ambiguous` and
`…_put_pattern_malformed` were red here. An absent `resource` still takes the
path from `params` (pinned in `test_path_required_is_raised_by_the_handler.py`).
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.protocol.entity import Entity

ENTITY = Entity(type="primitive/any", data={"v": 1}).to_dict()


@pytest.fixture
def peer():
    return PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()


async def _put(peer, data, resource_targets=None):
    return await peer._dispatch_local_execute(
        "system/tree", "put", {"data": data},
        {"grants": [{
            "handlers": {"include": ["*"]},
            "operations": {"include": ["*"]},
            "resources": {"include": ["/*/*"]},
        }]},
        None, None, resource_targets=resource_targets,
    )


def _pair(result) -> tuple[int, str]:
    data = (result.result or {}).get("data") if isinstance(result.result, dict) else None
    return int(result.status), (data or {}).get("code", "")


def _bound(peer, path: str) -> bool:
    tree = peer.entity_tree
    return tree.get(tree.normalize_uri(path)) is not None


class TestTreePutCardinality:
    @pytest.mark.asyncio
    async def test_two_targets_are_ambiguous_and_nothing_is_written(self, peer) -> None:
        result = await _put(peer, {"entity": ENTITY}, ["app/card/a", "app/card/b"])
        assert _pair(result) == (400, "ambiguous_resource")
        assert not _bound(peer, "app/card/a")
        assert not _bound(peer, "app/card/b")

    @pytest.mark.asyncio
    async def test_a_pattern_is_malformed_and_no_literal_key_is_bound(self, peer) -> None:
        result = await _put(peer, {"entity": ENTITY}, ["app/card/*"])
        assert _pair(result) == (400, "malformed_resource")
        assert not _bound(peer, "app/card/*")

    @pytest.mark.asyncio
    async def test_one_concrete_target_is_written(self, peer) -> None:
        """The control: the refusals above are about the count and the shape."""
        result = await _put(peer, {"entity": ENTITY}, ["app/card/a"])
        assert int(result.status) == 200, result.result
        assert _bound(peer, "app/card/a")

    @pytest.mark.asyncio
    async def test_an_absent_resource_still_takes_the_params_path(self, peer) -> None:
        result = await _put(peer, {"path": "app/card/p", "entity": ENTITY})
        assert int(result.status) == 200, result.result
        assert _bound(peer, "app/card/p")
