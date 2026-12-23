"""`keep-both` as kept-version H-8 has it (KEPT §3d.3, §3d.4, §3p.1).

Field by field first; both kept only where a field `keep_both_fields` names
conflicts; which side keeps the path is `keep_both_order`'s, else the smaller
version hash; the kept copy is `{stem}.keep-both-{hex8}{ext}`.

⛔ py kept both sides whole, always, named the copy `{path}.keep-both-{hex8}`,
and took `hex8` from the hash **with its format code** (`00…`). go and rust take
the digest (SA-PY-181), so one pair of heads merged to two roots.
"""

from __future__ import annotations

from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.tree_registry import TreeRegistry
from entity_core.storage.trie import build_trie, collect_all_bindings
from entity_core.utils.ecf import get_hash_digest
from entity_handlers.revision import (
    VERSION_ENTRY_TYPE,
    _compute_prefix_hash,
    _head_path,
    keep_both_name,
    revision_handler,
    sorted_parents,
)
from tests.own_code_grants import grant_own_code

PREFIX = "doc/"
PERMISSIVE = {"grants": [{
    "handlers": {"include": ["*"]},
    "resources": {"include": ["*"]},
    "operations": {"include": ["*"]},
}]}


def _peer() -> HandlerContext:
    keypair = Keypair.generate()
    emit = EmitPathway(ContentStore(), EntityTree(keypair.peer_id))
    grant_own_code(emit, keypair, "system/revision")
    return HandlerContext(
        local_peer_id=keypair.peer_id, remote_peer_id="caller",
        handler_grant=PERMISSIVE, caller_capability=PERMISSIVE,
        emit_pathway=emit,
        tree_registry=TreeRegistry(emit.entity_tree, emit.content_store),
        handler_pattern="system/revision",
        serve_bound_for=lambda _pattern: PERMISSIVE,
    )


def _first(base: Any, a: Any, b: Any) -> Any:
    """Whichever of two children of ``base`` keeps the path: the entity whose
    content hash is smaller (REVISION 3.21 §4.4.4, *The order at a path*). It
    was the side whose VERSION hash was smaller (KEPT §3p.1 row three)."""
    ha = Entity(type="test/file", data=a).compute_hash()
    hb = Entity(type="test/file", data=b).compute_hash()
    return a if ha < hb else b


def _version(
    ctx: HandlerContext, path: str, entity: Entity, parents: list[bytes], rule: Entity,
) -> bytes:
    cs = ctx.emit_pathway.content_store
    root = build_trie(sorted([(path, cs.put(entity)), (".merge-rule", cs.put(rule))]), cs)
    return cs.put(Entity(
        type=VERSION_ENTRY_TYPE, data={"root": root, "parents": sorted_parents(parents)},
    ))


async def _keep_both(
    ctx: HandlerContext, base: Any, mine: Any, theirs: Any, *, path: str = "f.txt", **extra: Any,
) -> tuple[str, dict[str, Entity]]:
    """Merge ``theirs`` into a head at ``mine`` under `keep-both`; the merged
    version's hash and its bindings, as entities, less `.merge-rule` and the
    records under `.conflicts/`.

    REVISION 4.0: the rule is the state's `.merge-rule` record (§2.3a), so
    `keep-both` and its `keep_both_*` ride there, in every version; a merge's
    per-call value only decides (§5), and displays come from the state's
    rule. These rows passed them per call under 3.21."""
    cs = ctx.emit_pathway.content_store
    tree = ctx.emit_pathway.entity_tree
    ph = _compute_prefix_hash(ctx, PREFIX)
    rule = Entity(type="system/revision/merge-rule", data={
        "rules": [{"pattern": "*", "strategy": "keep-both"}], **extra,
    })
    b = _version(ctx, path, Entity(type="test/file", data=base), [], rule)
    m = _version(ctx, path, Entity(type="test/file", data=mine), [b], rule)
    t = _version(ctx, path, Entity(type="test/file", data=theirs), [b], rule)
    tree.set(tree.normalize_uri(_head_path(ph)), cs.put(Entity(type="system/hash", data={"hash": m})))
    tree.set(tree.normalize_uri(f"system/revision/{ph}/remotes/other-peer"), t)
    answer = await revision_handler(
        "system/revision", "merge",
        {"data": {"prefix": PREFIX, "remote_version": t}}, ctx,
    )
    assert answer["status"] == 200, answer
    version = answer["result"]["data"]["version"]
    bindings = dict(collect_all_bindings(cs.get(version).data["root"], "", cs))
    return version, {
        p: cs.get(h) for p, h in bindings.items()
        if p != ".merge-rule" and not p.startswith(".conflicts/")
    }


class TestTheName:
    """`REV-KEEP-BOTH-NAME`."""

    @pytest.mark.parametrize("path,expected", [
        ("notes.txt", "notes.keep-both-0a1b2c3d.txt"),
        ("dir/notes.tar.gz", "dir/notes.tar.keep-both-0a1b2c3d.gz"),
        (".profile", ".profile.keep-both-0a1b2c3d"),
        ("Makefile", "Makefile.keep-both-0a1b2c3d"),
        ("dir.d/Makefile", "dir.d/Makefile.keep-both-0a1b2c3d"),
    ])
    def test_the_copy_keeps_its_extension(self, path: str, expected: str) -> None:
        assert keep_both_name(path, "0a1b2c3d") == expected

    @pytest.mark.asyncio
    async def test_hex8_is_the_digests_first_four_bytes(self) -> None:
        _, bound = await _keep_both(_peer(), {"c": "base"}, {"c": "mine"}, {"c": "theirs"})
        kept = [p for p in bound if ".keep-both-" in p]
        assert len(kept) == 1, bound
        hex8 = kept[0][len("f.keep-both-"):-len(".txt")]
        copy = bound[kept[0]]
        assert hex8 == get_hash_digest(copy.compute_hash())[:4].hex()


class TestThreeWayFirst:
    """`REV-KEEP-BOTH-THREE-WAY-FIRST` and §3p.1 row 1."""

    @pytest.mark.asyncio
    async def test_different_fields_bind_one_merged_record_and_no_copy(self) -> None:
        _, bound = await _keep_both(
            _peer(), {"content": "x", "type": "a", "tag": 1},
            {"content": "x", "type": "b", "tag": 1}, {"content": "x", "type": "a", "tag": 2},
            keep_both_fields=["content"],
        )
        assert set(bound) == {"f.txt"}, bound
        assert bound["f.txt"].data == {"content": "x", "type": "b", "tag": 2}

    @pytest.mark.asyncio
    async def test_a_conflict_on_an_unnamed_field_takes_it_from_the_side_that_keeps_the_path(self) -> None:
        """§3p.1 row 1: one entity; the conflicting field from the first side,
        the other side's change to a field only it made kept."""
        base = {"content": "x", "label": "base", "tag": 1}
        mine = {"content": "x", "label": "mine", "tag": 1}
        theirs = {"content": "x", "label": "theirs", "tag": 2}
        _, bound = await _keep_both(_peer(), base, mine, theirs, keep_both_fields=["content"])
        assert set(bound) == {"f.txt"}, bound
        assert bound["f.txt"].data == {
            "content": "x", "tag": 2, "label": _first(base, mine, theirs)["label"],
        }

    @pytest.mark.asyncio
    async def test_a_conflict_on_a_named_field_keeps_both(self) -> None:
        _, bound = await _keep_both(
            _peer(), {"content": "x"}, {"content": "mine"}, {"content": "theirs"},
            keep_both_fields=["content"],
        )
        assert len(bound) == 2 and any(".keep-both-" in p for p in bound), bound

    @pytest.mark.asyncio
    async def test_an_empty_field_list_is_every_field(self) -> None:
        """§3p.1 row 2: read as absent, so any conflict keeps both."""
        _, bound = await _keep_both(
            _peer(), {"content": "x", "label": "base"},
            {"content": "x", "label": "mine"}, {"content": "x", "label": "theirs"},
            keep_both_fields=[],
        )
        assert len(bound) == 2, bound


class TestWhoKeepsThePath:
    """`REV-KEEP-BOTH-ORDER` and §3p.1 row 3."""

    @pytest.mark.asyncio
    async def test_keep_both_order_puts_the_greater_value_at_the_path_in_both_orders(self) -> None:
        """The later `modified_at` on the side the content order ranks SECOND,
        so the order is what moves it; without the order, the content order's
        side."""
        base = {"content": "base", "modified_at": 1}
        older = {"content": "old", "modified_at": 10}
        newer = next(
            n for n in ({"content": f"new-{i}", "modified_at": 20} for i in range(64))
            if _first(base, older, n) is older
        )
        for mine, theirs in ((older, newer), (newer, older)):
            _, bound = await _keep_both(
                _peer(), base, mine, theirs,
                keep_both_fields=["content"], keep_both_order="modified_at",
            )
            assert bound["f.txt"].data == newer, (mine, theirs)
            _, control = await _keep_both(_peer(), base, mine, theirs, keep_both_fields=["content"])
            assert control["f.txt"].data == older

    @pytest.mark.asyncio
    async def test_without_an_order_the_smaller_content_hash_keeps_the_path(self) -> None:
        base, a, b = {"c": "base"}, {"c": "a"}, {"c": "b"}
        for mine, theirs in ((a, b), (b, a)):
            _, bound = await _keep_both(_peer(), base, mine, theirs)
            assert bound["f.txt"].data == _first(base, a, b)


@pytest.mark.asyncio
async def test_two_peers_merging_each_others_head_make_one_version() -> None:
    """`REV-KEEP-BOTH-CONVERGES`, within this kernel: each order, same fields."""
    base, one, two = {"content": "x"}, {"content": "one"}, {"content": "two"}
    first, _ = await _keep_both(_peer(), base, one, two, keep_both_fields=["content"])
    second, _ = await _keep_both(_peer(), base, two, one, keep_both_fields=["content"])
    assert first == second
