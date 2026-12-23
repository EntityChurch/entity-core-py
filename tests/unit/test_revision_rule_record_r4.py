"""FOLLOWING R-4: the merge base's `.merge-rule` decides, before any peer-local config.

> *"**0. The merge base's rule record.** If the merge base binds `.merge-rule`,
> the first entry whose `pattern` matches the path decides it. The record is read
> **from the merge base, never from either head**. **A path that no entry matches
> takes the default three-way, never §5.1's per-type or per-path config**."*
> — FOLLOWING §4.3 item 2, with §11.2, §13.1 and Amendment 5 (§15)

py had no step 0, so two peers configured differently merged one pair of heads
to two versions. These rows are go's REV-RULE-* and REV-KEEP-BOTH-ORDER-BESIDE,
driven in process. Each one that reads a peer config also runs a control
showing the config decides where no record is bound, because a row that only
asserts "one version" is passed by a peer that never reads its config at all.
That was py's state until af62d06.
"""

from __future__ import annotations

from itertools import count
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitContext, EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.tree_registry import TreeRegistry
from entity_core.storage.trie import build_trie, collect_all_bindings
from entity_core.types.deletion_marker import deletion_marker_hash
from entity_handlers.revision import (
    MERGE_RULE_TYPE,
    VERSION_ENTRY_TYPE,
    _compute_prefix_hash,
    _floor_hex,
    _head_path,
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
_nonce = count()


def _peer(*configs: tuple[str, dict[str, Any]]) -> HandlerContext:
    keypair = Keypair.generate()
    emit = EmitPathway(ContentStore(), EntityTree(keypair.peer_id))
    grant_own_code(emit, keypair, "system/revision")
    for name, data in configs:
        emit.emit(
            f"system/revision/config/merge/path/{name}",
            Entity(type="system/revision/merge-config", data=data),
            EmitContext.protocol(author="operator"),
        )
    return HandlerContext(
        local_peer_id=keypair.peer_id, remote_peer_id="caller",
        handler_grant=PERMISSIVE, caller_capability=PERMISSIVE,
        emit_pathway=emit,
        tree_registry=TreeRegistry(emit.entity_tree, emit.content_store),
        handler_pattern="system/revision",
        serve_bound_for=lambda _pattern: PERMISSIVE,
    )


def _doc(a: Any, b: Any) -> Entity:
    return Entity(type="test/doc", data={"a": a, "b": b})


def _rule(rules: Any, **fields: Any) -> Entity:
    return Entity(type=MERGE_RULE_TYPE, data={"rules": rules, **fields})


def _version(ctx: HandlerContext, bindings: dict[str, Any], parents: list[bytes]) -> bytes:
    cs = ctx.emit_pathway.content_store
    items = sorted(
        (p, e if isinstance(e, bytes) else cs.put(e)) for p, e in bindings.items()
    )
    root = build_trie(items, cs)
    return cs.put(Entity(
        type=VERSION_ENTRY_TYPE, data={"root": root, "parents": sorted_parents(parents)},
    ))


async def _merge(
    ctx: HandlerContext, base: dict[str, Any], mine: dict[str, Any], theirs: dict[str, Any],
    **params: Any,
) -> tuple[dict[str, Any], dict[str, bytes]]:
    """Merge a head at base+``theirs`` into one at base+``mine``; the answer's
    data and the merged version's bindings (empty where there is none)."""
    cs = ctx.emit_pathway.content_store
    tree = ctx.emit_pathway.entity_tree
    ph = _compute_prefix_hash(ctx, PREFIX)
    b = _version(ctx, base, [])
    m = _version(ctx, {**base, **mine}, [b])
    t = _version(ctx, {**base, **theirs}, [b])
    tree.set(tree.normalize_uri(_head_path(ph)), cs.put(Entity(type="system/hash", data={"hash": m})))
    tree.set(tree.normalize_uri(f"system/revision/{ph}/remotes/other-peer"), t)
    answer = await revision_handler(
        "system/revision", "merge",
        {"data": {"prefix": PREFIX, "remote_version": t, **params}}, ctx,
    )
    data = answer["result"]["data"]
    if answer["status"] != 200:
        return {"status": answer["status"], **data}, {}
    version = data.get("version")
    bindings = dict(collect_all_bindings(cs.get(version).data["root"], "", cs)) if version else {}
    return data, bindings


def _two_paths(tag: str) -> tuple[dict, dict, dict]:
    """`decided`: one field changed two ways, a conflict under three-way.
    `unmatched`: two different fields, a clean field merge under three-way."""
    n = f"{tag}{next(_nonce)}"
    base = {f"decided-{n}": _doc("0", "0"), f"unmatched-{n}": _doc("0", "0")}
    mine = {f"decided-{n}": _doc("L", "0"), f"unmatched-{n}": _doc("L", "0")}
    theirs = {f"decided-{n}": _doc("R", "0"), f"unmatched-{n}": _doc("0", "R")}
    return base, mine, theirs


def _names(base: dict[str, Any]) -> tuple[str, str]:
    return (
        next(p for p in base if p.startswith("decided")),
        next(p for p in base if p.startswith("unmatched")),
    )


async def _decided(base, mine, theirs, record: list[dict[str, Any]], **params: Any) -> str:
    """Which strategy's answer the `decided` path got, on a peer with no
    config, under a base record with entries ``record``. Under the
    `deterministic` merge order `target-wins` keeps the head with the smaller
    version hash and `source-wins` the other, so the answer is read against
    this merge's own heads: a record changes the base, and with it both
    heads' hashes."""
    decided, _ = _names(base)
    ctx = _peer()
    base = {**base, ".merge-rule": _rule(record)}
    data, bindings = await _merge(ctx, base, mine, theirs, **params)
    assert decided in bindings, data
    b = _version(ctx, base, [])
    m, t = _version(ctx, {**base, **mine}, [b]), _version(ctx, {**base, **theirs}, [b])
    smaller, larger = (mine, theirs) if m < t else (theirs, mine)
    got = ctx.emit_pathway.content_store.get(bindings[decided]).data
    return {smaller[decided].data["a"]: "target-wins", larger[decided].data["a"]: "source-wins"}[got["a"]]


def _configs(strategy: str) -> tuple[tuple[str, dict[str, Any]], ...]:
    return (("everything", {"pattern": "*", "strategy": strategy}),)


async def _under_both_configs(base, mine, theirs, **params) -> tuple[Any, Any]:
    a, _ = await _merge(_peer(*_configs("source-wins")), base, mine, theirs, **params)
    b, _ = await _merge(_peer(*_configs("target-wins")), base, mine, theirs, **params)
    return a.get("version"), b.get("version")


class TestStepZero:
    @pytest.mark.asyncio
    async def test_rev_rule_from_base_one_version_under_two_peer_configs(self) -> None:
        base, mine, theirs = _two_paths("fb")
        decided = next(p for p in base if p.startswith("decided"))
        base[".merge-rule"] = _rule([{"pattern": decided, "strategy": "keep-both"}])
        a, b = await _under_both_configs(base, mine, theirs)
        assert a is not None and a == b, "the base's record did not decide over peer config"

    @pytest.mark.asyncio
    async def test_control_with_no_record_the_peer_configs_decide(self) -> None:
        base, mine, theirs = _two_paths("fbctl")
        a, b = await _under_both_configs(base, mine, theirs)
        assert a != b, "with no record the two peer configs merged to one version"

    @pytest.mark.asyncio
    async def test_an_unmatched_path_takes_the_default_three_way(self) -> None:
        base, mine, theirs = _two_paths("um")
        decided, unmatched = _names(base)
        record = [{"pattern": decided, "strategy": "target-wins"}]
        ctx = _peer(*_configs("source-wins"))
        _, bindings = await _merge(ctx, {**base, ".merge-rule": _rule(record)}, mine, theirs)
        cs = ctx.emit_pathway.content_store
        assert cs.get(bindings[unmatched]).data == {"a": "L", "b": "R"}, (
            "an unmatched path fell to the peer's source-wins config"
        )
        assert await _decided(base, mine, theirs, record) == "target-wins"

    @pytest.mark.asyncio
    async def test_the_first_matching_entry_decides(self) -> None:
        base, mine, theirs = _two_paths("first")
        decided, _ = _names(base)
        got = await _decided(base, mine, theirs, [
            {"pattern": decided, "strategy": "source-wins"},
            {"pattern": "*", "strategy": "target-wins"},
        ])
        assert got == "source-wins"

    @pytest.mark.asyncio
    async def test_a_per_call_strategy_decides_over_the_record(self) -> None:
        base, mine, theirs = _two_paths("percall")
        decided, _ = _names(base)
        got = await _decided(
            base, mine, theirs, [{"pattern": decided, "strategy": "source-wins"}],
            strategy="target-wins",
        )
        assert got == "target-wins"


class TestWhatIsNoRecord:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("where,entity", [
        (".merge-rule", Entity(type="test/doc", data={"rules": []})),
        ("notes/.merge-rule", _rule([{"pattern": "*", "strategy": "keep-both"}])),
    ])
    async def test_another_type_or_a_deeper_path_is_not_read(self, where, entity) -> None:
        base, mine, theirs = _two_paths("notrec")
        base[where] = entity
        a, b = await _under_both_configs(base, mine, theirs)
        assert a != b, f"{where} was read as a rule record"

    @pytest.mark.asyncio
    async def test_rev_rule_marker_1_a_deletion_marker_is_no_record(self) -> None:
        base, mine, theirs = _two_paths("marker")
        decided = next(p for p in base if p.startswith("decided"))
        base[".merge-rule"] = deletion_marker_hash()
        ctx = _peer(("kb", {"pattern": decided, "strategy": "keep-both"}))
        data, bindings = await _merge(ctx, base, mine, theirs)
        assert data["status"] == "merged", data
        assert any(".keep-both-" in p for p in bindings), "the peer config did not decide"

    @pytest.mark.asyncio
    async def test_a_record_bound_and_not_held_is_409_naming_the_base(self) -> None:
        base, mine, theirs = _two_paths("unheld")
        ctx = _peer()
        absent = _rule([{"pattern": "*", "strategy": "source-wins"}]).compute_hash()
        base[".merge-rule"] = absent
        data, _ = await _merge(ctx, base, mine, theirs)
        assert (data["status"], data["code"]) == (409, "shallow_history"), data
        assert data["version"] == _version(ctx, base, [])

    @pytest.mark.asyncio
    async def test_malformed_rules_is_still_a_record_every_path_three_way(self) -> None:
        base, mine, theirs = _two_paths("malformed")
        base[".merge-rule"] = _rule("not a list")
        a, b = await _under_both_configs(base, mine, theirs)
        assert a == b, "a malformed record fell to peer config (§11.2)"


class TestSkippedEntries:
    """⛔ R-4 item 5, a security ruling: an entry naming a handler is skipped,
    and so is one §2.3's rejection contract would refuse (§11.2)."""

    @pytest.mark.asyncio
    # `then` is the next entry's strategy, chosen to differ from what the
    # entry would give if it were read: an unresolvable one (the sentinel with
    # no dispatch, an unknown strategy) is a conflict, which keeps the local
    # side, as `target-wins` does.
    @pytest.mark.parametrize("entry,then", [
        ({"strategy": "handler", "handler": "app/merge/x"}, "source-wins"),
        ({"strategy": "source-wins", "handler": "app/merge/x"}, "target-wins"),
        ({"strategy": "source-wins", "deletion_resolution": "app/merge/x"}, "target-wins"),
        ({"strategy": "not-a-strategy"}, "source-wins"),
        ({}, "source-wins"),
    ])
    async def test_the_entry_is_skipped_and_the_next_decides(self, entry, then) -> None:
        base, mine, theirs = _two_paths("skip")
        decided, _ = _names(base)
        got = await _decided(base, mine, theirs, [
            {"pattern": decided, **entry},
            {"pattern": decided, "strategy": then},
        ])
        assert got == then

    @pytest.mark.asyncio
    async def test_control_a_clean_entry_in_that_place_decides(self) -> None:
        base, mine, theirs = _two_paths("skipctl")
        decided, _ = _names(base)
        got = await _decided(base, mine, theirs, [
            {"pattern": decided, "strategy": "source-wins"},
            {"pattern": decided, "strategy": "target-wins"},
        ])
        assert got == "source-wins"


class TestKeepBothOrderBeside:
    """REV-KEEP-BOTH-ORDER-BESIDE (KEPT §3r.1; FOLLOWING Am. 5)."""

    async def _collide(self, *, record: bool, beside: str) -> tuple[bool, bool]:
        """Two entries colliding on `content` at `notes`, each side's head
        declaring its own entry under `.d/{entry_hex}/`. The local side
        declares 300 at `k1` and 100 at `k9`, the remote 200, and the nonce is
        chosen so the local version sorts second. Returns whether the local
        entry keeps the path, and whether the hash order alone would give it."""
        for _ in range(64):
            ctx = _peer()
            cs = ctx.emit_pathway.content_store
            n = next(_nonce)
            local = Entity(type="test/file", data={"content": f"L{n}"})
            remote = Entity(type="test/file", data={"content": f"R{n}"})
            lh, rh = cs.put(local), cs.put(remote)
            base = {"notes": Entity(type="test/file", data={"content": "0"})}
            # Declared under the `beside` given, so an unclean one that were
            # read would find them and rank by them.
            mine = {
                "notes": local,
                f"{beside}{_floor_hex(cs, lh)}/k1": Entity(type="test/decl", data={"modified_at": 300}),
                f"{beside}{_floor_hex(cs, lh)}/k9": Entity(type="test/decl", data={"modified_at": 100}),
            }
            theirs = {
                "notes": remote,
                f"{beside}{_floor_hex(cs, rh)}/k1": Entity(type="test/decl", data={"modified_at": 200}),
            }
            params: dict[str, Any] = {"strategy": "keep-both", "keep_both_fields": ["content"]}
            order = {"keep_both_order": "modified_at", "keep_both_order_beside": beside}
            if record:
                base[".merge-rule"] = _rule([{"pattern": "*", "strategy": "keep-both"}],
                                            keep_both_fields=["content"], **order)
                params = {}
            else:
                params.update(order)
            b = _version(ctx, base, [])
            if _version(ctx, {**base, **mine}, [b]) < _version(ctx, {**base, **theirs}, [b]):
                continue
            _, bindings = await _merge(ctx, base, mine, theirs, **params)
            return bindings["notes"] == lh, False
        raise AssertionError("no nonce put the local version second")

    @pytest.mark.asyncio
    async def test_per_call_the_later_declaration_keeps_the_path(self) -> None:
        kept_local, by_hash = await self._collide(record=False, beside=".d/")
        assert kept_local and not by_hash

    @pytest.mark.asyncio
    async def test_carried_by_the_base_record(self) -> None:
        kept_local, _ = await self._collide(record=True, beside=".d/")
        assert kept_local

    @pytest.mark.asyncio
    @pytest.mark.parametrize("beside", ["../x/", "./d/", "/.d/", ".d//", "a/../d/"])
    async def test_an_unclean_beside_is_absent_and_the_hash_order_decides(self, beside) -> None:
        kept_local, _ = await self._collide(record=False, beside=beside)
        assert not kept_local
