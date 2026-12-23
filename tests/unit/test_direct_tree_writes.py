"""A write a subscriber must see goes through the emit pathway.

`EntityTree.set` and `.remove` bind and unbind with no change event: no
subscriber, follower, sync, revision tracker or auto-version is told. Five
handler operations wrote that way while the matching write went through the
pathway, so a subscriber saw a thing arrive and never saw it go (or, for
`resolve`, never saw it at all): `host/filesystem:delete` (2026-12-16),
`revision:resolve` and its metadata removals, `registry:unbind`, discovery's
departures, capability-policy canonicalization and `compute:uninstall`
(2026-12-17).

**The census** counts every direct `entity_tree.set(`/`.remove(` and
`tree.set(`/`.remove(` in `entity-handlers` against a ledger. Each entry names
why its site is not owed an event. The ledger is a ratchet both ways, as the
layering gate's are: a new site fails until it is argued for here, and an
entry that overstates its file fails too, so a fixed site cannot stay covered.
It counts the two spellings this package uses; a third (a renamed local) is
the next widening, and the census then grows to match.
"""

from __future__ import annotations

import asyncio
import re
from pathlib import Path

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import ChangeKind, EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.tree_registry import TreeRegistry
from entity_handlers import revision_perfile as pf
from entity_handlers.revision import (
    revision_handler,
)
from tests.own_code_grants import grant_own_code

HANDLERS = Path(__file__).resolve().parents[2] / "packages" / "entity-handlers" / "src" / "entity_handlers"
DIRECT = re.compile(r"\b(?:entity_tree|tree)\.(?:set|remove)\(")

#: file (relative to `entity_handlers/`) → (count, why no event is owed).
LEDGER: dict[str, tuple[int, str]] = {
    "clock.py": (3, "the clock's own counters, advanced on every emit: an event per tick would recurse"),
    "tree.py": (1, "a write to a non-default tree, which the emit pathway (the default tree's) does not serve"),
    "compute.py": (1, "the fallback when the evaluation has no emit pathway at all"),
    "continuation.py": (1, "the retention sweep of aged failure markers (§3.10.6): nothing asks for an event"),
    "registry.py": (2, "the retention sweep of decided pending entries (§6a.9.3): nothing asks for an event"),
    "host_filesystem/disk_state.py": (
        1, "the root's disk-state record, written from executor threads (an emit there tells nobody) "
           "and admitted for nobody (HOST-FILESYSTEM §5.6)",
    ),
}


def _census() -> dict[str, int]:
    found: dict[str, int] = {}
    for path in sorted(HANDLERS.rglob("*.py")):
        n = sum(
            1 for line in path.read_text().splitlines()
            if DIRECT.search(line) and not line.lstrip().startswith("#")
        )
        if n:
            found[str(path.relative_to(HANDLERS))] = n
    return found


def test_every_direct_tree_write_is_in_the_ledger() -> None:
    found = _census()
    unlisted = {f: n for f, n in found.items() if n > LEDGER.get(f, (0, ""))[0]}
    assert not unlisted, (
        f"direct tree writes beyond the ledger: {unlisted}. A subscriber is told nothing of "
        "them; write through the emit pathway, or argue the site into LEDGER"
    )


def test_no_ledger_entry_overstates_its_file() -> None:
    found = _census()
    stale = {f: (n, found.get(f, 0)) for f, (n, _why) in LEDGER.items() if found.get(f, 0) < n}
    assert not stale, f"ledger entries above their file's count (ledger, found): {stale}; shrink them"


def test_the_census_sees_both_spellings() -> None:
    assert DIRECT.search("ctx.emit_pathway.entity_tree.remove(path)")
    assert DIRECT.search("        tree.set(uri, h)")
    assert not DIRECT.search("ctx.emit_pathway.delete(uri, emit_ctx)")


# =============================================================================
# `revision:resolve` (§4.4.5)
# =============================================================================

OPEN = {"grants": [{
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
        handler_grant=OPEN, caller_capability=OPEN, emit_pathway=emit,
        tree_registry=TreeRegistry(emit.entity_tree, emit.content_store),
        handler_pattern="system/revision", serve_bound_for=lambda _p: OPEN,
    )


@pytest.mark.asyncio
async def test_resolve_tells_subscribers_of_the_path_and_the_conflict() -> None:
    """⛔ `resolve` bound and unbound the path with a bare tree write, so
    auto-version never versioned a resolution (§4.4.5: *"the tree.put from
    resolve triggers auto-version"*) and no follower saw it; the conflict
    entity's removal was silent too."""
    ctx = _peer()
    emit = ctx.emit_pathway
    doc = emit.emit("doc/f", Entity(type="test/file", data={"c": "mine"})).hash
    other = emit.content_store.put(Entity(type="test/file", data={"c": "theirs"}))
    # REVISION 4.0 §2.2: the record is at `.conflicts/f` inside the prefix.
    emit.emit("doc/.conflicts/f", pf.ConflictRecord("f", (
        pf.FrontierMember(b"\x00" + b"\x01" * 32, doc),
        pf.FrontierMember(b"\x00" + b"\x02" * 32, other),
    ), doc).to_entity())
    seen: list[tuple[str, ChangeKind]] = []

    class _Listen:
        async def on_change(self, event):
            seen.append((event.uri, event.kind))

    emit.subscribe("*", _Listen())
    r = await revision_handler(
        "system/revision", "resolve", {"data": {"prefix": "doc/", "path": "f", "resolved": None}}, ctx,
    )
    assert r["status"] == 200, r
    tree = emit.entity_tree
    want = {
        (tree.normalize_uri("doc/f"), ChangeKind.DELETED),
        (tree.normalize_uri("doc/.conflicts/f"), ChangeKind.DELETED),
    }
    for _ in range(20):
        if want <= set(seen):
            break
        await asyncio.sleep(0.01)
    assert want <= set(seen), seen
