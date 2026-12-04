"""A `tree:merge` `source_envelope` built the way a sender builds one.

The companion and identity rows drive *arrival* through `system/tree:merge`.
They built the snapshot in the v3.x flat ``{bindings: {...}}`` form, which a
merge no longer reads: §3.1's snapshot is ``{root}``, and under a caller
capability every trie node the merge reads must be supplied (A-67 DRAFT 3
Amendment 1 §13.1). So the envelope carries a real trie, its nodes, and
``carried``.
"""

from __future__ import annotations

from typing import Any

from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.trie import build_trie, collect_trie_entities_except


def snapshot_envelope(bindings: dict[str, bytes], carried: list[Entity]) -> dict[str, Any]:
    """An envelope whose snapshot binds exactly ``bindings`` and whose
    ``included`` carries the trie's nodes and ``carried``."""
    scratch = ContentStore()
    root = build_trie(sorted(bindings.items()), scratch)
    snapshot = Entity(type="system/tree/snapshot", data={"root": root})
    nodes: dict[bytes, dict] = {}
    # Nodes only: ``scratch`` never held the leaves, which ride in ``carried``
    # (or are the receiver's own). A refused leaf is neither carried nor
    # checked; without that the walk is a strict bundle and fails on them.
    collect_trie_entities_except(root, set(), scratch, nodes, serves=lambda _h: False)
    included = {h.hex(): node for h, node in nodes.items()}
    included.update({e.compute_hash().hex(): e.to_dict(include_hash=True) for e in carried})
    return {"root": snapshot.to_dict(include_hash=True), "included": included}
