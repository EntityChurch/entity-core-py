"""Registering an entity-native handler's body after the builder has run.

Core ``-J`` J1: ``register`` records the hash bound at ``expression_path``, and
dispatch runs only that expression — so a body bound AFTER registration is
refused ``403 permission_denied`` (row EN-PIN-3). The builder's
``with_entity_native_handler`` registers at ``build()``, and most rows bind the
body only once the peer exists. They re-register, which is the act that
changes a handler's body.

This is the builder's OWN registration re-run — ``register_handlers``, the
peer's own act that seeded the handler in the first place, over the manifest
the stored interface and handler entities carry — not a forged record: the
``expression`` it writes is read from the tree, exactly as at ``build()``.
"""

from __future__ import annotations

from typing import Any

from entity_core.types.registry import _normalize_pattern, register_handlers


def register_bound_body(peer: Any, pattern: str) -> bytes:
    """Re-register the entity-native handler at ``pattern`` now that its body
    is bound; returns the hash it recorded."""
    from entity_handlers.manifest import build_handler_manifest

    tree, store = peer.emit_pathway.entity_tree, peer.emit_pathway.content_store
    handler = store.get(tree.get(tree.normalize_uri(_normalize_pattern(pattern))))
    assert handler is not None and handler.type == "system/handler", pattern
    interface = store.get(tree.get(tree.normalize_uri(handler.data["interface"])))
    assert interface is not None, handler.data["interface"]
    register_handlers(peer.emit_pathway, [build_handler_manifest(
        name=interface.data["name"],
        pattern=interface.data["pattern"],
        operations=interface.data["operations"],
        expression_path=handler.data.get("expression_path"),
        internal_scope=handler.data.get("internal_scope"),
        max_scope=handler.data.get("max_scope"),
        constraint_keys=handler.data.get("constraint_keys"),
    )])
    stored = store.get(tree.get(tree.normalize_uri(_normalize_pattern(pattern))))
    recorded = stored.data.get("expression")
    assert isinstance(recorded, bytes), f"nothing is bound at {pattern}'s expression_path"
    return recorded
