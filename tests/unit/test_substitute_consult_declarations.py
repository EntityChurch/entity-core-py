"""§5.6 at the substitute consult: whose declarations the consult's grant
entries are read under, and what a context with no resolver reads.

``_find_consult_grants`` read a context with no ``constraint_keys_for`` as
``None`` — *do not skip* — so an entry carrying a key nobody declared was
read as unconstrained. It is ``constraint_keys_declared`` now: no resolver,
nothing declared, the entry skipped (fail closed).

The xfail rows are the production gap the fixtures in
``tests/substitute_declarations.py`` work around: a built peer declares
neither consult key for ``system/substitute/sources``. Strict, so a fix
flips them red and they are deleted with the workaround.
"""

from __future__ import annotations

from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.types.registry import register_handlers
from entity_handlers.manifest import build_handler_manifest
from entity_handlers.substitute.chain import (
    SUBSTITUTE_SOURCES_HANDLER,
    _find_consult_grants,
)
from tests.substitute_declarations import consult_declarations

CLAIMED = b"\x00" + b"\x11" * 32
CONSULT_KEYS = frozenset({"source_peer_id", "substitute_types"})


@pytest.fixture
def peer():
    return PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()


def _consult(peer, grant: dict[str, Any], resolver) -> list[dict[str, Any]]:
    ctx = HandlerContext(
        local_peer_id=peer.peer_id,
        remote_peer_id=peer.peer_id,
        handler_grant={"grants": []},
        caller_capability={"type": "system/capability/token", "data": {"grants": [grant]}},
        handler_pattern="system/content",
        emit_pathway=peer.emit_pathway,
        resource_targets=["app/x"],
        caller_capability_granter_peer_id=peer.peer_id,
        constraint_keys_for=resolver,
    )
    return _find_consult_grants(ctx, CLAIMED, now_ms=0)


_CONSTRAINED = {
    "handlers": {"include": [SUBSTITUTE_SOURCES_HANDLER]},
    "operations": {"include": ["consult"]},
    "resources": {"include": ["*"]},
    "constraints": {"source_peer_id": CLAIMED},
}


def test_a_context_with_no_resolver_declares_no_key(peer) -> None:
    """Red on the ``None`` fallback chain.py carried until 2026-12-09: the
    entry, whose constraint names the claimed source, was consulted under."""
    assert _consult(peer, _CONSTRAINED, None) == []


def test_control_the_entry_is_consulted_where_its_key_is_declared(peer) -> None:
    assert _consult(peer, _CONSTRAINED, consult_declarations) == [_CONSTRAINED]


@pytest.mark.xfail(strict=True, reason=(
    "py declares source_peer_id/substitute_types on system/substitute/http's "
    "manifest and stores no system/handler at system/substitute/sources"
))
def test_a_built_peer_declares_the_consult_keys(peer) -> None:
    assert peer._declared_constraint_keys(SUBSTITUTE_SOURCES_HANDLER) == CONSULT_KEYS


@pytest.mark.xfail(strict=True, reason=(
    "Peer._declared_constraint_keys reads the declaration of the runnable body "
    "_resolve_handler returns; for a manifest with no body that is system/*'s"
))
def test_a_declaration_stored_at_the_consult_pattern_is_read(peer) -> None:
    register_handlers(peer.emit_pathway, [build_handler_manifest(
        name="substitute-sources", pattern=SUBSTITUTE_SOURCES_HANDLER,
        operations={"consult": {}}, constraint_keys=sorted(CONSULT_KEYS),
    )])
    assert peer._declared_constraint_keys(SUBSTITUTE_SOURCES_HANDLER) == CONSULT_KEYS
