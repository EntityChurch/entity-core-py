"""The reactive re-evaluation re-derives ``install``'s entry under the
declarations ``install`` was decided under: the stored ``system/handler``'s.

``_installation_entry`` re-derives the entry ``install``'s check matched (`-G`
§12, row G-7) and promises *"the same call ``_dispatch_matched_compute_entry``
makes"*. That call reads ``system/compute``'s declared constraint keys through
the dispatch's resolver — the stored ``system/handler`` (S-13). The
re-derivation read ``COMPUTE_HANDLER_MANIFEST``'s literal instead.

The two differ on this peer whenever the stored entry does: ``system/handler:
register`` on ``system/handler/system/compute`` rewrites it
(``test_register_carries_constraint_keys_into_the_stored_handler``), and a peer
built ``without_type_registration()`` stores none. Then ``install`` matched one
entry and every re-evaluation ran under another's budget.

Driven on a built peer through its own compute extension, so the resolver is
the one ``PeerBuilder`` wires into it.
"""

from __future__ import annotations

from typing import Any

import pytest

from entity_core.capability.grant import Grant, create_capability_token
from entity_core.capability.issuance import record_issuance
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_core.types.registry import register_handlers
from entity_handlers.compute import ComputeExtension
from entity_handlers.manifest import COMPUTE_HANDLER_MANIFEST, build_handler_manifest

#: The bare name compute's own operations are addressed to, and the pattern its
#: manifest declares (``system/compute/*`` captures entity-native expressions).
COMPUTE = "system/compute"


@pytest.fixture
def peer():
    return PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()


def _emit(peer, path: str, entity: Entity) -> None:
    peer.emit_pathway.emit(path, entity, EmitContext.bootstrap())


def _read(peer, path: str) -> Entity | None:
    tree = peer.emit_pathway.entity_tree
    h = tree.get(tree.normalize_uri(path))
    return None if h is None else peer.emit_pathway.content_store.get(h)


def _redeclare_compute(peer, keys: list[str]) -> None:
    """The stored ``system/handler`` at ``system/compute``, rewritten as a
    re-registration leaves it, declaring ``keys``."""
    register_handlers(peer.emit_pathway, [build_handler_manifest(
        name="compute", pattern=COMPUTE,
        operations=COMPUTE_HANDLER_MANIFEST.data["operations"],
        constraint_keys=keys,
    )])


def _token(peer) -> Entity:
    """A: ``system/compute`` on ``app/*`` with a budget of 10 operations.
    B: the same, unconstrained. C: the tree reads and writes. A and B both
    carry ``content_store_access``, which the expression's by-hash children
    need on the reactive road."""
    def compute_entry(constraints: dict[str, Any] | None) -> Grant:
        g: dict[str, Any] = {
            "handlers": {"include": [COMPUTE]},
            "operations": {"include": ["*"]},
            "resources": {"include": ["app/*"]},
            "allowances": {"content_store_access": True},
        }
        if constraints is not None:
            g["constraints"] = constraints
        return Grant.from_dict(g)

    me = create_identity_entity(peer.keypair)
    peer.emit_pathway.content_store.put(me)
    token, _sig, _identity = create_capability_token(peer.keypair, me, [
        compute_entry({"system/compute": {"max_compute_operations": 10}}),
        compute_entry(None),
        Grant.create(handlers=["system/tree"], operations=["get", "put"], resources=["app/*"]),
    ])
    record_issuance(peer.emit_pathway, token)
    peer.emit_pathway.content_store.put(token)
    return token


def _costly(peer, adds: int = 20) -> None:
    """``adds`` nested additions over ``app/data``: over 10 operations."""
    cs = peer.emit_pathway.content_store
    _emit(peer, "app/data", Entity(type="compute/literal", data={"value": 1}))
    node = cs.put(Entity(type="compute/lookup/tree", data={"path": "app/data"}))
    one = cs.put(Entity(type="compute/literal", data={"value": 1}))
    for _ in range(adds - 1):
        node = cs.put(Entity(type="compute/arithmetic", data={
            "op": "add", "left": node, "right": one,
        }))
    _emit(peer, "app/expr", Entity(type="compute/arithmetic", data={
        "op": "add", "left": node, "right": one,
    }))


async def _install_then_change(peer) -> Entity:
    """Install over ``app/expr`` under :func:`_token`, move the dependency,
    and answer what the re-evaluation wrote."""
    _costly(peer)
    token = _token(peer)
    me = create_identity_entity(peer.keypair).compute_hash()
    ctx = HandlerContext(
        local_peer_id=peer.peer_id,
        remote_peer_id=peer.peer_id,
        handler_grant={"grants": []},
        caller_capability=dict(token.data),
        caller_capability_hash=token.compute_hash(),
        caller_capability_granter_peer_id=peer.peer_id,
        emit_pathway=peer.emit_pathway,
        handler_pattern=COMPUTE,
        resource_targets=["app/expr"],
        keypair=peer.keypair,
        remote_identity_hash=me,
        author_identity_hash=me,
        constraint_keys_for=peer._declared_constraint_keys,
    )
    ext = next(e for e in peer._extensions if isinstance(e, ComputeExtension))
    # COMPUTE 3.42 §5.5: the by-hash children resolve at Tier 0 only when
    # install names the ask; it is recorded for every re-evaluation.
    answer = await ext.handler()(
        COMPUTE, "install", {"data": {"content_store_access": True}}, ctx,
    )
    assert answer["status"] == 200, answer
    _emit(peer, "app/data", Entity(type="compute/literal", data={"value": 2}))
    written = _read(peer, answer["result"]["data"]["result_path"])
    assert written is not None
    return written


def test_a_stock_peer_stores_the_manifests_declaration(peer) -> None:
    """Where nothing rewrote it, the stored entry declares what the manifest
    does — the case in which the literal and the resolver agreed."""
    assert peer._declared_constraint_keys(COMPUTE) == frozenset(
        COMPUTE_HANDLER_MANIFEST.data["constraint_keys"],
    )


@pytest.mark.asyncio
async def test_control_a_budgeted_entry_does_not_hide_an_unbudgeted_one(peer) -> None:
    """Stock declarations: A is readable, and its budget of 10 does not admit
    install's ask (the peer's default), while B does — so B authorizes, at
    install and on every re-evaluation, and the re-evaluation completes (core
    `-P` §1; COMPUTE 3.42 C-P-1, on the reactive road).

    ⚠ This was the control *"A matched at install and on every
    re-evaluation, and its budget of 10 runs out"* — first-wins, which `-P`
    retires. With it goes this shape's power to tell the stored declarations
    from the manifest literal: A no longer decides whether or not it is
    readable. The mutation the file guards needs an entry that ADMITS and is
    unreadable under the stored declarations; through ``system/compute``'s one
    declared key, no such entry is also unreadable-free for B."""
    written = await _install_then_change(peer)
    assert written.type != "compute/error", written.data


@pytest.mark.asyncio
async def test_the_re_evaluation_reads_the_stored_declarations(peer) -> None:
    """Re-registered declaring no key: install skips A (§5.6) and matches B,
    so the re-evaluation runs under B, unconstrained, and completes.

    Red on the manifest literal: A was readable to the re-derivation alone,
    and the re-evaluation ran under a budget install never matched —
    ``budget_exhausted``."""
    _redeclare_compute(peer, [])
    assert peer._declared_constraint_keys(COMPUTE) == frozenset()
    written = await _install_then_change(peer)
    assert written.type != "compute/error", written.data


