"""Item 5 — a capability a handler holds is verified before it is spent.

Core §6.8 *Capability validity*: *"Whenever a capability is checked — at
dispatch, at a handler-level permission check, at a sub-dispatch — it MUST be
valid (not expired, not revoked)."* Go ``ROUTING-2026-11-14-d`` item 5, scoped by
arch ``ROUTING-2026-11-15-a`` §4 to the two **stored** capabilities spent as
authority: compute's ``apply.capability`` and the SDK dispatcher's capability
override. Both reached ``HandlerContext.execute_with_capability`` with nothing
having verified them, and the local dispatcher checks scope alone.

**go's oracle has no row that witnesses this**, so these are the evidence. Each
refusal row fails with ``verify_standing_capability``'s call removed from its
site; each control passes either way, so a refusal cannot be a dispatch that
never happened.

Not covered, by ruling: CONTINUATION's ``resume`` and REVISION's merge-handler
dispatch gate on the caller's capability as landed MUSTs (arch ``-15-a`` §2).
"""

from __future__ import annotations

import time
from typing import Any

import pytest

from entity_core.capability.issuance import issuance_record_path
from entity_core.capability.revocation import write_revocation_marker
from entity_core.capability.token import Grant
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import ExecuteResult, HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.sdk.dispatcher import ExecuteRequest, HandlerContextDispatcher
from entity_core.storage.emit import EmitContext
from entity_core.utils.path import invariant_signature_path
from tests.entity_native_helpers import register_bound_body

_CEILING = {
    "grants": [{
        "handlers": {"include": ["*"]},
        "operations": {"include": ["*"]},
        "resources": {"include": ["*"]},
        "allowances": {"content_store_access": True},
    }],
}
_WIDE = [{
    "handlers": {"include": ["*"]},
    "operations": {"include": ["*"]},
    "resources": {"include": ["*"]},
}]
TARGET = "app/data/item5"


def _now() -> int:
    return int(time.time() * 1000)


def _peer():
    return (
        PeerBuilder()
        .with_keypair(Keypair.generate())
        .with_all_handlers()
        .with_entity_native_handler(
            "app/native",
            "app/native/expr",
            {"compute": {"input_type": "primitive/any", "output_type": "primitive/any"}},
            # A-67 §15.4 / G-22a-5: a handler's authority is its grant, its
            # own program included, so the registrant grants it the read.
            internal_scope=[Grant.create(
                handlers=["system/tree"], operations=["get"], resources=["app/native/*"],
            )],
        )
        .build()
    )


def _signed_cap(peer, *, expires_at: int | None = None) -> Entity:
    """A root this peer granted itself, signed, kept the way install keeps one."""
    store = peer.emit_pathway.content_store
    identity_hash = store.put(create_identity_entity(peer.keypair))
    data: dict[str, Any] = {
        "grants": _WIDE,
        "granter": identity_hash,
        "grantee": identity_hash,
        "created_at": _now() - 600_000,
    }
    if expires_at is not None:
        data["expires_at"] = expires_at
    cap = Entity(type="system/capability/token", data=data)
    cap_hash = store.put(cap)
    sig_hash = store.put(create_signature_entity(peer.keypair, cap_hash, identity_hash))
    peer.entity_tree.set(
        peer.entity_tree.normalize_uri(invariant_signature_path(peer.peer_id, cap_hash)),
        sig_hash,
    )
    # -K §5.1: the operation that signs a root records it; this fixture
    # stands in for that operation (go's `recordLocalRoots`).
    peer.entity_tree.set(
        peer.entity_tree.normalize_uri(issuance_record_path(cap_hash)), cap_hash,
    )
    return cap


def _unsigned_cap(peer) -> Entity:
    """The same grants, named by nobody — what an expression or a caller can build."""
    cap = Entity(type="system/capability/token", data={"grants": _WIDE})
    peer.emit_pathway.content_store.put(cap)
    return cap


def _revoke(peer, cap: Entity) -> None:
    write_revocation_marker(
        peer.emit_pathway, cap.compute_hash(),
        emit_ctx=EmitContext.bootstrap(), revoked_at=_now(),
    )


# ---------------------------------------------------------------------------
# compute/apply.capability
# ---------------------------------------------------------------------------


def _build_apply(peer, cap: Entity) -> None:
    ctx = EmitContext.bootstrap()

    def emit(path: str, ent: Entity) -> bytes:
        peer.emit_pathway.emit(path, ent, ctx)
        return peer.emit_pathway.entity_tree.get(path)

    p_lookup = emit("app/native/p-lookup",
                    Entity(type="compute/lookup/scope", data={"name": "params"}))
    field_x = emit("app/native/field-x",
                   Entity(type="compute/field", data={"name": "x", "entity": p_lookup}))
    one = emit("app/native/one", Entity(type="compute/literal", data={"value": 1}))
    emit("app/native/expr",
         Entity(type="compute/arithmetic", data={"op": "add", "left": field_x, "right": one}))
    # core -J J1: bound after `build()` registered the handler, so re-register.
    register_bound_body(peer, "app/native")

    store = peer.emit_pathway.content_store
    x_lit = store.put(Entity(type="compute/literal", data={"value": 41}))
    res_hash = store.put(Entity(
        type="system/protocol/resource-target", data={"targets": [TARGET]},
    ))
    emit("app/caller", Entity(type="compute/apply", data={
        "path": "app/native",
        "operation": "compute",
        "args": {"x": x_lit},
        "capability": cap.compute_hash(),
        "resource": res_hash,
    }))


async def _eval(peer) -> ExecuteResult:
    return await peer._dispatch_local_execute(
        f"entity://{peer.peer_id}/system/compute", "eval", {"data": {"content_store_access": True}},
        _CEILING, None, None, resource_targets=["app/caller"],
    )


def _ran(result: ExecuteResult) -> bool:
    return (
        result.status == 200
        and isinstance(result.result, dict)
        and result.result.get("data") == 42
    )


class TestComputeApplyCapabilityIsVerified:
    @pytest.mark.asyncio
    async def test_control_a_signed_unrevoked_capability_dispatches(self):
        peer = _peer()
        _build_apply(peer, _signed_cap(peer))
        result = await _eval(peer)
        assert _ran(result), f"the control did not run: {result.status} {result.error}"

    @pytest.mark.asyncio
    async def test_an_unsigned_capability_does_not_dispatch(self):
        peer = _peer()
        _build_apply(peer, _unsigned_cap(peer))
        result = await _eval(peer)
        assert not _ran(result), (
            "compute/apply dispatched under a capability nobody signed: §6.8 "
            "Capability validity, and the local dispatcher checks scope alone"
        )

    @pytest.mark.asyncio
    async def test_a_revoked_capability_does_not_dispatch(self):
        peer = _peer()
        cap = _signed_cap(peer)
        _revoke(peer, cap)
        _build_apply(peer, cap)
        result = await _eval(peer)
        assert not _ran(result), "compute/apply dispatched under a revoked capability"

    @pytest.mark.asyncio
    async def test_an_expired_capability_does_not_dispatch(self):
        peer = _peer()
        # Past §5.2's 30 s skew allowance, or it is still valid.
        _build_apply(peer, _signed_cap(peer, expires_at=_now() - 120_000))
        result = await _eval(peer)
        assert not _ran(result), "compute/apply dispatched under an expired capability"


# ---------------------------------------------------------------------------
# The SDK dispatcher's capability override
# ---------------------------------------------------------------------------


def _sdk_dispatcher(peer) -> tuple[HandlerContextDispatcher, list[Any]]:
    reached: list[Any] = []

    async def recording(uri, operation, params, capability, *args, **kwargs):
        reached.append(capability)
        return ExecuteResult(status=200, result={"value": "ok"})

    ctx = HandlerContext(
        local_peer_id=peer.peer_id, remote_peer_id=peer.peer_id,
        handler_grant={}, caller_capability={}, emit_pathway=peer.emit_pathway,
        keypair=peer.keypair, handler_pattern_for=lambda p: "app/native",
        _execute_dispatcher=recording,
    )
    return HandlerContextDispatcher(ctx), reached


def _override(cap: Entity) -> ExecuteRequest:
    return ExecuteRequest(
        uri="system/tree", operation="get",
        params={"data": {"path": TARGET}},
        resource_targets=[TARGET],
        capability=cap.to_dict(),
    )


class TestSdkCapabilityOverrideIsVerified:
    @pytest.mark.asyncio
    async def test_control_a_signed_unrevoked_override_dispatches(self):
        peer = _peer()
        dispatcher, reached = _sdk_dispatcher(peer)
        result = await dispatcher.execute(_override(_signed_cap(peer)))
        assert result.status == 200 and len(reached) == 1, result

    @pytest.mark.asyncio
    async def test_an_unsigned_override_does_not_dispatch(self):
        peer = _peer()
        dispatcher, reached = _sdk_dispatcher(peer)
        result = await dispatcher.execute(_override(_unsigned_cap(peer)))
        assert reached == [] and result.status == 403, result

    @pytest.mark.asyncio
    async def test_a_revoked_override_does_not_dispatch(self):
        peer = _peer()
        cap = _signed_cap(peer)
        _revoke(peer, cap)
        dispatcher, reached = _sdk_dispatcher(peer)
        result = await dispatcher.execute(_override(cap))
        assert reached == [] and result.code == "capability_revoked", result

    @pytest.mark.asyncio
    async def test_a_remote_target_is_left_to_that_peer(self):
        """A capability rooted at B is B's to verify; checking it in our frame
        would refuse every correct cross-peer dispatch."""
        peer = _peer()
        dispatcher, reached = _sdk_dispatcher(peer)
        request = _override(_unsigned_cap(peer))
        request.uri = "entity://some-other-peer/system/tree"
        await dispatcher.execute(request)
        assert len(reached) == 1
