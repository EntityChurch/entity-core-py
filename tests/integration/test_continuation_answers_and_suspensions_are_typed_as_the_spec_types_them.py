"""`EXTENSION-CONTINUATION` — what `advance` answers, and the depth brake's
suspended record, are typed as the specification types them.

1. **`advance` has no output type.** §3.1 declares an `output_type` for
   `install` alone, and §3.3–§3.5 answer `{advanced, …}`. This peer declared
   and answered a `system/continuation/advance-result` that §7.3 does not list
   and nothing defines — the defect `resume-result` and `abandon-result` were
   (resume draft R5, the statement: *"a peer that answers with an invented
   type stops"*). The map now rides as `primitive/any`, as `abandon`'s does.
2. **The depth brake's `system/continuation/suspended` is a §2.4 one.**
   `original_author: system/hash` is required (*"identifies who initiated the
   chain"*) and was never written; an absent `resource` was written as a
   null, which is no `system/protocol/resource-target`.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from entity_core.capability.grant import create_full_access_grant
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import ExecuteResult, HandlerContext
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.bounds import Bounds
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.types.definitions import get_all_type_entities
from entity_core.types.registry import register_types
from entity_handlers import continuation as continuation_module
from entity_handlers import manifest as manifest_module
from entity_handlers.continuation import (
    CONTINUATION_SUSPENDED_TYPE,
    DEFAULT_MAX_CHAIN_DEPTH,
    _advance_forward,
    _advancement_not_found,
)
from entity_handlers.manifest import CONTINUATION_HANDLER_MANIFEST
from entity_handlers.type_handler import value_type_violation
from tests.continuation_caps import host_dispatch_cap

_CONTINUATION_TYPE_NAME = re.compile(r"^system/continuation/[a-z-]+(?:/[a-z-]+)*$")


def _ctx(bounds: Bounds | None, **identity) -> tuple[EmitPathway, HandlerContext, bytes]:
    kp = Keypair.generate()
    ep = EmitPathway(ContentStore(), EntityTree(kp.peer_id))
    register_types(ep)
    cap_hash = host_dispatch_cap(ep, kp)
    permissive = create_full_access_grant()

    async def _dispatch(*a, **k) -> ExecuteResult:
        return ExecuteResult(status=200, result={})

    ctx = HandlerContext(
        local_peer_id=kp.peer_id,
        remote_peer_id="remote-peer-id",
        handler_grant=permissive,
        caller_capability={"grants": [g.to_dict() for g in permissive]},
        emit_pathway=ep,
        keypair=kp,
        bounds=bounds,
        chain_id=bounds.chain_id if bounds else None,
        _execute_dispatcher=_dispatch,
        **identity,
    )
    return ep, ctx, cap_hash


async def _forward(ctx: HandlerContext, cap_hash: bytes) -> dict:
    return await _advance_forward(
        cont_data={
            "target": "remote/handler",
            "operation": "do",
            "params": {},
            "remaining_executions": 1,
            "dispatch_capability": cap_hash,
        },
        result={"data": {}},
        status=200,
        continuation_path="test-cont",
        full_uri="/peer/test-cont",
        content_hash=b"\x00" + b"\x02" * 32,
        ctx=ctx,
    )


class TestAdvanceDeclaresAndAnswersNoInventedType:
    def test_the_manifest_declares_no_output_type_for_advance(self):
        """§3.1: `advance: {input_type: "system/continuation/advance-request"}`."""
        ops = CONTINUATION_HANDLER_MANIFEST.data["operations"]
        assert "output_type" not in ops["advance"], ops["advance"]

    def test_nothing_to_advance_answers_an_untyped_map(self):
        """§3.3 step 5: `{status: 200, result: {advanced: false}}`."""
        resp = _advancement_not_found()
        assert resp["status"] == 200
        assert resp["result"]["type"] == "primitive/any", resp
        assert resp["result"]["data"]["advanced"] is False

    @pytest.mark.asyncio
    async def test_a_forward_advance_answers_an_untyped_map(self):
        """§3.4: `{status: 200, result: {advanced: true}}`."""
        _, ctx, cap_hash = _ctx(Bounds(chain_id="c1"))
        resp = await _forward(ctx, cap_hash)
        assert resp["status"] == 200, resp
        assert resp["result"]["type"] == "primitive/any", resp
        assert resp["result"]["data"]["advanced"] is True

    @pytest.mark.parametrize("module", [continuation_module, manifest_module])
    def test_every_continuation_type_named_in_source_is_one_this_peer_defines(self, module):
        """The gate for the class: a `system/continuation/<name>` string in the
        handler or its manifest names a type this peer publishes. Red with
        `advance-result` (6 sites and the manifest), as it would have been
        with `resume-result` and `abandon-result`."""
        defined = {e.data["name"] for e in get_all_type_entities()}
        tree = ast.parse(Path(module.__file__).read_text())
        named = {
            node.value
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and _CONTINUATION_TYPE_NAME.match(node.value)
        }
        assert named, "the gate reads nothing; the pattern no longer matches"
        assert named <= defined, sorted(named - defined)


class TestTheDepthBrakesSuspendedRecordIsASection24One:
    @pytest.mark.asyncio
    async def test_it_conforms_to_the_suspended_type_and_names_the_chains_author(self):
        author = create_identity_entity(Keypair.generate()).compute_hash()
        ep, ctx, cap_hash = _ctx(
            Bounds(chain_id="chain-run", chain_depth=DEFAULT_MAX_CHAIN_DEPTH),
            author_identity_hash=author,
        )
        resp = await _forward(ctx, cap_hash)
        assert resp["status"] == 429, resp

        h = ep.entity_tree.get(ep.entity_tree.normalize_uri(
            "system/continuation/suspended/chain-run",
        ))
        assert h is not None, "the brake persisted no suspended record"
        ent = ep.content_store.get(h)
        assert ent.type == CONTINUATION_SUSPENDED_TYPE
        assert value_type_violation(ent.data, CONTINUATION_SUSPENDED_TYPE, ctx) is None, ent.data
        assert ent.data["original_author"] == author

    @pytest.mark.asyncio
    async def test_an_advance_nobody_authored_names_this_host(self):
        """No propagated author and no session identity: the advance is the
        peer's own act, so the chain is this host's."""
        ep, ctx, cap_hash = _ctx(
            Bounds(chain_id="chain-own", chain_depth=DEFAULT_MAX_CHAIN_DEPTH),
        )
        await _forward(ctx, cap_hash)

        ent = ep.content_store.get(ep.entity_tree.get(ep.entity_tree.normalize_uri(
            "system/continuation/suspended/chain-own",
        )))
        assert ent.data["original_author"] == (
            create_identity_entity(ctx.keypair).compute_hash()
        )
