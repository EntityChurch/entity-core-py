"""Two TREE facts the cohort's gate now pins, driven over a socket here.

**`put` with `entity: null` removes the binding** (`ENTITY-CORE-PROTOCOL` §3.9
`system/tree/put-request`: *"Absent or null: remove binding at path; 404
not_found if none (§6.3)"*; §1.3: a received null is treated as absent for
application logic). go took CBOR null as *no entity* only when the member was
absent, and refused a present null `400 invalid_request`. py already removed;
these rows hold it, in go's rows' shape:
`tree_operations.put_remove_null_entity_bound_200` and
`tree_operations.put_remove_null_entity_unbound_404_not_found`. The null rides
the wire as CBOR null in `params.data`, which is the input go's own
constructor could not build.

**`tree:extract` has no `since`.** `EXTENSION-TREE` 4.19: *"`tree:extract`
filters by `paths` only"* — `since` was withdrawn in 3.15, and incremental
transport is REVISION `fetch-diff`. So no extract answer depends on a `since`
member, and the four codes go retired with it (`since_not_found`,
`no_local_state`, `conflicting_filters`, `scope_mismatch`) are emitted by no
TREE operation here.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

import pytest

from entity_core.capability.grant import Grant
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.utils.ecf import compute_ecf_hash, get_default_hash_algorithm
from tests.dial import accept_any_peer
from tests.source_index import source_nodes

BASE = "system/validate/tree-remove"
TREE_PY = (
    Path(__file__).resolve().parents[2]
    / "packages/entity-handlers/src/entity_handlers/tree.py"
)
RETIRED_EXTRACT_CODES = ("since_not_found", "no_local_state", "conflicting_filters", "scope_mismatch")


def _entity(entity_type: str, data: Any) -> dict[str, Any]:
    h = compute_ecf_hash({"type": entity_type, "data": data}, get_default_hash_algorithm())
    return {"type": entity_type, "data": data, "content_hash": h}


@pytest.fixture
async def server():
    peer = (
        PeerBuilder()
        .with_keypair(Keypair.generate())
        .with_all_handlers()
        .with_default_grants([Grant.create(handlers=["*"], operations=["*"], resources=["*"])])
        .debug_mode(True)
        .build()
    )
    await peer.start("127.0.0.1", 0)
    host, port = peer._server.sockets[0].getsockname()[:2]  # type: ignore[union-attr]
    conn = await Connection.connect(host, port, Keypair.generate(), accept_identity=accept_any_peer)
    try:
        yield peer, conn
    finally:
        conn.close()
        await conn.wait_closed()
        await peer.stop()


async def _tree(peer, conn, operation: str, path: str, data: dict[str, Any]) -> tuple[int, str, Any]:
    result = await conn.execute(
        f"entity://{peer.peer_id}/system/tree",
        operation,
        {"type": f"system/tree/{operation}-request", "data": data},
        resource={"targets": [path]},
    )
    body = (result.result or {}).get("data")
    code = body.get("code", "") if isinstance(body, dict) else ""
    return int(result.status), code, result.result


class TestPutWithANullEntityRemoves:
    @pytest.mark.asyncio
    async def test_bound_200_and_a_get_then_answers_404(self, server) -> None:
        peer, conn = server
        path = f"{BASE}/null-bound"
        status, code, _ = await _tree(peer, conn, "put", path, {"entity": _entity("app/probe", {"v": 1})})
        assert (status, code) == (200, ""), "control: the binding must land first"
        status, code, _ = await _tree(peer, conn, "put", path, {"entity": None})
        assert status == 200, f"put with entity: null at a bound path answered {status}/{code!r} (core §3.9)"
        status, code, _ = await _tree(peer, conn, "get", path, {})
        assert status == 404, f"get after the null-entity removal answered {status}/{code!r}: still bound"

    @pytest.mark.asyncio
    async def test_unbound_404_not_found_and_the_tree_is_unchanged(self, server) -> None:
        peer, conn = server
        path = f"{BASE}/null-never-bound"
        status, code, _ = await _tree(peer, conn, "put", path, {"entity": None})
        assert (status, code) == (404, "not_found"), (
            f"put with entity: null at an unbound path answered {status}/{code!r}; "
            "§3.9 / §6.3: a removal answers for the binding it names"
        )
        status, _, _ = await _tree(peer, conn, "get", path, {})
        assert status == 404, "the refused removal changed the tree"

    @pytest.mark.asyncio
    async def test_a_null_and_an_absent_entity_answer_alike(self, server) -> None:
        """§1.3: null is absent for application logic, so the two removals are
        one input. Bound and unbound, each pair answers the same."""
        peer, conn = server
        answers = {}
        for form, data in (("null", {"entity": None}), ("absent", {})):
            path = f"{BASE}/alike-{form}"
            await _tree(peer, conn, "put", path, {"entity": _entity("app/probe", {"v": form})})
            bound = await _tree(peer, conn, "put", path, data)
            unbound = await _tree(peer, conn, "put", f"{path}-never", data)
            answers[form] = (bound[:2], unbound[:2])
        assert answers["null"] == answers["absent"], answers


class TestExtractHasNoSince:
    @pytest.mark.asyncio
    async def test_a_since_member_changes_nothing_about_the_answer(self, server) -> None:
        """A `since` naming a version never held is not `404 since_not_found`:
        the member is not extract's, so the answer is the one without it."""
        peer, conn = server
        prefix = f"{BASE}/extract/"
        await _tree(peer, conn, "put", f"{prefix}a", {"entity": _entity("app/probe", {"v": "a"})})
        plain = await _tree(peer, conn, "extract", prefix, {})
        with_since = await _tree(peer, conn, "extract", prefix, {"since": b"\x00" + b"\x5e" * 32})
        assert plain[0] == 200, plain
        assert with_since[:2] == plain[:2], with_since
        assert with_since[2]["data"]["root"] == plain[2]["data"]["root"], (
            "extract's snapshot moved with a `since` member: TREE 4.19 filters by `paths` only"
        )

    def test_tree_py_emits_none_of_the_codes_retired_with_since(self) -> None:
        """A source scan over every string constant in `tree.py`, with a floor:
        the scan must see the codes the extract handler does emit, or it is
        not reading the file it claims to."""
        constants = {
            node.value for node in source_nodes(TREE_PY)
            if isinstance(node, ast.Constant) and isinstance(node.value, str)
        }
        assert {"tree_not_found", "invalid_prefix", "capability_denied"} <= constants, (
            "floor: the scan no longer sees extract's own codes"
        )
        present = sorted(set(RETIRED_EXTRACT_CODES) & constants)
        assert present == [], f"TREE emits a code withdrawn with extract's `since`: {present}"
