"""A capability that is present and does not decode refuses; it never skips
the check.

go ``ROUTING-2026-11-20-c-entity-core-rust-entity-core-py-two-subscription-leaks-first-then-m-the-l-first-pass-and-the-k-nonce-as-go-built-them``
§3 item 4 (go ``10b9aa0f``, gate ``TestNoCallerCapabilityCheckRunsOnlyWhenDecodeSucceeds``).
go's four sites guarded a path check with ``if err == nil``, so a capability
that failed to decode skipped it. py's caller capability is already a decoded
dict, so the same hole here has a different shape: the *"not at a caller's
request"* exemption (S-15) was keyed on **"is there a `grants` list"**, so a
PRESENT capability with no list read as the peer's own act — and
CONTINUATION's advance keyed it on the capability's truthiness. The rule is
one predicate, :func:`entity_handlers._common.at_a_callers_request`: only an
ABSENT capability (``None`` or the empty mapping the dispatchers pass) is
exempt.

The gate below is the enforcement point; the rows under it are the behaviour.
"""

from __future__ import annotations

import ast
import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.peer import PeerBuilder
from entity_handlers._common import (
    at_a_callers_request,
    caller_grants,
    check_caller_path_in,
)

ROOT = Path(__file__).resolve().parents[2]
SOURCES = sorted((ROOT / "packages").glob("*/src/**/*.py"))
HELPER = ROOT / "packages/entity-handlers/src/entity_handlers/_common.py"
HELPER_NAMES = {"at_a_callers_request", "_at_a_callers_request"}

MALFORMED: list[Any] = [{"grants": "x"}, {"grants": None}, {"data": {}}, {"x": 1}, [], "", 0]


# ---------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------


def _is_caller_cap(node: ast.AST) -> bool:
    return isinstance(node, ast.Attribute) and node.attr == "caller_capability"


def _truthiness_operands(test: ast.AST) -> list[ast.AST]:
    """The nodes a test reads for truth: itself, BoolOp operands, `not x`."""
    if isinstance(test, ast.BoolOp):
        return [n for v in test.values for n in _truthiness_operands(v)]
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _truthiness_operands(test.operand)
    return [test]


def _calls_a_check(body: list[ast.stmt]) -> bool:
    for stmt in body:
        for node in ast.walk(stmt):
            if isinstance(node, ast.Call):
                fn = node.func
                name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
                if name.startswith(("check_", "_check_")):
                    return True
    return False


def _callee(node: ast.AST) -> str:
    if not isinstance(node, ast.Call):
        return ""
    fn = node.func
    return fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")


def test_no_check_is_gated_on_a_capability_decoding() -> None:
    """Two shapes, each bitten here:

    1. a check nested under the caller capability's **truthiness**
       (``if … ctx.caller_capability:`` — CONTINUATION's advance);
    2. a local *"at a caller's request"* predicate that is not the shared
       one (``at_a_callers_request = isinstance(caller_grants, list)`` —
       `register` and `configure`), or a second definition of it.
    """
    hits: list[str] = []
    checks = helper_uses = 0
    for path in SOURCES:
        rel = path.relative_to(ROOT)
        tree = ast.parse(path.read_text(), filename=str(path))
        for node in ast.walk(tree):
            if _callee(node).startswith(("check_", "_check_")):
                checks += 1
            if _callee(node) in HELPER_NAMES:
                helper_uses += 1
            if isinstance(node, ast.If) and any(
                _is_caller_cap(n) for n in _truthiness_operands(node.test)
            ) and _calls_a_check(node.body):
                hits.append(f"{rel}:{node.lineno}: a check gated on the capability's truthiness")
            if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and "at_a_callers_request" in t.id for t in node.targets
            ) and _callee(node.value) not in HELPER_NAMES:
                hits.append(f"{rel}:{node.lineno}: a local at-a-caller's-request predicate")
            if (
                isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and "at_a_callers_request" in node.name
                and path != HELPER
            ):
                hits.append(f"{rel}:{node.lineno}: a second definition of the predicate")
    # Fail closed on its own input: a scan of nothing is not a pass.
    assert len(SOURCES) > 100 and checks > 20, (len(SOURCES), checks)
    assert not hits, (
        "a present capability that does not decode must refuse (403), never skip "
        "the check — use `_common.at_a_callers_request` (absent-only) and "
        "`caller_grants`:\n  " + "\n  ".join(hits)
    )
    assert helper_uses >= 6, f"the shared predicate is called {helper_uses} times"


# ---------------------------------------------------------------------------
# The predicate
# ---------------------------------------------------------------------------


class TestAbsentIsExemptPresentIsACaller:
    @pytest.mark.parametrize("absent", [None, {}])
    def test_absent_is_the_peers_own_act(self, absent) -> None:
        assert at_a_callers_request(SimpleNamespace(caller_capability=absent)) is False

    @pytest.mark.parametrize("present", MALFORMED)
    def test_present_and_malformed_is_a_callers_request_and_does_not_decode(self, present) -> None:
        ctx = SimpleNamespace(caller_capability=present)
        assert at_a_callers_request(ctx) is True
        assert caller_grants(ctx) is None

    def test_both_forms_of_a_well_formed_capability_decode(self) -> None:
        for cap in ({"grants": []}, {"data": {"grants": []}}):
            ctx = SimpleNamespace(caller_capability=cap)
            assert at_a_callers_request(ctx) and caller_grants(ctx) == []


# ---------------------------------------------------------------------------
# The sites
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def peer():
    return PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()


def _ctx(peer, cap: Any, *, pattern: str, targets: list[str] | None = None) -> HandlerContext:
    return HandlerContext(
        local_peer_id=peer.peer_id,
        remote_peer_id=peer.peer_id,
        handler_grant={"grants": []},
        caller_capability=cap,
        emit_pathway=peer.emit_pathway,
        handler_pattern=pattern,
        keypair=peer.keypair,
        resource_targets=targets or [],
    )


def _status(result: dict | None) -> int | None:
    return None if result is None else result["status"]


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


class TestEverySiteRefusesAPresentUndecodableCapability:
    @pytest.mark.parametrize("cap", MALFORMED)
    def test_check_caller_path_in(self, peer, cap) -> None:
        ctx = _ctx(peer, cap, pattern="system/identity")
        assert _status(check_caller_path_in(
            ctx, "system/identity/x", handler_pattern="system/identity",
            operation="create", what="a derived path",
        )) == 403
        assert check_caller_path_in(
            _ctx(peer, None, pattern="system/identity"), "system/identity/x",
            handler_pattern="system/identity", operation="create", what="a derived path",
        ) is None  # control: absent is exempt

    @pytest.mark.parametrize("cap", MALFORMED)
    def test_quorum_event_binding(self, peer, cap) -> None:
        from entity_handlers.quorum import _authorize_event_binding

        assert _status(_authorize_event_binding(
            _ctx(peer, cap, pattern="system/quorum"), "system/quorum/q/events/e",
            operation="publish",
        )) == 403
        assert _authorize_event_binding(
            _ctx(peer, {}, pattern="system/quorum"), "system/quorum/q/events/e",
            operation="publish",
        ) is None

    @pytest.mark.parametrize("cap", MALFORMED)
    def test_continuation_install_bound(self, peer, cap) -> None:
        from entity_handlers.continuation import _bound_deliver_to_by_installer

        deliver_to = {"uri": f"/{peer.peer_id}/system/inbox/x"}
        assert _status(_bound_deliver_to_by_installer(
            _ctx(peer, cap, pattern="system/continuation"), deliver_to,
        )) == 403
        assert _bound_deliver_to_by_installer(
            _ctx(peer, None, pattern="system/continuation"), deliver_to,
        ) is None

    @pytest.mark.parametrize("cap", MALFORMED)
    def test_query_constraints(self, peer, cap) -> None:
        from entity_handlers.query import _resolve_grant_fields

        _c, _a, refusal = _resolve_grant_fields(_ctx(peer, cap, pattern="system/query"), "find")
        assert _status(refusal) == 403
        assert _resolve_grant_fields(_ctx(peer, None, pattern="system/query"), "find") == ({}, {}, None)

    def test_query_an_undecodable_constraints_refuses(self, peer) -> None:
        """Constraints narrow; one that does not decode is not *none*."""
        from entity_handlers.query import _resolve_grant_fields

        cap = {"grants": [{
            "handlers": {"include": ["system/query"]}, "resources": {"include": ["*"]},
            "operations": {"include": ["find"]}, "constraints": "type_scope",
        }]}
        _c, _a, refusal = _resolve_grant_fields(_ctx(peer, cap, pattern="system/query"), "find")
        assert _status(refusal) == 403

    def test_register_at_a_callers_request(self, peer) -> None:
        from entity_handlers.handlers import HANDLERS_HANDLER_PATTERN, handlers_handler

        manifest = {"type": "system/handler/manifest", "data": {
            "pattern": "local/decode", "name": "d", "operations": {"do": {}},
        }}
        result = _run(handlers_handler(
            HANDLERS_HANDLER_PATTERN, "register", {"data": {"manifest": manifest}},
            _ctx(peer, {"grants": "x"}, pattern=HANDLERS_HANDLER_PATTERN,
                 targets=["system/handler/local/decode"]),
        ))
        assert result["status"] == 403, result
        assert peer.entity_tree.get("system/handler/local/decode") is None

    def test_configure_at_a_callers_request(self, peer) -> None:
        from entity_handlers.capability import CAPABILITY_HANDLER_PATTERN, capability_handler

        result = _run(capability_handler(
            CAPABILITY_HANDLER_PATTERN, "configure",
            {"data": {"peer_pattern": "default", "grants": [{
                "handlers": {"include": ["system/tree"]},
                "resources": {"include": ["app/*"]},
                "operations": {"include": ["get"]},
            }]}},
            _ctx(peer, {"grants": "x"}, pattern=CAPABILITY_HANDLER_PATTERN),
        ))
        assert result["status"] == 403, result
