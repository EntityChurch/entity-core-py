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
exempt — **and since core -C Amendment 1 (2026-11-23) only on a dispatch
marked the peer's own act** (``HandlerContext.origin``). An absent capability
on any other dispatch has no authority and refuses with the undecodable one:
*"it is never read as absent"*, and absence is never read as ours.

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
from entity_core.handlers.context import DispatchOrigin, HandlerContext
from entity_core.peer import PeerBuilder
from entity_handlers._common import (
    at_a_callers_request,
    caller_grants,
    check_caller_path_in,
)
from tests.source_index import cached_walk, source_ast

ROOT = Path(__file__).resolve().parents[2]
SOURCES = sorted((ROOT / "packages").glob("*/src/**/*.py"))
HELPER = ROOT / "packages/entity-handlers/src/entity_handlers/_common.py"
HELPER_NAMES = {"at_a_callers_request", "_at_a_callers_request"}

MALFORMED: list[Any] = [{"grants": "x"}, {"grants": None}, {"data": {}}, {"x": 1}, [], "", 0]
#: Everything that authorizes nothing on a dispatch NOT marked the peer's own
#: act: the malformed values, and absence itself (core -C Amendment 1).
UNAUTHORIZED: list[Any] = [None, {}, *MALFORMED]
PEER = DispatchOrigin.PEER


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
        for node in cached_walk(stmt):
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
        tree = source_ast(path)
        for node in cached_walk(tree):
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
    def test_absent_on_a_dispatch_marked_the_peers_own_is_exempt(self, absent) -> None:
        ctx = SimpleNamespace(caller_capability=absent, origin=PEER)
        assert at_a_callers_request(ctx) is False

    @pytest.mark.parametrize("origin", [None, DispatchOrigin.REQUEST])
    @pytest.mark.parametrize("absent", [None, {}])
    def test_absent_alone_is_a_callers_request_that_decodes_to_nothing(
        self, absent, origin,
    ) -> None:
        """Core -C Amendment 1: *"never one inferred from a capability being
        absent."* Unmarked, or marked a request, absence is a principal
        holding nothing."""
        ctx = SimpleNamespace(caller_capability=absent)
        if origin is not None:
            ctx.origin = origin
        assert at_a_callers_request(ctx) is True
        assert caller_grants(ctx) is None

    @pytest.mark.parametrize("present", MALFORMED)
    def test_a_present_capability_beats_a_peer_origin(self, present) -> None:
        """*"A request that presents any capability value is at a caller's
        request"* — whatever the origin says."""
        ctx = SimpleNamespace(caller_capability=present, origin=PEER)
        assert at_a_callers_request(ctx) is True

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


def _ctx(
    peer, cap: Any, *, pattern: str, targets: list[str] | None = None,
    origin: DispatchOrigin = DispatchOrigin.REQUEST,
) -> HandlerContext:
    return HandlerContext(
        local_peer_id=peer.peer_id,
        remote_peer_id=peer.peer_id,
        handler_grant={"grants": []},
        caller_capability=cap,
        origin=origin,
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
    @pytest.mark.parametrize("cap", UNAUTHORIZED)
    def test_check_caller_path_in(self, peer, cap) -> None:
        ctx = _ctx(peer, cap, pattern="system/identity")
        assert _status(check_caller_path_in(
            ctx, "system/identity/x", handler_pattern="system/identity",
            operation="create", what="a derived path",
        )) == 403
        assert check_caller_path_in(
            _ctx(peer, None, pattern="system/identity", origin=PEER), "system/identity/x",
            handler_pattern="system/identity", operation="create", what="a derived path",
        ) is None  # control: absent on the peer's own act is exempt

    @pytest.mark.parametrize("cap", UNAUTHORIZED)
    def test_quorum_event_binding(self, peer, cap) -> None:
        from entity_handlers.quorum import _authorize_event_binding

        assert _status(_authorize_event_binding(
            _ctx(peer, cap, pattern="system/quorum"), "system/quorum/q/events/e",
            operation="publish",
        )) == 403
        assert _authorize_event_binding(
            _ctx(peer, {}, pattern="system/quorum", origin=PEER), "system/quorum/q/events/e",
            operation="publish",
        ) is None

    @pytest.mark.parametrize("cap", UNAUTHORIZED)
    def test_continuation_install_bound(self, peer, cap) -> None:
        from entity_handlers.continuation import _bound_deliver_to_by_installer

        deliver_to = {"uri": f"/{peer.peer_id}/system/inbox/x"}
        assert _status(_bound_deliver_to_by_installer(
            _ctx(peer, cap, pattern="system/continuation"), deliver_to,
        )) == 403
        assert _bound_deliver_to_by_installer(
            _ctx(peer, None, pattern="system/continuation", origin=PEER), deliver_to,
        ) is None

    @pytest.mark.parametrize("cap", UNAUTHORIZED)
    def test_query_constraints(self, peer, cap) -> None:
        from entity_handlers.query import _authorizing_entry

        expr = {"type_filter": "app/x"}
        _e, refusal = _authorizing_entry(_ctx(peer, cap, pattern="system/query"), "find", expr)
        assert _status(refusal) == 403
        entry, refusal = _authorizing_entry(
            _ctx(peer, None, pattern="system/query", origin=PEER), "find", expr,
        )
        assert refusal is None and entry.constraints == {} and entry.type_scope is None

    def test_query_an_undecodable_constraints_refuses(self, peer) -> None:
        """Constraints narrow; one that does not decode is not *none*."""
        from entity_handlers.query import _authorizing_entry

        cap = {"grants": [{
            "handlers": {"include": ["system/query"]}, "resources": {"include": ["*"]},
            "operations": {"include": ["find"]}, "constraints": "type_scope",
        }]}
        _e, refusal = _authorizing_entry(
            _ctx(peer, cap, pattern="system/query"), "find", {"type_filter": "app/x"},
        )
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


# ---------------------------------------------------------------------------
# The gate, second half: no site reads ABSENCE as the peer's own act
# ---------------------------------------------------------------------------

#: Every function that may still branch on the caller capability's truthiness
#: or ``None``-ness, or decode it locally, with what that branch does. Adding a
#: line is a claim that the branch is not *"no capability, so allow"*: that
#: reading is core -C Amendment 1's fail-open, and a new site uses
#: ``peer_own_act`` / ``at_a_callers_request`` / ``caller_authority_refusal``
#: instead. (go ``TestNoAbsentCapabilityReadsAsThePeersOwnAct``.)
ABSENT_CAP_ALLOWED: dict[str, str] = {
    "packages/entity-handlers/src/entity_handlers/compute.py:_eval_apply_handler":
        "identifies the request's own capability so it is not re-verified; an "
        "absent one authorizes nothing in the scope it reaches",
    "packages/entity-handlers/src/entity_handlers/compute.py:_handle_eval":
        "`or {}` normalization: an absent capability evaluates with no grants",
    "packages/entity-handlers/src/entity_handlers/compute.py:_authorizing_compute_entry":
        "an absent capability applies no entry (core -P §1): no allowances, the "
        "peer's default limits; a named content_store_access is refused",
    "packages/entity-handlers/src/entity_handlers/compute.py:entity_native_handler":
        "`or {}` normalization of the scope binding; authorizes nothing",
    "packages/entity-handlers/src/entity_handlers/history.py:on_change_sync":
        "attribution only: records the caller capability when it differs",
    "packages/entity-handlers/src/entity_handlers/substitute/chain.py:_find_consult_grants":
        "`or {}` then no `data` -> [] (fail closed)",
}

#: A local "did the caller present one" predicate: the shape that hid four of
#: the eleven sites from the gate above (`revision._presents_capability`,
#: `tree._at_callers_request`, `identity._presented_capability`).
_LOCAL_PREDICATE_NAME = ("presents_capability", "presented_capability", "callers_request")
_SHARED = {
    ROOT / "packages/entity-handlers/src/entity_handlers/_common.py",
    ROOT / "packages/entity-core/src/entity_core/handlers/context.py",
}


def _reads_grants_list(node: ast.AST) -> bool:
    """``isinstance(<x>.get("grants"), list)`` — a local decode of *presented*."""
    if not (isinstance(node, ast.Call) and getattr(node.func, "id", "") == "isinstance"):
        return False
    first = node.args[0] if node.args else None
    return (
        isinstance(first, ast.Call)
        and isinstance(first.func, ast.Attribute)
        and first.func.attr == "get"
        and bool(first.args)
        and isinstance(first.args[0], ast.Constant)
        and first.args[0].value == "grants"
    )


def _absence_tests(fn: ast.AST) -> list[int]:
    """Lines in ``fn`` that read ``.caller_capability`` for truth or ``None``."""
    lines: list[int] = []
    for node in cached_walk(fn):
        tests: list[ast.AST] = []
        if isinstance(node, (ast.If, ast.IfExp, ast.While, ast.Assert)):
            tests = _truthiness_operands(node.test)
        elif isinstance(node, ast.BoolOp):
            tests = list(node.values)
        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            tests = [node.operand]
        elif isinstance(node, ast.Call) and getattr(node.func, "id", "") == "bool":
            tests = list(node.args)
        elif isinstance(node, ast.Compare) and any(
            isinstance(c, ast.Constant) and c.value is None for c in node.comparators
        ):
            tests = [node.left]
        if any(_is_caller_cap(t) for t in tests):
            lines.append(node.lineno)
    return sorted(set(lines))


def _functions(tree: ast.AST):
    """Every function, with its own body minus nested defs (each its own key)."""
    for node in cached_walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            body = ast.Module(body=[
                s for s in node.body
                if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))
            ], type_ignores=[])
            yield node, body


def test_no_site_reads_an_absent_capability_as_the_peers_own_act() -> None:
    """Core -C Amendment 1: *"That origin is a property the dispatch carries,
    never one inferred from a capability being absent."* Three shapes:

    1. a branch on ``.caller_capability``'s truthiness or ``None``-ness
       (``content._admitted``, ``local_files._admit_by_hash``, ``history``,
       ``subscription._subscriber_verdict``);
    2. a local predicate deciding *presented* by ``isinstance(….get("grants"),
       list)`` — which read an absent AND an undecodable capability as ours;
    3. a function named like one, outside the shared modules.
    """
    hits: list[str] = []
    seen: set[str] = set()
    functions = 0
    for path in SOURCES:
        if path in _SHARED:
            continue
        rel = path.relative_to(ROOT).as_posix()
        tree = source_ast(path)
        for fn, body in _functions(tree):
            functions += 1
            key = f"{rel}:{fn.name}"
            reads_cap = any(_is_caller_cap(n) for n in cached_walk(body))
            found = [f"line {ln}: absence test" for ln in _absence_tests(body)]
            if reads_cap and any(_reads_grants_list(n) for n in cached_walk(body)):
                found.append(f"line {fn.lineno}: a local decode of *presented*")
            if any(tag in fn.name for tag in _LOCAL_PREDICATE_NAME):
                found.append(f"line {fn.lineno}: a local at-a-caller's-request predicate")
            if not found:
                continue
            seen.add(key)
            if key not in ABSENT_CAP_ALLOWED:
                hits.extend(f"{key} {f}" for f in found)
    assert functions > 1000, f"scanned {functions} functions: the scan did not run"
    stale = sorted(set(ABSENT_CAP_ALLOWED) - seen)
    assert not stale, (
        "allowlisted sites no longer branch on absence (remove them):\n  " + "\n  ".join(stale)
    )
    assert not hits, (
        "a site reads an absent (or undecodable) caller capability as the "
        "peer's own act — use `peer_own_act(ctx)` / `_common.at_a_callers_request` "
        "/ `caller_authority_refusal`, or allowlist it with what its branch "
        "does:\n  " + "\n  ".join(hits)
    )
