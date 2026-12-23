"""The **404** code slot at this seat, censused and ratcheted.

.. rubric:: Why this file exists

`entity-core-go`'s status-code gate never scanned 404, and that is how
`no_root_mapping` sat in go for three spec versions after `DOMAIN-LOCAL-FILES`
v1.4 spelled the condition `root_mapping_not_found`. It sat here too, at all
five sites, for the same reason: this repo had ledgers for 403, 500 and the
X-10 statuses, and **none for 404**. A slot nobody scans is a slot nobody
walks. When go's gate reached 404 it found three codes no spec defines; two of
them were py's as well (`previous_not_found`, `entity_not_found`), and arch
filed both (B-507).

`ENTITY-CORE-PROTOCOL` §3.3, *Default-code force*: a more-specific code is
conformant only where a spec code set defines it **for the operation**; an
undefined spelling is non-conformant. 404's default, `handler_not_found`, is
the dispatch boundary's and explicitly not the answer for an entity absent
inside a handler, so an undefined 404 has no default to fall back to: the
remedy is a table row in the owning extension, routed, never a spelling
invented here.

.. rubric:: What ``DEFINED`` claims, and what it does not

Each entry names where the spelling is defined. Where that is not the spec of
every handler that emits it, the note says so: `not_found` is defined by core
§6.3, TREE, COMPUTE, REGISTRY, SUBSTITUTE and CONTINUATION, and is also emitted
by `network.py` (`maintain` session lookup) and `system.py`, whose specs name
no 404 code. A census keyed by code cannot tell those apart; the per-site
reading is in the round's report, not hidden here.

.. rubric:: The ledger is monotone in both directions

An undefined spelling may shrink and never grow, a new one fails the first
test, and an entry above reality fails too, so a ledger can never become cover
for a site already fixed. Every 404 whose code the scan cannot resolve to a
string fails, so a computed code cannot walk past it; and a floor fails the
file if the scan stops seeing what it is known to see.
"""

from __future__ import annotations

import ast
import collections
import pathlib

from tests.source_index import source_ast, source_nodes

PACKAGES = pathlib.Path(__file__).resolve().parents[2] / "packages"

#: Spellings a spec defines at 404, and where.
DEFINED = {
    "handler_not_found": "ENTITY-CORE-PROTOCOL §3.3's 404 row (its default), §6.2",
    "not_found":
        "ENTITY-CORE-PROTOCOL §3.9 / §6.3 (a removal of an unbound path); "
        "EXTENSION-TREE, -COMPUTE, -REGISTRY, -SUBSTITUTE, -CONTINUATION. Also "
        "emitted by network.py and system.py, whose specs name no 404 code",
    "not_registered": "ENTITY-CORE-PROTOCOL §6.2 `unregister`",
    "root_mapping_not_found": "DOMAIN-LOCAL-FILES Appendix A (any), since v1.4",
    "file_not_found": "DOMAIN-LOCAL-FILES Appendix A `read`",
    "directory_not_found": "DOMAIN-LOCAL-FILES Appendix A `list`",
    "content_not_found": "DOMAIN-LOCAL-FILES Appendix A `write`",
    "watcher_not_found": "EXTENSION-HOST-FILESYSTEM Appendix A `watch` (§4.5 `stop`)",
    "tree_not_found": "EXTENSION-TREE Appendix A",
    "snapshot_not_found":
        "EXTENSION-TREE Appendix A `diff` / `merge`; REVISION `fetch-entities` "
        "answers an unadmitted snapshot 404 as not held (binding-admits draft "
        "§12.3) and names no code",
    "capability_not_found": "EXTENSION-TREE Appendix A `create`",
    "type_not_found": "EXTENSION-TYPE",
    "attestation_not_found":
        "EXTENSION-IDENTITY §6; ATTESTATION §6.4 `verify` names none, and "
        "attestation.py's verify emits it",
    "binding_cert_not_found": "EXTENSION-IDENTITY §6",
    "quorum_not_found": "EXTENSION-QUORUM, EXTENSION-IDENTITY",
    "chain_unreachable": "EXTENSION-CONTINUATION §8.1, EXTENSION-COMPUTE, EXTENSION-SUBSCRIPTION",
    "dispatch_capability_not_found": "EXTENSION-CONTINUATION §3.2 step 4",
    "subscription_not_found": "EXTENSION-SUBSCRIPTION",
    "role_not_found": "EXTENSION-ROLE §4.2",
    "not_in_history": "EXTENSION-HISTORY",
    "no_local_state": "EXTENSION-REVISION §4.4.19 `fetch-diff` error table",
    "base_not_found": "EXTENSION-REVISION §4.4.19 `fetch-diff` error table",
    "branch_not_found": "EXTENSION-REVISION §4.4 (branch operations)",
    "tag_not_found": "EXTENSION-REVISION §4.4 (tag operations)",
    "version_not_found": "EXTENSION-REVISION §4.4 (checkout, revert, cherry-pick)",
    "no_conflict": "EXTENSION-REVISION §4.4 `resolve`",
    "resolved_not_found": "EXTENSION-REVISION §4.4 `resolve`",
    "config/not-found":
        "PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-"
        "NAMES-ITS-PREFIX D2 (REVISION §4.4.17 `config` delete; a draft)",
}

#: Spellings no spec defines for the operation that emits them. Counts are a
#: ceiling. ``note`` names the operation and whether arch has it.
UNDEFINED_CEILING = {
    "previous_not_found": (1, "ATTESTATION `supersede`, previous_hash not held — filed, B-507"),
    "entity_not_found": (1, "HISTORY `rollback`, target recorded, bytes not held — filed, B-507"),
    "assignment_not_found": (1, "ROLE `delegate` §5.6 step 2, delegator holds no assignment — unfiled"),
    "continuation_not_found": (1, "CONTINUATION advance, a bound hash whose bytes are not held — unfiled"),
    "entity_missing": (1, "core §6.3 tree `get`, mode entity, a binding whose bytes are not held — unfiled"),
    "no_versions": (
        1,
        "REVISION `fetch-entities` at a prefix with no head — unfiled; §4.4.19 spells "
        "this condition `no_local_state` for `fetch-diff`",
    ),
    "parent_not_found": (
        1,
        "core §6.2 capability `delegate`, parent token not resolved — unfiled; the "
        "spelling is REVISION's, for a parent VERSION",
    ),
}


def _module_string_constants(path: pathlib.Path) -> dict[str, str]:
    """``NAME = "literal"`` at module level, so ``error(404, ERR_NOT_FOUND, …)``
    resolves (compute.py spells its codes that way)."""
    out: dict[str, str] = {}
    for stmt in source_ast(path).body:
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        ):
            out[stmt.targets[0].id] = stmt.value.value
    return out


def _is_404(node: ast.AST | None) -> bool:
    """``404``, or ``Uint(404)`` / any one-argument wrapper of it."""
    if isinstance(node, ast.Constant):
        return node.value == 404 and not isinstance(node.value, bool)
    if isinstance(node, ast.Call) and len(node.args) == 1 and not node.keywords:
        return _is_404(node.args[0])
    return False


def _string(node: ast.AST | None, consts: dict[str, str]) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return consts.get(node.id)
    return None


def _dict_get(node: ast.Dict, key: str) -> ast.expr | None:
    for k, v in zip(node.keys, node.values, strict=True):
        if isinstance(k, ast.Constant) and k.value == key:
            return v
    return None


def _code_in_result(result: ast.AST | None, consts: dict[str, str]) -> str | None:
    """``{"data": {"code": …}}`` (an error entity) or ``{"code": …}`` (the
    flat result `ExecuteResponse`'s constructors build)."""
    if not isinstance(result, ast.Dict):
        return None
    data = _dict_get(result, "data")
    if isinstance(data, ast.Dict):
        return _string(_dict_get(data, "code"), consts)
    return _string(_dict_get(result, "code"), consts)


def _emissions_at_404() -> tuple[list[tuple[str, int, str]], list[str]]:
    """Every ``(site, line, code)`` emitted at 404, in all three shapes this
    tree uses, and every 404 emission whose code does not resolve.

    Shapes: a call whose first two positional arguments are ``(404, code)``,
    whatever the helper is named; a call with ``status=404`` and a ``code=`` or
    ``result=`` keyword; a ``{"status": 404, "result": …}`` dict literal. A
    census that reads only helper calls misses the hand-rolled dicts (tree.py,
    compute.py), which the 403 ledger beside this file learned first.
    """
    found: list[tuple[str, int, str]] = []
    unresolved: list[str] = []
    for path in sorted(PACKAGES.glob("*/src/**/*.py")):
        rel = path.relative_to(PACKAGES).as_posix()
        consts = _module_string_constants(path)
        for node in source_nodes(path):
            hit = False
            code: str | None = None
            if isinstance(node, ast.Call):
                kw = {k.arg: k.value for k in node.keywords if k.arg}
                name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
                if name == "_DispatchDenied" and node.args and _is_404(node.args[0]):
                    # `(status, message, code=None)`: the code is applied where
                    # the refusal is answered, and a 404 with none is the
                    # dispatch boundary's row (peer.py maps it on both the
                    # wire and the in-process surface).
                    hit = True
                    code = _string(kw.get("code"), consts) if "code" in kw else "handler_not_found"
                elif len(node.args) >= 2 and _is_404(node.args[0]):
                    hit, code = True, _string(node.args[1], consts)
                elif _is_404(kw.get("status")):
                    hit = True
                    code = _string(kw.get("code"), consts) or _code_in_result(kw.get("result"), consts)
            elif isinstance(node, ast.Dict) and _is_404(_dict_get(node, "status")):
                hit, code = True, _code_in_result(_dict_get(node, "result"), consts)
            if not hit:
                continue
            if code is None:
                unresolved.append(f"{rel}:{node.lineno}")
            else:
                found.append((rel, node.lineno, code))
    return found, unresolved


def _census() -> dict[str, int]:
    return dict(collections.Counter(code for _, _, code in _emissions_at_404()[0]))


class TestThe404SlotIsLedgeredAndMonotone:
    def test_no_404_spelling_exists_outside_the_ledger(self) -> None:
        unknown = sorted(set(_census()) - set(DEFINED) - set(UNDEFINED_CEILING))
        assert not unknown, (
            f"new 404 spelling(s) outside the ledger: {unknown}. Either a spec "
            "defines it for the operation (add it to DEFINED naming where), or "
            "the condition already has a code (use it), or it is undefined — and "
            "a new undefined one is routed for a table row, not added to the "
            "ceiling, which is a backlog and not a place to put more"
        )

    def test_every_undefined_spelling_is_at_or_below_its_ceiling(self) -> None:
        census = _census()
        grew = {
            code: (census.get(code, 0), ceiling)
            for code, (ceiling, _) in UNDEFINED_CEILING.items()
            if census.get(code, 0) > ceiling
        }
        assert not grew, f"undefined 404 spellings grew (now, ceiling): {grew}"

    def test_no_ceiling_overstates_reality(self) -> None:
        census = _census()
        stale = {
            code: (census.get(code, 0), ceiling)
            for code, (ceiling, _) in UNDEFINED_CEILING.items()
            if census.get(code, 0) < ceiling
        }
        assert not stale, (
            f"ceiling is above reality (now, ceiling): {stale} — lower it, or "
            "delete the entry at zero, in the commit that retires the sites"
        )

    def test_every_defined_entry_is_still_emitted(self) -> None:
        census = _census()
        stale = sorted(c for c in DEFINED if census.get(c, 0) == 0)
        assert not stale, f"DEFINED but no longer emitted — drop the entry: {stale}"

    def test_every_404_code_resolves_to_a_spelling(self) -> None:
        """A code the scan cannot read is a code the ledger cannot judge."""
        _, unresolved = _emissions_at_404()
        assert unresolved == [], (
            f"404 emitted with a code this census cannot resolve: {unresolved}. "
            "Spell it as a literal or a module-level constant"
        )


class TestTheCensusSeesWhatItClaims:
    """Floors: a scanner that stopped reading would pass every row above."""

    def test_the_host_filesystem_miss_is_seen_at_its_one_site(self) -> None:
        """Every operation resolves its root in one step (HOST-FILESYSTEM
        §4.0, :func:`host_filesystem.operations._resolve`), so the miss is
        emitted once; it was five copies, one per operation."""
        assert _census().get("root_mapping_not_found", 0) == 1

    def test_each_emission_shape_is_seen(self) -> None:
        sites = collections.defaultdict(set)
        for rel, _, code in _emissions_at_404()[0]:
            sites[code].add(rel)
        # A `{"status": 404, …}` dict literal (tree.py's get).
        assert "entity-handlers/src/entity_handlers/tree.py" in sites["entity_missing"]
        # `status=Uint(404), result={"code": …}` (the dispatch boundary's row).
        assert "entity-core/src/entity_core/protocol/messages.py" in sites["handler_not_found"]
        # `(404, ERR_NOT_FOUND, …)`, a module constant.
        assert "entity-handlers/src/entity_handlers/compute.py" in sites["not_found"]
        # A helper call with literals.
        assert "entity-handlers/src/entity_handlers/attestation.py" in sites["previous_not_found"]

    def test_the_retired_local_files_spelling_is_gone(self) -> None:
        assert "no_root_mapping" not in _census()
