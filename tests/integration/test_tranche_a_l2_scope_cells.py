"""Tranche A — the 28 **L2** `check_path_permission` scope cells, both arms.

The cell set is keystone's `tools/scope-cell-table.py` @ `b7987aa1`, filtered to
`layer == L2`, which is what arch's `ROUTING-2026-10-02-b` §2 pins:

| family | operands | cells |
|---|---|---|
| `L2-HAN-IN` / `L2-HAN-GX` | `concrete` · `trailing/*` · `/*/interior` · `bare *` · `NEVER_MATCH` | 5 + 5 |
| `L2-RES-IN` / `L2-RES-GX` | the same five | 5 + 5 |
| `L2-OPE-IN` / `L2-OPE-GX` | `literal` · `trailing/*` · `bare *` · `path-form string` | 4 + 4 |

**= 28 cells, 56 arms.** Arch's `09-12-d` §6c defined Tranche A by surface and
gave a count without listing the cells, and L1 and L2 both happen to have
6 families / 28 cells — so go built the L1 set first. Arch owns that ambiguity
(`-b` §2); this file is the L2 set, stated as a table so the count is
checkable rather than claimed. `test_the_cell_set_is_complete` asserts the
shape against the table above.

.. rubric:: Why every cell ships BOTH arms

Arch `-b` §2: *"Every family ships both arms: the deny, plus a positive
control."* The reason is attribution. A cell that only asserts DENY passes
identically whether the operand is being matched correctly or the whole grant
is being refused for an unrelated reason — a typo in the fixture, a temporal
bound, a `handler_pattern` the harness forgot. The control arm is the same
cell with the verdict flipped, so a DENY is attributable **to the operand**.

Where an operand admits everything (`bare *` in an `include`) or excludes
everything (`bare *` or `NEVER_MATCH` in an `exclude`), there is no input of
the opposite verdict — so the control arm **narrows the scope** instead and
keeps the input fixed. That is recorded per cell in `control_scope`, and
`test_every_cell_has_two_arms` refuses a cell that has no second arm by either
route.

.. rubric:: Per-operand expectations need no new ruling — but three are worth
   reading twice

Arch `-b` §2: *"the expected answer is what §5.4 `matches_pattern` computes
after §5.5 canonicalization. If two readings of §5.4 give different answers for
an operand, that is an issue for your report."* Every expectation below is
derived from the text, and three cells are where the derivation is not obvious:

* **`OPE-*-path-formstring`** — `operations` is an **id-scope** dimension, so
  `/*/get` is a *literal string* and matches only an operation literally named
  `/*/get`. §5.2 says in terms that *"an id dimension canonicalized is a
  conformance defect"*: a peer that canonicalized would read `/*/get` as a
  peer-wildcard and **allow `get`**. These two cells are the ones that separate
  the two readings, and they are why the operand is in the table at all.
* **`HAN-*-Sinterior`** — ⭐ **these two cells asserted a defect, and at
  0.8.3.24 they move.** They recorded that `/*/interior` on `handlers` matched
  only an **absolute-path-shaped** `handler_pattern`, because
  `matches_pattern`'s `/*/ ` arm requires a leading `/` on the value while real
  handler patterns are `system/tree` — so such a grant authorized nothing and
  such an **exclude carved out nothing**, the fail-open shape one dimension
  over from the ones 0.8.2.21 ruled. We reported it rather than papering over
  it, and `entity-system-architecture` read the same thing off this tree at
  `dev` @ `79883d5` and routed it back through go's `ROUTING-2026-10-03-b` §2
  as a live py fail-open, saying in terms: *"Your `L2-HAN-*-Sinterior` cells
  assert the defect, so they move too."*

  The cause was the **frame**, not the matcher: §5.2's `matches_scope`
  canonicalizes **both sides** for a path-scope, and this implementation
  pattern-matched the raw strings. With the frame applied, `system/tree`
  canonicalizes to `/{local}/system/tree`, `/*/system/tree` matches it, and the
  include grants and the exclude carves. The contrast `L2-RES-IN-Sinterior`
  records — *"same operand, opposite outcome"* — **dissolves**, which is the
  tell that the asymmetry was never semantic: `resources` was canonicalized at
  its call sites and `handlers` was not.
* **`RES-*-bareS`** — a bare `*` resource operand canonicalizes to
  `/{peer}/*`, so it is **peer-scoped, not universal**. The control arm is a
  path in a *foreign* namespace, which a peer reading `*` as universal would
  allow.

Driven at the capability-unit level, which is where `check_path_permission`
lives and where go drove its own 28 (`ROUTING-2026-10-02-d` §3). The L2 check
is the handler-level half of the two-level model, promoted from
defense-in-depth to **the** enforcement for any subject derived after dispatch
(0.8.2.20) — so a cell here is not a duplicate of its L1 sibling.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import pytest

from entity_core.capability.checking import check_path_permission
from tests.peer_ids import fixture_peer_id

#: The verifier's frame. Minted, because §1.5 (0.8.3.21) makes a fabricated
#: Base58 string no peer-id at all and `canonicalize` would frame every path
#: against a value that names nobody.
LOCAL = fixture_peer_id("tranche-a-local")

#: A second, distinct peer — the foreign namespace the `bare *` resource
#: operand must NOT reach.
FOREIGN = fixture_peer_id("tranche-a-foreign")

#: The inputs a cell does not vary. Each cell overrides exactly the ones its
#: dimension is about, so a verdict cannot be produced by an unrelated axis.
BASE_OPERATION = "get"
BASE_HANDLER = "system/tree"
BASE_PATH = "data/file"

#: An operand that `canonicalize` maps to the `NEVER_MATCH` sentinel (§5.4,
#: 0.8.2.20). `./` is reserved, so this is unrepresentable rather than merely
#: unmatched — the distinction the sentinel exists to make.
UNMATCHABLE = "./escape"


@dataclass(frozen=True)
class Cell:
    """One keystone cell, with both arms."""

    cell_id: str
    dimension: str  # "handlers" | "resources" | "operations"
    polarity: str  # "include" | "grant-exclude"
    operand: str  # the keystone operand label
    scope: dict[str, Any]  # the scope under test, for `dimension`
    allow: dict[str, str] = field(default_factory=dict)  # input overrides
    deny: dict[str, str] = field(default_factory=dict)
    #: When the operand admits/excludes everything, the opposite arm comes
    #: from a NARROWED scope on the same input rather than a different input.
    control_scope: dict[str, Any] | None = None
    #: Which arm the `control_scope` provides, when one is used.
    control_verdict: str | None = None
    note: str = ""


def _capability(dimension: str, scope: dict[str, Any]) -> dict[str, Any]:
    """A one-grant capability whose `dimension` is `scope` and whose other two
    dimensions are deliberately wide open.

    The other dimensions are `*` so that a DENY can only come from the
    dimension under test. ⚠ `resources: ["*"]` is **not** universal — it
    canonicalizes to `/{LOCAL}/*` — which is exactly why `BASE_PATH` is
    peer-relative and why the foreign-namespace control arm exists.
    """
    grant: dict[str, Any] = {
        "handlers": {"include": ["*"]},
        "resources": {"include": ["*"]},
        "operations": {"include": ["*"]},
    }
    grant[dimension] = scope
    return {"grants": [grant]}


def _check(capability: dict[str, Any], inputs: dict[str, str]) -> bool:
    return check_path_permission(
        capability,
        inputs.get("operation", BASE_OPERATION),
        inputs.get("path", BASE_PATH),
        LOCAL,
        handler_pattern=inputs.get("handler_pattern", BASE_HANDLER),
    )


# ---------------------------------------------------------------------------
# L2-OPE — `operations`, an ID-SCOPE dimension (`matches_id_scope`)
# ---------------------------------------------------------------------------

OPE_CELLS = [
    Cell(
        "L2-OPE-IN-literal", "operations", "include", "literal",
        scope={"include": ["get"]},
        allow={"operation": "get"}, deny={"operation": "put"},
    ),
    Cell(
        "L2-OPE-IN-trailingS", "operations", "include", "trailing/*",
        scope={"include": ["tree/*"]},
        allow={"operation": "tree/get"}, deny={"operation": "get"},
        note="id-scope trailing `/*` is a LITERAL segment-prefix, not a path "
             "transform — so `tree/*` does not cover a bare `get`",
    ),
    Cell(
        "L2-OPE-IN-bareS", "operations", "include", "bare *",
        scope={"include": ["*"]},
        allow={"operation": "anything-at-all"},
        control_scope={"include": ["get"]}, control_verdict="deny",
        deny={"operation": "anything-at-all"},
        note="bare `*` admits every operation, so the control narrows the "
             "scope and keeps the input",
    ),
    Cell(
        "L2-OPE-IN-path-formstring", "operations", "include", "path-form string",
        scope={"include": ["/*/get"]},
        # An operation LITERALLY named "/*/get" matches by equality...
        allow={"operation": "/*/get"},
        # ...and `get` does NOT. A peer that canonicalized this id-scope value
        # would read it as a peer-wildcard and allow `get` — §5.2: "an id
        # dimension canonicalized is a conformance defect".
        deny={"operation": "get"},
        note="⭐ the two-reading cell: id-scope equality vs path canonicalization",
    ),
    Cell(
        "L2-OPE-GX-literal", "operations", "grant-exclude", "literal",
        scope={"include": ["*"], "exclude": ["put"]},
        allow={"operation": "get"}, deny={"operation": "put"},
    ),
    Cell(
        "L2-OPE-GX-trailingS", "operations", "grant-exclude", "trailing/*",
        scope={"include": ["*"], "exclude": ["tree/*"]},
        allow={"operation": "get"}, deny={"operation": "tree/put"},
    ),
    Cell(
        "L2-OPE-GX-bareS", "operations", "grant-exclude", "bare *",
        scope={"include": ["*"], "exclude": ["*"]},
        deny={"operation": "get"},
        control_scope={"include": ["*"], "exclude": ["put"]},
        control_verdict="allow",
        allow={"operation": "get"},
        note="an exclude of bare `*` excludes every operation, so the control "
             "narrows the exclude and keeps the input",
    ),
    Cell(
        "L2-OPE-GX-path-formstring", "operations", "grant-exclude", "path-form string",
        scope={"include": ["*"], "exclude": ["/*/put"]},
        allow={"operation": "put"},
        deny={"operation": "/*/put"},
        note="⭐ an id-scope exclude that matches nothing real — the granter "
             "wrote `/*/put` meaning *not put, anywhere* and it carves out "
             "only an operation literally so named. The fail-open shape "
             "SA-PY-53 routed; NOT ruled, and deliberately not invented here "
             "because refusing it would refuse capabilities go and rust mint",
    ),
]


# ---------------------------------------------------------------------------
# L2-HAN — `handlers`, a PATH-SCOPE dimension matched on the RAW pattern
# ---------------------------------------------------------------------------

HAN_CELLS = [
    Cell(
        "L2-HAN-IN-concrete", "handlers", "include", "concrete",
        scope={"include": ["system/tree"]},
        allow={"handler_pattern": "system/tree"},
        deny={"handler_pattern": "system/content"},
    ),
    Cell(
        "L2-HAN-IN-trailingS", "handlers", "include", "trailing/*",
        scope={"include": ["system/*"]},
        allow={"handler_pattern": "system/tree"},
        deny={"handler_pattern": "other/tree"},
    ),
    Cell(
        "L2-HAN-IN-Sinterior", "handlers", "include", "/*/interior",
        scope={"include": ["/*/system/tree"]},
        # §5.2 canonicalizes BOTH sides for a path-scope (0.8.3.24), so the
        # handler pattern a real dispatch carries becomes
        # `/{local}/system/tree` and the universal-namespace operand matches it.
        allow={"handler_pattern": "system/tree"},
        deny={"handler_pattern": "other/tree"},
        note="⭐ MOVED at 0.8.3.24. This cell asserted that a `/*/interior` "
             "handlers operand matched only an absolute-path-shaped "
             "handler_pattern — so the grant authorized nothing — which was "
             "the frame missing from `matches_scope`, not a property of the "
             "operand. Both sides canonicalize now, and the cell is the "
             "mirror of `L2-RES-IN-Sinterior` rather than its counterexample",
    ),
    Cell(
        "L2-HAN-IN-bareS", "handlers", "include", "bare *",
        scope={"include": ["*"]},
        allow={"handler_pattern": "any/handler"},
        control_scope={"include": ["system/tree"]}, control_verdict="deny",
        deny={"handler_pattern": "any/handler"},
    ),
    Cell(
        "L2-HAN-IN-NEVER_MATCH", "handlers", "include", "NEVER_MATCH",
        scope={"include": [UNMATCHABLE]},
        deny={"handler_pattern": "system/tree"},
        control_scope={"include": ["system/tree"]}, control_verdict="allow",
        allow={"handler_pattern": "system/tree"},
        note="an unmatchable INCLUDE grants nothing — fail-CLOSED, which is "
             "the safe direction of the sentinel (§5.4)",
    ),
    Cell(
        "L2-HAN-GX-concrete", "handlers", "grant-exclude", "concrete",
        scope={"include": ["*"], "exclude": ["system/tree"]},
        allow={"handler_pattern": "system/content"},
        deny={"handler_pattern": "system/tree"},
    ),
    Cell(
        "L2-HAN-GX-trailingS", "handlers", "grant-exclude", "trailing/*",
        scope={"include": ["*"], "exclude": ["system/*"]},
        allow={"handler_pattern": "other/tree"},
        deny={"handler_pattern": "system/tree"},
    ),
    Cell(
        "L2-HAN-GX-Sinterior", "handlers", "grant-exclude", "/*/interior",
        scope={"include": ["*"], "exclude": ["/*/system/tree"]},
        # The exclude now fires against the handler pattern a real dispatch
        # carries — which is the security half of the 0.8.3.24 fix.
        deny={"handler_pattern": "system/tree"},
        allow={"handler_pattern": "other/tree"},
        note="⭐⭐ MOVED at 0.8.3.24, and this is the arm that was a live "
             "FAIL-OPEN. A granter writing `exclude: [/*/system/tree]` for "
             "*not the tree handler, in any namespace* carved out NOTHING on a "
             "real handler pattern, and 0.8.2.21's unmatchable-exclude rule "
             "could not reach it either — an already-absolute pattern is not "
             "the NEVER_MATCH sentinel, so nothing anywhere flagged it. The "
             "exclude loop was present and correct the whole time and was "
             "being handed a value it could never match: the defect was in the "
             "frame, which is a place no exclude-specific check looks",
    ),
    Cell(
        "L2-HAN-GX-bareS", "handlers", "grant-exclude", "bare *",
        scope={"include": ["*"], "exclude": ["*"]},
        deny={"handler_pattern": "system/tree"},
        control_scope={"include": ["*"], "exclude": ["system/content"]},
        control_verdict="allow",
        allow={"handler_pattern": "system/tree"},
    ),
    Cell(
        "L2-HAN-GX-NEVER_MATCH", "handlers", "grant-exclude", "NEVER_MATCH",
        scope={"include": ["*"], "exclude": [UNMATCHABLE]},
        deny={"handler_pattern": "system/tree"},
        control_scope={"include": ["*"], "exclude": ["system/content"]},
        control_verdict="allow",
        allow={"handler_pattern": "system/tree"},
        note="an unmatchable EXCLUDE excludes EVERYTHING (§5.2, 0.8.2.21) — "
             "the sentinel's fail-open direction, closed by naming it",
    ),
]


# ---------------------------------------------------------------------------
# L2-RES — `resources`, a PATH-SCOPE dimension, both sides canonicalized
# ---------------------------------------------------------------------------

RES_CELLS = [
    Cell(
        "L2-RES-IN-concrete", "resources", "include", "concrete",
        scope={"include": ["data/file"]},
        allow={"path": "data/file"}, deny={"path": "data/other"},
    ),
    Cell(
        "L2-RES-IN-trailingS", "resources", "include", "trailing/*",
        scope={"include": ["data/*"]},
        allow={"path": "data/file"}, deny={"path": "other/file"},
    ),
    Cell(
        "L2-RES-IN-Sinterior", "resources", "include", "/*/interior",
        scope={"include": ["/*/data/file"]},
        allow={"path": "data/file"}, deny={"path": "data/other"},
        note="⭐ contrast with `L2-HAN-IN-Sinterior`: here the operand WORKS, "
             "because a resource path really is absolute after §5.5 "
             "canonicalization. Same operand, opposite outcome, and the "
             "difference is the dimension's value shape — which is why both "
             "families are in the table",
    ),
    Cell(
        "L2-RES-IN-bareS", "resources", "include", "bare *",
        scope={"include": ["*"]},
        allow={"path": "data/file"},
        deny={"path": f"/{FOREIGN}/data/file"},
        note="⭐ bare `*` canonicalizes to `/{LOCAL}/*` — PEER-SCOPED, not "
             "universal. A peer reading `*` as universal allows the foreign "
             "path, which is the §1.4 foreign-namespace escalation",
    ),
    Cell(
        "L2-RES-IN-NEVER_MATCH", "resources", "include", "NEVER_MATCH",
        scope={"include": [UNMATCHABLE]},
        deny={"path": "data/file"},
        control_scope={"include": ["data/*"]}, control_verdict="allow",
        allow={"path": "data/file"},
    ),
    Cell(
        "L2-RES-GX-concrete", "resources", "grant-exclude", "concrete",
        scope={"include": ["*"], "exclude": ["data/file"]},
        allow={"path": "data/other"}, deny={"path": "data/file"},
    ),
    Cell(
        "L2-RES-GX-trailingS", "resources", "grant-exclude", "trailing/*",
        scope={"include": ["*"], "exclude": ["data/*"]},
        allow={"path": "other/file"}, deny={"path": "data/file"},
    ),
    Cell(
        "L2-RES-GX-Sinterior", "resources", "grant-exclude", "/*/interior",
        scope={"include": ["*"], "exclude": ["/*/data/file"]},
        allow={"path": "data/other"}, deny={"path": "data/file"},
        note="⭐ and the exclude FIRES here, where its handlers twin does "
             "not — the fail-open in `L2-HAN-GX-Sinterior` is specific to a "
             "dimension whose values are not absolute paths",
    ),
    Cell(
        "L2-RES-GX-bareS", "resources", "grant-exclude", "bare *",
        scope={"include": ["*"], "exclude": ["*"]},
        deny={"path": "data/file"},
        control_scope={"include": ["*"], "exclude": ["data/other"]},
        control_verdict="allow",
        allow={"path": "data/file"},
    ),
    Cell(
        "L2-RES-GX-NEVER_MATCH", "resources", "grant-exclude", "NEVER_MATCH",
        scope={"include": ["*"], "exclude": [UNMATCHABLE]},
        deny={"path": "data/file"},
        control_scope={"include": ["*"], "exclude": ["data/other"]},
        control_verdict="allow",
        allow={"path": "data/file"},
        note="0.8.2.21's FOURTH site (SA-PY-52) — the §6.3 handler-level "
             "check, which the three enumerated sites do not reach and which "
             "carries the guarantee once the dispatch-level check is vacuous",
    ),
]


ALL_CELLS = [*HAN_CELLS, *RES_CELLS, *OPE_CELLS]


# ---------------------------------------------------------------------------
# The table's own shape — so "28 cells driven" is checkable, not claimed
# ---------------------------------------------------------------------------

class TestTheCellSetIsComplete:
    """Arch `-b` §3 asks for *cells driven, both arms*. These rows make that
    number auditable instead of a sentence in a report."""

    def test_there_are_exactly_28_cells(self):
        assert len(ALL_CELLS) == 28, (
            f"{len(ALL_CELLS)} cells; keystone's L2 set @ b7987aa1 is 28 "
            "(HAN-IN·5 + HAN-GX·5 + RES-IN·5 + RES-GX·5 + OPE-IN·4 + OPE-GX·4)"
        )

    def test_the_family_sizes_match_keystone(self):
        sizes: dict[str, int] = {}
        for cell in ALL_CELLS:
            # The family is the first three segments (`L2-OPE-GX`), NOT
            # everything before the last hyphen — `path-formstring` carries
            # one of its own, which is how this row first read
            # `L2-OPE-GX-path` as a family of one.
            family = "-".join(cell.cell_id.split("-")[:3])
            sizes[family] = sizes.get(family, 0) + 1
        assert sizes == {
            "L2-HAN-IN": 5, "L2-HAN-GX": 5,
            "L2-RES-IN": 5, "L2-RES-GX": 5,
            "L2-OPE-IN": 4, "L2-OPE-GX": 4,
        }, sizes

    def test_every_cell_id_is_unique(self):
        ids = [c.cell_id for c in ALL_CELLS]
        assert len(set(ids)) == len(ids), "duplicate cell id"

    def test_every_cell_has_two_arms(self):
        """A one-armed cell is the failure this test exists to prevent.

        Either the cell has two inputs of opposite verdict, or it has a
        `control_scope` supplying the opposite arm on a fixed input. A cell
        with neither asserts a DENY that nothing attributes to its operand.
        """
        for cell in ALL_CELLS:
            assert cell.allow and cell.deny, (
                f"{cell.cell_id} is missing an arm: allow={cell.allow!r} "
                f"deny={cell.deny!r}"
            )
            if cell.allow == cell.deny:
                assert cell.control_scope is not None, (
                    f"{cell.cell_id} uses one input for both arms but supplies "
                    "no `control_scope` — the two arms are the same assertion"
                )

    def test_the_operands_are_keystones(self):
        path_operands = {"concrete", "trailing/*", "/*/interior", "bare *",
                         "NEVER_MATCH"}
        id_operands = {"literal", "trailing/*", "bare *", "path-form string"}
        for cell in ALL_CELLS:
            expected = id_operands if cell.dimension == "operations" else path_operands
            assert cell.operand in expected, (
                f"{cell.cell_id} carries operand {cell.operand!r}, which is "
                f"not in keystone's set for a {cell.dimension} dimension"
            )


# ---------------------------------------------------------------------------
# The 56 arms
# ---------------------------------------------------------------------------

def _arms() -> list[tuple[Cell, str]]:
    return [(cell, arm) for cell in ALL_CELLS for arm in ("allow", "deny")]


@pytest.mark.parametrize(
    "cell,arm", _arms(), ids=[f"{c.cell_id}:{a}" for c, a in _arms()],
)
def test_l2_scope_cell(cell: Cell, arm: str) -> None:
    """One cell, one arm, against `check_path_permission`.

    The scope under test is `cell.scope`, unless this arm is the one the
    `control_scope` supplies — in which case the input is held fixed and the
    scope is the narrowed one, so the verdict flip is attributable to the
    operand and to nothing else.
    """
    use_control = cell.control_scope is not None and cell.control_verdict == arm
    scope = cell.control_scope if use_control else cell.scope
    assert scope is not None
    inputs = cell.allow if arm == "allow" else cell.deny
    expected = arm == "allow"

    got = _check(_capability(cell.dimension, scope), inputs)

    assert got is expected, (
        f"{cell.cell_id} [{arm}] expected {'ALLOW' if expected else 'DENY'}, "
        f"got {'ALLOW' if got else 'DENY'}.\n"
        f"  dimension   : {cell.dimension} ({cell.polarity})\n"
        f"  operand     : {cell.operand}\n"
        f"  scope       : {scope!r}"
        f"{'  (narrowed control)' if use_control else ''}\n"
        f"  inputs      : {inputs!r}\n"
        f"  frame       : local_peer_id={LOCAL}\n"
        f"  expectation : what §5.4 `matches_pattern` computes after §5.5 "
        f"canonicalization (arch ROUTING-2026-10-02-b §2)\n"
        + (f"  note        : {cell.note}\n" if cell.note else "")
    )


class TestTheTwoDimensionKindsDoNotConverge:
    """The cells above pass individually; these rows pin the CONTRAST.

    Three operands behave differently on `handlers`/`resources` than on
    `operations`, and a peer that used one matcher for all three dimensions
    would still pass many cells. §5.2 states the split as normative — *"an id
    dimension canonicalized is a conformance defect"* — so the divergence is
    the thing to assert, not an accident of the fixtures.
    """

    def test_a_path_form_operand_is_a_literal_on_an_id_dimension(self):
        """`/*/get` on `operations` ≠ `/*/data/file` on `resources`."""
        id_dim = _capability("operations", {"include": ["/*/get"]})
        path_dim = _capability("resources", {"include": ["/*/data/file"]})

        assert _check(id_dim, {"operation": "get"}) is False, (
            "`/*/get` was read as a peer-wildcard on an ID-scope dimension — "
            "§5.2: an id dimension canonicalized is a conformance defect"
        )
        assert _check(path_dim, {"path": "data/file"}) is True, (
            "`/*/data/file` was NOT read as a peer-wildcard on a PATH-scope "
            "dimension, where §5.4's transform is exactly what applies"
        )

    def test_a_trailing_wildcard_is_a_literal_prefix_on_an_id_dimension(self):
        """Both arms are prefix matches, and only one canonicalizes first."""
        id_dim = _capability("operations", {"include": ["tree/*"]})
        assert _check(id_dim, {"operation": "tree/get"}) is True
        # No §5.5 qualification: the value is not framed to `/{LOCAL}/tree/get`
        # on the way in, so a bare `get` is not covered.
        assert _check(id_dim, {"operation": "get"}) is False

    def test_bare_star_is_universal_on_an_id_dimension_and_peer_scoped_on_a_path_one(self):
        """⭐ The sharpest contrast in the table, and a real escalation if missed."""
        id_dim = _capability("operations", {"include": ["*"]})
        path_dim = _capability("resources", {"include": ["*"]})
        foreign = f"/{FOREIGN}/data/file"

        assert _check(id_dim, {"operation": "anything"}) is True, (
            "bare `*` on an id-scope dimension matches any value"
        )
        assert _check(path_dim, {"path": foreign}) is False, (
            "bare `*` on a path-scope dimension canonicalizes to "
            f"`/{LOCAL}/*` and MUST NOT reach {FOREIGN}'s namespace — reading "
            "it as universal is the §1.4 foreign-namespace escalation"
        )
        assert _check(path_dim, {"path": "data/file"}) is True, (
            "control: the same `*` does cover the local namespace, so the "
            "DENY above is about the frame and not about the operand"
        )
