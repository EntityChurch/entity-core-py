"""`handlers` is a path-scope at L4 too, and `grant_subset` matched it raw.

§3.6 types `handlers` as `system/capability/path-scope`, and §5.6's
`pattern_covers` for a path-scope is

    ``matches_pattern(canonicalize(inner, local_peer_id),
                      canonicalize(outer, local_peer_id))``

— **both** operands. `grant_subset` called `scope_includes_subset`, which
calls `pattern_covers` on the raw strings, and the exclude arm canonicalized
the child side only.

⛔ **Found by `entity-core-go`, by code read, not by any probe**
(`ROUTING-2026-10-05-e` §2; arch's post-`0.8.3.24` proposal §3 rules raw
matching non-conformant and names it an implementation item with no text
change). go had the identical defect in its own `grantCovers` and fixed it
at `142ac6b`; rust canonicalizes at all three layers.

.. rubric:: Two of the three shapes are fail-closed and the third is not

A raw comparison is **narrower** on a spelling difference — a child written
absolutely under a parent written relatively is refused — and **wider** on
exactly one input: `pattern_covers` returns `True` for a bare `*` parent
before any canonicalization runs, so a parent grant scoped to *this peer's*
handlers covered a child scoped to **another peer's**.

⭐ **And at this seat the two errors do not cancel.** go reports no
escalation from its own version because its dispatch matched raw as well, so
mint and dispatch agreed on a wrong answer. Here §5.2's `matches_scope`
canonicalizes correctly, so the delegation gate and the dispatch gate
disagreed about the same pair of grants — §5.10's verdict split, which is
the thing readability and typing rules exist to prevent.
"""

from __future__ import annotations

from entity_core.capability.delegation import grant_subset
from tests.peer_ids import fixture_peer_id

LOCAL = fixture_peer_id("handlers-l4-local")
OTHER = fixture_peer_id("handlers-l4-other")

_FULL = {
    "resources": {"include": ["/*/*"]},
    "operations": {"include": ["*"]},
}


def _grant(handlers: dict, **extra) -> dict:
    return {"handlers": handlers, **_FULL, **extra}


class TestTheWiderShape:
    """The one that over-granted. A bare `*` parent is LOCAL handlers only."""

    def test_a_bare_star_parent_does_not_cover_a_foreign_handler_child(self):
        child = _grant({"include": [f"/{OTHER}/system/tree"]})
        parent = _grant({"include": ["*"]})
        assert not grant_subset(child, parent, LOCAL), (
            "a bare `*` handlers parent covered a child scoped to another "
            "peer's handler: `canonicalize('*', local)` is `/{local}/*`, so "
            "§5.6 makes this NOT covered — `pattern_covers` was answering "
            "True for `*` before canonicalizing either side"
        )

    def test_a_bare_star_parent_still_covers_a_local_handler_child(self):
        """The positive control: `*` means *everything of mine*, not nothing."""
        child = _grant({"include": ["system/tree"]})
        parent = _grant({"include": ["*"]})
        assert grant_subset(child, parent, LOCAL)

    def test_a_universal_parent_still_covers_a_foreign_handler_child(self):
        """`/*/*` really is universal — the fix must not take that with it."""
        child = _grant({"include": [f"/{OTHER}/system/tree"]})
        parent = _grant({"include": ["/*/*"]})
        assert grant_subset(child, parent, LOCAL)


class TestTheTwoNarrowerShapes:
    """Legal delegations that a raw comparison refused."""

    def test_an_absolute_child_under_a_relative_parent_is_covered(self):
        child = _grant({"include": [f"/{LOCAL}/system/tree"]})
        parent = _grant({"include": ["system/tree"]})
        assert grant_subset(child, parent, LOCAL), (
            "`/{local}/system/tree` and `system/tree` are the same path "
            "after canonicalization (§1.4, §5.4)"
        )

    def test_a_relative_child_under_a_peer_wildcard_parent_is_covered(self):
        child = _grant({"include": ["interior"]})
        parent = _grant({"include": ["/*/interior"]})
        assert grant_subset(child, parent, LOCAL)


class TestTheExcludeArm:
    """One-sided canonicalization on an exclude is the fail-open half."""

    def test_a_child_inherits_an_absolutely_written_parent_exclude(self):
        child = _grant(
            {"include": ["*"], "exclude": ["system/tree"]},
        )
        parent = _grant(
            {"include": ["*"], "exclude": [f"/{LOCAL}/system/tree"]},
        )
        assert grant_subset(child, parent, LOCAL), (
            "the parent exclude was compared raw against a canonicalized "
            "child exclude, so an inherited exclude read as dropped"
        )

    def test_a_child_inherits_a_relatively_written_parent_exclude(self):
        """The mirror, and the row the parent-side fix is actually for.

        The child side was already canonicalized, so an *absolute* parent
        exclude matched a relative child one by accident of direction. Swap
        the spellings and the raw parent operand is what is compared — a
        legal delegation refused.
        """
        child = _grant(
            {"include": ["*"], "exclude": [f"/{LOCAL}/system/tree"]},
        )
        parent = _grant(
            {"include": ["*"], "exclude": ["system/tree"]},
        )
        assert grant_subset(child, parent, LOCAL)

    def test_a_child_that_drops_the_exclude_is_still_refused(self):
        """The control. Canonicalizing both sides must not make every exclude
        look inherited — which is the way this fix could fail open."""
        child = _grant({"include": ["*"]})
        parent = _grant(
            {"include": ["*"], "exclude": [f"/{LOCAL}/system/tree"]},
        )
        assert not grant_subset(child, parent, LOCAL)

    def test_a_narrower_child_exclude_is_still_refused(self):
        child = _grant(
            {"include": ["*"], "exclude": [f"/{LOCAL}/system/tree/private"]},
        )
        parent = _grant(
            {"include": ["*"], "exclude": ["system/tree"]},
        )
        assert not grant_subset(child, parent, LOCAL), (
            "a child exclude narrower than the parent's does not inherit it"
        )


class TestTheOtherDimensionsAreUnMOVED:
    """`operations` and `peers` are id-scope and MUST NOT canonicalize.

    Pinned beside the fix because the obvious generalization — *"canonicalize
    the operands"* — applied one dimension further is the F40 defect, which
    widens authority down a chain nobody re-checks.
    """

    def test_an_operations_path_pattern_is_still_a_literal(self):
        child = {
            "handlers": {"include": ["*"]},
            "resources": {"include": ["/*/*"]},
            "operations": {"include": ["get"]},
        }
        parent = {
            "handlers": {"include": ["*"]},
            "resources": {"include": ["/*/*"]},
            "operations": {"include": ["/*/*"]},
        }
        assert not grant_subset(child, parent, LOCAL), (
            "`/*/*` is a literal identifier in an id-scope and matches no "
            "bare operation name (§3.6's id-scope grammar, F40)"
        )

    def test_a_peers_value_is_still_compared_literally(self):
        child = _grant({"include": ["*"]}, peers={"include": [OTHER]})
        parent = _grant({"include": ["*"]}, peers={"include": [LOCAL]})
        assert not grant_subset(child, parent, LOCAL)
