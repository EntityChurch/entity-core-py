"""F156 — an unmatchable caller exclude covers every target.

§5.2 (`ENTITY-CORE-PROTOCOL` 0.8.3.29), inside `effective_targets`:

> *"AN UNMATCHABLE CALLER EXCLUDE COVERS EVERY TARGET. **FIRST**, before any
> target is tested: `is_covered_by` cannot see it, because `matches_pattern`
> is false on `NEVER_MATCH`, so without this arm the exclude is ignored and
> the operation is wider than the request. An inbound request never reaches
> here with one (§6.5 admission refuses it); in-process sub-dispatch can.
> The set is empty: §3.3's narrowed-to-empty."*

.. rubric:: Why the direction is the whole finding

The sentinel's safety is **directional** (§5.4, 0.8.2.21). *Matches nothing*
is fail-**closed** in an `include` — covers nothing, so the grant grants
nothing — and fail-**OPEN** in an `exclude`: it carves out nothing, so the
operation is **silently wider than the caller wrote**, with no error
anywhere, because the sentinel is designed not to raise.

.. rubric:: Why a unit test is the right instrument, and not a wire row

`inadmissible_resource_path` refuses a `NEVER_MATCH` exclude at §6.5's
admission boundary, so **no inbound request can reach this arm** — a wire row
would measure admission and report F156 green without ever executing it.
What does reach it is in-process sub-dispatch, and §6.8 binds every narrowing
seam alike *"or one request receives two different answers according to which
door it arrived through."* go and keystone reached the same conclusion
independently (go `ROUTING-2026-10-18-d` §1).

The rows below go red with the arm removed from
`effective_resource_targets`.
"""

from __future__ import annotations

import pytest

from entity_core.capability.checking import (
    NEVER_MATCH,
    canonicalize,
    effective_resource_targets,
    is_unmatchable_pattern,
    matches_pattern,
)

LOCAL = "1" * 46

#: Every form §5.4 canonicalizes to the sentinel, plus the sentinel written
#: out. Parametrized rather than picked, because a one-form row passes for a
#: peer that special-cases that spelling.
UNMATCHABLE = ("./x", "../x", "*/secret", NEVER_MATCH)


@pytest.mark.parametrize("form", UNMATCHABLE)
def test_an_unmatchable_exclude_empties_the_effective_set(form: str) -> None:
    targets = [f"/{LOCAL}/data/a", f"/{LOCAL}/data/b", "data/c"]
    assert effective_resource_targets(targets, [form], LOCAL) == [], (
        f"an exclude of {form!r} left targets in the effective set; it "
        f"carves out nothing, so the operation runs wider than the request"
    )


@pytest.mark.parametrize("form", UNMATCHABLE)
def test_the_arm_runs_before_any_target_is_tested(form: str) -> None:
    """*"FIRST, before any target is tested."*

    Driven by pairing the sentinel with an exclude that **does** match
    something: a per-target loop would return the surviving targets, and
    only a pre-loop arm returns nothing at all.
    """
    targets = [f"/{LOCAL}/data/a", f"/{LOCAL}/data/b"]
    assert effective_resource_targets(
        targets, [f"/{LOCAL}/data/a", form], LOCAL,
    ) == []


@pytest.mark.parametrize("form", UNMATCHABLE)
def test_the_matcher_cannot_see_it_which_is_why_the_arm_exists(
    form: str,
) -> None:
    """⛔ The premise, measured — so the rows above are not circular.

    If `matches_pattern` returned true on the sentinel there would be no
    F156: the ordinary exclude loop would cover every target by itself.
    This row pins that it returns **false**, which is what makes the
    sentinel fail-open on this side and the explicit arm necessary.
    """
    canonical = canonicalize(form, LOCAL)
    assert canonical == NEVER_MATCH
    assert is_unmatchable_pattern(form)
    assert matches_pattern(canonical, f"/{LOCAL}/data/a") is False, (
        "the matcher covers the sentinel, so F156 would be unreachable — "
        "and `matches_pattern` must stay false on it (§5.4)"
    )


def test_a_matchable_exclude_still_narrows_rather_than_emptying() -> None:
    """The control: the arm must not swallow an ordinary exclude."""
    targets = [f"/{LOCAL}/data/a", f"/{LOCAL}/data/b"]
    assert effective_resource_targets(
        targets, [f"/{LOCAL}/data/a"], LOCAL,
    ) == [f"/{LOCAL}/data/b"]


def test_an_unmatchable_target_is_not_dropped() -> None:
    """The asymmetry, kept: the arm is about `exclude`, not `targets`.

    *"A target that canonicalizes to `NEVER_MATCH` is **not** skipped — no
    exclude can cover it, so it stays in the list and is refused by
    `check_resource_scope`'s fail-closed validation. Dropping it instead
    would convert a malformed target into an absent one, i.e. a 400 for the
    wrong reason."*
    """
    assert effective_resource_targets(
        ["./x", f"/{LOCAL}/data/b"], [f"/{LOCAL}/data/b"], LOCAL,
    ) == ["./x"]


def test_no_inbound_request_can_reach_the_arm() -> None:
    """The scope claim: admission refuses such an exclude at the boundary.

    This is what makes the arm in-process-only, and it is asserted here so
    the claim in the module docstring is executed rather than believed.
    """
    from entity_core.capability.checking import inadmissible_resource_path

    for form in UNMATCHABLE:
        assert inadmissible_resource_path(form, LOCAL) is not None, (
            f"{form!r} would be admitted from the wire, so F156's arm is "
            f"reachable from a request and needs a wire row too"
        )
