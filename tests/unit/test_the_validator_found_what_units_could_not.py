"""Four gaps the cohort validator found and this suite could not have.

⭐ **Every item in this file is a hole between a correct predicate and the
path that reaches it.** Each one had a passing unit test beside it. That is
`AGENTS.md`'s *"the unit suite is not the gate for anything protocol-facing …
a local suite is our constants checked against our constants"*, measured
rather than quoted:

=====================================================================  ======
gap                                                                    rows
=====================================================================  ======
case (b) authorized at `verify_request`, then refused by the scope       2
check downstream of it
S-13's caveat whitelist run per (parent, child) pair, so a LEAF          1
carrying an unknown caveat was never read
`constraint_keys` dropped by `register_handlers`, so every built-in      4
handler declared none
`audience` added to the verifier and not to the published type           1
=====================================================================  ======

The tests below are the unit-level rows that would have caught each. They are
written **after** the validator found them, which is the honest order and the
reason the file exists under this name: a row added after a cross-impl probe
found the defect is a different artifact from one that found it, and
pretending otherwise is how a suite acquires a reputation it has not earned.

.. rubric:: What the four have in common

Three of the four are **a value that stops at a boundary**: an authorization
verdict that one authorizer honours and the next does not; a check placed on
the pair rather than the link; a field a decomposition function drops. The
fourth is a peer **describing itself** wrongly while behaving correctly, which
no behavioural test can see at all.

A unit test of a predicate cannot see a second predicate downstream of it, and
that is not a gap in the tests — it is the shape of the question. The
enforcement point is the cross-impl run, which is why `AGENTS.md` makes it the
gate.
"""

from __future__ import annotations

import inspect

from entity_core.capability.delegation import unreadable_caveat_container
from entity_core.types.definitions import (
    type_system_capability_multi_granter,
    type_system_handler,
    type_system_handler_manifest,
)

# ---------------------------------------------------------------------------
# 1. Case (b) is self-certifying all the way through dispatch
# ---------------------------------------------------------------------------


# ⚠ **`test_case_b_bypasses_the_four_dimension_scope_check` is GONE**
# (revision 12). S-7 case (b) authorized a granter's revoke by its having
# signed the target's chain rather than by a presented capability, so the
# request was self-certifying and skipped all four scope dimensions. The
# validator found this seat checking them anyway — a `revoke` naming
# `system/capability` as its resource target was refused on the target
# link's grant. Case (b) is withdrawn, every request is scope-checked again,
# and `revoke`'s own resource is now its **marker path**.

def test_the_caveat_whitelist_is_read_on_the_parent_and_only_there():
    """⚠ **This row asserted the opposite until core `-K` K1.**

    `restriction_unknown_caveat_denied` once measured a leaf carrying an
    unknown caveat *"ACCEPTED with status 200"*, and the fix moved the
    whitelist out of `check_caveats` onto every link. `-K` K1 rules that
    reading wrong: a caveat restricts delegation FROM its carrier, so the
    container is read on the parent at the delegation step, as §5.7's
    `check_delegation_caveats` does, and a carrier alone is admitted.
    The oracle's row now drives the carrier with a child.
    """
    from entity_core.capability import delegation

    walk = inspect.getsource(delegation.verify_capability_chain)
    assert "unreadable_caveat_container(" not in walk, (
        "the walk reads a link's OWN caveats, which refuses the carrier: "
        "-K K1 binds a caveat to delegation from its carrier only"
    )
    pair = inspect.getsource(delegation.check_caveats)
    assert "unreadable_caveat_container(parent_data)" in pair, (
        "check_caveats must read the parent's container before any caveat"
    )
    # And the predicate is a per-link function, not a per-pair one.
    sig = inspect.signature(unreadable_caveat_container)
    assert list(sig.parameters) == ["capability_data"], (
        "a per-link check takes ONE capability's data; a second parameter is "
        "how it drifts back to a pair"
    )


def test_an_unknown_caveat_on_a_lone_link_is_read():
    """The input the pair-shaped check could not see."""
    assert unreadable_caveat_container(
        {"delegation_caveats": {"k29_unknown_caveat": True}},
    ) is not None


# ---------------------------------------------------------------------------
# 3. `register_handlers` carries every manifest field the dispatcher reads
# ---------------------------------------------------------------------------


def test_register_handlers_carries_every_system_handler_field():
    """Four `query` rows, from one dropped field.

    `register_handlers` decomposes a manifest into the interface and the
    `system/handler` entity, and the dispatcher reads `constraint_keys` from
    the **stored `system/handler`** (S-13). A field the decomposition drops
    is a field the dispatcher cannot see — so every built-in handler declared
    **no** constraint keys, and every grant entry carrying `type_scope` or
    `max_results` was skipped at `system/query`.

    ⚠ This is a **census**, not a spot check, and the census is the point: the
    next optional field added to `system/handler` will be dropped the same
    way unless something compares the two lists. Every field the type defines
    must be carried by the function that writes entities of that type.
    """
    from entity_core.types import registry

    defined = set(type_system_handler().data["fields"])
    carried = inspect.getsource(registry.register_handlers)

    # `interface` is synthesised rather than copied, so it is excluded by
    # name — and named here rather than silently skipped.
    for field in sorted(defined - {"interface"}):
        assert f'"{field}"' in carried, (
            f"`system/handler` defines `{field}` and `register_handlers` "
            "never writes it; the dispatcher reads the stored entity, so a "
            "dropped field is an invisible default"
        )


def test_the_manifest_defines_every_field_the_handler_entity_carries():
    """The other direction: a `system/handler` field with no manifest source
    can never be populated by `register` either.

    Two fields are not copied from the manifest and are exempt by name:
    `interface` (the path `register` writes the interface at) and
    `expression` (core 0.8.4.13 §6.2 write 2: the hash bound at the manifest's
    `expression_path` when `register` ran)."""
    manifest_fields = set(type_system_handler_manifest().data["fields"])
    handler_fields = set(type_system_handler().data["fields"])
    orphans = sorted(handler_fields - manifest_fields - {"interface", "expression"})
    assert orphans == [], (
        f"`system/handler` fields with no manifest field to come from: "
        f"{orphans}"
    )


# ---------------------------------------------------------------------------
# 4. The published type definition matches what the verifier requires
# ---------------------------------------------------------------------------


# ⚠ **Two more rows stood here and are GONE** (revision 12):
#
# * `test_the_multi_granter_type_publishes_audience` — the published
#   `system/capability/multi-granter` type had to carry `audience` as well as
#   the verifier, because *"a type that validates a bound entity"* refused
#   the operator's own group otherwise. Arch took it (rev 6 #13) and revision
#   12 withdraws the field: landed M6 stands.
# * `test_the_withdrawal_result_is_the_withdrawal_record` — `revoke` answered
#   a `system/capability/revoke-result` naming which record it wrote, because
#   a withdrawal and a marker are different types at different paths and the
#   caller could not otherwise tell. Withdrawals, case (b) and the
#   `revoke-result` type are all deleted; `revoke` answers landed §6.2's
#   `system/protocol/status` again.
