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


def test_case_b_bypasses_the_four_dimension_scope_check():
    """`revocation_by_granter_without_revoke_cap`, `_of_expired_link`.

    S-7: *"case (b) needs no capability: it is self-certifying."* The
    `capability` a case-(b) revoke carries **is the target** — whose grant
    covers whatever it was delegated for, not `system/capability:revoke` — so
    `check_handler_scope` refuses it.

    ⛔ `verify_request` authorized the request as case (b) and the scope
    check then refused it `403 capability_denied` anyway, which from the wire
    is **indistinguishable from not having built case (b) at all**. Every
    unit test of the case-(b) predicate passed.

    Both gates are counted, because the bypass has to reach both dimensions
    and a bypass that reaches one reads as working.
    """
    from entity_core.peer import peer as peer_module

    source = inspect.getsource(peer_module)
    assert "self_certifying=verification.case_b_kind is not None" in source, (
        "the handler-scope check must be told when `verify_request` "
        "authorized the request as case (b)"
    )
    assert "if resource_targets and verification.case_b_kind is None:" in source, (
        "the RESOURCE dimension needs the same bypass — a `revoke` naming "
        "`system/capability` as its resource target is otherwise refused on "
        "the target link's grant"
    )
    body = inspect.getsource(peer_module.Peer._resolve_for_dispatch)
    assert "if not self_certifying and not check_handler_scope(" in body, (
        "the bypass must gate the check itself, not be computed and dropped"
    )


# ---------------------------------------------------------------------------
# 2. The caveat container is read per LINK
# ---------------------------------------------------------------------------


def test_the_caveat_whitelist_is_not_called_per_pair():
    """`restriction_unknown_caveat_denied` — *"ACCEPTED with status 200"*.

    The whitelist was inside `check_caveats`, which the chain walk calls as
    `check_caveats(parent, child, …)`. A **one-link chain has no pair at
    all**, and the leaf is the link a caller presents — so the check never
    ran on the only link that matters.

    The unit test beside it passed because it called `check_caveats` directly
    with a (parent, child) pair it constructed, which is the one shape the
    walk does not produce for a leaf.
    """
    from entity_core.capability import delegation

    walk = inspect.getsource(delegation.verify_capability_chain)
    assert "unreadable_caveat_container(current.get(\"data\", {}))" in walk, (
        "the walk must read the container on EVERY link; a per-pair call "
        "skips the leaf"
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
    can never be populated by `register` either."""
    manifest_fields = set(type_system_handler_manifest().data["fields"])
    handler_fields = set(type_system_handler().data["fields"])
    orphans = sorted(handler_fields - manifest_fields - {"interface"})
    assert orphans == [], (
        f"`system/handler` fields with no manifest field to come from: "
        f"{orphans}"
    )


# ---------------------------------------------------------------------------
# 4. The published type definition matches what the verifier requires
# ---------------------------------------------------------------------------


def test_the_multi_granter_type_publishes_audience():
    """`type_system_capability_multi_granter_match`.

    ⭐ **The one row in this round no behavioural test could have caught**:
    the peer *behaved* correctly — it required `audience` and refused a root
    without one — and *described itself* wrongly, serving a two-field shape
    from `type:get`. A cross-impl type census compares the **definitions**.

    So the gate is a comparison between the dataclass the verifier uses and
    the type entity the peer publishes. Nothing else connects them.
    """
    from entity_core.capability.token import MultiGranter

    published = set(type_system_capability_multi_granter().data["fields"])
    carried = {
        f.name for f in __import__("dataclasses").fields(MultiGranter)
    }
    assert published == carried, (
        f"the published `system/capability/multi-granter` type defines "
        f"{sorted(published)} and `MultiGranter` carries {sorted(carried)}; a "
        "peer that requires a field it does not publish fails a type census "
        "while behaving correctly"
    )
    assert "audience" in published


def test_the_withdrawal_result_is_the_withdrawal_record():
    """`withdrawal_at_threshold_kills_root`, `_with_slack_survives`.

    The withdrawal was written correctly — go's message says *"token match
    true, signer match true"* — and the row was red on the **result entity's
    type** alone: it answered `system/protocol/status` where rev 5 types the
    record `system/capability/withdrawal {token, signer, revoked_at,
    expires_at?}`.

    A caller that needs the record's `expires_at`, to know when it may be
    discarded, cannot get it from a status, and `revoke`'s own result is the
    only place it is published.

    ⚠ **This row asserts the RETURNED VALUE, not the source.** Its first
    draft grepped `_write_withdrawal` for the absence of
    `"system/protocol/status"` — and the comment explaining the fix names
    that type twice, so the gate matched its own explanation. Fourth instance
    this session of *"a gate that cannot tell a sanctioned mention from a
    smuggled emission stops meaning anything"*, and the lesson is now
    sharper than the discriminator trick: **where the function can be
    called, call it.** A source grep is the tool of last resort, for
    properties that are absences.
    """
    from unittest.mock import MagicMock

    from entity_core.crypto.identity import Keypair
    from entity_core.protocol.entity import Entity
    from entity_core.storage.content_store import ContentStore
    from entity_core.storage.emit import EmitPathway
    from entity_core.storage.entity_tree import EntityTree
    from entity_handlers.capability import _write_withdrawal

    kp = Keypair.generate()
    store = ContentStore()
    tree = EntityTree(kp.peer_id)
    root = Entity(
        type="system/capability/token",
        data={"granter": b"\x00" + b"\x01" * 32, "expires_at": 9_000},
    )
    store.put(root)

    ctx = MagicMock()
    ctx.emit_pathway = EmitPathway(store, tree)
    ctx.author_identity_hash = b"\x00" + b"\x02" * 32
    ctx.included = {}

    result = _write_withdrawal(ctx, root.compute_hash(), now=1_234)
    assert result["status"] == 200
    # Rev 7 G-3 moved the result one level out: `revoke` answers a
    # `system/capability/revoke-result {path?, record?, cached}` and **carries
    # the record in `included`**, because a caller also cannot tell a marker
    # from a withdrawal, or a bound record from a cached one, from the record
    # alone. The obligation this row exists for is unchanged — the record's
    # own fields must reach the caller — and it is now checked where they
    # actually travel.
    assert result["result"]["type"] == "system/capability/revoke-result"
    record_hash = result["result"]["data"]["record"]
    carried = {
        e["content_hash"]: e for e in result["envelope_included"]
    }
    assert record_hash in carried, (
        "the result names a record the response's `included` must carry, or "
        "the caller cannot resolve it"
    )
    record = carried[record_hash]
    assert record["type"] == "system/capability/withdrawal", (
        "rev 5 types the record `system/capability/withdrawal {token, "
        "signer, revoked_at, expires_at?}`; a status carrying the same "
        "values is the shape go measured red"
    )
    data = record["data"]
    assert data["token"] == root.compute_hash()
    assert data["signer"] == ctx.author_identity_hash
    assert "charged_to" not in data, (
        "rev 9 withdraws `charged_to` with the whole quota: nothing pays for "
        "a record any more, because a record lives only as long as what it "
        "cancels"
    )
    assert data["revoked_at"] == 1_234
    assert data["expires_at"] == 9_000, (
        "the root's `expires_at` is copied by the handler, and it is the "
        "field a caller needs to know when the record may be discarded — "
        "which is precisely what a status result cannot carry"
    )
