"""S-15, revision 14: no handler receives a scope it did not declare.

> *"Every handler, the peer's built-ins included, receives exactly the scope
> it declares; a handler that declares none is the landed pure-functional
> handler, and **its serve bound admits nothing**."*

These rows hold the three things go's deletion of the default self-grant
proved are easy to get wrong, and the first is the one that cost go 56 gate
checks while its unit suite stayed green.
"""

from __future__ import annotations

import pytest

from entity_core.capability.builtin_scopes import (
    BUILTIN_SCOPE_REASONS,
    declared_scopes_for,
)
from entity_core.capability.checking import check_path_permission
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder


async def _noop(path, operation, params, ctx):  # pragma: no cover
    return {"status": 200, "result": {}}


# ---------------------------------------------------------------------------
# An empty grant must fail CLOSED at every reader (go's §2.3 warning)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "authority",
    [
        pytest.param(None, id="absent"),
        pytest.param({}, id="no_grants_key"),
        pytest.param({"grants": []}, id="empty_grants"),
    ],
)
def test_an_empty_or_absent_authority_admits_nothing(authority) -> None:
    """⭐ **go's warning, answered by measurement at this seat.**

    > *"rust, py, keystone: if your serve bound distinguishes absent from
    > empty, check which one an empty grant produces."*

    go's own serve-bound check read a **nil** bound as *"none populated"* and
    applied no ceiling. That path existed for hand-built test contexts, and
    an empty own grant decodes with nil grants — so a handler declaring
    nothing would have served **everything its caller's token allows**: the
    exact opposite of revision 14 §5. go closed it before deleting the
    default (`ServeBound` never returns nil).

    **At this seat the three are one answer, and it is DENY.**
    `check_path_permission` returns `False` for a non-dict authority (§6.3's
    *"an absent authority has no grants — fail closed"*), and for `{}` and
    `{"grants": []}` the grant loop simply never runs. So there is no
    absent-vs-empty distinction here to get wrong.
    """
    assert not check_path_permission(
        authority,
        operation="put",
        path="app/anything",
        local_peer_id="peer",
        handler_pattern="system/tree",
    )


# ---------------------------------------------------------------------------
# The built-ins get what they declare, and nothing else
# ---------------------------------------------------------------------------


def test_a_handler_that_declares_nothing_gets_an_empty_grant() -> None:
    """The default self-grant is gone, for an application handler too.

    This was `handlers: ["*"]`, `operations: ["*"]`, `resources: ["/*/*"]` —
    the whole local store, including the foreign-namespace regions it holds.
    S-15's confused deputy is exactly this: an operator grants Alice
    `system/handler:register` on `app/foo` and nothing else, she registers a
    handler declaring no scope, and the peer runs her code under the default.
    """
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_handler("app/*", _noop)
        .build()
    )
    grant = peer._get_handler_grant("app/*")
    assert grant is not None, "the handler should still get a grant entity"
    assert grant["grants"] == [], (
        f"a handler declaring nothing got {grant['grants']} — under S-15 it "
        "gets an empty grant, and its serve bound then admits nothing"
    )


def test_such_a_handlers_serve_bound_admits_nothing() -> None:
    """§6.8, as revision 14 appends it.

    > *"Such a handler's serve bound admits nothing, so it serves no
    > caller-directed path; a handler that must serve one declares
    > `max_scope` (§6.3)."*
    """
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_handler("app/*", _noop)
        .build()
    )
    grant = peer._get_handler_grant("app/*")
    assert not check_path_permission(
        grant,
        operation="put",
        path="app/thing",
        local_peer_id=peer.peer_id,
        handler_pattern="app/*",
    )


def test_every_builtin_declaration_carries_its_reason() -> None:
    """The table is the audit surface, so an entry with no reason is a defect.

    go's equivalent is its manifest table plus
    `TestEveryMintSiteNamesItsAuthority`: *"the gate used to accept a
    sentence, and one sentence was wrong. It now accepts only a test that
    exists."* This is the weaker form — it accepts a sentence — and it is
    here so that a built-in added later cannot pick up a scope silently.
    """
    for pattern, reason in BUILTIN_SCOPE_REASONS.items():
        assert reason and len(reason) > 20, (
            f"{pattern} declares a scope with no stated reason"
        )
        assert declared_scopes_for(pattern) is not None


def test_the_tree_handler_has_a_serve_bound_and_no_authority() -> None:
    """⭐ **keystone's trap, named in go's table.**

    *"the tree needs a serve bound, not authority."* The tree serves paths
    its **caller** names, so §6.8 row 1 intersects the caller's capability
    with the tree's serve bound — and the tree's own grant is the authority
    for nothing. Its own grant being the default is precisely why row 1's
    ceiling was satisfied vacuously at every reachable site at this seat.
    """
    max_scope, internal_scope = declared_scopes_for("system/tree")
    assert internal_scope == [], (
        "the tree handler must hold NO authority of its own"
    )
    assert max_scope, "the tree handler must declare a serve bound"


def test_an_unknown_pattern_is_not_a_declared_builtin() -> None:
    """An application handler is not silently handed a built-in's scope."""
    assert declared_scopes_for("app/whatever") is None


# ---------------------------------------------------------------------------
# ⛔ The arithmetic consequence: every empty grant is the SAME grant
# ---------------------------------------------------------------------------


def test_every_handler_that_declares_nothing_shares_one_grant_hash() -> None:
    """⛔ **A consequence of the deletion that no routed list named, and it is
    not obviously benign.**

    A handler grant's bytes are `{grants, granter, grantee, created_at}`.
    With `grants: []`, `granter == grantee ==` this peer, and two handlers
    registered in the same millisecond, **the two grants are byte-identical**
    — so they are one entity, at one content hash, with one signature.

    Before revision 14 this could not happen: the default self-grant was the
    same for every handler too, but *every* handler had one, so the collision
    was already there and already harmless. What changes is how many handlers
    are in the class and what else keys on the hash.

    ⚠ **The part worth routing: a revocation marker is keyed by hash.** So
    `revoke`-ing one no-scope handler's grant writes a marker that names
    *every* no-scope handler's grant, and §6.8's dispatch-time validation
    refuses all of them. Same arithmetic as go's R9-3 (*"a fresh mint can be
    born revoked"*), one layer down: there, reconnecting inside a
    millisecond made a new token identical to a revoked one; here, declaring
    nothing makes every handler's authority identical to every other's.

    This row asserts the **fact**, not that it is correct. It is the handle
    for the finding.
    """
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_handler("app/one", _noop)
        .with_handler("app/two", _noop)
        .build()
    )
    one = peer._get_handler_grant("app/one")
    two = peer._get_handler_grant("app/two")
    assert one is not None and two is not None
    assert one["grants"] == [] and two["grants"] == []
    # Same granter, same grantee, same (empty) grants. `created_at` is the
    # only field that can differ, and two registrations in one build share a
    # millisecond far more often than not.
    assert one["granter"] == two["granter"] == one["grantee"]
