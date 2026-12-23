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


def test_a_handler_the_peer_installs_itself_that_declares_nothing_gets_no_grant() -> None:
    """**B-2, as split: no grant at all** — and this row has moved twice.

    Before revision 14 a handler declaring nothing got the default
    self-grant: `handlers: ["*"]`, `operations: ["*"]`,
    `resources: ["/*/*"]` — the whole local store, including the
    foreign-namespace regions it holds. Revision 14 made it an **empty**
    grant. **B-2 removes the entity**, for a handler the peer installs
    itself, because `SA-PY-90` showed the empty grants were byte-identical
    and a revocation marker is keyed by hash: one `revoke` named all of
    them.

    A caller's `register` is the other half of the split and still writes
    its grant — see
    `test_s15_mints_are_bounded_by_the_caller.test_a_manifest_declaring_no_scope_gets_an_empty_grant`.
    """
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_handler("app/*", _noop)
        .build()
    )
    assert peer._get_handler_grant("app/*") is None, (
        "the peer wrote an empty grant for its own no-scope handler — B-2 "
        "says the entity does not exist, and §6.8 reads the absence as "
        "admitting nothing"
    )
    assert peer.entity_tree.get("system/capability/grants/app/*") is None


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
    # ⚠ **Its one own grant is its root tracker's, and it reaches no caller's
    # path** (binding-admits §23.6, arch `-11-o` §1.1): §3.4's structural
    # summary consumer is TREE's code, and it binds `system/tree/root{/P}`
    # and nothing else. Anything wider here is authority over what a caller
    # names, which is the trap.
    assert [g.to_dict() for g in internal_scope] == [{
        "handlers": {"include": ["system/tree"]},
        "resources": {"include": ["system/tree/root", "system/tree/root/*"]},
        "operations": {"include": ["put"]},
    }], "the tree handler must hold NO authority over a caller's path"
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

    ⭐ **Routed as `SA-PY-90`, ruled as B-2, and CLOSED by deletion.** The
    collision cannot occur because the entity no longer exists: an own
    handler with an empty scope gets no grant. The row is kept, inverted,
    because *"the class is empty"* is the claim that has to stay true — a
    later convenience that re-adds the empty grant for any reason brings the
    marker collision back with it, and nothing else in the suite would say
    so.

    ⚠ **The inversion is not *"two hashes now differ"*.** That would pass
    against a peer that gave each handler a distinguishing field, which was
    the obvious fix and the wrong one — it keeps an entity that authorizes
    nothing and makes `revoke` work by accident of a timestamp. The
    assertion is that **neither grant exists**.
    """
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_handler("app/one", _noop)
        .with_handler("app/two", _noop)
        .build()
    )
    assert peer._get_handler_grant("app/one") is None
    assert peer._get_handler_grant("app/two") is None, (
        "two no-scope handlers hold grants again; if they are byte-identical "
        "one `revoke` names both, and SA-PY-90 is re-opened"
    )
    assert peer.entity_tree.get("system/capability/grants/app/one") is None
    assert peer.entity_tree.get("system/capability/grants/app/two") is None
