"""S-7 — a chain is revoked if any link is; markers are the sole authority.

Proposal `POST-0.8.3.25` revision 5. Every row here was a **live fail-open**
at this seat and `entity-core-go` measured each one on the wire:

* `security.revocation_intermediate_link_denied` — *"revoked intermediate link
  admitted"*
* `security.revocation_leaf_link_denied` — *"revoked presented token admitted"*
* `security.revocation_marker_delete_refused` — *"`tree:put` delete of a marker
  answered `200`"*

.. rubric:: Why the root-only walk looked correct

Landed §5.1 walked to the root and checked the **root's** marker and the
**root's** storage path. Every test anyone wrote about revocation revoked a
*root* capability, and those all passed. The hole is only visible on a chain
of length ≥ 2 with the marker on a non-root link — which is the one shape a
test author reaching for "revoke a capability" does not naturally build.
That is why these rows are parameterised over **which depth** carries the
marker rather than written once.
"""

from __future__ import annotations

import pytest

from entity_core.capability.revocation import (
    REVOCATIONS_ROOT,
    DefaultRevocationContext,
    chain_links,
    earliest_expires_at,
    is_revoked,
)
from entity_core.capability.token import CapabilityToken, Grant
from entity_core.crypto.identity import Keypair
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.entity_tree import EntityTree


def _chain(depth: int, *, expiries: list[int | None] | None = None):
    """Build a chain of ``depth`` links, root last, all persisted.

    Returns ``(store, tree, links)`` with ``links[0]`` the leaf.
    """
    keys = [Keypair.from_seed(bytes([i]) * 32) for i in range(depth + 1)]
    hashes = [create_identity_entity(k).compute_hash() for k in keys]
    store = ContentStore()
    tree = EntityTree(keys[0].peer_id)
    for k in keys:
        store.put(create_identity_entity(k))

    links: list[dict] = []
    parent_hash: bytes | None = None
    # Build root → leaf so each parent hash exists before its child.
    for level in range(depth):
        expires_at = None
        if expiries is not None:
            expires_at = expiries[level]
        token = CapabilityToken(
            grants=[Grant.create(
                handlers=["*"], resources=["*"], operations=["*"],
            )],
            granter=hashes[level],
            grantee=hashes[level + 1],
            created_at=1_700_000_000_000,
            expires_at=expires_at,
            parent=parent_hash,
        )
        entity = Entity.from_dict(token.to_entity())
        store.put(entity)
        parent_hash = entity.compute_hash()
        links.append(entity.to_dict(include_hash=True))
    links.reverse()  # leaf first
    return store, tree, links


def _ctx(tree, store, **kw):
    return DefaultRevocationContext(
        entity_tree=tree, content_store=store, **kw,
    )


def _write_marker(tree, store, link_hash: bytes) -> None:
    marker = Entity(
        type="system/capability/revocation",
        data={"token": link_hash, "revoked_at": 1},
    )
    store.put(marker)
    tree.set(f"{REVOCATIONS_ROOT}/{link_hash.hex()}", marker.compute_hash())


# ---------------------------------------------------------------------------
# The walk
# ---------------------------------------------------------------------------


def test_an_unrevoked_chain_is_not_revoked():
    """The positive control, and it is not optional.

    Every row below asserts `True`. A walk that answered `True`
    unconditionally would pass all of them, which is the failure mode an
    all-negative suite cannot see.
    """
    store, tree, links = _chain(3)
    assert is_revoked(links[0], _ctx(tree, store)) is False


@pytest.mark.parametrize("marked_depth", [0, 1, 2])
def test_a_marker_at_any_depth_revokes_the_chain(marked_depth):
    """⛔ Only ``marked_depth == 2`` (the root) passed before S-7.

    The leaf is index 0. A marker on the **presented token** (0) or on an
    **intermediate** link (1) was walked straight past, because the algorithm
    read the root's marker and nothing else. Parameterising over depth is what
    makes the hole visible — a single row revoking "a capability" naturally
    picks the root and scores clean.
    """
    store, tree, links = _chain(3)
    _write_marker(tree, store, links[marked_depth]["content_hash"])
    assert is_revoked(links[0], _ctx(tree, store)) is True


def test_an_unresolvable_parent_is_revoked():
    """The only arm that is not plainly a revocation, and it is load-bearing.

    A chain whose ancestry cannot be read cannot be shown to be unrevoked, so
    admitting it would make *"hide the parent"* a way to skip every marker
    above the link you present.
    """
    store, tree, links = _chain(3)
    leaf = links[0]
    # Forget the parent, and do not offer it in `included`.
    store._store.pop(leaf["data"]["parent"], None)
    assert is_revoked(leaf, _ctx(tree, store)) is True


def test_a_cycle_is_revoked():
    """Defensive, per the pseudocode's `visited` set."""
    store, tree, _links = _chain(1)
    kp = Keypair.from_seed(b"\x09" * 32)
    ident = create_identity_entity(kp)
    store.put(ident)
    token = CapabilityToken(
        grants=[Grant.create(handlers=["*"], resources=["*"], operations=["*"])],
        granter=ident.compute_hash(),
        grantee=ident.compute_hash(),
        created_at=1,
    )
    entity = Entity.from_dict(token.to_entity())
    self_hash = entity.compute_hash()
    looped = entity.to_dict(include_hash=True)
    looped["data"] = dict(looped["data"])
    looped["data"]["parent"] = self_hash
    looped["content_hash"] = self_hash
    store._store[self_hash] = Entity.from_dict(looped)
    assert is_revoked(looped, _ctx(tree, store)) is True


# ---------------------------------------------------------------------------
# Markers are the sole authority — the path check is deleted
# ---------------------------------------------------------------------------


def test_an_unbound_storage_path_does_not_revoke():
    """*"A missing or rebound path is not evidence either way."*

    The deleted check read an unbound path as revoked, which made
    *"revocation is a tree operation: `put(path, null)`"* work — and made it
    **undoable by binding the path again**. Nothing is bound at a grants path
    in this fixture at all, so under the old algorithm the root resolved to
    *no path* and fell through; the row that mattered is the next one.
    """
    store, tree, links = _chain(2)
    assert is_revoked(links[0], _ctx(tree, store)) is False


def test_a_rebound_grant_path_does_not_revoke_the_old_chain():
    """⛔ This is the half that broke ordinary RENEWAL.

    The deleted check compared the root's hash against whatever
    `system/capability/grants/{pattern}` was bound to. A renewal rebinds that
    path to a new token — so every delegation through the **old** token read
    as revoked, silently, with no marker written and no caller having asked
    for a revocation anywhere.
    """
    store, tree, links = _chain(2)
    root_hash = links[-1]["content_hash"]
    tree.set("system/capability/grants/local/foo", root_hash)
    assert is_revoked(links[0], _ctx(tree, store)) is False

    # The renewal: rebind the pattern to a different token.
    _store2, _tree2, other = _chain(1)
    tree.set("system/capability/grants/local/foo", other[0]["content_hash"])
    assert is_revoked(links[0], _ctx(tree, store)) is False, (
        "a rebound grant path must not revoke the chain rooted at the old "
        "token — that made every renewal a mass revocation"
    )


def test_there_is_no_supports_revocation_switch():
    """S-7 deletes the opt-out, and a `Protocol` member is where such a flag
    survives a deletion: a context still carrying one would satisfy the
    protocol while nothing read it."""
    store, tree, _ = _chain(1)
    with pytest.raises(TypeError):
        DefaultRevocationContext(
            entity_tree=tree, content_store=store, supports_revocation=False,
        )


# ---------------------------------------------------------------------------
# The grow-only reservation
# ---------------------------------------------------------------------------


def test_unbinding_a_marker_restores_what_it_revoked():
    """⭐ **The grow-only reservation is GONE, and revision 14 says so in
    terms** (A-52).

    > *"A marker is written by `revoke` under the capability handler's own
    > grant; **raw `tree:put` there is allowed as everywhere**, and unbinding
    > a marker restores what it revoked."*
    >
    > *"Write authority over `system/capability/revocations/` is authority to
    > restore anything revoked."*

    This row used to be the opposite assertion, and it mattered: this seat
    answered `200` to a `tree:put` delete of a marker, and
    `security.revocation_marker_delete_refused` was the red row. The refusal
    was put at `EntityTree.remove` rather than in the tree handler, because
    S-7 rev 4 bound the reservation to **every** write path — *"a merge that
    writes the index directly does not bypass it."*

    ⚠ **Revisions 12 and 14 make un-revocation a stated property of the
    design**, with **no content check added to `tree:put`** and the authority
    *"granted as you would grant administration."* So the unbind succeeds and
    the chain is admitted again — and this row is where a reader finds out
    that it is deliberate rather than a hole.
    """
    store, tree, links = _chain(1)
    h = links[0]["content_hash"]
    _write_marker(tree, store, h)
    assert is_revoked(links[0], _ctx(tree, store)) is True

    tree.remove(f"{REVOCATIONS_ROOT}/{h.hex()}")  # must NOT raise

    assert is_revoked(links[0], _ctx(tree, store)) is False, (
        "unbinding the marker must restore what it revoked (A-52)"
    )


def test_a_marker_may_be_overwritten():
    """The displacement half of the same reservation, also gone.

    A *different* hash at a marker's path was the displacement the
    reservation existed to stop. Under A-52 write authority there is
    authority to restore, so a rebind is an ordinary write.
    """
    store, tree, links = _chain(1)
    h = links[0]["content_hash"]
    _write_marker(tree, store, h)
    path = f"{REVOCATIONS_ROOT}/{h.hex()}"

    other = Entity(
        type="system/capability/revocation",
        data={"token": h, "revoked_at": 2, "reason": "different bytes"},
    )
    store.put(other)
    tree.set(path, other.compute_hash())  # must NOT raise
    assert tree.get(path) == other.compute_hash()


def test_nothing_in_this_tree_is_grow_only_any_more():
    """⛔ **This row INVERTED, and it was the reservation's last member.**

    It asserted S-10: *"a signature is bound at its invariant pointer only
    after it verifies … **a verified binding is never displaced**"* — an
    overwrite at a signature pointer raised, and so did an unbind.

    Post-`0.8.3.30` C withdraws the permanence outright (items 1, 6). Four of
    the five reserved subtrees went at revisions 12/14; the signature pointers
    were the fifth, and they go here. *"Nothing is permanent at a pointer, and
    nothing in this protocol reads a difference between two signatures there
    that both verify."* So **arrival order decides nothing** — which is the
    property the reservation was buying and the reason F173 could exist: a
    relabelled copy that reached the pointer first could never be replaced.

    What replaces it is not a weaker write rule but a different question: a
    reader verifies what it finds, and a non-verifying entity is *not found
    here*.
    """
    store, tree, _ = _chain(1)
    slot = "alice/system/signature/" + "ab" * 32
    first = b"\x00" + b"\x01" * 32
    second = b"\x00" + b"\x02" * 32
    tree.set(slot, first)
    tree.set(slot, first)
    tree.set(slot, second)
    assert tree.get(slot) == second
    assert tree.remove(slot) == second
    assert tree.get(slot) is None


# ---------------------------------------------------------------------------
# A marker's `expires_at` is the chain's EARLIEST
# ---------------------------------------------------------------------------


def test_a_markers_expiry_is_the_earliest_on_the_chain():
    """S-7: *"because the chain dies when its first link does."*

    A marker carrying the **target's** own expiry outlives the chain whenever
    an ancestor expires sooner — and a marker discardable while the authority
    it cancels is still presentable is the one shape a grow-only set must not
    have. Here the root expires first.
    """
    store, tree, links = _chain(3, expiries=[2_000, 9_000, 5_000])
    resolved = chain_links(links[0], _ctx(tree, store))
    assert resolved is not None
    assert len(resolved) == 3
    assert earliest_expires_at(resolved) == 2_000


def test_a_chain_with_no_expiry_anywhere_gives_a_permanent_marker():
    """*"Absent only if no link has one"* — and then the marker is permanent,
    which is the safe direction: a marker that outlives its chain costs
    storage, one that dies early resurrects authority."""
    store, tree, links = _chain(2)
    resolved = chain_links(links[0], _ctx(tree, store))
    assert resolved is not None
    assert earliest_expires_at(resolved) is None


# ⚠ **`test_the_peers_revocation_context_carries_the_real_key_check` is GONE**
# (revision 12). `DefaultRevocationContext.any_key_revoked` defaulted to
# fail-open by construction — a caller with no key store cannot answer S-9's
# question — so this row counted the context constructions in `peer.py`
# against the ones that wired the real check, and the bounded cache with it.
#
# S-9 is withdrawn: the predicate, the cache and the fail-open default are
# all deleted, so there is nothing left to count. **The hazard went with the
# mechanism** rather than being held by a gate.

