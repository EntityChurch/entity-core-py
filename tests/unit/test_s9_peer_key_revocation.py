"""S-9 — a peer key can be revoked. K-27, new §7.7.

> *"A `peer_id` is its key. Nothing in the core lets a peer learn that a key is
> no longer to be trusted, so a stolen key opens sessions, holds the floor,
> receives its policy grants, renews them, and signs, until every counterparty
> edits its policy by hand."*

.. rubric:: Why acceptance is open and retention is not — the half that bit go

A self-revocation can be **carried by anyone and forged by no one**: signed by
a thief it can only destroy the key, never extend it. So a peer accepts one
from the `included` of *any* envelope, including one whose request it then
refuses — the owner of a stolen key must be able to reach a peer that will not
otherwise talk to it.

Retention cannot be equally open, because **identities are free**. Revision 4
called a key *known* when it held *"a live session"* or *"a live record"*, and
both are things any identity manufactures on demand: open a session, revoke
yourself, repeat, and the permanent store grows without bound. Revision 5
struck it (ruling on go's §3.5) and keyed retention on **the authority the key
holds here**.

⚠ **And "known" must never mean "its `system/peer` is in my content store"** —
envelope ingest stores every included identity, so that test lets any caller
make its own fresh key known. That is the predicate
`test_store_presence_is_not_authority` pins.
"""

from __future__ import annotations

import inspect

from entity_core.capability.key_revocation import (
    PEER_DENY_ROOT,
    PEER_REVOCATIONS_ROOT,
    RevokedKeyCache,
    is_key_revoked,
    key_revocation_state,
    verify_peer_revocation,
)
from entity_core.crypto.identity import Keypair
from entity_core.protocol.auth import (
    create_identity_entity,
    create_signature_entity,
)
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.entity_tree import EntityTree


def _world():
    kp = Keypair.from_seed(b"v" * 32)
    ident = create_identity_entity(kp)
    store = ContentStore()
    tree = EntityTree(kp.peer_id)
    store.put(ident)
    return kp, ident, ident.compute_hash(), store, tree


def _self_revocation(kp, ident):
    revocation = Entity(
        type="system/peer/revocation",
        data={"peer": ident.compute_hash(), "revoked_at": 1_000},
    )
    sig = create_signature_entity(
        kp, revocation.compute_hash(), ident.compute_hash(),
    )
    return revocation, sig


# ---------------------------------------------------------------------------
# A revocation counts only when the KEY ITSELF signed it
# ---------------------------------------------------------------------------


def test_a_self_signed_revocation_counts():
    kp, ident, h, _store, _tree = _world()
    revocation, sig = _self_revocation(kp, ident)
    assert verify_peer_revocation(
        revocation.to_dict(include_hash=True),
        sig.to_dict(include_hash=True),
        ident.to_dict(include_hash=True),
    ) == h


def test_a_revocation_signed_by_anyone_else_is_ignored():
    """`security.peer_revocation_by_wrong_signer_ignored`.

    ⚠ That row **passed at this seat for the wrong reason** — go says so
    plainly: *"you ignore every carried revocation."* A row that passes
    because the whole mechanism is absent is not evidence of the mechanism,
    which is why it is paired here with the rows above and below it.

    A key may revoke **only itself**. Without that, open acceptance would let
    anyone end anyone's key by carrying a statement about it.
    """
    kp, ident, _h, _store, _tree = _world()
    attacker = Keypair.from_seed(b"a" * 32)
    attacker_ident = create_identity_entity(attacker)
    revocation = Entity(
        type="system/peer/revocation",
        data={"peer": ident.compute_hash(), "revoked_at": 1_000},
    )
    # The attacker signs a revocation naming the victim.
    sig = create_signature_entity(
        attacker, revocation.compute_hash(), attacker_ident.compute_hash(),
    )
    assert verify_peer_revocation(
        revocation.to_dict(include_hash=True),
        sig.to_dict(include_hash=True),
        ident.to_dict(include_hash=True),
    ) is None


def test_a_revocation_whose_signature_does_not_verify_is_ignored():
    kp, ident, _h, _store, _tree = _world()
    revocation, sig = _self_revocation(kp, ident)
    forged = sig.to_dict(include_hash=True)
    forged["data"] = dict(forged["data"])
    forged["data"]["signature"] = b"\x00" * 64
    assert verify_peer_revocation(
        revocation.to_dict(include_hash=True),
        forged,
        ident.to_dict(include_hash=True),
    ) is None


def test_a_substituted_identity_entity_is_ignored():
    """The identity handed in must really be the one `peer` names, by rehash.

    Otherwise a caller supplies a key it controls while claiming its hash is
    the victim's, and the signature then verifies against the wrong key.
    """
    kp, ident, _h, _store, _tree = _world()
    revocation, sig = _self_revocation(kp, ident)
    other = create_identity_entity(Keypair.from_seed(b"o" * 32))
    assert verify_peer_revocation(
        revocation.to_dict(include_hash=True),
        sig.to_dict(include_hash=True),
        other.to_dict(include_hash=True),
    ) is None


# ---------------------------------------------------------------------------
# Enforcement, and the three retention tiers
# ---------------------------------------------------------------------------


def test_a_bound_revocation_refuses_everything():
    kp, ident, h, store, tree = _world()
    revocation, _sig = _self_revocation(kp, ident)
    store.put(revocation)
    tree.set(f"{PEER_REVOCATIONS_ROOT}/{h.hex()}", revocation.compute_hash())
    assert is_key_revoked(h, tree, store) is True


def test_a_cached_revocation_also_refuses_everything():
    """S-9's third tier. *"The revocation is held in a **bounded cache** of
    declared size, **consulted wherever the subtree is**."*

    Reading only the grow-only subtree is a fail-open for a floor-only key —
    whose revocation lives in the cache and nowhere else.
    """
    kp, ident, h, store, tree = _world()
    revocation, _sig = _self_revocation(kp, ident)
    cache = RevokedKeyCache()
    cache.add(h, revocation.to_dict(include_hash=True))
    assert is_key_revoked(h, tree, store, cache) is True
    # And it is genuinely the cache doing it:
    assert is_key_revoked(h, tree, store, None) is False


def test_the_cache_is_bounded_and_evicts_the_oldest():
    """*"Dropping it loses nothing a fresh identity could not already have
    here"* — and that sentence is true **only** of this tier, which is why
    the tiers exist rather than one cache.

    Binding every accepted revocation instead would let any identity grow the
    permanent store: open a session, revoke itself, repeat.
    """
    cache = RevokedKeyCache(size=2)
    for i in range(3):
        cache.add(bytes([i]) * 33, {"n": i})
    assert len(cache) == 2
    assert bytes([0]) * 33 not in cache
    assert bytes([2]) * 33 in cache


def test_an_unbounded_deny_entry_refuses_everything():
    kp, _ident, h, store, tree = _world()
    deny = Entity(type="system/peer/deny", data={"peer": h})
    store.put(deny)
    tree.set(f"{PEER_DENY_ROOT}/{h.hex()}", deny.compute_hash())
    assert is_key_revoked(h, tree, store) is True


def test_a_bounded_deny_entry_does_not_refuse_the_handshake():
    """A deny with `before` is **not** S-9's *refuses everything*.

    It *"applies to links and statements whose `created_at` (or `issued_at`)
    is at or before it"* — the lever for request-minted tokens a granter
    cannot name individually. A handshake carries no timestamp to judge, so
    collapsing the two would turn every bounded deny into an unbounded one.
    """
    kp, _ident, h, store, tree = _world()
    deny = Entity(type="system/peer/deny", data={"peer": h, "before": 5_000})
    store.put(deny)
    tree.set(f"{PEER_DENY_ROOT}/{h.hex()}", deny.compute_hash())

    state = key_revocation_state(h, tree, store)
    assert state.refuses_everything is False
    assert state.refuses_statement_at(4_000) is True   # at or before
    assert state.refuses_statement_at(6_000) is False  # after


def test_a_statement_with_no_timestamp_fails_a_bounded_deny_closed():
    """Ruled (go `-06-f` §4): *"S-8 with no `issued_at` against a `before`
    deny — **refused**, confirmed."*

    An unstamped statement cannot be shown to fall after the cut-off, and
    admitting it would make *"omit `created_at`"* the way past a bounded deny.
    """
    kp, _ident, h, store, tree = _world()
    deny = Entity(type="system/peer/deny", data={"peer": h, "before": 5_000})
    store.put(deny)
    tree.set(f"{PEER_DENY_ROOT}/{h.hex()}", deny.compute_hash())
    assert key_revocation_state(h, tree, store).refuses_statement_at(None) is True


def test_an_unrevoked_key_is_not_refused():
    """The positive control for all of the above."""
    _kp, _ident, h, store, tree = _world()
    assert is_key_revoked(h, tree, store) is False
    assert key_revocation_state(h, tree, store).refuses_statement_at(1) is False


# ---------------------------------------------------------------------------
# The retention predicate, and the reading revision 5 struck down
# ---------------------------------------------------------------------------


def test_store_presence_is_not_authority():
    """⚠ The predicate that must NOT appear in `_key_has_authority_here`.

    Envelope ingest stores every included identity, so *"its `system/peer` is
    in my content store"* lets **any caller make its own fresh key known** and
    fill the grow-only subtree. go read it the same way and revision 5 ruled
    it out (ruling on go's §3.5). Revision 4's *"a live session"* and *"a live
    record"* are the same shape — both manufacturable on demand — and both
    were struck.

    Counted as source, because the defect is an *absent* condition and there
    is no input that demonstrates an absence.
    """
    from entity_core.peer import peer as peer_module

    body = inspect.getsource(peer_module.Peer._key_has_authority_here)
    for forbidden in ("content_store.has", "content_store.get(peer_hash"):
        assert forbidden not in body, (
            f"`{forbidden}` in the retention predicate: store presence is "
            "not authority — any caller can put its own key there"
        )
    # ⛔ **And the store SCAN is forbidden too, as of rev 9.** Revision 6's
    # second tier was *"a stored capability link"* naming the key, so the
    # predicate walked every bound grant looking for one. That answers
    # *"somebody once carried a link mentioning this key"* rather than
    # *"this revocation cancels a chain of ours"*, and revision 8 removed
    # the tier. The chain tier now reads the chain **this request
    # presented** (`chain_links`), which is a parameter and not a scan.
    assert "all_bindings()" not in body, (
        "the retention predicate scans the tree for a link naming the key; "
        "rev 8 removed that tier and rev 9 reads the request's own chain"
    )

    # And each surviving tier is present.
    #
    # ⚠ **`policy_names_key`, not the path literal.** The policy limb used to
    # be *"a path under `system/capability/policy/` exists"*, and revision 7
    # tightened it twice: the `default` entry **names no one**, and an entry
    # whose `grants` are empty is a withdrawal of authority rather than a
    # choice. (It was `policy_chosen` until rev 9 withdrew the word *chosen*;
    # the lookup is the same one and S-9 still needs it.)
    #
    # ⚠ **`configuration_names_party`** is go's R9-9, and it is the fail-open
    # this row now covers: S-9's configuration tier includes *"any entry an
    # extension keys by a party, such as a role assignment"*, and a peer that
    # reads only policy and deny caches a role holder's revocation — which
    # hands the role back on eviction.
    #
    # ⚠ **`_key_has_bound_statements`** is go's R9-1, unruled: once S-10
    # binds a statement a key signed, dropping that key's revocation lets the
    # statement count again, so *"dropping it loses nothing a fresh identity
    # could not already have"* stops being true.
    for required in (
        "PEER_DENY_ROOT",
        "policy_names_key",
        "configuration_names_party",
        "chain_links",
        "_key_has_bound_statements",
    ):
        assert required in body, (
            f"the retention predicate no longer reads `{required}`; S-9 rev 9's "
            "tiers are configuration (policy, deny, held group, any "
            "party-keyed extension entry), a chain rooted here that the "
            "request presented, and otherwise the bounded cache"
        )


def test_the_handshake_passes_the_revocation_predicate():
    """S-9 step 4's enforcement point.

    `handlers/connect.py` holds no tree, so the predicate is injected — and
    a caller passing `None` has **S-9 switched off at the handshake**, with
    nothing in the handshake's own code to show it. So the call site is
    counted.
    """
    from entity_core.peer import peer as peer_module

    source = inspect.getsource(peer_module)
    calls = source.count("handle_connect_authenticate(")
    # ⚠ The discriminator is `key_revoked=self.`, not `key_revoked=`.
    #
    # This gate **failed on its first run with 1 call and 3 "passes"**,
    # because the comment above the call site names the keyword twice. That
    # is the exact defect this repo has now found three times — the tier
    # gates' `.execute(` count, the retired-spelling census, and now here:
    # *"a gate that cannot tell a sanctioned mention from a smuggled emission
    # stops meaning anything."* The `=self.` suffix is what makes it an
    # argument rather than prose.
    passed = source.count("key_revoked=self.")
    assert calls == passed, (
        f"{calls} `handle_connect_authenticate` call(s) and only {passed} "
        "pass `key_revoked=self.…`; a handshake without it accepts a revoked "
        "key"
    )


def test_the_peer_indexes_live_sessions_by_remote_identity():
    """*"Binding a revocation … ends every session with that key"* (P-11).

    ⚠ **Nothing on the peer indexed connections by remote identity**:
    `_connections` is a set of asyncio *tasks*. A rule that says *"end every
    session with that key"* is unimplementable without that index, and the
    absence is invisible — the hook can be written, pass review, and end
    nothing. `_live_sessions` exists for this one rule.
    """
    from entity_core.peer import peer as peer_module

    source = inspect.getsource(peer_module)
    assert "_live_sessions[id(conn_state)] = (conn_state, writer)" in source, (
        "the live-session index is not populated at accept, so "
        "`_end_sessions_for_key` can never find anything to end"
    )
    assert "_live_sessions.pop(id(conn_state), None)" in source, (
        "the live-session index is never cleaned up, which makes it a leak "
        "of one entry per connection for the life of the process"
    )
    body = inspect.getsource(peer_module.Peer._end_sessions_for_key)
    assert "_live_sessions" in body
