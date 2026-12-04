"""Revision 10 — the unresolvable revoke is refused, and expiry is scoped.

> *"A bounded store of revocations that may still matter is fail-open, and
> promoting a cached record when its chain is next used narrows the window
> without closing it. Expiry is scoped to the threat it answered: a
> stranger's authority expires; a key the operator names in a policy entry
> carries that entry's lifetime, which may be none."*

.. rubric:: Both rulings started as findings, and one of them was ours

* **A-32 is our `SA-PY-82`.** We filed the bounded marker cache as fail-open —
  a revoke is never refused for a budget, so junk revokes evict the
  operator's genuine record and the revoked authority revives — and we fixed
  it by **promoting** a cached record the moment the walk resolved the link it
  named. Arch upheld the defect and withdrew the mechanism: promotion closes
  the window only *after* the first use, and our own end-to-end row drove
  *revoke, use, flood* and never *revoke, flood, use*. **The wire half of
  that ruling is in `tests/integration/test_s7_durable_write_bound.py`** —
  the refusal is a status, and a unit test of a predicate cannot see it.
* **The lifetime scoping is arch's own finding against revision 9**, which we
  built as an unconditional MUST because that is what the text said. Landed
  §6.9a.2 makes the handshake's policy grant *"the path by which a remote peer
  receives authority over the local peer's namespace"*, so expiring every
  handshake mint expired the operator's own remote authority — and with it a
  continuation's cross-peer dispatch chain, a compute installation grant and
  a remotely derived role token. Nothing in our build could see that: all
  three are **other repos' extensions**, reached through a lifetime we set.

.. rubric:: Why the lifetime is a lookup by key and not a read of the grants

`Peer._get_grants_for_peer` short-circuits on `debug_mode` and
`admin_peer_ids` **before** it consults the policy table. A lifetime derived
from the grants the handshake is about to mint would therefore answer
*"stranger"* for a key the operator plainly named, on exactly the peer a
conformance run uses — and the row that measures it reads the token's
`expires_at`, so the error would be a cross-impl red with a local green. S-9
already fixes the shape of this question: *"whether configuration names a key
is a lookup by key, not a comparison of grants."*
"""

from __future__ import annotations

from entity_core.capability.record_lifetime import (
    handshake_lifetime_ms,
    policy_names_key,
)
from entity_core.crypto.identity import Keypair
from entity_core.handlers.connect import (
    DEFAULT_HANDSHAKE_TTL_MS,
    _handshake_token_is_reusable,
)
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.entity_tree import EntityTree

_GRANTS = [{
    "handlers": {"include": ["system/tree"]},
    "resources": {"include": ["/*/*"]},
    "operations": {"include": ["get"]},
}]


def _world():
    local = Keypair.from_seed(b"A" * 32)
    store = ContentStore()
    tree = EntityTree(local.peer_id)
    return store, tree


def _key(seed: bytes) -> tuple[Keypair, Entity, bytes]:
    kp = Keypair.from_seed(seed)
    ident = create_identity_entity(kp)
    return kp, ident, ident.compute_hash()


def _write_entry(
    tree: EntityTree,
    store: ContentStore,
    pattern: str,
    *,
    ttl_ms: int | None = None,
    grants: list | None = None,
) -> None:
    data: dict = {
        "peer_pattern": pattern,
        "grants": _GRANTS if grants is None else grants,
    }
    if ttl_ms is not None:
        data["ttl_ms"] = ttl_ms
    entry = Entity(type="system/capability/policy-entry", data=data)
    store.put(entry)
    tree.set(
        tree.normalize_uri(f"system/capability/policy/{pattern}"),
        entry.compute_hash(),
    )


# ---------------------------------------------------------------------------
# S-7 rev 10 — a stranger's authority expires, a named key's is its entry's
# ---------------------------------------------------------------------------


def test_a_key_no_policy_entry_names_gets_the_peers_declared_lifetime():
    """The threat revision 9 answered, kept verbatim: a **free** identity.

    *"Then every record a free identity can cause expires, and the store is
    bounded by the rate the peer admits times the lifetimes it issues."*
    Nothing about that changed in revision 10; what changed is who counts as
    free.
    """
    store, tree = _world()
    _kp, ident, key_hash = _key(b"B" * 32)
    store.put(ident)

    assert handshake_lifetime_ms(
        tree, store, key_hash, peer_default_ms=DEFAULT_HANDSHAKE_TTL_MS,
    ) == DEFAULT_HANDSHAKE_TTL_MS
    assert not policy_names_key(tree, store, key_hash)


def test_a_named_key_with_no_ttl_gets_no_expires_at():
    """*"…and none if the entry sets none."*

    ⛔ **This is the row revision 9 could not have passed**, and the reason
    it matters is not local: naming a key is *"the only way a remote party
    holds non-expiring authority"*, so this `None` is what keeps a durable
    remote installation — `EXTENSION-CONTINUATION` §4.2, `EXTENSION-COMPUTE`
    §7.2, `EXTENSION-ROLE` §5.1/§5.3 — alive past a day.
    """
    store, tree = _world()
    _kp, ident, key_hash = _key(b"C" * 32)
    store.put(ident)
    _write_entry(tree, store, key_hash.hex())

    assert handshake_lifetime_ms(
        tree, store, key_hash, peer_default_ms=DEFAULT_HANDSHAKE_TTL_MS,
    ) is None
    assert policy_names_key(tree, store, key_hash)


def test_a_named_keys_lifetime_is_its_entrys_ttl_ms():
    """No new field: ``ttl_ms`` is landed §3.6's existing ceiling.

    It already bounded what `capability:request` minted under the entry; rev
    10 extends the same value to the handshake and to renewal. A seat whose
    handshake mint ignores `ttl_ms` today now reads it — which is exactly
    what this row holds.
    """
    store, tree = _world()
    _kp, ident, key_hash = _key(b"D" * 32)
    store.put(ident)
    _write_entry(tree, store, key_hash.hex(), ttl_ms=7_200_000)

    assert handshake_lifetime_ms(
        tree, store, key_hash, peer_default_ms=DEFAULT_HANDSHAKE_TTL_MS,
    ) == 7_200_000


def test_the_peer_id_spelling_of_an_entry_names_the_key_too():
    """§3.6 rule 3 — an operator may configure a peer-id before first contact.

    Reading only the hex spelling is how a key the operator *did* name reads
    as a stranger, and the symptom is a 24-hour expiry on authority the
    operator meant to be durable. `policy_names_key` has always read both;
    the lifetime lookup shares its helper so the two can never disagree.
    """
    store, tree = _world()
    kp, ident, key_hash = _key(b"E" * 32)
    store.put(ident)
    _write_entry(tree, store, kp.peer_id, ttl_ms=60_000)

    assert handshake_lifetime_ms(
        tree, store, key_hash, peer_default_ms=DEFAULT_HANDSHAKE_TTL_MS,
    ) == 60_000
    # And the handshake knows the peer-id directly, which is the
    # pre-first-contact case the rule is for: with the key's `system/peer`
    # in no store, the hex spelling is all a derivation could reach.
    bare_store, bare_tree = _world()
    _write_entry(bare_tree, bare_store, kp.peer_id, ttl_ms=60_000)
    assert handshake_lifetime_ms(
        bare_tree, bare_store, key_hash,
        peer_default_ms=DEFAULT_HANDSHAKE_TTL_MS,
    ) == DEFAULT_HANDSHAKE_TTL_MS
    assert handshake_lifetime_ms(
        bare_tree, bare_store, key_hash,
        peer_default_ms=DEFAULT_HANDSHAKE_TTL_MS, peer_id=kp.peer_id,
    ) == 60_000


def test_a_key_matched_only_by_default_always_gets_an_expiry():
    """*"the lesser of `default`'s `ttl_ms` and the peer's own value."*

    `default` names no one — a floor every caller receives is not a choice of
    any caller — so a `default` entry can only **shorten** what the peer
    declares. If it could lengthen it, the open-access shortcut would be a
    way to hand a stranger non-expiring authority, which is the whole thing
    S-7 bounds.
    """
    store, tree = _world()
    _kp, ident, key_hash = _key(b"F" * 32)
    store.put(ident)

    _write_entry(tree, store, "default", ttl_ms=60_000)
    assert handshake_lifetime_ms(
        tree, store, key_hash, peer_default_ms=DEFAULT_HANDSHAKE_TTL_MS,
    ) == 60_000

    _write_entry(tree, store, "default", ttl_ms=DEFAULT_HANDSHAKE_TTL_MS * 10)
    assert handshake_lifetime_ms(
        tree, store, key_hash, peer_default_ms=DEFAULT_HANDSHAKE_TTL_MS,
    ) == DEFAULT_HANDSHAKE_TTL_MS

    # A `default` entry with no `ttl_ms` is not a naming either: the key is
    # still a stranger and still expires.
    _write_entry(tree, store, "default")
    assert handshake_lifetime_ms(
        tree, store, key_hash, peer_default_ms=DEFAULT_HANDSHAKE_TTL_MS,
    ) == DEFAULT_HANDSHAKE_TTL_MS


def test_an_entry_with_no_grants_does_not_name_a_key():
    """An empty `grants` is a **withdrawal**, not a naming.

    Both predicates read it the same way, and they must: an entry the
    operator emptied to take authority away would otherwise hand that key a
    non-expiring floor token — authority *increased* by the act that was
    meant to remove it.
    """
    store, tree = _world()
    _kp, ident, key_hash = _key(b"G" * 32)
    store.put(ident)
    _write_entry(tree, store, key_hash.hex(), grants=[])

    assert not policy_names_key(tree, store, key_hash)
    assert handshake_lifetime_ms(
        tree, store, key_hash, peer_default_ms=DEFAULT_HANDSHAKE_TTL_MS,
    ) == DEFAULT_HANDSHAKE_TTL_MS


def test_a_non_positive_ttl_does_not_mint_a_dead_token():
    """The same section forbids returning a token that is not valid now.

    *"A handshake never returns a capability that is revoked, or not valid
    now on this peer's clock (rev 10) `[MUST]`."* An entry with `ttl_ms: 0`
    read literally mints one, and the handshake then hands back authority
    that authorizes nothing while reporting success. The lever for
    withdrawing authority is the entry's `grants` or a deny entry (S-9),
    never a zero lifetime.
    """
    store, tree = _world()
    _kp, ident, key_hash = _key(b"H" * 32)
    store.put(ident)

    for ttl in (0, -1):
        _write_entry(tree, store, key_hash.hex(), ttl_ms=ttl)
        assert handshake_lifetime_ms(
            tree, store, key_hash, peer_default_ms=DEFAULT_HANDSHAKE_TTL_MS,
        ) == DEFAULT_HANDSHAKE_TTL_MS


# ---------------------------------------------------------------------------
# The reuse guard this rule needs — go reported it from its own build
# ---------------------------------------------------------------------------


def _token(created_at: int, expires_at: int | None) -> Entity:
    data: dict = {
        "grants": [],
        "granter": bytes([0x00]) + bytes(32),
        "grantee": bytes([0x00]) + bytes(range(1, 33)),
        "created_at": created_at,
    }
    if expires_at is not None:
        data["expires_at"] = expires_at
    return Entity(type="system/capability/token", data=data)


def test_a_reused_token_must_match_the_lifetime_policy_gives_now():
    """Guard 0 — **both directions**, and neither is hypothetical.

    R3a lets two handshakes resolve to the same token. So the moment a
    lifetime can change — the operator names a key, or shortens an entry's
    `ttl_ms` — reuse hands back a token minted under the old rule, and the
    change *"would not take effect until the old token aged out"* (go's own
    note from building this). A probe that reads the token's `expires_at`
    sees the stale answer, and *"no `expires_at`"* and *"24 hours"* are not
    interchangeable to it.
    """
    created, ttl = 1_000, 1_000_000
    now = created + 1

    expiring = _token(created, created + ttl)
    durable = _token(created, None)

    # The key has just been named with no `ttl_ms`: its token must stop
    # carrying an expiry, which means minting fresh.
    assert not _handshake_token_is_reusable(expiring, now, None, None)
    assert _handshake_token_is_reusable(durable, now, None, None)

    # The key has just lost its entry, or gained one with a `ttl_ms`: a
    # token with no expiry at all cannot be handed back.
    assert not _handshake_token_is_reusable(durable, now, None, ttl)

    # The entry's `ttl_ms` has been shortened: a token with more life left
    # than the new ceiling outlives it.
    assert not _handshake_token_is_reusable(expiring, now, None, ttl // 4)
    assert _handshake_token_is_reusable(expiring, now, None, ttl)


# ---------------------------------------------------------------------------
# §7 rev 10 — the seams, read off the token
# ---------------------------------------------------------------------------


def _chain(*links: Entity):
    """A lookup over a fixed set of links, keyed by content hash."""
    index = {link.compute_hash(): link.to_dict() for link in links}
    return lambda h: index.get(bytes(h))


def _cap(
    grants: list[dict],
    *,
    granter: bytes,
    grantee: bytes,
    parent: bytes | None = None,
) -> Entity:
    data: dict = {
        "grants": grants,
        "granter": granter,
        "grantee": grantee,
        "created_at": 1_000,
    }
    if parent is not None:
        data["parent"] = parent
    return Entity(type="system/capability/token", data=data)


def _grant(handlers: list[str]) -> dict:
    return {
        "handlers": {"include": handlers},
        "resources": {"include": ["*", "/*/*"]},
        "operations": {"include": ["*"]},
        "peers": {"include": ["*"]},
    }


def test_a_root_that_names_a_seam_reaches_the_seams():
    """Reading (c): the root's own grant entry names `system/validate/…`.

    *"A seam operation is authorized by a capability covering
    `system/validate/*`, which neither the floor (§4.4) nor the `default`
    entry may cover … The capability rule is the whole rule."*
    """
    from entity_core.capability.record_lifetime import root_grant_names_the_seams

    granter, grantee = bytes([0]) + bytes(32), bytes([0]) + bytes(range(1, 33))
    root = _cap([_grant(["system/validate/clock"])], granter=granter, grantee=grantee)
    assert root_grant_names_the_seams(root, _chain(root))


def test_a_wildcard_root_does_not_reach_the_seams():
    """`*` covers every handler and names none of them.

    This is the whole reason the rule needs a mechanism at all: the gate runs
    open-access peers, so the floor is effectively `*`. If a wildcard counted,
    *"neither the floor nor the `default` entry may cover it"* would be
    unenforceable by construction.
    """
    from entity_core.capability.record_lifetime import root_grant_names_the_seams

    granter, grantee = bytes([0]) + bytes(32), bytes([0]) + bytes(range(1, 33))
    for handlers in (["*"], ["system/*"], ["system/tree"]):
        root = _cap([_grant(handlers)], granter=granter, grantee=grantee)
        assert not root_grant_names_the_seams(root, _chain(root)), handlers


def test_a_child_cannot_name_the_seams_below_a_wildcard_root():
    """⛔ **Why the ROOT, and the reason the obvious build is wrong.**

    A child is a subset of its parent, so a holder of a `*` floor token can
    mint itself a child naming `system/validate/clock` — a perfectly valid
    attenuation. Reading the *presented* capability's grants would therefore
    let any open-access caller write its own way into the conformance
    surface. **Only the root says what the operator issued.**
    """
    from entity_core.capability.record_lifetime import root_grant_names_the_seams

    granter = bytes([0]) + bytes(32)
    holder = bytes([0]) + bytes(range(1, 33))
    root = _cap([_grant(["*"])], granter=granter, grantee=holder)
    child = _cap(
        [_grant(["system/validate/clock"])],
        granter=holder, grantee=holder, parent=root.compute_hash(),
    )
    assert not root_grant_names_the_seams(child, _chain(root, child))


def test_the_mint_strips_seam_names_from_the_floor_and_default():
    """The mint-side half: *"neither the floor nor `default` may cover it."*

    ⚠ **It narrows include lists and adds no exclude**, which is the whole
    difference from the reading go withdrew: an exclude written into a floor
    token must be inherited by every child at every delegator forever, and
    it broke go's own continuation chains and 19 check rows. A narrowed
    include costs a delegator nothing, because a child of a parent that
    simply lacks an entry is still a subset.
    """
    from entity_core.capability.record_lifetime import without_seam_names

    floor = [
        _grant(["system/tree", "system/validate/clock"]),
        _grant(["system/validate/discovery-dial"]),
        _grant(["system/type"]),
    ]
    stripped = without_seam_names(floor)
    includes = [entry["handlers"]["include"] for entry in stripped]
    assert includes == [["system/tree"], ["system/type"]], includes

    # An entry left with no include at all grants nothing and is dropped,
    # rather than published as a grant that matches no handler.
    assert without_seam_names([_grant(["system/validate/echo"])]) == []

    # A grant set naming no seam is returned untouched — the same object, so
    # the common path allocates nothing and a `*` floor is unchanged.
    plain = [_grant(["*"])]
    assert without_seam_names(plain) is plain


# ---------------------------------------------------------------------------
# The question go has asked twice, answered for the record
# ---------------------------------------------------------------------------


def test_the_floor_does_not_cover_revoke():
    """go `-09-d` §5.3 and `-10-f` §5: *does py's floor cover `revoke`?*

    **No.** The §4.4 floor here is `system/tree:get` over `system/type/*` and
    `system/handler/*`, plus `system/capability:request` — and nothing else.
    So a floor-only identity cannot reach case (a) at all, which is the same
    answer go gives for its own floor.

    ⚠ **It was the flood's reachability question, and it is now only a
    posture question.** Under revision 9 the answer decided how cheaply
    `SA-PY-82`'s cache flood could be mounted; revision 10 removed the cache,
    so *"no cache remains to flood"* (arch's §16.2) and the text no longer
    depends on it. What the answer still decides is who can write a marker
    at all — and the honest caveat is that it is the **floor** that grants
    none: a peer started open-access (`--debug`, which the cohort gate uses)
    hands every connected identity `*`, so the floor is not what bounds
    `revoke` on the peer a conformance run measures.
    """
    from entity_core.capability.grant import create_connect_grants

    floor = [g.to_dict() for g in create_connect_grants()]
    for entry in floor:
        operations = (entry.get("operations") or {}).get("include") or []
        assert "revoke" not in operations, entry
        assert "*" not in operations, (
            "a wildcard operation in the floor covers `revoke` by "
            f"construction: {entry}"
        )
    assert any(
        "request" in ((e.get("operations") or {}).get("include") or [])
        for e in floor
    ), "the floor must still carry §4.4's `capability:request`, or this row is vacuous"
