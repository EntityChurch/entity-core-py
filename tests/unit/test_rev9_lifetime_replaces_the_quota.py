"""Revision 9 — lifetime replaces the quota, and the three traps go hit.

> *"The structural bound every reference system uses is lifetime: a revocation
> record lives as long as what it cancels, and every capability the handshake
> or renewal mints now expires. Carrying a thing persists nothing."*

.. rubric:: What these rows are for, and what they deliberately are not

The mechanism revisions 4 to 8 built — a per-party quota, charged to a set of
"parties the operator chose" — is **gone**, and the rows that asserted it went
with it (§5: *"a removal deletes its tests in the same unit"*). What replaces
them divides into three kinds, and only the first kind can be tested here:

* **local predicates** — S-9's retention tiers, the handshake's reuse guards,
  the party-config registry. These are ordinary functions over a tree and a
  store, and they are below;
* **wire behaviour** — a marker's `expires_at`, `cached: true`, a `tree:put`
  binding a carried signature. Those live in
  `tests/integration/test_s7_durable_write_bound.py`, driven over a socket,
  because *"a unit test of a predicate cannot see a second predicate
  downstream of it"*;
* **the cohort gate** — `validate-complete.sh python` at go's check set, which
  is the only thing that can tell us the records look right **to another
  implementation**.

.. rubric:: The traps, and why two of them have no observable symptom locally

go sent seven (its §3) and three bite here:

* **T-1** — the handshake mint stamped by the wall clock while validity is
  judged on `F`. Invisible until a seam moves `F`, and then renewal re-issues
  a token already expired. The row below moves `F` and reads the stamp.
* **T-2 / R9-3** — R3a reuse handing back a revoked or nearly-dead token, and
  a fresh mint in the same millisecond as a revoked one being **byte-identical
  to it**. Three guards and a step.
* **T-4 / R9-9** — S-9's configuration tier is wider than policy and deny: it
  includes a held group and *any* entry an extension keys by a party. go
  missed role assignments and a role holder's revocation would have been
  evicted, handing the role back.
"""

from __future__ import annotations

import contextlib

import pytest

from entity_core.capability.key_revocation import RevokedKeyCache
from entity_core.capability.multi_granter import group_path
from entity_core.capability.party_config import (
    configuration_names_party,
    register_party_config,
    registered_party_configs,
)
from entity_core.capability.record_lifetime import policy_names_key
from entity_core.crypto.identity import Keypair
from entity_core.handlers.connect import (
    DEFAULT_HANDSHAKE_TTL_MS,
    _handshake_token_is_reusable,
    _mint_unrevoked,
)
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.entity_tree import EntityTree


def _world():
    kp = Keypair.from_seed(b"9" * 32)
    store = ContentStore()
    tree = EntityTree(kp.peer_id)
    ident = create_identity_entity(kp)
    store.put(ident)
    return kp, ident, ident.compute_hash(), store, tree


def _bind(tree: EntityTree, store: ContentStore, path: str, entity: Entity) -> None:
    store.put(entity)
    tree.set(tree.normalize_uri(path), entity.compute_hash())


# ---------------------------------------------------------------------------
# T-1 / R9-4 — a peer stamps what it mints by the clock it judges validity on
# ---------------------------------------------------------------------------


def test_the_mint_is_stamped_by_the_clock_validity_is_judged_on():
    """go's T-1, and the reason it has no symptom until a seam moves `F`.

    `create_capability_token` read `time.time()` and S-8 judges validity on
    `F`. The two agree in every ordinary build — which is why a suite cannot
    see this — and the moment the declared seam steps `F` forward, renewal
    re-issues a token **already expired on `F`**, after which every signed
    request answers `401 stale_request`. go's own run went red across eleven
    categories from this one stamp (R9-5's cascade).

    Driven through the clock object rather than the wire, because the wire
    half needs the seam and the seam needs a conformance build; the unit this
    row protects is *"the mint takes its `now` from an argument and not from
    the wall"*.
    """
    from entity_core.capability.clock import ValidityClock
    from entity_core.capability.grant import create_capability_token

    kp = Keypair.generate()
    grantee = create_identity_entity(Keypair.generate())
    clock = ValidityClock()

    ten_years_ms = 10 * 365 * 24 * 60 * 60 * 1000
    clock.step(ten_years_ms)
    stepped = clock.f()

    token, _granter, _sig = create_capability_token(
        kp, grantee, [], expires_in_ms=DEFAULT_HANDSHAKE_TTL_MS,
        now_ms=clock.f(),
    )

    created_at = token.data["created_at"]
    assert created_at >= stepped - 5_000, (
        "the mint ignored `F` and stamped by the wall clock: a token minted "
        "ten years behind the clock it is judged on is born expired (T-1)"
    )
    assert token.data["expires_at"] == created_at + DEFAULT_HANDSHAKE_TTL_MS


# ---------------------------------------------------------------------------
# T-2 / R9-3 — the handshake's reuse rule meets revocation and expiry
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


def test_reuse_is_refused_for_a_token_a_marker_names():
    """Guard 1 — and it is the one revision 9 *creates*.

    K-23 rev 9 asks a holder to revoke **its own handshake token** by case
    (a). Landed R3a says two handshakes resolve to the same token. Put the
    two together and reconnecting hands the holder back authority this peer
    has already been told to stop honouring.
    """
    token = _token(1_000, 1_000 + DEFAULT_HANDSHAKE_TTL_MS)
    now = 1_000
    ttl = DEFAULT_HANDSHAKE_TTL_MS

    assert _handshake_token_is_reusable(token, now, lambda _h: False, ttl)
    assert not _handshake_token_is_reusable(token, now, lambda _h: True, ttl), (
        "a token a revocation marker names was handed back by R3a"
    )


def test_reuse_is_refused_once_less_than_half_the_lifetime_remains():
    """Guard 2 — so that reconnecting **extends** authority.

    A value, therefore ours (S-0: *"the values of bounds are the
    operator's"*). The rule it implements is not: reuse must not hand back a
    token that dies seconds later, or reconnecting stops being a way to stay
    authorized and S-6 is the only remedy for something a handshake should
    have solved.
    """
    created, ttl = 1_000, 1_000_000
    token = _token(created, created + ttl)

    assert _handshake_token_is_reusable(
        token, created + 1, lambda _h: False, ttl,
    )
    assert _handshake_token_is_reusable(
        token, created + ttl // 2 - 1, lambda _h: False, ttl,
    )
    assert not _handshake_token_is_reusable(
        token, created + ttl // 2 + 1, lambda _h: False, ttl,
    )
    assert not _handshake_token_is_reusable(
        token, created + ttl + 1, lambda _h: False, ttl,
    ), "an already-expired token was reused"


def test_reuse_is_refused_for_a_token_minted_ahead_of_now():
    """Guard 3 — minted under a clock since set back.

    Such a token is *not yet valid* on the clock we judge it on, so handing
    it back delivers authority the next request cannot use. K-21's set-back
    arm is where this shows up.
    """
    token = _token(5_000, 5_000 + DEFAULT_HANDSHAKE_TTL_MS)
    assert not _handshake_token_is_reusable(
        token, 1_000, lambda _h: False, DEFAULT_HANDSHAKE_TTL_MS,
    )


def test_a_fresh_mint_whose_hash_is_revoked_is_stepped_until_it_is_not():
    """⭐ **A fresh mint can be born revoked, and that is arithmetic.**

    The token's bytes are `{grants, granter, grantee, created_at,
    expires_at}`. Reconnect inside the same millisecond as a revoked token
    and every field matches, so the content hash matches, so the marker that
    revoked the old one names the new one. go found it below its own reuse
    layer (R9-3).

    ⚠ **We step `created_at` BACKWARD and go steps forward.** Forward can
    mint a token that is **not yet valid** — `created_at = F + 1` fails
    S-8's *started* test for a millisecond, and only the declared skew saves
    it. Backward is strictly in the past, so the token is valid the instant
    it exists. `created_at`'s value is local policy either way, so the
    divergence is unobservable on the wire; it is a finding for go, not a
    disagreement.
    """
    kp = Keypair.generate()
    grantee = create_identity_entity(Keypair.generate())
    now = 1_700_000_000_000

    first, _g, _s = _mint_unrevoked(
        kp, grantee, [], expires_in_ms=DEFAULT_HANDSHAKE_TTL_MS,
        algorithm=None, now_ms=now, hash_is_revoked=None,
    )
    revoked = {first.compute_hash()}

    second, _g2, _s2 = _mint_unrevoked(
        kp, grantee, [], expires_in_ms=DEFAULT_HANDSHAKE_TTL_MS,
        algorithm=None, now_ms=now,
        hash_is_revoked=lambda h: h in revoked,
    )

    assert second.compute_hash() not in revoked, (
        "the fresh mint is byte-identical to the revoked token, so it is "
        "already revoked: the connection would authorize nothing and say it "
        "does"
    )
    assert second.data["created_at"] <= now, (
        "stepping forward can mint a not-yet-valid token; this seat steps "
        "back so the token is valid the instant it exists"
    )
    assert second.data["expires_at"] == (
        second.data["created_at"] + DEFAULT_HANDSHAKE_TTL_MS
    )


def test_every_candidate_revoked_fails_the_handshake_rather_than_lying():
    """The exhausted case answers `403`, it does not hand back a dud.

    A connection whose capability is revoked authorizes nothing, and
    completing the handshake anyway is the lie R9-3 is about.
    """
    from entity_core.handlers.connect import ConnectError

    kp = Keypair.generate()
    grantee = create_identity_entity(Keypair.generate())
    with pytest.raises(ConnectError) as excinfo:
        _mint_unrevoked(
            kp, grantee, [], expires_in_ms=DEFAULT_HANDSHAKE_TTL_MS,
            algorithm=None, now_ms=1_000, hash_is_revoked=lambda _h: True,
        )
    assert excinfo.value.status == 403
    assert excinfo.value.code == "capability_revoked"


# ---------------------------------------------------------------------------
# T-4 / R9-9 — S-9's configuration tier is wider than policy and deny
# ---------------------------------------------------------------------------


@contextlib.contextmanager
def _probe(name: str, fn):
    """Register a party-config probe and restore the registry after."""
    from entity_core.capability import party_config

    saved = dict(party_config._PROBES)
    register_party_config(name, fn)
    try:
        yield
    finally:
        party_config._PROBES.clear()
        party_config._PROBES.update(saved)


def test_a_held_groups_constituent_is_named_by_the_configuration():
    """A held group is the operator's binding, so its constituents are
    configuration — and their revocations are therefore **permanent**.

    Cache one instead and an eviction hands a constituent's signature back
    to the count it was removed from.
    """
    kp, _ident, party, store, tree = _world()
    other = create_identity_entity(Keypair.from_seed(b"o" * 32)).compute_hash()

    assert not configuration_names_party(tree, store, party)

    signers = sorted([party, other])
    group = Entity(
        type="system/capability/multi-granter-group",
        data={"signers": signers, "threshold": 2},
    )
    _bind(tree, store, group_path(group.compute_hash()), group)

    assert configuration_names_party(tree, store, party)
    assert configuration_names_party(tree, store, other)


def test_a_registered_probe_is_consulted_and_a_broken_one_is_survived():
    """The seam R9-9 needs, and the failure direction it must not take.

    ⚠ **A probe that raises must not make a revocation un-retainable.** The
    fail-open direction here is *"we did not keep it"* — the key gets its
    authority back on eviction — so one extension's bug must not discard
    another extension's answer.
    """
    kp, _ident, party, store, tree = _world()

    with _probe("t.yes", lambda _t, _s, h: h == party):
        assert configuration_names_party(tree, store, party)

    def _boom(_t, _s, _h):
        raise RuntimeError("probe is broken")

    with _probe("t.broken", _boom):
        with _probe("t.yes", lambda _t, _s, h: h == party):
            assert configuration_names_party(tree, store, party), (
                "a raising probe suppressed a working one: the key's "
                "revocation would go to the evictable cache"
            )


def test_role_assignments_are_registered_as_party_keyed_configuration():
    """go's R9-9 at this seat, and the row that would have caught it.

    The finding is not *"we forgot role assignments"* — it is that **nothing
    could tell** whether a party-keyed configuration had been declared. This
    row reads the registry, so the next extension that keys state by a party
    and does not declare it is visible.
    """
    from entity_handlers.role import (
        _ASSIGNMENT_SEG,
        ROLE_PREFIX,
        register_role_assignments_as_party_config,
    )

    register_role_assignments_as_party_config()
    assert "role.assignments" in registered_party_configs()

    kp, _ident, party, store, tree = _world()
    assert not configuration_names_party(tree, store, party)

    assignment = Entity(
        type="system/role/assignment",
        data={"peer": party, "role": "ops"},
    )
    _bind(
        tree, store,
        f"{ROLE_PREFIX}ctx/{_ASSIGNMENT_SEG}/{party.hex()}/ops",
        assignment,
    )

    assert configuration_names_party(tree, store, party), (
        "a role-holding key whose revocation is cached gets its role back on "
        "eviction (go's R9-9) — the assignment is configuration keyed by a "
        "party"
    )


def test_the_policy_lookup_is_by_key_and_ignores_default_and_empty_grants():
    """Rev 9: *"whether configuration names a key is a lookup by key, not a
    comparison of grants."*

    The two exclusions survive from revision 7 and both are deliberate: the
    `default` entry **names no one**, and an entry whose `grants` are empty
    is a withdrawal of authority rather than a choice.
    """
    kp, _ident, party, store, tree = _world()
    assert not policy_names_key(tree, store, party)

    empty = Entity(
        type="system/capability/policy-entry",
        data={"peer_pattern": party.hex(), "grants": []},
    )
    _bind(tree, store, f"system/capability/policy/{party.hex()}", empty)
    assert not policy_names_key(tree, store, party), (
        "an entry with empty `grants` is a withdrawal, not a choice"
    )

    default = Entity(
        type="system/capability/policy-entry",
        data={"peer_pattern": "default", "grants": [{"handlers": {"include": ["*"]}}]},
    )
    _bind(tree, store, "system/capability/policy/default", default)
    assert not policy_names_key(tree, store, party), (
        "the `default` entry names no one — a floor every caller receives is "
        "not a choice of any caller"
    )

    named = Entity(
        type="system/capability/policy-entry",
        data={
            "peer_pattern": party.hex(),
            "grants": [{"handlers": {"include": ["*"]}}],
        },
    )
    _bind(tree, store, f"system/capability/policy/{party.hex()}", named)
    assert policy_names_key(tree, store, party)


# ---------------------------------------------------------------------------
# R9-1 — a statement bound here is a reason to keep its key's revocation
# ---------------------------------------------------------------------------


def test_a_key_with_a_bound_statement_holds_authority_here():
    """go's R9-1, **unruled by arch**, and we match go because it is
    fail-closed.

    S-10 rev 9 binds the verified signatures an operation's `included`
    carries, and those statements go on counting (§7.8 (a)). A key that
    signed one, and that holds no configuration or chain here, falls to the
    evictable cache — and once the entry is evicted **its bound statements
    count again**. So S-9's *"dropping it loses nothing a fresh identity
    could not already have here"* is false for that key, because a fresh
    identity has no bound statements.

    Driven through the peer's own predicate rather than a wire row, because
    the predicate is what the eviction decision reads.
    """
    from entity_core.peer import PeerBuilder
    from entity_core.utils.path import invariant_signature_path

    signer_kp = Keypair.from_seed(b"r" * 32)
    signer_ident = create_identity_entity(signer_kp)
    signer_hash = signer_ident.compute_hash()

    peer = PeerBuilder().with_keypair(Keypair.generate()).build()
    peer.content_store.put(signer_ident)

    assert not peer._key_has_authority_here(signer_hash), (
        "a key this peer holds nothing from is tier 3 — and a `system/peer` "
        "merely present in the content store is NOT authority"
    )

    target = bytes([0x00]) + bytes(range(32))
    peer.entity_tree.set(
        peer.entity_tree.normalize_uri(
            invariant_signature_path(signer_kp.peer_id, target),
        ),
        bytes([0x00]) + bytes(range(32, 64)),
    )

    assert peer._key_has_authority_here(signer_hash), (
        "a statement this key signed is bound here, so its revocation "
        "cancels something durable and the cache is the wrong place for it "
        "(go's R9-1)"
    )


def test_a_cached_revocation_is_promoted_when_the_key_gains_authority():
    """S-9: *"bound if the key gains authority while cached."*

    A cached revocation already refuses the key on every check, so the thing
    promotion adds is **survival past an eviction** — and the moment the key
    gains authority is the moment eviction starts to matter.
    """
    from entity_core.capability.key_revocation import PEER_REVOCATIONS_ROOT
    from entity_core.peer import PeerBuilder

    signer_kp = Keypair.from_seed(b"p" * 32)
    signer_ident = create_identity_entity(signer_kp)
    signer_hash = signer_ident.compute_hash()

    peer = PeerBuilder().with_keypair(Keypair.generate()).build()
    peer.content_store.put(signer_ident)

    revocation = Entity(
        type="system/peer/revocation",
        data={"peer": signer_hash, "revoked_at": 1},
    )
    peer.revoked_key_cache = RevokedKeyCache()
    peer.revoked_key_cache.add(signer_hash, revocation.to_dict())

    # Nothing yet: no configuration, no chain, no bound statement.
    assert peer.promote_cached_key_revocations(signer_hash) is False
    assert signer_hash in peer.revoked_key_cache

    entry = Entity(
        type="system/capability/policy-entry",
        data={
            "peer_pattern": signer_hash.hex(),
            "grants": [{"handlers": {"include": ["*"]}}],
        },
    )
    _bind(
        peer.entity_tree, peer.content_store,
        f"system/capability/policy/{signer_hash.hex()}", entry,
    )

    assert peer.promote_cached_key_revocations(signer_hash) is True
    assert signer_hash not in peer.revoked_key_cache
    assert peer.entity_tree.get(
        peer.entity_tree.normalize_uri(
            f"{PEER_REVOCATIONS_ROOT}/{signer_hash.hex()}",
        ),
    ) is not None, (
        "the operator named the key and the revocation stayed evictable: an "
        "eviction then hands the key its policy grants back"
    )


# ---------------------------------------------------------------------------
# The seam rule K-35 keeps, without the chosen set it used to read
# ---------------------------------------------------------------------------


def test_the_seam_predicate_reads_the_token_and_looks_nothing_up():
    """K-35 survives every revision; what computes it has now changed twice.

    Revision 9 withdrew *chosen* and every rule conditioned on it while
    **keeping** revision 7's seam rule (arch's §2 item 1), so this seat
    rebuilt the rule as a lookup by key under the current configuration —
    `chain_root_named_by_configuration`. **Revision 10 deletes that too**
    (A-33, rust's `ARCH-R9-1`): the clause the lookup implemented, *"a caller
    the operator did not choose"*, was restating a withdrawn concept, and
    *"the capability rule is the whole rule."*

    So the predicate now reads the presented chain's **root grants** and
    nothing else — no tree, no store, no policy table. This row counts
    source, because the defect would be a *returning* limb and there is no
    input that demonstrates the absence of one.
    """
    import inspect

    from entity_core.capability import record_lifetime

    assert not hasattr(record_lifetime, "chain_root_named_by_configuration"), (
        "the configuration lookup is back: it is the private copy of "
        "*chosen* revision 10 orders deleted at every seat"
    )
    body = inspect.getsource(record_lifetime.root_grant_names_the_seams)
    for forbidden in (
        "capability_path_for",
        "root_bound_by_operator",
        "grants_subset",
        "policy_names_key",
        "entity_tree",
        "content_store",
    ):
        assert forbidden not in body, (
            f"`{forbidden}` is in the seam predicate: revision 10's reading "
            "is the token alone — inferring an operator's intent from a "
            "write, a comparison of grants, or a lookup is what leaked four "
            "ways (rev 9 §15.1) and what A-33 deletes"
        )
    assert "SEAMS_PREFIX" in body
