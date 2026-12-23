"""Core `-F` Amendment 5: the naming reads stored authority and reports what it
cannot judge, a bound entry that is not held is dead, an undecodable `ttl_ms`
is absent, and a `register` mints under the authority its access runs under.

``PROPOSAL-POST-0.8.4-F-A-MINT-REVOKES-NOTHING-AND-A-WITHDRAWAL-REVOKES-EVERY-ROOT-ISSUED-TO-THE-IDENTITY``
§14, relayed by go ``ROUTING-2026-12-07-j`` §1 rows 2 to 5. Every row is in
process (§14.5).

* **F14** (§14.1) — the naming reads the authority this peer stores, at its
  homes in this peer's own namespace (``AUTHORITY_HOMES``), and on an entry it
  cannot judge it names every root it can and reports itself incomplete. py
  read every binding and raised. Row **F-14**.
* **F15** (§14.2) — a policy path bound to an entity not held is dead. py
  conformed (`-F` F12's ``not-held`` case). Row **F-15**.
* **F16** (§14.3) — a dead entry's `ttl_ms` that does not decode is absent.
  py conformed. Row **F-16**, and its control, which go found failing at go.
* **F17** (§14.4) — see ``test_core_f_f17_register_mints_under_its_access.py``.

And **Amendment 4** (§13, W-2), row **F-13**: a peer does not drop a marker
while anything it ends is held. py never drops one: `revoke` writes a marker
and unbinds nothing, and its one housekeeping sweep drops expired issuance
records, which only narrows. The row drives every sweep py has.
"""

from __future__ import annotations

import time

import pytest

from entity_core.capability.grant import Grant, create_capability_token, create_connect_grants
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext

_GRANTS = [Grant.create(handlers=["system/tree"], operations=["get"], resources=["*"])]
#: `default`, deliberately above the floor so a fall-through is visible.
_DEFAULT = [Grant.create(handlers=["system/tree"], operations=["get", "put"], resources=["/*/*"])]


def _now() -> int:
    return int(time.time() * 1000)


def _peer():
    return PeerBuilder().with_keypair(Keypair.generate()).build()


def _remote(peer):
    kp = Keypair.generate()
    identity = create_identity_entity(kp)
    peer.content_store.put(identity)
    return kp, identity


def _store(peer, path: str, entity: Entity) -> None:
    peer.emit_pathway.emit(path, entity, EmitContext.bootstrap())


def _policy(peer, pattern: str, **data) -> None:
    _store(peer, f"system/capability/policy/{pattern}", Entity(
        type="system/capability/policy-entry", data={"peer_pattern": pattern, **data},
    ))


def _floor() -> list[dict]:
    return [g.to_dict() for g in create_connect_grants()]


def _granted(peer, remote, identity) -> list[dict]:
    """The §4.4 assembly `authenticate` mints from."""
    return [g.to_dict() for g in peer._get_grants_for_peer(remote.peer_id, identity.compute_hash())]


# ---------------------------------------------------------------------------
# F-14 — the naming reads stored authority only, and names what it can
# ---------------------------------------------------------------------------

_UNDECODABLE = Entity(type="app/note", data={"minted_under": "not a hash"})


def _r_holds_t1():
    peer = _peer()
    _kp, r = _remote(peer)
    t1, _, _ = create_capability_token(peer.keypair, r, _GRANTS)
    peer._record_issuance(t1)
    peer.content_store.put(t1)
    return peer, r, t1.compute_hash()


def test_f_14_a_an_entity_outside_the_homes_is_data() -> None:
    """(a) the entity bound at an `app/` path: T1 named, **complete**.

    Mutation-red: walk every binding (F11's reading) and the naming reports
    the `app/` entity unjudged.
    """
    peer, r, t1 = _r_holds_t1()
    _store(peer, "app/notes/one", _UNDECODABLE)
    named = peer.issued_roots_for(r.compute_hash())
    assert t1 in named.roots
    assert named.complete, named.unjudged


def test_f_14_b_the_same_entity_at_a_policy_path_is_unjudged() -> None:
    """(b) the same entity at a policy path: T1 named, **incomplete**.

    Mutation-red: raise on an unjudged entry (py's reading before F14) and
    T1 is not named at all.
    """
    peer, r, t1 = _r_holds_t1()
    _store(peer, "system/capability/policy/someone", _UNDECODABLE)
    named = peer.issued_roots_for(r.compute_hash())
    assert t1 in named.roots, "an unjudged entry withheld a root the naming could judge"
    assert not named.complete
    assert any("system/capability/policy/someone" in why for why in named.unjudged)


@pytest.mark.parametrize("data", ["a string", [1, 2], 7, None])
def test_f_14_d_an_entity_whose_data_is_not_a_map_at_a_home_is_unjudged(data) -> None:
    """(d), ruled at the 0.8.4.10 fold (arch `-08-i` §1 row 4): an entity at an
    authority home whose ``data`` is not a map is **unjudged**, so the naming
    is incomplete. *"A withdrawal's completeness does not rest on the decoder
    being right."*

    Mutation-red: read non-map data as naming no root (go's reading before
    `490b08aa`) and the naming reports itself complete.
    """
    peer, r, t1 = _r_holds_t1()
    _store(peer, "system/capability/policy/someone", Entity(type="app/note", data=data))
    named = peer.issued_roots_for(r.compute_hash())
    assert t1 in named.roots
    assert not named.complete
    assert any("system/capability/policy/someone" in why for why in named.unjudged)


def test_f_14_d_control_the_entity_removed_the_naming_is_complete() -> None:
    peer, r, t1 = _r_holds_t1()
    path = "system/capability/policy/someone"
    _store(peer, path, Entity(type="app/note", data="a string"))
    peer.entity_tree.remove(peer.entity_tree.normalize_uri(path))
    named = peer.issued_roots_for(r.compute_hash())
    assert t1 in named.roots
    assert named.complete, named.unjudged


def test_f14_another_peers_namespace_is_not_read() -> None:
    """F-14 (a) for a synced copy: an entry under another peer's namespace,
    even at its authority home, is no authority a reader here honors."""
    peer, r, t1 = _r_holds_t1()
    other = Keypair.generate().peer_id
    _store(peer, f"/{other}/system/capability/policy/someone", _UNDECODABLE)
    named = peer.issued_roots_for(r.compute_hash())
    assert named.complete, named.unjudged
    assert t1 in named.roots


def test_f14_an_authority_entry_not_held_is_unjudged() -> None:
    """F15 at the naming (§14.2): a home bound to bytes not held cannot be
    judged, so the naming is incomplete."""
    peer, r, t1 = _r_holds_t1()
    peer.entity_tree.set(
        peer.entity_tree.normalize_uri("system/capability/grants/app/gone"),
        b"\x00" + b"\x5b" * 32,
    )
    named = peer.issued_roots_for(r.compute_hash())
    assert not named.complete
    assert t1 in named.roots


def test_f_14_c_a_naming_after_an_entrys_bytes_return_names_its_root() -> None:
    """(c), `-F` Am. 6 §15.6 (F18): *"an entry repaired or removed is judged by
    running the naming again."* An authority entry resting on T2 — whose own
    record this peer does not hold, so the entry is the only way to T2 — is
    bound to bytes not held: unjudged, T2 not named. The bytes return: a fresh
    naming names T2 and is complete.

    Mutation-red: cache the first naming and the second still omits T2.
    """
    peer, r, t1 = _r_holds_t1()
    t2, _, _ = create_capability_token(peer.keypair, r, _GRANTS)
    peer.content_store.put(t2)  # held, and never recorded
    entry = Entity(type="app/grant", data={"minted_under": t2.compute_hash()})
    path = peer.entity_tree.normalize_uri("system/capability/grants/app/held-later")
    peer.entity_tree.set(path, entry.compute_hash())

    first = peer.issued_roots_for(r.compute_hash())
    assert not first.complete
    assert t2.compute_hash() not in first.roots

    peer.content_store.put(entry)
    again = peer.issued_roots_for(r.compute_hash())
    assert again.complete, again.unjudged
    assert t2.compute_hash() in again.roots and t1 in again.roots


# ---------------------------------------------------------------------------
# F-15 — a policy entry bound and not held is dead
# ---------------------------------------------------------------------------


def test_f_15_a_policy_path_bound_to_an_entity_not_held_gives_the_floor_only() -> None:
    """`default` grants above the floor; R's path is bound to a hash this peer
    does not hold; R receives the floor only. Control: the binding removed →
    `default`.

    Mutation-red: read a bound, unheld entry as no entry in
    ``match_policy_entry`` and R lapses into `default`.
    """
    peer = _peer()
    remote, r = _remote(peer)
    _policy(peer, "default", grants=[g.to_dict() for g in _DEFAULT])
    path = peer.entity_tree.normalize_uri(f"system/capability/policy/{r.compute_hash().hex()}")
    peer.entity_tree.set(path, b"\x00" + b"\x5c" * 32)

    assert _granted(peer, remote, r) == _floor()

    peer.entity_tree.remove(path)
    assert _granted(peer, remote, r) == _floor() + [g.to_dict() for g in _DEFAULT], "control"


# ---------------------------------------------------------------------------
# F-16 — a dead entry's `ttl_ms` that does not decode is absent
# ---------------------------------------------------------------------------


def test_f_16_an_undecodable_ttl_ms_gives_the_floor_with_no_expires_at() -> None:
    """R's entry carries `ttl_ms` as text: the floor only, and no `expires_at`
    (``handshake_lifetime_for`` is the lifetime the handshake mints with)."""
    peer = _peer()
    remote, r = _remote(peer)
    _policy(peer, "default", grants=[g.to_dict() for g in _DEFAULT], ttl_ms=5_000)
    _policy(peer, r.compute_hash().hex(), grants=[g.to_dict() for g in _GRANTS], ttl_ms="1h")

    assert _granted(peer, remote, r) == _floor()
    assert peer.handshake_lifetime_for(r.compute_hash(), remote.peer_id) is None, (
        "an undecodable ttl_ms supplied a lifetime (or `default`'s)"
    )


def test_f_16_control_a_dead_entrys_ttl_ms_that_decodes_sets_the_lifetime() -> None:
    """`ttl_ms` 60000 beside `grants` that are not an array: the floor, and
    `expires_at` = `created_at` + 60000. Go found this failing at go (it
    dropped every field of an entry that did not decode as a whole).

    Mutation-red: give a dead entry no `ttl_ms` in ``PolicyMatch`` and the
    lifetime is ``None``.
    """
    peer = _peer()
    remote, r = _remote(peer)
    _policy(peer, "default", grants=[g.to_dict() for g in _DEFAULT])
    _policy(peer, r.compute_hash().hex(), grants="all", ttl_ms=60_000)

    assert _granted(peer, remote, r) == _floor()
    assert peer.handshake_lifetime_for(r.compute_hash(), remote.peer_id) == 60_000


# ---------------------------------------------------------------------------
# F-13 (Amendment 4) — a marker outlives its token's expiry
# ---------------------------------------------------------------------------


def _housekeep(peer, now_ms: int) -> None:
    """Every housekeeping py runs: the issuance-record sweep (on its timer,
    here at ``now_ms``) and the boot sweep of `system/connection` entries."""
    from entity_core.capability.issuance import sweep_expired_issuance_records
    from entity_core.capability.temporal import DEFAULT_SKEW_MS

    sweep_expired_issuance_records(peer.emit_pathway, now_ms=now_ms, skew_ms=DEFAULT_SKEW_MS)
    peer._sweep_stale_connection_entries()


def test_f_13_a_marker_outlives_its_tokens_expiry() -> None:
    """R holds T1; T1 is revoked; the clock passes T1's `expires_at`; every
    housekeeping runs; the clock steps back; T1 is still revoked.

    Mutation-red: have the record sweep drop the marker of each root whose
    record it drops (the economy W-2 forbids), and T1 is unrevoked.
    """
    from entity_core.capability.revocation import (
        DefaultRevocationContext,
        is_revoked,
        marker_exists,
        write_revocation_marker,
    )

    peer = _peer()
    _kp, r = _remote(peer)
    t1, _, _ = create_capability_token(peer.keypair, r, _GRANTS, expires_in_ms=60_000)
    peer._record_issuance(t1)
    peer.content_store.put(t1)
    h = t1.compute_hash()
    write_revocation_marker(peer.emit_pathway, h, emit_ctx=EmitContext.bootstrap(), revoked_at=_now())

    _housekeep(peer, now_ms=t1.data["expires_at"] + 3_600_000)

    assert marker_exists(peer.entity_tree, h), "housekeeping dropped a marker"
    assert peer._capability_hash_is_revoked(h)
    assert is_revoked(t1.to_dict(), DefaultRevocationContext(
        entity_tree=peer.entity_tree, content_store=peer.content_store,
    ))


def test_f_13_control_a_dropped_record_refuses_at_root_trust() -> None:
    """T1's record dropped (py's sweep does that past `expires_at + S`) and no
    stored entry resting on T1: refused at root trust whether or not the
    marker stays."""
    from entity_core.capability.issuance import holds_issuance_record

    peer = _peer()
    _kp, r = _remote(peer)
    t1, _, _ = create_capability_token(peer.keypair, r, _GRANTS, expires_in_ms=60_000)
    peer._record_issuance(t1)
    _housekeep(peer, now_ms=t1.data["expires_at"] + 3_600_000)
    assert not holds_issuance_record(peer.entity_tree, t1.compute_hash())
