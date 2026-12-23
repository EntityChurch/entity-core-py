"""Core `-F` Amendment 3: the naming reads no clock, it reads every stored
entry, an entry that does not decode is dead, and a null capability is no
authority.

``PROPOSAL-POST-0.8.4-F-A-MINT-REVOKES-NOTHING-AND-A-WITHDRAWAL-REVOKES-EVERY-ROOT-ISSUED-TO-THE-IDENTITY``
§12, relayed by arch ``ROUTING-2026-12-07-f`` (py's column of §3).

* **F10** (§12.1) — F3 names every *unrevoked* root, expired or not. A filter
  that is false at the naming and true after a clock steps back breaks the
  withdrawal property. Row **F-11**.
* **F11** (§12.2) — the naming reads every stored entry carrying
  `minted_under`, whichever operation or extension stored it. A list of homes
  misses a fourth with every row green.
* **F12** (§12.3) — a policy entry that does not decode is **dead**: it
  matches, grants nothing and suppresses `default`. `minted_under: null` is
  absent (§1.3), not undecodable. Row **F-12**.
* **F13** (§12.4) — a null caller capability at `revoke` / `configure` is no
  authority; the peer's own act is an explicit dispatch state, never inferred
  from the null.
"""

from __future__ import annotations

import time

import pytest

from entity_core.capability.grant import Grant, create_capability_token, create_connect_grants
from entity_core.capability.issuance import (
    issuance_record_path,
    issued_roots_for,
)
from entity_core.capability.record_lifetime import (
    match_policy_entry,
    policy_entry_is_live,
)
from entity_core.capability.revocation import write_revocation_marker
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import DispatchOrigin, HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_handlers.capability import CAPABILITY_HANDLER_PATTERN, capability_handler

_HOUR = 3_600_000
_GRANTS = [Grant.create(handlers=["system/tree"], operations=["get"], resources=["*"])]
#: `default`, deliberately above the floor so a fall-through is visible.
_DEFAULT = [Grant.create(handlers=["system/tree"], operations=["get", "put"], resources=["/*/*"])]


def _now() -> int:
    return int(time.time() * 1000)


def _peer():
    return PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()


def _issue(peer, identity, **kw) -> Entity:
    token, _, _ = create_capability_token(peer.keypair, identity, _GRANTS, **kw)
    peer._record_issuance(token)
    peer.content_store.put(token)
    return token


def _revoke(peer, h: bytes) -> None:
    write_revocation_marker(
        peer.emit_pathway, h, emit_ctx=EmitContext.bootstrap(), revoked_at=_now(),
    )


def _drop_record(peer, h: bytes) -> None:
    peer.entity_tree.remove(peer.entity_tree.normalize_uri(issuance_record_path(h)))


def _store(peer, path: str, entity: Entity) -> None:
    peer.emit_pathway.emit(path, entity, EmitContext.bootstrap())


def _naming(peer, grantee: bytes, now_ms: int | None = None):
    return issued_roots_for(
        peer.entity_tree, peer.content_store, grantee,
        now_ms=_now() if now_ms is None else now_ms,
        is_revoked=peer._capability_hash_is_revoked,
    )


def _name(peer, grantee: bytes, now_ms: int | None = None) -> list[bytes]:
    """The roots of a naming that judged everything it read."""
    naming = _naming(peer, grantee, now_ms)
    assert naming.complete, naming.unjudged
    return list(naming.roots)


# ---------------------------------------------------------------------------
# F10 — row F-11: the naming counts an expired root
# ---------------------------------------------------------------------------


def test_f_11_the_naming_counts_an_expired_root() -> None:
    """`-F` §12.5 F-11: R holds T1; the clock is past T1's `expires_at`; the
    naming for R includes T1. Control: after a `revoke` of T1 it does not.

    Mutation-red: restore the `expired` / `empty_interval` skip in
    ``issued_roots_for`` and T1 is not named.
    """
    peer = _peer()
    r = create_identity_entity(Keypair.generate())
    t1 = _issue(peer, r, expires_in_ms=60_000)
    past = t1.data["expires_at"] + _HOUR

    assert t1.compute_hash() in _name(peer, r.compute_hash(), now_ms=past)
    _revoke(peer, t1.compute_hash())
    assert t1.compute_hash() not in _name(peer, r.compute_hash(), now_ms=past), "control"


def test_f10_an_empty_interval_root_is_named_too() -> None:
    """`ttl_ms: 0` is valid at no instant on this clock; the naming reads no
    clock, so it is named like any other unrevoked root."""
    peer = _peer()
    r = create_identity_entity(Keypair.generate())
    t = _issue(peer, r, expires_in_ms=0)
    assert t.compute_hash() in _name(peer, r.compute_hash())


def test_f10_a_root_whose_interval_does_not_decode_is_unjudged() -> None:
    """Reading no clock is not reading no bytes: an unrepresentable interval is
    a root that does not decode, so the naming reports itself incomplete
    (§11.3 as F14 replaces it) and names every other root."""
    peer = _peer()
    r = create_identity_entity(Keypair.generate())
    bad = Entity(type="system/capability/token", data={
        "grants": [g.to_dict() for g in _GRANTS],
        "granter": create_identity_entity(peer.keypair).compute_hash(),
        "grantee": r.compute_hash(), "created_at": _now(), "expires_at": "later",
    })
    peer.content_store.put(bad)
    peer.entity_tree.set(
        peer.entity_tree.normalize_uri(issuance_record_path(bad.compute_hash())),
        bad.compute_hash(),
    )
    good = _issue(peer, r)
    naming = _naming(peer, r.compute_hash())
    assert not naming.complete
    assert naming.roots == (good.compute_hash(),)


# ---------------------------------------------------------------------------
# F11 — every stored entry carrying `minted_under`, wherever it is stored
# ---------------------------------------------------------------------------


def _root_and_leaf(peer, grantee: Entity) -> tuple[Entity, Entity]:
    """An issued root T1 and a leaf under it, the leaf held in the store."""
    root = _issue(peer, grantee)
    leaf = Entity(type="system/capability/token", data={
        **root.data, "parent": root.compute_hash(), "created_at": _now() - 500,
    })
    peer.content_store.put(leaf)
    return root, leaf


def test_f11_an_entry_at_an_authority_home_names_its_root() -> None:
    """`-F` §12.2 as F14 (§14.1) states its subject: an entry of stored
    authority — here a policy entry — names the root its chain rests on, once
    that root's record is dropped. Read by the field, whatever the type.
    (An `app/` entity carrying the field is data since F14: row F-14 (a).)
    """
    peer = _peer()
    r = create_identity_entity(Keypair.generate())
    root, leaf = _root_and_leaf(peer, r)
    _store(peer, "system/capability/policy/someone", Entity(
        type="app/ext-record", data={"note": "x", "minted_under": leaf.compute_hash()},
    ))
    _drop_record(peer, root.compute_hash())
    assert root.compute_hash() in _name(peer, r.compute_hash())


def test_f11_control_no_entry_and_no_record_names_nothing() -> None:
    peer = _peer()
    r = create_identity_entity(Keypair.generate())
    root, _leaf = _root_and_leaf(peer, r)
    _drop_record(peer, root.compute_hash())
    assert root.compute_hash() not in _name(peer, r.compute_hash())


def test_f11_null_minted_under_is_absent_wherever_it_is_stored() -> None:
    """§1.3: a present null is absent. The naming skips it and does not raise."""
    peer = _peer()
    r = create_identity_entity(Keypair.generate())
    _issue(peer, r)
    _store(peer, "app/ext/null", Entity(type="app/ext-record", data={"minted_under": None}))
    _store(peer, "system/capability/policy/default", Entity(
        type="system/capability/policy-entry",
        data={"peer_pattern": "default", "grants": [], "minted_under": None},
    ))
    assert len(_name(peer, r.compute_hash())) == 1


def test_f11_an_entry_whose_minted_under_is_not_a_hash_is_unjudged() -> None:
    """§11.3 as F14 replaces it: an authority entry that does not decode makes
    the naming incomplete; it no longer raises, and every root is named."""
    peer = _peer()
    r = create_identity_entity(Keypair.generate())
    t = _issue(peer, r)
    _store(peer, "system/capability/policy/bad", Entity(
        type="app/ext-record", data={"minted_under": "text"},
    ))
    naming = _naming(peer, r.compute_hash())
    assert not naming.complete
    assert naming.roots == (t.compute_hash(),)


# ---------------------------------------------------------------------------
# F12 — a policy entry that does not decode is dead; row F-12
# ---------------------------------------------------------------------------


def _write_policy(peer, pattern: str, data: dict, type_name: str = "system/capability/policy-entry") -> None:
    _store(peer, f"system/capability/policy/{pattern}", Entity(type=type_name, data=data))


def _entry(pattern: str, grants: list[Grant], **extra) -> dict:
    return {"peer_pattern": pattern, "grants": [g.to_dict() for g in grants], **extra}


def _remote(peer):
    kp = Keypair.generate()
    identity = create_identity_entity(kp)
    peer.content_store.put(identity)
    return kp, identity.compute_hash()


def test_f_12_an_entry_that_does_not_decode_gives_the_floor_only() -> None:
    """`-F` §12.5 F-12: `default` grants above the floor; R's entry is stored
    with `minted_under` a text string; R authenticates and receives the
    **floor only**. Control: R's entry removed → `default`'s grants.

    Driven through ``_get_grants_for_peer``, the §4.4 assembly `authenticate`
    mints from. Mutation-red: read a non-bytes `minted_under` as absent in
    ``policy_entry_is_live`` (the build before F12) and R receives R's own
    entry's grants; read it as absent in ``match_policy_entry`` and R lapses
    into `default`.
    """
    peer = PeerBuilder().with_keypair(Keypair.generate()).build()
    remote, remote_hash = _remote(peer)
    _write_policy(peer, "default", _entry("default", _DEFAULT))
    _write_policy(peer, remote_hash.hex(), _entry(remote_hash.hex(), _GRANTS, minted_under="text"))

    floor = [g.to_dict() for g in create_connect_grants()]
    got = [g.to_dict() for g in peer._get_grants_for_peer(remote.peer_id, remote_hash)]
    assert got == floor, "an entry whose `minted_under` does not decode granted more than the floor"

    peer.entity_tree.remove(
        peer.entity_tree.normalize_uri(f"system/capability/policy/{remote_hash.hex()}"),
    )
    got = [g.to_dict() for g in peer._get_grants_for_peer(remote.peer_id, remote_hash)]
    assert got == floor + [g.to_dict() for g in _DEFAULT], "control: `default` applies"


@pytest.mark.parametrize("minted_under", ["text", b"", 7, [b"\x00"]],
                         ids=["text", "empty-bytes", "int", "list"])
def test_f12_a_minted_under_that_is_not_a_hash_is_dead(minted_under) -> None:
    peer = _peer()
    entry = _entry("x", _GRANTS, minted_under=minted_under)
    assert policy_entry_is_live(entry, peer.entity_tree, peer.content_store) is False


def test_f12_a_null_minted_under_is_absent_not_dead() -> None:
    """§1.3: `minted_under: null` is absent — the peer wrote the entry itself."""
    peer = _peer()
    entry = _entry("x", _GRANTS, minted_under=None)
    assert policy_entry_is_live(entry, peer.entity_tree, peer.content_store) is True


def test_f12_an_expires_at_that_does_not_decode_is_dead() -> None:
    peer = _peer()
    entry = _entry("x", _GRANTS, expires_at="tomorrow")
    assert policy_entry_is_live(entry, peer.entity_tree, peer.content_store) is False


@pytest.mark.parametrize("ttl_ms", ["1h", True, 1.5])
def test_f12_a_ttl_ms_that_does_not_decode_is_dead(ttl_ms) -> None:
    """A malformed `ttl_ms` supplied no lifetime, so the live entry's grants
    were minted with no `expires_at`. Mutation-red: drop the `ttl_ms` test in
    ``policy_entry_is_live``."""
    peer = _peer()
    entry = _entry("x", _GRANTS, ttl_ms=ttl_ms)
    assert policy_entry_is_live(entry, peer.entity_tree, peer.content_store) is False


def test_f12_control_a_ttl_ms_that_decodes_is_live() -> None:
    peer = _peer()
    for ttl_ms in (0, 3_600_000, None):
        entry = _entry("x", _GRANTS, ttl_ms=ttl_ms)
        assert policy_entry_is_live(entry, peer.entity_tree, peer.content_store) is True


@pytest.mark.parametrize("case", ["data-not-a-map", "wrong-type", "not-held"])
def test_f12_a_bound_entry_that_does_not_decode_matches_dead(case) -> None:
    """Found by its path, so it matches; unreadable, so it grants nothing and
    `default` is never reached. Read as absent, it fell through to `default`.

    Mutation-red: ``continue`` on any of these in ``match_policy_entry``.
    """
    peer = _peer()
    _write_policy(peer, "default", _entry("default", _DEFAULT))
    path = peer.entity_tree.normalize_uri("system/capability/policy/cafe")
    if case == "data-not-a-map":
        e = Entity(type="system/capability/policy-entry", data=b"\x01")
        peer.content_store.put(e)
        peer.entity_tree.set(path, e.compute_hash())
    elif case == "wrong-type":
        _write_policy(peer, "cafe", _entry("cafe", _GRANTS), type_name="app/not-a-policy-entry")
    else:
        peer.entity_tree.set(path, b"\x00" + b"\x5a" * 32)

    match = match_policy_entry(peer.entity_tree, peer.content_store, ["cafe"])
    assert match is not None and match.pattern == "cafe", "fell through to `default`"
    assert match.live is False
    assert match.grants == []
    assert match.ttl_ms is None


@pytest.mark.parametrize("grants", [{"handlers": {}}, "all", None, "absent"],
                         ids=["map", "text", "null", "absent"])
def test_f12_an_entry_whose_grants_is_not_an_array_matches_dead(grants) -> None:
    """§6.2: `grants` is a required `array_of` grant-entry, so an entry whose
    `grants` is not an array does not decode as a policy entry — dead, at
    every reader (§12.3, §12.6). It matched LIVE: `request` answered `500`
    while the handshake minted the floor capped by the live entry's
    `expires_at`. Dead keeps its `ttl_ms`; it caps and grants nothing.

    Mutation-red: drop the `grants` test in ``match_policy_entry``.
    """
    peer = _peer()
    _write_policy(peer, "default", _entry("default", _DEFAULT))
    data = {"peer_pattern": "cafe", "expires_at": _now() + 3_600_000, "ttl_ms": 60_000}
    if grants != "absent":
        data["grants"] = grants
    _write_policy(peer, "cafe", data)

    match = match_policy_entry(peer.entity_tree, peer.content_store, ["cafe"])
    assert match is not None and match.pattern == "cafe", "fell through to `default`"
    assert match.live is False
    assert match.grants == []
    assert match.expires_at_cap is None, "a dead entry caps nothing it no longer grants"
    assert match.ttl_ms == 60_000, "a restriction holds on a dead entry"
    assert match.grants_are_malformed is False


def test_f12_control_an_empty_grants_array_is_live() -> None:
    """The withdrawal form: an empty array decodes, matches live, grants
    nothing."""
    peer = _peer()
    _write_policy(peer, "cafe", _entry("cafe", []))
    match = match_policy_entry(peer.entity_tree, peer.content_store, ["cafe"])
    assert match is not None and match.live is True and match.grants == []


def test_f12_control_an_unbound_pattern_still_reaches_default() -> None:
    peer = _peer()
    _write_policy(peer, "default", _entry("default", _DEFAULT))
    match = match_policy_entry(peer.entity_tree, peer.content_store, ["cafe"])
    assert match is not None and match.pattern == "default" and match.live is True


# ---------------------------------------------------------------------------
# F13 — a null caller capability at `revoke` / `configure` is no authority
# ---------------------------------------------------------------------------


def _ctx(peer, origin: DispatchOrigin, caller=None) -> HandlerContext:
    return HandlerContext(
        local_peer_id=peer.peer_id,
        remote_peer_id=peer.peer_id,
        handler_grant={"grants": []},
        caller_capability=caller if caller is not None else {},
        origin=origin,
        emit_pathway=peer.emit_pathway,
        handler_pattern=CAPABILITY_HANDLER_PATTERN,
    )


async def test_f13_revoke_with_a_null_capability_on_a_request_is_denied() -> None:
    """§12.4: `revoke` is authorized by `check_grant_covers` on the caller's
    capability, which denies a null one on a dispatch NOT marked the peer's
    own (-C Am. 1; §5.2 (c))."""
    peer = _peer()
    target = _issue(peer, create_identity_entity(Keypair.generate())).compute_hash()
    resp = await capability_handler(
        CAPABILITY_HANDLER_PATTERN, "revoke", {"data": {"token": target}},
        _ctx(peer, DispatchOrigin.REQUEST),
    )
    assert resp["status"] == 403, resp
    assert resp["result"]["data"]["code"] == "capability_denied"
    assert not peer._capability_hash_is_revoked(target)


async def test_f13_revoke_as_the_peers_own_act_writes() -> None:
    """-C Amendment 6 row 63 (SA-PY-154, ruled) supersedes this row's PEER
    arm, which refused it: *"A dispatch that is the peer's own act (§5.2) is
    not a null capability, and passes this check"* — §6.8 row 3, *"no
    check"*, as at `configure` below."""
    peer = _peer()
    target = _issue(peer, create_identity_entity(Keypair.generate())).compute_hash()
    resp = await capability_handler(
        CAPABILITY_HANDLER_PATTERN, "revoke", {"data": {"token": target}},
        _ctx(peer, DispatchOrigin.PEER),
    )
    assert resp["status"] == 200, resp
    assert peer._capability_hash_is_revoked(target)


async def test_f13_configure_with_a_null_capability_on_a_request_is_denied() -> None:
    """A null on a dispatch NOT marked the peer's own is no authority (-C Am. 1)."""
    peer = _peer()
    resp = await capability_handler(
        CAPABILITY_HANDLER_PATTERN, "configure",
        {"data": {"peer_pattern": "default", "grants": []}},
        _ctx(peer, DispatchOrigin.REQUEST),
    )
    assert resp["status"] == 403, resp
    assert peer.entity_tree.get(
        peer.entity_tree.normalize_uri("system/capability/policy/default")
    ) is None


async def test_f13_control_configure_as_the_peers_own_act_writes() -> None:
    """The explicit state: origin PEER, set by the dispatch, never inferred
    from the null capability."""
    peer = _peer()
    resp = await capability_handler(
        CAPABILITY_HANDLER_PATTERN, "configure",
        {"data": {"peer_pattern": "default", "grants": []}},
        _ctx(peer, DispatchOrigin.PEER),
    )
    assert resp["status"] == 200, resp

