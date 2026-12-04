"""F98 — a dead policy entry matches and grants nothing (revision 15).

> *"An entry that is expired, or whose `parent` is expired or revoked, still
> matches and grants nothing: it suppresses the fallback (§6.2 *Resolution*)
> exactly as an entry with empty `grants` does, so a restriction never lapses
> into `default`. A mint under a **live** entry (`request`, the handshake,
> `renew`) gives its token an `expires_at` no later than the entry's."*
> — `ENTITY-CORE-PROTOCOL` 0.8.3.26 §6.2 `configure`, §4.4

.. rubric:: Why this is a security row and not a bookkeeping one

The operator's exact-match entry is the **narrow** statement and `default` is
the **wide** one. Reading a dead entry as *absent* therefore widens authority
at the moment the operator's restriction lapses — the one moment it is most
load-bearing. Three readers in this tree fell through independently, and
because each fell through on its own they disagreed about the consequence:

* the **handshake** grant assembly lapsed into `default`'s grants;
* the **lifetime** lookup lapsed into `default`'s `ttl_ms`;
* **`request`** lapsed into `default` as its *ceiling*.

So one expired entry produced three different answers about one identity in
one peer. The repair is one derivation — `match_policy_entry` — and these
rows drive all three readers through it.

.. rubric:: Both wrong readings are pinned here, deliberately

C-9 was ruled twice, and each draft failed in the opposite direction:

* **DRAFT 1** (keystone F100): *"contributes nothing"* read as dropping
  `ttl_ms` too. With `default` suppressed nothing else supplies a lifetime,
  so the token has **no** `expires_at` — the same entry alive gives an hour
  and dead gives forever. :func:`test_a_dead_entry_still_sets_the_lifetime`.
* **go's reading**: the entry's past `expires_at` caps the token, so it is
  born expired and a named identity's floor is *worse than a stranger's*.
  :func:`test_a_dead_entry_caps_nothing`.

.. rubric:: Mutation-checked

Reverting `match_policy_entry` to fall through on a dead entry (`continue`
when ``not live``) fails `test_a_dead_exact_entry_suppresses_default`,
`test_a_dead_entry_still_sets_the_lifetime`,
`test_the_handshake_assembly_does_not_lapse_into_default` and
`test_request_under_a_dead_entry_is_refused`. Dropping `ttl_ms` from a dead
match fails the second; capping on a dead entry's `expires_at` fails
`test_a_dead_entry_caps_nothing`.
"""

from __future__ import annotations

import time

from entity_core.capability.grant import Grant
from entity_core.capability.record_lifetime import (
    handshake_lifetime_ms,
    match_policy_entry,
)
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitContext, EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_handlers.capability import CAPABILITY_HANDLER_PATTERN, capability_handler

_NOW = int(time.time() * 1000)
_HOUR = 3_600_000

#: What `default` would give — deliberately WIDER than the named entry, so a
#: fall-through is observable as an escalation rather than as a change.
_DEFAULT_GRANT = Grant.create(
    handlers=["system/tree"], operations=["get", "put"], resources=["/*/*"],
)
#: The operator's narrow statement about one identity.
_NAMED_GRANT = Grant.create(
    handlers=["system/tree"], operations=["get"], resources=["shared/*"],
)


def _world() -> tuple[Keypair, ContentStore, EntityTree, EmitPathway]:
    kp = Keypair.generate()
    store = ContentStore()
    tree = EntityTree(kp.peer_id)
    return kp, store, tree, EmitPathway(store, tree)


def _write_entry(
    ep: EmitPathway,
    pattern: str,
    grants: list[Grant],
    *,
    ttl_ms: int | None = None,
    expires_at: int | None = None,
    parent: bytes | None = None,
) -> Entity:
    data: dict = {
        "peer_pattern": pattern,
        "grants": [g.to_dict() for g in grants],
    }
    if ttl_ms is not None:
        data["ttl_ms"] = ttl_ms
    if expires_at is not None:
        data["expires_at"] = expires_at
    if parent is not None:
        data["minted_under"] = parent
    entry = Entity(type="system/capability/policy-entry", data=data)
    ep.emit(
        f"system/capability/policy/{pattern}", entry, EmitContext.bootstrap(),
    )
    return entry


def _caller_token(
    kp: Keypair,
    store: ContentStore,
    grants: list[Grant],
    *,
    expires_at: int | None = None,
) -> Entity:
    identity = create_identity_entity(kp)
    store.put(identity)
    data: dict = {
        "grants": [g.to_dict() for g in grants],
        "granter": identity.compute_hash(),
        "grantee": identity.compute_hash(),
        "created_at": _NOW - 1_000,
    }
    if expires_at is not None:
        data["expires_at"] = expires_at
    token = Entity(type="system/capability/token", data=data)
    store.put(token)
    return token


# ---------------------------------------------------------------------------
# The match itself
# ---------------------------------------------------------------------------


def test_a_dead_exact_entry_suppresses_default() -> None:
    """The expired entry matches; `default` is never reached."""
    kp, store, tree, ep = _world()
    _write_entry(ep, "default", [_DEFAULT_GRANT])
    _write_entry(ep, "cafebabe", [_NAMED_GRANT], expires_at=_NOW - _HOUR)

    match = match_policy_entry(tree, store, ["cafebabe"])

    assert match is not None
    assert match.pattern == "cafebabe", (
        "the dead entry fell through to `default` — F98's whole point is that "
        "a lapsed restriction must not be replaced by the wider baseline"
    )
    assert match.live is False
    assert match.grants == [], "a dead entry must contribute no grants"


def test_a_dead_parent_is_as_dead_as_an_expiry() -> None:
    """`parent` revoked → the entry matches and grants nothing.

    The two causes are one rule: *"expired, or whose `parent` is expired or
    revoked"*. Driving only the expiry arm leaves the revocation arm free to
    keep falling through, and nothing in the suite would say so.
    """
    kp, store, tree, ep = _world()
    _write_entry(ep, "default", [_DEFAULT_GRANT])
    configurer = _caller_token(kp, store, [_NAMED_GRANT])
    _write_entry(
        ep, "cafebabe", [_NAMED_GRANT], parent=configurer.compute_hash(),
    )

    live = match_policy_entry(tree, store, ["cafebabe"])
    assert live is not None and live.live is True, (
        "positive control: the entry must be live before the revoke, or the "
        "assertion below cannot attribute"
    )
    assert live.grants, "a live entry grants what it says"

    marker = Entity(
        type="system/capability/revocation",
        data={"token": configurer.compute_hash(), "revoked_at": 1},
    )
    store.put(marker)
    tree.set(
        tree.normalize_uri(
            f"system/capability/revocations/{configurer.compute_hash().hex()}",
        ),
        marker.compute_hash(),
    )

    dead = match_policy_entry(tree, store, ["cafebabe"])
    assert dead is not None
    assert dead.pattern == "cafebabe"
    assert dead.live is False
    assert dead.grants == []


def test_an_absent_entry_still_reaches_default() -> None:
    """F98 narrows the fall-through; it does not delete it.

    *Nothing bound for this identity* is the one case `default` is for, and a
    change that suppressed it there would withdraw the operator's baseline
    from every unnamed peer.
    """
    kp, store, tree, ep = _world()
    _write_entry(ep, "default", [_DEFAULT_GRANT])

    match = match_policy_entry(tree, store, ["nothing-bound-here"])

    assert match is not None and match.pattern == "default"
    assert match.live is True
    assert match.grants, "`default` must still supply its grants"


def test_no_entry_at_all_is_the_floor_alone() -> None:
    kp, store, tree, ep = _world()
    assert match_policy_entry(tree, store, ["unnamed"]) is None


def test_the_first_bound_spelling_wins() -> None:
    """A dead hex entry is not retried as its Base58 spelling.

    The two patterns are two spellings of **one** exact match (§6.2's
    dual-form resolution), so the search must stop at the first one bound. A
    reader that moved on would let the same identity be named twice with two
    answers, and the wider of them would win whenever the narrow one lapsed.
    """
    kp, store, tree, ep = _world()
    _write_entry(ep, "cafebabe", [_NAMED_GRANT], expires_at=_NOW - _HOUR)
    _write_entry(ep, "2KZFliveone", [_DEFAULT_GRANT])

    match = match_policy_entry(tree, store, ["cafebabe", "2KZFliveone"])

    assert match is not None and match.pattern == "cafebabe"
    assert match.grants == []


# ---------------------------------------------------------------------------
# Lifetime — both wrong readings
# ---------------------------------------------------------------------------


def test_a_dead_entry_still_sets_the_lifetime() -> None:
    """⛔ **DRAFT 1's reading, refuted: `ttl_ms` is a restriction.**

    Drop it with the grants and the token gets **no** `expires_at` at all,
    because `default` is suppressed and nothing else supplies one. *"The dead
    entry's lifetime is the withdrawal latency the operator chose for that
    identity, so its death is when it matters most."*
    """
    kp, store, tree, ep = _world()
    _write_entry(ep, "default", [_DEFAULT_GRANT], ttl_ms=24 * _HOUR)

    identity = create_identity_entity(kp)
    store.put(identity)
    key_hash = identity.compute_hash()
    _write_entry(
        ep, key_hash.hex(), [_NAMED_GRANT],
        ttl_ms=60_000, expires_at=_NOW - _HOUR,
    )

    ttl = handshake_lifetime_ms(tree, store, key_hash)

    assert ttl == 60_000, (
        f"a dead entry's `ttl_ms` was not honoured (got {ttl!r}): with "
        f"`default` suppressed, dropping it leaves the token unbounded — the "
        f"same entry alive gives a minute and dead gives forever"
    )


def test_a_live_entrys_expiry_caps_the_handshake_lifetime() -> None:
    """⭐ **§6.2 names three mints and only one of them had the rule.**

    *"A mint under a **live** entry (`request`, **the handshake**, `renew`)
    gives its token an `expires_at` no later than the entry's."* The cap was
    built at `request`; the handshake and `renew` read `ttl_ms` alone. So an
    entry with `ttl_ms: 1 h` whose own authority dies in three minutes minted
    a **one-hour** token — fifty-seven minutes of it outliving the authority
    that configured the entry. go's `c9_dead_entry_keeps_ttl_not_expiry`
    positive control is the probe that reads it.

    ⚠ The lookup returns a *lifetime*, which is what all three call sites
    add to their own clock, so the cap arrives as *remaining* time rather
    than as an absolute — and `now_ms` is passed to keep the **arithmetic**
    off the wall clock.

    ⛔ **Only the arithmetic, and the row used to expire mid-suite because of
    it.** `now_ms` reaches the subtraction and nothing else: whether the entry
    is *live* is `policy_entry_is_live`'s question and it reads the
    **verifier's** clock, by design (S-8). So an entry stamped
    `_NOW + 180_000`, with `_NOW` taken at **import**, was live only for the
    first three minutes of the run — after that a dead entry caps nothing
    (C-9), `expires_at_cap` is `None`, and the row reads `3_600_000`: *the
    exact value the defect under test produces.*

    **The canonical `make test` takes ~197s**, so this row was already past
    its own validity window on a warm image; it failed on a 244s local run
    having passed on a 160s one. **A fixture whose premise expires during the
    suite reports the defect it was written to catch.** The window is now an
    hour and is stamped **at call time**, so the row cannot age out of being
    true. What it measures is unchanged — the property is *a live entry's
    expiry shortens a longer `ttl_ms`*, and an hour against `ttl_ms = 2 h`
    says that exactly as well as three minutes against one hour did.
    """
    kp, store, tree, ep = _world()
    identity = create_identity_entity(kp)
    store.put(identity)
    key_hash = identity.compute_hash()
    now = int(time.time() * 1000)
    _write_entry(
        ep, key_hash.hex(), [_NAMED_GRANT],
        ttl_ms=2 * _HOUR, expires_at=now + _HOUR,
    )

    ttl = handshake_lifetime_ms(tree, store, key_hash, now_ms=now)

    assert ttl == _HOUR, (
        f"the handshake lifetime is {ttl!r}; a live entry expiring in an hour "
        f"caps it there, and `ttl_ms` of two hours cannot reach past the "
        f"authority that wrote it (§6.2)"
    )

    # ⚠ **The cap only ever SHORTENS**, and this half needs its own key:
    # querying the same `key_hash` again would match the entry above
    # (exact-match wins), so the row would assert 180,000 twice and measure
    # the cap in neither direction.
    other = create_identity_entity(Keypair.generate())
    store.put(other)
    other_hash = other.compute_hash()
    _write_entry(
        ep, other_hash.hex(), [_NAMED_GRANT],
        ttl_ms=60_000, expires_at=_NOW + _HOUR,
    )
    assert handshake_lifetime_ms(
        tree, store, other_hash, now_ms=_NOW,
    ) == 60_000, (
        "an entry outliving its own `ttl_ms` window took the cap instead of "
        "the ttl; the cap is a ceiling, not a replacement"
    )


def test_a_dead_entry_caps_nothing() -> None:
    """⛔ **go's reading, refuted: a past `expires_at` must not cap.**

    §6.2 caps *"a mint under a **live** entry"*. Capping on a dead one mints
    a token born expired, so a named identity's floor would be worse than a
    stranger's — which is the argument DRAFT 1 made and the ruling kept.
    """
    kp, store, tree, ep = _world()
    expired = match_policy_entry(
        tree, store, ["x"],
    )
    assert expired is None  # nothing written yet; guards the fixture

    _write_entry(ep, "x", [_NAMED_GRANT], expires_at=_NOW - _HOUR)
    dead = match_policy_entry(tree, store, ["x"])
    assert dead is not None and dead.live is False
    assert dead.expires_at_cap is None, (
        "a dead entry capped the mint — the token would be born expired"
    )

    _write_entry(ep, "y", [_NAMED_GRANT], expires_at=_NOW + _HOUR)
    live = match_policy_entry(tree, store, ["y"])
    assert live is not None and live.live is True
    assert live.expires_at_cap == _NOW + _HOUR, (
        "a LIVE entry's `expires_at` must cap the mint (§6.2) — this is the "
        "half that is not withdrawn, and it was unbuilt here"
    )


# ---------------------------------------------------------------------------
# The three readers, each through the shared derivation
# ---------------------------------------------------------------------------


def test_the_handshake_assembly_does_not_lapse_into_default() -> None:
    """Reader 1 — §4.4's union term."""
    from entity_core.peer import PeerBuilder

    peer = PeerBuilder().with_keypair(Keypair.generate()).build()
    remote = Keypair.generate()
    remote_identity = create_identity_entity(remote)
    peer.content_store.put(remote_identity)
    remote_hash = remote_identity.compute_hash()

    _write_entry(peer.emit_pathway, "default", [_DEFAULT_GRANT])
    _write_entry(
        peer.emit_pathway, remote_hash.hex(), [_NAMED_GRANT],
        expires_at=_NOW - _HOUR,
    )

    grants = peer._read_policy_grants_for(remote_hash, remote.peer_id)

    assert grants == [], (
        "the handshake assembly fell through to `default` for an identity "
        "whose own entry had expired, so the lapse WIDENED what it receives"
    )


def _request_tree_put(
    kp: Keypair, store: ContentStore, ep: EmitPathway, caller: Entity,
) -> dict:
    """Drive `capability:request` for `tree:put`, as the caller's own peer.

    ⚠ ``author_identity_hash`` is set because the mint needs a grantee and
    refuses with the **same code** (`403 scope_exceeds_authority`) when it
    has none. Omitting it is what made the first draft of the row below pass
    under its own mutation.
    """
    import asyncio

    ctx = HandlerContext(
        emit_pathway=ep,
        local_peer_id=kp.peer_id,
        remote_peer_id=kp.peer_id,
        caller_capability=caller.to_dict(),
        handler_grant={"grants": []},
        keypair=kp,
        handler_pattern=CAPABILITY_HANDLER_PATTERN,
        caller_capability_hash=caller.compute_hash(),
        author_identity_hash=create_identity_entity(kp).compute_hash(),
    )
    params = {
        "data": {
            "grants": [
                {
                    "handlers": {"include": ["system/tree"]},
                    "resources": {"include": ["/*/*"]},
                    "operations": {"include": ["put"]},
                },
            ],
        },
    }
    return asyncio.run(
        capability_handler("system/capability", "request", params, ctx),
    )


def test_request_under_a_dead_entry_is_refused() -> None:
    """Reader 3 — §6.2's per-peer ceiling.

    The caller holds a capability wide enough for the request, so the only
    thing that can refuse it is the policy entry. Under the fall-through the
    entry became `default`'s wider grants and the request was **minted**.

    ⚠ **The positive control is the row.** Written without it, this assertion
    passed under the mutation as well: `request` has four independent
    refusals ahead of the policy ceiling, and *"the handler said 403"* does
    not say which one answered. The control drives the identical request
    against a **live** entry carrying the same grants and requires a mint —
    so a 403 below can only be the entry's deadness.
    """
    kp, store, tree, ep = _world()
    _write_entry(ep, "default", [_DEFAULT_GRANT])
    caller = _caller_token(kp, store, [_DEFAULT_GRANT])
    caller_hash = create_identity_entity(kp).compute_hash()

    # Control: the operator's entry is LIVE and covers `tree:put`.
    _write_entry(ep, caller_hash.hex(), [_DEFAULT_GRANT])
    control = _request_tree_put(kp, store, ep, caller)
    assert control["status"] == 200, (
        f"positive control failed ({control['status']} "
        f"{control['result'].get('data', {})}): the request must "
        f"be mintable under a live entry, or the refusal below attributes to "
        f"nothing"
    )

    # The same entry, expired. It still matches, so it is still the ceiling,
    # and it now grants nothing.
    _write_entry(
        ep, caller_hash.hex(), [_DEFAULT_GRANT], expires_at=_NOW - _HOUR,
    )
    result = _request_tree_put(kp, store, ep, caller)

    assert result["status"] == 403, (
        f"a `request` under an expired entry was answered {result['status']} "
        f"— the lapsed ceiling was replaced by `default`'s wider one"
    )
    assert result["result"]["data"]["code"] == "scope_exceeds_authority"
