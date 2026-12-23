"""The handshake's reuse and mint guards — S-6, and the trap go found below it.

These are the rows that **survive** revisions 11 to 14 out of what was
`test_rev9_lifetime_replaces_the_quota.py`. That file asserted a quota, a
clock seam, S-9's retention tiers and a party-config registry, and the
proposal has withdrawn every one of them (§5: *"a removal deletes its tests
in the same unit"*). What is left is the part that was never about the quota:

* **R3a reuse meets revocation and expiry** (S-6). Landed R3a says two
  handshakes resolve to the same token; K-23 asks a holder to revoke its own
  handshake token. Put the two together and reconnecting hands back authority
  this peer has been told to stop honouring. Three guards.
* **A fresh mint can be born revoked, and that is arithmetic** (go's R9-3).
  The token's bytes are `{grants, granter, grantee, created_at,
  expires_at}` — reconnect inside the same millisecond as a revoked token and
  every field matches, so the hash matches, so the old marker names the new
  token.

.. rubric:: What went, and why it is not a gap

* **T-1, the mint stamped by one clock and judged on another.** Real, and it
  had no symptom until a declared seam moved `F`. §0.4 withdraws the clock
  machinery entirely — *"the only clock the core reads is the verifier's"* —
  so there is one clock again and the two cannot disagree. The row's unit
  (*"the mint takes its `now` from an argument"*) still holds: `_mint_unrevoked`
  below is called with `now_ms`.
* **S-9's three retention tiers, the party-config registry, `policy_names_key`,
  the held group.** All withdrawn with S-9 and the held group.
* **The seam predicate.** Withdrawn at revision 11.
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.connect import (
    DEFAULT_HANDSHAKE_TTL_MS,
    _handshake_token_is_reusable,
    _mint_unrevoked,
)
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity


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

    assert _handshake_token_is_reusable(token, now, lambda _h: False, ttl, None)
    assert not _handshake_token_is_reusable(token, now, lambda _h: True, ttl, None), (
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
        token, created + 1, lambda _h: False, ttl, None,
    )
    assert _handshake_token_is_reusable(
        token, created + ttl // 2 - 1, lambda _h: False, ttl, None,
    )
    assert not _handshake_token_is_reusable(
        token, created + ttl // 2 + 1, lambda _h: False, ttl, None,
    )
    assert not _handshake_token_is_reusable(
        token, created + ttl + 1, lambda _h: False, ttl, None,
    ), "an already-expired token was reused"


def test_reuse_is_refused_for_a_token_minted_ahead_of_now():
    """Guard 3 — minted under a clock since set back.

    Such a token is *not yet valid* on the clock we judge it on, so handing
    it back delivers authority the next request cannot use. K-21's set-back
    arm is where this shows up.
    """
    token = _token(5_000, 5_000 + DEFAULT_HANDSHAKE_TTL_MS)
    assert not _handshake_token_is_reusable(
        token, 1_000, lambda _h: False, DEFAULT_HANDSHAKE_TTL_MS, None,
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
