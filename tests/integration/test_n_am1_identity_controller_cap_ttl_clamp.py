"""Core post-0.8.4 ``-N`` Amendment 1 §10.5 at IDENTITY: a controller cap lives
within the least ``max_delegation_ttl`` of the chain its record was minted
under, and reuse never re-clamps (A-64-1 (4)).

``PROPOSAL-POST-0.8.4-N-A-MINT-AT-A-CALLER-S-REQUEST-PASSES-ON-NO-MORE-THAN-
THE-CAPABILITY-COULD`` Amendment 1 §10.5: *"Under a ``max_delegation_ttl``,
what is minted lives within it binds every holder's authority an extension
mints at a caller's request ... Where an extension reuses a held authority
instead of minting again, the same terms are the terms the caller sets
(grants, grantee, link); an authority still within its own clamped bound is
reused, never re-clamped."* A controller cap is held by the controller, so it
is the child; the record (``peer_config``) is not held, so the cap stands where
a child of the record's ``minted_under`` leaf stands (§10.2).

*Still within its own bound* is read as entity-core-go reads it (``-10-b`` §3
item 2(a)): unmarked, not expired, and ``expires_at`` **equal** to the clamp
computed at the cap's own ``created_at``. A cap minted under an earlier,
shorter ceiling is therefore not reused once the ceiling moves (EXTENSION-
IDENTITY §7.10's renewal), and a cap minted before the clamp is not reused
once it binds.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

from entity_core.capability.delegation import MintCarry
from entity_core.peer.extensions import ExtensionContext
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_handlers.attestation import make_attestation
from entity_handlers.identity import (
    FUNCTION_CONTROLLER,
    KIND_IDENTITY_CERT,
    MODE_PUBLIC,
    IdentityExtension,
    _controller_cap_within_its_own_bound,
    cert_public_path,
    identity_handler,
)
from tests.identity_round_helpers import (
    bind_peer,
    cert,
    handler_ctx,
    make_ctx,
    quorum,
    signer,
)

_GRANT = {
    "handlers": {"include": ["system/tree"]},
    "operations": {"include": ["get"]},
    "resources": {"include": ["app/*"]},
}
_TTL = 60_000
_DAY = 86_400_000


class _Clock:
    """``time.time`` held at one instant until moved."""

    def __init__(self) -> None:
        self.ms = int(time.time() * 1000)

    def __call__(self) -> float:
        return self.ms / 1000


class _World:
    def __init__(self, seed: int) -> None:
        self.ctx = make_ctx()
        q_kp, q_h = signer(seed)
        bind_peer(self.ctx.pathway, q_kp)
        self.q = quorum(self.ctx.pathway, [q_h], 1, salt=seed)
        c_kp, self.c = signer(seed + 1)
        bind_peer(self.ctx.pathway, c_kp)
        probe = make_attestation(
            attesting=self.q, attested=self.c,
            properties={"kind": KIND_IDENTITY_CERT,
                        "function": FUNCTION_CONTROLLER, "mode": MODE_PUBLIC},
        )
        cert(
            self.ctx.pathway, attesting=self.q, attested=self.c,
            function=FUNCTION_CONTROLLER, mode=MODE_PUBLIC,
            path=cert_public_path(probe.compute_hash()),
            signers=[(q_kp, q_h)],
        )
        IdentityExtension().initialize(ExtensionContext(
            keypair=self.ctx.keypair, emit_pathway=self.ctx.pathway,
        ))

    def leaf(self, now_ms: int, caveats: dict[str, Any] | None) -> Entity:
        """A self-delegated link, expiring a day after ``now_ms``."""
        me = create_identity_entity(self.ctx.keypair)
        self.ctx.pathway.content_store.put(me)
        data: dict[str, Any] = {
            "grants": [_GRANT],
            "granter": me.compute_hash(),
            "grantee": me.compute_hash(),
            "created_at": now_ms - 1_000,
            "expires_at": now_ms + _DAY,
        }
        if caveats is not None:
            data["delegation_caveats"] = caveats
        token = Entity(type="system/capability/token", data=data)
        self.ctx.pathway.content_store.put(token)
        return token

    def configure(self, presenting: Entity) -> dict:
        hc = handler_ctx(self.ctx)
        hc.caller_capability = presenting.data
        hc.caller_capability_hash = presenting.compute_hash()
        hc.caller_capability_granter_peer_id = self.ctx.keypair.peer_id
        return asyncio.run(identity_handler(
            "system/identity", "configure",
            {"data": {"trusts_quorum": self.q, "controller_grants": [_GRANT]}},
            hc,
        ))

    def mint(self, presenting: Entity) -> Entity:
        result = self.configure(presenting)
        assert result["status"] == 200, result
        tree = self.ctx.pathway.entity_tree
        bound = tree.get(tree.normalize_uri(
            f"system/capability/grants/identity/peer-to-controller/{self.c.hex()}",
        ))
        assert bound is not None, "no controller cap bound"
        return self.ctx.pathway.content_store.get(bound)


def test_the_controller_cap_lives_within_the_least_ttl(monkeypatch) -> None:
    clock = _Clock()
    monkeypatch.setattr(time, "time", clock)
    w = _World(10_500)
    cap = w.mint(w.leaf(clock.ms, {"max_delegation_ttl": _TTL})).data
    assert cap["expires_at"] == cap["created_at"] + _TTL, (
        "a controller cap is held by the controller, so -N's clamp binds it "
        "(-N Am. 1 §10.5; A-64-1 (4))"
    )
    assert "delegation_caveats" not in cap, "the ttl clamps; it is not carried"


def test_control_without_caveats_the_cap_ends_with_its_record(monkeypatch) -> None:
    clock = _Clock()
    monkeypatch.setattr(time, "time", clock)
    w = _World(10_510)
    leaf = w.leaf(clock.ms, None)
    cap = w.mint(leaf).data
    assert cap["expires_at"] == leaf.data["expires_at"]


def test_a_cap_within_its_own_bound_is_reused_never_re_clamped(monkeypatch) -> None:
    clock = _Clock()
    monkeypatch.setattr(time, "time", clock)
    w = _World(10_520)
    leaf = w.leaf(clock.ms, {"max_delegation_ttl": _TTL})
    first = w.mint(leaf)
    clock.ms += _TTL // 2
    second = w.mint(leaf)
    assert second.compute_hash() == first.compute_hash(), (
        "the same terms (grants, grantee, link) under a cap still within its "
        "own clamped bound: reused, never re-clamped to the new mint time"
    )


def test_a_cap_past_its_own_bound_is_minted_afresh(monkeypatch) -> None:
    clock = _Clock()
    monkeypatch.setattr(time, "time", clock)
    w = _World(10_530)
    leaf = w.leaf(clock.ms, {"max_delegation_ttl": _TTL})
    first = w.mint(leaf)
    clock.ms += _TTL + 1
    second = w.mint(leaf)
    assert second.compute_hash() != first.compute_hash(), (
        "an expired cap was handed back as the cap already granted"
    )
    assert second.data["expires_at"] == clock.ms + _TTL


class TestWithinItsOwnBoundIsEquality:
    """go's reading, `-10-b` §3 item 2(a): ``expires_at`` equal to the clamp
    at the cap's own ``created_at``. A ``≤`` reading would reuse a cap minted
    under a shorter ceiling after the ceiling moved."""

    _CREATED = 1_800_000_000_000

    def _cap(self, expires_at: int | None) -> dict[str, Any]:
        data: dict[str, Any] = {"created_at": self._CREATED}
        if expires_at is not None:
            data["expires_at"] = expires_at
        return data

    def test_the_clamp_at_its_own_created_at_is_within(self) -> None:
        carry = MintCarry(ttl=_TTL)
        cap = self._cap(self._CREATED + _TTL)
        assert _controller_cap_within_its_own_bound(
            cap, self._CREATED + _DAY, carry, self._CREATED + 1,
        )

    def test_a_shorter_ceiling_since_moved_is_not(self) -> None:
        """Minted when the ceiling was 30 s out; the ceiling is now a day."""
        carry = MintCarry(ttl=_TTL)
        cap = self._cap(self._CREATED + 30_000)
        assert not _controller_cap_within_its_own_bound(
            cap, self._CREATED + _DAY, carry, self._CREATED + 1,
        )

    def test_a_cap_minted_before_the_clamp_bound_is_not(self) -> None:
        cap = self._cap(self._CREATED + _DAY)
        assert not _controller_cap_within_its_own_bound(
            cap, self._CREATED + _DAY, MintCarry(ttl=_TTL), self._CREATED + 1,
        )

    def test_no_ceiling_and_no_ttl_is_no_expires_at(self) -> None:
        assert _controller_cap_within_its_own_bound(
            self._cap(None), None, None, self._CREATED + 1,
        )
        assert not _controller_cap_within_its_own_bound(
            self._cap(self._CREATED + _DAY), None, None, self._CREATED + 1,
        )

    def test_an_expired_cap_is_not(self) -> None:
        carry = MintCarry(ttl=_TTL)
        cap = self._cap(self._CREATED + _TTL)
        assert not _controller_cap_within_its_own_bound(
            cap, self._CREATED + _DAY, carry, self._CREATED + _TTL,
        )


class TestAChainThatLeavesNoLifetimeRefusesConfigureUpFront:
    """ROLE Am. 1 §8.4 (G-10j-5, arch `-10-t`): `configure` under a presented
    chain whose least `max_delegation_ttl` is zero can mint nothing usable, so
    it is refused before its first write — `403 capability_expired`, go
    `-11-b` §1.1's code — and empty `controller_grants` do not escape it: a
    controller cap is minted per controller whatever its grants."""

    def _configure(self, w: _World, presenting: Entity, grants: list) -> dict:
        hc = handler_ctx(w.ctx)
        hc.caller_capability = presenting.data
        hc.caller_capability_hash = presenting.compute_hash()
        hc.caller_capability_granter_peer_id = w.ctx.keypair.peer_id
        return asyncio.run(identity_handler(
            "system/identity", "configure",
            {"data": {"trusts_quorum": w.q, "controller_grants": grants}},
            hc,
        ))

    def _nothing_stored(self, w: _World) -> None:
        tree = w.ctx.pathway.entity_tree
        assert tree.get(tree.normalize_uri("system/identity/peer-config")) is None
        assert tree.list_prefix(tree.normalize_uri(
            "system/capability/grants/identity/peer-to-controller/",
        )) == []

    def test_a_zero_ttl_chain_is_refused_and_stores_nothing(self) -> None:
        w = _World(91_000)
        now = int(time.time() * 1000)
        res = self._configure(w, w.leaf(now, {"max_delegation_ttl": 0}), [_GRANT])
        assert (res["status"], res["result"]["data"]["code"]) == (403, "capability_expired"), res
        self._nothing_stored(w)

    def test_empty_controller_grants_do_not_escape_it(self) -> None:
        w = _World(91_010)
        now = int(time.time() * 1000)
        res = self._configure(w, w.leaf(now, {"max_delegation_ttl": 0}), [])
        assert (res["status"], res["result"]["data"]["code"]) == (403, "capability_expired"), res
        self._nothing_stored(w)

    def test_control_a_positive_ttl_configures(self) -> None:
        w = _World(91_020)
        now = int(time.time() * 1000)
        res = self._configure(w, w.leaf(now, {"max_delegation_ttl": _TTL}), [_GRANT])
        assert res["status"] == 200, res
