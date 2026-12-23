"""Core post-0.8.4 ``-N`` rule 4 at ROLE, and ROLE §5.3's ``role.ttl``.

``PROPOSAL-POST-0.8.4-N-A-MINT-AT-A-CALLER-S-REQUEST-PASSES-ON-NO-MORE-THAN-
THE-CAPABILITY-COULD`` Amendment 1 §10.5, *"Who asked decides where a mint
stands"*: *"A mint at a caller's request stands as a child of the caller's
presented leaf, whichever handler makes it ... The handler's own grant bounds
such a mint as every access the handler makes is bounded (§6.8); it does not
position it."* A role-derived token is a root minted at the assigner's request
(ROLE §5.1, §5.3 item 4, RL2), so ``assign`` and ``re-derive`` are judged as a
delegation from the caller's presented leaf (R-A6):

- a caveat of that chain that forbids a child refuses ``403
  capability_denied`` before RL2, and nothing is written;
- the token carries the ``max_delegation_depth`` that remains, and lives
  within the chain's least ``max_delegation_ttl``.

Where the amendment is silent, these rows build entity-core-go's readings
(``-10-b`` §3 item 2 (b)–(d)): ``re-derive`` under a denying chain is refused
up front; ``define``'s cascade skips every assignee, who keeps T_old; a
re-derived token stands under the re-deriver's leaf.

ROLE §5.3: *"``role.ttl`` is a duration, and an unrepresentable one is
DROPPED"* — entity-core-go's ``-10-b`` §5 item 2 read it as an absolute time
(a role with ``ttl: 60000`` minted tokens that expired in 1970), and R-A5
(Amendment 1 §10.3) drops an overflowing bound.
"""

from __future__ import annotations

import asyncio
import hashlib
import time
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitContext, EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_handlers.role import (
    ROLE_TYPE,
    role_assignment_path,
    role_definition_path,
    role_derived_token_path,
    role_handler,
)

_ALL = [{
    "handlers": {"include": ["*"]},
    "resources": {"include": ["*"]},
    "operations": {"include": ["*"]},
}]
_TTL = 60_000
_DAY = 86_400_000


@pytest.fixture
def clock(monkeypatch):
    """``time.time`` held at one instant until moved."""

    class _Clock:
        ms = int(time.time() * 1000)

        def __call__(self) -> float:
            return self.ms / 1000

    c = _Clock()
    monkeypatch.setattr(time, "time", c)
    return c


def _hex(seed: str) -> str:
    return "00" + hashlib.sha256(seed.encode()).hexdigest()


class _Rig:
    def __init__(self) -> None:
        kp = Keypair.generate()
        self.pathway = EmitPathway(ContentStore(), EntityTree(kp.peer_id))
        self.ctx = HandlerContext(
            local_peer_id=kp.peer_id,
            remote_peer_id=kp.peer_id,
            handler_grant={"grants": _ALL},
            caller_capability={"grants": _ALL},
            emit_pathway=self.pathway,
            handler_pattern="system/role",
            keypair=kp,
        )

    def present(self, **extra: Any) -> None:
        """The caller presents a leaf carrying ``extra`` (caveats, expiry)."""
        self.ctx.caller_capability = {"grants": _ALL, **extra}

    def define_raw(self, role: str, *, metadata: dict[str, Any] | None = None) -> None:
        data: dict[str, Any] = {"name": role, "grants": _ALL}
        if metadata is not None:
            data["metadata"] = metadata
        self.pathway.emit(
            role_definition_path("ctx", role), Entity(type=ROLE_TYPE, data=data),
            EmitContext.bootstrap(),
        )

    def call(self, path: str, op: str, data: dict[str, Any]) -> dict[str, Any]:
        self.ctx.resource_targets = [path]
        return asyncio.run(role_handler(path, op, {"data": data}, self.ctx))

    def assign(self, who: str, role: str = "member") -> dict[str, Any]:
        return self.call(role_assignment_path("ctx", _hex(who), role), "assign", {"role": role})

    def re_derive(self, role: str = "member") -> dict[str, Any]:
        return self.call(role_definition_path("ctx", role), "re-derive", {"role": role})

    def define(self, role: str = "member") -> dict[str, Any]:
        return self.call(role_definition_path("ctx", role), "define", {"grants": _ALL})

    def token(self, h: bytes) -> dict[str, Any]:
        return self.pathway.content_store.get(h).data

    def bound(self, who: str, h: bytes) -> bool:
        return self.pathway.entity_tree.get(
            role_derived_token_path("ctx", _hex(who), h),
        ) is not None

    def assigned(self, who: str, role: str = "member") -> bool:
        return self.pathway.entity_tree.get(
            role_assignment_path("ctx", _hex(who), role),
        ) is not None


def _code(result: dict[str, Any]) -> tuple[int, Any]:
    return result["status"], result["result"]["data"].get("code")


def _minted(result: dict[str, Any]) -> bytes:
    assert result["status"] == 200, result
    return result["result"]["data"]["derived_tokens"][0]


# ---------------------------------------------------------------------------
# assign — R-A6
# ---------------------------------------------------------------------------


class TestAssignIsADelegationFromTheCallersLeaf:
    def test_no_delegation_refuses_and_writes_nothing(self) -> None:
        rig = _Rig()
        rig.define_raw("member")
        rig.present(delegation_caveats={"no_delegation": True})
        assert _code(rig.assign("bob")) == (403, "capability_denied")
        assert not rig.assigned("bob"), "the assignment was written anyway"

    def test_capability_denied_is_judged_before_rl2(self) -> None:
        """Rule 4 runs *"before rule 1"*: a caller whose chain denies AND
        whose grants do not cover the role answers the rule-4 code."""
        rig = _Rig()
        rig.define_raw("member")
        rig.ctx.caller_capability = {
            "grants": [{"handlers": {"include": ["system/tree"]},
                        "resources": {"include": ["x/*"]},
                        "operations": {"include": ["get"]}}],
            "delegation_caveats": {"no_delegation": True},
        }
        assert _code(rig.assign("bob")) == (403, "capability_denied")

    def test_the_token_carries_the_depth_that_remains(self) -> None:
        rig = _Rig()
        rig.define_raw("member")
        rig.present(delegation_caveats={"max_delegation_depth": 2})
        token = rig.token(_minted(rig.assign("bob")))
        assert token.get("delegation_caveats") == {"max_delegation_depth": 1}

    def test_the_token_lives_within_the_least_ttl(self, clock) -> None:
        rig = _Rig()
        rig.define_raw("member")
        rig.present(
            delegation_caveats={"max_delegation_ttl": _TTL},
            expires_at=clock.ms + _DAY,
        )
        token = rig.token(_minted(rig.assign("bob")))
        assert token["created_at"] == clock.ms
        assert token["expires_at"] == token["created_at"] + _TTL
        assert "delegation_caveats" not in token, "the ttl clamps; it is not carried"

    def test_control_an_uncaveated_leaf_carries_nothing(self, clock) -> None:
        rig = _Rig()
        rig.define_raw("member")
        rig.present(expires_at=clock.ms + _DAY)
        token = rig.token(_minted(rig.assign("bob")))
        assert "delegation_caveats" not in token
        assert token["expires_at"] == clock.ms + _DAY


# ---------------------------------------------------------------------------
# re-derive — go's readings (b) and (d)
# ---------------------------------------------------------------------------


class TestReDerive:
    def test_under_a_denying_chain_is_refused_up_front(self) -> None:
        """go (b): refused ``403 capability_denied`` before the cascade
        touches anything; T_old stays bound."""
        rig = _Rig()
        rig.define_raw("member")
        t_old = _minted(rig.assign("bob"))
        rig.present(delegation_caveats={"no_delegation": True})
        assert _code(rig.re_derive()) == (403, "capability_denied")
        assert rig.bound("bob", t_old)

    def test_the_new_token_stands_under_the_re_derivers_leaf(self, clock) -> None:
        """go (d): the assigner's chain is not kept, so T_new is judged
        under the re-deriver's presented leaf."""
        rig = _Rig()
        rig.define_raw("member")
        t_old = _minted(rig.assign("bob"))
        rig.present(
            delegation_caveats={"max_delegation_depth": 3, "max_delegation_ttl": _TTL},
            expires_at=clock.ms + _DAY,
        )
        result = rig.re_derive()
        assert result["status"] == 200, result
        t_new = result["result"]["data"]["new_token_hashes"][0]
        token = rig.token(t_new)
        assert token.get("delegation_caveats") == {"max_delegation_depth": 2}
        assert token["expires_at"] == token["created_at"] + _TTL
        assert not rig.bound("bob", t_old)


# ---------------------------------------------------------------------------
# define's cascade — go's reading (c)
# ---------------------------------------------------------------------------


class TestDefineCascade:
    def test_under_a_denying_chain_the_definition_is_written_and_assignees_keep_t_old(
        self,
    ) -> None:
        rig = _Rig()
        rig.define_raw("member")
        t_old = _minted(rig.assign("bob"))
        rig.present(delegation_caveats={"no_delegation": True})
        result = rig.define()
        assert result["status"] == 200, result
        assert result["result"]["data"]["re_derived_count"] == 0
        assert rig.bound("bob", t_old), "T_old was revoked with no T_new to replace it"

    def test_the_cascade_carries_the_definers_depth(self) -> None:
        rig = _Rig()
        rig.define_raw("member")
        _minted(rig.assign("bob"))
        rig.present(delegation_caveats={"max_delegation_depth": 2})
        result = rig.define()
        assert result["status"] == 200, result
        assert result["result"]["data"]["re_derived_count"] == 1
        link_prefix = rig.pathway.entity_tree.normalize_uri(
            f"system/capability/grants/role-derived/ctx/{_hex('bob')}/",
        )
        tokens = [
            rig.token(rig.pathway.entity_tree.get(uri))
            for uri in rig.pathway.entity_tree.list_prefix(link_prefix)
        ]
        assert [t.get("delegation_caveats") for t in tokens] == [
            {"max_delegation_depth": 1},
        ]


# ---------------------------------------------------------------------------
# role.ttl — a duration, dropped when unrepresentable
# ---------------------------------------------------------------------------


class TestRoleTtl:
    def test_role_ttl_is_a_duration_from_the_mint(self, clock) -> None:
        """go's defect 2 (``-10-b`` §5): read as an absolute time, ``ttl:
        60000`` minted tokens that expired in 1970."""
        rig = _Rig()
        rig.define_raw("member", metadata={"ttl": _TTL})
        token = rig.token(_minted(rig.assign("bob")))
        assert token["expires_at"] == token["created_at"] + _TTL

    def test_role_ttl_is_a_duration_at_re_derive(self, clock) -> None:
        rig = _Rig()
        rig.define_raw("member", metadata={"ttl": _TTL})
        _minted(rig.assign("bob"))
        clock.ms += 1_000
        result = rig.re_derive()
        token = rig.token(result["result"]["data"]["new_token_hashes"][0])
        assert token["created_at"] == clock.ms
        assert token["expires_at"] == clock.ms + _TTL

    def test_an_unrepresentable_role_ttl_drops_out(self) -> None:
        """ROLE §5.3 and R-A5: the term is absent, never wrapped, saturated
        or carried as a bignum; with no other term the token has no
        ``expires_at``."""
        rig = _Rig()
        rig.define_raw("member", metadata={"ttl": (1 << 64) - 1})
        token = rig.token(_minted(rig.assign("bob")))
        assert "expires_at" not in token, token.get("expires_at")

    def test_an_unrepresentable_role_ttl_leaves_the_other_terms(self, clock) -> None:
        rig = _Rig()
        rig.define_raw("member", metadata={"ttl": (1 << 64) - 1})
        rig.present(expires_at=clock.ms + _DAY)
        token = rig.token(_minted(rig.assign("bob")))
        assert token["expires_at"] == clock.ms + _DAY

    def test_a_negative_role_ttl_is_no_duration(self) -> None:
        """A duration is a ``primitive/uint``: a negative ``ttl`` is no term
        (as entity-core-go's uint decode reads it), never a token born
        expired."""
        rig = _Rig()
        rig.define_raw("member", metadata={"ttl": -_TTL})
        token = rig.token(_minted(rig.assign("bob")))
        assert "expires_at" not in token, token.get("expires_at")
