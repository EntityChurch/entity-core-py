"""Core ``-C`` Amendment 6 rows 63 and 64: whose authority a sub-dispatch's checks read.

**Row 64 (security).** *"Every check the serving handler runs at an in-process
sub-dispatch is judged under the sub-dispatch's authority: §5.2 state (b), the
dispatching handler's grant, and never the propagated caller capability."*
§6.8: *"An implementation MUST NOT fall back to the propagated caller
capability to authorize a sub-dispatch that the executing handler's own grant
does not permit — doing so is a confused-deputy escalation."*

⛔ py handed the child ``caller_capability = propagated_caller_capability``
whenever one was present, and the dispatcher closure seeds one at every nested
dispatch. So a handler whose grant does not cover a path, serving a caller
whose capability does, sub-dispatched ``revoke`` / ``configure`` (and every
other operation whose serving handler checks a path) with its CALLER's
authority. Wire-invisible: *"both readings produce a well-formed response and
differ only in which authority was consulted."* The fix is where the child
context is built (``Peer._dispatch_local_execute``), not at each check.

The check set's row, in process (until B-479 lets a wire row drive it): a
handler whose grant does not cover a revocation path, serving a caller whose
capability does, sub-dispatches ``revoke`` of that path → ``403
capability_denied``; the control, the handler's grant covers it → ``200``.

**Row 63.** *"A dispatch that is the peer's own act (§5.2) is not a null
capability, and passes this check."* py refused the peer's own ``revoke``
``403`` (SA-PY-154). Its control: a sub-dispatch whose parent holds no handler
grant and presents nothing (§5.2 (c)) → ``403 capability_denied``.

Every row goes through the peer's real dispatcher: ``_make_execute_dispatcher``
seeded as the wire entry seeds it, and ``_dispatch_local_execute``.
"""

from __future__ import annotations

import time
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import DispatchOrigin, HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_handlers.capability import CAPABILITY_HANDLER_PATTERN

REVOCATIONS = "system/capability/revocations/*"
POLICY = "system/capability/policy/*"
READ = {
    "handlers": {"include": ["system/tree"]},
    "resources": {"include": ["app/*"]},
    "operations": {"include": ["get"]},
}


def _entry(handler: str, op: str, resource: str) -> dict[str, Any]:
    return {
        "handlers": {"include": [handler]},
        "resources": {"include": [resource]},
        "operations": {"include": [op]},
    }


def _token(peer, *entries: dict[str, Any]) -> dict[str, Any]:
    """A capability this peer granted itself, live for an hour."""
    me = create_identity_entity(peer.keypair)
    peer.content_store.put(me)
    now = int(time.time() * 1000)
    return {
        "grants": list(entries),
        "granter": me.compute_hash(),
        "grantee": me.compute_hash(),
        "created_at": now - 1000,
        "expires_at": now + 3_600_000,
    }


def _hash(cap: dict[str, Any]) -> bytes:
    return Entity(type="system/capability/token", data=cap).compute_hash()


def _bound(peer, path: str) -> Entity | None:
    tree = peer.entity_tree
    h = tree.get(tree.normalize_uri(path))
    return None if h is None else peer.content_store.get(h)


SPIED: list[HandlerContext] = []


async def _spy(path, operation, params, ctx):  # noqa: ARG001
    """Records the context it was handed; ``nest`` sub-dispatches once more,
    under its own grant, and answers with that sub-dispatch's status."""
    SPIED.append(ctx)
    if operation == "nest":
        inner = await ctx.execute(f"entity://{ctx.local_peer_id}/app/spy/inner", "look", {})
        return {"status": inner.status, "result": None}
    return {"status": 200, "result": None}


@pytest.fixture
def peer():
    from entity_core.capability.token import CapabilityScope, Grant

    SPIED.clear()
    # The spy's own signed grant reaches the spy, so `nest` can dispatch.
    spy_grant = Grant(
        handlers=CapabilityScope(include=["app/spy/*"]),
        resources=CapabilityScope(include=["*"]),
        operations=CapabilityScope(include=["*"]),
    )
    return (
        PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers()
        .with_handler("app/spy/*", _spy, name="spy", internal_scope=[spy_grant])
        .build()
    )


def _deputy(peer, *, caller: dict[str, Any], grant: dict[str, Any]) -> HandlerContext:
    """A handler serving a verified caller ``caller``, its own grant ``grant``,
    wired to the peer's dispatcher exactly as the wire entry wires it."""
    return HandlerContext(
        local_peer_id=peer.peer_id, remote_peer_id=peer.peer_id,
        handler_grant=grant, caller_capability=caller,
        caller_capability_hash=_hash(caller) if caller else None,
        origin=DispatchOrigin.REQUEST, emit_pathway=peer.emit_pathway,
        keypair=peer.keypair,
        _execute_dispatcher=peer._make_execute_dispatcher(caller, peer.peer_id, None),
    )


def _peers_own(peer, *, grant: dict[str, Any]) -> HandlerContext:
    """A handler running as the peer's own act — what a peer-root dispatch
    reached: no capability, marked PEER. Its sub-dispatches are not the
    peer's own (core -C Amendment 7 section 13.1)."""
    return HandlerContext(
        local_peer_id=peer.peer_id, remote_peer_id=peer.peer_id,
        handler_grant=grant, caller_capability={},
        origin=DispatchOrigin.PEER, emit_pathway=peer.emit_pathway,
        keypair=peer.keypair,
        _execute_dispatcher=peer._make_execute_dispatcher({}, None, None),
    )


def _cap_uri(peer) -> str:
    return f"entity://{peer.peer_id}/{CAPABILITY_HANDLER_PATTERN}"


# ---------------------------------------------------------------------------
# Row 64: the check set's row and its control
# ---------------------------------------------------------------------------


class TestRow64Revoke:
    """The handler's grant reaches `system/capability:revoke` at dispatch (no
    resource on the EXECUTE, so dispatch has no path to check) — the marker
    path is the serving handler's check, and it is the one that moved."""

    @pytest.mark.asyncio
    async def test_a_grant_not_covering_the_marker_is_refused_whatever_the_caller_holds(
        self, peer,
    ):
        token = b"\x00" + b"\x64" * 32
        caller = _token(peer, _entry(CAPABILITY_HANDLER_PATTERN, "revoke", REVOCATIONS))
        grant = _token(peer, _entry(CAPABILITY_HANDLER_PATTERN, "revoke", "app/only/*"))
        result = await _deputy(peer, caller=caller, grant=grant).execute(
            _cap_uri(peer), "revoke", {"data": {"token": token}},
        )
        assert (result.status, result.code) == (403, "capability_denied"), result
        assert _bound(peer, f"system/capability/revocations/{token.hex()}") is None

    @pytest.mark.asyncio
    async def test_control_a_grant_covering_the_marker_revokes(self, peer):
        token = b"\x00" + b"\x65" * 32
        caller = _token(peer, _entry(CAPABILITY_HANDLER_PATTERN, "revoke", REVOCATIONS))
        grant = _token(peer, _entry(CAPABILITY_HANDLER_PATTERN, "revoke", REVOCATIONS))
        result = await _deputy(peer, caller=caller, grant=grant).execute(
            _cap_uri(peer), "revoke", {"data": {"token": token}},
        )
        assert result.status == 200, result
        assert _bound(peer, f"system/capability/revocations/{token.hex()}") is not None

    @pytest.mark.asyncio
    async def test_a_narrow_caller_does_not_narrow_the_handlers_own_act(self, peer):
        """The other direction: the caller's capability is not a ceiling at
        the sub-dispatch either — the deputy's row-1 check of its caller is
        the deputy's to run, before it dispatches."""
        token = b"\x00" + b"\x66" * 32
        caller = _token(peer, _entry(CAPABILITY_HANDLER_PATTERN, "revoke", "app/only/*"))
        grant = _token(peer, _entry(CAPABILITY_HANDLER_PATTERN, "revoke", REVOCATIONS))
        result = await _deputy(peer, caller=caller, grant=grant).execute(
            _cap_uri(peer), "revoke", {"data": {"token": token}},
        )
        assert result.status == 200, result


class TestRow64Configure:
    @pytest.mark.asyncio
    async def test_a_grant_not_covering_the_policy_path_is_refused(self, peer):
        caller = _token(peer, READ, _entry(CAPABILITY_HANDLER_PATTERN, "configure", POLICY))
        grant = _token(peer, READ, _entry(CAPABILITY_HANDLER_PATTERN, "configure", "app/elsewhere/*"))
        result = await _deputy(peer, caller=caller, grant=grant).execute(
            _cap_uri(peer), "configure",
            {"data": {"peer_pattern": "default", "grants": [READ]}},
        )
        assert (result.status, result.code) == (403, "capability_denied"), result
        assert _bound(peer, "system/capability/policy/default") is None

    @pytest.mark.asyncio
    async def test_control_within_its_grant_it_writes_minted_under_the_grant(self, peer):
        caller = _token(peer, READ, _entry(CAPABILITY_HANDLER_PATTERN, "configure", POLICY))
        grant = _token(peer, READ, _entry(CAPABILITY_HANDLER_PATTERN, "configure", POLICY))
        result = await _deputy(peer, caller=caller, grant=grant).execute(
            _cap_uri(peer), "configure",
            {"data": {"peer_pattern": "default", "grants": [READ]}},
        )
        assert result.status == 200, result
        entry = _bound(peer, "system/capability/policy/default")
        assert entry is not None
        assert entry.data.get("minted_under") == _hash(grant)


class TestRow64AnExplicitCapabilityIsTheAuthority:
    """§5.2 (c)'s *"no explicit capability was supplied"* — a capability the
    dispatching handler supplies (compute's ``apply``, continuation
    ``resume``) is the sub-dispatch's authority, and a propagated value beside
    it is attribution only. This is the shape compute dispatched in."""

    @pytest.mark.asyncio
    async def test_the_explicit_capability_bounds_the_check_not_the_propagated_one(
        self, peer,
    ):
        token = b"\x00" + b"\x67" * 32
        wide = _token(peer, _entry(CAPABILITY_HANDLER_PATTERN, "revoke", REVOCATIONS))
        narrow = _token(peer, _entry(CAPABILITY_HANDLER_PATTERN, "revoke", "app/only/*"))
        ctx = _deputy(peer, caller=wide, grant=wide)
        result = await ctx.execute_with_capability(
            _cap_uri(peer), "revoke", {"data": {"token": token}},
            capability_data=narrow, propagated_caller_capability=wide,
        )
        assert (result.status, result.code) == (403, "capability_denied"), result
        assert _bound(peer, f"system/capability/revocations/{token.hex()}") is None

    @pytest.mark.asyncio
    async def test_control_an_explicit_capability_covering_it_revokes(self, peer):
        token = b"\x00" + b"\x68" * 32
        wide = _token(peer, _entry(CAPABILITY_HANDLER_PATTERN, "revoke", REVOCATIONS))
        narrow = _token(peer, _entry(CAPABILITY_HANDLER_PATTERN, "revoke", "app/only/*"))
        ctx = _deputy(peer, caller=narrow, grant=narrow)
        result = await ctx.execute_with_capability(
            _cap_uri(peer), "revoke", {"data": {"token": token}},
            capability_data=wide, propagated_caller_capability=narrow,
        )
        assert result.status == 200, result


# ---------------------------------------------------------------------------
# Row 64 at the construction: what the child context carries
# ---------------------------------------------------------------------------


class TestTheChildContext:
    """The ~25 handler-side checks all read ``ctx.caller_capability`` (and its
    hash and granter frame), so the property is pinned where it is made: at
    every depth the child's authority is the dispatching handler's, and the
    initiator rides for attribution alone."""

    @pytest.mark.asyncio
    async def test_the_child_is_handed_the_dispatching_handlers_grant(self, peer):
        caller = _token(peer, _entry("*", "*", "/*/*"))
        grant = _token(peer, _entry("app/spy/*", "*", "*"))
        result = await _deputy(peer, caller=caller, grant=grant).execute(
            f"entity://{peer.peer_id}/app/spy/outer", "look", {},
        )
        assert result.status == 200, result
        child = SPIED[-1]
        assert child.caller_capability == grant
        assert child.caller_capability_hash == _hash(grant)
        assert child.caller_capability_granter_peer_id == peer.peer_id
        assert child.attribution_capability_hash == _hash(caller)

    @pytest.mark.asyncio
    async def test_a_grandchild_is_handed_its_parents_grant_and_the_same_initiator(
        self, peer,
    ):
        caller = _token(peer, _entry("*", "*", "/*/*"))
        grant = _token(peer, _entry("app/spy/*", "*", "*"))
        result = await _deputy(peer, caller=caller, grant=grant).execute(
            f"entity://{peer.peer_id}/app/spy/outer", "nest", {},
        )
        assert result.status == 200, result
        assert len(SPIED) == 2
        child, grandchild = SPIED
        assert grandchild.caller_capability == child.handler_grant
        assert grandchild.caller_capability != caller
        assert grandchild.attribution_capability_hash == _hash(caller)

    @pytest.mark.asyncio
    async def test_history_attribution_still_names_the_initiator(self, peer):
        """§6.8 purpose (b): the propagated value is history's
        ``caller_capability`` — W6, recorded when it differs from the
        capability that authorized the write."""
        caller = _token(peer, _entry("*", "*", "/*/*"))
        grant = _token(peer, _entry("app/spy/*", "*", "*"))
        await _deputy(peer, caller=caller, grant=grant).execute(
            f"entity://{peer.peer_id}/app/spy/outer", "look", {},
        )
        child = SPIED[-1]
        by_caller = EmitContext.from_handler_context(child, "look")
        assert by_caller.capability == _hash(grant)
        assert by_caller.caller_capability == _hash(caller)
        by_grant = EmitContext.from_handler_grant(child, "look")
        assert by_grant.caller_capability == _hash(caller)

    @pytest.mark.asyncio
    async def test_at_an_entry_attribution_is_the_caller_and_w6_is_absent(self, peer):
        caller = _token(peer, _entry("*", "*", "/*/*"))
        ctx = _deputy(peer, caller=caller, grant=caller)
        assert ctx.attribution_capability_hash == _hash(caller)
        assert EmitContext.from_handler_context(ctx, "put").caller_capability is None

    @pytest.mark.asyncio
    async def test_beneath_the_peers_own_act_each_child_is_handed_its_parents_grant(
        self, peer,
    ):
        """Core ``-C`` Amendment 7, section 13.1: *"The peer's own act is the
        dispatch the peer makes. Every sub-dispatch beneath it is made by a
        handler, and runs under §5.2 state (b)"*. Until 2026-12-10 the peer's
        own act was carried down the chain and both contexts here presented
        nothing (``test_c_am7_row64_the_peers_own_act_ends_at_the_root.py``
        holds the arm)."""
        grant = _token(peer, _entry("app/spy/*", "*", "*"))
        result = await _peers_own(peer, grant=grant).execute(
            f"entity://{peer.peer_id}/app/spy/outer", "nest", {},
        )
        assert result.status == 200, result
        assert len(SPIED) == 2
        child, grandchild = SPIED
        assert child.caller_capability == grant
        assert grandchild.caller_capability == child.handler_grant
        for ctx in SPIED:
            assert not ctx.peer_own_act()


# ---------------------------------------------------------------------------
# Row 63: the peer's own `revoke`, and its control
# ---------------------------------------------------------------------------


class TestRow63:
    @pytest.mark.asyncio
    async def test_the_peers_own_revoke_passes_the_path_check(self, peer):
        """The peer's own ``revoke``, made directly: §6.8 row 3, *"no
        check"*. Core ``-C`` Amendment 7 section 13.3 names this row 64 arm
        (c)'s control: only the dispatch the peer makes is its own act. Until
        2026-12-10 this row made the revoke as a sub-dispatch beneath a
        handler running as the peer's own act, which is now arm (c)'s
        ``403``."""
        token = b"\x00" + b"\x63" * 32
        result = await peer._dispatch_local_execute(
            _cap_uri(peer), "revoke", {"data": {"token": token}}, {}, None, None,
            origin=DispatchOrigin.PEER,
        )
        assert result.status == 200, result
        assert _bound(peer, f"system/capability/revocations/{token.hex()}") is not None

    @pytest.mark.asyncio
    @pytest.mark.parametrize("parent", ["peers_own", "a_callers_request"])
    async def test_control_a_parent_with_no_grant_presenting_nothing_is_capability_denied(
        self, peer, parent,
    ):
        """§5.2 (c) ABSENT: *"a sub-dispatch whose parent holds no handler
        grant and for which no explicit capability was supplied. This MUST
        deny (403)"* — `capability_denied`, never a code of its own (go
        answered `missing_handler_grant`)."""
        token = b"\x00" + b"\x6c" * 32
        if parent == "peers_own":
            ctx = _peers_own(peer, grant={})
        else:
            caller = _token(peer, _entry(CAPABILITY_HANDLER_PATTERN, "revoke", REVOCATIONS))
            ctx = _deputy(peer, caller=caller, grant={})
        result = await ctx.execute(_cap_uri(peer), "revoke", {"data": {"token": token}})
        assert (result.status, result.code) == (403, "capability_denied"), result
        assert _bound(peer, f"system/capability/revocations/{token.hex()}") is None
