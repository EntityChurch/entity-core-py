"""Core ``-C`` Amendment 7 (section 13), row 64: the peer's own act ends at the root.

Section 13.1 (A-64-1 (1), security): *"The peer's own act is the dispatch the
peer makes. Every sub-dispatch beneath it is made by a handler, and runs under
§5.2 state (b), the dispatching handler's authority, as any other sub-dispatch
does."* Core §6.8: *"WHICH authority the handler-level check runs against is
selected by WHETHER THE ACCESS SERVES A LIVE CALLER'S REQUEST, never by who
initiated the chain"*. Section 13.1's proposed §6.8 row 3 text: a peer-root
dispatch is *"the dispatch the peer itself makes, and no other. A sub-dispatch
a handler makes beneath it, a handler the peer started included, is not one:
it is §5.2 state (b)"*.

⛔ py carried the peer's own act down the whole chain: the dispatcher closure
seeded ``origin=PEER`` into every sub-dispatch whose initiator presented
nothing, and ``Peer._dispatch_local_execute`` then handed the child no
capability, so every handler-side check beneath a peer-root dispatch was
skipped. Any handler the peer started (a timer, a hook, work at startup)
sub-dispatched with root authority.

Section 13.2 (A-64-1 (2)): the sub-dispatch's authority is *"the capability the
dispatching handler supplied, else its grant (§5.2, state (b)); never the
propagated caller capability (§6.8)"*.

Section 13.3's two arms, in process, with go's names:

- **(b) supplied** — a handler whose grant does not cover a revocation path,
  serving a caller whose verified capability does, sub-dispatches ``revoke``
  supplying that caller's capability → ``200`` and a marker; control,
  supplying nothing → ``403 capability_denied``.
- **(c) beneath the root** — a handler the peer started itself (a peer-root
  dispatch), whose grant does not cover a revocation path, sub-dispatches
  ``revoke`` of that path → ``403 capability_denied``; control, the peer's own
  ``revoke`` of the same path made directly → ``200`` (row 63).

And §6.8 row 3, *"no check"*: a peer-root dispatch presenting no capability
is not refused ``403`` at dispatch (go ``-10-b`` section 3 item 1 found its
own was).

Every row runs through the peer's real dispatcher: a peer-root dispatch is
``Peer._dispatch_local_execute`` with ``origin=PEER`` and no principal; a
sub-dispatch is a handler's ``ctx.execute`` through the closure the
dispatcher hands it.
"""

from __future__ import annotations

import time
from typing import Any

import pytest

from entity_core.capability.token import CapabilityScope, Grant
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import DispatchOrigin, HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_handlers.capability import CAPABILITY_HANDLER_PATTERN

REVOCATIONS = "system/capability/revocations/*"

SEEN: list[HandlerContext] = []


async def _started(path, operation, params, ctx):  # noqa: ARG001
    """A handler the peer starts (a timer's, a hook's). ``revoke``
    sub-dispatches capability ``revoke`` of the token in ``params``;
    ``nest`` sub-dispatches to itself once more; anything else records."""
    SEEN.append(ctx)
    data = params.get("data", params)
    if operation == "revoke":
        result = await ctx.execute(
            f"entity://{ctx.local_peer_id}/{CAPABILITY_HANDLER_PATTERN}",
            "revoke", {"data": {"token": data["token"]}},
        )
        return {"status": result.status, "result": {"code": result.code}}
    if operation == "nest":
        inner = await ctx.execute(
            f"entity://{ctx.local_peer_id}/app/started/inner", "look", {},
        )
        return {"status": inner.status, "result": None}
    return {"status": 200, "result": None}


def _scope(handler: str, op: str, resource: str) -> Grant:
    return Grant(
        handlers=CapabilityScope(include=[handler]),
        resources=CapabilityScope(include=[resource]),
        operations=CapabilityScope(include=[op]),
    )


def _peer(*grant: Grant):
    SEEN.clear()
    return (
        PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers()
        .with_handler("app/started/*", _started, name="started", internal_scope=list(grant))
        .build()
    )


#: The started handler's grant reaches itself and capability ``revoke``, but
#: covers no revocation marker.
NARROW = (
    _scope("app/started/*", "*", "*"),
    _scope(CAPABILITY_HANDLER_PATTERN, "revoke", "app/only/*"),
)
#: The same, covering the markers.
COVERING = (
    _scope("app/started/*", "*", "*"),
    _scope(CAPABILITY_HANDLER_PATTERN, "revoke", REVOCATIONS),
)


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


def _marker(peer, token: bytes) -> Entity | None:
    tree = peer.entity_tree
    h = tree.get(tree.normalize_uri(f"system/capability/revocations/{token.hex()}"))
    return None if h is None else peer.content_store.get(h)


async def _peer_root(peer, path: str, op: str, data: dict[str, Any]):
    """The dispatch the peer itself makes: no capability, marked PEER."""
    return await peer._dispatch_local_execute(
        f"entity://{peer.peer_id}/{path}", op, {"data": data}, {}, None, None,
        origin=DispatchOrigin.PEER,
    )


def _cap_uri(peer) -> str:
    return f"entity://{peer.peer_id}/{CAPABILITY_HANDLER_PATTERN}"


# ---------------------------------------------------------------------------
# Arm (c): beneath the root
# ---------------------------------------------------------------------------


class TestRow64cAHandlerThePeerStartedIsCheckedBeneathTheRoot:
    """go: ``TestPost084CAm7Row64c_AHandlerThePeerStartedIsCheckedBeneathTheRoot``."""

    @pytest.mark.asyncio
    async def test_its_sub_dispatch_is_judged_under_its_grant(self):
        peer = _peer(*NARROW)
        token = b"\x00" + b"\x7c" * 32
        result = await _peer_root(peer, "app/started/timer", "revoke", {"token": token})
        assert (result.status, (result.result or {}).get("code")) == (
            403, "capability_denied",
        ), (
            "a handler the peer started sub-dispatched revoke of a path its "
            "grant does not cover and was not checked: the peer's own act was "
            f"carried beneath the root (core -C Am. 7 section 13.1) — {result}"
        )
        assert _marker(peer, token) is None

    @pytest.mark.asyncio
    async def test_control_its_grant_covering_the_marker_revokes(self):
        """The check that refused above reads the started handler's grant."""
        peer = _peer(*COVERING)
        token = b"\x00" + b"\x7d" * 32
        result = await _peer_root(peer, "app/started/timer", "revoke", {"token": token})
        assert result.status == 200, result
        assert _marker(peer, token) is not None

    @pytest.mark.asyncio
    async def test_control_the_peers_own_revoke_made_directly_revokes(self):
        """Row 63, the arm's control: the root itself is the peer's own act."""
        peer = _peer(*NARROW)
        token = b"\x00" + b"\x7e" * 32
        result = await _peer_root(peer, CAPABILITY_HANDLER_PATTERN, "revoke", {"token": token})
        assert result.status == 200, result
        assert _marker(peer, token) is not None

    @pytest.mark.asyncio
    async def test_only_the_root_context_is_the_peers_own(self):
        peer = _peer(*NARROW)
        result = await _peer_root(peer, "app/started/timer", "nest", {})
        assert result.status == 200, result
        root, child = SEEN
        assert root.peer_own_act()
        assert root.caller_capability == {}
        assert not child.peer_own_act()
        assert child.origin == DispatchOrigin.REQUEST
        assert child.caller_capability == root.handler_grant
        assert child.caller_capability_hash == _hash(root.handler_grant)


class TestPeerRootIsNotRefusedAtDispatch:
    """§6.8 row 3: a peer-root dispatch is judged by *"no check"*. go found a
    real peer-root dispatch with no capability refused ``403`` (``-10-b``
    section 3 item 1); py's handler-scope check did the same, on the empty
    capability."""

    @pytest.mark.asyncio
    async def test_a_peer_root_dispatch_with_no_capability_reaches_the_handler(self):
        peer = _peer(*NARROW)
        result = await _peer_root(peer, "app/started/timer", "look", {})
        assert result.status == 200, result
        assert len(SEEN) == 1 and SEEN[0].peer_own_act()

    @pytest.mark.asyncio
    async def test_control_a_callers_request_with_no_capability_is_refused(self):
        peer = _peer(*NARROW)
        result = await peer._dispatch_local_execute(
            f"entity://{peer.peer_id}/app/started/timer", "look", {}, {}, None, None,
        )
        assert (result.status, result.code) == (403, "capability_denied"), result
        assert SEEN == []


# ---------------------------------------------------------------------------
# Arm (b): a capability the deputy supplies
# ---------------------------------------------------------------------------


def _deputy(peer, *, caller: dict[str, Any], grant: dict[str, Any]) -> HandlerContext:
    """A handler serving a verified caller ``caller``, its own grant
    ``grant``, wired to the peer's dispatcher as the wire entry wires it."""
    return HandlerContext(
        local_peer_id=peer.peer_id, remote_peer_id=peer.peer_id,
        handler_grant=grant, caller_capability=caller,
        caller_capability_hash=_hash(caller),
        origin=DispatchOrigin.REQUEST, emit_pathway=peer.emit_pathway,
        keypair=peer.keypair,
        _execute_dispatcher=peer._make_execute_dispatcher(caller, peer.peer_id, None),
    )


class TestRow64bACapabilityTheDeputySuppliesIsTheSubDispatchsAuthority:
    """go: ``TestPost084CAm7Row64b_ACapabilityTheDeputySuppliesIsTheSubDispatchsAuthority``."""

    @pytest.mark.asyncio
    async def test_supplying_the_callers_capability_revokes(self):
        peer = _peer(*NARROW)
        token = b"\x00" + b"\x7b" * 32
        caller = _token(peer, _entry(CAPABILITY_HANDLER_PATTERN, "revoke", REVOCATIONS))
        grant = _token(peer, _entry(CAPABILITY_HANDLER_PATTERN, "revoke", "app/only/*"))
        ctx = _deputy(peer, caller=caller, grant=grant)
        result = await ctx.execute_with_capability(
            _cap_uri(peer), "revoke", {"data": {"token": token}},
            capability_data=ctx.caller_capability,
        )
        assert result.status == 200, result
        assert _marker(peer, token) is not None

    @pytest.mark.asyncio
    async def test_control_supplying_nothing_is_capability_denied(self):
        peer = _peer(*NARROW)
        token = b"\x00" + b"\x7a" * 32
        caller = _token(peer, _entry(CAPABILITY_HANDLER_PATTERN, "revoke", REVOCATIONS))
        grant = _token(peer, _entry(CAPABILITY_HANDLER_PATTERN, "revoke", "app/only/*"))
        result = await _deputy(peer, caller=caller, grant=grant).execute(
            _cap_uri(peer), "revoke", {"data": {"token": token}},
        )
        assert (result.status, result.code) == (403, "capability_denied"), result
        assert _marker(peer, token) is None
