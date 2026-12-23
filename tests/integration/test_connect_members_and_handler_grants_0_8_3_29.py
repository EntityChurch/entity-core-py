"""§4.7 step 4, §6.8 item 1, and the two declarations that disagreed.

Three rules of `ENTITY-CORE-PROTOCOL` 0.8.3.29:

* **§4.7 step 4 / D-6** — *"a connect EXECUTE carries none of `author`,
  `capability`, `audience` and `expires_at`"*, each `400 invalid_request`,
  **after** `501` and `409` (a fifth, `once: true`, left with §4.2b at
  0.8.3.40);
* **§4.2a / D-6, the sender's half** — *"send them bare from every path"*;
* **§6.8 item 1** — dispatch with no grant is only for a compiled handler
  *"whose `requested_scope` and `internal_scope` are each absent or empty"*;
  anything else with an absent grant is `403 permission_denied`, because
  *"the refusal is what reports a broken install."*

.. rubric:: Why the order rows are the ones that matter

> *"Trap: an order row has to drive the input a wrongly placed earlier check
> would refuse. go's own tests passed with two of these out of order"*
> (keystone G-K32-1/-2).

So the `501` and `409` rows below each carry **all four forbidden members**:
a peer that evaluated step 4 first would answer `400`, and only one that
orders 2 → 3 → 4 answers `501` and `409`.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.connect import CONNECT_URI, create_connect_renew_execute
from entity_core.peer.builder import PeerBuilder
from entity_core.protocol.auth import (
    create_identity_entity,
    create_signature_entity,
)
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import Execute, ExecuteResponse
from tests.session_helpers import SessionUnderTest, open_established

PORT = 19547


@pytest.fixture
async def server_peer():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT)
    yield peer
    await peer.stop()


async def _established(keypair: Keypair) -> tuple[SessionUnderTest, dict]:
    session, response_env = await open_established("127.0.0.1", PORT, keypair)
    response = ExecuteResponse.from_entity(response_env.root)
    assert int(response.status) == 200, response.result
    token_hash = (response.result.get("data") or {}).get("token")
    capability = response_env.find_included(token_hash)
    assert capability is not None
    return session, capability


async def _send(session: SessionUnderTest, envelope: Envelope) -> tuple[int, str]:
    await session.send(envelope)
    response_env = await asyncio.wait_for(session.recv(), timeout=5)
    response = ExecuteResponse.from_entity(response_env.root)
    data = response.result.get("data", {}) if isinstance(response.result, dict) else {}
    return int(response.status), str(data.get("code", ""))


def _connect_frame(
    peer,
    author: Keypair,
    capability: dict,
    *,
    operation: str,
    carrying: dict[str, Any] | None = None,
    binding: bytes | None = None,
) -> Envelope:
    """A connect EXECUTE, optionally carrying members §4.7 forbids.

    A `renew` is the session's honest signed one (core `-E` E1), which needs
    the session's ``binding``: its params and proof, plus ``carrying``.
    """
    identity = create_identity_entity(author)
    identity_hash = identity.compute_hash()
    params = Entity(type="primitive/any", data={}).to_dict(include_hash=True)
    renew_included: list[dict[str, Any]] | None = None
    if operation == "renew":
        assert binding is not None, "a signed renew needs the session's binding"
        renew, renew_included = create_connect_renew_execute(
            author, binding, channel="ecs",
            replaces=bytes(capability["content_hash"]),
        )
        params = renew.params
    data: dict[str, Any] = {
        "request_id": f"connect-{operation}",
        "uri": f"entity://{peer.peer_id}/{CONNECT_URI}",
        "operation": operation,
        "params": params,
    }
    data.update(carrying or {})
    root = Entity(type=Execute.TYPE, data=data)
    if renew_included is not None:
        return Envelope(root=root.to_dict(include_hash=True), included=renew_included)
    signature = create_signature_entity(
        author, target_hash=root.compute_hash(),
        signer_identity_hash=identity_hash,
    )
    return Envelope(
        root=root.to_dict(include_hash=True),
        included=[
            identity.to_dict(include_hash=True),
            capability,
            signature.to_dict(include_hash=True),
        ],
    )


#: All four members §4.7 step 4 forbids, so an order row cannot pass by
#: carrying only the one its peer happens to check.
def _all_four(peer, identity_hash: bytes, capability: dict) -> dict[str, Any]:
    return {
        "author": identity_hash,
        "capability": capability["content_hash"],
        "audience": peer.peer_id,
        "expires_at": 4_102_444_800_000,
    }


@pytest.mark.asyncio
class TestAConnectExecuteCarriesNoneOfTheFive:
    """§4.7 step 4 (0.8.3.29, D-6) — and this peer IGNORED all five."""

    @pytest.mark.parametrize(
        "member",
        ["author", "capability", "audience", "expires_at"],
    )
    async def test_each_forbidden_member_is_invalid_request(
        self, server_peer, member: str,
    ):
        """⛔ Served as the session's own before this.

        *"Each binds a request to an author, and a connect operation has no
        author and no signature, so on one they are claims nobody signed;
        honouring one and ignoring it answer one input two ways."*
        """
        kp = Keypair.generate()
        session, cap = await _established(kp)
        try:
            identity_hash = create_identity_entity(kp).compute_hash()
            value = _all_four(server_peer, identity_hash, cap)[member]
            pair = await _send(session, _connect_frame(
                server_peer, kp, cap,
                operation="ping", carrying={member: value},
            ))
            assert pair == (400, "invalid_request"), (member, pair)
        finally:
            session.close()

    @pytest.mark.parametrize("operation", ["ping", "renew"])
    async def test_once_true_on_a_connect_operation_is_served(
        self, server_peer, operation,
    ):
        """0.8.3.40 took `once` out of the core: on a connect EXECUTE it is an
        unknown member and ignored (§2.10), so the operation is served.

        Until then step 4 refused it `400 invalid_request` as the fifth
        member. go's `session_amend_d7_once_on_connect` drives `renew`.
        """
        kp = Keypair.generate()
        session, cap = await _established(kp)
        try:
            pair = await _send(session, _connect_frame(
                server_peer, kp, cap,
                operation=operation, carrying={"once": True},
                binding=session.binding,
            ))
            assert pair == (200, ""), pair
        finally:
            session.close()

    async def test_a_bare_connect_operation_is_served(self, server_peer):
        """The control: the shape §4.2a says to send."""
        kp = Keypair.generate()
        session, cap = await _established(kp)
        try:
            assert await _send(session, _connect_frame(
                server_peer, kp, cap, operation="ping",
            )) == (200, "")
        finally:
            session.close()


@pytest.mark.asyncio
class TestStepFourComesAfterStepsTwoAndThree:
    """⛔ The order rows, and each drives **all four** forbidden members.

    *"Because this step follows steps 2 and 3, an unimplemented operation is
    still `501` and a second `authenticate` still `409`, whatever these
    members hold."* A peer that evaluated step 4 first answers `400` to both
    rows below, which is why they carry every member rather than none.
    """

    async def test_an_unimplemented_operation_is_501_not_400(self, server_peer):
        """Step 2 wins (D-7)."""
        kp = Keypair.generate()
        session, cap = await _established(kp)
        try:
            identity_hash = create_identity_entity(kp).compute_hash()
            pair = await _send(session, _connect_frame(
                server_peer, kp, cap,
                operation="not-a-connect-operation",
                carrying=_all_four(server_peer, identity_hash, cap),
            ))
            assert pair == (501, "unsupported_operation"), pair
        finally:
            session.close()

    async def test_a_second_authenticate_is_409_not_400(self, server_peer):
        """Step 3 wins (D-7).

        *"An operation refused by state has the fields of its parameters
        (step 4) not evaluated."*
        """
        kp = Keypair.generate()
        session, cap = await _established(kp)
        try:
            identity_hash = create_identity_entity(kp).compute_hash()
            pair = await _send(session, _connect_frame(
                server_peer, kp, cap,
                operation="authenticate",
                carrying=_all_four(server_peer, identity_hash, cap),
            ))
            assert pair == (409, "connection_already_established"), pair
        finally:
            session.close()


@pytest.mark.asyncio
async def test_this_peer_sends_connect_operations_bare_from_every_path(
    server_peer,
) -> None:
    """§4.2a / D-6's **sender** half, and the census that misses it.

    > *"Send them bare from every path. go's general `Execute` authored a
    > connect operation sent through it, and its keepalive did not."*
    > *"Check your own general execute path for the same, not only your
    > keepalive."*

    This peer's keepalive and reciprocal-grant frames build their `Execute`
    directly and were always bare — so a census of *"do we send a bare
    ping"* answered yes and said nothing about `Connection.execute`, which
    defaults to `authenticated=True` and takes any `uri` a caller passes.
    This row drives **that** path.
    """
    from entity_core.peer.connection import Connection

    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate())
    try:
        response = await conn.execute(
            f"entity://{server_peer.peer_id}/{CONNECT_URI}",
            "ping",
            {"type": "system/network/ping", "data": {"timestamp": 1, "sequence": 1}},
        )
        # The observable half: a conformant peer at 0.8.3.29 answers `400`
        # to an authored connect EXECUTE, so a `200` is the proof that
        # nothing was authored on the way out.
        assert int(response.status) == 200, (
            f"the general execute path authored a connect operation: the "
            f"peer answered {int(response.status)} "
            f"{(response.result or {}).get('data', {}).get('code', '')!r} "
            f"(§4.7 step 4). D-6's sender half is `send them bare from every "
            f"path`, and `Connection.execute` is a path."
        )
    finally:
        conn.close()
        await conn.wait_closed()


def test_every_handler_that_declares_a_grant_scope_has_a_grant() -> None:
    """⛔ **TWO DECLARATIONS OF ONE FACT, AND THEY HAD DRIFTED.**

    A built-in's grant scope is declared in `builtin_scopes` *and* in its
    own **manifest**, and §6.2 says which is canonical: *"the `grants` array
    is built from `requested_scope` (or `internal_scope` when absent)"*, on
    the manifest (§3.7).

    `local/files` and `system/signaling` declared an `internal_scope` in
    their manifests and appeared in no table entry — so **the tree said they
    needed four grants and the install gave them none.** Dispatch ran them
    with `{"grants": []}`: no escalation, but every declared need silently
    unauthorized, and a handler that answers and does nothing that needs
    authority looks healthy.

    ⭐ **0.8.3.29's §6.8 narrowing is what surfaced it, which is the
    narrowing's own argument** — *"the refusal is what reports a broken
    install."* Nothing in a unit suite reached it; 13 integration rows named
    it the moment the refusal existed.

    This row is the gate, stated over the tree rather than over either
    table, so a future handler that declares a scope and mints no grant
    fails here instead of at dispatch.
    """
    # `with_all_handlers()`, not the defaults: the census is only worth
    # what it enumerates, and the thin builder registers three.
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_all_handlers().debug_mode(True).build()
    )
    offenders: list[str] = []
    patterns = sorted(
        {
            h.pattern for h in peer.handlers.list_handlers()
            if not h.pattern.endswith("*")
        }
    )
    assert len(patterns) >= 10, (
        f"only {len(patterns)} concrete handlers registered — this row is "
        f"a census and a thin one proves nothing"
    )
    for pattern in patterns:
        if not peer._handler_declares_grant_scope(pattern):
            continue
        grant_uri = peer.entity_tree.normalize_uri(
            f"system/capability/grants/{pattern}",
        )
        if not peer.entity_tree.get(grant_uri):
            offenders.append(pattern)
    assert offenders == [], (
        f"these handlers declare a grant scope and have no grant entity, so "
        f"§6.8 item 1 refuses them `403 permission_denied` at dispatch: "
        f"{offenders}. Either the declaration or the install is wrong — and "
        f"the manifest is canonical (§6.2)."
    )
