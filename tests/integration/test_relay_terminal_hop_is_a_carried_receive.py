"""EXTENSION-RELAY v1.6 §3.1.1 — the terminal hop is a receive the relay authors.

> *"The terminal relay delivers the inner envelope as the content of a
> `system/inbox:receive` request it authors, to the inbox path in the
> destination's inbox-relay declaration (§3.5), under the capability the
> destination granted it. The inner envelope's bytes travel unaltered in that
> request's `included` map, keyed by `envelope_inner`; the relay never decodes
> them. The destination verifies the inner on its own signature by carried
> admission (`EXTENSION-INBOX` §3.2a), never on the relay's session."*

and v1.7: *"This terminal hop does not write the originator's request onto its
session to the destination."*

Three real peers over sockets: **A** the originator (a keypair driving
sessions by hand), **B** the relay, **C** the destination. C declares an inbox
and grants B `receive` on exactly it (§3.5, *"Who grants the relay"*); B holds
C's signed declaration (the relay-as-holder, §3.5). Until this file, py's
terminal hop pushed the bare inner envelope as a raw frame onto B's session to
C — the originator's request written onto the relay's session, which v1.7
forbids — and every in-tree row for it stubbed the hook that did so.

The rows read C's side of the wire (what C's inbox handler was handed), not
B's answer: a relay that answered `200 forwarded` over a raw frame would pass
any row that reads only B.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import pytest

from entity_core.capability.grant import Grant
from entity_core.crypto.identity import Keypair
from entity_core.peer.builder import PeerBuilder
from entity_core.protocol.auth import (
    create_authenticated_request,
    create_identity_entity,
    create_signature_entity,
)
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import Execute, ExecuteResponse, ResourceTarget
from entity_core.storage.emit import EmitContext
from entity_core.utils.ecf import ecf_encode
from entity_core.utils.path import invariant_signature_path
from entity_handlers.relay import (
    inbox_relay_storage_path,
    make_forward_request,
    make_inbox_relay,
)
from tests.integration.test_inbox_carried_admission import _carried_put, _Party
from tests.session_helpers import open_established

B_PORT = 19621
C_PORT = 19622
#: Nothing listens here: the unreachable-destination row's address.
DEAD_PORT = 19623

INBOX = "system/inbox/relayed"
RESULTS = "system/inbox/carried-results"


def _now() -> int:
    return int(time.time() * 1000)


async def _party(kp: Keypair, port: int) -> _Party:
    session, response_env = await open_established("127.0.0.1", port, kp)
    response = ExecuteResponse.from_entity(response_env.root)
    assert int(response.status) == 200, response.result
    token_hash = (response.result.get("data") or {}).get("token")
    cap = response_env.find_included(token_hash)
    assert cap is not None
    chain: list[dict] = []
    sig = response_env.find_signature_for_target(cap["content_hash"])
    if sig:
        chain.append(sig)
    granter = (cap.get("data") or {}).get("granter")
    if granter:
        granter_identity = response_env.find_included(granter)
        if granter_identity:
            chain.append(granter_identity)
    return _Party(kp, session, cap, chain)


def _declare(holder: Any, dest_kp: Keypair, relay_peer_id: str) -> None:
    """C's signed §3.5 declaration, held in B's tree, signature at C's pointer."""
    decl = make_inbox_relay(
        relays=[{"relay": relay_peer_id, "namespace": dest_kp.peer_id, "priority": 10}],
        inbox=INBOX,
        carried_horizon_ms=3_600_000,
    )
    holder.emit_pathway.emit(
        inbox_relay_storage_path(dest_kp.peer_id), decl, EmitContext.bootstrap(),
    )
    identity = create_identity_entity(dest_kp)
    holder.content_store.put(identity)
    decl_hash = decl.compute_hash()
    sig = create_signature_entity(
        dest_kp, target_hash=decl_hash, signer_identity_hash=identity.compute_hash(),
    )
    holder.emit_pathway.emit(
        invariant_signature_path(dest_kp.peer_id, decl_hash), sig, EmitContext.bootstrap(),
    )


def _wrap(dest: Any, author: _Party, inner_exec: Envelope) -> Entity:
    """The originator's inner envelope (go's `WrapCarried`): a
    `system/inbox/carried` the author signs, naming its EXECUTE."""
    carried = Entity(
        type="system/inbox/carried",
        data={
            "audience": dest.peer_id,
            "expires_at": _now() + 60_000,
            "request": inner_exec.root["content_hash"],
        },
    )
    csig = create_signature_entity(
        author.kp, carried.compute_hash(), author.identity.compute_hash(),
    )
    envelope = Envelope(
        root=carried.to_dict(include_hash=True),
        included=[
            inner_exec.root, *inner_exec.included,
            author.identity.to_dict(include_hash=True), csig.to_dict(include_hash=True),
        ],
    )
    return Entity(type="system/envelope", data=envelope.to_dict())


async def _forward(relay: Any, originator: _Party, dest_peer_id: str, inner: Entity):
    fr = make_forward_request(
        destination=dest_peer_id, envelope_inner=inner.compute_hash(),
        ttl_hops=4, next_hop=dest_peer_id, expires_at=_now() + 60_000,
    )
    execute = Execute.create(
        uri=f"entity://{relay.peer_id}/system/relay",
        operation="forward",
        params=fr.to_dict(include_hash=True),
        resource=ResourceTarget(targets=[f"/{relay.peer_id}/system/relay"]),
        expires_at=_now() + 60_000,
    )
    env = create_authenticated_request(
        originator.kp, execute, originator.cap, originator.chain, audience=relay.peer_id,
    ).to_envelope()
    env.included.append(inner.to_dict(include_hash=True))
    await originator.session.send(env)
    response_env = await asyncio.wait_for(originator.session.recv(), timeout=10)
    response = ExecuteResponse.from_entity(response_env.root)
    data = response.result.get("data", {}) if isinstance(response.result, dict) else {}
    return int(response.status), data


async def _bound_within(peer: Any, path: str, wait: float) -> bool:
    deadline = time.monotonic() + wait
    uri = peer.entity_tree.normalize_uri(path)
    while True:
        if peer.entity_tree.get(uri) is not None:
            return True
        if time.monotonic() >= deadline:
            return False
        await asyncio.sleep(0.05)


def _fallback_entries(relay: Any, namespace: str) -> list[str]:
    prefix = relay.entity_tree.normalize_uri(f"system/relay/store/{namespace}") + "/"
    return relay.entity_tree.list_prefix(prefix)


class _InboxRecorder:
    """Wraps C's inbox handler: what C was handed, and by whom."""

    def __init__(self, peer: Any) -> None:
        self.calls: list[dict[str, Any]] = []
        info = peer.handlers.find_exact("system/inbox")
        assert info is not None
        inner = info.handler

        async def recording(path, operation, params, ctx):
            self.calls.append({
                "operation": operation,
                "by": ctx.remote_peer_id,
                "params": params,
                "included": dict(ctx.included or {}),
                "targets": list(getattr(ctx, "resource_targets", None) or []),
            })
            return await inner(path, operation, params, ctx)

        info.handler = recording


@pytest.fixture
def keys() -> dict[str, Keypair]:
    return {"a": Keypair.generate(), "b": Keypair.generate(), "c": Keypair.generate()}


def _destination(keys: dict[str, Keypair], *, grant_relay: bool) -> Any:
    """C: the originator is its admin; the relay is granted `receive` on
    exactly the declared inbox (§3.5), or nothing."""
    c_pid = keys["c"].peer_id
    relay_pid = keys["b"].peer_id

    def resolver(peer_id: str, _identity_hash: bytes | None) -> list[Grant] | None:
        if grant_relay and peer_id == relay_pid:
            return [Grant.create(
                handlers=["system/inbox"], operations=["receive"],
                resources=[f"/{c_pid}/{INBOX}"],
            )]
        return None

    return (
        PeerBuilder().with_keypair(keys["c"]).with_all_handlers()
        .with_admin_peer_ids({keys["a"].peer_id})
        .with_grant_resolver(resolver)
        .build()
    )


def _relay(keys: dict[str, Keypair], dest_port: int) -> Any:
    b = (
        PeerBuilder().with_keypair(keys["b"]).with_all_handlers()
        .with_admin_peer_ids({keys["a"].peer_id})
        .with_remote_peer(keys["c"].peer_id, f"127.0.0.1:{dest_port}")
        .build()
    )
    _declare(b, keys["c"], keys["b"].peer_id)
    return b


async def _run(keys, *, grant_relay: bool):
    c = _destination(keys, grant_relay=grant_relay)
    await c.start("127.0.0.1", C_PORT)
    b = _relay(keys, C_PORT)
    await b.start("127.0.0.1", B_PORT)
    return b, c


# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_relayed_request_executes_at_the_destination_by_carried_admission(keys):
    b, c = await _run(keys, grant_relay=True)
    recorder = _InboxRecorder(c)
    a_at_b = await _party(keys["a"], B_PORT)
    a_at_c = await _party(keys["a"], C_PORT)
    try:
        stamp = time.monotonic_ns()
        path = f"test/relayed/{stamp}"
        inner_exec = _carried_put(
            c, a_at_c, path, f"{RESULTS}/{stamp}", expires_at=_now() + 60_000,
        )
        inner = _wrap(c, a_at_c, inner_exec)
        inner_hash = inner.compute_hash()

        status, data = await _forward(b, a_at_b, c.peer_id, inner)
        assert (status, data.get("status")) == (200, "forwarded"), (status, data)
        assert await _bound_within(c, path, 3.0), (
            "the destination did not execute the relayed request by carried "
            "admission (RELAY §3.1.1, INBOX §3.2a)"
        )

        # What C was handed: ONE carried receive, authored by B, at the
        # declared inbox. (The other receive C sees is the put's own result,
        # delivered by its deliver_to — §3.2a step 5.)
        receives = [
            r for r in recorder.calls
            if r["operation"] == "receive"
            and (r["params"] or {}).get("type") != "system/inbox/delivery"
        ]
        assert len(receives) == 1, [(r["by"], r["targets"]) for r in recorder.calls]
        got = receives[0]
        assert got["by"] == b.peer_id, (
            "the terminal hop's receive is the RELAY's request (v1.7), not the "
            f"originator's written onto the relay's session: by={got['by']!r}"
        )
        assert got["targets"] == [f"/{c.peer_id}/{INBOX}"], got["targets"]
        assert got["params"].get("type") == "system/envelope"

        # The inner's bytes, unaltered, in `included` keyed by envelope_inner.
        carried = got["included"].get(inner_hash)
        assert carried is not None, (
            "the inner envelope is not in the receive's included under "
            "envelope_inner (§3.1.1)"
        )
        want = ecf_encode({"type": inner.type, "data": inner.data})
        assert ecf_encode({"type": carried["type"], "data": carried["data"]}) == want
        assert ecf_encode({"type": got["params"]["type"], "data": got["params"]["data"]}) == want
        assert _fallback_entries(b, c.peer_id) == [], "a delivered hop was also stored"
    finally:
        await a_at_b.session.aclose()
        await a_at_c.session.aclose()
        await b.stop()
        await c.stop()


@pytest.mark.asyncio
async def test_a_destination_that_grants_the_relay_nothing_refuses_the_hop_and_nothing_is_stored(
    keys,
):
    """§3.5: *"A relay with no such grant is refused `403 capability_denied` at
    the destination"* — and §3.1.1: *"A refused hop is not an unreachable
    one"*, so §6.2.1's store does not fire."""
    b, c = await _run(keys, grant_relay=False)
    a_at_b = await _party(keys["a"], B_PORT)
    a_at_c = await _party(keys["a"], C_PORT)
    try:
        stamp = time.monotonic_ns()
        path = f"test/relayed/{stamp}"
        inner = _wrap(c, a_at_c, _carried_put(
            c, a_at_c, path, f"{RESULTS}/{stamp}", expires_at=_now() + 60_000,
        ))
        status, data = await _forward(b, a_at_b, c.peer_id, inner)
        assert (status, data.get("code")) == (403, "capability_denied"), (status, data)
        assert _fallback_entries(b, c.peer_id) == [], (
            "a refused hop was stored to the §6.2.1 fallback"
        )
        assert not await _bound_within(c, path, 0.5), "the relayed put EXECUTED"
    finally:
        await a_at_b.session.aclose()
        await a_at_c.session.aclose()
        await b.stop()
        await c.stop()


@pytest.mark.asyncio
async def test_an_unreachable_destination_with_a_declared_inbox_falls_back(keys):
    """§6.2.1: the store is for a destination with no live session — a
    declared inbox changes the delivery's shape, not the fallback."""
    b = _relay(keys, DEAD_PORT)
    await b.start("127.0.0.1", B_PORT)
    a_at_b = await _party(keys["a"], B_PORT)
    try:
        inner = Entity(type="system/envelope", data={"root": {"type": "x", "data": {}}})
        status, data = await _forward(b, a_at_b, keys["c"].peer_id, inner)
        assert (status, data.get("status")) == (200, "queued-fallback"), (status, data)
        assert len(_fallback_entries(b, keys["c"].peer_id)) >= 1
    finally:
        await a_at_b.session.aclose()
        await b.stop()
