"""EXTENSION-INBOX v5.15 §3.2a carried admission, over a real peer's socket.

> *"A carried request deposited in an inbox is executed only here: once, at
> its audience, before a deadline its author signed `[MUST]` (v5.10). The
> deposit, and the admission record it causes, are authorized by the
> depositor's `receive` capability; the carried request's execution by its own
> capability, verified as on a direct request."*

⛔ **Until this file, a carried deposit fell to the mailbox branch**: it was
filed as content, answered `200`, and nothing ran. go's
`relay_destination_a_relay_it_granted_receive_delivers` read exactly that.

The rows mirror the cohort validator's (`relay_destination_grant.go`,
`inbox_carried_admission.go`): the target runs with an **admin identity and no
open access**, so the admin holds `receive` and a stranger holds only the
default connection grant, which names no inbox. The carried request is the
admin's own `tree:put`; only the depositor differs. Every refusal row has the
same control, so a peer that refuses every deposit cannot pass them.

Over a socket and not in-process because step 5 is the dispatcher's
(`Peer._admit_carried`), and *a stub dispatcher cannot be evidence about the
dispatcher*.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer.builder import PeerBuilder
from entity_core.protocol.auth import (
    create_authenticated_request,
    create_identity_entity,
    create_signature_entity,
)
from entity_core.protocol.delivery import DeliverySpec
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import Execute, ExecuteResponse, ResourceTarget
from tests.session_helpers import SessionUnderTest, open_established

PORT = 19549

RESULTS = "system/inbox/carried-results"
DEPOSIT = "system/inbox/validator-carried"
#: Past the 30 s skew S-8 allows, so an "expired" row is expired under the
#: predicate rather than within its tolerance.
WELL_PAST = 120_000


def _now() -> int:
    return int(time.time() * 1000)


class _Party:
    """One end the rows drive: key, session, and the grant authenticate gave."""

    def __init__(
        self, kp: Keypair, session: SessionUnderTest, cap: dict, chain: list[dict],
    ) -> None:
        self.kp = kp
        self.session = session
        self.cap = cap
        self.chain = chain
        self.identity = create_identity_entity(kp)


async def _party(kp: Keypair) -> _Party:
    session, response_env = await open_established("127.0.0.1", PORT, kp)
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


async def _send(party: _Party, envelope: Envelope) -> tuple[int, str]:
    await party.session.send(envelope)
    response_env = await asyncio.wait_for(party.session.recv(), timeout=5)
    response = ExecuteResponse.from_entity(response_env.root)
    data = response.result.get("data", {}) if isinstance(response.result, dict) else {}
    return int(response.status), str(data.get("code", ""))


def _result_deliver_token(peer: Any, author: _Party) -> tuple[dict, dict]:
    """The validator's shape: a child of the author's own grant from the
    target, narrowed to `receive` under RESULTS and delegated to the target."""
    now = _now()
    token = Entity(
        type="system/capability/token",
        data={
            "grants": [{
                "handlers": {"include": ["system/inbox"]},
                "resources": {"include": [f"/{peer.peer_id}/{RESULTS}/*"]},
                "operations": {"include": ["receive"]},
            }],
            "granter": author.identity.compute_hash(),
            "grantee": peer._get_local_identity_hash(),
            "parent": author.cap["content_hash"],
            "created_at": now,
            "expires_at": now + 5 * 60_000,
        },
    )
    token_hash = token.compute_hash()
    sig = create_signature_entity(author.kp, token_hash, author.identity.compute_hash())
    return token.to_dict(include_hash=True), sig.to_dict(include_hash=True)


def _carried_put(
    peer: Any,
    author: _Party,
    path: str,
    inbox: str,
    *,
    expires_at: int | None,
    once: bool | None = None,
    handler: str = "system/tree",
    with_deliver_to: bool = True,
) -> Envelope:
    """A signed carried EXECUTE: a `tree:put` at `path` by `author` under its
    own grant, delivering its result to `inbox` at the target."""
    token, token_sig = _result_deliver_token(peer, author)
    thing = Entity(type="test/inbox-carried", data={"v": path})
    execute = Execute.create(
        uri=f"entity://{peer.peer_id}/{handler}",
        operation="put",
        params={"type": "primitive/any", "data": {"path": path, "entity": thing.to_dict()}},
        resource=ResourceTarget(targets=[path]),
        deliver_to=(
            DeliverySpec(uri=f"entity://{peer.peer_id}/{inbox}", operation="receive")
            if with_deliver_to else None
        ),
        deliver_token=token["content_hash"] if with_deliver_to else None,
        expires_at=expires_at,
    )
    execute.once = once
    env = create_authenticated_request(
        author.kp, execute, author.cap, author.chain, audience=peer.peer_id,
    ).to_envelope()
    if with_deliver_to:
        env.included.extend([token, token_sig])
    return env


def _deposit(
    peer: Any,
    relay: _Party,
    author: _Party,
    inner: Envelope,
    *,
    wrapper_expires_at: int | None = None,
    audience: str | None = None,
    wrapper_signer: Keypair | None = None,
) -> Envelope:
    """The author's carried EXECUTE in a `system/inbox/carried` the author
    signs, presented by `relay`'s `receive` on its own session and grant."""
    exec_hash = inner.root["content_hash"]
    carried = Entity(
        type="system/inbox/carried",
        data={
            "audience": audience if audience is not None else peer.peer_id,
            "expires_at": (
                wrapper_expires_at if wrapper_expires_at is not None else _now() + 60_000
            ),
            "request": exec_hash,
        },
    )
    carried_hash = carried.compute_hash()
    signer = wrapper_signer or author.kp
    csig = create_signature_entity(
        signer, carried_hash, create_identity_entity(signer).compute_hash(),
    )
    receive = Execute.create(
        uri=f"entity://{peer.peer_id}/{DEPOSIT}",
        operation="receive",
        params=carried.to_dict(include_hash=True),
        resource=ResourceTarget(targets=[f"/{peer.peer_id}/{DEPOSIT}"]),
        expires_at=_now() + 60_000,
    )
    env = create_authenticated_request(
        relay.kp, receive, relay.cap, relay.chain, audience=peer.peer_id,
    ).to_envelope()
    env.included.extend([
        inner.root, *inner.included, author.identity.to_dict(include_hash=True),
        csig.to_dict(include_hash=True),
    ])
    return env


async def _bound_within(peer: Any, path: str, wait: float) -> bool:
    deadline = time.monotonic() + wait
    uri = peer.entity_tree.normalize_uri(path)
    while True:
        if peer.entity_tree.get(uri) is not None:
            return True
        if time.monotonic() >= deadline:
            return False
        await asyncio.sleep(0.05)


async def _refusals_within(peer: Any, inbox: str, wait: float) -> list[tuple[int, str]]:
    """Every `system/inbox/delivery` under `inbox` whose status is ≥ 400."""
    deadline = time.monotonic() + wait
    prefix = peer.entity_tree.normalize_uri(inbox) + "/"
    while True:
        found: list[tuple[int, str]] = []
        for uri in peer.entity_tree.list_prefix(prefix):
            ent = peer.content_store.get(peer.entity_tree.get(uri))
            if ent is None or ent.type != "system/inbox/delivery":
                continue
            status = int(ent.data.get("status", 0))
            if status < 400:
                continue
            result = ent.data.get("result") or {}
            code = (result.get("data") or {}).get("code", "") if isinstance(result, dict) else ""
            found.append((status, code))
        if found or time.monotonic() >= deadline:
            return found
        await asyncio.sleep(0.05)


@pytest.fixture
async def admin() -> Keypair:
    return Keypair.generate()


@pytest.fixture
async def peer(admin):
    p = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_all_handlers()
        .with_admin_peer_ids({admin.peer_id})
        .build()
    )
    await p.start("127.0.0.1", PORT)
    yield p
    await p.stop()


@pytest.fixture
async def author(peer, admin):
    party = await _party(admin)
    yield party
    await party.session.aclose()


def _row(name: str) -> tuple[str, str]:
    stamp = f"{name}-{time.monotonic_ns()}"
    return f"test/inbox-carried/{stamp}", f"{RESULTS}/{stamp}"


# ---------------------------------------------------------------------------
# EXTENSION-RELAY §10.1 relayed delivery — the destination's half
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_depositor_granted_receive_delivers_and_the_put_executes(peer, author):
    """The control: a valid carried `tree:put` deposited by a party holding
    `receive` executes, and the depositor is answered `202 admitted`."""
    path, inbox = _row("granted")
    inner = _carried_put(peer, author, path, inbox, expires_at=_now() + 60_000)
    status, code = await _send(author, _deposit(peer, author, author, inner))
    assert (status, code) == (202, ""), (status, code)
    assert await _bound_within(peer, path, 2.0), (
        "the destination did not execute a carried request deposited by a "
        "party it granted receive (EXTENSION-INBOX §3.2a carried admission)"
    )


@pytest.mark.asyncio
async def test_a_relay_holding_no_receive_grant_is_403_and_nothing_runs(peer, author):
    """RELAY §10.1: *"a relay holding no `receive` grant from the destination
    is refused `403 capability_denied`"* — and the put does not execute."""
    stranger = await _party(Keypair.generate())
    try:
        path, inbox = _row("ungranted")
        inner = _carried_put(peer, author, path, inbox, expires_at=_now() + 60_000)
        status, code = await _send(stranger, _deposit(peer, stranger, author, inner))
        assert not await _bound_within(peer, path, 0.5), "the carried put EXECUTED"
        assert (status, code) == (403, "capability_denied"), (status, code)
    finally:
        await stranger.session.aclose()


# ---------------------------------------------------------------------------
# §3.2a steps 1–4 — they answer the depositor and deliver nothing
# ---------------------------------------------------------------------------


async def _refused_at_admission(
    peer, author, want: tuple[int, str], inner: Envelope, deposit: Envelope,
    path: str, inbox: str,
) -> None:
    status, code = await _send(author, deposit)
    assert (status, code) == want, (status, code)
    assert not await _bound_within(peer, path, 0.3), "the carried put EXECUTED"
    assert await _refusals_within(peer, inbox, 0.3) == [], (
        "steps 1–4 run before the EXECUTE is its author's: nothing they "
        "refuse may choose where a delivery goes"
    )


@pytest.mark.asyncio
async def test_a_wrapper_signed_by_anyone_but_the_author_is_401(peer, author):
    path, inbox = _row("wrapper-signer")
    inner = _carried_put(peer, author, path, inbox, expires_at=_now() + 60_000)
    deposit = _deposit(peer, author, author, inner, wrapper_signer=Keypair.generate())
    await _refused_at_admission(
        peer, author, (401, "authentication_failed"), inner, deposit, path, inbox,
    )


@pytest.mark.asyncio
async def test_a_wrapper_audience_naming_another_peer_is_400(peer, author):
    path, inbox = _row("audience")
    inner = _carried_put(peer, author, path, inbox, expires_at=_now() + 60_000)
    deposit = _deposit(peer, author, author, inner, audience=Keypair.generate().peer_id)
    await _refused_at_admission(
        peer, author, (400, "invalid_request"), inner, deposit, path, inbox,
    )


@pytest.mark.asyncio
async def test_a_carried_execute_with_no_deliver_to_is_400(peer, author):
    path, inbox = _row("no-deliver-to")
    inner = _carried_put(
        peer, author, path, inbox, expires_at=_now() + 60_000, with_deliver_to=False,
    )
    await _refused_at_admission(
        peer, author, (400, "invalid_request"), inner,
        _deposit(peer, author, author, inner), path, inbox,
    )


@pytest.mark.asyncio
async def test_a_wrapper_past_its_expires_at_is_403_request_expired(peer, author):
    path, inbox = _row("wrapper-expired")
    inner = _carried_put(peer, author, path, inbox, expires_at=_now() + 60_000)
    deposit = _deposit(peer, author, author, inner, wrapper_expires_at=_now() - WELL_PAST)
    await _refused_at_admission(
        peer, author, (403, "request_expired"), inner, deposit, path, inbox,
    )


@pytest.mark.asyncio
async def test_a_wrapper_beyond_the_carried_horizon_is_400(peer, author):
    path, inbox = _row("horizon")
    inner = _carried_put(peer, author, path, inbox, expires_at=_now() + 60_000)
    deposit = _deposit(
        peer, author, author, inner, wrapper_expires_at=_now() + 2 * 3_600_000,
    )
    await _refused_at_admission(
        peer, author, (400, "invalid_request"), inner, deposit, path, inbox,
    )


@pytest.mark.asyncio
async def test_the_same_carried_entity_twice_is_409_and_runs_once(peer, author):
    """§9.1: *"the same carried entity delivered twice, by one carrier or two
    → the second `409 duplicate_request_id`."*"""
    path, inbox = _row("duplicate")
    inner = _carried_put(peer, author, path, inbox, expires_at=_now() + 60_000)
    wrapper_expires_at = _now() + 60_000
    first = _deposit(peer, author, author, inner, wrapper_expires_at=wrapper_expires_at)
    assert await _send(author, first) == (202, "")
    assert await _bound_within(peer, path, 2.0)
    peer.entity_tree.remove(peer.entity_tree.normalize_uri(path))

    again = _deposit(peer, author, author, inner, wrapper_expires_at=wrapper_expires_at)
    assert await _send(author, again) == (409, "duplicate_request_id")
    assert not await _bound_within(peer, path, 0.3), "it ran twice"


# ---------------------------------------------------------------------------
# §3.2a step 5 — verified as a direct request; a refusal is a response
# ---------------------------------------------------------------------------


async def _refused_at_dispatch(
    peer, author, inner: Envelope, path: str, inbox: str, want: tuple[int, str],
) -> None:
    status, code = await _send(author, _deposit(peer, author, author, inner))
    assert (status, code) == (202, ""), (status, code)
    assert not await _bound_within(peer, path, 0.3), "the carried put EXECUTED"
    refusals = await _refusals_within(peer, inbox, 2.0)
    assert refusals == [want], (
        f"want exactly one refusal {want} delivered to deliver_to "
        f"(INBOX 5.13 §3.2a step 5: a refusal is a response), got {refusals}"
    )


@pytest.mark.asyncio
async def test_a_carried_execute_with_no_expires_at_of_its_own_is_refused_and_delivered(
    peer, author,
):
    path, inbox = _row("no-deadline")
    inner = _carried_put(peer, author, path, inbox, expires_at=None)
    await _refused_at_dispatch(peer, author, inner, path, inbox, (400, "invalid_request"))


@pytest.mark.asyncio
async def test_a_carried_execute_past_its_own_expires_at_is_refused_and_delivered(
    peer, author,
):
    path, inbox = _row("inner-passed")
    inner = _carried_put(peer, author, path, inbox, expires_at=_now() - WELL_PAST)
    await _refused_at_dispatch(peer, author, inner, path, inbox, (403, "request_expired"))


@pytest.mark.asyncio
async def test_a_carried_once_is_refused_by_this_peer_and_the_refusal_delivered(
    peer, author,
):
    """This peer offers no `once` (§4.2b item 2), so a carried `once` meets
    the same refusal a direct one does — delivered, not dropped."""
    path, inbox = _row("once")
    inner = _carried_put(peer, author, path, inbox, expires_at=_now() + 3_000, once=True)
    await _refused_at_dispatch(peer, author, inner, path, inbox, (501, "once_unsupported"))


@pytest.mark.asyncio
async def test_a_carried_execute_cannot_target_connect(peer, author):
    """Connect is a session's own exchange (core §4.2a)."""
    path, inbox = _row("connect")
    inner = _carried_put(
        peer, author, path, inbox, expires_at=_now() + 60_000,
        handler="system/protocol/connect",
    )
    await _refused_at_dispatch(peer, author, inner, path, inbox, (400, "invalid_request"))


@pytest.mark.asyncio
async def test_a_carried_execute_outside_its_own_capability_is_refused_not_run_under_the_depositors(
    peer, author,
):
    """*"It runs under its own `capability` and never under the
    depositor's"*: a stranger's carried put, deposited by the admin who could
    write the path itself, is refused on the stranger's grant."""
    stranger = await _party(Keypair.generate())
    try:
        path, inbox = _row("own-capability")
        inner = _carried_put(peer, stranger, path, inbox, expires_at=_now() + 60_000)
        # The stranger's result token is a child of the stranger's grant,
        # which cannot reach RESULTS; so the refusal is undeliverable and the
        # row reads the one fact that matters — nothing ran.
        status, code = await _send(author, _deposit(peer, author, stranger, inner))
        assert (status, code) == (202, ""), (status, code)
        assert not await _bound_within(peer, path, 0.5), (
            "a carried request ran under the depositor's authority"
        )
    finally:
        await stranger.session.aclose()
