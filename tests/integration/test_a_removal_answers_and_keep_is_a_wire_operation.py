"""D's removal answer, and `system/signature:keep` on the wire.

Two rulings, driven over a real socket because both are about what a **caller**
observes:

* **post-`0.8.3.30` D item 2 (F191)** — a removal of an unbound path answers
  `404 not_found`, not `200 {removed: true}`. §3.3's table is the complete set
  of statuses and has no success code for *nothing was there*; a `200` says
  the caller's operation happened, and puts the real outcome in a field a
  check must read.
* **post-`0.8.3.30` C item 3c** — `keep` is a handler operation with a stated
  check order, and the order is itself the rule: every check that reads only
  the request comes before the one that reads the peer's state, *"so only a
  caller holding a genuine signature over T learns whether the peer holds T."*

⚠ **A unit test cannot stand in for either.** `keep`'s refusal codes are §3.3
statuses a caller keys on, and the removal's answer is the thing a retry reads;
both are wire facts, and both are what the cohort's rows drive.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.utils.path import invariant_signature_path
from tests.dial import accept_any_peer

_PORT = 19411
_STRICT_PORT = 19412

#: The authority a sub-dispatch is checked against — the calling handler's own
#: grant, which is a `{grants: [...]}` body and not a bare scope map.
_WILDCARD = {
    "grants": [{
        "handlers": {"include": ["*"]},
        "operations": {"include": ["*"]},
        "resources": {"include": ["*"]},
        "allowances": {"content_store_access": True},
    }],
}


@pytest.fixture
async def peer():
    p = (
        PeerBuilder()
        .with_keypair(Keypair.generate())
        .with_all_handlers()
        .debug_mode(True)
        .build()
    )
    await p.start("127.0.0.1", _PORT)
    try:
        yield p
    finally:
        await p.stop()


async def _connect() -> Connection:
    return await Connection.connect("127.0.0.1", _PORT, Keypair.generate(), accept_identity=accept_any_peer)


async def _tree_put(conn, peer, path, entity=None, *, expected_hash=None):
    data: dict = {"path": path}
    if entity is not None:
        data["entity"] = entity.to_dict()
    if expected_hash is not None:
        data["expected_hash"] = expected_hash
    return await asyncio.wait_for(
        conn.execute(
            uri=f"entity://{peer.keypair.peer_id}/system/tree",
            operation="put",
            params={"type": "primitive/any", "data": data},
            resource={"targets": [path]},
        ),
        timeout=5.0,
    )


# ---------------------------------------------------------------------------
# D item 2 — a removal answers for the binding it names
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_removal_of_a_bound_path_is_200_and_a_get_then_404s(peer) -> None:
    """The control. Without it, the row below is satisfied by a peer that
    answers `404` to every removal."""
    conn = await _connect()
    try:
        path = "app/d/bound"
        thing = Entity(type="primitive/any", data={"v": 1})
        assert (await _tree_put(conn, peer, path, thing)).status == 200

        removed = await _tree_put(conn, peer, path)
        assert removed.status == 200, removed.result
        assert peer.entity_tree.get(peer.entity_tree.normalize_uri(path)) is None
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_a_removal_of_nothing_is_404_not_found(peer) -> None:
    """⛔ **This answered `200 {removed: true}`** — F191.

    *"A removal is a request about a binding the caller names. When that
    binding is absent, the true answer is that it is absent, which is what
    `get` answers for the same path. A success with a flag puts the outcome in
    a field a check must read, and makes `200` mean two different things for
    one operation."*

    ⭐ **And the retry argument is the one that settles it:** a removal whose
    response was lost, retried, answers `404` — which the caller reads as *the
    path is unbound*, which is exactly what it asked for.
    """
    conn = await _connect()
    try:
        path = "app/d/never-bound"
        answer = await _tree_put(conn, peer, path)
        assert answer.status == 404, answer.result
        assert answer.result["data"]["code"] == "not_found"
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.fixture
async def strict_peer():
    """A peer WITHOUT `debug_mode`, because debug hands every identity `*`.

    ⚠ **The first draft of the 403 row below used the debug peer and answered
    `404`** — correctly: a caller holding `*` may write the path, so the
    binding test is the next question and there is no refusal to observe. A
    row about an authorization order needs a caller that is actually refused.
    """
    p = (
        PeerBuilder()
        .with_keypair(Keypair.generate())
        .with_all_handlers()
        .build()
    )
    await p.start("127.0.0.1", _STRICT_PORT)
    try:
        yield p
    finally:
        await p.stop()


@pytest.mark.asyncio
async def test_the_path_check_comes_first_so_an_unwritable_path_is_403(
    strict_peer,
) -> None:
    """⛔ **The order is the part D's own text has the other way round, and
    the discriminator is a LEAK.**

    D §2 item 2 puts the `expected_hash` precondition before the path check.
    This peer checks the path first — as the reference implementation does,
    which has asked arch to rule it — because under D's order *"a caller that
    may not write P can send the zero hash and learn whether P is bound
    (`409` against `403`)."* Every D row passes under either order, so the
    leak is the only thing that distinguishes them.

    ⭐ **And the pair is what makes it a row about ORDER rather than about a
    denial**: the same unwritable path answers `403` whether it is bound or
    unbound, so the answer carries nothing about the tree the caller may not
    read.
    """
    conn = await Connection.connect(
        "127.0.0.1", _STRICT_PORT, Keypair.generate(), accept_identity=accept_any_peer,
    )
    try:
        path = "app/d/not-mine"
        unbound = await _tree_put(conn, strict_peer, path)
        assert unbound.status == 403, unbound.result

        # Bind it out of band, then ask again: the answer must not move.
        strict_peer.emit_pathway.entity_tree.set(
            strict_peer.entity_tree.normalize_uri(path),
            Entity(type="primitive/any", data={"v": 1}).compute_hash(),
        )
        bound = await _tree_put(conn, strict_peer, path)
        assert bound.status == 403, bound.result
        assert unbound.result["data"]["code"] == bound.result["data"]["code"]
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_a_non_zero_expected_hash_on_an_unbound_path_is_409(peer) -> None:
    """*"The zero hash therefore never removes anything: on a bound path it is
    `409 hash_mismatch`, and on an unbound one `404`."*

    So the precondition still runs before the binding test, and only the
    **path** check moved in front of it.
    """
    conn = await _connect()
    try:
        answer = await _tree_put(
            conn, peer, "app/d/cas-unbound",
            expected_hash=b"\x00" + b"\xab" * 32,
        )
        assert answer.status == 409, answer.result
        assert answer.result["data"]["code"] == "hash_mismatch"
    finally:
        conn.close()
        await conn.wait_closed()


# ---------------------------------------------------------------------------
# A sub-dispatch at an address that names no peer
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_sub_dispatch_at_a_malformed_authority_is_refused(peer) -> None:
    """D item 1's third bullet, at the seam it names.

    *"A sub-dispatch at `entity://X/…` where X is not a peer_id → `400
    invalid_path` **before** you decide local versus outbound. Nothing is
    dispatched."*

    ⛔ **The old answer was *the local peer*, and that is fail-open where the
    request is also routed locally**: Dimension 4 was then evaluated against
    this peer's own scope, which every unscoped grant covers.
    """
    result = await peer._dispatch_local_execute(
        "entity://NOT-A-PEER-ID/system/tree",
        "get",
        {"type": "primitive/any", "data": {"path": "app/x"}},
        _WILDCARD,
        None,
        None,
        ["app/x"],
    )
    assert result.status == 400, result.error
    assert result.code == "invalid_path"

    # Control: the same sub-dispatch at this peer's own address dispatches.
    ok = await peer._dispatch_local_execute(
        f"entity://{peer.keypair.peer_id}/system/tree",
        "get",
        {"type": "primitive/any", "data": {"path": "system/type/system/peer"}},
        _WILDCARD,
        None,
        None,
        ["system/type/system/peer"],
    )
    assert ok.status == 200, ok.error


# ---------------------------------------------------------------------------
# `system/signature:keep` on the wire
# ---------------------------------------------------------------------------


def _keep_params(signature: Entity, identity: Entity) -> dict:
    return {
        "type": "system/signature/keep-request",
        "data": {
            "signature": signature.to_dict(),
            "identity": dict(identity.data or {}),
        },
    }


async def _keep(conn, peer, signature, identity, path: str | None):
    """A REMOTE caller's `keep` — DRAFT 2 §2.3: it names the path P at which
    the target is held, in `resource`, and `keep` answers *held* only there."""
    return await asyncio.wait_for(
        conn.execute(
            uri=f"entity://{peer.keypair.peer_id}/system/signature",
            operation="keep",
            params=_keep_params(signature, identity),
            resource={"targets": [path]} if path is not None else None,
        ),
        timeout=5.0,
    )


async def _connect_as() -> tuple[Connection, Keypair]:
    """The caller's own key, because a remote `keep`'s signer is its author."""
    kp = Keypair.generate()
    return await Connection.connect("127.0.0.1", _PORT, kp, accept_identity=accept_any_peer), kp


def _signed_by(kp: Keypair, target: Entity) -> tuple[Entity, Entity]:
    identity = create_identity_entity(kp)
    return create_signature_entity(
        kp, target.compute_hash(), identity.compute_hash(),
    ), identity


@pytest.mark.asyncio
async def test_the_keep_types_are_registered(peer) -> None:
    """*"A peer that hosts the handler at `system/signature` registers
    `system/signature/keep-request` and `system/signature/keep-result` at
    `system/type/*`."*

    Neither is in the §9.5 floor, which does not move for a handler only some
    peers host — so this is a claim about *this* peer, which hosts it.
    """
    conn = await _connect()
    try:
        for name in ("keep-request", "keep-result"):
            answer = await asyncio.wait_for(
                conn.execute(
                    uri=f"entity://{peer.keypair.peer_id}/system/tree",
                    operation="get",
                    params={
                        "type": "primitive/any",
                        "data": {"path": f"system/type/system/signature/{name}"},
                    },
                    resource={"targets": [f"system/type/system/signature/{name}"]},
                ),
                timeout=5.0,
            )
            assert answer.status == 200, (name, answer.result)
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_keep_stores_the_authors_signature_over_a_target_bound_at_p(
    peer,
) -> None:
    conn, me = await _connect_as()
    try:
        thing = Entity(type="primitive/any", data={"keep": 1})
        path = "app/keep/held"
        assert (await _tree_put(conn, peer, path, thing)).status == 200
        signature, identity = _signed_by(me, thing)

        answer = await _keep(conn, peer, signature, identity, path)
        assert answer.status == 200, answer.result
        assert answer.result["type"] == "system/signature/keep-result"
        assert answer.result["data"]["stored"] is True
        # The pointer is the AUTHOR's (§2.3 rule 4).
        assert peer.entity_tree.get(
            invariant_signature_path(me.peer_id, thing.compute_hash()),
        ) == signature.compute_hash()

        again = await _keep(conn, peer, signature, identity, path)
        assert again.status == 200, again.result
        assert again.result["data"]["stored"] is False
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_keep_takes_its_two_members_as_bare_data_maps(peer) -> None:
    """⛔ **THE SHAPE THE GATE SENDS, AND THE ONE NO LOCAL ROW COVERED.**

    `keep-request`'s members are typed `{type_ref: "system/signature"}` and
    `{type_ref: "system/peer"}`, and a `type_ref` member carries the
    referenced type's **`data` map**, not a `{type, data}` wrapper. The first
    build read them as entities, so **every one of the nine
    `signature_keep_*` rows failed on the gate's first run** — against a
    local suite that was 5,823 green. The handler's *decode* is the one layer
    no in-process row crosses, so this row drives the bare map explicitly.
    """
    conn, me = await _connect_as()
    try:
        thing = Entity(type="primitive/any", data={"keep": "bare"})
        assert (await _tree_put(conn, peer, "app/keep/bare", thing)).status == 200
        signature, identity = _signed_by(me, thing)

        answer = await asyncio.wait_for(
            conn.execute(
                uri=f"entity://{peer.keypair.peer_id}/system/signature",
                operation="keep",
                params={
                    "type": "system/signature/keep-request",
                    "data": {
                        "signature": dict(signature.data),
                        "identity": dict(identity.data),
                    },
                },
                resource={"targets": ["app/keep/bare"]},
            ),
            timeout=5.0,
        )
        assert answer.status == 200, answer.result
        assert answer.result["data"]["stored"] is True
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_held_means_bound_at_p_and_nowhere_else(peer) -> None:
    """DRAFT 2 §2.3 rule 3: `404 target_not_held` when P binds nothing, AND
    when P binds something else while T is bound elsewhere — the second arm is
    the oracle: *held anywhere* answered it `200`."""
    conn, me = await _connect_as()
    try:
        thing = Entity(type="primitive/any", data={"keep": "elsewhere"})
        assert (await _tree_put(conn, peer, "app/keep/t", thing)).status == 200
        other = Entity(type="primitive/any", data={"keep": "other"})
        assert (await _tree_put(conn, peer, "app/keep/o", other)).status == 200
        signature, identity = _signed_by(me, thing)

        for p in ("app/keep/empty", "app/keep/o"):
            answer = await _keep(conn, peer, signature, identity, p)
            assert answer.status == 404, (p, answer.result)
            assert answer.result["data"]["code"] == "target_not_held"
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_a_junk_signature_answers_the_same_whatever_is_at_p(peer) -> None:
    """Verification still precedes *held*: a junk signature gets `400
    signature_unverified` whether or not T is bound at P. Driven as a pair,
    because one answer alone proves nothing about a probe."""
    conn, me = await _connect_as()
    try:
        identity = create_identity_entity(me)
        held = Entity(type="primitive/any", data={"keep": "held"})
        assert (await _tree_put(conn, peer, "app/keep/probe", held)).status == 200
        unheld = Entity(type="primitive/any", data={"keep": "unheld"})

        answers = []
        for target in (held, unheld):
            junk = Entity(type="system/signature", data={
                "target": target.compute_hash(),
                "signer": identity.compute_hash(),
                "signature": b"\x00" * 64,
            })
            answer = await _keep(conn, peer, junk, identity, "app/keep/probe")
            answers.append((answer.status, answer.result["data"]["code"]))

        assert answers[0] == answers[1] == (400, "signature_unverified"), answers
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_a_remote_keep_names_one_path(peer) -> None:
    """No `resource` → `400 path_required`; two → `400 ambiguous_resource`."""
    conn, me = await _connect_as()
    try:
        thing = Entity(type="primitive/any", data={"keep": "one path"})
        assert (await _tree_put(conn, peer, "app/keep/one", thing)).status == 200
        signature, identity = _signed_by(me, thing)

        none = await _keep(conn, peer, signature, identity, None)
        assert (none.status, none.result["data"]["code"]) == (400, "path_required")

        two = await asyncio.wait_for(
            conn.execute(
                uri=f"entity://{peer.keypair.peer_id}/system/signature",
                operation="keep",
                params=_keep_params(signature, identity),
                resource={"targets": ["app/keep/one", "app/keep/two"]},
            ),
            timeout=5.0,
        )
        assert (two.status, two.result["data"]["code"]) == (
            400, "ambiguous_resource",
        )
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_the_signer_is_the_author(peer) -> None:
    """DRAFT 2 §2.3 rule 4: a genuine signature by anyone else → `400
    invalid_params`, so one grantee cannot keep for a population of free keys."""
    conn, _me = await _connect_as()
    try:
        thing = Entity(type="primitive/any", data={"keep": "someone else"})
        assert (await _tree_put(conn, peer, "app/keep/se", thing)).status == 200
        signature, identity = _signed_by(Keypair.generate(), thing)

        answer = await _keep(conn, peer, signature, identity, "app/keep/se")
        assert answer.status == 400, answer.result
        assert answer.result["data"]["code"] == "invalid_params"
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_a_kept_signature_is_never_itself_kept(peer) -> None:
    """DRAFT 2 §2.3 rule 5 and §5's *fifty self-chained keeps*: P under
    `system/signature/` → `400 invalid_params`, so the recursion ends at the
    first link and storage from one identity is bounded."""
    conn, me = await _connect_as()
    try:
        thing = Entity(type="primitive/any", data={"keep": "chain"})
        assert (await _tree_put(conn, peer, "app/keep/c", thing)).status == 200
        first, identity = _signed_by(me, thing)
        assert (await _keep(conn, peer, first, identity, "app/keep/c")).status == 200

        pointer = invariant_signature_path(me.peer_id, thing.compute_hash())
        current = first
        for _ in range(50):
            nxt, _ = _signed_by(me, current)
            answer = await _keep(conn, peer, nxt, identity, pointer)
            assert answer.status == 400, answer.result
            assert answer.result["data"]["code"] == "invalid_params"
            current = nxt
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_keep_requires_its_identity_and_judges_it_as_carried(peer) -> None:
    """`identity` absent → `400 invalid_params`, which precedes even the
    resource check; a third member → `400 signature_unverified`.

    ⚠ **The third-member case is the one a decoding handler gets wrong**: drop
    the member it does not model, rebuild the two-member identity, hash it, and
    it equals `signer` — so such a handler accepts what one reading the map
    refuses, and stores an identity that is not the one that arrived.
    """
    conn, me = await _connect_as()
    try:
        thing = Entity(type="primitive/any", data={"keep": 2})
        assert (await _tree_put(conn, peer, "app/keep/as-carried", thing)).status == 200
        signature, identity = _signed_by(me, thing)

        missing = await asyncio.wait_for(
            conn.execute(
                uri=f"entity://{peer.keypair.peer_id}/system/signature",
                operation="keep",
                params={
                    "type": "system/signature/keep-request",
                    "data": {"signature": signature.to_dict()},
                },
            ),
            timeout=5.0,
        )
        assert missing.status == 400, missing.result
        assert missing.result["data"]["code"] == "invalid_params"

        with_extra = Entity(
            type="system/peer", data={**(identity.data or {}), "nickname": "x"},
        )
        answer = await _keep(conn, peer, signature, with_extra, "app/keep/as-carried")
        assert answer.status == 400, answer.result
        assert answer.result["data"]["code"] == "signature_unverified"
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_keep_offers_only_keep(peer) -> None:
    """§3.3's 501 row, with its mandatory default code."""
    conn = await _connect()
    try:
        answer = await asyncio.wait_for(
            conn.execute(
                uri=f"entity://{peer.keypair.peer_id}/system/signature",
                operation="remove",
                params={"type": "primitive/any", "data": {}},
            ),
            timeout=5.0,
        )
        assert answer.status == 501, answer.result
        assert answer.result["data"]["code"] == "unsupported_operation"
    finally:
        conn.close()
        await conn.wait_closed()
