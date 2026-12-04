"""§6.5: the envelope's own signature is not ingested `[MUST]` (0.8.3.18).

    A signature whose `target` is the envelope's root entity — the request's,
    or the response's — is consumed from `included` by `verify_request` (§5.2)
    and dereferenced by nothing after it; binding it would persist one entry
    per request, which §4.10(b) forbids. It is skipped in the content store and
    the tree alike, so every peer holds the same post-state for one envelope.

.. rubric:: This was not in our worklist

`entity-system-architecture` landed `0.8.3.18` with the impl-impact column
reading **"stop binding it. Census not taken."** — so no seat had been read for
it, and the per-seat relay that reached us (`entity-core-go`
`ROUTING-2026-10-01-b` §2) predates the census and does not list it. We had
the defect: every signed EXECUTE left a permanent
`system/signature/{hex(execute hash)}` binding **and** a content-store entry.

**Nothing could ever read either one.** The request's content hash is unique
per request, so no second lookup can name it — the entries are write-only.
That is unbounded growth proportional to traffic, which is precisely what
§4.10(b)'s resource bound forbids, and it also means two peers that have seen
different numbers of requests hold different post-states for the same
envelope, which is the cross-impl property the `[MUST]` is really protecting.

.. rubric:: Why a local suite could not see it

Nothing *breaks*. The binding is correct, idempotent, and inert; it simply
accumulates. A suite that asserts behaviour per request sees a green peer at
request 1 and at request 100,000. The only observable is the **absence** of a
tree entry, which is what these rows assert — and an absence has to be
asked for deliberately.
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import Peer, PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.utils.path import invariant_signature_path

PORT = 19095


@pytest.fixture
async def server_peer():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT)
    yield peer
    await peer.stop()


def _signature_bindings(peer: Peer) -> list[str]:
    """Every `system/signature/*` path currently bound in the peer's tree."""
    return [
        uri for uri, _h in peer.entity_tree.all_bindings()
        if "/system/signature/" in uri
    ]


@pytest.mark.asyncio
async def test_a_signed_execute_leaves_no_signature_binding(
    server_peer: Peer,
) -> None:
    """The row. A signed EXECUTE adds no binding keyed by its own hash.

    Asserted as a **steady-state delta** rather than against an absolute
    path, for two reasons. An absolute-path assertion is satisfied by a peer
    that bound the request signature under a path this row guessed wrong.
    And the measurement has to start *after* a warm-up request, because the
    first EXECUTE on a connection legitimately binds a non-root signature
    that later ones do not repeat — measured on this row's first draft,
    which asserted a zero delta from request one and saw exactly one
    binding appear. That one is ingestion working correctly; the rule is
    narrow, and a row that cannot tell the two apart would read the fix as
    "stop ingesting signatures."
    """
    keypair = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", PORT, keypair)
    try:
        # Warm-up: settle anything a first request on a fresh connection
        # legitimately binds.
        warm = await conn.execute(
            uri=f"entity://{server_peer.peer_id}/system/status",
            operation="get",
        )
        assert int(warm.status) == 200

        before = set(_signature_bindings(server_peer))
        for _ in range(5):
            response = await conn.execute(
                uri=f"entity://{server_peer.peer_id}/system/status",
                operation="get",
            )
            assert int(response.status) == 200
        after = set(_signature_bindings(server_peer))
    finally:
        conn.close()
        await conn.wait_closed()

    assert after == before, (
        f"five signed EXECUTEs added {len(after - before)} signature "
        f"binding(s): {sorted(after - before)}. §6.5 skips the envelope's own "
        f"signature — these are keyed by a per-request hash nothing can look "
        f"up again, so they are unbounded growth (§4.10(b))"
    )


@pytest.mark.asyncio
async def test_the_binding_does_not_grow_with_traffic(
    server_peer: Peer,
) -> None:
    """The property §4.10(b) actually cares about, stated as a bound.

    The row above would pass on a peer that binds the first request's
    signature and then dedupes; this one would not. It is the difference
    between *"we fixed the entry"* and *"the surface no longer grows"*.
    """
    keypair = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", PORT, keypair)
    try:
        counts = []
        for _ in range(3):
            for _ in range(10):
                await conn.execute(
                    uri=f"entity://{server_peer.peer_id}/system/status",
                    operation="get",
                )
            counts.append(len(_signature_bindings(server_peer)))
    finally:
        conn.close()
        await conn.wait_closed()

    assert counts[0] == counts[1] == counts[2], (
        f"signature-binding count moved across three batches of ten "
        f"requests: {counts}. The post-state for one envelope must not "
        f"depend on how many envelopes preceded it"
    )


@pytest.mark.asyncio
async def test_a_non_root_signature_in_the_same_envelope_is_still_bound(
    server_peer: Peer,
) -> None:
    """**The control**, and `0.8.3.18`'s own vector names it: *"an `included`
    capability's signature in the same envelope is bound."*

    Without it, this file is satisfied by a peer that stopped ingesting
    signatures altogether — a far worse regression than the one being fixed,
    because *"a capability whose signature is only held in memory leaves
    every chain rooted at it unverifiable locally"* (§6.5's 0.8.2.19
    paragraph). The rule is narrow on purpose: **only** the signature whose
    target is the root.

    Driven directly against `_bind_envelope_signatures` with a
    two-signature envelope rather than through a handshake, because the
    discrimination is the whole point and an end-to-end driver cannot put
    both signatures in one envelope on demand. Here the root-targeting one
    and the other-targeting one differ in exactly the field the rule reads,
    and nothing else.
    """
    signer = Keypair.generate()
    identity = create_identity_entity(signer)
    identity_hash = identity.compute_hash()

    # The "root" — stands in for an EXECUTE. Its own signature must be skipped.
    root = Entity(type="system/protocol/execute/response", data={"status": 200})
    root_hash = root.compute_hash()
    root_sig = create_signature_entity(signer, root_hash, identity_hash)

    # Any other entity in the same envelope. Its signature MUST be bound.
    other = Entity(type="primitive/any", data={"v": 1})
    other_hash = other.compute_hash()
    other_sig = create_signature_entity(signer, other_hash, identity_hash)

    envelope = Envelope(
        root=root.to_dict(),
        included=[
            identity.to_dict(),
            root_sig.to_dict(),
            other.to_dict(),
            other_sig.to_dict(),
        ],
    )
    server_peer._bind_envelope_signatures(envelope)

    tree = server_peer.entity_tree
    root_path = tree.normalize_uri(
        invariant_signature_path(signer.peer_id, root_hash)
    )
    other_path = tree.normalize_uri(
        invariant_signature_path(signer.peer_id, other_hash)
    )

    assert tree.get(other_path) is not None, (
        f"a non-root signature in the envelope was not bound at {other_path}; "
        f"0.8.3.18 removes ONLY the signature whose target is the envelope "
        f"root, and dropping the rest leaves every chain rooted at that "
        f"entity unverifiable locally (§6.5, 0.8.2.19)"
    )
    assert tree.get(root_path) is None, (
        f"the envelope's OWN signature was bound at {root_path}; it is "
        f"consumed from `included` by verify_request and dereferenced by "
        f"nothing after it"
    )
