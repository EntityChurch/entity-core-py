"""§6.8's handler-grant refusal has its own 403 code, and it is not the default.

`0.8.3.6` gave the failure a name and `0.8.3.13` pinned the code after arch's
census found **no seat in the cohort emitting it** — go sent the undefined
string `missing`, rust sent `capability_denied` from
`dispatch_tree_only_handler`, and this peer sent `capability_denied` too.

§3.3's 403 row states the discriminator, and it is not a shade of meaning:

    the two codes split on **whether a coverage check ran**. `capability_denied`
    says an authorization check was evaluated and denied — the caller's
    capability, or the serve bound it is evaluated under (§6.3), does not cover
    the access; `permission_denied` says the handler holds no valid credential,
    so no check can be evaluated on its authority. A valid handler grant that
    does not cover an access is therefore `capability_denied`, never
    `permission_denied`.

.. rubric:: Why this arm had no test at all

Not a single row in 4,765 asserted *anything* about the code this path emits —
the change from `capability_denied` to `permission_denied` broke nothing. The
arm is unreachable from any ordinary call because the peer **seeds a grant for
every registered handler** at build (`_create_handler_grants`), which is what
§6.9 requires and is the half rust was missing. A correctly-built peer never
takes this branch, so the branch's wire code was never observed by anything —
and an unobserved wire code is a coin flip that happens to have landed the
same way in every local assertion.

.. rubric:: ⚠ B-2 moved this arm, and the file now drives the other half

The row used to **unbind** the grant, because that was the cheap way to reach
the branch. **B-2 (proposal B DRAFT 3) makes an absent grant mean something
else**: an own handler with an empty declared scope has no grant at all, and
*"§6.8 reads the absence as admitting nothing"* — the handler dispatches
under an empty authority rather than being refused. Since F107 also rules
that `max_scope` is not a declaration of scope, `system/*` (which serves
`system/status`) is exactly such a handler, so the old fixture now describes
the **normal** state of a conformant peer.

So this file drives the arm that is still a refusal, and which the old
docstring already named as the identical branch: a grant that is **present
and fails validation** — a non-local granter, a signature that does not
verify, an expired bound. Those are states an attacker or a bad migration can
produce on a live peer, and they are the ones where *"the handler holds no
valid credential"* is true. :func:`test_an_absent_grant_is_not_a_refusal`
holds the other half, so the two cannot be conflated again.
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import Peer, PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_identity_entity
from tests.dial import accept_any_peer

PORT = 19094


def _corrupt_handler_grant(peer: Peer, path: str) -> str:
    """Bind a grant that is **present and fails validation** at whichever
    handler serves ``path``. Returns the pattern it corrupted.

    The granter is a **foreign** identity, which §6.8's validation refuses
    (*"handler grants must be locally issued"*, spec-gap §S2) — an invalid
    credential, not an absent one, so it is the arm B-2 leaves as a refusal.

    The grant is keyed by the **handler's registered pattern**, not by the
    request path: `system/status` is served by `system/*`, so a fixture
    writing to `system/capability/grants/system/status` touches nothing that
    dispatch reads, the request answers `200`, and the row passes for the
    wrong reason. That is how the strip-based version of this fixture failed
    on its first run. Resolving the pattern through the peer's own resolver
    is what makes the write provably the one dispatch will look for.
    """
    from entity_core.capability.grant_signing import (
        build_signed_handler_grant,
        grant_signature_path,
    )
    from entity_core.storage.emit import EmitContext

    handler = peer._resolve_handler(path)
    assert handler is not None, f"no handler serves {path!r}"

    # Signed by a key that is not this peer's: the signature itself verifies,
    # so the refusal is about the granter rather than about the crypto.
    stranger = Keypair.generate()
    grant, signature, identity = build_signed_handler_grant(stranger, [])
    emit_ctx = EmitContext.bootstrap()
    peer.content_store.put(identity)
    peer.emit_pathway.emit(
        f"system/capability/grants/{handler.pattern}", grant, emit_ctx,
    )
    peer.emit_pathway.emit(
        grant_signature_path(grant.compute_hash()), signature, emit_ctx,
    )
    assert peer._get_handler_grant(handler.pattern) is None, (
        "the corrupted grant still validated, so the row below would pass "
        "for the wrong reason"
    )
    return handler.pattern


@pytest.fixture
async def server_peer():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT)
    yield peer
    await peer.stop()


@pytest.mark.asyncio
async def test_a_handler_with_an_invalid_grant_answers_permission_denied(
    server_peer: Peer,
) -> None:
    """The row. `403 permission_denied` — **not** `capability_denied`.

    The caller here holds a perfectly good connection capability; nothing
    about *its* authority is in question and nothing of it is read. Telling
    it `capability_denied` names the remedy *present a wider capability*,
    which cannot help, and hides a peer-side misconfiguration behind what
    looks like a routine authorization refusal.
    """
    _corrupt_handler_grant(server_peer, "system/status")

    keypair = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", PORT, keypair, accept_identity=accept_any_peer)
    try:
        response = await conn.execute(
            uri=f"entity://{server_peer.peer_id}/system/status",
            operation="get",
        )
    finally:
        conn.close()
        await conn.wait_closed()

    body = response.result or {}
    data = body.get("data") if isinstance(body.get("data"), dict) else body
    assert (int(response.status), data.get("code")) == (403, "permission_denied"), (
        f"a handler whose own grant fails validation answered "
        f"{(int(response.status), data.get('code'))}; §6.8's refusal is "
        f"`permission_denied` (0.8.3.13) — no coverage check ran, so there is "
        f"nothing for `capability_denied` to be about"
    )


@pytest.mark.asyncio
async def test_an_absent_grant_is_not_a_refusal(server_peer: Peer) -> None:
    """**B-2's other half: absence admits nothing, and is not a refusal.**

    > *"A handler grant is mandatory at every dispatch — except an own
    > handler with an empty scope, whose absence admits nothing."* (§6.8)

    `system/*` serves `system/status` and declares only a `max_scope`, which
    F107 rules is not a declaration of scope — so a conformant peer writes
    **no grant** for it, and this request must still be served. The row
    above and this one are the two halves of one branch, and conflating them
    is a bug in either direction: refusing the absence breaks every
    serve-bound handler on the peer (311 integration rows, measured), and
    admitting an *invalid* grant as if it were absent turns a tampered grant
    into a working handler.
    """
    pattern = server_peer._resolve_handler("system/status").pattern
    assert server_peer.entity_tree.get(
        server_peer.entity_tree.normalize_uri(
            f"system/capability/grants/{pattern}",
        ),
    ) is None, (
        f"{pattern} holds a grant, so this row is not driving the absent "
        f"case at all"
    )

    keypair = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", PORT, keypair, accept_identity=accept_any_peer)
    try:
        response = await conn.execute(
            uri=f"entity://{server_peer.peer_id}/system/status",
            operation="get",
        )
    finally:
        conn.close()
        await conn.wait_closed()

    assert int(response.status) == 200, (
        f"a handler with no grant was refused {int(response.status)}; under "
        f"B-2 the absence admits nothing but does not refuse the dispatch"
    )


@pytest.mark.asyncio
async def test_a_covered_caller_at_an_intact_handler_still_succeeds(
    server_peer: Peer,
) -> None:
    """The control, and it is load-bearing twice over.

    Without it the row above is satisfied by a peer that answers
    `permission_denied` to everything — and, more quietly, by one whose
    handler-grant seeding has broken altogether, which is the failure mode
    that would make the row above pass for the wrong reason on every handler
    in the tree.
    """
    keypair = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", PORT, keypair, accept_identity=accept_any_peer)
    try:
        response = await conn.execute(
            uri=f"entity://{server_peer.peer_id}/system/status",
            operation="get",
        )
    finally:
        conn.close()
        await conn.wait_closed()

    assert int(response.status) == 200, (
        f"an intact handler answered {int(response.status)}; the row above "
        f"means nothing if the grant seeding is broken for every handler"
    )


@pytest.mark.asyncio
async def test_an_uncovered_caller_is_still_capability_denied(
    server_peer: Peer,
) -> None:
    """The **discriminator**, and the reason this file is three rows.

    §3.3's split is only meaningful if the two codes reach different inputs.
    A caller whose capability does not cover the access, at a handler whose
    own grant is intact, is the other side: a coverage check **ran** and
    denied, so it is `capability_denied` and must not drift onto the new
    code. A peer that renamed its 403 wholesale passes both rows above and
    fails this one.
    """
    keypair = Keypair.generate()
    other = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", PORT, keypair, accept_identity=accept_any_peer)
    other_conn = await Connection.connect("127.0.0.1", PORT, other, accept_identity=accept_any_peer)
    try:
        assert other_conn.capability is not None
        response = await conn.execute(
            uri=f"entity://{server_peer.peer_id}/system/status",
            operation="get",
            capability_override=other_conn.capability,
            capability_chain_override=[],
            # B's identity entity rides along deliberately. Without it the
            # grantee does not resolve and §5.2a's PR-3 carve-out answers
            # `401 unresolvable_grantee` — a structurally-authz failure the
            # spec surfaces as 401 by explicit choice, which would make this
            # discriminator assert nothing about the 403 split at all.
            # Measured on this row's first run.
            included=[create_identity_entity(other).to_dict()],
        )
    finally:
        conn.close()
        await conn.wait_closed()
        other_conn.close()
        await other_conn.wait_closed()

    body = response.result or {}
    data = body.get("data") if isinstance(body.get("data"), dict) else body
    assert (int(response.status), data.get("code")) == (403, "capability_denied"), (
        f"a caller presenting another peer's capability answered "
        f"{(int(response.status), data.get('code'))}; a coverage check ran "
        f"and denied, which is `capability_denied` — the handler's own grant "
        f"was never in question"
    )
