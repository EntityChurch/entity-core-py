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

Reaching it needs the grant removed *after* build, which is what
:func:`_strip_handler_grant` does. That is not a contrived state: §6.8's
validation arm reaches the identical branch for a grant that is present and
**fails** validation — a non-local granter, a signature that does not verify,
an expired temporal bound — and those are states an attacker or a bad
migration can produce on a live peer.
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import Peer, PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_identity_entity

PORT = 19094


def _strip_handler_grant(peer: Peer, path: str) -> str:
    """Unbind the grant of whichever handler serves ``path``, so §6.8's
    resolution finds nothing — the *missing* arm of the same branch the
    *invalid* arm reaches. Returns the pattern it stripped.

    The grant is keyed by the **handler's registered pattern**, not by the
    request path: `system/status` is served by `system/*`, so a fixture that
    unbinds `system/capability/grants/system/status` removes nothing, the
    dispatch finds the real grant, and the request answers `200`. That is
    how this fixture failed on its first run — a negative setup that
    silently did nothing, which is the failure mode a stripping fixture is
    most prone to. Resolving the pattern through the peer's own resolver is
    what makes the strip provably the one dispatch will look for.
    """
    handler = peer._resolve_handler(path)
    assert handler is not None, f"no handler serves {path!r}"
    uri = peer.entity_tree.normalize_uri(
        f"system/capability/grants/{handler.pattern}"
    )
    assert peer.entity_tree.get(uri) is not None, (
        f"no grant bound at {uri} to strip — the peer did not seed one, so "
        f"the row below would pass for the wrong reason"
    )
    peer.entity_tree.remove(uri)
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
async def test_a_handler_with_no_grant_answers_permission_denied(
    server_peer: Peer,
) -> None:
    """The row. `403 permission_denied` — **not** `capability_denied`.

    The caller here holds a perfectly good connection capability; nothing
    about *its* authority is in question and nothing of it is read. Telling
    it `capability_denied` names the remedy *present a wider capability*,
    which cannot help, and hides a peer-side misconfiguration behind what
    looks like a routine authorization refusal.
    """
    _strip_handler_grant(server_peer, "system/status")

    keypair = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", PORT, keypair)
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
        f"a handler whose own grant is missing answered "
        f"{(int(response.status), data.get('code'))}; §6.8's refusal is "
        f"`permission_denied` (0.8.3.13) — no coverage check ran, so there is "
        f"nothing for `capability_denied` to be about"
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
    conn = await Connection.connect("127.0.0.1", PORT, keypair)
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
    conn = await Connection.connect("127.0.0.1", PORT, keypair)
    other_conn = await Connection.connect("127.0.0.1", PORT, other)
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
