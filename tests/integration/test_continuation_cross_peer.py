"""Cross-peer continuation dispatch consumer (EXTENSION-CONTINUATION
§4.2 case 3 / §4.3, v1.11 three-slot model).

These guard the Python consumer change behind the continuation v1.9
G2-dispatch-grantee conformance recipe:

  step 2 — the cross-peer dispatch is authorized by the scoped
           `dispatch_capability`, signed by the dispatching host peer
           (EXECUTE author = host peer), NOT a silent fallback to the
           broad connection/session cap (V7 §6.8);
  step 3 — the full authority chain (leaf → B-recognized root) travels
           in the dispatched envelope `included` (§4.3).

Real two-peer wire (no mocked dispatcher) so the dispatch *side effect*
is the oracle — the lesson from the v1.9 mocked-dispatcher tests. The
cross-impl verdict is the Go `convergence/c3_*` proof gate; this is the
deterministic in-repo regression guard for the same mechanics.
"""

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import (
    create_identity_entity,
    create_signature_entity,
)
from entity_core.protocol.entity import Entity
from entity_core.utils.ecf import normalize_hash
from tests.dial import accept_any_peer


@pytest.fixture
async def peer_b():
    """Target peer B — confers a B-rooted connection cap at connect and
    enforces capability scope at dispatch."""
    kp = Keypair.generate()
    peer = (
        PeerBuilder()
        .with_keypair(kp)
        .with_all_handlers()
        .debug_mode(True)
        .build()
    )
    await peer.start("127.0.0.1", 19077)
    yield peer
    await peer.stop()


def _scoped_dispatch_cap(
    kp_a, parent_hash, *, handler, operation, resource, parent_expires_at=None,
):
    """Mint the §4.2 case 3 dispatch_capability by hand: B-rooted
    (parent = the B-conferred connection cap), installer in-chain as the
    leaf granter, **granted to the dispatching host peer A** (grantee =
    A's identity = the EXECUTE author). The handle the Go validator's
    `CreateChainedCapGrantedTo` produces — built locally here since
    Python's C-3 mint helper is not yet exposed."""
    a_id = create_identity_entity(kp_a)
    a_id_hash = a_id.compute_hash()
    scoped = Entity(
        type="system/capability/token",
        data={
            "grants": [{
                "handlers": {"include": [handler]},
                "resources": {"include": [resource]},
                "operations": {"include": [operation]},
            }],
            "granter": a_id_hash,           # installer in-chain (leaf granter)
            "grantee": a_id_hash,           # host peer A == EXECUTE author
            "parent": normalize_hash(parent_hash),  # B-rooted
            "created_at": 0,
            # ⭐ **The child inherits its parent's expiry** — S-7 rev 9 makes
            # every handshake-minted capability carry `expires_at`, and a
            # link below one with **no** `expires_at` is a widening (nil
            # under finite, landed §5.6) and is refused `403`.
            #
            # This harness minted without one and the row went red, which is
            # exactly the consequence arch predicted (§15.4) and go hit twice
            # in its own check set (T-3, R9-11). **The fix is the harness's,
            # not the peer's**: a client that delegates from its connection
            # token without clamping is asking for more authority than it
            # holds, and `403` is the right answer.
            **(
                {"expires_at": parent_expires_at}
                if parent_expires_at is not None
                else {}
            ),
        },
    )
    scoped_sig = create_signature_entity(
        kp_a, scoped.compute_hash(), a_id_hash
    )
    return scoped, scoped_sig, a_id


@pytest.mark.asyncio
async def test_cross_peer_dispatch_uses_scoped_cap_and_bundles_chain(peer_b):
    """Positive control + wire shape: the dispatched EXECUTE is authored
    by host peer A, authorized by the scoped dispatch_capability (not the
    connection cap), and the full chain travels in `included`."""
    kp_a = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", 19077, kp_a, accept_identity=accept_any_peer)
    try:
        assert conn.capability is not None
        parent_hash = conn.capability["content_hash"]
        parent_expires_at = conn.capability["data"].get("expires_at")
        # V7 §PR-8: a host (A) minting a cross-peer dispatch cap for B's
        # namespace MUST name B explicitly — a peer-relative resource now
        # canonicalizes against the *granter* (A), not the verifier (B). The
        # entity-URI form (matching the request URI) is the correct cross-peer
        # expression; the bare peer-relative form previously worked only
        # because of the (now-fixed) verifier-frame canonicalization bug.
        in_scope = f"entity://{peer_b.peer_id}/system/validate/c3-inscope"
        scoped, scoped_sig, a_id = _scoped_dispatch_cap(
            kp_a, parent_hash, parent_expires_at=parent_expires_at,
            handler="system/inbox", operation="receive", resource=in_scope,
        )
        # §4.3 bundle: leaf cap + its signature + host identity + the
        # B-rooted parent cap and its chain (B's sig + B identity).
        bundle = [
            scoped.to_dict(), scoped_sig.to_dict(), a_id.to_dict(),
            conn.capability, *(conn.capability_chain or []),
        ]

        # Capture what B ingests off the wire.
        captured = []
        # ⚠ **The spy hangs off the INGESTION seam, and the seam moved.**
        # It used to wrap `_store_included_entities`, which ran on every
        # inbound frame; under core rev 7 R-1 an inbound EXECUTE's `included`
        # is request-scoped and that method is not called for one at all — so
        # the spy captured nothing and the row failed with *"no EXECUTE
        # envelope captured"*, which reads like the wire dropping the frame
        # rather than an instrument pointing at a method the path no longer
        # takes. `ingest_inbound_execute` is the EXECUTE path's own seam.
        orig = peer_b.ingest_inbound_execute

        def _spy(env, **kwargs):
            captured.append(env)
            return orig(env, **kwargs)

        peer_b.ingest_inbound_execute = _spy

        resp = await conn.execute(
            uri=f"entity://{peer_b.peer_id}/system/inbox",
            operation="receive",
            params={
                "type": "system/inbox/delivery",
                "data": {"original_request_id": "c3", "status": 200,
                         "result": {"probe": "x"}},
            },
            resource={"targets": [in_scope]},
            capability_override=scoped.to_dict(),
            capability_chain_override=bundle,
        )

        # Step 2: authorized strictly by the scoped cap (in-scope lands).
        assert resp.status == 200, resp.result

        # Find the EXECUTE envelope B ingested (not the connect frames).
        exec_envs = [
            e for e in captured
            if e.root.get("type") == "system/protocol/execute"
        ]
        assert exec_envs, "no EXECUTE envelope captured at B"
        ex = exec_envs[-1].root["data"]
        # Authored by host peer A (so B's grantee==author check passes).
        assert normalize_hash(ex["author"]) == a_id.compute_hash()
        # Authorized by the SCOPED cap — NOT the broad connection cap.
        assert normalize_hash(ex["capability"]) == scoped.compute_hash()
        assert normalize_hash(ex["capability"]) != normalize_hash(parent_hash)
        # Step 3: the full chain is bundled in `included`.
        inc = {normalize_hash(d.get("content_hash"))
               for d in exec_envs[-1].included if d.get("content_hash")}
        assert scoped.compute_hash() in inc
        assert normalize_hash(parent_hash) in inc
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_out_of_scope_denied_no_silent_escalation(peer_b):
    """Negative control (V7 §6.8): an out-of-scope dispatch under the
    scoped cap is DENIED — it must NOT silently ride the broad connection
    cap. Sanity: the same op with no override (connection cap = `*` in
    debug) succeeds, proving the override genuinely bounds authority."""
    kp_a = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", 19077, kp_a, accept_identity=accept_any_peer)
    try:
        parent_hash = conn.capability["content_hash"]
        parent_expires_at = conn.capability["data"].get("expires_at")
        # V7 §PR-8: a host (A) minting a cross-peer dispatch cap for B's
        # namespace MUST name B explicitly — a peer-relative resource now
        # canonicalizes against the *granter* (A), not the verifier (B). The
        # entity-URI form (matching the request URI) is the correct cross-peer
        # expression; the bare peer-relative form previously worked only
        # because of the (now-fixed) verifier-frame canonicalization bug.
        in_scope = f"entity://{peer_b.peer_id}/system/validate/c3-inscope"
        out_scope = "system/validate/c3-escalate"
        scoped, scoped_sig, a_id = _scoped_dispatch_cap(
            kp_a, parent_hash, parent_expires_at=parent_expires_at,
            handler="system/inbox", operation="receive", resource=in_scope,
        )
        bundle = [
            scoped.to_dict(), scoped_sig.to_dict(), a_id.to_dict(),
            conn.capability, *(conn.capability_chain or []),
        ]
        params = {
            "type": "system/inbox/delivery",
            "data": {"original_request_id": "c3", "status": 200,
                     "result": {"probe": "x"}},
        }

        # Out-of-scope under the scoped override → denied.
        denied = await conn.execute(
            uri=f"entity://{peer_b.peer_id}/system/inbox",
            operation="receive",
            params=params,
            resource={"targets": [out_scope]},
            capability_override=scoped.to_dict(),
            capability_chain_override=bundle,
        )
        assert denied.status == 403, (
            f"out-of-scope dispatch was not denied (status {denied.status}) "
            "— silent escalation to ambient/connection authority"
        )

        # Sanity: same out-of-scope op with NO override rides the broad
        # connection cap and is allowed — so 403 above is the scoped cap
        # binding authority, not an unrelated failure.
        allowed = await conn.execute(
            uri=f"entity://{peer_b.peer_id}/system/inbox",
            operation="receive",
            params=params,
            resource={"targets": [out_scope]},
        )
        assert allowed.status == 200, allowed.result
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_chain_depth_rides_the_cross_peer_wire(peer_b):
    """PROPOSAL-CONTINUATION-BOUNDS-PROPAGATION Delta 1 / anchor 3 — proven on a
    real Python↔Python wire, not a mocked dispatcher.

    A continuation advancement's ``system/bounds`` (with ``chain_depth``) MUST
    survive to the receiver's ingress so the tested value is the *global* chain
    length, inherited across the boundary, not reset per peer. Before Delta 1
    the remote branch dropped bounds and this envelope arrived bounds-less.

    This is the wire half of proposal §8 anchor 1; the full two-peer causal
    ping-pong terminating at the ceiling is the cross-impl validate-peer
    convergence pass (deferred, same scoping Go used for its anchor 1/2).
    """
    from entity_core.protocol.bounds import Bounds

    kp_a = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", 19077, kp_a, accept_identity=accept_any_peer)
    try:
        captured = []
        # ⚠ **The spy hangs off the INGESTION seam, and the seam moved.**
        # It used to wrap `_store_included_entities`, which ran on every
        # inbound frame; under core rev 7 R-1 an inbound EXECUTE's `included`
        # is request-scoped and that method is not called for one at all — so
        # the spy captured nothing and the row failed with *"no EXECUTE
        # envelope captured"*, which reads like the wire dropping the frame
        # rather than an instrument pointing at a method the path no longer
        # takes. `ingest_inbound_execute` is the EXECUTE path's own seam.
        orig = peer_b.ingest_inbound_execute

        def _spy(env, **kwargs):
            captured.append(env)
            return orig(env, **kwargs)

        peer_b.ingest_inbound_execute = _spy

        await conn.execute(
            uri=f"entity://{peer_b.peer_id}/system/tree",
            operation="get",
            params={"type": "primitive/any", "data": {"path": "data/probe"}},
            bounds=Bounds(
                chain_id="chain-xpeer", chain_depth=7, ttl=64, budget=100000
            ),
        )

        exec_envs = [
            e for e in captured
            if e.root.get("type") == "system/protocol/execute"
        ]
        assert exec_envs, "no EXECUTE envelope captured at B"
        wire_bounds = exec_envs[-1].root["data"].get("bounds")
        assert wire_bounds is not None, (
            "bounds dropped on the cross-peer wire — Delta 1 regression "
            "(the remote branch must not drop system/bounds for a chain dispatch)"
        )
        assert wire_bounds["chain_depth"] == 7, (
            f"chain_depth did not survive the wire: {wire_bounds!r}"
        )
        assert wire_bounds["chain_id"] == "chain-xpeer"
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_crosspeer_bound_terminal_is_attributable(peer_b):
    """Cross-impl anchor-1 WARN follow-up (entity-core-go
    `2026-07-18-crosspeer-continuation-bounds-anchor1-cohort.md`, finding 2):
    when a cross-peer continuation chain hits a resource bound at B's ingress,
    the wire response B returns MUST name the bound (``ttl_exhausted`` /
    ``budget_exhausted``) — NOT a generic ``bad_request``.

    Go's probe bound a lost marker reading ``status=400 code="bad_request"`` at
    the terminal and WARN'd because ``bad_request`` is not an attributable
    bounds reason. The pre-dispatch bounds check (peer ingress) is the exact
    site: an inbound EXECUTE arriving with ttl already at 0 is refused
    *before* any handler runs, so the honest terminal has to be spelled at that
    check — the sender-side lost-marker attribution the continuation handler
    already does never reaches the wire code the *caller* observes.

    This is the same wire surface `relay.py` already emits for source-route
    `ttl_hops` exhaustion (`ttl_exhausted`/400); the core bounds check must be
    consistent with it.
    """
    from entity_core.protocol.bounds import Bounds

    kp_a = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", 19077, kp_a, accept_identity=accept_any_peer)
    try:
        # ttl already exhausted on arrival — refused at B's pre-dispatch bounds
        # check, before the tree handler runs.
        resp = await conn.execute(
            uri=f"entity://{peer_b.peer_id}/system/tree",
            operation="get",
            params={"type": "primitive/any", "data": {"path": "data/probe"}},
            bounds=Bounds(chain_id="chain-ttl", ttl=0, budget=100000),
        )
        assert resp.status == 400, resp.result
        # Error results ride the wire as a `system/protocol/error` typed entity
        # (V7 §3.3): the code is under `data`.
        assert resp.result["data"]["code"] == "ttl_exhausted", (
            "cross-peer TTL-exhausted terminal is not attributable — Go's "
            f"anchor-1 WARN: expected code='ttl_exhausted', got {resp.result!r}"
        )

        # budget exhausted on arrival — the same attributable-terminal rule.
        resp2 = await conn.execute(
            uri=f"entity://{peer_b.peer_id}/system/tree",
            operation="get",
            params={"type": "primitive/any", "data": {"path": "data/probe"}},
            bounds=Bounds(chain_id="chain-bud", ttl=64, budget=0),
        )
        assert resp2.status == 400, resp2.result
        assert resp2.result["data"]["code"] == "budget_exhausted", (
            f"cross-peer budget-exhausted terminal is not attributable: {resp2.result!r}"
        )
    finally:
        conn.close()
        await conn.wait_closed()
