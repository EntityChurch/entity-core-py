"""PD-2's presented credential comes from the TARGET, by connecting — so the
gate cannot run before the connection exists.

post-0.8.3.29 DRAFT 2 §5, *"Where a sub-dispatch's presented credential comes
from"*:

> From the target, by the ordinary route: §6.9a.2, the `authenticate`
> response's grant *"is the path by which a remote peer receives authority
> over the local peer's namespace"* … That grant is minted by the target and
> names the connecting peer, **which is §1.4 PD-2's presented credential word
> for word.** … Connecting spends no handler's grant — `authenticate` carries
> no capability — so it is outside PD-2's scope test. **An implementation that
> refuses before it has connected to receive the credential, or that sends a
> handler's dispatch by a path that never reaches the gate, departs from PD-2
> as written.**

`entity-core-go` found this at this seat (`ROUTING-2026-10-19-e` §1, P-2) and
arch ruled it twice (`ROUTING-2026-10-19-b` §2, restated in `-19-c` item 3):
*"py: connect first, then check."*

.. rubric:: ⛔ Why this was invisible here, and what it cost

This peer ran the gate **before** `_remote_execute`, so the only credential it
could ever see was one a caller thought to hand in as a parameter. Nothing
hands one in on the ordinary path. So Dimension 4 was decided entirely by the
executing handler's own `peers` scope, and **a handler that dispatches at a
peer it is HANDED could not function with a narrow grant at all** — the next
hop of a relay comes from a source route, a route table or the caller, and no
scope written at build time can enumerate it.

We resolved that by giving `system/relay` `peers: ["*"]` and arguing for it,
and the argument was sound *given the ordering*. The ordering was the defect.
**arch rules the open-relay posture conformant either way**, so this does not
change what a peer may declare — it changes whether a narrow declaration can
work, and *a rule only the widest grant can satisfy is not a rule.*

.. rubric:: Why the rows need two REAL peers

The credential is minted by the target during `authenticate`. There is no way
to observe *"the grant the target delivered relaxed Dimension 4"* without a
target that completes a handshake and mints one — a fabricated peer id with no
listener produces no credential, which is the case
`test_outbound_sub_dispatch_authorization_pd2.py` already covers (and which
that file's rows discriminate by `403` vs `502`, both pre-transport). These
rows are the other half: the dispatch is **permitted**, and the only thing
that permits it arrived over a socket.

.. rubric:: The pair

Per `GUIDE-CONFORMANCE` §2.4a and F165, the refused input is paired with an
admitted one, and they differ in **one** input — what B's grant resolver hands
A on connect. A refusal-only row is satisfied by a peer that refuses every
outbound dispatch; an admitted-only row is satisfied by a peer with no gate.
"""

from __future__ import annotations

import pytest

from entity_core.capability.grant import Grant
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder

#: Free on this host and in this tree, checked with `ss -ltnp` and a grep of
#: `tests/` before they were written (the standing port discipline — this has
#: cost real sessions seven times).
A_PORT = 19601
B_PORT = 19602

#: The dispatch under test. `system/tree:get` is used rather than a relay
#: forward because it needs no second hop to exist: the question is whether
#: the gate let the dispatch leave, not what the far end did with it.
TARGET_HANDLER = "system/tree"
TARGET_OPERATION = "get"
TARGET_RESOURCE = "system/type/probe"


def _narrow_handler_grant() -> dict:
    """The executing handler's own grant, declaring **no `peers`**.

    This is the shape every built-in here carries by default, and the one
    §5.2 Dimension 4's absent-field default bounds to the local peer. It is
    the input: with it, the dispatch below is refused unless a target-minted
    credential relaxes Dimension 4 — which is the whole rule.
    """
    return {
        "grants": [
            Grant.create(
                handlers=[TARGET_HANDLER],
                operations=[TARGET_OPERATION],
                resources=["/*/*"],
            ).to_dict(),
        ],
    }


async def _dispatch_from_a_to_b(peer_a, b_peer_id: str):
    """Drive the outbound sub-dispatch the gate guards, as a handler would."""
    return await peer_a._dispatch_local_execute(
        f"entity://{b_peer_id}/{TARGET_HANDLER}",
        TARGET_OPERATION,
        {"data": {"path": TARGET_RESOURCE}},
        _narrow_handler_grant(),
        None,
        None,
        resource_targets=[TARGET_RESOURCE],
    )


class _Harness:
    def __init__(self, a, b, b_peer_id, a_peer_id=None):
        self.a, self.b, self.b_peer_id = a, b, b_peer_id
        self.a_peer_id = a_peer_id


async def _two_peers(b_grants):
    """A dials B. ``b_grants`` is what B's resolver hands A on connect.

    ⚠ **B is NOT in `debug_mode` and A is not an admin peer of B** — both of
    those return B's broad `default_grants` and would hand A authority the row
    did not choose, which makes the admitted and refused inputs the same
    input.
    """
    a_kp, b_kp = Keypair.generate(), Keypair.generate()

    peer_a = PeerBuilder().with_keypair(a_kp).with_all_handlers().build()
    peer_b = (
        PeerBuilder()
        .with_keypair(b_kp)
        .with_all_handlers()
        .with_grant_resolver(lambda _peer_id, _hash: b_grants)
        .build()
    )

    await peer_a.start("127.0.0.1", A_PORT)
    await peer_b.start("127.0.0.1", B_PORT)
    peer_a.register_remote(
        b_kp.peer_id, f"127.0.0.1:{B_PORT}",
        public_key=b_kp.public_key_bytes(),
    )
    return _Harness(peer_a, peer_b, b_kp.peer_id, a_kp.peer_id)


class TestTheGateRunsOnTheGrantTheTargetDelivered:
    @pytest.mark.asyncio
    async def test_a_narrow_handler_grant_dispatches_under_the_targets_grant(
        self,
    ):
        """⭐ **The admitted input, and the row this whole change exists for.**

        A's handler grant declares no `peers`, so Dimension 4 refuses it
        locally. B mints A a grant covering exactly this dispatch when A
        connects. Per §6.9a.2 that grant **is** PD-2's presented credential,
        so the gate must relax Dimension 4 to it and let the dispatch leave.

        Measured before the fix: `403` — *"the executing handler's grant does
        not authorize get on system/tree in peer B's namespace (§1.4 PD-2,
        §5.2 Dimension 4 (peers), or 1-2)"* — with B listening, granting, and
        never asked.
        """
        h = await _two_peers([
            Grant.create(
                handlers=[TARGET_HANDLER],
                operations=[TARGET_OPERATION],
                resources=[TARGET_RESOURCE],
            ),
        ])
        try:
            result = await _dispatch_from_a_to_b(h.a, h.b_peer_id)

            assert result.status != 403, (
                f"the dispatch was refused ({result.code}: {result.error!r}) "
                "though the target minted a grant covering it — PD-2 ran "
                "before the connection existed, which DRAFT 2 §5 names as a "
                "departure from PD-2 as written"
            )
            # It left the peer and B answered. B's tree holds no entity at
            # the probe path, so `get` is a 404 FROM B — which is positive
            # evidence the dispatch was carried, not refused.
            assert result.status in (200, 404), result
        finally:
            await h.a.stop()
            await h.b.stop()

    @pytest.mark.asyncio
    async def test_the_same_dispatch_is_refused_when_the_target_grants_nothing(
        self,
    ):
        """The refused twin — one input different: B grants A nothing.

        Without this row the row above is satisfied by a peer that connects
        and then does not gate at all, which is the *other* half of DRAFT 2
        §5's sentence (*"or that sends a handler's dispatch by a path that
        never reaches the gate"*). **Connecting first is only correct if the
        gate still runs after it.**

        ⚠ **Under core -I the refusal is B's, not A's** (go `-16-i` §1). B's
        credential is rooted at B and names A, so A relaxes Dimension 4 on it
        without judging what it covers, and B refuses on arrival. The row
        holds only because A carries B's code back: before
        ``_remote_execute_result`` a remote refusal arrived as
        ``(403, None)``.
        """
        h = await _two_peers([])
        try:
            result = await _dispatch_from_a_to_b(h.a, h.b_peer_id)

            assert (result.status, result.code) == (403, "capability_denied"), (
                "a dispatch no grant covers — not the handler's, not the "
                f"target's — was permitted (status={result.status}, "
                f"error={result.error!r}): connecting first has become a "
                "bypass instead of a credential"
            )
        finally:
            await h.a.stop()
            await h.b.stop()

    @pytest.mark.asyncio
    async def test_no_credential_is_fetched_when_one_could_not_cure_the_denial(
        self,
    ):
        """⭐ **F67's ceiling, as a STRUCTURAL property rather than a
        behavioural one — and this row was written the other way first.**

        The first draft drove the obvious behavioural shape: B grants `put`,
        A's handler grant has only `get`, assert the `put` stays refused. It
        passed. **It also passed with the ceiling deleted** — mutating the
        re-gate into F67 itself (`outbound_denied = None` the moment a
        credential is obtained) left it green, while the refused twin above
        reddened. So it was never measuring the ceiling.

        The reason is the property this row asserts instead: a credential is
        fetched **only when Dimension 4 is the entire obstacle**, which means
        dimensions 1-3 have *already* passed on the executing handler's own
        grant before any credential exists. A dispatch whose operation the
        handler's grant does not cover never reaches the credential path at
        all — so the confused deputy is not merely refused here, **it is
        unconstructible**, and no behavioural row can tell that from a
        refusal.

        ⚠ Which also says where the danger now lives: not in the re-gate, but
        in :meth:`_dimension_4_would_cure`. Widening it — or calling it in
        place of the gate — is what would reopen F67. It hardcodes
        `relax_peers=True` and returns a bool for that reason, and this row
        asserts the behaviour that makes the hardcoding load-bearing.
        """
        h = await _two_peers([
            Grant.create(
                handlers=[TARGET_HANDLER],
                operations=["get", "put"],
                resources=["/*/*"],
            ),
        ])
        dialed: list[str] = []
        original = type(h.a)._target_minted_credential

        async def _spy(self, uri):
            dialed.append(uri)
            return await original(self, uri)

        type(h.a)._target_minted_credential = _spy  # type: ignore[assignment]
        try:
            result = await h.a._dispatch_local_execute(
                f"entity://{h.b_peer_id}/{TARGET_HANDLER}",
                "put",
                {"data": {"path": TARGET_RESOURCE, "entity": {}}},
                _narrow_handler_grant(),  # `get` only — Dimension 2 refuses
                None,
                None,
                resource_targets=[TARGET_RESOURCE],
            )

            assert result.status == 403, (
                "an operation the executing handler's grant does not cover "
                f"was permitted (status={result.status}, "
                f"error={result.error!r})"
            )
            assert dialed == [], (
                "a credential was fetched for a denial it could not cure "
                f"({dialed}) — Dimension 4 is the only dimension a presented "
                "credential may relax (§1.4), so dispatching to collect one "
                "here reaches a peer on the authority of a handler that has "
                "none, and is the dial an unauthorized handler should never "
                "be able to cause"
            )
        finally:
            type(h.a)._target_minted_credential = original  # type: ignore[assignment]
            await h.a.stop()
            await h.b.stop()

    @pytest.mark.asyncio
    async def test_a_hop_reachable_only_by_reentry_is_not_unreachable(self):
        """⛔ **C-4's *unreachable* means NO ROUTE, not *the pool could not
        dial* — and the first build of it asked the pool.**

        arch's C-4 moved the answer for a hop that cannot be connected to
        from the gate's `403` to the transport fact. Whether *this* hop can
        be connected to is a question `_remote_execute` answers in **two**
        steps: the outbound pool, and then the inbound connection this peer
        accepted from the target, over which it originates by reentry
        (§6.11 (b)). `_target_minted_credential` asked only the first, so a
        hop reachable **only** by reentry was reported unreachable — a claim
        about the transport that is not true of it.

        ⚠ **go's gate found this on the first run after C-4 landed, and the
        way it surfaced is the part to remember.**
        `origination.dispatch_outbound_ambient_refused` points the
        sub-dispatch at the **validator's own** echo handler — a peer that is
        a connected client with no dialable address, so the pool fails and
        the inbound connection is right there. The row had passed at this
        seat for rounds as the relayed `403`. It did not go red: it fell
        through to a SKIP whose stated reason is a param-validation refusal,
        which is not what happened — **and a skip counts as a failure.** A
        ruling adopted at one seam can turn a counterpart's PASS into a skip
        that misreports its own cause.

        Here B is dispatched at A, and B has no route to A but holds A's
        inbound connection. A mints B nothing, so the honest answer is the
        gate's unrelaxed denial.
        """
        h = await _two_peers([
            Grant.create(
                handlers=[TARGET_HANDLER],
                operations=[TARGET_OPERATION],
                resources=[TARGET_RESOURCE],
            ),
        ])
        try:
            # One dispatch A→B first, so B holds a live inbound connection
            # from A. Without it there is no reentry channel and the row
            # would measure the plain unreachable arm.
            await _dispatch_from_a_to_b(h.a, h.b_peer_id)
            assert h.b._inbound_for_reentry(h.a_peer_id) is not None, (
                "B does not hold an inbound connection from A; this row "
                "would measure the no-route arm instead of the reentry one"
            )

            result = await h.b._dispatch_local_execute(
                f"entity://{h.a_peer_id}/{TARGET_HANDLER}",
                TARGET_OPERATION,
                {"data": {"path": TARGET_RESOURCE}},
                _narrow_handler_grant(),
                None,
                None,
                resource_targets=[TARGET_RESOURCE],
            )

            assert result.status != 502, (
                f"a hop reachable by reentry was answered as unreachable "
                f"({result.status} {result.code}: {result.error!r}) — C-4's "
                f"transport arm is for a hop with NO route, and this peer "
                f"holds the inbound connection it would originate over"
            )
            assert (result.status, result.code) == (403, "capability_denied"), (
                f"status={result.status} code={result.code} "
                f"error={result.error!r}"
            )
        finally:
            await h.a.stop()
            await h.b.stop()
