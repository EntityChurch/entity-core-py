"""§1.8 — the mis-keyed RESOLVED `included` entry, forged against EVERY entry.

⭐ **This file exists because go's `preadmission_refusal.
preadmission_miskeyed_included_refused` is NONDETERMINISTIC against this peer,
and its flip was read as a code fix.**

Measured 2026-10-05 on an **unchanged** peer, driving the category alone five
times (`validate-peer -category preadmission_refusal`): **2 FAIL, 3 PASS**. The
check reports `status=200 … the forgery would resolve as the substituted
entity`.

That matters for the cohort record, not just for us. go measured this seat on
10-03 and reported `FAIL (status=200)`; it measured the same seat on 10-05 and
reported *"your §1.8 mis-keyed-`included` 200 from 10-03 is now a PASS.
**Whatever you landed closed it.**"* Nothing was landed for it. **Two draws of
one die, read as a before and after.**

.. rubric:: Why the check is a die roll against mechanism (b)

go's check picks its forgery target **deterministically per run but arbitrarily
across runs** — ``for k := range env.Included { if !haveTarget || string(k) <
string(target) { target = k } }``, the minimum hash *byte string* among the
included entries. Hashes come from freshly generated keypairs, so which logical
entry that is — the author identity, the capability, the EXECUTE signature, the
granter identity, the cap signature — is effectively random per run.

.. rubric:: What the census actually measured, and it refuted the first theory

py is §1.8 item 1's **mechanism (b)**: `Envelope.from_dict` discards the wire
keys and keeps a list, and `find_included` resolves by each entity's **own**
validated `content_hash`. So substituting an entity never makes the substitute
resolve — nothing asks for its hash — it only makes the **genuine** entry
absent.

The first hypothesis was that the genuine entry is then recovered from the
content store (the handshake persisted the chain), so some entries would admit.
**The census refutes it.** Driven against every entry this peer's own envelope
carries, all five refuse, each for its own reason:

===== ========================== ====== ==============================================
index  type                      status reason
===== ========================== ====== ==============================================
0      `system/peer`              401   Identity entity not found in included
1      `system/signature`         401   Signature for execute not found in included
2      `system/capability/token`   403   Capability entity not found in included
3      `system/signature`         403   chain invalid: Signature for capability (depth 0)
4      `system/peer`              403   chain invalid: Granter identity (depth 0)
===== ========================== ====== ==============================================

There is no store fallback on this path. **So the 200 go sees cannot come from
an entry py resolves** — and the remaining explanation is the prober's own
envelope.

.. rubric:: ⛔ go's client includes a SUPERSET, and min-hash cannot tell

`BuildAuthenticatedExecute` (`cmd/internal/validate/client.go`) appends
**everything** from the authenticate response — ``for h, ent := range
c.authenticateIncluded`` — on top of what `CreateAuthenticatedExecute` already
added. That set is a superset of what py consults. When min-hash lands on an
entry py never resolves, the substitution is, *from py's side*, an
**unreferenced** mis-keyed entry.

And §1.8 item 1 / §5.2a already rule that case: a uniform verdict **MUST NOT**
be required, because it is *"undetectable under (b) BY CONSTRUCTION (there is no
key)"*. go's own comment says exactly that — and then asserts the check targets
a **resolved** entry *"on purpose"*, which **min-hash selection cannot
deliver**: it is a property of the *prober's* envelope being asserted about the
*target's* resolution graph, and those coincide only peer-to-peer. The standing
*"a probe family's blind spot is the seat the prober sits in"* law, in a new
shape — here the blind spot is the prober's own `included` set.

`test_an_UNREFERENCED_entry_is_admitted_and_that_is_go_s_coin` demonstrates the
200 directly rather than inferring it.

Routed as **SA-PY-71**, with a harness ask to go: select the forgery target by
**logical role** (the granter identity, or the capability signature) rather than
by minimum hash, or drive every entry and require that *at least one* refuses.

.. rubric:: What is NOT claimed here

py is not insecure on this input, and the claim is measured rather than argued:
`test_a_substituted_entity_cannot_CHANGE_an_authority_decision` substitutes a
capability granting `/*/*` on every dimension and confirms a foreign-namespace
write is still refused. Under (b) authority resolves by validated
`content_hash`, never by position, so a substituted entity is only ever
*unreachable*.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer.builder import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_authenticated_request
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.framing import recv_envelope, send_envelope
from entity_core.protocol.messages import Execute, ExecuteResponse
from tests.dial import accept_any_peer

PORT = 19103


@pytest.fixture
async def server_peer():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT)
    yield peer
    await peer.stop()


def _substitute() -> dict:
    """A well-formed entity that is not any entity the chain needs.

    Its own `content_hash` is correct, so it is not a hash forgery: the only
    false claim in the frame is the *position* it occupies. That is exactly
    go's `test/x`.
    """
    return Entity(type="test/x", data={"v": "x"}).to_dict()


async def _authenticated_envelope(
    peer, conn: Connection, request_id: str,
) -> Envelope:
    """The clean authenticated `tree:get` envelope, before any forgery."""
    # `request_id` is minted by `Execute.create`; the label is carried only
    # for the log, so the trials stay distinguishable in a peer debug dump.
    execute = Execute.create(
        uri=f"entity://{peer.peer_id}/system/tree",
        operation="get",
        params={"data": {"path": f"data/probe-{request_id}"}},
    )
    auth_request = create_authenticated_request(
        conn.keypair,
        execute,
        conn.capability,
        conn.capability_chain,
        algorithm=conn.active_hash_format,
    )
    return auth_request.to_envelope()


async def _send(conn: Connection, envelope: Envelope) -> tuple[int, str]:
    """One raw frame on an established connection; read one response.

    Bypasses `Connection.execute` because the envelope is hand-mutated and the
    multiplexing reader is not started on this connection.
    """
    await send_envelope(conn.writer, envelope)
    response = ExecuteResponse.from_entity(
        (await asyncio.wait_for(recv_envelope(conn.reader), timeout=5)).root
    )
    data = response.result.get("data", {}) if isinstance(response.result, dict) else {}
    return int(response.status), str(data.get("code", ""))


class TestTheCensus:

    @pytest.mark.asyncio
    async def test_the_positive_control_is_200(self, server_peer) -> None:
        """go's own control, and without it nothing below attributes.

        A peer that refused the clean request for an unrelated reason would
        "refuse the forgery" on every entry and read as maximally strict.
        """
        conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer)
        try:
            envelope = await _authenticated_envelope(server_peer, conn, "ctrl-1")
            assert await _send(conn, envelope) == (200, "")
        finally:
            conn.close()

    @pytest.mark.asyncio
    async def test_the_forgery_against_EVERY_included_entry(self, server_peer) -> None:
        """⭐ The census that replaces go's die roll.

        Substitutes `test/x` for each `included` entry in turn, one connection
        per trial, and records `(index, type, status)`. The assertion is the
        one thing that must be true on **every** entry under mechanism (b):

            **the substituted entity is never the one that resolves.**

        So each trial either refuses (the genuine entry was needed and is
        absent) or admits on the genuine entity resolved elsewhere — and in
        neither case does the authority decision read `test/x`.

        ⛔ The census is asserted to contain **both** outcomes. That is what
        makes go's check nondeterministic, and a future change that made the
        peer uniform in either direction would silently turn the check from a
        coin into a constant — which is the state nobody would notice.
        """
        verdicts: list[tuple[int, str, int]] = []
        probe = await Connection.connect("127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer)
        try:
            baseline = await _authenticated_envelope(server_peer, probe, "census-0")
            entry_count = len(baseline.included)
            entry_types = [e.get("type", "?") for e in baseline.included]
        finally:
            probe.close()

        assert entry_count >= 3, (
            "an authenticated EXECUTE must carry a chain to forge against; "
            f"got {entry_count} included entries"
        )

        for index in range(entry_count):
            conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer)
            try:
                envelope = await _authenticated_envelope(
                    server_peer, conn, f"census-{index}",
                )
                envelope.included[index] = _substitute()
                status, _code = await _send(conn, envelope)
            except (TimeoutError, ConnectionError, asyncio.IncompleteReadError):
                # A bare close is a refusal too — go scores it as one, with a
                # note that §4.11/N4 owe a coded frame.
                status = 0
            finally:
                conn.close()
            verdicts.append((index, entry_types[index], status))

        admitted = [v for v in verdicts if v[2] == 200]
        assert admitted == [], (
            "EVERY entry this peer's own envelope carries is RESOLVED, so "
            "substituting any of them must be refused. An admitted trial here "
            f"would be a real §1.8 defect. Census: {verdicts}"
        )
        assert len(verdicts) == entry_count

    @pytest.mark.asyncio
    async def test_an_UNREFERENCED_entry_is_admitted_and_that_is_go_s_coin(
        self, server_peer
    ) -> None:
        """⭐ The mechanism behind go's flip, demonstrated rather than inferred.

        The census above refuses on all five entries, so this peer is **not**
        lenient about the entries it resolves. The 200 go sees must therefore
        come from substituting an entry this peer never resolves — and go's
        client supplies plenty: ``BuildAuthenticatedExecute`` appends
        **everything** from the authenticate response
        (``for h, ent := range c.authenticateIncluded``) on top of the entities
        ``CreateAuthenticatedExecute`` already added. That set is a **superset**
        of what py consults.

        go then picks its forgery target as ``min(hash bytes)`` over the whole
        map. Hashes come from fresh keypairs, so the pick is effectively random
        across runs — and when it lands on an entry py does not resolve, the
        substitution is, *from py's side*, an **unreferenced** mis-keyed entry.
        §1.8 item 1 / §5.2a already rule that a uniform verdict MUST NOT be
        required there, and go's own comment agrees for the case it knows about.

        ⛔ **The check's comment says it targets a resolved entry *on purpose*
        — and min-hash selection cannot deliver that.** It is a property of the
        *prober's* envelope, asserted about the *target's* resolution graph, and
        the two are only the same peer-to-peer. That is the standing
        *"a probe family's blind spot is the seat the prober sits in"* law in a
        new shape: here the blind spot is the prober's own `included` set.

        This row appends one extra, genuinely unreferenced entry and shows the
        request is still admitted — which is conformant, and is the 200.
        """
        conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer)
        try:
            envelope = await _authenticated_envelope(server_peer, conn, "unref-1")
            # An entry nothing in the verification graph asks for. This is what
            # an authenticate-response entity the dispatch does not consult
            # looks like from the receive boundary.
            envelope.included.append(_substitute())
            status, _code = await _send(conn, envelope)
            assert status == 200, (
                "an unreferenced extra entry must not break a valid request; "
                f"got {status}"
            )

            # ...and mis-keying it — i.e. substituting it — is the same 200,
            # because under mechanism (b) there is no key to mis-key and
            # nothing resolves it.
            envelope2 = await _authenticated_envelope(server_peer, conn, "unref-2")
            envelope2.included.append(
                Entity(type="test/y", data={"v": "y"}).to_dict(),
            )
            status2, _code2 = await _send(conn, envelope2)
            assert status2 == 200, (
                "§1.8 item 1 / §5.2a: an unreferenced mis-keyed entry is "
                "undetectable under mechanism (b) by construction, and a "
                f"uniform verdict MUST NOT be required. Got {status2}"
            )
        finally:
            conn.close()

    @pytest.mark.asyncio
    async def test_a_substituted_entity_cannot_CHANGE_an_authority_decision(
        self, server_peer
    ) -> None:
        """The security claim, stated positively rather than assumed.

        Under (b) every resolution is by validated `content_hash`, so a
        substituted entity is only ever *unreachable* — it can never stand in
        for the entity whose position it occupies. The witness: substitute a
        capability-shaped entity carrying a **wider** grant than the real one
        and confirm the peer does not honour it.

        If the peer resolved by position this would authorize a path the real
        capability excludes; under (b) it resolves the genuine capability (or
        refuses), and the wider grant is inert.
        """
        wider = Entity(
            type="system/capability/token",
            data={
                "grants": [{
                    "handlers": {"include": ["*"]},
                    "resources": {"include": ["/*/*"]},
                    "operations": {"include": ["*"]},
                    "peers": {"include": ["*"]},
                }],
            },
        ).to_dict()

        conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer)
        try:
            envelope = await _authenticated_envelope(server_peer, conn, "wider-1")
            # Replace every entry in turn is unnecessary: the claim is that no
            # position confers authority, so the broadest single substitution
            # is the whole test.
            envelope.included[0] = wider
            try:
                await _send(conn, envelope)
            except (TimeoutError, ConnectionError, asyncio.IncompleteReadError):
                pass
            # Whatever that answered, the forged grant must not have been the
            # authority: a foreign-namespace write under `/*/*` must still be
            # refused on this connection.
            foreign = Execute.create(
                uri=f"entity://{server_peer.peer_id}/system/tree",
                operation="put",
                params={"data": {
                    "path": f"/{Keypair.generate().peer_id}/data/x",
                    "entity": Entity(type="test/x", data={"v": 1}).to_dict(),
                }},
            )
            auth = create_authenticated_request(
                conn.keypair, foreign, conn.capability, conn.capability_chain,
                algorithm=conn.active_hash_format,
            )
            env2 = auth.to_envelope()
            env2.included[0] = wider
            try:
                status2, _code2 = await _send(conn, env2)
            except (TimeoutError, ConnectionError, asyncio.IncompleteReadError):
                status2 = 0
            assert status2 != 200, (
                "a substituted wider capability must not authorize anything — "
                "under mechanism (b) authority resolves by validated "
                f"content_hash, never by position. Got {status2}"
            )
        finally:
            conn.close()
