"""The declared seams — K-35, K-17, and K-24's boundary arm (rev 6 §7, rev 7 R-3).

> *"Until a seat builds them, its K-17, K-21 and K-24 are **not driven**:
> unit tests are evidence for the seat, and never satisfaction for the row."*

That sentence is why this file exists. K-24's boundary arms are about where
**this peer's own `F`** sits relative to a capability's interval, and no
black-box probe can drive a wall clock; K-17 is about what a discovery dial
sends *before* the caller accepts an identity, and no probe can make a peer
dial. Both were held here by unit tests against our own constants — which is
evidence and not satisfaction, and the proposal says so.

Revision 7 adds three MUSTs about the seams themselves, *"because 'off by
default' is not a property the wire can show"*:

* **observable off** — every `system/validate/` operation answers `404
  handler_not_found` in a build that does not load them;
* **a capability the floor never covers** — with them loaded, a caller the
  operator did not choose is `403 capability_denied`;
* **disposable state** — the `F` these operations move is the instance's.

The rows below drive all three plus the two behaviours the seams exist for.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.capability.grant import Grant
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_handlers.conformance import (
    DISPATCH_OUTBOUND_HANDLER_PATTERN,
    ECHO_HANDLER_PATTERN,
    VALIDATE_CLOCK_HANDLER_PATTERN,
    VALIDATE_DISCOVERY_DIAL_HANDLER_PATTERN,
)

_PORT_OFF = 19381
_PORT_ON = 19382
_RESPONDER_PORT = 19383

_ALL_SEAM_PATTERNS = (
    ECHO_HANDLER_PATTERN,
    DISPATCH_OUTBOUND_HANDLER_PATTERN,
    VALIDATE_CLOCK_HANDLER_PATTERN,
    VALIDATE_DISCOVERY_DIAL_HANDLER_PATTERN,
)


def _make_operator_chosen(peer, keypair: Keypair, *, name_seams: bool = True) -> None:
    """An exact-match policy entry — the operator's act — **naming the seams**.

    Written straight onto the tree, because that is what *operator* means
    here: no capability is presented, and the entry is the thing that confers
    one.

    ⛔ **`*` is no longer enough, and that is revision 10's doing.** Until
    revision 9 the seam gate asked whether this peer's configuration named
    the caller's chain root — the private copy of *chosen* that A-33 orders
    deleted — so a wildcard entry sufficed because the *entry's existence*
    was the predicate. Revision 10 reads the **token**: the root must hold a
    grant entry whose handler include sits under `system/validate/`, and a
    wildcard does not count. Every harness in the cohort needed this edit —
    go's wrote a single `system/validate/*` entry that its own advertisement
    filter then dropped from the token, and *"nobody saw it"* because the old
    lookup stood in for the grants.

    ``name_seams=False`` writes the old wildcard-only entry, which is how the
    row below shows that the entry's existence is no longer the predicate.
    """
    identity_hash = create_identity_entity(keypair).compute_hash()
    grants = [
        Grant.create(
            handlers=["*"], resources=["*", "/*/*"],
            operations=["*"], peers=["*"],
        ).to_dict(),
    ]
    if name_seams:
        # One entry per seam handler, by name. A handshake mint keeps only
        # the entries the peer's advertised served-scope covers, and it
        # advertises each registered handler by its pattern — so a single
        # `system/validate/*` entry is dropped from the token, which is the
        # trap go reported from its own harness.
        for pattern in (
            VALIDATE_CLOCK_HANDLER_PATTERN,
            VALIDATE_DISCOVERY_DIAL_HANDLER_PATTERN,
        ):
            grants.append(
                Grant.create(
                    handlers=[pattern], resources=["*", "/*/*"],
                    operations=["*"], peers=["*"],
                ).to_dict(),
            )
    entry = Entity(
        type="system/capability/policy-entry",
        data={
            "peer_pattern": identity_hash.hex(),
            "grants": grants,
        },
    )
    peer.emit_pathway.emit(
        f"system/capability/policy/{identity_hash.hex()}",
        entry,
        EmitContext.bootstrap(),
    )


@pytest.fixture
async def seams_off():
    p = (
        PeerBuilder()
        .with_keypair(Keypair.generate())
        .with_all_handlers()
        .debug_mode(True)
        .build()
    )
    await p.start("127.0.0.1", _PORT_OFF)
    try:
        yield p
    finally:
        await p.stop()


@pytest.fixture
async def seams_on():
    p = (
        PeerBuilder()
        .with_keypair(Keypair.generate())
        .with_all_handlers()
        .with_conformance_handlers()
        .debug_mode(True)
        .build()
    )
    await p.start("127.0.0.1", _PORT_ON)
    try:
        yield p
    finally:
        await p.stop()


async def _probe(peer, port: int, pattern: str, keypair: Keypair) -> int:
    conn = await Connection.connect("127.0.0.1", port, keypair)
    try:
        resp = await asyncio.wait_for(
            conn.execute(
                uri=f"entity://{peer.keypair.peer_id}/{pattern}",
                operation="read",
                params={"type": "primitive/any", "data": {}},
            ),
            timeout=5.0,
        )
        return resp.status
    finally:
        conn.close()
        await conn.wait_closed()


# ---------------------------------------------------------------------------
# K-35 — the seams' own observable
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_with_the_mode_off_every_validate_operation_is_404(seams_off):
    """R-3: *"with conformance mode off, every operation under
    `system/validate/` answers `404 handler_not_found`."*

    ⛔ **This peer answered `501` for all four**, which go measured and
    reported: the `*` catch-all and the `system/*` handler both match the
    path, resolution succeeds, and the handler says *"I do not implement that
    operation"*. `501` means **resolved and authorized**, so a probe reading
    it learns the opposite of the truth — the testable form of *"never in a
    production build"* is `404`, and nothing else distinguishes a peer that
    declines to load the seams from one that loaded them and refused.
    """
    kp = Keypair.generate()
    for pattern in _ALL_SEAM_PATTERNS:
        status = await _probe(seams_off, _PORT_OFF, pattern, kp)
        assert status == 404, (
            f"{pattern} answered {status} with the conformance surface off; "
            "rev 7 R-3: 404 handler_not_found, never the catch-all's 501"
        )


@pytest.mark.asyncio
async def test_with_the_mode_on_a_floor_only_caller_is_403(seams_on):
    """R-3: *"with it on, a seam operation is authorized by a capability
    covering `system/validate/*`, which neither the floor (§4.4) nor the
    `default` entry may cover."*

    The caller here holds the peer's **debug-mode** grants — `handlers: *`,
    maximal in every dimension — and is still refused, which is the whole
    point: *"the floor and the `default` entry name no one."* Being
    connected, however widely granted, is not being **chosen**.
    """
    kp = Keypair.generate()
    for pattern in _ALL_SEAM_PATTERNS:
        status = await _probe(seams_on, _PORT_ON, pattern, kp)
        assert status == 403, (
            f"{pattern} answered {status} to a caller the operator did not "
            "choose; rev 7 R-3: 403 capability_denied — never served"
        )


@pytest.mark.asyncio
async def test_an_operator_chosen_caller_reaches_the_clock_seam(seams_on):
    """The positive control, and the row above is meaningless without it.

    *"Always 403"* passes trivially on a peer that never serves the seams at
    all, which would make K-21 and K-24 undrivable while reading green here.
    """
    kp = Keypair.generate()
    _make_operator_chosen(seams_on, kp)
    conn = await Connection.connect("127.0.0.1", _PORT_ON, kp)
    try:
        resp = await asyncio.wait_for(
            conn.execute(
                uri=(
                    f"entity://{seams_on.keypair.peer_id}/"
                    f"{VALIDATE_CLOCK_HANDLER_PATTERN}"
                ),
                operation="read",
                params={"type": "primitive/any", "data": {}},
            ),
            timeout=5.0,
        )
        assert resp.status == 200, resp.result
        data = resp.result["data"]
        assert set(data) == {"f", "r", "d"}, data
        assert data["f"] > 0
        assert data["r"] == 0, (
            "`R` rises only when state is actually given up, and this seat "
            "discards nothing yet — a seam reporting a moving `R` with "
            "nothing discarded would be a seam that lies"
        )
        assert data["d"] <= data["f"]
    finally:
        conn.close()
        await conn.wait_closed()


# ---------------------------------------------------------------------------
# K-24's boundary arm — driven through the clock seam, and through nothing else
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_validity_boundary_moves_with_f_through_the_seam(seams_on):
    """K-24, at a declared `S`, on **the peer's own `F`**.

    Four arms, each a side of a boundary S-8 names: `F` just below
    `start − S` → not yet valid; just above → valid; just below `end + S` →
    valid; at `end + S` → expired.

    ⭐ **It is the clock seam that makes this a row at all.** Held locally it
    was a unit test of `temporal_validity` — our constants against our
    constants — and the dispatcher's `now` came from `time.time()`, so no
    probe could put `F` anywhere. Each arm here steps the peer's `F` and then
    presents a link, which is the only construction the proposal accepts:
    *"K-21 and K-24 are driven through these four operations and a restart,
    and through nothing else."*
    """
    kp = Keypair.generate()
    _make_operator_chosen(seams_on, kp)
    conn = await Connection.connect("127.0.0.1", _PORT_ON, kp)
    try:
        async def clock(op: str, params: dict) -> dict:
            resp = await asyncio.wait_for(
                conn.execute(
                    uri=(
                        f"entity://{seams_on.keypair.peer_id}/"
                        f"{VALIDATE_CLOCK_HANDLER_PATTERN}"
                    ),
                    operation=op,
                    params={"type": "primitive/any", "data": params},
                ),
                timeout=5.0,
            )
            assert resp.status == 200, resp.result
            return resp.result["data"]

        async def step_to(target: int) -> None:
            current = await clock("read", {})
            await clock("step", {"delta_ms": target - current["f"]})

        start = await clock("read", {})
        skew = 30_000                      # this peer's declared `S`
        created_at = start["f"] + 120_000
        expires_at = start["f"] + 180_000

        identity = create_identity_entity(kp)
        identity_hash = identity.compute_hash()
        link = Entity(
            type="system/capability/token",
            data={
                "grants": [Grant.create(
                    handlers=["*"], resources=["/*/*"], operations=["*"],
                    peers=["*"],
                ).to_dict()],
                "granter": identity_hash,
                "grantee": identity_hash,
                "created_at": created_at,
                "expires_at": expires_at,
                "parent": conn.capability["content_hash"],
            },
        )
        link_sig = create_signature_entity(
            kp,
            target_hash=link.compute_hash(),
            signer_identity_hash=identity_hash,
        )
        chain = [
            link_sig.to_dict(), conn.capability,
            *(conn.capability_chain or []),
        ]

        async def present() -> tuple[int, str]:
            resp = await asyncio.wait_for(
                conn.execute(
                    uri=f"entity://{seams_on.keypair.peer_id}/system/tree",
                    operation="get",
                    params={
                        "type": "primitive/any",
                        "data": {"path": "system/type/system/peer"},
                    },
                    resource={"targets": ["system/type/system/peer"]},
                    capability_override=link.to_dict(),
                    capability_chain_override=chain,
                ),
                timeout=5.0,
            )
            code = ""
            if isinstance(resp.result, dict):
                code = (resp.result.get("data") or {}).get("code", "") or \
                    resp.result.get("code", "")
            return resp.status, code

        # Margins of 2 s inside each side, because the peer's `F` keeps
        # running between a step and the request it judges — go's own rows
        # carry the same margin for the same reason.
        for target_f, want_status, want_code in (
            (created_at - skew - 2_000, 403, "capability_not_yet_valid"),
            (created_at - skew + 2_000, 200, ""),
            (expires_at + skew - 2_000, 200, ""),
            (expires_at + skew, 403, "capability_expired"),
        ):
            await step_to(target_f)
            status, code = await present()
            assert (status, code) == (want_status, want_code), (
                f"at F = {target_f - start['f']:+d} ms from start: answered "
                f"{status}/{code!r}, want {want_status}/{want_code!r}"
            )
    finally:
        conn.close()
        await conn.wait_closed()


# ---------------------------------------------------------------------------
# K-17 — a discovery dial decides on the `peer_id` it received
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_discovery_dial_decides_on_the_received_peer_id(seams_on):
    """K-17, rev 6 #6 — **both branches**, through the discovery-dial seam.

    This is the ruling on our own `SA-PY-76`. We filed two readings and
    argued that go's — acceptance given up front — makes the final MUST
    vacuous, because *"MUST NOT send `authenticate` until the caller has
    accepted that identity"* constrains nothing if acceptance preceded the
    identity. Arch took the **sequential** reading and kept the MUST, so
    there is now a state in which it can be violated and this row is what
    observes it: a refused dial reaches the responder's handshake and then
    sends **nothing**.
    """
    kp = Keypair.generate()
    _make_operator_chosen(seams_on, kp)

    responder = (
        PeerBuilder()
        .with_keypair(Keypair.generate())
        .with_all_handlers()
        .debug_mode(True)
        .build()
    )
    await responder.start("127.0.0.1", _RESPONDER_PORT)
    conn = await Connection.connect("127.0.0.1", _PORT_ON, kp)
    try:
        async def dial(accept: list[str]) -> dict:
            resp = await asyncio.wait_for(
                conn.execute(
                    uri=(
                        f"entity://{seams_on.keypair.peer_id}/"
                        f"{VALIDATE_DISCOVERY_DIAL_HANDLER_PATTERN}"
                    ),
                    operation="dial",
                    params={
                        "type": "primitive/any",
                        "data": {
                            "address": f"127.0.0.1:{_RESPONDER_PORT}",
                            "accept": accept,
                        },
                    },
                ),
                timeout=10.0,
            )
            assert resp.status == 200, resp.result
            return resp.result["data"]

        refused = await dial([])
        assert refused["peer_id"] == responder.peer_id, (
            "the decision is made **on the `peer_id` received** — so the "
            f"dial must report it even when refusing: {refused}"
        )
        assert refused["accepted"] is False, refused

        accepted = await dial([responder.peer_id])
        assert accepted["accepted"] is True, accepted
        assert accepted["peer_id"] == responder.peer_id
    finally:
        conn.close()
        await conn.wait_closed()
        await responder.stop()


@pytest.mark.asyncio
async def test_a_refused_discovery_dial_sends_no_frame_after_the_hello():
    """The half the seam cannot show from the caller's side.

    `dial` answers `{peer_id, accepted}` either way, so a peer that sent
    `authenticate` and *then* dropped the session would look identical to one
    that never sent it. What distinguishes them is what arrives at the
    responder — *"a refusal ends the session with no frame"* — so this row
    watches the **responder's** session state instead.
    """
    responder = (
        PeerBuilder()
        .with_keypair(Keypair.generate())
        .with_all_handlers()
        .debug_mode(True)
        .build()
    )
    dialer = (
        PeerBuilder()
        .with_keypair(Keypair.generate())
        .with_all_handlers()
        .build()
    )
    await responder.start("127.0.0.1", _RESPONDER_PORT + 1)

    try:
        sessions_before = len(responder._live_sessions)

        peer_id, accepted = await dialer.discovery_dial(
            "127.0.0.1", _RESPONDER_PORT + 1, lambda _pid: False,
        )
        assert peer_id == responder.peer_id, (
            "the refusal still learned the identity it refused — that is "
            "what makes trust on first use possible at all"
        )
        assert accepted is False
        # The responder never completed a handshake, so it holds no session
        # for us: `authenticate` is what establishes one, and it was never
        # sent.
        await asyncio.sleep(0.1)
        assert len(responder._live_sessions) == sessions_before, (
            "the refused dial established a session at the responder, so "
            "`authenticate` was sent before the caller accepted the identity "
            "(S-2, rev 6 #6)"
        )

        # The positive control: accepting establishes one.
        peer_id, accepted = await dialer.discovery_dial(
            "127.0.0.1", _RESPONDER_PORT + 1, lambda _pid: True,
        )
        assert accepted is True
    finally:
        await responder.stop()


@pytest.mark.asyncio
async def test_the_seams_are_absent_without_the_opt_in():
    """§7a.4 again, one level down: the manifests are not even bound.

    The 404 row above is the *wire* statement; this is the tree one. Both
    matter, because a peer that bound the manifest and declined to register
    the handler would advertise a surface it does not serve — and §6.2's
    advertisement rule is what keeps the pattern out of every grant.
    """
    peer = (
        PeerBuilder()
        .with_keypair(Keypair.generate())
        .with_all_handlers()
        .build()
    )
    tree = peer.entity_tree
    for pattern in _ALL_SEAM_PATTERNS:
        uri = tree.normalize_uri(f"system/handler/{pattern}")
        assert tree.get(uri) is None, (
            f"{pattern} is present without the --validate opt-in"
        )
    assert not peer._conformance_seams_loaded()


@pytest.mark.asyncio
async def test_an_open_access_shortcut_does_not_shadow_the_operators_entry(
    seams_on,
):
    """⛔ **The half that makes revision 10's seam rule reachable at all.**

    `_get_grants_for_peer` answers `debug_mode` and `admin_peer_ids` with
    `default_grants` and **returns before it consults the policy table**. So
    an exact-match entry the operator wrote was absent from the minted
    token — and a seam rule that reads the token then refuses the very caller
    the operator named. That posture is not hypothetical: the cohort gate
    starts this peer with `--debug`.

    go hit the mirror of this from its own side — its harness's single
    `system/validate/*` entry was dropped from its token by the advertisement
    filter, and *"nobody saw it"* because the withdrawn lookup stood in for
    the grants.

    So: an open-access shortcut may **widen** what a peer receives; it must
    not subtract what the operator wrote down. And a `*` entry is still not a
    seam name — the wildcard half of the rule survives the union.
    """
    kp = Keypair.generate()
    _make_operator_chosen(seams_on, kp)
    identity_hash = create_identity_entity(kp).compute_hash()

    assembled = seams_on.assemble_inbound_grants(kp.peer_id, identity_hash)
    includes = [
        tuple(g.to_dict()["handlers"]["include"]) for g in (assembled or [])
    ]
    assert (VALIDATE_CLOCK_HANDLER_PATTERN,) in includes, (
        "the operator's seam-naming entry is not in the token this peer "
        f"would mint, so the §7 rule cannot admit it: {includes}"
    )

    # The wildcard-only entry — what every harness in this tree wrote until
    # revision 10 — reaches the token and still does not name the seams.
    other = Keypair.generate()
    _make_operator_chosen(seams_on, other, name_seams=False)
    other_hash = create_identity_entity(other).compute_hash()
    other_includes = [
        tuple(g.to_dict()["handlers"]["include"])
        for g in (seams_on.assemble_inbound_grants(other.peer_id, other_hash) or [])
    ]
    assert ("*",) in other_includes
    assert not any(
        inc[0].startswith("system/validate/") for inc in other_includes
    ), other_includes


@pytest.mark.asyncio
async def test_a_requested_root_cannot_name_a_seam_for_an_unnamed_key(seams_on):
    """⛔ **The hole in reading (c), found by `entity-core-rust` before we
    shipped it** (its `ROUTING-2026-10-10-a` §3; live at go at `5bd856f`).

    (c)'s argument is *"a child is a subset of its parent … only the root
    says what the operator issued."* The step missing from it: **`request`
    mints a root.** §6.2 mints `parent: null` from the caller's own requested
    grants, validated as an attenuation of the caller's capability — and on
    the posture the seams run in (conformance mode, open access, floor
    effectively `*`), a requested scope of `system/validate/clock` **is** an
    attenuation of `*`. So a stranger asks the peer to mint it a root naming
    the seam, and the dispatch check admits it.

    What that buys an attacker is not a read: `elapse` then `discard` raise
    `R` past every deadline, *"after which the peer mints and signs
    nothing"*.

    The remedy is rust's, built verbatim for cohort convergence: **a root
    this peer mints names a seam only for a key an exact-match policy entry
    names.** The lookup is at the mint; dispatch still reads the token alone.

    Three arms: the strip (a seam-only request is refused), the narrowing (a
    mixed request mints without the seam), and the control (a named key's
    request still mints the seam, or the rule has eaten the feature).
    """
    stranger = Keypair.generate()
    conn = await Connection.connect("127.0.0.1", _PORT_ON, stranger)
    try:
        async def _request(handlers: list[str]):
            return await asyncio.wait_for(
                conn.execute(
                    uri=f"entity://{seams_on.keypair.peer_id}/system/capability",
                    operation="request",
                    params={
                        "type": "system/capability/request",
                        "data": {"grants": [
                            Grant.create(
                                handlers=handlers, resources=["*", "/*/*"],
                                operations=["*"], peers=["*"],
                            ).to_dict(),
                        ]},
                    },
                ),
                timeout=5.0,
            )

        # Arm 1 — a seam-only request from a key no exact entry names.
        seam_only = await _request([VALIDATE_CLOCK_HANDLER_PATTERN])
        assert seam_only.status == 403, (
            "the peer minted a ROOT naming the conformance seam for a key no "
            "policy entry names: reading (c) then admits it at dispatch and "
            f"the seams are reachable by any stranger ({seam_only.result})"
        )
        assert (seam_only.result["data"].get("code")
                == "scope_exceeds_authority"), seam_only.result

        # Arm 2 — a mixed request is narrowed, not refused: the caller asked
        # for something it may have, and a 403 there would make the rule a
        # denial of ordinary `request`.
        mixed = await _request(["system/tree", VALIDATE_CLOCK_HANDLER_PATTERN])
        assert mixed.status == 200, mixed.result
        token_hash = mixed.result["data"].get("token")
        minted = (mixed.envelope_included or {}).get(bytes(token_hash))
        assert minted is not None, mixed.envelope_included
        includes = [
            inc
            for entry in (minted["data"].get("grants") or [])
            for inc in ((entry.get("handlers") or {}).get("include") or [])
        ]
        assert "system/tree" in includes, includes
        assert not any(i.startswith("system/validate/") for i in includes), (
            f"the minted root still names a seam: {includes}"
        )

        # Arm 3 — the control. A key the operator named by an exact-match
        # entry may be minted a seam-naming root; without this arm the rule
        # above passes on a peer that refuses the seams to everyone.
        _make_operator_chosen(seams_on, stranger)
        named = await _request([VALIDATE_CLOCK_HANDLER_PATTERN])
        assert named.status == 200, (
            "a key the operator named by an exact-match policy entry cannot "
            f"be minted a root naming the seams: {named.result}"
        )
    finally:
        conn.close()
        await conn.wait_closed()
