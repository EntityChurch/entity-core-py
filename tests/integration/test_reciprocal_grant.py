"""EXTENSION-SIGNALING §6.5 (b) — symmetric origination authority, live.

The §6.6 handshake mints one-directionally (acceptor → dialer). On a
*symmetric* establishment — one reached by meeting at a §3 rendezvous key —
§6.5 (b) adds the one missing mirror: the **dialer** mints a capability for
the **acceptor** and delivers it over the connection it just opened, so
either side may originate.

Both halves are exercised over a real TCP wire, deliberately:

* the visible half — mint, carriage, acceptance, install;
* the **invisible** half — *serving* the reach-back. A peer that mints and
  installs but never dispatches an inbound EXECUTE on the connection it
  dialed passes every grant-shaped test and reaches no handler
  (`§11.5.1` loopback-invisible, the `fire_at` failure shape). Only
  `test_the_acceptor_reaches_a_handler_on_the_dialer` fails without it,
  and it fails as a timeout, not as a denial.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.reciprocal import (
    RECIPROCAL_GRANT_VECTOR_FLOOR,
    ReentryGrantError,
    accept_reentry_grant,
    build_reentry_grant_envelope,
    is_reentry_grant,
)
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_core.utils.ecf import normalize_hash


def _build_peer() -> tuple[Keypair, object]:
    keypair = Keypair.generate()
    peer = (
        PeerBuilder()
        .with_keypair(keypair)
        .with_all_handlers()
        .debug_mode(True)
        .build()
    )
    return keypair, peer


@pytest.fixture
async def pair():
    """A dialer and an acceptor, both listening, neither yet connected."""
    dialer_kp, dialer = _build_peer()
    acceptor_kp, acceptor = _build_peer()
    await dialer.start("127.0.0.1", 19411)
    await acceptor.start("127.0.0.1", 19412)
    # The dialer needs a route to the acceptor. The acceptor deliberately
    # gets NO profile for the dialer: the reciprocal direction must ride the
    # accepted connection (V7 §6.11(b)), never a second dial.
    dialer.register_remote(acceptor_kp.peer_id, "127.0.0.1:19412")
    try:
        yield dialer, dialer_kp, acceptor, acceptor_kp
    finally:
        await dialer.stop()
        await acceptor.stop()


async def _installed_grant(acceptor, dialer_peer_id: str, timeout: float):
    """Wait for the acceptor's connection-scoped grant, bounded."""
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        channel = acceptor._inbound_for_reentry(dialer_peer_id)
        if channel is not None and channel.conn_state.originating_capability:
            return channel.conn_state.originating_capability
        await asyncio.sleep(0.01)
    return None


# ---------------------------------------------------------------------------
# The mint, and what fires it
# ---------------------------------------------------------------------------


async def test_a_rendezvous_establishment_mints_the_reciprocal_grant(pair):
    """Trigger (b): meeting at a §3 key is the mutual-authorization act."""
    dialer, dialer_kp, acceptor, acceptor_kp = pair
    acceptor.mark_rendezvous_establishment(dialer_kp.peer_id)

    await dialer.establish_via_rendezvous(acceptor_kp.peer_id)

    cap = await _installed_grant(
        acceptor, dialer_kp.peer_id, RECIPROCAL_GRANT_VECTOR_FLOOR,
    )
    assert cap is not None, "no reciprocal grant landed on the acceptor"
    # Granter is the dialer; grantee is US, by identity CONTENT HASH.
    data = cap["data"]
    assert normalize_hash(data["granter"]) == create_identity_entity(
        dialer_kp,
    ).compute_hash()
    assert normalize_hash(data["grantee"]) == create_identity_entity(
        acceptor_kp,
    ).compute_hash()


async def test_a_dial_by_address_acceptor_gains_no_reach_back(pair):
    """The §7 narrowing, as a non-regression vector.

    An ordinary dial to a resolved transport endpoint is *asymmetric* — one
    party requested service — so §6.6's one-directional mint stands alone
    and the acceptor gets nothing. A build whose mint is unconditional
    passes every positive test above and fails exactly here.

    ⚠ **Narrowed by core §4.4 (0.8.3.26), "Both ends grant by one rule"**:
    *"A serving peer that dials sends `grant` with at least its floor"* —
    so a SERVING dialer now grants the acceptor its assembly on every dial,
    in `authenticate` (test_a_serving_dialer_sends_authenticate_grant). What
    survives of §7's narrowing is that the reciprocal *mint* is trigger (b)'s
    alone, and that a dialer whose floor is empty grants nothing. This row
    holds that half: a dialer that serves nothing. The tension with
    SIGNALING's "Not generic back-direction dispatch" is SA-PY-146.
    """
    dialer, dialer_kp, acceptor, acceptor_kp = pair
    dialer.default_grants = []  # serves nothing: an empty floor

    await dialer._remote_pool.get_connection(acceptor_kp.peer_id)

    cap = await _installed_grant(acceptor, dialer_kp.peer_id, 0.5)
    assert cap is None, "a dial-by-address acceptor must gain no authority"


async def test_the_grantee_is_the_identity_hash_not_the_peer_id(pair):
    """#67, one field over.

    The grantee is an ordinary capability grantee: exactly what the core
    verify contract resolves and compares to the author — the grantee
    identity entity's content hash — and never the §3.2 rendezvous
    `system/peer-id`. Conflating them mints a cap that fails
    `grantee_mismatch` at the far side.
    """
    dialer, dialer_kp, acceptor, acceptor_kp = pair
    acceptor.mark_rendezvous_establishment(dialer_kp.peer_id)
    await dialer.establish_via_rendezvous(acceptor_kp.peer_id)

    cap = await _installed_grant(
        acceptor, dialer_kp.peer_id, RECIPROCAL_GRANT_VECTOR_FLOOR,
    )
    assert cap is not None
    grantee = normalize_hash(cap["data"]["grantee"])
    assert grantee != acceptor_kp.peer_id.encode()
    assert grantee == create_identity_entity(acceptor_kp).compute_hash()
    assert len(grantee) == 33  # flat 0x00‖digest, never a Base58 string


async def test_the_reciprocal_grant_equals_the_inbound_dialers_grant(pair):
    """Q2, measured on both directions rather than against a fixed list.

    "The mirror of what an inbound dialer receives" names the grant an
    inbound dialer *actually* receives — the assembled set — so the same
    peer's two mints (the §6.6 handshake one, acceptor → dialer; and the
    §6.5 (b) reciprocal one, dialer → acceptor) must produce the same
    grants for the same counterpart. Two code paths, one assembly: a second
    copy of it is how the two directions drifted apart in the first place.

    Asserting equality rather than a hardcoded grant list means this stays
    true the next time the assembly changes.
    """
    dialer, dialer_kp, acceptor, acceptor_kp = pair
    acceptor.mark_rendezvous_establishment(dialer_kp.peer_id)
    await dialer.establish_via_rendezvous(acceptor_kp.peer_id)
    reciprocal = await _installed_grant(
        acceptor, dialer_kp.peer_id, RECIPROCAL_GRANT_VECTOR_FLOOR,
    )
    assert reciprocal is not None

    # Now the same acceptor dials the dialer the ordinary way, and takes
    # the §6.6 handshake cap the dialer issues an inbound dialer.
    acceptor.register_remote(dialer_kp.peer_id, "127.0.0.1:19411")
    inbound_conn = await acceptor._remote_pool.get_connection(dialer_kp.peer_id)
    assert inbound_conn.capability is not None

    assert reciprocal["data"]["grants"] == inbound_conn.capability["data"]["grants"]


async def test_the_dialer_keeps_the_chain_it_authored(pair):
    """The ruled Wielding shape resolves at our side, references and all.

    §6.5 (b) Carriage phase (2) has the acceptor carry the §7a.2a triple as
    **references** — cap hash / granter-identity hash / signature hash —
    and the dialer resolve all three "from its own content store, because
    it authored them", with no `included`-set chain. That sentence is only
    true of an implementation that actually keeps what it minted, so this
    asserts we do: a counterpart that adopts the ruled reference-only form
    interoperates with us whether or not it also inlines the chain.
    """
    dialer, dialer_kp, acceptor, acceptor_kp = pair
    acceptor.mark_rendezvous_establishment(dialer_kp.peer_id)
    await dialer.establish_via_rendezvous(acceptor_kp.peer_id)
    cap = await _installed_grant(
        acceptor, dialer_kp.peer_id, RECIPROCAL_GRANT_VECTOR_FLOOR,
    )
    assert cap is not None

    channel = acceptor._inbound_for_reentry(dialer_kp.peer_id)
    hashes = [normalize_hash(cap["content_hash"])] + [
        normalize_hash(e["content_hash"])
        for e in (channel.conn_state.originating_included or [])
    ]
    assert len(hashes) == 3
    for content_hash in hashes:
        assert dialer.content_store.get(content_hash) is not None, (
            "the dialer authored this entity and must be able to resolve it "
            "by reference — the ruled Wielding shape carries no included set"
        )


# ---------------------------------------------------------------------------
# The reach-back — the half that fails silently
# ---------------------------------------------------------------------------


async def test_the_acceptor_reaches_a_handler_on_the_dialer(pair):
    """The §8.1 vector: acceptor originates, dialer SERVES it.

    Everything here can be in place — grant minted, verified, installed —
    and this still times out if the dialer's reader treats an inbound
    EXECUTE as an orphan response. Authority without a serving path is not
    reach-back.

    The path read is outside the §4.4 floor's `system/tree` resource scope
    (`system/type/*` + `system/handler/*`) and genuinely exists on the
    dialer, so a 404 could not be mistaken for reach: it discriminates the
    ASSEMBLED grant from the flat floor (Q2). A 403 here is the pre-ruling
    flat-floor mint returning.
    """
    dialer, dialer_kp, acceptor, acceptor_kp = pair
    acceptor.mark_rendezvous_establishment(dialer_kp.peer_id)
    await dialer.establish_via_rendezvous(acceptor_kp.peer_id)
    assert await _installed_grant(
        acceptor, dialer_kp.peer_id, RECIPROCAL_GRANT_VECTOR_FLOOR,
    )

    owner_policy = (
        f"system/capability/policy/{dialer._get_local_identity_hash().hex()}"
    )
    result = await asyncio.wait_for(
        acceptor._remote_execute(
            f"entity://{dialer_kp.peer_id}/system/tree",
            "get",
            {"data": {"path": owner_policy, "mode": "hash"}},
            resource_targets=[owner_policy],
        ),
        timeout=10.0,
    )
    assert result.status == 200, (
        f"out-of-floor origination status={result.status} "
        f"error={result.error!r} — 403 means the mint carried the flat §4.4 "
        f"floor while an inbound dialer to this peer receives the assembled "
        f"set; a timeout means the dialer never served the reach-back"
    )


async def test_an_acceptor_without_a_grant_fails_closed_not_hangs(pair):
    """Delivery + timing: bounded wait, then fail closed — never block.

    A counterpart that never adopts the grant degrades the establishment to
    one-directional, not to a hang.
    """
    dialer, dialer_kp, acceptor, acceptor_kp = pair
    # Classified as rendezvous-met on the acceptor (so it DOES wait), but
    # the dialer dials asymmetrically and mints nothing. It serves nothing,
    # too: a serving dialer grants in `authenticate` (core §4.4, 0.8.3.26),
    # and then the acceptor holds a grant and this is not the case under test.
    dialer.default_grants = []
    acceptor.mark_rendezvous_establishment(dialer_kp.peer_id)
    await dialer._remote_pool.get_connection(acceptor_kp.peer_id)

    result = await asyncio.wait_for(
        acceptor._remote_execute(
            f"entity://{dialer_kp.peer_id}/system/tree", "get", None,
        ),
        timeout=RECIPROCAL_GRANT_VECTOR_FLOOR + 8.0,
    )
    assert result.status == 502
    assert "reciprocal grant" in (result.error or "")


# ---------------------------------------------------------------------------
# Acceptance — exactly the legs the frame carries
# ---------------------------------------------------------------------------


def _mint(granter_kp: Keypair, grantee_kp: Keypair):
    from entity_core.capability.grant import create_connect_grants

    grantee_identity = create_identity_entity(grantee_kp)
    return build_reentry_grant_envelope(
        granter_kp, grantee_identity, create_connect_grants(), 0x00,
    )


def test_a_well_formed_grant_is_accepted() -> None:
    granter, grantee = Keypair.generate(), Keypair.generate()
    envelope = _mint(granter, grantee)
    assert is_reentry_grant(envelope)

    granter_hash = create_identity_entity(granter).compute_hash()
    cap, supporting = accept_reentry_grant(envelope, granter_hash)
    assert cap["type"] == "system/capability/token"
    # The supporting entities are what the far side needs to walk the chain
    # — its granter identity and the cap signature — and are absent from
    # either handshake, because the dialer authored them after it.
    assert len(supporting) == 2


def test_a_grant_from_another_granter_is_refused() -> None:
    """Checked against the peer we AUTHENTICATED, not against the frame.

    A grant claiming any other granter is both useless (the far side roots
    the chain at its own identity) and dishonest to store.
    """
    granter, grantee, stranger = (
        Keypair.generate(), Keypair.generate(), Keypair.generate(),
    )
    envelope = _mint(granter, grantee)
    with pytest.raises(ReentryGrantError, match="not the peer authenticated"):
        accept_reentry_grant(
            envelope, create_identity_entity(stranger).compute_hash(),
        )


def test_a_substituted_capability_is_refused() -> None:
    """The cap in `included` must recompute to the hash the root names.

    A substituted entity would otherwise be installed and indexed under the
    wrong hash.

    ⚠ **The refusal moved from a hash check to a resolution miss (F160), and
    the row says so rather than being retargeted at the new message.** The
    acceptor no longer picks a cap and then validates its claimed hash; it
    resolves the hash the root names and recomputes each candidate against
    it. A substituted `data` recomputes to something else, so it is **not
    found** — same refusal, one step earlier, and no arm in which a
    substituted entity is the selected candidate at all.
    """
    granter, grantee = Keypair.generate(), Keypair.generate()
    envelope = _mint(granter, grantee)
    for entry in envelope.included:
        if entry.get("type") == "system/capability/token":
            entry["data"] = dict(entry["data"])
            entry["data"]["created_at"] = 1
    with pytest.raises(ReentryGrantError, match="is not in `included`"):
        accept_reentry_grant(
            envelope, create_identity_entity(granter).compute_hash(),
        )


# ---------------------------------------------------------------------------
# F160's third spelling — the cap was picked by TYPE, and a second one was a
# refusal (go `ROUTING-2026-10-20-a` §2/§3)
# ---------------------------------------------------------------------------


def _planted_cap(granter_kp: Keypair) -> dict:
    """A second, well-formed `system/capability/token` by the same granter.

    ⭐ **Not junk, by design** — go's narrow statement is that the planted
    token *"can itself be a well-formed grant by the same granter to someone
    else"*, so it passes the granter check and the signature leg and is
    refused by nothing downstream. An input that fails a later check cannot
    tell a by-type pick from a by-name resolve. **An adversarial input
    carries every property but the one under test** (keystone, M1's five
    blind decoy fixtures).
    """
    from entity_core.capability.grant import create_connect_grants

    stranger = Keypair.generate()
    other = build_reentry_grant_envelope(
        granter_kp, create_identity_entity(stranger), create_connect_grants(), 0x00,
    )
    for entry in other.included:
        if entry.get("type") == "system/capability/token":
            return entry
    raise AssertionError("the planted frame carried no capability token")


def test_a_planted_second_cap_token_does_not_drop_the_honest_grant() -> None:
    """⭐ **F160, third spelling: a type is a selection key.**

    The old code took *the one* token in `included` and raised *"more than
    one capability token"* on a second — so one appended entity ended an
    honest grant, and the acceptor stayed pre-adoption with no way to say
    why. Both plant orders, because `included` is a list in the received
    map's order (ECF §1.3) and the attacker chooses where it sorts.
    """
    granter, grantee = Keypair.generate(), Keypair.generate()
    granter_hash = create_identity_entity(granter).compute_hash()

    for first in (True, False):
        envelope = _mint(granter, grantee)
        honest_hash = next(
            e["content_hash"] for e in envelope.included
            if e.get("type") == "system/capability/token"
        )
        planted = _planted_cap(granter)
        assert planted["content_hash"] != honest_hash
        envelope.included = (
            [planted, *envelope.included] if first
            else [*envelope.included, planted]
        )

        cap, _supporting = accept_reentry_grant(envelope, granter_hash)
        assert cap["content_hash"] == honest_hash, (
            f"with a second well-formed token planted "
            f"{'first' if first else 'last'}, the acceptor took the planted "
            f"one; the frame's root names its cap (§7a.2a) and `included` is "
            f"not a thing to search (F160)"
        )


def test_a_root_that_names_no_capability_is_refused() -> None:
    """The refused half: nothing is picked out of `included` in its place.

    go's own fix states it as a pair — *"the cap resolves by the hash the
    caller names … a root that names none is refused"* — and the second half
    is what stops the fix from degrading to the old behaviour on a frame
    that happens to carry one token.
    """
    granter, grantee = Keypair.generate(), Keypair.generate()
    envelope = _mint(granter, grantee)
    envelope.root["data"] = dict(envelope.root["data"])
    envelope.root["data"].pop("params")
    with pytest.raises(ReentryGrantError, match="names no capability"):
        accept_reentry_grant(
            envelope, create_identity_entity(granter).compute_hash(),
        )


def test_a_named_cap_that_is_not_carried_is_refused() -> None:
    """A root naming a cap the frame does not carry resolves to nothing.

    The `included` copy is what is installed — the root's `params` is a
    name, not a source — so a frame that names one and carries another is a
    refusal rather than a quiet install of whichever is present.
    """
    granter, grantee = Keypair.generate(), Keypair.generate()
    envelope = _mint(granter, grantee)
    envelope.included = [
        e for e in envelope.included
        if e.get("type") != "system/capability/token"
    ]
    with pytest.raises(ReentryGrantError, match="is not in `included`"):
        accept_reentry_grant(
            envelope, create_identity_entity(granter).compute_hash(),
        )


def test_a_grant_without_its_granter_signature_is_refused() -> None:
    """A single-sig root cap is `missing_signature` at the §5.5 walk anyway.

    Failing fast here trades a named local drop for a `403` one dispatch
    later at the cross-peer seam, where it is hardest to attribute.
    """
    granter, grantee = Keypair.generate(), Keypair.generate()
    envelope = _mint(granter, grantee)
    envelope.included = [
        e for e in envelope.included if e.get("type") != "system/signature"
    ]
    with pytest.raises(ReentryGrantError, match="no granter signature"):
        accept_reentry_grant(
            envelope, create_identity_entity(granter).compute_hash(),
        )


def test_a_forged_granter_signature_is_refused() -> None:
    granter, grantee, forger = (
        Keypair.generate(), Keypair.generate(), Keypair.generate(),
    )
    envelope = _mint(granter, grantee)
    granter_hash = create_identity_entity(granter).compute_hash()
    for entry in envelope.included:
        if entry.get("type") == "system/signature":
            target = normalize_hash(entry["data"]["target"])
            entry["data"] = dict(entry["data"])
            entry["data"]["signature"] = forger.sign(target)
            entry["content_hash"] = Entity(
                type=entry["type"], data=entry["data"],
            ).compute_hash()
    with pytest.raises(ReentryGrantError, match="does not verify"):
        accept_reentry_grant(envelope, granter_hash)


def test_an_empty_assembly_declines_to_mint() -> None:
    """An all-denying cap would advertise authority that dispatches to
    nothing; declining leaves the counterpart pre-adoption, which fails
    closed."""
    granter, grantee = Keypair.generate(), Keypair.generate()
    with pytest.raises(ReentryGrantError, match="empty"):
        build_reentry_grant_envelope(
            granter, create_identity_entity(grantee), [], 0x00,
        )


def test_the_carriage_frame_matches_the_shipped_cross_impl_shape() -> None:
    """The wire shape both shipped impls run — pinned, and flagged.

    `entity-core-rust` (`build_reentry_grant_envelope`) and
    `entity-core-go` (`core/protocol/reentry_grant.go`) agree on
    uri / operation / request_id / params / included. The folded Carriage
    bullet names none of the first three, so this constant is matched to
    the cohort, not derived from the spec — the divergence is filed, not
    papered over. If arch rules the ruled shape into existence, this test
    is what tells us the frame moved.
    """
    granter, grantee = Keypair.generate(), Keypair.generate()
    envelope = _mint(granter, grantee)
    data = envelope.root["data"]
    assert data["uri"] == "system/protocol/connect"
    assert data["operation"] == "reentry-grant"
    assert data["request_id"] == "connect-reentry-grant"
    assert data["params"]["type"] == "system/capability/token"
    # No author, no capability, no signature of its own: the frame arrives
    # before any authority relationship exists that could authorize it.
    assert "author" not in data
    assert "capability" not in data
    types = sorted(e["type"] for e in envelope.included)
    assert types == [
        "system/capability/token", "system/peer", "system/signature",
    ]


def test_a_decoy_granter_signature_sorted_first_does_not_deny_the_grant() -> None:
    """⭐ **F160's eighth site at this seat** — post-`0.8.3.29` §5.2.

    > *"Every check that a named signer signed a target, where the candidate
    > signatures are drawn from an envelope's `included`, IS this predicate:
    > it holds when ANY candidate with that target and that signer
    > verifies."*

    `_verify_granter_signature` inlined the walk, found the first signature
    matching `(target, signer)`, verified it and **raised inside the loop**.
    `target` and `signer` are ordinary data members, so planting a decoy that
    carries the honest pair with garbage signature bytes costs no key and
    denied the reentry grant outright.

    ⚠ **Deterministic, not a coin.** `included` is a list in the received
    map's order (ECF §1.3), so an attacker who can add to it chooses what is
    examined first.

    The row fails when the `raise` moves back inside the loop.
    """
    granter, grantee = Keypair.generate(), Keypair.generate()
    envelope = _mint(granter, grantee)
    granter_hash = create_identity_entity(granter).compute_hash()

    honest = next(
        e for e in envelope.included if e.get("type") == "system/signature"
    )
    decoy = {
        "type": "system/signature",
        "data": {
            **honest["data"],
            # Same target, same signer — anyone can write both — and 64
            # bytes that verify under no key.
            "signature": b"\x00" * 64,
        },
    }
    envelope.included = [decoy, *envelope.included]

    cap, _supporting = accept_reentry_grant(envelope, granter_hash)
    assert cap["type"] == "system/capability/token", (
        "a planted signature ahead of the honest one denied a sound reentry "
        "grant; the check is a rule over every candidate (F160)"
    )


def test_only_decoy_granter_signatures_are_still_refused() -> None:
    """⭐ **The paired refusal (F165): the quantifier is not a relaxation.**

    Every candidate is a forgery, so the grant must still be refused. A row
    that drove only the admitted half above could not tell *"try them all"*
    from *"accept if any is present."*
    """
    granter, grantee = Keypair.generate(), Keypair.generate()
    envelope = _mint(granter, grantee)
    granter_hash = create_identity_entity(granter).compute_hash()

    honest = next(
        e for e in envelope.included if e.get("type") == "system/signature"
    )
    decoys = [
        {
            "type": "system/signature",
            "data": {**honest["data"], "signature": bytes([n]) * 64},
        }
        for n in range(1, 4)
    ]
    envelope.included = [
        *decoys,
        *[e for e in envelope.included if e.get("type") != "system/signature"],
    ]
    with pytest.raises(ReentryGrantError, match="does not verify"):
        accept_reentry_grant(envelope, granter_hash)


async def test_the_acceptor_carries_the_grant_when_it_wields(pair, monkeypatch):
    """SIGNALING carriage, step 1 (arch `-20-e` §5, ext §13.2; go `-20-e` §1,
    GR-20e-1): *"every acceptor carries the reciprocal grant, its signature and
    the granter's identity when it wields."* Step 2 — the dialer stops
    resolving a grant by reference — is safe only once this holds at every
    seat, so this row reads the frame AS THE DIALER RECEIVES IT and asks for
    all three in its `included`, recomputing each rather than trusting a
    claimed `content_hash`."""
    from entity_core.peer.connection import Connection

    dialer, dialer_kp, acceptor, acceptor_kp = pair
    acceptor.mark_rendezvous_establishment(dialer_kp.peer_id)
    await dialer.establish_via_rendezvous(acceptor_kp.peer_id)
    cap = await _installed_grant(
        acceptor, dialer_kp.peer_id, RECIPROCAL_GRANT_VECTOR_FLOOR,
    )
    assert cap is not None
    cap_hash = normalize_hash(cap["content_hash"])
    granter_hash = normalize_hash(cap["data"]["granter"])

    received = []
    original = Connection._dispatch_inbound_execute

    def _record(self, env):
        received.append(env)
        return original(self, env)

    monkeypatch.setattr(Connection, "_dispatch_inbound_execute", _record)

    owner_policy = (
        f"system/capability/policy/{dialer._get_local_identity_hash().hex()}"
    )
    result = await asyncio.wait_for(
        acceptor._remote_execute(
            f"entity://{dialer_kp.peer_id}/system/tree", "get",
            {"data": {"path": owner_policy, "mode": "hash"}},
            resource_targets=[owner_policy],
        ),
        timeout=10.0,
    )
    assert result.status == 200, result.error
    assert len(received) == 1, "the wield never reached the dialer's reader"

    env = received[0]
    assert normalize_hash(env.root["data"]["capability"]) == cap_hash
    carried = {}
    for e in env.included:
        ent, _ = Entity.from_wire_dict(e)
        carried[ent.compute_hash()] = ent
    assert cap_hash in carried, "the wielded grant itself is not carried"
    assert granter_hash in carried, "the granter's identity is not carried"
    assert any(
        ent.type == "system/signature"
        and normalize_hash(ent.data.get("target")) == cap_hash
        and normalize_hash(ent.data.get("signer")) == granter_hash
        for ent in carried.values()
    ), "the granter's signature over the grant is not carried"
