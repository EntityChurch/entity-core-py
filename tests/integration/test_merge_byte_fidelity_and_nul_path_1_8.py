"""The two `entity-core-go` named in `ROUTING-2026-10-01-g`, over a socket.

go's first fully-armed cross-impl run of this peer reported a **remote-DoS peer
crash on a NUL-byte ``paths[]`` entry** and 987 cascaded FAILs behind it. Driven
here, both halves of that report resolve differently than it reads:

====================================  =====================================
``extract`` with a NUL-byte path      already ``400 invalid_path``, and the
                                      connection survives — this file pins it
``merge`` with a non-canonical        **was** ``400 hash_mismatch`` + a
source entity                         close: the real root, 842 FAILs
====================================  =====================================

The second is `tree_operations.merge_noncanonical_byte_fidelity`, which runs 18
checks **earlier** in go's ``tree_operations`` category. A ``write: broken
pipe`` is reported against the request that *discovered* the dead socket, not
the one that killed it — the standing *"a detail block is not run order"* rule,
arriving for the second time on the same pair of checks (the first was
2026-09-16, and the diagnosis did not land as a test).

Both arms assert the **connection is still usable afterwards**, because that is
the property the DoS is about and a status-only row cannot see it.

⛔ **The second arm REVERSED at 0.8.3.23 / PY-4, and its fixture was the
problem all along.**

This file landed asserting that the non-canonical source entity **merges**
`200` and comes back byte-identical, which was the right fix for the defect it
found: the peer was re-encoding decoded values before hashing, so §1.8's
*validate over the bytes that arrived, then trust the hash* was being violated
and a conformant sender got `400 hash_mismatch` plus a close.

The direction was wrong. §1.11 and ECF §9.2 have required refusing **every**
non-canonical encoding since **0.8.2.27**, and arch ruled `PY-4` explicitly
(`ROUTING-2026-10-02-a` §3.2): *"refuse `400 non_canonical_ecf`, never
`hash_mismatch`, and continue per §4.11."* The same packet says go's
`merge_noncanonical_byte_fidelity` has the identical problem — *"The check's
purpose, catching a peer that rebuilds entity data from decoded values, is
sound; its fixture is not"* — and asks for the same two-part repair:

1. invert the non-canonical row to expect `400 non_canonical_ecf`; and
2. **keep the fidelity teeth with a CANONICAL fixture a lossy decoder breaks.**

Part 2 is the part that matters, and it is why this is not a deletion. Under
strict admission the only bytes that survive are canonical, so `RawDict` is an
optimisation rather than a requirement — but a peer that rebuilds entity data
from decoded values still loses byte fidelity on inputs that are *perfectly
canonical*. Three of them are driven below: a minimal **f16** float, **uint64
max**, and **`null` versus absent**. A re-encoding peer answers `200` to all
three and hands back different hashes.

⚠ And our reading that *"§4.11 rules one of six"* was narrower than the text
(arch, same section): the class is §1.11's and §9.2's, and §4.11 names four
members. `SA-PY-67`'s bare-scalar residual disappears with it.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import Peer, PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_authenticated_request
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import Execute, ExecuteResponse, ResourceTarget
from entity_core.storage.content_store import ContentStore
from entity_core.storage.trie import build_trie
from entity_core.utils.ecf import RawDict, compute_ecf_hash
from tests.dial import accept_any_peer
from tests.session_helpers import SessionUnderTest, open_established

PORT = 19108

#: A NUL inside a ``paths[]`` entry — go's ``extract_malformed_path_total``
#: input, verbatim.
NUL_PATH = "system/validate/tree-ops/bad\x00seg"

#: ``{"v": 1}`` with the 1 written non-minimally (``0x18 0x01``) — the one
#: fixture shape that separates a byte-faithful peer from one that rebuilds
#: entity data from a decoded value. See
#: ``tests/unit/test_ecf_raw_byte_fidelity_1_8.py``.
NONCANON_DATA = bytes([0xA1, 0x61, 0x76, 0x18, 0x01])

FIDELITY_TYPE = "system/validate/fidelity"
SRC_PREFIX = "system/validate/fidelity-src/"
DST_PREFIX = "system/validate/fidelity-dst/"


@pytest.fixture
async def server_peer():
    peer = (
        PeerBuilder()
        .with_keypair(Keypair.generate())
        .with_all_handlers()
        .debug_mode(True)
        .build()
    )
    await peer.start("127.0.0.1", PORT)
    yield peer
    await peer.stop()


def _entity_dict(entity: Entity) -> dict:
    """The wire form, with the hash the *sender* computed over its own bytes."""
    d = entity.to_dict(include_hash=False)
    d["content_hash"] = compute_ecf_hash({"type": d["type"], "data": d["data"]})
    return d


def _source_envelope() -> tuple[dict, list[dict], bytes]:
    """A merge source assembled entirely client-side, as go's check does.

    The peer's only copy of these entities arrives through the merge ingest,
    which defeats the masking axis go's own comment names: with a prior copy
    under the true hash, a binding resolves even when the ingest stored a
    re-encoded entity under a different one.

    Returns ``(source_envelope_entity, frame_included, noncanon_hash)``.
    """
    cs = ContentStore()
    canon = Entity(type=FIDELITY_TYPE, data={"fidelity": 1})
    noncanon = Entity(type=FIDELITY_TYPE, data=RawDict({"v": 1}, NONCANON_DATA))
    canon_hash = cs.put(canon)
    noncanon_hash = cs.put(noncanon)

    root = build_trie(
        sorted([("canon-1", canon_hash), ("noncanon-1", noncanon_hash)]), cs,
    )
    snapshot = Entity(type="system/tree/snapshot", data={"root": root})

    from entity_handlers.tree import _collect_trie_entities

    nodes: dict[bytes, dict] = {}
    _collect_trie_entities(cs, root, nodes)

    included: dict[bytes, dict] = dict(nodes)
    included[canon_hash] = _entity_dict(canon)
    included[noncanon_hash] = _entity_dict(noncanon)

    envelope_entity = {
        "type": "system/envelope",
        "data": {"root": _entity_dict(snapshot), "included": included},
    }
    frame_included = [*included.values(), _entity_dict(snapshot)]
    return envelope_entity, frame_included, noncanon_hash


async def _established_session(
    keypair: Keypair,
) -> tuple[SessionUnderTest, dict, list[dict]]:
    """An established session plus the capability its `authenticate` granted.

    ⚠ **Raw, not a `Connection`.** `Connection.execute` applies §3a's caller
    test, which under carried-request DRAFT 6 **discards** a refusal that names
    no envelope — so a row that needs to read such a refusal cannot use it.
    """
    session, response_env = await open_established("127.0.0.1", PORT, keypair)
    response = ExecuteResponse.from_entity(response_env.root)
    assert int(response.status) == 200, response.result
    token_hash = (response.result.get("data") or {}).get("token")
    capability = response_env.find_included(token_hash)
    assert capability is not None, "the authenticate response carried no token"
    chain: list[dict] = []
    cap_sig = response_env.find_signature_for_target(capability["content_hash"])
    if cap_sig:
        chain.append(cap_sig)
    granter = (capability.get("data") or {}).get("granter")
    if granter:
        granter_identity = response_env.find_included(granter)
        if granter_identity:
            chain.append(granter_identity)
    return session, capability, chain


def _authored_execute(
    peer: Peer,
    author: Keypair,
    capability: dict,
    chain: list[dict] | None,
    *,
    handler: str,
    operation: str,
    params: dict,
    resource: dict | None = None,
    included: list[dict] | None = None,
) -> Envelope:
    """An EXECUTE authored by `author` under its own capability."""
    execute = Execute.create(
        uri=f"entity://{peer.peer_id}/{handler}",
        operation=operation,
        params=params,
        resource=ResourceTarget.from_dict(resource) if resource else None,
    )
    auth = create_authenticated_request(
        author, execute, capability, chain, audience=peer.peer_id,
    )
    envelope = auth.to_envelope()
    if included:
        envelope.included.extend(included)
    return envelope


async def _send_merge(
    session: SessionUnderTest,
    peer: Peer,
    capability: dict,
    chain: list[dict],
    envelope_entity: dict,
    frame_included: list[dict],
) -> tuple[int, str, Envelope]:
    """One merge frame out, one response **frame** back: `(status, code, env)`."""
    envelope = _authored_execute(
        peer, Keypair.generate(), capability, chain,
        handler="system/tree",
        operation="merge",
        params={
            "type": "system/tree/merge/request",
            "data": {
                "source_envelope": envelope_entity,
                "source_prefix": SRC_PREFIX,
                "target_prefix": DST_PREFIX,
                "strategy": "source-wins",
            },
        },
        resource={"targets": [DST_PREFIX]},
        included=frame_included,
    )
    await session.send(envelope)
    response_env = await asyncio.wait_for(session.recv(), timeout=5)
    response = ExecuteResponse.from_entity(response_env.root)
    data = response.result.get("data", {}) if isinstance(response.result, dict) else {}
    return int(response.status), str(data.get("code", "")), response_env


@pytest.mark.asyncio
async def test_a_nul_byte_paths_entry_is_refused_and_the_peer_lives(
    server_peer: Peer,
) -> None:
    """`CORE-PARAMS-PATH-TOTAL-1` on the wire: ``400 invalid_path``, no crash.

    In-process rows for this already existed on ``\\x01x``
    (``test_exclude_unmatchable_and_params_path_total_82221``); what they could
    not speak for is the socket, which is the only place the reported symptom
    lives.
    """
    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer)
    try:
        response = await conn.execute(
            uri=f"entity://{server_peer.peer_id}/system/tree",
            operation="extract",
            params={
                "type": "system/tree/extract/request",
                "data": {"paths": [NUL_PATH]},
            },
            resource={"targets": ["system/validate/tree-ops/"]},
        )
        assert int(response.status) == 400, repr(response.result)
        assert response.result["data"]["code"] == "invalid_path"

        alive = await conn.execute(
            uri=f"entity://{server_peer.peer_id}/system/status",
            operation="get",
        )
        assert int(alive.status) == 200, (
            "the connection did not survive a malformed params path — that is "
            "the remote DoS, independent of the status code"
        )
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_a_non_canonical_source_entity_is_refused_non_canonical_ecf(
    server_peer: Peer,
) -> None:
    """⭐ `tree_operations.merge_noncanonical_byte_fidelity`, INVERTED (PY-4).

    The input is `{"v": 1}` with the 1 written non-minimally (`0x18 0x01`). It
    decodes, so §4.11 arm (a1) does not reach it; it is non-canonical, so
    §1.11 / ECF §9.2 refuse it; and 0.8.3.23 makes the member's scope the whole
    frame, so it does not matter that the bytes sit inside an `included`
    entity's `data` rather than in the envelope.

    Three assertions, and each one is a distinct way to get this wrong:

    * **the status is 400** — not `200`, which is what this file asserted
      before `PY-4` and what a peer enforcing only a tag check still answers;
    * **the code is `non_canonical_ecf`** — *not* `hash_mismatch`. arch pinned
      that in the imperative: the encoding is what is wrong, and *"your hash
      is wrong"* is not even true, since the sender computed it over these
      very bytes. The code selects the caller's remedy and *re-encode* is it;
    * **the connection survives** (§4.11 continue). The frame was consumed
      whole, so the stream is synchronized and arm (f) binds — this is the
      close behind the 842 cascaded FAILs, and it must not come back under a
      new code.

    .. rubric:: ⛔ IT READS THE FRAME NOW, BECAUSE A CONFORMANT CALLER CANNOT SEE THIS

    This row used `Connection.execute` and **carried-request DRAFT 6 broke it**,
    in the way the proposal says it will: *"a request that fails its own hash,
    is not canonical, or names a format the responder does not run is refused
    with no name, and its sender waits to its deadline."* A refusal of a frame
    that never established carries no `request`, so §3a's caller test discards
    it and the wait ends as `recv_timeout` — a `TimeoutError`, exactly the
    symptom this file's sibling row was written to prevent.

    **Both halves are conformant and that is the point.** §4.11's coded frame is
    still owed and still sent; §3a's caller still discards it. So the only
    instrument that can witness the obligation is one that reads the **frame**,
    which is this row — the same lesson this file's header already records one
    layer up: *"a row that asserts an exception is evidence about the exception;
    only a row that reads the socket is evidence about the response."* Now it is
    *only a row that reads the frame is evidence about the refusal.*
    """
    envelope_entity, frame_included, _noncanon_hash = _source_envelope()
    session, capability, chain = await _established_session(Keypair.generate())
    try:
        status, code, _env = await _send_merge(
            session, server_peer, capability, chain,
            envelope_entity, frame_included,
        )
        assert status == 400, (
            f"a non-canonical encoding anywhere in the frame is refused since "
            f"0.8.2.27, and 0.8.3.23 pins the scope; got {status}"
        )
        assert code == "non_canonical_ecf", (
            f"the code was {code!r}. `hash_mismatch` is explicitly "
            "non-conformant here (PY-4, arch ROUTING-2026-10-02-a §3.2): the "
            "sender's hash covers exactly these bytes, so the claim the code "
            "makes is false and the remedy it selects is the wrong layer"
        )

        # §4.11 arm (f) — the frame was consumed whole, so the stream is
        # synchronized and the connection must still serve. This is the close
        # behind the 842 cascaded FAILs; it must not come back under a new code.
        alive = _authored_execute(
            server_peer, Keypair.generate(), capability, chain,
            handler="system/status", operation="get", params={"data": {}},
        )
        await session.send(alive)
        follow_up = await asyncio.wait_for(session.recv(), timeout=5)
        assert follow_up.root.get("type") == ExecuteResponse.TYPE, (
            "the connection did not survive the refusal — §4.11 says continue "
            "on a frame consumed whole, and this is the close behind the 842 "
            "cascaded FAILs arriving under a new code"
        )
    finally:
        await session.aclose()


@pytest.mark.asyncio
async def test_the_refusal_is_unnamed_so_a_conformant_caller_waits(
    server_peer: Peer,
) -> None:
    """⭐ **DRAFT 6's stated cost, measured at this seat rather than assumed.**

    > **§12c, *What is given up*.** *"A request that fails its own hash, is not
    > canonical, or names a format the responder does not run is refused with no
    > name, and its sender waits to its deadline. Only a broken sender, or
    > someone on the path, makes one."*

    This row is the receipt for that sentence. The same non-canonical merge the
    row above sees a coded `400 non_canonical_ecf` for is **invisible to a
    conformant caller**: the refusal names no envelope, §3a discards it, and
    `Connection.execute` ends as a timeout with the discard counted.

    ⛔ **This row REPLACES `test_the_refusal_is_correlated_so_the_caller_sees_it`,
    which asserted the opposite and was right until DRAFT 6.** That row existed
    because `.23` measured a real hang: `request_id = ""` on every
    `FramingError` blocked the caller on a response that had been sent. The
    correlation is still there and still carried — *"a refusal MAY carry the
    `request_id` it read"* — but **nothing depends on it** now, which is the
    withdrawal of the id-only match stated as a behaviour.

    ⚠ **What it pins is the DISCARD, not the timeout.** A caller that surfaced
    the unnamed refusal as an error would let anyone on the path end any wait
    with one frame, which is the denial §3a removes rather than relocates. So
    the assertion is on `discarded_responses`: the frame arrived, was judged,
    and was refused — a hang with a zero counter is a different bug (the peer
    sent nothing) and this row tells them apart.
    """
    envelope_entity, frame_included, _ = _source_envelope()

    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer)
    try:
        with pytest.raises((asyncio.TimeoutError, TimeoutError)):
            await asyncio.wait_for(
                conn.execute(
                    uri=f"entity://{server_peer.peer_id}/system/tree",
                    operation="merge",
                    params={
                        "type": "system/tree/merge/request",
                        "data": {
                            "source_envelope": envelope_entity,
                            "source_prefix": SRC_PREFIX,
                            "target_prefix": DST_PREFIX,
                            "strategy": "source-wins",
                        },
                    },
                    resource={"targets": [DST_PREFIX]},
                    included=frame_included,
                ),
                # Short on purpose: this asserts a wait, so a generous value
                # would make the row cost the suite real seconds for nothing.
                # 1 s is still far above the loopback refusal it must discard; too
                # short shows as a RED (discarded_responses == 0), never a
                # false green, and a caller that surfaced the refusal fails
                # at once whatever the bound.
                timeout=1.0,
            )
        assert conn.discarded_responses >= 1, (
            "the caller timed out with NOTHING discarded, which is a different "
            "defect: §4.11 still owes a coded frame for this request, and a "
            "silent drop is the failure that section exists to remove. DRAFT 6 "
            "makes the refusal unusable to the caller; it does not make it "
            "optional for the responder"
        )
    finally:
        conn.close()
        await conn.wait_closed()


#: Canonical fixtures a peer that rebuilds entity `data` from decoded values
#: gets WRONG, which is what the inverted check above can no longer measure.
#:
#: Each pair is ``(label, data)``. All three encode canonically, so all three
#: are admitted — the fidelity question is whether the hash the peer stores
#: them under is the one the sender computed:
#:
#: * ``f16`` — ``32768.0``, chosen because it sits **exactly on the known
#:   cbor2 Rule-4 gap** rather than merely near it. Measured: our encoder emits
#:   ``f9 7800`` (2-byte half) and cbor2's **C extension** emits
#:   ``fa 47000000`` (4-byte single) for the same value — the C extension does
#:   not minimize float16-representable values at |x| ≥ 2**15. `utils/ecf` uses
#:   the pure-Python encoder for emit precisely because of this, and ``1.5``
#:   would NOT have caught a regression back to the C path (both encoders agree
#:   there). The same bytes are what Rust's `try_encode_half` and Go's
#:   `CoreDetEncOptions` produce, so this is the cross-impl hash divergence
#:   `AGENTS.md` names as the native anti-pattern candidate, with a fixture on
#:   it at last.
#: * ``uint64-max`` — the 8-byte argument boundary; a peer that widens or
#:   narrows the integer form changes the bytes without changing the value.
#: * ``null-vs-absent`` — a decoder that drops null-valued keys, or an encoder
#:   that re-adds them, produces a map with a different key count. The value
#:   round-trips through most models; the BYTES do not.
FIDELITY_FIXTURES: list[tuple[str, dict]] = [
    ("f16", {"f": 32768.0}),
    ("uint64-max", {"n": (1 << 64) - 1}),
    ("null-vs-absent", {"a": None, "b": 1}),
]


@pytest.mark.parametrize("label,payload", FIDELITY_FIXTURES, ids=[
    f[0] for f in FIDELITY_FIXTURES
])
@pytest.mark.asyncio
async def test_a_canonical_entity_keeps_its_bytes_through_a_merge(
    server_peer: Peer, label: str, payload: dict,
) -> None:
    """The fidelity teeth arch asked to keep, on inputs strict admission allows.

    This is part 2 of the `PY-4` repair. The original check caught a
    re-encoding peer using a **non-canonical** fixture, which strict admission
    now refuses — so without this the inversion above would have silently
    deleted the only coverage of the defect the check existed for.

    The entities arrive **only** through the merge ingest, with no prior copy
    in the store under the true hash. That is the masking axis go's own comment
    names: given a prior copy, a binding resolves even when the ingest stored a
    re-encoded entity under a different hash, and the check passes while the
    peer is broken.
    """
    cs = ContentStore()
    entity = Entity(type=FIDELITY_TYPE, data=payload)
    entity_hash = cs.put(entity)

    root = build_trie([(f"fid-{label}", entity_hash)], cs)
    snapshot = Entity(type="system/tree/snapshot", data={"root": root})

    from entity_handlers.tree import _collect_trie_entities

    nodes: dict[bytes, dict] = {}
    _collect_trie_entities(cs, root, nodes)
    included: dict[bytes, dict] = dict(nodes)
    included[entity_hash] = _entity_dict(entity)

    envelope_entity = {
        "type": "system/envelope",
        "data": {"root": _entity_dict(snapshot), "included": included},
    }
    frame_included = [*included.values(), _entity_dict(snapshot)]
    target_prefix = f"system/validate/fidelity-dst-{label}/"

    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer)
    try:
        merged = await conn.execute(
            uri=f"entity://{server_peer.peer_id}/system/tree",
            operation="merge",
            params={
                "type": "system/tree/merge/request",
                "data": {
                    "source_envelope": envelope_entity,
                    "source_prefix": SRC_PREFIX,
                    "target_prefix": target_prefix,
                    "strategy": "source-wins",
                },
            },
            resource={"targets": [target_prefix]},
            included=frame_included,
        )
        assert int(merged.status) == 200, (
            f"a CANONICAL {label} entity was refused {merged.status}: "
            f"{merged.result!r} — strict admission must not reject bytes our "
            "own encoder produces, which is the one failure mode a "
            "receive-path validator may not have"
        )

        got = await conn.execute(
            uri=f"entity://{server_peer.peer_id}/system/tree",
            operation="get",
            resource={"targets": [target_prefix + f"fid-{label}"]},
        )
        assert int(got.status) == 200, (
            f"the {label} binding did not resolve after merge — a re-encode "
            f"stored it under a hash the binding does not name: {got.result!r}"
        )
        assert got.result["content_hash"] == entity_hash, (
            f"the {label} entity came back under a different content hash: "
            "the peer rebuilt its data from a decoded value (byte fidelity "
            "lost). This input is canonical, so strict admission cannot catch "
            "it — only this row can"
        )

        alive = await conn.execute(
            uri=f"entity://{server_peer.peer_id}/system/status",
            operation="get",
        )
        assert int(alive.status) == 200
    finally:
        conn.close()
        await conn.wait_closed()
