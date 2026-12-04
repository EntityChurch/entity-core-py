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

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import Peer, PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.trie import build_trie
from entity_core.utils.ecf import RawDict, compute_ecf_hash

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
    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate())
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
    """
    envelope_entity, frame_included, _noncanon_hash = _source_envelope()

    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate())
    try:
        merged = await conn.execute(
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
        )
        assert int(merged.status) == 400, (
            f"a non-canonical encoding anywhere in the frame is refused since "
            f"0.8.2.27, and 0.8.3.23 pins the scope; got {merged.status}: "
            f"{merged.result!r}"
        )
        code = merged.result["data"]["code"]
        assert code == "non_canonical_ecf", (
            f"the code was {code!r}. `hash_mismatch` is explicitly "
            "non-conformant here (PY-4, arch ROUTING-2026-10-02-a §3.2): the "
            "sender's hash covers exactly these bytes, so the claim the code "
            "makes is false and the remedy it selects is the wrong layer"
        )

        alive = await conn.execute(
            uri=f"entity://{server_peer.peer_id}/system/status",
            operation="get",
        )
        assert int(alive.status) == 200, (
            "the connection did not survive the refusal — §4.11 says continue "
            "on a frame consumed whole, and this is the close behind the 842 "
            "cascaded FAILs arriving under a new code"
        )
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_the_refusal_is_correlated_so_the_caller_sees_it(
    server_peer: Peer,
) -> None:
    """§5.2a — the refusal reaches the caller, which is not implied by sending it.

    ⛔ **Measured while landing `.23`:** the check above fired correctly and
    the caller saw a **`TimeoutError`**, because `_send_decode_refusal` set
    `request_id = ""` for every `FramingError`. That was right while they all
    meant *the bytes did not parse* — there is no id in a truncated frame. A
    non-canonical frame **decoded**, so §5.2a's *"where the id is available"*
    is satisfied and dropping it blocks the caller to its own §6.11(c)
    deadline on a response that really was sent.

    That the test above passes proves correlation already: `conn.execute`
    resolves by `request_id`, so an uncorrelated refusal cannot return at all.
    This row says so out loud, because *"the assertion happened to need it"*
    is not a record of the requirement, and the next person to touch that
    `getattr` deserves to see the rule rather than infer it from a hang.
    """
    envelope_entity, frame_included, _ = _source_envelope()

    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate())
    try:
        import asyncio

        merged = await asyncio.wait_for(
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
            # Short on purpose: the pre-fix failure mode was a hang, so a
            # generous timeout would hide it behind the suite's own duration.
            timeout=5.0,
        )
        assert int(merged.status) == 400, repr(merged.result)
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

    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate())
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
