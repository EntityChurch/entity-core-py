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
async def test_a_non_canonical_source_entity_merges_and_stays_byte_identical(
    server_peer: Peer,
) -> None:
    """⭐ `tree_operations.merge_noncanonical_byte_fidelity`, and the row the
    842 FAILs were.

    Before the fix this answered ``400 hash_mismatch`` from the **decode
    boundary** — the frame's ``included`` carries an entity whose declared hash
    covers non-canonical bytes, and the receipt check re-encoded the decoded
    value before hashing it. §1.8 says the opposite: validate over the bytes
    that arrived, then trust the hash. The refusal also closes the connection,
    so one conformant request ended the session for everything after it.
    """
    envelope_entity, frame_included, noncanon_hash = _source_envelope()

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
        assert int(merged.status) == 200, repr(merged.result)

        # Positive control first (go's "carry the teeth"): if the canonical
        # sibling does not round-trip, the merge path itself is broken and a
        # non-canonical failure would not be attributable to fidelity loss.
        canon_got = await conn.execute(
            uri=f"entity://{server_peer.peer_id}/system/tree",
            operation="get",
            resource={"targets": [DST_PREFIX + "canon-1"]},
        )
        assert int(canon_got.status) == 200, repr(canon_got.result)

        got = await conn.execute(
            uri=f"entity://{server_peer.peer_id}/system/tree",
            operation="get",
            resource={"targets": [DST_PREFIX + "noncanon-1"]},
        )
        assert int(got.status) == 200, (
            "the non-canonical binding did not resolve after merge — a "
            f"re-encode stored it under a hash the binding does not name: "
            f"{got.result!r}"
        )
        entity = got.result  # `tree:get` in entity mode returns the entity
        assert entity["content_hash"] == noncanon_hash, (
            "the entity came back under a different content hash: the peer "
            "rebuilt its data from a decoded value (byte fidelity lost)"
        )
        assert getattr(entity["data"], "raw_cbor", None) == NONCANON_DATA, (
            "the entity's data did not come back byte-identical"
        )

        alive = await conn.execute(
            uri=f"entity://{server_peer.peer_id}/system/status",
            operation="get",
        )
        assert int(alive.status) == 200, (
            "the connection did not survive the merge — this is the close "
            "behind the 842 cascaded FAILs on the cohort gate"
        )
    finally:
        conn.close()
        await conn.wait_closed()
