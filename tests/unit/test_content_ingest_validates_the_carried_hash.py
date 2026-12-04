"""T8 row 7 — ``system/content:ingest`` validates a carried ``content_hash``.

⛔ **The defect.** ``_entity_from_dict`` built
``Entity(type, data, content_hash=d.get("content_hash"))`` and
``Entity.compute_hash`` returns a carried hash verbatim (§1.8's *trust* half),
so ingest stored **any** ``{type, data}`` under **any** hash the caller chose,
and bound ``{namespace}/{hex(H)} → H`` presence for it (CONTENT §6.4.2). The
``included`` arm's key check compared the key against that same carried hash,
so it checked the caller's claim against the caller's claim.

§1.8 item 1 is *validate, then trust*; the trust half had shipped without the
validate half at this boundary. CONTENT §6.3's algorithm computes
``content_hash(entity)``, and core §6.3 ``put`` step 2 / §5.2a name the code a
carried hash that disagrees with ``content_hash({type, data})`` answers:
**400 ``hash_mismatch``**.

Every row drives all three ingest modes — envelope root, envelope ``included``,
entity — because the defect was in a helper all three share, and a fix at one
call site would leave the other two open.
"""

from __future__ import annotations

import asyncio

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_handlers.content import CONTENT_HANDLER_PATTERN, content_handler

NAMESPACE = "system/content/public"


def _ctx() -> tuple[HandlerContext, EmitPathway]:
    kp = Keypair.generate()
    pathway = EmitPathway(ContentStore(), EntityTree(kp.peer_id))
    handler = HandlerContext(
        local_peer_id=kp.peer_id,
        remote_peer_id=kp.peer_id,
        handler_grant={},
        caller_capability={},
        emit_pathway=pathway,
        handler_pattern=CONTENT_HANDLER_PATTERN,
        resource_targets=[NAMESPACE],
        keypair=kp,
    )
    return handler, pathway


def _ingest(handler: HandlerContext, data: dict) -> dict:
    return asyncio.run(
        content_handler(CONTENT_HANDLER_PATTERN, "ingest", {"data": data}, handler)
    )


# The honest entity whose hash the forger borrows, and the forged content.
_HONEST = Entity(type="custom/honest", data={"value": "the real one"})
_HONEST_HASH = _HONEST.compute_hash()
_FORGED = {
    "type": "custom/forged",
    "data": {"value": "anything at all"},
    "content_hash": _HONEST_HASH,
}


def _params(mode: str, entity: dict, key: bytes | None = None) -> dict:
    if mode == "entity":
        return {"entity": entity}
    if mode == "root":
        return {"envelope": {"data": {"root": entity, "included": {}}}}
    assert mode == "included"
    return {
        "envelope": {
            "data": {"root": None, "included": {key or entity["content_hash"]: entity}}
        }
    }


MODES = ["entity", "root", "included"]


@pytest.mark.parametrize("mode", MODES)
def test_a_carried_hash_that_does_not_bind_is_refused_hash_mismatch(mode):
    handler, pathway = _ctx()
    result = _ingest(handler, _params(mode, dict(_FORGED)))

    assert result["status"] == 400, result
    assert result["result"]["data"]["code"] == "hash_mismatch"
    # Nothing stored at the borrowed hash, and no presence claimed for it.
    assert pathway.content_store.get(_HONEST_HASH) is None
    assert len(pathway.content_store) == 0
    assert pathway.entity_tree.get(f"{NAMESPACE}/{_HONEST_HASH.hex()}") is None


@pytest.mark.parametrize("mode", MODES)
def test_a_carried_hash_that_binds_is_accepted_and_trusted(mode):
    """Positive control — and §1.8's trust half: the validated hash is the
    key, and an unknown top-level field rides through to the store."""
    handler, pathway = _ctx()
    wire = {
        "type": _HONEST.type,
        "data": dict(_HONEST.data),
        "content_hash": _HONEST_HASH,
        "x-forward-compat": "kept",
    }
    result = _ingest(handler, _params(mode, wire))

    assert result["status"] == 200, result
    stored = pathway.content_store.get(_HONEST_HASH)
    assert stored is not None
    assert (stored.type, stored.data) == (_HONEST.type, _HONEST.data)
    assert stored.extra == {"x-forward-compat": "kept"}
    assert pathway.entity_tree.get(f"{NAMESPACE}/{_HONEST_HASH.hex()}") == _HONEST_HASH


@pytest.mark.parametrize("mode", ["entity", "root"])
def test_a_carried_hash_that_is_not_a_hash_is_invalid_request(mode):
    """A ``content_hash`` that never was a ``system/hash`` is §6.3 step 1's
    ``invalid_request``, not step 2's ``hash_mismatch`` — and it is not
    stored under a string key, which is what the unvalidated path did."""
    handler, pathway = _ctx()
    wire = {"type": _HONEST.type, "data": dict(_HONEST.data), "content_hash": "abc"}
    result = _ingest(handler, _params(mode, wire))

    assert result["status"] == 400, result
    assert result["result"]["data"]["code"] == "invalid_request"
    assert len(pathway.content_store) == 0


def test_a_forged_included_entry_refuses_the_whole_envelope():
    """The envelope is admitted before anything is stored: an honest root
    beside a forged ``included`` entry leaves the store untouched."""
    handler, pathway = _ctx()
    root = Entity(type="custom/wrapper", data={"n": 1})
    params = {
        "envelope": {
            "data": {
                "root": {"type": root.type, "data": root.data},
                "included": {_HONEST_HASH: dict(_FORGED)},
            }
        }
    }
    result = _ingest(handler, params)

    assert result["status"] == 400, result
    assert result["result"]["data"]["code"] == "hash_mismatch"
    assert len(pathway.content_store) == 0
    assert pathway.entity_tree.get(f"{NAMESPACE}/{root.compute_hash().hex()}") is None
