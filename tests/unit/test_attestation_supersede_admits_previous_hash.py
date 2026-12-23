"""`system/attestation:supersede` admits `previous_hash` by supplied or readable.

`ENTITY-CORE-PROTOCOL` §6.8, *A hash the request names*: `supersede` reads the
attestation `previous_hash` names (it copies its `attesting` and `attested`
into a statement it binds where the caller can read it), so that entity is
admitted only when it was **supplied** (its bytes arrived in this request's
`included`, under the hash the peer computes) or is **readable** (bound at a
path the request names — `supersede` names one, its resource — and a `get` of
that path by the principal passes in `system/tree`'s frame). That the content
store holds it admits it for no one, and **an inadmissible hash is answered as
a hash not held: the same status, code and body, at the same step**, so
`supersede` is not a probe of which attestations the peer holds.

py read `previous_hash` straight from the store: a caller naming an
attestation it may not read got `200` and a successor carrying that
attestation's `attesting` and `attested`, and a caller naming one never held
got `404` — the difference was the disclosure.

The not-held code, `previous_not_found`, is defined by no spec (EXTENSION-
ATTESTATION §6.2 names none); it is kept, marked undefined and filed (B-507),
until the amendment names it. These rows compare the two answers and assert
the status, so they survive that rename.

go's row: `attestation.attestation_supersede_inadmissible_previous_answers_as_not_held`.
"""

from __future__ import annotations

import asyncio

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import DispatchOrigin, HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitContext, EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_handlers.attestation import attestation_handler, make_attestation

BASE = "test/c-attestation/supersede-admit"
P_A = f"{BASE}/a"


def _g(handlers: list[str], resources: list[str], ops: list[str]) -> dict:
    return {
        "handlers": {"include": handlers},
        "resources": {"include": resources},
        "operations": {"include": ops},
    }


class _Peer:
    def __init__(self) -> None:
        self.keypair = Keypair.generate()
        self.pathway = EmitPathway(ContentStore(), EntityTree(self.keypair.peer_id))
        # A: an attestation the peer holds, bound at its own path P_A.
        self.a = self._att(b"A")
        self.pathway.emit(P_A, self.a, EmitContext.bootstrap())
        # Never: an attestation of the same shape the peer was never sent.
        self.never = self._att(b"N")

    @staticmethod
    def _att(tag: bytes) -> Entity:
        return make_attestation(
            attesting=b"\x00" + tag * 32,
            attested=b"\x00" + b"P" * 32,
            properties={"kind": "x", "v": 0},
        )

    def cap(self, *, tree_get: bool = True) -> dict:
        grants = [_g(["system/attestation"], [f"{BASE}/*"], ["supersede", "create"])]
        if tree_get:
            grants.append(_g(["system/tree"], [f"{BASE}/*"], ["get"]))
        return {"grants": grants}

    def supersede(
        self,
        path: str,
        previous: bytes,
        *,
        cap: dict | None,
        included: dict | None = None,
        origin: DispatchOrigin = DispatchOrigin.REQUEST,
    ) -> dict:
        ctx = HandlerContext(
            local_peer_id=self.keypair.peer_id,
            remote_peer_id="caller",
            handler_grant={},
            caller_capability=cap or {},
            caller_capability_granter_peer_id=self.keypair.peer_id,
            emit_pathway=self.pathway,
            handler_pattern="system/attestation",
            resource_targets=[path],
            keypair=self.keypair,
            included=included,
            origin=origin,
        )
        params = {"data": {"previous_hash": previous, "properties": {"kind": "x", "v": 1}}}
        return asyncio.run(attestation_handler("system/attestation", "supersede", params, ctx))


def _answer(r: dict) -> tuple:
    """The whole answer: status, result type and every member of its data."""
    result = r.get("result") or {}
    return (r["status"], result.get("type"), tuple(sorted((result.get("data") or {}).items())))


def _wire(e: Entity) -> dict:
    return {"type": e.type, "data": e.data, "content_hash": e.compute_hash()}


def test_a_held_attestation_the_request_may_not_read_answers_as_one_never_held():
    peer = _Peer()
    never = peer.supersede(f"{BASE}/never", peer.never.compute_hash(), cap=peer.cap())
    held = peer.supersede(f"{BASE}/held", peer.a.compute_hash(), cap=peer.cap())
    assert never["status"] == 404, never
    assert _answer(held) == _answer(never), (
        "supersede tells a caller which attestations the peer holds: "
        f"not held {never}, held {held} (core §6.8)"
    )
    # And it did no work for it: nothing is bound at the resource.
    tree = peer.pathway.entity_tree
    assert tree.get(tree.normalize_uri(f"{BASE}/held")) is None


def test_bound_at_the_resource_but_unreadable_by_the_principal_answers_as_not_held():
    """Readable is the principal's `get` of the path in `system/tree`'s frame;
    a binding the principal may not `get` admits nothing."""
    peer = _Peer()
    never = peer.supersede(f"{BASE}/never", peer.never.compute_hash(), cap=peer.cap(tree_get=False))
    held = peer.supersede(P_A, peer.a.compute_hash(), cap=peer.cap(tree_get=False))
    assert never["status"] == 404, never
    assert _answer(held) == _answer(never), held


def test_control_supplied_the_same_attestation_carried_in_included_is_superseded():
    peer = _Peer()
    h = peer.a.compute_hash()
    r = peer.supersede(f"{BASE}/supplied", h, cap=peer.cap(), included={h: _wire(peer.a)})
    assert r["status"] == 200, r
    new = peer.pathway.content_store.get(r["result"]["data"]["attestation_hash"])
    assert new.data["supersedes"] == h
    assert new.data["attesting"] == peer.a.data["attesting"]


def test_control_readable_named_by_its_own_binding_as_the_resource_is_superseded():
    peer = _Peer()
    r = peer.supersede(P_A, peer.a.compute_hash(), cap=peer.cap())
    assert r["status"] == 200, r


def test_a_carried_member_filed_under_a_key_it_does_not_hash_to_supplies_nothing():
    """Supplied is keyed by the hash the peer computes (§1.8), never by the
    caller's key: carrying `never`'s bytes under A's hash admits neither."""
    peer = _Peer()
    h = peer.a.compute_hash()
    r = peer.supersede(f"{BASE}/miskeyed", h, cap=peer.cap(), included={h: _wire(peer.never)})
    never = peer.supersede(f"{BASE}/never", peer.never.compute_hash(), cap=peer.cap())
    assert _answer(r) == _answer(never), r


def test_the_peers_own_act_reads_what_it_holds():
    """Not judged by the rule (core §6.8, row 3): no principal, and the dispatch
    marked the peer's own."""
    peer = _Peer()
    r = peer.supersede(
        f"{BASE}/own", peer.a.compute_hash(), cap=None, origin=DispatchOrigin.PEER,
    )
    assert r["status"] == 200, r


def test_no_authority_reads_nothing():
    """No capability and not the peer's own act: an absent authority has no
    grants (§6.3 row 1), so nothing is readable and nothing was supplied."""
    peer = _Peer()
    held = peer.supersede(P_A, peer.a.compute_hash(), cap=None)
    never = peer.supersede(f"{BASE}/never", peer.never.compute_hash(), cap=None)
    assert held["status"] == 404, held
    assert _answer(held) == _answer(never)
