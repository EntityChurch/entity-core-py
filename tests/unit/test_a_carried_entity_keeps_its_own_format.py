"""§1.8 item 1: a received entity is verified under the format its hash
declares, then trusted. It is never re-addressed under this peer's home.

``Entity.from_dict`` used to drop ``content_hash``, so every site that rebuilt
a carried entity from its dict re-hashed it under the HOME. On a SHA-384 home
with a SHA-256 session (C1: home ≠ active = floor) the chain a caller carried
was kept at an address the caller never used:

- `subscribe` stored the deliver token's chain at the home address, so the
  later `_validate_deliver_token` by its wire hash found nothing;
- `continuation` install did the same with its dispatch capability;
- `persist_chain_proof` held each link at a second address, so the signature
  kept by target bound nothing;
- `delegate` returned its parent in ``included`` under a hash no signature
  targets, **on the wire**.

Every single-format run has home = active, so no suite or gate saw any of it.
Found reviewing `-O` DRAFT 2, routed in
`ROUTING-2026-11-23-a-entity-core-go-entity-system-architecture-the-absent-principal-hole-is-eleven-sites-not-three-and-o-draft-2-reviewed-py-re-addresses-carried-chains-at-c1` §2.1.
"""

from __future__ import annotations

import contextlib

import pytest

from entity_core.capability.grant import Grant, create_capability_token
from entity_core.crypto.identity import Keypair
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_core.utils.ecf import (
    ALG_ECFV1_SHA256,
    ALG_ECFV1_SHA384,
    compute_ecf_hash,
    get_default_hash_algorithm,
    set_default_hash_algorithm,
)
from tests.source_index import cached_walk, source_ast

FORMATS = [ALG_ECFV1_SHA256, ALG_ECFV1_SHA384]
_DOC = {"type": "test/doc", "data": {"name": "carried-1"}}


@contextlib.contextmanager
def _home(code: int):
    prev = get_default_hash_algorithm()
    set_default_hash_algorithm(code)
    try:
        yield
    finally:
        set_default_hash_algorithm(prev)


def _other(fmt: int) -> int:
    return ALG_ECFV1_SHA384 if fmt == ALG_ECFV1_SHA256 else ALG_ECFV1_SHA256


@pytest.mark.parametrize("home", FORMATS)
@pytest.mark.parametrize("fmt", FORMATS)
def test_a_verified_hash_is_kept_whatever_the_home(home, fmt):
    h = compute_ecf_hash(_DOC, fmt)
    with _home(home):
        entity = Entity.from_dict({**_DOC, "content_hash": h})
        assert entity.compute_hash() == h
        assert entity.to_dict()["content_hash"] == h


@pytest.mark.parametrize("home", FORMATS)
def test_a_hash_that_does_not_verify_is_never_trusted(home):
    """A wrong claim is ignored: the entity is authored here, as before."""
    wrong = compute_ecf_hash({"type": "test/doc", "data": {"name": "other"}}, _other(home))
    with _home(home):
        entity = Entity.from_dict({**_DOC, "content_hash": wrong})
        assert entity.compute_hash() == compute_ecf_hash(_DOC, home)


def test_a_dict_with_no_hash_is_authored_under_the_home():
    with _home(ALG_ECFV1_SHA384):
        assert Entity.from_dict(_DOC).compute_hash()[0] == ALG_ECFV1_SHA384


def test_a_system_peer_stays_at_the_floor():
    """Item 1a: the identity entity is pinned, whatever a dict claims."""
    peer = create_identity_entity(Keypair.generate())
    off_floor = compute_ecf_hash(
        {"type": peer.type, "data": peer.data}, ALG_ECFV1_SHA384,
    )
    with _home(ALG_ECFV1_SHA384):
        entity = Entity.from_dict({**peer.to_dict(), "content_hash": off_floor})
        assert entity.compute_hash()[0] == ALG_ECFV1_SHA256


# -- the behaviour, at two of the sites that kept chains wrong ---------------

TREE_GET = [Grant.create(handlers=["system/tree"], operations=["get"], resources=["*"])]


def _chain(fmt: int):
    issuer = Keypair.generate()
    token, granter, sig = create_capability_token(
        issuer, create_identity_entity(Keypair.generate()), TREE_GET, 60_000,
        algorithm=fmt,
    )
    return token, granter, sig


@pytest.mark.parametrize("home", FORMATS)
def test_persist_chain_proof_holds_a_link_at_its_own_address(home):
    from entity_core.handlers.context import HandlerContext
    from entity_core.peer import PeerBuilder
    from entity_core.storage.retention import Effect
    from entity_handlers._chain_proof import persist_chain_proof

    with _home(home):
        peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
        token, granter, sig = _chain(_other(home))
        included = {e.compute_hash(): e.to_dict() for e in (token, granter, sig)}
        ctx = HandlerContext(
            local_peer_id=peer.keypair.peer_id,
            remote_peer_id=peer.keypair.peer_id,
            handler_grant={}, caller_capability=token.data,
            emit_pathway=peer.emit_pathway, keypair=peer.keypair,
            included=included,
        )
        held = persist_chain_proof(ctx, [token.to_dict()], Effect("test-chain-proof", "/test/chain-proof-format"))
        assert held == [token.compute_hash()]
        assert peer.emit_pathway.content_store.get(token.compute_hash()) is not None


@pytest.mark.asyncio
@pytest.mark.parametrize("home", FORMATS)
async def test_delegate_returns_its_parent_at_the_parents_own_address(home):
    """On the wire: the chain `delegate` hands back names the parent by the
    hash its signature targets, not by a re-hash under the home."""
    from entity_core.handlers.context import HandlerContext
    from entity_core.peer import PeerBuilder
    from entity_handlers.capability import CAPABILITY_HANDLER_PATTERN, capability_handler

    wide = {"grants": [{
        "handlers": {"include": ["*"]},
        "resources": {"include": ["*"]},
        "operations": {"include": ["*"]},
    }]}
    with _home(home):
        peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
        me = create_identity_entity(peer.keypair)
        parent, granter, sig = create_capability_token(
            peer.keypair, me, TREE_GET, 60_000, algorithm=_other(home),
        )
        included = {e.compute_hash(): e.to_dict() for e in (parent, granter, sig)}
        ctx = HandlerContext(
            local_peer_id=peer.keypair.peer_id,
            remote_peer_id=peer.keypair.peer_id,
            handler_grant=wide, caller_capability=wide,
            emit_pathway=peer.emit_pathway, keypair=peer.keypair,
            included=included,
            author_identity_hash=me.compute_hash(),
            remote_identity_hash=me.compute_hash(),
        )
        result = await capability_handler(
            CAPABILITY_HANDLER_PATTERN, "delegate",
            {"data": {
                "parent": parent.compute_hash(),
                "grants": [g.to_dict() for g in TREE_GET],
            }},
            ctx,
        )
        assert result["status"] == 200, result
        out = result["envelope_included"]
        assert parent.compute_hash() in out, "the parent rides under its own hash"
        assert any(
            e.get("type") == "system/signature"
            and e["data"]["target"] == parent.compute_hash()
            for e in out.values()
        ), "and the signature over it rides with it"


# -- the gate ----------------------------------------------------------------

#: Sites that rebuild an Entity from a dict's type and data by hand because they
#: AUTHOR it here: a program's output, never a received entity. A ratchet in
#: both directions: a count may shrink, never grow, and an overstated one fails.
_AUTHORING_REBUILDS = {
    "entity-handlers/src/entity_handlers/compute.py": 2,
}


def test_no_site_rebuilds_a_carried_entity_by_hand():
    """`Entity(type=d["type"], data=d["data"])` drops the carried hash, which
    is this file's defect in its other spelling. Use `Entity.from_dict(d)`."""
    import ast
    from pathlib import Path

    root = Path(__file__).resolve().parents[2] / "packages"
    found: dict[str, int] = {}
    for path in root.glob("*/src/**/*.py"):
        tree = source_ast(path)
        for node in cached_walk(tree):
            if not (isinstance(node, ast.Call) and getattr(node.func, "id", None) == "Entity"):
                continue
            kw = {k.arg: k.value for k in node.keywords}
            if not ({"type", "data"} <= kw.keys()) or kw.keys() & {"content_hash", "hash_algorithm"}:
                continue
            if all(
                isinstance(kw[k], ast.Subscript)
                and isinstance(kw[k].slice, ast.Constant)
                and kw[k].slice.value == k
                for k in ("type", "data")
            ):
                rel = str(path.relative_to(root))
                found[rel] = found.get(rel, 0) + 1
    assert found == _AUTHORING_REBUILDS, found
