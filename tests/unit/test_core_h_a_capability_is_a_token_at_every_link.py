"""Core `-H`: a capability is a `system/capability/token` at every link, or
the type separates nothing.

``PROPOSAL-POST-0.8.4-H-A-CAPABILITY-IS-A-CAPABILITY-TOKEN-AT-EVERY-LINK-OR-THE-TYPE-SEPARATES-NOTHING``
DRAFT 1, relayed by arch ``ROUTING-2026-12-07-f`` (keystone F336).

§7.3 separates signed entities by type, *"which is inside the hashed bytes"*,
and no verifier read it: ``verify_capability_chain`` read each collected
entity's ``data`` and verified a signature over its hash. So anything a granter
signed for another purpose whose fields read as a token — an open-typed
document, a message — verified as a delegation from them.

* **H1** — every entity a chain collects is a ``system/capability/token``,
  refused at the chain step ``403 capability_denied``, with M3's structural
  checks and **before any signature**: at a request's chain, at stored
  authority (§6.5), and at §1.4's presented-authority arm. py's stored
  authority is a handler grant's (or policy entry's) `minted_under` chain,
  read at dispatch by ``minted_under_is_live`` — the row **H-3**.
* **H2** — *"not decodable as a capability"* at ``check_grant_covers`` and
  ``check_path_permission`` includes the type. Nothing moves for it in py:
  both receive a capability's ``data`` whose entity already passed H1.

H-1 and H-2 are go's wire rows; the chain-step rows below are their
in-process counterparts, each with its control.
"""

from __future__ import annotations

import time
from typing import Any

import pytest

from entity_core.capability.delegation import verify_capability_chain
from entity_core.capability.grant import Grant
from entity_core.capability.grant_signing import (
    GrantValidationError,
    build_signed_handler_grant,
    grant_signature_path,
    verify_handler_grant,
)
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext

_WIDE = [Grant.create(handlers=["*"], operations=["*"], resources=["/*/*"])]
TOKEN = "system/capability/token"
OTHER = "primitive/any"


def _now() -> int:
    return int(time.time() * 1000)


class _Chain:
    """A chain rooted at the local peer P: P → V → A (→ B), each link signed
    by its granter, every entity in one ``included`` map."""

    def __init__(self) -> None:
        self.p, self.v, self.a, self.b = (Keypair.generate() for _ in range(4))
        self.ids = {id(k): create_identity_entity(k) for k in (self.p, self.v, self.a, self.b)}
        self.included: dict[bytes, dict[str, Any]] = {}
        for e in self.ids.values():
            self._add(e)

    def _add(self, e: Entity) -> None:
        self.included[e.compute_hash()] = e.to_dict(include_hash=True)

    def link(self, granter: Keypair, grantee: Keypair, parent: Entity | None,
             *, type_name: str = TOKEN, ttl: int) -> Entity:
        data: dict[str, Any] = {
            "grants": [g.to_dict() for g in _WIDE],
            "granter": self.ids[id(granter)].compute_hash(),
            "grantee": self.ids[id(grantee)].compute_hash(),
            "created_at": _now() - 1_000,
            "expires_at": _now() + ttl,
        }
        if parent is not None:
            data["parent"] = parent.compute_hash()
        e = Entity(type=type_name, data=data)
        self._add(e)
        self._add(create_signature_entity(
            granter, e.compute_hash(), self.ids[id(granter)].compute_hash(),
        ))
        return e

    def verify(self, leaf: Entity):
        included = self.included

        def lookup(h: bytes):
            return included.get(bytes(h))

        def find_signatures(target: bytes, signer: bytes) -> list[dict[str, Any]]:
            return [
                e for e in included.values()
                if e.get("type") == "system/signature"
                and (e.get("data") or {}).get("target") == target
                and (e.get("data") or {}).get("signer") == signer
            ]

        return verify_capability_chain(
            leaf.to_dict(include_hash=True), lookup, find_signatures, self.p.peer_id,
            local_identity_hash=self.ids[id(self.p)].compute_hash(),
            holds_issuance_record=lambda _h: True,
        )


def _two_links(leaf_type: str):
    c = _Chain()
    root = c.link(c.p, c.v, None, ttl=3_600_000)
    leaf = c.link(c.v, c.a, root, type_name=leaf_type, ttl=1_800_000)
    return c, leaf


def _three_links(middle_type: str):
    c = _Chain()
    root = c.link(c.p, c.v, None, ttl=3_600_000)
    middle = c.link(c.v, c.a, root, type_name=middle_type, ttl=1_800_000)
    leaf = c.link(c.a, c.b, middle, ttl=900_000)
    return c, leaf


def _refused_by_h1(result) -> None:
    assert not result.valid, "a link of another type verified as a delegation"
    assert result.error_code == "capability_denied", (result.error_code, result.error)
    assert "system/capability/token" in (result.error or ""), result.error


def test_h1_a_presented_entity_of_another_type_is_refused() -> None:
    """In-process H-1: C carries a token's fields, grants within the root's,
    signed by its granter (the root's grantee), and is a ``primitive/any``.

    Mutation-red: remove the type test from ``verify_capability_chain`` and
    C verifies — V's signature on a document is V's delegation.
    """
    c, leaf = _two_links(OTHER)
    _refused_by_h1(c.verify(leaf))


def test_h1_control_the_same_fields_as_a_token_verify() -> None:
    c, leaf = _two_links(TOKEN)
    result = c.verify(leaf)
    assert result.valid, result.error


def test_h1_a_parent_link_of_another_type_is_refused() -> None:
    """In-process H-2: the middle link of three is the ``primitive/any``
    entity; the leaf is a token. §2 item 4: a parent fetched by hash is as
    attacker-chosen as the leaf."""
    c, leaf = _three_links(OTHER)
    _refused_by_h1(c.verify(leaf))


def test_h1_control_every_link_a_token_verifies() -> None:
    c, leaf = _three_links(TOKEN)
    result = c.verify(leaf)
    assert result.valid, result.error


def test_h1_a_single_link_root_of_another_type_is_refused() -> None:
    """A chain of one, verified directly (the shape stored authority and §1.4's
    arm reach): the root is the peer's own signature over a non-token."""
    c = _Chain()
    root = c.link(c.p, c.v, None, type_name=OTHER, ttl=3_600_000)
    _refused_by_h1(c.verify(root))


def test_h1_is_before_any_signature() -> None:
    """*"With M3's checks, before signatures"*: an unsigned link of another
    type is refused by H1, not by the signature step."""
    c, leaf = _two_links(OTHER)
    for h, e in list(c.included.items()):
        if e.get("type") == "system/signature" and (e.get("data") or {}).get("target") == leaf.compute_hash():
            del c.included[h]
    _refused_by_h1(c.verify(leaf))


# ---------------------------------------------------------------------------
# H-3 — stored authority, in process
# ---------------------------------------------------------------------------


def _peer_with_grant_minted_under(link_type: str):
    """A handler grant `register` minted under a two-link chain whose leaf is
    of ``link_type``; the chain is persisted, as register persists it."""
    async def _noop(path, operation, params, ctx):  # pragma: no cover
        return {"status": 200, "result": {}}

    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_handler("app/h3", _noop)
        .build()
    )
    me = create_identity_entity(peer.keypair)
    root = Entity(type=TOKEN, data={
        "grants": [g.to_dict() for g in _WIDE],
        "granter": me.compute_hash(), "grantee": me.compute_hash(),
        "created_at": _now() - 1_000, "expires_at": _now() + 3_600_000,
    })
    leaf = Entity(type=link_type, data={
        **root.data, "parent": root.compute_hash(), "created_at": _now() - 500,
    })
    for e in (me, root, leaf):
        peer.content_store.put(e)
    grant, sig, identity = build_signed_handler_grant(
        peer.keypair, [g.to_dict() for g in _WIDE], minted_under=leaf.compute_hash(),
    )
    peer.content_store.put(identity)
    ctx = EmitContext.bootstrap()
    peer.emit_pathway.emit("system/capability/grants/app/h3", grant, ctx)
    peer.emit_pathway.emit(grant_signature_path(grant.compute_hash()), sig, ctx)
    return peer


def test_h_3_stored_authority_with_a_link_of_another_type_is_refused() -> None:
    """`-H` §6 H-3: a handler grant whose persisted chain has a link of
    another type is refused at dispatch-time grant validation, `403
    permission_denied`.

    Mutation-red: remove the type test from ``minted_under_is_live`` and the
    handler dispatches.
    """
    peer = _peer_with_grant_minted_under(OTHER)
    grant, code = peer._resolve_handler_grant("app/h3")
    assert grant is None
    assert code == "permission_denied"


def test_h_3_control_the_link_a_token_dispatches() -> None:
    peer = _peer_with_grant_minted_under(TOKEN)
    grant, code = peer._resolve_handler_grant("app/h3")
    assert grant is not None and code is None


def test_h1_a_handler_grant_of_another_type_is_refused() -> None:
    """The grant itself is a capability the peer signed: one of another type,
    signed by the peer and bound where grants are read, is not a grant."""
    kp = Keypair.generate()
    grant, _sig, identity = build_signed_handler_grant(kp, [g.to_dict() for g in _WIDE])
    other = Entity(type=OTHER, data=dict(grant.data))
    sig = create_signature_entity(kp, other.compute_hash(), identity.compute_hash())
    with pytest.raises(GrantValidationError):
        verify_handler_grant(other, sig, identity, identity.compute_hash())
    verify_handler_grant(  # control: the token form validates
        grant, _sig, identity, identity.compute_hash(),
    )
