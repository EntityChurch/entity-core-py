"""Core `-H` Amendments 1 and 2: H1's type test is exact, and every reader of a
chain reads it — the creator check and a reader of a persisted chain included.

``PROPOSAL-POST-0.8.4-H-A-CAPABILITY-IS-A-CAPABILITY-TOKEN-AT-EVERY-LINK-OR-THE-TYPE-SEPARATES-NOTHING``
§10 (TL-1) and §11, relayed by go ``ROUTING-2026-12-07-j`` §1 rows 1 and 7.

* **H-4** (§10.1), in process, as go runs it. A link whose type *extends* the
  token type is not a token. Two
  spellings, so a prefix match fails the row as surely as an is-a read:
  ``system/capability/token/receipt`` and an ``app/`` type.
* **H-5** (§11.1), in process, at :func:`check_creator_authority` — the one
  function continuation install, subscribe and compute's install audit all
  call. Each maps ``found=False`` with ``status OK`` to ``403`` and persists
  ``chain``, which is empty here.
* **A reader of a persisted chain** (§11): subscription's delivery liveness
  and compute's re-evaluation read through
  :func:`~entity_core.capability.record_lifetime.stored_token_not_live`.
"""

from __future__ import annotations

import time

from entity_core.capability.delegation import (
    ChainCollectStatus,
    check_creator_authority,
)
from entity_core.capability.issuance import record_issuance
from entity_core.capability.record_lifetime import stored_token_not_live
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from tests.unit.test_core_h_a_capability_is_a_token_at_every_link import (
    _WIDE,
    OTHER,
    TOKEN,
    _Chain,
    _refused_by_h1,
    _two_links,
)

EXTENDS_BY_NAME = "system/capability/token/receipt"
EXTENDS_BY_DECLARATION = "app/receipt"


# ---------------------------------------------------------------------------
# H-4 — a link whose type extends the token type
# ---------------------------------------------------------------------------


def test_h_4_a_type_named_under_the_token_type_is_refused() -> None:
    """Mutation-red: read H1 as ``startswith("system/capability/token")`` and
    this verifies."""
    c, leaf = _two_links(EXTENDS_BY_NAME)
    _refused_by_h1(c.verify(leaf))


def test_h_4_a_type_declared_to_extend_the_token_is_refused() -> None:
    """An ``app/`` type a harness declares to ``extend`` the token type, the
    same fields: H1 is not type conformance (§2.11), so nothing here consults
    a type registry. The verifier is given no registry to consult."""
    c, leaf = _two_links(EXTENDS_BY_DECLARATION)
    _refused_by_h1(c.verify(leaf))


def test_h_4_control_the_token_type_is_served() -> None:
    c, leaf = _two_links(TOKEN)
    assert c.verify(leaf).valid


# ---------------------------------------------------------------------------
# H-5 — the creator check meets a link of another type
# ---------------------------------------------------------------------------


def _creator_check(middle_type: str):
    """C's ``parent`` is ``middle_type``, signed by the writer V and naming V
    as `granter` (H-2's parent link). The writer is V."""
    c = _Chain()
    root = c.link(c.p, c.v, None, ttl=3_600_000)
    middle = c.link(c.v, c.a, root, type_name=middle_type, ttl=1_800_000)
    leaf = c.link(c.a, c.b, middle, ttl=900_000)
    included = c.included
    return check_creator_authority(
        leaf.to_dict(include_hash=True),
        c.ids[id(c.v)].compute_hash(),
        lambda h: included.get(bytes(h)),
    )


def test_h_5_the_creator_check_refuses_a_link_of_another_type() -> None:
    """``403`` (the second outcome), and nothing to persist.

    Mutation-red: remove the type test from ``check_creator_authority`` and V
    is found at the ``primitive/any`` link, and the whole chain is handed to
    the caller to persist.
    """
    result = _creator_check(OTHER)
    assert result.status == ChainCollectStatus.OK, "every entity resolved: not 404"
    assert result.found is False
    assert result.chain == [], "nothing collected may be persisted"


def test_h_5_a_link_extending_the_token_type_is_another_type() -> None:
    result = _creator_check(EXTENDS_BY_NAME)
    assert result.found is False and result.chain == []


def test_h_5_control_the_parent_a_token_is_admitted() -> None:
    result = _creator_check(TOKEN)
    assert result.found is True
    assert len(result.chain) == 3


# ---------------------------------------------------------------------------
# A reader of a persisted chain (§11): stored_token_not_live
# ---------------------------------------------------------------------------


def _stored(leaf_type: str):
    peer = PeerBuilder().with_keypair(Keypair.generate()).build()
    me = create_identity_entity(peer.keypair)
    now = int(time.time() * 1000)
    root = Entity(type=TOKEN, data={
        "grants": [g.to_dict() for g in _WIDE],
        "granter": me.compute_hash(), "grantee": me.compute_hash(),
        "created_at": now - 1_000, "expires_at": now + 3_600_000,
    })
    leaf = Entity(type=leaf_type, data={
        **root.data, "parent": root.compute_hash(), "created_at": now - 500,
    })
    for e in (me, root, leaf):
        peer.content_store.put(e)
    record_issuance(peer.emit_pathway, root)
    return peer, leaf.compute_hash(), now


def test_a_persisted_chain_with_a_link_of_another_type_is_not_live() -> None:
    """Mutation-red: drop the type test from ``stored_token_not_live`` and the
    stored leaf reads live."""
    peer, h, now = _stored(OTHER)
    why = stored_token_not_live(h, peer.entity_tree, peer.content_store, now_ms=now)
    assert why is not None and "system/capability/token" in why


def test_control_a_persisted_chain_of_tokens_is_live() -> None:
    peer, h, now = _stored(TOKEN)
    assert stored_token_not_live(h, peer.entity_tree, peer.content_store, now_ms=now) is None
