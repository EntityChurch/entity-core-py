"""`issued_roots_for` — core `-F` F3: name every root issued to an identity.

`PROPOSAL-POST-0.8.4-F-A-MINT-REVOKES-NOTHING-AND-A-WITHDRAWAL-REVOKES-EVERY-ROOT-ISSUED-TO-THE-IDENTITY`
DRAFT 1 §6.2, as Amendment 3 (F10) amends it: *"every unrevoked root whose
grantee is a given remote identity"*. The wire rows are in
``tests/integration/test_p_a_replaced_handshake_token_is_revoked.py``; these pin
what the wire cannot reach: what is left out, and that an unreadable record
fails the naming instead of being skipped (go's ``IssuedRootsFor`` likewise).
"""

from __future__ import annotations

import time

import pytest

from entity_core.capability.grant import Grant, create_capability_token
from entity_core.capability.issuance import (
    IssuedRootsUnreadableError,
    issuance_record_path,
    issued_roots_for,
)
from entity_core.capability.revocation import write_revocation_marker
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.protocol.auth import create_identity_entity
from entity_core.storage.emit import EmitContext

GRANTS = [Grant.create(handlers=["system/tree"], operations=["get"], resources=["*"])]


def _peer():
    return PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()


def _issue(peer, identity, **kw):
    token, _, _ = create_capability_token(peer.keypair, identity, GRANTS, **kw)
    peer._record_issuance(token)
    return token.compute_hash()


def _now() -> int:
    return int(time.time() * 1000)


def test_names_only_unrevoked_roots_of_the_grantee() -> None:
    """The one filter is a marker on the root (`-F` Amendment 3, F10): an
    expired root is named too, since a clock that steps back makes it valid
    again (``tests/unit/test_core_f_amendment_3.py`` carries row F-11)."""
    peer = _peer()
    r = create_identity_entity(Keypair.generate())
    q = create_identity_entity(Keypair.generate())
    live = _issue(peer, r)
    revoked = _issue(peer, r)
    write_revocation_marker(
        peer.emit_pathway, revoked, emit_ctx=EmitContext.bootstrap(), revoked_at=_now(),
    )
    expired = _issue(peer, r, expires_in_ms=1, now_ms=_now() - 60_000)
    _issue(peer, q)  # another grantee
    not_yet = _issue(peer, r, now_ms=_now() + 3_600_000)

    named = peer.issued_roots_for(r.compute_hash())
    assert named.complete
    assert set(named.roots) == {live, expired, not_yet}, (
        "a not-yet-valid root becomes live with no mint, and an expired one "
        "when the clock steps back"
    )


def test_a_record_whose_token_is_not_held_makes_the_naming_incomplete() -> None:
    """`-F` F14: unjudged, reported, and every other root still named."""
    peer = _peer()
    r = create_identity_entity(Keypair.generate())
    held = _issue(peer, r)
    orphan = b"\x00" + b"\x11" * 32
    peer.entity_tree.set(peer.entity_tree.normalize_uri(issuance_record_path(orphan)), orphan)
    named = peer.issued_roots_for(r.compute_hash())
    assert not named.complete
    assert named.roots == (held,)


def test_a_record_bound_to_no_hash_makes_the_naming_incomplete() -> None:
    peer = _peer()
    r = create_identity_entity(Keypair.generate())
    held = _issue(peer, r)
    peer.entity_tree.set(
        peer.entity_tree.normalize_uri(issuance_record_path(b"\x00" + b"\x22" * 32)), b"junk",
    )
    named = issued_roots_for(
        peer.entity_tree, peer.content_store, r.compute_hash(),
        now_ms=_now(), is_revoked=lambda _h: False,
    )
    assert not named.complete
    assert named.roots == (held,)


def test_a_grantee_that_is_not_a_hash_is_refused() -> None:
    peer = _peer()
    with pytest.raises(IssuedRootsUnreadableError):
        issued_roots_for(
            peer.entity_tree, peer.content_store, "not-a-hash",
            now_ms=_now(), is_revoked=lambda _h: False,
        )
