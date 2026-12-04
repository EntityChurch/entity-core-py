"""S-9 — a peer key can be revoked. Proposal `POST-0.8.3.25` revision 5, §7.7.

A `peer_id` **is** a key. Before S-9 nothing in the core let a peer learn that
a key was no longer to be trusted, so a stolen key opened sessions, held the
floor, received its policy grants, renewed them and signed — until every
counterparty edited its policy by hand.

Two statements, read everywhere the key is verified:

* ``system/peer/revocation`` — **signed by the revoked key itself**, at
  ``system/peer/revocations/{hex(peer)}``. The only party that can speak for a
  key without a third party is the key, and a self-revocation can only destroy
  the key, so anyone may carry it and nobody can forge it.
* ``system/peer/deny`` — the operator's local refusal, at
  ``system/peer/deny/{hex(peer)}``, optionally bounded by ``before``.

.. rubric:: Why acceptance is open and retention is not

A revocation is accepted from the ``included`` of **any** envelope, including
one whose request is then refused. That is deliberate: the owner of a stolen
key must be able to deliver its revocation to a peer that will not even talk
to it.

Retention cannot be equally open, because **identities are free**. If every
accepted revocation were bound permanently, any caller could grow this peer's
store without limit: open a session, revoke itself, repeat. Revision 4 tried
to bound it by calling a key *known* when it held a live session or a record —
and a live session is something any identity manufactures on demand, so the
bound did not exist. Revision 5 keys retention on **the authority the key
holds here**, because a revocation exists to cancel authority:

* **durable authority** (named in a policy or deny entry, holds or granted a
  stored link with no ``expires_at``, or signed a statement whose S-10 floor
  we keep) → bound in the grow-only subtree, permanently;
* **authority that expires** (a stored link with ``expires_at``, or the
  revocation arrived beside a chain rooted here that names the key) → bound,
  and discardable once ``D ≥`` that authority's latest ``expires_at + S_MAX``;
* **only the floor, a session, or a record** → a **bounded cache** of declared
  size, consulted wherever the subtree is, and promoted to a binding if the
  key later gains authority. Dropping one *"loses nothing a fresh identity
  could not already have here"* — and that sentence is true **only** of this
  case, which is why the three tiers exist rather than one cache.

⚠ **"Known" must never mean "its `system/peer` is in my content store."**
Envelope ingest stores every included identity, so that test lets any caller
make its own fresh key known and fill the subtree. go read it the same way and
revision 5 ruled it (go `-07-c` §3.3, §11.2 ruling on go §3.5). The predicate
here is policy entry · deny entry · stored capability link · a presented chain
rooted at this peer — never store presence.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

from entity_core.crypto.identity import key_type_byte_from_entity_data
from entity_core.crypto.signing import verify_for_key_type
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.entity_tree import EntityTree

__all__ = [
    "PEER_REVOCATIONS_ROOT",
    "PEER_DENY_ROOT",
    "PEER_SUCCESSIONS_ROOT",
    "PEER_REVOCATION_TYPE",
    "PEER_DENY_TYPE",
    "RevokedKeyCache",
    "key_revocation_state",
    "is_key_revoked",
    "verify_peer_revocation",
    "any_key_revoked_for_link",
    "default_key_revocation_check",
]

PEER_REVOCATIONS_ROOT = "system/peer/revocations"
PEER_DENY_ROOT = "system/peer/deny"
PEER_SUCCESSIONS_ROOT = "system/peer/successions"

PEER_REVOCATION_TYPE = "system/peer/revocation"
PEER_DENY_TYPE = "system/peer/deny"

#: Declared size of the bounded cache (S-9's third tier). Finite and declared
#: is the MUST; the value is ours. 4,096 entries is large enough that an
#: honest floor-only revocation survives ordinary traffic and small enough
#: that the store a free identity can grow is a constant.
DEFAULT_CACHE_SIZE = 4096


class RevokedKeyCache:
    """The bounded cache S-9's third tier names — LRU, declared size.

    Holds revocations for keys with **no authority here**. It is consulted
    wherever the grow-only subtree is, so a floor-only key's revocation still
    refuses its `authenticate` while it is cached; and an entry is **promoted
    to a binding** if the key later gains authority.

    ⚠ Eviction here is a real, stated loss of a security property, and S-9
    says exactly how much: *"dropping it loses nothing a fresh identity could
    not already have here."* That is why the tiers above it must not use this
    class, and why a floor-minted capability SHOULD carry ``expires_at``.
    """

    def __init__(self, size: int = DEFAULT_CACHE_SIZE) -> None:
        self._size = size
        self._entries: OrderedDict[bytes, dict[str, Any]] = OrderedDict()

    @property
    def declared_size(self) -> int:
        return self._size

    def add(self, peer_hash: bytes, revocation: dict[str, Any]) -> None:
        self._entries[peer_hash] = revocation
        self._entries.move_to_end(peer_hash)
        while len(self._entries) > self._size:
            self._entries.popitem(last=False)

    def get(self, peer_hash: bytes) -> dict[str, Any] | None:
        entry = self._entries.get(peer_hash)
        if entry is not None:
            self._entries.move_to_end(peer_hash)
        return entry

    def discard(self, peer_hash: bytes) -> dict[str, Any] | None:
        return self._entries.pop(peer_hash, None)

    def keys(self) -> list[bytes]:
        """The cached keys, as a **snapshot** (S-9, rev 9).

        A list and not a view, because the one caller —
        :meth:`Peer.promote_cached_key_revocations` through the authority
        hook — binds entries while iterating, and binding discards them.
        Iterating the live ``OrderedDict`` through that is a
        ``RuntimeError`` on the first promotion.
        """
        return list(self._entries.keys())

    def __contains__(self, peer_hash: object) -> bool:
        return isinstance(peer_hash, bytes) and peer_hash in self._entries

    def __len__(self) -> int:
        return len(self._entries)


@dataclass(frozen=True)
class KeyRevocationState:
    """What this peer knows about one key.

    ``denied_before`` is kept separate from ``revoked`` because the two are
    different predicates: a revocation is **total** and a deny entry with
    ``before`` is a cut-off, so a statement's own timestamp decides. Collapsing
    them into one boolean is how a bounded deny becomes an unbounded one.
    """

    revoked: bool = False
    denied: bool = False
    denied_before: int | None = None

    @property
    def refuses_everything(self) -> bool:
        """S-9's enforcement condition: *revoked, or denied without `before`*.

        This is the predicate `authenticate`, the responder-proof check and
        `connect:renew` use, and the one that ends a live session.
        """
        return self.revoked or (self.denied and self.denied_before is None)

    def refuses_statement_at(self, created_at: int | None) -> bool:
        """Whether a statement stamped ``created_at`` is refused.

        A revocation refuses it whatever the stamp. A bounded deny refuses it
        when the stamp is at or before ``before`` — and **also when there is
        no stamp at all**, which is ruled (§11 / go `-06-f` §4, S-8): an
        unstamped statement cannot be shown to fall after the cut-off, and
        admitting it would make *"omit `created_at`"* the way past a bounded
        deny.
        """
        if self.revoked:
            return True
        if not self.denied:
            return False
        if self.denied_before is None:
            return True
        if created_at is None:
            return True
        return created_at <= self.denied_before


def _tree_get_entity(
    entity_tree: EntityTree, content_store: ContentStore, path: str,
) -> dict[str, Any] | None:
    """Resolve the entity bound at ``path``, or ``None``."""
    bound = entity_tree.get(path)
    if not isinstance(bound, (bytes, bytearray)) or not bound:
        return None
    stored = content_store.get(bytes(bound))
    return stored.to_dict() if stored is not None else None


def key_revocation_state(
    peer_hash: bytes,
    entity_tree: EntityTree,
    content_store: ContentStore,
    cache: RevokedKeyCache | None = None,
) -> KeyRevocationState:
    """Everything this peer knows about ``peer_hash``'s validity.

    Reads the grow-only subtree **and** the bounded cache, in that order. The
    cache is not an optimisation and skipping it is a fail-open: a floor-only
    key's revocation lives only there.
    """
    if not isinstance(peer_hash, (bytes, bytearray)) or not peer_hash:
        return KeyRevocationState()
    peer_hash = bytes(peer_hash)
    hex_key = peer_hash.hex()

    revoked = entity_tree.get(f"{PEER_REVOCATIONS_ROOT}/{hex_key}") is not None
    if not revoked and cache is not None and peer_hash in cache:
        revoked = True

    # A counted succession revokes its predecessor (S-14, rev 5): *"a peer
    # that holds one treats `from` as revoked everywhere S-9 reads."* The
    # succession machinery is S-14 and unbuilt here, but the READ belongs in
    # this function — putting it anywhere else is how a later S-14 build lands
    # the record and misses one of the places that must honour it.
    if not revoked:
        revoked = entity_tree.get(f"{PEER_SUCCESSIONS_ROOT}/{hex_key}") is not None

    deny = _tree_get_entity(
        entity_tree, content_store, f"{PEER_DENY_ROOT}/{hex_key}",
    )
    denied = deny is not None
    denied_before: int | None = None
    if deny is not None:
        value = (deny.get("data") or {}).get("before")
        if not isinstance(value, bool) and isinstance(value, int):
            denied_before = value

    return KeyRevocationState(
        revoked=revoked, denied=denied, denied_before=denied_before,
    )


def is_key_revoked(
    peer_hash: bytes,
    entity_tree: EntityTree,
    content_store: ContentStore,
    cache: RevokedKeyCache | None = None,
) -> bool:
    """S-9's *"refuses everything"* predicate for one key hash."""
    return key_revocation_state(
        peer_hash, entity_tree, content_store, cache,
    ).refuses_everything


def verify_peer_revocation(
    revocation: dict[str, Any],
    signature: dict[str, Any] | None,
    identity: dict[str, Any] | None,
) -> bytes | None:
    """Verify a carried ``system/peer/revocation``; return the revoked hash.

    ``None`` when it does not count. Three checks, and the first two are what
    make open acceptance safe:

    1. the signature's ``signer`` **is** ``revocation.data.peer`` — a key may
       revoke only itself, so a statement signed by anyone else is not a
       revocation at all (go's `peer_revocation_by_wrong_signer_ignored`);
    2. the signature verifies against **that** key, dispatched on the
       identity entity's own ``key_type``;
    3. the identity entity supplied really is the one ``peer`` names, by
       rehash — never by a wire-supplied ``content_hash``, or a caller could
       hand us a key whose hash it claims is the victim's.
    """
    if not isinstance(revocation, dict) or not isinstance(signature, dict):
        return None
    if revocation.get("type") != PEER_REVOCATION_TYPE:
        return None
    if not isinstance(identity, dict) or identity.get("type") != "system/peer":
        return None

    peer_hash = (revocation.get("data") or {}).get("peer")
    if not isinstance(peer_hash, (bytes, bytearray)) or not peer_hash:
        return None
    peer_hash = bytes(peer_hash)

    sig_data = signature.get("data") or {}
    signer = sig_data.get("signer")
    if not isinstance(signer, (bytes, bytearray)) or bytes(signer) != peer_hash:
        # (1) Only the key itself.
        return None

    try:
        identity_entity = Entity.from_dict(identity)
        if identity_entity.compute_hash() != peer_hash:
            # (3) The identity handed to us is not the one `peer` names.
            return None
        revocation_hash = Entity.from_dict(revocation).compute_hash()
    except Exception:
        return None

    target = sig_data.get("target")
    if not isinstance(target, (bytes, bytearray)) or bytes(target) != revocation_hash:
        return None

    public_key = identity_entity.data.get("public_key")
    signature_bytes = sig_data.get("signature")
    if not isinstance(public_key, (bytes, bytearray)):
        return None
    if not isinstance(signature_bytes, (bytes, bytearray)):
        return None

    try:
        key_type_byte = key_type_byte_from_entity_data(
            identity_entity.data.get("key_type", "ed25519"),
        )
    except ValueError:
        return None

    if not verify_for_key_type(
        key_type_byte, bytes(public_key), revocation_hash, bytes(signature_bytes),
    ):
        # (2) Signed by something that is not this key.
        return None
    return peer_hash


def _link_key_hashes(link: dict[str, Any]) -> list[bytes]:
    """Every key hash a link's validity depends on: its granter(s) and grantee.

    A multi-granter root's ``signers`` are **deliberately excluded**. S-9:
    *"a chain with a link it granted or holds is revoked … **except a
    multi-granter root, where the key's signature is one count against
    `threshold`**."* Returning them here would make one revoked constituent
    kill a K-of-N grant with slack — the rule revision 4 replaced with the
    count, and the exception is stated in S-9 precisely because the obvious
    implementation gets it wrong.
    """
    data = link.get("data") or {}
    hashes: list[bytes] = []
    granter = data.get("granter")
    if isinstance(granter, (bytes, bytearray)) and granter:
        hashes.append(bytes(granter))
    grantee = data.get("grantee")
    if isinstance(grantee, (bytes, bytearray)) and grantee:
        hashes.append(bytes(grantee))
    return hashes


def any_key_revoked_for_link(
    link: dict[str, Any],
    entity_tree: EntityTree,
    content_store: ContentStore,
    cache: RevokedKeyCache | None = None,
    included: Any = None,
) -> bool:
    """S-7's ``any_key_revoked`` for one link.

    A multi-granter root is answered by the **threshold count** rather than by
    *"any signer revoked"* — see
    :func:`entity_core.capability.multi_granter.root_signature_count_is_met`.

    ``included`` is the request's envelope map, passed through because the
    count is over *"the signatures §5.5 M4 verified for this request"*
    (rev 6): the withdrawals and key revocations it weighs come from this
    peer's tree, but the signatures themselves may exist nowhere else.
    """
    data = link.get("data") or {}
    granter = data.get("granter")
    if isinstance(granter, dict) and "signers" in granter and "threshold" in granter:
        from entity_core.capability.multi_granter import (
            root_signature_count_is_met,
        )

        return not root_signature_count_is_met(
            link, entity_tree, content_store, cache, included,
        )

    created_at = data.get("created_at")
    created_at = created_at if isinstance(created_at, int) and not isinstance(created_at, bool) else None
    for peer_hash in _link_key_hashes(link):
        state = key_revocation_state(peer_hash, entity_tree, content_store, cache)
        if state.refuses_statement_at(created_at):
            return True
    return False


def default_key_revocation_check(
    cache: RevokedKeyCache | None = None,
):
    """A ``KeyRevocationCheck`` closed over a bounded cache.

    Wired into every ``DefaultRevocationContext`` a peer builds, so the
    chain walk's ``any_key_revoked`` is the real check and not
    ``_no_key_revocation``.
    """

    def check(link: dict[str, Any], ctx: Any) -> bool:
        return any_key_revoked_for_link(
            link, ctx.entity_tree, ctx.content_store, cache,
            getattr(ctx, "included", None),
        )

    return check
