"""Issuance records — a root is honored only while this peer holds its record.

Core ``PROPOSAL-POST-0.8.3.33-K-LOSING-STATE-NEVER-WIDENS-AUTHORITY-A-ROOT-IS-HONORED-ONLY-WHILE-ITS-ISSUER-HOLDS-ITS-RECORD``
(DRAFT 1) §3.2 / §7, relayed by go
``ROUTING-2026-11-17-c-entity-core-rust-entity-core-py-relay-k-and-rust-s-store-rulings-with-each-tree-s-sites``.

A peer that keeps its key and loses its tree re-admits every bearer root it issued,
revoked ones included: the revocation markers went with the tree, and the signature
still verifies. That is this seat's default posture — an in-memory store and a key
that persists. -K makes the thing a marker protects **positive**:

- every presentable root the local key signs is bound at
  ``system/capability/issued/{hex(h)}`` → ``h`` **before it leaves the peer**;
- root trust refuses a root with no record ``403 capability_denied``, at the issuer
  only (never on the -I presented arm, where the record is the target's);
- markers stay the only revocation, and a record cannot un-revoke.

**Which roots: by subject, never by list** — every root whose granter is the local
peer (or whose multi-granter has it among the signers who signed) that the peer would
honor if presented to it. go's relay R1: *"a handler's own grant is never presented"*
is false here, so handler grants are recorded too.

**A record is not authority.** A root also needs its signature and its chain.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from entity_core.storage.emit import EmitContext
from entity_core.storage.errors import StorageError
from entity_core.utils.ecf import hash_equals, normalize_hash

#: §5.1 (-K): the one path under ``system/capability/`` that is not an index.
ISSUED_ROOT = "system/capability/issued"


class IssuanceRecordError(StorageError):
    """The record write failed, so the mint fails and **nothing is delivered**.

    -K §3.2: *"If the write fails, the mint fails (``500 storage_error`` / ``507
    storage_full``)."* A mint site catches this and answers ``status``/``code``
    instead of returning the token. A Phase 1 consumer's halt is **not** this:
    the record landed, and the halt is a ``207`` about later steps.
    """


def issuance_record_path(content_hash: bytes) -> str:
    """``system/capability/issued/{hex(h)}`` for a root's content hash."""
    return f"{ISSUED_ROOT}/{bytes(content_hash).hex()}"


def holds_issuance_record(entity_tree: Any, content_hash: Any) -> bool:
    """-K's ``holds_issuance_record``: the record is bound **to this hash**.

    A path bound to some other hash is not a record of this root.
    """
    h = normalize_hash(content_hash)
    if h is None:
        return False
    bound = entity_tree.get(entity_tree.normalize_uri(issuance_record_path(bytes(h))))
    return bound is not None and hash_equals(bound, bytes(h))


def record_issuance(
    emit_pathway: Any,
    token: Any,
    emit_ctx: EmitContext | None = None,
) -> bytes:
    """Bind the issuance record of a root this peer signed. Returns its hash.

    ``token`` is the root itself (an ``Entity`` or its dict): the record's bound
    entity is the token, so it costs one path, and the content store already holds
    the token or deduplicates it. Raises :class:`IssuanceRecordError` when the
    write does not land — the caller MUST then deliver nothing.
    """
    from entity_core.protocol.entity import Entity

    entity = token if isinstance(token, Entity) else Entity.from_dict(token)
    h = bytes(entity.compute_hash())
    try:
        result = emit_pathway.emit(
            issuance_record_path(h), entity, emit_ctx or EmitContext.bootstrap(),
        )
    except MemoryError as exc:
        raise IssuanceRecordError(
            f"issuance record not written: {exc}", status=507, code="storage_full",
        ) from exc
    except Exception as exc:  # noqa: BLE001 — any store failure fails the mint
        raise IssuanceRecordError(f"issuance record not written: {exc}") from exc
    if result.hash is None or result.status >= 500:
        raise IssuanceRecordError(
            f"issuance record not written (emit status {result.status})",
        )
    return h


class IssuedRootsUnreadableError(StorageError):
    """The roots of an identity cannot be named at all: the grantee asked for
    is not a hash. An entry the naming cannot judge is NOT this — since core
    `-F` F14 it is reported in :attr:`IssuedRoots.unjudged` beside every root
    the naming could judge."""


@dataclass(frozen=True)
class IssuedRoots:
    """What the withdrawal naming found (core `-F` F3, as F14 restates it).

    ``roots`` is every unrevoked root issued to the identity that the naming
    could judge. ``unjudged`` says, per entry, why one could not be judged —
    a record or an authority entry whose bytes are not held, that does not
    decode, or whose chain does not resolve. Such an entry may rest on one of
    the identity's roots, so **a withdrawal is not complete while
    ``unjudged`` is non-empty**: revoke every root in ``roots``, then repair
    or remove each entry named, then name again.

    ⛔ **Never read ``roots`` alone as the answer.** :attr:`complete` is the
    question a withdrawal asks before it reports done.
    """

    roots: tuple[bytes, ...]
    unjudged: tuple[str, ...] = ()

    @property
    def complete(self) -> bool:
        """``True`` when every record and authority entry was judged."""
        return not self.unjudged


#: The homes of the authority this peer stores (core `-F` F14, §14.1): the
#: paths, in this peer's own namespace, where a reader here honors an entry by
#: its `minted_under` — `register`'s handler grants (§6.8 item 5, role-derived
#: grants included), `configure`'s policy entries, and IDENTITY's
#: `peer_config` (repair set §7.6 rule 1). An extension that stores authority
#: carrying `minted_under` adds its home here, as its specification names it
#: (§6.5). A home ending in ``/`` is a prefix; any other is one path. Go's
#: ``capability.AuthorityHomes`` lists the same three.
AUTHORITY_HOMES: tuple[str, ...] = (
    "system/capability/grants/",
    "system/capability/policy/",
    "system/identity/peer-config",
)


def issued_roots_for(
    entity_tree: Any,
    content_store: Any,
    grantee: Any,
    *,
    now_ms: int,
    is_revoked: Any,
) -> IssuedRoots:
    """Every unrevoked root whose grantee is ``grantee`` and which this peer
    holds, through its issuance record or as the root of a chain an entry of
    stored authority rests on — and what could not be judged.

    Core `-F` F3, §6.2 *Withdrawal reaches live connections*: an
    implementation MUST be able to name every unrevoked root whose grantee is
    a given remote identity, the tokens `authenticate` and `renew` delivered
    and those `request` minted alike. ``is_revoked`` answers for one hash (a
    marker names it).

    ⭐ **The records alone are not the index** (Amendment 1, §10.2). A record
    may be dropped at any time and a stored entry carrying `minted_under` does
    not read it (§5.1, F6), so a handler registered or a policy entry
    configured under a token outlives that token's record. So the naming also
    walks each stored authority entry's chain to its root.

    ⭐ **Whatever the state of that chain's other links** (Amendment 2, F9),
    **and whatever the state of the root's own interval** (Amendment 3, F10):
    the one filter is a marker on the root, which no clock changes.
    ``now_ms`` is kept for the signature's callers and read by nothing here.

    ⭐ **What it cannot judge does not stop it** (Amendment 5, F14, §14.1). A
    record or authority entry whose bytes are not held, that does not decode,
    or whose chain does not resolve is reported in
    :attr:`IssuedRoots.unjudged`, and every root that could be judged is
    still named. This raised on the first one, so one undecodable entry left
    every root the identity held live — and before F14 that entry could be
    anything bound anywhere, an `app/` write or a synced copy.
    """
    from entity_core.capability.temporal import unrepresentable_temporal_field

    del now_ms  # F10: the naming reads no clock.
    want = normalize_hash(grantee)
    if want is None:
        raise IssuedRootsUnreadableError("the grantee to name roots for is not a hash")

    unjudged: list[str] = []
    candidates: list[tuple[str, bytes, dict[str, Any]]] = []
    for uri in entity_tree.list_prefix(entity_tree.normalize_uri(ISSUED_ROOT)):
        h = normalize_hash(entity_tree.get(uri))
        if h is None:
            unjudged.append(f"issuance record {uri} is not bound to a hash")
            continue
        token = content_store.get(bytes(h))
        data = getattr(token, "data", None)
        if not isinstance(data, dict):
            unjudged.append(f"the root issuance record {uri} names is not held, or has no data")
            continue
        candidates.append((uri, bytes(h), data))
    stored, stored_unjudged = _stored_authority_roots(entity_tree, content_store)
    candidates.extend(stored)
    unjudged.extend(stored_unjudged)

    roots: list[bytes] = []
    for where, h, data in candidates:
        if h in roots:
            continue
        their = normalize_hash(data.get("grantee"))
        if their is None:
            unjudged.append(f"the root at {where} names no readable grantee")
            continue
        if not hash_equals(their, want):
            continue
        bad_field = unrepresentable_temporal_field(data)
        if bad_field is not None:
            unjudged.append(
                f"the validity interval of the root at {where} does not decode "
                f"(`{bad_field}`)",
            )
            continue
        if is_revoked(h):
            continue
        roots.append(h)
    return IssuedRoots(roots=tuple(roots), unjudged=tuple(unjudged))


def _authority_bindings(entity_tree: Any) -> list[str]:
    """Every bound path at an :data:`AUTHORITY_HOMES` home of this peer's own
    namespace. Nothing else is read (F14): an entity elsewhere carrying a
    field named `minted_under` is data no reader here honors."""
    uris: list[str] = []
    for home in AUTHORITY_HOMES:
        full = entity_tree.normalize_uri(home)
        if home.endswith("/"):
            uris.extend(entity_tree.list_prefix(full))
        elif entity_tree.get(full) is not None:
            uris.append(full)
    return uris


def _stored_authority_roots(
    entity_tree: Any, content_store: Any,
) -> tuple[list[tuple[str, bytes, dict[str, Any]]], list[str]]:
    """The root of every chain an entry of stored authority rests on, and why
    each entry that could not be judged could not be.

    ⭐ **The authority this peer stores, at its homes** (`-F` F14, §14.1):
    *"an entry a reader at this peer honors by its `minted_under`"*. F11 had
    this walk every binding, so one entity bound anywhere — with an `app/`
    write grant, or synced in under another peer's namespace — whose
    `minted_under` did not decode blocked every withdrawal.

    At a home, `minted_under` is read by the field, whatever the entity's
    type (F11's subject is the field): an entry that sets none, or sets it
    null (§1.3), carries none. Read from durable state, applying no verdict
    to any link (F9): the walk is
    :func:`~entity_core.capability.revocation.resolve_chain_links`. Unjudged:
    a binding that is not a hash, or whose entity is not held (F15); `data`
    that is not a map (it does not decode as any authority entry); a
    `minted_under` that is not a hash; a chain that does not resolve.
    """
    from entity_core.capability.revocation import resolve_chain_links
    from entity_core.protocol.entity import Entity

    out: list[tuple[str, bytes, dict[str, Any]]] = []
    unjudged: list[str] = []
    seen: set[bytes] = set()
    for uri in _authority_bindings(entity_tree):
        h = normalize_hash(entity_tree.get(uri))
        if h is None:
            unjudged.append(f"the authority entry at {uri} is not bound to a hash")
            continue
        if bytes(h) in seen:
            continue
        entity = content_store.get(bytes(h))
        if entity is None:
            unjudged.append(f"the authority entry bound at {uri} is not held")
            continue
        seen.add(bytes(h))
        data = getattr(entity, "data", None)
        if not isinstance(data, dict):
            unjudged.append(f"the authority entry at {uri} does not decode")
            continue
        raw = data.get("minted_under")
        if raw is None:
            continue
        link = normalize_hash(raw)
        if link is None:
            unjudged.append(
                f"the authority entry at {uri} carries a `minted_under` that is not a hash",
            )
            continue
        named = content_store.get(bytes(link))
        links = (
            resolve_chain_links(
                named.to_dict(include_hash=True), entity_tree, content_store,
            ) if named is not None else None
        )
        if not links:
            unjudged.append(
                f"the chain the authority entry at {uri} was minted under does not "
                f"resolve to a root",
            )
            continue
        # The root's hash as the walk keyed it: the stored hash when the
        # link carries one, else its bytes rehashed (``chain_links``'s rule).
        root = links[-1]
        root_hash = normalize_hash(root.get("content_hash"))
        if root_hash is None:
            try:
                root_hash = Entity.from_dict(root).compute_hash()
            except Exception:  # noqa: BLE001 — undecodable is unjudged
                root_hash = None
        root_data = root.get("data")
        if root_hash is None or not isinstance(root_data, dict):
            unjudged.append(
                f"the root of the chain the authority entry at {uri} rests on does "
                f"not decode",
            )
            continue
        out.append((f"{uri} (its chain's root)", bytes(root_hash), root_data))
    return out, unjudged


#: How often a listening peer sweeps records whose root has ended (go's cadence).
RECORD_SWEEP_INTERVAL_S = 600


def sweep_expired_issuance_records(
    emit_pathway: Any,
    *,
    now_ms: int,
    skew_ms: int,
) -> int:
    """Drop every record whose root expired more than ``skew_ms`` ago. Returns the count.

    -K DRAFT 2 §3.2: *"After ``expires_at + S`` a record decides nothing, and a peer
    **SHOULD** drop it. A root with no ``expires_at`` keeps its record for as long as
    the peer means to honor it."* So a root with no ``expires_at`` is kept, and so is a
    record whose token this peer cannot read: its expiry is unknown, and dropping a
    record ends every holder of those bytes.

    A drop is not revocation and writes no marker. It is safe because past
    ``expires_at + S`` the chain step refuses the root as expired anyway.
    """
    from entity_core.capability.temporal import is_representable_timestamp
    from entity_core.utils.ecf import normalize_hash

    tree = emit_pathway.entity_tree
    store = emit_pathway.content_store
    ended: list[str] = []
    for uri in tree.list_prefix(tree.normalize_uri(ISSUED_ROOT)):
        h = normalize_hash(tree.get(uri))
        token = store.get(bytes(h)) if h else None
        data = getattr(token, "data", None)
        if not isinstance(data, dict):
            continue
        expires_at = data.get("expires_at")
        if is_representable_timestamp(expires_at) and expires_at + skew_ms < now_ms:
            ended.append(uri)
    ctx = EmitContext.bootstrap()
    for uri in ended:
        emit_pathway.delete(uri, ctx)
    return len(ended)
