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
    """A record could not be judged, so the roots of an identity cannot be named.

    Core `-F` F3: a withdrawal names every root issued to the identity, then
    revokes each. A naming that skipped a record it could not read would leave
    that token live **without saying so**, so :func:`issued_roots_for` fails
    closed instead (go's ``capability.IssuedRootsFor`` does the same).
    """


#: The types whose definition carries `minted_under` (core `-F` §10.2):
#: `register`'s handler grants, `configure`'s policy entries (§6.2 *Mints at a
#: caller's request*, rule 3), and IDENTITY's `peer_config` (repair set §7.6
#: rule 1). ⚠ **This is NOT where the naming looks** (`-F` F11, §12.2: *"the
#: subject is the field"*): the naming walks every binding and reads the
#: field on whatever is bound. This set is read for one thing only — an
#: entity of one of these types whose `data` is not a map does not decode,
#: and fails the naming closed rather than reading as carrying nothing.
MINTED_UNDER_TYPES: frozenset[str] = frozenset({
    "system/capability/token",
    "system/capability/policy-entry",
    "system/identity/peer-config",
})


def issued_roots_for(
    entity_tree: Any,
    content_store: Any,
    grantee: Any,
    *,
    now_ms: int,
    is_revoked: Any,
) -> list[bytes]:
    """Every unrevoked root whose grantee is ``grantee`` and which this peer
    holds, through its issuance record or as a link of a chain a stored entry
    carrying `minted_under` persisted.

    Core `-F` F3, §6.2 *Withdrawal reaches live connections*: an
    implementation MUST be able to name every unrevoked root whose grantee is
    a given remote identity, the tokens `authenticate` and `renew` delivered
    and those `request` minted alike. ``is_revoked`` answers for one hash (a
    marker names it).

    ⭐ **The records alone are not the index** (Amendment 1, §10.2). A record
    may be dropped at any time and a stored entry carrying `minted_under` does
    not read it (§5.1, F6), so a handler registered or a policy entry
    configured under a token outlives that token's record. Named from the
    records only, a complete withdrawal would leave what was built under it
    live. So the naming also walks each stored entry's chain to its root.

    ⭐ **Whatever the state of that chain's other links** (Amendment 2, F9).
    An entry its readers now refuse still names its root: a refusal is a
    reading against one clock, and a second, clock-dependent filter would let
    two peers name two lists for one store.

    ⭐ **And whatever the state of the root's own interval** (Amendment 3,
    F10, §12.1). The one filter is a marker on the root, which no clock
    changes. This skipped an expired root, and a clock that steps back past
    that expiry made it valid again after a complete withdrawal. A root that
    is not yet valid, or whose interval is empty, is named for the same
    reason. ``now_ms`` is kept for the signature's callers and read by
    nothing here.

    Raises :class:`IssuedRootsUnreadableError` when a record is not bound to a
    hash, a bound entity is not in the content store, an entry does not
    decode, a chain does not resolve to a root, or a root's grantee or
    validity interval cannot be read. ⛔ **Never skip one**: a withdrawal that
    walked past it would report complete with a token still live.
    """
    from entity_core.capability.temporal import unrepresentable_temporal_field

    del now_ms  # F10: the naming reads no clock.
    want = normalize_hash(grantee)
    if want is None:
        raise IssuedRootsUnreadableError("the grantee to name roots for is not a hash")

    candidates: list[tuple[str, bytes, dict[str, Any]]] = []
    for uri in entity_tree.list_prefix(entity_tree.normalize_uri(ISSUED_ROOT)):
        h = normalize_hash(entity_tree.get(uri))
        if h is None:
            raise IssuedRootsUnreadableError(f"issuance record {uri} is not bound to a hash")
        token = content_store.get(bytes(h))
        data = getattr(token, "data", None)
        if not isinstance(data, dict):
            raise IssuedRootsUnreadableError(
                f"the root issuance record {uri} names is not held, or has no data",
            )
        candidates.append((uri, bytes(h), data))
    candidates.extend(_stored_authority_roots(entity_tree, content_store))

    roots: list[bytes] = []
    for where, h, data in candidates:
        if h in roots:
            continue
        their = normalize_hash(data.get("grantee"))
        if their is None:
            raise IssuedRootsUnreadableError(f"the root at {where} names no readable grantee")
        if not hash_equals(their, want):
            continue
        bad_field = unrepresentable_temporal_field(data)
        if bad_field is not None:
            raise IssuedRootsUnreadableError(
                f"the validity interval of the root at {where} does not decode "
                f"(`{bad_field}`)",
            )
        if is_revoked(h):
            continue
        roots.append(h)
    return roots


def _stored_authority_roots(
    entity_tree: Any, content_store: Any,
) -> list[tuple[str, bytes, dict[str, Any]]]:
    """The root of every chain a stored entry carrying `minted_under` rests on.

    ⭐ **Every binding, not a list of homes** (`-F` F11, §12.2): *"any entry
    this peer stores that carries `minted_under`, whichever operation or
    extension stored it"*. This walked three homes (handler grants, policy
    entries, `peer_config`), and an extension storing a fourth would have been
    invisible to the naming with every row green.

    Read from durable state, applying no verdict to any link (F9): the walk is
    :func:`~entity_core.capability.revocation.resolve_chain_links`, which
    resolves and judges nothing. An entry that sets no `minted_under`, or sets
    it null (§1.3), is not counted; everything else this cannot read raises
    (go's ``storedAuthorityRoots`` counts the same cases): a binding whose
    entity is not held (it cannot be shown to carry none), an entity of a
    :data:`MINTED_UNDER_TYPES` type whose `data` is not a map, a
    `minted_under` that is not a hash, and a chain that does not resolve.
    """
    from entity_core.capability.revocation import resolve_chain_links
    from entity_core.protocol.entity import Entity

    out: list[tuple[str, bytes, dict[str, Any]]] = []
    seen: set[bytes] = set()
    for uri, bound in entity_tree.all_bindings():
        h = normalize_hash(bound)
        if h is not None and bytes(h) in seen:
            continue
        entity = content_store.get(bytes(h)) if h is not None else None
        if entity is None:
            raise IssuedRootsUnreadableError(f"the entry bound at {uri} is not held")
        seen.add(bytes(h))
        data = getattr(entity, "data", None)
        if not isinstance(data, dict):
            if getattr(entity, "type", None) in MINTED_UNDER_TYPES:
                raise IssuedRootsUnreadableError(f"the entry at {uri} does not decode")
            continue
        raw = data.get("minted_under")
        if raw is None:
            continue
        link = normalize_hash(raw)
        if link is None:
            raise IssuedRootsUnreadableError(
                f"the entry at {uri} carries a `minted_under` that is not a hash",
            )
        named = content_store.get(bytes(link))
        links = (
            resolve_chain_links(
                named.to_dict(include_hash=True), entity_tree, content_store,
            ) if named is not None else None
        )
        if not links:
            raise IssuedRootsUnreadableError(
                f"the chain the entry at {uri} was minted under does not resolve to a root",
            )
        # The root's hash as the walk keyed it: the stored hash when the
        # link carries one, else its bytes rehashed (``chain_links``'s rule).
        root = links[-1]
        root_hash = normalize_hash(root.get("content_hash"))
        if root_hash is None:
            try:
                root_hash = Entity.from_dict(root).compute_hash()
            except Exception:  # noqa: BLE001 — undecodable is unreadable
                root_hash = None
        root_data = root.get("data")
        if root_hash is None or not isinstance(root_data, dict):
            raise IssuedRootsUnreadableError(
                f"the root of the chain the entry at {uri} rests on does not decode",
            )
        out.append((f"{uri} (its chain's root)", bytes(root_hash), root_data))
    return out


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
