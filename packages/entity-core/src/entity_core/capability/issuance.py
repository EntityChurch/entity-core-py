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


def issued_roots_for(
    entity_tree: Any,
    content_store: Any,
    grantee: Any,
    *,
    now_ms: int,
    is_revoked: Any,
) -> list[bytes]:
    """Every unexpired, unrevoked root whose grantee is ``grantee`` and whose
    issuance record this peer holds, in record order.

    Core `-F` F3, §6.2 *Withdrawal reaches live connections*: *"an
    implementation MUST be able to name every unexpired, unrevoked root whose
    grantee is a given remote identity and whose issuance record it holds, the
    tokens `authenticate` and `renew` delivered and those `request` minted
    alike"*. The records are the index: every root is recorded at issuance
    (§5.1) and its token names its grantee. ``is_revoked`` answers for one
    hash (a marker names it).

    Raises :class:`IssuedRootsUnreadableError` when a record is not bound to a
    hash, its token is not in the content store, or the token's grantee or
    validity interval cannot be read. ⛔ **Never skip one**: a withdrawal that
    walked past it would report complete with a token still live.

    A root that is not yet valid is named: it becomes live without another
    mint, so a withdrawal must reach it.
    """
    from entity_core.capability.temporal import temporal_validity

    want = normalize_hash(grantee)
    if want is None:
        raise IssuedRootsUnreadableError("the grantee to name roots for is not a hash")
    roots: list[bytes] = []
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
        their = normalize_hash(data.get("grantee"))
        if their is None:
            raise IssuedRootsUnreadableError(f"the root at {uri} names no readable grantee")
        if not hash_equals(their, want):
            continue
        ok, reason = temporal_validity(data, now_ms)
        if not ok and reason is not None and reason.startswith("malformed"):
            raise IssuedRootsUnreadableError(
                f"the validity interval of the root at {uri} is {reason}",
            )
        if not ok and reason in ("expired", "empty_interval"):
            continue
        if is_revoked(bytes(h)):
            continue
        roots.append(bytes(h))
    return roots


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
