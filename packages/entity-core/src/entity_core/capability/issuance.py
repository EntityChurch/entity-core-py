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
from entity_core.utils.ecf import hash_equals, normalize_hash

#: §5.1 (-K): the one path under ``system/capability/`` that is not an index.
ISSUED_ROOT = "system/capability/issued"


class IssuanceRecordError(Exception):
    """The record write failed, so the mint fails and **nothing is delivered**.

    -K §3.2: *"If the write fails, the mint fails (``500 storage_error`` / ``507
    storage_full``)."* A mint site catches this and answers ``status``/``code``
    instead of returning the token. A Phase 1 consumer's halt is **not** this:
    the record landed, and the halt is a ``207`` about later steps.
    """

    def __init__(self, message: str, *, status: int = 500, code: str = "storage_error") -> None:
        super().__init__(message)
        self.status = status
        self.code = code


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
