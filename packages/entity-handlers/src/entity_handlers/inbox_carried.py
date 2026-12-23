"""Carried admission — EXTENSION-INBOX v5.15 §3.2a, steps 1–4.

> *"A carried request deposited in an inbox is executed only here: once, at
> its audience, before a deadline its author signed `[MUST]` (v5.10). The
> deposit, and the admission record it causes, are authorized by the
> depositor's `receive` capability; the carried request's execution by its own
> capability, verified as on a direct request."*

The depositor's `receive` was authorized by the dispatcher before this runs:
a relay holding no `receive` grant from this peer never gets here, and is
refused `403 capability_denied` there (EXTENSION-RELAY §10.1). Steps 1–4 answer
the **depositor** and deliver nothing — they run before the EXECUTE is
authenticated as its author's, so nothing they refuse can choose where a
delivery goes. Step 5 belongs to the core: ``ctx.admit_carried`` runs the
EXECUTE through the same verifier a direct request meets, and delivers its
response, refusals included, by its own ``deliver_to``.

What the text leaves unstated is settled as go and rust settled it, and
logged as ``SA-PY-141``:

1. a wrapper or EXECUTE not signed by the author → ``401 authentication_failed``;
2. a deposit that reaches step 5 → ``202 {admitted: true}``;
3. the admission record is written under the inbox handler's own grant
   (``system/inbox/admitted/*``, declared in its manifest) — it lies outside
   the depositor's ``receive`` grant;
4. EXTENSION-RELAY §3.1.1's inner-envelope form (a ``system/envelope`` whose
   root is the ``system/inbox/carried``) is accepted beside the bare form.
"""

from __future__ import annotations

import logging
import time
from typing import Any

from entity_core.handlers.context import HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.signature_binding import signature_verifies
from entity_core.storage.emit import EmitContext
from entity_core.utils.ecf import hash_equals, normalize_hash
from entity_handlers.inbox import CARRIED_TYPE, RECEIVE_ANSWER_TYPE

logger = logging.getLogger(__name__)

#: §3.2a step 4 — where admission records live: ``{prefix}/{hex(hash)}``.
ADMITTED_PREFIX = "system/inbox/admitted"

#: The horizon applied when this peer's inbox-relay declaration states none:
#: how far ahead of now a carried request's ``expires_at`` may lie (§3.2a step
#: 2). go's ``DefaultCarriedHorizonMs`` and rust's agree on one hour; it is an
#: implementation's choice, and a declaration overrides it.
DEFAULT_CARRIED_HORIZON_MS = 3_600_000

_EXECUTE_TYPE = "system/protocol/execute"
_INBOX_RELAY_PREFIX = "system/peer/inbox-relay/"


def _refuse(status: int, code: str, message: str) -> dict[str, Any]:
    return {
        "status": status,
        "result": {
            "type": "system/protocol/error",
            "data": {"code": code, "message": message},
        },
    }


def _entity_hash(entity: dict[str, Any], ctx: HandlerContext) -> bytes:
    """The content hash of a received entity: its carried ``content_hash``,
    validated (§1.8: validate, then trust), else computed from
    ``{type, data}`` under the connection's format."""
    from entity_core.protocol.framing import validate_entity_hash

    if "content_hash" in entity:
        return bytes(validate_entity_hash(entity))
    return bytes(
        Entity(
            type=entity["type"], data=entity["data"],
            hash_algorithm=ctx.active_hash_format,
        ).compute_hash()
    )


def _carried_parts(
    params: dict[str, Any], ctx: HandlerContext,
) -> tuple[dict[str, Any], bytes, dict[bytes, dict[str, Any]]] | dict[str, Any]:
    """The carried entity, its hash, and the set its references resolve in.

    The bare form resolves in the receive's own ``included`` (validated at the
    admission boundary). The inner-envelope form carries its own, and each of
    its keys is checked against the entity it names before anything is read.
    """
    if params.get("type") == CARRIED_TYPE:
        try:
            carried_hash = _entity_hash(params, ctx)
        except Exception as e:  # noqa: BLE001
            return _refuse(400, "invalid_request", f"system/inbox/carried: {e}")
        return params, carried_hash, dict(ctx.included or {})

    inner = params.get("data")
    if not isinstance(inner, dict) or not isinstance(inner.get("root"), dict):
        return _refuse(
            400, "invalid_request",
            "a deposited system/envelope must carry {root, included}",
        )
    root = inner["root"]
    if root.get("type") != CARRIED_TYPE:
        return _refuse(
            400, "invalid_request",
            f"the inner envelope's root is {root.get('type')!r}, not {CARRIED_TYPE}",
        )
    included: dict[bytes, dict[str, Any]] = {}
    raw_included = inner.get("included") or {}
    if not isinstance(raw_included, dict):
        return _refuse(400, "invalid_request", "the inner envelope's included is not a map")
    try:
        for key, ent in raw_included.items():
            if not isinstance(ent, dict):
                raise ValueError("an included entry is not an entity")
            h = _entity_hash(ent, ctx)
            if not hash_equals(h, key):
                raise ValueError("an included key does not name its entity")
            included[bytes(key)] = {**ent, "content_hash": bytes(key)}
        carried_hash = _entity_hash(root, ctx)
    except Exception as e:  # noqa: BLE001
        return _refuse(400, "invalid_request", f"carried request: {e}")
    return root, carried_hash, included


def _signed_by_author(
    target: bytes, author: bytes, included: dict[bytes, dict[str, Any]],
) -> bool:
    """Does ``included`` carry a verifying signature over ``target`` by
    ``author``, against the author's ``system/peer`` in ``included``?"""
    identity = included.get(bytes(author))
    if not isinstance(identity, dict) or identity.get("type") != "system/peer":
        return False

    def identity_for(signer: bytes) -> dict[str, Any] | None:
        return identity if hash_equals(signer, author) else None

    return signature_verifies(target, author, list(included.values()), identity_for)


def carried_horizon_ms(ctx: HandlerContext) -> int:
    """This peer's declared ``carried_horizon_ms`` (EXTENSION-RELAY §3.5),
    else :data:`DEFAULT_CARRIED_HORIZON_MS`."""
    tree = ctx.emit_pathway.entity_tree
    h = tree.get(tree.normalize_uri(f"{_INBOX_RELAY_PREFIX}{ctx.local_peer_id}"))
    if h:
        ent = ctx.emit_pathway.content_store.get(h)
        data = getattr(ent, "data", None)
        if isinstance(data, dict):
            declared = data.get("carried_horizon_ms")
            if isinstance(declared, int) and not isinstance(declared, bool):
                return declared
    return DEFAULT_CARRIED_HORIZON_MS


def _expired(expires_at: int, now: int) -> bool:
    """``now ≥ expires_at + S`` — §5.5's one validity predicate."""
    from entity_core.capability.temporal import temporal_validity

    ok, reason = temporal_validity({"expires_at": expires_at}, now)
    return not ok and reason == "expired"


def prune_admitted(ctx: HandlerContext, now: int, emit_ctx: EmitContext) -> int:
    """Drop admission records past ``expires_at + S`` (§3.2a step 4, *"kept
    until"*): a request that old is refused at step 2 without one. Returns the
    number removed."""
    tree = ctx.emit_pathway.entity_tree
    removed = 0
    for uri in tree.list_prefix(tree.normalize_uri(ADMITTED_PREFIX) + "/"):
        h = tree.get(uri)
        ent = ctx.emit_pathway.content_store.get(h) if h else None
        data = getattr(ent, "data", None)
        expires_at = data.get("expires_at") if isinstance(data, dict) else None
        if not isinstance(expires_at, int) or not _expired(expires_at, now):
            continue
        try:
            ctx.emit_pathway.delete(uri, emit_ctx)
            removed += 1
        except Exception as e:  # noqa: BLE001 — the next prune retries it
            logger.debug("[carried] prune %s failed: %s", uri, e)
    return removed


async def admit_carried(params: dict[str, Any], ctx: HandlerContext) -> dict[str, Any]:
    """``receive`` given a carried request: §3.2a steps 1–4, then step 5 by
    ``ctx.admit_carried``. Answers the depositor."""
    parts = _carried_parts(params, ctx)
    if isinstance(parts, dict) and "status" in parts:
        return parts
    carried, carried_hash, included = parts  # type: ignore[misc]
    carried_data = carried.get("data")
    if not isinstance(carried_data, dict):
        return _refuse(400, "invalid_request", "system/inbox/carried carries no data")

    request_hash = normalize_hash(carried_data.get("request"))
    exec_entity = included.get(bytes(request_hash)) if request_hash else None
    if not isinstance(exec_entity, dict) or exec_entity.get("type") != _EXECUTE_TYPE:
        return _refuse(400, "invalid_request", "the carried EXECUTE is not in included")
    exec_data = exec_entity.get("data")
    if not isinstance(exec_data, dict):
        return _refuse(400, "invalid_request", "the carried EXECUTE carries no data")

    # Step 1: both signatures the author's; a place to deliver; this peer the
    # audience of both.
    author = normalize_hash(exec_data.get("author"))
    if not author:
        return _refuse(401, "authentication_failed", "the carried EXECUTE has no author")
    if not _signed_by_author(carried_hash, bytes(author), included):
        return _refuse(
            401, "authentication_failed",
            "system/inbox/carried: no verifying signature by the carried "
            "EXECUTE's author (§2.4)",
        )
    if not _signed_by_author(bytes(request_hash), bytes(author), included):
        return _refuse(
            401, "authentication_failed",
            "carried EXECUTE: no verifying signature by its author",
        )
    if not exec_data.get("deliver_to"):
        return _refuse(
            400, "invalid_request",
            "a carried EXECUTE with no deliver_to: its result has nowhere to go",
        )
    local = ctx.local_peer_id
    if carried_data.get("audience") != local or exec_data.get("audience") != local:
        return _refuse(
            400, "invalid_request",
            f"carried audience {carried_data.get('audience')!r} / EXECUTE "
            f"audience {exec_data.get('audience')!r} is not this peer",
        )

    # Step 2: the author's deadline, on this peer's clock and skew (§5.5).
    expires_at = carried_data.get("expires_at")
    if not isinstance(expires_at, int) or isinstance(expires_at, bool):
        return _refuse(400, "invalid_request", "system/inbox/carried requires expires_at")
    now = int(time.time() * 1000)
    if _expired(expires_at, now):
        # INBOX 5.13: the author's deadline, never a capability's lifetime.
        return _refuse(403, "request_expired", "the carried request's expires_at has passed")
    horizon = carried_horizon_ms(ctx)
    if expires_at > now + horizon:
        return _refuse(
            400, "invalid_request",
            f"expires_at is beyond this inbox's carried_horizon_ms ({horizon})",
        )

    # Steps 3–4: at most once, by the admission record.
    emit_ctx = EmitContext.from_handler_grant(ctx, "receive")
    prune_admitted(ctx, now, emit_ctx)
    tree = ctx.emit_pathway.entity_tree
    record_uri = tree.normalize_uri(f"{ADMITTED_PREFIX}/{carried_hash.hex()}")
    if tree.get(record_uri) is not None:
        return _refuse(
            409, "duplicate_request_id", "this carried request was already admitted",
        )
    record = Entity(type=CARRIED_TYPE, data=carried_data, content_hash=carried_hash)
    ctx.emit_pathway.emit(record_uri, record, emit_ctx)

    # Step 5: dispatch as the author's; the result goes by deliver_to.
    if ctx.admit_carried is None:
        return _refuse(500, "internal_error", "carried admission is not wired")
    exec_included = [
        ent for h, ent in included.items()
        if not hash_equals(h, request_hash) and not hash_equals(h, carried_hash)
    ]
    status = await ctx.admit_carried(
        Envelope(root=exec_entity, included=exec_included),
        active_hash_format=ctx.active_hash_format,
    )
    logger.debug("[carried] %s admitted; dispatch answered %d", record_uri, status)
    return {
        "status": 202,
        "result": {
            "type": RECEIVE_ANSWER_TYPE,
            "data": {"admitted": True},
        },
    }
