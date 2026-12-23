"""`system/signature` — the §6.2 Signature Handler, post-`0.8.3.30` C item 3c.

> ```
> Signature Handler:
>   pattern:    "system/signature"
>   operations: { keep: {input_type:  "system/signature/keep-request",
>                        output_type: "system/signature/keep-result"} }
> ```

**One operation, and it is the only way a party other than the peer stores a
signature.**

.. rubric:: Why a handler and not a path grant

A signature is the one thing an extension keeps whose natural address is in
**another party's namespace** — the signer's, not the keeper's. A path grant
broad enough to reach every signer's pointer is a caller-independent write
into every namespace, which is exactly what C item 3 removed auto-binding for;
and a *per-signer* grant cannot be written in advance, because the signers are
not known until the signatures arrive.

Keeping signatures in each extension's own subtree works, and is rejected for
three reasons that are about cost rather than safety: it gives every reader one
layout per extension, it stores the same bytes once per keeper, and it repeats
*verify, then store* in every extension. **A signature can be stored safely by
anyone because it verifies itself**, so the one thing the store has to do is
verify. That is one operation, in one place.

.. rubric:: Authority is on the operation, not on paths

A caller is authorized for `keep` by a grant naming the handler and the
operation, like any other operation (§5.2). The store at the pointer is the
**peer's own write**, made under `keep`'s contract (§6.8, peer-level writes),
so no grant over any `system/signature/` path is issued for it — *"to this
handler or to any other."*

⛔ **Including the peer's own handlers.** A grant over
`/*/system/signature/*` is a write into every namespace that verifies nothing,
whoever holds it; held by a handler, it reaches whatever that handler is made
to write. The peer's own handlers reach `keep` through their execution context
(`HandlerContext.keep_signature`), with the same contract and no such grant.
"""

from __future__ import annotations

import logging
from typing import Any

from entity_core.handlers.context import HandlerContext, peer_own_act
from entity_core.protocol.entity import Entity
from entity_handlers._common import (
    error_response as _error,
)
from entity_handlers._common import (
    ok_response as _ok,
)
from entity_handlers._common import (
    params_data as _params_data,
)
from entity_handlers._common import (
    require_single_resource_target,
)

logger = logging.getLogger(__name__)

SIGNATURE_HANDLER_PATTERN = "system/signature"

KEEP_REQUEST_TYPE = "system/signature/keep-request"
KEEP_RESULT_TYPE = "system/signature/keep-result"

_OP_KEEP = "keep"

# ⚠ **The two `keep` types are declared ONCE, in
# `entity_core.types.definitions`** (`type_system_signature_keep_request` /
# `..._result`), beside every other §6.2 handler-op type — not here as a
# second literal. §3's handler-op type convention requires a peer hosting
# this handler to register them at `system/type/*`, and this peer hosts it, so
# they publish with the rest. Neither is in the §9.5 floor, which does not
# move for a handler only some peers host.
#
# A second copy is the drift this repo has already paid for twice: a
# declaration and a writer that disagree are invisible from both ends, which
# is why `test_a_published_type_matches_the_wire.py` exists.

#: The §3.3 code each ordered check answers → its HTTP status. `keep`'s
#: refusals are **ordered** and it answers the first that fails, so a single
#: map is enough and the order lives in `keep_signature` where the checks are.
_STATUS_FOR_CODE = {
    "capability_denied": 403,
    "invalid_params": 400,
    "signature_unverified": 400,
    "unsupported_key_type": 400,
    "target_not_held": 404,
}


def _as_data_map(value: Any) -> Any:
    """A member's `data` map, whether it arrived bare or entity-shaped.

    ⚠ **It must NOT reshape the map it returns.** `identity` is judged *as
    carried* (C item 3c): a decoder that drops a member it does not model,
    rebuilds the floor shape and hashes that gets `signer` — and so accepts
    what a handler reading the map refuses. So this unwraps and nothing else.
    """
    if isinstance(value, Entity):
        return value.data
    if isinstance(value, dict) and "data" in value and "type" in value:
        return value.get("data")
    return value


def _as_signature_entity(value: Any) -> dict[str, Any] | None:
    """The member as a `{type, data}` dict, or ``None`` if it is neither shape."""
    if isinstance(value, Entity):
        return value.to_dict()
    if not isinstance(value, dict):
        return None
    if "data" in value and "type" in value:
        return value
    return {"type": "system/signature", "data": value}


def _is_the_peers_own(ctx: HandlerContext) -> bool:
    """The peer's own `keep` — **the peer's own act, read from the dispatch**.

    §6.2: *"When the peer keeps a signature as its own effect … When a remote
    caller asks …"*. The peer's extensions normally keep through
    `HandlerContext.keep_signature` and never reach this handler; one that
    does as its own act dispatches marked ``origin=PEER`` with no capability.

    ⛔ **B-466: this read *the EXECUTE's `author` is this peer*.** The author
    says who signed a request, not under what authority it runs: a request
    this peer's own key authored under a capability (the F17 shape), and any
    in-process sub-dispatch, whose author defaults to this peer, took the own
    road — no resource, no reach check, held anywhere. Both take the caller's
    road now (go ``-08-m`` §3: *"a request authored by this peer that is not
    its own act now takes the caller's road"*).
    """
    return peer_own_act(ctx)


def _bound_at(tree: Any, path: str) -> bytes | None:
    bound = tree.get(path)
    return bytes(bound) if isinstance(bound, (bytes, bytearray)) and bound else None


def _remote_keep_refusal(
    signature: dict[str, Any], identity: Any, ctx: HandlerContext,
) -> dict[str, Any] | None:
    """X-2's checks that come between the request's shape and verification.

    ``POST-0.8.3.31-A`` DRAFT 2 §2.4, in its order: the request's shape →
    ``400 invalid_params``; the **effective** targets are exactly one
    concrete P → ``path_required`` / ``ambiguous_resource`` /
    ``malformed_resource``; `signature.signer` is the `author`, and P is not
    under `system/signature/` → ``400 invalid_params``. Verification, the
    reach check (``403 capability_denied``) and *held at P* (``404``) follow
    in :func:`keep_signature`.

    ⛔ **The keep oracle this closes:** *"A caller with any key produces a
    genuine signature over any hash"*, so the old order — verify, then held
    anywhere — told any `keep` grantee whether this peer held any hash, and a
    kept signature, being bound at a pointer, was itself a held target: one
    identity kept its own signature over its own signature without bound.
    """
    from entity_core.protocol.signature_binding import keep_request_defect

    defect = keep_request_defect(signature, identity)
    if defect is not None:
        return _error(400, defect.code or "invalid_params", defect.detail)
    path, err = require_single_resource_target(ctx, "`keep` from a remote caller")
    if err is not None:
        return err
    assert path is not None
    signer = signature["data"]["signer"]
    if ctx.author_identity_hash is None or bytes(signer) != bytes(
        ctx.author_identity_hash,
    ):
        return _error(
            400, "invalid_params",
            "`signature.signer` must be the request's `author`",
        )
    if "/system/signature/" in f"/{path.lstrip('/')}/" or path.rstrip("/").endswith(
        "system/signature",
    ):
        return _error(
            400, "invalid_params",
            "a signature pointer is never a held location for a remote caller",
        )
    return None


async def signature_handler(
    path: str,
    operation: str,
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """`system/signature:keep` — verify, then store at the invariant pointer.

    ⚠ **`identity` is judged AS CARRIED and is NOT decoded into a fixed
    shape.** The map is taken off `params` and handed to the rule unchanged:
    *"a handler that decodes `identity` into a fixed shape and judges the
    rebuilt value has judged a different identity."* Dropping an unmodelled
    member, rebuilding the two-member identity and hashing *that* yields
    `signer`, so such a handler accepts what one reading the map refuses — and
    the identity it then stores is not the one that arrived.
    """
    if operation != _OP_KEEP:
        # §3.3's 501 row (0.8.2.7 ruling 1): `unsupported_operation` is the
        # mandatory default for the generic case, and a more-specific code is
        # permitted only where one is DEFINED in a spec code set. There is
        # none for this, so the default stands.
        return _error(
            501, "unsupported_operation",
            f"`system/signature` offers `keep` only; got {operation!r}",
        )

    from entity_core.protocol.signature_binding import keep_signature

    data = _params_data(params)
    if not isinstance(data, dict):
        return _error(400, "invalid_params", "`params.data` is not a map")

    # ⛔ **`signature` AND `identity` ARRIVE AS BARE `data` MAPS, not as
    # entities**, and reading them as entities is why every `signature_keep_*`
    # row failed on the gate's first run against this build.
    #
    # `keep-request`'s two members are typed `{type_ref: "system/signature"}`
    # and `{type_ref: "system/peer"}`, and a `type_ref` member carries the
    # **referenced type's data**, not a `{type, data}` wrapper — the reference
    # implementation encodes `{signature: SignatureData, identity: PeerData}`.
    # The local rows could not see it: they call `keep_signature` directly,
    # which takes the entity because it is the rule's own shape, so the
    # handler's decode was the one layer no in-process row crosses.
    #
    # ⚠ **The entity-shaped form is still accepted**, because an in-process
    # caller and the SDK both have an `Entity` in hand and wrapping it twice at
    # every call site is how one of them ends up wrapping it once.
    signature = _as_signature_entity(data.get("signature"))
    if signature is None:
        return _error(
            400, "invalid_params",
            "`signature` is required and must be a `system/signature`",
        )

    identity = _as_data_map(data.get("identity"))

    pathway = ctx.emit_pathway
    if _is_the_peers_own(ctx):
        outcome = keep_signature(
            signature,
            identity,
            pathway.entity_tree,
            pathway.content_store,
            is_held=pathway.is_held,
        )
    else:
        refusal = _remote_keep_refusal(signature, identity, ctx)
        if refusal is not None:
            return refusal
        held_at = _bound_at(pathway.entity_tree, ctx.resource_targets[0])
        target_path = ctx.resource_targets[0]
        outcome = keep_signature(
            signature,
            identity,
            pathway.entity_tree,
            pathway.content_store,
            is_held=lambda t: held_at is not None and held_at == t,
            may_reach=lambda: ctx.caller_may_get(target_path),
        )
    if not outcome.ok:
        return _error(
            _STATUS_FOR_CODE.get(outcome.code or "", 400),
            outcome.code or "invalid_params",
            outcome.detail,
        )

    return _ok(KEEP_RESULT_TYPE, {"path": outcome.path, "stored": outcome.stored})
