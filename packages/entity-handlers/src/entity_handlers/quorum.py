"""EXTENSION-QUORUM v1.1 — K-of-N node primitive.

Defines the K-of-N node entity (`system/quorum`) plus the validators
(`verify_k_of_n_signatures`, `current_signer_set`, `is_quorum_id`),
quorum self-event conventions (`quorum-update`, `quorum-publish` as
`system/attestation` entities), and the pluggable signer-resolution hook.

The `concrete` resolver is built in. Other extensions (notably
EXTENSION-IDENTITY's `identity-resolved` mode) register additional modes
at install time via `QuorumExtension.register_resolver`.

v1.1 absorbs cross-impl-feedback batch
(`PROPOSAL-IDENTITY-V3.2-MIGRATION-FIXES.md`):
- SI-6: cache-invalidation Mechanism A (sync-hook on emit_pathway fires
  on writes to system/quorum/*/event/*; validates inline; invalidates
  cache on success; leaves untouched on failure).
- SI-7/SI-22: path-as-resource MUST on `:create` / `:update` / `:publish`.
- SI-12: superseding `:publish` validated against prior publish's
  `properties.signers` snapshot, not `current_signer_set`-resolved.
- SI-15: validate-once-on-arrival trust model.
- SI-16: `current_signer_set` and resolver hook take optional `as_of`
  for full historical-state resolution.
- SI-17 / V7 PR-2: `IdentityResolver` → `PeerResolver` (`make_peer_resolver`).
- IDENTITY-2: `MAX_RESOLVER_DEPTH = 8`; `IdentityResolverMaxDepthExceeded`
  + `IdentityResolverCycle` errors for recursive-resolver chains.

Three-parallel-mechanisms invariant (§10 v1.1): cap-chain verification
MAY read attestation state via the `IdentityBindingChecker` hook
(read-only); cap-chain verification MUST NOT validate attestations as
caps. Quorum validation MUST NOT call `verify_capability_chain`.
"""

from __future__ import annotations

import logging
from contextvars import ContextVar
from typing import Any, Callable

from entity_core.handlers.context import HandlerContext
from entity_core.peer.extensions import Extension, ExtensionContext
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_handlers._common import (
    error_response as _error,
    normalize_hash as _normalize_hash,
    now_ms as _now_ms,
    ok_response as _ok,
    params_data as _params_data,
    require_single_resource_target as _require_single_resource_target,
)
from entity_handlers.attestation import (
    ATTESTATION_TYPE,
    find_attestations_targeting,
    find_revocations_for,
    is_temporally_invalid as _is_temporally_invalid,
    keep_entitled_signatures,
    KIND_REVOCATION,
    make_attestation,
    make_peer_resolver,
    signed_by_signer,
)

logger = logging.getLogger(__name__)


# -- Constants --------------------------------------------------------------

QUORUM_TYPE = "system/quorum"
QUORUM_HANDLER_PATTERN = "system/quorum"
QUORUM_ROOT = "system/quorum"
EVENT_SEGMENT = "event"

# Kinds owned by this extension (per ATTESTATION §3.2 ownership table).
KIND_QUORUM_UPDATE = "quorum-update"
KIND_QUORUM_PUBLISH = "quorum-publish"

# Built-in resolver-mode identifier (§5.1).
RESOLUTION_CONCRETE = "concrete"

# Resolver recursion bound per QUORUM §5.2 v1.1 (IDENTITY-2). Resolvers
# that recurse into other identity-resolved quorums MUST track depth
# and visited refs; on exceed return identity_resolver_max_depth_exceeded;
# on cycle return identity_resolver_cycle.
MAX_RESOLVER_DEPTH = 8

# Operations
_OP_CREATE = "create"
_OP_UPDATE = "update"
_OP_PUBLISH = "publish"
_OP_VERIFY = "verify"


# -- Type aliases -----------------------------------------------------------

# Resolver: given a signers[i] hash + ctx, optionally an as_of timestamp,
# returns the peer-identity hash (or list of acceptable hashes) that
# should sign K-of-N at that point in time. The built-in `concrete`
# resolver returns the input unchanged. Per §5.2 v1.1 a resolver MUST
# be deterministic, side-effect free, and honor `as_of` when provided.
ResolverFn = Callable[..., "bytes | list[bytes] | None"]


# =============================================================================
# Hash / path helpers
# =============================================================================


def encode_hash_segment(h: bytes) -> str:
    """Lowercase hex of full system/hash bytes (§7)."""
    return h.hex()


def quorum_entity_path(quorum_id: bytes) -> str:
    """Storage path for a quorum entity (§7)."""
    return f"{QUORUM_ROOT}/{encode_hash_segment(quorum_id)}"


def quorum_event_path(quorum_id: bytes, event_hash: bytes) -> str:
    """Storage path for a quorum-update / quorum-publish attestation (§7)."""
    return (
        f"{QUORUM_ROOT}/{encode_hash_segment(quorum_id)}/"
        f"{EVENT_SEGMENT}/{encode_hash_segment(event_hash)}"
    )


# =============================================================================
# QuorumExtension — per-peer state for resolvers + signer-set cache
# =============================================================================


class _QuorumEventHook:
    """Internal sync hook that keeps the signer-set cache honest.

    ⭐ **Companion item 30 turns §4.2.1 into a contract on ANSWERS:** *"a cached
    entry MUST be what a fresh walk returns at that call."* So the hook no
    longer validates anything and no longer asks where a write came from — it
    invalidates, and the walk decides what counts. §4.2.1's non-triggers 1 and
    2 are **deleted**: they described acceptance at arrival, which no longer
    exists, and *"a correctly signed update bound by a plain `tree:put` counts,
    because where a statement came from confers nothing."*

    ⛔ **Validating here was load-bearing in the old design and is a trap in
    the new one.** *"Failed validation MUST NOT invalidate"* meant an unsigned
    update left the cache alone — and the walk then trusted the tree, so the
    update took effect anyway. Worse in the other direction: §6.2 binds an
    update unsigned and leaves gathering to the caller, so **a late-signed
    update is the ordinary road**. Its K-th signature is a write at the
    signer's own pointer, not under `system/quorum/`, so an event-path-only
    trigger never fires and the update stays invisible forever.

    Item 30 permits over-invalidating, and that is the whole mechanism here:
    any attestation or signature write drops the cache. The cache is a
    per-quorum tuple, so the cost of being wrong in this direction is a walk.
    """

    _TRIGGER_TYPES = (ATTESTATION_TYPE, "system/signature")

    def __init__(self, extension: "QuorumExtension") -> None:
        self._extension = extension

    def on_change_sync(self, event) -> int | None:
        entity = event.entity
        if entity is None:
            # A removal: the binding that is going away may have been a link
            # or a signature over one. Invalidate rather than guess.
            self._extension.invalidate_all()
            return None
        if entity.type not in self._TRIGGER_TYPES:
            return None
        if entity.type == ATTESTATION_TYPE:
            props = entity.data.get("properties") or {}
            quorum_id = _normalize_hash(entity.data.get("attesting"))
            if (
                props.get("kind") in (KIND_QUORUM_UPDATE, KIND_QUORUM_PUBLISH)
                and quorum_id is not None
            ):
                self._extension.invalidate(quorum_id)
                return None
            # A revocation targeting one of those events also changes the
            # walk's answer, and its `attested` names the event, not a quorum.
            if props.get("kind") == KIND_REVOCATION:
                self._extension.invalidate_all()
            return None
        # A `system/signature`: its target is a hash, and deciding whether that
        # hash is a quorum event costs a store read per write. Over-invalidate.
        self._extension.invalidate_all()
        return None


class _HookCtx:
    """Minimal HandlerContext shim for hook-driven validation.

    ⚠ **A shim is a contract, and this one has to carry every field the
    validators read.** It carried `emit_pathway` alone, and when the
    attestation validators widened to read a request's view (core rev 7
    R-1's request-scoped `included`) the missing attribute raised inside the
    hook's catch-all and the cache quietly stopped invalidating. There is no
    request here, so the view is **empty** — which is the honest value: a
    hook write is not a request and carries nothing request-scoped.
    """

    def __init__(self, emit_pathway) -> None:
        self.emit_pathway = emit_pathway
        self.included: dict = {}


class QuorumExtension(Extension):
    """Per-peer resolver registry + `current_signer_set` cache.

    The extension is the seam through which other extensions (identity,
    group, cluster) register signer-resolution modes. The built-in
    `concrete` mode is installed during initialize.

    Cache invalidation contract (§4.2.1, v1.1):
    - Local `:update`/`:publish` op completion → invalidate.
    - Validated attestation arrival (any source — sync, envelope.included,
      L0 bootstrap, local op) → invalidate via the internal sync hook
      installed on `emit_pathway` (§4.2.1 Mechanism A).
    - Failed validation, raw tree:put bypass without K-of-N → MUST NOT
      invalidate. The hook validates inline; failures leave cache
      untouched.
    """

    def __init__(self) -> None:
        self._resolvers: dict[str, ResolverFn] = {}
        self._cache: dict[bytes, tuple[list[bytes], int, str]] = {}
        self._emit_pathway = None
        self._installed = False
        self._event_hook = None

    # --- Extension lifecycle ---

    def initialize(self, ctx: ExtensionContext) -> None:
        self._emit_pathway = ctx.emit_pathway
        self._resolvers[RESOLUTION_CONCRETE] = _concrete_resolver
        if ctx.emit_pathway is not None:
            # Surface this extension on the emit_pathway so other
            # extensions (identity in phase 3, plus standalone helpers)
            # can find it without changing HandlerContext.
            ctx.emit_pathway._quorum_extension = self  # type: ignore[attr-defined]
            # Install the §4.2.1 cache-invalidation sync hook.
            self._event_hook = _QuorumEventHook(self)
            ctx.emit_pathway._add_internal_hook(  # type: ignore[attr-defined]
                self._event_hook, pattern=None, name="quorum/cache-invalidation",
            )
        self._installed = True
        logger.info("QuorumExtension initialized (concrete resolver + sync hook)")

    def shutdown(self) -> None:
        self._cache.clear()
        if self._emit_pathway is not None:
            try:
                if self._event_hook is not None:
                    self._emit_pathway._remove_internal_hook(self._event_hook)
                delattr(self._emit_pathway, "_quorum_extension")
            except AttributeError:
                pass

    # --- Resolver registration (§5.2) ---

    def register_resolver(self, mode_name: str, resolver: ResolverFn) -> None:
        """Register a signer-resolution mode. `mode_name` becomes a valid
        value for `system/quorum.signer_resolution`. Resolver MUST be
        deterministic and side-effect-free.

        Per V7 PR-6 (substrate cleanup): registering a `mode_name` that is
        already taken raises `ResolverAlreadyRegistered`. Re-registering the
        SAME callable is permitted (no-op) to support hot-reload scenarios.
        Replacement of a handler with a different one requires explicit
        unregistration first; no `unregister_resolver` op is exposed in v2
        (no current consumer needs it).
        """
        if not isinstance(mode_name, str) or not mode_name:
            raise ValueError("mode_name must be a non-empty string")
        existing = self._resolvers.get(mode_name)
        if existing is not None and existing is not resolver:
            raise ResolverAlreadyRegistered(mode_name)
        self._resolvers[mode_name] = resolver

    def lookup_resolver(self, mode_name: str) -> ResolverFn | None:
        """Return the registered resolver for `mode_name`, or None.
        `concrete` is built in; absent strings return None (caller fails
        closed per §5.3.1)."""
        return self._resolvers.get(mode_name)

    def available_modes(self) -> list[str]:
        """Sorted list of currently-registered mode names."""
        return sorted(self._resolvers.keys())

    # --- Cache management (§4.2.1) ---

    def invalidate(self, quorum_id: bytes) -> None:
        """Drop the cached `current_signer_set` for `quorum_id`."""
        self._cache.pop(quorum_id, None)

    def invalidate_all(self) -> None:
        """Drop every entry. Item 30: *"Invalidating when nothing changed is
        permitted"* — and a write whose effect on the walk cannot be decided
        without a store read is cheaper to over-invalidate than to classify."""
        self._cache.clear()

    def cache_lookup(
        self, quorum_id: bytes,
    ) -> tuple[list[bytes], int, str] | None:
        return self._cache.get(quorum_id)

    def cache_store(
        self, quorum_id: bytes, signers: list[bytes], threshold: int, mode: str,
    ) -> None:
        self._cache[quorum_id] = (list(signers), threshold, mode)


def _concrete_resolver(
    signer: bytes, _ctx: HandlerContext,
    as_of: int | None = None, **_kwargs,
) -> bytes | list[bytes] | None:
    """The built-in `concrete` mode (§5.1): each signer entry is itself
    the peer-identity hash. The resolver returns the input unchanged.
    `as_of` is unused (concrete signers don't shift over time).
    Accepts extra kwargs to be compatible with the IDENTITY-2 depth/visited
    threading contract."""
    return signer


def get_quorum_extension(ctx: HandlerContext) -> QuorumExtension | None:
    """Look up the peer-installed QuorumExtension via the emit_pathway,
    or None when not installed (only `concrete` mode is available in that
    case, and no caching)."""
    pathway = getattr(ctx, "emit_pathway", None)
    if pathway is None:
        return None
    return getattr(pathway, "_quorum_extension", None)


# =============================================================================
# Quorum identification (§4.3)
# =============================================================================


def is_quorum_id(hash_value: bytes, ctx: HandlerContext) -> bool:
    """Per §4.3: True iff `hash_value` refers to a `system/quorum`
    entity bound at the canonical path `system/quorum/{hex(hash)}` in
    the local tree.

    Stateless — re-evaluates on each call so bootstrap / sync race cases
    self-resolve once the quorum entity is written.
    """
    if not isinstance(hash_value, bytes) or len(hash_value) == 0:
        return False
    full = ctx.emit_pathway.entity_tree.normalize_uri(
        quorum_entity_path(hash_value),
    )
    bound = ctx.emit_pathway.entity_tree.get(full)
    if bound is None or bound != hash_value:
        return False
    entity = ctx.emit_pathway.content_store.get(bound)
    if entity is None or entity.type != QUORUM_TYPE:
        return False
    return True


# =============================================================================
# Quorum entity lookup
# =============================================================================


def _resolve_quorum_entity(
    quorum_id: bytes, ctx: HandlerContext,
) -> Entity | None:
    full = ctx.emit_pathway.entity_tree.normalize_uri(
        quorum_entity_path(quorum_id),
    )
    bound = ctx.emit_pathway.entity_tree.get(full)
    if bound is None or bound != quorum_id:
        return None
    entity = ctx.emit_pathway.content_store.get(bound)
    if entity is None or entity.type != QUORUM_TYPE:
        return None
    return entity


# =============================================================================
# current_signer_set (§4.2)
# =============================================================================


class QuorumResolverUnavailable(Exception):
    """Raised by `current_signer_set` / `verify_k_of_n_signatures` when
    the quorum specifies a `signer_resolution` mode that is not
    registered (cases C2/C3/C4 per §5.3.1).

    Carries the spec's required diagnostic fields: `quorum_id`,
    `mode_name`, `available_modes`.
    """

    def __init__(
        self, quorum_id: bytes, mode_name: str, available_modes: list[str],
    ) -> None:
        super().__init__(
            f"quorum_resolver_unavailable: mode={mode_name!r} "
            f"available={available_modes!r}",
        )
        self.quorum_id = quorum_id
        self.mode_name = mode_name
        self.available_modes = available_modes


class IdentityResolverMaxDepthExceeded(Exception):
    """Raised when a resolver chain exceeds MAX_RESOLVER_DEPTH (IDENTITY-2)."""

    def __init__(self, depth: int) -> None:
        super().__init__(
            f"identity_resolver_max_depth_exceeded: depth={depth} "
            f"exceeds {MAX_RESOLVER_DEPTH}",
        )
        self.depth = depth


class IdentityResolverCycle(Exception):
    """Raised when a resolver chain revisits an identity reference
    within a single resolution invocation (IDENTITY-2)."""

    def __init__(self, ref: bytes) -> None:
        super().__init__(f"identity_resolver_cycle: ref={ref.hex()[:16]}…")
        self.ref = ref


class QuorumChainForked(Exception):
    """Per companion item 31 `[MUST]`: **a forked chain determines no set.**

    > *"If more than one verified update is a live successor of the same event
    > at `as_of`, two first updates included, `current_signer_set` returns
    > `error: quorum_chain_forked`, carrying `quorum_id` and the fork point,
    > and nothing verifies as the quorum at that `as_of`."*

    ⛔ **ATTESTATION §5.3's default tie-break is not usable for a quorum.**
    Both of its fields — `not_before` and `content_hash` — are chosen by
    whoever signs, so the larger-wins default hands the quorum to the branch
    that picked the larger value. Once item 30 stops unsigned updates counting,
    that is the one remaining road for a **replaced** set whose keys leaked to
    take its quorum back: sign a successor of its own last event with a later
    `not_before`, or grind a larger hash. Failing closed turns a takeover into
    a denial, which is the trade arch took.

    ⚠ **Recovering a forked quorum is OPEN** (the lifecycle question in the
    proposal's §3). This refusal is deliberately terminal until it lands.
    """

    def __init__(self, quorum_id: bytes, fork_point: bytes | None) -> None:
        super().__init__(
            f"quorum_chain_forked: quorum={encode_hash_segment(quorum_id)[:16]}… "
            f"fork_point="
            f"{encode_hash_segment(fork_point)[:16] + '…' if fork_point else 'genesis'}",
        )
        self.quorum_id = quorum_id
        self.fork_point = fork_point
        self.code = "quorum_chain_forked"


class ResolverAlreadyRegistered(Exception):
    """Raised by `QuorumExtension.register_resolver` when the given
    `mode_name` is already taken by a different callable (V7 PR-6).

    Replacing a registered handler requires explicit unregistration; v2
    does not expose `unregister_resolver`. Re-registering the same
    callable is permitted as a no-op.
    """

    def __init__(self, mode_name: str) -> None:
        super().__init__(f"resolver_already_registered: mode={mode_name!r}")
        self.mode_name = mode_name
        self.code = "resolver_already_registered"


#: Quorum resolutions **in progress on this stack**, carried across every hop
#: (registered verifier → resolver → liveness) within one top-level reader
#: call. Companion item 29: *"§5.2's depth and its set of resolutions in
#: progress are carried in `ctx` … Visited means **in progress**: a resolution
#: reached again after it finished is not a cycle."*
#:
#: ⛔ **A per-invocation depth counter cannot bound this.** `current_signer_set`
#: threaded `_depth`/`_visited` through its resolver kwargs, but the hop through
#: liveness and a registered verifier starts a *fresh* invocation every time —
#: so the bound reset on every hop and the recursion was unbounded. go's peer
#: died of a stack overflow on one unsigned attestation.
_RESOLVING: ContextVar[frozenset] = ContextVar("_RESOLVING", default=frozenset())


def resolutions_in_progress() -> frozenset[bytes]:
    """The quorum ids whose resolution is in progress on this stack.

    Public because a **resolver** is the one party that needs to see the bound
    it is nested inside: it is called with no depth argument (the bound travels
    in context, not in kwargs, which is item 29's whole point), so without this
    a resolver cannot tell its first invocation from its eighth. Read-only —
    the bound is owned by :func:`current_signer_set`.
    """
    return _RESOLVING.get()


def _set_in_effect(event: Entity) -> tuple[list[bytes], int] | None:
    """The set a quorum's own event **puts in effect, read from its fields**.

    Companion item 29a: a `quorum-update`'s `new_signers`/`new_threshold`, a
    `quorum-publish`'s `signers`/`threshold` (§3.3's pinning). ``None`` when the
    event does not carry a usable set.

    ⛔ **This is the whole of item 29a, and the reason it is structural.** The
    set that judges a statement about event E used to come from
    `current_signer_set` — whose answer depends on whether that very statement
    counts. *A judge cannot depend on its own verdict*: item 26 followed §3.2's
    and §6.2's *"current"* instead of §4.2's *"the predecessor's signer set"*,
    and the recursion did not terminate.
    """
    props = event.data.get("properties") or {}
    kind = props.get("kind")
    if kind == KIND_QUORUM_UPDATE:
        raw, threshold = props.get("new_signers"), props.get("new_threshold")
    elif kind == KIND_QUORUM_PUBLISH:
        raw, threshold = props.get("signers"), props.get("threshold")
    else:
        return None
    if not isinstance(raw, list) or not isinstance(threshold, int) or threshold <= 0:
        return None
    members = [h for h in (_normalize_hash(x) for x in raw) if h is not None]
    if not members:
        return None
    return members, threshold


def _resolve_slots(
    members: list[bytes],
    ctx: HandlerContext,
    *,
    mode: str,
    resolver: ResolverFn | None,
    as_of: int | None,
) -> list[list[bytes]]:
    """Resolve each member **slot**, voiding the ones whose resolution fails.

    Companion item 29 `[MUST]`, replacing §5.2's error at the set:

    > *"A member slot whose resolution meets a resolution in progress, exceeds
    > `max_resolver_depth`, or resolves to nothing counts no signature, and the
    > rest of the set resolves."*

    ⛔ **An error at the set gives one member a veto over its whole quorum** —
    including the `quorum-update` that would remove it, because that update is
    judged over a set that still contains it. A void slot gives the member
    nothing it lacks, since it can always withhold its signature.

    One slot is one inner list, and that nesting is load-bearing: a resolver
    that offers several acceptable keys for one member must not have them count
    as several signatures. Flattening is for :func:`current_signer_set`'s
    public answer only.
    """
    slots: list[list[bytes]] = []
    for member in members:
        if resolver is None:
            slots.append([member] if member else [])
            continue
        try:
            out = (
                resolver(member, ctx, as_of=as_of)
                if as_of is not None
                else resolver(member, ctx)
            )
        except (
            IdentityResolverCycle,
            IdentityResolverMaxDepthExceeded,
            QuorumChainForked,
            QuorumResolverUnavailable,
            LookupError,
            ValueError,
        ):
            # ⚠ The slot's codes stay the slot's diagnostics and are **not**
            # `current_signer_set`'s answer (item 29).
            logger.debug(
                "quorum: member slot %s voided by its own resolution",
                encode_hash_segment(member)[:16],
            )
            slots.append([])
            continue
        if out is None:
            slots.append([])  # resolves to nothing → a void slot
        elif isinstance(out, bytes):
            slots.append([out] if out else [])
        elif isinstance(out, list):
            slots.append([b for b in out if isinstance(b, bytes) and b])
        else:
            slots.append([])
    return slots


def resolve_member_set(
    quorum_id: bytes,
    members: list[bytes],
    ctx: HandlerContext,
    *,
    as_of: int | None = None,
) -> list[bytes]:
    """``members`` resolved by ``quorum_id``'s **own** resolution mode.

    Companion item 34 `[MUST]`, for the one caller that needs a set item 29
    read from an event's fields rather than from `current_signer_set`:

    > *"The keeper keeps the signatures of the set in effect for the statement
    > … **resolved by the quorum's mode**: under `identity-resolved`, the
    > members' controllers resolved as §4.2's historical rule says, not the
    > member references. A keeper that keeps for the unresolved set keeps
    > nothing a reader counts, and a synced update never takes effect."*

    ⛔ **That was live at this seat, and no wire row could see it** (go's S-39;
    the mirror of the defect go found at itself in `199e390`). The reader
    resolves — `_verifies_over` runs `_resolve_slots` and then looks for
    signatures **by the resolved controller keys** — while
    :func:`~entity_handlers.attestation.entitled_signers_for` returned the
    member references for exactly the two kinds item 29 reads from fields.
    So under `identity-resolved` a correctly signed `quorum:update` kept
    signatures nobody counts: the signature ended with the request, the walk
    found none at read time, and **the group silently never rotated.**

    ⚠ **A green gate does not rule this out, which is why go asked for a
    grep rather than a row.** Every `identity-resolved` check that passes here
    verifies an *ordinary* attestation whose `attesting` is the group — that
    path goes through `current_signer_set`, which resolves. Only a quorum's
    **own event** takes the item-29 branch, and only under a non-`concrete`
    mode do the two sets differ: `concrete`'s resolver is the identity
    function, so every concrete-mode row is green either way.

    Falls back to ``members`` unresolved when the mode has no registered
    resolver — the keeper's bound is *who*, and a mode nobody can resolve is
    not a reason to keep nothing at all.
    """
    quorum = _resolve_quorum_entity(quorum_id, ctx)
    mode = (
        (quorum.data.get("signer_resolution") or RESOLUTION_CONCRETE)
        if quorum is not None
        else RESOLUTION_CONCRETE
    )
    if mode == RESOLUTION_CONCRETE:
        return list(members)
    resolver = _lookup_mode_resolver(ctx, mode)
    if resolver is None:
        return list(members)
    slots = _resolve_slots(
        members, ctx, mode=mode, resolver=resolver, as_of=as_of,
    )
    return [key for slot in slots for key in slot]


def _in_effect(
    event: Entity, ctx: HandlerContext, *, quorum_id: bytes, now: int,
) -> bool:
    """Is ``event`` itself in effect — not expired, not revoked?

    A revocation of event E is judged over **E's own set** (item 29): *"the set
    that update installed … The set an update replaced cannot revoke it."* So a
    retired set, removed because its keys leaked, does not get the quorum back
    by revoking the update that retired it.

    ⭐ **A revocation R by Q of Q's own event is FINAL** (companion item 33
    `[MUST]`): it counts *"by its own fields alone: its `not_before` and
    `expires_at`. No statement about R counts, neither a revocation of R nor a
    successor of R, and no verifier runs for one."* So this loop asks three
    questions about R and then stops — there is no recursion, nothing is looked
    up about R, and **no set is resolved to judge a statement about it.**

    ⛔ **The invariant that makes it final is that the quorum moves only by a
    statement of the set that HOLDS it.** A set that has handed control back by
    revoking its own update no longer holds the quorum, so a statement
    reversing R would hand the quorum to a set its own members withdrew — item
    31's takeover by another road, and the usual reason to hand back is that
    the set's keys are no longer trusted. The set that holds the quorum after R
    reaches any set it wants **by a successor**, which it is entitled to sign.

    ⚠ **The previous shape answered the same thing and could not prove it.**
    A `_revoked(rev, …)` recursion stood here under the comment *"a revocation
    that is itself revoked does not kill"* — which item 33 now says is wrong —
    and it was already **dead**: it opened with `_set_in_effect(rev)`, which is
    `None` for anything whose `kind` is not a quorum event, so every call on a
    revocation returned `False` before looking anything up. The visible answer
    does not move; what moves is that it is now *by construction* rather than
    by the shape of a helper two call sites away. A row cannot tell those
    apart, which is why go asked for this one in-process (go `-11-02-e` §3).

    The ordering is item 29b's and is the same at both limbs: **entitlement and
    the temporal fields first, a verifier last.** A field comparison can only
    exclude a statement and never admits one, so running it first means no
    verifier runs for a revocation some other party made, or for one that is
    not yet in force.
    """
    if _is_temporally_invalid(event, now):
        return False
    installed = _set_in_effect(event)
    if installed is None:
        return True
    for rev in find_revocations_for(event.compute_hash(), ctx):
        if _normalize_hash(rev.data.get("attesting")) != quorum_id:
            continue
        if _is_temporally_invalid(rev, now):
            continue
        if not _verifies_over(rev, ctx, installed, quorum_id=quorum_id, as_of=now):
            continue
        return False
    return True


def _verifies_over(
    event: Entity,
    ctx: HandlerContext,
    judging_set: tuple[list[bytes], int],
    *,
    quorum_id: bytes,
    as_of: int | None,
) -> bool:
    """Is ``event`` verified K-of-N over ``judging_set``?

    ⛔ **The resolved set is passed WITHOUT the resolver.** Handing both to
    :func:`verify_k_of_n_signatures` resolved every member a **second** time —
    harmless under `concrete`, whose resolver is the identity function, and
    fatal under `identity-resolved`, where the already-resolved controller hash
    resolves to nothing. That is why every identity-resolved row at this seat
    failed at its **signed control**: a genuine controller's statement was not
    valid as its group's.
    """
    members, threshold = judging_set
    quorum = _resolve_quorum_entity(quorum_id, ctx)
    mode = (
        (quorum.data.get("signer_resolution") or RESOLUTION_CONCRETE)
        if quorum is not None
        else RESOLUTION_CONCRETE
    )
    resolver = _lookup_mode_resolver(ctx, mode)
    if resolver is None and mode != RESOLUTION_CONCRETE:
        return False
    slots = _resolve_slots(
        members, ctx, mode=mode, resolver=resolver, as_of=as_of,
    )
    return verify_k_of_n_signatures(
        event.compute_hash(), slots, threshold, ctx,
    )


def _lookup_mode_resolver(
    ctx: HandlerContext, mode: str,
) -> ResolverFn | None:
    ext = get_quorum_extension(ctx)
    if ext is None:
        return _concrete_resolver if mode == RESOLUTION_CONCRETE else None
    return ext.lookup_resolver(mode)


def _verified_head(
    quorum_id: bytes,
    ctx: HandlerContext,
    *,
    base: tuple[list[bytes], int],
    as_of: int | None,
) -> Entity | None:
    """The head of the quorum's **verified** update chain, walked forward from
    the quorum entity. ``None`` means no link survives and the quorum entity's
    own set stands.

    Items 30 and 31, and go's `-11-02-b` §2:

    > *"An update is a link only if (i) it verifies over its predecessor's set
    > **and** (ii) its predecessor is itself a link, with the quorum entity at
    > the root."*

    ⛔ **(ii) is the half a per-update check misses, and it is a two-write
    takeover.** Take Q = [F], an unsigned U1 naming [X], then U2
    `{supersedes: U1}` naming [X] and signed by X. U2 verifies perfectly over
    U1's `new_signers` = [X] — so a walk that verifies each indexed update in
    isolation makes **X the quorum, without F ever signing anything.**

    ⚠ **The shape is a branch walk, and companion item 32 `[MUST]` is now the
    text for it.** §5.3's landed filter keeps a successor only while
    `is_attestation_live` holds, and a successor with a live successor of its
    own never is (§4.3's transitive limb) — so started at the first update, a
    three-update chain U1 → U2 → U3 drops U2, finds U1 not live, and answers
    *the quorum entity's set*, with no revocation anywhere. Item 32 restates
    the filter as `heads_a_branch(s) = is_attestation_live(s) or
    has_live_transitive_descendant(s)`, which is what the recursion below
    computes: a branch that yields a head carries its own root through, **so a
    revoked middle link with a live branch above it is passed through.** That
    is what stops a retired set rolling the chain back (go's A-G-02a-1, ruled
    as item 32), and it makes §4.3 and §5.3 give one answer — the landed TV-A4
    (*A → A′ → A″, all live → A″*) has been unsatisfiable on the literal text
    since §4.3 became transitive.

    ⭐ **This seat built the shape before arch's text said *branch*** (go
    `-11-02-e` §1 asked us to check it rather than build it), so the two rows
    that discriminate it are in
    `tests/integration/test_companion_draft12_quorum.py` and were green on
    arrival. ⚠ **The control for *a retired set cannot roll the chain back*
    needs its OWN chain** — on the chain the row has just built, item 33 makes
    S2's revocation of U2 final, so once S3 hands back past U3 the answer is
    **S1, not S2**. go's first test made exactly that mistake and the code was
    right (go `-11-02-e` §2).
    """
    now = as_of if as_of is not None else _now_ms()

    events = [
        att for att in find_attestations_targeting(
            quorum_id,
            lambda a, _c: (a.data.get("properties") or {}).get("kind")
            in (KIND_QUORUM_UPDATE, KIND_QUORUM_PUBLISH),
            ctx,
        )
        # Entitlement first (item 29b): a quorum's own event is a
        # self-attestation, so anything else is excluded before a verifier runs.
        if _normalize_hash(att.data.get("attesting")) == quorum_id
    ]
    if not events:
        return None

    children: dict[bytes, list[Entity]] = {}
    roots: list[Entity] = []
    for ev in events:
        if _set_in_effect(ev) is None:
            continue  # carries no usable set — it is not a link
        pred = _normalize_hash(ev.data.get("supersedes"))
        if pred is None:
            roots.append(ev)
        else:
            children.setdefault(pred, []).append(ev)

    def head_from(
        event: Entity, on_path: frozenset[bytes],
    ) -> Entity | None:
        installed = _set_in_effect(event)
        assert installed is not None  # filtered above
        branch_heads: dict[bytes, Entity] = {}
        for child in children.get(event.compute_hash(), ()):
            ch = child.compute_hash()
            if ch in on_path:
                continue  # a `supersedes` cycle cuts this branch
            if not _verifies_over(
                child, ctx, installed, quorum_id=quorum_id, as_of=as_of,
            ):
                continue  # not a link: it changes no set and supersedes nothing
            sub = head_from(child, on_path | {ch})
            if sub is not None:
                branch_heads[sub.compute_hash()] = sub
        if len(branch_heads) > 1:
            raise QuorumChainForked(quorum_id, event.compute_hash())
        if branch_heads:
            return next(iter(branch_heads.values()))
        if _in_effect(event, ctx, quorum_id=quorum_id, now=now):
            return event
        # Not in effect and nothing live above it — revival follows, and the
        # caller's own predecessor (or the quorum entity) stands.
        return None

    root_heads: dict[bytes, Entity] = {}
    for root in roots:
        rh = root.compute_hash()
        if not _verifies_over(
            root, ctx, base, quorum_id=quorum_id, as_of=as_of,
        ):
            continue
        head = head_from(root, frozenset({rh}))
        if head is not None:
            root_heads[head.compute_hash()] = head
    if len(root_heads) > 1:
        # Item 31's *"two first updates included"*.
        raise QuorumChainForked(quorum_id, None)
    if root_heads:
        return next(iter(root_heads.values()))
    return None


def current_signer_set(
    quorum_id: bytes,
    ctx: HandlerContext,
    *,
    as_of: int | None = None,
    _depth: int = 0,
    _visited: frozenset[bytes] | None = None,
) -> tuple[list[bytes], int, str]:
    """Per §4.2 (companion items 29–31 and 27): the effective
    `(signers, threshold, signer_resolution_mode)` at ``as_of``.

    **The walk counts only a verified update** (item 30): presence in the tree
    or in an index validates nothing (core §3.5). §4.2's *Trust model* and
    *Cold-start posture* paragraphs are deleted — they asserted that a bound
    update had been validated on arrival, and nothing made that true. An
    unsigned `quorum:update` naming a new signer took effect at once, at
    **three independent implementations**.

    Raises:
        QuorumChainForked: more than one verified live successor of one event
            (item 31). Nothing verifies as the quorum at that ``as_of``.
        QuorumResolverUnavailable: §5.3.1, the mode has no registered resolver.
        LookupError: the quorum entity is not bound at its canonical path.
        ValueError: the quorum entity carries no usable threshold.

    ⚠ **A member whose resolution fails no longer raises** — it voids its own
    slot (item 29, :func:`_resolve_slots`). `IdentityResolverCycle` and
    `IdentityResolverMaxDepthExceeded` remain the slot's diagnostics.

    ``_depth`` and ``_visited`` are accepted for the IDENTITY-2 kwarg contract
    and are folded into the ContextVar bound, which spans the hops they could
    not.
    """
    in_progress = _RESOLVING.get()
    seed = frozenset(_visited) if _visited else frozenset()
    if quorum_id in in_progress or quorum_id in seed:
        raise IdentityResolverCycle(quorum_id)
    if len(in_progress) + max(_depth, 0) >= MAX_RESOLVER_DEPTH:
        raise IdentityResolverMaxDepthExceeded(len(in_progress) + max(_depth, 0))

    token = _RESOLVING.set(in_progress | seed | {quorum_id})
    try:
        return _current_signer_set(quorum_id, ctx, as_of=as_of)
    finally:
        _RESOLVING.reset(token)


def _current_signer_set(
    quorum_id: bytes, ctx: HandlerContext, *, as_of: int | None,
) -> tuple[list[bytes], int, str]:
    ext = get_quorum_extension(ctx)
    quorum = _resolve_quorum_entity(quorum_id, ctx)
    if quorum is None:
        raise LookupError(f"quorum_not_found: {encode_hash_segment(quorum_id)}")

    base_signers = [
        s for s in (_normalize_hash(x) for x in (quorum.data.get("signers") or []))
        if s is not None
    ]
    base_threshold = quorum.data.get("threshold")
    if not isinstance(base_threshold, int) or base_threshold <= 0:
        raise ValueError(f"quorum_invalid: threshold {base_threshold!r}")
    mode = quorum.data.get("signer_resolution") or RESOLUTION_CONCRETE

    # ⭐ **The cache holds the UNRESOLVED pair** (item 27), so the resolver runs
    # at every call and a member's controller rotation is visible with no write
    # under `system/quorum/` at all. Caching the resolved set made a rotated
    # controller invisible until something else invalidated the entry.
    cached = (
        ext.cache_lookup(quorum_id)
        if ext is not None and as_of is None
        else None
    )
    if cached is not None:
        members, threshold, mode = list(cached[0]), cached[1], cached[2]
    else:
        head = _verified_head(
            quorum_id, ctx, base=(base_signers, base_threshold), as_of=as_of,
        )
        if head is not None:
            installed = _set_in_effect(head)
            members, threshold = installed if installed else (base_signers, base_threshold)
        else:
            members, threshold = base_signers, base_threshold
        if ext is not None and as_of is None:
            ext.cache_store(quorum_id, members, threshold, mode)

    if ext is None and mode != RESOLUTION_CONCRETE:
        raise QuorumResolverUnavailable(quorum_id, mode, [RESOLUTION_CONCRETE])
    resolver = _lookup_mode_resolver(ctx, mode)
    if resolver is None:
        raise QuorumResolverUnavailable(
            quorum_id, mode,
            ext.available_modes() if ext is not None else [RESOLUTION_CONCRETE],
        )

    slots = _resolve_slots(
        members, ctx, mode=mode, resolver=resolver, as_of=as_of,
    )
    # ⚠ The public answer is flat, which is §4.2's shape and what every caller
    # reads. A multi-candidate slot contributes all of its candidates here;
    # callers that need slot identity use the internal path, which keeps it.
    flat = [key for slot in slots for key in slot]
    return (flat, threshold, mode)


# =============================================================================
# verify_k_of_n_signatures (§4.1)
# =============================================================================


def verify_k_of_n_signatures(
    entity_hash: bytes,
    signer_set: list[Any],
    threshold: int,
    ctx: HandlerContext,
    *,
    included: list[dict[str, Any]] | dict[bytes, dict[str, Any]] | None = None,
    resolver: ResolverFn | None = None,
) -> bool:
    """Per §4.1: K-of-N signature validation over `entity_hash`.

    For each candidate in `signer_set`, locate a matching `system/signature`
    entity and Ed25519-verify it. Returns True once `threshold` distinct
    valid signatures are accumulated.

    `signer_set` is **one entry per slot**. An entry is either a concrete hash
    or — for a resolution mode that offers several acceptable peers for one
    member — a list of them, in which case any one of them satisfies that slot
    and no more than one. Callers holding a *raw* signer list pass `resolver`
    instead and we resolve per slot.

    ⛔ **Do not pass both an already-resolved set and the resolver.** Every
    member then resolves a second time: harmless under `concrete`, whose
    resolver is the identity function, and fatal under `identity-resolved`,
    where a controller's peer hash resolves to nothing and the slot goes empty.
    That combination is why every identity-resolved row at this seat answered
    *not valid* for a **genuine** controller's statement.
    """
    if threshold <= 0:
        return True
    identity_resolver = make_peer_resolver(ctx)

    seen: set[bytes] = set()
    signed: set[bytes] = set()

    for candidate in signer_set:
        slot_keys: list[bytes]
        if resolver is None:
            if isinstance(candidate, (list, tuple)):
                slot_keys = [b for b in candidate if isinstance(b, bytes) and b]
            else:
                slot_keys = (
                    [candidate] if isinstance(candidate, bytes) and candidate else []
                )
        else:
            out = resolver(candidate, ctx)
            if out is None:
                slot_keys = []
            elif isinstance(out, bytes):
                slot_keys = [out]
            elif isinstance(out, list):
                slot_keys = [b for b in out if isinstance(b, bytes)]
            else:
                slot_keys = []
        if not slot_keys:
            continue

        # Slot satisfied if any single resolved key signed; key-level
        # dedupe against `seen` prevents double-counting one peer
        # across two slots.
        slot_signed = False
        for key in slot_keys:
            if key in seen:
                continue
            # §4.1's K-of-N is a verification **by a named signer** per slot,
            # so the shared read recipe is the whole of it: every candidate in
            # `included` located by `target` and `signer`, then the signer's
            # pointer with no field compared, each verified over the hash
            # asked about under the key the slot names (companion item 1).
            if signed_by_signer(
                ctx, entity_hash, key,
                included=included, resolver=identity_resolver,
            ):
                seen.add(key)
                signed.add(key)
                slot_signed = True
                break
        if slot_signed and len(signed) >= threshold:
            return True

    return len(signed) >= threshold


# =============================================================================
# Quorum-attestation processing (§4.2.1 cache-invalidation point)
# =============================================================================


def process_quorum_attestation(
    att: Entity,
    ctx: HandlerContext,
) -> bool:
    """Is ``att`` a verified link, judged by the set its predecessor puts in
    effect? Invalidates the affected quorum's cache either way.

    ⚠ **This is no longer a GATE, and that is item 30.** It used to be *"the
    semantic accept gate"*, and §4.2's walk then trusted whatever sat in the
    tree on the strength of it — but `:create` and `:update` bind without
    verifying (§6.1, §6.2), sync and `included` ingestion reach the tree
    without passing here at all, and *"presence in the tree or an index
    validates nothing"* (core §3.5). **The walk verifies at read**; this
    function answers the same question for a caller that wants it now, and is
    kept in step with the walk by sharing :func:`_verifies_over`.
    """
    if att.type != ATTESTATION_TYPE:
        return False
    props = att.data.get("properties") or {}
    kind = props.get("kind")
    if kind not in (KIND_QUORUM_UPDATE, KIND_QUORUM_PUBLISH):
        return False

    quorum_id = _normalize_hash(att.data.get("attesting"))
    if quorum_id is None:
        return False
    attested = _normalize_hash(att.data.get("attested"))
    if attested != quorum_id:
        return False  # quorum self-events are self-attestations

    # ⭐ Invalidate FIRST and unconditionally. Under item 30 the cache is a
    # contract on answers, so the only safe thing to do with a write that
    # might change the walk is to drop the entry — whether or not the write
    # verifies. The deleted non-trigger 1 (*"failed validation MUST NOT
    # invalidate"*) is precisely how an unverified update kept a stale answer.
    ext = get_quorum_extension(ctx)
    if ext is not None:
        ext.invalidate(quorum_id)

    judging = _judging_set_for(att, ctx, quorum_id=quorum_id)
    if judging is None:
        return False
    return _verifies_over(att, ctx, judging, quorum_id=quorum_id, as_of=None)


def _judging_set_for(
    att: Entity, ctx: HandlerContext, *, quorum_id: bytes,
) -> tuple[list[bytes], int] | None:
    """The set entitled to judge ``att``, per companion item 29a.

    > *"A successor of update U is judged over U's `new_signers`/`new_threshold`
    > … A first update is judged over the quorum entity."*

    §3.2's *"by the current effective quorum constituents (per
    `current_signer_set`)"* and §6.2's *"K-of-N from the current signer set"*
    are **replaced** by this, which is what §4.2's *"validated against the
    predecessor's signer set"* already said. Following the other two is what
    made item 26 recurse: the judge depended on its own verdict.
    """
    supersedes = _normalize_hash(att.data.get("supersedes"))
    if supersedes is not None:
        prev = ctx.emit_pathway.content_store.get(supersedes)
        if prev is None or prev.type != ATTESTATION_TYPE:
            return None
        if _normalize_hash(prev.data.get("attesting")) != quorum_id:
            return None  # entitlement: not this quorum's event
        return _set_in_effect(prev)
    quorum = _resolve_quorum_entity(quorum_id, ctx)
    if quorum is None:
        return None
    members = [
        s for s in (_normalize_hash(x) for x in (quorum.data.get("signers") or []))
        if s is not None
    ]
    threshold = quorum.data.get("threshold")
    if not members or not isinstance(threshold, int) or threshold <= 0:
        return None
    return members, threshold


def _require_path_matches(
    ctx: HandlerContext, expected_path: str,
) -> dict[str, Any] | None:
    """Per SI-7/SI-22: substrate ops MUST receive a resource target
    matching the canonical path. Returns an error response or None."""
    rt, _err = _require_single_resource_target(
        ctx, "substrate quorum op requires a resource target (V7 §3.2)",
    )
    if _err is not None:
        return _err
    rt_norm = ctx.emit_pathway.entity_tree.normalize_uri(rt)
    ep_norm = ctx.emit_pathway.entity_tree.normalize_uri(expected_path)
    if rt_norm != ep_norm:
        return _error(
            400, "resource_target_mismatch",
            f"resource target {rt!r} does not match canonical path {expected_path!r}",
        )
    return None


# =============================================================================
# Handler operations (§6)
# =============================================================================


async def _handle_create(
    ctx: HandlerContext, params: dict[str, Any],
) -> dict[str, Any]:
    """Per §6.1: instantiate a quorum entity at canonical path."""
    data = _params_data(params)

    raw_signers = data.get("signers")
    if not isinstance(raw_signers, list) or not raw_signers:
        return _error(400, "invalid_params", "signers must be a non-empty list")
    signers: list[bytes] = []
    for s in raw_signers:
        norm = _normalize_hash(s)
        if norm is None:
            return _error(400, "invalid_params", "signers must be hashes")
        signers.append(norm)

    threshold = data.get("threshold")
    if not isinstance(threshold, int) or threshold <= 0:
        return _error(400, "invalid_params", "threshold must be a positive integer")
    if threshold > len(signers):
        return _error(
            400, "invalid_params",
            "threshold must not exceed number of signers",
        )

    quorum_data: dict[str, Any] = {"signers": signers, "threshold": threshold}
    mode = data.get("signer_resolution")
    if isinstance(mode, str) and mode:
        quorum_data["signer_resolution"] = mode
    name = data.get("name")
    if isinstance(name, str):
        quorum_data["name"] = name
    if "metadata" in data:
        quorum_data["metadata"] = data["metadata"]

    quorum = Entity(type=QUORUM_TYPE, data=quorum_data)
    quorum_id = quorum.compute_hash()
    path = quorum_entity_path(quorum_id)

    err = _require_path_matches(ctx, path)
    if err is not None:
        return err

    emit_ctx = EmitContext.from_handler_grant(ctx, "create")
    ctx.emit_pathway.emit(path, quorum, emit_ctx)

    return _ok(
        "system/quorum/create-result",
        {"quorum_id": quorum_id, "stored_at": path},
    )


async def _handle_update(
    ctx: HandlerContext, params: dict[str, Any],
) -> dict[str, Any]:
    """Per §6.2: produce an unsigned quorum-update attestation."""
    data = _params_data(params)
    quorum_id = _normalize_hash(data.get("quorum_id"))
    if quorum_id is None:
        return _error(400, "invalid_params", "quorum_id is required")
    if _resolve_quorum_entity(quorum_id, ctx) is None:
        return _error(404, "quorum_not_found", "quorum entity not bound at canonical path")

    raw_new = data.get("new_signers")
    if not isinstance(raw_new, list) or not raw_new:
        return _error(400, "invalid_params", "new_signers must be a non-empty list")
    new_signers: list[bytes] = []
    for s in raw_new:
        norm = _normalize_hash(s)
        if norm is None:
            return _error(400, "invalid_params", "new_signers must be hashes")
        new_signers.append(norm)

    new_threshold = data.get("new_threshold")
    if not isinstance(new_threshold, int) or new_threshold <= 0:
        return _error(400, "invalid_params", "new_threshold must be positive integer")
    if new_threshold > len(new_signers):
        return _error(
            400, "invalid_params",
            "new_threshold must not exceed number of new_signers",
        )

    properties: dict[str, Any] = {
        "kind": KIND_QUORUM_UPDATE,
        "new_signers": new_signers,
        "new_threshold": new_threshold,
    }
    supersedes = _normalize_hash(data.get("supersedes")) if data.get("supersedes") is not None else None
    att = make_attestation(
        attesting=quorum_id, attested=quorum_id,
        properties=properties, supersedes=supersedes,
    )
    att_hash = att.compute_hash()
    path = quorum_event_path(quorum_id, att_hash)

    err = _require_path_matches(ctx, path)
    if err is not None:
        return err

    emit_ctx = EmitContext.from_handler_grant(ctx, "update")
    ctx.emit_pathway.emit(path, att, emit_ctx)

    # ⭐ **THE CREATING OPERATION KEEPS ITS ENTITLED SIGNERS' SIGNATURES**
    # (companion items 2 and 23), and QUORUM's own creating operations owe it
    # exactly as `attestation:create` does.
    #
    # ⛔ **Without this a correctly signed update NEVER TAKES EFFECT**, and the
    # reason is the pair of rules meeting: §6.2 binds the update and leaves the
    # caller to carry its signature, while item 30 makes the walk verify at
    # **read** time. A signature that arrives in the request's `included` and
    # is never kept ends with the request — so the next call finds none, the
    # update is not a link, and the quorum silently never rotates.
    #
    # ⚠ **Measured at the CONTROL, which is the tell.** go's
    # `quorum_unsigned_update_changes_nothing` passed its adversarial arm (an
    # unsigned update changes nothing) and failed its control (the same update
    # with the signature carried takes effect) — *"so the refusal above proves
    # nothing."* A one-sided row is satisfied by a peer that refuses
    # everything.
    #
    # After the emit: `keep` answers `404 target_not_held` for a target the
    # request merely carries.
    keep_entitled_signatures(ctx, att, included=data.get("included"))

    ext = get_quorum_extension(ctx)
    if ext is not None:
        ext.invalidate(quorum_id)

    return _ok(
        "system/quorum/update-result",
        {"update_hash": att_hash, "stored_at": path},
    )


async def _handle_publish(
    ctx: HandlerContext, params: dict[str, Any],
) -> dict[str, Any]:
    """Per §6.3: produce an unsigned quorum-publish attestation."""
    data = _params_data(params)
    quorum_id = _normalize_hash(data.get("quorum_id"))
    if quorum_id is None:
        return _error(400, "invalid_params", "quorum_id is required")
    if _resolve_quorum_entity(quorum_id, ctx) is None:
        return _error(404, "quorum_not_found", "quorum entity not bound at canonical path")

    raw_signers = data.get("signers")
    if not isinstance(raw_signers, list) or not raw_signers:
        return _error(400, "invalid_params", "signers must be a non-empty list")
    signers: list[bytes] = []
    for s in raw_signers:
        norm = _normalize_hash(s)
        if norm is None:
            return _error(400, "invalid_params", "signers must be hashes")
        signers.append(norm)

    threshold = data.get("threshold")
    if not isinstance(threshold, int) or threshold <= 0:
        return _error(400, "invalid_params", "threshold must be positive integer")

    supersedes = _normalize_hash(data.get("supersedes")) if data.get("supersedes") is not None else None

    if supersedes is None:
        # Initial publish: signers/threshold MUST match current_signer_set.
        try:
            current_signers, current_threshold, _ = current_signer_set(
                quorum_id, ctx,
            )
        except QuorumChainForked as e:
            # ⭐ **`409 quorum_chain_forked`** — companion item 38 `[MUST]`,
            # which answers SA-PY-101 and gives QUORUM a §6.6 error table whose
            # one row is this. A write op on a forked chain is a refusal, and
            # **the fork point and `quorum_id` ride in the message** because
            # only a fork needs §3's lifecycle action from the caller.
            #
            # ⚠ **This spelling was deliberately NOT minted here last round**,
            # and the reason is worth keeping: `quorum_chain_forked` was in no
            # specification's code set, so emitting it as a wire `code` made a
            # seat non-conformant under core §3.3's *Default-code force*
            # without knowing it — and all three implementations answered this
            # write differently (go `500 signer_set_resolve`, then `409
            # conflict`; here `400 current_signer_set_failed`). The ask was
            # routed instead of the code invented, and the row came back with
            # the status and the spelling pinned. **That is the loop working.**
            return _error(
                409, "quorum_chain_forked", str(e),
                quorum_id=e.quorum_id, fork_point=e.fork_point,
            )
        except QuorumResolverUnavailable as e:
            return _error(
                400, "quorum_resolver_unavailable",
                str(e),
                quorum_id=e.quorum_id,
                mode_name=e.mode_name,
                available_modes=e.available_modes,
            )
        except (LookupError, ValueError) as e:
            return _error(400, "current_signer_set_failed", str(e))
        if (
            current_threshold != threshold
            or set(current_signers) != set(signers)
        ):
            return _error(
                400, "publish_mismatch",
                "initial publish signers/threshold must match current_signer_set",
            )

    properties: dict[str, Any] = {
        "kind": KIND_QUORUM_PUBLISH,
        "signers": signers,
        "threshold": threshold,
    }
    published_handle = _normalize_hash(data.get("published_handle")) if data.get("published_handle") is not None else None
    if published_handle is not None:
        properties["published_handle"] = published_handle

    extra_props = data.get("properties")
    if isinstance(extra_props, dict):
        for key, value in extra_props.items():
            if key in properties:
                continue  # well-known keys take precedence
            properties[key] = value

    att = make_attestation(
        attesting=quorum_id, attested=quorum_id,
        properties=properties, supersedes=supersedes,
    )
    att_hash = att.compute_hash()
    path = quorum_event_path(quorum_id, att_hash)

    err = _require_path_matches(ctx, path)
    if err is not None:
        return err

    emit_ctx = EmitContext.from_handler_grant(ctx, "publish")
    ctx.emit_pathway.emit(path, att, emit_ctx)

    # ⭐ **THE CREATING OPERATION KEEPS ITS ENTITLED SIGNERS' SIGNATURES**
    # (companion items 2 and 23), and QUORUM's own creating operations owe it
    # exactly as `attestation:create` does.
    #
    # ⛔ **Without this a correctly signed update NEVER TAKES EFFECT**, and the
    # reason is the pair of rules meeting: §6.2 binds the update and leaves the
    # caller to carry its signature, while item 30 makes the walk verify at
    # **read** time. A signature that arrives in the request's `included` and
    # is never kept ends with the request — so the next call finds none, the
    # update is not a link, and the quorum silently never rotates.
    #
    # ⚠ **Measured at the CONTROL, which is the tell.** go's
    # `quorum_unsigned_update_changes_nothing` passed its adversarial arm (an
    # unsigned update changes nothing) and failed its control (the same update
    # with the signature carried takes effect) — *"so the refusal above proves
    # nothing."* A one-sided row is satisfied by a peer that refuses
    # everything.
    #
    # After the emit: `keep` answers `404 target_not_held` for a target the
    # request merely carries.
    keep_entitled_signatures(ctx, att, included=data.get("included"))

    ext = get_quorum_extension(ctx)
    if ext is not None:
        ext.invalidate(quorum_id)

    return _ok(
        "system/quorum/publish-result",
        {"publish_hash": att_hash, "stored_at": path},
    )


async def _handle_verify(
    ctx: HandlerContext, params: dict[str, Any],
) -> dict[str, Any]:
    """Per §6.4: K-of-N verification helper."""
    data = _params_data(params)
    entity_hash = _normalize_hash(data.get("entity_hash"))
    quorum_id = _normalize_hash(data.get("quorum_id"))
    if entity_hash is None or quorum_id is None:
        return _error(400, "invalid_params", "entity_hash and quorum_id are required")

    try:
        signers, threshold, _mode = current_signer_set(quorum_id, ctx)
    except QuorumChainForked as e:
        # ⭐ **Item 31: nothing verifies as the quorum at this `as_of`** — so
        # `valid: false` is the literal answer, and the fork is carried as a
        # `reason`, which is `attestation:verify`'s established shape for
        # *does not verify* (§6.4's `{valid, reason?}`).
        #
        # ⭐ **Item 38 ruled this exactly as it stands, and SA-PY-101 is
        # closed.** §6.4's result becomes `{valid: bool, signed_by: [hash],
        # reason?: string}`; `reason` is *"present when no set is determined"*,
        # and this revision defines one value for it. So `:verify` answers a
        # **read**, never a refusal — `200 {valid: false, signed_by: [],
        # reason: "quorum_chain_forked"}` — while `:publish` (above) refuses
        # with `409 quorum_chain_forked`. Two operations, two answers, one
        # condition.
        #
        # ⚠ **`signed_by` is present on every answer**, `[]` or the list.
        # §6.4 requires it and go had omitted it when empty (go `-11-02-e` §1).
        #
        # ⛔ **It was right NOT to mint the `409` here last round.** arch had
        # named `quorum_chain_forked` as `current_signer_set`'s error and had
        # not pinned `:verify`'s wire answer (A-G-02a-4), so as a status `code`
        # the spelling was in no specification's code set and core §3.3's
        # *Default-code force* would have fallen it back to `409 conflict`,
        # which says less than `valid: false` does. This repo's own X-10 gate
        # holds that line. The ask was routed, and it came back pinned.
        #
        # ⚠ A fork is still a different fact from a missing signature, and the
        # `reason` is what carries that: a caller seeing `quorum_chain_forked`
        # knows a takeover attempt is in the graph, not that someone forgot to
        # sign.
        logger.warning(
            "quorum:verify over a forked chain answers valid=false: %s", e,
        )
        return _ok(
            "system/quorum/verify-result",
            {
                "valid": False,
                "signed_by": [],
                "reason": "quorum_chain_forked",
                "fork_point": e.fork_point,
            },
        )
    except QuorumResolverUnavailable as e:
        return _error(
            400, "quorum_resolver_unavailable",
            str(e),
            quorum_id=e.quorum_id,
            mode_name=e.mode_name,
            available_modes=e.available_modes,
        )
    except LookupError as e:
        return _error(404, "quorum_not_found", str(e))
    except ValueError as e:
        return _error(400, "quorum_invalid", str(e))

    # ⛔ **`signers` is already resolved — the resolver MUST NOT be passed
    # again.** Doing both resolved every member twice, and under
    # `identity-resolved` the second pass asked for the controller OF a
    # controller's peer hash, found nothing, and emptied the slot. Every
    # identity-resolved row at this seat was red at its *signed* control for
    # that one reason, which is what go asked us to root-cause.
    valid = verify_k_of_n_signatures(entity_hash, signers, threshold, ctx)

    # Best-effort `signed_by` diagnostic over the same resolved set.
    signed_by: list[bytes] = []
    if valid:
        identity_resolver = make_peer_resolver(ctx)
        for key in signers:
            if key in signed_by:
                continue
            if signed_by_signer(
                ctx, entity_hash, key, resolver=identity_resolver,
            ):
                signed_by.append(key)

    return _ok(
        "system/quorum/verify-result",
        {"valid": valid, "signed_by": signed_by},
    )


async def quorum_handler(
    path: str,
    operation: str,
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Dispatch `system/quorum:*` operations per EXTENSION-QUORUM v1.0 §6."""
    if operation == _OP_CREATE:
        return await _handle_create(ctx, params)
    if operation == _OP_UPDATE:
        return await _handle_update(ctx, params)
    if operation == _OP_PUBLISH:
        return await _handle_publish(ctx, params)
    if operation == _OP_VERIFY:
        return await _handle_verify(ctx, params)
    return _error(
        501, "unsupported_operation",
        f"quorum handler does not support {operation!r}",
    )


__all__ = [
    "QUORUM_TYPE",
    "QUORUM_HANDLER_PATTERN",
    "QUORUM_ROOT",
    "EVENT_SEGMENT",
    "KIND_QUORUM_UPDATE",
    "KIND_QUORUM_PUBLISH",
    "RESOLUTION_CONCRETE",
    "ResolverFn",
    # Path helpers
    "encode_hash_segment",
    "quorum_entity_path",
    "quorum_event_path",
    # Extension
    "QuorumExtension",
    "get_quorum_extension",
    "QuorumResolverUnavailable",
    "QuorumChainForked",
    "IdentityResolverMaxDepthExceeded",
    "IdentityResolverCycle",
    "MAX_RESOLVER_DEPTH",
    # Validators
    "is_quorum_id",
    "current_signer_set",
    "resolve_member_set",
    "resolutions_in_progress",
    "verify_k_of_n_signatures",
    "process_quorum_attestation",
    # Handler
    "quorum_handler",
]
