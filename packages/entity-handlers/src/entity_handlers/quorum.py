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
from collections.abc import Iterable
from typing import Any, Callable

from entity_core.handlers.context import HandlerContext
from entity_core.peer.extensions import Extension, ExtensionContext
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_handlers._common import (
    at_a_callers_request as _at_a_callers_request,
    check_caller_path_in as _check_caller_path_in,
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

#: A set entitled to judge one statement: ``(members, threshold, as_written)``.
#:
#: ``as_written`` is companion item 41: **the members are already keys and no
#: reader resolves them again.** It is true for a `quorum-publish`'s `signers`
#: (§3.3's own field type) and false for a `quorum-update`'s `new_signers` and
#: for the quorum entity's own `signers`, which are member references.
#:
#: ⚠ **It is a member of the value and not a flag a caller passes**, because
#: the two kinds reach :func:`_verifies_over` through five call sites and the
#: cost of forgetting at one of them is a genuine signature refused.
JudgingSet = tuple[list[bytes], int, bool]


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


def _resolve_quorum_event(
    quorum_id: bytes, event_hash: bytes, ctx: HandlerContext,
) -> Entity | None:
    """One of ``quorum_id``'s own events, **from bound state**.

    ⛔ **Companion item 42 `[MUST]`: *binds, not carries.*** This read used to
    be `content_store.get(supersedes)`, and the content store is what a write
    **carries** — a `tree:merge`'s `source_envelope.included` and an EXECUTE's
    `envelope.included` both land there before anything binds. So a caller
    could name a predecessor it never bound, whose `new_signers` are keys of
    its own choosing, and **choose whose signatures a keeper keeps**: the
    every-namespace write core C §2 item 3c rules out, reached through a field.
    An entity the write carries and does not bind is under no authority at this
    peer.
    *(Measured here: `test_a_keeper_keeps_nothing_for_a_carried_unbound_predecessor`
    was red before this read moved.)*

    ⭐ **And *together with what the same write binds* needs no view at this
    seat**, because `tree:merge` applies every binding before the keeper runs
    (`entity_handlers.tree._handle_merge`): selection cannot observe a partial
    bind set, so one write's bind order changes nothing kept, by construction
    rather than by a carried view. §4.2's canonical event path is what makes
    *is it bound* a direct read rather than a reverse scan.
    """
    full = ctx.emit_pathway.entity_tree.normalize_uri(
        quorum_event_path(quorum_id, event_hash),
    )
    bound = ctx.emit_pathway.entity_tree.get(full)
    if bound is None or bound != event_hash:
        return None
    entity = ctx.emit_pathway.content_store.get(bound)
    if entity is None or entity.type != ATTESTATION_TYPE:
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


def _set_in_effect(event: Entity) -> JudgingSet | None:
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

    ⭐ **The third member is item 41, and it is the whole of *a publish names
    keys*.** A `quorum-update`'s `new_signers` are member **references**, which
    a reader resolves through the quorum's mode; a `quorum-publish`'s `signers`
    are *"the set `current_signer_set` returns at publication, resolved by the
    quorum's mode"* — already keys. **No reader resolves a publish's `signers`
    again** (item 41, which is item 39's *resolved once* for the one input that
    arrives pre-resolved). Carrying the distinction in the value is why no
    caller has to remember it: an identity-resolved controller hash resolves to
    nothing, so a second resolution does not merely waste work, it empties the
    slot and refuses a genuine signature.
    """
    props = event.data.get("properties") or {}
    kind = props.get("kind")
    if kind == KIND_QUORUM_UPDATE:
        raw, threshold = props.get("new_signers"), props.get("new_threshold")
        as_written = False
    elif kind == KIND_QUORUM_PUBLISH:
        raw, threshold = props.get("signers"), props.get("threshold")
        as_written = True
    else:
        return None
    if not isinstance(raw, list) or not isinstance(threshold, int) or threshold <= 0:
        return None
    members = [h for h in (_normalize_hash(x) for x in raw) if h is not None]
    if not members:
        return None
    return members, threshold, as_written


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

    ⛔ **It resolves NO PUBLISH, and that is item 41 rather than this
    function's doing.** A publish's `signers` are keys, so a second resolution
    empties every slot. The discrimination lives in
    :func:`judging_set_for_own_event`'s `as_written` member, and the one caller
    — `entity_handlers.attestation.entitled_signers_for` — consults this only
    when that member is false. **Do not call this with a set read off a
    `quorum-publish`.**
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
    return not event_is_revoked_by_its_own_set(
        event, ctx, quorum_id=quorum_id, now=now,
    )


def event_is_revoked_by_its_own_set(
    event: Entity, ctx: HandlerContext,
    *, quorum_id: bytes, now: int | None = None,
) -> bool:
    """Has the quorum revoked its own event, judged over the set that event
    installed? Item 29's rule, item 33's finality.

    ⭐ **Exported because `EXTENSION-IDENTITY` needs exactly this question and
    nothing else.** Companion item 50 makes a contact's cached `quorum-publish`
    **dead** when its quorum has revoked it — and *dead* is specifically
    *revoked*, not *not in effect*: a **superseded** publish is what an anchor
    moving along its own chain looks like, and an expired one is a different
    question again. :func:`_in_effect` adds the temporal limb on top of this
    one, so the two readers share the revocation answer rather than each
    writing it.

    ⚠ **The first build of item 50 at this seat got this wrong**, and a DRAFT
    14 row caught it in the same session: deadness was derived as `not
    is_attestation_live(cached)`, which is **superseded-or-revoked** — so the
    control arm *"a successor whose link verifies replaces the entry"* found a
    dead entry, took item 50's replacement path, and refused the legitimate
    chain move. The row that failed was the one asserting the rule the new item
    is layered on top of, which is the argument for keeping a round's old rows
    rather than rewriting them to match the new code.
    """
    stamp = now if now is not None else _now_ms()
    installed = _set_in_effect(event)
    if installed is None:
        return False
    for rev in find_revocations_for(event.compute_hash(), ctx):
        if _normalize_hash(rev.data.get("attesting")) != quorum_id:
            continue
        if _is_temporally_invalid(rev, stamp):
            continue
        if not _verifies_over(
            rev, ctx, installed, quorum_id=quorum_id, as_of=stamp,
        ):
            continue
        return True
    return False


def _verifies_over(
    event: Entity,
    ctx: HandlerContext,
    judging_set: JudgingSet,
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

    ⭐ **And a set that is ALREADY keys is not resolved at all** — item 41's
    `as_written`. §9.4's recovery anchor is the reason the rule exists: *"the
    anchor needs no resolution mode, because it holds keys."* A publish exists
    for a reader that holds the publish and not the chain, and resolving a
    member needs that member's controller state, which such a reader does not
    have — so an anchor that has to be resolved fails closed at every contact
    that lacks it. **Also note there is no fail-closed arm on a missing
    resolver here**: keys need none, and refusing for the absence of something
    the input does not use is the interim DRAFT 13 withdraws.
    """
    members, threshold, as_written = judging_set
    if as_written:
        # One slot per key, verbatim. The nesting is `verify_k_of_n_signatures`'
        # slot shape, so a key counts once and no slot resolves.
        return verify_k_of_n_signatures(
            event.compute_hash(), [[m] for m in members], threshold, ctx,
        )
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
    base: JudgingSet,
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
            # ⛔ **UPDATES ONLY, which is §4.2's own filter** — its pseudocode
            # reads `kind == "quorum-update"` and nothing else. A publish is a
            # *snapshot* of the set this walk computes, on a chain §3.3 calls
            # *"independent of intervening `quorum-update` events"*; it changes
            # no set.
            #
            # ⭐ **And item 41 makes it load-bearing rather than tidy.** A first
            # publish is judged by `current_signer_set` at the reader's `as_of`.
            # With publishes in this walk that judge is inside its own walk:
            # the `_RESOLVING` guard raises `IdentityResolverCycle`, the judging
            # set comes back `None`, and **every correctly signed first publish
            # is refused.** A publish in the walk also made its already-resolved
            # `signers` the walk's answer, which `_current_signer_set` then
            # resolved a second time — item 39's failure, pinned here by the
            # kind that cannot survive it.
            lambda a, _c: (a.data.get("properties") or {}).get("kind")
            == KIND_QUORUM_UPDATE,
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
            quorum_id, ctx, base=(base_signers, base_threshold, False),
            as_of=as_of,
        )
        installed = _set_in_effect(head) if head is not None else None
        # The walk is updates only, so `as_written` is false at every head and
        # the resolver below runs on member references, as item 27 requires.
        members, threshold = (
            (installed[0], installed[1]) if installed is not None
            else (base_signers, base_threshold)
        )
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

    # Item 41: a publish's verdict is the two-clause rule, not a single set.
    if kind == KIND_QUORUM_PUBLISH:
        return publish_verifies(att, ctx, quorum_id=quorum_id, as_of=None)
    judging = judging_set_for_own_event(att, ctx, quorum_id=quorum_id)
    if judging is None:
        return False
    return _verifies_over(att, ctx, judging, quorum_id=quorum_id, as_of=None)


def is_quorum_own_event(att: Entity, quorum_id: bytes) -> bool:
    """Is ``att`` one of ``quorum_id``'s own events — an update or a publish?

    A quorum's own event is a **self-attestation** (§3.2, §3.3): `attesting`
    and `attested` are both the quorum. The pair is the entitlement test, and
    it runs before any verifier (item 29b).
    """
    if att.type != ATTESTATION_TYPE:
        return False
    props = att.data.get("properties") or {}
    if props.get("kind") not in (KIND_QUORUM_UPDATE, KIND_QUORUM_PUBLISH):
        return False
    return (
        _normalize_hash(att.data.get("attesting")) == quorum_id
        and _normalize_hash(att.data.get("attested")) == quorum_id
    )


def judging_set_for_own_event(
    att: Entity, ctx: HandlerContext, *, quorum_id: bytes,
    as_of: int | None = None,
) -> JudgingSet | None:
    """The set entitled to judge ``att``, per companion items 29a and 41.

    > *"A successor of update U is judged over U's `new_signers`/`new_threshold`
    > … A first update is judged over the quorum entity."*

    §3.2's *"by the current effective quorum constituents (per
    `current_signer_set`)"* and §6.2's *"K-of-N from the current signer set"*
    are **replaced** by this, which is what §4.2's *"validated against the
    predecessor's signer set"* already said. Following the other two is what
    made item 26 recurse: the judge depended on its own verdict.

    ⭐ **A first PUBLISH is the one exception, and item 41 is where it comes
    from.** *"A first publish is not a statement about one of the quorum's own
    events: it is judged by item 26's other branch, `current_signer_set` at the
    reader's `as_of`, which §3.3 calls 'the current quorum constituents.'"*
    Item 29's *"a first `quorum-update` is judged over the quorum entity's own
    `signers`"* names **updates only** — and this function gave every
    no-`supersedes` statement the entity's set, so **once a quorum had been
    updated, `attestation:verify` refused every correctly signed first
    publish** (arch's §2a, found by reading py's source for DRAFT 13). It fails
    closed, which is why no row caught it.

    ⚠ **The return is item 41's triple**, so a publish's `signers` reach
    :func:`_verifies_over` marked *as written* and are not resolved a second
    time. `current_signer_set`'s answer is already resolved, so a first
    publish's judging set is `as_written` too.

    ⚠ **This is one function and not two on purpose.** It is both *"who may
    judge this"* (the verifier's question) and *"whose signatures may be kept"*
    (the keeper's, companion item 34) — and the keeper that answered the second
    separately is how a resolved/unresolved mismatch survived for rounds. One
    answer, two readers: `entity_handlers.attestation.entitled_signers_for`
    and :func:`process_quorum_attestation`.
    """
    if not is_quorum_own_event(att, quorum_id):
        return None

    # ⚠ **The `kind` test comes BEFORE the `supersedes` test, and the order is
    # the whole of DRAFT 14 here.** A *superseding* publish carries a
    # `supersedes`, so a function that branches on `supersedes` first answers
    # it with the predecessor's snapshot and never reaches the publish arm —
    # which is DRAFT 13's rule, and exactly the hole (A) the reviewer found.
    props = att.data.get("properties") or {}
    if props.get("kind") == KIND_QUORUM_PUBLISH:
        # ⛔ **A publish has NO single judging set as of DRAFT 14, and that is
        # item 41.** The verdict is a disjunction — *anchored* at the reader's
        # C, or *continuing* a chain that verifies — so there is no one set to
        # hand a caller, and returning either clause's set as *the* judge is
        # how DRAFT 13's hole worked: it judged a superseding publish over its
        # predecessor's snapshot **whether or not the predecessor verified**,
        # so a retired set could forge a first publish naming itself and then a
        # successor of it naming any set at all. A reader new to the quorum
        # rejected the forgery and accepted its child.
        #
        # ⚠ **Returning `None` here is deliberate and is not a fail-closed
        # fallback.** The question *"which single set judges this publish"* has
        # no answer, so the only honest reply is *ask the other function*:
        # :func:`publish_verifies` for the verdict, and
        # :func:`entitled_signer_keys_for_own_event` for the keeper's question,
        # which under item 41 is a **union** of two sets rather than either of
        # them. Both call sites are routed there, and this branch is what makes
        # a third call site fail loudly rather than quietly re-derive clause 2.
        return None

    supersedes = _normalize_hash(att.data.get("supersedes"))
    if supersedes is not None:
        # Item 42: from **bound state**, never from what the write carries.
        prev = _resolve_quorum_event(quorum_id, supersedes, ctx)
        if prev is None:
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
    return members, threshold, False


#: Sentinel for *"the anchor has not been computed on this call yet"*, so
#: `None` can mean *"computed, and there is no anchor"* — item 41 takes C
#: **once per top-level call** and a plain `None` default cannot express the
#: difference between *not yet asked* and *asked, no answer*.
_ANCHOR_UNSET = object()


def _publish_anchor(
    quorum_id: bytes, ctx: HandlerContext, *, as_of: int | None,
) -> JudgingSet | None:
    """C — `current_signer_set` at the reader's ``as_of`` — as a judging set.

    ``as_written`` is **True**: `current_signer_set` has already resolved every
    member through the quorum's mode, so these are keys. Resolving them again
    is item 39's failure, which empties every slot under `identity-resolved`.
    """
    try:
        members, threshold, _mode = current_signer_set(
            quorum_id, ctx, as_of=as_of,
        )
    except (
        IdentityResolverCycle,
        IdentityResolverMaxDepthExceeded,
        QuorumChainForked,
        QuorumResolverUnavailable,
        LookupError,
        ValueError,
    ):
        return None
    if not members or threshold <= 0:
        return None
    return members, threshold, True


def _predecessor_publish(
    pub: Entity, ctx: HandlerContext, *, quorum_id: bytes,
) -> Entity | None:
    """The **publish** ``pub`` supersedes, read from bound state (item 42).

    ⚠ **Clause 2 requires a publish and not merely an event.** Its signature
    test is *"K of that predecessor's `signers`/`threshold`, **as written**"*,
    which is the publish shape; a publish superseding an *update* is therefore
    not continuing anything, and verifies only if it is anchored. That is one
    of the ways DRAFT 14 is strictly narrower than DRAFT 13.
    """
    supersedes = _normalize_hash(pub.data.get("supersedes"))
    if supersedes is None:
        return None
    prev = _resolve_quorum_event(quorum_id, supersedes, ctx)
    if prev is None:
        return None
    if not is_quorum_own_event(prev, quorum_id):
        return None
    if (prev.data.get("properties") or {}).get("kind") != KIND_QUORUM_PUBLISH:
        return None
    return prev


def publish_verifies(
    pub: Entity,
    ctx: HandlerContext,
    *,
    quorum_id: bytes,
    as_of: int | None = None,
    _on_path: frozenset[bytes] = frozenset(),
    _anchor: Any = _ANCHOR_UNSET,
) -> bool:
    """Does ``pub`` verify as ``quorum_id``'s publish — companion item 41
    (DRAFT 14)?

    > *"Let C be `current_signer_set` at the reader's `as_of`. A publish P
    > verifies when one of these holds, and in no other case:*
    > 1. *P is **anchored**. Its `signers`, as a set, and its `threshold` equal
    >    C's, and K of C sign it. This holds for a first publish and a
    >    superseding one alike.*
    > 2. *P **continues** a verifying chain. P supersedes a publish that
    >    verifies and that the quorum has not revoked (item 33), and K of that
    >    predecessor's `signers` and `threshold`, as written, sign it."*

    ⛔ **This replaces DRAFT 13's single-set answer, and the replacement closes
    a takeover DRAFT 13 was open to that nobody in the cohort reported.** DRAFT
    13 judged a superseding publish over its predecessor's snapshot *whether or
    not the predecessor verified*, so a retired set whose keys leaked could
    forge a first publish naming itself and then a successor of it naming any
    set at all: a reader new to the quorum rejects the forged parent (it is not
    C) and **accepts the child**, because the forged parent's snapshot signed
    it. The fix is the four words *"a publish that verifies"* in clause 2, and
    it is the one wire verdict that changes this round.

    ⚠ **Clause 1 requires C's SIGNATURES and not only C's fields** — the
    reviewer's hole (A). A retired set can write a successor that names C
    perfectly and carries its own `published_handle` and consumer keys, which
    is the payload a contact caches; matching C's fields without C's signatures
    hands that payload to every reader. So the comparison admits a publish to
    clause 1 and `_verifies_over` decides it.

    ⚠ **The declined alternative was *"any set the verified chain put in
    effect"***, and it was declined because a replaced set can claim any moment
    and any chain position with nothing a reader holds to contradict it: a
    takeover where C has not published, and a permanent fork where it has.

    ⭐ **The recursion is bounded and C is taken once.** `supersedes` is a
    content hash, `_on_path` cuts a cycle, and `_anchor` carries C down the
    chain so a chain of N publishes resolves the current set once rather than N
    times — which matters because resolution is itself depth-bounded (item 29).
    """
    if not is_quorum_own_event(pub, quorum_id):
        return False
    if (pub.data.get("properties") or {}).get("kind") != KIND_QUORUM_PUBLISH:
        return False
    own = _set_in_effect(pub)
    if own is None:
        return False  # carries no usable snapshot

    if _anchor is _ANCHOR_UNSET:
        _anchor = _publish_anchor(quorum_id, ctx, as_of=as_of)

    # --- clause 1: anchored -------------------------------------------------
    if _anchor is not None:
        c_members, c_threshold, _ = _anchor
        if set(own[0]) == set(c_members) and own[1] == c_threshold:
            # Order and repetition carry nothing: K-of-N counts each signer
            # once (§4.1), so the comparison is over SETS. go's ordered
            # `signerSetsEqual` refused a permutation of the same set.
            if _verifies_over(
                pub, ctx, (c_members, c_threshold, True),
                quorum_id=quorum_id, as_of=as_of,
            ):
                return True

    # --- clause 2: continuing -----------------------------------------------
    prev = _predecessor_publish(pub, ctx, quorum_id=quorum_id)
    if prev is None:
        return False
    prev_hash = prev.compute_hash()
    if prev_hash in _on_path:
        return False  # a `supersedes` cycle continues nothing
    if not publish_verifies(
        prev, ctx, quorum_id=quorum_id, as_of=as_of,
        _on_path=_on_path | {pub.compute_hash()}, _anchor=_anchor,
    ):
        return False
    now = as_of if as_of is not None else _now_ms()
    if not _in_effect(prev, ctx, quorum_id=quorum_id, now=now):
        return False  # item 33: the quorum has revoked it
    prev_set = _set_in_effect(prev)
    if prev_set is None:
        return False
    return _verifies_over(
        pub, ctx, prev_set, quorum_id=quorum_id, as_of=as_of,
    )


def publish_chain_head(
    quorum_id: bytes,
    ctx: HandlerContext,
    *,
    as_of: int | None = None,
) -> Entity | None:
    """The head of ``quorum_id``'s publish chain — item 41.

    > *"**The head** is a verifying publish that no verifying publish
    > supersedes. … **More than one head is a fork of the publish chain, and it
    > determines nothing**, whether or not the heads name the same set and
    > whether or not they are first publishes."*

    Returns ``None`` both when nothing verifies and when more than one head
    does. ⚠ **A fork answers `None` rather than raising**, unlike the update
    chain's `QuorumChainForked`: item 41's words are *determines nothing*, and
    the one reader of this (item 46's seeding contact) wants *do not seed*, not
    a refusal to propagate. The update chain raises because a write op on a
    forked chain is a refusal the caller must act on (item 38).

    ⚠ **The fork rule fires on two HEADS, not on two different sets** — the
    reviewer's hole (B). The first form of the rule compared what the heads
    named, so two heads naming the same set read as agreement.

    ⛔ **Companion item 50 `[MUST]`: a REVOKED publish still verifies, and it
    is not a head.** This was go's reading, ruled in as a security gap: a
    revoked publish could seed a fresh contact, because *verifying* and *being
    the quorum's current statement* are different questions and only the first
    was asked here. Three consequences, and the second is the one a naive fix
    gets wrong:

    - *"If the only candidate is revoked, the chain has no head and seeds
      nothing."*
    - *"A publish superseded by a revoked one **stays superseded** and does not
      become the head again."* So the supersession set is computed over every
      **verifying** publish, revoked ones included — dropping a revoked publish
      before that step would revive its predecessor, which is the
      predecessor-revival shape item 33 already ruled against one layer down.
    - *"A later publish that continues the revoked one's predecessor is the
      head, not a fork, because the revoked one is not a head."* That falls out
      of removing revoked publishes from the head set **after** supersession is
      computed, rather than from the candidate set before it.
    """
    publishes = [
        att for att in find_attestations_targeting(
            quorum_id,
            lambda a, _c: (a.data.get("properties") or {}).get("kind")
            == KIND_QUORUM_PUBLISH,
            ctx,
        )
        # Entitlement before any verifier (item 29b).
        if is_quorum_own_event(att, quorum_id)
    ]
    if not publishes:
        return None
    anchor = _publish_anchor(quorum_id, ctx, as_of=as_of)
    verifying = [
        p for p in publishes
        if publish_verifies(
            p, ctx, quorum_id=quorum_id, as_of=as_of, _anchor=anchor,
        )
    ]
    # Supersession is computed over EVERY verifying publish, revoked ones
    # included (item 50, second bullet above).
    superseded = {
        h for h in (
            _normalize_hash(p.data.get("supersedes")) for p in verifying
        ) if h is not None
    }
    stamp = as_of if as_of is not None else _now_ms()
    heads = [
        p for p in verifying
        if p.compute_hash() not in superseded
        and not event_is_revoked_by_its_own_set(
            p, ctx, quorum_id=quorum_id, now=stamp,
        )
    ]
    if len(heads) != 1:
        if len(heads) > 1:
            logger.warning(
                "publish chain of %s has %d heads — it determines nothing "
                "(companion item 41)", quorum_id.hex()[:16], len(heads),
            )
        return None
    return heads[0]


def publish_chain_links_back_to(
    pub: Entity,
    cached: Entity,
    ctx: HandlerContext,
    *,
    quorum_id: bytes,
) -> bool:
    """Does ``pub``'s `supersedes` chain run back to ``cached``, every link
    verifying K-of-N over its predecessor's `signers`/`threshold` **as
    written** (§3.3's continuity)? Companion item 46's *moves along its chain*.

    IDENTITY §6.3's contacts cache is the one reader: *"With an entry, an
    arriving publish replaces it only if its `supersedes` chain runs back to
    the cached publish."*

    ⚠ **Agreement with the contact's current set never replaces an entry** —
    the reviewer's hole (D). A contact's current set is whatever state reached
    it, so an anchor that a stale read can overwrite turns a stale acceptance
    into a permanent one. This walk is therefore the only way an entry moves,
    and **it never consults `current_signer_set`** — which is also what lets a
    contact holding the publish and not the chain run it at all.
    """
    cached_hash = cached.compute_hash()
    seen: set[bytes] = set()
    cursor = pub
    while True:
        h = cursor.compute_hash()
        if h == cached_hash:
            return True
        if h in seen:
            return False  # a `supersedes` cycle links back to nothing
        seen.add(h)
        prev = _predecessor_publish(cursor, ctx, quorum_id=quorum_id)
        if prev is None:
            return False
        prev_set = _set_in_effect(prev)
        if prev_set is None:
            return False
        if not _verifies_over(
            cursor, ctx, prev_set, quorum_id=quorum_id, as_of=None,
        ):
            return False  # this link does not verify, so the chain is cut
        cursor = prev


def entitled_signer_keys_for_own_event(
    att: Entity,
    ctx: HandlerContext,
    *,
    quorum_id: bytes,
) -> list[bytes] | None:
    """The KEEPER's answer for one of a quorum's own events — item 34 with item
    41's publish rule. Keys, resolved; ``None`` when it cannot be determined.

    > *"Item 34's keeper keeps, for a superseding publish, the signatures of
    > the predecessor's `signers` as written, and **for any publish that names
    > C, C's as well**."* (item 41, *Who reads it*)

    ⭐ **For a publish this is a UNION, and that is why it is not
    :func:`judging_set_for_own_event`.** Item 41 made the verdict a disjunction
    of two clauses, so the signatures a reader will later need are the ones
    *either* clause can use. A keeper that kept only clause 2's set would drop
    C's signatures on a republish — and §3.3's republish after an update is
    signed by **both** the old snapshot (the link) and C (the anchor), so
    dropping either half leaves a publish that verifies at this peer and at no
    other. ⚠ That failure is a **silence**: the signature ends with the
    request, and the next reader finds nothing.

    ⚠ **A union is safe here where it would be wrong for the verifier.** The
    keeper's bound is *who may a creating operation keep for* — the entitled
    parties — and `keep` still verifies every signature it stores. The
    verifier's question is *is K-of-N satisfied*, and a union with one
    threshold would let signers of two different sets be counted together,
    which is why :func:`publish_verifies` evaluates the clauses separately.
    """
    if not is_quorum_own_event(att, quorum_id):
        return None
    props = att.data.get("properties") or {}

    if props.get("kind") == KIND_QUORUM_PUBLISH:
        keys: list[bytes] = []

        def _add(members: Iterable[bytes]) -> None:
            for m in members:
                if m not in keys:
                    keys.append(m)

        prev = _predecessor_publish(att, ctx, quorum_id=quorum_id)
        if prev is not None:
            prev_set = _set_in_effect(prev)
            if prev_set is not None:
                _add(prev_set[0])  # as written — already keys
        own = _set_in_effect(att)
        anchor = _publish_anchor(quorum_id, ctx, as_of=None)
        if anchor is not None and own is not None:
            # *"for any publish that names C"* — the fields, not the verdict:
            # the keeper runs **before** anything verifies, so it cannot ask
            # whether clause 1 holds. Naming C is the test it can make, and
            # keeping for a set that turns out not to have signed costs
            # nothing — `keep` stores only signatures that verify.
            if set(own[0]) == set(anchor[0]) and own[1] == anchor[1]:
                _add(anchor[0])
        return keys or None

    judging = judging_set_for_own_event(att, ctx, quorum_id=quorum_id)
    if judging is None:
        return None
    members, _threshold, as_written = judging
    if as_written:
        return list(members)
    return list(resolve_member_set(quorum_id, members, ctx))


def verifies_over_own_set(
    att: Entity, ctx: HandlerContext, *, quorum_id: bytes,
    as_of: int | None = None,
) -> bool:
    """Is ``att``, one of ``quorum_id``'s own events, verified over the set
    item 26 entitles — **without walking**?

    Companion item 43 (informative; the rule is item 26's): *"That verifier
    judges a successor of one of the quorum's own events over the set that
    event puts in effect, read from its fields (item 29), and never calls
    `current_signer_set`. So the predicate answers the same inside the walk and
    outside it. A verifier that judges such a successor over
    `current_signer_set` does not conform to item 26."*

    ⛔ **This exists because `attestation.verified_as_party` did exactly that**,
    so `attestation:verify` of a quorum's own event and the walk gave **two
    answers for one chain** (arch's §2b). It is also why
    `quorum_chain_of_three_walked_to_its_head` could not discriminate here: the
    re-entry the DRAFT 12 module records was this verifier going back into the
    walk, and `_VERIFYING`'s fallback then judged a quorum — which holds no key
    — by the single-signature form, so no successor was ever admissible.
    """
    # Item 41: a publish's verdict is the two-clause rule, not a single set.
    if (att.data.get("properties") or {}).get("kind") == KIND_QUORUM_PUBLISH:
        return publish_verifies(att, ctx, quorum_id=quorum_id, as_of=as_of)
    judging = judging_set_for_own_event(
        att, ctx, quorum_id=quorum_id, as_of=as_of,
    )
    if judging is None:
        return False
    return _verifies_over(att, ctx, judging, quorum_id=quorum_id, as_of=as_of)


def _require_path_matches(
    ctx: HandlerContext, expected_path: str,
) -> dict[str, Any] | None:
    """Per SI-7/SI-22: a substrate quorum op MUST receive a resource target,
    and it MUST name ``expected_path``. Returns an error response or None.

    §6's *Path-as-resource*: *"The operation's resource targets the tree
    binding location."* **Item 44 settles what that path is for each
    operation**, and the rule it states is *"an operation's resource names a
    path the caller can compute before the call"*:

    - **`:create`** — `system/quorum/{hex(quorum_id)}`, the entity's own
      binding location, as landed. The `quorum_id` is the entity's hash, which
      the caller's own params determine.
    - **`:update` / `:publish`** — `system/quorum/{hex(params.quorum_id)}`,
      the **subject** the operation acts on. The event binds one segment below
      it at a path containing the hash of an attestation that does not exist
      yet, which no caller can name; that derived path is authorized
      separately, as the caller's access, by :func:`_authorize_event_binding`.

    ⭐ **The comparison on `:update`/`:publish` is new in DRAFT 14, and all
    three implementations were *"required, not compared"* before it.** *"The
    subject is the effective set (core §6.8). A handler that acts on quorum Q
    while the resource names Q′ acts on a subject dispatch never
    authorized."* It adds exactly one refusal.

    ⚠ **This seat's own fixtures sent the EVENT path**, through two helpers
    whose docstring said *"mirror the handler's canonicalization to pre-compute
    the path callers must pass"* — which is the construction item 44 says a
    caller cannot be asked to reproduce. go's `quorum_update` row did the same
    thing. Both helpers are deleted rather than corrected: the path a caller
    passes is now the one it already holds.
    """
    rt, _err = _require_single_resource_target(
        ctx, "substrate quorum op requires a resource target (V7 §3.2)",
    )
    if _err is not None:
        return _err
    rt_norm = ctx.emit_pathway.entity_tree.normalize_uri(rt)
    ep_norm = ctx.emit_pathway.entity_tree.normalize_uri(expected_path)
    if rt_norm != ep_norm:
        return _error(
            400, "invalid_request",
            f"resource target {rt!r} does not match canonical path {expected_path!r}",
        )
    return None


def _authorize_event_binding(
    ctx: HandlerContext, event_path: str, *, operation: str,
) -> dict[str, Any] | None:
    """`:update` and `:publish` bind at a path the HANDLER derives, so the
    resource target is required and **not compared**, and the caller's
    authority over the derived path is checked here instead.

    ⛔ **Comparing it refused every wire `publish`, and the cohort's answer is
    rust's.** §6.3's event binds at `system/quorum/{hex(q)}/event/{hex(att)}`
    (§7) — a path that contains **the hash of the attestation the handler is
    about to author**. A caller can only name it by reproducing
    `make_attestation` byte for byte, defaults included; go's validator and
    rust's own SDK both name the **quorum's** path, and that is the form the
    operation's own `params` already carry a `quorum_id` for. So three of go's
    DRAFT 13 rows answered `400` here for a target that is the only one a
    caller can construct, and the row that had passed —
    `quorum_fork_answer_on_the_wire` — passed only because a fork refuses
    before this check.

    ⚠ **Dropping the comparison without this check would be a fail-open**, and
    that is the whole reason this function exists rather than a deleted line.
    The dispatcher authorized `resource.targets`, which is the quorum's path;
    the write lands at the event path, which **dispatch never saw**. §6.8 row 1
    is the rule for a path a handler is about to touch in service of a
    caller's request, and :meth:`HandlerContext.check_caller_permission` is its
    site. Without it a caller authorized for `system/quorum/{q}` alone would
    cause a write one segment below it.

    ⭐ **rust reached the same answer independently, and theirs was worse than
    a refusal**: rust bound the event *at* `resource.targets[0]`, so the event
    **replaced the quorum entity**, `is_quorum_id` turned false, and nothing
    verified as Q again. Same two rows found it. ⚠ **And rust then had to
    declare a serve bound on the quorum handler**, because with none its §6.8
    ceiling is the empty own grant and row 1 admits nothing — their first build
    refused every wire `update` and `publish`. That trap is not reachable here
    (§6.2's default self-grant is `/*/*`), which is a difference in the two
    substrates and not in the rule.

    ⚠ **The peer acting as ITSELF is exempt, which is rust's `peer_root` and
    S-15's *"not at a caller's request"*.** §6.8 row 1 is about *"a path the
    handler is about to touch in service of the CALLER's request"*; startup,
    local configuration and an in-process sub-dispatch present no capability,
    and there is no caller whose authority could be the bound. The test is the
    same one `register` and `configure` use for S-15 — *was a capability
    presented at all*, never *does it decode* (go `-20-c` §3 item 4) — so the
    sites cannot drift. ⛔ **Without it this
    check refuses every in-process `update` and `publish`**, which is how
    rust's first build read, and the refusal would be `403 capability_denied`
    with no caller to deny.
    """
    if not _at_a_callers_request(ctx):
        return None
    # ⚠ **The OPERATION the caller invoked, not `"put"`.** §6.3's dimension-2
    # check is against the operation the caller's grant names — `publish` or
    # `update` — and a quorum grant has no reason to name `put`. Asking for
    # `put` refused go's gate at `403 capability_denied` on three rows and on
    # two other rows' fixtures, which is the same shape as the `400` it
    # replaced: *a check on the right path with the wrong verb*. rust passes
    # `ctx.operation` at the same site.
    if not ctx.check_caller_permission(operation, event_path):
        return _error(
            403, "capability_denied",
            f"the caller's capability does not cover the event binding at "
            f"{event_path!r}, which this operation derives rather than taking "
            f"from the resource target (§6.8 row 1)",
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
        return _error(400, "invalid_request", "signers must be a non-empty list")
    signers: list[bytes] = []
    for s in raw_signers:
        norm = _normalize_hash(s)
        if norm is None:
            return _error(400, "invalid_request", "signers must be hashes")
        signers.append(norm)

    threshold = data.get("threshold")
    if not isinstance(threshold, int) or threshold <= 0:
        return _error(400, "invalid_request", "threshold must be a positive integer")
    if threshold > len(signers):
        return _error(
            400, "invalid_request",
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

    # ⭐ **Item 45: the quorum entity's path is checked in QUORUM's OWN frame,
    # whoever is serving.** Invoked directly this is the same question dispatch
    # just answered, and it costs a redundant check; invoked **by composition**
    # from `system/identity:create_quorum` it is the whole of item 45. Arch:
    # *"IDENTITY's surface is a route to QUORUM's authority, not a second grant
    # of it. Otherwise a grant on an IDENTITY operation would create quorums
    # that QUORUM's own grants do not reach."* The frame is named explicitly
    # rather than taken from `ctx.handler_pattern`, which under composition is
    # `system/identity` — go shipped that reading and arch corrected it.
    err = _check_caller_path_in(
        ctx, path,
        handler_pattern=QUORUM_HANDLER_PATTERN, operation=_OP_CREATE,
        what="the quorum entity it is about to bind",
    )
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
        return _error(400, "invalid_request", "quorum_id is required")
    if _resolve_quorum_entity(quorum_id, ctx) is None:
        return _error(404, "quorum_not_found", "quorum entity not bound at canonical path")

    raw_new = data.get("new_signers")
    if not isinstance(raw_new, list) or not raw_new:
        return _error(400, "invalid_request", "new_signers must be a non-empty list")
    new_signers: list[bytes] = []
    for s in raw_new:
        norm = _normalize_hash(s)
        if norm is None:
            return _error(400, "invalid_request", "new_signers must be hashes")
        new_signers.append(norm)

    new_threshold = data.get("new_threshold")
    if not isinstance(new_threshold, int) or new_threshold <= 0:
        return _error(400, "invalid_request", "new_threshold must be positive integer")
    if new_threshold > len(new_signers):
        return _error(
            400, "invalid_request",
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

    # Item 44: the resource names the SUBJECT — the quorum's own path — and
    # the comparison is what makes the subject dispatch authorized the same as
    # the one this handler acts on. The event binds one segment below it at a
    # path the handler derives, authorized next as the caller's access.
    err = _require_path_matches(ctx, quorum_entity_path(quorum_id))
    if err is not None:
        return err
    err = _authorize_event_binding(ctx, path, operation=_OP_UPDATE)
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
        return _error(400, "invalid_request", "quorum_id is required")
    if _resolve_quorum_entity(quorum_id, ctx) is None:
        return _error(404, "quorum_not_found", "quorum entity not bound at canonical path")

    raw_signers = data.get("signers")
    if not isinstance(raw_signers, list) or not raw_signers:
        return _error(400, "invalid_request", "signers must be a non-empty list")
    signers: list[bytes] = []
    for s in raw_signers:
        norm = _normalize_hash(s)
        if norm is None:
            return _error(400, "invalid_request", "signers must be hashes")
        signers.append(norm)

    threshold = data.get("threshold")
    if not isinstance(threshold, int) or threshold <= 0:
        return _error(400, "invalid_request", "threshold must be positive integer")

    supersedes = _normalize_hash(data.get("supersedes")) if data.get("supersedes") is not None else None

    if supersedes is None:
        # ⭐ **The initial publish compares with `current_signer_set`'s
        # resolved answer, AS A SET, with an equal threshold** — companion
        # item 41 `[MUST]`. *"Order and repetition carry nothing, because
        # K-of-N counts each signer once (§4.1)."* This seat compared sets
        # already, which arch's §4 column reads as *check*; go's
        # `signerSetsEqual` was ordered and refused a permutation of the same
        # set, which is the rework item 41 asks of go.
        #
        # ⛔ **And the MISMATCH's code moved, with every other 400 this
        # handler emits** — item 38: *"Every other refusal QUORUM's operations
        # answer carries its status's default code (core §3.3, default-code
        # force), until a row is added here."* QUORUM's §6.6 table has exactly
        # one row, `409 quorum_chain_forked`, and §5.3.1 names
        # `quorum_resolver_unavailable`. Everything else at 400 — twelve
        # `invalid_params`, `publish_mismatch`, `current_signer_set_failed`,
        # `resource_target_mismatch`, `quorum_invalid` — was an **undefined
        # spelling**, which §3.3 makes non-conformant.
        #
        # ⚠ **Moving `publish_mismatch` alone would NOT have satisfied it**,
        # and that is the sentence to carry: *"the unit of conformance is the
        # code slot — the set of `code` values an implementation emits at a
        # given status — and never a single spelling, so retiring one synonym
        # while a second remains in the same slot does not satisfy it."* Arch's
        # §4 asked for the one spelling; the rule asks for the slot.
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
            return _error(400, "invalid_request", str(e))
        if (
            current_threshold != threshold
            or set(current_signers) != set(signers)
        ):
            return _error(
                400, "invalid_request",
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

    # Item 44: the resource names the SUBJECT — the quorum's own path. See
    # `_require_path_matches` for why this comparison is new in DRAFT 14.
    err = _require_path_matches(ctx, quorum_entity_path(quorum_id))
    if err is not None:
        return err
    err = _authorize_event_binding(ctx, path, operation=_OP_PUBLISH)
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
        return _error(400, "invalid_request", "entity_hash and quorum_id are required")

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
        # ⭐ **`:verify` answers this as a READ, not a refusal** — companion
        # item 47 `[MUST]`: *"`:verify` answers it as a read, the way it
        # answers a fork (item 38): `200 {valid: false, signed_by: [], reason:
        # "quorum_resolver_unavailable"}`, the second value of `reason`,
        # because no set is determined."*
        #
        # ⛔ **This seat answered `400` here, and go's gate measured it.** The
        # 400 is right for `:update`/`:publish`, which *need* the set to act —
        # and item 47 keeps it there, in QUORUM's table. `:verify` is the one
        # operation whose whole answer is *does this verify*, and *"no set is
        # determined"* is an answer to that question rather than a reason not
        # to answer. Two operations, two answers, one condition — exactly as
        # for `quorum_chain_forked` above, and this is the second instance of
        # that shape, which is what makes it a pattern rather than a carve-out.
        logger.warning(
            "quorum:verify with no resolver for the mode answers "
            "valid=false: %s", e,
        )
        return _ok(
            "system/quorum/verify-result",
            {
                "valid": False,
                "signed_by": [],
                "reason": "quorum_resolver_unavailable",
                "mode_name": e.mode_name,
                "available_modes": e.available_modes,
            },
        )
    except LookupError as e:
        return _error(404, "quorum_not_found", str(e))
    except ValueError as e:
        return _error(400, "invalid_request", str(e))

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
    "JudgingSet",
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
    # Items 29a, 41 and 43 — one answer to *"who may judge this event"*, read
    # by the verifier and by the keeper alike.
    "is_quorum_own_event",
    "judging_set_for_own_event",
    "verifies_over_own_set",
    # Item 33's finality, asked by IDENTITY for item 50's dead cache entry.
    "event_is_revoked_by_its_own_set",
    # Handler
    "quorum_handler",
]
