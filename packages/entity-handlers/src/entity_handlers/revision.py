"""System revision handler for version control operations.

Per EXTENSION-REVISION v2.1 and PROPOSAL-STRUCTURAL-VERSION-ENTRIES v4,
the revision handler provides Git-like versioning with content-addressed
tries and structural version entries.

Key design:
- Version entries are structural: {root, parents} only (no metadata)
- Parents are sorted by binary hash bytes
- Snapshots use content-addressed tries (system/tree/snapshot/node)
- No LWW merge strategy (timestamps not in version entries)
- Oscillation detection prevents merge cycles
- Merge ordering modes: deterministic (default), caller-perspective
- fetch-entities for incremental trie retrieval

Operations (17 total):
  Core (MUST):  commit, log, status, merge, resolve, find-ancestor, diff
  Convenience:  branch, checkout, tag, cherry-pick, revert, pull
  Transfer:     fetch, fetch-entities, fetch-diff, push
"""

from __future__ import annotations

import logging
import weakref
from collections import deque
from collections.abc import Callable, Iterable
from contextlib import contextmanager
from dataclasses import dataclass
from dataclasses import field as _field
from enum import Enum
from typing import TYPE_CHECKING, Any

from entity_core.handlers.context import HandlerContext, no_authority, peer_own_act
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitContext
from entity_core.storage.own_code import own_code_pathway, real_pathway
from entity_core.storage.trie import (
    TRIE_NODE_TYPE,
    IncompleteWalk,
    build_trie,
    collect_all_bindings,
    collect_trie_entities_except,
    collect_trie_hashes,
    trie_diff,
)
from entity_core.types.deletion_marker import (
    deletion_marker_hash,
    is_deletion_marker,
)
from entity_core.utils.ecf import (
    ALG_ECFV1_SHA256,
    compute_ecf_hash,
    ecf_encode,
    get_hash_digest,
    hash_to_display,
    is_zero_hash,
)
from entity_handlers import _frame_budget
from entity_handlers._chain_proof import effect_at, keep_callers_chain, retain_while_bound
from entity_handlers._common import caller_authority_refusal, incomplete_walk_response
from entity_handlers.manifest import error_response as _error_response
from entity_handlers.root_tracker import resolve_prefix

if TYPE_CHECKING:
    from entity_core.storage.emit import ChangeEvent, EmitPathway
    from entity_core.storage.entity_tree import EntityTree

logger = logging.getLogger(__name__)

REVISION_HANDLER_PATTERN = "system/revision"

# Version entry entity type (structural: root + sorted parents only)
VERSION_ENTRY_TYPE = "system/revision/entry"

# Conflict entity type
CONFLICT_TYPE = "system/revision/conflict"


def _pf() -> Any:
    """The per-file merge (`revision_perfile`), which imports this module."""
    from entity_handlers import revision_perfile

    return revision_perfile


def _perfile(emit: Any) -> bool:
    """Whether the peer whose pathway this is runs the per-file merge — a
    switch, off on every peer not built with `RevisionPerFileExtension`."""
    return _pf().enabled(emit)


# =============================================================================
# Data Types
# =============================================================================


class VersionRelationship(Enum):
    """Relationship between two versions."""

    IN_SYNC = "in_sync"
    AHEAD = "ahead"
    BEHIND = "behind"
    DIVERGED = "diverged"


# =============================================================================
# Storage Path Helpers
# =============================================================================


def _compute_prefix_hash(ctx: HandlerContext, prefix: str) -> str:
    """Compute hash-addressed prefix segment per §3.1.

    Returns 66-char hex string: hex(content_hash("system/tree/path", absolute_prefix)).
    """
    tree = ctx.emit_pathway.entity_tree
    absolute = resolve_prefix(prefix, tree.local_peer_id)
    h = compute_ecf_hash({"type": "system/tree/path", "data": absolute})
    return h.hex()


def _head_path(ph: str) -> str:
    return f"system/revision/{ph}/head"


def _branch_path(ph: str, name: str) -> str:
    return f"system/revision/{ph}/branches/{name}"


def _active_branch_path(ph: str) -> str:
    return f"system/revision/{ph}/active-branch"


def _tag_path(ph: str, name: str) -> str:
    return f"system/revision/{ph}/tags/{name}"


def _conflict_path(ph: str, path: str) -> str:
    return f"system/revision/{ph}/conflicts/{path}"


def _remote_head_path(ph: str, peer_id: str) -> str:
    """`system/revision/{H}/remotes/{peer_id}` (§3.1's table; A-67 §13.1's
    `fetch` row: *"`fetch` writes `system/revision/{H}/remotes/{peer_id}`"*).

    The segment is the peer-id the operation's `remote` names, as given. This
    said *"lowercase hex of the remote peer's `system/peer` content_hash"*
    (a V7 v7.64 path-encoding note) while nothing here wrote the reference at
    all; the first writer follows §3.1 and the ruling, as go does
    (`remotePath(ph, params.Remote)`). The bound value is the version hash
    itself, unwrapped — the form `status` has always read it in."""
    return f"system/revision/{ph}/remotes/{peer_id}"


def _config_path_for_prefix(ph: str) -> str:
    return f"system/revision/{ph}/config"


# =============================================================================
# Auto-version config validation (PROPOSAL-REVISION-AUTO-VERSION-FIX §6.1, §6D)
# =============================================================================

# Required excludes when auto_version: true and the tracked prefix encompasses
# engine-owned paths. Enumerated per §4 "Reentrancy" (MUST) and §6D.4.
REQUIRED_EXCLUDE_PATHS: tuple[str, ...] = (
    "system/revision/",
    "system/tree/root/",
    "system/tree/tracking-config/",
    "system/history/",
    "system/clock/",
)


def _required_subtree_in_frame(prefix_abs: str, required_abs: str) -> str | None:
    """Where the required subtree ``required_abs`` sits in the frame of the
    prefix ``prefix_abs`` — the prefix-relative subject §2.4's ``glob_match``
    runs on (H-6 rule 2).

    Both are absolute and end with ``/``. ``None`` when the prefix does not
    encompass the subtree. ``""`` when the prefix IS the subtree or lies
    inside it, so that only ``*`` covers it.

    ⛔ **SA-PY-120, ruled by H-6.** This judged a prefix in "the local frame",
    which read ``/`` as this peer's root. But under ``/`` a local history write
    has the subject ``{local}/system/history/x`` — every address begins with a
    peer id — so ``system/history/*`` and §6.1's ``system/*`` shorthand cover
    nothing there. The version-root builder already used that subject, so a
    ``/`` config the validator accepted versioned the engine's own writes:
    one config, two frames. Now there is one frame, the prefix's.
    """
    if required_abs.startswith(prefix_abs):
        return required_abs[len(prefix_abs):]
    if prefix_abs.startswith(required_abs):
        return ""
    return None


def _exclude_covers(exclude_patterns: list[str], required_path: str) -> bool:
    """True if the exclude list actually keeps everything under `required_path`
    out of the versioned bindings, **under §2.4's four forms**.

    Only two of the four forms can cover a subtree: form 1 (`*`) and form 2
    (`<literal>/*`, which crosses `/` at any depth). Form 3 is a suffix and
    form 4 is exact, so neither can.

    Until the four-forms ruling this accepted `"system/revision/**"` *and*
    `"system/revision/"`. Both are now wrong in the same direction and it
    matters: `**` no longer parses (V6 refuses it at write), and the bare
    trailing-slash spelling is a **form-4 exact** pattern that excludes the
    single path `system/revision/` and nothing beneath it. Keeping the old
    leniency would let V2 pass a config whose reentrancy exclusion does not
    exclude — the self-feeding loop §6.1 exists to prevent, admitted by the
    check written to forbid it.

    ``required_path`` is in the PREFIX's frame (:func:`_required_subtree_in_frame`);
    ``""`` is the whole prefix, which only form 1 covers.
    """
    if "*" in exclude_patterns:
        return True
    if not required_path:
        return False
    req = required_path.rstrip("/") + "/"
    for pat in exclude_patterns:
        if pat.endswith("/*") and req.startswith(pat[:-1]):
            return True
    return False


# Per EXTENSION-REVISION v3.1 §2.3 Amendment 4 (deletion_resolution).
# Default — silently drops the DELETE signal in concurrent delete-vs-edit.
# Recommended for collaborative-edit workflows.
DELETION_RESOLUTION_DEFAULT = "preserve-on-conflict"
DELETION_RESOLUTION_VALID = (
    "preserve-on-conflict",
    "deletion-wins",
    "three-way-fallthrough",
    "deterministic",
)
# v3.1 §2.3 Amendment 4 §217–219: rejected at config-write time.
# `keep-both` is meaningless when one side is a deletion; `lww` requires
# commit metadata canonical deletion markers do not carry.
DELETION_RESOLUTION_REJECTED = ("lww", "keep-both")

# §2.3 `[corrected v3.9]` — custom merge dispatch is a SENTINEL plus a
# companion field, NOT "any path string as the strategy value". That second
# reading is retracted: §5.2's `apply_strategy(strategy, …, handler_path)`
# takes the two as separate arguments and branches on this literal, and it is
# the only reading compatible with §2.3's write-time strategy-rejection
# contract, which cannot exist over a value set admitting any path string.
MERGE_STRATEGY_HANDLER = "handler"


def validate_merge_config(config_data: dict[str, Any]) -> list[str]:
    """Validate a `system/revision/merge-config` entity's data.

    Per EXTENSION-REVISION v3.1 §2.3 (Amendment 4):
    `deletion_resolution`, when present, MUST be one of
    ``preserve-on-conflict`` (default), ``deletion-wins``,
    ``three-way-fallthrough``, or ``deterministic``. Implementations
    MUST reject ``lww`` and ``keep-both`` with ``invalid_strategy`` at
    config-write time. Callers writing merge-config entities via
    ``tree:put`` SHOULD invoke this validator first; ``_find_merge_strategy``
    additionally guards at read time so a non-conforming entity that
    bypassed write-time validation cannot drive merge classification.

    Also per §2.3 `[corrected v3.9]`: ``strategy: "handler"`` is a
    SENTINEL, and the handler path travels in the companion ``handler``
    field. A config carrying the sentinel with no companion path can
    never dispatch — there is nothing to dispatch to — so it is refused
    here rather than surfacing later, at merge time, on some unrelated
    path. §4.4.18's pseudocode defers "other field-shape validation
    (strategy field, …) per §2.3" to this site; the rejection itself is
    read out of the sentinel's shape rather than pinned verbatim, and is
    routed to arch to make explicit (core-go found the same gap in their
    own tree and in rust's — it is a cohort item, not one repo's slip).

    Returns a list of validation errors; empty list means valid.
    """
    errors: list[str] = []

    strategy = config_data.get("strategy")
    if strategy == MERGE_STRATEGY_HANDLER:
        handler_path = config_data.get("handler")
        if not isinstance(handler_path, str) or not handler_path:
            errors.append(
                f"invalid_strategy: strategy={MERGE_STRATEGY_HANDLER!r} is a "
                "sentinel and REQUIRES the companion `handler` field naming "
                "the merge handler path (§2.3, corrected v3.9); a sentinel "
                "with no path can never dispatch"
            )

    dr = config_data.get("deletion_resolution")
    if dr is not None:
        if not isinstance(dr, str):
            errors.append(
                f"deletion_resolution must be a string; got {type(dr).__name__}"
            )
        elif dr in DELETION_RESOLUTION_REJECTED:
            errors.append(
                f"invalid_strategy: deletion_resolution={dr!r} is rejected "
                "(§2.3 Amendment 4); use three-way-fallthrough for "
                "keep-both-style conflict surfacing"
            )
        elif dr not in DELETION_RESOLUTION_VALID:
            errors.append(
                f"unknown deletion_resolution: {dr!r}; valid values: "
                + ", ".join(DELETION_RESOLUTION_VALID)
            )
    return errors


# =============================================================================
# FOLLOWING R-4: the merge base's rule record
# =============================================================================

#: Where a prefix binds its rule record: the trie-relative `.merge-rule`, at
#: the prefix's top level only. A deeper `.merge-rule` is an ordinary path
#: (FOLLOWING §4.3 item 1).
MERGE_RULE_PATH = ".merge-rule"
MERGE_RULE_TYPE = "system/revision/merge-rule"
#: §2.3's built-in table, the strategies a record entry may name. `lww` is
#: accepted and never resolves (v3.10): it falls to a conflict.
RULE_RECORD_STRATEGIES = ("three-way", "source-wins", "target-wins", "lww", "keep-both", "manual")


@dataclass(frozen=True)
class _RuleEntry:
    pattern: str
    strategy: str
    deletion_resolution: str | None


@dataclass(frozen=True)
class _RuleRecord:
    """A merge base's rule record as the merge reads it (FOLLOWING §4.3, §11.2,
    §13.1, Am. 5 §15). It arrives inside other peers' versions, so every
    field is validated here, at read, and one that does not validate is read
    as absent. A record whose `rules` is malformed is still a record: every
    path takes the default three-way, never peer-local config."""

    entries: tuple[_RuleEntry, ...] = ()
    keep_both_fields: list[str] | None = None
    keep_both_order: str | None = None
    keep_both_order_beside: str | None = None

    def _match(self, path: str) -> _RuleEntry | None:
        """First match wins (§4.3 item 1)."""
        for entry in self.entries:
            if _glob_match(entry.pattern, path):
                return entry
        return None

    def strategy_for(self, path: str) -> str:
        """Step 0's strategy: the first matching entry's, else the default
        three-way, never §5.1's per-type or per-path config (§4.3 item 2)."""
        entry = self._match(path)
        return entry.strategy if entry is not None else "three-way"

    def deletion_for(self, path: str) -> str:
        """A matching entry that names no `deletion_resolution` decides the
        path with §2.3's default; a later entry is never consulted (§13.1)."""
        entry = self._match(path)
        if entry is not None and entry.deletion_resolution is not None:
            return entry.deletion_resolution
        return DELETION_RESOLUTION_DEFAULT


class _RuleNotHeld:
    """The base binds a rule record this peer does not hold (§11.2): never
    skipped, since a rule that depended on what a peer happens to hold would
    split the merge."""


def _valid_beside(value: Any) -> str | None:
    """`keep_both_order_beside`, or ``None`` where it is not a clean relative
    path ending in `/`: no leading `/`, no empty, `.` or `..` segment, so the
    read never leaves the prefix (KEPT §3r.1 item 1)."""
    if not isinstance(value, str) or not value or value.startswith("/") or not value.endswith("/"):
        return None
    if any(seg in ("", ".", "..") for seg in value[:-1].split("/")):
        return None
    return value


def _parse_rule_entry(item: Any) -> _RuleEntry | None:
    """One entry, or ``None`` where it is skipped (§4.3 items 1 and 5, §11.2):
    not a map; a pattern or strategy absent, not text, or outside §2.4's and
    §2.3's grammar; ⛔ naming a handler, by the `handler` sentinel or by a
    `handler` member on any strategy (a record is data another party wrote
    into a shared history, and a handler path in it would dispatch at this
    peer under this peer's authority); or a `deletion_resolution` present and
    not one of §2.3's four values."""
    if not isinstance(item, dict) or "handler" in item:
        return None
    pattern, strategy = item.get("pattern"), item.get("strategy")
    if not isinstance(pattern, str) or not validate_exclude_pattern(pattern):
        return None
    if not isinstance(strategy, str) or strategy not in RULE_RECORD_STRATEGIES:
        return None
    dr = None
    if "deletion_resolution" in item:
        dr = item["deletion_resolution"]
        if not isinstance(dr, str) or dr not in DELETION_RESOLUTION_VALID:
            return None
    return _RuleEntry(pattern, strategy, dr)


def _parse_rule_record(data: Any) -> _RuleRecord:
    if not isinstance(data, dict):
        return _RuleRecord()
    rules = data.get("rules")
    entries = tuple(
        e for e in (_parse_rule_entry(i) for i in rules) if e is not None
    ) if isinstance(rules, list) else ()
    order = data.get("keep_both_order")
    return _RuleRecord(
        entries=entries,
        keep_both_fields=sorted(_keep_both_named(data.get("keep_both_fields")) or []) or None,
        keep_both_order=order if isinstance(order, str) and order else None,
        keep_both_order_beside=_valid_beside(data.get("keep_both_order_beside")),
    )


def _read_base_rule(
    cs: Any, base_bindings: dict[str, bytes],
) -> _RuleRecord | type[_RuleNotHeld] | None:
    """Step 0's record (FOLLOWING §4.3 item 2): ``None`` where the base binds
    none, binds a deletion marker there (§13.1), or binds an entity of another
    type; `_RuleNotHeld` where the bound entity is not held (§11.2)."""
    h = base_bindings.get(MERGE_RULE_PATH)
    if h is None or is_deletion_marker(h):
        return None
    entity = cs.get(h)
    if entity is None:
        return _RuleNotHeld
    if entity.type != MERGE_RULE_TYPE:
        return None
    return _parse_rule_record(entity.data)


#: The per-call `strategy` values `merge` and `pull` accept (§2.3's table).
MERGE_CALL_STRATEGIES = ("three-way", "source-wins", "target-wins", "manual", "keep-both")


def _per_call_rule_error(params: dict[str, Any]) -> dict[str, Any] | None:
    """H-7 (PROPOSAL-A-KEPT-VERSION-… §3c.3 item 4): a per-call `strategy` or
    `deletion_resolution` outside §2.3's tables answers `400 invalid_strategy`
    — the rejection §2.3 pins at config-write time, at the moment a per-call
    value is written. One check for `merge` and `pull`, so `pull` refuses
    before it fetches anything."""
    strategy = params.get("strategy")
    if strategy is not None and strategy not in MERGE_CALL_STRATEGIES:
        return _error_response(
            400, "invalid_strategy",
            f"strategy must be one of: {MERGE_CALL_STRATEGIES}",
        )
    dr = params.get("deletion_resolution")
    if dr is not None and dr not in DELETION_RESOLUTION_VALID:
        return _error_response(
            400, "invalid_strategy",
            f"deletion_resolution {dr!r} is rejected; valid values: "
            + ", ".join(DELETION_RESOLUTION_VALID),
        )
    return None


def _effective_deletion_resolution(strategy: str | None) -> str:
    """Return the effective `deletion_resolution` value, defending against
    non-conforming entities at read time.

    A merge-config entity that bypassed write-time validation might carry
    a rejected/unknown value; per §2.3 Amendment 4 we MUST NOT honor those
    — fall back to the default (`preserve-on-conflict`).
    """
    if isinstance(strategy, str) and strategy in DELETION_RESOLUTION_VALID:
        return strategy
    return DELETION_RESOLUTION_DEFAULT


def missing_required_excludes(
    prefix: str, excludes: list[str], local_peer_id: str,
    required: tuple[str, ...] = REQUIRED_EXCLUDE_PATHS,
) -> list[str]:
    """§6.1's required excludes that ``excludes`` does not cover, each named as
    the pattern that would cover it IN THE PREFIX'S FRAME.

    ⛔ **T8 row 8 (b).** §2.4: ``exclude`` is *"relative to ``prefix``"*, and
    ``glob_match``'s subject is the prefix-relative path — the frame
    :func:`compute_versioned_bindings` and auto-version's emission gate both
    match in. This check compared the patterns against the ROOT-relative
    required path instead, so for ``system/`` it demanded ``system/history/*``
    (which matches nothing there: the subject is ``history/…``) and refused
    the correctly framed ``history/*``. The "validated" config then versioned
    every ``system/history`` and ``system/clock`` write.
    """
    prefix_abs = resolve_prefix(prefix, local_peer_id)
    if not prefix_abs.endswith("/"):
        prefix_abs += "/"
    missing: list[str] = []
    for req in required:
        # H-6 rule 1: the required set is five subtrees OF THE LOCAL
        # NAMESPACE. A prefix in another namespace encompasses none of them.
        in_frame = _required_subtree_in_frame(prefix_abs, f"/{local_peer_id}/{req}")
        if in_frame is None or _exclude_covers(excludes, in_frame):
            continue
        missing.append(in_frame + "*" if in_frame else "*")
    return missing


def validate_revision_config(
    config_data: dict[str, Any], local_peer_id: str,
) -> list[str]:
    """Return a list of validation errors; empty list means valid.

    Per PROPOSAL-REVISION-AUTO-VERSION-FIX §6D.4: configs with
    `auto_version: true` whose prefix encompasses a required-exclude path
    MUST have that path in the exclude list. This is fail-closed.

    ``local_peer_id`` is not optional: the required subtrees are this peer's
    (H-6 rule 1), so a prefix cannot be judged without knowing which peer is
    local.
    """
    errors: list[str] = []
    if not config_data.get("auto_version"):
        return errors

    prefix = config_data.get("prefix", "")
    if not prefix or not prefix.endswith("/"):
        errors.append(
            f"auto_version requires a valid prefix ending with '/'; got {prefix!r}"
        )
        return errors

    excludes = list(config_data.get("exclude") or [])
    missing = missing_required_excludes(prefix, excludes, local_peer_id)
    if missing:
        errors.append(
            f"auto_version: true with prefix {prefix!r} requires excludes, "
            "relative to the prefix (§2.4): " + ", ".join(sorted(missing))
        )
    return errors


# =============================================================================
# =============================================================================
# Core Algorithms
# =============================================================================


def sorted_parents(parents: list[bytes]) -> list[bytes]:
    """Sort parent hashes lexicographically by binary hash bytes.

    Python's sorted() on bytes already does lexicographic comparison
    on raw byte values, which matches the spec requirement.
    """
    return sorted(parents)


def _get_version_entity(ctx: HandlerContext, version_hash: bytes) -> Entity | None:
    """Get a version entity from content store."""
    entity = ctx.emit_pathway.content_store.get(version_hash)
    if entity and entity.type == VERSION_ENTRY_TYPE:
        return entity
    return None


def _walk_history(
    ctx: HandlerContext,
    start: bytes | list[bytes],
    limit: int | None = None,
    *,
    behind: set[bytes] | frozenset[bytes] = frozenset(),
) -> list[bytes]:
    """BFS through version parents, from one version or several, never
    entering ``behind``."""
    starts = [start] if isinstance(start, bytes) else [h for h in start if h]
    if not starts:
        return []

    visited: list[bytes] = []
    queue: deque[bytes] = deque(h for h in starts if h not in behind)
    seen: set[bytes] = set(behind)

    while queue:
        if limit and len(visited) >= limit:
            break

        current = queue.popleft()
        if current in seen:
            continue

        seen.add(current)
        visited.append(current)

        version = _get_version_entity(ctx, current)
        if version:
            for parent_hash in version.data.get("parents", []):
                if parent_hash and parent_hash not in seen:
                    queue.append(parent_hash)

    return visited


def _held_ancestry(ctx: HandlerContext, head: bytes) -> tuple[set[bytes], set[bytes]]:
    """``head`` and every version reachable from it through held versions,
    with the boundaries the walk reached: held versions whose parents are not
    all held (FOLLOWING Am. 2 §12.1). A head that is not held is itself the
    boundary, and has no ancestry."""
    if _get_version_entity(ctx, head) is None:
        return set(), {head}
    ancestry, boundaries = {head}, set()
    queue: deque[bytes] = deque([head])
    while queue:
        current = queue.popleft()
        version = _get_version_entity(ctx, current)
        for parent in version.data.get("parents", []) if version else []:
            if not parent:
                continue
            if _get_version_entity(ctx, parent) is None:
                boundaries.add(current)
            elif parent not in ancestry:
                ancestry.add(parent)
                queue.append(parent)
    return ancestry, boundaries


def _side_ancestry(ctx: HandlerContext, side: frozenset[bytes]) -> tuple[set[bytes], set[bytes]]:
    """:func:`_held_ancestry` of every member of a side, joined."""
    ancestry: set[bytes] = set()
    boundaries: set[bytes] = set()
    for member in side:
        a, b = _held_ancestry(ctx, member)
        ancestry |= a
        boundaries |= b
    return ancestry, boundaries


def _maximal_common(
    ctx: HandlerContext, side_a: frozenset[bytes], side_b: frozenset[bytes],
) -> tuple[set[bytes], bytes | None]:
    """§3.3's *M* for two sides, each a head or an inner merge's set of
    members: ``(M, shallow)``.

    C is every version that is an ancestor of both sides (a member counts as
    its own ancestor), M the members of C that are an ancestor of no other
    member. Where history is not held there may be no answer (FOLLOWING
    §12.1). A boundary decides when it is outside C, or when it is in C and
    some member of M is neither it nor a held descendant of it. Where any
    decides, ``shallow`` is the smallest deciding one, and the caller answers
    `409 shallow_history` naming it.
    """
    if side_a == side_b:
        unheld = sorted(m for m in side_a if _get_version_entity(ctx, m) is None)
        return (set(), unheld[0]) if unheld else (set(side_a), None)
    ancestry_a, boundaries_a = _side_ancestry(ctx, side_a)
    ancestry_b, boundaries_b = _side_ancestry(ctx, side_b)
    common = ancestry_a & ancestry_b

    below: set[bytes] = set()  # every strict ancestor of a member of C
    queue: deque[bytes] = deque()
    for c in common:
        version = _get_version_entity(ctx, c)
        queue.extend(version.data.get("parents", []) if version else [])
    while queue:
        current = queue.popleft()
        if not current or current in below or current not in common:
            continue
        below.add(current)
        version = _get_version_entity(ctx, current)
        queue.extend(version.data.get("parents", []) if version else [])
    maximal = common - below

    deciding: set[bytes] = set()
    ancestry_of: dict[bytes, set[bytes]] = {}
    for boundary in boundaries_a | boundaries_b:
        if boundary not in common:
            deciding.add(boundary)
            continue
        for m in maximal:
            if m == boundary:
                continue
            if m not in ancestry_of:
                ancestry_of[m] = _held_ancestry(ctx, m)[0]
            if boundary not in ancestry_of[m]:
                deciding.add(boundary)
                break
    if deciding:
        return set(), min(deciding)
    return maximal, None


def _inner_merge(
    base: dict[str, bytes], a: dict[str, bytes], b: dict[str, bytes],
) -> dict[str, bytes]:
    """REVISION 3.21 §3.3 `inner_merge` `[MUST]`: **decides nothing.** At each
    path the members' entity where they agree, the changed member's where
    exactly one differs from the inner base, and otherwise the inner base's
    (or nothing). No strategy, field merge, deletion resolution, rule record or
    handler runs, no `.keep-both-` path is made and no entity is minted, so
    every peer computes one virtual base from the DAG alone.

    ⛔ FOLLOWING Am. 12 §23.2 bound the inner merge's own result here, and was
    withdrawn by §24: a binding a merge *decided* is agreement only at a side
    that ran that merge, and three-way merge is not associative, so the base
    claimed an agreement the sides did not have (S5/5 K3 red 7/30 against
    0/30). ``REV-VIRTUAL-BASE-DECIDES-NOTHING`` is red under it.
    """
    out: dict[str, bytes] = {}
    for path in base.keys() | a.keys() | b.keys():
        va, vb, vbase = a.get(path), b.get(path), base.get(path)
        if va == vb:
            v = va
        elif va == vbase:
            v = vb  # only b changed it
        elif vb == vbase:
            v = va  # only a changed it
        else:
            v = vbase  # both changed it: the inner base's
        if v is not None:
            out[path] = v
    return out


def _find_merge_base(
    ctx: HandlerContext,
    side_a: frozenset[bytes],
    side_b: frozenset[bytes],
) -> tuple[bytes | None, dict[str, bytes] | None, bytes | None]:
    """REVISION 3.21 §3.3 `find_merge_base`: ``(name, bindings, shallow)``.

    One maximal common ancestor is the base. More than one (a criss-cross) is
    a **virtual base**: *M* grouped by root and ordered by root (unsigned
    bytes), members sharing a root folded in as one step, each step folded
    into the running base by :func:`_inner_merge` over the base this same
    rule finds for the members folded so far and the step. Its name is
    ``{root, parents: sorted(M)}``, content-addressed, so every peer computes
    one hash; it is never stored and never a head.

    ⛔ **The base was the member of M whose hash is smallest** (R-3). It reads
    a version hash, which a merge mints, so peers that met the same writes in
    another order merged against different bases; and on a criss-cross it
    conflicted on a path both sides had already resolved alike (FOLLOWING
    §22.1, §22.4: ``REV-CRISS-CROSS-VIRTUAL-BASE`` is red under it).

    ``(None, {}, None)``: independent histories. ``shallow`` names the
    smallest deciding boundary at whatever depth of the recursion met it.
    """
    maximal, shallow = _maximal_common(ctx, side_a, side_b)
    if shallow is not None:
        return None, None, shallow
    if not maximal:
        return None, {}, None
    if len(maximal) == 1:
        (only,) = maximal
        return only, _get_version_bindings(ctx, only) or {}, None
    roots: dict[bytes, list[bytes]] = {}
    for m in maximal:
        entity = _get_version_entity(ctx, m)
        root = entity.data.get("root") if entity is not None else None
        roots.setdefault(root if isinstance(root, bytes) else b"", []).append(m)
    steps = [frozenset(roots[r]) for r in sorted(roots)]
    folded = steps[0]
    # Members sharing a root share a tree.
    bindings = _get_version_bindings(ctx, min(folded)) or {}
    for step in steps[1:]:
        _inner_name, inner, shallow = _find_merge_base(ctx, folded, step)
        if shallow is not None:
            return None, None, shallow
        bindings = _inner_merge(inner or {}, bindings, _get_version_bindings(ctx, min(step)) or {})
        folded = folded | step
    # The name needs only the root's hash: a scratch store keeps the virtual
    # trie's nodes out of this peer's content.
    root_hash = build_trie(sorted(bindings.items()), ContentStore())
    name = Entity(type=VERSION_ENTRY_TYPE, data={
        "root": root_hash, "parents": sorted_parents(list(maximal)),
    }).compute_hash()
    return name, bindings, None


def _merge_base(
    ctx: HandlerContext, a: bytes, b: bytes,
) -> tuple[bytes | None, bytes | None]:
    """:func:`_find_merge_base` of two heads: ``(name, shallow)``."""
    name, _bindings, shallow = _find_merge_base(ctx, frozenset({a}), frozenset({b}))
    return name, shallow


def _find_version(
    ctx: HandlerContext, target: bytes, start: bytes,
) -> tuple[bool, set[bytes]]:
    """Walk from ``start`` through held versions looking for ``target``:
    whether it was found and, when it was not, the boundaries reached."""
    if target == start:
        return True, set()
    if _get_version_entity(ctx, start) is None:
        return False, {start}
    visited, boundaries = {start}, set()
    queue: deque[bytes] = deque([start])
    while queue:
        current = queue.popleft()
        version = _get_version_entity(ctx, current)
        for parent in version.data.get("parents", []) if version else []:
            if not parent:
                continue
            if parent == target:
                return True, boundaries
            if _get_version_entity(ctx, parent) is None:
                boundaries.add(current)
            elif parent not in visited:
                visited.add(parent)
                queue.append(parent)
    return False, boundaries


def _check_relationship(
    ctx: HandlerContext,
    local_hash: bytes | None,
    remote_hash: bytes | None,
) -> tuple[VersionRelationship | None, bytes | None]:
    """§3.4's `check_relationship` as FOLLOWING Am. 4 §14.1 and Am. 6 §16.2
    rule it: ``(relationship, shallow)``.

    `in_sync`, `behind` and `ahead` are found, and a found answer is never
    refused. `diverged` is an absence, and an answer only when every version
    either walk reached whose parents are not all held was reached by both: a
    boundary both walks reached hides neither head (§16.2). Otherwise there is
    no answer, and ``shallow`` is the smallest boundary exactly one walk
    reached. Two heads with no common ancestor are `diverged`.

    ⭐ **REVISION 3.21 §3.4 `[MUST]`: a version is placed by the content
    versions under it** (:func:`_at_or_behind`). ⛔ It read `is_ancestor`, so a
    peer at the cross-link ``{A, B, C}`` and one at ``{A, B}`` were `diverged`:
    a cross-link named by more content versions does not descend from one
    named by fewer (FOLLOWING §26.2). ``REV-RELATIONSHIP-IS-UNDER``.
    """
    if local_hash == remote_hash:
        return VersionRelationship.IN_SYNC, None
    if local_hash is None:
        return VersionRelationship.BEHIND, None
    if remote_hash is None:
        return VersionRelationship.AHEAD, None
    memo: dict[bytes, set[bytes]] = {}
    try:
        found_local, boundaries_remote = _at_or_behind(ctx, local_hash, remote_hash, memo)
        if found_local:
            return VersionRelationship.BEHIND, None
        found_remote, boundaries_local = _at_or_behind(ctx, remote_hash, local_hash, memo)
        if found_remote:
            return VersionRelationship.AHEAD, None
    except _ShallowHistoryError as at:
        return None, at.version
    one_walk = boundaries_local ^ boundaries_remote
    if one_walk:
        return None, min(one_walk)
    return VersionRelationship.DIVERGED, None


class _ShallowHistoryError(Exception):
    """An ancestry walk §21.3 needs met a version whose parents are not all
    held: the merge answers `409 shallow_history` naming it (§3.3)."""

    def __init__(self, version: bytes) -> None:
        super().__init__(version)
        self.version = version


def _descends(ctx: HandlerContext, descendant: bytes, ancestor: bytes) -> bool:
    """Whether ``ancestor`` is a strict ancestor of ``descendant``; raises
    :class:`_ShallowHistoryError` when the walk cannot tell."""
    if descendant == ancestor:
        return False
    found, boundaries = _find_version(ctx, ancestor, descendant)
    if found:
        return True
    if boundaries:
        raise _ShallowHistoryError(min(boundaries))
    return False


def _maximal(ctx: HandlerContext, members: set[bytes]) -> set[bytes]:
    """The members no other member descends from."""
    return {m for m in members if not any(_descends(ctx, n, m) for n in members if n != m)}


def _under(ctx: HandlerContext, version: bytes, memo: dict[bytes, set[bytes]]) -> set[bytes]:
    """FOLLOWING Am. 10 §21.3: the content versions under ``version``.

    A **cross-link** is a version with two or more parents, each of whose
    ``root`` is its own; every other version is a **content version**, and is
    its own cover. A cross-link's cover is the union of its parents' covers,
    keeping only the members no other member descends from."""
    if version in memo:
        return memo[version]
    entity = _get_version_entity(ctx, version)
    if entity is None:
        raise _ShallowHistoryError(version)
    parents = [p for p in (entity.data.get("parents") or []) if p]
    cover: set[bytes] = {version}
    if len(parents) >= 2 and entity.data.get("derived") is True and _perfile(ctx.emit_pathway):
        # Per-file §12.4, §14.3: a derived version's parents are its cover,
        # so it is placed by them, as a cross-link is.
        union: set[bytes] = set()
        for p in parents:
            union |= _under(ctx, p, memo)
        cover = _maximal(ctx, union)
    elif len(parents) >= 2:
        parent_entities = [_get_version_entity(ctx, p) for p in parents]
        missing = [p for p, e in zip(parents, parent_entities, strict=True) if e is None]
        if missing:
            raise _ShallowHistoryError(version)
        root = entity.data.get("root")
        if all(e.data.get("root") == root for e in parent_entities if e is not None):
            union: set[bytes] = set()
            for p in parents:
                union |= _under(ctx, p, memo)
            cover = _maximal(ctx, union)
    memo[version] = cover
    return cover


def _at_or_behind(
    ctx: HandlerContext, v: bytes, h: bytes, memo: dict[bytes, set[bytes]],
) -> tuple[bool, set[bytes]]:
    """REVISION 3.21 §3.4 `at_or_behind(v, h)`: whether every content version
    under ``v`` is ``h`` or an ancestor of ``h``, and, when one is not, the
    boundaries the walk from ``h`` reached (it walked everything held there).

    A ``v`` this peer does not hold is its own cover: whether it is a
    cross-link cannot be read, and a walk from ``h`` may still find it named
    as a parent. Raises :class:`_ShallowHistoryError` where a cross-link's
    parent is not held."""
    cover = _under(ctx, v, memo) if _get_version_entity(ctx, v) is not None else {v}
    for u in sorted(cover):
        if u == h:
            continue
        found, boundaries = _find_version(ctx, u, h)
        if not found:
            return False, boundaries
    return True, set()


def _same_root_target(
    ctx: HandlerContext, root: bytes, local: bytes, remote: bytes,
) -> tuple[bytes, Entity | None]:
    """§21.3 steps 1-2: ``(X, entry)``. ``entry`` is the cross-link to store,
    or ``None`` when ``X`` is ``N``'s one member, a version already held.

    ``X`` is a content-addressed function of ``N`` alone, so two peers whose
    heads cover the same content versions name one hash (§21.4 item 2). It
    replaced a mint of ``{root, sorted[local, remote]}``, a cross-link of the
    two heads themselves, which under a stale view is a new pair every round:
    two peers following each other minted ~95 versions a second with nothing
    written (go B-568)."""
    memo: dict[bytes, set[bytes]] = {}
    n = _maximal(ctx, _under(ctx, local, memo) | _under(ctx, remote, memo))
    if len(n) == 1:
        return next(iter(n)), None
    entry = Entity(type=VERSION_ENTRY_TYPE, data={"root": root, "parents": sorted_parents(list(n))})
    return entry.compute_hash(), entry


def _floor_bytes(cs: Any, h: bytes) -> bytes:
    """``h`` in the floor format (ECFv1-SHA-256): recomputed over `{type,
    data}` where ``h`` is in another format and the entity is held."""
    if h[:1] == bytes([ALG_ECFV1_SHA256]):
        return h
    entity = cs.get(h)
    if entity is None:
        return h
    return compute_ecf_hash({"type": entity.type, "data": entity.data}, ALG_ECFV1_SHA256)


def _order_at_path(
    cs: Any, caller_h: bytes | None, other_h: bytes | None, mode: str,
) -> tuple[bytes | None, bytes | None]:
    """REVISION 3.21 §4.4.4 `order_at_path` `[MUST]`: ``(local, remote)`` at
    one path, read from the two entities and never from a version hash.

    Under `deterministic` `local` is `low`, the entity whose floor-format
    content hash is smaller as unsigned bytes, and absence orders after any
    entity; under `caller-perspective` `local` is the caller's.

    ⛔ **py ordered the two HEADS by version hash** (`_normalize_merge_sides`)
    and every choice at every path followed: which side keep-both kept, which
    an unresolved conflict bound, what source-wins and target-wins took. A
    version hash is minted by merging, so it encodes the order merges ran in,
    and at three or more peers the winner flipped from merge to merge and the
    mesh never reached one root (FOLLOWING §22.1). ``REV-KEEP-BOTH-BY-CONTENT``,
    ``REV-CONFLICT-SIDE-BY-CONTENT``.
    """
    if mode == "caller-perspective":
        return caller_h, other_h
    # One entity homed at two formats has one floor key; its own bytes break
    # the tie, so the order stays total and never falls back to the caller.
    if other_h is None or (
        caller_h is not None
        and (_floor_bytes(cs, caller_h), caller_h) <= (_floor_bytes(cs, other_h), other_h)
    ):
        return caller_h, other_h
    return other_h, caller_h


# =============================================================================
# Snapshot Helpers
# =============================================================================


def _glob_match(pattern: str, subject: str) -> bool:
    """`EXTENSION-REVISION` §2.4 `glob_match` — **four closed forms, in order.**

    Hash-determining, so this is wire contract rather than style: the matcher
    decides trie membership, membership decides the version `root`, and `root`
    is the version entry's identity. Two peers reading one pattern differently
    mint different version hashes for identical content with nothing erroring
    anywhere — which is what SA-PY-11 reported when §2.4 named `glob_match` and
    defined it nowhere.

    **Reach for no stdlib glob here.** Neither `fnmatch` nor a `path.Match`
    port is conformant, and the reason is simpler than the withdrawn doublestar
    pin claimed: *both accept patterns this grammar rejects* (§4.4.17 V6,
    `validate_exclude_pattern` below). `subject` is the prefix-relative path
    for `exclude` and the entity type name for `exclude_types`.
    """
    # 1. MATCH-ALL.
    if pattern == "*":
        return True
    # 2. SUBTREE PREFIX — `ENTITY-CORE-PROTOCOL` §5.4 `matches_pattern`
    #    verbatim, so the `*` crosses `/` at any depth. The retained trailing
    #    "/" is what stops `system/revision/*` matching `system/revisionary`.
    if pattern.endswith("/*"):
        return subject.startswith(pattern[:-1])
    # 3. TRAILING LITERAL — a byte suffix over the WHOLE subject, `/` not
    #    special. The only addition to §5.4's vocabulary in the corpus,
    #    scoped to these two fields, because an ignore-list wants extensions.
    if pattern.startswith("*"):
        return subject.endswith(pattern[1:])
    # 4. EXACT — not a prefix: `docs` excludes `docs`, never `docs/x`.
    return subject == pattern


def validate_exclude_pattern(pattern: str) -> bool:
    """`EXTENSION-REVISION` §4.4.17 **V6** — is `pattern` one of the four forms?

    At most one `*`, positioned as the whole pattern, the final character after
    `/`, or the first character. `**`, `a/**/b`, `a*b` and `*a*` all fail.

    **Rejection is what closes the divergence, and it is why this exists at
    all.** A spec that merely omits `**` and one that rejects it are
    indistinguishable until a config carries one — omission leaves each peer to
    do something reasonable, and "reasonable" is how `path.Match` and `fnmatch`
    ended up in two implementations. An unrepresentable config cannot be
    stored, so no two conformant peers can hold patterns they evaluate
    differently. `REV-GLOB-REJECT-1` is the vector that enforces it.
    """
    if not isinstance(pattern, str):
        return False
    if pattern.count("*") > 1:
        return False
    if "*" not in pattern:
        return True                      # form 4
    if pattern == "*":
        return True                      # form 1
    if pattern.endswith("/*"):
        return True                      # form 2 — final char, preceded by "/"
    return pattern.startswith("*")       # form 3 — first char


def _matches_any_glob(name: str, patterns: list[str] | None) -> bool:
    return any(_glob_match(p, name) for p in (patterns or []))


def compute_versioned_bindings(
    tree: EntityTree,
    content_store: ContentStore,
    prefix: str,
    config: dict[str, Any] | None,
) -> dict[str, bytes]:
    """`EXTENSION-REVISION` §2.4 — the prefix's bindings, exclude-filtered.

    §2.4's *"Exclude applies to trie building"* is a MUST, and this repo
    applied excludes **nowhere** until 2026-08-18: the field was validated at
    config write (§4.4.17 V1-V5) and read by no consumer, so an exclude list
    was accepted, stored, and applied to nothing. Filed as SA-PY-8 and ruled
    confirmed by arch (`ROUTING-2026-08-18-c` §3), which also established that
    the *auto-version* root must be this same filtered trie — see
    `entity_handlers.auto_version`, which now calls this rather than reading
    the tracked structural root.

    `exclude_types` is matched by **glob**, per §2.4's pseudocode
    (`glob_match(pattern, entity.type)`). `entity-core-go` matches it by
    **exact equality** (`matchesAnyExact`), so any `exclude_types` entry
    carrying a metacharacter is a live cross-impl root divergence — filed as
    SA-PY-11. Patterns without metacharacters behave identically, which is
    every pattern either implementation currently ships.
    """
    full_prefix = resolve_prefix(prefix, tree.local_peer_id)
    exclude = list((config or {}).get("exclude") or [])
    exclude_types = list((config or {}).get("exclude_types") or [])

    bindings: dict[str, bytes] = {}
    for uri in tree.list_prefix(full_prefix):
        h = tree.get(uri)
        if not h:
            continue
        relative = uri[len(full_prefix):]
        if not relative:
            continue
        if _matches_any_glob(relative, exclude):
            continue
        if exclude_types:
            entity = content_store.get(h)
            if entity is not None and _matches_any_glob(entity.type, exclude_types):
                continue
        bindings[relative] = h

    return bindings


def _get_snapshot_bindings(
    ctx: HandlerContext,
    prefix: str,
    config: dict[str, Any] | None = None,
) -> dict[str, bytes]:
    """Current tree bindings for a prefix, exclude-filtered when `config` is given.

    `config` is **not** defaulted from the tree here on purpose: the callers
    that build a *version* trie must filter, and a caller reading live tree
    state for some other purpose must not silently inherit that. Passing it is
    the statement of which one you are.
    """
    return compute_versioned_bindings(
        ctx.emit_pathway.entity_tree,
        ctx.emit_pathway.content_store,
        prefix,
        config,
    )


def _get_version_bindings(
    ctx: HandlerContext,
    version_hash: bytes,
) -> dict[str, bytes] | None:
    """Get flat bindings from a version's trie root."""
    version = _get_version_entity(ctx, version_hash)
    if not version:
        return None
    root_hash = version.data.get("root")
    if not root_hash:
        return None
    try:
        flat = collect_all_bindings(root_hash, "", ctx.emit_pathway.content_store)
    except IncompleteWalk as exc:
        # R3: a miss on the root itself is declared by the version naming it.
        raise exc.with_declarer(root_hash, version_hash) from None
    return dict(flat)


def _is_reserved(uri: str) -> bool:
    """Is ``uri`` in a subtree a revision operation must leave alone?

    ⭐ **Core post-0.8.3.25 rev 6 #10 (rust's A-1, widened by arch).**
    Checkout, revert and merge exclude **every** reserved subtree — the
    revocation markers, the withdrawals, the peer revocations, the
    successions **and the signature slots** — and leave each as it is, in
    both directions.

    > *"A revision snapshot is not a delivery path for a statement. A
    > signature arrives through §3.5's verify-then-bind, and a checkout that
    > restored an older slot would displace a verified binding (S-10)."*

    Rust proposed scoping this to the signature slots; arch widened it to all
    five and said why *"(a) alone is not enough"*: routing these writes
    through the tree handler instead would let **a merge bind the other
    branch's signatures**, and two peers would then hold different slots
    after the same merge. The reservation's own choke point already refuses
    an overwrite, so without this skip a checkout across a marker would
    **fail the whole operation** rather than leave the subtree alone — the
    difference between "excluded" and "refused".

    ⛔ **Under post-`0.8.3.30` C the REASON above is withdrawn and the rule
    is not, so the exclusion stands and the gap is filed.** There is no
    permanence at a pointer to displace, and the companion's TREE §5.4 note
    says in terms that *"a merge is a write under the caller's capability; it
    does not verify a signature it writes at an invariant pointer, and it does
    not need to — a reader verifies what it reads there. Two peers can hold
    different entities at one pointer that both verify … and that is not a
    disagreement about what was signed."* That removes every argument rev 6
    #10 gave. But rev 6 #10 is landed normative text and C amends §3.3, §3.5,
    §6.2, §6.5, §6.8 and §7.3 without touching it, so withdrawing it here
    would be settling a spec question locally. Filed as `SA-PY-100`; the
    conservative read is kept until it is ruled.

    ⚠ **Four of the five reserved subtrees are already gone** (revisions
    12/14), so the signature pointers are the whole of this set now.
    """
    from entity_core.utils.path import is_invariant_signature_path

    return is_invariant_signature_path(uri)


_apply_gap_hook: Callable[[str], None] | None = None
"""The seam of ``REV-APPLY-CONDITION-IS-ATOMIC``: when set, called with the
path between a conditional bind's check and its write, where a test lands a
write. Nothing in this package sets it."""


def _bind_if_live_holds(
    emit: EmitPathway,
    uri: str,
    rel: str,
    target: bytes | None,
    from_bindings: dict[str, bytes],
    emit_ctx: EmitContext | None,
) -> tuple[bool, Any]:
    """§4.4.4 `conditional_bind` (REVISION 3.21): move ``uri`` to ``target``
    (``None`` or a deletion marker: unbound) only while live still holds what
    the transcription read from the head it replaces (``from_bindings`` at
    ``rel``, a marker read as unbound). Already at the target's value, or
    holding anything else (a live write), it is left alone.

    Returns ``(bound, result)``: ``bound`` is whether a write was made, and
    ``result`` the pathway's answer to it.

    ⭐ **The check and the binding are one step `[MUST]`** (invariant (2),
    FOLLOWING §25.2): a write landing after the check is not overwritten. The
    comparison right before the write and the write itself run with nothing
    between them on the one loop that owns every tree write, so nothing can
    land there. ⛔ Read once and then written, a write landing after the read
    is overwritten (go's S5/5 lost write: an apply overwrote a put 0.57 ms
    after it landed, and no version ever held the put).
    """
    tree = emit.entity_tree
    live_target = None if target is None or is_deletion_marker(target) else target
    read = from_bindings.get(rel)
    if read is not None and is_deletion_marker(read):
        read = None
    seen = tree.get(uri)
    if seen == live_target or seen != read:
        return False, None
    if _apply_gap_hook is not None:
        _apply_gap_hook(uri)
    if tree.get(uri) != seen:
        return False, None
    if live_target is None:
        return True, emit.delete(uri, emit_ctx)
    return True, emit.emit_hash(uri, live_target, emit_ctx)


def _cascade_warning(relative: str, result: Any) -> dict[str, Any] | None:
    """A binding write's 207 halt, or its refusal, as a `cascade_warnings`
    entry; ``None`` when it landed cleanly."""
    if result.status == 207 and result.consumers_halted:
        return {
            "path": relative,
            "consumer_halted": result.consumers_halted.name,
            "error_code": f"cascade_halt/{result.consumers_halted.status}",
        }
    if result.status >= 400:
        return {
            "path": relative,
            "consumer_halted": "",
            "error_code": f"write_rejected/{result.status}",
        }
    return None


def _apply_bindings_on_pathway(
    emit: EmitPathway,
    bindings: dict[str, bytes],
    prefix: str,
    emit_ctx: EmitContext | None = None,
    *,
    from_bindings: dict[str, bytes],
) -> dict[str, Any]:
    """Transcribe ``bindings`` into the live tree under ``prefix``: each one
    a :func:`_bind_if_live_holds` against ``from_bindings``, the trie of the
    head the transcription replaces. A marker binding translates to an unbind
    (§4.4.4 Amendment 3), and a live path in neither trie is preserved (A.3).
    Every reserved subtree is left as it is (Rev 6 #10, `_is_reserved`).

    Writes go through the emit pathway so cascade consumers fire. Returns the
    counts and ``cascade_warnings`` for any write answered 207 or refused.

    Under the per-file merge, records under `.conflicts/` are kept in step by
    :func:`_pf_records` (§11.2), and a display the head being replaced shows
    and the target does not (a kept copy) has ended: it is unbound where live
    still holds that head's value (§11.3)."""
    tree = emit.entity_tree
    cascade_warnings: list[dict[str, Any]] = []
    applied = 0
    removed = 0
    reserved_skipped = 0
    records: dict[str, bytes] | None = None
    if _perfile(emit):
        pf = _pf()
        records = {k: v for k, v in bindings.items() if k.startswith(pf.CONFLICTS_DIR)}
        bindings = {k: v for k, v in bindings.items() if not k.startswith(pf.CONFLICTS_DIR)}
        for rel in from_bindings.keys() - bindings.keys():
            if not rel.startswith(pf.CONFLICTS_DIR) and pf.kept_copy_owner(rel) is not None:
                bindings[rel] = deletion_marker_hash()
    for relative, h in bindings.items():
        uri = tree.normalize_uri(prefix + relative)
        if _is_reserved(uri):
            reserved_skipped += 1
            continue
        bound, result = _bind_if_live_holds(emit, uri, relative, h, from_bindings, emit_ctx)
        if not bound:
            continue
        if (warning := _cascade_warning(relative, result)) is not None:
            cascade_warnings.append(warning)
        if is_deletion_marker(h):
            removed += 1
        else:
            applied += 1
    if records is not None:
        _pf_records(emit, prefix, from_bindings, records, emit_ctx)
    return {
        "applied": applied,
        "removed": removed,
        "reserved_skipped": reserved_skipped,
        "cascade_warnings": cascade_warnings,
    }


def _records_of(cs: Any, root: bytes | None) -> dict[str, bytes]:
    """A version tree's bindings under `.conflicts/`."""
    if root is None:
        return {}
    conflicts_dir = _pf().CONFLICTS_DIR
    return {
        k: h for k, h in collect_all_bindings(root, "", cs) if k.startswith(conflicts_dir)
    }


def _pf_records(
    emit: EmitPathway,
    prefix: str,
    from_bindings: dict[str, bytes],
    target: dict[str, bytes],
    emit_ctx: EmitContext | None,
) -> None:
    """Per-file §11.2: bind :func:`_pf_record_steps`, which keep the live
    tree's `.conflicts/` a transcription of the records the head binds."""
    _pf_apply_record_steps(emit, _pf_record_steps(emit, prefix, from_bindings, target), emit_ctx)


def _pf_record_steps(
    emit: EmitPathway,
    prefix: str,
    from_bindings: dict[str, bytes],
    target: dict[str, bytes],
) -> list[tuple[str, str, bytes | None]]:
    """Per-file §11.2: the writes that make the live tree's `.conflicts/`
    a transcription of the records the head binds, as ``(rel, uri, hash)``,
    ``None`` an unbind. A present record is replaced by the target's, or
    unbound where the target binds none, without invariant (2)'s condition,
    since no present record is anyone's write. An absent record where the
    replaced head binds one is a person's accept, and is left alone.
    ``target`` is the target's bindings under `.conflicts/`. Computed before
    anything is written, so a caller-authorized operation can check each
    one first (`EXTENSION-REVISION` §9.5: no partial writes)."""
    conflicts_dir = _pf().CONFLICTS_DIR
    tree = emit.entity_tree
    live_dir = tree.normalize_uri(prefix + conflicts_dir)
    cand = {k for k in from_bindings.keys() | target.keys() if k.startswith(conflicts_dir)}
    cand |= {conflicts_dir + uri[len(live_dir):] for uri in tree.list_prefix(live_dir)}
    steps: list[tuple[str, str, bytes | None]] = []
    for rel in sorted(cand):
        uri = tree.normalize_uri(prefix + rel)
        cur = tree.get(uri)
        t = target.get(rel)
        t = None if t is None or is_deletion_marker(t) else t
        f = from_bindings.get(rel)
        f = None if f is None or is_deletion_marker(f) else f
        if (cur is not None and cur != t) or (cur is None and f is None and t is not None):
            steps.append((rel, uri, t))
    return steps


def _pf_apply_record_steps(
    emit: EmitPathway, steps: list[tuple[str, str, bytes | None]], emit_ctx: EmitContext | None,
) -> None:
    for _rel, uri, h in steps:
        if h is None:
            emit.delete(uri, emit_ctx)
        else:
            emit.emit_hash(uri, h, emit_ctx)


def _compute_snapshot_diff(
    base_bindings: dict[str, bytes],
    target_bindings: dict[str, bytes],
) -> dict[str, Any]:
    """Compute diff between two binding sets.

    Per EXTENSION-REVISION v3.1 (A.8): deletion markers are
    bound hashes (not absence) — a marker on the target side means the
    path was intentionally deleted between base and target. The diff API
    surface (added/removed/changed/unchanged) MUST translate marker
    bindings back to logical deletion semantics for callers (Git-style
    UX, push/fetch diff payloads, etc.):

      base \\ target | non-marker hash    | marker hash       | absent
      --------------+--------------------+-------------------+----------
      non-marker    | unchanged (eq) /   | removed (logical  | removed
                    | changed (ne)       | delete)           |
      marker        | added (resurrect)  | unchanged         | (-)
      absent        | added              | (-)               | (-)

    Marker-bound paths that are absent from the "other" side are treated
    as if they were absent on this side too (the marker means "deleted,"
    not "still bound"). This keeps cherry-pick / revert / diff outputs
    legible and avoids leaking marker hashes through the public API.
    """
    added: dict[str, bytes] = {}
    removed: dict[str, bytes] = {}
    changed: dict[str, dict[str, bytes]] = {}
    unchanged = 0

    all_paths = set(base_bindings) | set(target_bindings)
    for path in all_paths:
        base_h = base_bindings.get(path)
        target_h = target_bindings.get(path)
        base_is_marker = is_deletion_marker(base_h)
        target_is_marker = is_deletion_marker(target_h)
        # Logical presence: a path is "present" iff bound to a non-marker.
        base_present = base_h is not None and not base_is_marker
        target_present = target_h is not None and not target_is_marker

        if base_present and target_present:
            if base_h == target_h:
                unchanged += 1
            else:
                changed[path] = {
                    "base_hash": base_h,
                    "target_hash": target_h,
                }
        elif target_present and not base_present:
            # Added (either fresh path or resurrected from a prior delete).
            added[path] = target_h  # type: ignore[assignment]
        elif base_present and not target_present:
            # Removed (logical delete: target absent or marker-bound).
            removed[path] = base_h  # type: ignore[assignment]
        else:
            # Both absent or both markers — no opinion either way.
            if base_is_marker and target_is_marker:
                unchanged += 1

    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged": unchanged,
    }


def _merge_pattern_rank(pattern: str) -> int:
    """`EXTENSION-REVISION` §5.1 `[v3.12]` — the rank of a merge-config pattern
    among §2.4's four forms, most specific first.

    | 3 | `<literal>` exact         | constrains the whole subject |
    | 2 | `<literal>/*` subtree     | anchored at the trie root    |
    | 1 | `*<literal>` byte suffix  | unanchored, matches at any depth |
    | 0 | `*` match-all             | constrains nothing |

    **Rank 2 above rank 1 is the one genuinely chosen rung** and the spec
    records it as a choice: for `docs/a.lock` both `docs/*` and `*.lock` match
    and neither contains the other. The prefix wins because it names a location
    the operator laid out, while the suffix names a file kind that may appear
    anywhere — the narrower claim is the located one.
    """
    if pattern == "*":
        return 0
    if pattern.endswith("/*"):
        return 2
    if pattern.startswith("*"):
        return 1
    return 3


def _merge_config_order_key(pattern: str, name: str) -> tuple[int, int, str, str]:
    """`EXTENSION-REVISION` §5.1 `pattern_specificity` — the **total** order,
    pinned `[v3.12]`. Lower sorts more specific; select with `min`.

    Rank, then literal length (the pattern with its single `*` removed —
    longer wins within a rank), then lexicographic byte order on `pattern`, then
    on the config's `{name}`.

    **The last two keys are the requirement, not decoration.** Two configs may
    legitimately carry the same `pattern` under different `{name}`s, so rank
    plus length is not yet total — and the `specificity > best` comparison this
    replaced kept whichever config `list_entities` happened to yield first.
    `list_entities` ordering is unspecified, so two peers with identical configs
    and identical content could resolve one conflict differently, with nothing
    failing anywhere. Both tiebreak keys are peer-independent by construction.

    **This function is revision-local and the name is not unique in the
    corpus.** `EXTENSION-HISTORY` §6.2 calls a `pattern_specificity` over a
    different domain (tree paths) with a different order (literal *segments*,
    then depth, then lexicographic). Neither confers a reading on the other, and
    sharing one implementation between the two sites is wrong at whichever site
    it did not come from — which is why this one is named for its subject.
    """
    return (-_merge_pattern_rank(pattern), -len(pattern.replace("*", "", 1)),
            pattern, name)


def _find_merge_strategy(
    ctx: HandlerContext,
    prefix: str,
    path: str,
    local_hash: bytes | None,
    remote_hash: bytes | None,
) -> tuple[str, str | None]:
    """Per-path merge strategy lookup per §5.1 cascade.

    1. Per-type config at system/revision/config/merge/type/{type_name}
    2. Per-path config at system/revision/config/merge/path/* with glob matching
    3. Default: "three-way"

    Returns `(strategy, handler_path)`. The companion path travels WITH the
    strategy because §2.3's custom dispatch is a sentinel plus a field, not a
    path-valued strategy (`[corrected v3.9]`) — returning the strategy alone
    would leave `handler` unreachable at the one site that needs it, which is
    how this limb stayed unbuilt here. `handler_path` is None for every
    built-in strategy.

    A `pattern: "*"` config matches ALL paths, at any depth — §2.4 form 1,
    which is §5.1's reading and v7.70 A1's peer-wide footgun. See
    `TestMergeConfigStarScope`, which exists so a swap to a segment-aware
    matcher cannot narrow it silently.

    The matcher is `_glob_match`, per §2.3's own pseudocode. It was `fnmatch`
    until SA-PY-12 — which reached the same answer for `"*"` and a different
    one for everything else `fnmatch` can express.
    """
    cs = ctx.emit_pathway.content_store

    local_entity = cs.get(local_hash) if local_hash else None
    remote_entity = cs.get(remote_hash) if remote_hash else None

    types_to_check: list[str] = []
    if local_entity:
        types_to_check.append(local_entity.type)
    if remote_entity and (not local_entity or remote_entity.type != local_entity.type):
        types_to_check.append(remote_entity.type)

    return _peer_merge_config(ctx, path, types_to_check) or ("three-way", None)


def _peer_merge_config(
    ctx: HandlerContext, path: str, type_names: list[str],
) -> tuple[str, str | None] | None:
    """§5.1 steps 1 and 2 — the per-type config for the first of
    ``type_names`` that has one, else the most specific per-path config —
    as ``(strategy, handler_path)``; ``None`` where this peer configures
    nothing at ``path``. The default three-way is no configuration, which is
    what a peer's own resolution needs to know (per-file §9.3)."""
    for type_name in type_names:
        config_path = f"system/revision/config/merge/type/{type_name}"
        config_entity = _get_entity_at_path(ctx, config_path)
        if config_entity and config_entity.data.get("strategy"):
            return (
                config_entity.data["strategy"],
                config_entity.data.get("handler"),
            )

    best_key: tuple[int, int, str, str] | None = None
    best_strategy: str | None = None
    best_handler: str | None = None

    for config, pattern, name in _matching_merge_configs(ctx, path):
        key = _merge_config_order_key(pattern, name)
        if best_key is None or key < best_key:
            best_key = key
            best_strategy = config.data.get("strategy")
            best_handler = config.data.get("handler")

    if best_strategy:
        return best_strategy, best_handler

    return None


def _matching_merge_configs(ctx: HandlerContext, path: str):
    """Every per-path merge-config whose `pattern` matches the **trie-relative**
    `path`, as `(config_entity, pattern, config_name)`.

    §5.1 *Path argument scope*: configs are global, and *"their `pattern` field
    matches against trie-relative paths"* under any prefix. ⛔ This was called
    with `prefix + path` until 2026-12-13, so under any non-empty prefix a
    config fired only if its pattern spelled the prefix too. Every row here ran
    at prefix `""`; go's REV-RULE-FROM-BASE control found it (two peer configs
    merged one pair of heads to one hash).

    One walk, shared by the strategy lookup and the `deletion_resolution`
    lookup, because two copies of a selection rule is how the two drift — and
    the rule they share is now a four-key total order rather than a scalar
    compare, which is more than enough surface to drift on.

    The matcher is `_glob_match`. §2.3's own pseudocode calls `glob_match`
    here, so this is that matcher and not a stdlib one. It was
    `fnmatch.fnmatch` until SA-PY-12, which accepts `?`, character classes and
    infix `a*b` — none of which any conformant peer can evaluate, and all of
    which select a merge *strategy*, so they reach the merged content and its
    hash. Filed upstream as spec ambiguity SA-PY-12, for the tension this sits
    on: §2.4 scopes the four forms to `exclude`/`exclude_types` "and nowhere
    else", while §2.3 invokes the function by name here.
    """
    cs = ctx.emit_pathway.content_store
    tree = ctx.emit_pathway.entity_tree
    full_config_prefix = tree.normalize_uri("system/revision/config/merge/path/")

    for uri in tree.list_prefix(full_config_prefix):
        config_hash = tree.get(uri)
        if not config_hash:
            continue
        config = cs.get(config_hash)
        if not config or not config.data:
            continue
        pattern = config.data.get("pattern")
        if not isinstance(pattern, str) or not pattern:
            continue
        if _glob_match(pattern, path):
            yield config, pattern, uri.rsplit("/", 1)[-1]


def _find_deletion_resolution(
    ctx: HandlerContext,
    prefix: str,
    path: str,
) -> str:
    """Per EXTENSION-REVISION v3.1 §2.3 Amendment 4 (A.8):
    look up the `deletion_resolution` strategy from merge-config for a
    delete-vs-entity divergence.

    Lookup mirrors `_find_merge_strategy`:
      1. Per-path config at `system/revision/config/merge/path/*` with
         glob matching; most-specific match wins.
      2. Default `preserve-on-conflict`.

    Per Amendment 4: `lww` and `keep-both` MUST be rejected at config-
    write time. Defensive read-time guard collapses any non-conforming
    value back to the default via `_effective_deletion_resolution`.
    """
    return _peer_deletion_config(ctx, path) or DELETION_RESOLUTION_DEFAULT


def _peer_deletion_config(ctx: HandlerContext, path: str) -> str | None:
    """The `deletion_resolution` this peer configures at ``path``, most
    specific match first; ``None`` where it configures none, or the winning
    value is not one §2.3 admits (read as the default, which is no
    configuration: per-file §9.3, §11.5)."""
    best_key: tuple[int, int, str, str] | None = None
    best_value: str | None = None

    for config, pattern, name in _matching_merge_configs(ctx, path):
        dr = config.data.get("deletion_resolution")
        if dr is None:
            continue
        key = _merge_config_order_key(pattern, name)
        if best_key is None or key < best_key:
            best_key = key
            best_value = dr

    return best_value if best_value in DELETION_RESOLUTION_VALID else None


async def _dispatch_merge_handler(
    ctx: HandlerContext,
    handler_path: str,
    ancestor_h: bytes | None,
    local_h: bytes | None,
    remote_h: bytes | None,
) -> bytes | None:
    """§5.3 custom merge handler delegation.

    Returns the merged entity hash, or None to fall through to a conflict
    entity. Every failure mode returns None: this function's contract is
    "resolve it or say you didn't", and a conflict entity is the disposition
    that protects state rather than merely recording it.

    Request payload is `{base, local, remote}` — no `path`. The §5.3 EXECUTE
    example shows a fourth `path` field, but §5.3's own normative type block
    and §5.2's `dispatch_merge_handler` pseudocode both omit it, so the
    example is the outlier two-to-one. core-go pinned the same choice in
    their vector (A-6 E1, routed to arch); a ruling the other way moves this
    payload and their vector together.

    Dispatched under the CALLER's capability, not the revision handler's own
    grant. The handler being named is application code chosen by whoever
    wrote the merge config; running it under the revision handler's grant
    would let a config author reach paths the merging caller cannot — a
    privilege escalation through a configuration file. This matches core-go's
    E4 disposition, published for the cohort to match or object.
    """
    # `execute_with_capability` reads an absent capability as THIS handler's
    # grant, so a merge with no principal (no capability, not the peer's own
    # act) would run the named handler under the revision handler's grant:
    # the escalation above, by the other door. It dispatches nothing, and the
    # conflict stands (core -C Amendment 1; py `-09-b` §2 item 2's sibling).
    if no_authority(ctx):
        return None
    request = {
        "type": "system/revision/merge-request",
        "data": {
            "base": ancestor_h,
            "local": local_h,
            "remote": remote_h,
        },
    }
    try:
        result = await ctx.execute_with_capability(
            handler_path,
            "merge",
            request,
            capability_data=ctx.caller_capability,
        )
    except Exception:
        # No such handler, no dispatcher wired, handler raised — all the
        # same answer. §5.3 gives the framework; an absent or broken
        # handler provides no intelligence, so the conflict stands.
        return None

    if not result.ok:
        return None

    data = result.result.get("data") if isinstance(result.result, dict) else None
    if not isinstance(data, dict) or not data.get("resolved"):
        return None

    merged_hash = data.get("entity")
    if not isinstance(merged_hash, (bytes, bytearray)):
        # `resolved: true` with no usable entity hash is a malformed
        # response. Trusting it would bind whatever came back; refusing it
        # keeps both sides intact under a conflict.
        return None

    merged_hash = bytes(merged_hash)
    if ctx.emit_pathway.content_store.get(merged_hash) is None:
        # The handler resolved to an entity this peer does not hold. Binding
        # a dangling hash would put an unreadable path in the merged trie.
        return None
    return merged_hash


_ABSENT = object()


def _field_state(data: dict[str, Any], key: str) -> Any:
    """A key's state, `(present, value)` as one comparable: absent, or the
    value's ECF bytes. A null value is present, and differs from absent."""
    if key not in data:
        return _ABSENT
    return ecf_encode(data[key])


def _field_plan(
    cs: Any,
    ancestor_h: bytes | None,
    first_h: bytes | None,
    second_h: bytes | None,
) -> tuple[Entity, dict[str, Any], list[str]] | None:
    """§5.2's field merge, as FOLLOWING DRAFT 2 Am. 1 §11.1 (R-7) rules its
    edges: ``(first, decided, conflicting keys)``, or ``None`` where the field
    merge does not apply.

    - Each key is compared as `(present, value)`, values equal when their ECF
      bytes are; ``decided`` binds a key exactly when the chosen side binds
      it, so a key one side removed and the other left unchanged is absent.
    - Only within one type: ``ancestor``, ``first`` and ``second`` share it.
      ``data`` that is not a map on any of the three, a side deleted, or no
      ancestor: the field merge does not apply.
    - A key both sides changed two ways is not in ``decided``: it is listed
      among the conflicts, and the caller decides it.
    """
    if not (ancestor_h and first_h and second_h):
        return None
    if is_deletion_marker(first_h) or is_deletion_marker(second_h) or is_deletion_marker(ancestor_h):
        return None
    ancestor, first, second = cs.get(ancestor_h), cs.get(first_h), cs.get(second_h)
    if ancestor is None or first is None or second is None:
        return None
    if not (ancestor.type == first.type == second.type):
        return None
    if not all(isinstance(e.data, dict) for e in (ancestor, first, second)):
        return None
    decided: dict[str, Any] = {}
    conflicts: list[str] = []
    for key in sorted(set(ancestor.data) | set(first.data) | set(second.data)):
        a = _field_state(ancestor.data, key)
        f = _field_state(first.data, key)
        s_ = _field_state(second.data, key)
        if f == s_ or s_ == a:
            chosen = first.data
        elif f == a:
            chosen = second.data
        else:
            conflicts.append(key)
            continue
        if key in chosen:
            decided[key] = chosen[key]
    return first, decided, conflicts


def _author(cs: Any, entity: Entity, *, store: bool) -> bytes:
    """The merged entity's hash; stored unless this is a dry run."""
    return cs.put(entity) if store else entity.compute_hash()


def _three_way_fields(
    cs: Any,
    ancestor_h: bytes | None,
    local_h: bytes | None,
    remote_h: bytes | None,
    *,
    store: bool,
) -> bytes | None:
    """`three-way` (§5.2): the merged entity's hash, or ``None`` when the path
    is not resolved — the field merge does not apply, or a field conflicts.

    ⛔ **py had no field merge**: under `three-way` every path both sides
    changed was a conflict, where landed §5.2 merges different fields of one
    entity (`REV-THREE-WAY-FIELDS`). No validator row drives it.
    """
    plan = _field_plan(cs, ancestor_h, local_h, remote_h)
    if plan is None or plan[2]:
        return None
    first, decided, _ = plan
    return _author(cs, Entity(type=first.type, data=decided), store=store)


def _uint_field(cs: Any, h: bytes, field: str) -> int | None:
    """``field`` of the entity ``h`` names, when it is a `primitive/uint`."""
    entity = cs.get(h)
    if entity is None or not isinstance(entity.data, dict):
        return None
    value = entity.data.get(field)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _floor_hex(cs: Any, h: bytes) -> str | None:
    """``h`` in the floor format (ECFv1-SHA-256), format code included, as a
    path segment: recomputed over `{type, data}` where ``h`` is in another
    format (derive-to-meet, `SPECIFICATION-FORMAT` §8.4.6)."""
    if h[:1] == bytes([ALG_ECFV1_SHA256]):
        return h.hex()
    entity = cs.get(h)
    if entity is None:
        return None
    return compute_ecf_hash({"type": entity.type, "data": entity.data}, ALG_ECFV1_SHA256).hex()


def _side_rank(
    cs: Any, order: str, h: bytes, beside: str | None, head: dict[str, bytes],
) -> int | None:
    """One side's `keep_both_order` rank (H-8 item 3, KEPT §3r.1): the field
    of the colliding entity, or, with a beside path, of the entity that side's
    head binds at the smallest key under `{beside}{entity_hex}/`."""
    if not beside:
        return _uint_field(cs, h, order)
    entity_hex = _floor_hex(cs, h)
    if entity_hex is None:
        return None
    under = f"{beside}{entity_hex}/"
    keys = [k for k in head if k.startswith(under)]
    if not keys:
        return None
    return _uint_field(cs, head[min(keys)], order)


def _keep_both_ranked(
    cs: Any, order: Any, local_h: bytes, remote_h: bytes,
    *, beside: str | None = None,
    heads: tuple[dict[str, bytes], dict[str, bytes]] = ({}, {}),
) -> tuple[bytes, bytes]:
    """Which side keeps the path (H-8 item 3, KEPT §3p.1, §3r.1): with a
    `keep_both_order`, the side ranked greater; otherwise, and where either
    lacks a rank or they are equal, `low` by content (REVISION 3.21 §2.3),
    whatever the peer's own `merge_order`. ``heads`` are the two sides' head
    bindings, `(local, remote)`, which a beside read ranks from.

    ⛔ The fallback was the smaller VERSION hash (KEPT §3p.1 row three)."""
    by_hash = _order_at_path(cs, local_h, remote_h, "deterministic")
    if not isinstance(order, str) or not order:
        return by_hash
    lo = _side_rank(cs, order, local_h, beside, heads[0])
    r = _side_rank(cs, order, remote_h, beside, heads[1])
    if lo is not None and r is not None and lo != r:
        return (local_h, remote_h) if lo > r else (remote_h, local_h)
    return by_hash


def _keep_both_named(fields: Any) -> set[str] | None:
    """`keep_both_fields` as a set, or ``None`` for *every field*: absent,
    empty, or holding anything that is not a string (KEPT §3p.1)."""
    if not isinstance(fields, list) or not fields:
        return None
    if not all(isinstance(f, str) for f in fields):
        return None
    return set(fields)


def keep_both_name(path: str, hex8: str) -> str:
    """The kept copy's name (H-8 item 4, KEPT §3d.3): `{stem}.keep-both-
    {hex8}{ext}`, so `notes.txt` → `notes.keep-both-{hex8}.txt`. A last
    segment with no `.`, or whose only `.` is its first character, keeps
    `{path}.keep-both-{hex8}` (`Makefile`, `.profile`)."""
    directory, _, segment = path.rpartition("/")
    directory = f"{directory}/" if _ else ""
    dot = segment.rfind(".")
    if dot > 0:
        return f"{directory}{segment[:dot]}.keep-both-{hex8}{segment[dot:]}"
    return f"{path}.keep-both-{hex8}"


def _keep_both(
    cs: Any,
    path: str,
    ancestor_h: bytes | None,
    local_h: bytes,
    remote_h: bytes,
    *,
    fields: Any,
    order: Any,
    store: bool,
    beside: str | None = None,
    heads: tuple[dict[str, bytes], dict[str, bytes]] = ({}, {}),
) -> tuple[bytes, tuple[str, bytes] | None]:
    """`keep-both` as H-8 has it: field by field first; both kept only where
    a field `keep_both_fields` names conflicts. Returns the path's hash and
    the kept copy, if any.

    ⛔ py kept both sides whole, always, and named the copy from the first
    four bytes of the hash **with its format code**, so `00` led every name;
    go and rust take the digest's. One pair of heads gave two roots.
    """
    first, second = _keep_both_ranked(
        cs, order, local_h, remote_h, beside=beside, heads=heads,
    )
    plan = _field_plan(cs, ancestor_h, first, second)
    if plan is not None:
        first_entity, decided, conflicts = plan
        named = _keep_both_named(fields)
        if not any(named is None or k in named for k in conflicts):
            # KEPT §3p.1 row 1: each conflicting field from the side that
            # would keep the path, every other field as the merge decided.
            data = dict(decided)
            for key in conflicts:
                if key in first_entity.data:
                    data[key] = first_entity.data[key]
            return _author(cs, Entity(type=first_entity.type, data=data), store=store), None
    hex8 = get_hash_digest(second)[:4].hex()
    return first, (keep_both_name(path, hex8), second)


def _is_deleted(h: bytes | None) -> bool:
    """A side is deleted when its hash is null or a deletion marker (§5.1)."""
    return h is None or is_deletion_marker(h)


async def _merge_bindings(
    ctx: HandlerContext,
    ancestor_bindings: dict[str, bytes],
    caller_bindings: dict[str, bytes],
    other_bindings: dict[str, bytes],
    strategy: str | None,
    prefix: str = "",
    deletion_resolution: str | None = None,
    dry_run: bool = False,
    *,
    merge_order: str = "deterministic",
    keep_both_fields: Any = None,
    keep_both_order: Any = None,
    keep_both_order_beside: Any = None,
    rule: _RuleRecord | None = None,
) -> tuple[dict[str, bytes], dict[str, dict[str, Any]], list[tuple[str, bytes]]]:
    """§4.4.4's merge loop over flat binding sets: the caller's head against
    the other head, over the merge base's bindings.

    ⭐ **REVISION 3.21: the two sides are ordered at each path, from the two
    entities** (:func:`_order_at_path`), so `local` is `low` under
    `deterministic` and the caller's side under `caller-perspective`. Each
    conflict carries its own ``caller_side``.

    ``strategy`` and ``deletion_resolution`` are the per-call values (``None``
    when the call names none): the strategy decides every edit-against-edit
    path and the resolution every delete-against-edit path, above §5.1's
    cascade. ⛔ A per-call `source-wins` or `target-wins` was applied to every
    path the two heads bound differently, so a path only one side changed
    took the other side's stale entity.

    ``rule`` is the merge base's rule record (FOLLOWING R-4, step 0): where it
    is bound, a path no entry matches takes the default three-way, never the
    peer-local config.

    Async because §5.3's `handler` strategy dispatches to another handler.

    Returns (merged_bindings, conflicts, additional_bindings). A conflict is
    ``{base, local, remote, caller_side, strategy}``.
    """
    cs = ctx.emit_pathway.content_store
    merged: dict[str, bytes] = {}
    conflicts: dict[str, dict[str, Any]] = {}
    additional_bindings: list[tuple[str, bytes]] = []

    # keep-both's rule, each field the per-call value, else the record's
    # (Am. 5 §15); a per-call value read as absent gives none.
    kb_fields = keep_both_fields if _keep_both_named(keep_both_fields) is not None else None
    kb_order = keep_both_order if isinstance(keep_both_order, str) and keep_both_order else None
    kb_beside = _valid_beside(keep_both_order_beside)
    if rule is not None:
        kb_fields = kb_fields if kb_fields is not None else rule.keep_both_fields
        kb_order = kb_order or rule.keep_both_order
        kb_beside = kb_beside or rule.keep_both_order_beside

    async def by_strategy(
        path: str, base_h: bytes | None, local_h: bytes | None, remote_h: bytes | None,
        heads: tuple[dict[str, bytes], dict[str, bytes]],
    ) -> tuple[str, tuple[bool, bytes | None]]:
        """§5.1 `resolve_by_strategy`: ``(strategy, (resolved, hash))``."""
        if strategy is not None:
            effective, handler_path = strategy, None
        elif rule is not None:
            # Step 0: never names a handler (§2.3a).
            effective, handler_path = rule.strategy_for(path), None
        else:
            effective, handler_path = _find_merge_strategy(ctx, prefix, path, local_h, remote_h)

        if effective == MERGE_STRATEGY_HANDLER:
            merged_h = (
                await _dispatch_merge_handler(ctx, handler_path, base_h, local_h, remote_h)
                if handler_path else None
            )
            return effective, (merged_h is not None, merged_h)
        if effective == "source-wins":
            return effective, (True, remote_h)
        if effective == "target-wins":
            return effective, (True, local_h)
        if effective == "keep-both":
            if _is_deleted(local_h) != _is_deleted(remote_h):
                # REVISION 3.21 §2.3 (FOLLOWING §24.4): a deletion marker is
                # never ranked, copied or bound while an edit is kept.
                return effective, (True, remote_h if _is_deleted(local_h) else local_h)
            if local_h is None or remote_h is None:
                return effective, (False, None)
            h, kept = _keep_both(
                cs, path, base_h, local_h, remote_h,
                fields=kb_fields, order=kb_order, store=not dry_run,
                beside=kb_beside, heads=heads,
            )
            if kept is not None:
                additional_bindings.append(kept)
            return effective, (True, h)
        if effective == "three-way":
            merged_h = _three_way_fields(cs, base_h, local_h, remote_h, store=not dry_run)
            return effective, (merged_h is not None, merged_h)
        # `manual`, `lww` (accepted, never resolves: §2.3) and anything else.
        return effective, (False, None)

    for path in caller_bindings.keys() | other_bindings.keys():
        base_h = ancestor_bindings.get(path)
        caller_h = caller_bindings.get(path)
        other_h = other_bindings.get(path)
        if caller_h == other_h:
            if caller_h:
                merged[path] = caller_h
            continue
        if caller_h == base_h:
            # Only the other side changed: take it (it may be a deletion).
            if other_h:
                merged[path] = other_h
            continue
        if other_h == base_h:
            if caller_h:
                merged[path] = caller_h
            continue

        local_h, remote_h = _order_at_path(cs, caller_h, other_h, merge_order)
        heads = (
            (caller_bindings, other_bindings) if local_h == caller_h
            else (other_bindings, caller_bindings)
        )
        effective: str
        resolved: bool
        result: bytes | None
        if _is_deleted(local_h) != _is_deleted(remote_h):
            # A delete against an edit never reaches the default three-way
            # (§5.1); `three-way-fallthrough` alone hands it to the strategy.
            dr = deletion_resolution or (
                rule.deletion_for(path) if rule is not None
                else _find_deletion_resolution(ctx, prefix, path)
            )
            edit = remote_h if _is_deleted(local_h) else local_h
            if dr == "three-way-fallthrough":
                effective, (resolved, result) = await by_strategy(
                    path, base_h, local_h, remote_h, heads,
                )
            else:
                effective, resolved = dr, True
                if dr == "deletion-wins":
                    result = deletion_marker_hash()
                elif dr == "deterministic":
                    # §2.3: the lower of the entity and the marker wins.
                    assert edit is not None
                    result = edit if edit < deletion_marker_hash() else deletion_marker_hash()
                else:
                    # `preserve-on-conflict`, and any value the read-time
                    # guard did not collapse.
                    result = edit
        else:
            effective, (resolved, result) = await by_strategy(
                path, base_h, local_h, remote_h, heads,
            )

        if resolved:
            if result is not None:
                merged[path] = result
            continue

        # Unresolved: `low` at an edit against an edit; the edit at a delete
        # against an edit (REVISION 3.21 §2.2, §2.3). The bound side is
        # `local`. ⛔ A delete left open bound `local` as ordered, which was
        # the deletion marker about half the time (FOLLOWING §23.3, R-16a-1).
        if _is_deleted(local_h):
            local_h, remote_h = remote_h, None
        elif _is_deleted(remote_h):
            remote_h = None
        if local_h is not None:
            merged[path] = local_h
        conflicts[path] = {
            "base": base_h,
            "local": local_h,
            "remote": remote_h,
            "caller_side": "local" if local_h == caller_h else "remote",
            "strategy": effective,
        }

    return merged, conflicts, additional_bindings


# =============================================================================
# Storage Helpers
# =============================================================================


def _get_hash_at_path(ctx: HandlerContext, path: str) -> bytes | None:
    tree = ctx.emit_pathway.entity_tree
    uri = tree.normalize_uri(path)
    return tree.get(uri)


def _get_entity_at_path(ctx: HandlerContext, path: str) -> Entity | None:
    h = _get_hash_at_path(ctx, path)
    if h:
        return ctx.emit_pathway.content_store.get(h)
    return None


def _remove_path(ctx: HandlerContext, path: str, operation: str) -> None:
    """Unbind a revision metadata path through the pathway, under the
    handler's grant (§9.5), so a subscriber sees it go as it saw it come.
    ⛔ It was a bare `entity_tree.remove`: a settled conflict, a deleted branch
    or tag, a cleared active branch, all bound with an event and removed
    without one."""
    emit = ctx.emit_pathway
    uri = emit.entity_tree.normalize_uri(path)
    if emit.entity_tree.get(uri) is not None:
        emit.delete(uri, EmitContext.from_handler_grant(ctx, operation))


def _list_prefix(ctx: HandlerContext, prefix: str) -> list[str]:
    tree = ctx.emit_pathway.entity_tree
    full_prefix = resolve_prefix(prefix, tree.local_peer_id)
    uris = tree.list_prefix(full_prefix)
    return [uri[len(full_prefix):] for uri in uris]


def _resolve_ref(
    ctx: HandlerContext,
    ph: str,
    ref: str | bytes,
    prefix: str,
    supplied: set[bytes] | None = None,
) -> bytes | None:
    """Resolve a ref to an ADMITTED version hash (branch name, tag name, or
    hash), or ``None`` — held-but-inadmissible and not held alike.

    The bytes arm is where a caller names a version by hash, so it is the
    admission seam (`_admit_version`). A name resolves to one of the prefix's
    own references, which is an anchor by construction; the principal must
    still be able to read the history it names."""
    if isinstance(ref, bytes):
        return ref if _admit_version(ctx, prefix, ph, ref, supplied) else None
    if not isinstance(ref, str) or not _principal_may_get(ctx, prefix):
        return None

    # Try branch name
    branch_entity = _get_entity_at_path(ctx, _branch_path(ph, ref))
    if branch_entity and branch_entity.type == "system/hash":
        return branch_entity.data.get("hash")

    # Try tag name
    tag_entity = _get_entity_at_path(ctx, _tag_path(ph, ref))
    if tag_entity and tag_entity.type == "system/hash":
        return tag_entity.data.get("hash")

    return None


def _get_config(ctx: HandlerContext, ph: str) -> dict[str, Any]:
    """Get revision config by prefix hash, or defaults."""
    config_entity = _get_entity_at_path(ctx, _config_path_for_prefix(ph))
    if config_entity and config_entity.type == "system/revision/config":
        return config_entity.data
    return {}


def _advance_head(
    emit: EmitPathway,
    ph: str,
    version_hash: bytes,
    emit_ctx: EmitContext | None,
) -> None:
    """Bind head, and the active branch, to ``version_hash`` — pathway-level, so
    startup recovery (which has no handler context) advances head the same way."""
    head_entity = Entity(type="system/hash", data={"hash": version_hash})
    emit.emit(_head_path(ph), head_entity, emit_ctx)

    ab_hash = emit.entity_tree.get(emit.entity_tree.normalize_uri(_active_branch_path(ph)))
    ab_entity = emit.content_store.get(ab_hash) if ab_hash is not None else None
    if ab_entity is not None and ab_entity.type == "primitive/string":
        emit.emit(_branch_path(ph, ab_entity.data), head_entity, emit_ctx)


def _update_head_and_branch(
    ctx: HandlerContext,
    ph: str,
    version_hash: bytes,
    operation: str = "commit",
) -> None:
    """Update HEAD and advance active branch pointer."""
    _advance_head(
        ctx.emit_pathway, ph, version_hash,
        EmitContext.from_handler_grant(ctx, operation),
    )


# =============================================================================
# One act is one version (EXTENSION-REVISION 3.17 H-11)
# =============================================================================
#
# ⛔ `PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-
# ITS-PREFIX` §3e.3 — a data-loss path in landed text. §4.4.4 advanced head to
# `V_merge` and THEN applied N bindings one write at a time; under auto-version
# each write minted `V_i` whose §6.1 marker emission diffed against a parent
# that already bound all N paths, so **`V_i` bound the N−i paths not yet applied
# to the deletion marker** — an explicit delete since v3.1 — and head ended on
# the last intermediate, never on the version the operation named. The rule:
#
#   1. merge (FF, no-head and three-way, and the pull that wraps it),
#      cherry-pick and revert apply with auto-version suppressed **for their
#      own prefix only** — a covering parent config still captures each write;
#   2. head and the active branch advance ONCE, after the last binding;
#   3. the version being applied is recorded at `system/revision/{H}/applying`
#      before the first binding and removed after head advances; a record
#      found is completed before the prefix is served — at startup
#      (`AutoVersionExtension.initialize`) and at the top of every operation
#      on the prefix (`revision_handler`).
#
# NOT checkout (§3e.3 *"Not in H-11"*): its *"a new descendant of
# `target_version`"* is auto-version's doing too, and is carried to be ruled on
# its own. checkout never enters `_transcription`, so it is versioned per write
# exactly as before.
#
# Push-integrate on the receiver is in the rule's list and is NOT built here:
# this peer has no receiver half (`receive-version`/`update-head`, which our
# `push` sends, are operations no revision handler here answers).

#: The operations whose own writes to their own prefix their own version
#: records (§6.1's carve-out). checkout is deliberately absent (see above).
TRANSCRIPTION_OPERATIONS = frozenset({"merge", "cherry-pick", "revert", "recover-apply"})

#: Per peer — keyed by the pathway, because one process runs several peers in
#: the tests and a module-level set would suppress one peer's auto-version on
#: another's transcription. Values are ABSOLUTE prefixes (`resolve_prefix`), the
#: form `auto_version._fire_for_config` matches on.
_TRANSCRIBING: weakref.WeakKeyDictionary[EmitPathway, set[str]] = weakref.WeakKeyDictionary()


def _applying_path(ph: str) -> str:
    return f"system/revision/{ph}/applying"


#: kept-version §3l, binding-admits Am. 9 §22.2's first row (H11-AUTH-3):
#: *"only an `applying` record the apply wrote arms its completion. Any other
#: is removed and binds nothing."* The completion applies the version the
#: record names to the prefix, so a writer of `system/revision/{H}/applying`
#: otherwise chose the version this peer's own apply would bind.
_APPLYING_ARMED_KIND = "revision/applying"

#: kept-version §3g.4 `[MUST]`: the `applying` record's type.
APPLYING_TYPE = "system/revision/applying"


def _applying_generation(record: Entity) -> bytes:
    from entity_core.storage.armed import record_generation

    return record_generation(record.type, record.data)


def is_transcription_write(emit: EmitPathway, prefix_abs: str, event: ChangeEvent) -> bool:
    """Is ``event`` a transcription's own write to ``prefix_abs``, which its own
    version records (§6.1 as H-11 item 1 amends it)? Both halves are needed:
    the prefix must be the one being transcribed — so a parent config is never
    suppressed — and the write must be the transcription's — so a write of
    another kind landing in the window is still captured."""
    held = _TRANSCRIBING.get(real_pathway(emit))
    if not held or prefix_abs not in held:
        return False
    ectx = event.context
    return ectx is not None and ectx.operation in TRANSCRIPTION_OPERATIONS


@contextmanager
def _transcription(emit: EmitPathway, prefix: str):
    prefix_abs = resolve_prefix(prefix, emit.entity_tree.local_peer_id)
    held = _TRANSCRIBING.setdefault(real_pathway(emit), set())
    nested = prefix_abs in held
    held.add(prefix_abs)
    try:
        yield
    finally:
        if not nested:
            held.discard(prefix_abs)


#: ``_transcribe``'s answer when head moved after the operation read it.
STALE = None


def _transcribe(
    ctx: HandlerContext,
    prefix: str,
    ph: str,
    target: bytes,
    emit_ctx: EmitContext | None,
    apply: Callable[[dict[str, bytes]], list[dict[str, Any]]],
    *,
    from_head: bytes | None,
) -> list[dict[str, Any]] | None:
    """Record → apply (suppressed) → advance head once → remove the record.

    ⭐ **REVISION 3.18 §4.4.4 `transcribe`** — head is compare-and-swapped
    against ``from_head``, the head the operation read, and ``apply`` binds
    conditionally against that head's trie (it receives the bindings). A
    head that moved answers :data:`STALE` (the caller's ``200
    stale_local_head_retry``, no ``version``).

    ⚠ **The compare comes FIRST here, as go builds it** (go ``-14-e`` R-11,
    routed to arch): 3.18's pseudocode lands the conditional bindings and
    then compare-and-swaps, so a stale head leaves those bindings in the live
    tree under no version, and the next unrelated write's auto-version
    records the merge's content under someone else's version. Checked first,
    nothing is applied and the answer code is the same. Here the two orders
    differ only in that: ``apply`` and the head advance run with no await
    between them, so once the compare passes nothing can move head before it
    advances.

    ``apply`` writes the bindings and returns its cascade warnings. It runs
    with no await inside, so no other writer interleaves (§6.1's per-prefix
    serialization is asyncio's single thread here). If it raises, the record
    stays and the apply is completed before the prefix is next served.

    ⛔ **The record carries the capability the apply ran under** (kept-version
    §3j.2 `[MUST]`), and its chain is kept as stored authority (core §6.5):
    completing the apply is a row-1 access under it, checked again then. It
    was a bare `system/hash` of the version, and the completion took its
    authority from the record."""
    emit = ctx.emit_pathway
    tree = emit.entity_tree
    head_hash = tree.get(tree.normalize_uri(_head_path(ph)))
    head = _unwrap_version_ref(emit.content_store, head_hash) if head_hash is not None else None
    if head != from_head:
        return STALE
    from_bindings = (
        (_bindings_of_version(emit.content_store, head) or {}) if head is not None else {}
    )
    data: dict[str, Any] = {
        "prefix": resolve_prefix(prefix, tree.local_peer_id),
        "version": target,
    }
    if head is not None:
        data["from"] = head
    cap_hash = None if peer_own_act(ctx) else getattr(ctx, "caller_capability_hash", None)
    if isinstance(cap_hash, (bytes, bytearray)) and cap_hash:
        data["capability"] = bytes(cap_hash)
    record = Entity(type=APPLYING_TYPE, data=data)
    record_uri = tree.normalize_uri(_applying_path(ph))
    emit.emit(record_uri, record, emit_ctx)
    emit.armed_records.arm(_APPLYING_ARMED_KIND, record_uri, _applying_generation(record))
    if "capability" in data:
        # Retained while the record is bound; its removal ends it (whether
        # the apply finishes, a completion runs or refuses, or §3l removes it).
        retain_while_bound(ctx, "revision")
        keep_callers_chain(ctx, effect_at(ctx, "revision", record_uri))
    with _transcription(emit, prefix):
        warnings = apply(from_bindings)
    _advance_head(emit, ph, target, emit_ctx)
    if emit.entity_tree.get(record_uri) is not None:
        emit.delete(record_uri, emit_ctx)
    emit.armed_records.disarm(_APPLYING_ARMED_KIND, record_uri)
    return warnings


def _transcribe_bindings(
    ctx: HandlerContext,
    prefix: str,
    ph: str,
    target: bytes,
    operation: str,
    bindings: dict[str, bytes],
    *,
    from_head: bytes | None,
) -> list[dict[str, Any]] | None:
    """`_transcribe` for an operation that applies a whole binding set."""
    emit_ctx = EmitContext.from_handler_grant(ctx, operation)
    return _transcribe(
        ctx, prefix, ph, target, emit_ctx,
        lambda read: _apply_bindings_on_pathway(
            ctx.emit_pathway, bindings, prefix, emit_ctx, from_bindings=read,
        )["cascade_warnings"],
        from_head=from_head,
    )


def _stale_head(result_type: str, prefix: str, **named: Any) -> dict[str, Any]:
    """REVISION 3.18 §4.4.4 `[MUST]`: the operation answers ``200`` with
    ``status: "stale_local_head_retry"`` and names no version."""
    return {
        "status": 200,
        "result": {"type": result_type, "data": {
            "prefix": prefix, "status": "stale_local_head_retry", **named,
        }},
    }


def _binding_writes(
    emit: EmitPathway,
    prefix: str,
    bindings: dict[str, bytes],
    removals: Iterable[str] = (),
) -> list[str]:
    """The paths an apply of ``bindings`` (then an unbind of ``removals``)
    would actually write in the live tree under ``prefix``: a binding to a
    different hash, a marker over a bound path, an unbind of a bound path.
    Reserved revision metadata is the handler's own write and is left out,
    as the apply leaves it out."""
    tree = emit.entity_tree
    out: list[str] = []
    for rel, h in bindings.items():
        uri = tree.normalize_uri(prefix + rel)
        if _is_reserved(uri):
            continue
        live = tree.get(uri)
        if (live is not None) if is_deletion_marker(h) else (live != h):
            out.append(rel)
    for rel in removals:
        uri = tree.normalize_uri(prefix + rel)
        if not _is_reserved(uri) and tree.get(uri) is not None:
            out.append(rel)
    return out


def _diff_binding_writes(emit: EmitPathway, prefix: str, diff: dict[str, Any]) -> list[str]:
    """:func:`_binding_writes` for an `_apply_version_diff` apply."""
    bindings = dict(diff["added"])
    bindings.update({p: c["target_hash"] for p, c in diff["changed"].items()})
    return _binding_writes(emit, prefix, bindings, diff["removed"])


def _binding_write_refusal(
    ctx: HandlerContext, prefix: str, operation: str, rels: Iterable[str],
) -> dict[str, Any] | None:
    """EXTENSION-REVISION §9.5's caller-authorized binding write: every path
    the operation binds or unbinds is `put` on that path under the caller's
    capability, in the tree's frame, with the handler's grant as the ceiling.
    *"If any path is denied, the entire operation MUST fail — no partial
    writes"*, so this runs over the whole write set before head or any
    binding moves.

    It was one check of the operation on the prefix, then every binding
    under the handler's grant: a caller with `merge`, `pull`, `checkout`,
    `cherry-pick` or `revert` on a prefix bound paths under it it held no
    `put` on (go `-25-a` §2, measured by `revision.write_put_per_path_checkout`)."""
    for rel in rels:
        path = prefix + rel
        if not ctx.check_caller_permission("put", path, handler_pattern="system/tree"):
            return _error_response(
                403, "capability_denied",
                f"{operation}: the caller's capability does not cover put on "
                f"{path} (EXTENSION-REVISION §9.5)",
            )
    return None


def _apply_version_diff(
    emit: EmitPathway,
    prefix: str,
    diff: dict[str, Any],
    emit_ctx: EmitContext,
    from_bindings: dict[str, bytes],
) -> tuple[int, list[dict[str, Any]]]:
    """Apply a `_compute_snapshot_diff` result to the live tree — cherry-pick's
    and revert's apply, which touch only the diff's paths, each a
    :func:`_bind_if_live_holds` against ``from_bindings``.

    Rev 6 #10 — checkout, revert, cherry-pick and merge leave **every reserved
    subtree** as it is (rust's A-1, widened by arch); this writes the live tree
    directly rather than through `_apply_bindings_on_pathway`, so the skip is
    owed here too. The reservation's own choke point would turn the gap into a
    FAILED operation rather than a bypass. A.8 / §4.4.4 Amendment 3:
    marker-valued target hashes translate to live-tree unbinds."""
    warnings: list[dict[str, Any]] = []
    applied = 0
    tree = emit.entity_tree
    moves = [(path, h) for path, h in diff["added"].items()]
    moves += [(path, change["target_hash"]) for path, change in diff["changed"].items()]
    moves += [(path, None) for path in diff["removed"]]
    for path, target in moves:
        uri = tree.normalize_uri(prefix + path)
        if _is_reserved(uri):
            continue
        bound, result = _bind_if_live_holds(emit, uri, path, target, from_bindings, emit_ctx)
        if not bound:
            continue
        if (warning := _cascade_warning(path, result)) is not None and result.status == 207:
            warnings.append(warning)
        applied += 1
    return applied, warnings


def complete_pending_apply(
    emit: EmitPathway, prefix: str, emit_ctx: EmitContext | None = None,
) -> bool:
    """H-11 item 3: finish an apply recorded for ``prefix``, if there is one.

    Head still names the version the apply started from — it advances only
    after the last binding — so the bindings that move the tree from head's
    trie to the recorded version's are re-applied (idempotent), and head then
    advances. A record left after head already advanced is only removed.
    Returns whether a record was found."""
    tree = emit.entity_tree
    cs = emit.content_store
    ph = compute_ecf_hash({
        "type": "system/tree/path",
        "data": resolve_prefix(prefix, tree.local_peer_id),
    }).hex()
    record_uri = tree.normalize_uri(_applying_path(ph))
    record_hash = tree.get(record_uri)
    if record_hash is None:
        return False
    if emit_ctx is None:
        emit_ctx = EmitContext(
            author=tree.local_peer_id, source="handler",
            handler_pattern=REVISION_HANDLER_PATTERN, operation="recover-apply",
        )
    record = cs.get(record_hash)
    if record is None or not emit.armed_records.is_armed(
        _APPLYING_ARMED_KIND, record_uri, _applying_generation(record),
    ):
        # §3l: not one the apply wrote — removed, and it binds nothing.
        logger.info(
            "revision: the applying record at %s is not one an apply wrote: "
            "removed, nothing applied (kept-version §3l)", record_uri,
        )
        own_code_pathway(emit, REVISION_HANDLER_PATTERN).delete(record_uri, emit_ctx)
        return True
    # The record and head are REVISION's own namespace (§9.5), written under
    # its grant (core -C Am. 8 §14); the bindings are the principal's.
    own = own_code_pathway(emit, REVISION_HANDLER_PATTERN)
    target = record.data.get("version") if isinstance(record.data, dict) else None
    head_hash = tree.get(tree.normalize_uri(_head_path(ph)))
    head = _unwrap_version_ref(cs, head_hash) if head_hash is not None else None
    recorded_from = record.data.get("from") if isinstance(record.data, dict) else None
    if isinstance(target, bytes) and head != target and head != recorded_from:
        # ⭐ REVISION 3.18 §4.4.4 `[MUST]` (REV-APPLY-FOREIGN-HEAD): *"When
        # head is neither the record's version nor `from`, another act moved
        # the prefix after the apply stopped: the record is removed, nothing
        # more is bound, and head stays where it is."* This completed the
        # apply anyway — re-applying the recorded version over the other
        # act's head and advancing head past it.
        logger.info(
            "revision: head at %s moved after the apply recorded at %s stopped: "
            "removed, nothing applied (REVISION 3.18 §4.4.4)", prefix, record_uri,
        )
    elif isinstance(target, bytes) and head != target:
        target_bindings = _bindings_of_version(cs, target) or {}
        from_bindings = (_bindings_of_version(cs, head) or {}) if head is not None else {}
        moved = {
            p: h for p, h in target_bindings.items() if from_bindings.get(p) != h
        }
        why = _completion_refusal(emit, record, prefix, moved)
        if why is not None:
            # §3j.2: binds nothing more; head stays at `from`; the bindings
            # that already landed stay (each was authorized when written).
            logger.info(
                "revision: the apply recorded at %s is not completed: %s "
                "(kept-version §3j)", record_uri, why,
            )
        else:
            with _transcription(emit, prefix):
                _apply_bindings_on_pathway(
                    emit, moved, prefix, emit_ctx, from_bindings=from_bindings,
                )
            _advance_head(own, ph, target, emit_ctx)
    own.delete(record_uri, emit_ctx)
    emit.armed_records.disarm(_APPLYING_ARMED_KIND, record_uri)
    return True


def _completion_refusal(
    emit: EmitPathway, record: Entity, prefix: str, moved: dict[str, bytes],
) -> str | None:
    """Why completing the recorded apply would not be authorized, or ``None``
    (kept-version §3j.2 `[MUST]`): a row-1 access under the standing
    capability the apply ran under. It is verified from what was kept — held,
    every link held, valid now, none revoked, its root's issuance record held
    (core §6.5, :func:`stored_token_not_live`) — and every binding is `put` on
    its path under it, in its granter's frame. A record naming no capability
    completes nothing: the peer's own apply is the peer's to do again.

    The serve-bound ceiling §3j.2 names is REVISION's declared bound, which is
    the any-caller-path one, so it refuses nothing here and is not re-read."""
    import time

    from entity_core.capability.checking import check_path_permission, granter_frame_peer_id
    from entity_core.capability.record_lifetime import stored_token_not_live

    tree, cs = emit.entity_tree, emit.content_store
    cap_hash = record.data.get("capability") if isinstance(record.data, dict) else None
    if not isinstance(cap_hash, bytes):
        return "the record names no capability"
    try:
        why = stored_token_not_live(cap_hash, tree, cs, now_ms=int(time.time() * 1000))
    except Exception:  # noqa: BLE001 — a read that failed verifies nothing
        return "the stored capability could not be read"
    if why is not None:
        return f"the capability it ran under is {why}"
    cap = cs.get(cap_hash)
    cap_data = cap.data if cap is not None and isinstance(cap.data, dict) else {}
    local = tree.local_peer_id

    def _identity(h: bytes) -> dict[str, Any] | None:
        e = cs.get(bytes(h))
        return e.to_dict() if e is not None else None

    frame = granter_frame_peer_id(cap_data, local, _identity)
    if frame is None:
        return "the capability's granter frame does not resolve"
    for rel in moved:
        path = tree.normalize_uri(prefix + rel)
        # No request, so no resolver: nothing declared, and an entry that
        # carries a constraint is skipped (§5.6) — fail closed.
        if not check_path_permission(
            cap_data, "put", path, local, "system/tree", granter_peer_id=frame,
            declared_constraint_keys=frozenset(),
        ):
            return f"the capability does not cover put on {path}"
    return None


def _settle_prefix(ctx: HandlerContext, prefix: Any) -> None:
    """Complete a pending apply before an operation reads or moves ``prefix``
    (go `settlePrefix`, c36f1442): one index read when there is none."""
    if not isinstance(prefix, str) or (prefix and not prefix.endswith("/")):
        return
    complete_pending_apply(
        ctx.emit_pathway, prefix, EmitContext.from_handler_grant(ctx, "recover-apply"),
    )


def _unwrap_version_ref(cs: ContentStore, bound: bytes | None) -> bytes | None:
    """A reference here binds either the version entry itself or a
    `system/hash` wrapper naming it (head, branches and tags are wrapped;
    `remotes/*` is read raw by `status`). Either way, the version hash."""
    if bound is None:
        return None
    entity = cs.get(bound)
    if entity is None:
        return None
    if entity.type == VERSION_ENTRY_TYPE:
        return bound
    if entity.type == "system/hash":
        h = entity.data.get("hash") if isinstance(entity.data, dict) else None
        return h if isinstance(h, bytes) else None
    return None


# =============================================================================
# A hash the caller names is authority to nothing (core -L; ext A-67)
# =============================================================================
#
# `PROPOSAL-POST-0.8.3.33-L-A-HASH-THE-CALLER-NAMES-IS-AUTHORITY-TO-NOTHING`
# (with Amendments 1-3) and `PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-
# SUPPLIED-OR-COULD-ALREADY-READ` DRAFT 3 + Amendment 1 (§13): a version, trie
# node or entity this handler reaches by a hash the request names is admitted
# only when the principal SUPPLIED it in this operation, or may already READ
# it from the anchor the request names. Holding is never admission, and an
# inadmissible hash is answered exactly as a hash not held.
#
# - A prefix's history is everything reachable, by parent links, from any
#   reference it keeps: head, `branches/*`, `tags/*`, `remotes/*` (core -L
#   Amendment 2 item 2). The walk is bounded and fails closed.
# - *May read the history* is `get` over the bindings, per path (Amendment 3
#   item 6): `ctx.caller_may_get`, the presented capability AND
#   `system/tree`'s serve bound. A capability for REVISION's own operations
#   decides only whether the operation is dispatched.
# - The peer's own act — no capability AND the dispatch marked `PEER` (core -C
#   Amendment 1), never absence alone — reads the store (row 2 of core §6.8).
#   `_scoped` is the one test.
# - A version reachable from a reference had its trie admitted by the
#   operation that wrote the reference (Amendment 3 item 2): commit computes
#   it, a merge builds it from admitted inputs, and `fetch`/`pull` write
#   `remotes/*` only after the whole trie was received.

#: Bound on a reachability walk: distinct versions loaded, summed over every
#: anchor. A version further than this from every reference is not admitted —
#: the answer a version not held gets. Mirrors go `admitWalkLimit`.
ADMIT_WALK_LIMIT = 1 << 16


def _scoped(ctx: HandlerContext) -> bool:
    """Is what this operation reads bounded by a principal's capability?

    Everything but the peer's own act (core -C Amendment 1): a presented
    capability, decodable or not, and an absent one on a dispatch not marked
    the peer's own — which reads as a principal holding nothing, so every
    gate below refuses or filters it with the answer it already gives.

    ⛔ This was ``_presents_capability`` — *"is there a ``grants`` list"* —
    so an ABSENT capability and one that did not DECODE both read the store
    unscoped, at about ten operations (``ROUTING-2026-11-23-a-…`` §1.1).
    """
    return not peer_own_act(ctx)


def _history_refusal(ctx: HandlerContext, prefix: str) -> dict[str, Any] | None:
    """A-67 §15.3 / `-L` Amendment 5 item 2: a history is readable only under
    `get` of the prefix itself. The refusal is `403 capability_denied`,
    decided by the caller's capability alone and before anything is read, so
    it is the same answer whether or not the history exists. It gates every
    operation that reads a history's references or walks from them: `log`,
    `fetch`, `fetch-diff`, `diff`, `find-ancestor`, `status`, and `branch` and
    `tag` `list`."""
    if not _scoped(ctx):
        return None
    from entity_core.capability.checking import check_path_permission
    from entity_core.handlers.context import constraint_keys_declared

    if check_path_permission(
        ctx.caller_capability, "get", prefix, ctx.local_peer_id,
        handler_pattern="system/tree",
        granter_peer_id=ctx.caller_capability_granter_peer_id,
        # §5.6: the skip, for `system/tree`. Omitted, `None` read an entry
        # carrying a constraint the tree handler does not declare as
        # unconstrained, and `log` answered 200.
        declared_constraint_keys=constraint_keys_declared(ctx, "system/tree"),
    ):
        return None
    return _error_response(
        403, "capability_denied", "Capability doesn't grant get on the history's prefix",
    )


def _created(
    ctx: HandlerContext, prefix: str, named: dict[str, str], version: bytes | None,
) -> dict[str, Any]:
    """A `branch`/`tag` `create` result: `version` only for a caller the
    history gate admits (go `-22-c` §1, REVISION §4.3.10)."""
    data: dict[str, Any] = {"status": "created", **named}
    if _history_refusal(ctx, prefix) is None:
        data["version"] = version
    return data


def _readable_bindings(
    ctx: HandlerContext, prefix: str, bindings: dict[str, bytes],
) -> dict[str, bytes]:
    """``bindings`` (prefix-relative) at the paths the principal may `get`.

    A-67 §15.3: *"within an admitted history, `diff` and `status` answer per
    path. A path the caller cannot `get` does not appear."*"""
    if not _scoped(ctx):
        return bindings
    return {p: h for p, h in bindings.items() if _principal_may_get(ctx, prefix + p)}


def _principal_may_get(ctx: HandlerContext, path: str) -> bool:
    """Could the principal `system/tree:get` ``path`` now?"""
    if not _scoped(ctx):
        return True
    return ctx.caller_may_get(path)


def _version_anchors(ctx: HandlerContext, ph: str) -> list[bytes]:
    """Every reference the prefix's history keeps, unwrapped to version hashes."""
    tree = ctx.emit_pathway.entity_tree
    cs = ctx.emit_pathway.content_store
    out: list[bytes] = []
    head = _unwrap_version_ref(cs, tree.get(tree.normalize_uri(_head_path(ph))))
    if head is not None:
        out.append(head)
    for kind in ("branches", "tags", "remotes"):
        for uri in tree.list_prefix(tree.normalize_uri(f"system/revision/{ph}/{kind}/")):
            v = _unwrap_version_ref(cs, tree.get(uri))
            if v is not None:
                out.append(v)
    return out


def _reachable(ctx: HandlerContext, anchors: list[bytes], target: bytes) -> bool:
    visited: set[bytes] = set()
    queue: deque[bytes] = deque()
    for a in anchors:
        if a not in visited:
            visited.add(a)
            queue.append(a)
    loaded = 0
    while queue:
        current = queue.popleft()
        if current == target:
            return True
        if loaded >= ADMIT_WALK_LIMIT:
            return False
        loaded += 1
        version = _get_version_entity(ctx, current)
        if version is None:
            continue
        for parent in version.data.get("parents") or []:
            if isinstance(parent, bytes) and parent not in visited:
                visited.add(parent)
                queue.append(parent)
    return False


def _snapshot_in_history(ctx: HandlerContext, prefix: str, ph: str, root: Any) -> bool:
    """A caller-named trie root is admitted only as the root of a version
    reachable from a reference of the prefix's history, which the principal
    may read (go `rootAdmitted`). No SUPPLIED arm: a root the caller carried
    is a node it built, and every node below would be read by hash."""
    if not isinstance(root, bytes) or not _principal_may_get(ctx, prefix):
        return False
    visited: set[bytes] = set()
    queue: deque[bytes] = deque()
    for a in _version_anchors(ctx, ph):
        if a not in visited:
            visited.add(a)
            queue.append(a)
    loaded = 0
    while queue and loaded < ADMIT_WALK_LIMIT:
        loaded += 1
        version = _get_version_entity(ctx, queue.popleft())
        if version is None:
            continue
        if version.data.get("root") == root:
            return True
        for parent in version.data.get("parents") or []:
            if isinstance(parent, bytes) and parent not in visited:
                visited.add(parent)
                queue.append(parent)
    return False


def _version_in_history(ctx: HandlerContext, prefix: str, ph: str, v: Any) -> bool:
    """The READABLE arm alone: ``v`` is reachable from a reference of the
    prefix's history, and the principal may read that history."""
    return (
        isinstance(v, bytes)
        and _principal_may_get(ctx, prefix)
        and _reachable(ctx, _version_anchors(ctx, ph), v)
    )


def _admit_version(
    ctx: HandlerContext,
    prefix: str,
    ph: str,
    v: Any,
    supplied: set[bytes] | None = None,
) -> bool:
    """A-67 §1/§2/§3's version rows: a version hash the caller names is
    admitted only if it is a held version entry and was SUPPLIED in this
    operation (received by `pull`), or is in the prefix's history."""
    if not isinstance(v, bytes) or _get_version_entity(ctx, v) is None:
        return False
    if supplied is not None and v in supplied:
        return True
    return _version_in_history(ctx, prefix, ph, v)


def _shallow_history(version: bytes | None) -> dict[str, Any]:
    """`409 shallow_history` carrying `version` (FOLLOWING R-3 §3.3, §11.3):
    the version whose parents are not all held, or, where what is missing is
    the base's rule record, the merge base (§11.2)."""
    return _error_response(
        409, "shallow_history",
        "the merge needs history this peer does not hold; pull deepens it",
        version=version,
    )


def _version_not_found() -> dict[str, Any]:
    """The one answer for a version not held AND for one held but not
    admitted (core -L L2: same status, code and body). A-67 §7's rows name
    `404 version_not_found`. The message carries no hash, so two requests
    naming different hashes get byte-identical bodies."""
    return _error_response(404, "version_not_found", "Version not found")


def _readable_nodes_and_leaves(
    ctx: HandlerContext, prefix: str, ph: str,
) -> tuple[bool, set[bytes], set[bytes]]:
    """What of the prefix's history the principal may read LOCALLY, for
    deciding whether a trie node a remote names may be used without
    receiving it (core -L Amendment 3 items 2, 5, 6; go `localReadable`).

    Returns (everything, nodes, leaves): the nodes of the tries the anchors
    name, and the leaves of those tries bound at paths the principal may
    `get`. Deliberately a SUBSET of what the principal may read — only the
    anchors' tries, not every ancestor's — so it fails closed: anything
    outside it is fetched, which is the safe default."""
    if not _scoped(ctx):
        return True, set(), set()
    nodes: set[bytes] = set()
    leaves: set[bytes] = set()
    if not _principal_may_get(ctx, prefix):
        return False, nodes, leaves
    cs = ctx.emit_pathway.content_store
    may_get: dict[str, bool] = {}

    def walk(h: bytes) -> None:
        if h in nodes:
            return
        node = cs.get(h)
        if node is None or node.type != TRIE_NODE_TYPE:
            return
        nodes.add(h)
        for entry in node.data.get("data", []):
            if isinstance(entry, (bytes, bytearray)):
                walk(bytes(entry))
                continue
            for pair in entry:
                path = prefix + str(pair[0])
                if path not in may_get:
                    may_get[path] = _principal_may_get(ctx, path)
                if may_get[path]:
                    leaves.add(bytes(pair[1]))

    for anchor in _version_anchors(ctx, ph):
        version = _get_version_entity(ctx, anchor)
        root = version.data.get("root") if version is not None else None
        if isinstance(root, bytes):
            walk(root)
    return False, nodes, leaves


class _PathReader:
    """Core -L Amendment 3 item 6 at the RESPONDER (go `pathReader`): what of
    a trie this peer serves to the principal.

    A leaf is servable exactly when the principal may `get` a path it is bound
    at in that trie (``prefix + key``), now. A trie node is servable only when
    EVERY binding below it is readable (A-67 Amendment 2 §14.1, *a mixed
    node*): a node names its bindings' keys and value hashes, and a hash is a
    read, so a node with one unreadable binding beneath it discloses that
    binding and answers as not held. A HAMT node cannot be filtered, so a
    partial reader cannot follow a whole history by transfer; its road is a
    view. On the peer's own act (core -C Amendment 1) everything held is
    served."""

    def __init__(self, ctx: HandlerContext, prefix: str) -> None:
        self._ctx = ctx
        self._prefix = prefix
        self.all = not _scoped(ctx)
        self._may_get: dict[str, bool] = {}
        self._stats: dict[bytes, tuple[bool, bool]] = {}
        self._leaves: set[bytes] = set()

    def walk(self, h: bytes) -> tuple[bool, bool]:
        """(any readable leaf below, any unreadable leaf below) — memoized."""
        if h in self._stats:
            return self._stats[h]
        readable = unreadable = False
        node = self._ctx.emit_pathway.content_store.get(h)
        if node is None or node.type != TRIE_NODE_TYPE:
            return readable, unreadable
        for entry in node.data.get("data", []):
            if isinstance(entry, (bytes, bytearray)):
                r, u = self.walk(bytes(entry))
                readable, unreadable = readable or r, unreadable or u
                continue
            for pair in entry:
                path = self._prefix + str(pair[0])
                if path not in self._may_get:
                    self._may_get[path] = _principal_may_get(self._ctx, path)
                if self._may_get[path]:
                    readable = True
                    self._leaves.add(bytes(pair[1]))
                else:
                    unreadable = True
        self._stats[h] = (readable, unreadable)
        return readable, unreadable

    def servable_node(self, h: bytes) -> bool:
        if self.all:
            return True
        # It was `readable or not unreadable`: a mixed node was served, and
        # with it the names and hashes under an excluded subtree (P-25c-1).
        _, unreadable = self.walk(h)
        return not unreadable

    def serves(self, h: bytes) -> bool:
        """Is ``h`` — a node or leaf of a trie already walked — servable?"""
        if self.all or h in self._leaves:
            return True
        if h in self._stats:
            return self.servable_node(h)
        return False


def _carried_by_hash(ctx: HandlerContext) -> dict[bytes, Entity]:
    """What the request carried, keyed by the hash THIS peer computes from
    each entity — never by the map key the request chose (A-67 §1; core -L
    §3 *supplied*)."""
    out: dict[bytes, Entity] = {}
    for carried in (ctx.included or {}).values():
        if not isinstance(carried, dict):
            continue
        try:
            # The declared hash is VERIFIED by `from_dict` under its own format,
            # never taken from the map key, and never re-derived under the home.
            entity = Entity.from_dict({
                "type": carried["type"], "data": carried["data"],
                "content_hash": carried.get("content_hash"),
            })
        except (KeyError, TypeError, ValueError):
            continue
        out[entity.compute_hash()] = entity
    return out


def _carried_trie_hashes(carried: dict[bytes, Entity], root: bytes) -> set[bytes]:
    """Every node and leaf hash of the trie at ``root``, reading nodes ONLY
    from what was carried — never from the store (a version admits no trie by
    itself, core -L Amendment 3 item 2)."""
    out: set[bytes] = set()

    def walk(h: bytes) -> None:
        if h in out:
            return
        node = carried.get(h)
        if node is None:
            return
        out.add(h)
        if node.type != TRIE_NODE_TYPE:
            return
        for entry in node.data.get("data", []):
            if isinstance(entry, (bytes, bytearray)):
                walk(bytes(entry))
            else:
                for pair in entry:
                    out.add(bytes(pair[1]))

    walk(root)
    return out


def _bindings_of_version(cs: ContentStore, version_hash: bytes) -> dict[str, bytes] | None:
    version = cs.get(version_hash)
    if version is None or version.type != VERSION_ENTRY_TYPE:
        return None
    root = version.data.get("root")
    if not root:
        return None
    return dict(collect_all_bindings(root, "", cs))


# =============================================================================
# Handler Entry Point
# =============================================================================


async def revision_handler(
    path: str,
    operation: str,
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Handle system/revision operations (19 operations).

    ⛔ **A trie node that does not resolve is `502 incomplete_walk`, at every
    operation** (EXTENSION-TREE §3.8 R1). The walkers raise
    :class:`IncompleteWalk` rather than answering a shorter history; it is
    mapped once, here, so no operation can answer a partial walk as a 200 —
    and *held for someone else* and *not held* read the same (-L Amendment 3
    item 5). An H-11 apply interrupted by it leaves its ``applying`` record,
    which the next operation completes.
    """
    try:
        return await _revision_dispatch(path, operation, params, ctx)
    except IncompleteWalk as exc:
        return incomplete_walk_response(exc)


async def _revision_dispatch(
    path: str,
    operation: str,
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    params_data = params.get("data", params) if isinstance(params, dict) else {}

    # H-11 item 3: an apply left unfinished at the prefix is completed before
    # any operation reads or moves it. Completing the peer's own recorded act
    # needs no caller authority, so this precedes each operation's own check.
    if isinstance(params_data, dict):
        _settle_prefix(ctx, params_data.get("prefix", ""))

    # Core operations (MUST)
    if operation == "commit":
        return await _handle_commit(params_data, ctx)
    elif operation == "log":
        return await _handle_log(params_data, ctx)
    elif operation == "status":
        return await _handle_status(params_data, ctx)
    elif operation == "merge":
        return await _handle_merge(params_data, ctx)
    elif operation == "resolve":
        return await _handle_resolve(params_data, ctx)
    elif operation == "find-ancestor":
        return await _handle_find_ancestor(params_data, ctx)
    elif operation == "diff":
        return await _handle_diff(params_data, ctx)

    # Convenience operations (SHOULD)
    elif operation == "branch":
        return await _handle_branch(params_data, ctx)
    elif operation == "checkout":
        return await _handle_checkout(params_data, ctx)
    elif operation == "tag":
        return await _handle_tag(params_data, ctx)
    elif operation == "cherry-pick":
        return await _handle_cherry_pick(params_data, ctx)
    elif operation == "revert":
        return await _handle_revert(params_data, ctx)

    # Transfer operations (SHOULD)
    elif operation == "fetch":
        return await _handle_fetch(params_data, ctx)
    elif operation == "fetch-entities":
        return await _handle_fetch_entities(params_data, ctx)
    elif operation == "fetch-diff":
        return await _handle_fetch_diff(params_data, ctx)
    elif operation == "pull":
        return await _handle_pull(params_data, ctx)
    elif operation == "push":
        return await _handle_push(params_data, ctx)

    # Configuration (per PROPOSAL-CASCADE-SEMANTICS §7.2)
    elif operation == "config":
        return await _handle_config(params_data, ctx)

    # Merge-config canonical write path (REVISION v3.3 §4.4.18, D1).
    elif operation == "merge-config":
        return await _handle_merge_config(params_data, ctx)

    else:
        return _error_response(
            501, "unsupported_operation",
            f"Revision handler does not support operation: {operation}",
        )


# =============================================================================
# Core Operations
# =============================================================================


async def _handle_commit(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Create a structural version from current tree state.

    Builds a trie, creates a version entry with {root, sorted_parents}.
    No metadata (author, timestamp, message) in the version entity.
    """
    prefix = params.get("prefix", "")
    ph = _compute_prefix_hash(ctx, prefix)

    if prefix and not prefix.endswith("/"):
        return _error_response(400, "invalid_prefix", "Non-empty prefix must end with /")

    if not ctx.check_caller_permission("commit", prefix):
        return _error_response(403, "capability_denied", f"Capability doesn't grant commit on: {prefix}")

    # Get current bindings, exclude-filtered per §2.4 ("Exclude applies to
    # trie building" — a MUST this repo applied nowhere until 2026-08-18).
    bindings = _get_snapshot_bindings(ctx, prefix, _get_config(ctx, ph))

    # Get current HEAD (resolve before computing the trie so we can
    # diff against the parent version's bindings — required by §6.1
    # Amendment 2 below).
    content_store = ctx.emit_pathway.content_store
    head_entity = _get_entity_at_path(ctx, _head_path(ph))
    head_hash: bytes | None = None
    if head_entity and head_entity.type == "system/hash":
        head_hash = head_entity.data.get("hash")

    # Per EXTENSION-REVISION v3.1 §6.1 Amendment 2 (A.8):
    # every path bound in the parent version's trie MUST have an explicit
    # entry in the new version's trie — live binding if still bound, or
    # the canonical deletion marker if unbound between parent and commit.
    # Without this, deletions are expressed by absence and cannot be
    # distinguished from "not-bound-in-this-version" (the F10 in-flight-
    # write data-loss class). Markers in the trie are NOT live-tree
    # bindings (the live location index never carries them — see §4.4.4
    # Amendment 3 / apply translation).
    if head_hash is not None:
        parent_bindings = _get_version_bindings(ctx, head_hash) or {}
        for parent_path in parent_bindings.keys() - bindings.keys():
            # Format-relative to this peer's home format (V7 v7.70 §4.9).
            bindings[parent_path] = deletion_marker_hash()

    sorted_bindings = sorted(bindings.items())

    # Build content-addressed trie
    trie_root = build_trie(sorted_bindings, content_store)

    # Per-file §12.3, §15.2: a writing version's records are its base state's,
    # less those of the units it writes, never what the live tree holds under
    # `.conflicts/` (§11.2: nothing displayed is a write).
    parent_root: bytes | None = None
    perfile = _perfile(ctx.emit_pathway)
    if perfile and head_hash is not None:
        parent = content_store.get(head_hash)
        if parent is not None and parent.type == VERSION_ENTRY_TYPE:
            parent_root = parent.data.get("root")
            trie_root = _pf().writer_records(content_store, parent_root, trie_root)

    # §6.2 no-op commit dedup: if the current head already describes the
    # freshly-computed trie root, return it without creating a redundant
    # entry. Mirrors the dedup in §6.1 auto-version.
    if head_hash is not None:
        current_head_entity = content_store.get(head_hash)
        if (
            current_head_entity is not None
            and current_head_entity.type == VERSION_ENTRY_TYPE
            and current_head_entity.data.get("root") == trie_root
        ):
            commit_result = Entity(
                type="system/revision/commit-result",
                data={"version": head_hash, "root": trie_root},
            )
            return {
                "status": 200,
                "result": commit_result.to_dict(),
            }

    # Per-file §11.2's `commit (records)` row: the live tree's records follow
    # the new head, under the caller's capability or as the peer's own act. A
    # commit that serves nobody binds nothing there. Each is checked before
    # the first write, and one denied refuses the commit whole: §9.5's *"If
    # any path is denied, the entire operation MUST fail — no partial
    # writes"* (rust R-19a-1; arch -19-a §20.3).
    record_steps: list[tuple[str, str, bytes | None]] = []
    if perfile and not no_authority(ctx):
        record_steps = _pf_record_steps(
            ctx.emit_pathway, prefix,
            _records_of(content_store, parent_root), _records_of(content_store, trie_root),
        )
        if not peer_own_act(ctx):
            for rel, _uri, _h in record_steps:
                if not ctx.check_caller_permission("put", prefix + rel, handler_pattern="system/tree"):
                    return _error_response(
                        403, "capability_denied",
                        f"Capability doesn't grant put on {prefix + rel}, which this commit moves",
                    )

    # Build parents list (sorted)
    parents: list[bytes] = []
    if head_hash:
        parents.append(head_hash)
    parents = sorted_parents(parents)

    # Create structural version entry
    version = Entity(
        type=VERSION_ENTRY_TYPE,
        data={"root": trie_root, "parents": parents},
    )
    version_hash = content_store.put(version)

    # Update HEAD and active branch
    _update_head_and_branch(ctx, ph,version_hash)

    _pf_apply_record_steps(ctx.emit_pathway, record_steps, EmitContext.from_handler_grant(ctx, "commit"))

    logger.debug("[revision/commit] prefix=%r version=%s root=%s",
                 prefix, hash_to_display(version_hash), hash_to_display(trie_root))

    commit_result = Entity(
        type="system/revision/commit-result",
        data={"version": version_hash, "root": trie_root},
    )
    return {
        "status": 200,
        "result": commit_result.to_dict(),
    }


async def _handle_log(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """List version history with pagination, newest first.

    Anchored by **`start_at`**, an *inclusive* anchor: the walk begins AT that
    version and proceeds toward older ones. `since` is refused — see below.
    """
    prefix = params.get("prefix", "")
    ph = _compute_prefix_hash(ctx, prefix)
    limit = params.get("limit")

    # EXTENSION-REVISION / V7 §6.3: the prefix is CALLER-SUPPLIED params,
    # not `resource.targets[0]` — this handler reads the resource field
    # nowhere — so §5.2's resource arm never runs for a caller that simply
    # omits the field, and this is the only thing authorizing the path.
    # Eight of the nineteen operations carried no check at all; go checks
    # sixteen. See tests/integration/test_revision_unchecked_operations.py.
    if not ctx.check_caller_permission("log", prefix):
        return _error_response(
            403, "capability_denied",
            f"Capability doesn't grant log on: {prefix}",
        )
    if (refused := _history_refusal(ctx, prefix)) is not None:
        return refused


    # `since` is REFUSED on log, and the refusal is deliberate rather than
    # ordinary unknown-field tolerance. §4.4.2 carried `since` until the
    # rename, and `fetch` still does — with the opposite meaning. Measured on
    # this engine over `v1 → v2 → v3`: `fetch(since=v2)` → `[v3]` (newer,
    # exclusive watermark), `log(since=v2)` → `[v2, v1]` (older, inclusive
    # cursor). **Disjoint**, from one field name, with no error anywhere; that
    # measurement is what promoted the rename to a determinism pin (SA-PY-7).
    #
    # Ignoring the field would silently answer from HEAD — the worst of the
    # three options, because a caller paging with the old spelling gets a
    # plausible page that is not the one they asked for. So the error names
    # the operation each spelling belongs to, per this repo's rule that a
    # documented mistake gets a mapping and not a bare "invalid".
    if params.get("since") is not None:
        return _error_response(
            400, "invalid_params",
            "log takes `start_at`, not `since` (SA-PY-7). `start_at` is an "
            "INCLUSIVE anchor and walks toward OLDER versions; `fetch` keeps "
            "`since` as an EXCLUSIVE watermark walking toward NEWER ones. The "
            "two returned disjoint sets under one name, so the collision was "
            "removed rather than adjudicated.",
        )

    start_at = params.get("start_at")

    # Get starting point
    if start_at:
        # A-67 §3: `start_at` is admitted in this prefix's history. It was
        # walked as given, so any held version listed its whole ancestry with
        # every entry included — and an unheld one answered a page of one.
        if not _admit_version(ctx, prefix, ph, start_at):
            return _version_not_found()
        start_hash = start_at
    else:
        head_entity = _get_entity_at_path(ctx, _head_path(ph))
        if head_entity is None:
            return {
                "status": 200,
                "result": {
                    "type": "system/envelope",
                    "data": {
                        "root": {
                            "type": "system/revision/log-result",
                            "data": {"prefix": prefix, "versions": []},
                        },
                        "included": {},
                    },
                },
            }
        start_hash = head_entity.data.get("hash")

    # Walk history (fetch one extra to detect has_more)
    fetch_limit = limit + 1 if limit else None
    version_hashes = _walk_history(ctx, start_hash, fetch_limit)

    has_more = False
    if limit and len(version_hashes) > limit:
        has_more = True
        version_hashes = version_hashes[:limit]

    result_data: dict[str, Any] = {"prefix": prefix, "versions": version_hashes}
    if has_more:
        result_data["has_more"] = True

    # M3: Wrap in system/envelope — domain entities inside result, not outer included
    included: dict[bytes, dict[str, Any]] = {}
    for vh in version_hashes:
        ve = _get_version_entity(ctx, vh)
        if ve:
            included[vh] = ve.to_dict()

    return {
        "status": 200,
        "result": {
            "type": "system/envelope",
            "data": {
                "root": {"type": "system/revision/log-result", "data": result_data},
                "included": included,
            },
        },
    }


async def _handle_status(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Current HEAD, remote HEADs, conflict count, pending changes."""
    prefix = params.get("prefix", "")
    ph = _compute_prefix_hash(ctx, prefix)

    # EXTENSION-REVISION / V7 §6.3: the prefix is CALLER-SUPPLIED params,
    # not `resource.targets[0]` — this handler reads the resource field
    # nowhere — so §5.2's resource arm never runs for a caller that simply
    # omits the field, and this is the only thing authorizing the path.
    # Eight of the nineteen operations carried no check at all; go checks
    # sixteen. See tests/integration/test_revision_unchecked_operations.py.
    if not ctx.check_caller_permission("status", prefix):
        return _error_response(
            403, "capability_denied",
            f"Capability doesn't grant status on: {prefix}",
        )
    if (refused := _history_refusal(ctx, prefix)) is not None:
        return refused


    # Get local HEAD
    head_entity = _get_entity_at_path(ctx, _head_path(ph))
    local_hash = head_entity.data.get("hash") if head_entity else None

    # Build remotes map: the trailing segment is the peer-id a `fetch` or
    # `pull` named in `remote` (`_remote_head_path`).
    remotes: dict[str, bytes] = {}
    tree = ctx.emit_pathway.entity_tree
    remotes_prefix = f"system/revision/{ph}/remotes/"
    full_remotes_prefix = tree.normalize_uri(remotes_prefix)
    for uri in tree.list_prefix(full_remotes_prefix):
        peer_id_hex = uri[len(full_remotes_prefix):]
        if peer_id_hex:
            remote_hash = tree.get(uri)
            if remote_hash:
                remotes[peer_id_hex] = remote_hash

    # Count conflicts: under the per-file merge, the records the live tree
    # transcribes from the head (§4, §11.2); the peer-local store is retired.
    conflicts_prefix = (
        prefix + _pf().CONFLICTS_DIR if _perfile(ctx.emit_pathway)
        else f"system/revision/{ph}/conflicts/"
    )
    full_conflicts_prefix = tree.normalize_uri(conflicts_prefix)
    # §15.3: `pending`, `conflicts` and `keep_both_paths` answer per path
    # under the caller's grant; `head` and `remotes` are the history's
    # references, behind its gate.
    conflict_count = sum(
        1 for uri in tree.list_prefix(full_conflicts_prefix)
        if _principal_may_get(ctx, prefix + uri[len(full_conflicts_prefix):])
    )

    # Count pending changes (compare HEAD trie root against current tree).
    #
    # The no-head arm is a ruling, not type hygiene. §6.1 defines `pending` as
    # the count of live-tree paths the head version has not captured; with no
    # head, *every* live path under the prefix is uncaptured, so the answer is
    # their count and not 0. Guarding the whole computation on `if local_hash:`
    # makes 0 mean two opposite things — "fully captured" and "captured
    # nothing" — which silently disarms any consumer using `pending` as a
    # capture oracle. Measured: entity-core-go's wire detector
    # `auto_version.burst_convergence_no_capture_loss` bursts writes at a
    # freshly-generated random prefix, so a peer that captures NOTHING for that
    # prefix never mints a head, answers pending=0, and PASSES the check whose
    # entire purpose is to catch that loss. Verified against this peer on
    # 2026-08-30 by mutation: with capture stopped outright, the detector still
    # reported 16/16 PASS.
    pending = 0
    if not local_hash:
        # Filtered, for the same reason the head arm filters: the count is
        # about paths a version could have captured, so excluded paths are not
        # pending against a version that would never have contained them.
        pending = len(_readable_bindings(
            ctx, prefix, _get_snapshot_bindings(ctx, prefix, _get_config(ctx, ph)),
        ))
    else:
        head_bindings = _get_version_bindings(ctx, local_hash)
        if head_bindings is not None:
            # Filtered, because this count is compared against a version's
            # own bindings — an unfiltered live read would report every
            # excluded path as a pending change, forever.
            head_bindings = _readable_bindings(ctx, prefix, head_bindings)
            current_bindings = _readable_bindings(
                ctx, prefix, _get_snapshot_bindings(ctx, prefix, _get_config(ctx, ph)),
            )
            for path in current_bindings:
                if path not in head_bindings:
                    pending += 1
                elif current_bindings[path] != head_bindings[path]:
                    pending += 1
            for path in head_bindings:
                if path not in current_bindings:
                    pending += 1

    # Encode absent head as the 33-byte canonical zero hash
    # (algorithm byte 0x00 + 32 zero-digest bytes) rather than an empty
    # byte string. This matches Go/Rust peer encoding and the ECF hash
    # type's 33-byte requirement. Per Go team review of the
    # auto-version convention.
    head_field = local_hash if local_hash else (b"\x00" + b"\x00" * 32)

    # Scan for keep-both paths
    keep_both_paths: list[str] = []
    full_prefix = resolve_prefix(prefix, tree.local_peer_id)
    for uri in tree.list_prefix(full_prefix):
        relative = uri[len(full_prefix):]
        if ".keep-both-" in relative and _principal_may_get(ctx, prefix + relative):
            keep_both_paths.append(relative)

    status_data: dict[str, Any] = {
        "prefix": prefix,
        "head": head_field,
        "remotes": remotes if remotes else None,
        "conflicts": conflict_count,
        "pending": pending,
    }
    if keep_both_paths:
        status_data["keep_both_paths"] = keep_both_paths

    return {
        "status": 200,
        "result": {
            "type": "system/revision/status",
            "data": status_data,
        },
    }


async def _handle_find_ancestor(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Find common ancestor of two versions, in the history of ``prefix``.

    A-67 §3 and §12.2 (G-20a-3), kept by §13.1: `prefix` is REQUIRED — it is
    the anchor *readable* is decided from — and both versions are admitted in
    that history. Without one, any two held versions anywhere in the store
    could be walked and compared by any caller. §13.1: an optional prefix with
    *supplied-only* when absent would make the caller carry the whole graph.
    """
    prefix = params.get("prefix")
    version_a = params.get("version_a")
    version_b = params.get("version_b")

    if not isinstance(prefix, str) or (prefix and not prefix.endswith("/")):
        return _error_response(400, "invalid_params", "prefix is required")
    if not version_a or not version_b:
        return _error_response(400, "invalid_params", "version_a and version_b required")

    if not ctx.check_caller_permission("find-ancestor", prefix):
        return _error_response(
            403, "capability_denied",
            f"Capability doesn't grant find-ancestor on: {prefix}",
        )
    if (refused := _history_refusal(ctx, prefix)) is not None:
        return refused

    ph = _compute_prefix_hash(ctx, prefix)
    if not (
        _admit_version(ctx, prefix, ph, version_a)
        and _admit_version(ctx, prefix, ph, version_b)
    ):
        return _version_not_found()

    ancestor, shallow = _merge_base(ctx, version_a, version_b)
    if shallow is not None:
        return _shallow_history(shallow)

    return {
        "status": 200,
        "result": {
            "type": "system/revision/ancestor-result",
            "data": {
                "version_a": version_a,
                "version_b": version_b,
                "ancestor": ancestor if ancestor else None,
            },
        },
    }


async def _handle_merge(
    params: dict[str, Any],
    ctx: HandlerContext,
    supplied: set[bytes] | None = None,
    *,
    as_operation: str = "merge",
) -> dict[str, Any]:
    """Three-way merge per EXTENSION-REVISION v2.1 section 4.4.4.

    ``supplied`` is what this operation received (a `pull` passes the hashes
    its transfer took in, A-67 §1 *"received by pull"*), and
    ``as_operation="pull"``: a pull's merge step is the pull's, checked as
    `pull` (§4.3 names no `merge` grant for it). There is no
    `source_envelope`: §4.4.4's `merge-params` declares none, so nothing a
    merge here is handed is staged — the -L staging row has no site.

    Supports: three-way, source-wins, target-wins, manual strategies.
    No LWW (timestamps removed from version entries).
    Includes merge ordering modes and §21.3's same-root rule.
    """
    prefix = params.get("prefix", "")
    ph = _compute_prefix_hash(ctx, prefix)
    source_ref = params.get("remote_version")
    # H-7: the per-call delete-against-edit half; absent → the cascade decides.
    deletion_resolution = params.get("deletion_resolution")
    dry_run = params.get("dry_run", False)

    if not source_ref:
        return _error_response(400, "invalid_params", "remote_version required")

    if (err := _per_call_rule_error(params)) is not None:
        return err

    # §4.3: *"Version operations require capability for the `system/revision`
    # handler plus capability for the prefixes being operated on"* — for a
    # pull, the pull's. Re-checking its merge step as `merge` refused a
    # pull-only grant the first time there was anything to merge (go -25-a §3).
    if not ctx.check_caller_permission(as_operation, prefix):
        return _error_response(
            403, "capability_denied", f"Capability doesn't grant {as_operation} on: {prefix}",
        )

    # Resolve source
    # A-67 §1: the version is admitted — supplied in this operation (a pull
    # passes what it received) or in this prefix's history, which the
    # principal may read — or answered as a version not held. A fast-forward
    # is a merge and is admitted the same way.
    source_hash = _resolve_ref(ctx, ph, source_ref, prefix, supplied)
    if source_hash is None:
        return _version_not_found()

    if _perfile(ctx.emit_pathway):
        return await _pf_go_in(ctx, params, prefix, ph, source_hash, as_operation)

    # Get local HEAD
    head_entity = _get_entity_at_path(ctx, _head_path(ph))
    if head_entity is None:
        # No local commits -- fast-forward to source
        cascade_warnings: list[dict[str, Any]] = []
        if not dry_run:
            # A.3 / v3.2 §4.4.4 first-ever sync: empty-trie baseline.
            # In-flight writes (paths not in source's trie) MUST be
            # preserved; deletions in source come through as markers and
            # `_apply_bindings_to_tree` translates them to live unbinds
            # (§4.4.4 Amendment 3). H-11: applied first, head moves once.
            ff_bindings = _get_version_bindings(ctx, source_hash) or {}
            if (refused := _binding_write_refusal(
                ctx, prefix, as_operation, _binding_writes(ctx.emit_pathway, prefix, ff_bindings),
            )) is not None:
                return refused
            cascade_warnings = _transcribe_bindings(
                ctx, prefix, ph, source_hash, "merge", ff_bindings, from_head=None,
            )
            if cascade_warnings is STALE:
                return _stale_head("system/revision/merge-result", prefix, dry_run=dry_run)

        result_data: dict[str, Any] = {
            "prefix": prefix,
            "status": "fast_forward",
            "version": source_hash,
            "dry_run": dry_run,
        }
        if cascade_warnings:
            result_data["cascade_warnings"] = cascade_warnings
        return {
            "status": 200,
            "result": {
                "type": "system/revision/merge-result",
                "data": result_data,
            },
        }

    local_hash = head_entity.data.get("hash")

    # Check relationship
    relationship, shallow = _check_relationship(ctx, local_hash, source_hash)
    if shallow is not None:
        return _shallow_history(shallow)

    if relationship == VersionRelationship.IN_SYNC:
        return {
            "status": 200,
            "result": {
                "type": "system/revision/merge-result",
                "data": {
                    "prefix": prefix,
                    "status": "already_in_sync",
                    "dry_run": dry_run,
                },
            },
        }

    if relationship == VersionRelationship.BEHIND:
        # Fast-forward
        cascade_warnings_ff: list[dict[str, Any]] = []
        if not dry_run:
            # A.3 / v3.2 §4.4.4 (BEHIND branch): diff baseline is the
            # committed local head trie, not the live tree, so in-flight
            # unversioned writes are NOT wiped by FF; explicit deletions in
            # source come through as marker bindings and translate to live
            # unbinds.
            behind_bindings = _get_version_bindings(ctx, source_hash) or {}
            if (refused := _binding_write_refusal(
                ctx, prefix, as_operation,
                _binding_writes(ctx.emit_pathway, prefix, behind_bindings),
            )) is not None:
                return refused
            cascade_warnings_ff = _transcribe_bindings(
                ctx, prefix, ph, source_hash, "merge", behind_bindings, from_head=local_hash,
            )
            if cascade_warnings_ff is STALE:
                return _stale_head("system/revision/merge-result", prefix, dry_run=dry_run)
            await _record_fast_forward_conflicts(
                ctx, prefix, ph, local_hash, source_hash, params, deletion_resolution,
            )

        result_data_ff: dict[str, Any] = {
            "prefix": prefix,
            "status": "fast_forward",
            "version": source_hash,
            "dry_run": dry_run,
        }
        if cascade_warnings_ff:
            result_data_ff["cascade_warnings"] = cascade_warnings_ff
        return {
            "status": 200,
            "result": {
                "type": "system/revision/merge-result",
                "data": result_data_ff,
            },
        }

    if relationship == VersionRelationship.AHEAD:
        return {
            "status": 200,
            "result": {
                "type": "system/revision/merge-result",
                "data": {
                    "prefix": prefix,
                    "status": "already_ahead",
                    "dry_run": dry_run,
                },
            },
        }

    # Diverged or unrelated -- need actual merge
    # FOLLOWING Am. 10 §21.3 `[MUST]`: two diverged heads with one root go in
    # by the one version named by the content versions under them — never a
    # cross-link of the two heads (the storm) and never max(local, remote) (a
    # dropped lineage). It needs no merge base, so it is decided before one.
    local_version = _get_version_entity(ctx, local_hash)
    remote_version = _get_version_entity(ctx, source_hash)
    root = local_version.data.get("root") if local_version is not None else None
    if (isinstance(root, bytes) and isinstance(local_hash, bytes)
            and remote_version is not None and remote_version.data.get("root") == root):
        return _merge_same_root(ctx, prefix, ph, root, local_hash, source_hash, dry_run=dry_run)

    # REVISION 3.21 §4.4.4 *The order at a path*: under `deterministic` it is
    # read per path from the two entities; under `caller-perspective` the
    # caller's side is local. Nothing here orders the two heads.
    config = _get_config(ctx, ph)
    merge_order = config.get("merge_order", "deterministic")

    # The merge base (§3.3): one version or a virtual base, never guessed
    # across a shallow boundary.
    ancestor_hash, ancestor_bindings, shallow = _find_merge_base(
        ctx, frozenset({local_hash}), frozenset({source_hash}),
    )
    if shallow is not None:
        return _shallow_history(shallow)
    ancestor_bindings = ancestor_bindings or {}

    # Flatten tries (Phase 1 approach: flatten-then-compare)
    local_bindings = _get_version_bindings(ctx, local_hash) or {}
    remote_bindings = _get_version_bindings(ctx, source_hash) or {}

    # FOLLOWING R-4 step 0: the merge base's rule record, a virtual base's
    # too. A fast-forward never gets here, and independent histories have no
    # base (§4.3 item 4).
    rule = _read_base_rule(ctx.emit_pathway.content_store, ancestor_bindings)
    if rule is _RuleNotHeld:
        return _shallow_history(ancestor_hash)

    # Three-way merge
    merged_bindings, conflicts, additional_bindings = await _merge_bindings(
        ctx, ancestor_bindings, local_bindings, remote_bindings,
        params.get("strategy"),
        prefix=prefix, deletion_resolution=deletion_resolution, dry_run=dry_run,
        merge_order=merge_order,
        keep_both_fields=params.get("keep_both_fields"),
        keep_both_order=params.get("keep_both_order"),
        keep_both_order_beside=params.get("keep_both_order_beside"),
        rule=rule if isinstance(rule, _RuleRecord) else None,
    )

    for add_path, add_hash in additional_bindings:
        merged_bindings[add_path] = add_hash

    # Build merged trie
    content_store = ctx.emit_pathway.content_store
    merged_trie_root = build_trie(sorted(merged_bindings.items()), content_store)

    if not dry_run:
        # §9.5: the whole write set is `put`-checked before the first write —
        # the conflict records below included, so a refusal moves nothing.
        if (refused := _binding_write_refusal(
            ctx, prefix, as_operation,
            _binding_writes(ctx.emit_pathway, prefix, merged_bindings),
        )) is not None:
            return refused
        emit_ctx = EmitContext.from_handler_grant(ctx, "merge")

        # Store conflicts as side-channel metadata
        for path, conflict_data in conflicts.items():
            _record_conflict(ctx, ph, path, conflict_data, local_hash, source_hash, emit_ctx)

        # Create merge version (structural: root + sorted parents)
        merge_version = Entity(
            type=VERSION_ENTRY_TYPE,
            data={
                "root": merged_trie_root,
                "parents": sorted_parents([local_hash, source_hash]),
            },
        )
        merge_hash = content_store.put(merge_version)

        # Apply merged bindings to tree, THEN advance head once (H-11). The
        # old order — head first, so per-write auto-version intermediates
        # chained from V_merge and were not orphaned — is exactly what minted
        # intermediates binding the not-yet-applied paths to the marker.
        # A.3 / v3.2 §4.4.4: three-way merge is a version-transcription
        # operation. Paths outside the merge's purview (in-flight writes
        # not tracked by either local or remote version) MUST be
        # preserved. Marker bindings produced by §4.4.4 Amendment 3
        # (deletion semantics) translate to live-tree unbinds at apply.
        # The head read before `_merge_bindings` awaited: the one await in a
        # merge, and so the window in which another writer can move head.
        merge_cascade_warnings = _transcribe_bindings(
            ctx, prefix, ph, merge_hash, "merge", merged_bindings, from_head=local_hash,
        )
        if merge_cascade_warnings is STALE:
            stale = _stale_head("system/revision/merge-result", prefix, dry_run=dry_run)
            if conflicts:
                stale["result"]["data"]["conflicts"] = list(conflicts.keys())
            return stale

        status = "merged_with_conflicts" if conflicts else "merged"
        result_data: dict[str, Any] = {
            "prefix": prefix,
            "status": status,
            "version": merge_hash,
            "dry_run": dry_run,
        }
        if conflicts:
            result_data["conflicts"] = list(conflicts.keys())
        if merge_cascade_warnings:
            result_data["cascade_warnings"] = merge_cascade_warnings

        return {
            "status": 200,
            "result": {
                "type": "system/revision/merge-result",
                "data": result_data,
            },
        }
    else:
        # C10: dry-run uses would_merge/would_conflict status strings
        status = "would_conflict" if conflicts else "would_merge"
        result_data = {
            "prefix": prefix,
            "status": status,
            "version": None,
            "dry_run": True,
        }
        if conflicts:
            result_data["conflicts"] = list(conflicts.keys())

        return {
            "status": 200,
            "result": {
                "type": "system/revision/merge-result",
                "data": result_data,
            },
        }


#: A merge's per-call values: any one of them makes it a merge a person asks
#: for (per-file §5). A follow carries none.
_PER_CALL = ("strategy", "deletion_resolution", "keep_both_fields", "keep_both_order",
             "keep_both_order_beside")


async def _pf_go_in(
    ctx: HandlerContext,
    params: dict[str, Any],
    prefix: str,
    ph: str,
    remote: bytes,
    as_operation: str,
) -> dict[str, Any]:
    """Going in under the per-file merge: check the remote's history (§9.2,
    §12.3), then fast-forward, or mint the sync merge of the cover (§3). A
    per-call value makes it a merge a person asks for: the sync merge, then
    the caller's decisions at what it leaves open (§5, §16.4). Without one,
    what this peer's own configuration resolves of what is left open is its
    own write, on top, in the same going-in (§9.3). A dry run computes the
    same answer into a scratch store and applies nothing (§16.1)."""
    pf = _pf()
    emit = ctx.emit_pathway
    cs = emit.content_store
    dry = bool(params.get("dry_run", False))
    cache = None if dry else pf.cache_of(emit)

    def answer(status: str, version: bytes | None, conflicts: list[str] | None = None,
               warnings: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        # `version` is absent where nothing is named (`merge-result`):
        # `already_in_sync` and `already_ahead` mint nothing and move nothing.
        data: dict[str, Any] = {"prefix": prefix, "status": status, "dry_run": dry}
        if version is not None:
            data["version"] = version
        if conflicts:
            data["conflicts"] = conflicts
        if warnings:
            data["cascade_warnings"] = warnings
        return {"status": 200, "result": {"type": "system/revision/merge-result", "data": data}}

    def go_to(local: bytes | None, target: bytes, status: str, said: list[str]) -> dict[str, Any]:
        """Transcribe ``target`` over the head ``local`` (H-11), after the
        whole write set is `put`-checked (§9.5)."""
        bindings = _get_version_bindings(ctx, target) or {}
        if (refused := _binding_write_refusal(
            ctx, prefix, as_operation, _binding_writes(emit, prefix, bindings),
        )) is not None:
            return refused
        warnings = _transcribe_bindings(ctx, prefix, ph, target, "merge", bindings, from_head=local)
        if warnings is STALE:
            stale = _stale_head("system/revision/merge-result", prefix, dry_run=dry)
            if said:
                stale["result"]["data"]["conflicts"] = said
            return stale
        return answer(status, target, said, warnings)

    bad = pf.PfWalk(pf.ScratchStore(cs), cache).check_history(remote)
    if bad is not None:
        return pf.derived_mismatch_response(bad)

    head_entity = _get_entity_at_path(ctx, _head_path(ph))
    local = head_entity.data.get("hash") if head_entity is not None else None
    if local is None:
        return answer("fast_forward", remote) if dry else go_to(None, remote, "fast_forward", [])
    relationship, shallow = _check_relationship(ctx, local, remote)
    if shallow is not None:
        return _shallow_history(shallow)
    if relationship == VersionRelationship.IN_SYNC:
        return answer("already_in_sync", None)
    if relationship == VersionRelationship.AHEAD:
        return answer("already_ahead", None)
    call = {k: params[k] for k in _PER_CALL if params.get(k) is not None}
    if relationship == VersionRelationship.BEHIND and not call:
        # A follow asks nothing (§5). An asked merge from behind goes on: the
        # fast-forward is the sync merge of §3, and the caller decides what
        # it leaves open (go -18-c G-18c-1).
        return answer("fast_forward", remote) if dry else go_to(local, remote, "fast_forward", [])

    # A dry run keeps nothing: no store, and no cache that would name what it
    # computed by hash (§16.3).
    store = pf.ScratchStore(cs) if dry else cs
    walk = pf.PfWalk(store, cache)
    try:
        m = walk.sync_merge([local, remote])
    except _ShallowHistoryError as at:
        return _shallow_history(at.version)
    if len(m.cover) == 1:
        target = m.cover[0]
    else:
        target = store.put(Entity(type=VERSION_ENTRY_TYPE, data={
            "root": m.root, "parents": sorted_parents(list(m.cover)), "derived": True,
        }))
        walk.mark_checked(target)  # a peer's own derived version is checked by being minted
    open_paths = m.open
    asked = False
    if call and open_paths:
        decided, still = walk.asked_merge(m, local, remote, call)
        if decided is not None:
            target, open_paths, asked = decided, still, True
    if not asked and len(m.cover) > 1 and open_paths:
        async def resolve(
            _path: str, handler_path: str, base: bytes | None, lo: bytes, hi: bytes,
        ) -> bytes | None:
            return await _dispatch_merge_handler(ctx, handler_path, base, lo, hi)

        own = await walk.own_resolutions(target, open_paths, pf.OwnConfig(
            entry=lambda path, type_names: _peer_merge_config(ctx, path, type_names),
            deletion=lambda path: _peer_deletion_config(ctx, path),
            resolve=resolve,
        ))
        if own is not None:
            target, open_paths = own, walk.open_at(own)
    if target == local:
        return answer("already_ahead", None)
    said = m.said(open_paths)
    if len(m.cover) == 1 and not asked:
        return answer("fast_forward", target) if dry else go_to(local, target, "fast_forward", [])
    if dry:
        return answer("would_conflict", None, said) if said else answer("would_merge", None)
    return go_to(local, target, "merged_with_conflicts" if said else "merged", said)


def _merge_same_root(
    ctx: HandlerContext,
    prefix: str,
    ph: str,
    root: bytes,
    local_hash: bytes,
    source_hash: bytes,
    *,
    dry_run: bool,
) -> dict[str, Any]:
    """§21.3 steps 1-4. ``X`` is ``local_hash`` → nothing is written;
    otherwise ``X`` is stored and head moves to it under invariant (2),
    binding nothing (one root, so the live tree already matches). The answer
    is ``converged_identical`` naming ``X``, dry run or not."""
    try:
        target, entry = _same_root_target(ctx, root, local_hash, source_hash)
    except _ShallowHistoryError as at:
        return _shallow_history(at.version)
    if target != local_hash and not dry_run:
        if entry is not None:
            ctx.emit_pathway.content_store.put(entry)
        if _transcribe_bindings(
            ctx, prefix, ph, target, "merge", {}, from_head=local_hash,
        ) is STALE:
            return _stale_head("system/revision/merge-result", prefix, dry_run=dry_run)
    return {
        "status": 200,
        "result": {
            "type": "system/revision/merge-result",
            "data": {
                "prefix": prefix,
                "status": "converged_identical",
                "version": target,
                "dry_run": dry_run,
            },
        },
    }


def _record_conflict(
    ctx: HandlerContext,
    ph: str,
    path: str,
    conflict: dict[str, Any],
    caller_head: bytes,
    other_head: bytes,
    emit_ctx: EmitContext,
) -> None:
    """Bind §2.2's conflict entity for one path, superseding an open one.
    ``conflict`` is :func:`_merge_bindings`'s; ``version_local`` is the head
    whose side is `local` at this path (REVISION 3.21 §2.2), which
    ``caller_side`` decides per path."""
    existing = _get_entity_at_path(ctx, _conflict_path(ph, path))
    callers = conflict["caller_side"] == "local"
    ctx.emit_pathway.emit(_conflict_path(ph, path), Entity(type=CONFLICT_TYPE, data={
        "path": path,
        "base": conflict.get("base"),
        "local": conflict.get("local"),
        "remote": conflict.get("remote"),
        "strategy": conflict["strategy"],
        "version_local": caller_head if callers else other_head,
        "version_remote": other_head if callers else caller_head,
        "caller_side": conflict["caller_side"],
        "supersedes": (
            existing.compute_hash()
            if existing is not None and existing.type == CONFLICT_TYPE else None
        ),
    }), emit_ctx)


async def _record_fast_forward_conflicts(
    ctx: HandlerContext,
    prefix: str,
    ph: str,
    own_previous: bytes,
    tip: bytes,
    params: dict[str, Any],
    deletion_resolution: str | None,
) -> None:
    """REVISION 3.18 §4.4.4 `[MUST]`: *"A fast-forward records the follower's
    own conflicts."* ``REV-FF-RECORDS-OWN-CONFLICT``, ``REV-FF-SETTLES-REBIND``,
    ``REV-FF-KEEPS-BOUND-SIDE``.

    1. **Settlement.** A conflict at a path this fast-forward rebinds is
       settled by the tip and removed, whoever recorded it — unless the tip
       is a merge that leaves that path conflicted here. A settlement that
       keeps the value the path already binds rebinds nothing, and so settles
       nothing: that peer settles its own conflict by ``resolve``.
    2. **Recording.** When the tip is a merge naming this peer's previous
       head as a parent, the merge's paths are classified three-way under
       this peer's own configuration, as this peer's head against the other
       parent, and each conflicted path records a conflict (§2.2) whose
       ``caller_side`` names this peer's previous head's side there. No
       binding changes and no version is minted (the classification runs
       dry). The trigger is the tip.

    Until 3.18 a follower that fast-forwarded over a merge of its own head
    lost its own edit from view: the merge had kept the other side at the
    path, and nothing here said this peer's version had ever conflicted.
    """
    tree = ctx.emit_pathway.entity_tree
    tip_version = _get_version_entity(ctx, tip)
    if tip_version is None:
        return
    parents = [p_ for p_ in (tip_version.data.get("parents") or []) if p_]
    emit_ctx = EmitContext.from_handler_grant(ctx, "merge")

    conflicts: dict[str, dict[str, Any]] = {}
    other: bytes | None = None
    if len(parents) >= 2 and own_previous in parents:
        other = next(p_ for p_ in sorted(parents) if p_ != own_previous)
        _name, base_b, shallow = _find_merge_base(
            ctx, frozenset({own_previous}), frozenset({other}),
        )
        if shallow is None:
            base_b = base_b or {}
            rule = _read_base_rule(ctx.emit_pathway.content_store, base_b)
            if rule is not _RuleNotHeld:
                _merged, conflicts, _extra = await _merge_bindings(
                    ctx, base_b,
                    _get_version_bindings(ctx, own_previous) or {},
                    _get_version_bindings(ctx, other) or {},
                    params.get("strategy"), prefix=prefix,
                    deletion_resolution=deletion_resolution, dry_run=True,
                    merge_order=_get_config(ctx, ph).get("merge_order", "deterministic"),
                    keep_both_fields=params.get("keep_both_fields"),
                    keep_both_order=params.get("keep_both_order"),
                    keep_both_order_beside=params.get("keep_both_order_beside"),
                    rule=rule if isinstance(rule, _RuleRecord) else None,
                )

    # 1. Settlement: existing conflicts at paths the tip rebinds.
    before = _get_version_bindings(ctx, own_previous) or {}
    after = _get_version_bindings(ctx, tip) or {}
    conflicts_prefix = tree.normalize_uri(f"system/revision/{ph}/conflicts/")
    for uri in list(tree.list_prefix(conflicts_prefix)):
        h = tree.get(uri)
        entity = ctx.emit_pathway.content_store.get(h) if h is not None else None
        if entity is None or entity.type != CONFLICT_TYPE:
            continue
        path = entity.data.get("path")
        if not isinstance(path, str) or path in conflicts:
            continue
        if before.get(path) != after.get(path):
            _remove_path(ctx, _conflict_path(ph, path), "merge")

    # 2. Recording: this peer's own conflicts in a merge of its head.
    if other is not None:
        for path, cd in conflicts.items():
            _record_conflict(ctx, ph, path, cd, own_previous, other, emit_ctx)


async def _handle_resolve(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Resolve merge conflict."""
    prefix = params.get("prefix", "")
    ph = _compute_prefix_hash(ctx, prefix)
    path = params.get("path")
    resolved = params.get("resolved")

    if not path:
        return _error_response(400, "invalid_params", "path required")

    if not ctx.check_caller_permission("resolve", prefix):
        return _error_response(403, "capability_denied", f"Capability doesn't grant resolve on: {prefix}")

    if _perfile(ctx.emit_pathway):
        return _pf_resolve(ctx, prefix, path, resolved)

    conflict_full_path = _conflict_path(ph,path)
    # The spec's order: the conflict's existence is asked first, so a
    # re-resolve answers `no_conflict` whatever `resolved` names.
    conflict_entity = _get_entity_at_path(ctx, conflict_full_path)
    if conflict_entity is None:
        return _error_response(404, "no_conflict", f"No conflict at path: {path}")

    if resolved is not None:
        # A-67 §1's resolve row: `resolved` is admitted only if it is bound at
        # the conflict's original path or its conflict path AND the principal
        # may `get` that path. `content_store.has` admitted any held hash, so
        # a caller holding `resolve` bound another principal's entity into a
        # path it may write. New content is written first (`system/tree:put`)
        # and then resolved by its hash; refused alike for not held.
        if not any(
            _get_hash_at_path(ctx, p) == resolved and _principal_may_get(ctx, p)
            for p in (prefix + path, conflict_full_path)
        ):
            return _error_response(404, "resolved_not_found", "Resolved entity not found")

    # ⛔ The resolution was a bare `entity_tree.set`/`.remove`: no event, so
    # auto-version never recorded it (§4.4.5: *"the tree.put from resolve
    # triggers auto-version"*), and no follower, sync or host/filesystem
    # reverse write ever saw a resolved file.
    emit = ctx.emit_pathway
    tree = emit.entity_tree
    uri = tree.normalize_uri(prefix + path)
    emit_ctx = EmitContext.from_handler_grant(ctx, "resolve")
    if resolved is not None:
        emit.emit_hash(uri, resolved, emit_ctx)
    elif tree.get(uri) is not None:
        emit.delete(uri, emit_ctx)

    # Remove conflict entry
    _remove_path(ctx, conflict_full_path, "resolve")

    # Count remaining conflicts for this prefix
    conflicts_prefix = f"system/revision/{ph}/conflicts/"
    full_conflicts_prefix = tree.normalize_uri(conflicts_prefix)
    remaining = len(list(tree.list_prefix(full_conflicts_prefix)))

    return {
        "status": 200,
        "result": {
            "type": "system/revision/resolve-result",
            "data": {"path": path, "resolved": resolved, "remaining_conflicts": remaining},
        },
    }


def _pf_resolve(
    ctx: HandlerContext, prefix: str, path: str, resolved: Any,
) -> dict[str, Any]:
    """`resolve` under the per-file merge (§4, DRAFT 10 §18.1): one act that
    writes the conflict unit — ``path`` bound to ``resolved`` (or unbound),
    its record and its kept copies unbound in the live tree. The next version
    records the write, and its marker at `.conflicts/{path}` closes the
    conflict at every peer that receives it. The peer-local store is retired
    (§6.1).

    A kept copy is the unit's only while it binds the frontier entity its
    name was made from. One a person edited is their write: it is neither
    admitted as ``resolved`` nor unbound — `resolve` ends displays, never a
    write (§18.1, arch -18-i A-18i-1)."""
    pf = _pf()
    emit = ctx.emit_pathway
    tree, cs = emit.entity_tree, emit.content_store
    record_rel = pf.CONFLICTS_DIR + path
    record_uri = tree.normalize_uri(prefix + record_rel)
    bound = tree.get(record_uri)
    record = pf.record_from_entity(cs.get(bound)) if bound is not None else None
    if record is None:
        return _error_response(404, "no_conflict", f"No conflict at path: {path}")
    copies = [
        c for c, made_from in (
            (pf.copy_name(path, m.entity), m.entity) for m in record.frontier
            if m.entity is not None and m.entity != record.shown
        )
        if tree.get(tree.normalize_uri(prefix + c)) == made_from
    ]
    if resolved is not None and not any(
        _get_hash_at_path(ctx, prefix + p) == resolved and _principal_may_get(ctx, prefix + p)
        for p in (path, *copies)
    ):
        # A-67 §1's resolve row: what was shown, or a kept copy of it.
        return _error_response(404, "resolved_not_found", "Resolved entity not found")
    emit_ctx = EmitContext.from_handler_grant(ctx, "resolve")
    uri = tree.normalize_uri(prefix + path)
    if resolved is not None:
        emit.emit_hash(uri, resolved, emit_ctx)
    elif tree.get(uri) is not None:
        emit.delete(uri, emit_ctx)
    for rel in (*copies, record_rel):
        emit.delete(tree.normalize_uri(prefix + rel), emit_ctx)
    # §18.1: the records at the paths the principal may read, as `status` counts.
    live_dir = tree.normalize_uri(prefix + pf.CONFLICTS_DIR)
    remaining = sum(
        1 for uri in tree.list_prefix(live_dir)
        if _principal_may_get(ctx, prefix + uri[len(live_dir):])
    )
    return {
        "status": 200,
        "result": {
            "type": "system/revision/resolve-result",
            "data": {"path": path, "resolved": resolved, "remaining_conflicts": remaining},
        },
    }


async def _handle_diff(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Compare two versions (flatten-then-compare)."""
    base_ref = params.get("base")
    target_ref = params.get("target")
    prefix = params.get("prefix", "")
    ph = _compute_prefix_hash(ctx, prefix)

    # EXTENSION-REVISION / V7 §6.3: the prefix is CALLER-SUPPLIED params,
    # not `resource.targets[0]` — this handler reads the resource field
    # nowhere — so §5.2's resource arm never runs for a caller that simply
    # omits the field, and this is the only thing authorizing the path.
    # Eight of the nineteen operations carried no check at all; go checks
    # sixteen. See tests/integration/test_revision_unchecked_operations.py.
    if not ctx.check_caller_permission("diff", prefix):
        return _error_response(
            403, "capability_denied",
            f"Capability doesn't grant diff on: {prefix}",
        )
    if (refused := _history_refusal(ctx, prefix)) is not None:
        return refused


    if not base_ref or not target_ref:
        return _error_response(400, "invalid_params", "base and target required")

    # A-67 §3: both versions are admitted in this prefix's history.
    base_hash = _resolve_ref(ctx, ph, base_ref, prefix)
    target_hash = _resolve_ref(ctx, ph, target_ref, prefix)

    if base_hash is None:
        return _version_not_found()
    if target_hash is None:
        return _version_not_found()

    base_bindings = _get_version_bindings(ctx, base_hash)
    target_bindings = _get_version_bindings(ctx, target_hash)

    if base_bindings is None or target_bindings is None:
        return _error_response(500, "invalid_version", "Could not load version bindings")

    # §15.3: per path. Both sides are narrowed before comparing, so an
    # excluded path is in none of `added`/`removed`/`changed`, and
    # `unchanged` counts readable bindings only.
    diff = _compute_snapshot_diff(
        _readable_bindings(ctx, prefix, base_bindings),
        _readable_bindings(ctx, prefix, target_bindings),
    )

    return {
        "status": 200,
        "result": {
            "type": "system/tree/diff",
            "data": {
                "base": base_hash,
                "target": target_hash,
                **diff,
            },
        },
    }


# =============================================================================
# Convenience Operations
# =============================================================================


async def _handle_branch(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Create, list, or delete branches."""
    prefix = params.get("prefix", "")
    ph = _compute_prefix_hash(ctx, prefix)

    # EXTENSION-REVISION / V7 §6.3: the prefix is CALLER-SUPPLIED params,
    # not `resource.targets[0]` — this handler reads the resource field
    # nowhere — so §5.2's resource arm never runs for a caller that simply
    # omits the field, and this is the only thing authorizing the path.
    # Eight of the nineteen operations carried no check at all; go checks
    # sixteen. See tests/integration/test_revision_unchecked_operations.py.
    if not ctx.check_caller_permission("branch", prefix):
        return _error_response(
            403, "capability_denied",
            f"Capability doesn't grant branch on: {prefix}",
        )

    action = params.get("action", "list")
    name = params.get("name")
    from_ref = params.get("from")

    # If name is provided without explicit action, assume create
    if name and action == "list":
        action = "create"

    # §15.3: `list` discloses version hashes, so it reads the history. A
    # `create` is governed by its own grant and is not read-gated, but it
    # answers `version` only to a reader (go `-22-c` §1 corrected G-22a-2,
    # whose "returns no hash" was false here too: a no-source `create`
    # handed any caller the head).
    if action == "list" and (refused := _history_refusal(ctx, prefix)) is not None:
        return refused

    emit_ctx = EmitContext.from_handler_grant(ctx, "branch")

    if action == "create":
        if not name:
            return _error_response(400, "invalid_params", "Branch name required for create")

        bp = _branch_path(ph,name)
        if _get_hash_at_path(ctx, bp) is not None:
            # V-1 (arch §4, relayed by go `-06-c` §1): the REVISION-owned
            # spelling we asked for has been ruled — **`409 branch_exists`**,
            # the symmetric twin of `tag_exists` two hundred lines below.
            #
            # X-10's note is kept because it records how we got here: 409's
            # default `code` is `conflict`, REVISION defined `tag_exists` and
            # **no** branch code, so there was nothing narrower to emit and
            # both ground-up seats emitted `conflict` and filed the gap rather
            # than inventing a spelling. Two seats declining to invent one is
            # not the same as agreement that none was needed, and the filing
            # is what produced the row.
            return _error_response(
                409, "branch_exists", f"Branch already exists: {name}",
            )

        if from_ref:
            # A-67 §2: *"The pointer write stays the handler's; the hash it
            # writes is the caller's, and is judged as the caller's."* A
            # `from` not in this prefix's history writes no pointer — it made
            # any held version reachable from a reference until now.
            start_hash = _resolve_ref(ctx, ph, from_ref, prefix)
            if start_hash is None:
                return _version_not_found()
        else:
            head_entity = _get_entity_at_path(ctx, _head_path(ph))
            if head_entity is None:
                return _error_response(400, "no_head", "No HEAD to create branch from")
            start_hash = head_entity.data.get("hash")

        branch_entity = Entity(type="system/hash", data={"hash": start_hash})
        ctx.emit_pathway.emit(bp, branch_entity, emit_ctx)

        return {
            "status": 200,
            "result": {
                "type": "system/revision/branch-result",
                "data": _created(ctx, prefix, {"branch": name}, start_hash),
            },
        }

    elif action == "delete":
        if not name:
            return _error_response(400, "invalid_params", "Branch name required for delete")

        active_branch_entity = _get_entity_at_path(ctx, _active_branch_path(ph))
        if (active_branch_entity
                and active_branch_entity.type == "primitive/string"
                and active_branch_entity.data == name):
            return _error_response(400, "cannot_delete", "Cannot delete active branch")

        bp = _branch_path(ph,name)
        if _get_hash_at_path(ctx, bp) is None:
            return _error_response(404, "branch_not_found", f"Branch not found: {name}")

        _remove_path(ctx, bp, "branch")

        return {
            "status": 200,
            "result": {
                "type": "system/revision/branch-result",
                "data": {"status": "deleted", "branch": name},
            },
        }

    else:
        # List branches
        branches: dict[str, bytes] = {}
        branch_prefix = f"system/revision/{ph}/branches/"

        for branch_name in _list_prefix(ctx, branch_prefix):
            be = _get_entity_at_path(ctx, _branch_path(ph,branch_name))
            if be:
                branches[branch_name] = be.data.get("hash")

        active_branch_entity = _get_entity_at_path(ctx, _active_branch_path(ph))
        active_branch = (
            active_branch_entity.data
            if active_branch_entity and active_branch_entity.type == "primitive/string"
            else None
        )

        return {
            "status": 200,
            "result": {
                "type": "system/revision/branch-result",
                "data": {"prefix": prefix, "branches": branches, "active": active_branch},
            },
        }


async def _handle_checkout(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Switch to branch or version, update tree."""
    prefix = params.get("prefix", "")
    ph = _compute_prefix_hash(ctx, prefix)
    branch_name = params.get("branch")
    version_param = params.get("version")

    if not ctx.check_caller_permission("checkout", prefix):
        return _error_response(403, "capability_denied", f"Capability doesn't grant checkout on: {prefix}")

    # A-67 §1: the version checked out is admitted in this prefix's history
    # (a branch is one of its references; a version by hash is walked to), or
    # it is answered as one not held — before head or the tree is touched.
    active_branch = None
    if branch_name:
        branch_entity = _get_entity_at_path(ctx, _branch_path(ph,branch_name))
        version_hash = branch_entity.data.get("hash") if branch_entity is not None else None
        if not _admit_version(ctx, prefix, ph, version_hash):
            return _error_response(404, "branch_not_found", f"Branch not found: {branch_name}")
        active_branch = branch_name
    elif version_param:
        if not _admit_version(ctx, prefix, ph, version_param):
            return _version_not_found()
        version_hash = version_param
        active_branch = None
    else:
        return _error_response(400, "invalid_params", "branch or version required")

    # Get version
    version_bindings = _get_version_bindings(ctx, version_hash)
    if version_bindings is None:
        return _error_response(404, "version_not_found", "Version not found")

    # A.3 / REVISION v3.2 §4.4.12 (transcription baseline): the diff
    # baseline is the **committed-local-head trie**, NOT the live tree.
    # Capture the source-version's bindings BEFORE advancing head — this
    # is the "source" side of the checkout's force-state diff.
    source_head_entity = _get_entity_at_path(ctx, _head_path(ph))
    source_head_hash = (
        source_head_entity.data.get("hash")
        if source_head_entity and source_head_entity.type == "system/hash"
        else None
    )
    source_bindings: dict[str, bytes] = (
        _get_version_bindings(ctx, source_head_hash) or {}
        if source_head_hash else {}
    )

    # §9.5: every path the checkout binds or force-removes is `put`-checked
    # before head or any binding moves.
    if (refused := _binding_write_refusal(
        ctx, prefix, "checkout",
        _binding_writes(
            ctx.emit_pathway, prefix, version_bindings,
            (p for p in source_bindings.keys() - version_bindings.keys()
             if not is_deletion_marker(source_bindings[p])),
        ),
    )) is not None:
        return refused

    # Advance head + active branch BEFORE applying bindings (§6A.4).
    emit_ctx = EmitContext.from_handler_grant(ctx, "checkout")
    head_entity = Entity(type="system/hash", data={"hash": version_hash})
    ctx.emit_pathway.emit(_head_path(ph), head_entity, emit_ctx)

    if active_branch:
        ab_entity = Entity(type="primitive/string", data=active_branch)
        ctx.emit_pathway.emit(_active_branch_path(ph), ab_entity, emit_ctx)
    else:
        _remove_path(ctx, _active_branch_path(ph), "checkout")

    # Apply the diff, every binding conditional against the committed head's
    # trie, the check and the write one step (§4.4.4 invariant (2); FOLLOWING
    # §25.2): a path moves only while live still holds that trie's value, so
    # a live write, made before the checkout or inside one path's read and
    # write, stands and is versioned by the next auto-version.
    # ``REV-CHECKOUT-LEAVES-A-LIVE-WRITE``. ⛔ Checkout bound and force-removed
    # unconditionally, overwriting the live write: a defect against invariant
    # (2) since 3.19, which lists checkout among its writers.
    #
    # Checkout is FORCE-STATE where FF/merge are not: a path the source trie
    # binds and the target's lacks is removed. A path in neither trie (an
    # in-flight write outside the tracked set) is preserved, and a marker in
    # the target translates to an unbind.
    checkout_warnings = _apply_bindings_on_pathway(
        ctx.emit_pathway, version_bindings, prefix, emit_ctx, from_bindings=source_bindings,
    )["cascade_warnings"]
    pathway = ctx.emit_pathway
    records_kept = _perfile(pathway)
    for relative in source_bindings.keys() - version_bindings.keys():
        if is_deletion_marker(source_bindings[relative]):
            continue
        if records_kept and relative.startswith(_pf().CONFLICTS_DIR):
            continue  # per-file §11.2: `_pf_records` keeps them in step
        uri = pathway.entity_tree.normalize_uri(prefix + relative)
        if _is_reserved(uri):
            continue
        bound, r = _bind_if_live_holds(pathway, uri, relative, None, source_bindings, emit_ctx)
        if bound and (warning := _cascade_warning(relative, r)) is not None:
            checkout_warnings.append(warning)

    # §4.5 `checkout-result` is {status, target_version, head, branch?} — two
    # fields, because under auto-version ON they differ: applying the bindings
    # mints versions, so the post-op head is a NEW descendant of the requested
    # target with a matching root (§4.4.12 "Result structure"). Re-read the head
    # rather than reporting the target twice; the pre-apply write above is only
    # the ordering half of the no-orphan invariant.
    #
    # This carried a single `version` field until 2026-08-17 — the shape
    # `entity-core-go` still emits, and one `entity-core-rust` keeps only as a
    # documented compat alias beside the spec pair. Nothing caught it: go's
    # `validate-peer` checkout probe reads `Status` and stops, and no local test
    # asserted the result shape at all. Found by building the SDK wrapper
    # against §4.5.
    final_head_entity = _get_entity_at_path(ctx, _head_path(ph))
    final_head = (
        final_head_entity.data.get("hash")
        if final_head_entity and final_head_entity.type == "system/hash"
        else version_hash
    )

    checkout_data: dict[str, Any] = {
        "status": "checked_out",
        "target_version": version_hash,
        "head": final_head,
        "branch": active_branch,
    }
    if checkout_warnings:
        checkout_data["cascade_warnings"] = checkout_warnings
    return {
        "status": 200,
        "result": {
            "type": "system/revision/checkout-result",
            "data": checkout_data,
        },
    }


async def _handle_tag(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Create, list, or delete tags (immutable named pointers)."""
    prefix = params.get("prefix", "")
    ph = _compute_prefix_hash(ctx, prefix)

    # EXTENSION-REVISION / V7 §6.3: the prefix is CALLER-SUPPLIED params,
    # not `resource.targets[0]` — this handler reads the resource field
    # nowhere — so §5.2's resource arm never runs for a caller that simply
    # omits the field, and this is the only thing authorizing the path.
    # Eight of the nineteen operations carried no check at all; go checks
    # sixteen. See tests/integration/test_revision_unchecked_operations.py.
    if not ctx.check_caller_permission("tag", prefix):
        return _error_response(
            403, "capability_denied",
            f"Capability doesn't grant tag on: {prefix}",
        )

    action = params.get("action", "list")
    name = params.get("name")
    version_param = params.get("version")

    if name and action == "list":
        action = "create"

    # §15.3: `list` discloses version hashes, so it reads the history. A
    # `create` is governed by its own grant and is not read-gated, but it
    # answers `version` only to a reader (go `-22-c` §1 corrected G-22a-2,
    # whose "returns no hash" was false here too: a no-source `create`
    # handed any caller the head).
    if action == "list" and (refused := _history_refusal(ctx, prefix)) is not None:
        return refused

    emit_ctx = EmitContext.from_handler_grant(ctx, "tag")

    if action == "delete":
        if not name:
            return _error_response(400, "invalid_params", "Tag name required for delete")

        tp = _tag_path(ph,name)
        if _get_hash_at_path(ctx, tp) is None:
            return _error_response(404, "tag_not_found", f"Tag not found: {name}")

        _remove_path(ctx, tp, "tag")

        return {
            "status": 200,
            "result": {
                "type": "system/revision/tag-result",
                "data": {"status": "deleted", "tag": name},
            },
        }

    elif action == "create":
        if not name:
            return _error_response(400, "invalid_params", "Tag name required for create")

        tp = _tag_path(ph,name)
        if _get_hash_at_path(ctx, tp) is not None:
            return _error_response(409, "tag_exists", f"Tag already exists: {name}")

        target_hash = version_param
        if target_hash:
            # A-67 §2, the same row as branch `from`.
            target_hash = _resolve_ref(ctx, ph, version_param, prefix)
            if target_hash is None:
                return _version_not_found()
        else:
            head_entity = _get_entity_at_path(ctx, _head_path(ph))
            if head_entity is None:
                return _error_response(400, "no_head", "No HEAD to create tag from")
            target_hash = head_entity.data.get("hash")

        tag_entity = Entity(type="system/hash", data={"hash": target_hash})
        ctx.emit_pathway.emit(tp, tag_entity, emit_ctx)

        return {
            "status": 200,
            "result": {
                "type": "system/revision/tag-result",
                "data": _created(ctx, prefix, {"tag": name}, target_hash),
            },
        }

    else:
        # List tags
        tags: dict[str, bytes] = {}
        tag_prefix = f"system/revision/{ph}/tags/"

        for tag_name in _list_prefix(ctx, tag_prefix):
            te = _get_entity_at_path(ctx, _tag_path(ph,tag_name))
            if te:
                tags[tag_name] = te.data.get("hash")

        return {
            "status": 200,
            "result": {
                "type": "system/revision/tag-result",
                "data": {"tags": tags},
            },
        }


def _pf_pick_strategy_error(ctx: HandlerContext, params: dict[str, Any]) -> dict[str, Any] | None:
    """Per-file DRAFT 10 §18.3: a pick admits `source-wins` or `target-wins`,
    validated as `merge`'s per-call value is (`400 invalid_strategy`)."""
    strategy = params.get("strategy")
    if not _perfile(ctx.emit_pathway) or strategy is None:
        return None
    if strategy not in _pf().PICK_STRATEGIES:
        return _error_response(
            400, "invalid_strategy",
            f"a pick admits strategy {' or '.join(_pf().PICK_STRATEGIES)}, not {strategy!r}",
        )
    return None


def _pf_pick(
    ctx: HandlerContext,
    prefix: str,
    ph: str,
    operation: str,
    base: bytes,
    theirs: bytes,
    strategy: str | None,
    result_type: str,
    done: str,
    named: dict[str, bytes],
) -> dict[str, Any]:
    """`cherry-pick` and `revert` under the per-file merge (DRAFT 10 §18.3):
    one writing version on the local head, or none. A path the caller must
    decide is decided by ``strategy``; without one the pick writes nothing and
    answers `undecided`, naming the paths, in `stale_local_head_retry`'s
    shape. No rule record is read, no handler runs, no record is bound and
    the retired store is not written.

    DRAFT 11: `undecided` names only the paths the principal may read, and
    none at all where it may read none (§19.4); a pick that writes no path
    mints no version and leaves the head where it is (§19.5)."""
    pf = _pf()
    emit = ctx.emit_pathway
    cs = emit.content_store
    head_entity = _get_entity_at_path(ctx, _head_path(ph))
    head = head_entity.data.get("hash") if head_entity is not None else None
    head_version = _get_version_entity(ctx, head) if head is not None else None
    local_root = head_version.data.get("root") if head_version is not None else None
    root, undecided, written = pf.pick_root(cs, base, theirs, local_root, strategy)
    if undecided:
        said: dict[str, Any] = {"prefix": prefix, "status": "undecided", **named}
        if readable := [q for q in undecided if _principal_may_get(ctx, prefix + q)]:
            said["conflicts"] = readable
        return {"status": 200, "result": {"type": result_type, "data": said}}
    if written == 0 or root is None:
        return {"status": 200, "result": {"type": result_type, "data": {
            "prefix": prefix, "status": done, "applied": 0, **named,
        }}}
    # §9.5: every path the version writes is `put`-checked before anything moves.
    if local_root is None:
        rels = [k for k, _ in collect_all_bindings(root, "", cs)]
    else:
        added, removed, changed = trie_diff(local_root, root, cs)
        rels = [k for k, _ in added] + [k for k, _ in removed] + [k for k, _, _ in changed]
    bindings = dict(collect_all_bindings(root, "", cs))
    writes = _binding_writes(
        emit, prefix, {k: bindings[k] for k in rels if k in bindings},
        [k for k in rels if k not in bindings],
    )
    if (refused := _binding_write_refusal(ctx, prefix, operation, writes)) is not None:
        return refused
    version = cs.put(Entity(type=VERSION_ENTRY_TYPE, data={
        "root": root, "parents": sorted_parents([head] if head is not None else []),
    }))
    warnings = _transcribe_bindings(ctx, prefix, ph, version, operation, bindings, from_head=head)
    if warnings is STALE:
        return _stale_head(result_type, prefix, **named)
    data: dict[str, Any] = {
        "prefix": prefix, "status": done, "version": version, "applied": written, **named,
    }
    if warnings:
        data["cascade_warnings"] = warnings
    return {"status": 200, "result": {"type": result_type, "data": data}}


async def _handle_cherry_pick(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Apply single version's delta via three-way merge."""
    prefix = params.get("prefix", "")
    ph = _compute_prefix_hash(ctx, prefix)
    version_ref = params.get("version")

    if not version_ref:
        return _error_response(400, "invalid_params", "version required")

    if not ctx.check_caller_permission("cherry-pick", prefix):
        return _error_response(403, "capability_denied", f"Capability doesn't grant cherry-pick on: {prefix}")
    if (bad_strategy := _pf_pick_strategy_error(ctx, params)) is not None:
        return bad_strategy

    # A-67 §1: the version is admitted first; the parent ladder below then
    # answers only about a version whose parents are history the principal
    # may read (§3's parent-ladder row).
    version_hash = _resolve_ref(ctx, ph, version_ref, prefix)
    if version_hash is None:
        return _version_not_found()

    version = _get_version_entity(ctx, version_hash)
    if not version:
        return _error_response(500, "invalid_version", "Could not load version")

    parents = version.data.get("parents", [])
    if not parents:
        return _error_response(400, "no_parent", "Cannot cherry-pick initial commit")

    # C7: explicit parent selection for merge versions
    parent_param = params.get("parent")
    if parent_param is not None:
        if parent_param not in parents:
            return _error_response(400, "invalid_parent",
                                   "Specified parent is not in version's parent list")
        parent_hash = parent_param
    elif len(parents) > 1:
        return _error_response(400, "ambiguous_parent",
                               "Merge version has multiple parents -- specify which parent to diff against")
    else:
        parent_hash = parents[0]

    # Per-file DRAFT 10 §18.3. A parent that does not load falls through to
    # the refusal below.
    if _perfile(ctx.emit_pathway) and (
        parent_version := _get_version_entity(ctx, parent_hash)
    ) is not None:
        return _pf_pick(
            ctx, prefix, ph, "cherry-pick", parent_version.data["root"], version.data["root"],
            params.get("strategy"), "system/revision/cherry-pick-result", "cherry_picked",
            {"source": version_hash},
        )

    # Get bindings (flatten tries)
    version_bindings = _get_version_bindings(ctx, version_hash)
    parent_bindings = _get_version_bindings(ctx, parent_hash)

    if version_bindings is None or parent_bindings is None:
        return _error_response(500, "invalid_version", "Could not load version bindings")

    # Compute diff (changes from parent to version)
    diff = _compute_snapshot_diff(parent_bindings, version_bindings)

    # Compute target tree bindings (current + diff) WITHOUT mutating the tree:
    # the version is built first and recorded at `applying` before the first
    # binding (H-11). Filtered — this becomes a version trie, so §2.4 binds it.
    current_bindings = _get_snapshot_bindings(ctx, prefix, _get_config(ctx, ph))
    target_bindings = dict(current_bindings)
    for path, h in diff["added"].items():
        target_bindings[path] = h
    for path, change in diff["changed"].items():
        target_bindings[path] = change["target_hash"]
    for path in diff["removed"]:
        target_bindings.pop(path, None)

    content_store = ctx.emit_pathway.content_store
    trie_root = build_trie(sorted(target_bindings.items()), content_store)

    # §9.5: the diff's whole write set is `put`-checked before anything moves.
    if (refused := _binding_write_refusal(
        ctx, prefix, "cherry-pick", _diff_binding_writes(ctx.emit_pathway, prefix, diff),
    )) is not None:
        return refused

    # Create cherry-pick commit (single parent = current HEAD)
    head_entity = _get_entity_at_path(ctx, _head_path(ph))
    head_hash = head_entity.data.get("hash") if head_entity else None

    cherry_parents = [head_hash] if head_hash else []
    cherry_version = Entity(
        type=VERSION_ENTRY_TYPE,
        data={"root": trie_root, "parents": sorted_parents(cherry_parents)},
    )
    cherry_hash = content_store.put(cherry_version)

    # H-11: apply the diff with auto-version suppressed for this prefix, then
    # advance head once. A.3 / v3.2 §4.4.4: cherry-pick is a
    # version-transcription operation — paths outside its diff are NOT
    # touched (only the diff is iterated).
    emit = ctx.emit_pathway
    emit_ctx = EmitContext.from_handler_grant(ctx, "cherry-pick")
    applied = 0

    def _apply_cherry(read: dict[str, bytes]) -> list[dict[str, Any]]:
        nonlocal applied
        applied, warnings = _apply_version_diff(emit, prefix, diff, emit_ctx, read)
        return warnings

    cp_cascade_warnings = _transcribe(
        ctx, prefix, ph, cherry_hash, emit_ctx, _apply_cherry, from_head=head_hash,
    )
    if cp_cascade_warnings is STALE:
        return _stale_head("system/revision/cherry-pick-result", prefix, source=version_hash)

    cp_result_data: dict[str, Any] = {
        "prefix": prefix,
        "status": "cherry_picked",
        "source": version_hash,
        "version": cherry_hash,
        "applied": applied,
    }
    if cp_cascade_warnings:
        cp_result_data["cascade_warnings"] = cp_cascade_warnings
    return {
        "status": 200,
        "result": {
            "type": "system/revision/cherry-pick-result",
            "data": cp_result_data,
        },
    }


async def _handle_revert(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Undo single version's delta."""
    prefix = params.get("prefix", "")
    ph = _compute_prefix_hash(ctx, prefix)
    version_ref = params.get("version")

    if not version_ref:
        return _error_response(400, "invalid_params", "version required")

    if not ctx.check_caller_permission("revert", prefix):
        return _error_response(403, "capability_denied", f"Capability doesn't grant revert on: {prefix}")
    if (bad_strategy := _pf_pick_strategy_error(ctx, params)) is not None:
        return bad_strategy

    # A-67 §1: the version is admitted first; the parent ladder below then
    # answers only about a version whose parents are history the principal
    # may read (§3's parent-ladder row).
    version_hash = _resolve_ref(ctx, ph, version_ref, prefix)
    if version_hash is None:
        return _version_not_found()

    version = _get_version_entity(ctx, version_hash)
    if not version:
        return _error_response(500, "invalid_version", "Could not load version")

    parents = version.data.get("parents", [])
    if not parents:
        return _error_response(400, "no_parent", "Cannot revert initial commit")

    parent_param = params.get("parent")
    if parent_param is not None:
        if parent_param not in parents:
            return _error_response(400, "invalid_parent",
                                   "Specified parent is not in version's parent list")
        parent_hash = parent_param
    elif len(parents) > 1:
        return _error_response(400, "ambiguous_parent",
                               "Merge version has multiple parents -- specify which parent to diff against")
    else:
        parent_hash = parents[0]

    # Per-file DRAFT 10 §18.3. A parent that does not load falls through to
    # the refusal below.
    if _perfile(ctx.emit_pathway) and (
        parent_version := _get_version_entity(ctx, parent_hash)
    ) is not None:
        return _pf_pick(
            ctx, prefix, ph, "revert", version.data["root"], parent_version.data["root"],
            params.get("strategy"), "system/revision/revert-result", "reverted",
            {"reverted": version_hash},
        )

    # Compute inverse diff (version -> parent)
    version_bindings = _get_version_bindings(ctx, version_hash)
    parent_bindings = _get_version_bindings(ctx, parent_hash)

    if version_bindings is None or parent_bindings is None:
        return _error_response(500, "invalid_version", "Could not load version bindings")

    diff = _compute_snapshot_diff(version_bindings, parent_bindings)

    # Compute target tree bindings (current + inverse diff) without mutating
    # the tree: the version is built first and recorded at `applying` before
    # the first binding (H-11). Filtered — this becomes a version trie.
    current_bindings = _get_snapshot_bindings(ctx, prefix, _get_config(ctx, ph))
    target_bindings = dict(current_bindings)
    for path, h in diff["added"].items():
        target_bindings[path] = h
    for path, change in diff["changed"].items():
        target_bindings[path] = change["target_hash"]
    for path in diff["removed"]:
        target_bindings.pop(path, None)

    content_store = ctx.emit_pathway.content_store
    trie_root = build_trie(sorted(target_bindings.items()), content_store)

    # §9.5: the diff's whole write set is `put`-checked before anything moves.
    if (refused := _binding_write_refusal(
        ctx, prefix, "revert", _diff_binding_writes(ctx.emit_pathway, prefix, diff),
    )) is not None:
        return refused

    # Create revert commit
    head_entity = _get_entity_at_path(ctx, _head_path(ph))
    head_hash = head_entity.data.get("hash") if head_entity else None

    revert_parents = [head_hash] if head_hash else []
    revert_version = Entity(
        type=VERSION_ENTRY_TYPE,
        data={"root": trie_root, "parents": sorted_parents(revert_parents)},
    )
    revert_hash = content_store.put(revert_version)

    # H-11: apply the inverse diff with auto-version suppressed for this
    # prefix, then advance head once (A.3 / v3.2 §4.4.4: revert is a
    # version-transcription operation; it touches only the diff's paths).
    emit = ctx.emit_pathway
    emit_ctx = EmitContext.from_handler_grant(ctx, "revert")
    applied = 0

    def _apply_revert(read: dict[str, bytes]) -> list[dict[str, Any]]:
        nonlocal applied
        applied, warnings = _apply_version_diff(emit, prefix, diff, emit_ctx, read)
        return warnings

    rv_cascade_warnings = _transcribe(
        ctx, prefix, ph, revert_hash, emit_ctx, _apply_revert, from_head=head_hash,
    )
    if rv_cascade_warnings is STALE:
        return _stale_head("system/revision/revert-result", prefix, reverted=version_hash)

    rv_result_data: dict[str, Any] = {
        "prefix": prefix,
        "status": "reverted",
        "reverted": version_hash,
        "version": revert_hash,
        "applied": applied,
    }
    if rv_cascade_warnings:
        rv_result_data["cascade_warnings"] = rv_cascade_warnings
    return {
        "status": 200,
        "result": {
            "type": "system/revision/revert-result",
            "data": rv_result_data,
        },
    }


# =============================================================================
# Transfer Operations
# =============================================================================


async def _handle_fetch(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Get version entries + root trie nodes from remote.

    Per EXTENSION-REVISION v2.1: fetch walks the DAG from HEAD,
    returns version entries and their root trie nodes in included.

    With `remote` set, fetch is the FOLLOWER half instead
    (`_handle_fetch_client`).
    """
    if params.get("remote") is not None:
        return await _handle_fetch_client(params, ctx)
    prefix = params.get("prefix", "")
    ph = _compute_prefix_hash(ctx, prefix)
    since = params.get("since")
    depth = params.get("depth")
    if (err := _since_error(since)) is not None:
        return err

    # EXTENSION-REVISION / V7 §6.3: the prefix is CALLER-SUPPLIED params,
    # not `resource.targets[0]` — this handler reads the resource field
    # nowhere — so §5.2's resource arm never runs for a caller that simply
    # omits the field, and this is the only thing authorizing the path.
    # Eight of the nineteen operations carried no check at all; go checks
    # sixteen. See tests/integration/test_revision_unchecked_operations.py.
    if not ctx.check_caller_permission("fetch", prefix):
        return _error_response(
            403, "capability_denied",
            f"Capability doesn't grant fetch on: {prefix}",
        )
    if (refused := _history_refusal(ctx, prefix)) is not None:
        return refused


    # Get HEAD. ⭐ REVISION 3.18 §4.4.6 `[MUST]`: *"A prefix that has a history
    # and no head (a follower that fetched and never went in) is served:
    # `frontier` is checked against the history, the walk runs, and the
    # answer's `head` is absent."* This answered such a prefix empty, and a
    # `frontier` page `404`.
    head_entity = _get_entity_at_path(ctx, _head_path(ph))
    head_hash = head_entity.data.get("hash") if head_entity is not None else None

    # KEPT §3f.4: the walk begins AT each `frontier` version, inclusive,
    # instead of the head; each must be a version of this history, or the
    # answer is the one not-held answer.
    frontier = params.get("frontier")
    if frontier is not None:
        if not isinstance(frontier, list) or not all(isinstance(v, bytes) for v in frontier):
            return _error_response(400, "invalid_params", "frontier must be an array of hashes")
        if not all(_version_in_history(ctx, prefix, ph, v) for v in frontier):
            return _version_not_found()
    starts = list(frontier) if frontier else ([head_hash] if head_hash else [])

    # ⭐ REVISION 3.21 §4.4.6 `[MUST]`: `since` is a list, and a member that
    # is not a version of this prefix's history is a watermark this peer
    # cannot place: it is dropped alone, never a fault (kept-version H-15 for
    # one hash). With none left the walk runs as if no `since` were given.
    members = [m for m in since or [] if _version_in_history(ctx, prefix, ph, m)]

    # §3g.1: *behind* a member is the member and every ancestor of it by any
    # parent. Stopping at `since` in walk order returned the ancestors a
    # merge's other parent reaches (G-21b-3).
    behind: set[bytes] = set(members)
    for m in members:
        behind |= set(_walk_history(ctx, m))

    # ⭐ FOLLOWING Am. 16 §28.1 `[MUST]` (SA-PY-184): that is ancestry, never
    # §3.4's cover. A cross-link under a member only by the content versions
    # beneath it is served: a version the walk returns can name it as a
    # parent, and `since` names what the caller holds, not where content is.
    #
    # ⭐ §28.2 `[MUST]`: *"A listed version is returned even when it is behind
    # `since`. The walk from it still stops at `since`."* A caller can hold a
    # version without its history and ask AT an unheld ancestor; this
    # answered `[]` and left it a deepen (go `-17-d`, `REV-FRONTIER-BEHIND-
    # SINCE`). Only the listed versions leave `behind`, so their parents
    # still stop the walk, and `has_more` counts them as walked.
    if frontier:
        behind -= set(frontier)
    order = _fetch_walk_order(ctx, starts, behind)

    # Build the page: versions in walk order, each with its root trie node,
    # while they fit in one frame — and at least one (REVISION 3.18 §4.4.6
    # *The frame budget* `[MUST]`). `depth` still caps the count. A cut sets
    # `has_more`, which is true exactly when a walked version was not
    # returned (§3f.4). Paged only by `depth`, a fetch naming none returned
    # the whole history in one response, whatever it weighed.
    #
    # A root is included under the predicate `fetch-entities` serves it by
    # (core -L Amendment 3 item 6; `_PathReader`): one whose every leaf is
    # bound under a path the principal may not `get` is omitted, and the
    # follower asks for it like any other node and is answered `missing`.
    reader = _PathReader(ctx, prefix)
    budget = _frame_budget.response_budget()
    used = 0
    version_hashes: list[bytes] = []
    included: dict[bytes, dict[str, Any]] = {}
    for vh in order:
        if isinstance(depth, int) and depth >= 0 and len(version_hashes) >= depth:
            break
        page: dict[bytes, dict[str, Any]] = {}
        ve = _get_version_entity(ctx, vh)
        if ve:
            page[vh] = ve.to_dict()
            root_hash = ve.data.get("root")
            if root_hash and reader.servable_node(root_hash):
                root_node = ctx.emit_pathway.content_store.get(root_hash)
                if root_node:
                    page[root_hash] = root_node.to_dict()
        size = sum(_frame_budget.entity_size(e) for h, e in page.items() if h not in included)
        if version_hashes and used + size > budget:
            break
        used += size
        version_hashes.append(vh)
        included.update(page)
    has_more = len(version_hashes) < len(order)

    result_data: dict[str, Any] = {"versions": version_hashes, "has_more": has_more}
    if head_hash is not None:
        result_data["head"] = head_hash
    return {
        "status": 200,
        "result": {
            "type": "system/envelope",
            "data": {
                "root": {"type": "system/revision/fetch-result", "data": result_data},
                "included": included,
            },
        },
    }


def _since_error(since: Any) -> dict[str, Any] | None:
    """`400 invalid_params` unless ``since`` is absent or an array of hashes
    (REVISION 3.21 §4.4.6: `array_of system/hash`)."""
    if since is None or (isinstance(since, list) and all(isinstance(m, bytes) for m in since)):
        return None
    return _error_response(400, "invalid_params", "since must be an array of version hashes")


def _fetch_walk_order(
    ctx: HandlerContext, starts: list[bytes], behind: set[bytes],
) -> list[bytes]:
    """``fetch``'s walk order: breadth-first in Kahn's order over the walked
    set, so a version comes only after every walked version that names it as
    a parent.

    ⛔ **Plain BFS let a page repeat a version** (go ``-14-e`` R-10, which
    asks arch to make this order §4.4.6's `[MUST]`). A breadth-first cut can
    return a version and not one of its descendants; that descendant is then
    in the next page's ``frontier``, and walking from it returns the version
    again: ``H → {A, B}``, ``A → C``, ``B → D → C``, cut after ``C``, frontier
    ``{D}``, and ``D``'s page returns ``C``. In this order no returned version
    is an ancestor of an unreturned one, so no frontier page repeats one.
    """
    walked = _walk_history(ctx, starts, None, behind=behind)
    in_set = set(walked)
    parents_of: dict[bytes, list[bytes]] = {}
    named_by: dict[bytes, int] = dict.fromkeys(walked, 0)
    for v in walked:
        ve = _get_version_entity(ctx, v)
        ps = [p for p in (ve.data.get("parents") or []) if p in in_set] if ve else []
        parents_of[v] = ps
        for p_ in ps:
            named_by[p_] += 1
    queue: deque[bytes] = deque(v for v in walked if named_by[v] == 0)
    out: list[bytes] = []
    while queue:
        v = queue.popleft()
        out.append(v)
        for p_ in parents_of[v]:
            named_by[p_] -= 1
            if named_by[p_] == 0:
                queue.append(p_)
    return out


async def _handle_fetch_client(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """`fetch` in CLIENT mode (`remote` set): runs on the follower, does
    pull's transfer — the outbound fetch and the whole trie walk — writes
    `system/revision/{H}/remotes/{remote}` to the received head, and merges
    nothing (A-67 DRAFT 3 Amendment 1 §13.1, the `fetch` row; core -L
    Amendment 3 item 1). The result is the fetch envelope received, so a
    `fetch → merge` chain composes as before — and the merge needs nothing
    carried, because the reference now reaches the version (§13.3 *"`fetch`
    then `merge` of the fetched head: admitted, with nothing carried"*).

    A-67 Amendment 2 §14.1 states it: `fetch-params.remote` selects the
    follower half, which is authorized as `pull` and writes
    `remotes/{peer_id of the responder}`; without it, fetch is the
    responder, unchanged.
    """
    prefix = params.get("prefix")
    if prefix is None:
        return _error_response(400, "invalid_params", "prefix is required")
    remote = params.get("remote")
    if (err := _remote_name_error(remote, "fetch")) is not None:
        return err
    if (err := _since_error(params.get("since"))) is not None:
        return err
    # ⛔ Authorized as `pull`, the operation whose effect it has (A-67 §14.1;
    # P-25c-3): client mode dials a third peer and writes this peer's
    # reference, so a caller holding only `fetch` — a grant to READ this
    # peer's history — is refused before any outbound act. Checking `fetch`
    # here was a confused deputy.
    if not ctx.check_caller_permission("pull", prefix):
        return _error_response(
            403, "capability_denied",
            f"Capability doesn't grant pull on: {prefix} (client-mode fetch is authorized as pull)",
        )
    transfer = await _transfer(ctx, params, prefix, remote, "fetch", all_pages=False)
    if transfer.error is not None:
        return transfer.error
    fetched = transfer.fetched
    return {
        "status": 200,
        "result": {
            "type": "system/envelope",
            "data": {
                "root": {
                    "type": "system/revision/fetch-result",
                    "data": {
                        **({"head": fetched["head"]} if fetched.get("head") is not None else {}),
                        "versions": list(fetched.get("versions") or []),
                        "has_more": bool(fetched.get("has_more", False)),
                    },
                },
                "included": transfer.included,
            },
        },
    }


async def _handle_fetch_entities(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Hash-validated incremental entity retrieval.

    Per EXTENSION-REVISION v2.1: validates requested hashes against
    the specified trie root before returning entities.
    """
    prefix = params.get("prefix", "")
    ph = _compute_prefix_hash(ctx, prefix)
    snapshot_hash = params.get("snapshot")

    # EXTENSION-REVISION / V7 §6.3: the prefix is CALLER-SUPPLIED params,
    # not `resource.targets[0]` — this handler reads the resource field
    # nowhere — so §5.2's resource arm never runs for a caller that simply
    # omits the field, and this is the only thing authorizing the path.
    # Eight of the nineteen operations carried no check at all; go checks
    # sixteen. See tests/integration/test_revision_unchecked_operations.py.
    if not ctx.check_caller_permission("fetch-entities", prefix):
        return _error_response(
            403, "capability_denied",
            f"Capability doesn't grant fetch-entities on: {prefix}",
        )

    requested_hashes = params.get("hashes", [])

    if not snapshot_hash:
        return _error_response(400, "invalid_params", "snapshot required")
    if not requested_hashes:
        return _error_response(400, "invalid_params", "hashes required")

    # Validate snapshot is referenced by a version in the prefix's DAG
    head_entity = _get_entity_at_path(ctx, _head_path(ph))
    if head_entity is None:
        return _error_response(404, "no_versions", "No versions at prefix")

    # A-67 §12.3's `fetch-entities` row (with Amendment 1 item 2): the
    # snapshot is admitted first, as the root of a version reachable from a
    # reference of this prefix's history, which the principal may read. A
    # caller-named root that is not one is `404`, as not held. The walk was
    # from head alone and the refusal a `403 invalid_snapshot` — an answer for
    # *held, elsewhere* that *not held* could not give.
    if not _snapshot_in_history(ctx, prefix, ph, snapshot_hash):
        return _error_response(404, "snapshot_not_found", "Snapshot not found")

    # Collect all valid hashes in the trie, then keep what the principal may
    # read per path (core -L Amendment 3 item 6): a leaf only if a `get` of a
    # path it is bound at passes, a node only if something below it is
    # readable. An unservable hash is `missing`, exactly as one not in the
    # trie — never a distinct refusal.
    valid_hashes = collect_trie_hashes(snapshot_hash, ctx.emit_pathway.content_store)
    reader = _PathReader(ctx, prefix)
    if not reader.all:
        reader.walk(snapshot_hash)
        valid_hashes = {h for h in valid_hashes if reader.serves(h)}

    # Validate and return requested entities, under the connection's frame
    # budget (deferred proposal DRAFT 3, D-1, which states for this operation
    # the budget EXTENSION-CONTENT already had). This was unbounded: a closure
    # past 16 MiB went out in one frame the receiver must refuse, and the pull
    # could not complete. `missing` is only *not served here* — not in the
    # trie, not readable, not held, or too large by itself (D-5).
    found: list[bytes] = []
    missing: list[bytes] = []
    included: dict[bytes, dict[str, Any]] = {}
    fill = _frame_budget.BudgetFill(found, missing, included)

    for h in requested_hashes:
        if h not in valid_hashes:
            missing.append(h)
            continue
        entity = ctx.emit_pathway.content_store.get(h)
        if entity:
            fill.offer(h, entity.to_dict())
        else:
            missing.append(h)

    return {
        "status": 200,
        "result": {
            "type": "system/envelope",
            "data": {
                "root": {
                    "type": "system/revision/fetch-entities-result",
                    "data": {"found": found, "missing": missing, **fill.sidecars()},
                },
                "included": included,
            },
        },
    }


def _is_zero_hash(h: Any) -> bool:
    """True for the 'no base / full closure' sentinel.

    The caller signals 'I have nothing, send the full closure' by omitting
    `base` or sending an all-zero hash. Mirrors core-go `hash.Hash.IsZero`.
    Delegates to the shared `ecf.is_zero_hash` (also the V7 §3.9 CAS-create
    sentinel) so the predicate is defined once.

    An absent (``None``) `base` is this field's own "no base": §1.2's
    ``ZERO_HASH`` is exactly 33 bytes (post-`0.8.3.41` -A Z1), and absence is
    not a hash, so it is said here rather than inside the shared predicate.
    """
    return h is None or is_zero_hash(h)


async def _handle_fetch_diff(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Incremental content transport (EXTENSION-REVISION v3.4 §4.4.19).

    Bundle the *content closure* of what changed between a caller-supplied
    base version and this peer's current head for `prefix`, in one round
    trip. The canonical 2-step cross-peer follow chain is
    `subscribe head → revision:fetch-diff(prefix, base) → tree:merge`.

    The target is **implicit** (this peer's current head) — that's what
    keeps the op single-dynamic-field and chain-expressible (a standing
    chain threads `base=$notification.previous_hash`; `prefix` stays
    static).

    Layering: this is a revision op because its inputs are versions
    (revision-layer). It derefs version → trie root here, then calls the
    tree-layer closure-bundle primitives downward (revision → tree). It
    deliberately mirrors the core-go skip-set bundle
    (`CollectReachableHashes` + `CollectTrieEntitiesExcept`) so the wire
    envelope is byte-identical across impls.

    Errors:
    - 400 invalid_params      — `prefix` missing or params undecodable
    - 403 capability_denied   — caller lacks `fetch-diff` cap on prefix
    - 404 no_local_state      — no revision head bound for prefix
    - 404 base_not_found      — base is not a version of this prefix's history
                                the principal may read, nor one it carried
                                (not held, held elsewhere, not a version: one
                                answer; `base_not_a_version` is retired)
    """
    # `prefix` is required, but "" is the valid universal-tree prefix —
    # only a missing (None) prefix is invalid.
    prefix = params.get("prefix")
    if prefix is None:
        return _error_response(400, "invalid_params", "prefix is required")

    if not ctx.check_caller_permission("fetch-diff", prefix):
        return _error_response(
            403, "capability_denied",
            f"Capability doesn't grant fetch-diff on: {prefix}",
        )
    if (refused := _history_refusal(ctx, prefix)) is not None:
        return refused

    cs = ctx.emit_pathway.content_store
    ph = _compute_prefix_hash(ctx, prefix)

    # target = current head (implicit). The head binding wraps the version
    # hash in a `system/hash` entity (see _update_head_and_branch).
    head_entity = _get_entity_at_path(ctx, _head_path(ph))
    if head_entity is None or head_entity.type != "system/hash":
        return _error_response(
            404, "no_local_state",
            f"No version history at prefix: {prefix}",
        )
    head_hash = head_entity.data.get("hash")
    target_version = _get_version_entity(ctx, head_hash)
    if target_version is None:
        return _error_response(
            500, "internal_error",
            "revision head version entry missing or undecodable",
        )
    target_root = target_version.data.get("root")

    # base — caller-supplied version (or zero/omitted for full closure).
    # F-CIMP-7: accept either form symmetrically with how target=head is
    # resolved above. The canonical follow chain `subscribe head →
    # fetch-diff(base=$notification.previous_hash) → merge` threads the
    # CONTENT HASH of the entity at the changed URI; for the head URI
    # that entity is a `system/hash` wrapper around the version-entry
    # hash, NOT the version-entry hash itself. Local callers (pull, diff
    # tests) pass the version-entry hash directly. Both must work.
    #
    # A-67 §3's `fetch-diff` row (with §12.3 and core -L Amendment 3): the base
    # is admitted first —
    #   - READABLE: a version reachable from a reference of this prefix's
    #     history, which the principal may read; its trie is read from the
    #     store, because the operation that wrote the reference admitted it;
    #   - SUPPLIED: a version the caller carried; its trie is read ONLY from
    #     what the caller carried (a version admits no trie by itself), so the
    #     skip set says nothing about what this peer holds.
    # Anything else — not held, held for another history, held and not a
    # version — is `404 base_not_found`, identically. `400 base_not_a_version`
    # is retired: it was a three-valued oracle over the store.
    base = params.get("base")
    skip: set[bytes] = set()
    if not _is_zero_hash(base):
        carried = _carried_by_hash(ctx)
        version_hash = base
        wrapper = cs.get(base) if isinstance(base, bytes) else None
        if wrapper is None and isinstance(base, bytes):
            wrapper = carried.get(base)
        if wrapper is not None and wrapper.type == "system/hash":
            version_hash = wrapper.data.get("hash") if isinstance(wrapper.data, dict) else None
        if _version_in_history(ctx, prefix, ph, version_hash):
            base_version = _get_version_entity(ctx, version_hash)
            base_root = base_version.data.get("root") if base_version is not None else None
            if isinstance(base_root, bytes):
                skip = collect_trie_hashes(base_root, cs)
        elif (
            isinstance(version_hash, bytes)
            and version_hash in carried
            and carried[version_hash].type == VERSION_ENTRY_TYPE
            and isinstance(carried[version_hash].data.get("root"), bytes)
        ):
            skip = _carried_trie_hashes(carried, carried[version_hash].data["root"])
        else:
            return _error_response(
                404, "base_not_found",
                "Base version not found; caller may retry with base unset "
                "(full closure)",
            )

    # Bundle the diff closure. Everything reachable from base_root is the
    # "receiver already has" set; collect target-reachable entities except
    # those (content-addressed equality skips shared subtrees + leaves).
    included: dict[bytes, dict[str, Any]] = {}
    if target_root is not None:
        # Readable is per path (core -L Amendment 3 item 6), with a base and
        # without one: a leaf the principal may not `get` at any path it is
        # bound at in the target trie is not carried, nor a node whose whole
        # subtree is bound under such paths. The reader walks first so that
        # an unheld leaf answers `502 incomplete_walk` (SA-PY-135) only where
        # it would have been carried — never naming an unreadable one.
        reader = _PathReader(ctx, prefix)
        if not reader.all:
            reader.walk(target_root)
        collect_trie_entities_except(
            target_root, skip, cs, included,
            serves=None if reader.all else reader.serves,
        )
        if not reader.all:
            included = {h: e for h, e in included.items() if reader.serves(h)}

    snapshot = Entity(type="system/tree/snapshot", data={"root": target_root})
    return {
        "status": 200,
        "result": {
            "type": "system/envelope",
            "data": {
                "root": snapshot.to_dict(),
                "included": included,
            },
        },
    }


# Bound on the fetch-entities trie-walk loop. A complete closure resolves
# in O(tree depth) rounds; this cap guards against an inconsistent remote
# that never converges. Mirrors core-go `pullMaxRounds`.
PULL_MAX_ROUNDS = 32


def _collect_missing_pull_hashes(
    content_store,
    root: bytes | None,
    admitted: Callable[[bytes, bool], bool] | None = None,
    declarers: dict[bytes, bytes | None] | None = None,
) -> list[bytes]:
    """Walk the trie at `root`; return trie-node + leaf-binding hashes this
    operation may not yet use: one the local store does NOT have, or — when
    ``admitted`` is given — one held that ``admitted(hash, is_leaf)`` refuses.

    ⛔ core -L Amendment 3 item 2, A-67 §13.1's pull/push row: *"A trie node
    a remote names and this peer holds for someone else is fetched, never
    skipped, unless the principal may read it locally."* Skipping a fetch for
    a held hash is the natural optimisation, and it is the leak: a remote
    could root its version's trie in a hash held here for another principal,
    and the remote-tracking reference would then make it reachable. Content
    addressing makes the re-receive idempotent. Only an admitted node is
    walked into, so nothing below an unadmitted node is read from the store.

    Mirrors core-go `collectMissingPullHashes`. A trie node we don't have
    yet is itself requested (its children can't be walked until it arrives —
    `fetch` only ships the root trie node, so deeper nodes surface over
    successive rounds). For a node we do have, any absent leaf binding is
    requested.

    v4.0 node shape (EXTENSION-TREE.md §3.1): walk ``{map, data}`` where
    each Entry in ``data`` is either a Bucket (CBOR array of
    ``[key, value_hash]`` tuples — terminal) or a Link (33-byte CBOR byte
    string — sub-node, recurse).
    """
    if not root:
        return []
    seen: set[bytes] = set()
    missing: list[bytes] = []
    # ``declarers`` (when given) gets each missing hash's declaring trie node,
    # ``None`` for the root — TREE §3.8 R3's `declared_by`, for H-14's
    # `incomplete_walk`.
    record = declarers if declarers is not None else {}

    def visit(h: bytes, parent: bytes | None = None) -> None:
        if not h or h in seen:
            return
        seen.add(h)
        if admitted is not None and not admitted(h, False):
            # Held for someone else (or not held): request it, walk nothing.
            missing.append(h)
            record.setdefault(h, parent)
            return
        node = content_store.get(h)
        if node is None:
            # Trie node not local yet — request it; can't walk its children.
            missing.append(h)
            record.setdefault(h, parent)
            return
        if node.type != TRIE_NODE_TYPE:
            # Not a trie node (a leaf data entity) — nothing to walk.
            return
        for entry in node.data.get("data", []):
            if isinstance(entry, (bytes, bytearray)):
                # Link → recurse into sub-node
                visit(bytes(entry), h)
            else:
                # Bucket → check each leaf value_hash for local presence
                for pair in entry:
                    value_hash = bytes(pair[1])
                    if value_hash in seen:
                        continue
                    seen.add(value_hash)
                    if (
                        (admitted is not None and not admitted(value_hash, True))
                        or not content_store.has(value_hash)
                    ):
                        missing.append(value_hash)
                        record.setdefault(value_hash, h)

    visit(root)
    return missing


def _remote_leg_failure(
    remote: str, operation: str, resp: Any,
) -> dict[str, Any]:
    """kept-version H-14 (§3k.1, §3o.1, §3p.2) `[MUST]`: a failed remote leg
    of `pull` (and client-mode `fetch`) answers WHICH party failed, and how.

    - **The remote answered with an error** → ``502 remote_refused``, carrying
      ``remote_status`` and ``remote_code`` copied from its answer (never its
      message). An error answer with no ``code`` → ``502 protocol_error``
      (§3o.1).
    - **No answer** — this peer's transport, its handshake, its open-only
      mark — → that code, as itself (core §6.12, §4.7; ``503
      no_open_connection`` is *not attempted*, as itself).
    - **The dial reached no responder** → ``503 service_unavailable``
      (§3o.1). This peer answers that event ``502 bad_gateway`` at its
      dispatcher (no route), and it is renamed here.
    - **This peer's own gate refused before anything was sent** → as itself
      (§3p.2). ⚠ Known limit: a send this peer refused for want of a
      capability to present is also ``bad_gateway`` at its dispatcher, so it
      reads as ``service_unavailable`` here.

    ⛔ These were all ``502 remote_fetch_failed``, a code no specification
    defines (H-14 retires it): a caller had to parse the message to tell
    *unreachable* from *refused* from *withheld*.
    """
    status = getattr(resp, "status", 0) or 0
    code = getattr(resp, "code", None)
    if getattr(resp, "remote", False):
        if not isinstance(code, str) or not code:
            return _error_response(
                502, "protocol_error",
                f"revision/{operation} on {remote}: an error answer with no code",
            )
        return _error_response(
            502, "remote_refused",
            f"revision/{operation} on {remote}: the remote answered {status} {code}",
            remote_status=status, remote_code=code,
        )
    if code == "bad_gateway" or not isinstance(code, str) or not code:
        return _error_response(
            503, "service_unavailable",
            f"revision/{operation} on {remote}: the dial reached no responder",
        )
    return _error_response(
        status, code,
        f"revision/{operation} on {remote}: {getattr(resp, 'error', None) or code}",
    )


async def _fetch_one_page(
    ctx: HandlerContext, remote: str, remote_uri: str, fetch_data: dict[str, Any],
    *, frontier_declarer: bytes | None = None,
) -> tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any] | None]:
    """One outbound `fetch`: (fetch-result data, the envelope's `included`, or
    the 502 that ends the pull).

    A `frontier` this peer sends is parents the remote's own versions declared
    (a later page, H-12; a deepen, FOLLOWING §13.2). `404 version_not_found`
    to it is a remote that did not serve what its history declares: `502
    incomplete_walk`, the frontier's smallest hash declared by
    ``frontier_declarer``, never `remote_refused` (KEPT §3p.2,
    REV-PULL-DEEPEN-404)."""
    try:
        fetch_resp = await ctx.execute(
            remote_uri, "fetch",
            {"type": "system/revision/fetch-params", "data": fetch_data},
        )
    except Exception as e:
        # Nothing answered: no request reached a responder (§3o.1).
        return {}, None, _error_response(
            503, "service_unavailable", f"revision/fetch on {remote}: {e}",
        )
    frontier = fetch_data.get("frontier") or []
    # R18-4 (3.19 §4.4.8): only a frontier a served version declared is an
    # incomplete walk. A frontier the caller supplied was declared by no
    # version, and the remote's 404 to it is the remote's refusal.
    if (fetch_resp is not None and fetch_resp.status == 404 and frontier
            and frontier_declarer is not None):
        refused = fetch_resp.result if isinstance(fetch_resp.result, dict) else {}
        if (refused.get("data") or {}).get("code") == "version_not_found":
            return {}, None, incomplete_walk_response(
                IncompleteWalk(min(frontier), frontier_declarer),
            )
    if fetch_resp is None or fetch_resp.status >= 400:
        return {}, None, _remote_leg_failure(remote, "fetch", fetch_resp)
    result = fetch_resp.result if isinstance(fetch_resp.result, dict) else {}
    if result.get("type") != "system/envelope":
        # An answer that is not the declared envelope (§3o.1).
        return {}, None, _error_response(
            502, "protocol_error",
            f"expected system/envelope from remote fetch; got {result.get('type')!r}",
        )
    env_data = result.get("data", {})
    fetch_result = (env_data.get("root") or {}).get("data", {})
    return (
        fetch_result if isinstance(fetch_result, dict) else {},
        env_data.get("included") or {},
        None,
    )


async def _fetch_every_page(
    ctx: HandlerContext,
    remote: str,
    remote_uri: str,
    fetch_data: dict[str, Any],
    *,
    ingest: Callable[[dict[Any, Any]], int],
    included_out: dict[bytes, dict[str, Any]],
    all_pages: bool = True,
    local_versions: set[bytes] | frozenset[bytes] = frozenset(),
    deepen_boundary: bytes | None = None,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """H-12 / KEPT §3f.4 [MUST]: `pull` reads every page of the remote's
    `fetch` before it merges, ingesting each page's `included`.

    > *"`pull` repeats `fetch` with `frontier` set to the parents named by
    > received versions that are neither received nor in the local history,
    > while `has_more` holds."*

    An empty frontier ends it too: `has_more` can still count versions the
    follower holds, and §0 reads *"until the merge base is reachable"*.

    The caller's `since` and `depth` ride every page. **There is no page
    cap**: *"a page cap is not a code"*, so the doubling and the cap this
    replaced are gone (§3f.4). What stops a remote that pages forever is that
    each page must add a version; one that adds none refuses the pull `502
    incomplete_walk` naming the frontier version it did not serve (go's
    progress rule; binding-admits Am. 8 §21 named the code, which was our own
    `incomplete_fetch`).

    Client-mode `fetch` reads one page and reports `has_more` (go's reading;
    ``all_pages=False``).

    Returns (the last page's fetch-result data with `versions` the union of
    every page's, or the error response)."""
    data = dict(fetch_data)
    versions: list[bytes] = []
    seen: set[bytes] = set()
    declared_by: dict[bytes, bytes] = {}
    while True:
        sent = data.get("frontier") or []
        fetched, included, err = await _fetch_one_page(
            ctx, remote, remote_uri, data,
            frontier_declarer=declared_by.get(min(sent)) if sent and min(sent) in declared_by
            else deepen_boundary,
        )
        if err is not None:
            return {}, err
        ingest(included or {})
        for k, v in (included or {}).items():
            if isinstance(k, bytes) and isinstance(v, dict):
                included_out[k] = v
        added = 0
        for v in fetched.get("versions") or []:
            if isinstance(v, bytes) and v not in seen:
                seen.add(v)
                versions.append(v)
                added += 1
        if not all_pages or not fetched.get("has_more"):
            return {**fetched, "versions": versions}, None
        frontier: list[bytes] = []
        for v in versions:
            entry = included_out.get(v)
            parents = ((entry or {}).get("data") or {}).get("parents") or []
            for parent in parents:
                if isinstance(parent, bytes) and parent not in seen and parent not in local_versions \
                        and parent not in frontier:
                    frontier.append(parent)
                    declared_by.setdefault(parent, v)
        if not frontier:
            # Every parent left is received or already held: the merge base
            # is reachable (§0's *"until the merge base is reachable"*).
            return {**fetched, "versions": versions}, None
        if not added:
            # H-14's fourth row (binding-admits Am. 8 §21): a round that
            # received nothing it asked for — the remote did not serve a
            # version its own history declares. Terminal. (Only a later page
            # reaches here: a first page naming no version has no frontier.)
            asked = data["frontier"][0]
            return {}, incomplete_walk_response(IncompleteWalk(asked, declared_by.get(asked)))
        data["frontier"] = frontier


async def _handle_pull(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Cross-peer pull (EXTENSION-REVISION §4.4.8).

    The follower-side convenience composition: outbound `fetch` to the
    remote + incremental `fetch-entities` trie walk until the head's
    closure is local + a local `merge` against the fetched remote head.
    Input reuses `system/revision/fetch-params`; the `remote` field names
    the peer to pull from. Output is `system/revision/merge-result`.

    Dispatched on the FOLLOWER (caller-local): the handler makes outbound
    EXECUTEs to the remote and merges into the local DAG. Folding the
    trie-walk loop into one op is what makes pull usable from a
    continuation chain (transforms cannot iterate caller-side; the
    iteration moves inside the op). Mirrors core-go `ext/revision/pull.go`.

    Errors:
    - 400 invalid_params       — prefix or remote missing/undecodable
    - 403 capability_denied    — caller lacks pull cap on prefix
    - the remote leg's failure, by which party failed (kept-version H-14,
      :func:`_remote_leg_failure`): `502 remote_refused`, a transport or
      handshake code as itself, `503 service_unavailable`, `502
      protocol_error`, or `502 incomplete_walk`
    - 500 internal_error       — version entity missing after ingest

    A remote with no head at the prefix is **not** in that list: it is a
    `200` with `merge-result.status = "remote_empty"` and `version` absent
    (`[MUST]`, v3.13 §4.4.8).
    """
    # `prefix` is required, but "" is the valid universal-tree prefix —
    # only a missing (None) prefix is invalid.
    prefix = params.get("prefix")
    if prefix is None:
        return _error_response(400, "invalid_params", "prefix is required")
    remote = params.get("remote")
    if not remote:
        return _error_response(
            400, "invalid_params", "remote peer-id is required for pull",
        )
    # H-7 §3c.3 item 4: a rejected per-call rule refuses before anything is
    # fetched — a pull that fetched first would refuse after moving bytes.
    if (err := _per_call_rule_error(params)) is not None:
        return err
    if (err := _since_error(params.get("since"))) is not None:
        return err

    if not ctx.check_caller_permission("pull", prefix):
        return _error_response(
            403, "capability_denied", f"Capability doesn't grant pull on: {prefix}",
        )

    if (err := _remote_name_error(remote, "pull")) is not None:
        return err

    # 1-3. fetch's client half — the outbound fetch (every page, H-12), the
    # whole trie, the remote-tracking reference — shared with client-mode
    # `fetch`.
    transfer = await _transfer(ctx, params, prefix, remote, "pull", all_pages=True)
    if transfer.error is not None:
        return transfer.error
    head = transfer.fetched.get("head")
    if not head:
        # `[MUST]` EXTENSION-REVISION v3.13 §4.4.8. An empty remote is a
        # RESULT, not an error: nothing failed internally, and a peer that
        # answers `500 remote_empty` tells a caller its own machinery broke
        # when the honest answer is that the remote has nothing to send.
        #
        # Same criterion `EXTENSION-TYPE` Appendix A applies to the lookup
        # miss — ***can the declared result type carry the outcome?*** — and
        # here it can: `merge-result.status` is the field for it. That is why
        # this one goes the opposite way from the type-op 404s, which move
        # from 200 to a refusal because `compatibility-report` has no such
        # field. One rule, two directions.
        #
        # `version` is absent, per the spec's own note beside the enum: the
        # outcomes that produce no merge carry no version.
        return {
            "status": 200,
            "result": {
                "type": "system/revision/merge-result",
                "data": {"prefix": prefix, "status": "remote_empty"},
            },
        }

    # 4. Local merge against the freshly-fetched remote head. H-7 §3c.3 item
    # 1: both halves of a per-call rule pass to the merge unchanged, and a
    # value absent on `pull` is absent on the `merge`. This passed neither,
    # so a caller could override a `merge`'s rule and never a `pull`'s.
    # What the remote sent in this same operation is supplied (A-67 §1:
    # *"received by pull"*); the reference just written also reaches it.
    merge_params: dict[str, Any] = {"prefix": prefix, "remote_version": head}
    for name in ("strategy", "deletion_resolution", "keep_both_fields", "keep_both_order",
                 "keep_both_order_beside"):
        if params.get(name) is not None:
            merge_params[name] = params[name]
    # FOLLOWING R-3 §13.2: where the merge has no answer across a shallow
    # boundary, pull deepens, once per boundary, and merges again. A 409
    # naming a version whose parents are all held (the base's rule record
    # not held, §11.2) cannot be deepened, and is the answer.
    deepened: set[bytes] = set()
    while True:
        answer = await _handle_merge(merge_params, ctx, transfer.received, as_operation="pull")
        boundary = _shallow_version(answer)
        missing = _unheld_parents(ctx, boundary) if boundary is not None else []
        if not missing:
            return answer
        if boundary in deepened:
            return incomplete_walk_response(IncompleteWalk(missing[0], boundary))
        deepened.add(boundary)
        more = await _transfer(
            ctx, params, prefix, remote, "pull", all_pages=True,
            deepen=(head, boundary, missing),
        )
        if more.error is not None:
            return more.error
        transfer.received |= more.received


def _shallow_version(answer: dict[str, Any]) -> bytes | None:
    """The `version` a `409 shallow_history` carries; ``None`` otherwise."""
    if answer.get("status") != 409:
        return None
    data = (answer.get("result") or {}).get("data") or {}
    version = data.get("version")
    return version if data.get("code") == "shallow_history" and isinstance(version, bytes) else None


def _unheld_parents(ctx: HandlerContext, boundary: bytes) -> list[bytes]:
    """The boundary's parents not held as versions, smallest first."""
    version = _get_version_entity(ctx, boundary)
    if version is None:
        return []
    return sorted(
        p for p in version.data.get("parents", [])
        if p and _get_version_entity(ctx, p) is None
    )


def _remote_name_error(remote: Any, operation: str) -> dict[str, Any] | None:
    """A remote must name exactly one remote-tracking reference: one path
    segment, so the reference write lands at `remotes/{remote}` and nowhere
    else."""
    if not isinstance(remote, str) or not remote:
        return _error_response(
            400, "invalid_params", f"remote peer-id is required for {operation}",
        )
    if "/" in remote or "\\" in remote or remote in (".", ".."):
        return _error_response(
            400, "invalid_params", "remote must be a peer-id: one path segment",
        )
    # The reference is `remotes/{peer_id of the responder}`, never a
    # caller-chosen string (A-67 §14.1, the client-mode `fetch` row; P-25c-3):
    # the transfer dials exactly this peer and the session authenticates it,
    # so it must decode as one (go `validRemoteName`).
    from entity_core.crypto.identity import is_canonical_peer_id
    if not is_canonical_peer_id(remote):
        return _error_response(
            400, "invalid_params", f"remote must be a peer-id: {remote!r} does not decode as one",
        )
    return None


@dataclass
class _Transfer:
    """What one transfer received."""

    #: The last fetch page's result data, `versions` the union of every page.
    fetched: dict[str, Any] = _field(default_factory=dict)
    #: Every entity the remote's fetch pages carried, by the hash it arrived at.
    included: dict[bytes, dict[str, Any]] = _field(default_factory=dict)
    #: Every hash received in this operation — the hash THIS peer computed.
    received: set[bytes] = _field(default_factory=set)
    error: dict[str, Any] | None = None


def _versions_to_admit(
    ctx: HandlerContext, head: bytes | list[bytes], history: set[bytes],
) -> list[bytes]:
    """Every version a reference to ``head`` makes reachable that this
    prefix's history does not already hold: ``head`` and its ancestors over
    the version entries held now, breadth-first, stopping at ``history``
    (go ``versionsToAdmit``). An ancestor not held is not reachable here."""
    out: list[bytes] = []
    queue = [head] if isinstance(head, bytes) else list(head)
    seen = set(queue)
    while queue:
        cur = queue.pop(0)
        if cur in history:
            continue
        version = _get_version_entity(ctx, cur)
        if version is None:
            continue
        out.append(cur)
        for parent in version.data.get("parents") or []:
            if isinstance(parent, (bytes, bytearray)) and bytes(parent) not in seen:
                seen.add(bytes(parent))
                queue.append(bytes(parent))
    return out


def _content_versions_under(ctx: HandlerContext, version: bytes) -> list[bytes]:
    """§3.4's content versions under ``version``, sorted; the version itself
    where its cover cannot be read here (a cross-link with a parent not
    held, or a version not held)."""
    try:
        return sorted(_under(ctx, version, {}))
    except _ShallowHistoryError:
        return [version]


async def _transfer(
    ctx: HandlerContext,
    params: dict[str, Any],
    prefix: str,
    remote: str,
    operation: str,
    *,
    all_pages: bool,
    deepen: tuple[bytes, bytes, list[bytes]] | None = None,
) -> _Transfer:
    """The client half of `fetch`, shared by `pull` and client-mode `fetch`:
    the outbound `fetch` (every page when ``all_pages``), then `fetch-entities`
    rounds until the WHOLE trie of every version the head makes reachable is
    usable, then the remote-tracking reference.

    ⛔ The reference is written only after the whole trie is in (core -L
    Amendment 3 item 2: a reference admits a trie only because the operation
    that wrote it admitted the trie first, so a reference after a depth-1
    fetch would make every deeper held node reachable). A transfer that ends
    with anything missing writes no reference and answers `502
    incomplete_walk` (H-14) — it used to merge a partial closure; a standing
    chain retries on the next head notification.

    ``deepen`` is ``(head, boundary, unheld parents)``: FOLLOWING §13.2's
    deepen, a `frontier` page of the boundary's unheld parents with no
    `since`, every page read. What it newly reaches is admitted from the
    frontier, and the remote pointer stays at the head the first page named
    (R-8: a frontier page carries no newer version)."""
    cs = ctx.emit_pathway.content_store
    out = _Transfer()
    remote_uri = f"entity://{remote}/system/revision"
    remote_prefix = params.get("remote_prefix")
    # The prefix used when querying the remote's own revision handler.
    remote_query_prefix = remote_prefix if remote_prefix else prefix

    def ingest(entities: dict[Any, Any]) -> int:
        new = 0
        for ent_dict in (entities or {}).values():
            if not isinstance(ent_dict, dict):
                continue
            h = cs.put(Entity.from_dict(ent_dict))
            if h not in out.received:
                out.received.add(h)
                new += 1
        return new

    fetch_data: dict[str, Any] = {"prefix": remote_query_prefix}
    if deepen is not None:
        fetch_data["frontier"] = deepen[2]
    elif operation == "fetch" and params.get("frontier"):
        # §4.4.6: client mode is the transfer `pull` runs, and `frontier` is a
        # declared fetch-params field — the caller's, carried to the remote.
        # It was dropped here, so REV-FRONTIER-CALLER-404 had no site.
        fetch_data["frontier"] = list(params["frontier"])
    if deepen is None and params.get("since") is not None:
        fetch_data["since"] = list(params["since"])
    elif deepen is None and operation == "pull":
        # ⭐ REVISION 3.21 §4.4.8 `[MUST]`: a `pull` whose caller passes no
        # `since` passes the content versions under its remote pointer for
        # `remote` in this prefix's history. ⛔ It passed the pointer, and a
        # cross-link the remote has since replaced is in no reference's reach
        # there: dropped as unplaceable, the walk served the whole history
        # (FOLLOWING §26.1). Before kept-version H-15 it passed nothing.
        pointer = ctx.emit_pathway.entity_tree.get(ctx.emit_pathway.entity_tree.normalize_uri(
            _remote_head_path(_compute_prefix_hash(ctx, prefix), remote),
        ))
        if isinstance(pointer, (bytes, bytearray)):
            fetch_data["since"] = _content_versions_under(ctx, bytes(pointer))
    if params.get("depth") is not None and deepen is None:
        fetch_data["depth"] = params["depth"]
    # This prefix's history as it stood before any page lands: "in the local
    # history" (§3f.4), and where the admission walk below stops. ⛔ Only
    # versions held: the walk also yields the unheld parent a boundary names,
    # and counting it as history stopped a deepen's admission at that parent,
    # so the versions the deepen brought had their entries and never their
    # trees (go's REV-SHALLOW-REFUSES remote serves entries alone).
    local_history = {
        v for v in _walk_history(ctx, _version_anchors(ctx, _compute_prefix_hash(ctx, prefix)))
        if _get_version_entity(ctx, v) is not None
    }
    fetched, err = await _fetch_every_page(
        ctx, remote, remote_uri, fetch_data,
        ingest=ingest, included_out=out.included, all_pages=all_pages,
        local_versions=local_history if all_pages else frozenset(),
        deepen_boundary=deepen[1] if deepen is not None else None,
    )
    if err is not None:
        out.error = err
        return out
    out.fetched = fetched
    head = deepen[0] if deepen is not None else fetched.get("head")
    if not head:
        return out

    if _get_version_entity(ctx, head) is None:
        # H-14's fourth row: a `fetch` result omits the entry of the head it
        # names — the remote did not serve what its own answer declares.
        out.error = incomplete_walk_response(IncompleteWalk(head, None))
        return out

    # A node the remote names is used only if it was received in this
    # operation or the principal may read it locally; one held here for
    # someone else is fetched, never skipped (A-67 §13.1, the pull row).
    ph = _compute_prefix_hash(ctx, prefix)
    everything, nodes, leaves = _readable_nodes_and_leaves(ctx, prefix, ph)

    def admitted(h: bytes, leaf: bool) -> bool:
        if h in out.received or everything:
            return True
        return h in (leaves if leaf else nodes)

    async def make_whole(root: Any, version_hash: bytes) -> dict[str, Any] | None:
        declarers: dict[bytes, bytes | None] = {}

        def withheld(missing: list[bytes]) -> dict[str, Any]:
            # H-14's fourth row: `502 incomplete_walk`, terminal (TREE §3.8
            # R1, R3, R5), naming the first hash still missing and the node
            # that declared it — the version entity, for the root.
            first = missing[0]
            return incomplete_walk_response(
                IncompleteWalk(first, declarers.get(first)), root, version_hash,
            )

        for _round_no in range(1, PULL_MAX_ROUNDS + 1):
            missing = _collect_missing_pull_hashes(cs, root, admitted, declarers)
            if not missing:
                return None
            fe_data = {"prefix": remote_query_prefix, "snapshot": root, "hashes": missing}
            try:
                fe_resp = await ctx.execute(
                    remote_uri, "fetch-entities",
                    {"type": "system/revision/fetch-entities-params", "data": fe_data},
                )
            except Exception as e:
                return _error_response(
                    503, "service_unavailable", f"revision/fetch-entities on {remote}: {e}",
                )
            if fe_resp is None or fe_resp.status >= 400:
                return _remote_leg_failure(remote, "fetch-entities", fe_resp)
            fe_result = fe_resp.result if isinstance(fe_resp.result, dict) else {}
            if fe_result.get("type") != "system/envelope":
                return _error_response(
                    502, "protocol_error",
                    f"revision/fetch-entities on {remote}: unexpected result "
                    f"type {fe_result.get('type')!r}",
                )
            # The deferred-rollout proposal (DRAFT 2) D-5: an entity that alone
            # exceeds the connection's frame budget is in `missing` AND
            # `too_large`, and *"a caller does not ask for a `too_large` hash
            # again on the same connection"*. Asking again would get the same
            # answer every round; reported as `incomplete_walk`, the reason a
            # file never arrives reads as *missing*, which D-5 forbids. So the
            # pull stops here and says why. `deferred` (D-1) needs no branch:
            # the next round re-asks by what the store still lacks, so a
            # deferred hash is asked for again by construction (D-4).
            # Code and status are ours (SA-PY-148).
            fe_root = (fe_result.get("data") or {}).get("root") or {}
            too_large = {
                bytes(h) for h in ((fe_root.get("data") or {}).get("too_large") or [])
                if isinstance(h, (bytes, bytearray))
            } & {bytes(h) for h in missing}
            if too_large:
                return _error_response(
                    502, "entity_too_large",
                    f"revision/fetch-entities on {remote}: {len(too_large)} "
                    f"entit{'y' if len(too_large) == 1 else 'ies'} the version "
                    "needs are each larger than this connection's frame budget, "
                    "so they cannot be fetched over it (not retried on it)",
                )
            if ingest(fe_result.get("data", {}).get("included") or {}) == 0:
                # 2xx and nothing new: the remote does not hold what its own
                # version names, or refuses the hashes. Merging, or pointing a
                # reference, now would advance onto a version whose trie is
                # not here.
                return withheld(missing)
        return withheld(_collect_missing_pull_hashes(cs, root, admitted, declarers) or [root])

    # ⛔ The trie of EVERY version the reference makes reachable is admitted,
    # ancestors included (A-67 Amendment 2 §14.1; core -L Amendment 5 item 1).
    # It walked only the head's: a remote could name, in a parent version, a
    # root held here for another principal, and the reference then made that
    # parent readable (P-25c-2). The walk follows parent links over the
    # version entries held now and stops at this prefix's own history.
    starts = deepen[2] if deepen is not None else head
    perfile = _perfile(ctx.emit_pathway)
    derived: list[bytes] = []
    for version_hash in _versions_to_admit(ctx, starts, local_history):
        version = _get_version_entity(ctx, version_hash)
        if perfile and version.data.get("derived") is True:
            derived.append(version_hash)
            continue
        err = await make_whole(version.data.get("root"), version_hash)
        if err is not None:
            out.error = err
            return out
    # Per-file §12.4 site 1, §13.1: a derived version's tree is computed from
    # its parents, after every writing version's trie is in, and oldest first,
    # since a writing version above it reads its tree as its base state. Only
    # one whose parents are not held here is fetched (§10.3).
    for version_hash in _pf_oldest_first(ctx, derived):
        made, err = _pf_receive_derived(ctx, version_hash)
        if err is None and made is None:
            err = await make_whole(_get_version_entity(ctx, version_hash).data.get("root"), version_hash)
        if err is not None:
            out.error = err
            return out
        for h, entity in (made or {}).items():
            cs.put(entity)
            out.received.add(h)

    if deepen is not None:
        return out
    # The remote-tracking reference (A-67 §13.1, the `fetch` row; §9.5's
    # table), under the handler grant, now that the whole trie is in.
    tree = ctx.emit_pathway.entity_tree
    ctx.emit_pathway.emit_hash(
        tree.normalize_uri(_remote_head_path(ph, remote)), head,
        EmitContext.from_handler_grant(ctx, operation),
    )
    return out


def _pf_oldest_first(ctx: HandlerContext, versions: list[bytes]) -> list[bytes]:
    """``versions`` by generation, oldest first, where it can be read."""
    if len(versions) < 2:
        return versions
    walk = _pf().PfWalk(ctx.emit_pathway.content_store)
    try:
        return sorted(versions, key=walk.gen)
    except _ShallowHistoryError:
        return versions


def _pf_receive_derived(
    ctx: HandlerContext, version: bytes,
) -> tuple[dict[bytes, Entity] | None, dict[str, Any] | None]:
    """Per-file §12.4 site 1: a receiver computes a derived version's tree
    from its parents, which is §9.2's check made when the version is fetched.
    ``(made, None)``: the entities the computation made, held nowhere yet.
    ``(None, None)``: a parent or the history below one is not held (§10.3),
    and the tree is fetched. ``(None, refusal)``: it does not recompute."""
    pf = _pf()
    emit = ctx.emit_pathway
    scratch = pf.ScratchStore(emit.content_store)
    walk = pf.PfWalk(scratch, pf.cache_of(emit))
    try:
        bad = walk.check_one(version)
    except _ShallowHistoryError:
        return None, None
    if bad is not None:
        return None, pf.derived_mismatch_response(bad)
    walk.mark_checked(version)
    return scratch.held, None


async def _handle_push(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """`501 unsupported_operation`: this peer's `push` cannot send.

    FOLLOWING DRAFT 2 Am. 2 §12.2, R-8: *"A peer whose `push` cannot send
    answers `501 unsupported_operation` … It never answers `pushed` for a
    version only it holds"*, and `remotes/{peer_id}` is written only on
    evidence the remote holds what it names. ⛔ This `push` sent
    `receive-version` and `update-head`, operations no revision handler
    answers (§4.4.9's `integrate` does not exist either), counted none as
    sent, and answered `200 pushed`. What `push` is under R-1 is open (Q9);
    until it sends, a follower records what a remote holds by `fetch`.
    Authorized first, as go's: a foreign prefix is still `403`.
    """
    prefix = params.get("prefix", "")
    if not ctx.check_caller_permission("push", prefix):
        return _error_response(
            403, "capability_denied",
            f"Capability doesn't grant push on: {prefix}",
        )
    if (err := _remote_name_error(params.get("remote"), "push")) is not None:
        return err
    return _error_response(
        501, "unsupported_operation",
        "revision/push: this peer's push cannot send to a remote yet, so it "
        "writes no remote pointer (FOLLOWING R-8); fetch from the remote to "
        "record what it holds",
    )


def _tracking_config_path(prefix: str) -> str:
    """Derive tracking-config path from a revision prefix."""
    canonical = prefix.strip("/")
    key = "root" if not canonical else canonical.replace("/", "-")
    return f"system/tree/tracking-config/{key}"


async def _handle_config(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Validate and write/delete revision config.

    Per PROPOSAL-REVISION-CONFIG-OPERATION §3.1 (R1). Supports "set"
    and "delete" actions with CAS guard and tracking-config coordination.

    ⛔ **H-13** (``PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-
    CONFIG-DELETE-NAMES-ITS-PREFIX`` §3f.5 `[MUST]`; core -C Amendment 1):
    this operation has no caller-path check of its own and writes under the
    handler's grant, so one that serves no principal and is not the peer's
    own act refuses ``403 capability_denied`` before its first write. The
    handler's own grant never authorizes it. (go ``refuseNoPrincipal``.)
    """
    if (refused := caller_authority_refusal(ctx, "revision config")) is not None:
        return refused
    name = params.get("name", "")
    if not name:
        return _error_response(400, "config/missing-name", "params must specify a config name")

    action = params.get("action", "")
    if action == "set":
        return await _handle_config_set(name, params, ctx)
    elif action == "delete":
        return await _handle_config_delete(name, params, ctx)
    else:
        return _error_response(
            400, "config/invalid-action",
            f'action must be "set" or "delete", got {action!r}',
        )


async def _handle_config_set(
    name: str,
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Handle prefix-config set action (§4.4.17).

    Merge-config writes go through the separate `merge-config` operation
    (§4.4.18 / v3.3 D1), NOT this op. This op exists for the
    coordination need around prefix-config + tracking-config; merge-
    config has no such coordination need.
    """
    config_data = params.get("config")
    if config_data is None:
        return _error_response(400, "config/missing-config", 'config field is required when action is "set"')

    if isinstance(config_data, dict) and config_data.get("type") == "system/revision/config":
        cfg = config_data.get("data", config_data)
    else:
        cfg = config_data

    # V1: prefix must not be empty
    prefix = cfg.get("prefix", "")
    if not prefix:
        return _error_response(400, "config/invalid-prefix", "config prefix must not be empty")

    # H-5 rule 4 (TREE §3.4.1a): a prefix that does not end with `/` is
    # refused where it is configured, so `/{p}` and `/{p}/` never both name
    # a tracked root.
    if not isinstance(prefix, str) or not prefix.endswith("/"):
        return _error_response(
            400, "invalid_params",
            f"config prefix must end with '/' (use '/' for the universal "
            f"tree); got {prefix!r}",
        )

    # H-2 V7: one request, one address. A `prefix` param, if present, MUST
    # resolve to the same absolute path as `config.data.prefix`.
    params_prefix = params.get("prefix")
    if params_prefix is not None and (
        not isinstance(params_prefix, str)
        or resolve_prefix(params_prefix, ctx.local_peer_id)
        != resolve_prefix(prefix, ctx.local_peer_id)
    ):
        return _error_response(
            400, "config/invalid-prefix",
            f"params `prefix` {params_prefix!r} does not resolve to the same "
            f"absolute path as config.data.prefix {prefix!r} (§4.4.17 V7)",
        )

    cfg_ph = _compute_prefix_hash(ctx, prefix)
    config_path = _config_path_for_prefix(cfg_ph)

    # V6: the exclude grammar is CLOSED (§2.4 four forms). Checked before V2/V3
    # and ungated by `auto_version`, because both of those ask whether the
    # patterns *cover* something — a question with no meaning for a pattern
    # this peer cannot evaluate. Refusing at write is the whole mechanism: an
    # unrepresentable config cannot be stored, so no two conformant peers hold
    # patterns they read differently (REV-GLOB-REJECT-1).
    for field in ("exclude", "exclude_types"):
        for pat in list(cfg.get(field) or []):
            if not validate_exclude_pattern(pat):
                return _error_response(
                    400, "config/invalid-exclude-pattern",
                    f"{field} pattern {pat!r} is not one of §2.4's four forms: "
                    "at most one '*', as the whole pattern, the final character "
                    "after '/', or the first character. There is no '**' and no "
                    "segment-scoped '*' — a subtree is '<literal>/*', which "
                    "already crosses '/' at any depth (§4.4.17 V6).",
                )

    # V2: auto_version exclude enforcement
    if cfg.get("auto_version"):
        errors = validate_revision_config(cfg, ctx.local_peer_id)
        if errors:
            return _error_response(400, "config/missing-required-exclude", "; ".join(errors))

    # V3: trie root exclude when prefix encompasses system/tree/root/
    if cfg.get("auto_version"):
        missing_root = missing_required_excludes(
            prefix, list(cfg.get("exclude") or []), ctx.local_peer_id,
            required=("system/tree/root/",),
        )
        if missing_root:
            return _error_response(
                400, "config/missing-trie-root-exclude",
                f"auto_version with prefix {prefix!r} requires "
                f"{missing_root[0]} in exclude (relative to the prefix, §2.4)",
            )

    # merge_order validation
    merge_order = cfg.get("merge_order")
    if merge_order is not None and merge_order not in ("deterministic", "caller-perspective"):
        return _error_response(
            400, "config/invalid-merge-order",
            f'merge_order must be "deterministic" or "caller-perspective", got {merge_order!r}',
        )

    # V5 is retired (3.19, R18-6): a config carrying `oscillation_depth` is
    # not refused, and the member is not read.

    # CAS guard
    expected_hash = params.get("expected_hash")
    if expected_hash is not None:
        full_uri = ctx.emit_pathway.entity_tree.normalize_uri(config_path)
        current_hash = ctx.emit_pathway.entity_tree.get(full_uri)
        if current_hash != expected_hash:
            return _error_response(409, "config/concurrent-modification", "expected_hash does not match current binding")

    # Read previous state for tracking-config coordination
    full_uri = ctx.emit_pathway.entity_tree.normalize_uri(config_path)
    previous_hash = ctx.emit_pathway.entity_tree.get(full_uri)
    was_auto_version = False
    if previous_hash is not None:
        prev_entity = ctx.emit_pathway.content_store.get(previous_hash)
        if prev_entity and prev_entity.type == "system/revision/config":
            was_auto_version = bool(prev_entity.data.get("auto_version"))

    enabling = bool(cfg.get("auto_version")) and not was_auto_version
    disabling = not bool(cfg.get("auto_version")) and was_auto_version

    tracking_path = _tracking_config_path(prefix)
    tracking_action: str | None = None
    emit_ctx = EmitContext.from_handler_grant(ctx, "config")

    # Enable auto-version: write tracking-config FIRST (§6.1 ordering)
    if enabling:
        tc_uri = ctx.emit_pathway.entity_tree.normalize_uri(tracking_path)
        existed = ctx.emit_pathway.entity_tree.get(tc_uri) is not None
        tc_entity = Entity(
            type="system/tree/tracking-config",
            data={"prefix": prefix, "enabled": True},
        )
        tc_result = ctx.emit_pathway.emit(tracking_path, tc_entity, emit_ctx)
        if tc_result.status not in (200, 207):
            return _error_response(500, "config/tracking-config-write-failed", "tree.put refused (cascade depth)")
        tracking_action = "updated" if existed else "created"

    # Write the revision config
    config_entity = Entity(type="system/revision/config", data=cfg)
    cfg_result = ctx.emit_pathway.emit(config_path, config_entity, emit_ctx)
    if cfg_result.status not in (200, 207):
        return _error_response(500, "config/config-write-failed", "tree.put refused (cascade depth)")

    # Disable auto-version: remove tracking-config AFTER config write (§6.1 ordering)
    if disabling:
        ctx.emit_pathway.delete(tracking_path, emit_ctx)
        tracking_action = "deleted"

    # F-CIMP-1: omit `previous_hash` when absent. Emitting
    # `previous_hash: None` here landed `null` (or h'') on the wire; Go's
    # `omitzero` decoder reads either as an invalid 33-byte hash and rejects
    # the entire result envelope with "invalid hash: expected 33 bytes,
    # got 0". The substrate convergence suite (`validate-peer`) never
    # decoded `RevisionConfigResultData` so this bug rode underneath every
    # cross-impl auto-version run since v1.x. Mirror the conditional pattern
    # used below for `tracking_*`. See the queued arch-question on this
    # omitzero behavior + workbench-go's perf-stress memo §2.1.
    result_data: dict[str, Any] = {
        "config_path": config_path,
        "config_hash": cfg_result.hash,
    }
    if previous_hash is not None:
        result_data["previous_hash"] = previous_hash
    if tracking_action is not None:
        result_data["tracking_config_path"] = tracking_path
        result_data["tracking_config_action"] = tracking_action

    return {
        "status": 200,
        "result": {
            "type": "system/revision/config-result",
            "data": result_data,
        },
    }


_MERGE_CONFIG_PATH_PREFIX = "system/revision/config/merge/path/"
_MERGE_CONFIG_TYPE_PREFIX = "system/revision/config/merge/type/"


async def _handle_merge_config(
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """EXTENSION-REVISION v3.3 §4.4.18 — `merge-config` canonical op.

    Validates and writes (or deletes) the per-path or per-type merge-
    config entries at the global, handler-owned namespace
    ``system/revision/config/merge/{path,type}/*``. This op is the
    config-write-time enforcement surface for the §2.3 strategy-
    rejection contract — ``lww``/``keep-both`` MUST surface as
    ``400 invalid_strategy`` before any binding lands.

    Params shape (``system/revision/merge-config-params``):
        scope:         "path" | "type"
        name:          pattern (scope=path) or type name (scope=type)
        action:        "set" | "delete"
        config:        system/revision/merge-config (required when action="set")
        expected_hash: optional CAS guard

    Result shape (``system/revision/merge-config-result``):
        path:   binding path written or deleted
        hash:   new entity hash (action=set); absent on delete
        status: "set" | "deleted" | "no_change"

    ⛔ **H-13**, as at :func:`_handle_config`: no caller-path check of its
    own, so no principal and not the peer's own act is ``403
    capability_denied`` before anything is written.
    """
    if (refused := caller_authority_refusal(ctx, "revision merge-config")) is not None:
        return refused
    # Step 1: validate scope.
    scope = params.get("scope")
    if scope not in ("path", "type"):
        return _error_response(
            400, "invalid_scope",
            f'scope must be "path" or "type"; got {scope!r}',
        )

    name = params.get("name")
    if not isinstance(name, str) or not name:
        return _error_response(
            400, "invalid_params", "name is required (string)",
        )

    action = params.get("action")
    if action not in ("set", "delete"):
        return _error_response(
            400, "invalid_action",
            f'action must be "set" or "delete"; got {action!r}',
        )

    # Step 2: compute the write path. Merge configs are GLOBAL (not
    # prefix-scoped) per §3.1.1 + §5.1; their `pattern` field matches
    # trie-relative paths under any prefix.
    write_path = (
        _MERGE_CONFIG_PATH_PREFIX + name
        if scope == "path"
        else _MERGE_CONFIG_TYPE_PREFIX + name
    )

    pathway = ctx.emit_pathway
    full_uri = pathway.entity_tree.normalize_uri(write_path)

    # Step 3: CAS guard.
    expected_hash = params.get("expected_hash")
    if expected_hash is not None:
        current_hash = pathway.entity_tree.get(full_uri)
        if current_hash != expected_hash:
            return _error_response(
                409, "stale_expected_hash",
                "expected_hash does not match current binding",
            )

    emit_ctx = EmitContext.from_handler_grant(ctx, "merge-config")

    # Step 4a: delete action.
    if action == "delete":
        existing = pathway.entity_tree.get(full_uri)
        if existing is None:
            # Spec doesn't define a 404 for delete; idempotent — report
            # no_change without a hash.
            return {
                "status": 200,
                "result": {
                    "type": "system/revision/merge-config-result",
                    "data": {
                        "path": write_path,
                        "status": "no_change",
                    },
                },
            }
        pathway.delete(write_path, emit_ctx)
        return {
            "status": 200,
            "result": {
                "type": "system/revision/merge-config-result",
                "data": {
                    "path": write_path,
                    "status": "deleted",
                },
            },
        }

    # Step 4b: set action — validate the config entity.
    config_arg = params.get("config")
    if config_arg is None:
        return _error_response(400, "missing_config", "config is required for action=set")

    # Accept either entity-shape `{type, data}` or bare data dict.
    if (
        isinstance(config_arg, dict)
        and config_arg.get("type") == "system/revision/merge-config"
        and isinstance(config_arg.get("data"), dict)
    ):
        cfg = config_arg["data"]
    elif isinstance(config_arg, dict):
        cfg = config_arg
    else:
        return _error_response(
            400, "invalid_params",
            "config must be a system/revision/merge-config entity or its data",
        )

    # Strategy-rejection contract (§2.3 / Amendment 4): lww/keep-both
    # rejected at config-write time with 400 invalid_strategy. Other
    # field-shape errors (unknown deletion_resolution, wrong types) also
    # surface here.
    errors = validate_merge_config(cfg)
    if errors:
        return _error_response(400, "invalid_strategy", "; ".join(errors))

    # Per-path configs require a `pattern` field.
    if scope == "path" and not cfg.get("pattern"):
        return _error_response(
            400, "invalid_params",
            "per-path merge-config requires a `pattern` field",
        )

    # V7 `[MUST, v3.12]` — `pattern` is one of §2.4's four forms. Same grammar,
    # same reason and the same write-time site as §4.4.17 V6: `pattern` selects
    # the merge strategy, the strategy decides the merged bytes, and the merged
    # bytes are the version `root`.
    #
    # **A matcher with no validator is half a pin**, which is what this surface
    # was for a day: SA-PY-12 moved the evaluation onto `_glob_match` while V6
    # still bound `exclude`/`exclude_types` only — so an unevaluable pattern was
    # storable and then fell silently to form 4 (exact), the accept-then-
    # mismatch shape V6 exists to prevent, one field away from where V6 was put.
    # A spec that omits a token and one that rejects it are indistinguishable
    # until a config carries one; read-time handling can only collapse it.
    if scope == "path" and not validate_exclude_pattern(cfg["pattern"]):
        return _error_response(
            400, "config/invalid-merge-pattern",
            "merge-config `pattern` carries at most one `*`, positioned as the "
            "whole pattern, the final character after `/`, or the first "
            f"character (see §2.4). Got {cfg['pattern']!r}.",
        )

    # Step 5: idempotent write — re-issuing the same content_hash is a no_change.
    merge_entity = Entity(type="system/revision/merge-config", data=cfg)
    candidate_hash = merge_entity.compute_hash()
    current_hash = pathway.entity_tree.get(full_uri)
    if current_hash == candidate_hash:
        return {
            "status": 200,
            "result": {
                "type": "system/revision/merge-config-result",
                "data": {
                    "path": write_path,
                    "hash": candidate_hash,
                    "status": "no_change",
                },
            },
        }

    write_result = pathway.emit(write_path, merge_entity, emit_ctx)
    if write_result.status not in (200, 207):
        # `internal_error`, not `config_write_failed`. §4.4.17's two write
        # codes (`config/config-write-failed`, `config/tracking-config-write-
        # failed`) are defined for **set-config**; §4.4.18 `merge-config`
        # declares no error table, so under §3.3 an undefined 500 spelling
        # falls to the default. `entity-core-go` answers `internal_error` at
        # the same site (`ext/revision/merge_config.go:123`), so this is the
        # cohort's answer and not a local choice.
        #
        # The tell was internal, not cross-impl: this file spells the *defined*
        # code correctly twice at :3535/:3542 and minted an underscored variant
        # of it here — one concept, two spellings, one file.
        return _error_response(
            500, "internal_error",
            f"merge-config write refused (status {write_result.status})",
        )

    return {
        "status": 200,
        "result": {
            "type": "system/revision/merge-config-result",
            "data": {
                "path": write_path,
                "hash": write_result.hash,
                "status": "set",
            },
        },
    }


async def _handle_config_delete(
    name: str,
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Handle prefix-config delete action (§4.4.17). Merge-config delete
    goes through the separate `merge-config` operation (§4.4.18)."""
    # H-2 D1: the address is `prefix`, and it is required. `name` is a label
    # and addresses nothing.
    #
    # ⛔ **This fell back to `name` as the prefix** — one of the three
    # invented addresses §3.1 names. §4.4.17's own example (`name:
    # "my-project"`, prefix `project/`) could not round-trip through it.
    del_prefix = params.get("prefix")
    if not isinstance(del_prefix, str) or not del_prefix:
        return _error_response(
            400, "config/invalid-prefix",
            "`prefix` is required on delete and must be a path (§4.4.17 D1)",
        )
    del_ph = _compute_prefix_hash(ctx, del_prefix)
    config_path = _config_path_for_prefix(del_ph)

    # CAS guard
    expected_hash = params.get("expected_hash")
    full_uri = ctx.emit_pathway.entity_tree.normalize_uri(config_path)
    if expected_hash is not None:
        current_hash = ctx.emit_pathway.entity_tree.get(full_uri)
        if current_hash != expected_hash:
            return _error_response(409, "config/concurrent-modification", "expected_hash does not match current binding")

    previous_hash = ctx.emit_pathway.entity_tree.get(full_uri)
    if previous_hash is None:
        return _error_response(404, "config/not-found", f"no config at prefix {del_prefix!r}")

    prev_entity = ctx.emit_pathway.content_store.get(previous_hash)
    was_auto_version = False
    prev_prefix = ""
    if prev_entity and prev_entity.type == "system/revision/config":
        was_auto_version = bool(prev_entity.data.get("auto_version"))
        prev_prefix = prev_entity.data.get("prefix", "")

    emit_ctx = EmitContext.from_handler_grant(ctx, "config")
    tracking_action: str | None = None
    tracking_path: str | None = None

    # Delete config binding first
    ctx.emit_pathway.delete(config_path, emit_ctx)

    # Remove tracking-config if was auto_version
    if was_auto_version and prev_prefix:
        tracking_path = _tracking_config_path(prev_prefix)
        ctx.emit_pathway.delete(tracking_path, emit_ctx)
        tracking_action = "deleted"

    # F-CIMP-1 — same omitzero bug as `_handle_config_set`:
    # `config_hash` is absent on delete (there's no new entity), so omit it
    # rather than emit `None`. `previous_hash` is always present here (the
    # 404 short-circuit above guarantees not-None).
    result_data: dict[str, Any] = {
        "config_path": config_path,
        "previous_hash": previous_hash,
    }
    if tracking_action is not None:
        result_data["tracking_config_path"] = tracking_path
        result_data["tracking_config_action"] = tracking_action

    return {
        "status": 200,
        "result": {
            "type": "system/revision/config-result",
            "data": result_data,
        },
    }
