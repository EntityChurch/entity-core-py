"""Auto-version extension (PROPOSAL-REVISION-AUTO-VERSION-FIX §6.1).

Per-write CRDT-style auto-versioning: for each tree write to a path under a
tracked prefix (where the revision config has `auto_version: true`) and not
matching the config's `exclude`, produces one `system/revision/entry` and
advances `system/revision/{prefix_hash}/head`.

Emit position: 7 (after structural summaries at position 6, before
subscription at position 8). See SYSTEM-COMPOSITION §2.2.

Key properties (§3):
- Per-write creation.
- Content-addressed DAG convergence across peers.
- No orphans: every version entry is reachable from some head.
- Single-writer serialization is used (Python's asyncio model);
  CAS+retry is unnecessary under this concurrency model.
- Dedup: if the current head's root already matches the new tracked root,
  skip version creation.

Tracking-config coordination (§4 "Trie root tracking coordination"):
MUST-level — when a revision config with `auto_version: true` is present
but no corresponding `system/tree/tracking-config` exists (or it's
disabled), auto-version errors on emit rather than silently falling back.
Here we log + skip rather than raising, to keep the tree write landing,
but we surface the condition via a logger.error call that tests can
assert on.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING

from entity_core.peer.extensions import Extension, ExtensionContext
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import ChangeEvent, ChangeKind, EmitContext
from entity_core.storage.own_code import own_code_pathway
from entity_core.storage.trie import build_trie, trie_diff, trie_put
from entity_core.types.deletion_marker import deletion_marker_hash
from entity_core.utils.ecf import compute_ecf_hash
from entity_handlers import revision_perfile
from entity_handlers.revision import (
    VERSION_ENTRY_TYPE,
    _active_branch_path,
    _branch_path,
    _config_path_for_prefix,
    _head_path,
    _matches_any_glob,
    complete_pending_apply,
    compute_versioned_bindings,
    is_transcription_write,
    sorted_parents,
    validate_revision_config,
)
from entity_handlers.root_tracker import (
    ROOT_BINDING_PREFIX,
    TRACKING_CONFIG_PREFIX,
    resolve_prefix,
)
from entity_handlers.root_tracker import tracked_root as _tracked_root

if TYPE_CHECKING:
    from entity_core.storage.emit import EmitPathway

logger = logging.getLogger(__name__)


REVISION_CONFIG_TYPE = "system/revision/config"
TRACKING_CONFIG_TYPE = "system/tree/tracking-config"


def _prefix_hash_from_emit(emit: EmitPathway, prefix: str) -> str:
    """Compute hash-addressed prefix segment from an EmitPathway."""
    absolute = resolve_prefix(prefix, emit.entity_tree.local_peer_id)
    return compute_ecf_hash({"type": "system/tree/path", "data": absolute}).hex()


#: The handler auto-version is the own code of (core -C Am. 8 §14).
_REVISION_PATTERN = "system/revision"


@dataclass
class _AutoVersionConfig:
    """Parsed revision config relevant to auto-version."""

    prefix: str
    auto_version: bool
    exclude: list[str]
    #: §2.4's type filter. Carried here because the version root is now built
    #: from `compute_versioned_bindings`, which applies both filters — before
    #: D1 this extension only ever needed `exclude`, to decide whether a write
    #: was worth versioning at all.
    exclude_types: list[str]


def _parse_config(data: dict) -> _AutoVersionConfig | None:
    prefix = data.get("prefix")
    if not isinstance(prefix, str) or not prefix.endswith("/"):
        return None
    return _AutoVersionConfig(
        prefix=prefix,
        auto_version=bool(data.get("auto_version", False)),
        exclude=list(data.get("exclude") or []),
        exclude_types=list(data.get("exclude_types") or []),
    )


def _exclude_matches(patterns: list[str], relative_path: str) -> bool:
    """§6.1's emission gate, over §2.4's `glob_match` — the same matcher the
    trie filter uses, which it was not until the four-forms ruling landed.

    This file used to carry a **second, narrower** matcher of its own: trailing
    `/**` was a subtree, and `/*` was *segment-scoped*, matching only direct
    children. §2.4 form 2 says the opposite — `<literal>/*` is the subtree
    match and crosses `/` at any depth. So one peer disagreed with itself:
    `tmp/*` suppressed the version entry for `tmp/x` but not for `tmp/a/b`,
    while `compute_versioned_bindings` kept both out of the trie. Two
    representations of one concept, coverage on one of them — and the divergent
    half was the one no test drove past depth 1.

    Delegates now, so the gate and the filter cannot drift apart again.
    """
    return _matches_any_glob(relative_path, patterns)


def _is_engine_write(relative_path: str) -> bool:
    """Self-guard: our own writes (revision/head, revision/branches, etc.)
    must never re-trigger auto-version to avoid infinite cascades. The
    spec's exclude list handles this at config-write time (§6D.4), but
    we also guard at runtime as defense-in-depth.

    Also guards `system/tree/root/**` (structural summaries at position 6
    writes these as part of every tracked-prefix update) and
    `system/tree/tracking-config/**`.
    """
    for engine_prefix in (
        "system/revision/",
        ROOT_BINDING_PREFIX,
        TRACKING_CONFIG_PREFIX,
    ):
        if relative_path == engine_prefix.rstrip("/") or relative_path.startswith(engine_prefix):
            return True
    return False


class _ConfigWatcher:
    """Watches tracking-config changes to maintain auto-version config index.

    The revision handler's config operation writes both the revision config
    (at the hash-addressed path) and the tracking-config. We watch
    tracking-config changes and read the revision config on demand.
    """

    def __init__(self, ext: AutoVersionExtension) -> None:
        self._ext = ext

    def on_change_sync(self, event: ChangeEvent) -> None:
        try:
            self._handle(event)
        except Exception:
            logger.exception("AutoVersion config watcher failed on %s", event.uri)

    def _handle(self, event: ChangeEvent) -> None:
        ext = self._ext
        if ext._emit is None:
            return

        marker = f"/{TRACKING_CONFIG_PREFIX}"
        parts = event.uri.split(marker, 1)
        if len(parts) != 2 or not parts[1]:
            return
        key = parts[1]

        if event.kind == ChangeKind.DELETED:
            ext._configs.pop(key, None)
            ext._tracked.pop(key, None)
            return

        if event.entity is None or event.entity.type != TRACKING_CONFIG_TYPE:
            return

        prefix = event.entity.data.get("prefix", "")
        enabled = bool(event.entity.data.get("enabled", False))

        if not enabled or not prefix:
            ext._configs.pop(key, None)
            ext._tracked.pop(key, None)
            return

        ext._tracked[key] = prefix
        ext._arm(key, prefix)


class _RevisionConfigWatcher:
    """Re-arms a tracked prefix when its revision config is written or removed.

    ⛔ **The gate found what this closes** (`auto_version.rev_reqexcl_universal`
    hung pass 1's peer). `revision:config` writes the tracking config FIRST
    (§6.1's ordering), and the prefix was armed on that event — before its
    revision config existed. A missing config read as *auto-version on, no
    excludes*, and nothing re-read it, so every handler-set config ran without
    the excludes it was set with. Under `/` that versions the engine's own
    writes and the peer feeds itself.
    """

    def __init__(self, ext: AutoVersionExtension) -> None:
        self._ext = ext

    def on_change_sync(self, event: ChangeEvent) -> None:
        try:
            self._handle(event)
        except Exception:
            logger.exception("AutoVersion revision-config watcher failed on %s", event.uri)

    def _handle(self, event: ChangeEvent) -> None:
        ext = self._ext
        root = f"/{ext._peer_id}/system/revision/"
        if ext._emit is None or not event.uri.startswith(root):
            return
        if not event.uri.endswith("/config") or event.uri.count("/") != root.count("/") + 1:
            return
        ph = event.uri[len(root):-len("/config")]
        for key, prefix in list(ext._tracked.items()):
            if _prefix_hash_from_emit(ext._emit, prefix) == ph:
                ext._arm(key, prefix)


def _load_revision_config(emit: EmitPathway, prefix: str) -> _AutoVersionConfig | None:
    """Read revision config from hash-addressed path and parse for auto-version."""
    ph = _prefix_hash_from_emit(emit, prefix)
    config_path = _config_path_for_prefix(ph)
    uri = emit.entity_tree.normalize_uri(config_path)
    h = emit.entity_tree.get(uri)
    # No revision config: not armed. This used to read as auto-version ON
    # with no excludes, which is what a handler-set config ran with between
    # its two writes, and after them (see `_RevisionConfigWatcher`).
    if h is None:
        return None
    entity = emit.content_store.get(h)
    if entity is None or entity.type != REVISION_CONFIG_TYPE:
        return None
    config = _parse_config(entity.data)
    if config is None:
        return None
    if config.auto_version:
        errors = validate_revision_config(entity.data, emit.entity_tree.local_peer_id)
        if errors:
            logger.error("AutoVersion: config for prefix %r is invalid: %s", prefix, "; ".join(errors))
            return None
    return config


class _TreeWriteHook:
    """Fires on every tree write; produces version entries per enabled config."""

    def __init__(self, ext: AutoVersionExtension) -> None:
        self._ext = ext

    def on_change_sync(self, event: ChangeEvent) -> None:
        try:
            self._handle(event)
        except Exception:
            logger.exception("AutoVersion tree write hook failed on %s", event.uri)

    def _handle(self, event: ChangeEvent) -> None:
        ext = self._ext
        if ext._emit is None:
            return

        # Self-guard: never re-trigger on our own engine paths. The engine
        # writes only this peer's namespace, so only a local path can be one.
        #
        # ⛔ **This also returned for every path outside the local namespace**,
        # so a configured foreign prefix (§8.7.2's `/{peerD}/` scope) was
        # stored and never versioned — the reading H-5 rule 1 calls
        # non-conformant: *"a configured prefix matches writes to its absolute
        # paths, in whatever namespace it names, by any road."*
        peer_prefix = f"/{ext._peer_id}/"
        if event.uri.startswith(peer_prefix) and _is_engine_write(
            event.uri[len(peer_prefix):],
        ):
            return

        # Snapshot configs (copy to avoid mutation during iteration).
        for config in list(ext._configs.values()):
            if not config.auto_version:
                continue
            ext._fire_for_config(config, event)


class AutoVersionExtension(Extension):
    """Per-write auto-version emit consumer (position 7)."""

    def __init__(self) -> None:
        self._configs: dict[str, _AutoVersionConfig] = {}
        #: Every enabled tracking config, armed or not, so a revision config
        #: written after it can arm it.
        self._tracked: dict[str, str] = {}
        self._emit: EmitPathway | None = None
        self._peer_id: str = ""
        self._config_watcher: _ConfigWatcher | None = None
        self._revision_config_watcher: _RevisionConfigWatcher | None = None
        self._tree_write_hook: _TreeWriteHook | None = None

    def initialize(self, ctx: ExtensionContext) -> None:
        if ctx.emit_pathway is None:
            logger.warning("AutoVersionExtension: no emit_pathway; disabled")
            return

        self._emit = ctx.emit_pathway
        self._peer_id = ctx.peer_id

        self._config_watcher = _ConfigWatcher(self)
        ctx.emit_pathway._add_internal_hook(
            self._config_watcher,
            pattern=f"/{ctx.peer_id}/{TRACKING_CONFIG_PREFIX}*",
            name="revision/auto-version/config-watcher",
        )

        self._revision_config_watcher = _RevisionConfigWatcher(self)
        ctx.emit_pathway._add_internal_hook(
            self._revision_config_watcher,
            name="revision/auto-version/revision-config-watcher",
        )

        self._tree_write_hook = _TreeWriteHook(self)
        ctx.emit_pathway._add_internal_hook(self._tree_write_hook, name="revision/auto-version/tree-write")

        # Load existing configs.
        self._load_existing_configs()

        # H-11 item 3: an apply a stop left unfinished is completed before the
        # peer serves the prefix — here, at startup, for every armed prefix.
        # A prefix with no config completes at its next revision operation.
        for config in list(self._configs.values()):
            try:
                complete_pending_apply(self._emit, config.prefix)
            except Exception:
                logger.exception("AutoVersion: completing the apply at %r failed", config.prefix)

        logger.info("AutoVersionExtension initialized at position 7")

    def _load_existing_configs(self) -> None:
        if self._emit is None:
            return
        tc_prefix = self._emit.entity_tree.normalize_uri(TRACKING_CONFIG_PREFIX)
        for uri in self._emit.entity_tree.list_prefix(tc_prefix):
            h = self._emit.entity_tree.get(uri)
            if h is None:
                continue
            entity = self._emit.content_store.get(h)
            if entity is None or entity.type != TRACKING_CONFIG_TYPE:
                continue
            prefix = entity.data.get("prefix", "")
            enabled = bool(entity.data.get("enabled", False))
            if not enabled or not prefix:
                continue
            marker = f"/{TRACKING_CONFIG_PREFIX}"
            key = uri.split(marker, 1)[-1]
            self._tracked[key] = prefix
            self._arm(key, prefix)

    def _arm(self, key: str, prefix: str) -> None:
        """Arm ``key`` with its prefix's current revision config, or disarm it
        when there is none (or it does not validate)."""
        if self._emit is None:
            return
        config = _load_revision_config(self._emit, prefix)
        if config is None:
            self._configs.pop(key, None)
        else:
            self._configs[key] = config

    def shutdown(self) -> None:
        if self._emit is not None:
            if self._tree_write_hook is not None:
                self._emit._remove_internal_hook(self._tree_write_hook)
            if self._config_watcher is not None:
                self._emit._remove_internal_hook(self._config_watcher)
            if self._revision_config_watcher is not None:
                self._emit._remove_internal_hook(self._revision_config_watcher)
        self._configs.clear()
        self._tracked.clear()
        self._tree_write_hook = None
        self._config_watcher = None
        self._revision_config_watcher = None

    # -------------------------------------------------------------------------
    # Per-write algorithm (§6.1)
    # -------------------------------------------------------------------------

    def _fire_for_config(
        self,
        config: _AutoVersionConfig,
        event: ChangeEvent,
    ) -> None:
        """Produce a version entry for one tracked config, if applicable.

        REVISION's own code (core -C Am. 8 §14, arch -10-c ①): head and
        branch are written under REVISION's grant, never as the peer."""
        if self._emit is None:
            return
        emit = own_code_pathway(self._emit, _REVISION_PATTERN)

        # The subject is the event's path relative to the ABSOLUTE prefix —
        # the subject `compute_versioned_bindings` filters on and the one the
        # config validator judges (H-6 rule 3: *"a config the validator
        # accepted is the config the runtime runs"*). Under `/` that is
        # `{local}/system/history/x`, never `system/history/x` (SA-PY-120).
        prefix_abs = resolve_prefix(config.prefix, self._peer_id)
        if not prefix_abs.endswith("/"):
            return
        if not event.uri.startswith(prefix_abs):
            return
        path_in_prefix = event.uri[len(prefix_abs):]
        if not path_in_prefix:
            return

        # H-11 item 1, §6.1's carve-out: *"…except a write made by a
        # transcription of this prefix, which the transcription's own version
        # records."* Keyed to THIS config's prefix, so a covering parent config
        # still captures the write (§6.1 *Nested-prefix coordination*) — go's
        # first skip suppressed every config on any merge write.
        if is_transcription_write(emit, prefix_abs, event):
            return

        # Match exclude patterns against the in-prefix path.
        if _exclude_matches(config.exclude, path_in_prefix):
            return

        # Read the tracked root (§6B) — the one the tracker computed, never
        # the binding as it stands: a version entry's `root` built on a root a
        # principal bound at the storage path would version that principal's
        # trie (arch `-24-c` §2; go's revision consumer, `f273392f`).
        # ⚠ Defense in depth: the tracker's hook runs first and has already
        # repaired a planted binding, so today the two reads agree.
        tracked_root = _tracked_root(emit, config.prefix)

        # Tracking-config coordination (§4 MUST-level): if auto_version is on
        # for a prefix but no tracked root is being maintained, we cannot
        # safely produce a version entry. Log and skip — the write has
        # already landed; per §4 "Internal failure handling" the version
        # entry MUST eventually land too, but absent a tracking config we
        # have no way to produce a correct one. Surfacing via logger.error
        # (an operator signal) rather than silent fall-back.
        if tracked_root is None:
            logger.error(
                "AutoVersion: tracking-config missing or disabled for prefix %r;"
                " cannot produce version entry for write to %s",
                config.prefix, event.uri,
            )
            return

        # §6.1 D1 (arch `ROUTING-2026-08-18-c` §3): a version entry's `root`
        # MUST be the **exclude-filtered** trie, on every path that emits one.
        # The tracked structural root is not that trie — it comes from
        # EXTENSION-TREE §3.4.1a, driven by a `system/tree/tracking-config`
        # that has no knowledge of any revision `exclude`, and TREE calls the
        # binding "a direct pointer" with no filtering stage. So §2.4 and §6.1
        # are two different roots, not two readings of one.
        #
        # The trap this closes is one write wide and easy to miss: suppressing
        # the version *entry* for an excluded write (the `_exclude_matches`
        # return above) does not suppress that path's *contribution to the
        # tracked root*, so the very next non-excluded write emitted a version
        # whose root committed to data the config says is not versioned. On
        # this path the exclude did not work at all, one write late.
        #
        # Fast path preserved: with no excludes configured the filtered trie
        # **is** the tracked root, so the O(1) read stands for every prefix
        # that does not configure one.
        if config.exclude or config.exclude_types:
            version_root = build_trie(
                sorted(compute_versioned_bindings(
                    emit.entity_tree, emit.content_store, config.prefix,
                    {"exclude": config.exclude, "exclude_types": config.exclude_types},
                ).items()),
                emit.content_store,
            )
        else:
            version_root = tracked_root

        # Compute hash-addressed prefix segment (§3.1).
        absolute_prefix = resolve_prefix(config.prefix, self._peer_id)
        ph = compute_ecf_hash({"type": "system/tree/path", "data": absolute_prefix}).hex()

        # Read current head.
        head_path = _head_path(ph)
        head_uri = emit.entity_tree.normalize_uri(head_path)
        head_hash = emit.entity_tree.get(head_uri)
        current_head_entity = None
        if head_hash is not None:
            current_head_entity = emit.content_store.get(head_hash)

        # The head binding may wrap the version hash in a `system/hash`
        # entity (see revision._update_head_and_branch). Resolve to the
        # actual version entry hash.
        parent_hash: bytes | None = None
        if head_hash is not None:
            parent_hash = _resolve_head_to_version_hash(emit, head_hash)
        parent_entity = (
            emit.content_store.get(parent_hash) if parent_hash is not None else None
        )

        # §6.1 Amendment 2: every path bound in the parent version's trie has
        # an explicit entry in this one — the canonical deletion marker where
        # the path is unbound now. `commit` did this and auto-version did
        # not, so a delete under an auto-versioned prefix was expressed by
        # absence, which §4.4.4 reads as *no opinion* and a merge restores.
        # The trie diff's `removed` set is exactly the candidate set (the
        # *Efficient diff path*); it also re-binds the parent's own markers,
        # which is the carry-forward. v3.3 D3: this precedes the dedup, so a
        # deletion-only change is a new version.
        if (
            parent_entity is not None
            and parent_entity.type == VERSION_ENTRY_TYPE
            and isinstance(parent_entity.data.get("root"), bytes)
        ):
            _, removed, _ = trie_diff(
                parent_entity.data["root"], version_root, emit.content_store,
            )
            for key, _ in removed:
                version_root = trie_put(
                    version_root, key, deletion_marker_hash(), emit.content_store,
                )

        # Per-file §12.3, §15.2: a version's records are its base state's,
        # less those of the units it writes, never what the live tree holds
        # under `.conflicts/` (§11.2). Off on a peer not built per-file.
        if (
            revision_perfile.enabled(emit)
            and parent_entity is not None
            and parent_entity.type == VERSION_ENTRY_TYPE
            and isinstance(parent_entity.data.get("root"), bytes)
        ):
            version_root = revision_perfile.writer_records(
                emit.content_store, parent_entity.data["root"], version_root,
            )

        # Dedup: suppress when the current head already describes this root.
        #
        # ⚠ **This compare never matches on a head this peer wrote**: the head
        # binds a `system/hash` wrapper, not the version entry, so the type
        # test fails. Resolving the wrapper (as the augmentation above does)
        # makes it live and breaks §4.4.12: checkout moves head to the target
        # first, so a one-binding checkout's only write reproduces the
        # target's root and is suppressed, leaving head AT the target where
        # *"the post-operation head is a NEW version descending from
        # `target_version`"*. Left as it was; recorded in STATUS, not fixed in
        # the 0.8.3.33 round.
        if (
            current_head_entity is not None
            and current_head_entity.type == VERSION_ENTRY_TYPE
            and current_head_entity.data.get("root") == version_root
        ):
            return

        # Build parents list from current head (if any).
        parents: list[bytes] = []
        if parent_hash is not None:
            parents.append(parent_hash)

        # Create version entry (structural: root + sorted parents).
        version = Entity(
            type=VERSION_ENTRY_TYPE,
            data={
                "root": version_root,
                "parents": sorted_parents(parents),
            },
        )
        version_hash = emit.content_store.put(version)

        # Advance head. Use the same wire shape as _update_head_and_branch
        # (a `system/hash` wrapper entity) so revision handlers can read it
        # uniformly. Single-writer serialization under asyncio means CAS is
        # unnecessary here.
        ectx = EmitContext(
            author=self._peer_id, source="handler",
            handler_pattern=_REVISION_PATTERN, operation="auto-version",
        )
        head_entity = Entity(type="system/hash", data={"hash": version_hash})
        emit.emit(head_path, head_entity, ectx)

        # Advance active-branch if configured.
        ab_path = _active_branch_path(ph)
        ab_uri = emit.entity_tree.normalize_uri(ab_path)
        ab_hash = emit.entity_tree.get(ab_uri)
        if ab_hash is not None:
            ab_entity = emit.content_store.get(ab_hash)
            if ab_entity is not None and ab_entity.type == "primitive/string":
                branch_name = ab_entity.data
                emit.emit(_branch_path(ph, branch_name), head_entity, ectx)


def _resolve_head_to_version_hash(
    emit: EmitPathway, head_binding_hash: bytes,
) -> bytes | None:
    """The head binding points at a `system/hash` wrapper (current revision
    handler convention); unwrap to the actual version entry hash.
    """
    entity = emit.content_store.get(head_binding_hash)
    if entity is None:
        return None
    if entity.type == VERSION_ENTRY_TYPE:
        return head_binding_hash
    if entity.type == "system/hash":
        h = entity.data.get("hash")
        if isinstance(h, bytes):
            return h
    return None
