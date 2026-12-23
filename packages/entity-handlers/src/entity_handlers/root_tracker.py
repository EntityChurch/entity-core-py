"""Trie root tracking extension (EXTENSION-TREE v3.8 §3.4, §3.4.1, §3.4.1a).

Maintains an incremental trie root for each prefix that has an enabled
`system/tree/tracking-config` entity. The root hash for prefix `P` is
written to `system/tree/root/{P}` so it is discoverable, subscribable,
and syncable.

Position 6 in the SYSTEM-COMPOSITION emit ordering: structural summary,
bounded reactive, self-guarded against its own output paths.

Per EXTENSION-TREE §3.4.2 maintenance is incremental: each change applies
`trie_put` or `trie_remove` to the previous root, producing O(depth) new
trie nodes per write. The result is hash-equivalent to `build_trie` over
the updated binding set. Startup discovery uses `build_trie` once for
each enabled prefix.
"""

from __future__ import annotations

import logging
import weakref
from dataclasses import dataclass
from typing import TYPE_CHECKING

from entity_core.peer.extensions import Extension, ExtensionContext
from entity_core.storage.emit import ChangeEvent, ChangeKind, EmitContext
from entity_core.storage.own_code import own_code_pathway, real_pathway
from entity_core.storage.summary_set import summary_change, summary_excludes
from entity_core.storage.trie import (
    IncompleteWalk,
    build_trie,
    trie_put,
    trie_remove,
)

if TYPE_CHECKING:
    from entity_core.storage.emit import EmitPathway

logger = logging.getLogger(__name__)

TRACKING_CONFIG_TYPE = "system/tree/tracking-config"
TRACKING_CONFIG_PREFIX = "system/tree/tracking-config/"
ROOT_BINDING_PREFIX = "system/tree/root/"

#: Whose code the tracker is, and so whose grant its writes are judged under:
#: TREE's (binding-admits §23.6, arch `-11-o` §1.1). §3.4's structural summary
#: consumer is a hook on every write, so it is that handler's code (core `-C`
#: Am. 8); its grant names `put` on `system/tree/root` and beneath.
TREE_PATTERN = "system/tree"

#: The tag on this tracker's own root writes, so a write it did not make —
#: an ordinary `put` by whoever the grant lets write the path — is told apart.
ROOT_TRACKER_PATTERN = "tree/root-tracker"

#: ⭐ **The root each storage path was last written with, BY THIS TRACKER**
#: (arch `-24-c` §2, go `f273392f`/`629c713a`): *a peer builds on as its own
#: root only a root it computed.* Keyed by the binding's absolute storage uri,
#: never by config name or prefix spelling — two spellings of one prefix share
#: one storage path, and go's first record keyed otherwise read each one's
#: write as foreign to the other. One record per pathway, dropped with it.
_WRITTEN: weakref.WeakKeyDictionary[EmitPathway, dict[str, bytes]] = (
    weakref.WeakKeyDictionary()
)


@dataclass
class TrackingConfig:
    """A single trie root tracking configuration.

    Attributes:
        prefix: Subtree prefix to track. MUST end with "/" per §3.4.1a.
        enabled: When false, tracking is suspended and the root binding
            is removed.
    """

    prefix: str
    enabled: bool

    @classmethod
    def from_dict(cls, data: dict) -> TrackingConfig:
        prefix = data["prefix"]
        if not prefix or not prefix.endswith("/"):
            raise ValueError(
                "tracking-config prefix must be non-empty and end with '/' "
                "(use '/' for the universal tree); got %r" % prefix
            )
        return cls(prefix=prefix, enabled=bool(data.get("enabled", False)))


def resolve_prefix(prefix: str, local_peer_id: str) -> str:
    """A configured prefix, resolved to absolute (`ENTITY-CORE-PROTOCOL` §5.4).

    The one resolution every engine reads a prefix through — the tracked-root
    key here, and auto-version's dispatch, validator and version-root builder
    (H-6 rule 3: *"one reading, both engines"*), and the prefix's `{H}`.
    It is §5.4 `canonicalize`'s rule: absolute passes through, and anything
    else is this peer's, **whatever its first segment looks like**.

    ⚠ **Not `EntityTree.normalize_uri`**, which reads a peer-id-shaped first
    segment as absolute (v7.18 R5). go's `tree_root_key_absolute` row writes
    `{X}/d/` with X a real peer id and expects `/{self}/{X}/d/`, which is
    §5.4's answer. The kernel-wide difference is logged, not changed here.
    """
    if prefix.startswith("/"):
        return prefix
    return f"/{local_peer_id}/{prefix}"


def normalize_prefix_key(prefix: str, local_peer_id: str) -> str:
    """EXTENSION-TREE §3.4.1's canonical form P, as H-5 rule 3 defines it.

    *"Resolve `prefix` to absolute, then strip the leading and trailing
    `/`."* So `"project/"` → `"{self}/project"`.

    ⛔ **This stripped the prefix as written**, so a peer-relative `{X}/data/`
    (which means `/{self}/{X}/data/`) and an absolute `/{X}/data/` were keyed
    at one `system/tree/root/{X}/data`, and `project/` lived at
    `system/tree/root/project`, a path no other seat reads.
    """
    return resolve_prefix(prefix, local_peer_id).strip("/")


def _root_binding_path(prefix: str, local_peer_id: str) -> str:
    """Storage path for the tracked root hash, per EXTENSION-TREE §3.4.1.

    `system/tree/root/` + :func:`normalize_prefix_key`:
      - `"/"` (universal tree) → P = "" → `system/tree/root`
      - `"project/"` → P = "{self}/project" → `system/tree/root/{self}/project`
      - `"/alice/data/"` → P = "alice/data" → `system/tree/root/alice/data`
    """
    canonical = normalize_prefix_key(prefix, local_peer_id)
    if not canonical:
        return ROOT_BINDING_PREFIX.rstrip("/")
    return f"{ROOT_BINDING_PREFIX}{canonical}"


def _is_root_binding_path(uri: str, local_peer_id: str) -> bool:
    """Self-guard: True if the URI is one of our root output paths."""
    prefix = f"/{local_peer_id}/{ROOT_BINDING_PREFIX}"
    return uri.startswith(prefix) or uri == prefix.rstrip("/")


class _ConfigIndex:
    """In-memory index of tracking configs keyed by config name."""

    def __init__(self, local_peer_id: str) -> None:
        self._configs: dict[str, TrackingConfig] = {}
        self._local_peer_id = local_peer_id

    def update(self, name: str, config: TrackingConfig | None) -> None:
        if config is None:
            self._configs.pop(name, None)
        else:
            self._configs[name] = config

    def enabled_items(self) -> list[tuple[str, TrackingConfig]]:
        return [(n, c) for n, c in self._configs.items() if c.enabled]

    def enabled_configs(self) -> list[TrackingConfig]:
        return [c for _n, c in self.enabled_items()]

    def absolute_prefix(self, prefix: str) -> str:
        """Convert a peer-relative tracked prefix to an absolute URI prefix."""
        return resolve_prefix(prefix, self._local_peer_id)


def _absolute_prefix(prefix: str, local_peer_id: str) -> str:
    return resolve_prefix(prefix, local_peer_id)


def _storage_uri(emit: EmitPathway, prefix: str) -> str:
    return emit.entity_tree.normalize_uri(
        _root_binding_path(prefix, emit.entity_tree.local_peer_id),
    )


def _tracker_context() -> EmitContext:
    return EmitContext(source="bootstrap", handler_pattern=ROOT_TRACKER_PATTERN)


def _is_tracker_write(event: ChangeEvent) -> bool:
    ctx = getattr(event, "context", None)
    return ctx is not None and getattr(ctx, "handler_pattern", None) == ROOT_TRACKER_PATTERN


def tracked_root(emit: EmitPathway, prefix: str) -> bytes | None:
    """The root this tracker computed for ``prefix``, while its storage path
    still binds it; ``None`` otherwise.

    Per §3.4.1 the binding at `system/tree/root/{prefix}` is the trie root
    node's hash directly. ⛔ **That binding is not this peer's root unless
    this tracker wrote it**: the path is writable by whoever holds `put` over
    it (arch `-24-c` §2 — no write rule), so a consumer that builds on it as
    the peer's own — the next incremental root, an auto-version entry — reads
    this, not the tree.
    """
    uri = _storage_uri(emit, prefix)
    wrote = _WRITTEN.get(real_pathway(emit), {}).get(uri)
    if wrote is None:
        return None
    bound = emit.entity_tree.get(uri)
    if bound is None or bytes(bound) != wrote:
        return None
    return wrote


def _write_root(emit: EmitPathway, prefix: str, root_hash: bytes) -> None:
    """Bind `system/tree/root/{prefix}` to the trie root hash.

    Per §3.4.1: "The root entity is a system/hash value — the content
    hash of the root trie node." The trie root node is already in the
    content store from `trie_put` / `build_trie`; we re-emit it so the
    write goes through the emit pathway (subscribability) without
    creating a wrapper entity.
    """
    trie_node = emit.content_store.get(root_hash)
    if trie_node is None:
        logger.error(
            "RootTracker: trie root %s missing from content store; skipping write",
            root_hash.hex() if isinstance(root_hash, bytes) else root_hash,
        )
        return
    uri = _storage_uri(emit, prefix)
    # Recorded before the emit: the write fires the hooks, and the updater
    # must already read it as this tracker's.
    _WRITTEN.setdefault(real_pathway(emit), {})[uri] = bytes(root_hash)
    emit.emit(uri, trie_node, _tracker_context())


def _initial_build_for_prefix(
    emit: EmitPathway,
    config: TrackingConfig,
    local_peer_id: str,
) -> None:
    """One-shot O(N) trie build for a prefix at startup or first enable.

    Per §3.4.1a: "Adding a config triggers an initial trie build for the
    prefix (O(N) one-time cost)."
    """
    abs_prefix = _absolute_prefix(config.prefix, local_peer_id)
    bindings: list[tuple[str, bytes]] = []
    for uri in emit.entity_tree.list_prefix(abs_prefix):
        h = emit.entity_tree.get(uri)
        # The same set the incremental road leaves out, by path (TREE
        # tracked-root set §2): a rebuild gives the root kept write by write.
        if h is None or summary_excludes(uri, h, emit.content_store):
            continue
        bindings.append((uri[len(abs_prefix):], h))
    bindings.sort(key=lambda b: b[0])
    root_hash = build_trie(bindings, emit.content_store)
    _write_root(emit, config.prefix, root_hash)


def _apply_change_to_root(
    emit: EmitPathway,
    config: TrackingConfig,
    local_peer_id: str,
    event: ChangeEvent,
) -> None:
    """Per §3.4.2: O(depth) incremental update of the tracked root."""
    abs_prefix = _absolute_prefix(config.prefix, local_peer_id)
    if not event.uri.startswith(abs_prefix):
        return
    relative = event.uri[len(abs_prefix):]
    cs = emit.content_store

    # ⛔ **The base is the root THIS tracker wrote, never the binding.** It
    # read the binding, so a principal holding `put` at the storage path
    # bound a trie node of its own and every later incremental root carried
    # its bucket (go `f273392f`). Anything else is a full rebuild from the
    # location index, which also repairs the binding.
    current = tracked_root(emit, config.prefix)
    if current is None:
        if emit.entity_tree.get(_storage_uri(emit, config.prefix)) is not None:
            logger.warning(
                "RootTracker: %s binds a root this tracker did not write; "
                "rebuilding from the location index", config.prefix,
            )
        _initial_build_for_prefix(emit, config, local_peer_id)
        return

    action = summary_change(
        event.uri, event.kind == ChangeKind.DELETED, event.hash, event.previous_hash, cs,
    )
    try:
        if action == "remove":
            new_root = trie_remove(current, relative, cs)
        elif action == "put" and event.hash is not None:
            new_root = trie_put(current, relative, event.hash, cs)
        else:
            return
    except IncompleteWalk as walk:
        # §3.8 R1: a node of the tracked trie no longer resolves. The
        # incremental update used to rebuild over an EMPTY subtree there and
        # publish a root missing every binding under it — data loss reported
        # as a successful write. The trie is derived, and the location index
        # is its source, so the answer is the §3.4.1a O(N) rebuild from that
        # index: a store this peer populated itself, never a counterparty's.
        logger.warning(
            "RootTracker: %s; rebuilding %s from the location index",
            walk, config.prefix,
        )
        _initial_build_for_prefix(emit, config, local_peer_id)
        return

    if new_root != current:
        _write_root(emit, config.prefix, new_root)


def _remove_root_for_prefix(
    emit: EmitPathway,
    prefix: str,
    still_tracked: list[TrackingConfig] | None = None,
) -> None:
    """Remove the root binding for a no-longer-tracked prefix — unless another
    enabled config resolves to the same storage path, which still owns it."""
    uri = _storage_uri(emit, prefix)
    for other in still_tracked or []:
        if _storage_uri(emit, other.prefix) == uri:
            return
    _WRITTEN.get(real_pathway(emit), {}).pop(uri, None)
    emit.delete(uri, _tracker_context())


class _ConfigWatcher:
    """Hook on `system/tree/tracking-config/*` to maintain the index.

    On config create/update: refresh index entry, rebuild trie if enabled,
    or remove root binding if disabled.
    On config delete: remove index entry and remove root binding.
    """

    def __init__(self, extension: RootTrackerExtension) -> None:
        self._ext = extension

    def on_change_sync(self, event: ChangeEvent) -> None:
        try:
            self._handle(event)
        except Exception:
            # Per §3.4 the tracker is a bounded reactive consumer; a bug
            # here MUST NOT take down the user's write. Log and swallow.
            logger.exception("RootTracker config watcher failed on %s", event.uri)

    def _handle(self, event: ChangeEvent) -> None:
        ext = self._ext
        if ext._config_index is None or ext._emit_pathway is None:
            return

        parts = event.uri.split(f"/{TRACKING_CONFIG_PREFIX}", 1)
        if len(parts) != 2 or not parts[1]:
            return
        name = parts[1]

        if event.kind == ChangeKind.DELETED:
            old = ext._config_index._configs.get(name)
            ext._config_index.update(name, None)
            if old is not None:
                _remove_root_for_prefix(
                    ext._emit_pathway, old.prefix, ext._config_index.enabled_configs(),
                )
            return

        if event.entity is None or event.entity.type != TRACKING_CONFIG_TYPE:
            return

        try:
            config = TrackingConfig.from_dict(event.entity.data)
        except (KeyError, TypeError, ValueError):
            return

        old = ext._config_index._configs.get(name)
        ext._config_index.update(name, config)

        if config.enabled:
            # New or re-enabled config: one-time O(N) build.
            _initial_build_for_prefix(
                ext._emit_pathway, config, ext._local_peer_id
            )
        else:
            # Disabled: drop stale root per §3.4.1a
            target_prefix = old.prefix if old is not None else config.prefix
            _remove_root_for_prefix(
                ext._emit_pathway, target_prefix, ext._config_index.enabled_configs(),
            )


class _RootUpdater:
    """Hook on every change. For each tracked prefix that contains the
    changed path, rebuild and re-emit the root binding.

    Leaves out the tracked-root set (:mod:`entity_core.storage.summary_set`),
    which includes `system/tree/root` and under in every namespace, so the
    root hash itself being written never recurses.
    """

    def __init__(self, extension: RootTrackerExtension) -> None:
        self._ext = extension

    def on_change_sync(self, event: ChangeEvent) -> None:
        try:
            self._handle(event)
        except Exception:
            # Defensive: never let a tracker bug fail the user's write.
            logger.exception("RootTracker root updater failed on %s", event.uri)

    def _handle(self, event: ChangeEvent) -> None:
        ext = self._ext
        if ext._config_index is None or ext._emit_pathway is None:
            return

        # Self-guard (§3.4.1a) — and the repair. A write at a storage path
        # this tracker maintains that it did not make is a foreign root: it
        # is rebuilt from the location index at once, so nothing reads it as
        # this peer's for longer than the write that planted it.
        if _is_root_binding_path(event.uri, ext._local_peer_id):
            if _is_tracker_write(event):
                return
            repaired: set[str] = set()
            for config in ext._config_index.enabled_configs():
                uri = _storage_uri(ext._emit_pathway, config.prefix)
                if uri == event.uri and uri not in repaired:
                    repaired.add(uri)
                    logger.warning(
                        "RootTracker: a write it did not make at %s; repairing",
                        event.uri,
                    )
                    _initial_build_for_prefix(
                        ext._emit_pathway, config, ext._local_peer_id,
                    )
            return

        # ⛔ A tracking-config write is summarized like any other binding,
        # after the tracked set reloads (TREE tracked-root set §2). The
        # config watcher is registered first, so it has reloaded (and, for a
        # new config, rebuilt) by now. It was skipped here, so a config write
        # under another tracked prefix never reached that prefix's root,
        # which a full build then disagreed with.

        # Once per storage path: two configs spelling one prefix two ways
        # maintain one root.
        applied: set[str] = set()
        for _, config in ext._config_index.enabled_items():
            abs_prefix = ext._config_index.absolute_prefix(config.prefix)
            uri = _storage_uri(ext._emit_pathway, config.prefix)
            if event.uri.startswith(abs_prefix) and uri not in applied:
                applied.add(uri)
                _apply_change_to_root(
                    ext._emit_pathway, config, ext._local_peer_id, event
                )


class RootTrackerExtension(Extension):
    """Maintains incremental trie roots per EXTENSION-TREE §3.4.

    Watches `system/tree/tracking-config/*` for tracked prefixes and
    keeps `system/tree/root/{prefix}` in sync with the trie root for
    each enabled prefix.

    No handler operations — tracking configs are written via the
    standard tree `put` operation.

    Usage:
        builder.with_extension(RootTrackerExtension())
    """

    def __init__(self) -> None:
        self._config_index: _ConfigIndex | None = None
        self._emit_pathway: EmitPathway | None = None
        self._local_peer_id: str = ""
        self._config_watcher: _ConfigWatcher | None = None
        self._root_updater: _RootUpdater | None = None

    def initialize(self, ctx: ExtensionContext) -> None:
        if ctx.emit_pathway is None:
            logger.warning("RootTrackerExtension: no emit_pathway, tracking disabled")
            return

        # ⛔ **Every write the tracker makes is judged against TREE's grant**
        # (§23.6). It wrote through the bare pathway, as nobody's code, so a
        # tracking config naming any prefix drove unjudged writes.
        self._emit_pathway = own_code_pathway(ctx.emit_pathway, TREE_PATTERN)
        self._local_peer_id = ctx.peer_id
        self._config_index = _ConfigIndex(ctx.peer_id)

        # Hooks first so the initial build's emit() activity is observable
        # in tests, and any concurrent writes during startup are caught.
        self._config_watcher = _ConfigWatcher(self)
        ctx.emit_pathway._add_internal_hook(
            self._config_watcher,
            pattern=f"/{ctx.peer_id}/{TRACKING_CONFIG_PREFIX}*",
            name="tree/root-tracker/config-watcher",
        )
        self._root_updater = _RootUpdater(self)
        ctx.emit_pathway._add_internal_hook(self._root_updater, name="tree/root-tracker/root-updater")

        # Startup discovery (§3.4.1a)
        self._load_existing_configs(self._emit_pathway)

        logger.info("RootTrackerExtension initialized")

    def _load_existing_configs(self, emit: EmitPathway) -> None:
        """Scan tracking-config/* and rebuild tries for enabled prefixes."""
        prefix = emit.entity_tree.normalize_uri(TRACKING_CONFIG_PREFIX)
        for uri in emit.entity_tree.list_prefix(prefix):
            h = emit.entity_tree.get(uri)
            if h is None:
                continue
            entity = emit.content_store.get(h)
            if entity is None or entity.type != TRACKING_CONFIG_TYPE:
                continue
            try:
                config = TrackingConfig.from_dict(entity.data)
            except (KeyError, TypeError, ValueError):
                continue
            parts = uri.split(f"/{TRACKING_CONFIG_PREFIX}", 1)
            if len(parts) != 2 or not parts[1]:
                continue
            name = parts[1]
            self._config_index.update(name, config)
            if config.enabled:
                _initial_build_for_prefix(emit, config, self._local_peer_id)

    def shutdown(self) -> None:
        if self._emit_pathway is not None:
            if self._root_updater is not None:
                self._emit_pathway._remove_internal_hook(self._root_updater)
            if self._config_watcher is not None:
                self._emit_pathway._remove_internal_hook(self._config_watcher)
        self._config_index = None
        self._root_updater = None
        self._config_watcher = None
