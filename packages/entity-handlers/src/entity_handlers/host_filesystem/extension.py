"""Extension shell — root mappings, type registration, reverse-write hook,
watchers.

The :class:`HostFilesystemExtension` plays four jobs:

1. **Root-mapping store.** In-memory dict ``{name → RootMapping}`` that
   the handler reads on every dispatch. Repopulated on peer build from
   any ``host/filesystem/root-config`` entities already in the tree, so a
   restart resumes mappings without re-running ``add_root_mapping``.

2. **Type registration.** Installs the eight ``host/filesystem/*`` type
   entities at ``system/type/host/filesystem/*`` during ``initialize`` so
   peer introspection and the cross-impl validate-peer ``type_*``
   checks resolve.

3. **Reverse-write subscription.** Hooks the EmitPathway via
   :func:`install_reverse_write_hook` so any tree change under a
   configured root prefix projects to disk (spec §5).

4. **Watchers** (§6): one :class:`~.watcher.RootWatcher` per watched root,
   started by ``watch`` or resumed when a root whose watcher was running is
   mounted from the store, and closed at shutdown.

The handler dispatcher (in :mod:`entity_handlers.host_filesystem.handler`)
holds a reference to the extension so it can read root mappings and the
recent-write tracker. The extension reference is wired through a
closure at peer-build time (:meth:`HostFilesystemExtension.handler`),
mirroring the QueryExtension / ComputeExtension idiom.
"""

from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING, Any, Awaitable, Callable

from entity_core.handlers.context import HandlerContext
from entity_core.peer.extensions import Extension, ExtensionContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStoreEvent, NotifyingContentStore
from entity_core.storage.emit import EmitContext

from entity_handlers.host_filesystem.config import (
    ROOT_CONFIG_PREFIX,
    Exclusions,
    RootMapping,
    canonical_own_state,
    root_prefix,
    root_prefix_uncovered,
    valid_root_name,
)
from entity_handlers.host_filesystem.disk_state import (
    load_record,
    record_sink,
    root_identity,
)
from entity_handlers.host_filesystem.reverse import (
    RecentWriteTracker,
    install_reverse_write_hook,
    run_pending,
)
from entity_handlers.host_filesystem.stat_cache import StatCache
from entity_handlers.host_filesystem.types import (
    HOST_FILESYSTEM_TYPE_DEFS,
    TYPE_ROOT_CONFIG,
)
from entity_handlers.host_filesystem.inotify import inotify_available
from entity_handlers.host_filesystem.watcher import (
    RootWatcher,
    WatchStateListener,
    read_watch_state,
    start_watcher,
)

if TYPE_CHECKING:
    from entity_core.storage.emit import EmitPathway

logger = logging.getLogger(__name__)


HandlerFn = Callable[
    [str, str, dict[str, Any], HandlerContext], Awaitable[dict[str, Any]]
]

#: What a content-store put of bytes stores (A10-4's signal).
_BYTES_TYPES = frozenset({"system/content/chunk", "system/content/blob"})


class HostFilesystemExtension(Extension):
    """Owns root mappings, the recent-write tracker, and the reverse-
    write hook on the EmitPathway.

    Configured roots at ``HostFilesystemExtension.add_root(...)`` time;
    persistent across peer restarts via the ``host/filesystem/root-config``
    entities at ``system/config/host/filesystem/root/{name}``.
    """

    def __init__(self) -> None:
        self.roots: dict[str, RootMapping] = {}
        self.reverse_tracker: RecentWriteTracker = RecentWriteTracker()
        # Stat-cache per v1.3 §10.2 L7 — turns the reverse-write
        # circuit breaker's full-file FastCDC rechunk into a stat-only
        # fast path when the on-disk file is unchanged. See
        # entity_handlers.host_filesystem.stat_cache.
        self.stat_cache: StatCache = StatCache()
        self.emit_pathway: "EmitPathway | None" = None
        self.local_peer_id: str | None = None
        self._reverse_hook = None
        self._content_hooked: NotifyingContentStore | None = None
        self._ctx: ExtensionContext | None = None
        #: §8.4 / §8.5: the peer's own state, canonicalized — the exclusion
        #: list's ready entry. Set by :meth:`declare_own_state`.
        self.own_state: tuple[str, ...] = ()
        #: §8.4: the operator's entries (paths and name patterns). Set by
        #: :meth:`set_exclusions`.
        self.exclusion_entries: tuple[str, ...] = ()
        #: Whether either was declared. Until one is, no root is configured,
        #: at ``add_root`` or at restart: an embedder that never wires the
        #: list is refused, never served everything by omission.
        self._exclusions_declared = False
        #: §6: each running watcher, by root name.
        self.watchers: dict[str, RootWatcher] = {}
        self._watch_listener: WatchStateListener | None = None

    @property
    def exclusions(self) -> Exclusions | None:
        """§8.4's list as it stands, or ``None`` while undeclared."""
        if not self._exclusions_declared:
            return None
        return Exclusions.of(self.exclusion_entries, self.own_state)

    def declare_own_state(self, paths: list[str]) -> None:
        """Put the peer's own state on the exclusion list (§8.5): its key
        material, its store, its configuration, and those of any other peer
        the host runs. An empty list declares a peer that keeps nothing on
        disk, and so declares the list."""
        self.own_state = canonical_own_state(paths)
        self._declare()

    def set_exclusions(self, entries: list[str]) -> None:
        """§8.4: the operator's exclusion list — an entry holding a ``/`` is
        a path, any other a name pattern. Called empty, it declares that
        nothing else is kept out."""
        self.exclusion_entries = tuple(entries)
        self._declare()

    def _declare(self) -> None:
        self._exclusions_declared = True
        current = self.exclusions
        assert current is not None
        for root in self.roots.values():
            root.exclusions = current
        # Roots persisted before the declaration were not mounted at
        # `initialize`; they are now.
        self._rehydrate_roots_from_tree()

    # ------------------------------------------------------------------
    # Extension lifecycle
    # ------------------------------------------------------------------

    def initialize(self, ctx: ExtensionContext) -> None:
        """Install types, rehydrate roots from the tree, hook reverse-write."""
        self._ctx = ctx
        self.local_peer_id = ctx.peer_id

        if ctx.emit_pathway is None:
            logger.warning(
                "HostFilesystemExtension initialized without emit_pathway — "
                "reverse-write will not fire"
            )
            return
        self.emit_pathway = ctx.emit_pathway

        self._register_types()
        self._rehydrate_roots_from_tree()
        self._reverse_hook = install_reverse_write_hook(self)
        self._watch_listener = WatchStateListener(self)
        ctx.emit_pathway.subscribe("*", self._watch_listener)
        # A10-4: the content store's put is the other signal that bytes
        # arrived, whoever stored them; the kernel need not fetch.
        store = ctx.emit_pathway.content_store
        if isinstance(store, NotifyingContentStore):
            store.add_content_hook(self, name="host/filesystem/pending-writes")
            self._content_hooked = store

    def on_content_stored(self, event: ContentStoreEvent) -> None:
        """A10-4's signal on the content store's put: a pending write runs
        once its chunks are admitted for its writer, off the put's caller.

        Only a chunk or a blob is bytes arriving. ⛔ Any put used to wake every
        pending write, the refused ones included — and with the record bound
        in the store, a refusal's own record (a new time, so a new hash) woke
        the retry that refused again: §5.3's *never in a loop*."""
        if event.entity.type not in _BYTES_TYPES:
            return
        if not any(r.state.pending for r in self.roots.values()):
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            run_pending(self)
            return
        loop.run_in_executor(None, run_pending, self)

    def shutdown(self) -> None:
        for watcher in self.watchers.values():
            watcher.close()
        self.watchers.clear()
        emit = self.emit_pathway
        if emit is not None and self._reverse_hook is not None:
            emit.unsubscribe(self._reverse_hook)
        self._reverse_hook = None
        if emit is not None and self._watch_listener is not None:
            emit.unsubscribe(self._watch_listener)
        self._watch_listener = None
        if self._content_hooked is not None:
            self._content_hooked.remove_content_hook(self)
            self._content_hooked = None
        self.roots.clear()

    # ------------------------------------------------------------------
    # Handler factory
    # ------------------------------------------------------------------

    def handler(self) -> HandlerFn:
        """Return the dispatch function bound to this extension.

        The PeerBuilder calls ``with_handler(HOST_FILESYSTEM_HANDLER_PATTERN,
        ext.handler(), priority=…)`` so the dispatch sees a plain
        function while still having access to root mappings via the
        captured ``self``.
        """
        from entity_handlers.host_filesystem.handler import build_handler

        return build_handler(self)

    # ------------------------------------------------------------------
    # Root-mapping management
    # ------------------------------------------------------------------

    def add_root(
        self,
        name: str,
        *,
        filesystem_root: str,
        read_only: bool = False,
        exclude: list[str] | None = None,
        include: list[str] | None = None,
        publish_descriptors: bool = False,
    ) -> RootMapping:
        """Configure a filesystem root and persist its root-config entity.

        See :func:`entity_handlers.host_filesystem.config.add_root_mapping`
        — this is the extension-bound entry point that uses the
        peer's own emit pathway.
        """
        from entity_handlers.host_filesystem.config import add_root_mapping

        if self.emit_pathway is None:
            raise RuntimeError(
                "HostFilesystemExtension.add_root called before extension "
                "initialization"
            )
        return add_root_mapping(
            self.roots,
            self.emit_pathway,
            name,
            filesystem_root=filesystem_root,
            read_only=read_only,
            exclude=exclude,
            include=include,
            publish_descriptors=publish_descriptors,
            exclusions=self.exclusions,
        )

    def _resume_watcher(self, name: str) -> None:
        """§10.2 SHOULD (§6.1): a root mounted from the store whose watcher
        was running starts again — through the same start, so its identity
        is checked and its initial scan, which unbinds nothing (nothing is
        seen yet), runs first. Needs a running loop; without one it waits
        for a `watch`."""
        if not inotify_available() or self.emit_pathway is None or name in self.watchers:
            return
        state = read_watch_state(self.emit_pathway, name) or {}
        if state.get("status") not in ("active", "held"):
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        root = self.roots[name]

        async def resume() -> None:
            _, err = await start_watcher(self, root)
            if err is not None:
                logger.warning("host/filesystem: watcher %s not resumed: %s", name, err.reason)

        loop.create_task(resume())

    # ------------------------------------------------------------------
    # Bootstrap helpers
    # ------------------------------------------------------------------

    def _register_types(self) -> None:
        """Install ``host/filesystem/*`` type entities at ``system/type/*``.

        Mirrors :func:`entity_handlers.handlers._register_type_defs` —
        same bootstrap context, same path layout, idempotent against
        the content store.
        """
        emit = self.emit_pathway
        if emit is None:
            return
        ctx = EmitContext.bootstrap()
        for type_def in HOST_FILESYSTEM_TYPE_DEFS:
            type_entity = Entity(type="system/type", data=type_def)
            emit.emit(f"system/type/{type_def['name']}", type_entity, ctx)

    def _rehydrate_roots_from_tree(self) -> None:
        """Rebuild in-memory roots from already-persisted root-configs.

        Mirrors the Go reference's ``Handler.Load`` flow — a peer
        restart with persistent storage resumes its configured roots
        without re-running ``add_root``. Watcher configs live one level
        deeper under ``watch/`` and are skipped here (they're managed
        by the watch operation, not the root-mapping table).
        """
        emit = self.emit_pathway
        if emit is None:
            return
        prefix = emit.entity_tree.normalize_uri(ROOT_CONFIG_PREFIX)
        for uri in emit.entity_tree.list_prefix(prefix):
            tail = uri[len(prefix):]
            if not tail or "/" in tail:
                # Skip watch/* and any nested namespaces — only direct
                # children of system/config/host/filesystem/root/ are root configs.
                continue
            content_hash = emit.entity_tree.get(uri)
            if content_hash is None:
                continue
            entity = emit.content_store.get(content_hash)
            if entity is None or entity.type != TYPE_ROOT_CONFIG:
                continue
            name = tail
            if name in self.roots:
                # Mounted already (a second declaration re-runs this): its
                # record and its watcher are live, and `_declare` has given it
                # the list as it now stands.
                continue
            if not valid_root_name(name):
                # §2.5: a name that breaks the rule is not configured.
                logger.warning("host/filesystem: %r is not a root name (§2.5)", name)
                continue
            exclusions = self.exclusions
            if exclusions is None:
                # §8.4: no declared exclusion list, no root — a persisted
                # one included.
                logger.warning(
                    "host/filesystem: root %s not mounted: this peer has not "
                    "declared its exclusion list (§8.4)", name,
                )
                continue
            # LF-2: a root the handler's grant does not cover is not mounted
            # — at restart as at `add_root`.

            uncovered = root_prefix_uncovered(
                root_prefix(name), emit.entity_tree.local_peer_id,
            )
            if uncovered is not None:
                logger.warning("host/filesystem: root %s: %s", name, uncovered)
                continue
            try:
                self.roots[name] = RootMapping(
                    name=name,
                    prefix=root_prefix(name),
                    filesystem_root=entity.data.get("filesystem_root", ""),
                    read_only=bool(entity.data.get("read_only", False)),
                    exclude=list(entity.data.get("exclude") or []),
                    include=list(entity.data.get("include") or []),
                    publish_descriptors=bool(
                        entity.data.get("publish_descriptors", False)
                    ),
                    exclusions=exclusions,
                )
                # §5.6: the record comes back with the store. §2.5's identity
                # is the one recorded when the owner wrote the configuration,
                # never re-taken here: a directory replaced while the peer was
                # down is then told apart (HFS-15). None recorded records one.
                state = self.roots[name].state
                record = load_record(emit, name)
                if record is not None:
                    state.restore(record)
                state.attach(record_sink(emit, name))
                if state.identity is None:
                    state.record_identity(root_identity(self.roots[name].filesystem_root))
                self._resume_watcher(name)
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "host/filesystem: skipping malformed root config %s: %s",
                    uri,
                    exc,
                )


__all__ = ["HostFilesystemExtension"]
