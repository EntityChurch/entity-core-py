"""EXTENSION-HOST-FILESYSTEM 0.5 — the host's directories, as roots the owner names.

The handler maps a host filesystem subtree into the entity tree, making
filesystem content accessible through the entity protocol. Files become
entities; directories become listings. Content lives in the CONTENT v3.5
substrate as a blob + chunks; file entities carry only a ``system/hash``
reference into the content store, so the same bytes through any handler
produce structurally-shared chunks (cross-handler dedup).

This package exports:

* :data:`HOST_FILESYSTEM_HANDLER_PATTERN` — registration pattern (``host/filesystem``).
* :func:`host_filesystem_handler` — the EXECUTE dispatcher (``read`` / ``write`` / ``watch`` /
  ``list`` / ``delete`` / ``get-request``).
* :class:`HostFilesystemExtension` — root-mapping store, reverse-write and the watchers (§6),
  subscription, type registration. Initialized via ``PeerBuilder``.
* :data:`HOST_FILESYSTEM_TYPE_DEFS` — the domain types installed at
  ``system/type/host/filesystem/*`` (§11).
* :func:`add_root_mapping` — convenience for tests / CLI: configure a
  filesystem root and persist its ``host/filesystem/root-config`` entity.

The normative text is ``EXTENSION-HOST-FILESYSTEM`` (an extension outside the
core set, ``entity-system-architecture/specs/extra-extensions/``). A file is
bound as a file-bundle entry (APP-CONVENTION-FILES Amendment 14).
"""

from entity_handlers.host_filesystem.types import (
    HOST_FILESYSTEM_TYPE_DEFS,
    TYPE_DELETED,
    TYPE_DIRECTORY,
    TYPE_DIRECTORY_ENTRY,
    TYPE_BUNDLE_FILE,
    TYPE_FILE,
    TYPE_GET_REQUEST,
    TYPE_ROOT_CONFIG,
    TYPE_WATCH_REQUEST,
    TYPE_WATCHER_CONFIG,
    TYPE_WRITE_REQUEST,
)
from entity_handlers.host_filesystem.config import (
    ROOT_CONFIG_PREFIX,
    RootMapping,
    add_root_mapping,
)
from entity_handlers.host_filesystem.handler import (
    HOST_FILESYSTEM_HANDLER_PATTERN,
    host_filesystem_handler,
)
from entity_handlers.host_filesystem.extension import HostFilesystemExtension

__all__ = [
    "HOST_FILESYSTEM_HANDLER_PATTERN",
    "HOST_FILESYSTEM_TYPE_DEFS",
    "ROOT_CONFIG_PREFIX",
    "HostFilesystemExtension",
    "RootMapping",
    "TYPE_DELETED",
    "TYPE_DIRECTORY",
    "TYPE_DIRECTORY_ENTRY",
    "TYPE_BUNDLE_FILE",
    "TYPE_FILE",
    "TYPE_GET_REQUEST",
    "TYPE_ROOT_CONFIG",
    "TYPE_WATCH_REQUEST",
    "TYPE_WATCHER_CONFIG",
    "TYPE_WRITE_REQUEST",
    "add_root_mapping",
    "host_filesystem_handler",
]
