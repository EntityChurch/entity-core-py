"""Type names and type definitions for EXTENSION-HOST-FILESYSTEM 0.4 §2, §3, §11.

The type entities here are installed at ``system/type/host/filesystem/*``
by the :class:`HostFilesystemExtension` at peer build. The shapes mirror the
spec §2 field-by-field; field types reference the V7 primitives.

Note on naming: the spec spells the directory-entry type as
``host/filesystem/directory/entry`` (slash, not hyphen). We register it that
way so the validate-peer ``type_directory_entry`` check at
``system/type/host/filesystem/directory/entry`` resolves.
"""

from __future__ import annotations

from typing import Any

TYPE_FILE: str = "host/filesystem/file"
#: The entry bound at a file's path under a root: APP-CONVENTION-FILES
#: Amendment 14 (A14-1), the file-bundle convention's §2 —
#: ``{content, ? executable: true}`` and nothing else. ``TYPE_FILE`` is the
#: shape of a ``read`` and ``write`` RESULT only, and is never bound.
#: ``app/files/file`` retired with A14-1; this peer binds and reads none.
TYPE_BUNDLE_FILE: str = "app/file-bundle/file"
#: A link, bound as written — ``{target: bstr}``, never resolved or followed
#: — and an empty directory, ``{}``, bound only where it is empty and never
#: at a root (A14-1; the bundle convention's §2).
TYPE_BUNDLE_LINK: str = "app/file-bundle/link"
TYPE_BUNDLE_DIRECTORY: str = "app/file-bundle/directory"
#: The three entries a root's paths are bound as.
BUNDLE_ENTRY_TYPES: frozenset[str] = frozenset(
    {TYPE_BUNDLE_FILE, TYPE_BUNDLE_LINK, TYPE_BUNDLE_DIRECTORY},
)
TYPE_DIRECTORY: str = "host/filesystem/directory"
TYPE_DIRECTORY_ENTRY: str = "host/filesystem/directory/entry"
TYPE_DELETED: str = "host/filesystem/deleted"
TYPE_ROOT_CONFIG: str = "host/filesystem/root-config"
TYPE_WATCHER_CONFIG: str = "host/filesystem/watcher-config"
TYPE_WRITE_REQUEST: str = "host/filesystem/write-request"
TYPE_WATCH_REQUEST: str = "host/filesystem/watch-request"
TYPE_LIST_REQUEST: str = "host/filesystem/list-request"
#: ``get-request``'s input (DOMAIN-LOCAL-FILES v1.6 DRAFT 4 §3.2 item 1,
#: EXTENSION-CONTENT §4.2's convention): the blob the caller believes the
#: path holds, and the chunks of it to return.
TYPE_GET_REQUEST: str = "host/filesystem/get-request"


# Per DOMAIN-LOCAL-FILES v1.2 §2. ``optional: true`` flags follow the
# spec verbatim; the handler decides absence-vs-default at the call site.
HOST_FILESYSTEM_TYPE_DEFS: list[dict[str, Any]] = [
    {
        "name": TYPE_FILE,
        "description": "File metadata entity carrying a system/content/blob hash (§2.1).",
        "fields": {
            "path": {"type_ref": "primitive/string"},
            "size": {"type_ref": "primitive/uint"},
            "modified_at": {"type_ref": "primitive/uint", "optional": True},
            "content": {"type_ref": "system/hash"},
            "media_type": {"type_ref": "primitive/string", "optional": True},
            "written": {"type_ref": "primitive/bool", "optional": True},
        },
    },
    {
        "name": TYPE_DIRECTORY,
        "description": "Directory listing, one page (§2.2, §4.2).",
        "fields": {
            "path": {"type_ref": "primitive/string"},
            "children": {
                "array_of": {"type_ref": TYPE_DIRECTORY_ENTRY},
                "optional": True,
            },
            "total": {"type_ref": "primitive/uint", "optional": True},
            "cursor": {"type_ref": "primitive/string", "optional": True},
            "modified_at": {"type_ref": "primitive/uint", "optional": True},
        },
    },
    {
        "name": TYPE_DIRECTORY_ENTRY,
        "description": "Directory entry within a listing (§2.3).",
        "fields": {
            "name": {"type_ref": "primitive/string"},
            "entity_path": {"type_ref": "system/tree/path"},
            "entry_type": {"type_ref": "primitive/string"},
            "size": {"type_ref": "primitive/uint", "optional": True},
            "modified_at": {"type_ref": "primitive/uint", "optional": True},
        },
    },
    {
        "name": TYPE_DELETED,
        "description": "Delete confirmation entity (§2.4).",
        "fields": {
            "path": {"type_ref": "primitive/string"},
            "existed": {"type_ref": "primitive/bool"},
        },
    },
    {
        "name": TYPE_ROOT_CONFIG,
        "description": "Root configuration, at system/config/host/filesystem/root/{root} (§2.5).",
        "fields": {
            "filesystem_root": {"type_ref": "primitive/string"},
            "read_only": {"type_ref": "primitive/bool", "optional": True},
            "exclude": {
                "array_of": {"type_ref": "primitive/string"},
                "optional": True,
            },
            "include": {
                "array_of": {"type_ref": "primitive/string"},
                "optional": True,
            },
            "publish_descriptors": {
                "type_ref": "primitive/bool",
                "optional": True,
            },
        },
    },
    {
        "name": TYPE_WATCHER_CONFIG,
        "description": "File watcher state (§2.6).",
        "fields": {
            "root_name": {"type_ref": "primitive/string"},
            "status": {"type_ref": "primitive/string"},
            "debounce_ms": {"type_ref": "primitive/uint", "optional": True},
            "error_message": {"type_ref": "primitive/string", "optional": True},
            "hold": {"type_ref": "primitive/string", "optional": True},
            "held_unbinds": {"type_ref": "primitive/uint", "optional": True},
            "confirm_hold": {"type_ref": "primitive/string", "optional": True},
            "max_unbind_fraction": {"type_ref": "primitive/float", "optional": True},
        },
    },
    {
        "name": TYPE_WRITE_REQUEST,
        "description": "Write operation parameters (§3.2, two-mode).",
        "fields": {
            "bytes": {"type_ref": "primitive/bytes", "optional": True},
            "content": {"type_ref": "system/hash", "optional": True},
            "media_type": {"type_ref": "primitive/string", "optional": True},
            "create_dirs": {"type_ref": "primitive/bool", "optional": True},
        },
    },
    {
        "name": TYPE_WATCH_REQUEST,
        "description": "Watch operation parameters (§3.3); the root is the request's resource.",
        "fields": {
            "action": {"type_ref": "primitive/string", "optional": True},
            "debounce_ms": {"type_ref": "primitive/uint", "optional": True},
        },
    },
    {
        "name": TYPE_LIST_REQUEST,
        "description": "List operation parameters (§3.4): a cursor and a page size.",
        "fields": {
            "cursor": {"type_ref": "primitive/string", "optional": True},
            "limit": {"type_ref": "primitive/uint", "optional": True},
        },
    },
    {
        "name": TYPE_GET_REQUEST,
        "description": "get-request operation parameters (CONTENT §4.2).",
        "fields": {
            "blob_hash": {"type_ref": "system/hash"},
            "hashes": {"array_of": {"type_ref": "system/hash"}},
        },
    },
]


__all__ = [
    "HOST_FILESYSTEM_TYPE_DEFS",
    "TYPE_DELETED",
    "TYPE_DIRECTORY",
    "TYPE_DIRECTORY_ENTRY",
    "BUNDLE_ENTRY_TYPES",
    "TYPE_BUNDLE_DIRECTORY",
    "TYPE_BUNDLE_FILE",
    "TYPE_BUNDLE_LINK",
    "TYPE_FILE",
    "TYPE_GET_REQUEST",
    "TYPE_LIST_REQUEST",
    "TYPE_ROOT_CONFIG",
    "TYPE_WATCH_REQUEST",
    "TYPE_WATCHER_CONFIG",
    "TYPE_WRITE_REQUEST",
]
