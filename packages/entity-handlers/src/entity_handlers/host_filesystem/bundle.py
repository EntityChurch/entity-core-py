"""The entry bound at a file's path: a file-bundle entry (APP-CONVENTION-FILES
Amendment 14, A14-1; the file-bundle convention's §2 and §3).

A file is ``app/file-bundle/file`` ``{content, ? executable: true}``: its
canonical blob, and whether it runs. Nothing the disk observed goes in it — no
size (its blob's ``total_size``), no time, no media type, no path. A time and a
media type are a writer's declaration, which sits beside the entry inside a
person's folder (A14-2) and has no home under a root, so this bridge writes
none (a root is never a folder, FILES Amendment 19).

⛔ py bound ``app/files/file`` ``{content, size, modified_at, ? media_type}``:
the same bytes were a different entity for every writer and every time, and a
developer's folder of code lost its flags. go's validator reads the bound entry
(``bound_record_is_a_file_bundle_entry``).

**The flag (the convention's §3.1).** Executable iff the owner-execute bit is
set, read by a fresh stat on a disk that keeps modes — never the stat cache.
Whether this root's disk keeps modes is probed once per root; on one that does
not, a write keeps the flag of the entry already bound at the path.
"""

from __future__ import annotations

import os
import secrets
from typing import TYPE_CHECKING, Any

from entity_core.protocol.entity import Entity
from entity_handlers.host_filesystem.types import (
    BUNDLE_ENTRY_TYPES,
    TYPE_BUNDLE_DIRECTORY,
    TYPE_BUNDLE_FILE,
    TYPE_BUNDLE_LINK,
)

if TYPE_CHECKING:
    from entity_core.storage.content_store import ContentStore
    from entity_core.storage.entity_tree import EntityTree
    from entity_handlers.host_filesystem.config import RootMapping


def bundle_file_entity(blob_hash: bytes, executable: bool) -> Entity:
    """The entry; ``executable`` is written only when true (W2: one encoding
    per state)."""
    data: dict[str, Any] = {"content": bytes(blob_hash)}
    if executable:
        data["executable"] = True
    return Entity(type=TYPE_BUNDLE_FILE, data=data)


def bundle_link_entity(target: bytes) -> Entity:
    """A link as written: its target's bytes, never resolved (§2)."""
    return Entity(type=TYPE_BUNDLE_LINK, data={"target": bytes(target)})


def bundle_directory_entity() -> Entity:
    """An empty directory (§2): bound only where it is empty, never at a root."""
    return Entity(type=TYPE_BUNDLE_DIRECTORY, data={})


def bound_bundle_entry(tree: EntityTree, store: ContentStore, tree_path: str) -> Entity | None:
    """Whichever of the three entries is bound at ``tree_path``, or ``None``."""
    h = tree.get(tree.normalize_uri(tree_path))
    entity = store.get(h) if h is not None else None
    if entity is None or entity.type not in BUNDLE_ENTRY_TYPES:
        return None
    return entity


def bound_entry(tree: EntityTree, store: ContentStore, tree_path: str) -> Entity | None:
    """The file-bundle file bound at ``tree_path``, or ``None``."""
    h = tree.get(tree.normalize_uri(tree_path))
    entity = store.get(h) if h is not None else None
    if entity is None or entity.type != TYPE_BUNDLE_FILE:
        return None
    return entity


def entry_executable(entity: Entity | None) -> bool:
    return entity is not None and (entity.data or {}).get("executable") is True


def keeps_modes(root: RootMapping) -> bool:
    """Whether this root's disk keeps the owner-execute bit: a file made in
    the root, set and cleared, each read back. Cached on the root; a disk the
    probe cannot write (a read-only root, a refusal) reads as keeping none,
    so the flag is never invented from it."""
    if root.keeps_modes is not None:
        return root.keeps_modes
    probe = os.path.join(root.filesystem_root, f".entity-mode-probe-{secrets.token_hex(6)}")
    kept = False
    try:
        fd = os.open(probe, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        try:
            os.fchmod(fd, 0o700)
            on = os.fstat(fd).st_mode & 0o100
            os.fchmod(fd, 0o600)
            off = os.fstat(fd).st_mode & 0o100
            kept = bool(on) and not off
        finally:
            os.close(fd)
            os.unlink(probe)
    except OSError:
        kept = False
    root.keeps_modes = kept
    return kept


def executable_for(
    root: RootMapping, fs_path: str, bound: Entity | None,
) -> bool:
    """The flag for the file at ``fs_path`` (the convention's §3.1): a fresh
    stat on a disk that keeps modes, else the bound entry's."""
    if keeps_modes(root):
        try:
            return bool(os.stat(fs_path, follow_symlinks=False).st_mode & 0o100)
        except OSError:
            return entry_executable(bound)
    return entry_executable(bound)


__all__ = [
    "bound_bundle_entry",
    "bound_entry",
    "bundle_directory_entity",
    "bundle_link_entity",
    "bundle_file_entity",
    "entry_executable",
    "executable_for",
    "keeps_modes",
]
