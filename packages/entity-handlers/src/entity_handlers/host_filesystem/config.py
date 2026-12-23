"""Roots, path translation and glob filters (EXTENSION-HOST-FILESYSTEM §2.5, §8).

A root is a directory of the host the peer's owner names, at
``host/filesystem/{root}/`` by construction (§2.5, §8.1): ``{root}`` is one
lowercase path segment, so roots cannot overlap and a root is found by its
first segment, never by a prefix search. Its configuration is a
``host/filesystem/root-config`` entity at
``system/config/host/filesystem/root/{root}`` carrying no prefix, so a peer
restart rehydrates the root from the tree alone.
"""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext

from entity_handlers.host_filesystem.disk_state import (
    DiskState,
    load_record,
    record_sink,
    root_identity,
)
from entity_handlers.host_filesystem.types import TYPE_ROOT_CONFIG

if TYPE_CHECKING:
    from entity_core.storage.emit import EmitPathway

#: Root configurations (§2.5). Watcher state is a subtree apart,
#: :data:`WATCH_CONFIG_PREFIX`, so the handler's grant to write it does not
#: write a root's configuration (§2.6).
ROOT_CONFIG_PREFIX: str = "system/config/host/filesystem/root/"
WATCH_CONFIG_PREFIX: str = "system/config/host/filesystem/watch/"
#: Every root's tree prefix is this plus its name plus ``/`` (§8.1).
NAMESPACE_PREFIX: str = "host/filesystem/"
#: §5.4: the directory at the top of each root a deletion from elsewhere
#: moves a file into — inside the root, so the move is a rename on one
#: filesystem. It is this peer's own state: no root serves it (§8.4).
TRASH_DIR_NAME: str = ".entity-trash"


@dataclass
class RootMapping:
    """In-memory representation of one configured filesystem root.

    The fields mirror the persisted ``host/filesystem/root-config`` entity
    with the filesystem root resolved to an absolute path so path-
    translation work doesn't have to redo the resolution on each call.
    """

    name: str
    prefix: str  # Tree prefix, always ends with "/"
    filesystem_root: str  # Absolute filesystem path
    read_only: bool = False
    exclude: list[str] = field(default_factory=list)
    include: list[str] = field(default_factory=list)
    publish_descriptors: bool = False
    #: §8.4: what no root serves — the operator's list with the peer's own
    #: state as a ready entry. Set by the extension from what was declared;
    #: a root is never configured without it.
    exclusions: Exclusions = field(default_factory=lambda: Exclusions())
    #: Whether this root's disk keeps the owner-execute bit, probed on first
    #: need (:func:`entity_handlers.host_filesystem.bundle.keeps_modes`).
    keeps_modes: bool | None = None
    #: §5.6: this root's disk-state record — local, never bound.
    state: DiskState = field(default_factory=DiskState)


def _canonical(path: str) -> str:
    """``realpath``, or ``abspath`` where the path cannot be resolved. Both
    sides of an own-state comparison go through it: a root named through a
    link (``/home`` → ``/var/home``) must still meet the state it hides."""
    try:
        return os.path.realpath(path)
    except OSError:
        return os.path.abspath(path)


def canonical_own_state(paths: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    """The declared own-state paths, canonicalized, each with the SQLite
    sidecars a store writes beside its database (``-journal``, ``-wal``,
    ``-shm``): they are the store too (rust ``-13-h`` §4)."""
    out: list[str] = []
    for path in paths:
        c = _canonical(path)
        out.append(c)
        out.extend(c + suffix for suffix in ("-journal", "-wal", "-shm"))
    return tuple(out)


def is_own_state(canonical_path: str, own_state: tuple[str, ...]) -> bool:
    """Is ``canonical_path`` one of ``own_state``'s paths, or beneath one?
    Compared on path components, never as a string prefix (§8.3)."""
    return any(
        canonical_path == s or canonical_path.startswith(s.rstrip(os.sep) + os.sep)
        for s in own_state
    )


@dataclass(frozen=True)
class Exclusions:
    """§8.4 `[MUST]`: the exclusion list — what no root serves.

    An entry holding a separator is a **path**: that file or directory and
    everything beneath it, canonicalized so a link does not evade it. Any
    other entry is a **name pattern**, matched (``fnmatch``, case-sensitive)
    against every component of a path beneath a root, so ``.ssh`` or
    ``*.pem`` is refused at any depth. The list matches by name: a copy or a
    hard link of a listed file under another name is not on it.

    It is local configuration, never a root-config field. A path it keeps
    out is refused exactly as a path outside the root is (§8.3's code and
    words), omitted from a listing and its ``total``, and never written by
    the reverse write. ⛔ It replaces L-10's own-state guard, which kept out
    the peer's own state alone: the state is now its ready entry (§8.5).
    """

    paths: tuple[str, ...] = ()
    names: tuple[str, ...] = ()

    @classmethod
    def of(cls, entries: list[str] | tuple[str, ...], own_state: tuple[str, ...] = ()) -> Exclusions:
        paths: list[str] = list(own_state)
        names: list[str] = []
        for entry in entries:
            if not entry:
                continue
            if os.sep in entry or "/" in entry:
                paths.append(_canonical(entry))
            else:
                names.append(entry)
        return cls(tuple(paths), tuple(names))

    def excludes(self, canonical_root: str, resolved: str) -> bool:
        """Whether ``resolved`` (canonical, at or beneath ``canonical_root``)
        is kept out: the root's trash (§5.4 — this peer's own state), a
        listed path or beneath one, or a component beneath the root a listed
        name matches."""
        if is_own_state(resolved, (os.path.join(canonical_root, TRASH_DIR_NAME),)):
            return True
        if is_own_state(resolved, self.paths):
            return True
        if not self.names:
            return False
        rel = os.path.relpath(resolved, canonical_root)
        if rel in (".", "") or rel.startswith(".." + os.sep) or rel == "..":
            return False
        return any(
            fnmatch.fnmatchcase(part, pattern)
            for part in rel.split(os.sep) for pattern in self.names
        )


def valid_root_name(name: str) -> bool:
    """§2.5 `[MUST]`: a root's name is one path segment, lowercase. A name
    that breaks the rule is not configured, and every operation under it
    answers ``404 root_mapping_not_found``."""
    return (
        bool(name) and "/" not in name and name not in (".", "..")
        and name == name.lower()
    )


def root_prefix(name: str) -> str:
    """§8.1 ``root_prefix``: ``host/filesystem/{name}/``, peer-relative."""
    return f"{NAMESPACE_PREFIX}{name}/"


def root_name_of(tree_path: str, local_peer_id: str) -> str | None:
    """The first segment under ``host/filesystem/`` of an absolute or
    peer-relative ``tree_path``, or ``None`` when it is not under the
    namespace (§8.1: one lookup, no prefix search)."""
    own = f"/{local_peer_id}/"
    rel = tree_path[len(own):] if tree_path.startswith(own) else tree_path.lstrip("/")
    if not rel.startswith(NAMESPACE_PREFIX):
        return None
    name = rel[len(NAMESPACE_PREFIX):].split("/", 1)[0]
    return name or None


def find_root_mapping(
    roots: dict[str, RootMapping], tree_path: str, local_peer_id: str = "",
) -> RootMapping | None:
    """§8.1 ``find_root_mapping``: the root named by ``tree_path``'s first
    segment under ``host/filesystem/``, if configured."""
    name = root_name_of(tree_path, local_peer_id) if local_peer_id else None
    if name is None:
        for root in roots.values():
            if tree_path.startswith(root.prefix):
                return root
        return None
    return roots.get(name)


def resolve_fs_path(root: RootMapping, tree_path: str) -> tuple[str, str]:
    """Translate a tree path into ``(absolute_fs_path, relative_path)``.

    Path-traversal protection: the resolved canonical path MUST stay
    within ``root.filesystem_root`` after symlink expansion. ``..``
    segments that would escape the root raise ``PermissionError`` —
    callers map that to a 403 ``path_traversal_rejected`` response per
    spec §8.3.

    The relative-path component is what the file entity's ``path``
    field carries (spec §2.1) — the suffix below the tree prefix, not
    the full tree path.
    """
    relative_path = tree_path[len(root.prefix):]
    fs_path = os.path.join(root.filesystem_root, relative_path)

    # Canonicalize both sides for the containment check. ``realpath``
    # collapses ``..`` and follows symlinks; if either side doesn't
    # exist yet we fall back to ``abspath`` (write/create flows write
    # the file last — the parent dir must still resolve inside the root).
    try:
        canonical_root = os.path.realpath(root.filesystem_root)
    except OSError:
        canonical_root = os.path.abspath(root.filesystem_root)

    parent = os.path.dirname(fs_path) or fs_path
    try:
        canonical_parent = os.path.realpath(parent)
    except OSError:
        canonical_parent = os.path.abspath(parent)
    resolved = os.path.join(canonical_parent, os.path.basename(fs_path))

    canonical_root_with_sep = canonical_root.rstrip(os.sep) + os.sep

    def _inside(path: str) -> bool:
        return path == canonical_root or path.startswith(
            canonical_root_with_sep
        )

    # ⛔ §8.4 (L-10's successor; go `-13-b` §1 item 4): a path on the
    # exclusion list — the peer's own state, its key, its store, and whatever
    # the operator listed — is never reached through a root, whatever the
    # root contains. Refused as a path outside the root is, **in the same
    # words**, so the refusal says nothing of where the listed thing is. A
    # root over a home directory served the key.
    escapes = (
        f"path traversal rejected: {tree_path!r} escapes root "
        f"{root.filesystem_root!r}"
    )
    if not _inside(resolved) or root.exclusions.excludes(canonical_root, resolved):
        raise PermissionError(escapes)

    # The leaf itself. Canonicalizing only the parent leaves a symlink
    # AT the final component unexpanded, and the containment test above
    # then measures the link's own name — which is inside the root by
    # construction — instead of its target. The read path's
    # ``O_NOFOLLOW`` catches that at open time, but only for a symlink
    # whose target RESOLVES: callers stat the path first, and
    # ``os.path.exists`` follows the link, so a symlink pointing at a
    # path that does not exist here (the ordinary shape when the root is
    # a container mount and the target is a host path) reports 404
    # file_not_found and never reaches the open. §8.3 MUST + §865 pin
    # the answer at 403 ``path_traversal_rejected``, and the two are
    # different claims: 404 says "no such file", 403 says "this escapes
    # the mount and I am refusing it". Expand the leaf here so every
    # caller — read, write, list, delete, and the reverse-sync path —
    # gets the traversal answer before it gets an existence answer.
    if os.path.islink(resolved):
        try:
            leaf_target = os.path.realpath(resolved)
        except OSError:
            leaf_target = resolved
        if is_own_state(leaf_target, root.exclusions.paths) or (
            _inside(leaf_target) and root.exclusions.excludes(canonical_root, leaf_target)
        ):
            # The link's target is listed: refused in the outside-root
            # words, never naming the target. FIRST — the outside-root
            # message below names a link's target, which for a listed path
            # is the very thing the refusal must not say.
            raise PermissionError(escapes)
        if not _inside(leaf_target):
            raise PermissionError(
                f"path traversal rejected: {tree_path!r} is a symlink to "
                f"{leaf_target!r}, outside root {root.filesystem_root!r}"
            )

    return fs_path, relative_path


def resolve_no_follow(root: RootMapping, tree_path: str) -> tuple[str, str]:
    """§8.3 for an entry that is itself never followed — a link, or a
    directory the reverse write makes: the parent, resolved, is the root or
    beneath it, and the path is off the exclusion list (§8.4); the leaf is
    never resolved. ``PermissionError`` otherwise, as
    :func:`resolve_fs_path`."""
    relative_path = tree_path[len(root.prefix):]
    parts = relative_path.split("/")
    if not relative_path or any(p in ("", ".", "..") for p in parts):
        raise PermissionError(f"path traversal rejected: {tree_path!r}")
    fs_path = os.path.join(root.filesystem_root, relative_path)
    canonical_root = _canonical(root.filesystem_root)
    parent = _canonical(os.path.dirname(fs_path))
    inside = parent == canonical_root or parent.startswith(canonical_root.rstrip(os.sep) + os.sep)
    resolved = os.path.join(parent, os.path.basename(fs_path))
    if not inside or root.exclusions.excludes(canonical_root, resolved):
        raise PermissionError(
            f"path traversal rejected: {tree_path!r} escapes root {root.filesystem_root!r}"
        )
    return fs_path, relative_path


def matches_exclude(name: str, patterns: list[str]) -> bool:
    """True iff ``name`` matches any of the exclude glob patterns."""
    return any(fnmatch.fnmatchcase(name, p) for p in patterns)


def matches_include(name: str, patterns: list[str]) -> bool:
    """True iff the include filter admits ``name`` (or is empty).

    Empty include list = no positive filter — all non-excluded files
    are admitted. Non-empty = ``name`` must match at least one pattern
    (spec §2.5 admission rule).
    """
    if not patterns:
        return True
    return any(fnmatch.fnmatchcase(name, p) for p in patterns)


def file_admitted(name: str, exclude: list[str], include: list[str]) -> bool:
    """Spec §2.5 file admission: ``!exclude AND (include empty || include)``.

    Used by the list operation (file filter) and the file watcher (event
    filter). Directory descent is governed by exclude alone.
    """
    if matches_exclude(name, exclude):
        return False
    return matches_include(name, include)


def root_config_path(name: str) -> str:
    """Tree path where the ``host/filesystem/root-config`` entity for
    mapping ``name`` is persisted.
    """
    return f"{ROOT_CONFIG_PREFIX}{name}"


#: LF-2's four accesses on a served root's prefix: the watcher's writes and
#: the lazy population (tree), and the reverse-write subscription.
_ROOT_ACCESSES: tuple[tuple[str, str], ...] = (
    ("system/tree", "get"),
    ("system/tree", "put"),
    ("system/subscription", "subscribe"),
    ("system/subscription", "unsubscribe"),
)


def root_prefix_uncovered(prefix: str, local_peer_id: str) -> str | None:
    """Why the handler's grant does not cover ``prefix``, or ``None``.

    `PROPOSAL-WRITING-A-LOCAL-FILES-ROOT-IS-ADMINISTRATION-AND-THE-HANDLER-S-GRANT-COVERS-EVERY-ROOT-IT-SERVES`
    LF-2 `[MUST]`: the reverse write and the lazy population run under the
    handler's own grant (§9, core §6.8 row 2), so that grant covers every
    served root's prefix — tree `get`/`put` and subscription
    `subscribe`/`unsubscribe` on `{prefix}*` — and **a root it does not cover
    is not mounted**: never half-mounted, writing one direction and refused
    in the other. The grant is the manifest's declared `internal_scope`; this
    peer has no other road that widens it.
    """
    from entity_core.capability.checking import check_path_permission
    from entity_handlers.manifest import HOST_FILESYSTEM_HANDLER_MANIFEST

    scope = {"grants": HOST_FILESYSTEM_HANDLER_MANIFEST.data.get("internal_scope") or []}
    probe = f"{prefix}*"
    for handler, operation in _ROOT_ACCESSES:
        if not check_path_permission(
            scope, operation, probe, local_peer_id, handler,
            granter_peer_id=local_peer_id,
            # §5.6: the declared grant carries no `constraints`, so there is
            # nothing for a declaration to skip.
            declared_constraint_keys=frozenset(),
        ):
            return (
                f"the host/filesystem handler's grant does not cover {handler} "
                f"{operation} on {probe} (LF-2): the root is not mounted"
            )
    return None


def add_root_mapping(
    roots: dict[str, RootMapping],
    emit_pathway: "EmitPathway",
    name: str,
    *,
    filesystem_root: str,
    read_only: bool = False,
    exclude: list[str] | None = None,
    include: list[str] | None = None,
    publish_descriptors: bool = False,
    exclusions: Exclusions | None = None,
) -> RootMapping:
    """Configure the root ``name`` and persist its root-config entity at
    ``system/config/host/filesystem/root/{name}`` (§2.5).

    The root's tree prefix is ``host/filesystem/{name}/`` by construction,
    so the configuration carries none. ``own_state`` is the peer's own state,
    ``exclusions`` is §8.4's list; ``None`` — the embedder never declared
    it, not even empty — configures no root: ``ValueError``, never a root
    served with everything by omission.

    Raises ``ValueError`` for a name §2.5 refuses (one lowercase segment), and
    for a prefix the handler's grant does not cover (LF-2): such a root is
    neither mounted nor persisted.
    """
    if exclusions is None:
        raise ValueError(
            f"root {name!r}: this peer has not declared its exclusion list "
            f"(§8.4), so it configures no root"
        )
    if not valid_root_name(name):
        raise ValueError(
            f"root {name!r}: a root's name is one lowercase path segment (§2.5)"
        )
    abs_root = os.path.abspath(filesystem_root)
    prefix = root_prefix(name)
    uncovered = root_prefix_uncovered(prefix, emit_pathway.entity_tree.local_peer_id)
    if uncovered is not None:
        raise ValueError(f"root {name!r}: {uncovered}")

    mapping = RootMapping(
        name=name,
        prefix=prefix,
        filesystem_root=abs_root,
        read_only=read_only,
        exclude=list(exclude or []),
        include=list(include or []),
        publish_descriptors=publish_descriptors,
        exclusions=exclusions,
    )
    # §2.5 `[MUST]`: writing a root's configuration records its identity —
    # anew, so a root whose directory was replaced is the owner's to restore
    # this way (§6.4). The same directory keeps its record; another starts
    # afresh.
    identity = root_identity(abs_root)
    record = load_record(emit_pathway, name)
    if record is not None:
        mapping.state.restore(record)
        if mapping.state.identity != identity:
            mapping.state = DiskState()
    mapping.state.attach(record_sink(emit_pathway, name))
    mapping.state.record_identity(identity)
    roots[name] = mapping

    config_data: dict = {"filesystem_root": abs_root}
    if read_only:
        config_data["read_only"] = True
    if exclude:
        config_data["exclude"] = list(exclude)
    if include:
        config_data["include"] = list(include)
    if publish_descriptors:
        config_data["publish_descriptors"] = True

    config_entity = Entity(type=TYPE_ROOT_CONFIG, data=config_data)
    emit_pathway.emit(
        root_config_path(name), config_entity, EmitContext.bootstrap()
    )

    return mapping


__all__ = [
    "NAMESPACE_PREFIX",
    "Exclusions",
    "ROOT_CONFIG_PREFIX",
    "RootMapping",
    "TRASH_DIR_NAME",
    "WATCH_CONFIG_PREFIX",
    "add_root_mapping",
    "canonical_own_state",
    "file_admitted",
    "is_own_state",
    "find_root_mapping",
    "matches_exclude",
    "matches_include",
    "resolve_fs_path",
    "resolve_no_follow",
    "root_config_path",
    "root_name_of",
    "root_prefix",
    "valid_root_name",
]
