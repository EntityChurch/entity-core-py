"""Root mapping registry + path translation + glob filters.

A root mapping binds one tree prefix (e.g. ``local/files/shared/``) to
one filesystem directory (e.g. ``/home/alice/shared/``). Multiple roots
are allowed; their tree prefixes MUST NOT overlap (the spec §1.2 root-
isolation rule).

The handler keeps an in-memory dict keyed by mapping name; the source-
of-truth representation is a ``local/files/root-config`` entity at
``system/config/local/files/{name}`` so a peer restart can rehydrate the
mapping from the tree alone. ``add_root_mapping`` is the create path
(persists + maps); a future ``load`` will be the rehydrate path
(rebuilds the in-memory map from already-persisted configs, mirroring
the Go reference's ``Handler.Load`` flow).
"""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext

from entity_handlers.local_files.types import TYPE_ROOT_CONFIG

if TYPE_CHECKING:
    from entity_core.storage.emit import EmitPathway

# All persisted root configs live under this tree prefix. Watcher configs
# live one level deeper at ``system/config/local/files/watch/{name}`` —
# the rehydrate-from-tree filter skips the watch/ subnamespace.
ROOT_CONFIG_PREFIX: str = "system/config/local/files/"


@dataclass
class RootMapping:
    """In-memory representation of one configured filesystem root.

    The fields mirror the persisted ``local/files/root-config`` entity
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
    #: L-10: the peer's own state, canonicalized — never reached through
    #: this root (:func:`resolve_fs_path`). Set by the extension from what
    #: the embedder declared; a root is never configured without it.
    own_state: tuple[str, ...] = ()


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
    """Is ``canonical_path`` one of the peer's own state paths, or beneath one?"""
    return any(
        canonical_path == s or canonical_path.startswith(s.rstrip(os.sep) + os.sep)
        for s in own_state
    )


def _normalize_prefix(prefix: str) -> str:
    """Ensure tree prefixes end with ``/`` so prefix matching is
    unambiguous (``local/files/shared/foo`` startswith
    ``local/files/shared/`` but NOT ``local/files/shared`` if that prefix
    is ``local/files/sharedstuff/``).
    """
    if prefix and not prefix.endswith("/"):
        return prefix + "/"
    return prefix


def find_root_mapping(
    roots: dict[str, RootMapping], tree_path: str
) -> RootMapping | None:
    """Return the root mapping covering ``tree_path`` (longest-prefix wins)."""
    best: RootMapping | None = None
    for root in roots.values():
        if tree_path.startswith(root.prefix):
            if best is None or len(root.prefix) > len(best.prefix):
                best = root
    return best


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

    # ⛔ L-10 (DOMAIN-LOCAL-FILES v1.6 draft §11c; go `-13-b` §1 item 4,
    # `-13-e` G-13e-1): the peer's own state — its key, its store, its
    # configuration, and any other peer's on this host — is never reached
    # through a root, whatever the root contains. Refused as a path outside
    # the root is, **in the same words**, so the refusal says nothing of
    # where the state lives. A root over a home directory served the key.
    escapes = (
        f"path traversal rejected: {tree_path!r} escapes root "
        f"{root.filesystem_root!r}"
    )
    if not _inside(resolved) or is_own_state(resolved, root.own_state):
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
        if is_own_state(leaf_target, root.own_state):
            # The link's target is the state: refused in the outside-root
            # words, never naming the target. FIRST — the outside-root
            # message below names a link's target, which for the state is
            # the very thing the refusal must not say.
            raise PermissionError(escapes)
        if not _inside(leaf_target):
            raise PermissionError(
                f"path traversal rejected: {tree_path!r} is a symlink to "
                f"{leaf_target!r}, outside root {root.filesystem_root!r}"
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
    """Tree path where the ``local/files/root-config`` entity for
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
    from entity_handlers.manifest import LOCAL_FILES_HANDLER_MANIFEST

    scope = {"grants": LOCAL_FILES_HANDLER_MANIFEST.data.get("internal_scope") or []}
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
                f"the local/files handler's grant does not cover {handler} "
                f"{operation} on {probe} (LF-2): the root is not mounted"
            )
    return None


def add_root_mapping(
    roots: dict[str, RootMapping],
    emit_pathway: "EmitPathway",
    name: str,
    *,
    prefix: str,
    filesystem_root: str,
    read_only: bool = False,
    exclude: list[str] | None = None,
    include: list[str] | None = None,
    publish_descriptors: bool = False,
    own_state: tuple[str, ...] | None = None,
) -> RootMapping:
    """Configure a filesystem root and persist its root-config entity.

    ``own_state`` is the peer's own state, canonicalized
    (:func:`canonical_own_state`). ``None`` — the embedder never said where
    its state is — configures no root (L-10): ``ValueError``.

    Mutates ``roots`` in place. Persists a ``local/files/root-config``
    entity at ``system/config/local/files/{name}`` so a peer restart can
    rehydrate the mapping from the tree alone (the bootstrap flow the
    Go reference's ``Handler.Load`` implements; the Python build flow
    follows the same persistence layout).

    Raises ``ValueError`` on overlapping prefixes (spec §1.2 root-
    isolation rule), and on a prefix the handler's grant does not cover
    (LF-2): such a root is neither mounted nor persisted.
    """
    if own_state is None:
        raise ValueError(
            f"root {name!r}: this peer has not declared where its own state "
            f"is, so it configures no root (L-10)"
        )
    abs_root = os.path.abspath(filesystem_root)
    norm_prefix = _normalize_prefix(prefix)
    uncovered = root_prefix_uncovered(norm_prefix, emit_pathway.entity_tree.local_peer_id)
    if uncovered is not None:
        raise ValueError(f"root {name!r}: {uncovered}")

    for existing in roots.values():
        if existing.name == name:
            continue
        if norm_prefix.startswith(existing.prefix) or existing.prefix.startswith(
            norm_prefix
        ):
            raise ValueError(
                f"prefix {norm_prefix!r} overlaps with existing root "
                f"{existing.name!r} (prefix {existing.prefix!r})"
            )

    mapping = RootMapping(
        name=name,
        prefix=norm_prefix,
        filesystem_root=abs_root,
        read_only=read_only,
        exclude=list(exclude or []),
        include=list(include or []),
        publish_descriptors=publish_descriptors,
        own_state=own_state,
    )
    roots[name] = mapping

    config_data: dict = {
        "prefix": norm_prefix,
        "filesystem_root": abs_root,
    }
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
    "ROOT_CONFIG_PREFIX",
    "RootMapping",
    "add_root_mapping",
    "canonical_own_state",
    "file_admitted",
    "is_own_state",
    "find_root_mapping",
    "matches_exclude",
    "matches_include",
    "resolve_fs_path",
    "root_config_path",
]
