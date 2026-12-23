"""The disk-state record (EXTENSION-HOST-FILESYSTEM 0.5 §5.6 `[MUST]`), per root.

It is this peer's own state: local, never carried on a bound entity, never
bound under a root's prefix or any prefix a sync grant covers. A disk's state
is a fact about one peer's disk. It holds, at least: the root's identity
(§2.5); each pending reverse write — the path, the entity hash the tree holds
there, and what the disk held at that path when it became pending (absent, or
the content hash found); the last refusal (path, code, time); each name
collision (§8.5a); and each conflict, a file the reverse delete kept (§5.4).

**It is bounded, and a full record never evicts an entry**: a dropped pending
write reads as *no pending write*, the deletion the record exists to prevent.
At the bound the root reports the reason and stops recording.

**It is kept where the peer's own state is kept**: bound at
``system/config/host/filesystem/watch/{root}/disk-state``, beside the
watcher's state, under no root and under no sync grant — written straight to
the store, never through the emit cascade, so it is never an event anyone is
told of. It lasts exactly as long as the store does, so a restart over the
same store restores it: §2.5's identity is the one recorded when the owner
wrote the root's configuration, never re-taken at mount (HFS-15), and a
pending entry guards its path (A10-4).

**A pending write's writer is carried in memory, never in the record** (A10-4):
the writer's admission is the request's own and is not persisted, since
persisting it would arm standing authority from a record. A restored entry is
admitted for nobody and fails closed; its write lands when the path is written
again. The handler runs a write when the file's chunks are admitted for that
writer — on the content store's put, or on a binding at
``system/content/{hex}``, whoever stored them — an event, never a poll.

**What this peer saw on its own disk** (:attr:`DiskState.seen`) is in memory
too, as go keeps it: an enumeration unbinds a path only where the entity bound
there is the one this peer saw on its disk, so a startup scan unbinds nothing
(it cannot tell a file deleted while the peer was down from one whose
delivery had not landed), and a path a delivery has not reached is never read
as deleted.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from entity_core.storage.emit import EmitPathway

#: The host's bound on one root's record (§5.6: *"bounded by the host"*).
RECORD_BOUND = 4096

#: Where the record is bound, under the watcher's subtree (§2.6).
_RECORD_LEAF = "/disk-state"
#: Its form is the implementation's (§5.6); go binds the same leaf as one.
RECORD_TYPE = "primitive/any"

Identity = tuple[int, int, int]


@dataclass
class PendingWrite:
    """A reverse write that has not landed."""

    path: str
    entity_hash: bytes
    #: What the disk held at the path when the write became pending: ``None``
    #: for absent, else the content hash found (at the entity's chunking).
    disk_held: bytes | None
    #: ``"bytes"`` — waiting for its chunks to be admitted for its writer —
    #: or ``"refused"`` — the filesystem refused the write.
    reason: str
    #: The writer's admission, in memory only (A10-4). ``None`` fails closed.
    admit: Callable[[bytes], Any] | None = None
    #: The entity, so the handler can run the write when the signal comes.
    entity: Any = None


@dataclass
class Refusal:
    path: str
    code: str
    at: float


@dataclass
class DiskState:
    """One root's record."""

    #: §2.5: ``(f_fsid, st_dev, st_ino)`` of the root directory, or ``None``
    #: where the platform gives none.
    identity: Identity | None = None
    pending: dict[str, PendingWrite] = field(default_factory=dict)
    last_refusal: Refusal | None = None
    #: §8.5a: a bound name two disk entries hold — the disk names, the one
    #: the name is bound for first. Across restarts this decides, never a new
    #: walk's order.
    collisions: dict[str, list[str]] = field(default_factory=dict)
    #: §5.4 / §5.6's last bullet: a path whose file the reverse delete kept,
    #: or whose disk changed while a delivery was pending, and why. Both
    #: versions stay (the tree's, by its history; the disk's, in place).
    conflicts: dict[str, str] = field(default_factory=dict)
    #: §8.5a: a disk name that is not UTF-8, so is bound under none — its
    #: path, as the disk's bytes, hex.
    not_utf8: set[str] = field(default_factory=set)
    #: Set when the record reached its bound; the root stops recording.
    full: bool = False
    #: The entity this peer saw on its own disk at each path. In memory only
    #: (module docstring).
    seen: dict[str, bytes] = field(default_factory=dict)
    _lock: threading.RLock = field(default_factory=threading.RLock, repr=False)
    #: Where the record is saved; ``None`` keeps it in memory.
    _sink: Callable[[dict[str, Any]], None] | None = field(default=None, repr=False)

    def _room(self) -> bool:
        size = (
            len(self.pending) + len(self.collisions) + len(self.conflicts)
            + len(self.not_utf8)
        )
        if size >= RECORD_BOUND:
            self.full = True
            return False
        return True

    def _save(self) -> None:
        if self._sink is not None:
            self._sink(self.to_record())

    def record_identity(self, identity: Identity | None) -> None:
        with self._lock:
            self.identity = identity
            self._save()

    def record_pending(self, entry: PendingWrite) -> None:
        with self._lock:
            if entry.path in self.pending or self._room():
                self.pending[entry.path] = entry
            self._save()

    def clear_pending(self, path: str) -> None:
        with self._lock:
            if self.pending.pop(path, None) is not None:
                self._save()

    def pending_entries(self) -> list[PendingWrite]:
        with self._lock:
            return list(self.pending.values())

    def record_refusal(self, path: str, code: str) -> None:
        with self._lock:
            self.last_refusal = Refusal(path, code, time.time())
            self._save()

    def record_conflict(self, path: str, reason: str) -> None:
        with self._lock:
            if self.conflicts.get(path) == reason:
                return
            if path in self.conflicts or self._room():
                self.conflicts[path] = reason
            self._save()

    def record_collision(self, path: str, disk_names: list[str]) -> None:
        with self._lock:
            if self.collisions.get(path) == list(disk_names):
                return
            if path in self.collisions or self._room():
                self.collisions[path] = list(disk_names)
            self._save()

    def record_not_utf8(self, disk_path: bytes) -> None:
        key = bytes(disk_path).hex()
        with self._lock:
            if key in self.not_utf8:
                return
            if self._room():
                self.not_utf8.add(key)
            self._save()

    def saw(self, path: str, entity_hash: bytes) -> None:
        """This peer's disk holds the entity ``entity_hash`` at ``path``."""
        with self._lock:
            self.seen[path] = bytes(entity_hash)

    def forget(self, path: str) -> None:
        with self._lock:
            self.seen.pop(path, None)

    def seen_as(self, path: str) -> bytes | None:
        with self._lock:
            return self.seen.get(path)

    # ------------------------------------------------------------------
    # The persisted form
    # ------------------------------------------------------------------

    def to_record(self) -> dict[str, Any]:
        """The record as it is bound: everything §5.6 lists, never a writer's
        admission, never what this peer saw."""
        with self._lock:
            out: dict[str, Any] = {}
            if self.identity is not None:
                out["root_identity"] = list(self.identity)
            if self.pending:
                out["pending"] = [
                    {
                        "path": p.path,
                        "entity": bytes(p.entity_hash),
                        "reason": p.reason,
                        **({"disk_held": bytes(p.disk_held)} if p.disk_held is not None else {}),
                    }
                    for p in sorted(self.pending.values(), key=lambda p: p.path)
                ]
            if self.last_refusal is not None:
                r = self.last_refusal
                out["last_refusal"] = {"path": r.path, "code": r.code, "at": int(r.at * 1000)}
            if self.collisions:
                out["collisions"] = {k: list(v) for k, v in sorted(self.collisions.items())}
            if self.conflicts:
                out["conflicts"] = dict(sorted(self.conflicts.items()))
            if self.not_utf8:
                out["not_utf8"] = sorted(self.not_utf8)
            if self.full:
                out["full"] = True
            return out

    def restore(self, record: dict[str, Any]) -> None:
        """Load a bound record. A pending entry comes back admitted for nobody
        (A10-4): it guards its path and fails closed."""
        with self._lock:
            ident = record.get("root_identity")
            if isinstance(ident, list) and len(ident) == 3 and all(isinstance(x, int) for x in ident):
                self.identity = (ident[0], ident[1], ident[2])
            for p in record.get("pending") or []:
                if not isinstance(p, dict) or not isinstance(p.get("path"), str):
                    continue
                entity = p.get("entity")
                if not isinstance(entity, (bytes, bytearray)):
                    continue
                held = p.get("disk_held")
                self.pending[p["path"]] = PendingWrite(
                    path=p["path"], entity_hash=bytes(entity),
                    disk_held=bytes(held) if isinstance(held, (bytes, bytearray)) else None,
                    reason=p.get("reason") if p.get("reason") in ("bytes", "refused") else "bytes",
                )
            r = record.get("last_refusal")
            if isinstance(r, dict) and isinstance(r.get("path"), str):
                self.last_refusal = Refusal(r["path"], str(r.get("code", "")), int(r.get("at", 0)) / 1000)
            for k, v in (record.get("collisions") or {}).items():
                if isinstance(k, str) and isinstance(v, list):
                    self.collisions[k] = [str(x) for x in v]
            for k, v in (record.get("conflicts") or {}).items():
                if isinstance(k, str):
                    self.conflicts[k] = str(v)
            self.not_utf8.update(str(x) for x in record.get("not_utf8") or [])
            self.full = bool(record.get("full", False))

    def attach(self, sink: Callable[[dict[str, Any]], None] | None) -> None:
        """Save every later change through ``sink``."""
        with self._lock:
            self._sink = sink


def record_path(root_name: str) -> str:
    from entity_handlers.host_filesystem.config import WATCH_CONFIG_PREFIX

    return f"{WATCH_CONFIG_PREFIX}{root_name}{_RECORD_LEAF}"


def load_record(pathway: EmitPathway, root_name: str) -> dict[str, Any] | None:
    """The record bound for ``root_name``, or ``None``."""
    tree = pathway.entity_tree
    h = tree.get(tree.normalize_uri(record_path(root_name)))
    entity = pathway.content_store.get(h) if h is not None else None
    if entity is None or entity.type != RECORD_TYPE or not isinstance(entity.data, dict):
        return None
    return entity.data


def record_sink(pathway: EmitPathway, root_name: str) -> Callable[[dict[str, Any]], None]:
    """Bind the record straight to the store (no cascade: it is no event
    anyone is told of), and only when it changed."""
    from entity_core.protocol.entity import Entity

    tree = pathway.entity_tree
    uri = tree.normalize_uri(record_path(root_name))
    lock = threading.Lock()

    def sink(record: dict[str, Any]) -> None:
        entity = Entity(type=RECORD_TYPE, data=record)
        with lock:
            h = entity.compute_hash()
            if tree.get(uri) == h:
                return
            pathway.content_store.put(entity)
            tree.set(uri, h)

    return sink


def root_identity(filesystem_root: str) -> Identity | None:
    """§2.5 *(informative)*: ``statfs``'s ``f_fsid`` with the root
    directory's device and inode — the same after the same filesystem is
    mounted again, different for any other directory. ``None`` where the
    root cannot be stat'ed."""
    try:
        st = os.stat(filesystem_root)
        fsid = getattr(os.statvfs(filesystem_root), "f_fsid", 0)
    except OSError:
        return None
    return int(fsid), int(st.st_dev), int(st.st_ino)


def identity_changed(state: DiskState, filesystem_root: str) -> bool:
    """§6.4: is the directory at the root's path another one than recorded?
    A root that cannot be stat'ed is no identity at all, and is left to the
    walk, which reports it (an absent root is not an empty one). None
    recorded yet records this one."""
    current = root_identity(filesystem_root)
    if current is None:
        return False
    if state.identity is None:
        state.record_identity(current)
        return False
    return current != state.identity


__all__ = [
    "RECORD_BOUND",
    "RECORD_TYPE",
    "DiskState",
    "PendingWrite",
    "Refusal",
    "identity_changed",
    "load_record",
    "record_path",
    "record_sink",
    "root_identity",
]
