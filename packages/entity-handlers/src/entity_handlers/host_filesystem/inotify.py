"""Linux inotify, through ``ctypes`` — the platform-native notification API
EXTENSION-HOST-FILESYSTEM §6.2 names, with no new dependency.

§10.1 `[MUST]`: *a `watch` that returns success but does not propagate
on-disk edits is non-conformant; an implementation without a watcher omits
`watch` from the manifest.* :func:`inotify_available` is what decides that, so
on a platform with no inotify (macOS, Windows) the manifest omits `watch` and
a caller gets §10.1's ``501 unsupported_operation``.

This module imports nothing from the package, so the manifest can ask it.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import struct
import sys
from dataclasses import dataclass

IN_MODIFY = 0x00000002
IN_ATTRIB = 0x00000004
IN_CLOSE_WRITE = 0x00000008
IN_MOVED_FROM = 0x00000040
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_DELETE = 0x00000200
IN_DELETE_SELF = 0x00000400
IN_MOVE_SELF = 0x00000800
IN_UNMOUNT = 0x00002000
#: §10.2: the kernel discarded events it will not re-emit.
IN_Q_OVERFLOW = 0x00004000
IN_IGNORED = 0x00008000
IN_ONLYDIR = 0x01000000
IN_DONT_FOLLOW = 0x02000000
IN_EXCL_UNLINK = 0x04000000
IN_ISDIR = 0x40000000

#: What a watched directory reports. ``IN_ATTRIB`` is the executable flag
#: changing (FILES A14-3: *a change to the flag alone IS a write*); a touch
#: comes with it and writes nothing (§6.2). A link is never followed.
WATCH_MASK = (
    IN_MODIFY | IN_ATTRIB | IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO
    | IN_CREATE | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF | IN_UNMOUNT
    | IN_ONLYDIR | IN_DONT_FOLLOW | IN_EXCL_UNLINK
)

_EVENT = struct.Struct("iIII")  # wd, mask, cookie, len — then len bytes of name


@dataclass(frozen=True)
class InotifyEvent:
    wd: int
    mask: int
    cookie: int
    #: The entry's name within the watched directory, as the disk holds it;
    #: empty for an event on the directory itself.
    name: bytes


_libc = None
_available: bool | None = None


def _load():
    global _libc, _available
    if _available is not None:
        return _libc
    _available = False
    if not sys.platform.startswith("linux"):
        return None
    try:
        libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
        libc.inotify_init1.argtypes = [ctypes.c_int]
        libc.inotify_init1.restype = ctypes.c_int
        libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        libc.inotify_add_watch.restype = ctypes.c_int
        libc.inotify_rm_watch.argtypes = [ctypes.c_int, ctypes.c_int]
        libc.inotify_rm_watch.restype = ctypes.c_int
    except (OSError, AttributeError):
        return None
    _libc = libc
    _available = True
    return libc


def inotify_available() -> bool:
    """Whether this host has a platform-native watcher py can drive."""
    _load()
    return bool(_available)


def parse_events(buf: bytes) -> list[InotifyEvent]:
    """The events in one ``read(2)`` of an inotify descriptor."""
    out: list[InotifyEvent] = []
    off = 0
    while off + _EVENT.size <= len(buf):
        wd, mask, cookie, length = _EVENT.unpack_from(buf, off)
        off += _EVENT.size
        name = buf[off:off + length].rstrip(b"\0")
        off += length
        out.append(InotifyEvent(wd, mask, cookie, name))
    return out


class Inotify:
    """One inotify instance: non-blocking, close-on-exec."""

    def __init__(self) -> None:
        libc = _load()
        if libc is None:
            raise OSError("inotify is not available on this platform")
        self._libc = libc
        fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if fd < 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))
        self.fd = fd

    def add(self, path: bytes, mask: int = WATCH_MASK) -> int:
        """Watch the directory ``path``; its watch descriptor. ``OSError``
        carries the kernel's answer (``EACCES``, ``ENOENT``, ``ENOTDIR``,
        ``ENOSPC`` at the host's watch limit)."""
        wd = self._libc.inotify_add_watch(self.fd, path, mask)
        if wd < 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), os.fsdecode(path))
        return wd

    def remove(self, wd: int) -> None:
        self._libc.inotify_rm_watch(self.fd, wd)

    def read(self) -> list[InotifyEvent]:
        """Every event queued now; ``[]`` when none is."""
        out: list[InotifyEvent] = []
        while True:
            try:
                buf = os.read(self.fd, 64 * 1024)
            except BlockingIOError:
                return out
            if not buf:
                return out
            out.extend(parse_events(buf))

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1


__all__ = [
    "IN_ATTRIB",
    "IN_CLOSE_WRITE",
    "IN_CREATE",
    "IN_DELETE",
    "IN_DELETE_SELF",
    "IN_IGNORED",
    "IN_ISDIR",
    "IN_MODIFY",
    "IN_MOVED_FROM",
    "IN_MOVED_TO",
    "IN_MOVE_SELF",
    "IN_Q_OVERFLOW",
    "IN_UNMOUNT",
    "Inotify",
    "InotifyEvent",
    "WATCH_MASK",
    "inotify_available",
    "parse_events",
]
