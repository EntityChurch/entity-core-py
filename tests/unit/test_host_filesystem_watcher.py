"""EXTENSION-HOST-FILESYSTEM 0.5's watcher (§6) and ``watch`` (§4.5).

Rows: §10.5 V2 (a disk edit reaches the tree within the window), HFS-8's
resolution, HFS-9 (an absent or unreadable root unbinds nothing; an empty one
of the recorded identity is held), HFS-13 (unchanged bytes write nothing),
HFS-14 (an overflow's rescan unbinds what is gone), HFS-15 (another directory
at the root's path binds and unbinds nothing, and ``watch`` is ``409``),
HFS-16 and HFS-20 (the hold, and its release by name), HFS-17 (a walk that
fails partway unbinds nothing); §5.6's pending guard and its record across a
restart; §8.5a's names in a walk.

⛔ py had no watcher: ``watch`` was omitted from the manifest (§10.1), so
a disk edit reached the tree only through a ``read``.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import os
from pathlib import Path

import pytest

from entity_core.peer.extensions import ExtensionContext
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import ChangeKind, EmitContext
from entity_handlers.content.chunking import build_blob
from entity_handlers.host_filesystem import HostFilesystemExtension
from entity_handlers.host_filesystem.disk_state import PendingWrite, load_record
from entity_handlers.host_filesystem.inotify import (
    IN_Q_OVERFLOW,
    InotifyEvent,
    inotify_available,
    parse_events,
)
from entity_handlers.host_filesystem.types import TYPE_BUNDLE_FILE
from entity_handlers.host_filesystem.watcher import (
    CREATED,
    DELETED,
    UPDATED,
    coalesce,
    read_watch_state,
    watch_state_path,
)
from tests.unit.test_host_filesystem_handler import _exec, _make_env

pytestmark = pytest.mark.skipif(
    not inotify_available(), reason="no platform-native watcher on this host (§10.1)",
)

WINDOW_MS = 40


@contextlib.contextmanager
def _shut(path, monkeypatch):
    """Make a directory unreadable: mode 000, and — where the euid is 0, as
    in `make test`'s container, and the mode binds nothing — the kernel's
    answer to a listing of it injected, so the row runs everywhere rather
    than skipping where it is gated."""
    path = os.path.normpath(os.fsencode(path))
    os.chmod(path, 0o000)
    if os.geteuid() == 0:
        real = os.listdir

        def listdir(p=b"."):
            if os.path.normpath(os.fsencode(p)) == path:
                raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), os.fsdecode(p))
            return real(p)

        monkeypatch.setattr(os, "listdir", listdir)
    try:
        yield
    finally:
        monkeypatch.undo()
        os.chmod(path, 0o700)


async def _until(predicate, timeout: float = 5.0) -> bool:
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        if predicate():
            return True
        await asyncio.sleep(0.02)
    return predicate()


async def _watch(env, action: str = "start", *, root: str = "shared", **params) -> dict:
    data = {"action": action, **params}
    if action == "start":
        data.setdefault("debounce_ms", WINDOW_MS)
    return await _exec(env, "watch", target=f"host/filesystem/{root}", params=data)


def _bound(env, name: str) -> bytes | None:
    tree = env.pathway.entity_tree
    return tree.get(tree.normalize_uri(f"{env.prefix}{name}"))


def _state(env) -> dict:
    return read_watch_state(env.pathway, "shared") or {}


def _record(env):
    return env.extension.roots["shared"].state


def _watcher(env):
    return env.extension.watchers["shared"]


def _code(resp: dict) -> tuple[int, str | None]:
    data = (resp.get("result") or {}).get("data") or {}
    return resp["status"], data.get("code")


def _confirm(env, hold: str) -> None:
    """The owner writes ``confirm_hold`` (§6.4)."""
    data = dict(_state(env))
    data["confirm_hold"] = hold
    env.pathway.emit(
        watch_state_path("shared"),
        Entity(type="host/filesystem/watcher-config", data=data), EmitContext.bootstrap(),
    )


async def _rescan(env) -> None:
    await _watcher(env).rescan()


def _deaf(w) -> None:
    """The watcher reads no more events: only a rescan reaches it, so a
    deletion is evidence by enumeration, never by event."""
    w._loop.remove_reader(w._ino.fd)


def _files(env, *names: str) -> None:
    for name in names:
        p = Path(env.fs_root) / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(f"{name}\n".encode())


# -----------------------------------------------------------------------------
# The pieces
# -----------------------------------------------------------------------------


def test_coalesce_is_6_3s_table():
    assert coalesce(CREATED, UPDATED) == CREATED
    assert coalesce(CREATED, DELETED) is None
    assert coalesce(UPDATED, UPDATED) == UPDATED
    assert coalesce(UPDATED, DELETED) == DELETED
    assert coalesce(DELETED, CREATED) == UPDATED


def test_parse_events_reads_names_and_padding():
    import struct
    name = b"a.txt\0\0\0"
    buf = struct.pack("iIII", 3, 0x100, 0, len(name)) + name + struct.pack("iIII", 4, IN_Q_OVERFLOW, 0, 0)
    events = parse_events(buf)
    assert events == [InotifyEvent(3, 0x100, 0, b"a.txt"), InotifyEvent(4, IN_Q_OVERFLOW, 0, b"")]


# -----------------------------------------------------------------------------
# §4.5 and §10.5 V2
# -----------------------------------------------------------------------------


def test_v2_a_file_on_disk_before_the_watch_and_one_after_reach_the_tree(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        _files(env, "before.txt", "sub/deep.txt")
        resp = await _watch(env)
        assert resp["status"] == 200, resp
        assert resp["result"]["data"]["status"] == "active"
        assert resp["result"]["data"]["debounce_ms"] == WINDOW_MS
        # §4.5: "active" only after the initial scan — the files are bound.
        assert _bound(env, "before.txt") is not None
        assert _bound(env, "sub/deep.txt") is not None
        bound = env.pathway.content_store.get(_bound(env, "before.txt"))
        assert bound.type == TYPE_BUNDLE_FILE
        assert bound.data["content"] == build_blob(b"before.txt\n").blob_hash
        (Path(env.fs_root) / "after.txt").write_bytes(b"written directly to disk\n")
        assert await _until(lambda: _bound(env, "after.txt") is not None), "V2: not propagated"
        # A new directory's files, and a file written into it after.
        (Path(env.fs_root) / "new").mkdir()
        (Path(env.fs_root) / "new" / "f.txt").write_bytes(b"f\n")
        assert await _until(lambda: _bound(env, "new/f.txt") is not None)
        await _watch(env, "stop")
    asyncio.run(go())


def test_a_disk_edit_rebinds_and_a_disk_deletion_unbinds(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        _files(env, "a.txt", "b.txt", "c.txt")
        await _watch(env)
        first = _bound(env, "a.txt")
        (Path(env.fs_root) / "a.txt").write_bytes(b"edited\n")
        assert await _until(lambda: _bound(env, "a.txt") not in (None, first))
        # A deletion observed as an event is its own evidence: not held.
        (Path(env.fs_root) / "b.txt").unlink()
        assert await _until(lambda: _bound(env, "b.txt") is None)
        assert _state(env)["status"] == "active"
        await _watch(env, "stop")
    asyncio.run(go())


def test_watch_names_exactly_one_configured_root(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        assert _code(await _exec(env, "watch", target="host/filesystem/shared/sub", params={})) == (400, "invalid_request")
        assert _code(await _exec(env, "watch", target="host/filesystem/x/y", params={})) == (400, "invalid_request")
        # §4.0 resolves first: a pattern target is its own 400.
        assert _code(await _exec(env, "watch", target="host/filesystem/", params={})) == (400, "malformed_resource")
        assert _code(await _watch(env, root="nope")) == (404, "root_mapping_not_found")
        assert _code(await _watch(env, "stop")) == (404, "watcher_not_found")
        assert _code(await _watch(env, "pause")) == (400, "invalid_params")
        assert _code(await _watch(env, debounce_ms=-1)) == (400, "invalid_params")
        assert (await _watch(env))["status"] == 200
        resp = await _watch(env, "stop")
        assert resp["status"] == 200 and resp["result"]["data"]["status"] == "stopped"
        assert "shared" not in env.extension.watchers
        # Stopped means stopped: a disk edit no longer reaches the tree.
        (Path(env.fs_root) / "late.txt").write_bytes(b"x")
        await asyncio.sleep(WINDOW_MS / 1000 * 4)
        assert _bound(env, "late.txt") is None
    asyncio.run(go())


def test_the_handlers_writes_keep_the_owners_fields(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        await _watch(env)
        data = dict(_state(env))
        data["max_unbind_fraction"] = 0.9
        env.pathway.emit(
            watch_state_path("shared"),
            Entity(type="host/filesystem/watcher-config", data=data), EmitContext.bootstrap(),
        )
        await _watch(env, "stop")
        await _watch(env)
        assert _state(env)["max_unbind_fraction"] == 0.9
        await _watch(env, "stop")
    asyncio.run(go())


# -----------------------------------------------------------------------------
# HFS-13: unchanged bytes are not a write
# -----------------------------------------------------------------------------


def test_hfs_13_a_rewrite_of_unchanged_bytes_writes_nothing_to_the_tree(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        _files(env, "same.txt")
        await _watch(env)
        writes: list = []

        class _Count:
            async def on_change(self, event):
                if event.uri.endswith("/same.txt"):
                    writes.append(event)

        env.pathway.subscribe("*", _Count())
        disk = Path(env.fs_root) / "same.txt"
        disk.write_bytes(disk.read_bytes())  # same bytes, new time
        os.utime(disk)
        await asyncio.sleep(WINDOW_MS / 1000 * 5)
        await _watcher(env).flush()
        assert writes == [], "an unchanged entry was rebound"
        await _watch(env, "stop")
    asyncio.run(go())


# -----------------------------------------------------------------------------
# HFS-9, HFS-14, HFS-15, HFS-16, HFS-17, HFS-20: the unbind rules (§6.4)
# -----------------------------------------------------------------------------


def test_hfs_9_an_absent_root_unbinds_nothing_and_reports_error(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        _files(env, "a.txt", "b.txt")
        await _watch(env)
        await _watch(env, "stop")
        os.rename(env.fs_root, env.fs_root + ".away")
        resp = await _watch(env)
        assert resp["status"] in (403, 500), resp
        assert _state(env)["status"] == "error"
        assert _bound(env, "a.txt") is not None and _bound(env, "b.txt") is not None
        assert "shared" not in env.extension.watchers
    asyncio.run(go())


def test_hfs_9_control_an_empty_root_of_the_recorded_identity_is_held(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        _files(env, "a.txt", "b.txt")
        await _watch(env)
        await _watch(env, "stop")
        for p in Path(env.fs_root).iterdir():
            p.unlink()
        resp = await _watch(env)
        assert resp["status"] == 200, resp
        state = resp["result"]["data"]
        assert state["status"] == "held" and state["held_unbinds"] == 2 and state["hold"]
        assert _bound(env, "a.txt") is not None, "a mass unbind waits for the owner"
        await _watch(env, "stop")
    asyncio.run(go())


def test_hfs_9_a_root_that_becomes_unreadable_unbinds_nothing(tmp_path, monkeypatch):
    async def go():
        env = _make_env(tmp_path)
        _files(env, "a.txt", "b.txt", "c.txt")
        await _watch(env)
        with _shut(env.fs_root, monkeypatch):
            await _rescan(env)
            assert _state(env)["status"] == "error"
            assert all(_bound(env, n) is not None for n in ("a.txt", "b.txt", "c.txt"))
        await _watch(env, "stop")
    asyncio.run(go())


def test_hfs_14_an_overflow_rescan_unbinds_a_file_whose_deletion_was_dropped(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        _files(env, "a.txt", "b.txt", "c.txt")
        await _watch(env)
        w = _watcher(env)
        (Path(env.fs_root) / "a.txt").unlink()
        w._ino.read()  # the kernel dropped the event: nothing reached the loop
        w._dispatch(InotifyEvent(-1, IN_Q_OVERFLOW, 0, b""))
        assert await _until(lambda: _bound(env, "a.txt") is None), "the rescan did not reconcile"
        assert _bound(env, "b.txt") is not None
        assert _state(env)["status"] == "active"
        await _watch(env, "stop")
    asyncio.run(go())


def test_hfs_14_control_a_root_unreadable_during_the_rescan_unbinds_nothing(tmp_path, monkeypatch):
    async def go():
        env = _make_env(tmp_path)
        _files(env, "a.txt", "b.txt", "c.txt")
        await _watch(env)
        w = _watcher(env)
        (Path(env.fs_root) / "a.txt").unlink()
        w._ino.read()
        with _shut(env.fs_root, monkeypatch):
            await w.rescan()
            assert _bound(env, "a.txt") is not None
            assert _state(env)["status"] == "error"
        await _watch(env, "stop")
    asyncio.run(go())


def test_hfs_15_another_directory_at_the_roots_path_binds_and_unbinds_nothing(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        _files(env, "a.txt", "b.txt")
        await _watch(env)
        os.rename(env.fs_root, env.fs_root + ".away")
        os.mkdir(env.fs_root)
        (Path(env.fs_root) / "stranger.txt").write_bytes(b"not ours\n")
        await _rescan(env)
        state = _state(env)
        assert state["status"] == "error" and state["error_message"] == "root_identity_changed"
        assert _bound(env, "a.txt") is not None and _bound(env, "stranger.txt") is None
        assert _code(await _watch(env)) == (409, "conflict")
        # Control: the original renamed back resumes with nothing unbound.
        (Path(env.fs_root) / "stranger.txt").unlink()
        os.rmdir(env.fs_root)
        os.rename(env.fs_root + ".away", env.fs_root)
        resp = await _watch(env)
        assert resp["status"] == 200 and resp["result"]["data"]["status"] == "active", resp
        assert _bound(env, "a.txt") is not None and _bound(env, "b.txt") is not None
        await _watch(env, "stop")
    asyncio.run(go())


def test_hfs_15_across_a_restart_the_recorded_identity_decides(tmp_path):
    """⛔ The identity was re-taken at mount, so a directory replaced while the
    peer was down was read as the root (§2.5 *recorded when the owner writes
    the configuration*)."""
    async def go():
        env = _make_env(tmp_path)
        _files(env, "a.txt")
        await _watch(env)
        await _watch(env, "stop")
        env.extension.shutdown()
        os.rename(env.fs_root, env.fs_root + ".away")
        os.mkdir(env.fs_root)
        restarted = HostFilesystemExtension()
        restarted.initialize(ExtensionContext(keypair=env.keypair, emit_pathway=env.pathway))
        restarted.declare_own_state([])
        env.extension = restarted
        env.handler_fn = restarted.handler()
        assert _code(await _watch(env)) == (409, "conflict")
        assert _bound(env, "a.txt") is not None
    asyncio.run(go())


def test_a_rescan_never_unbinds_an_entry_this_peer_never_saw_on_its_disk(tmp_path):
    """§5.6 as go reads it: absence is evidence only against the entity this
    peer saw on its disk. An entry a delivery bound that never reached the
    disk — here a read-only root, which the reverse write never writes — is
    not a deletion, and unbinding it would send one to every replica."""
    async def go():
        env = _make_env(tmp_path)
        _files(env, "a.txt", "b.txt", "c.txt")
        await _watch(env)
        env.extension.roots["shared"].read_only = True
        theirs = Entity(type=TYPE_BUNDLE_FILE, data={"content": build_blob(b"theirs").blob_hash})
        env.pathway.emit(f"{env.prefix}theirs.txt", theirs, EmitContext.bootstrap())
        await asyncio.sleep(0.05)
        assert not (Path(env.fs_root) / "theirs.txt").exists()
        await _rescan(env)
        assert _bound(env, "theirs.txt") == theirs.compute_hash()
        assert _state(env)["status"] == "active"
        await _watch(env, "stop")
    asyncio.run(go())


def test_hfs_16_a_mass_unbind_is_held_and_released_by_its_name(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        _files(env, "a.txt", "b.txt")
        await _watch(env)
        w = _watcher(env)
        w.close()  # the deletions are not observed one at a time
        env.extension.watchers.pop("shared")
        for p in Path(env.fs_root).iterdir():
            p.unlink()
        resp = await _watch(env)
        first = resp["result"]["data"]["hold"]
        assert resp["result"]["data"]["status"] == "held"
        _confirm(env, "not-the-hold")
        await asyncio.sleep(0.05)
        assert _bound(env, "a.txt") is not None, "a confirm naming another value releases nothing"
        _confirm(env, first)
        assert await _until(lambda: _bound(env, "a.txt") is None and _bound(env, "b.txt") is None)
        state = _state(env)
        assert state["status"] == "active"
        assert "confirm_hold" not in state and "hold" not in state
        # A second hold of the same count needs its own confirmation.
        _files(env, "c.txt", "d.txt")
        assert await _until(lambda: _bound(env, "d.txt") is not None)
        w = _watcher(env)
        w.close()
        env.extension.watchers.pop("shared")
        for p in Path(env.fs_root).iterdir():
            p.unlink()
        resp = await _watch(env)
        second = resp["result"]["data"]["hold"]
        assert second != first and resp["result"]["data"]["held_unbinds"] == 2
        _confirm(env, first)
        await asyncio.sleep(0.05)
        assert _bound(env, "c.txt") is not None
        await _watch(env, "stop")
    asyncio.run(go())


def test_hfs_17_a_rescan_whose_walk_fails_partway_unbinds_nothing(tmp_path, monkeypatch):
    async def go():
        env = _make_env(tmp_path)
        _files(env, "a.txt", "b.txt", "c.txt", "d.txt", "shut/s.txt")
        await _watch(env)
        w = _watcher(env)
        (Path(env.fs_root) / "a.txt").unlink()
        w._ino.read()
        with _shut(Path(env.fs_root) / "shut", monkeypatch):
            await w.rescan()
            assert _bound(env, "a.txt") is not None, "an incomplete walk unbound"
            assert _state(env)["status"] == "error"
            assert _record(env).last_refusal is not None
        await _watch(env, "stop")
    asyncio.run(go())


def test_hfs_20_a_held_root_rescanned_unchanged_keeps_its_hold(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        _files(env, "a.txt", "b.txt")
        await _watch(env)
        w = _watcher(env)
        _deaf(w)  # no events from here: only rescans
        for p in Path(env.fs_root).iterdir():
            p.unlink()
        await _rescan(env)
        hold = _state(env)["hold"]
        await _rescan(env)
        assert _state(env)["hold"] == hold, "the same set is the same hold"
        _confirm(env, hold)
        assert await _until(lambda: _bound(env, "a.txt") is None)
        w.close()
        env.extension.watchers.pop("shared")
    asyncio.run(go())


def test_hfs_20_control_a_held_path_rebound_is_a_new_hold_and_nothing_unbinds(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        _files(env, "a.txt", "b.txt", "c.txt")
        await _watch(env)
        w = _watcher(env)
        _deaf(w)
        for p in Path(env.fs_root).iterdir():
            p.unlink()
        await _rescan(env)
        hold = _state(env)["hold"]
        # Another peer rebinds a.txt to another entity between the rescans.
        other = Entity(type=TYPE_BUNDLE_FILE, data={"content": build_blob(b"theirs").blob_hash})
        env.pathway.emit(f"{env.prefix}a.txt", other, EmitContext.bootstrap())
        _confirm(env, hold)
        await asyncio.sleep(0.05)
        assert _bound(env, "b.txt") is not None, "a changed set released"
        await _rescan(env)
        state = _state(env)
        assert state["hold"] != hold and "confirm_hold" not in state
        assert _bound(env, "a.txt") == other.compute_hash()
        assert _bound(env, "b.txt") is not None
        w.close()
        env.extension.watchers.pop("shared")
    asyncio.run(go())


# -----------------------------------------------------------------------------
# §5.6: the pending guard, and the record across a restart
# -----------------------------------------------------------------------------


def test_a_path_whose_delivery_is_pending_is_not_a_local_change(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        _files(env, "p.txt")
        await _watch(env)
        disk = Path(env.fs_root) / "p.txt"
        incoming = Entity(type=TYPE_BUNDLE_FILE, data={"content": build_blob(b"not here yet").blob_hash})
        env.pathway.emit(f"{env.prefix}p.txt", incoming, EmitContext.bootstrap())
        state = _record(env)
        state.record_pending(PendingWrite(
            path=f"{env.prefix}p.txt", entity_hash=incoming.compute_hash(),
            disk_held=build_blob(disk.read_bytes()).blob_hash, reason="bytes",
        ))
        os.utime(disk)  # an event, the disk unchanged
        await asyncio.sleep(WINDOW_MS / 1000 * 4)
        await _watcher(env).flush()
        assert _bound(env, "p.txt") == incoming.compute_hash(), "the old file was re-indexed"
        # The disk changes while the delivery is pending: a conflict, both kept.
        disk.write_bytes(b"edited here meanwhile\n")
        assert await _until(lambda: f"{env.prefix}p.txt" in state.conflicts)
        assert _bound(env, "p.txt") == incoming.compute_hash()
        await _watch(env, "stop")
    asyncio.run(go())


def test_the_record_survives_a_restart_and_a_restored_pending_entry_guards(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        _files(env, "p.txt")
        disk = Path(env.fs_root) / "p.txt"
        incoming = Entity(type=TYPE_BUNDLE_FILE, data={"content": build_blob(b"pending").blob_hash})
        env.pathway.emit(f"{env.prefix}p.txt", incoming, EmitContext.bootstrap())
        _record(env).record_pending(PendingWrite(
            path=f"{env.prefix}p.txt", entity_hash=incoming.compute_hash(),
            disk_held=build_blob(disk.read_bytes()).blob_hash, reason="bytes",
        ))
        _record(env).record_refusal(f"{env.prefix}q.txt", "filesystem_refused")
        record = load_record(env.pathway, "shared")
        assert record["pending"][0]["path"] == f"{env.prefix}p.txt"
        assert "admit" not in record["pending"][0], "a writer's admission is never persisted"
        identity = _record(env).identity
        env.extension.shutdown()
        restarted = HostFilesystemExtension()
        restarted.initialize(ExtensionContext(keypair=env.keypair, emit_pathway=env.pathway))
        restarted.declare_own_state([])
        env.extension, env.handler_fn = restarted, restarted.handler()
        state = _record(env)
        assert state.identity == identity
        entry = state.pending[f"{env.prefix}p.txt"]
        assert entry.admit is None, "restored admitted for nobody (A10-4)"
        assert state.last_refusal.code == "filesystem_refused"
        await _watch(env)
        assert _bound(env, "p.txt") == incoming.compute_hash(), "the restored entry did not guard"
        await _watch(env, "stop")
    asyncio.run(go())


def test_a_refused_write_is_not_retried_by_bytes_arriving(tmp_path):
    """§5.3: *never in a loop*. A content put woke every pending write, the
    refused ones too."""
    from entity_core.storage.content_store import ContentStoreEvent
    from entity_handlers.host_filesystem import reverse as reverse_mod

    env = _make_env(tmp_path)
    calls: list = []
    real = reverse_mod._reverse_write
    reverse_mod._reverse_write = lambda *a, **k: calls.append(a)
    try:
        entity = Entity(type=TYPE_BUNDLE_FILE, data={"content": build_blob(b"x").blob_hash})
        env.pathway.emit(f"{env.prefix}r.txt", entity, EmitContext.bootstrap())
        _record(env).record_pending(PendingWrite(
            path=f"{env.prefix}r.txt", entity_hash=entity.compute_hash(), disk_held=None,
            reason="refused", admit=lambda h: None, entity=entity,
        ))
        chunk = build_blob(b"y").chunks[0]
        env.extension.on_content_stored(ContentStoreEvent(hash=chunk.compute_hash(), entity=chunk))
        reverse_mod.run_pending(env.extension)
        assert calls == []
        reverse_mod.run_pending(env.extension, refused=True)
        assert len(calls) == 1, "the watcher's start retries it"
    finally:
        reverse_mod._reverse_write = real


def test_a_running_watcher_resumes_after_a_restart(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        await _watch(env)
        env.extension.shutdown()
        restarted = HostFilesystemExtension()
        restarted.initialize(ExtensionContext(keypair=env.keypair, emit_pathway=env.pathway))
        restarted.declare_own_state([])
        env.extension = restarted
        assert await _until(lambda: "shared" in restarted.watchers)
        (Path(env.fs_root) / "after-restart.txt").write_bytes(b"x")
        assert await _until(lambda: _bound(env, "after-restart.txt") is not None)
        restarted.shutdown()
    asyncio.run(go())


# -----------------------------------------------------------------------------
# §8.5a and §8.4 in a walk
# -----------------------------------------------------------------------------


def test_names_a_non_utf8_name_is_recorded_and_a_collision_binds_the_first(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        root = os.fsencode(env.fs_root)
        with open(os.path.join(root, b"bad-\xff.txt"), "wb") as f:
            f.write(b"x")
        nfd, nfc = "é.txt", "é.txt"
        (Path(env.fs_root) / nfc).write_bytes(b"composed\n")
        (Path(env.fs_root) / nfd).write_bytes(b"decomposed\n")
        await _watch(env)
        state = _record(env)
        assert state.not_utf8, "a name that is not UTF-8 is recorded"
        assert _bound(env, nfd) is None
        # bytes order: "e" (0x65) before "é" (0xc3) — the decomposed name wins.
        bound = env.pathway.content_store.get(_bound(env, nfc))
        assert bound.data["content"] == build_blob(b"decomposed\n").blob_hash
        assert state.collisions[f"{env.prefix}{nfc}"][0] == nfd
        await _watch(env, "stop")
    asyncio.run(go())


def test_the_trash_temp_files_and_excluded_names_are_never_bound(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        env.extension.roots["shared"].exclude = ["*.log"]
        _files(env, ".entity-trash/1-ab/old.txt", ".x.txt.0123456789ab.tmp", "noise.log", "kept.txt")
        await _watch(env)
        bound = {p.rsplit("/", 1)[-1] for p in env.pathway.entity_tree.list_prefix(
            env.pathway.entity_tree.normalize_uri(env.prefix))}
        assert bound == {"kept.txt"}, bound
        await _watch(env, "stop")
    asyncio.run(go())


# -----------------------------------------------------------------------------
# `delete` is an event
# -----------------------------------------------------------------------------


def test_delete_unbinds_through_the_pathway_so_subscribers_see_it(tmp_path):
    """⛔ `delete` removed the binding from the tree directly: no follower,
    no sync and no revision tracker was told the file was deleted."""
    async def go():
        env = _make_env(tmp_path)
        await _exec(env, "write", target=f"{env.prefix}d.txt", params={"bytes": b"d"})
        seen: list = []

        class _Listen:
            async def on_change(self, event):
                if event.uri.endswith("/d.txt"):
                    seen.append(event.kind)

        env.pathway.subscribe("*", _Listen())
        resp = await _exec(env, "delete", target=f"{env.prefix}d.txt")
        assert resp["status"] == 200
        assert await _until(lambda: ChangeKind.DELETED in seen)
    asyncio.run(go())
