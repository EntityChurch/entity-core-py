"""Links and empty directories under a root: the file bundle's other two
entries (APP-CONVENTION-FILES A14-1 and A14-4; the bundle convention's §2, §5).

- The watcher binds a link **as written** — ``app/file-bundle/link {target}``,
  its target's bytes, never followed — and an empty directory as
  ``app/file-bundle/directory {}``, never at the root; a directory entry goes
  when a path is bound below it and comes back when its last path leaves.
- The reverse write makes each: a link as a link (declining one whose target
  leaves the root, and recording it), an empty directory, never through a
  link. A deletion from elsewhere moves a link — never its target — to the
  trash when the disk holds that link, and removes a directory only while it
  is empty.
- §5.4: a file a deletion from elsewhere left in place is bound again by the
  watcher.

⛔ py's walk skipped links and empty directories: a developer's folder lost
both on the way into the tree, and a link or directory synced in never
reached the disk.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

import pytest

from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_handlers.host_filesystem.config import TRASH_DIR_NAME
from entity_handlers.host_filesystem.inotify import inotify_available
from entity_handlers.host_filesystem.types import (
    TYPE_BUNDLE_DIRECTORY,
    TYPE_BUNDLE_LINK,
)
from tests.unit.test_host_filesystem_handler import _exec, _make_env

pytestmark = pytest.mark.skipif(
    not inotify_available(), reason="no platform-native watcher on this host (§10.1)",
)

WINDOW_MS = 40


async def _until(predicate, timeout: float = 5.0) -> bool:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while loop.time() < deadline:
        if predicate():
            return True
        await asyncio.sleep(0.02)
    return predicate()


async def _watch(env, action: str = "start") -> dict:
    params = {"action": action}
    if action == "start":
        params["debounce_ms"] = WINDOW_MS
    return await _exec(env, "watch", target="host/filesystem/shared", params=params)


def _entity(env, name: str):
    tree = env.pathway.entity_tree
    h = tree.get(tree.normalize_uri(f"{env.prefix}{name}"))
    return env.pathway.content_store.get(h) if h is not None else None


def _bind(env, name: str, entity: Entity) -> None:
    """A binding arriving from elsewhere (a sync, a remote `tree:put`)."""
    env.pathway.emit(f"{env.prefix}{name}", entity, EmitContext.bootstrap())


def _link(target: bytes) -> Entity:
    return Entity(type=TYPE_BUNDLE_LINK, data={"target": target})


def _dir() -> Entity:
    return Entity(type=TYPE_BUNDLE_DIRECTORY, data={})


# -----------------------------------------------------------------------------
# Disk → tree
# -----------------------------------------------------------------------------


def test_a_link_is_bound_as_written_and_never_followed(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        outside = tmp_path / "outside.txt"
        outside.write_bytes(b"never read through the link\n")
        root = Path(env.fs_root)
        (root / "real.txt").write_bytes(b"real\n")
        os.symlink("real.txt", root / "inside")
        os.symlink(str(outside), root / "escape")
        await _watch(env)
        inside, escape = _entity(env, "inside"), _entity(env, "escape")
        assert inside.type == TYPE_BUNDLE_LINK and inside.data == {"target": b"real.txt"}
        assert escape.type == TYPE_BUNDLE_LINK and escape.data == {"target": os.fsencode(outside)}
        # A link created later, and one deleted.
        os.symlink("real.txt", root / "later")
        assert await _until(lambda: _entity(env, "later") is not None)
        (root / "inside").unlink()
        assert await _until(lambda: _entity(env, "inside") is None)
        await _watch(env, "stop")
    asyncio.run(go())


def test_an_empty_directory_is_bound_and_its_entry_follows_its_contents(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        root = Path(env.fs_root)
        (root / "empty").mkdir()
        (root / "full").mkdir()
        (root / "full" / "f.txt").write_bytes(b"f\n")
        await _watch(env)
        assert _entity(env, "empty").type == TYPE_BUNDLE_DIRECTORY
        assert _entity(env, "full") is None, "a directory with paths below is inferred"
        tree = env.pathway.entity_tree
        assert tree.get(tree.normalize_uri(env.prefix[:-1])) is None, "never at the root (W4)"
        # A file arrives in the empty directory: its entry goes.
        (root / "empty" / "now.txt").write_bytes(b"now\n")
        assert await _until(lambda: _entity(env, "empty/now.txt") is not None)
        assert await _until(lambda: _entity(env, "empty") is None)
        # Its last file leaves: the entry comes back.
        (root / "empty" / "now.txt").unlink()
        assert await _until(lambda: _entity(env, "empty") is not None)
        assert _entity(env, "empty").type == TYPE_BUNDLE_DIRECTORY
        # A new empty directory, and its removal.
        (root / "new").mkdir()
        assert await _until(lambda: _entity(env, "new") is not None)
        (root / "new").rmdir()
        assert await _until(lambda: _entity(env, "new") is None)
        await _watch(env, "stop")
    asyncio.run(go())


# -----------------------------------------------------------------------------
# Tree → disk
# -----------------------------------------------------------------------------


def test_a_link_synced_in_is_written_as_a_link(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        root = Path(env.fs_root)
        _bind(env, "sub/ln", _link(b"../target.txt"))
        assert await _until(lambda: os.path.islink(root / "sub" / "ln"))
        assert os.readlink(root / "sub" / "ln") == "../target.txt"
        # Re-delivered unchanged: left alone.
        before = os.lstat(root / "sub" / "ln").st_ino
        _bind(env, "sub/ln", _link(b"../target.txt"))
        await asyncio.sleep(0.05)
        assert os.lstat(root / "sub" / "ln").st_ino == before
    asyncio.run(go())


def test_a_link_whose_target_leaves_the_root_is_declined_and_recorded(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        root = Path(env.fs_root)
        _bind(env, "abs", _link(b"/etc/passwd"))
        _bind(env, "up", _link(b"../../outside"))
        state = env.extension.roots["shared"].state
        assert await _until(lambda: state.last_refusal is not None and state.last_refusal.code == "link_leaves_root")
        await asyncio.sleep(0.05)
        assert not os.path.lexists(root / "abs") and not os.path.lexists(root / "up")
        assert _entity(env, "abs") is not None, "it stays bound: the bundle does not move"
    asyncio.run(go())


def test_an_empty_directory_synced_in_is_made_and_replaces_a_link(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        root = Path(env.fs_root)
        _bind(env, "d", _dir())
        assert await _until(lambda: (root / "d").is_dir())
        os.symlink("elsewhere", root / "was-a-link")
        _bind(env, "was-a-link", _dir())
        assert await _until(lambda: (root / "was-a-link").is_dir() and not (root / "was-a-link").is_symlink())
    asyncio.run(go())


def test_a_link_deleted_from_elsewhere_moves_to_the_trash_not_its_target(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        root = Path(env.fs_root)
        (root / "target.txt").write_bytes(b"the target\n")
        _bind(env, "ln", _link(b"target.txt"))
        assert await _until(lambda: os.path.islink(root / "ln"))
        env.pathway.delete(f"{env.prefix}ln", EmitContext.bootstrap())
        assert await _until(lambda: not os.path.lexists(root / "ln"))
        assert (root / "target.txt").read_bytes() == b"the target\n"
        trashed = [p for p in (root / TRASH_DIR_NAME).rglob("ln")]
        assert trashed and trashed[0].is_symlink()
        # Control: a link changed on this disk since stays, as a conflict.
        _bind(env, "ln2", _link(b"target.txt"))
        assert await _until(lambda: os.path.islink(root / "ln2"))
        os.unlink(root / "ln2")
        os.symlink("other.txt", root / "ln2")
        env.pathway.delete(f"{env.prefix}ln2", EmitContext.bootstrap())
        state = env.extension.roots["shared"].state
        assert await _until(lambda: f"{env.prefix}ln2" in state.conflicts)
        assert os.readlink(root / "ln2") == "other.txt"
    asyncio.run(go())


def test_a_directory_deleted_from_elsewhere_is_removed_only_while_empty(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        root = Path(env.fs_root)
        _bind(env, "e", _dir())
        assert await _until(lambda: (root / "e").is_dir())
        env.pathway.delete(f"{env.prefix}e", EmitContext.bootstrap())
        assert await _until(lambda: not (root / "e").exists())
        _bind(env, "f", _dir())
        assert await _until(lambda: (root / "f").is_dir())
        (root / "f" / "kept.txt").write_bytes(b"kept\n")
        env.pathway.delete(f"{env.prefix}f", EmitContext.bootstrap())
        await asyncio.sleep(0.1)
        assert (root / "f" / "kept.txt").read_bytes() == b"kept\n"
    asyncio.run(go())


def test_hfs_18_a_kept_conflict_is_bound_again_by_the_watcher(tmp_path):
    """§5.4: *a file that stays is surfaced as a conflict on that path, and
    the watcher binds it again.*"""
    async def go():
        env = _make_env(tmp_path)
        await _watch(env)
        await _exec(env, "write", target=f"{env.prefix}doc.txt", params={"bytes": b"bound\n"})
        # The edit's own event never reaches the watcher: the re-bind can only
        # come from the reverse delete handing the path back.
        w = env.extension.watchers["shared"]
        w._loop.remove_reader(w._ino.fd)
        disk = Path(env.fs_root) / "doc.txt"
        disk.write_bytes(b"edited here after the version that deleted it\n")
        env.pathway.delete(f"{env.prefix}doc.txt", EmitContext.bootstrap())
        state = env.extension.roots["shared"].state
        assert await _until(lambda: f"{env.prefix}doc.txt" in state.conflicts)
        assert await _until(lambda: _entity(env, "doc.txt") is not None), "not bound again"
        assert disk.read_bytes().startswith(b"edited here")
        await _watch(env, "stop")
    asyncio.run(go())
