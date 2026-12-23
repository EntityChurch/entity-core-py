"""EXTENSION-HOST-FILESYSTEM 0.4's reverse road and its disk-state record.

- §5.4 / HFS-18, HFS-19: *a deletion that arrives from elsewhere never
  unlinks.* The file moves to the root's trash, and only when the disk holds
  what the tree deleted, compared under the deleted entry's own chunking. A
  disk file that differs, or a deletion that cannot be compared (an entity
  this peer does not hold), keeps the file, surfaced as a conflict (§5.6).
- §5.3 / HFS-10 with Am. 10 A10-4: a reverse write waiting for its bytes is
  pending, and runs when they are admitted for its writer — on a binding at
  ``system/content/{hex}`` or a content-store put — with no tree write in
  between. A writer who cannot read them leaves it pending.
- §2.5: writing a root's configuration records its identity.

⛔ py's reverse delete unlinked whatever was at the path, and no row drove it.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_handlers.content.chunking import build_blob
from entity_handlers.host_filesystem.config import TRASH_DIR_NAME
from tests.unit.test_host_filesystem_content_mode_admits_by_l import _bind, _cap, _held_blob
from tests.unit.test_host_filesystem_handler import _exec, _make_env
from tests.unit.test_host_filesystem_reverse_write_admits_for_the_writer import _put


async def _until(predicate, tries: int = 150) -> bool:
    for _ in range(tries):
        await asyncio.sleep(0.01)
        if predicate():
            return True
    return predicate()


def _trashed(env) -> list[Path]:
    trash = Path(env.fs_root) / TRASH_DIR_NAME
    return [p for p in trash.rglob("*") if p.is_file()] if trash.exists() else []


def _delete_from_elsewhere(env, name: str) -> None:
    env.pathway.delete(f"{env.prefix}{name}", EmitContext.bootstrap())


def _state(env):
    return env.extension.roots["shared"].state


# -----------------------------------------------------------------------------
# §5.4
# -----------------------------------------------------------------------------


def test_hfs_18_a_tree_unbind_moves_the_file_to_the_trash(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        await _exec(env, "write", target=f"{env.prefix}doc.txt", params={"bytes": b"the file\n"})
        disk = Path(env.fs_root) / "doc.txt"
        assert disk.exists()
        _delete_from_elsewhere(env, "doc.txt")
        assert await _until(lambda: not disk.exists()), "the file was not moved"
        trashed = _trashed(env)
        assert [p.read_bytes() for p in trashed] == [b"the file\n"], "its bytes are kept"
        assert trashed[0].name == "doc.txt"
        assert not _state(env).conflicts
    asyncio.run(go())


def test_hfs_18_control_a_file_changed_since_it_was_bound_stays_as_a_conflict(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        await _exec(env, "write", target=f"{env.prefix}doc.txt", params={"bytes": b"bound\n"})
        disk = Path(env.fs_root) / "doc.txt"
        disk.write_bytes(b"edited here after the version that deleted it\n")
        _delete_from_elsewhere(env, "doc.txt")
        assert await _until(lambda: f"{env.prefix}doc.txt" in _state(env).conflicts)
        assert disk.read_bytes().startswith(b"edited here"), "a local change was removed"
        assert not _trashed(env)
    asyncio.run(go())


def test_hfs_19_a_deletion_this_peer_cannot_compare_keeps_the_file(tmp_path):
    """The previous hash names an entity this peer does not hold."""
    async def go():
        env = _make_env(tmp_path)
        disk = Path(env.fs_root) / "kept.txt"
        disk.write_bytes(b"bytes held nowhere else\n")
        unheld = Entity(type="app/file-bundle/file", data={
            "content": build_blob(b"bytes held nowhere else\n").blob_hash,
        }).compute_hash()
        tree = env.pathway.entity_tree
        tree.set(tree.normalize_uri(f"{env.prefix}kept.txt"), unheld)
        _delete_from_elsewhere(env, "kept.txt")
        assert await _until(lambda: f"{env.prefix}kept.txt" in _state(env).conflicts)
        assert disk.read_bytes() == b"bytes held nowhere else\n"
    asyncio.run(go())


def test_the_trash_is_never_served_or_listed(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        await _exec(env, "write", target=f"{env.prefix}doc.txt", params={"bytes": b"x"})
        _delete_from_elsewhere(env, "doc.txt")
        assert await _until(lambda: bool(_trashed(env)))
        listed = await _exec(env, "list", target=env.prefix)
        assert TRASH_DIR_NAME not in {c["name"] for c in listed["result"]["data"]["children"]}
        rel = _trashed(env)[0].relative_to(env.fs_root).as_posix()
        refused = await _exec(env, "read", target=f"{env.prefix}{rel}")
        assert refused["status"] == 403, refused
    asyncio.run(go())


# -----------------------------------------------------------------------------
# §5.3 / A10-4
# -----------------------------------------------------------------------------


def test_hfs_10_a_write_bound_before_its_bytes_lands_when_they_are_admitted(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        body = b"arrives after the binding\n"
        built = build_blob(body)
        out = _put(env, "late.txt", built.blob_hash, len(body), cap=_cap(env))
        path = f"{env.prefix}late.txt"
        assert await _until(lambda: path in _state(env).pending), "not recorded as pending"
        assert not out.exists(), "no placeholder is written"
        tree = env.pathway.entity_tree
        bound = tree.get(tree.normalize_uri(path))

        # The bytes arrive: held, then bound at system/content/{hex}.
        h, chunks, blob = _held_blob(env, body)
        _bind(env, blob, *chunks)
        assert await _until(lambda: out.exists()), "the pending write did not run"
        assert out.read_bytes() == body
        assert tree.get(tree.normalize_uri(path)) == bound, "no tree write in between"
        assert path not in _state(env).pending
    asyncio.run(go())


def test_a10_4_a_writer_who_cannot_read_the_bytes_leaves_the_write_pending(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        body = b"not this writer's to read\n"
        built = build_blob(body)
        cap = _cap(env, content_exclude=["system/content/*"])
        out = _put(env, "x.txt", built.blob_hash, len(body), cap=cap)
        path = f"{env.prefix}x.txt"
        assert await _until(lambda: path in _state(env).pending)
        _h, chunks, blob = _held_blob(env, body)
        _bind(env, blob, *chunks)
        await asyncio.sleep(0.2)
        assert not out.exists(), "held is not admitted"
        assert path in _state(env).pending
    asyncio.run(go())


def test_a_pending_entry_clears_when_the_path_is_unbound(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        built = build_blob(b"never comes\n")
        _put(env, "gone.txt", built.blob_hash, 12, cap=_cap(env))
        path = f"{env.prefix}gone.txt"
        assert await _until(lambda: path in _state(env).pending)
        _delete_from_elsewhere(env, "gone.txt")
        assert await _until(lambda: path not in _state(env).pending)
    asyncio.run(go())


def test_a_write_the_disk_already_holds_is_never_pending(tmp_path):
    """A10-4's last bullet: the peer's own writes come back with no
    principal; without this they would be frozen as pending."""
    async def go():
        env = _make_env(tmp_path)
        body = b"already on the disk\n"
        (Path(env.fs_root) / "same.txt").write_bytes(body)
        _put(env, "same.txt", build_blob(body).blob_hash, len(body), cap=_cap(env))
        await asyncio.sleep(0.2)
        assert f"{env.prefix}same.txt" not in _state(env).pending
    asyncio.run(go())


# -----------------------------------------------------------------------------
# §2.5
# -----------------------------------------------------------------------------


def test_writing_a_root_records_its_identity(tmp_path):
    env = _make_env(tmp_path)
    identity = _state(env).identity
    assert identity is not None
    other = _make_env(tmp_path / "elsewhere").extension.roots["shared"].state.identity
    assert other != identity, "another directory has another identity"
