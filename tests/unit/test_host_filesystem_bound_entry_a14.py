"""The entry bound at a file's path under a root: APP-CONVENTION-FILES
Amendment 14 (A14-1, A14-3), with HOST-FILESYSTEM §6.2.

**A14-1** — a file is bound as ``app/file-bundle/file`` ``{content, ?
executable: true}`` and nothing else: no size, no time, no media type.
``host/filesystem/file`` is the ``read``/``write`` RESULT only.

**A14-3 / §6.2** — an unchanged entry is not a write. The comparison is over
the entry, content and flag; bytes that hash, under the BOUND blob's own
``chunking`` and ``chunk_size``, to its ``content`` are unchanged. A change to
the flag alone IS a write.

**The flag** (the file-bundle convention's §3.1): executable iff the
owner-execute bit is set, by a fresh stat on a disk that keeps modes. A write
that replaces a file keeps its mode, and a reverse write applies the entry's.

Wire rows: go's ``host_filesystem.bound_record_is_a_file_bundle_entry`` and
``host_filesystem.unchanged_bytes_not_rebound``. py bound ``app/files/file``
``{content, size, modified_at, ? media_type}``.
"""

from __future__ import annotations

import asyncio
import os
import stat
import time
from pathlib import Path

from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_handlers.content.chunking import CHUNKING_FIXED_SIZE, build_blob, recompute_blob
from entity_handlers.host_filesystem.bundle import keeps_modes
from entity_handlers.host_filesystem.types import TYPE_BUNDLE_FILE, TYPE_FILE
from tests.unit.test_host_filesystem_content_mode_admits_by_l import _cap, _supplied
from tests.unit.test_host_filesystem_handler import _exec, _make_env, _run
from tests.unit.test_host_filesystem_reverse_write_admits_for_the_writer import _put

ENTRY_MEMBERS = {"content", "executable"}


def _bound(env, name: str) -> tuple[bytes | None, Entity | None]:
    tree = env.pathway.entity_tree
    h = tree.get(tree.normalize_uri(f"{env.prefix}{name}"))
    return h, (env.pathway.content_store.get(h) if h is not None else None)


def _owner_x(path: Path) -> bool:
    return bool(path.stat().st_mode & stat.S_IXUSR)


async def _until(predicate, tries: int = 100) -> bool:
    for _ in range(tries):
        await asyncio.sleep(0.01)
        if predicate():
            return True
    return predicate()


# -----------------------------------------------------------------------------
# A14-1: the entry
# -----------------------------------------------------------------------------


def test_a_write_binds_a_file_bundle_entry_with_content_alone(tmp_path):
    env = _make_env(tmp_path)
    resp = _run(_exec(env, "write", target=f"{env.prefix}note.txt",
                      params={"bytes": b"a note\n", "media_type": "text/x-note"}))
    assert resp["status"] == 200, resp
    assert resp["result"]["type"] == TYPE_FILE, "the RESULT keeps its shape"
    assert resp["result"]["data"]["media_type"] == "text/x-note", "the RESULT says what was declared"

    _, ent = _bound(env, "note.txt")
    assert ent is not None and ent.type == TYPE_BUNDLE_FILE, ent
    assert set(ent.data) == {"content"}, "no size, time or media type, and no executable: false"
    assert ent.data["content"] == build_blob(b"a note\n").blob_hash, "the canonical blob (W6)"


def test_a_read_binds_a_file_bundle_entry(tmp_path):
    env = _make_env(tmp_path)
    (Path(env.fs_root) / "page.html").write_bytes(b"<p>hi</p>")
    resp = _run(_exec(env, "read", target=f"{env.prefix}page.html"))
    assert resp["status"] == 200, resp
    _, ent = _bound(env, "page.html")
    assert ent is not None and ent.type == TYPE_BUNDLE_FILE, ent
    assert set(ent.data) <= ENTRY_MEMBERS


def test_two_writes_of_the_same_bytes_at_different_times_bind_one_entity(tmp_path):
    """FILES-RECORD-PORTABLE, widened by A14-5: the entry holds no time."""
    one, two = _make_env(tmp_path / "a"), _make_env(tmp_path / "b")
    _run(_exec(one, "write", target=f"{one.prefix}same.txt", params={"bytes": b"same\n"}))
    time.sleep(0.02)
    _run(_exec(two, "write", target=f"{two.prefix}same.txt", params={"bytes": b"same\n"}))
    assert _bound(one, "same.txt")[0] == _bound(two, "same.txt")[0]


# -----------------------------------------------------------------------------
# A14-3 / §6.2: an unchanged entry is not a write
# -----------------------------------------------------------------------------


def test_a_second_write_of_the_same_bytes_rebinds_nothing_and_changed_bytes_do(tmp_path):
    env = _make_env(tmp_path)
    target = f"{env.prefix}save.txt"
    body = b"unchanged bytes\n"
    _run(_exec(env, "write", target=target, params={"bytes": body}))
    before, rec = _bound(env, "save.txt")

    time.sleep(0.02)
    resp = _run(_exec(env, "write", target=target, params={"bytes": body}))
    assert resp["status"] == 200, resp
    assert _bound(env, "save.txt")[0] == before, "a save of unchanged bytes rebound the path"

    _run(_exec(env, "write", target=target, params={"bytes": body + b"(changed)"}))
    after, moved = _bound(env, "save.txt")
    assert after != before
    assert moved.data["content"] != rec.data["content"]


def test_a_read_of_unchanged_bytes_rebinds_nothing_and_new_bytes_do(tmp_path):
    env = _make_env(tmp_path)
    target = f"{env.prefix}doc.txt"
    _run(_exec(env, "write", target=target, params={"bytes": b"first\n"}))
    before, _ = _bound(env, "doc.txt")

    fs = Path(env.fs_root) / "doc.txt"
    st = fs.stat()
    os.utime(fs, ns=(st.st_atime_ns, st.st_mtime_ns + 7_000_000_000))
    _run(_exec(env, "read", target=target))
    assert _bound(env, "doc.txt")[0] == before, "a time-only change wrote to the tree"

    fs.write_bytes(b"second\n")
    _run(_exec(env, "read", target=target))
    assert _bound(env, "doc.txt")[0] != before, "a read of new bytes did not re-index"


def test_unchanged_is_judged_under_the_bound_blobs_own_chunking(tmp_path):
    """F-3: *"never with a local default"*. The bound entry names a FIXED-size
    blob of B; a write of B chunks at the local FastCDC default, gets another
    blob hash, and is still an unchanged entry."""
    env = _make_env(tmp_path)
    body = os.urandom(3000)
    fixed = recompute_blob(body, chunk_size=1024, chunking=CHUNKING_FIXED_SIZE)
    store = env.pathway.content_store
    for c in fixed.chunks:
        store.put(c)
    store.put(fixed.blob)
    (Path(env.fs_root) / "cut.bin").write_bytes(body)
    env.pathway.emit(
        f"{env.prefix}cut.bin",
        Entity(type=TYPE_BUNDLE_FILE, data={"content": fixed.blob_hash}),
        EmitContext.bootstrap(),
    )
    before, _ = _bound(env, "cut.bin")

    resp = _run(_exec(env, "write", target=f"{env.prefix}cut.bin", params={"bytes": body}))
    assert resp["status"] == 200, resp
    assert resp["result"]["data"]["content"] != fixed.blob_hash, "the row needs two cuts"
    assert _bound(env, "cut.bin")[0] == before, "equal bytes under another cut were rebound"


# -----------------------------------------------------------------------------
# The flag
# -----------------------------------------------------------------------------


def test_a_write_over_an_executable_file_keeps_its_mode_and_its_flag(tmp_path):
    env = _make_env(tmp_path)
    root = env.extension.roots["shared"]
    assert keeps_modes(root), "the fixture's disk keeps modes"
    script = Path(env.fs_root) / "run.sh"
    script.write_bytes(b"#!/bin/sh\n")
    script.chmod(0o755)

    _run(_exec(env, "write", target=f"{env.prefix}run.sh", params={"bytes": b"#!/bin/sh\necho\n"}))
    assert _owner_x(script), "a write that replaces a file keeps its mode (A14-4)"
    _, ent = _bound(env, "run.sh")
    assert ent.data.get("executable") is True, "a content edit keeps the flag (A14-3)"

    _run(_exec(env, "write", target=f"{env.prefix}plain.txt", params={"bytes": b"x"}))
    assert "executable" not in _bound(env, "plain.txt")[1].data


def test_a_flag_change_alone_is_a_write(tmp_path):
    env = _make_env(tmp_path)
    target = f"{env.prefix}tool"
    fs = Path(env.fs_root) / "tool"
    _run(_exec(env, "write", target=target, params={"bytes": b"bin\n"}))
    before, _ = _bound(env, "tool")
    fs.chmod(0o755)
    _run(_exec(env, "read", target=target))
    after, ent = _bound(env, "tool")
    assert after != before and ent.data.get("executable") is True


def test_the_reverse_write_applies_the_entrys_flag(tmp_path):
    async def go():
        env = _make_env(tmp_path)
        body = b"#!/bin/sh\necho synced\n"
        built = build_blob(body)
        included = _supplied(built.blob, *built.chunks)
        out = _put(env, "synced.sh", built.blob_hash, len(body), cap=_cap(env),
                   included=included, executable=True)
        assert await _until(lambda: out.exists())
        assert out.read_bytes() == body
        assert await _until(lambda: _owner_x(out)), "the reverse write did not apply the flag"

        # The same bytes, the flag cleared: the bytes match, and the mode moves.
        _put(env, "synced.sh", built.blob_hash, len(body), cap=_cap(env), included=included)
        assert await _until(lambda: not _owner_x(out)), "a flag-only change did not reach the disk"
    asyncio.run(go())


# -----------------------------------------------------------------------------
# The reverse road takes the entry, and only it
# -----------------------------------------------------------------------------


def test_a_tree_put_of_a_retired_record_is_not_taken_to_disk(tmp_path):
    """``host/filesystem/file`` is a RESULT and ``app/files/file`` retired with
    A14-1: neither is a file entry the reverse write projects. Control: the
    same blob as a file-bundle entry lands."""
    async def go():
        env = _make_env(tmp_path)
        body = b"synced from elsewhere\n"
        built = build_blob(body)
        included = _supplied(built.blob, *built.chunks)
        result_shape = _put(env, "result.txt", built.blob_hash, len(body), cap=_cap(env),
                            included=included, record_type=TYPE_FILE)
        retired = _put(env, "retired.txt", built.blob_hash, len(body), cap=_cap(env),
                       included=included, record_type="app/files/file")
        new = _put(env, "new.txt", built.blob_hash, len(body), cap=_cap(env), included=included)
        assert await _until(lambda: new.exists())
        await asyncio.sleep(0.1)
        assert new.read_bytes() == body, "control: the file-bundle entry did not land"
        assert not result_shape.exists(), "a host/filesystem/file was taken to disk"
        assert not retired.exists(), "an app/files/file was taken to disk"

    asyncio.run(go())
