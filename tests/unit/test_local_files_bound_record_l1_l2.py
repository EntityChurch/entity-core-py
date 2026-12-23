"""DOMAIN-LOCAL-FILES v1.6 DRAFT 4 §11a L-1 and L-2, with APP-CONVENTION-FILES
F-2 and F-3.

**L-1** — the record bound at a mapped path is ``app/files/file``: ``content``,
``size``, a ``media_type`` only where the writer declared one, and the writer's
time. Nothing the disk observed (root-relative path, ``written``, an extension
guess) goes in it. ``local/files/file`` is the ``read``/``write`` RESULT only.

**L-2** — bytes that hash, under the BOUND blob's own ``chunking`` and
``chunk_size``, to the bound record's ``content`` are not a write: a ``read``
or a ``write`` of them rebinds nothing.

Wire rows: go's ``local_files.bound_record_is_app_files_file`` and
``local_files.unchanged_bytes_not_rebound``. py bound ``local/files/file`` at
``a7b7585`` and failed both.
"""

from __future__ import annotations

import asyncio
import os
import time
from pathlib import Path

from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_handlers.content.chunking import CHUNKING_FIXED_SIZE, build_blob, recompute_blob
from entity_handlers.local_files.types import TYPE_APP_FILE, TYPE_FILE
from tests.unit.test_local_files_content_mode_admits_by_l import _cap, _supplied
from tests.unit.test_local_files_handler import _exec, _make_env, _run
from tests.unit.test_local_files_reverse_write_admits_for_the_writer import _put

F2_MEMBERS = {"content", "size", "media_type", "modified_at"}


def _bound(env, name: str) -> tuple[bytes | None, Entity | None]:
    tree = env.pathway.entity_tree
    h = tree.get(tree.normalize_uri(f"{env.prefix}{name}"))
    return h, (env.pathway.content_store.get(h) if h is not None else None)


# -----------------------------------------------------------------------------
# L-1
# -----------------------------------------------------------------------------


def test_a_write_binds_an_app_files_file_with_f2_members_only(tmp_path):
    env = _make_env(tmp_path)
    resp = _run(_exec(env, "write", target=f"{env.prefix}note.txt", params={"bytes": b"a note\n"}))
    assert resp["status"] == 200, resp
    assert resp["result"]["type"] == TYPE_FILE, "the RESULT keeps the v1.5 shape"

    _, ent = _bound(env, "note.txt")
    assert ent is not None and ent.type == TYPE_APP_FILE, ent
    assert set(ent.data) <= F2_MEMBERS, set(ent.data) - F2_MEMBERS
    assert ent.data["content"] == resp["result"]["data"]["content"]
    assert ent.data["size"] == len(b"a note\n")
    assert "media_type" not in ent.data, "a .txt guess is not a declaration"


def test_a_write_carries_the_media_type_the_writer_declared(tmp_path):
    env = _make_env(tmp_path)
    _run(_exec(env, "write", target=f"{env.prefix}x.bin",
               params={"bytes": b"\x00\x01", "media_type": "application/x-thing"}))
    _, ent = _bound(env, "x.bin")
    assert ent.data["media_type"] == "application/x-thing"


def test_a_read_binds_an_app_files_file_and_no_guessed_media_type(tmp_path):
    env = _make_env(tmp_path)
    (Path(env.fs_root) / "page.html").write_bytes(b"<p>hi</p>")
    resp = _run(_exec(env, "read", target=f"{env.prefix}page.html"))
    assert resp["status"] == 200, resp
    _, ent = _bound(env, "page.html")
    assert ent is not None and ent.type == TYPE_APP_FILE, ent
    assert set(ent.data) <= F2_MEMBERS
    assert "media_type" not in ent.data


# -----------------------------------------------------------------------------
# L-2
# -----------------------------------------------------------------------------


def test_a_second_write_of_the_same_bytes_rebinds_nothing_and_changed_bytes_do(tmp_path):
    env = _make_env(tmp_path)
    target = f"{env.prefix}save.txt"
    body = b"unchanged bytes\n"
    _run(_exec(env, "write", target=target, params={"bytes": body}))
    before, rec = _bound(env, "save.txt")

    # The rewrite must land in another millisecond, so a peer that rebinds on
    # a save binds a record with a new modified_at and is seen to.
    time.sleep(0.02)
    resp = _run(_exec(env, "write", target=target, params={"bytes": body}))
    assert resp["status"] == 200, resp
    assert _bound(env, "save.txt")[0] == before, "a save of unchanged bytes rebound the path"

    # Control: the row can tell a skipped rebind from no rebind at all.
    _run(_exec(env, "write", target=target, params={"bytes": body + b"(changed)"}))
    after, moved = _bound(env, "save.txt")
    assert after != before
    assert moved.data["content"] != rec.data["content"]


def test_a_read_of_unchanged_bytes_rebinds_nothing_and_keeps_modified_at(tmp_path):
    """F-2: the disk's time is taken once, at first index."""
    env = _make_env(tmp_path)
    target = f"{env.prefix}doc.txt"
    _run(_exec(env, "write", target=target, params={"bytes": b"first\n"}))
    before, rec = _bound(env, "doc.txt")

    fs = Path(env.fs_root) / "doc.txt"
    st = fs.stat()
    os.utime(fs, ns=(st.st_atime_ns, st.st_mtime_ns + 7_000_000_000))
    _run(_exec(env, "read", target=target))
    after, same = _bound(env, "doc.txt")
    assert after == before
    assert same.data["modified_at"] == rec.data["modified_at"]

    fs.write_bytes(b"second\n")
    _run(_exec(env, "read", target=target))
    assert _bound(env, "doc.txt")[0] != before, "a read of new bytes did not re-index"


def test_unchanged_is_judged_under_the_bound_blobs_own_chunking(tmp_path):
    """F-3: *"never with a local default"*. The bound record names a FIXED-size
    blob of B; a write of B chunks at the local FastCDC default, gets another
    blob hash, and is still unchanged bytes."""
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
        Entity(type=TYPE_APP_FILE, data={"content": fixed.blob_hash, "size": len(body)}),
        EmitContext.bootstrap(),
    )
    before, _ = _bound(env, "cut.bin")

    resp = _run(_exec(env, "write", target=f"{env.prefix}cut.bin", params={"bytes": body}))
    assert resp["status"] == 200, resp
    assert resp["result"]["data"]["content"] != fixed.blob_hash, "the row needs two cuts"
    assert _bound(env, "cut.bin")[0] == before, "equal bytes under another cut were rebound"


# -----------------------------------------------------------------------------
# The reverse road reads the bound record, and only it
# -----------------------------------------------------------------------------


def test_a_tree_put_of_a_local_files_file_is_not_taken_to_disk(tmp_path):
    """`local/files/file` is never bound (L-1), so it is not a file record the
    reverse write projects. Control: the same blob as `app/files/file` lands."""
    async def go():
        env = _make_env(tmp_path)
        body = b"synced from elsewhere\n"
        built = build_blob(body)
        included = _supplied(built.blob, *built.chunks)
        old = _put(env, "old.txt", built.blob_hash, len(body), cap=_cap(env),
                   included=included, record_type=TYPE_FILE)
        new = _put(env, "new.txt", built.blob_hash, len(body), cap=_cap(env), included=included)
        for _ in range(100):
            await asyncio.sleep(0.01)
            if new.exists():
                break
        await asyncio.sleep(0.1)
        assert new.exists() and new.read_bytes() == body, "control: app/files/file did not land"
        assert not old.exists(), "a local/files/file was taken to disk"

    asyncio.run(go())
