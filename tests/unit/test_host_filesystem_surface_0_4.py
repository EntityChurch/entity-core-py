"""EXTENSION-HOST-FILESYSTEM 0.4's request surface, with Amendment 10.

- §4.0: one resolution for every operation — the effective target's arity
  (``path_required``, ``ambiguous_resource``, ``malformed_resource``) — and
  the operating system's answers: a refusal is ``403 filesystem_refused``,
  never ``404`` and never ``500``; absent is ENOENT/ENOTDIR alone (HFS-12).
- §8.1 / HFS-1: a path under no configured root, or under a name §2.5
  refuses, is ``404 root_mapping_not_found``.
- §4.2 / HFS-11: ``list`` pages NFC names in byte order by a cursor that is
  compared, never resolved.
- §8.5a / A10-1, A10-2 / HFS-22: two disk names with one NFC form are a
  collision — a write or delete is ``409 conflict``, a read is served the
  first disk name in bytes order.
"""

from __future__ import annotations

import contextlib
import errno
import os
from pathlib import Path

import pytest

from tests.unit.test_host_filesystem_handler import _ctx, _exec, _make_env, _run


def _code(resp: dict) -> tuple[int, str]:
    return resp["status"], resp["result"]["data"]["code"]


# -----------------------------------------------------------------------------
# §4.0: the target
# -----------------------------------------------------------------------------


@pytest.mark.parametrize("op", ["read", "write", "list", "delete"])
def test_the_arity_answers_on_the_effective_list(tmp_path, op):
    env = _make_env(tmp_path)
    params = {"bytes": b"x"} if op == "write" else {}

    async def with_targets(targets):
        return await env.handler_fn(env.prefix, op, params, _ctx(env, resource_targets=targets))

    assert _code(_run(with_targets([]))) == (400, "path_required")
    assert _code(_run(with_targets([f"{env.prefix}a", f"{env.prefix}b"]))) == (400, "ambiguous_resource")
    assert _code(_run(with_targets([f"{env.prefix}*"]))) == (400, "malformed_resource")


def test_only_list_takes_a_listing_path(tmp_path):
    """Core `-E` E7: a trailing `/` names a listing — `list`'s subject, and
    no other operation's."""
    env = _make_env(tmp_path)
    (Path(env.fs_root) / "d").mkdir()
    assert _run(_exec(env, "list", target=f"{env.prefix}d/"))["status"] == 200
    assert _code(_run(_exec(env, "read", target=f"{env.prefix}d/"))) == (400, "malformed_resource")


# -----------------------------------------------------------------------------
# HFS-1
# -----------------------------------------------------------------------------


@pytest.mark.parametrize("path", ["host/filesystem/nobody/x.txt", "host/filesystem/Shared/x.txt"])
@pytest.mark.parametrize("op", ["read", "list", "delete"])
def test_hfs_1_a_path_under_no_root_is_root_mapping_not_found(tmp_path, path, op):
    env = _make_env(tmp_path)
    target = path if op != "list" else path.rsplit("/", 1)[0] + "/"
    assert _code(_run(_exec(env, op, target=target))) == (404, "root_mapping_not_found")


# -----------------------------------------------------------------------------
# §4.0: what the operating system says (HFS-12)
# -----------------------------------------------------------------------------


@contextlib.contextmanager
def _unreadable(path: Path, monkeypatch):
    """Mode 000 — and where the euid is 0, as in `make test`'s container, and
    the mode binds nothing, the kernel's ``EACCES`` injected for this one path
    at ``open`` and ``listdir``, so the row runs everywhere rather than
    skipping where it is gated."""
    target = os.path.normpath(os.fsencode(path))
    restore = 0o700 if path.is_dir() else 0o600
    os.chmod(target, 0o000)
    if os.geteuid() == 0:
        def refused(fn):
            def call(p, *args, **kwargs):
                if os.path.normpath(os.fsencode(p)) == target:
                    raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), os.fsdecode(p))
                return fn(p, *args, **kwargs)
            return call

        monkeypatch.setattr(os, "open", refused(os.open))
        monkeypatch.setattr(os, "listdir", refused(os.listdir))
    try:
        yield
    finally:
        monkeypatch.undo()
        os.chmod(target, restore)


def test_hfs_12_a_file_the_process_may_not_read_is_filesystem_refused(tmp_path, monkeypatch):
    env = _make_env(tmp_path)
    locked = Path(env.fs_root) / "locked.txt"
    locked.write_bytes(b"secret")
    with _unreadable(locked, monkeypatch):
        resp = _run(_exec(env, "read", target=f"{env.prefix}locked.txt"))
        assert _code(resp) == (403, "filesystem_refused"), resp
        tree = env.pathway.entity_tree
        assert tree.get(tree.normalize_uri(f"{env.prefix}locked.txt")) is None, "never bound"
    # Control: absent is 404.
    assert _code(_run(_exec(env, "read", target=f"{env.prefix}absent.txt"))) == (404, "file_not_found")


def test_a_directory_the_process_may_not_enter_is_refused_to_list(tmp_path, monkeypatch):
    env = _make_env(tmp_path)
    shut = Path(env.fs_root) / "shut"
    shut.mkdir()
    with _unreadable(shut, monkeypatch):
        assert _code(_run(_exec(env, "list", target=f"{env.prefix}shut/"))) == (403, "filesystem_refused")


# -----------------------------------------------------------------------------
# §4.2 / HFS-11: list pages
# -----------------------------------------------------------------------------

NAMES = ["b", "a", "Z", "été", "a-1", "_x", "10", "9"]


def _page(env, cursor=None, limit=None, target=None):
    params = {}
    if cursor is not None:
        params["cursor"] = cursor
    if limit is not None:
        params["limit"] = limit
    resp = _run(_exec(env, "list", target=target or env.prefix, params=params))
    assert resp["status"] == 200, resp
    return resp["result"]["data"]


def test_hfs_11_pages_in_byte_order_by_a_compared_cursor(tmp_path):
    env = _make_env(tmp_path)
    for n in NAMES:
        (Path(env.fs_root) / n).write_bytes(n.encode())
    want = sorted(NAMES, key=lambda n: n.encode("utf-8"))

    got, cursor = [], None
    while True:
        page = _page(env, cursor=cursor, limit=3)
        assert page["total"] == len(NAMES)
        got += [c["name"] for c in page["children"]]
        cursor = page.get("cursor")
        if cursor is None:
            assert len(page["children"]) <= 3
            break
        assert cursor == page["children"][-1]["name"]
    assert got == want

    # A cursor naming an entry since deleted still works, and is compared.
    (Path(env.fs_root) / "a-1").unlink()
    after = _page(env, cursor="a-1", limit=100)
    assert [c["name"] for c in after["children"]] == [n for n in want if n.encode() > b"a-1"]


def test_the_limit(tmp_path):
    env = _make_env(tmp_path)
    (Path(env.fs_root) / "f").write_bytes(b"f")
    resp = _run(_exec(env, "list", target=env.prefix, params={"limit": 0}))
    assert _code(resp) == (400, "invalid_params")
    big = _page(env, limit=10**6)
    assert [c["name"] for c in big["children"]] == ["f"] and "cursor" not in big


# -----------------------------------------------------------------------------
# §8.5a / HFS-22: a collision
# -----------------------------------------------------------------------------

NFC, NFD = "café", "café"


def _collide(env) -> tuple[Path, Path]:
    nfc, nfd = Path(env.fs_root) / NFC, Path(env.fs_root) / NFD
    nfc.write_bytes(b"the NFC file")
    nfd.write_bytes(b"the NFD file")
    return nfc, nfd


def test_hfs_22_a_write_or_delete_of_a_collided_name_is_409_and_touches_neither(tmp_path):
    env = _make_env(tmp_path)
    nfc, nfd = _collide(env)
    target = f"{env.prefix}{NFC}"
    assert _code(_run(_exec(env, "write", target=target, params={"bytes": b"x"}))) == (409, "conflict")
    assert _code(_run(_exec(env, "delete", target=target))) == (409, "conflict")
    assert nfc.read_bytes() == b"the NFC file" and nfd.read_bytes() == b"the NFD file"


def test_a_collided_name_reads_the_first_disk_name_in_bytes_order_and_lists_once(tmp_path):
    """A10-2: ``e`` + U+0301 (``0x65 …``) sorts before ``é`` (``0xc3 …``)."""
    env = _make_env(tmp_path)
    _collide(env)
    assert NFD.encode() < NFC.encode()
    resp = _run(_exec(env, "read", target=f"{env.prefix}{NFC}"))
    assert resp["status"] == 200
    assert resp["result"]["data"]["size"] == len(b"the NFD file")
    page = _page(env)
    assert [c["name"] for c in page["children"]] == [NFC] and page["total"] == 1


def test_one_disk_name_in_another_form_is_the_bound_file_not_a_new_one(tmp_path):
    env = _make_env(tmp_path)
    nfd = Path(env.fs_root) / NFD
    nfd.write_bytes(b"old")
    resp = _run(_exec(env, "write", target=f"{env.prefix}{NFC}", params={"bytes": b"new"}))
    assert resp["status"] == 200, resp
    assert nfd.read_bytes() == b"new"
    assert not (Path(env.fs_root) / NFC).exists(), "a second file was created"
