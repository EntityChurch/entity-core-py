"""Tests for DOMAIN-LOCAL-FILES v1.2 handler.

Covers the five §10.5 cross-impl gates + spec MUSTs:

1. **Type registration.** All eight ``host/filesystem/*`` types installed
   at ``system/type/host/filesystem/*`` after extension init (v1.2 §11).
2. **Handler manifest.** The four ``internal_scope`` grants are
   present and the five operations are declared (v1.2 §3.1).
3. **Read round-trip + inline-include boundary.**
   * `total_size ≤ INLINE_THRESHOLD` (64 KiB) → blob + all chunks in
     ``included``.
   * `total_size == INLINE_THRESHOLD + 1` → blob in ``included``;
     chunks NOT inlined.
   * Read of a non-existent path → 404 ``file_not_found``.
4. **Write round-trip.**
   * Bytes-mode write writes to disk + tree, sets ``written=true``,
     and round-trips through read.
   * Content-mode (dedup) write preserves the input blob hash.
   * Two-mode invariant (v1.4 §3.2): both → 400 ``ambiguous_input``,
     neither → 400 ``missing_input``.
   * Write under a read-only root → 403 ``read_only_root``.
5. **Cross-handler blob-hash convergence (§10.5 gate 1).** A blob built
   via the shared content substrate matches what ``host/filesystem:read``
   produces for the same bytes.
6. **Content-mode dedup preserves blob hash (§10.5 gate 5).**
7. **Path traversal rejection (§8.3).** ``..`` escapes → 403.
8. **Delete confirmation.**
9. **List + glob filters (include/exclude).**
10. **Edit-stability sanity spot check.** A 1-byte mid-file edit on a
    6 MiB body retains ≥75% chunk reuse (§10.5 gate 3 — covered by the
    cross-impl substrate test but spot-checked here so a Python-side
    regression surfaces locally).
"""

from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass
from pathlib import Path

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import DispatchOrigin, HandlerContext
from entity_core.peer.extensions import ExtensionContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree

from entity_handlers import HOST_FILESYSTEM_HANDLER_MANIFEST, HostFilesystemExtension
from entity_handlers.content.chunking import (
    CHUNK_SIZE,
    CHUNKING_FASTCDC_NC2,
    INLINE_THRESHOLD,
    build_blob,
    recompute_blob,
)
from entity_handlers.host_filesystem import (
    HOST_FILESYSTEM_HANDLER_PATTERN,
    HOST_FILESYSTEM_TYPE_DEFS,
    TYPE_DELETED,
    TYPE_DIRECTORY,
    TYPE_BUNDLE_FILE,
    TYPE_FILE,
)


# -----------------------------------------------------------------------------
# Fixtures
# -----------------------------------------------------------------------------


@dataclass
class _Env:
    keypair: Keypair
    pathway: EmitPathway
    extension: HostFilesystemExtension
    handler_fn: object  # callable
    fs_root: str
    prefix: str


def _make_env(tmp_path: Path, *, prefix: str = "host/filesystem/shared/") -> _Env:
    kp = Keypair.generate()
    content_store = ContentStore()
    entity_tree = EntityTree(kp.peer_id)
    pathway = EmitPathway(content_store, entity_tree)

    ext = HostFilesystemExtension()
    ext_ctx = ExtensionContext(keypair=kp, emit_pathway=pathway)
    ext.initialize(ext_ctx)

    fs_root = str(tmp_path / "fs-root")
    os.makedirs(fs_root, exist_ok=True)
    ext.declare_own_state([])  # L-10: an in-memory peer keeps nothing on disk
    ext.add_root(
        "shared", filesystem_root=fs_root,
    )
    return _Env(
        keypair=kp,
        pathway=pathway,
        extension=ext,
        handler_fn=ext.handler(),
        fs_root=fs_root,
        prefix=prefix,
    )


def _ctx(env: _Env, *, resource_targets: list[str] | None = None) -> HandlerContext:
    return HandlerContext(
        local_peer_id=env.keypair.peer_id,
        remote_peer_id=env.keypair.peer_id,
        handler_grant={},
        caller_capability={},
        origin=DispatchOrigin.PEER,  # the peer's own act (core -C Am. 1)
        emit_pathway=env.pathway,
        handler_pattern=HOST_FILESYSTEM_HANDLER_PATTERN,
        resource_targets=resource_targets,
        keypair=env.keypair,
    )


def _run(coro):
    return asyncio.run(coro)


async def _exec(env: _Env, operation: str, *, target: str, params: dict | None = None) -> dict:
    ctx = _ctx(env, resource_targets=[target])
    params_payload = params if params is not None else {}
    return await env.handler_fn(target, operation, params_payload, ctx)


# -----------------------------------------------------------------------------
# 1. Type + manifest registration
# -----------------------------------------------------------------------------


def test_types_registered_in_tree(tmp_path):
    env = _make_env(tmp_path)
    tree = env.pathway.entity_tree
    for type_def in HOST_FILESYSTEM_TYPE_DEFS:
        path = f"system/type/{type_def['name']}"
        h = tree.get(tree.normalize_uri(path))
        assert h is not None, f"type entity missing at {path}"
        entity = env.pathway.content_store.get(h)
        assert entity is not None
        assert entity.type == "system/type"
        assert entity.data["name"] == type_def["name"]


def test_handler_manifest_declares_its_operations_and_six_grants():
    """§10.1: `watch` is in the manifest iff a platform-native watcher runs
    here (inotify) — never a config-only `watch` answering success."""
    from entity_handlers.host_filesystem.inotify import inotify_available

    data = HOST_FILESYSTEM_HANDLER_MANIFEST.data
    assert data["pattern"] == "host/filesystem"
    assert data["name"] == "host-filesystem"
    for op in ("read", "write", "list", "delete"):
        assert op in data["operations"], f"manifest missing op {op}"
    assert ("watch" in data["operations"]) == inotify_available()
    assert data["operations"]["read"]["output_type"] == TYPE_FILE
    assert data["operations"]["write"]["input_type"] == "host/filesystem/write-request"
    grants = data["internal_scope"]
    # §3.1's four, and LF-3's two: the root-mapping read and the watch write.
    assert len(grants) == 6
    resources = [tuple(g["resources"]["include"]) for g in grants]
    assert ("system/config/host/filesystem/root/*",) in resources
    assert ("system/config/host/filesystem/watch/*",) in resources
    # Each grant declares its handlers/resources/operations triple
    handlers_seen = {g["handlers"]["include"][0] for g in grants}
    assert {"system/tree", "system/subscription", "system/content"} <= handlers_seen
    # The content-descriptor publish grant lives on system/tree
    descriptor_grants = [
        g
        for g in grants
        if g["resources"]["include"] == ["system/content/descriptor/*"]
    ]
    assert len(descriptor_grants) == 1
    assert descriptor_grants[0]["operations"]["include"] == ["put"]


# -----------------------------------------------------------------------------
# 2. Read — small file fits inline; above the boundary chunks excluded
# -----------------------------------------------------------------------------


def test_read_small_file_inlines_blob_and_chunks(tmp_path):
    env = _make_env(tmp_path)
    body = b"hello, validation\n"
    (Path(env.fs_root) / "readme.txt").write_bytes(body)

    resp = _run(_exec(env, "read", target=f"{env.prefix}readme.txt"))
    assert resp["status"] == 200
    # v1.2 §4.1 / cross-impl wire shape: result is the file entity
    # directly; bundle entities ride the outer wire envelope's
    # `included`, drained by peer.py from `envelope_included`.
    assert resp["result"]["type"] == TYPE_FILE
    root = resp["result"]
    assert root["data"]["size"] == len(body)
    blob_hash = root["data"]["content"]
    assert isinstance(blob_hash, (bytes, bytearray)) and len(blob_hash) > 0

    included = resp["envelope_included"]
    assert blob_hash in included, "blob entity MUST appear in included (CONTENT §5.2)"
    blob_dict = included[blob_hash]
    assert blob_dict["type"] == "system/content/blob"
    # Small file ⇒ all chunks inlined (CONTENT §4.3 + v1.2 §10.1 MUST)
    chunk_hashes = blob_dict["data"]["chunks"]
    assert chunk_hashes, "small blob should still have at least one chunk"
    for ch in chunk_hashes:
        assert ch in included, "small-file read MUST inline chunks (§10.1)"


def test_read_above_inline_threshold_excludes_chunks(tmp_path):
    env = _make_env(tmp_path)
    body = b"X" * (INLINE_THRESHOLD + 1)
    (Path(env.fs_root) / "big.bin").write_bytes(body)

    resp = _run(_exec(env, "read", target=f"{env.prefix}big.bin"))
    assert resp["status"] == 200
    blob_hash = resp["result"]["data"]["content"]
    included = resp["envelope_included"]
    assert blob_hash in included, "blob entity MUST still ride above threshold"
    blob_dict = included[blob_hash]
    # Above the boundary chunks MUST NOT be auto-included
    for ch in blob_dict["data"]["chunks"]:
        assert ch not in included, "chunks MUST be excluded above INLINE_THRESHOLD"


def test_inline_boundary_at_exactly_64_kib(tmp_path):
    env = _make_env(tmp_path)
    body = b"A" * INLINE_THRESHOLD
    (Path(env.fs_root) / "exact.bin").write_bytes(body)

    resp = _run(_exec(env, "read", target=f"{env.prefix}exact.bin"))
    blob_hash = resp["result"]["data"]["content"]
    included = resp["envelope_included"]
    blob = included[blob_hash]
    # At-the-boundary == INLINE_THRESHOLD inclusive → chunks inlined
    for ch in blob["data"]["chunks"]:
        assert ch in included, "at boundary (= INLINE_THRESHOLD) chunks MUST inline"


def test_read_missing_file_returns_404(tmp_path):
    env = _make_env(tmp_path)
    resp = _run(_exec(env, "read", target=f"{env.prefix}does-not-exist.txt"))
    assert resp["status"] == 404
    assert resp["result"]["data"]["code"] == "file_not_found"


_NO_ROOT_OPERATIONS = [
    pytest.param("read", {}, id="read"),
    pytest.param("list", {}, id="list"),
    pytest.param("write", {"bytes": b"x"}, id="write"),
    pytest.param("delete", {}, id="delete"),
    # Well-formed, so the request's own shape is not what refuses it.
    pytest.param(
        "get-request",
        {"type": "host/filesystem/get-request",
         "data": {"blob_hash": b"\x00" + b"\x11" * 32, "hashes": [b"\x00" + b"\x22" * 32]}},
        id="get-request",
    ),
]


@pytest.mark.parametrize(("operation", "params"), _NO_ROOT_OPERATIONS)
def test_a_path_under_no_root_mapping_is_404_root_mapping_not_found(tmp_path, operation, params):
    """`DOMAIN-LOCAL-FILES` Appendix A, `(any)` row: one condition, one code, at
    every operation. Through v1.3 the miss was `no_root_mapping` at four sites
    and `root_mapping_not_found` at a fifth; v1.4 spells it the corpus's
    `{noun}_not_found` way. go's rows read the code, so the old spelling was a
    defined condition answered in an undefined code."""
    env = _make_env(tmp_path)
    resp = _run(_exec(env, operation, target="host/filesystem/unknown/x", params=params))
    assert (resp["status"], resp["result"]["data"]["code"]) == (404, "root_mapping_not_found"), resp


# -----------------------------------------------------------------------------
# 3. Write — bytes / content modes; two-mode invariant; written flag
# -----------------------------------------------------------------------------


def test_write_bytes_mode_round_trip(tmp_path):
    env = _make_env(tmp_path)
    body = b"a quick note\n"
    target = f"{env.prefix}note.txt"

    resp = _run(_exec(env, "write", target=target, params={"bytes": body}))
    assert resp["status"] == 200
    root = resp["result"]
    assert root["type"] == TYPE_FILE
    assert root["data"]["written"] is True
    blob_hash = root["data"]["content"]
    # On-disk bytes match
    assert (Path(env.fs_root) / "note.txt").read_bytes() == body

    # Read-back preserves the blob hash
    read_resp = _run(_exec(env, "read", target=target))
    read_blob = read_resp["result"]["data"]["content"]
    assert read_blob == blob_hash, "write → read round-trip preserves blob hash"


def test_write_content_mode_preserves_blob_hash(tmp_path):
    """§10.5 gate 5: write with content: <blob_hash> dedups without re-chunking."""
    env = _make_env(tmp_path)
    body = b"dedupe me\n"
    # Land the blob via a bytes-mode write
    first = _run(_exec(env, "write", target=f"{env.prefix}a.txt", params={"bytes": body}))
    blob_hash = first["result"]["data"]["content"]

    # Now write to a second path by content reference — no re-transmit.
    dedup = _run(
        _exec(env, "write", target=f"{env.prefix}b.txt", params={"content": blob_hash})
    )
    assert dedup["status"] == 200
    assert dedup["result"]["data"]["content"] == blob_hash
    # Disk side matches too
    assert (Path(env.fs_root) / "b.txt").read_bytes() == body


_SOME_HASH = b"\x00" + b"\x11" * 32


@pytest.mark.parametrize(
    "params",
    [
        pytest.param({"bytes": b"a", "content": _SOME_HASH}, id="both non-empty"),
        # Presence, not non-emptiness (§4.3): a zero value is a present value
        # (core §1.3), so each of these is BOTH set, never one.
        pytest.param({"bytes": b"", "content": _SOME_HASH}, id="empty bytes and a hash"),
        pytest.param({"bytes": b"a", "content": b""}, id="bytes and an empty content"),
        pytest.param({"bytes": b"", "content": b""}, id="both empty"),
    ],
)
def test_write_both_modes_set_is_400_ambiguous_input(tmp_path, params):
    """`DOMAIN-LOCAL-FILES` v1.4 §3.2 presence rule and Appendix A: both set is
    `400 ambiguous_input`, the code — through v1.3 the discriminator was a
    label inside an `invalid_params` message, which a caller cannot branch on.
    go's row: `local_files.write_rejects_both_set`."""
    env = _make_env(tmp_path)
    resp = _run(_exec(env, "write", target=f"{env.prefix}x.txt", params=params))
    assert (resp["status"], resp["result"]["data"]["code"]) == (400, "ambiguous_input"), resp
    assert not (Path(env.fs_root) / "x.txt").exists()


def test_write_oversized_bytes_mode_returns_graceful_400(tmp_path):
    """V1 behavioral gate (v1.3 §10.5): a 20 MiB bytes-mode payload
    returns ``400 invalid_params`` — never a crash, panic, or hung
    connection. The protocol-level path for >16 MiB files is
    content-mode (the SDK wrapper routes between modes per §3.2 L1).
    """
    env = _make_env(tmp_path)
    oversized = b"X" * (20 * 1024 * 1024)
    resp = _run(
        _exec(
            env,
            "write",
            target=f"{env.prefix}huge.bin",
            params={"bytes": oversized},
        )
    )
    assert resp["status"] == 400
    assert resp["result"]["data"]["code"] == "invalid_params"
    assert "frame ceiling" in resp["result"]["data"]["message"]


@pytest.mark.parametrize(
    "params",
    [
        pytest.param({}, id="neither member"),
        # Absent and null are one thing for application logic (core §1.3).
        pytest.param({"bytes": None, "content": None}, id="both null"),
        pytest.param({"create_dirs": True}, id="only create_dirs"),
    ],
)
def test_write_neither_mode_set_is_400_missing_input(tmp_path, params):
    """`DOMAIN-LOCAL-FILES` v1.4 §3.2 and Appendix A: neither set is
    `400 missing_input`. go's row: `local_files.write_rejects_neither_set`."""
    env = _make_env(tmp_path)
    resp = _run(_exec(env, "write", target=f"{env.prefix}x.txt", params=params))
    assert (resp["status"], resp["result"]["data"]["code"]) == (400, "missing_input"), resp


@pytest.mark.parametrize(
    "content",
    [
        pytest.param(b"", id="an empty byte string"),
        pytest.param(b"\x00\x11", id="a truncated digest"),
        pytest.param("not a hash", id="text"),
        pytest.param(7, id="an integer"),
    ],
)
def test_a_present_content_that_is_not_a_hash_is_400_invalid_params(tmp_path, content):
    """A present `content` is judged by what the field says it is, never read
    as absent (core §1.3: a zero value is a present value). §3.2 types it
    `system/hash`; one that does not decode is not a value of that type, and
    `params.data` is the handler's to judge (core §5.2) — `400 invalid_params`,
    never `missing_input` (it is present) and never `404 content_not_found` (it
    names no hash to be held or not)."""
    env = _make_env(tmp_path)
    resp = _run(_exec(env, "write", target=f"{env.prefix}x.txt", params={"content": content}))
    assert (resp["status"], resp["result"]["data"]["code"]) == (400, "invalid_params"), resp


def test_a_present_bytes_that_is_not_bytes_is_400_invalid_params(tmp_path):
    """`bytes` is `primitive/bytes`; text there is present and the wrong type."""
    env = _make_env(tmp_path)
    resp = _run(_exec(env, "write", target=f"{env.prefix}x.txt", params={"bytes": "text"}))
    assert (resp["status"], resp["result"]["data"]["code"]) == (400, "invalid_params"), resp


def test_write_content_mode_missing_blob_returns_404(tmp_path):
    env = _make_env(tmp_path)
    bogus = b"\x00" + b"\xFE" * 32
    resp = _run(
        _exec(env, "write", target=f"{env.prefix}x.txt", params={"content": bogus})
    )
    assert resp["status"] == 404
    assert resp["result"]["data"]["code"] == "content_not_found"


def test_write_inline_include_above_boundary(tmp_path):
    """v1.2 §10.1 write-side MUST: chunks NOT inlined above INLINE_THRESHOLD."""
    env = _make_env(tmp_path)
    body = b"X" * (INLINE_THRESHOLD + 1)
    resp = _run(
        _exec(env, "write", target=f"{env.prefix}big.bin", params={"bytes": body})
    )
    blob_hash = resp["result"]["data"]["content"]
    included = resp["envelope_included"]
    assert blob_hash in included
    blob = included[blob_hash]
    for ch in blob["data"]["chunks"]:
        assert ch not in included, "write-side §10.1: no chunks above 64 KiB"


def test_write_inline_include_at_boundary(tmp_path):
    """v1.2 §10.1 write-side MUST: chunks INLINED at INLINE_THRESHOLD."""
    env = _make_env(tmp_path)
    body = b"W" * INLINE_THRESHOLD
    resp = _run(
        _exec(env, "write", target=f"{env.prefix}small.bin", params={"bytes": body})
    )
    blob_hash = resp["result"]["data"]["content"]
    included = resp["envelope_included"]
    blob = included[blob_hash]
    for ch in blob["data"]["chunks"]:
        assert ch in included, "write-side §10.1: chunks inlined at boundary"


def test_write_read_only_root_returns_403(tmp_path):
    env = _make_env(tmp_path)
    env.extension.roots["shared"].read_only = True
    resp = _run(
        _exec(env, "write", target=f"{env.prefix}x.txt", params={"bytes": b"x"})
    )
    assert resp["status"] == 403
    assert resp["result"]["data"]["code"] == "read_only_root"


def test_create_dirs_creates_parent(tmp_path):
    env = _make_env(tmp_path)
    target = f"{env.prefix}subdir/nested.txt"
    resp = _run(
        _exec(
            env,
            "write",
            target=target,
            params={"bytes": b"nested\n", "create_dirs": True},
        )
    )
    assert resp["status"] == 200
    assert (Path(env.fs_root) / "subdir" / "nested.txt").read_bytes() == b"nested\n"


# -----------------------------------------------------------------------------
# 4. Cross-handler blob-hash convergence (§10.5 gate 1)
# -----------------------------------------------------------------------------


def test_cross_handler_blob_hash_convergence(tmp_path):
    """Same bytes through the CONTENT substrate and through host/filesystem:read
    must produce byte-identical blob hashes — the v1.2 load-bearing property.
    """
    env = _make_env(tmp_path)
    body = b"the same bytes go through both paths"
    (Path(env.fs_root) / "same.txt").write_bytes(body)

    expected = build_blob(body).blob_hash
    resp = _run(_exec(env, "read", target=f"{env.prefix}same.txt"))
    actual = resp["result"]["data"]["content"]
    assert actual == expected, "cross-handler blob-hash convergence (§10.5 gate 1)"


# -----------------------------------------------------------------------------
# 5. Path traversal (§8.3)
# -----------------------------------------------------------------------------


def test_atomic_write_runs_directory_fsync(tmp_path):
    """F-3 spot check: ``atomic_write_file`` runs the full
    fsync(file)+rename+fsync(dir) recipe. We can't fault-inject a
    power loss in unit tests, but we can spy on the os.fsync call
    pattern and verify both the file-fd and the dir-fd are sync'd.
    """
    import unittest.mock as _mock

    from entity_handlers.host_filesystem.operations import atomic_write_file

    target = str(tmp_path / "durable.bin")
    fsync_targets: list[int] = []
    real_fsync = os.fsync

    def _spy_fsync(fd: int) -> None:
        fsync_targets.append(fd)
        real_fsync(fd)

    with _mock.patch.object(os, "fsync", side_effect=_spy_fsync):
        atomic_write_file(target, b"durable\n")
    # Two fsyncs: one for the file-fd, one for the dir-fd. The actual
    # fd values aren't comparable across runs; the count is the
    # contract we're enforcing.
    assert len(fsync_targets) == 2, (
        f"atomic_write_file MUST fsync both the file and the parent "
        f"directory (PostgreSQL durable_rename pattern); got "
        f"{len(fsync_targets)} fsync calls"
    )
    assert Path(target).read_bytes() == b"durable\n"


def test_hfs_21_a_path_that_is_not_nfc_is_malformed_and_binds_nothing(tmp_path):
    """Am. 10 A10-1 / ``HFS-21``: a request naming a decomposed form of a
    name is ``400 malformed_resource`` — the handler never normalizes the
    caller's path, since the answer would name a path the caller did not
    send — and nothing is bound under it. Control: the NFC name reads the
    disk's NFD file (§8.5a: a name the disk holds in another form is the
    bound file, not a new one), and binds under the NFC name."""
    env = _make_env(tmp_path)
    nfc = "caf\u00e9"
    nfd = "cafe\u0301"
    (Path(env.fs_root) / nfd).write_bytes(b"hello\n")
    tree = env.pathway.entity_tree

    resp = _run(_exec(env, "read", target=f"{env.prefix}{nfd}"))
    assert (resp["status"], resp["result"]["data"]["code"]) == (400, "malformed_resource")
    assert tree.get(tree.normalize_uri(f"{env.prefix}{nfd}")) is None

    resp = _run(_exec(env, "read", target=f"{env.prefix}{nfc}"))
    assert resp["status"] == 200, resp
    assert resp["result"]["data"]["path"] == nfc
    assert tree.get(tree.normalize_uri(f"{env.prefix}{nfc}")) is not None


def test_a_path_that_is_not_utf8_is_malformed(tmp_path):
    """§8.5a: a name that is not valid UTF-8 is never bound, so a request
    naming one (a surrogate-escaped string) is ``400 malformed_resource``."""
    env = _make_env(tmp_path)
    bad_name_bytes = b"bad\xff\xfename.bin"
    with open(os.path.join(env.fs_root.encode(), bad_name_bytes), "wb") as fp:
        fp.write(b"x")
    surrogate_name = bad_name_bytes.decode("utf-8", "surrogateescape")
    resp = _run(_exec(env, "read", target=f"{env.prefix}{surrogate_name}"))
    assert (resp["status"], resp["result"]["data"]["code"]) == (400, "malformed_resource")


def test_read_rejects_leaf_symlink(tmp_path):
    """F-4 defense: a leaf symlink at the read target raises ELOOP via
    ``O_NOFOLLOW`` and surfaces as ``path_traversal_rejected``.

    The pre-fix code resolved the parent dir via ``realpath`` then
    joined the basename — a symlink at the leaf would be followed by
    the subsequent ``open(fs_path, "rb")``, escaping the root. The
    ``_open_read_nofollow`` fix passes ``O_NOFOLLOW`` so the OS
    rejects the open with errno 40 before we read a byte.
    """
    env = _make_env(tmp_path)
    # Land an "outside" file the symlink would point to
    outside = tmp_path / "outside.secret"
    outside.write_bytes(b"sensitive\n")
    # Create a symlink at the leaf inside the mapped root
    inside_link = Path(env.fs_root) / "trapdoor.txt"
    os.symlink(outside, inside_link)

    resp = _run(_exec(env, "read", target=f"{env.prefix}trapdoor.txt"))
    assert resp["status"] == 403
    assert resp["result"]["data"]["code"] == "path_traversal_rejected"


def test_read_rejects_dangling_leaf_symlink(tmp_path):
    """§10.5 V4: a leaf symlink whose target does NOT exist here is
    still ``403 path_traversal_rejected`` — not ``404``.

    ``test_read_rejects_leaf_symlink`` above only covers a link whose
    target resolves, and that case reached the ``O_NOFOLLOW`` open and
    answered 403 by accident of ordering. The interesting shape is the
    one the cross-impl validator plants: the peer runs in a container,
    the link points at a host path, and nothing at that path exists
    inside the peer's filesystem view. ``os.path.exists`` follows the
    link, reports False, and the handler answered ``404
    file_not_found`` — masking the traversal with an existence answer.
    A caller cannot tell "absent" from "defended", and 404 is also
    exactly what an impl with NO leaf-symlink defense returns.
    """
    env = _make_env(tmp_path)
    # Point outside the root at a path that does not exist at all.
    inside_link = Path(env.fs_root) / "dangling.txt"
    os.symlink(tmp_path / "nowhere" / "absent.secret", inside_link)

    resp = _run(_exec(env, "read", target=f"{env.prefix}dangling.txt"))
    assert resp["status"] == 403
    assert resp["result"]["data"]["code"] == "path_traversal_rejected"


def test_list_rejects_escaping_leaf_symlink(tmp_path):
    """§8.3 applies to every operation, not just read.

    ``list`` had the same ``os.path.exists`` ordering, so a symlinked
    directory escaping the root answered by existence rather than by
    the traversal rule.
    """
    env = _make_env(tmp_path)
    outside_dir = tmp_path / "outside-tree"
    outside_dir.mkdir()
    (outside_dir / "secret.md").write_bytes(b"x")
    os.symlink(outside_dir, Path(env.fs_root) / "escape-dir")

    resp = _run(_exec(env, "list", target=f"{env.prefix}escape-dir"))
    assert resp["status"] == 403
    assert resp["result"]["data"]["code"] == "path_traversal_rejected"


def test_leaf_symlink_inside_root_is_not_a_traversal(tmp_path):
    """Containment is the test, not "is a symlink".

    A leaf symlink resolving to a path INSIDE the root does not escape
    anything, so ``resolve_fs_path`` must not raise on it. The read
    path still refuses it at ``O_NOFOLLOW`` — this pins that the
    refusal comes from the leaf-open policy, not from a traversal
    verdict that would also condemn in-root links for other callers.
    """
    from entity_handlers.host_filesystem.config import resolve_fs_path

    env = _make_env(tmp_path)
    (Path(env.fs_root) / "real.md").write_bytes(b"inside\n")
    os.symlink(Path(env.fs_root) / "real.md", Path(env.fs_root) / "alias.md")

    root = next(iter(env.extension.roots.values()))
    # Does not raise — the target is inside the root.
    resolve_fs_path(root, f"{env.prefix}alias.md")


def test_read_path_traversal_rejected(tmp_path):
    env = _make_env(tmp_path)
    # ../ escape: the canonical resolution lands outside the root,
    # which the spec §8.3 path-security check must reject.
    resp = _run(
        _exec(env, "read", target=f"{env.prefix}../escape.txt")
    )
    assert resp["status"] == 403
    assert resp["result"]["data"]["code"] == "path_traversal_rejected"


# -----------------------------------------------------------------------------
# 6. List + glob filters
# -----------------------------------------------------------------------------


def test_list_returns_directory_with_children(tmp_path):
    env = _make_env(tmp_path)
    (Path(env.fs_root) / "a.md").write_bytes(b"a")
    (Path(env.fs_root) / "b.md").write_bytes(b"b")
    (Path(env.fs_root) / "skip.tmp").write_bytes(b"x")
    os.makedirs(Path(env.fs_root) / "sub")

    resp = _run(_exec(env, "list", target=env.prefix))
    assert resp["status"] == 200
    assert resp["result"]["type"] == TYPE_DIRECTORY
    names = {c["name"] for c in resp["result"]["data"]["children"]}
    assert {"a.md", "b.md", "skip.tmp", "sub"} == names


def test_list_applies_exclude_glob(tmp_path):
    env = _make_env(tmp_path)
    env.extension.roots["shared"].exclude = ["*.tmp"]
    (Path(env.fs_root) / "a.txt").write_bytes(b"a")
    (Path(env.fs_root) / "junk.tmp").write_bytes(b"x")

    resp = _run(_exec(env, "list", target=env.prefix))
    names = {c["name"] for c in resp["result"]["data"]["children"]}
    assert names == {"a.txt"}, "*.tmp must be excluded by glob filter"


def test_list_include_is_files_only(tmp_path):
    """The include filter applies to files only — directories descend regardless.

    Per Amendment 1 / §2.5 admission rule: an include of ``*.md`` must
    still show subdirectories so the user can navigate into them.
    """
    env = _make_env(tmp_path)
    env.extension.roots["shared"].include = ["*.md"]
    (Path(env.fs_root) / "readme.md").write_bytes(b"#")
    (Path(env.fs_root) / "skip.txt").write_bytes(b"x")
    os.makedirs(Path(env.fs_root) / "docs")

    resp = _run(_exec(env, "list", target=env.prefix))
    names = {c["name"] for c in resp["result"]["data"]["children"]}
    # Subdirectory included; .txt excluded by positive filter
    assert names == {"readme.md", "docs"}


# -----------------------------------------------------------------------------
# 7. Delete
# -----------------------------------------------------------------------------


def test_delete_round_trip(tmp_path):
    env = _make_env(tmp_path)
    target = f"{env.prefix}gone.txt"
    _run(_exec(env, "write", target=target, params={"bytes": b"bye\n"}))

    resp = _run(_exec(env, "delete", target=target))
    assert resp["status"] == 200
    assert resp["result"]["type"] == TYPE_DELETED
    assert resp["result"]["data"]["existed"] is True
    assert not (Path(env.fs_root) / "gone.txt").exists()


def test_delete_missing_file_reports_not_existed(tmp_path):
    env = _make_env(tmp_path)
    resp = _run(_exec(env, "delete", target=f"{env.prefix}ghost.txt"))
    assert resp["status"] == 200
    assert resp["result"]["data"]["existed"] is False


# -----------------------------------------------------------------------------
# 8. Edit-stability spot check (§10.5 gate 3, conservative 75% floor)
# -----------------------------------------------------------------------------


def test_edit_stability_retains_most_chunks(tmp_path):
    env = _make_env(tmp_path)
    body = bytearray(6 * 1024 * 1024)
    for i in range(len(body)):
        body[i] = i % 251
    base_target = f"{env.prefix}edit-base.bin"
    edit_target = f"{env.prefix}edit-after.bin"

    _run(_exec(env, "write", target=base_target, params={"bytes": bytes(body)}))
    edited = bytearray(body)
    edited[len(edited) // 2] ^= 0xFF
    _run(
        _exec(env, "write", target=edit_target, params={"bytes": bytes(edited)})
    )

    # Compare blob chunk lists by re-running the substrate.
    base_chunks = build_blob(bytes(body)).blob.data["chunks"]
    edit_chunks = build_blob(bytes(edited)).blob.data["chunks"]
    base_set = {bytes(c) for c in base_chunks}
    reused = sum(1 for c in edit_chunks if bytes(c) in base_set)
    min_reuse = (len(edit_chunks) * 3) // 4
    assert reused >= min_reuse, (
        f"edit stability: reused {reused}/{len(edit_chunks)} chunks "
        f"(< {min_reuse} required by §10.5 gate 3)"
    )


# -----------------------------------------------------------------------------
# 9. Watch where no watcher runs (§10.1) — the watcher itself is
#    tests/unit/test_host_filesystem_watcher.py
# -----------------------------------------------------------------------------


def test_watch_where_no_watcher_runs_is_unsupported_operation(tmp_path, monkeypatch):
    """§10.1: a host with no platform-native watcher omits `watch`, and a
    caller receives `501 unsupported_operation` per `ENTITY-CORE-PROTOCOL`
    §3.3 / §6.2 — never a config-only success. (The domain spec names the core
    row, not a code of its own: this row asserted `unknown_operation` until
    0.8.2.7, with a docstring that attributed that spelling to the spec.)"""
    from entity_handlers.host_filesystem import handler as handler_mod

    monkeypatch.setattr(handler_mod, "inotify_available", lambda: False)
    env = _make_env(tmp_path)
    resp = _run(_exec(env, "watch", target=f"{env.prefix[:-1]}", params={"action": "start"}))
    assert resp["status"] == 501
    assert resp["result"]["data"]["code"] == "unsupported_operation"


# -----------------------------------------------------------------------------
# 10. Reverse-write — tree put under a root projects to disk
# -----------------------------------------------------------------------------



def _supplying_writer(pathway):
    """A tree write whose writer supplied the blob and every chunk.

    §16.1: the reverse write projects only what the writer could have placed,
    so a row about what happens AFTER admission names such a writer. A
    `bootstrap()` context names no writer and now admits nothing.
    """
    from entity_core.storage.emit import EmitContext

    return EmitContext(source="handler", admit=pathway.content_store.get)

def test_reverse_write_uses_incoming_chunk_size_for_circuit_breaker(tmp_path):
    """Amendment 3 §5.5 normative MUST: the circuit-breaker recompute
    MUST use the incoming blob's ``chunk_size`` field, not the
    consumer's local CHUNK_SIZE.

    Scenario (the cross-impl bug Rust surfaced): peer A
    chunks a file at 4 MiB; peer B receives the file entity + blob +
    chunks via sync. Peer B already has the bytes on disk (from a
    prior write at the same chunk_size). The circuit breaker MUST
    rechunk peer B's on-disk file at the *incoming* chunk_size (4
    MiB) — not at peer B's local CHUNK_SIZE (which under
    CONTENT v3.6 will be 1 MiB). Using the wrong chunk_size produces
    a different blob hash, makes the circuit-breaker say "diverges,"
    and triggers a spurious rewrite + loop.

    We construct the scenario by:
    1. Build a blob via the substrate using a *non-default* chunk
       size (we use 256 KiB so the test is fast yet not the local
       default).
    2. Land the blob + chunks in the content store.
    3. Pre-write the same bytes to disk so the circuit-breaker check
       has a target to compare against.
    4. Emit the file-entity into the tree (simulates remote sync).
    5. Assert the FS file is NOT rewritten (mtime unchanged) — proves
       the circuit-breaker fired AND used incoming_chunk_size.
    """
    async def _drive():
        env = _make_env(tmp_path)
        body = b"chunk-size cross-peer scenario\n" * 5000  # ~150 KiB
        non_default = 256 * 1024  # 256 KiB, far from CHUNK_SIZE
        assert non_default != CHUNK_SIZE

        # Build the blob at the non-default size (simulates a remote
        # peer's choice) and land it in the content store
        result = recompute_blob(body, chunking=CHUNKING_FASTCDC_NC2, chunk_size=non_default)
        store = env.pathway.content_store
        for chunk in result.chunks:
            store.put(chunk)
        store.put(result.blob)

        # Pre-write the same bytes to disk via the FS — bypass the
        # handler so we don't warm the stat-cache; the §5.5 fix is the
        # rechunk path's correctness, not the cache fast-path.
        target_path = Path(env.fs_root) / "shared.bin"
        target_path.write_bytes(body)
        pre_mtime_ns = target_path.stat().st_mtime_ns

        # Build a file entity referencing the blob; emit into the
        # tree. The reverse-write listener fires; the circuit-breaker
        # MUST rechunk at non_default (256 KiB), produce the same
        # hash as result.blob_hash, and skip the rewrite.
        file_entity = Entity(
            type=TYPE_BUNDLE_FILE,
            data={
                "content": result.blob_hash,
            },
        )

        env.pathway.emit(
            f"{env.prefix}shared.bin",
            file_entity,
            _supplying_writer(env.pathway),
        )
        # Wait for the async listener to process; reverse-write fires
        # via the loop's executor.
        for _ in range(100):
            await asyncio.sleep(0.01)
        post_mtime_ns = target_path.stat().st_mtime_ns

        assert post_mtime_ns == pre_mtime_ns, (
            "Amendment 3 §5.5 MUST: circuit-breaker MUST use incoming "
            "blob's chunk_size — pre-existing bytes on disk should NOT "
            "be rewritten when content matches. Pre-fix code used "
            "CHUNK_SIZE → mismatched hash → spurious rewrite."
        )
        # Sanity: on-disk content unchanged
        assert target_path.read_bytes() == body

    _run(_drive())


def test_streaming_reverse_write_above_threshold(tmp_path, monkeypatch):
    """v1.3 §5.3 L4 SHOULD: reverse-write streams reassembly for blob
    sizes ≥ _STREAMING_THRESHOLD.

    We monkeypatch the threshold down so we don't have to allocate
    64 MiB in a unit test, then assert the streaming code path is
    chosen (via a spy on atomic_write_file_stream).
    """
    import unittest.mock as _mock

    from entity_handlers.host_filesystem import reverse as _reverse_mod

    # Lower threshold so a tiny payload is "large enough" to stream.
    monkeypatch.setattr(_reverse_mod, "_STREAMING_THRESHOLD", 1024)

    async def _drive():
        env = _make_env(tmp_path)
        body = b"big enough\n" * 200  # ~2 KiB > 1 KiB threshold

        result = build_blob(body)
        store = env.pathway.content_store
        for chunk in result.chunks:
            store.put(chunk)
        store.put(result.blob)

        stream_calls = []
        real_stream_write = _reverse_mod.atomic_write_file_stream

        def _spy(fs_path, blocks, **kw):
            stream_calls.append(fs_path)
            return real_stream_write(fs_path, blocks, **kw)

        with _mock.patch.object(
            _reverse_mod, "atomic_write_file_stream", side_effect=_spy
        ):
            file_entity = Entity(
                type=TYPE_BUNDLE_FILE,
                data={
                    "content": result.blob_hash,
                },
            )
            env.pathway.emit(
                f"{env.prefix}big.txt", file_entity, _supplying_writer(env.pathway)
            )
            for _ in range(100):
                await asyncio.sleep(0.01)
                if (Path(env.fs_root) / "big.txt").exists():
                    break

        assert len(stream_calls) == 1, (
            "v1.3 §5.3 L4: blobs ≥ threshold MUST take the streaming path; "
            f"observed {len(stream_calls)} stream-write call(s)"
        )
        assert (Path(env.fs_root) / "big.txt").read_bytes() == body

    _run(_drive())


def test_stat_cache_skips_rechunk_on_match(tmp_path):
    """v1.3 §10.2 L7 fast path: when the stat-cache has a hit for the
    on-disk file and the cached hash equals the incoming blob hash,
    the reverse-write circuit breaker MUST NOT rechunk.

    We instrument ``recompute_blob`` for the duration of the second
    emit; if the rechunk path is exercised the spy fires. The cache
    is warmed by an initial handler-side read.
    """
    async def _drive():
        env = _make_env(tmp_path)
        body = b"steady state\n"
        target = f"{env.prefix}stable.txt"

        # 1. Write through the handler so the file lands on disk + the
        #    cache is warmed (handle_write stores the cache entry).
        write_resp = await _exec(env, "write", target=target, params={"bytes": body})
        blob_hash = write_resp["result"]["data"]["content"]

        # Give the loop-back reverse-write a chance to fire and skip
        # via the recent-write tracker.
        await asyncio.sleep(0.05)

        # 2. Now simulate a remote sync delivery: emit the SAME file
        #    entity again. The cache says disk already matches; the
        #    rechunk path MUST NOT fire.
        import unittest.mock as _mock

        from entity_handlers.host_filesystem import reverse as _reverse_mod

        # The recompute chunks through `recompute_blob` at the blob's own
        # `chunking` and `chunk_size` (LOCAL-FILES 1.6 §5.5).
        fastcdc_calls: list[int] = []
        real_build = _reverse_mod.recompute_blob

        def _spy_build(data, **kw):
            fastcdc_calls.append(len(data))
            return real_build(data, **kw)

        with _mock.patch.object(_reverse_mod, "recompute_blob", side_effect=_spy_build):
            file_entity = Entity(
                type=TYPE_BUNDLE_FILE,
                data={
                    "content": blob_hash,
                },
            )
            env.pathway.emit(target, file_entity, _supplying_writer(env.pathway))
            # Yield to let the async listener run
            for _ in range(50):
                await asyncio.sleep(0.01)

        assert fastcdc_calls == [], (
            "L7 stat-cache hit must skip the rechunk; "
            f"observed {len(fastcdc_calls)} rechunk(s) instead"
        )

    _run(_drive())


def test_reverse_write_rejects_path_traversal(tmp_path):
    """v1.3 §8.3 reverse-write coverage MUST: the reverse-write hook
    MUST apply the canonical path-resolution defenses, not bypass
    them via bare path-join. Go's L5 audit (commit ba21372) found Go
    had this bypass; Python is clean (both ``_reverse_write`` and
    ``_reverse_delete`` go through ``resolve_fs_path``). This test
    is the regression gate that confirms it stays clean.

    We construct a file entity with a tree path that escapes the root
    via ``../`` and assert the reverse-write hook rejects it (no disk
    write occurs outside the root).
    """
    async def _drive():
        env = _make_env(tmp_path)
        body = b"shouldn't escape\n"

        # Pre-land the blob
        result = build_blob(body)
        store = env.pathway.content_store
        for chunk in result.chunks:
            store.put(chunk)
        store.put(result.blob)

        # Construct a tree path that, after stripping the prefix,
        # yields a relative_path with ``..`` segments. resolve_fs_path
        # MUST reject this; the reverse-write hook MUST honor that.
        # NOTE: tree-layer V7 §1.4 + CleanPath traversal rejection
        # would normally reject this upstream — we explicitly skip
        # that via direct EmitPathway.emit so the test exercises the
        # *local-files-layer* defense (the spec's "tree-layer
        # dependency" disclaimer warns this can change).
        escape_target = f"{env.prefix}../outside-root.txt"

        file_entity = Entity(
            type=TYPE_BUNDLE_FILE,
            data={
                "content": result.blob_hash,
            },
        )

        try:
            env.pathway.emit(
                escape_target, file_entity, _supplying_writer(env.pathway)
            )
        except Exception:
            # Upstream tree layer may reject the path before we get
            # to the local-files defense. That's an acceptable
            # outcome — defense-in-depth.
            return
        for _ in range(50):
            await asyncio.sleep(0.01)

        # Nothing should have been written outside the configured root.
        outside = tmp_path / "outside-root.txt"
        assert not outside.exists(), (
            "v1.3 §8.3 reverse-write coverage MUST: reverse-write hook "
            "must reject path-traversal via resolve_fs_path"
        )

    _run(_drive())


def test_reverse_delete_uses_resolver(tmp_path):
    """v1.3 §8.3 reverse-delete coverage MUST: reverse-delete goes through a
    containment resolver before it touches the disk.

    Verifies via source inspection. A static guard so a future refactor that
    bypasses the resolver fails CI. Since links are bundle entries (FILES
    A14-1) the resolver is ``resolve_no_follow``: the parent-traversal defense
    stands, and the leaf is never followed — a link is deleted as a link
    (``test_host_filesystem_links_and_directories``).
    """
    import inspect

    from entity_handlers.host_filesystem import reverse as _reverse_mod

    src = inspect.getsource(_reverse_mod._reverse_delete)
    assert "resolve_fs_path" in src or "resolve_no_follow" in src, (
        "v1.3 §8.3 reverse-delete MUST go through resolve_fs_path; "
        "bare path-join bypasses both parent-traversal and leaf-symlink "
        "defenses (Go's L5 audit found this in their impl)"
    )


def test_reverse_write_projects_tree_to_disk(tmp_path):
    """A tree write under the configured prefix produces an actual file.

    Simulates the sync path: an external tree:put lands a file entity
    pointing at a content-store blob; the reverse-write listener
    reassembles the blob and atomically writes the disk file. The
    listener runs as a Phase-2 async subscription off the cascade
    (review F-1), so the test drives an event loop and yields until
    the executor-side FS work completes.
    """
    async def _drive():
        env = _make_env(tmp_path)
        body = b"propagated via tree\n"
        # Land the blob first so reverse-write can resolve it
        result = build_blob(body)
        store = env.pathway.content_store
        for chunk in result.chunks:
            store.put(chunk)
        store.put(result.blob)

        # Build a file entity referencing that blob and emit it into the
        # tree under the mapped prefix (not via the handler — this
        # models an external sync delivery, not a local write).
        file_entity = Entity(
            type=TYPE_BUNDLE_FILE,
            data={
                "content": result.blob_hash,
            },
        )

        env.pathway.emit(
            f"{env.prefix}from-sync.txt",
            file_entity,
            _supplying_writer(env.pathway),
        )
        # The async listener fires via loop.create_task; the FS work
        # runs in a default-executor thread. Yield repeatedly until the
        # file appears or we time out (the rechunk on this tiny body
        # is < 1 ms, so this loop converges almost immediately).
        on_disk = Path(env.fs_root) / "from-sync.txt"
        import asyncio as _asyncio

        for _ in range(200):
            await _asyncio.sleep(0.01)
            if on_disk.exists():
                break
        assert on_disk.exists(), "reverse-write must project tree changes to disk"
        assert on_disk.read_bytes() == body

    _run(_drive())


# -----------------------------------------------------------------------------
# §8.3 containment is a COMPONENT boundary — LF-CONTAIN-BOUNDARY-1
#
# core-go's containment prefix test had no component boundary, so `/srv/peerroot`
# contained `/srv/peerroot-backup`. Arch took the spec defect as theirs (§8.3's
# own pseudocode read as a raw string prefix test) and restructured §8.3
# invariant-first with the boundary as its own MUST.
#
# py holds on both sides, but by *construction* rather than by assertion — the
# filesystem side appends os.sep before comparing, the tree side normalizes every
# prefix to end in "/". Construction is exactly what a later simplification
# removes without noticing, and the go packet is explicit that the V4 probe is
# read-only and structurally cannot reach this: "V4a green is not containment
# audited." So it gets pinned here instead.
# -----------------------------------------------------------------------------


def test_sibling_root_with_shared_prefix_is_not_contained(tmp_path):
    """The go shape, on py's filesystem-side comparison: a sibling directory
    whose name merely *starts with* the root's name is outside it."""
    from entity_handlers.host_filesystem.config import RootMapping, resolve_fs_path

    root_dir = tmp_path / "peerroot"
    sibling = tmp_path / "peerroot-backup"
    root_dir.mkdir()
    sibling.mkdir()
    (sibling / "secret.txt").write_text("not yours")

    root = RootMapping(
        name="r", prefix="host/filesystem/r/", filesystem_root=str(root_dir),
    )
    # `..` back out and into the sibling — the resolved path is
    # `<tmp>/peerroot-backup/secret.txt`, which shares every byte of
    # `<tmp>/peerroot` as a raw string prefix.
    with pytest.raises(PermissionError):
        resolve_fs_path(root, "host/filesystem/r/../peerroot-backup/secret.txt")


def test_root_itself_is_contained(tmp_path):
    """The other half of the boundary: equality still counts as inside. A
    boundary check written as `startswith(root + sep)` alone would reject the
    root — over-strict is a defect too, just a quieter one."""
    from entity_handlers.host_filesystem.config import RootMapping, resolve_fs_path

    root_dir = tmp_path / "peerroot"
    root_dir.mkdir()
    (root_dir / "ok.txt").write_text("mine")
    root = RootMapping(
        name="r", prefix="host/filesystem/r/", filesystem_root=str(root_dir),
    )
    fs_path, rel = resolve_fs_path(root, "host/filesystem/r/ok.txt")
    assert fs_path == str(root_dir / "ok.txt")
    assert rel == "ok.txt"


def test_tree_prefix_match_respects_the_component_boundary():
    """The same rule on the *tree* side, which is where a mis-route rather than
    an escape would happen: `host/filesystem/shared/` must not claim a path under
    `host/filesystem/shared-evil/`."""
    from entity_handlers.host_filesystem.config import RootMapping, find_root_mapping

    shared = RootMapping(
        name="shared", prefix="host/filesystem/shared/", filesystem_root="/srv/shared",
    )
    roots = {"shared": shared}
    assert find_root_mapping(roots, "host/filesystem/shared/a.txt") is shared
    assert find_root_mapping(roots, "host/filesystem/shared-evil/a.txt") is None
