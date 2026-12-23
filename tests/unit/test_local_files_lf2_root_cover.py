"""LF-ROOT-COVER-1 (`PROPOSAL-WRITING-A-LOCAL-FILES-ROOT-IS-ADMINISTRATION-AND-THE-HANDLER-S-GRANT-COVERS-EVERY-ROOT-IT-SERVES`
LF-2), in process: a root whose prefix the handler's grant does not cover is not
mounted — nothing of it is served or written — and the control, a covered prefix,
mounts and its reverse write reaches the disk.

py builds no watcher, so the row's *"its watcher configuration reads `status:
"error"`"* has nothing here to read; the mount refusal is the half that applies.
"""

from __future__ import annotations

import os

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer.extensions import ExtensionContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitContext, EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_handlers.content.chunking import build_blob
from entity_handlers.local_files.config import root_config_path
from entity_handlers.local_files.extension import LocalFilesExtension
from entity_handlers.local_files.types import TYPE_ROOT_CONFIG
from tests.unit.test_local_files_content_mode_admits_by_l import _cap, _supplied
from tests.unit.test_local_files_handler import _Env, _make_env
from tests.unit.test_local_files_reverse_write_admits_for_the_writer import _put, _run, _settle

UNCOVERED = "apps/folder/"


def _ext(pathway: EmitPathway, kp: Keypair) -> LocalFilesExtension:
    ext = LocalFilesExtension()
    ext.initialize(ExtensionContext(keypair=kp, emit_pathway=pathway))
    return ext


def test_add_root_refuses_an_uncovered_prefix_and_persists_nothing(tmp_path):
    kp = Keypair.generate()
    pathway = EmitPathway(ContentStore(), EntityTree(kp.peer_id))
    ext = _ext(pathway, kp)
    with pytest.raises(ValueError, match=UNCOVERED):
        ext.declare_own_state([])  # L-10: an in-memory peer keeps nothing on disk
        ext.add_root("app", prefix=UNCOVERED, filesystem_root=str(tmp_path / "fs"))
    assert "app" not in ext.roots
    tree = pathway.entity_tree
    assert tree.get(tree.normalize_uri(root_config_path("app"))) is None


def test_a_stored_uncovered_root_is_not_mounted_and_a_put_reaches_no_disk(tmp_path):
    async def go():
        kp = Keypair.generate()
        pathway = EmitPathway(ContentStore(), EntityTree(kp.peer_id))
        fs_root = str(tmp_path / "fs")
        os.makedirs(fs_root)
        # The deployment wrote the root (administration, LF-1); restart reads it.
        pathway.emit(
            root_config_path("app"),
            Entity(type=TYPE_ROOT_CONFIG, data={"prefix": UNCOVERED, "filesystem_root": fs_root}),
            EmitContext.bootstrap(),
        )
        ext = _ext(pathway, kp)
        assert "app" not in ext.roots, "an uncovered root was mounted"

        env = _Env(keypair=kp, pathway=pathway, extension=ext, handler_fn=ext.handler(),
                   fs_root=fs_root, prefix=UNCOVERED)
        body = b"for the disk\n"
        blob = build_blob(body)
        out = _put(env, "x.txt", blob.blob_hash, len(body), cap=_cap(env),
                   included=_supplied(blob.blob, *blob.chunks))
        assert not await _settle(out, expect=False), "a write reached an unmounted root's disk"
    _run(go())


def test_control_a_covered_root_mounts_and_its_put_reaches_the_disk(tmp_path):
    async def go():
        env = _make_env(tmp_path)  # local/files/shared/, inside the grant
        assert "shared" in env.extension.roots
        body = b"for the disk\n"
        blob = build_blob(body)
        out = _put(env, "x.txt", blob.blob_hash, len(body), cap=_cap(env),
                   included=_supplied(blob.blob, *blob.chunks))
        assert await _settle(out, expect=True)
    _run(go())
