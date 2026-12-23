"""`HFS-5` (EXTENSION-HOST-FILESYSTEM §2.5, §8.1): a root's name is one
lowercase path segment, and a name that is not is not configured — at
``add_root`` and when a stored configuration is read at restart — so every
operation under it answers ``404 root_mapping_not_found``.

This replaces LF-ROOT-COVER-1 (LF-2). A root is at ``host/filesystem/{root}/``
and nowhere else (proposal Amendment 4 §15.1), so the handler's declared
grant, ``host/filesystem/*``, covers every root by construction: the uncovered
prefix that row drove can no longer be named.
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
from entity_handlers.host_filesystem.config import root_config_path
from entity_handlers.host_filesystem.extension import HostFilesystemExtension
from entity_handlers.host_filesystem.types import TYPE_ROOT_CONFIG
from tests.unit.test_host_filesystem_content_mode_admits_by_l import _cap, _supplied
from tests.unit.test_host_filesystem_handler import _make_env
from tests.unit.test_host_filesystem_reverse_write_admits_for_the_writer import _put, _run, _settle

NOT_NAMES = ["Docs", "a/b", "..", "."]


def _ext(pathway: EmitPathway, kp: Keypair) -> HostFilesystemExtension:
    ext = HostFilesystemExtension()
    ext.initialize(ExtensionContext(keypair=kp, emit_pathway=pathway))
    ext.declare_own_state([])  # L-10: an in-memory peer keeps nothing on disk
    return ext


@pytest.mark.parametrize("name", NOT_NAMES)
def test_add_root_refuses_a_name_that_is_not_one_lowercase_segment(tmp_path, name):
    kp = Keypair.generate()
    pathway = EmitPathway(ContentStore(), EntityTree(kp.peer_id))
    ext = _ext(pathway, kp)
    with pytest.raises(ValueError, match="one lowercase path segment"):
        ext.add_root(name, filesystem_root=str(tmp_path / "fs"))
    assert name not in ext.roots
    tree = pathway.entity_tree
    assert tree.get(tree.normalize_uri(root_config_path(name))) is None


def test_a_stored_root_under_a_refused_name_is_not_mounted(tmp_path):
    kp = Keypair.generate()
    pathway = EmitPathway(ContentStore(), EntityTree(kp.peer_id))
    fs_root = str(tmp_path / "fs")
    os.makedirs(fs_root)
    # Whoever administers the peer wrote it; the name breaks §2.5.
    pathway.emit(
        root_config_path("Docs"),
        Entity(type=TYPE_ROOT_CONFIG, data={"filesystem_root": fs_root}),
        EmitContext.bootstrap(),
    )
    ext = _ext(pathway, kp)
    assert "Docs" not in ext.roots


def test_control_a_lowercase_root_mounts_and_its_put_reaches_the_disk(tmp_path):
    async def go():
        env = _make_env(tmp_path)  # the root `shared`
        assert "shared" in env.extension.roots
        body = b"for the disk\n"
        blob = build_blob(body)
        out = _put(env, "x.txt", blob.blob_hash, len(body), cap=_cap(env),
                   included=_supplied(blob.blob, *blob.chunks))
        assert await _settle(out, expect=True)
    _run(go())
