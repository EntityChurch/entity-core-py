"""``LF-OWN-STATE`` — L-10 (``DOMAIN-LOCAL-FILES`` v1.6 draft §11c; go
``-13-b`` §1 item 4, ``-13-e`` G-13e-1).

The peer's own state — its key material, its store, its configuration, and
those of any other peer the host runs — is never reached through a root,
whatever the root contains. A path that resolves to it or beneath it, directly
or through a link, is refused by every operation as a path outside the root
is: ``403 path_traversal_rejected``, **in the same words**, so the refusal
says nothing of where the state lives. A listing omits it. No configuration
turns it off, and a peer that cannot say where its state is configures no
root.

The two traps go met are rows here: a root named through a link (Fedora's
atomic desktops link ``/home`` to ``/var/home``), and a SQLite store's
``-journal``/``-wal``/``-shm`` files, which are the store too.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import DispatchOrigin, HandlerContext
from entity_core.peer.extensions import ExtensionContext
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_handlers import LocalFilesExtension
from entity_handlers.local_files import LOCAL_FILES_HANDLER_PATTERN

PREFIX = "local/files/home/"


def _ext(state: list[str] | None, root: Path) -> tuple[LocalFilesExtension, Keypair]:
    kp = Keypair.generate()
    ext = LocalFilesExtension()
    ext.initialize(ExtensionContext(
        keypair=kp, emit_pathway=EmitPathway(ContentStore(), EntityTree(kp.peer_id)),
    ))
    if state is not None:
        ext.declare_own_state(state)
    ext.add_root("home", prefix=PREFIX, filesystem_root=str(root))
    return ext, kp


def _do(ext: LocalFilesExtension, kp: Keypair, op: str, rel: str, params: dict | None = None):
    target = PREFIX + rel
    ctx = HandlerContext(
        local_peer_id=kp.peer_id, remote_peer_id=kp.peer_id, handler_grant={},
        caller_capability={}, origin=DispatchOrigin.PEER, emit_pathway=ext.emit_pathway,
        handler_pattern=LOCAL_FILES_HANDLER_PATTERN, resource_targets=[target], keypair=kp,
    )
    return asyncio.run(ext.handler()(target, op, params or {}, ctx))


def _code(resp: dict) -> tuple[int, str]:
    return resp["status"], resp["result"]["data"]["code"]


@pytest.fixture
def home(tmp_path: Path) -> Path:
    """A home directory holding the peer's state dir and an ordinary file."""
    h = tmp_path / "home"
    (h / ".entity" / "identities" / "me").mkdir(parents=True)
    (h / ".entity" / "identities" / "me" / "key").write_bytes(b"SECRET")
    (h / "notes.txt").write_bytes(b"hello")
    return h


@pytest.mark.parametrize("op,params", [
    ("read", {}), ("write", {"bytes": b"x"}), ("delete", {}),
])
def test_every_operation_refuses_the_state_in_the_outside_root_words(home, op, params) -> None:
    ext, kp = _ext([str(home / ".entity")], home)
    resp = _do(ext, kp, op, ".entity/identities/me/key", params)
    assert _code(resp) == (403, "path_traversal_rejected"), resp
    message = resp["result"]["data"]["message"]
    assert "escapes root" in message and ".entity/identities/me/key" in message
    assert str(home / ".entity") not in message.replace(str(home) + "'", "")
    assert (home / ".entity" / "identities" / "me" / "key").read_bytes() == b"SECRET"
    # The same words as a path that truly leaves the root.
    outside = _do(ext, kp, op, "../elsewhere", params)
    assert _code(outside) == (403, "path_traversal_rejected")
    assert outside["result"]["data"]["message"].replace("../elsewhere", "X") == \
        message.replace(".entity/identities/me/key", "X")


def test_control_an_ordinary_file_under_the_same_root_is_served(home) -> None:
    ext, kp = _ext([str(home / ".entity")], home)
    assert _do(ext, kp, "read", "notes.txt")["status"] == 200


def test_a_listing_omits_the_state(home) -> None:
    ext, kp = _ext([str(home / ".entity")], home)
    resp = _do(ext, kp, "list", "")
    names = {c["name"] for c in resp["result"]["data"]["children"]}
    assert "notes.txt" in names and ".entity" not in names


def test_a_link_into_the_state_is_refused_without_naming_its_target(home, tmp_path) -> None:
    """The state outside the root, a link inside it pointing there."""
    state = tmp_path / "state"
    state.mkdir()
    (state / "key").write_bytes(b"SECRET")
    os.symlink(state / "key", home / "innocent.txt")
    ext, kp = _ext([str(state)], home)
    resp = _do(ext, kp, "read", "innocent.txt")
    assert _code(resp) == (403, "path_traversal_rejected")
    assert str(state) not in resp["result"]["data"]["message"]


def test_a_root_named_through_a_link_still_meets_the_state(home, tmp_path) -> None:
    """``/home`` → ``/var/home``: the root is the link, the state is declared
    by its real path. Both sides are canonicalized."""
    linked = tmp_path / "linked-home"
    os.symlink(home, linked)
    ext, kp = _ext([str(home / ".entity")], linked)
    assert _code(_do(ext, kp, "read", ".entity/identities/me/key")) == (
        403, "path_traversal_rejected")


def test_a_store_s_sqlite_sidecars_are_the_store(home) -> None:
    for name in ("peer.db", "peer.db-journal", "peer.db-wal", "peer.db-shm"):
        (home / name).write_bytes(b"store")
    ext, kp = _ext([str(home / "peer.db")], home)
    for name in ("peer.db", "peer.db-journal", "peer.db-wal", "peer.db-shm"):
        assert _code(_do(ext, kp, "read", name)) == (403, "path_traversal_rejected"), name


def test_a_root_at_the_state_reaches_nothing(home) -> None:
    ext, kp = _ext([str(home / ".entity")], home / ".entity")
    assert _code(_do(ext, kp, "read", "identities/me/key")) == (403, "path_traversal_rejected")


def test_a_peer_that_cannot_say_where_its_state_is_configures_no_root(home) -> None:
    """Undeclared: ``add_root`` refuses, and a persisted root is not mounted
    at restart until the state is declared."""
    with pytest.raises(ValueError, match="L-10"):
        _ext(None, home)
    ext, kp = _ext([], home)
    restarted = LocalFilesExtension()
    restarted.initialize(ExtensionContext(keypair=kp, emit_pathway=ext.emit_pathway))
    assert restarted.roots == {}
    restarted.declare_own_state([str(home / ".entity")])
    assert set(restarted.roots) == {"home"}
