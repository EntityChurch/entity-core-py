"""EXTENSION-HOST-FILESYSTEM §8.4 — the exclusion list: what no root serves —
and its ready entry, the peer's own state (§8.5; L-10's successor).

A path that resolves to a listed path or beneath it, directly or through a
link, is refused by every operation as a path outside the root is: ``403
path_traversal_rejected``, **in the same words**, so the refusal says nothing
of where the listed thing is. A listing omits it, and its ``total`` does not
count it. A name pattern (``.ssh``, ``*.pem``) is matched against every
component beneath the root; the list matches by name, so a copy under another
name is not on it. Until the list is declared — even empty — no root is
configured.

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
from entity_handlers import HostFilesystemExtension
from entity_handlers.host_filesystem import HOST_FILESYSTEM_HANDLER_PATTERN

PREFIX = "host/filesystem/home/"


def _ext(
    state: list[str] | None, root: Path, entries: list[str] | None = None,
) -> tuple[HostFilesystemExtension, Keypair]:
    kp = Keypair.generate()
    ext = HostFilesystemExtension()
    ext.initialize(ExtensionContext(
        keypair=kp, emit_pathway=EmitPathway(ContentStore(), EntityTree(kp.peer_id)),
    ))
    if state is not None:
        ext.declare_own_state(state)
    if entries is not None:
        ext.set_exclusions(entries)
    ext.add_root("home", filesystem_root=str(root))
    return ext, kp


def _do(ext: HostFilesystemExtension, kp: Keypair, op: str, rel: str, params: dict | None = None):
    target = PREFIX + rel
    ctx = HandlerContext(
        local_peer_id=kp.peer_id, remote_peer_id=kp.peer_id, handler_grant={},
        caller_capability={}, origin=DispatchOrigin.PEER, emit_pathway=ext.emit_pathway,
        handler_pattern=HOST_FILESYSTEM_HANDLER_PATTERN, resource_targets=[target], keypair=kp,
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
    with pytest.raises(ValueError, match="exclusion list"):
        _ext(None, home)
    ext, kp = _ext([], home)
    restarted = HostFilesystemExtension()
    restarted.initialize(ExtensionContext(keypair=kp, emit_pathway=ext.emit_pathway))
    assert restarted.roots == {}
    restarted.declare_own_state([str(home / ".entity")])
    assert set(restarted.roots) == {"home"}


# -----------------------------------------------------------------------------
# §8.4's name patterns and the operator's paths
# -----------------------------------------------------------------------------


@pytest.fixture
def secrets_home(home: Path) -> Path:
    (home / ".ssh").mkdir()
    (home / ".ssh" / "id_ed25519").write_bytes(b"KEY")
    (home / "deep" / "er").mkdir(parents=True)
    (home / "deep" / "er" / "server.pem").write_bytes(b"PEM")
    (home / "deep" / "er" / "server.pem.txt").write_bytes(b"a copy under another name")
    return home


@pytest.mark.parametrize("rel", [".ssh/id_ed25519", "deep/er/server.pem"])
@pytest.mark.parametrize("op,params", [("read", {}), ("write", {"bytes": b"x"}), ("delete", {})])
def test_a_name_pattern_is_refused_at_any_depth(secrets_home, rel, op, params) -> None:
    ext, kp = _ext([], secrets_home, [".ssh", "*.pem"])
    resp = _do(ext, kp, op, rel, params)
    assert _code(resp) == (403, "path_traversal_rejected"), resp
    assert (secrets_home / rel).exists()


def test_a_listing_omits_a_listed_name_and_its_total_does_not_count_it(secrets_home) -> None:
    ext, kp = _ext([], secrets_home, [".ssh", "*.pem"])
    top = _do(ext, kp, "list", "")["result"]["data"]
    assert ".ssh" not in {c["name"] for c in top["children"]}
    assert top["total"] == len(top["children"])
    deep = _do(ext, kp, "list", "deep/er/")["result"]["data"]
    assert {c["name"] for c in deep["children"]} == {"server.pem.txt"}
    assert deep["total"] == 1


def test_the_list_matches_by_name_and_a_sibling_reads(secrets_home) -> None:
    """A copy under another name is not on the list; and the control."""
    ext, kp = _ext([], secrets_home, [".ssh", "*.pem"])
    assert _do(ext, kp, "read", "deep/er/server.pem.txt")["status"] == 200
    assert _do(ext, kp, "read", "notes.txt")["status"] == 200


def test_an_operator_path_is_kept_out_with_everything_beneath_it(secrets_home) -> None:
    ext, kp = _ext([], secrets_home, [str(secrets_home / "deep")])
    assert _code(_do(ext, kp, "read", "deep/er/server.pem.txt")) == (403, "path_traversal_rejected")
    assert "deep" not in {c["name"] for c in _do(ext, kp, "list", "")["result"]["data"]["children"]}


def test_an_empty_list_declared_configures_roots(home) -> None:
    ext, _kp = _ext(None, home, [])
    assert set(ext.roots) == {"home"}
