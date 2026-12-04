"""A path is absolute iff it begins with ``/`` — cut D item D-5.

arch `ROUTING-2026-11-09-a-entity-core-go-cut-b-is-closed-eight-readings-are-ruled-create-quorum-loses-its-seed-and-the-chain-check-walks-once`
§2.7 (backlog X-13): *"classification is syntactic. A path is absolute iff it
begins with `/`. Every other path is qualified to `/{local}/…`, and nothing
decodes a segment to decide."*

⛔ **A security defect here, found by this seat and ruled as one.**
``EntityTree.normalize_uri`` qualified ``{X}/a`` to ``/{X}/a`` whenever ``X``
passed ``is_peer_id``, while ``capability/checking.py`` qualifies by the
leading ``/`` alone. So a permission checked at ``/{local}/{X}/a`` wrote at
``/{X}/a`` — this reader's cached view of X's namespace. Core §1.4's own
definition of a peer-relative path (*"no leading `/` and no peer_id as its
first segment"*) invites the guess; that clause comes out at the next core
revision. go's wire row is ``tree_operations.path_classify_by_leading_slash``.
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.storage.entity_tree import EntityTree

LOCAL = Keypair.generate().peer_id
FOREIGN = Keypair.generate().peer_id


@pytest.fixture
def tree() -> EntityTree:
    return EntityTree(LOCAL)


class TestClassificationIsSyntactic:
    def test_a_peer_id_shaped_first_segment_is_still_peer_relative(self, tree):
        assert tree.normalize_uri(f"{FOREIGN}/data/a") == (
            f"/{LOCAL}/{FOREIGN}/data/a"
        ), "a segment was decoded to decide; only the leading / may"

    def test_the_local_id_as_a_first_segment_is_peer_relative_too(self, tree):
        assert tree.normalize_uri(f"{LOCAL}/data/a") == f"/{LOCAL}/{LOCAL}/data/a"

    def test_a_bare_peer_id_is_peer_relative(self, tree):
        assert tree.normalize_uri(FOREIGN) == f"/{LOCAL}/{FOREIGN}"

    def test_a_leading_slash_is_absolute(self, tree):
        assert tree.normalize_uri(f"/{FOREIGN}/data/a") == f"/{FOREIGN}/data/a"

    def test_an_entity_uri_names_its_peer(self, tree):
        assert tree.normalize_uri(f"entity://{FOREIGN}/data/a") == (
            f"/{FOREIGN}/data/a"
        )

    def test_a_write_lands_where_its_permission_was_checked(self, tree):
        """The defect's shape, end to end at the tree: a bind through the
        peer-relative spelling is readable at the local qualification and
        absent from X's namespace."""
        tree.set(f"{FOREIGN}/data/a", b"\x00" + b"\x11" * 32)
        assert tree.get(f"/{LOCAL}/{FOREIGN}/data/a") is not None
        assert tree.get(f"/{FOREIGN}/data/a") is None


class TestTheInboxKeepsItsTargetWhereItWasAuthorized:
    """`inbox._resolve_inbox_target` stripped the leading `/` and leaned on
    the guess to put it back. Without the guess each stripped form lands one
    namespace too deep."""

    def _ctx(self, targets):
        from types import SimpleNamespace

        from entity_core.storage.content_store import ContentStore
        from entity_core.storage.emit import EmitPathway

        pathway = EmitPathway(ContentStore(), EntityTree(LOCAL))
        return SimpleNamespace(
            resource_targets=targets, emit_pathway=pathway, local_peer_id=LOCAL,
        )

    def _resolve(self, path, targets=None):
        from entity_handlers.inbox import _resolve_inbox_target

        return _resolve_inbox_target(path, self._ctx(targets or []))

    def test_a_local_absolute_handler_path_is_not_nested(self):
        assert self._resolve(f"/{LOCAL}/system/inbox/x") == "system/inbox/x"

    def test_a_peer_relative_handler_path(self):
        assert self._resolve("system/inbox/x") == "system/inbox/x"

    def test_a_bare_inbox_maps_to_the_default_mailbox(self):
        assert self._resolve(f"/{LOCAL}/system/inbox") == "system/inbox/default"

    def test_a_foreign_absolute_target_stays_absolute(self):
        got = self._resolve("system/inbox", [f"/{FOREIGN}/system/inbox/x"])
        assert got == f"/{FOREIGN}/system/inbox/x"
