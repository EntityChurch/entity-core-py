"""Cut B, B-3 and B-4 (track T10): a config is addressed by its prefix, and
a prefix that does not end with `/` is refused where it is configured.

`PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX`
DRAFT 3 — H-2 (§3, `REV-CONFIG-ROUNDTRIP`, D1, V7) and H-5 (§3a, rule 4,
`TREE-PREFIX-SLASH`; rule 3, `TREE-ROOT-KEY-ABSOLUTE`).

⛔ **H-2 was not already conformant here, though both relays said so.** The
delete fell back to `name` as the prefix (one of the three invented addresses
§3.1 names), and a missing `prefix` answered `config/missing-prefix` where D1
says `config/invalid-prefix`. V7 was not checked at all.
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.peer.extensions import ExtensionContext
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.storage.tree_registry import TreeRegistry
from entity_handlers.revision import revision_handler
from entity_handlers.root_tracker import (
    TRACKING_CONFIG_TYPE,
    RootTrackerExtension,
)
from entity_handlers.tree import tree_handler
from tests.own_code_grants import grant_own_code

_PERMISSIVE = {"grants": [{
    "handlers": {"include": ["*"]},
    "resources": {"include": ["*"]},
    "operations": {"include": ["*"]},
}]}


@pytest.fixture
def world():
    kp = Keypair.generate()
    store = ContentStore()
    tree = EntityTree(kp.peer_id)
    emit = EmitPathway(store, tree)
    grant_own_code(emit, kp, "system/tree")
    RootTrackerExtension().initialize(ExtensionContext(keypair=kp, emit_pathway=emit))
    return kp, emit, TreeRegistry(tree, store)


def _ctx(kp, emit, registry, *, pattern, targets=None) -> HandlerContext:
    ctx = HandlerContext(
        local_peer_id=kp.peer_id,
        remote_peer_id=kp.peer_id,
        handler_grant=_PERMISSIVE,
        caller_capability=_PERMISSIVE,
        serve_bound_for=lambda _p: _PERMISSIVE,
        emit_pathway=emit,
        tree_registry=registry,
        handler_pattern=pattern,
    )
    if targets is not None:
        ctx.resource_targets = targets
    return ctx


async def _config(world, data: dict) -> dict:
    kp, emit, registry = world
    return await revision_handler(
        "system/revision", "config", {"data": data},
        _ctx(kp, emit, registry, pattern="system/revision"),
    )


def _code(result: dict) -> str | None:
    return (result.get("result") or {}).get("data", {}).get("code")


class TestRevConfigRoundtrip:
    """REV-CONFIG-ROUNDTRIP: set, then delete by `prefix`, with a `name` that
    is only a label."""

    @pytest.mark.asyncio
    async def test_set_then_delete_by_prefix(self, world):
        _kp, emit, _r = world
        cfg = {"prefix": "project/", "auto_version": True}
        set_ = await _config(world, {"name": "my-project", "action": "set", "config": cfg})
        assert set_["status"] == 200, set_
        config_path = set_["result"]["data"]["config_path"]
        tracking = set_["result"]["data"]["tracking_config_path"]

        gone = await _config(world, {"name": "my-project", "action": "delete", "prefix": "project/"})
        assert gone["status"] == 200, gone
        assert emit.entity_tree.get(emit.entity_tree.normalize_uri(config_path)) is None
        assert emit.entity_tree.get(emit.entity_tree.normalize_uri(tracking)) is None

        again = await _config(world, {"name": "my-project", "action": "delete", "prefix": "project/"})
        assert again["status"] == 404
        assert _code(again) == "config/not-found"

    @pytest.mark.asyncio
    async def test_the_name_addresses_nothing(self, world):
        """D1: `prefix` is required on delete. This peer used to read `name`
        as the prefix when `prefix` was absent."""
        set_ = await _config(world, {
            "name": "project/", "action": "set",
            "config": {"prefix": "project/"},
        })
        assert set_["status"] == 200
        result = await _config(world, {"name": "project/", "action": "delete"})
        assert result["status"] == 400
        assert _code(result) == "config/invalid-prefix"

    @pytest.mark.asyncio
    async def test_a_relative_and_an_absolute_prefix_are_one_address(self, world):
        """REV-PREFIX-FORM's addressing half: set by one form, delete by the
        other."""
        kp, _emit, _r = world
        assert (await _config(world, {
            "name": "n", "action": "set", "config": {"prefix": "project/"},
        }))["status"] == 200
        gone = await _config(world, {
            "name": "n", "action": "delete", "prefix": f"/{kp.peer_id}/project/",
        })
        assert gone["status"] == 200, gone


class TestV7OneRequestOneAddress:
    @pytest.mark.asyncio
    async def test_a_params_prefix_that_disagrees_is_refused(self, world):
        result = await _config(world, {
            "name": "n", "action": "set", "prefix": "other/",
            "config": {"prefix": "project/"},
        })
        assert result["status"] == 400
        assert _code(result) == "config/invalid-prefix"

    @pytest.mark.asyncio
    async def test_a_params_prefix_that_agrees_after_resolution_is_accepted(self, world):
        kp, _emit, _r = world
        result = await _config(world, {
            "name": "n", "action": "set", "prefix": f"/{kp.peer_id}/project/",
            "config": {"prefix": "project/"},
        })
        assert result["status"] == 200, result


class TestTreePrefixSlash:
    """TREE-PREFIX-SLASH (H-5 rule 4)."""

    @pytest.mark.asyncio
    async def test_a_revision_config_without_its_slash_is_400_invalid_params(self, world):
        bad = await _config(world, {"name": "n", "action": "set", "config": {"prefix": "project"}})
        assert bad["status"] == 400
        assert _code(bad) == "invalid_params"
        good = await _config(world, {"name": "n", "action": "set", "config": {"prefix": "project/"}})
        assert good["status"] == 200

    @pytest.mark.asyncio
    async def test_a_tracking_config_without_its_slash_is_400_and_binds_nothing(self, world):
        kp, emit, registry = world
        path = f"/{kp.peer_id}/system/tree/tracking-config/slash"

        async def put(prefix: str) -> dict:
            return await tree_handler(
                "system/tree", "put",
                {"data": {"entity": Entity(
                    type=TRACKING_CONFIG_TYPE,
                    data={"prefix": prefix, "enabled": True},
                ).to_dict(include_hash=True)}},
                _ctx(kp, emit, registry, pattern="system/tree", targets=[path]),
            )

        bad = await put("project")
        assert bad["status"] == 400, bad
        assert _code(bad) == "invalid_params"
        assert emit.entity_tree.get(path) is None
        good = await put("project/")
        assert good["status"] == 200, good


class TestTreeRootKeyAbsolute:
    """TREE-ROOT-KEY-ABSOLUTE (H-5 rule 3), through real tracking configs."""

    def test_roots_are_keyed_by_the_absolute_prefix(self, world):
        kp, emit, _r = world
        me = kp.peer_id
        x = Keypair.generate().peer_id
        for name, prefix in (("p", "project/"), ("rel", f"{x}/d/"), ("abs", f"/{x}/d/")):
            emit.emit(
                f"system/tree/tracking-config/{name}",
                Entity(type=TRACKING_CONFIG_TYPE, data={"prefix": prefix, "enabled": True}),
            )
        bound = {
            uri for uri, _h in emit.entity_tree.all_bindings()
            if uri.startswith(f"/{me}/system/tree/root")
        }
        assert f"/{me}/system/tree/root/{me}/project" in bound
        assert f"/{me}/system/tree/root/{me}/{x}/d" in bound
        assert f"/{me}/system/tree/root/{x}/d" in bound
        assert f"/{me}/system/tree/root/project" not in bound, "keyed as written"
