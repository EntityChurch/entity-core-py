"""T8 row 8 — REVISION §6.1's required-exclude check is judged in ONE frame.

Two defects, both in ``validate_revision_config``:

(a) **A peer-qualified prefix switched the check off.** ``/{local}/system/``
    canonicalized to ``{local}/system``, which encompasses no ``system/…`` path,
    so it took ``auto_version`` with no excludes at all. (go's variant: every
    relative prefix resolved to ``/{local}/…`` first, so ``system/`` did too.)
    The runtime never fired for that spelling either — it compared the
    stripped prefix against a local-relative event path — so the hole was
    latent here, but the validator's verdict was wrong.

(b) **The validator and the runtime used different frames.** §2.4: ``exclude``
    is *"relative to ``prefix``"* and ``glob_match``'s subject is the
    *prefix-relative path*. For ``system/`` the runtime matches ``history/…``;
    the validator demanded ``system/history/*``, which matches nothing there.
    So the "validated" config versioned every ``system/history`` and
    ``system/clock`` write, and the correctly framed ``history/*`` was refused
    ``config/missing-required-exclude``.

Every spelling of the same tree is judged identically: ``system/``,
``/{local}/system/`` and ``{local}/system/``; ``/`` and ``/{local}/``.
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
from entity_core.storage.trie import collect_all_bindings
from entity_core.utils.ecf import compute_ecf_hash
from entity_handlers.auto_version import REVISION_CONFIG_TYPE, AutoVersionExtension
from entity_handlers.revision import (
    VERSION_ENTRY_TYPE,
    _config_path_for_prefix,
    _head_path,
    revision_handler,
    validate_revision_config,
)
from entity_handlers.root_tracker import (
    TRACKING_CONFIG_PREFIX,
    TRACKING_CONFIG_TYPE,
    RootTrackerExtension,
)

LOCAL = Keypair.generate().peer_id
OTHER = Keypair.generate().peer_id

#: The §6.1 MUST list, written in the frame of a prefix at the local root.
ROOT_FRAMED = [
    "system/revision/*",
    "system/tree/root/*",
    "system/tree/tracking-config/*",
    "system/history/*",
    "system/clock/*",
]
#: The same list, written in the frame of a prefix at `system/` (§2.4).
SYSTEM_FRAMED = [
    "revision/*",
    "tree/root/*",
    "tree/tracking-config/*",
    "history/*",
    "clock/*",
]

SYSTEM_SPELLINGS = ["system/", f"/{LOCAL}/system/", f"{LOCAL}/system/"]
ROOT_SPELLINGS = ["/", f"/{LOCAL}/"]


def _validate(prefix: str, exclude: list[str] | None) -> list[str]:
    cfg: dict = {"prefix": prefix, "auto_version": True}
    if exclude is not None:
        cfg["exclude"] = exclude
    return validate_revision_config(cfg, LOCAL)


# =============================================================================
# The validator
# =============================================================================


@pytest.mark.parametrize("prefix", SYSTEM_SPELLINGS + ROOT_SPELLINGS)
def test_every_spelling_without_the_required_excludes_is_refused(prefix):
    assert _validate(prefix, None), prefix


@pytest.mark.parametrize("prefix", SYSTEM_SPELLINGS)
def test_a_system_prefix_takes_its_excludes_in_its_own_frame(prefix):
    assert _validate(prefix, SYSTEM_FRAMED) == []
    # `*` and a covering subtree are the same statement in any frame.
    assert _validate(prefix, ["*"]) == []


@pytest.mark.parametrize("prefix", SYSTEM_SPELLINGS)
def test_root_framed_excludes_under_a_system_prefix_cover_nothing(prefix):
    """The config this validator used to accept: none of these patterns can
    match a `system/`-relative subject, so it versioned the engine's state."""
    errors = _validate(prefix, ROOT_FRAMED)
    assert errors
    assert "history/*" in errors[0]


@pytest.mark.parametrize("prefix", ROOT_SPELLINGS)
def test_a_root_prefix_takes_the_root_framed_list(prefix):
    assert _validate(prefix, ROOT_FRAMED) == []
    assert _validate(prefix, ["system/*"]) == []
    assert _validate(prefix, SYSTEM_FRAMED)


@pytest.mark.parametrize("exclude", [None, SYSTEM_FRAMED, ROOT_FRAMED])
def test_system_without_its_trailing_slash_is_refused(exclude):
    """`auto_version` requires a prefix ending in `/` here, and the runtime
    refuses to load one that does not — so no exclude list can make it
    acceptable, and it is refused rather than accepted and silently inert."""
    assert _validate("system", exclude)


def test_a_prefix_inside_an_engine_subtree_needs_everything_excluded():
    """Every path under `system/history/` is engine state, so the only
    exclude that covers its required subtree is form 1."""
    assert _validate("system/history/", None)
    assert _validate("system/history/", ["*"]) == []


@pytest.mark.parametrize("prefix", [f"/{OTHER}/system/", f"{OTHER}/", "/system/"])
def test_a_prefix_outside_the_local_tree_reaches_no_engine_path(prefix):
    """§6.1's list is the paths auto-version itself writes, which are this
    peer's. A foreign namespace (§8.7.2's `/{peerD}/` scope) — or an
    absolute path naming no peer at all — contains none of them. The runtime
    rows below hold the other half: such a prefix never fires on local
    writes."""
    assert _validate(prefix, None) == []


def test_an_unrelated_local_prefix_needs_nothing():
    assert _validate("project/", None) == []
    assert _validate(f"/{LOCAL}/project/", None) == []


# =============================================================================
# The handler — the same verdicts, under §4.4.17 V2's code
# =============================================================================


def _handler_ctx() -> HandlerContext:
    permissive = {"grants": [{
        "handlers": {"include": ["*"]},
        "resources": {"include": ["*"]},
        "operations": {"include": ["*"]},
    }]}
    return HandlerContext(
        local_peer_id=LOCAL,
        remote_peer_id=LOCAL,
        handler_grant=permissive,
        caller_capability=permissive,
        emit_pathway=EmitPathway(ContentStore(), EntityTree(LOCAL)),
        handler_pattern="system/revision",
    )


async def _set(prefix: str, exclude: list[str] | None) -> dict:
    cfg: dict = {"prefix": prefix, "auto_version": True}
    if exclude is not None:
        cfg["exclude"] = exclude
    return await revision_handler(
        "system/revision", "config",
        {"data": {"name": "n", "action": "set", "config": cfg}},
        _handler_ctx(),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "prefix,refused_with",
    [(p, None) for p in SYSTEM_SPELLINGS + ROOT_SPELLINGS]
    + [(p, ROOT_FRAMED) for p in SYSTEM_SPELLINGS]
    + [(p, SYSTEM_FRAMED) for p in ROOT_SPELLINGS],
)
async def test_config_set_refuses_missing_required_exclude(prefix, refused_with):
    result = await _set(prefix, refused_with)
    assert result["status"] == 400, result
    assert result["result"]["data"]["code"] == "config/missing-required-exclude"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "prefix,exclude",
    [(p, SYSTEM_FRAMED) for p in SYSTEM_SPELLINGS]
    + [(p, ROOT_FRAMED) for p in ROOT_SPELLINGS],
)
async def test_config_set_accepts_the_correctly_framed_excludes(prefix, exclude):
    result = await _set(prefix, exclude)
    assert result["status"] == 200, result


# =============================================================================
# The runtime — what the validator's verdict is FOR
# =============================================================================


@pytest.fixture
def peer():
    kp = Keypair.generate()
    content_store = ContentStore()
    emit = EmitPathway(content_store, EntityTree(kp.peer_id))
    return kp, emit, content_store


def _start(kp: Keypair, emit: EmitPathway, prefix: str, exclude: list[str]) -> None:
    ph = compute_ecf_hash(
        {"type": "system/tree/path", "data": emit.entity_tree.normalize_uri(prefix)}
    ).hex()
    emit.emit(
        _config_path_for_prefix(ph),
        Entity(type=REVISION_CONFIG_TYPE, data={
            "prefix": prefix, "auto_version": True, "exclude": exclude,
        }),
    )
    emit.emit(
        f"{TRACKING_CONFIG_PREFIX}under-test",
        Entity(type=TRACKING_CONFIG_TYPE, data={"prefix": prefix, "enabled": True}),
    )
    ctx = ExtensionContext(keypair=kp, emit_pathway=emit)
    RootTrackerExtension().initialize(ctx)
    AutoVersionExtension().initialize(ctx)


def _versions(content_store: ContentStore) -> int:
    return sum(1 for _, e in content_store.iter_all() if e.type == VERSION_ENTRY_TYPE)


def _head_bindings(emit: EmitPathway, content_store: ContentStore, prefix: str) -> dict:
    ph = compute_ecf_hash(
        {"type": "system/tree/path", "data": emit.entity_tree.normalize_uri(prefix)}
    ).hex()
    pointer = emit.entity_tree.get(emit.entity_tree.normalize_uri(_head_path(ph)))
    assert pointer is not None, f"no version was emitted for {prefix!r}"
    head = content_store.get(pointer)
    head_hash = head.data["hash"] if head.type == "system/hash" else pointer
    version = content_store.get(head_hash)
    assert version is not None and version.type == VERSION_ENTRY_TYPE
    return dict(collect_all_bindings(version.data["root"], "", content_store))


@pytest.mark.parametrize("spelling", ["system/", "/{local}/system/"])
def test_an_accepted_system_config_does_not_version_the_engine(peer, spelling):
    kp, emit, content_store = peer
    prefix = spelling.format(local=kp.peer_id)
    _start(kp, emit, prefix, SYSTEM_FRAMED)

    before = _versions(content_store)
    emit.emit("system/history/t1", Entity(type="test/transition", data={"n": 1}))
    emit.emit("system/clock/now", Entity(type="test/clock", data={"n": 1}))
    assert _versions(content_store) == before, "an engine write emitted a version"

    emit.emit("system/app/setting", Entity(type="test/blob", data={"v": 1}))
    assert _versions(content_store) == before + 1, (
        f"an accepted {prefix!r} config never fired on a tracked write"
    )
    bindings = _head_bindings(emit, content_store, prefix)
    assert "app/setting" in bindings
    assert not [p for p in bindings if p.startswith(("history/", "clock/"))], (
        f"the version root commits to engine state: {sorted(bindings)}"
    )


def test_the_config_the_old_validator_accepted_is_not_run(peer):
    """`system/` with root-framed excludes was accepted, and then every
    `system/history` write emitted a version. It is refused at load now, so
    nothing it would have versioned is."""
    kp, emit, content_store = peer
    _start(kp, emit, "system/", ROOT_FRAMED)

    before = _versions(content_store)
    emit.emit("system/history/t1", Entity(type="test/transition", data={"n": 1}))
    emit.emit("system/app/setting", Entity(type="test/blob", data={"v": 1}))
    assert _versions(content_store) == before


def test_a_prefix_naming_no_local_tree_never_fires_on_local_writes(peer):
    """`/system/` names a namespace called `system`, not this peer's
    `system/`. It is accepted without excludes, so it must not then be run
    against the local tree — which the runtime did, by stripping its slashes."""
    kp, emit, content_store = peer
    _start(kp, emit, "/system/", [])

    before = _versions(content_store)
    emit.emit("system/history/t1", Entity(type="test/transition", data={"n": 1}))
    emit.emit("system/app/setting", Entity(type="test/blob", data={"v": 1}))
    assert _versions(content_store) == before
