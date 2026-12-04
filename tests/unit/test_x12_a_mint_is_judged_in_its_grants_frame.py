"""X-12 — a mint at a caller's request is judged in the frame its grant was written in.

``POST-0.8.3.31-A`` DRAFT 2 §1, core §5.5a surface 4:

> *"the subset check reads **what is minted in the minting peer's frame** and
> **the presented capability in its granter's frame**:
> `canon(new, local_peer_id) ⊆ canon(presented, granter(presented))`,
> resources dimension only … **Both single-frame readings are
> non-conformant**."*

⛔ **This seat had BOTH wrong readings, at different sites.** go measured it
on the wire (``ROUTING-2026-11-06-d`` §2): `request` read both sides locally
(arms A, A′, B″, E admitted; B, B′ refused), and `configure` / `register` read
both sides in the caller's granter frame, so they **admitted** `data/*` under
X's leaf `data/*` — at `configure`, a standing escalation every later
handshake re-mints. All three now go through one helper,
:func:`entity_core.capability.delegation.mint_within_presented`.

The arm table is §5's ``AUTHZ-MINT-FOREIGN-GRANTER-SUBSET-1``. Arm F is the
only arm that catches the caller-frame reading; arm H is the frames-on-excludes
arm, which a ``(child_frame, parent_frame)`` slot swap gets wrong silently.
"""

from __future__ import annotations

import time

import pytest

from entity_core.capability.checking import NEVER_MATCH
from entity_core.capability.delegation import mint_within_presented
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_handlers.capability import capability_handler
from entity_handlers.handlers import HANDLERS_HANDLER_PATTERN, handlers_handler

P = Keypair.generate()   # the minting peer
X = Keypair.generate()   # the presented leaf's granter
X1 = Keypair.generate()  # arm G's mid-chain granter


def _g(resources: list[str], exclude: list[str] | None = None) -> dict:
    res: dict = {"include": resources}
    if exclude:
        res["exclude"] = exclude
    return {
        "handlers": {"include": ["system/tree"]},
        "operations": {"include": ["get"]},
        "resources": res,
    }


def _arm(ask, leaf, frame) -> bool:
    return mint_within_presented([ask], [leaf], P.peer_id, frame).valid


# (arm, presented leaf, its granter frame, ask, correct)
_ARMS = [
    ("A", _g(["data/*"]), X, _g(["data/*"]), False),
    ("A'", _g(["data/*"]), X, _g([f"/{P.peer_id}/data/*"]), False),
    ("B", _g(["data/*"]), X, _g([f"/{X.peer_id}/data/sub/*"]), True),
    ("B'", _g(["data/*"]), X, _g([f"/{X.peer_id}/data/*"]), True),
    ("B''", _g(["data/*"]), X, _g(["data/sub/*"]), False),
    ("C", _g([f"/{P.peer_id}/data/*"]), X, _g(["data/*"]), True),
    ("D", _g(["data/*"]), P, _g(["data/*"]), True),   # P→C root
    ("E", _g(["*"]), X, _g(["*"]), False),
    ("F", _g([f"/{X.peer_id}/data/*"]), X, _g(["data/*"]), False),
]


@pytest.mark.parametrize(
    "arm,leaf,granter,ask,correct", _ARMS, ids=[a[0] for a in _ARMS],
)
def test_the_arm_table(arm, leaf, granter, ask, correct) -> None:
    assert _arm(ask, leaf, granter.peer_id) is correct, arm


def test_arm_g_the_frame_is_the_leafs_granter_not_a_root_or_mid_link() -> None:
    """Root `/*/data/*`, X₁→X₂ `/*/data/*`, leaf X₂→C `data/*`; ask `/{X₁}/data/*`.

    The leaf is what is presented, so its frame is X₂ (here ``X``): `/X₂/data/*`
    does not cover `/X₁/data/*`. A seat that took the frame from the root or
    the mid link (X₁) would admit it.
    """
    leaf = _g(["data/*"])
    ask = _g([f"/{X1.peer_id}/data/*"])
    assert _arm(ask, leaf, X.peer_id) is False
    assert _arm(ask, leaf, X1.peer_id) is True, "teeth: the wrong frame admits it"


def test_arm_h_frames_on_excludes() -> None:
    """Leaf `/*/*` excluding `data/*` (X's). An ask excluding OUR `data/*` has not
    inherited X's exclude → 403; one excluding `/{X}/data/*` has → 200."""
    leaf = _g(["/*/*"], exclude=["data/*"])
    assert _arm(_g(["/*/*"], [f"/{P.peer_id}/data/*"]), leaf, X.peer_id) is False
    assert _arm(_g(["/*/*"], [f"/{X.peer_id}/data/*"]), leaf, X.peer_id) is True


@pytest.mark.parametrize("frame", [None, "", NEVER_MATCH])
def test_an_unresolved_frame_is_a_refusal_not_the_local_frame(frame) -> None:
    """A-41: a granter that does not resolve is never framed locally — arm D's
    grant would pass if it were."""
    assert _arm(_g(["data/*"]), _g(["data/*"]), frame) is False


# ---------------------------------------------------------------------------
# The sites — each driven with a foreign-granted presented capability
# ---------------------------------------------------------------------------


def _world():
    store = ContentStore()
    tree = EntityTree(P.peer_id)
    return store, tree, EmitPathway(store, tree)


def _leaf(store: ContentStore, resources: list[str]) -> Entity:
    """X→C leaf, with C's identity persisted so a mint has a grantee."""
    x_id = create_identity_entity(X)
    store.put(x_id)
    token = Entity(type="system/capability/token", data={
        "grants": [_g(resources), {
            "handlers": {"include": ["system/capability", "system/handler"]},
            "operations": {"include": ["*"]},
            "resources": {"include": ["/*/*"]},
        }],
        "granter": x_id.compute_hash(),
        "grantee": x_id.compute_hash(),
        "created_at": int(time.time() * 1000) - 1_000,
    })
    store.put(token)
    return token


def _ctx(ep, leaf: Entity, *, targets, pattern) -> HandlerContext:
    return HandlerContext(
        emit_pathway=ep,
        local_peer_id=P.peer_id,
        remote_peer_id=X.peer_id,
        caller_capability=leaf.to_dict(),
        caller_capability_granter_peer_id=X.peer_id,  # as dispatch resolves it
        handler_grant={"grants": []},
        keypair=P,
        resource_targets=targets,
        handler_pattern=pattern,
        caller_capability_hash=leaf.compute_hash(),
        author_identity_hash=create_identity_entity(X).compute_hash(),
    )


async def _request(ask: list[str]) -> dict:
    store, _tree, ep = _world()
    leaf = _leaf(store, ["data/*"])
    return await capability_handler(
        "system/capability", "request", {"data": {"grants": [_g(ask)]}},
        _ctx(ep, leaf, targets=[], pattern="system/capability"),
    )


@pytest.mark.asyncio
async def test_request_arm_a_is_refused() -> None:
    resp = await _request(["data/*"])
    assert resp["status"] == 403, resp
    assert resp["result"]["data"]["code"] == "scope_exceeds_authority"


@pytest.mark.asyncio
async def test_request_arm_b_is_minted_and_says_what_it_means() -> None:
    """The local-both reading REFUSED this. Assert the signed resources too."""
    ask = f"/{X.peer_id}/data/sub/*"
    resp = await _request([ask])
    assert resp["status"] == 200, resp
    token = resp["envelope_included"][resp["result"]["data"]["token"]]
    grants = token["data"]["grants"]
    assert grants[0]["resources"]["include"] == [ask]


@pytest.mark.asyncio
async def test_configure_arm_a_is_refused_and_nothing_is_written() -> None:
    """The escalation go measured here: `configure` ADMITTED this."""
    store, tree, ep = _world()
    leaf = _leaf(store, ["data/*"])
    path = "system/capability/policy/default"
    resp = await capability_handler(
        "system/capability", "configure",
        {"data": {"peer_pattern": "default", "grants": [_g(["data/*"])]}},
        _ctx(ep, leaf, targets=[path], pattern="system/capability"),
    )
    assert resp["status"] == 403, resp
    assert resp["result"]["data"]["code"] == "scope_exceeds_authority"
    assert tree.get(path) is None


@pytest.mark.asyncio
async def test_configure_arm_b_is_written() -> None:
    store, tree, ep = _world()
    leaf = _leaf(store, ["data/*"])
    path = "system/capability/policy/default"
    resp = await capability_handler(
        "system/capability", "configure",
        {"data": {"peer_pattern": "default",
                  "grants": [_g([f"/{X.peer_id}/data/*"])]}},
        _ctx(ep, leaf, targets=[path], pattern="system/capability"),
    )
    assert resp["status"] == 200, resp
    assert tree.get(path) is not None


def _manifest(resources: list[str]) -> dict:
    return {
        "pattern": "app/foo",
        "name": "app-foo",
        "operations": {"do": {"input_type": "primitive/any",
                              "output_type": "primitive/any"}},
        "internal_scope": [_g(resources)],
    }


@pytest.mark.asyncio
async def test_register_arm_a_is_refused_and_nothing_is_written() -> None:
    store, tree, ep = _world()
    leaf = _leaf(store, ["data/*"])
    resp = await handlers_handler(
        HANDLERS_HANDLER_PATTERN, "register",
        {"data": {"manifest": _manifest(["data/*"])}},
        _ctx(ep, leaf, targets=["system/handler/app/foo"],
             pattern=HANDLERS_HANDLER_PATTERN),
    )
    assert resp["status"] == 403, resp
    assert resp["result"]["data"]["code"] == "scope_exceeds_authority"
    assert tree.get("system/capability/grants/app/foo") is None


@pytest.mark.asyncio
async def test_register_arm_b_is_registered() -> None:
    store, tree, ep = _world()
    leaf = _leaf(store, ["data/*"])
    resp = await handlers_handler(
        HANDLERS_HANDLER_PATTERN, "register",
        {"data": {"manifest": _manifest([f"/{X.peer_id}/data/*"])}},
        _ctx(ep, leaf, targets=["system/handler/app/foo"],
             pattern=HANDLERS_HANDLER_PATTERN),
    )
    assert resp["status"] == 200, resp
