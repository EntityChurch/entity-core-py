"""`EXTENSION-COMPUTE`: a reactive re-evaluation verifies the authority it runs
under, and draws its budget from the entry that authorized it.

arch ``PROPOSAL-EXTENSION-COMPUTE-A-REACTIVE-RE-EVALUATION-VERIFIES-THE-AUTHORITY-IT-RUNS-UNDER-AND-ITS-BUDGET-IS-THE-AUTHORIZING-ENTRY-S``
(§3, §4, §5; arch B-455) with core `-G` Amendment 3 (§12), relayed by go
``ROUTING-2026-12-07-j`` §1 rows 6 and 8.

* **CR-1** — a subgraph installed under T, T revoked (or a link of its chain),
  a dependency changes → ``installation_grant_invalid`` at the result path, the
  subgraph frozen, and a further change writes nothing. Control: no revocation
  → the re-evaluated result.
* **CR-2** — as CR-1, with T's root's issuance record dropped.
* **G-7** — the re-evaluation's budget is the entry ``install`` matched, not
  the tightest across the token's entries.
* **Stored as presented** — ``installation_grant`` is the presented token's
  hash; py stored an unsigned ``system/capability`` re-wrap of its data.

Driven through the compute handler with a real :class:`HandlerContext` and a
signed, recorded token, then through the tree's change events.
"""

from __future__ import annotations

import functools
import time
from collections.abc import Callable
from typing import Any

import pytest

from entity_core.capability.grant import Grant, create_capability_token
from entity_core.capability.issuance import issuance_record_path, record_issuance
from entity_core.capability.revocation import write_revocation_marker
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.peer.extensions import ExtensionContext
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitContext, EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_handlers.compute import (
    ERR_BUDGET_EXHAUSTED,
    ERR_INSTALLATION_GRANT_INVALID,
    ComputeExtension,
)
from tests.own_code_grants import grant_own_code

_WIDE = [Grant.create(handlers=["*"], operations=["*"], resources=["*"])]


@functools.cache
def _declarations() -> Callable[[str], frozenset[str]]:
    """The resolver ``PeerBuilder`` hands compute: a built peer's reading of the
    stored ``system/handler`` (S-13). The real one, so ``install`` and the
    re-evaluation read what production reads; a rig with none reads every
    constraint key undeclared (§5.6 fails closed)."""
    from entity_core.peer import PeerBuilder

    peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
    return peer._declared_constraint_keys


class _Rig:
    def __init__(self) -> None:
        self.kp = Keypair.generate()
        self.store = ContentStore()
        self.tree = EntityTree(self.kp.peer_id)
        self.ep = EmitPathway(self.store, self.tree)
        self.me = create_identity_entity(self.kp)
        self.store.put(self.me)
        # A freeze is COMPUTE's own code, under its grant (core -C Am. 8 §14).
        grant_own_code(self.ep, self.kp, "system/compute")
        self.ext = ComputeExtension()
        self.ext.initialize(ExtensionContext(
            keypair=self.kp, emit_pathway=self.ep, constraint_keys_for=_declarations(),
        ))

    def emit(self, path: str, entity: Entity) -> None:
        self.ep.emit(path, entity, EmitContext.bootstrap())

    def token(self, grants: list[Grant]) -> Entity:
        """A root this peer issued to itself, recorded, as `authenticate` or
        `request` would leave it."""
        token, _sig, _identity = create_capability_token(self.kp, self.me, grants)
        record_issuance(self.ep, token)
        self.store.put(token)
        return token

    async def install(self, token: Entity, root: str = "app/expr", *,
                      asks_cs: bool = False) -> dict[str, Any]:
        result = await self.install_answer(token, root, asks_cs=asks_cs)
        assert result["status"] == 200, result
        return result["result"]["data"]

    async def install_answer(self, token: Entity, root: str = "app/expr", *,
                             asks_cs: bool = False) -> dict[str, Any]:
        """``install``'s whole answer, refusals included. ``asks_cs`` names
        ``content_store_access: true`` — COMPUTE 3.42 §5.5: the content-store
        tier runs only when install asks for it, and the ask is recorded."""
        ctx = HandlerContext(
            local_peer_id=self.kp.peer_id,
            remote_peer_id=self.kp.peer_id,
            handler_grant={"grants": []},
            caller_capability=dict(token.data),
            caller_capability_hash=token.compute_hash(),
            caller_capability_granter_peer_id=self.kp.peer_id,
            emit_pathway=self.ep,
            handler_pattern="system/compute",
            resource_targets=[root],
            keypair=self.kp,
            remote_identity_hash=self.me.compute_hash(),
            author_identity_hash=self.me.compute_hash(),
            constraint_keys_for=_declarations(),
        )
        params = {"content_store_access": True} if asks_cs else {}
        return await self.ext.handler()("system/compute", "install", {"data": params}, ctx)

    def read(self, path: str) -> Entity | None:
        h = self.tree.get(self.tree.normalize_uri(path))
        return None if h is None else self.store.get(h)

    def subgraph(self, data: dict[str, Any]) -> Entity:
        sg = self.read(data["subgraph_path"])
        assert sg is not None
        return sg


def _revoke(rig: _Rig, h: bytes) -> None:
    write_revocation_marker(
        rig.ep, h, emit_ctx=EmitContext.bootstrap(), revoked_at=int(time.time() * 1000),
    )


def _value(n: int) -> Entity:
    return Entity(type="compute/literal", data={"value": n})


def _reads_app_data(rig: _Rig) -> None:
    rig.emit("app/data", _value(1))
    rig.emit("app/expr", Entity(type="compute/lookup/tree", data={"path": "app/data"}))


def _assert_frozen_invalid(rig: _Rig, data: dict[str, Any]) -> None:
    written = rig.read(data["result_path"])
    assert written is not None
    assert written.type == "compute/error"
    assert written.data == {"code": ERR_INSTALLATION_GRANT_INVALID}
    assert rig.subgraph(data).data["status"] == "frozen"
    # A further dependency change writes nothing.
    before = rig.tree.get(rig.tree.normalize_uri(data["result_path"]))
    rig.emit("app/data", _value(99))
    assert rig.tree.get(rig.tree.normalize_uri(data["result_path"])) == before


# ---------------------------------------------------------------------------
# Stored as presented
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_installation_grant_is_the_presented_token() -> None:
    """Mutation-red: store ``Entity("system/capability", data)`` again and the
    hash is not the presented token's."""
    rig = _Rig()
    _reads_app_data(rig)
    t = rig.token(_WIDE)
    data = await rig.install(t)
    assert rig.subgraph(data).data["installation_grant"] == t.compute_hash()
    held = rig.store.get(t.compute_hash())
    assert held is not None and held.type == "system/capability/token"


@pytest.mark.asyncio
async def test_an_install_that_presents_no_capability_is_refused() -> None:
    rig = _Rig()
    _reads_app_data(rig)
    ctx = HandlerContext(
        local_peer_id=rig.kp.peer_id, remote_peer_id=rig.kp.peer_id,
        handler_grant={"grants": []}, caller_capability=None,
        emit_pathway=rig.ep, handler_pattern="system/compute",
        resource_targets=["app/expr"], keypair=rig.kp,
        constraint_keys_for=_declarations(),
    )
    result = await rig.ext.handler()("system/compute", "install", {"data": {}}, ctx)
    assert result["status"] == 403, result
    assert rig.read("app/expr/result") is None


# ---------------------------------------------------------------------------
# CR-1, CR-2
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_cr_1_control_no_revocation_re_evaluates() -> None:
    rig = _Rig()
    _reads_app_data(rig)
    data = await rig.install(rig.token(_WIDE))
    rig.emit("app/data", _value(2))
    written = rig.read(data["result_path"])
    assert written is not None and written.type != "compute/error", written
    assert rig.subgraph(data).data["status"] == "active"


@pytest.mark.asyncio
async def test_cr_1_a_revoked_installation_stops() -> None:
    """Mutation-red: drop the verification from ``_re_evaluate`` (only expiry
    was read) and the revoked installation re-evaluates."""
    rig = _Rig()
    _reads_app_data(rig)
    t = rig.token(_WIDE)
    data = await rig.install(t)
    _revoke(rig, t.compute_hash())
    rig.emit("app/data", _value(2))
    _assert_frozen_invalid(rig, data)


@pytest.mark.asyncio
async def test_cr_1_a_revoked_link_of_its_chain_stops_it() -> None:
    """*"T (or any link of its chain) is revoked"*: T is delegated from a root
    this peer issued, and the ROOT is revoked."""
    rig = _Rig()
    _reads_app_data(rig)
    root = rig.token(_WIDE)
    child = Entity(type="system/capability/token", data={
        **root.data, "parent": root.compute_hash(), "created_at": root.data["created_at"] + 1,
    })
    rig.store.put(child)
    rig.store.put(create_signature_entity(rig.kp, child.compute_hash(), rig.me.compute_hash()))
    data = await rig.install(child)
    _revoke(rig, root.compute_hash())
    rig.emit("app/data", _value(2))
    _assert_frozen_invalid(rig, data)


@pytest.mark.asyncio
async def test_cr_2_an_installation_whose_roots_record_is_dropped_stops() -> None:
    rig = _Rig()
    _reads_app_data(rig)
    t = rig.token(_WIDE)
    data = await rig.install(t)
    rig.tree.remove(rig.tree.normalize_uri(issuance_record_path(t.compute_hash())))
    rig.emit("app/data", _value(2))
    _assert_frozen_invalid(rig, data)


# ---------------------------------------------------------------------------
# G-7 — the reactive budget is the entry install matched
# ---------------------------------------------------------------------------


def _g7_token(rig: _Rig, *, matched: int, other: int) -> Entity:
    """A: `system/compute` on `app/*` with ``matched``; B: the same handler on
    another resource with ``other``; C: the tree reads and writes, which carry
    no constraints (`EXTENSION-TREE` declares no constraint key). A and B both
    allow `content_store_access`, which py's reactive road needs to resolve a
    sub-expression by hash — and which it now reads from A alone."""
    def compute_entry(resources: list[str], ops: int) -> dict[str, Any]:
        return {
            "handlers": {"include": ["system/compute"]},
            "operations": {"include": ["*"]},
            "resources": {"include": resources},
            "constraints": {"system/compute": {"max_compute_operations": ops}},
            "allowances": {"content_store_access": True},
        }

    grants = [
        Grant.from_dict(compute_entry(["app/*"], matched)),
        Grant.from_dict(compute_entry(["other/*"], other)),
        Grant.create(handlers=["system/tree"], operations=["get", "put"], resources=["app/*"]),
    ]
    return rig.token(grants)


def _costly(rig: _Rig, adds: int = 20) -> None:
    """An expression of ``adds`` nested additions over the dependency: well
    over 10 operations, well under 1000."""
    rig.emit("app/data", _value(1))
    node = rig.store.put(Entity(type="compute/lookup/tree", data={"path": "app/data"}))
    one = rig.store.put(_value(1))
    for _ in range(adds - 1):
        node = rig.store.put(Entity(type="compute/arithmetic", data={
            "op": "add", "left": node, "right": one,
        }))
    rig.emit("app/expr", Entity(type="compute/arithmetic", data={
        "op": "add", "left": node, "right": one,
    }))


@pytest.mark.asyncio
async def test_g_7_the_re_evaluation_budget_is_the_matched_entrys() -> None:
    """The matched entry carries 1000, another 10: the re-evaluation
    completes.

    Mutation-red: budget from ``_narrowest_compute_entry`` (the tightest
    across entries, py's reading before `-G` §12) and it is
    ``budget_exhausted``.
    """
    rig = _Rig()
    _costly(rig)
    data = await rig.install(_g7_token(rig, matched=1000, other=10), asks_cs=True)
    rig.emit("app/data", _value(2))
    written = rig.read(data["result_path"])
    assert written is not None
    assert written.type != "compute/error", written.data
    assert rig.subgraph(data).data["status"] == "active"


@pytest.mark.asyncio
async def test_g_7_control_the_limits_exchanged_exhaust_the_budget() -> None:
    rig = _Rig()
    _costly(rig)
    data = await rig.install(_g7_token(rig, matched=10, other=1000), asks_cs=True)
    rig.emit("app/data", _value(2))
    written = rig.read(data["result_path"])
    assert written is not None
    assert written.data == {"code": ERR_BUDGET_EXHAUSTED}, written.data


# ---------------------------------------------------------------------------
# CR-3, CR-4 — arch `-08-i` §1 rows 5 and 6, folded at EXTENSION-COMPUTE 3.40
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_cr_3_a_store_read_that_fails_freezes_nothing(monkeypatch) -> None:
    """*"A refusal freezes; a failed read does not."* The store fails the
    installation token's read: the re-evaluation does not run, writes nothing,
    and the subgraph stays ``active``. The store recovers, and the next change
    is verified and written.

    Mutation-red: treat the exception as *not held* and the subgraph freezes
    with ``installation_grant_invalid``.
    """
    rig = _Rig()
    _reads_app_data(rig)
    t = rig.token(_WIDE)
    data = await rig.install(t)
    result_key = rig.tree.normalize_uri(data["result_path"])
    before = rig.tree.get(result_key)

    real_get = rig.store.get

    def failing_get(h, *args, **kwargs):
        if h == t.compute_hash():
            raise OSError("the store did not answer")
        return real_get(h, *args, **kwargs)

    monkeypatch.setattr(rig.store, "get", failing_get)
    rig.emit("app/data", _value(2))
    assert rig.tree.get(result_key) == before, "a failed read wrote to the result path"
    assert rig.subgraph(data).data["status"] == "active"

    monkeypatch.setattr(rig.store, "get", real_get)
    rig.emit("app/data", _value(3))
    written = rig.read(data["result_path"])
    assert written is not None and written.type != "compute/error", written
    assert rig.tree.get(result_key) != before


def _cr4_token(rig: _Rig, *, matched_allows: bool, value: Any = True) -> Entity:
    """A: `system/compute` on `app/*`; B: the same on `other/*`. Exactly one of
    them carries ``content_store_access`` — A when ``matched_allows``."""
    def compute_entry(resources: list[str], allows: bool) -> Grant:
        entry: dict[str, Any] = {
            "handlers": {"include": ["system/compute"]},
            "operations": {"include": ["*"]},
            "resources": {"include": resources},
        }
        if allows:
            entry["allowances"] = {"content_store_access": value}
        return Grant.from_dict(entry)

    return rig.token([
        compute_entry(["app/*"], matched_allows),
        compute_entry(["other/*"], not matched_allows),
        Grant.create(handlers=["system/tree"], operations=["get", "put"], resources=["app/*"]),
    ])


#: CR-4's input, as arch `PROPOSAL-EXTENSION-COMPUTE-THE-CONTENT-STORE-ALLOWANCE-
#: IS-TRUE-AND-INSTALL-ADMITS-WHAT-IT-ALLOWS` (C2) restates it: an installed
#: expression that resolves a non-compute hash with NO path hint, and a
#: dependency (``app/data``) whose change re-evaluates it.
#:
#: ⛔ **These rows used go's `-08-b` §2.1 route until B-474:** install an
#: expression that reads ``app/data``, then REBIND the root path to the
#: hint-less ``lookup/hash`` — a re-evaluation ran whatever the root held. K1
#: closes that road (a rebound root freezes ``root_expression_changed``), and
#: C2 opens the honest one: ``install`` admits the lookup when its authorizing
#: entry carries the allowance.
_NOTE = Entity(type="app/note", data={"text": "behind the allowance"})


def _cr4_expression(rig: _Rig) -> None:
    rig.store.put(_NOTE)
    rig.emit("app/data", _value(1))
    rig.emit("app/expr", Entity(type="compute/let", data={
        "bindings": [{"name": "d", "value": rig.store.put(
            Entity(type="compute/lookup/tree", data={"path": "app/data"}),
        )}],
        "body": rig.store.put(
            Entity(type="compute/lookup/hash", data={"hash": _NOTE.compute_hash()}),
        ),
    }))


def _assert_no_authorization_path(answer: dict[str, Any]) -> None:
    assert answer["status"] == 400, answer
    assert answer["result"]["data"]["code"] == "no_authorization_path", answer


@pytest.mark.asyncio
async def test_cr_4_the_allowance_on_the_authorizing_entry_admits_install() -> None:
    """CR-4's control (C2): the allowance on the entry ``install`` matched →
    ``install`` admits the hint-less lookup, and on the change the entity
    resolves at Tier 0 from the same entry.

    Red before C2: Phase 2b refused every hint-less lookup ``400
    no_authorization_path`` without reading the allowance.
    """
    rig = _Rig()
    _cr4_expression(rig)
    data = await rig.install(_cr4_token(rig, matched_allows=True), asks_cs=True)
    # COMPUTE 3.42 (companion Am. 1): the ask is on the record, so the
    # re-evaluation re-derives the same entry from it.
    assert rig.subgraph(data).data.get("content_store_access") is True

    rig.emit("app/data", _value(2))

    written = rig.read(data["result_path"])
    assert written is not None
    assert written.type == "app/note", (written.type, written.data)
    assert dict(written.data) == dict(_NOTE.data)


@pytest.mark.asyncio
async def test_cr_4_another_entrys_allowance_is_refused_at_install() -> None:
    """CR-4 as restated: the token carries the allowance on an entry for
    another resource, and the entry that authorizes ``install`` carries none →
    ``install`` answers ``400 no_authorization_path``. With C2 the entry that
    authorized install is the one whose allowance decides at both points."""
    rig = _Rig()
    _cr4_expression(rig)
    _assert_no_authorization_path(
        await rig.install_answer(_cr4_token(rig, matched_allows=False)),
    )
    # COMPUTE 3.42 §5.5: named, the term refuses — no passing entry grants it.
    named = await rig.install_answer(_cr4_token(rig, matched_allows=False), asks_cs=True)
    assert named["status"] == 403, named
    assert named["result"]["data"]["code"] == "capability_denied", named


@pytest.mark.parametrize("value", [1, "yes", False, [True]])
@pytest.mark.asyncio
async def test_cr_5_only_the_value_true_carries_the_allowance(value) -> None:
    """CR-5 (C1 at install): ``1``, ``"yes"``, ``false`` — and a truthy list —
    on the authorizing entry each carry nothing, so ``install`` refuses. The
    value ``true`` is the control above.

    Mutation-red: read ``bool(...)`` and the truthy values are admitted.
    """
    rig = _Rig()
    _cr4_expression(rig)
    _assert_no_authorization_path(
        await rig.install_answer(_cr4_token(rig, matched_allows=True, value=value)),
    )
    named = await rig.install_answer(
        _cr4_token(rig, matched_allows=True, value=value), asks_cs=True,
    )
    assert named["status"] == 403, named


# ---------------------------------------------------------------------------
# C-P-5 — companion DRAFT 3 Amendment 1: install records its content-store ask
# ---------------------------------------------------------------------------


def _cp5_token(rig: _Rig) -> Entity:
    """``[{install, eval}, {install, eval, content_store_access: true}]`` on
    ``app/*``, plus the tree reads and writes."""
    def compute_entry(allows: bool) -> Grant:
        entry: dict[str, Any] = {
            "handlers": {"include": ["system/compute"]},
            "operations": {"include": ["install", "eval"]},
            "resources": {"include": ["app/*"]},
        }
        if allows:
            entry["allowances"] = {"content_store_access": True}
        return Grant.from_dict(entry)

    return rig.token([
        compute_entry(False), compute_entry(True),
        Grant.create(handlers=["system/tree"], operations=["get", "put"], resources=["app/*"]),
    ])


@pytest.mark.asyncio
async def test_c_p_5_install_records_its_content_store_ask() -> None:
    """C-P-5: an install NAMING ``content_store_access`` under a grant whose
    FIRST entry does not carry it: the second admits it (core `-P` §1), the
    subgraph record carries ``true``, and the re-evaluation after a
    dependency changes re-derives the same entry and resolves the pathless
    lookup.

    Mutation-red: re-derive the re-evaluation's entry ignoring the record
    (install's ask read as ``false``) → the first entry authorizes it, and
    the lookup answers ``not_found``."""
    rig = _Rig()
    _cr4_expression(rig)
    data = await rig.install(_cp5_token(rig), asks_cs=True)
    assert rig.subgraph(data).data.get("content_store_access") is True

    rig.emit("app/data", _value(2))
    written = rig.read(data["result_path"])
    assert written is not None and written.type == "app/note", written


@pytest.mark.asyncio
async def test_c_p_5_negative_arm_the_install_not_naming_it_is_refused() -> None:
    """C-P-5's negative arm, as go reads it (go ``-14-e`` R-9, arch to rule):
    COMPUTE §3.3's audit follows the root's by-hash lookups, so an install
    that does not name ``content_store_access`` is refused ``400
    no_authorization_path`` at Phase 2b and no subgraph is recorded — the
    row's *"the record carries false and the re-evaluation answers
    not_found"* is unreachable."""
    rig = _Rig()
    _cr4_expression(rig)
    _assert_no_authorization_path(await rig.install_answer(_cp5_token(rig)))
