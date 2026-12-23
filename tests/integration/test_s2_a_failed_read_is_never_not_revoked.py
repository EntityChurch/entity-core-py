"""S-2's class: a store read that failed is never *"not revoked"*, and a
revocation whose marker write failed is never reported done.

Core ``PROPOSAL-POST-0.8.3.33-K-LOSING-STATE-NEVER-WIDENS-AUTHORITY-A-ROOT-IS-HONORED-ONLY-WHILE-ITS-ISSUER-HOLDS-ITS-RECORD``
§3.3's ``500`` row, as amended: *"`storage_error` — a content-store or tree
bind, unbind or read failed. A store failure is this code, never an answer of
absence (`404`), and never a listing missing what the store could not read"*;
and DRAFT 3 Amendment 1 item 3 at ``marker_exists``: *"A store failure reading
a marker fails the operation with `500 storage_error`; it is never read as a
marker that is absent."* Built as go built it
(``ROUTING-2026-11-20-c-entity-core-rust-entity-core-py-two-subscription-leaks-first-then-m-the-l-first-pass-and-the-k-nonce-as-go-built-them``
§3 item 1, §2 item 3).

py's store is in memory and fails nothing, so every row here drives an
INJECTED failure (``tests/store_faults.py``). Nine were red before the fix:
the marker write's result was discarded, the sweeps unbound before they
wrote, a store failure in wire pre-dispatch verification got NO response,
and in process an uncoded ``500``. Four held already and pin the contract —
the predicate rows (nothing in ``revocation.py`` catches a read) and the two
failed-listing rows (role, registry).
"""

from __future__ import annotations

import asyncio
import os

import pytest

from entity_core.capability.grant import Grant
from entity_core.capability.issuance import ISSUED_ROOT
from entity_core.capability.revocation import (
    REVOCATIONS_ROOT,
    DefaultRevocationContext,
    chain_links,
    is_revoked,
    resolve_chain_links,
    write_revocation_marker,
)
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_core.storage.errors import StorageError, StoreReadError
from tests.dial import accept_any_peer
from tests.store_faults import (
    failing_content_reads,
    failing_listing,
    failing_tree_reads,
    refused_emits,
)

GRANTS = [
    Grant.create(handlers=["system/tree"], operations=["get"], resources=["*"]),
    Grant.create(
        handlers=["system/capability"], operations=["revoke"],
        resources=[f"{REVOCATIONS_ROOT}/*"],
    ),
]


def _server():
    return (
        PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers()
        .with_grant_resolver(lambda _peer_id, _hash: GRANTS)
        .build()
    )


def _port(peer) -> int:
    return peer._server.sockets[0].getsockname()[1]


def _pair(response) -> tuple[int, str | None]:
    result = response.result or {}
    data = result.get("data") if isinstance(result.get("data"), dict) else result
    return int(response.status), data.get("code")


async def _get(conn: Connection, server) -> tuple[int, str | None]:
    return _pair(await conn.execute(
        f"/{server.peer_id}/system/tree", "get", {"data": {"path": "app/x"}},
        resource={"targets": ["app/x"]},
    ))


def _under(root: str, tree):
    full = tree.normalize_uri(root + "/")
    return lambda uri: uri.startswith(full)


def _marker_of(tree, h: bytes):
    return tree.get(f"{REVOCATIONS_ROOT}/{h.hex()}")


def _chain(peer) -> tuple[Entity, Entity, Entity]:
    """A → B → C, each stored, none marked. Parents only by hash."""
    def mk(parent: bytes | None, n: int) -> Entity:
        data: dict = {"grants": [], "granter": os.urandom(33), "grantee": os.urandom(33),
                      "created_at": n}
        if parent is not None:
            data["parent"] = parent
        e = Entity(type="system/capability/token", data=data)
        peer.content_store.put(e)
        return e

    a = mk(None, 1)
    b = mk(bytes(a.compute_hash()), 2)
    c = mk(bytes(b.compute_hash()), 3)
    return a, b, c


# ---------------------------------------------------------------------------
# The predicate: a failed read raises, never answers
# ---------------------------------------------------------------------------


class TestTheRevocationPredicateNeverAnswersAFailedRead:
    def test_a_failed_marker_read_raises_and_is_never_not_revoked(self) -> None:
        peer = _server()
        _a, b, c = _chain(peer)
        ctx = DefaultRevocationContext(peer.entity_tree, peer.content_store)
        assert is_revoked(c.to_dict(include_hash=True), ctx) is False  # control
        with failing_tree_reads(peer.entity_tree, _under(REVOCATIONS_ROOT, peer.entity_tree)):
            with pytest.raises(StoreReadError):
                is_revoked(c.to_dict(include_hash=True), ctx)
        write_revocation_marker(
            peer.emit_pathway, bytes(b.compute_hash()),
            emit_ctx=EmitContext.bootstrap(), revoked_at=1,
        )
        # The marker is there, and the read that would find it fails: still
        # an error, never the `False` a collapsed read answers.
        with failing_tree_reads(peer.entity_tree, _under(REVOCATIONS_ROOT, peer.entity_tree)):
            with pytest.raises(StoreReadError):
                is_revoked(c.to_dict(include_hash=True), ctx)

    def test_a_failed_parent_read_is_a_store_error_not_an_unresolvable_link(self) -> None:
        """go's F-6: a parent the content store could not read is not a parent
        that does not resolve (which `is_revoked` answers *revoked*)."""
        peer = _server()
        a, b, c = _chain(peer)
        ctx = DefaultRevocationContext(peer.entity_tree, peer.content_store)
        parent = bytes(b.compute_hash())
        with failing_content_reads(peer.content_store, lambda h: h == parent):
            with pytest.raises(StoreReadError):
                is_revoked(c.to_dict(include_hash=True), ctx)
            with pytest.raises(StoreReadError):
                chain_links(c.to_dict(include_hash=True), ctx)
            with pytest.raises(StoreReadError):
                resolve_chain_links(c.to_dict(include_hash=True), peer.entity_tree, peer.content_store)
        assert len(chain_links(c.to_dict(include_hash=True), ctx)) == 3  # control
        assert a is not None


# ---------------------------------------------------------------------------
# The marker write: a refused write raises and binds nothing
# ---------------------------------------------------------------------------


class TestAMarkerWriteThatDidNotLandRaises:
    def test_a_refused_emit_raises_storage_error(self) -> None:
        peer = _server()
        h = os.urandom(33)
        with refused_emits(peer.emit_pathway, _under(REVOCATIONS_ROOT, peer.entity_tree)) as refused:
            with pytest.raises(StorageError) as info:
                write_revocation_marker(
                    peer.emit_pathway, h, emit_ctx=EmitContext.bootstrap(), revoked_at=1,
                )
        assert refused, "the fault never fired — the row proves nothing"
        assert (info.value.status, info.value.code) == (500, "storage_error")
        assert _marker_of(peer.entity_tree, h) is None

    def test_a_full_store_is_507_storage_full(self) -> None:
        peer = _server()
        real = peer.emit_pathway.emit

        def emit(uri, entity, ctx=None):
            if REVOCATIONS_ROOT in uri:
                raise MemoryError("injected")
            return real(uri, entity, ctx)

        peer.emit_pathway.emit = emit
        try:
            with pytest.raises(StorageError) as info:
                write_revocation_marker(
                    peer.emit_pathway, os.urandom(33),
                    emit_ctx=EmitContext.bootstrap(), revoked_at=1,
                )
        finally:
            del peer.emit_pathway.emit
        assert (info.value.status, info.value.code) == (507, "storage_full")


# ---------------------------------------------------------------------------
# On the wire
# ---------------------------------------------------------------------------


async def _with_client(body) -> None:
    server = _server()
    await server.start("127.0.0.1", 0)
    try:
        conn = await Connection.connect("127.0.0.1", _port(server), Keypair.generate(), accept_identity=accept_any_peer)
        try:
            await body(server, conn)
        finally:
            conn.close()
    finally:
        await server.stop()


class TestOnTheWireAStoreFailureIs500StorageError:
    @pytest.mark.asyncio
    async def test_a_failed_marker_read_at_dispatch(self) -> None:
        async def body(server, conn):
            assert await _get(conn, server) == (404, "not_found")  # admitted
            with failing_tree_reads(server.entity_tree, _under(REVOCATIONS_ROOT, server.entity_tree)):
                assert await asyncio.wait_for(_get(conn, server), 5) == (500, "storage_error")
            assert await _get(conn, server) == (404, "not_found")  # the session survives

        await _with_client(body)

    @pytest.mark.asyncio
    async def test_a_failed_issuance_record_read_at_dispatch(self) -> None:
        """-K §5.5: *"A store failure on the read is `500 storage_error`
        (§3.3), never an absent record"* — which would be `403`."""
        async def body(server, conn):
            with failing_tree_reads(server.entity_tree, _under(ISSUED_ROOT, server.entity_tree)):
                assert await asyncio.wait_for(_get(conn, server), 5) == (500, "storage_error")

        await _with_client(body)

    @pytest.mark.asyncio
    async def test_a_revoke_whose_marker_write_fails_is_500_and_writes_nothing(self) -> None:
        async def body(server, conn):
            target = b"\x00" + os.urandom(32)

            async def revoke():
                return _pair(await conn.execute(
                    f"/{server.peer_id}/system/capability", "revoke",
                    {"type": "system/capability/revoke-request", "data": {"token": target}},
                ))

            with refused_emits(server.emit_pathway, _under(REVOCATIONS_ROOT, server.entity_tree)) as refused:
                assert await revoke() == (500, "storage_error")
            assert refused
            assert _marker_of(server.entity_tree, target) is None
            assert (await revoke())[0] == 200  # control: the write lands
            assert _marker_of(server.entity_tree, target) is not None

        await _with_client(body)


# ---------------------------------------------------------------------------
# The sweeps: never report a token revoked whose marker did not land
# ---------------------------------------------------------------------------


def _role_peer_with_assignment():
    from entity_handlers import role_handler
    from entity_handlers.role import role_assignment_path, role_definition_path
    from tests.integration.test_role import (
        _assignee_hex,
        _full_grants,
        _make_handler_ctx,
    )

    peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
    assignee = _assignee_hex()
    def_path = role_definition_path("admin", "operator")
    assert _run(role_handler(
        def_path, "define", {"data": {"grants": _full_grants()}},
        _make_handler_ctx(peer, resource_targets=[def_path]),
    ))["status"] == 200
    assign_path = role_assignment_path("admin", assignee, "operator")
    result = _run(role_handler(
        assign_path, "assign", {"data": {"role": "operator"}},
        _make_handler_ctx(peer, resource_targets=[assign_path]),
    ))
    assert result["status"] == 200
    return peer, assignee, result["result"]["data"]["derived_tokens"][0]


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


class TestRoleSweepsNeverReportAnUnwrittenMarker:
    def test_exclude_raises_and_leaves_the_token_indexed(self) -> None:
        from entity_handlers import role_handler
        from entity_handlers.role import role_derived_token_path, role_exclusion_path
        from tests.integration.test_role import _make_handler_ctx

        peer, assignee, token = _role_peer_with_assignment()
        tree = peer.entity_tree
        token_path = role_derived_token_path("admin", assignee, token)
        excl = role_exclusion_path("admin", assignee)
        with refused_emits(peer.emit_pathway, _under(REVOCATIONS_ROOT, tree)) as refused:
            with pytest.raises(StorageError) as info:
                _run(role_handler(
                    excl, "exclude", {"data": {}},
                    _make_handler_ctx(peer, resource_targets=[excl]),
                ))
        assert refused
        assert info.value.code == "storage_error"
        assert _marker_of(tree, token) is None
        # Marker first: the failed write left the index entry, so the token
        # is still FINDABLE by a retry, not live and lost.
        assert tree.get(token_path) == token

    def test_unassign_raises_and_leaves_the_token_indexed(self) -> None:
        from entity_handlers import role_handler
        from entity_handlers.role import role_assignment_path, role_derived_token_path
        from tests.integration.test_role import _make_handler_ctx

        peer, assignee, token = _role_peer_with_assignment()
        tree = peer.entity_tree
        assign_path = role_assignment_path("admin", assignee, "operator")
        with refused_emits(peer.emit_pathway, _under(REVOCATIONS_ROOT, tree)):
            with pytest.raises(StorageError):
                _run(role_handler(
                    assign_path, "unassign", {"data": {}},
                    _make_handler_ctx(peer, resource_targets=[assign_path]),
                ))
        assert _marker_of(tree, token) is None
        assert tree.get(role_derived_token_path("admin", assignee, token)) == token
        # ROLE 2.10 §6.4.1 (arch -25-a §1 item 1): the markers precede the
        # assignment's removal too, so a failed one leaves the assignment and
        # its linkage entity where the next `unassign` finds them. It removed
        # the assignment first: a live token behind no assignment.
        from entity_handlers.role import role_derived_token_link_path
        assert tree.get(assign_path) is not None, "the assignment was removed before its marker"
        assert tree.get(role_derived_token_link_path("admin", assignee, "operator")) is not None

    def test_exclude_over_a_failed_listing_refuses(self) -> None:
        """A sweep whose listing fails is not a sweep of nothing: `exclude`
        must not answer `200` with an empty `revoked_token_hashes`."""
        from entity_handlers import role_handler
        from entity_handlers.role import ROLE_DERIVED_PREFIX, role_exclusion_path
        from tests.integration.test_role import _make_handler_ctx

        peer, assignee, token = _role_peer_with_assignment()
        tree = peer.entity_tree
        excl = role_exclusion_path("admin", assignee)
        with failing_listing(tree, _under(f"{ROLE_DERIVED_PREFIX}admin", tree)):
            with pytest.raises(StoreReadError):
                _run(role_handler(
                    excl, "exclude", {"data": {}},
                    _make_handler_ctx(peer, resource_targets=[excl]),
                ))
        assert _marker_of(tree, token) is None


class TestIdentityRevocationsWriteTheMarkerFirst:
    def test_revoke_local_peer_to_controller_cap_raises_before_unbinding(self) -> None:
        from entity_handlers.identity import (
            _local_peer_to_controller_cap_path,
            _revoke_local_peer_to_controller_cap,
        )
        from tests.integration.test_role import _make_handler_ctx

        peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
        controller = os.urandom(33)
        cap = Entity(type="system/capability/token", data={
            "grants": [], "granter": os.urandom(33), "grantee": controller, "created_at": 1,
        })
        path = _local_peer_to_controller_cap_path(controller)
        peer.emit_pathway.emit(path, cap, EmitContext.bootstrap())
        h = bytes(cap.compute_hash())
        ctx = _make_handler_ctx(peer, resource_targets=[])
        with refused_emits(peer.emit_pathway, _under(REVOCATIONS_ROOT, peer.entity_tree)):
            with pytest.raises(StorageError):
                _revoke_local_peer_to_controller_cap(ctx, controller)
        assert _marker_of(peer.entity_tree, h) is None
        assert peer.entity_tree.get(path) == h
        assert _revoke_local_peer_to_controller_cap(ctx, controller) is True  # control
        assert _marker_of(peer.entity_tree, h) is not None


class TestRegistryRevocationRefusesAFailedListing:
    @pytest.mark.asyncio
    async def test_resolve_over_a_failed_revocation_listing_refuses(self) -> None:
        """REGISTRY §3.1: go's ``TestRevocationForRefusesWhatItCouldNotRead``.
        A revocation listing the store could not complete never reads as *no
        revocation*: the binding is not resolved."""
        from tests.integration.test_registry import _call

        peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
        target = Keypair.generate().peer_id
        r = await _call(peer, "bind", {"name": "alice", "target_peer_id": target},
                        uri="system/registry/local-name")
        assert r["status"] == 200
        assert (await _call(peer, "resolve", {"name": "alice"}))["result"]["data"]["status"] == "resolved"
        # py's `_is_revoked` reads the revocations through `all_bindings()`.
        with failing_listing(peer.entity_tree, lambda prefix: prefix == ""):
            with pytest.raises(StoreReadError):
                await _call(peer, "resolve", {"name": "alice"})


class TestTheInProcessDispatcherAnswersAStoreFailureAsOne:
    @pytest.mark.asyncio
    async def test_storage_error_is_its_own_code_in_process(self) -> None:
        peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
        peer.emit_pathway.emit(
            "app/x", Entity(type="test/x", data={"v": 1}), EmitContext.bootstrap(),
        )
        blanket = {"grants": [{
            "handlers": {"include": ["*"]}, "resources": {"include": ["*"]},
            "operations": {"include": ["*"]}, "peers": {"include": ["*"]},
        }]}

        async def get():
            return await peer._dispatch_local_execute(
                "system/tree", "get", {"type": "system/tree/get", "data": {"path": "app/x"}},
                blanket, None, None, resource_targets=["app/x"],
            )

        assert (await get()).status == 200  # control
        with failing_tree_reads(peer.entity_tree, lambda uri: uri.endswith("/app/x")):
            result = await get()
        assert (result.status, result.code) == (500, "storage_error")
