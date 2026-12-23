"""Core post-0.8.4 ``-N`` DRAFT 1 N1, at the request path: a mint at a caller's
request is judged as a delegation from the presented leaf (G-09g-3; arch
G-09f2-3).

``PROPOSAL-POST-0.8.4-N-A-MINT-AT-A-CALLER-S-REQUEST-PASSES-ON-NO-MORE-THAN-
THE-CAPABILITY-COULD`` §6, driven over a socket against a live peer: the test
delegates and signs the links beneath a root the peer issued.

==============  ============================================================
row             what the peer under test answers
==============  ============================================================
CAVEAT-MINT-1   ``request`` under a leaf carrying ``{no_delegation: true}``:
                ``403 capability_denied``, no token, no issuance record;
                control: the same leaf without caveats mints
CAVEAT-MINT-2   ``configure`` for X under such a leaf: ``403
                capability_denied``, nothing written; control writes it
CAVEAT-MINT-3   leaf ``{max_delegation_depth: 2}``: the token carries ``1``,
                a child of it is admitted, a grandchild ``403``; leaf ``1``:
                the token carries ``0`` and its first child is ``403``
CAVEAT-MINT-4   leaf ``{max_delegation_ttl: 60000}``, ``ttl_ms: 3600000``:
                ``expires_at`` exactly ``created_at + 60000``, no caveats
                carried; control ``created_at + 3600000``
CAVEAT-MINT-5   three links, the middle ``{max_delegation_depth: 2}``: the
                token carries ``0``; middle ``1``: the chain is admitted and
                the mint ``403``
CAVEAT-MINT-6   ``configure`` for X under a leaf ``{max_delegation_depth:
                2}``, then X's handshake token carries ``1``; control: under
                ``{no_delegation: true}``, ``grants: []`` is written
CAVEAT-MINT-7   Amendment 1 §10.4: ``configure`` for X with ``grants: []``
                under ``{no_delegation: true}``, then X's handshake token
                carries ``max_delegation_depth: 0`` and the floor alone;
                control: no entry, no caveats
CAVEAT-MINT-8   Amendment 1 §10.3: under ``{max_delegation_ttl: 60000}``,
                ``register``'s stored grant and X's handshake token are
                clamped, ``configure``'s entry is not; control: neither
==============  ============================================================

Plus two this seat owes from entity-core-go's build lessons: the handshake
token's reuse rule compares ``delegation_caveats`` (a changed carry takes
effect on the next handshake), and ``renew`` reads its lifetime on the mint's
own clock (a token never outlives the policy entry that bounded it).
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import pytest

from entity_core.capability.issuance import issuance_record_path
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.utils.ecf import ecf_encode
from tests.dial import accept_any_peer

TOKEN = "system/capability/token"

ALL = [{
    "handlers": {"include": ["*"]},
    "resources": {"include": ["/*/*"]},
    "operations": {"include": ["*"]},
}]


def _now() -> int:
    return int(time.time() * 1000)


def _ident(kp: Keypair) -> dict[str, Any]:
    return create_identity_entity(kp).to_dict(include_hash=True)


def _token(granter: bytes, grantee: bytes, *, parent: bytes | None = None,
           created_at: int | None = None, **extra: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "grants": ALL,
        "granter": granter,
        "grantee": grantee,
        "created_at": created_at if created_at is not None else _now() - 60_000,
    }
    if parent is not None:
        data["parent"] = parent
    data.update(extra)
    return Entity(type=TOKEN, data=data).to_dict(include_hash=True)


def _sig(kp: Keypair, target: bytes) -> dict[str, Any]:
    signer = create_identity_entity(kp).compute_hash()
    return create_signature_entity(kp, target, signer).to_dict(include_hash=True)


class _Rig:
    """A started peer S, a client C connected to it, and a root S granted C."""

    async def __aenter__(self) -> _Rig:
        self.server = (
            PeerBuilder().with_keypair(Keypair.generate())
            .with_all_handlers().build()
        )
        await self.server.start("127.0.0.1", 0)
        self.port = self.server._server.sockets[0].getsockname()[1]
        self.client_kp = Keypair.generate()
        self.conn = await Connection.connect("127.0.0.1", self.port, self.client_kp, accept_identity=accept_any_peer)
        self.s_ident = _ident(self.server.keypair)
        self.c_ident = _ident(self.client_kp)
        self.others: list[Connection] = []
        self.root = _token(self.s, self.c)
        tree = self.server.entity_tree
        self.server.content_store.put(Entity.from_dict(self.root))
        tree.set(tree.normalize_uri(issuance_record_path(self.root["content_hash"])),
                 self.root["content_hash"])
        return self

    async def __aexit__(self, *exc: Any) -> None:
        for c in [self.conn, *self.others]:
            c.close()
            await c.wait_closed()
        await self.server.stop()

    @property
    def s(self) -> bytes:
        return self.s_ident["content_hash"]

    @property
    def c(self) -> bytes:
        return self.c_ident["content_hash"]

    def child(self, parent: dict[str, Any], **extra: Any) -> dict[str, Any]:
        """The client delegating ``parent`` to itself."""
        extra.setdefault("created_at", parent["data"]["created_at"])
        return _token(self.c, self.c, parent=parent["content_hash"], **extra)

    def chain_for(self, *links: dict[str, Any]) -> list[dict[str, Any]]:
        """``included`` for presenting ``links[0]``: every other link, the
        server's identity and a signature over each link by its granter."""
        out: list[dict[str, Any]] = [*links[1:], self.s_ident]
        for link in links:
            kp = (self.server.keypair if link["data"]["granter"] == self.s
                  else self.client_kp)
            out.append(_sig(kp, link["content_hash"]))
        return out

    async def call(self, links: list[dict[str, Any]], uri: str, op: str,
                   params: dict[str, Any] | None = None,
                   resource: dict[str, Any] | None = None):
        resp = await self.conn.execute(
            f"entity://{self.server.peer_id}/{uri}", op, params,
            resource=resource,
            capability_override=links[0],
            capability_chain_override=self.chain_for(*links),
        )
        data = resp.result.get("data", {}) if isinstance(resp.result, dict) else {}
        return int(resp.status), data.get("code"), resp

    async def use(self, links: list[dict[str, Any]]) -> tuple[int, Any]:
        status, code, _ = await self.call(links, "system/status", "get")
        return status, code

    async def request(self, links: list[dict[str, Any]], **body: Any):
        """``capability:request`` for ``get`` on any handler, which covers the
        ``system/status:get`` :func:`_use_minted` presents the token for.
        Returns ``(status, code, minted token or None, its signature or
        None)``."""
        params = {"grants": [{
            "handlers": {"include": ["*"]},
            "resources": {"include": ["/*/*"]},
            "operations": {"include": ["get"]},
        }], **body}
        status, code, resp = await self.call(
            links, "system/capability", "request", params,
        )
        if status != 200:
            return status, code, None, None
        token_hash = bytes(resp.result["data"]["token"])
        included = resp.envelope_included or {}
        token = included[token_hash]
        sig = next(e for e in included.values()
                   if e.get("type") == "system/signature"
                   and e["data"]["target"] == token_hash)
        return status, code, token, sig

    def holds_record(self, token_hash: bytes) -> bool:
        tree = self.server.entity_tree
        return tree.get(tree.normalize_uri(issuance_record_path(token_hash))) is not None


def _carried(token: dict[str, Any]) -> Any:
    return (token.get("data") or {}).get("delegation_caveats")


async def _use_minted(rig: _Rig, token: dict, sig: dict, depth: int) -> tuple[int, Any]:
    """Present a chain ``depth`` links below the minted ``token`` (0: the token
    itself), each link the client delegating to itself."""
    links = [token]
    for _ in range(depth):
        links.insert(0, rig.child(links[0], grants=token["data"]["grants"]))
    included = [*links[1:], rig.s_ident, sig]
    for link in links[:-1]:
        included.append(_sig(rig.client_kp, link["content_hash"]))
    resp = await rig.conn.execute(
        f"entity://{rig.server.peer_id}/system/status", "get",
        capability_override=links[0], capability_chain_override=included,
    )
    data = resp.result.get("data", {}) if isinstance(resp.result, dict) else {}
    return int(resp.status), data.get("code")


# ---------------------------------------------------------------------------
# CAVEAT-MINT-1 — request under no_delegation
# ---------------------------------------------------------------------------


class TestCaveatMint1:
    @pytest.mark.asyncio
    async def test_no_delegation_refuses_the_mint(self) -> None:
        async with _Rig() as rig:
            leaf = rig.child(rig.root, delegation_caveats={"no_delegation": True})
            # The antecedent: the leaf itself is usable (K1: a caveat binds
            # delegation from its carrier, never the carrier).
            assert await rig.use([leaf, rig.root]) == (200, None)
            status, code, token, _ = await rig.request([leaf, rig.root])
            assert (status, code) == (403, "capability_denied"), (
                "a leaf carrying no_delegation was minted a root by "
                "capability:request (-N rule 4, CAVEAT-MINT-1)"
            )
            assert token is None

    @pytest.mark.asyncio
    async def test_an_empty_mint_under_it_is_admitted_and_carries_depth_zero(self) -> None:
        """Core 0.8.4.18 §6.2 rule 4 and §5.7 (``-N`` Am. 5, go G-20i-1): a mint
        whose ``grants`` is empty is not refused, and where the chain denies
        the token carries ``max_delegation_depth: 0``. py minted it with no
        caveats at all — a token its holder was free to delegate."""
        async with _Rig() as rig:
            leaf = rig.child(rig.root, delegation_caveats={"no_delegation": True})
            status, code, token, _ = await rig.request([leaf, rig.root], grants=[])
            assert status == 200, code
            assert _carried(token) == {"max_delegation_depth": 0}

    @pytest.mark.asyncio
    async def test_and_lives_within_the_least_ttl(self) -> None:
        """Arch A-21c-3 ②: the mint a denying chain does not refuse carries
        depth 0 AND clamps by the chain's least `max_delegation_ttl`. (py's
        role mints never reach this: a role's derived grants are never empty,
        so under a denying chain `assign` and the cascade refuse.)"""
        async with _Rig() as rig:
            leaf = rig.child(rig.root, delegation_caveats={
                "no_delegation": True, "max_delegation_ttl": 60_000})
            status, code, token, _ = await rig.request([leaf, rig.root], grants=[])
            assert status == 200, code
            data = token["data"]
            assert _carried(token) == {"max_delegation_depth": 0}
            assert data["expires_at"] <= data["created_at"] + 60_000, data

    @pytest.mark.asyncio
    async def test_control_the_same_leaf_without_caveats_mints(self) -> None:
        async with _Rig() as rig:
            leaf = rig.child(rig.root)
            status, code, token, _ = await rig.request([leaf, rig.root])
            assert status == 200, code
            assert _carried(token) is None
            assert rig.holds_record(bytes(token["content_hash"]))


# ---------------------------------------------------------------------------
# CAVEAT-MINT-3 / -5 — the depth that remains (the off-by-one rows)
# ---------------------------------------------------------------------------


class TestCaveatMint3:
    @pytest.mark.asyncio
    async def test_depth_2_carries_1_a_child_is_admitted_a_grandchild_is_not(self) -> None:
        async with _Rig() as rig:
            leaf = rig.child(rig.root, delegation_caveats={"max_delegation_depth": 2})
            status, code, token, sig = await rig.request([leaf, rig.root])
            assert status == 200, code
            assert _carried(token) == {"max_delegation_depth": 1}
            assert await _use_minted(rig, token, sig, 0) == (200, None)
            assert await _use_minted(rig, token, sig, 1) == (200, None)
            assert await _use_minted(rig, token, sig, 2) == (403, "capability_denied")

    @pytest.mark.asyncio
    async def test_depth_1_carries_0_and_its_first_child_is_refused(self) -> None:
        async with _Rig() as rig:
            leaf = rig.child(rig.root, delegation_caveats={"max_delegation_depth": 1})
            status, code, token, sig = await rig.request([leaf, rig.root])
            assert status == 200, code
            assert _carried(token) == {"max_delegation_depth": 0}
            assert await _use_minted(rig, token, sig, 0) == (200, None)
            assert await _use_minted(rig, token, sig, 1) == (403, "capability_denied")

    @pytest.mark.asyncio
    async def test_depth_0_on_the_leaf_refuses_the_mint(self) -> None:
        async with _Rig() as rig:
            leaf = rig.child(rig.root, delegation_caveats={"max_delegation_depth": 0})
            assert (await rig.request([leaf, rig.root]))[:2] == (403, "capability_denied")


class TestCaveatMint5:
    @pytest.mark.asyncio
    async def test_a_link_two_hops_away_with_depth_2_leaves_0(self) -> None:
        async with _Rig() as rig:
            mid = rig.child(rig.root, delegation_caveats={"max_delegation_depth": 2})
            leaf = rig.child(mid)
            status, code, token, sig = await rig.request([leaf, mid, rig.root])
            assert status == 200, code
            assert _carried(token) == {"max_delegation_depth": 0}, (
                "2 − 2: the token stands where a child of the leaf would, two "
                "hops below the caveated link"
            )
            assert await _use_minted(rig, token, sig, 0) == (200, None)
            assert await _use_minted(rig, token, sig, 1) == (403, "capability_denied")

    @pytest.mark.asyncio
    async def test_with_depth_1_the_chain_is_admitted_and_the_mint_is_not(self) -> None:
        async with _Rig() as rig:
            mid = rig.child(rig.root, delegation_caveats={"max_delegation_depth": 1})
            leaf = rig.child(mid)
            assert await rig.use([leaf, mid, rig.root]) == (200, None)
            assert (await rig.request([leaf, mid, rig.root]))[:2] == (
                403, "capability_denied",
            )


# ---------------------------------------------------------------------------
# CAVEAT-MINT-4 — the ttl is a clamp, never a refusal and never carried
# ---------------------------------------------------------------------------


class TestCaveatMint4:
    @pytest.mark.asyncio
    async def test_the_lifetime_is_clamped_within_the_least_ttl(self) -> None:
        async with _Rig() as rig:
            leaf = rig.child(
                rig.root, delegation_caveats={"max_delegation_ttl": 60_000},
                expires_at=_now() + 86_400_000,
            )
            status, code, token, _ = await rig.request(
                [leaf, rig.root], ttl_ms=3_600_000,
            )
            assert status == 200, code
            d = token["data"]
            assert d["expires_at"] == d["created_at"] + 60_000
            assert _carried(token) is None

    @pytest.mark.asyncio
    async def test_control_without_caveats_the_request_ttl_stands(self) -> None:
        async with _Rig() as rig:
            leaf = rig.child(rig.root, expires_at=_now() + 86_400_000)
            status, code, token, _ = await rig.request(
                [leaf, rig.root], ttl_ms=3_600_000,
            )
            assert status == 200, code
            d = token["data"]
            assert d["expires_at"] == d["created_at"] + 3_600_000
            assert _carried(token) is None


# ---------------------------------------------------------------------------
# CAVEAT-MINT-2 / -6 — configure, and the handshake under the entry
# ---------------------------------------------------------------------------

_ENTRY_GRANTS = [{
    "handlers": {"include": ["system/tree"]},
    "resources": {"include": ["data/*"]},
    "operations": {"include": ["get"]},
}]


async def _configure(rig: _Rig, links, x: Keypair, grants) -> tuple[int, Any, str]:
    pattern = create_identity_entity(x).compute_hash().hex()
    status, code, _ = await rig.call(
        links, "system/capability", "configure",
        {"peer_pattern": pattern, "grants": grants},
    )
    return status, code, f"system/capability/policy/{pattern}"


def _bound(rig: _Rig, path: str) -> bool:
    tree = rig.server.entity_tree
    return tree.get(tree.normalize_uri(path)) is not None


async def _connect_as(rig: _Rig, x: Keypair) -> Connection:
    conn = await Connection.connect("127.0.0.1", rig.port, x, accept_identity=accept_any_peer)
    rig.others.append(conn)
    return conn


class TestCaveatMint10:
    """CAVEAT-MINT-10 (core `-N` Am. 3, a core row now): rule 4's clamp does
    not exempt a mint from rule 2 — `request` presenting a leaf carrying
    `{max_delegation_ttl: 0}` is left no lifetime, so it is `403
    capability_expired` and nothing is minted. Held here before the row was
    named: the clamp runs before rule 2's born-empty refusal."""

    @pytest.mark.asyncio
    async def test_a_zero_ttl_leaf_refuses_the_request(self) -> None:
        async with _Rig() as rig:
            leaf = rig.child(
                rig.root, delegation_caveats={"max_delegation_ttl": 0},
                expires_at=_now() + 86_400_000,
            )
            status, code, token, _ = await rig.request([leaf, rig.root], ttl_ms=3_600_000)
            assert (status, code) == (403, "capability_expired"), (status, code)
            assert token is None

    @pytest.mark.asyncio
    async def test_control_a_positive_ttl_mints(self) -> None:
        async with _Rig() as rig:
            leaf = rig.child(
                rig.root, delegation_caveats={"max_delegation_ttl": 1},
                expires_at=_now() + 86_400_000,
            )
            status, code, _token, _ = await rig.request([leaf, rig.root], ttl_ms=3_600_000)
            assert status == 200, code


class TestCaveatMint2:
    @pytest.mark.asyncio
    async def test_no_delegation_refuses_configure_for_another_peer(self) -> None:
        async with _Rig() as rig:
            leaf = rig.child(rig.root, delegation_caveats={"no_delegation": True})
            status, code, path = await _configure(
                rig, [leaf, rig.root], Keypair.generate(), _ENTRY_GRANTS,
            )
            assert (status, code) == (403, "capability_denied")
            assert not _bound(rig, path), "the entry was written anyway"

    @pytest.mark.asyncio
    async def test_control_without_caveats_the_entry_is_written(self) -> None:
        async with _Rig() as rig:
            leaf = rig.child(rig.root)
            status, code, path = await _configure(
                rig, [leaf, rig.root], Keypair.generate(), _ENTRY_GRANTS,
            )
            assert status == 200, code
            assert _bound(rig, path)


class TestCaveatMint6:
    @pytest.mark.asyncio
    async def test_the_handshake_under_the_entry_carries_the_depth_that_remains(self) -> None:
        async with _Rig() as rig:
            x = Keypair.generate()
            leaf = rig.child(rig.root, delegation_caveats={"max_delegation_depth": 2})
            status, code, _path = await _configure(rig, [leaf, rig.root], x, _ENTRY_GRANTS)
            assert status == 200, code
            xc = await _connect_as(rig, x)
            assert _carried(xc.capability) == {"max_delegation_depth": 1}, (
                "a handshake mint under a live entry carries what mint_caveats "
                "gives the chain the entry was minted under (-N §4.4)"
            )

    @pytest.mark.asyncio
    async def test_control_the_withdrawal_form_is_never_refused(self) -> None:
        async with _Rig() as rig:
            leaf = rig.child(rig.root, delegation_caveats={"no_delegation": True})
            status, code, path = await _configure(
                rig, [leaf, rig.root], Keypair.generate(), [],
            )
            assert status == 200, code
            assert _bound(rig, path)

    @pytest.mark.asyncio
    async def test_an_entry_the_peer_wrote_itself_imposes_none(self) -> None:
        async with _Rig() as rig:
            x = Keypair.generate()
            xc = await _connect_as(rig, x)
            assert _carried(xc.capability) is None


# ---------------------------------------------------------------------------
# The reuse rule compares the carry (entity-core-go's -N lesson)
# ---------------------------------------------------------------------------


class TestReuseComparesTheCarry:
    @pytest.mark.asyncio
    async def test_a_changed_carry_takes_effect_on_the_next_handshake(self) -> None:
        async with _Rig() as rig:
            x = Keypair.generate()
            wide = rig.child(rig.root, delegation_caveats={"max_delegation_depth": 3})
            assert (await _configure(rig, [wide, rig.root], x, _ENTRY_GRANTS))[0] == 200
            first = await _connect_as(rig, x)
            assert _carried(first.capability) == {"max_delegation_depth": 2}

            narrow = rig.child(rig.root, delegation_caveats={"max_delegation_depth": 2})
            assert (await _configure(rig, [narrow, rig.root], x, _ENTRY_GRANTS))[0] == 200
            second = await _connect_as(rig, x)
            assert _carried(second.capability) == {"max_delegation_depth": 1}, (
                "the reuse rule handed back the token minted under the old "
                "carry: same grants, same lifetime, and nothing compared "
                "delegation_caveats"
            )

    @pytest.mark.asyncio
    async def test_an_unchanged_carry_is_still_reused(self) -> None:
        async with _Rig() as rig:
            x = Keypair.generate()
            leaf = rig.child(rig.root, delegation_caveats={"max_delegation_depth": 2})
            assert (await _configure(rig, [leaf, rig.root], x, _ENTRY_GRANTS))[0] == 200
            first = await _connect_as(rig, x)
            second = await _connect_as(rig, x)
            assert first.capability["content_hash"] == second.capability["content_hash"]


# ---------------------------------------------------------------------------
# renew reads its lifetime on the mint's own clock
# ---------------------------------------------------------------------------


class _SteppingClock:
    """``time.time`` that advances one millisecond per read: every read is a
    different instant, so two reads that should be one are told apart."""

    def __init__(self, start_ms: int) -> None:
        self.ms = start_ms

    def __call__(self) -> float:
        self.ms += 1
        return self.ms / 1000


class TestRenewReadsTheLifetimeOnTheMintsClock:
    @pytest.mark.asyncio
    async def test_a_renewed_token_never_outlives_its_entry(self, monkeypatch) -> None:
        """entity-core-go's trap (``c9_dead_entry_keeps_ttl_not_expiry``, 2 of 4
        passes once chain resolution sat between the reads): the entry's
        ``expires_at`` reaches the mint as a remainder added to the mint's
        ``now``, so a remainder read on an earlier clock outlives the entry
        by the gap. Deterministic: the clock steps on every read."""
        async with _Rig() as rig:
            x = Keypair.generate()
            entry_expiry = _now() + 600_000
            leaf = rig.child(rig.root, expires_at=entry_expiry)
            assert (await _configure(rig, [leaf, rig.root], x, _ENTRY_GRANTS))[0] == 200
            xc = await _connect_as(rig, x)
            assert xc.capability["data"]["expires_at"] <= entry_expiry
            # Past half the token's life, so the reuse rule mints afresh.
            clock = _SteppingClock(_now() + 360_000)
            monkeypatch.setattr(time, "time", clock)
            resp = await asyncio.wait_for(xc.execute(
                uri=f"entity://{rig.server.peer_id}/system/protocol/connect",
                operation="renew", params={"type": "primitive/any", "data": {}},
                authenticated=False,
            ), timeout=5.0)
            monkeypatch.undo()
            assert int(resp.status) == 200, resp.result
            token = resp.envelope_included[bytes(resp.result["data"]["token"])]
            assert token["content_hash"] != xc.capability["content_hash"], (
                "renew reused the token; the row needs a fresh mint"
            )
            assert token["data"]["expires_at"] <= entry_expiry, (
                f"the renewed token expires {token['data']['expires_at'] - entry_expiry}"
                " ms after the policy entry that bounded it"
            )


# ---------------------------------------------------------------------------
# The dialing end's grant is a handshake mint too (§4.4: both ends, one rule)
# ---------------------------------------------------------------------------


class TestTheDialersGrantCarriesTheDepth:
    @pytest.mark.asyncio
    async def test_authenticate_grant_under_a_caveated_entry_carries_the_depth(
        self, monkeypatch,
    ) -> None:
        from entity_core.storage.emit import EmitContext

        dialer_kp, acceptor_kp = Keypair.generate(), Keypair.generate()
        dialer = PeerBuilder().with_keypair(dialer_kp).with_all_handlers().build()
        acceptor = PeerBuilder().with_keypair(acceptor_kp).with_all_handlers().build()
        arrived: list[tuple[dict, Any]] = []
        accept_grant = acceptor._accept_authenticate_grant

        def _recording(conn_state, params, envelope, remote_identity_hash):
            arrived.append((params, envelope))
            return accept_grant(conn_state, params, envelope, remote_identity_hash)

        monkeypatch.setattr(acceptor, "_accept_authenticate_grant", _recording)

        # The entry a caller's `configure` would leave at the dialer: its
        # `minted_under` a held token carrying `{max_delegation_depth: 2}`.
        d_ident = _ident(dialer_kp)
        under = _token(d_ident["content_hash"], d_ident["content_hash"],
                       delegation_caveats={"max_delegation_depth": 2})
        dialer.content_store.put(Entity.from_dict(under))
        pattern = create_identity_entity(acceptor_kp).compute_hash().hex()
        entry = Entity(type="system/capability/policy-entry", data={
            "peer_pattern": pattern,
            "grants": _ENTRY_GRANTS,
            "minted_under": under["content_hash"],
        })
        dialer.emit_pathway.emit(
            f"system/capability/policy/{pattern}", entry, EmitContext.bootstrap(),
        )

        await dialer.start("127.0.0.1", 0)
        await acceptor.start("127.0.0.1", 0)
        port = acceptor._server.sockets[0].getsockname()[1]
        dialer.register_remote(acceptor_kp.peer_id, f"127.0.0.1:{port}")
        try:
            await dialer._remote_pool.get_connection(acceptor_kp.peer_id)
            assert arrived, "the dialer's `authenticate` never reached the acceptor"
            params, envelope = arrived[0]
            token_hash = bytes(params["data"]["grant"]["token"])
            token = next(e for e in envelope.included
                         if bytes(e.get("content_hash") or b"") == token_hash)
            assert _carried(token) == {"max_delegation_depth": 1}, (
                "the dialing end's handshake mint read no caveat of the chain "
                "its policy entry was minted under (-N §4.4: both ends grant "
                "by one rule)"
            )
        finally:
            await dialer.stop()
            await acceptor.stop()


# ---------------------------------------------------------------------------
# CAVEAT-MINT-7 and -8 — core -N Amendment 1, §10.4 and §10.3
# ---------------------------------------------------------------------------


def _grant_keys(grants: list[dict[str, Any]]) -> set[bytes]:
    """A token's grants as a set, compared by their ECF bytes."""
    return {ecf_encode(g) for g in grants}


class TestCaveatMint7:
    """``-N`` Amendment 1 §10.4: a handshake under an entry whose
    ``minted_under`` chain denies a child carries ``max_delegation_depth: 0``.
    The entry is the withdrawal form (``grants: []``), the only one
    ``configure`` admits under a denying chain (N-e), so X's token holds the
    floor alone, restricted with it. go's row:
    ``capability.caveat_mint_handshake_under_a_denying_chain_carries_depth_zero``.
    """

    @pytest.mark.asyncio
    async def test_the_token_carries_depth_zero_and_the_floor_alone(self) -> None:
        async with _Rig() as rig:
            # Control: a handshake with no entry for the key carries no
            # caveats, so the 0 below is the entry's chain and nothing else.
            floor = (await _connect_as(rig, Keypair.generate())).capability
            assert _carried(floor) is None

            x = Keypair.generate()
            leaf = rig.child(rig.root, delegation_caveats={"no_delegation": True})
            status, code, path = await _configure(rig, [leaf, rig.root], x, [])
            assert status == 200, code
            assert _bound(rig, path)
            token = (await _connect_as(rig, x)).capability
            assert _carried(token) == {"max_delegation_depth": 0}, (
                "a chain that denies outright yields no more than one with no "
                "hops left (-N Am. 1 §10.4)"
            )
            grants = token["data"]["grants"]
            assert grants, "the floor rides in the same token, never dropped (§4.4)"
            assert _grant_keys(grants) <= _grant_keys(floor["data"]["grants"]), (
                "an entry with grants: [] adds nothing to the floor"
            )


def _register_body(pattern: str) -> dict[str, Any]:
    return {
        "pattern": pattern,
        "manifest": {
            "name": "caveat-mint-8",
            "pattern": pattern,
            "operations": {"ping": {"input_type": "system/protocol/ack"}},
        },
        "requested_scope": [{
            "handlers": {"include": ["system/tree"]},
            "resources": {"include": ["system/type/*"]},
            "operations": {"include": ["get"]},
        }],
    }


_TTL = 60_000


class TestCaveatMint8:
    """``-N`` Amendment 1 §10.3: *"The clamp binds what is held: a token, and a
    handler's grant. A policy entry is not held."* Under a leaf carrying
    ``{max_delegation_ttl: 60000}`` and expiring a day later, ``register``'s
    stored grant and X's handshake token each end within 60000 of their own
    ``created_at``; the policy entry ``configure`` writes is not clamped.
    Control: the same leaf without caveats clamps neither. go's row:
    ``capability.caveat_mint_ttl_clamp_binds_what_is_held_never_the_entry``.
    """

    async def _arm(self, rig: _Rig, caveats: dict[str, Any] | None):
        day = _now() + 86_400_000
        extra: dict[str, Any] = {"expires_at": day}
        if caveats is not None:
            extra["delegation_caveats"] = caveats
        leaf = rig.child(rig.root, **extra)

        pattern = f"app/caveat-mint-8-{caveats is not None}-{time.time_ns()}"
        status, code, _ = await rig.call(
            [leaf, rig.root], "system/handler", "register", _register_body(pattern),
            resource={"targets": [f"system/handler/{pattern}"]},
        )
        assert status == 200, code
        tree = rig.server.entity_tree
        grant_hash = tree.get(tree.normalize_uri(f"system/capability/grants/{pattern}"))
        assert grant_hash is not None, "register stored no grant"
        grant = rig.server.content_store.get(grant_hash).data

        x = Keypair.generate()
        status, code, path = await _configure(rig, [leaf, rig.root], x, _ENTRY_GRANTS)
        assert status == 200, code
        answered = _now()
        entry = rig.server.content_store.get(tree.get(tree.normalize_uri(path))).data
        token = (await _connect_as(rig, x)).capability["data"]
        return grant, entry, answered, token

    @pytest.mark.asyncio
    async def test_the_grant_and_the_token_are_clamped_and_the_entry_is_not(self) -> None:
        async with _Rig() as rig:
            grant, entry, answered, token = await self._arm(
                rig, {"max_delegation_ttl": _TTL},
            )
            assert grant.get("expires_at") is not None
            assert grant["expires_at"] <= grant["created_at"] + _TTL, (
                "① the handler's grant is held, so the clamp binds it"
            )
            assert entry.get("expires_at") is None or entry["expires_at"] > answered + _TTL, (
                "② a policy entry is held by no one; it is bounded by its "
                "expires_at (rule 2), never by the clamp"
            )
            assert token.get("expires_at") is not None
            assert token["expires_at"] <= token["created_at"] + _TTL, (
                "② X's handshake token is clamped at its own mint (§4.4)"
            )

    @pytest.mark.asyncio
    async def test_an_unrepresentable_bound_drops_out_and_the_token_is_reused(self) -> None:
        """R-A5, ``-N`` Amendment 1 §10.3: *"A ``created_at +
        max_delegation_ttl`` that is not representable is a term of §5.6's
        minimum, and drops out."* go's defect 3 (``-10-b`` §5): with
        ``max_delegation_ttl`` 2^64−1 and no ``ttl_ms``, its token expired
        before its own ``created_at``. Here the token carries no
        ``expires_at``, and — because the term dropped out rather than
        surviving as a lifetime no ``expires_at`` can carry — the next
        handshake reuses it instead of minting afresh and revoking the
        token the holder is using (B1)."""
        async with _Rig() as rig:
            x = Keypair.generate()
            leaf = rig.child(rig.root, delegation_caveats={"max_delegation_ttl": (1 << 64) - 1})
            status, code, _path = await _configure(rig, [leaf, rig.root], x, _ENTRY_GRANTS)
            assert status == 200, code
            first = (await _connect_as(rig, x)).capability
            assert "expires_at" not in first["data"], first["data"]
            second = (await _connect_as(rig, x)).capability
            assert second["content_hash"] == first["content_hash"], (
                "the handshake minted afresh because the dropped term still "
                "reached the reuse rule as a lifetime"
            )
            assert not rig.server._capability_hash_is_revoked(first["content_hash"])

    @pytest.mark.asyncio
    async def test_request_step_4_drops_an_unrepresentable_ttl_term(self) -> None:
        """R-A5 at ``request``: step 4's fourth term drops out as its others
        do. Under a leaf with no ``expires_at``, no ``ttl_ms`` and
        ``max_delegation_ttl`` 2^64−1, the token has no ``expires_at`` — never
        a wrapped one, a saturated one, or a bignum."""
        async with _Rig() as rig:
            leaf = rig.child(rig.root, delegation_caveats={"max_delegation_ttl": (1 << 64) - 1})
            status, code, token, _sig = await rig.request([leaf, rig.root])
            assert status == 200, code
            assert "expires_at" not in token["data"], token["data"]

    @pytest.mark.asyncio
    async def test_control_without_caveats_neither_is_clamped(self) -> None:
        async with _Rig() as rig:
            grant, _entry, _answered, token = await self._arm(rig, None)
            assert grant.get("expires_at") is None or (
                grant["expires_at"] > grant["created_at"] + _TTL
            )
            assert token.get("expires_at") is None or (
                token["expires_at"] > token["created_at"] + _TTL
            )
