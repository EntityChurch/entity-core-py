"""Core post-0.8.4 ``-K``, driven at the request path: a live peer, a socket,
an EXECUTE presenting a chain this file builds and signs.

``PROPOSAL-POST-0.8.4-K-A-CAVEAT-BINDS-DELEGATION-FROM-ITS-CARRIER-THE-CHAIN-
STEP-RUNS-ITS-PASSES-IN-ONE-ORDER-AND-A-BIGNUM-NEVER-REACHES-A-TOKEN`` §6:

=================  ==========================================================
row                what the peer under test answers
=================  ==========================================================
CAV-CARRIER-1      a carrier whose ``delegation_caveats`` holds an unknown
                   key, presented alone with covering grants: **admitted**;
                   with a child delegated beneath it: ``403
                   capability_denied``; two links under known caveats:
                   admitted
CAV-CARRIER-2      as CAV-CARRIER-1, the caveats ``5`` and then
                   ``{no_delegation: 1}``: alone admitted, with a child 403
CHAIN-PASS-1       a leaf whose granter is under ``0x02`` beneath a
                   multi-granter root ``[peer, client]``: threshold 1 →
                   ``403 capability_denied`` (the structural pass); threshold
                   2 → ``400 unsupported_content_hash_format``. Neither link
                   is signed: both passes run before any signature
INGEST-1           ``expires_at`` as CBOR tag 2 → ``400 non_canonical_ecf``
                   at the frame; ``expires_at: -1`` → ``403
                   capability_denied``
=================  ==========================================================

Plus two rows of the same pass order that the proposal's table does not
name: go's second K2 shape (*"a non-leaf link whose grantee does not resolve
under an untrusted root"* is the root's ``403``, never ``401
unresolvable_grantee``) and arch ``-08-r`` §3's interior granter (a link
whose granter does not resolve is ``403 capability_denied``: link by link
from the leaf, granter before grantee, and ``401`` is the leaf's only).
"""

from __future__ import annotations

import asyncio
import struct
import time
from typing import Any

import pytest

from entity_core.capability.issuance import issuance_record_path
from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.auth import (
    create_authenticated_request,
    create_identity_entity,
    create_signature_entity,
)
from entity_core.protocol.entity import Entity
from entity_core.protocol.framing import ecf_decode, ecf_encode
from entity_core.protocol.messages import Execute
from tests.dial import accept_any_peer
from tests.session_helpers import open_established

TOKEN = "system/capability/token"

#: Every handler, every operation, every resource in the absolute form: a
#: peer-relative `*` reads in its granter's frame (§5.5a), so a child the
#: client grants would name the client's namespace and not be covered.
ALL = [{
    "handlers": {"include": ["*"]},
    "resources": {"include": ["/*/*"]},
    "operations": {"include": ["*"]},
}]

#: A 33-byte address under format ``0x02``, which no peer runs (§1.2).
UNRUN = b"\x02" + b"\x5a" * 32


def _now() -> int:
    return int(time.time() * 1000)


def _ident(kp: Keypair) -> dict[str, Any]:
    return create_identity_entity(kp).to_dict(include_hash=True)


def _token(
    granter: Any, grantee: bytes, *, parent: bytes | None = None,
    created_at: int | None = None, **extra: Any,
) -> dict[str, Any]:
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
    """A started peer S and a client C connected to it."""

    async def __aenter__(self) -> _Rig:
        self.server = (
            PeerBuilder().with_keypair(Keypair.generate())
            .with_all_handlers().build()
        )
        await self.server.start("127.0.0.1", 0)
        port = self.server._server.sockets[0].getsockname()[1]
        self.client_kp = Keypair.generate()
        self.conn = await Connection.connect("127.0.0.1", port, self.client_kp, accept_identity=accept_any_peer)
        self.s_ident = _ident(self.server.keypair)
        self.c_ident = _ident(self.client_kp)
        return self

    async def __aexit__(self, *exc: Any) -> None:
        self.conn.close()
        await self.conn.wait_closed()
        await self.server.stop()

    @property
    def s(self) -> bytes:
        return self.s_ident["content_hash"]

    @property
    def c(self) -> bytes:
        return self.c_ident["content_hash"]

    def issue(self, root: dict[str, Any]) -> None:
        """What the operation that signs a root does: hold it and its record."""
        tree = self.server.entity_tree
        h = root["content_hash"]
        self.server.content_store.put(Entity.from_dict(root))
        tree.set(tree.normalize_uri(issuance_record_path(h)), h)

    def root(self, **extra: Any) -> dict[str, Any]:
        """A root this peer grants the client, signed and recorded."""
        r = _token(self.s, self.c, **extra)
        self.issue(r)
        return r

    def child(self, root: dict[str, Any], **extra: Any) -> dict[str, Any]:
        """The client delegating ``root`` to itself."""
        return _token(
            self.c, self.c, parent=root["content_hash"],
            created_at=_now() - 30_000, **extra,
        )

    async def present(self, leaf: dict[str, Any], chain: list[dict[str, Any]]):
        resp = await self.conn.execute(
            f"entity://{self.server.peer_id}/system/status", "get",
            capability_override=leaf, capability_chain_override=chain,
        )
        data = resp.result.get("data", {}) if isinstance(resp.result, dict) else {}
        self.last_message = data.get("message")
        return int(resp.status), data.get("code")


async def _carrier_alone(caveats: Any) -> tuple[int, Any]:
    async with _Rig() as rig:
        r = rig.root(delegation_caveats=caveats)
        return await rig.present(
            r, [rig.s_ident, _sig(rig.server.keypair, r["content_hash"])],
        )


_LAST: list[Any] = [None]


async def _carrier_with_child(caveats: Any) -> tuple[int, Any]:
    async with _Rig() as rig:
        r = rig.root(delegation_caveats=caveats)
        x = rig.child(r)
        got = await rig.present(x, [
            r, rig.s_ident,
            _sig(rig.server.keypair, r["content_hash"]),
            _sig(rig.client_kp, x["content_hash"]),
        ])
        _LAST[0] = rig.last_message
        return got


#: The caveat values ``-K`` §6 drives: an unknown key (CAV-CARRIER-1), a
#: container that is not a map and a defined caveat of the wrong type
#: (CAV-CARRIER-2).
UNREADABLE = [
    pytest.param({"k_unknown_caveat": True}, id="unknown-key"),
    pytest.param(5, id="not-a-map"),
    pytest.param({"no_delegation": 1}, id="mistyped"),
]


class TestCavCarrier:
    """K1: a caveat binds delegation FROM its carrier, never the carrier."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("caveats", UNREADABLE)
    async def test_the_carrier_alone_is_admitted(self, caveats) -> None:
        status, code = await _carrier_alone(caveats)
        assert status == 200, (
            f"a carrier with caveats {caveats!r}, presented alone with grants "
            f"that cover the request, answered {status} {code}; -K K1: an "
            "unreadable caveat denies every link delegated FROM its carrier "
            "and never the carrier itself"
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize("caveats", UNREADABLE)
    async def test_a_child_of_the_carrier_is_403(self, caveats) -> None:
        status, code = await _carrier_with_child(caveats)
        assert (status, code) == (403, "capability_denied"), (status, code)

    @pytest.mark.asyncio
    async def test_control_two_links_under_known_caveats_are_admitted(self) -> None:
        """Without this a deny-every-child peer passes the row above."""
        status, code = await _carrier_with_child(
            {"no_delegation": False, "max_delegation_depth": 3},
        )
        assert status == 200, (status, code, _LAST[0])

    @pytest.mark.asyncio
    async def test_control_a_known_caveat_that_forbids_still_refuses(self) -> None:
        status, code = await _carrier_with_child({"no_delegation": True})
        assert (status, code) == (403, "capability_denied"), (status, code)


class TestChainPass1:
    """K2: §5.5's passes, structural before address format, both before any
    signature. Neither link is signed."""

    @staticmethod
    async def _drive(threshold: int) -> tuple[int, Any]:
        async with _Rig() as rig:
            root = _token(
                {"signers": [rig.s, rig.c], "threshold": threshold}, UNRUN,
            )
            leaf = _token(UNRUN, rig.c, parent=root["content_hash"])
            return await rig.present(leaf, [root, rig.s_ident])

    @pytest.mark.asyncio
    async def test_an_m3_root_beats_a_leaf_granter_under_an_unrun_format(self) -> None:
        assert await self._drive(1) == (403, "capability_denied")

    @pytest.mark.asyncio
    async def test_control_a_valid_root_leaves_the_format_pass_to_answer(self) -> None:
        assert await self._drive(2) == (400, "unsupported_content_hash_format")


class TestTheRootsTrustPrecedesThePerLinkTests:
    @pytest.mark.asyncio
    async def test_an_untrusted_root_is_403_before_an_unresolvable_grantee(self) -> None:
        """go ``-08-m`` §2's second shape: the root's trust ran at the root's
        own step, after every other link's tests. A non-leaf link whose
        grantee does not resolve, under a root a stranger signed, answered
        ``401 unresolvable_grantee``; pass 3 answers first, ``403``."""
        async with _Rig() as rig:
            stranger = Keypair.generate()
            g = Keypair.generate()  # never included: does not resolve
            g_hash = create_identity_entity(g).compute_hash()
            root = _token(_ident(stranger)["content_hash"], g_hash)
            leaf = _token(g_hash, rig.c, parent=root["content_hash"])
            got = await rig.present(leaf, [
                root, _ident(stranger),
                _sig(stranger, root["content_hash"]),
                _sig(g, leaf["content_hash"]),
            ])
        assert got == (403, "capability_denied"), got

    @pytest.mark.asyncio
    async def test_an_interior_granter_that_does_not_resolve_is_403(self) -> None:
        """arch ``-08-r`` §3 (0.8.4.11 ``-A`` R3): link by link from the leaf,
        granter before grantee, and ``401`` is the leaf's only. A grantee pass
        over every link ran first here, so the interior link's unresolvable
        granter surfaced as its parent's ``401 unresolvable_grantee``."""
        async with _Rig() as rig:
            g = Keypair.generate()   # the leaf's granter: included, signs
            g2 = Keypair.generate()  # the interior link's granter: not included
            g_hash = create_identity_entity(g).compute_hash()
            g2_hash = create_identity_entity(g2).compute_hash()
            root = _token(rig.s, g2_hash)
            rig.issue(root)
            mid = _token(g2_hash, g_hash, parent=root["content_hash"],
                         created_at=_now() - 50_000)
            leaf = _token(g_hash, rig.c, parent=mid["content_hash"],
                          created_at=_now() - 40_000)
            got = await rig.present(leaf, [
                mid, root, rig.s_ident, _ident(g),
                _sig(rig.server.keypair, root["content_hash"]),
                _sig(g2, mid["content_hash"]),
                _sig(g, leaf["content_hash"]),
            ])
        assert got == (403, "capability_denied"), got


def _authenticated_frame(
    rig: _Rig, leaf: dict[str, Any], chain: list[dict[str, Any]],
) -> bytes:
    """The client's authenticated EXECUTE presenting ``leaf``, as ECF bytes."""
    execute = Execute.create(
        f"entity://{rig.server.peer_id}/system/status", "get",
        expires_at=_now() + 60_000,
    )
    auth = create_authenticated_request(
        rig.client_kp, execute, leaf, chain, audience=rig.server.peer_id,
    )
    return ecf_encode(auth.to_envelope().to_dict())


async def _send_raw(rig: _Rig, payload: bytes) -> tuple[Any, Any]:
    port = rig.server._server.sockets[0].getsockname()[1]
    session, _first = await open_established("127.0.0.1", port, rig.client_kp)
    try:
        await session.send_raw(struct.pack(">I", len(payload)) + payload)
        header = await asyncio.wait_for(session.stream.readexactly(4), 5.0)
        body = await asyncio.wait_for(
            session.stream.readexactly(struct.unpack(">I", header)[0]), 5.0,
        )
    finally:
        await session.aclose()
    data = ecf_decode(body)["root"].get("data", {})
    result = data.get("result") or {}
    return data.get("status"), result.get("code") or (result.get("data") or {}).get("code")


class TestIngest1:
    """K3: a bignum is a CBOR tag, refused at the frame before a token is
    read; a negative integer reaches §5.6's *Ingest* rule."""

    @pytest.mark.asyncio
    async def test_a_tag_2_expires_at_is_400_non_canonical_ecf(self) -> None:
        """Sent as raw bytes on an established session: a frame refused as
        non-canonical is answered with no ``request`` name, which a
        :class:`Connection` discards as unnamed, so the answer is read here."""
        async with _Rig() as rig:
            r = rig.root(expires_at=2**64 + 1000)
            payload = _authenticated_frame(
                rig, r, [rig.s_ident, _sig(rig.server.keypair, r["content_hash"])],
            )
            # Tag 2 (`c2`) over a 9-byte string (`49`) whose first byte is
            # 0x01: 2**64 + 1000 as a bignum, which is what INGEST-1 sends.
            assert b"\xc2\x49\x01" in payload, "the probe carries no tag 2"
            got = await _send_raw(rig, payload)
        assert got == (400, "non_canonical_ecf"), got

    @pytest.mark.asyncio
    async def test_control_a_negative_expires_at_is_403_capability_denied(self) -> None:
        async with _Rig() as rig:
            r = rig.root(expires_at=-1)
            got = await rig.present(
                r, [rig.s_ident, _sig(rig.server.keypair, r["content_hash"])],
            )
        assert got == (403, "capability_denied"), got

    @pytest.mark.asyncio
    async def test_control_the_same_root_with_a_normal_expiry_is_admitted(self) -> None:
        async with _Rig() as rig:
            r = rig.root(expires_at=_now() + 3_600_000)
            got = await rig.present(
                r, [rig.s_ident, _sig(rig.server.keypair, r["content_hash"])],
            )
        assert got[0] == 200, got
