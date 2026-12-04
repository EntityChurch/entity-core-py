"""Integration tests for subscription_handler subscribe operation.

Focuses on the deliver token's two subscribe-time checks, in the order
deliver-token DRAFT 2 runs them:

1. **provenance** (§3.1 step 2): the peer the delivery uri names minted the
   token for this peer — a chain that verifies to a single-signature root
   that peer granted, with this peer as leaf grantee;
2. **SB1** (§3.1 step 2a, PROPOSAL-COHERENT-CAPABILITY-AUTHORITY): the
   subscriber is a granter somewhere in that chain.

Every token here is real and signed: a check of provenance cannot be driven by
a token no key signed, and an unsigned fixture is how both checks stayed
indistinguishable from each other.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

import pytest

from entity_core.capability.grant import create_capability_token
from entity_core.capability.token import Grant
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.utils.ecf import ALG_ECFV1_SHA256

from entity_handlers.subscription import (
    SUBSCRIPTION_HANDLER_PATTERN,
    subscription_handler,
)


def _inbox_grant(deliver_uri: str) -> Grant:
    return Grant.create(
        handlers=["system/inbox"], resources=[deliver_uri],
        operations=["receive"], peers=["*"],
    )


@dataclass
class _World:
    """This peer (the engine), the subscriber (author), and a third party."""

    engine: Keypair = field(default_factory=Keypair.generate)
    author: Keypair = field(default_factory=Keypair.generate)
    other: Keypair = field(default_factory=Keypair.generate)
    #: What the subscriber carries: every link, identity and signature.
    included: dict[bytes, dict[str, Any]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.content_store = ContentStore()
        self.emit_pathway = EmitPathway(
            self.content_store, EntityTree(self.engine.peer_id),
        )
        # A peer holds its own identity from start.
        self.content_store.put(create_identity_entity(self.engine))

    def identity(self, kp: Keypair) -> Entity:
        return create_identity_entity(kp)

    def inbox(self, owner: Keypair) -> str:
        return f"entity://{owner.peer_id}/system/inbox/sub"

    def carry(self, *entities: Entity) -> None:
        for e in entities:
            self.included[e.compute_hash()] = e.to_dict(include_hash=True)

    def root(self, granter: Keypair, grantee: Keypair, deliver_uri: str) -> Entity:
        token, granter_identity, sig = create_capability_token(
            granter, self.identity(grantee), [_inbox_grant(deliver_uri)],
            expires_in_ms=600_000,
        )
        self.carry(token, granter_identity, sig)
        return token

    def leaf(
        self, granter: Keypair, grantee: Keypair, parent: bytes, deliver_uri: str,
    ) -> Entity:
        now = int(time.time() * 1000)
        # Attenuation: a child expires no later than its parent.
        parent_entity = self.included.get(parent) or {}
        expires_at = (parent_entity.get("data") or {}).get("expires_at") or now + 600_000
        token = Entity(type="system/capability/token", data={
            "grants": [_inbox_grant(deliver_uri).to_dict()],
            "granter": self.identity(granter).compute_hash(),
            "grantee": self.identity(grantee).compute_hash(),
            "parent": parent,
            "created_at": now,
            "expires_at": expires_at,
        })
        sig = create_signature_entity(
            granter, token.compute_hash(), self.identity(granter).compute_hash(),
        )
        self.carry(token, self.identity(granter), sig)
        return token

    def ctx(self, **overrides: Any) -> HandlerContext:
        author_hash = self.identity(self.author).compute_hash()
        fields: dict[str, Any] = dict(
            local_peer_id=self.engine.peer_id,
            remote_peer_id=self.author.peer_id,
            handler_grant={},
            # caller_capability: minimal grant covering the subscribe op so
            # the handler's caller_identity lookup succeeds. Both checks read
            # the token and ctx.remote_identity_hash, never this.
            caller_capability={"grantee": author_hash, "grants": []},
            emit_pathway=self.emit_pathway,
            remote_identity_hash=author_hash,
            # The pattern is the EXECUTE resource (§2.3, §3), never a param.
            resource_targets=["data/*"],
            included=self.included,
        )
        fields.update(overrides)
        return HandlerContext(**fields)


def _subscribe_params(deliver_token_hash: bytes, *, deliver_uri: str) -> dict:
    return {
        "data": {
            "deliver_to": {"uri": deliver_uri, "operation": "receive"},
            "deliver_token": deliver_token_hash,
            "events": ["created"],
        },
    }


async def _subscribe(w: _World, token: Entity, deliver_uri: str, **ctx: Any) -> dict:
    return await subscription_handler(
        SUBSCRIPTION_HANDLER_PATTERN, "subscribe",
        _subscribe_params(token.compute_hash(), deliver_uri=deliver_uri),
        w.ctx(**ctx),
    )


def _code(response: dict) -> str:
    return response["result"]["data"]["code"]


class TestProvenance:
    """§3.1 step 2: the delivery uri's peer minted the token for this peer."""

    @pytest.mark.asyncio
    async def test_a_token_the_inbox_peer_minted_for_this_peer_is_accepted(self):
        w = _World()
        uri = w.inbox(w.author)
        assert (await _subscribe(w, w.root(w.author, w.engine, uri), uri))["status"] == 200

    @pytest.mark.asyncio
    async def test_a_token_rooted_at_a_peer_the_uri_does_not_name_is_refused(self):
        """The subscriber names a third party's inbox under a token it minted
        itself. SB1 alone admits it: the subscriber IS in the chain."""
        w = _World()
        uri = w.inbox(w.other)
        r = await _subscribe(w, w.root(w.author, w.engine, uri), uri)
        assert (r["status"], _code(r)) == (403, "deliver_token_insufficient"), r

    @pytest.mark.asyncio
    async def test_a_self_rooted_token_naming_this_peers_own_inbox_is_refused(self):
        """DRAFT 2 §2.4: the hole. A remote subscriber mints a token rooted at
        itself over an inbox on THIS peer; under the same-peer shortcut every
        notification was written there under this peer's authority."""
        w = _World()
        uri = f"entity://{w.engine.peer_id}/system/inbox/victim"
        r = await _subscribe(w, w.root(w.author, w.engine, uri), uri)
        assert (r["status"], _code(r)) == (403, "deliver_token_insufficient"), r

    @pytest.mark.asyncio
    async def test_a_token_granted_to_another_peer_is_refused(self):
        """Leaf grantee must be this peer: the publisher is who presents it."""
        w = _World()
        uri = w.inbox(w.author)
        r = await _subscribe(w, w.root(w.author, w.other, uri), uri)
        assert (r["status"], _code(r)) == (403, "deliver_token_insufficient"), r

    @pytest.mark.asyncio
    async def test_an_unsigned_token_is_refused(self):
        w = _World()
        uri = w.inbox(w.author)
        token = w.root(w.author, w.engine, uri)
        for h, e in list(w.included.items()):
            if e.get("type") == "system/signature":
                del w.included[h]
        r = await _subscribe(w, token, uri)
        assert (r["status"], _code(r)) == (403, "deliver_token_insufficient"), r

    @pytest.mark.asyncio
    async def test_an_expired_token_is_not_refused_at_subscribe(self):
        """§3.1's MUST NOT: validity is the inbox peer's, on arrival."""
        w = _World()
        uri = w.inbox(w.author)
        token, granter_identity, sig = create_capability_token(
            w.author, w.identity(w.engine), [_inbox_grant(uri)],
            expires_in_ms=1, now_ms=int(time.time() * 1000) - 60_000,
        )
        w.carry(token, granter_identity, sig)
        assert (await _subscribe(w, token, uri))["status"] == 200

    @pytest.mark.asyncio
    async def test_a_token_that_does_not_cover_the_uri_is_not_refused_at_subscribe(self):
        """§3.1's MUST NOT: coverage is the inbox peer's, which alone knows the
        handler it resolves the uri to."""
        w = _World()
        uri = w.inbox(w.author)
        token = w.root(w.author, w.engine, f"entity://{w.author.peer_id}/elsewhere")
        assert (await _subscribe(w, token, uri))["status"] == 200

    @pytest.mark.asyncio
    async def test_an_unreachable_chain_is_refused_as_not_minted(self):
        """A parent nothing resolves: no chain, so no peer minted it. Provenance
        runs first (DRAFT 2), so SB1's `404 chain_unreachable` is not reached."""
        w = _World()
        uri = w.inbox(w.author)
        fabricated = bytes([ALG_ECFV1_SHA256]) + b"fabric" + b"\x00" * 26
        r = await _subscribe(w, w.leaf(w.author, w.engine, fabricated, uri), uri)
        assert (r["status"], _code(r)) == (403, "deliver_token_insufficient"), r


class TestSubscribeR1ChainRoot:
    """SB1 — R1 chain-root check on deliver_token, past provenance."""

    @pytest.mark.asyncio
    async def test_a_token_minted_for_another_subscriber_is_refused(self):
        """The spam exploit SB1 closes: X's inbox peer minted a token for this
        peer; the author presents it to force deliveries into X's inbox. It
        passes provenance — the inbox's peer did mint it — and SB1 refuses."""
        w = _World()
        uri = w.inbox(w.other)
        r = await _subscribe(w, w.root(w.other, w.engine, uri), uri)
        assert (r["status"], _code(r)) == (403, "embedded_cap_unauthorized"), r
        # Control: the token's own subscriber is accepted.
        other_hash = w.identity(w.other).compute_hash()
        control = await _subscribe(
            w, w.root(w.other, w.engine, uri), uri,
            remote_identity_hash=other_hash,
            caller_capability={"grantee": other_hash, "grants": []},
        )
        assert control["status"] == 200, control

    @pytest.mark.asyncio
    async def test_delegated_chain_terminates_at_author(self):
        """Two links: the author roots, a third party leafs to this peer."""
        w = _World()
        uri = w.inbox(w.author)
        root = w.root(w.author, w.other, uri)
        leaf = w.leaf(w.other, w.engine, root.compute_hash(), uri)
        assert (await _subscribe(w, leaf, uri))["status"] == 200

    @pytest.mark.asyncio
    async def test_persistence_of_chain_after_success(self):
        """After both checks pass, the full authority chain is held (§3.1 2b)."""
        w = _World()
        uri = w.inbox(w.author)
        root = w.root(w.author, w.other, uri)
        leaf = w.leaf(w.other, w.engine, root.compute_hash(), uri)
        assert (await _subscribe(w, leaf, uri))["status"] == 200
        assert w.content_store.has(leaf.compute_hash())
        assert w.content_store.has(root.compute_hash())


class TestIncludePayloadReadAuth:
    """EXTENSION-SUBSCRIPTION §2.3 (v3.13/v3.14): include_payload requires
    tree:get read-authorization at subscribe time, and the option persists on
    the subscription entity for the engine to read at delivery (§4.2)."""

    def _ctx(self, w: _World, *, grant_get: bool) -> HandlerContext:
        grants = []
        if grant_get:
            grants = [{
                "handlers": {"include": ["*"]},
                "resources": {"include": ["*"]},
                "operations": {"include": ["*"]},
            }]
        author_hash = w.identity(w.author).compute_hash()
        return w.ctx(
            # §6.2's default per-handler self-grant — what the dispatcher
            # actually installs on every context it builds (`peer.py`
            # `_bootstrap_handler_grants`).
            #
            # This was `{}` until 0.8.2.24 (N5). An empty grant was harmless
            # while `handler_grant` was only read on the row-2 path (a handler
            # acting on its OWN behalf); N5 makes it a CEILING on row 1 as
            # well — *"the caller's verified capability AND the executing
            # handler's own grant. Both MUST pass."* — and an empty grant
            # correctly fails closed there, because §6.8 says a handler with
            # no valid grant does not run.
            #
            # So this row's 403 was the fixture, not the code: the standing
            # law that a fixture is a claim about what production supplies,
            # and this one claimed nothing. Same shape as SA-PY-58, where
            # every in-process fixture left `handler_pattern` at `None` and
            # therefore ran with the §6.3 handlers filter disabled.
            handler_grant={"grants": [{
                "handlers": {"include": ["*"]},
                "operations": {"include": ["*"]},
                "resources": {"include": ["/*/*"]},
            }]},
            caller_capability={"grantee": author_hash, "grants": grants},
            handler_pattern=SUBSCRIPTION_HANDLER_PATTERN,
        )

    def _persisted_include_payload(self, emit_pathway, subscription_id: str) -> bool:
        path = f"system/subscription/{subscription_id}"
        h = emit_pathway.entity_tree.get(emit_pathway.entity_tree.normalize_uri(path))
        assert h is not None
        return bool(emit_pathway.content_store.get(h).data.get("include_payload", False))

    @pytest.mark.asyncio
    async def test_include_payload_without_get_rejected(self):
        """subscribe + include_payload but no tree:get → 403 payload_unauthorized."""
        w = _World()
        deliver_uri = w.inbox(w.author)
        token_hash = w.root(w.author, w.engine, deliver_uri).compute_hash()
        ctx = self._ctx(w, grant_get=False)

        params = _subscribe_params(token_hash, deliver_uri=deliver_uri)
        params["data"]["include_payload"] = True
        resp = await subscription_handler(
            SUBSCRIPTION_HANDLER_PATTERN, "subscribe", params, ctx,
        )
        assert resp["status"] == 403, resp
        assert resp["result"]["data"]["code"] == "payload_unauthorized"

    @pytest.mark.asyncio
    async def test_include_payload_with_get_persists(self):
        """subscribe + include_payload with tree:get → 200, persisted on entity."""
        w = _World()
        emit_pathway = w.emit_pathway
        deliver_uri = w.inbox(w.author)
        token_hash = w.root(w.author, w.engine, deliver_uri).compute_hash()
        ctx = self._ctx(w, grant_get=True)

        params = _subscribe_params(token_hash, deliver_uri=deliver_uri)
        params["data"]["include_payload"] = True
        resp = await subscription_handler(
            SUBSCRIPTION_HANDLER_PATTERN, "subscribe", params, ctx,
        )
        assert resp["status"] == 200, resp
        sid = resp["result"]["data"]["subscription_id"]
        assert self._persisted_include_payload(emit_pathway, sid) is True

    @pytest.mark.asyncio
    async def test_default_no_payload_needs_no_read_auth(self):
        """Without include_payload, subscribe succeeds with no get grant; lean."""
        w = _World()
        emit_pathway = w.emit_pathway
        deliver_uri = w.inbox(w.author)
        token_hash = w.root(w.author, w.engine, deliver_uri).compute_hash()
        ctx = self._ctx(w, grant_get=False)

        resp = await subscription_handler(
            SUBSCRIPTION_HANDLER_PATTERN, "subscribe",
            _subscribe_params(token_hash, deliver_uri=deliver_uri), ctx,
        )
        assert resp["status"] == 200, resp
        sid = resp["result"]["data"]["subscription_id"]
        assert self._persisted_include_payload(emit_pathway, sid) is False


class TestThePatternIsTheResourceNeverAParam:
    """G-20c-3 (go `-20-c` §2 item 1): SUBSCRIPTION §2.3 / §3 — *"the
    subscription pattern is carried in `resource` — the same field that
    authorizes the operation at dispatch time."* The handler read
    `params.pattern` first, which no authorization covered, so a caller whose
    grant reached one path subscribed to any other."""

    async def _subscribe(self, *, resource_targets, extra_params):
        w = _World()
        deliver_uri = w.inbox(w.author)
        token_hash = w.root(w.author, w.engine, deliver_uri).compute_hash()
        ctx = w.ctx(resource_targets=resource_targets)
        params = _subscribe_params(token_hash, deliver_uri=deliver_uri)
        params["data"].update(extra_params)
        return await subscription_handler(
            SUBSCRIPTION_HANDLER_PATTERN, "subscribe", params, ctx)

    @pytest.mark.asyncio
    async def test_a_params_pattern_outside_the_resource_is_ignored(self):
        r = await self._subscribe(
            resource_targets=["data/public/*"],
            extra_params={"pattern": "data/secret/*"},
        )
        assert r["status"] == 200, r
        assert r["result"]["data"]["pattern"].endswith("/data/public/*"), (
            "the subscription took its pattern from params, which dispatch "
            "never authorized"
        )

    @pytest.mark.asyncio
    async def test_a_params_pattern_with_no_resource_is_path_required(self):
        r = await self._subscribe(
            resource_targets=None, extra_params={"pattern": "data/secret/*"})
        assert r["status"] == 400, r
        assert r["result"]["data"]["code"] == "path_required"

    @pytest.mark.asyncio
    async def test_two_resource_targets_are_ambiguous(self):
        r = await self._subscribe(
            resource_targets=["data/a/*", "data/b/*"], extra_params={})
        assert r["status"] == 400, r
        assert r["result"]["data"]["code"] == "ambiguous_resource"
