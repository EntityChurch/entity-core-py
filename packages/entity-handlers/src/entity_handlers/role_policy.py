"""EXTENSION-ROLE §4.7 — initial-grant policy resolver.

Wires the connect handler's grant resolver to the role extension. At
AUTHENTICATE time the resolver reads the singleton policy entity at
`system/role/initial-grant-policy` and dispatches on the `unknown_peer`
mode:

- `anonymous-deny`           — return None; the connect handler falls
                               through to its static grant configuration.
- `anonymous-allow`          — issue grants from
                               `system/role/{default_context}/{default_role}`
                               on every connection.
- `recognize-on-attestation` — issue those grants only to peers whose
                               agent-cert chain terminates at the local
                               peer-config's `trusts_quorum`. Falls back
                               per `identity_required` (true → deny;
                               false → allow).

Layer-2 exclusion (§6.1) fires before mode dispatch: an excluded peer
gets None regardless of mode.

The resolver signature `(peer_id, identity_hash) -> list[Grant] | None`
matches the widened Go hook (`core/protocol/connect.go`); both arguments
are needed because the role-extension tree state is keyed by the
connecting peer's `system/peer` content hash while session state is
keyed by Base58 peer-id.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Callable

from entity_core.capability.token import Grant
from entity_core.handlers.context import DispatchOrigin, HandlerContext
from entity_core.protocol.bounds import Bounds
from entity_core.storage.emit import EmitPathway

from entity_handlers.attestation import (
    DEFAULT_MAX_DEPTH,
    find_attestations_targeting,
)
from entity_handlers.identity import (
    FUNCTION_AGENT,
    KIND_IDENTITY_CERT,
    identity_recognizes_agent_cert,
)
from entity_handlers.role import (
    INITIAL_GRANT_MODE_ANONYMOUS_ALLOW,
    INITIAL_GRANT_MODE_ANONYMOUS_DENY,
    INITIAL_GRANT_MODE_RECOGNIZE_ON_ATTESTATION,
    INITIAL_GRANT_POLICY_PATH,
    is_excluded,
    role_definition_path,
)


logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Public types
# ---------------------------------------------------------------------------


# A grant resolver consulted at AUTHENTICATE time. Returning None means
# "no opinion — fall through to the connect handler's static grant
# configuration." Returning [] means "deny all" (but the connect handler
# may still issue an empty cap; callers SHOULD only return [] when they
# really mean to issue an empty cap, and otherwise return None).
GrantResolver = Callable[[str, "bytes | None"], "list[Grant] | None"]


@dataclass(frozen=True)
class InitialGrantPolicy:
    """Decoded `system/role/initial-grant-policy` entity."""

    unknown_peer: str
    default_role: str = ""
    default_context: str = ""
    identity_required: bool = False


# ---------------------------------------------------------------------------
# Policy entity reader
# ---------------------------------------------------------------------------


def read_initial_grant_policy(
    pathway: EmitPathway,
) -> InitialGrantPolicy | None:
    """Load the singleton policy entity at
    `system/role/initial-grant-policy`. Returns None when unbound or when
    the entity is malformed. The resolver treats both cases as
    "anonymous-deny" (the spec-pinned default per §4.7)."""
    h = pathway.entity_tree.get(INITIAL_GRANT_POLICY_PATH)
    if h is None:
        return None
    entity = pathway.content_store.get(h)
    if entity is None:
        return None
    data = entity.data if isinstance(entity.data, dict) else None
    if not data:
        return None
    mode = data.get("unknown_peer")
    if not isinstance(mode, str) or not mode:
        return None
    return InitialGrantPolicy(
        unknown_peer=mode,
        default_role=data.get("default_role", "") or "",
        default_context=data.get("default_context", "") or "",
        identity_required=bool(data.get("identity_required", False)),
    )


# ---------------------------------------------------------------------------
# HandlerContext stub (for re-using attestation helpers outside dispatch)
# ---------------------------------------------------------------------------


def _stub_handler_context(
    pathway: EmitPathway, local_peer_id: str,
) -> HandlerContext:
    """Construct a minimal HandlerContext rooted at `pathway`. Used to
    feed the attestation-extension lookup helpers, which take a
    HandlerContext but only read `ctx.emit_pathway`."""
    return HandlerContext(
        local_peer_id=local_peer_id,
        remote_peer_id="",
        handler_grant={},
        caller_capability={},
        # Core -C Amendment 1: a policy evaluation the peer runs on its own
        # store, outside any dispatch — the peer's own act, stated.
        origin=DispatchOrigin.PEER,
        emit_pathway=pathway,
        bounds=Bounds(),
    )


# ---------------------------------------------------------------------------
# Recognize-on-attestation predicate
# ---------------------------------------------------------------------------


def _props(att: Any) -> dict[str, Any]:
    data = getattr(att, "data", None) or {}
    props = data.get("properties") if isinstance(data, dict) else None
    return props if isinstance(props, dict) else {}


def _is_identity_cert_with_function(att: Any, function_name: str) -> bool:
    props = _props(att)
    return (
        props.get("kind") == KIND_IDENTITY_CERT
        and props.get("function") == function_name
    )


def recognize_identity_cert(
    pathway: EmitPathway,
    connecting_peer_hash: bytes,
    *,
    local_peer_id: str = "",
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> tuple[bool, "bytes | None"]:
    """ROLE §4.7: is an agent cert attesting `connecting_peer_hash` signed by
    an identity this peer recognizes?

    Returns `(recognized, quorum_link_hash)` — the statement at the top of the
    chain that answers to a recognizing quorum, or None.

    ⭐ **Recognition is IDENTITY's verifier** (repair set §7.14 item 5, §7.15
    rule 3, cut H-4): `identity_recognizes_agent_cert`. ⛔ This module walked
    its own lookup for controller `identity-cert`s whose `attested` was the
    signer, which never sees a handoff's or a recovery's key; and the first
    form of that walk was satisfied by one unsigned attestation (go
    `ROUTING-2026-11-02-b` §3a). One verifier, so both questions stay one.
    """
    ctx = _stub_handler_context(pathway, local_peer_id)
    agent_certs = find_attestations_targeting(
        connecting_peer_hash,
        lambda a, _c: _is_identity_cert_with_function(a, FUNCTION_AGENT),
        ctx,
    )
    for cert in agent_certs:
        link = identity_recognizes_agent_cert(cert, ctx, max_depth=max_depth)
        if link is not None:
            return True, link.compute_hash()
    return False, None


# ---------------------------------------------------------------------------
# Mode dispatch
# ---------------------------------------------------------------------------


def _read_role_grants(
    pathway: EmitPathway,
    context: str,
    role_name: str,
) -> "list[Grant] | None":
    """Read the role definition at
    `system/role/{context}/{role_name}` and return its `grants` field as
    Grant objects. Returns None when the role definition is unbound or
    its grants field is missing — fail-closed; the caller SHOULD NOT
    issue an empty cap as a fallback."""
    if not context or not role_name:
        return None
    path = role_definition_path(context, role_name)
    h = pathway.entity_tree.get(path)
    if h is None:
        return None
    entity = pathway.content_store.get(h)
    if entity is None:
        return None
    data = entity.data if isinstance(entity.data, dict) else None
    if not data:
        return None
    raw_grants = data.get("grants")
    if not isinstance(raw_grants, list) or not raw_grants:
        return None
    out: list[Grant] = []
    for g in raw_grants:
        if isinstance(g, dict):
            out.append(Grant.from_dict(g))
    return out or None


class PolicyGrantResolver:
    """Connect-handler grant resolver that consults the policy entity at
    `system/role/initial-grant-policy` and dispatches on `unknown_peer`.

    Construct after peer build (the resolver needs the peer's
    EmitPathway). Install via `peer.set_grant_resolver(...)`. Compose
    with peer-id-keyed static resolvers via `chain_grant_resolvers`.
    """

    def __init__(
        self,
        pathway: EmitPathway,
        *,
        local_peer_id: str = "",
        max_chain_depth: int = DEFAULT_MAX_DEPTH,
    ) -> None:
        self._pathway = pathway
        self._local_peer_id = local_peer_id
        self._max_chain_depth = max_chain_depth

    def __call__(
        self,
        peer_id: str,
        identity_hash: bytes | None,
    ) -> list[Grant] | None:
        policy = read_initial_grant_policy(self._pathway)
        if policy is None:
            # Default per §4.7 — anonymous-deny: no opinion, let the
            # static fallback fire.
            return None

        # Layer-2 exclusion (§6.1) — fires before mode dispatch.
        if (
            identity_hash is not None
            and policy.default_context
            and is_excluded(
                policy.default_context,
                identity_hash.hex(),
                _stub_handler_context(self._pathway, self._local_peer_id),
            )
        ):
            logger.debug(
                "[role-policy] peer %s excluded in context %s",
                peer_id[:8] if peer_id else "?",
                policy.default_context,
            )
            return None

        mode = policy.unknown_peer

        if mode == INITIAL_GRANT_MODE_ANONYMOUS_DENY:
            return None

        if mode == INITIAL_GRANT_MODE_ANONYMOUS_ALLOW:
            return _read_role_grants(
                self._pathway, policy.default_context, policy.default_role,
            )

        if mode == INITIAL_GRANT_MODE_RECOGNIZE_ON_ATTESTATION:
            recognized = False
            if identity_hash is not None:
                recognized, _ = recognize_identity_cert(
                    self._pathway,
                    identity_hash,
                    local_peer_id=self._local_peer_id,
                    max_depth=self._max_chain_depth,
                )
            if recognized:
                return _read_role_grants(
                    self._pathway,
                    policy.default_context,
                    policy.default_role,
                )
            if policy.identity_required:
                return None
            return _read_role_grants(
                self._pathway, policy.default_context, policy.default_role,
            )

        # Unknown mode → fail closed.
        logger.warning("[role-policy] unknown mode %r — failing closed", mode)
        return None


# ---------------------------------------------------------------------------
# Resolver chaining
# ---------------------------------------------------------------------------


def chain_grant_resolvers(*resolvers: GrantResolver | None) -> GrantResolver:
    """Compose grant resolvers in priority order. The first resolver to
    return a non-None result wins. None entries are skipped (so callers
    can pass an Optional static resolver alongside the policy resolver)."""
    chain = [r for r in resolvers if r is not None]

    def composed(
        peer_id: str, identity_hash: bytes | None,
    ) -> list[Grant] | None:
        for r in chain:
            result = r(peer_id, identity_hash)
            if result is not None:
                return result
        return None

    return composed


__all__ = [
    "GrantResolver",
    "InitialGrantPolicy",
    "PolicyGrantResolver",
    "chain_grant_resolvers",
    "read_initial_grant_policy",
    "recognize_identity_cert",
]
