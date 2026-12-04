"""Fluent builder for peer construction.

PeerBuilder provides an opt-in API for configuring peers. Unlike the direct
Peer() constructor (now deprecated), PeerBuilder requires explicit registration
of handlers and other features.

Example:
    # Minimal peer (core only - just storage, no handlers)
    peer = PeerBuilder().with_keypair(keypair).build()

    # Full peer (like current Peer(keypair))
    peer = (PeerBuilder()
        .with_keypair(keypair)
        .with_default_handlers()
        .debug_mode(True)
        .build())

    # Custom handlers only
    peer = (PeerBuilder()
        .with_keypair(keypair)
        .with_handler("myapp/*", my_handler, priority=50, name="myapp")
        .build())

    # With extension
    peer = (PeerBuilder()
        .with_keypair(keypair)
        .with_default_handlers()
        .with_extension(SubscriptionExtension())
        .build())

Handler Protocols:
    Handlers implementing NamedHandler, TypeProvider, or ManifestProvider
    protocols are auto-detected:

    class MyHandler:
        @property
        def name(self) -> str:
            return "my-handler"

        def register_types(self, registry: TypeRegistry) -> None:
            registry.register(my_custom_type)

        def manifest(self) -> Entity:
            return Entity(type="system/handler/manifest", data={...})

    # Auto-detects name from NamedHandler protocol
    builder.with_handler("myapp/*", MyHandler())
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable

from entity_core.capability.grant import Grant, create_full_access_grant
from entity_core.handlers.protocols import ManifestProvider, NamedHandler, TypeProvider
from entity_core.handlers.registry import Handler

if TYPE_CHECKING:
    from entity_core.crypto.identity import Keypair
    from entity_core.peer.extensions import Extension
    from entity_core.peer.liveness import KeepaliveConfig
    from entity_core.peer.peer import Peer
    from entity_core.protocol.durability import DurabilityPolicy
    from entity_core.protocol.entity import Entity


@dataclass
class _HandlerConfig:
    """Configuration for a handler to be registered."""

    pattern: str
    handler: Handler
    priority: int = 0
    name: str = ""
    #: §6.3 `serve_bound`'s declared value — the manifest's `max_scope` (§3.7),
    #: **row 1's ceiling and nothing else** (0.8.3.2). Unsigned; confers no
    #: authority; only ever intersected with a principal's capability.
    max_scope: list[Grant] | None = None
    #: §6.2 / §3.7 `internal_scope` — what the handler's **own signed grant**
    #: at `system/capability/grants/{pattern}` is built from. `None` → §6.2's
    #: default self-grant.
    #:
    #: ⚠ **These were one field.** `max_scope` fed `_create_handler_grants`
    #: (`if max_scope: grants = max_scope`), so declaring a ceiling silently
    #: rewrote the handler's own authority, and `with_entity_native_handler`
    #: passed its `internal_scope` into the `max_scope` slot. Under 0.8.3.2
    #: the two have different lifetimes and different natures — see
    #: `HandlerContext.serve_bound`.
    internal_scope: list[Grant] | None = None
    # Protocol implementations (auto-detected from handler)
    type_provider: TypeProvider | None = None
    manifest_provider: ManifestProvider | None = None


@dataclass
class _ExtensionConfig:
    """Configuration for an extension to be registered."""

    extension: Extension
    #: Row 1's ceiling (§6.3 `serve_bound`), not the extension handler's grant.
    max_scope: list[Grant] | None = None
    #: What the extension handler's own signed grant is built from (§6.2).
    internal_scope: list[Grant] | None = None


@dataclass
class _RemoteConfig:
    """Configuration for a remote peer.

    `transport` selects which profile-publisher runs at build time:
    "tcp" → `register_remote` (default profile-id ``primary``);
    "http" → `register_remote_http` (default profile-id ``primary-http``,
    distinct from `primary` so a peer can publish both without collision —
    G1 mitigation, Round-2 §7.3).
    """

    peer_id: str
    address: str
    public_key: bytes | None = None
    transport: str = "tcp"


@dataclass
class _BuilderState:
    """Internal state for PeerBuilder."""

    keypair: Keypair | None = None
    default_grants: list[Grant] | None = None
    admin_peer_ids: set[str] = field(default_factory=set)
    debug_mode: bool = False
    #: ⭐ **`ENTITY-CHANNEL-PLAIN` §4 rule 3 — accepted only by
    #: configuration.** *"A responder accepts `"ECP"` only if its operator
    #: enabled `plain`; otherwise it closes with no byte. Publishing a
    #: `plain` address is that responder's consent; dialing it is the
    #: dialer's."*
    #:
    #: ⚠ **Off by default, and the default is the rule rather than a
    #: preference.** `plain` is *"optional, never a default, and never a
    #: fallback"* — so a peer built without this serves `ecs` alone and a
    #: `"ECP"` opening is closed at its first byte.
    accept_plain: bool = False
    # V7 §6.9a peer-authority-bootstrap (F27). `owner_identity_hash` is the
    # content_hash of the identity that holds the principal-level owner cap
    # (None → this peer's own identity, axiom A1). `seed_policy` maps a
    # policy key (identity-hash hex, Base58 PeerID, or "default") → grants,
    # materialized at L0 alongside the owner entry.
    owner_identity_hash: bytes | None = None
    seed_policy: dict[str, list[Grant]] | None = None
    grant_resolver: (
        "Callable[[str, bytes | None], list[Grant] | None] | None"
    ) = None
    # PROPOSAL-PEER-ISSUED-REGISTRY-BACKEND §2 — pinned registries as
    # (peer_id, endpoint) pairs. Registering a backend is NOT the same as
    # consulting one, so each pin installs BOTH the trust root and a §4
    # resolver-chain entry; see `with_peer_issued_registry`.
    peer_issued_registries: list[tuple[str, str]] = field(default_factory=list)
    handlers: list[_HandlerConfig] = field(default_factory=list)
    extensions: list[_ExtensionConfig] = field(default_factory=list)
    remotes: list[_RemoteConfig] = field(default_factory=list)
    register_types: bool = True
    # EXTENSION-DURABILITY §4 / §8: the receiver's own durability policy.
    # None = auto-derive at build (no durable store unless an inbox
    # handler is installed, which provides the `stored` strength —
    # though §6 makes clear the inbox is one example of a durable store,
    # not the canonical store).
    durability_policy: "DurabilityPolicy | None" = None
    # EXTENSION-NETWORK §2.3 / §5: keepalive parameters for the outbound
    # pool's per-connection loop. None = spec defaults (30000/10000/3;
    # impl-defined per §12.4). Keepalive itself is MUST (§12.1).
    keepalive_config: "KeepaliveConfig | None" = None


class PeerBuilder:
    """Fluent builder for peer construction.

    Provides an opt-in API for configuring peers. All configuration methods
    return self for method chaining.

    Example:
        peer = (PeerBuilder()
            .with_keypair(keypair)
            .with_default_handlers()
            .build())
    """

    def __init__(self) -> None:
        """Initialize an empty builder."""
        self._state = _BuilderState()

    def with_keypair(self, keypair: Keypair) -> PeerBuilder:
        """Set the peer's cryptographic identity.

        Args:
            keypair: The keypair for this peer.

        Returns:
            Self for method chaining.
        """
        self._state.keypair = keypair
        return self

    def with_default_grants(self, grants: list[Grant]) -> PeerBuilder:
        """Set default grants for connecting peers.

        If not set, defaults to full access grants.

        Args:
            grants: List of grants to give connecting peers.

        Returns:
            Self for method chaining.
        """
        self._state.default_grants = grants
        return self

    def with_admin_peer_ids(self, peer_ids: set[str]) -> PeerBuilder:
        """Set peer IDs that get admin access.

        Args:
            peer_ids: Set of peer IDs with admin privileges.

        Returns:
            Self for method chaining.
        """
        self._state.admin_peer_ids = peer_ids
        return self

    def with_grant_resolver(
        self,
        resolver: "Callable[[str, bytes | None], list[Grant] | None]",
    ) -> PeerBuilder:
        """Install an AUTHENTICATE-time grant resolver.

        The resolver receives `(peer_id, identity_hash)` and returns a
        list of grants for the connection cap, or None to fall through
        to the static debug-mode/admin/connect-scope fallback. The
        identity hash is the connecting peer's `system/peer` content
        hash (the role extension keys tree state by this hash, not the
        Base58 peer-id).

        Most resolvers (e.g. `PolicyGrantResolver`) need access to the
        peer's EmitPathway and so are easier to wire post-build via
        `peer.set_grant_resolver(...)`.
        """
        self._state.grant_resolver = resolver
        return self

    def with_owner_identity(
        self, identity: "Entity | bytes",
    ) -> PeerBuilder:
        """Set the principal-level owner identity (V7 §6.9a, F27).

        The owner holds the self-signed root capability over this peer's
        namespace ``/{peer_id}/*``, materialized at L0 by the §6.9a
        bootstrap. Defaults to this peer's own identity (axiom A1 — the
        key-holder is owner by construction); call this only for the
        ``--operator <id>`` multi-key model where a distinct identity
        administers the peer.

        Args:
            identity: The owner's ``system/peer`` identity entity, or its
                content_hash bytes directly.

        Returns:
            Self for method chaining.
        """
        from entity_core.protocol.entity import Entity as _Entity

        if isinstance(identity, bytes):
            self._state.owner_identity_hash = identity
        elif isinstance(identity, _Entity):
            self._state.owner_identity_hash = identity.compute_hash()
        else:
            raise TypeError(
                "with_owner_identity expects a system/peer Entity or a "
                f"content_hash (bytes), got {type(identity).__name__}"
            )
        return self

    def with_peer_issued_registry(
        self, registry_peer_id: str, endpoint: str,
    ) -> PeerBuilder:
        """Pin a peer-issued registry (PROPOSAL-PEER-ISSUED-REGISTRY-BACKEND §2).

        **Registering a backend is not the same as consulting one.** A pin with
        no resolver-config entry leaves the §4 chain empty, the pinned registry
        is never dialed, and every resolve answers `chain_exhausted` — which is
        exactly what four of the six REG-PEERISSUED vectors expect, so the
        surface would report green having measured nothing. This method
        therefore installs BOTH halves:

        1. **The trust root** — the registry's `system/peer` identity, derived
           from its Base58 PeerID and written to the content store. §2.1 step 3
           verifies a binding's signature against *the pinned key*, not merely
           some in-store identity whose key happens to verify; the identity is
           never fetched from the registry, because a trust root you download
           from the thing it authenticates is not a trust root.
        2. **A §4 resolver-chain entry** — `backend_kind: "peer-issued"` at a
           priority below the local-name store, carrying `backend_id` (the
           pinned peer-id, which is also what `peer_issued:{backend_id}` names
           as the accepted trust anchor) and `hints.endpoint` (where the
           `RegistryReader` reads from).

        Args:
            registry_peer_id: The registry's Base58 PeerID. Must be
                identity-multihash form — the public key is read out of it, so
                a SHA-256-form PeerID cannot be pinned this way.
            endpoint: The registry's tree URL prefix (an http-poll origin for a
                static coral-reef).

        Returns:
            Self for method chaining.
        """
        self._state.peer_issued_registries.append((registry_peer_id, endpoint))
        return self

    def with_seed_policy(
        self, policy: dict[str, list[Grant]],
    ) -> PeerBuilder:
        """Declare the startup seed policy (V7 §6.9a, F27 / SDK-OPERATIONS §3.6).

        The builder is the substrate supply mechanism for the seed policy;
        CLI flags / config files / env vars are ergonomic wrappers that
        desugar to this method (``with_seed_policy_from_file`` below).

        Each entry materializes a ``system/capability/policy-entry`` at L0,
        read back at §4.6 authenticate via the existing v7.62 §8 / v7.64
        dual-form policy path. The ``self``-owner entry is added
        automatically by the bootstrap and need not appear here; supply a
        ``"default"`` key for the §6.9a default entry, plus any named
        operator/admin/reader identities.

        Args:
            policy: Map of policy key → grants. Keys are the v7.64 dual-form
                addresses: an identity-content-hash hex (canonical), a
                Base58 PeerID (pre-contact affordance), or the literal
                ``"default"`` sentinel.

        Returns:
            Self for method chaining.
        """
        self._state.seed_policy = dict(policy)
        return self

    def with_seed_policy_from_file(self, path: str) -> PeerBuilder:
        """Load a seed policy from a JSON file (V7 §6.9a / SDK-OPERATIONS §3.6).

        Ergonomic CLI/config wrapper that desugars to ``with_seed_policy``.
        The file format is the **keystone-owned cross-peer convention**
        (``protocol-generator/shared/seed-policy/seed-policy.schema.json``) —
        §6.9a pins the invariant, the SDK builder shape is the spec's, and the
        file format is keystone's, so every impl reads the ONE format:

        ```json
        {
          "version": 1,
          "entries": [
            {"grantee": "self | default | <identity-hash-hex> | <base58-peer-id>",
             "grants": [ <§3.6 grant-entry>, ... ]}
          ]
        }
        ```

        Grant entries are the lowercase §3.6 shape (``handlers`` /
        ``resources`` / ``operations`` as ``{include, exclude?}``, optional
        ``peers`` / ``constraints`` / ``allowances``).

        A ``self`` entry is **skipped**: the peer-owner capability is
        materialized at peer-init from the owner identity
        (``with_owner_identity``), not from a file, so a file entry cannot
        conflict with the self-owner seed (keystone README §1, the §6.9a.0
        minimum).

        ``bounds`` is rejected rather than silently dropped — the
        ``system/capability/policy-entry`` type carries no ``not_before`` /
        ``expires_at`` field, so honouring it needs a ratified representation
        upstream. Accepting-and-ignoring a temporal bound is a silent
        authority *upgrade* (a grant that should expire never does); fail
        closed instead (§7.1).

        Args:
            path: Filesystem path to the JSON seed-policy file.

        Returns:
            Self for method chaining.

        Raises:
            ValueError: The file is not the canonical shape, declares an
                unsupported ``version``, repeats a ``grantee``, or carries a
                declared-but-unhonoured ``bounds``.
        """
        import json

        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
        if not isinstance(raw, dict):
            raise ValueError(
                f"seed-policy file {path!r} must be a JSON object "
                '{"version": 1, "entries": [...]} (keystone '
                "seed-policy.schema.json)"
            )

        version = raw.get("version")
        if version != 1:
            raise ValueError(
                f"seed-policy file {path!r}: unsupported version {version!r} "
                "(keystone seed-policy.schema.json requires version 1)"
            )

        raw_entries = raw.get("entries")
        if not isinstance(raw_entries, list):
            raise ValueError(
                f"seed-policy file {path!r}: `entries` must be an array of "
                "{grantee, grants} objects"
            )

        policy: dict[str, list[Grant]] = {}
        for index, entry in enumerate(raw_entries):
            if not isinstance(entry, dict):
                raise ValueError(
                    f"seed-policy file {path!r}: entry {index} must be an "
                    "object with `grantee` and `grants`"
                )

            grantee = entry.get("grantee")
            if not isinstance(grantee, str) or not grantee:
                raise ValueError(
                    f"seed-policy file {path!r}: entry {index} needs a "
                    "non-empty `grantee` (self | default | identity-hash hex "
                    "| Base58 PeerID, §6.9a.1)"
                )

            # The peer-owner cap is materialized from the owner identity at
            # peer-init, never from the file.
            if grantee == "self":
                continue

            if "bounds" in entry:
                raise ValueError(
                    f"seed-policy file {path!r}: entry {grantee!r} declares "
                    "`bounds`, which this peer cannot honour — "
                    "system/capability/policy-entry has no not_before / "
                    "expires_at field. Refusing to seed an unbounded grant "
                    "from a bounded declaration (fail closed, §7.1)."
                )

            grant_dicts = entry.get("grants")
            if not isinstance(grant_dicts, list):
                raise ValueError(
                    f"seed-policy file {path!r}: entry {grantee!r} needs a "
                    "`grants` array of §3.6 grant entries"
                )

            if grantee in policy:
                raise ValueError(
                    f"seed-policy file {path!r}: duplicate grantee "
                    f"{grantee!r} — entries are keyed by grantee, so a repeat "
                    "would silently drop the earlier grants"
                )

            policy[grantee] = [Grant.from_dict(g) for g in grant_dicts]

        return self.with_seed_policy(policy)

    def accept_plain(self, enabled: bool = True) -> PeerBuilder:
        """Serve the `plain` binding (`ENTITY-CHANNEL-PLAIN` §4 rule 3).

        **Off by default.** `plain` provides C-0 and C-5 only — no
        confidentiality and no integrity of its own — so a session over it
        is protected by the core's object-level protections and nothing
        else: every response signed and verified (§3.3), `expires_at` on
        every authored request (§4.2a), and a session proof that carries
        `channel` and `declarations` (§4.6).

        ⚠ **Enabling it is consent, and it is not a fallback.** §4 rule 2:
        *"a dialer whose `ecs` or `tls13` connection fails never redials
        with `plain`."* Nothing in this peer redials, and this switch only
        decides whether a `"ECP"` opening is answered or closed at its
        first byte.

        ⚠ **A peer that cannot keep time must not enable it** (§4 rule 6):
        every authored request on `plain` carries `expires_at`, and a peer
        that cannot judge one serves none of them.

        go names its equivalent `--accept-plain`; ours is `--accept-plain`
        on the CLI and this method in the builder.

        Args:
            enabled: Whether to accept `plain` openings.

        Returns:
            Self for method chaining.
        """
        self._state.accept_plain = enabled
        return self

    def debug_mode(self, enabled: bool = True) -> PeerBuilder:
        """Enable debug mode (grants full access to all peers).

        DEPRECATED (V7 §6.9a / §3.7, F27): this is the degenerate seed
        policy ``default → *``. It is retained for one cycle (removed in
        v7.75); migrate to ``with_seed_policy({"default": [...]})`` (or
        ``with_owner_identity`` for the key-holder) which supplies a real,
        inspectable policy entry instead of a mode-fork. See axiom A2 —
        authority is a capability, never a mode.

        WARNING: This is insecure and should only be used for testing.

        Args:
            enabled: Whether to enable debug mode.

        Returns:
            Self for method chaining.
        """
        self._state.debug_mode = enabled
        return self

    def with_handler(
        self,
        pattern: str,
        handler: Handler | Any,
        priority: int = 0,
        name: str = "",
        max_scope: list[Grant] | None = None,
        internal_scope: list[Grant] | None = None,
    ) -> PeerBuilder:
        """Register a handler at a path pattern.

        Handlers can be either async functions or objects implementing
        handler protocols (NamedHandler, TypeProvider, ManifestProvider).

        Protocol detection:
        - NamedHandler: Auto-detects name if not provided
        - TypeProvider: Registers types during peer initialization
        - ManifestProvider: Emits manifest to system/handlers/{name}

        Args:
            pattern: Path pattern (e.g., "system/*", "local/files/*", "*").
            handler: Async function or handler object with __call__.
            priority: Higher = checked first.
            name: Optional human-readable name (auto-detected from NamedHandler).
            max_scope: §6.3 `serve_bound`'s declared value — **row 1's
                ceiling** (§3.7, 0.8.3.2): how far a caller may direct this
                handler. The effective authority for a caller-serving access
                is the intersection of the caller's capability and this. It
                is **not** a credential: unsigned, confers nothing, and
                never consulted on its own.
            internal_scope: What the handler's **own signed grant** at
                `system/capability/grants/{pattern}` is built from (§6.2).
                `None` → §6.2's default self-grant. This is the sole
                authority for a row-2 access (the handler acting on its own
                behalf), so narrowing it narrows what the handler can do
                *unprompted*; narrowing `max_scope` narrows what a caller
                can make it do.

                ⚠ **`max_scope` used to do both**, which made a declared
                ceiling silently rewrite the handler's own authority. A
                caller that wants both narrow passes both — see
                `with_validate_handlers`.

        Returns:
            Self for method chaining.
        """
        # Auto-detect name from NamedHandler protocol
        if not name and isinstance(handler, NamedHandler):
            name = handler.name

        # Detect TypeProvider protocol
        type_provider: TypeProvider | None = None
        if isinstance(handler, TypeProvider):
            type_provider = handler

        # Detect ManifestProvider protocol
        manifest_provider: ManifestProvider | None = None
        if isinstance(handler, ManifestProvider):
            manifest_provider = handler

        self._state.handlers.append(
            _HandlerConfig(
                pattern=pattern,
                handler=handler,
                priority=priority,
                name=name,
                max_scope=max_scope,
                internal_scope=internal_scope,
                type_provider=type_provider,
                manifest_provider=manifest_provider,
            )
        )
        return self

    def with_default_handlers(self) -> PeerBuilder:
        """Register default system, tree, and storage handlers.

        This registers:
        - system/tree handler (priority=110) - V4 tree operations
        - system/handler handler (priority=111) - V7 §6.2 register/unregister
        - system/* handler (priority=100) - peer introspection
        - * handler (priority=0) - fallback storage operations

        Call this to get the same handlers as the deprecated Peer() constructor.

        For subscription support, also call:
        - with_inbox_handler() to receive async results
        - with_subscription_handler() to manage subscriptions
        - with_subscription_extension() to deliver notifications

        Or use with_all_handlers() for a full standard peer configuration.

        Requires the entity-handlers package to be installed.

        Returns:
            Self for method chaining.
        """
        from entity_handlers import (
            tree_handler,
            TREE_HANDLER_PATTERN,
            system_handler,
            storage_handler,
        )

        self.with_handlers_handler()
        # The default connect grant advertises `system/capability:request`
        # (see capability/grant.py::create_connect_grants); installing the
        # handler here keeps the advertisement honest (Godot G1 → V7 §6.2
        # ruling: an advertised grant SHALL reference a
        # registered handler).
        self.with_capability_handler()
        self.with_signature_handler()

        # Only add if not already registered
        patterns = {h.pattern for h in self._state.handlers}
        if TREE_HANDLER_PATTERN not in patterns:
            self._state.handlers.append(
                _HandlerConfig(
                    pattern=TREE_HANDLER_PATTERN,
                    handler=tree_handler,
                    priority=110,  # Higher than system/* to match first
                    name="tree",
                )
            )
        if "system/*" not in patterns:
            self._state.handlers.append(
                _HandlerConfig(
                    pattern="system/*",
                    handler=system_handler,
                    priority=100,
                    name="system",
                )
            )
        if "*" not in patterns:
            self._state.handlers.append(
                _HandlerConfig(
                    pattern="*",
                    handler=storage_handler,
                    priority=0,
                    name="storage",
                )
            )
        return self

    def with_handlers_handler(self) -> PeerBuilder:
        """Register the V7 §6.2 system/handler handlers handler.

        Provides the `register` and `unregister` operations that decompose
        manifests into interface + handler + grant entries in the tree
        (V7 §6.1, §6.2). One of the three bootstrap handlers per V7 §6.9.

        Idempotent — does nothing if already registered.

        Returns:
            Self for method chaining.
        """
        from entity_handlers import handlers_handler, HANDLERS_HANDLER_PATTERN

        patterns = {h.pattern for h in self._state.handlers}
        if HANDLERS_HANDLER_PATTERN in patterns:
            return self

        self._state.handlers.append(
            _HandlerConfig(
                pattern=HANDLERS_HANDLER_PATTERN,
                handler=handlers_handler,
                priority=111,  # Higher than system/* (100); spec-required bootstrap.
                name="handlers",
            )
        )
        return self

    def with_capability_handler(self) -> PeerBuilder:
        """Register the V7 §6.2 system/capability handler.

        Provides the `request`, `delegate`, and `revoke` operations:
        - request:  mint a peer-rooted token attenuated from caller's cap
        - delegate: mint a child token from a peer-issued parent
        - revoke:   write a revocation marker

        See the capability-handler ambiguity log
        (A1-A5) for the design decisions implementing this handler. Required
        to back the default connect grant for `system/capability:request`
        (otherwise the advertised grant 404s — the bug the Godot test caught
        on Rust).

        Idempotent — does nothing if already registered.
        """
        from entity_handlers import capability_handler, CAPABILITY_HANDLER_PATTERN

        patterns = {h.pattern for h in self._state.handlers}
        if CAPABILITY_HANDLER_PATTERN in patterns:
            return self

        self._state.handlers.append(
            _HandlerConfig(
                pattern=CAPABILITY_HANDLER_PATTERN,
                handler=capability_handler,
                priority=111,  # spec-required, alongside handlers handler
                name="capability",
            )
        )
        return self

    def with_signature_handler(self) -> PeerBuilder:
        """Register the §6.2 `system/signature` handler — post-`0.8.3.30` C.

        One operation, `keep`, and it is the only way a party **other than the
        peer** stores a signature at an invariant pointer. §6.2 requires it
        *"of a peer that hosts any handler that keeps a signature"* — and this
        peer hosts several: the registry issuer, the role-derived mint, the
        published-root publisher, the relay advertiser, and every handler that
        stores authority for later.

        ⛔ **No handler grant is created for it**, and the manifest declares no
        `internal_scope` for the same reason: the store at the pointer is the
        peer's own write under `keep`'s contract (§6.8), so *"no grant over any
        `system/signature/` path is issued for it, to this handler or to any
        other."*

        Idempotent — does nothing if already registered.
        """
        from entity_handlers import SIGNATURE_HANDLER_PATTERN, signature_handler

        patterns = {h.pattern for h in self._state.handlers}
        if SIGNATURE_HANDLER_PATTERN in patterns:
            return self

        self._state.handlers.append(
            _HandlerConfig(
                pattern=SIGNATURE_HANDLER_PATTERN,
                handler=signature_handler,
                priority=111,  # spec-required, alongside the capability handler
                name="signature",
            )
        )
        return self

    def with_inbox_handler(self) -> PeerBuilder:
        """Register the inbox handler for async result delivery (v7.8).

        The inbox handler at system/inbox receives async results
        and subscription notifications. It's required for subscription
        support on this peer.

        Requires the entity-handlers package to be installed.

        Returns:
            Self for method chaining.
        """
        from entity_handlers import inbox_handler, INBOX_HANDLER_PATTERN

        patterns = {h.pattern for h in self._state.handlers}
        if INBOX_HANDLER_PATTERN not in patterns:
            self._state.handlers.append(
                _HandlerConfig(
                    pattern=INBOX_HANDLER_PATTERN,
                    handler=inbox_handler,
                    priority=110,  # Higher priority than inbox
                    name="inbox",
                )
            )
        return self

    def with_durability_policy(
        self, policy: "DurabilityPolicy"
    ) -> PeerBuilder:
        """Set this peer's durability policy (EXTENSION-DURABILITY §4 / §8).

        The receiver's policy is implementation-defined and decided at
        acceptance from its own configuration — NOT a prediction of
        another peer's future state. When unset, the policy is
        auto-derived at build: no durable store unless an inbox handler
        is installed (which provides the ``stored`` self-determinable
        strength). Set this explicitly to advertise stronger strengths
        or to declare configured replication topologies.

        Returns:
            Self for method chaining.
        """
        self._state.durability_policy = policy
        return self

    def with_keepalive_config(
        self,
        *,
        interval_ms: int = 30_000,
        timeout_ms: int = 10_000,
        max_missed: int = 3,
    ) -> PeerBuilder:
        """Configure the §5 keepalive loop (EXTENSION-NETWORK §2.3).

        Keepalive itself is MUST (§12.1) and always runs on pooled
        outbound connections; this only tunes the parameters (defaults
        per §2.3, exact values impl-defined per §12.4). The §A3 floor's
        consumer latency contract: an idle-dead connection reaches ``suspect``
        within :func:`entity_core.peer.liveness.detection_bound_ms` — 150 s at
        the defaults, corrected from the ``interval_ms × max_missed +
        timeout_ms`` ≈ 100 s this docstring stated (`EXTENSION-NETWORK` §5.4.1,
        1.15 ③; 1.11–1.14 carried the wrong arithmetic).

        Returns:
            Self for method chaining.
        """
        from entity_core.peer.liveness import KeepaliveConfig

        self._state.keepalive_config = KeepaliveConfig(
            interval_ms=interval_ms,
            timeout_ms=timeout_ms,
            max_missed=max_missed,
        )
        return self

    def with_continuation_handler(self) -> PeerBuilder:
        """Register the continuation handler for execution chaining (v7.8).

        The continuation handler at system/continuation provides
        advance, resume, and abandon operations for execution chaining.

        Requires the entity-handlers package to be installed.

        Returns:
            Self for method chaining.
        """
        from entity_handlers import continuation_handler, CONTINUATION_HANDLER_PATTERN

        patterns = {h.pattern for h in self._state.handlers}
        if CONTINUATION_HANDLER_PATTERN not in patterns:
            self._state.handlers.append(
                _HandlerConfig(
                    pattern=CONTINUATION_HANDLER_PATTERN,
                    handler=continuation_handler,
                    priority=112,  # Higher than inbox
                    name="continuation",
                )
            )
        return self

    def with_subscription_handler(self) -> PeerBuilder:
        """Register the subscription handler for subscription management.

        The subscription handler at system/subscription provides
        subscribe and unsubscribe operations. Clients use this to
        register for tree change notifications.

        Requires the entity-handlers package to be installed.

        Returns:
            Self for method chaining.
        """
        from entity_handlers import subscription_handler, SUBSCRIPTION_HANDLER_PATTERN

        patterns = {h.pattern for h in self._state.handlers}
        if SUBSCRIPTION_HANDLER_PATTERN not in patterns:
            self._state.handlers.append(
                _HandlerConfig(
                    pattern=SUBSCRIPTION_HANDLER_PATTERN,
                    handler=subscription_handler,
                    priority=108,  # Between tree and inbox
                    name="subscriptions",
                )
            )
        return self

    def with_revision_handler(self) -> PeerBuilder:
        """Register the revision handler for version control (EXTENSION-REVISION v2.1).

        The revision handler at system/revision provides versioning with
        content-addressed tries and structural version entries.

        Operations: commit, log, status, merge, resolve, find-ancestor, diff,
        branch, checkout, tag, cherry-pick, revert, fetch, fetch-entities, push.

        Requires the entity-handlers package to be installed.

        Returns:
            Self for method chaining.
        """
        from entity_handlers import revision_handler, REVISION_HANDLER_PATTERN

        patterns = {h.pattern for h in self._state.handlers}
        if REVISION_HANDLER_PATTERN not in patterns:
            self._state.handlers.append(
                _HandlerConfig(
                    pattern=REVISION_HANDLER_PATTERN,
                    handler=revision_handler,
                    priority=105,  # Between tree (106) and sync (104)
                    name="revision",
                )
            )
        return self

    def with_clock_handler(self) -> PeerBuilder:
        """Register the clock handler for system/clock operations.

        The clock handler provides unified timing (EXTENSION-CLOCK v1.0):
        - now: read current clock state
        - compare: compare two clock values
        - tick: subscribe to periodic clock events

        Supports wall-clock, logical, vector, and HLC modes.

        Requires the entity-handlers package to be installed.

        Returns:
            Self for method chaining.
        """
        from entity_handlers import clock_handler, CLOCK_HANDLER_PATTERN

        patterns = {h.pattern for h in self._state.handlers}
        if CLOCK_HANDLER_PATTERN not in patterns:
            self._state.handlers.append(
                _HandlerConfig(
                    pattern=CLOCK_HANDLER_PATTERN,
                    handler=clock_handler,
                    priority=107,  # Between subscription (108) and tree (106)
                    name="clock",
                )
            )
        return self

    def with_clock_extension(self) -> PeerBuilder:
        """Register the clock extension for automatic advancement.

        Hooks into the emit pathway to advance the clock on every
        tree write (create/update). Per EXTENSION-CLOCK §4.

        Requires the entity-handlers package to be installed.

        Returns:
            Self for method chaining.
        """
        from entity_handlers.clock import ClockExtension

        extension_types = {type(e.extension) for e in self._state.extensions}
        if ClockExtension not in extension_types:
            self._state.extensions.append(_ExtensionConfig(ClockExtension()))
        return self

    def with_query_handler(self) -> PeerBuilder:
        """Register the query handler and extension (EXTENSION-QUERY v1.0).

        The query handler at system/query provides secondary index queries:
        - find: evaluate query expression, return matching entities
        - count: return count of matching entities

        Also registers the QueryExtension which maintains type and reverse
        hash indexes via EmitPathway's InternalHook.

        Requires the entity-handlers package to be installed.

        Returns:
            Self for method chaining.
        """
        from entity_handlers import QueryExtension, QUERY_HANDLER_PATTERN

        patterns = {h.pattern for h in self._state.handlers}
        if QUERY_HANDLER_PATTERN not in patterns:
            query_ext = QueryExtension()
            self._state.handlers.append(
                _HandlerConfig(
                    pattern=QUERY_HANDLER_PATTERN,
                    handler=query_ext.handler(),
                    priority=109,  # Between inbox (110) and subscription (108)
                    name="query",
                )
            )
            # Add the extension for index maintenance
            extension_types = {type(e.extension) for e in self._state.extensions}
            if QueryExtension not in extension_types:
                self._state.extensions.append(_ExtensionConfig(query_ext))
        return self

    def with_conformance_handlers(self) -> PeerBuilder:
        """Register the GUIDE-CONFORMANCE §7a test handlers (OPT-IN).

        Binds the two black-box conformance scaffolding handlers (§7a.1):

        * ``system/validate/echo``              — proves §6.13(a) dispatch
        * ``system/validate/dispatch-outbound`` — proves §6.13(b)/§6.11
          outbound-via-reentry

        These are conformance test fixtures, NOT core protocol and NOT an
        extension. They are OFF by default and intentionally **not** chained
        from :meth:`with_all_handlers`. Wire them only for a conformance run,
        typically from a host-level ``--validate`` flag. A peer without this
        opt-in 404s both patterns and the validator SKIPs honestly (§7a.4).

        Registering through :meth:`with_handler` auto-detects each handler's
        ``ManifestProvider`` so the manifest lands at
        ``system/handler/system/validate/{echo,dispatch-outbound}`` — the
        path the validator's presence probe tree-gets.

        SECURITY: ``dispatch-outbound`` originates outbound EXECUTEs from
        caller-supplied params. Do NOT enable in production.

        ⛔ **`dispatch-outbound` is registered with a NARROW ``max_scope``**
        (`echo` on ``system/validate/echo``), per GUIDE-CONFORMANCE §7a.1's
        scaffold-contract requirement — see
        :func:`entity_handlers.conformance.dispatch_outbound_narrow_grant` for
        why it is a requirement rather than hardening. Registering it without
        ``max_scope`` hands it §6.2's wide default self-grant, under which
        §1.4's compose-vs-bypass discriminator is **unconstructible** and the
        cohort's F63 wire vector cannot fire at this seat.

        Returns:
            Self for method chaining.
        """
        # ⚠ **ONE import statement, and that is a ratchet, not a style
        # preference.** `test_package_layering.py` ledgers the upward imports
        # in this file and the ledger *"may shrink, never grow"* — so the two
        # declared seams join the statement that is already here rather than
        # adding a thirty-sixth. Each entry names the build-order step that
        # retires it; a new one would need arguing for.
        from entity_handlers import (
            DISPATCH_OUTBOUND_HANDLER_PATTERN,
            ECHO_HANDLER_PATTERN,
            DispatchOutboundHandler,
            EchoHandler,
            dispatch_outbound_narrow_grant,
        )

        patterns = {h.pattern for h in self._state.handlers}
        if ECHO_HANDLER_PATTERN not in patterns:
            self.with_handler(
                ECHO_HANDLER_PATTERN, EchoHandler(),
                priority=111, name="validate/echo",
            )
        if DISPATCH_OUTBOUND_HANDLER_PATTERN not in patterns:
            self.with_handler(
                DISPATCH_OUTBOUND_HANDLER_PATTERN, DispatchOutboundHandler(),
                priority=111, name="validate/dispatch-outbound",
                # **Both slots, deliberately** (0.8.3.2). The docstring
                # above says why this is a requirement rather than
                # hardening — without it §1.4's compose-vs-bypass
                # discriminator is unconstructible — and that argument is
                # about the handler's OWN authority: it originates outbound
                # EXECUTEs from caller-supplied params, so the narrow grant
                # is what stops it originating widely (`internal_scope`,
                # row 2). The ceiling is narrow for the same scaffold
                # reason (`max_scope`, row 1).
                #
                # Before the split, one `max_scope=` did both by accident.
                # Passing both keeps this handler's behaviour byte-identical
                # while the two slots become separately statable — which is
                # the point: the next handler to want only one of them can
                # now say so.
                max_scope=dispatch_outbound_narrow_grant(),
                internal_scope=dispatch_outbound_narrow_grant(),
            )

        # ⚠ **The two DECLARED SEAMS registered here are GONE** (revision
        # 11/12). `system/validate/clock` and `system/validate/discovery-dial`
        # existed because *"unit tests are evidence for a seat and never
        # satisfaction for a row"* — K-21 and K-24's boundary arms needed a
        # drivable clock and K-17 needed a drivable dial. The proposal
        # withdraws the clock machinery entirely (§0.4: *"the only clock the
        # core reads is the verifier's, for a capability's validity
        # interval"*), and K-17 is now explicitly **not driven by the check
        # set**: *"a discovery dial is an implementation API; the seat's own
        # tests."* `Peer.discovery_dial` therefore stays; only the wire
        # handler that aimed it goes.
        return self

    def _built_peer_dialer(self) -> Any:
        """The built peer's discovery dialer, or ``None``. See above."""
        peer = getattr(self, "_peer", None)
        if peer is None:
            return None

        async def _dial(host: str, port: int, decide: Any) -> tuple[str, bool]:
            return await peer.discovery_dial(host, port, decide)

        return _dial

    def with_type_handler(self) -> PeerBuilder:
        """Register EXTENSION-TYPE v1.1 handlers.

        Wires two handlers per spec §5.1 / §7.1:

        * ``system/type``                — validate + analysis ops
          (compare / compatible / converge / adopt / reconcile).
        * ``system/type/constraint/*``   — standard constraint
          dispatch surface for the 11 standard kinds (§4) plus
          fail-closed on unknown constraint types (§1.2).

        The constraint handler is registered at a higher priority
        (111) than the type handler (103) so that paths beginning
        with ``system/type/constraint/`` route to the constraint
        handler — the type handler's pattern ``system/type`` would
        otherwise prefix-match those paths too. See spec §2.2 /
        §5.4 for the dispatch model.

        Requires the entity-handlers package to be installed.

        Returns:
            Self for method chaining.
        """
        from entity_handlers import (
            TYPE_CONSTRAINT_HANDLER_PATTERN,
            TYPE_HANDLER_PATTERN,
            type_constraint_handler,
            type_handler,
        )

        patterns = {h.pattern for h in self._state.handlers}
        if TYPE_CONSTRAINT_HANDLER_PATTERN not in patterns:
            self._state.handlers.append(
                _HandlerConfig(
                    pattern=TYPE_CONSTRAINT_HANDLER_PATTERN,
                    handler=type_constraint_handler,
                    priority=111,
                    name="type-constraints",
                )
            )
        if TYPE_HANDLER_PATTERN not in patterns:
            self._state.handlers.append(
                _HandlerConfig(
                    pattern=TYPE_HANDLER_PATTERN,
                    handler=type_handler,
                    priority=103,
                    name="type",
                )
            )
        return self

    def with_local_files_handler(self) -> PeerBuilder:
        """Register the local files handler (DOMAIN-LOCAL-FILES v1.2).

        Binds ``local_files_handler`` at the prefix ``local/files`` and
        registers a :class:`LocalFilesExtension` to own root mappings,
        the recent-write tracker, the reverse-write subscription on the
        EmitPathway, and type registration for the eight domain types
        at ``system/type/local/files/*``.

        Configured root mappings are added at runtime via
        ``peer.extensions[...].add_root(...)`` — the builder method
        only installs the handler + extension; mapping configuration is
        a separate, post-build step (or rehydrated from existing
        ``local/files/root-config`` entities at peer build).

        Priority 101 — above ``system/*`` (100) and below
        ``system/content`` (102) so the literal-prefix dispatch lands
        before the generic ``*`` storage fallback. The pattern
        ``local/files`` is in the ``local/*`` namespace and won't
        contend with ``system/*`` resolution.

        Requires the entity-handlers package to be installed.

        Returns:
            Self for method chaining.
        """
        from entity_handlers import (
            LOCAL_FILES_HANDLER_PATTERN,
            LocalFilesExtension,
        )

        patterns = {h.pattern for h in self._state.handlers}
        if LOCAL_FILES_HANDLER_PATTERN not in patterns:
            ext = LocalFilesExtension()
            self._state.handlers.append(
                _HandlerConfig(
                    pattern=LOCAL_FILES_HANDLER_PATTERN,
                    handler=ext.handler(),
                    priority=101,
                    name="local-files",
                )
            )
            extension_types = {type(e.extension) for e in self._state.extensions}
            if LocalFilesExtension not in extension_types:
                self._state.extensions.append(_ExtensionConfig(ext))
        return self

    def with_content_handler(self) -> PeerBuilder:
        """Register the system content handler (EXTENSION-CONTENT v3.5 §6).

        Binds the ``content_handler`` at the prefix ``system/content``;
        the manifest's ``pattern`` field advertises the spec glob
        ``system/content/*`` per the §4.9 (GUIDE-EXTENSION-DEVELOPMENT)
        registration convention. The dispatcher walks back from request
        paths to find this prefix; namespace subpaths (``system/content``,
        ``system/content/public``, ``system/content/shared``, …) all
        resolve here.

        Two ops install: ``get`` (hash → entity from the content store)
        and ``ingest`` (writes to the content store). Both v3.5-tightened
        with ``path_required`` when the EXECUTE lacks a resource field.

        Priority 102 — between system (100) and revision (105) — so the
        more specific prefix wins over the generic ``system/*`` fallback
        without contending with the storage-extension handlers.

        Requires the entity-handlers package to be installed.

        Returns:
            Self for method chaining.
        """
        from entity_handlers import (
            CONTENT_HANDLER_PATTERN,
            content_handler,
        )

        patterns = {h.pattern for h in self._state.handlers}
        if CONTENT_HANDLER_PATTERN not in patterns:
            self._state.handlers.append(
                _HandlerConfig(
                    pattern=CONTENT_HANDLER_PATTERN,
                    handler=content_handler,
                    priority=102,
                    name="content",
                )
            )
        return self

    def with_history_handler(self) -> PeerBuilder:
        """Register the history handler and extension (EXTENSION-HISTORY v1.2).

        The history handler at system/history provides:
        - query: Retrieve transition history for a path
        - rollback: Restore a path to a previous state

        Also registers the HistoryExtension which records transitions
        via EmitPathway's InternalHook.

        Requires the entity-handlers package to be installed.

        Returns:
            Self for method chaining.
        """
        from entity_handlers.history import HistoryExtension, HISTORY_HANDLER_PATTERN

        patterns = {h.pattern for h in self._state.handlers}
        if HISTORY_HANDLER_PATTERN not in patterns:
            history_ext = HistoryExtension()
            self._state.handlers.append(
                _HandlerConfig(
                    pattern=HISTORY_HANDLER_PATTERN,
                    handler=history_ext.handler(),
                    priority=104,  # Between revision (105) and system (100)
                    name="history",
                )
            )
            extension_types = {type(e.extension) for e in self._state.extensions}
            if HistoryExtension not in extension_types:
                self._state.extensions.append(_ExtensionConfig(history_ext))
        return self

    def with_entity_native_handler(
        self,
        pattern: str,
        expression_path: str,
        operations: dict[str, dict[str, Any]],
        *,
        name: str = "",
        priority: int = 0,
        internal_scope: list[Grant] | None = None,
    ) -> PeerBuilder:
        """Register an entity-native handler (V7 §6.6, EXTENSION-COMPUTE v3.9).

        The handler's body is the compute expression entity at
        `expression_path`. Each EXECUTE evaluates that expression with
        scope bindings `{operation, params, resource, caller_capability}`
        under the handler grant as the capability ceiling.

        Auto-registers the compute extension if not already present.

        Args:
            pattern: Path pattern the handler matches.
            expression_path: Tree path of the compute expression (the
                handler body). The expression entity must exist at this
                path before the first dispatch.
            operations: Map of operation name to operation spec — used to
                build the handler manifest and the handler interface
                published at `system/handler/{pattern}`.
            name: Optional human-readable name.
            priority: Higher = checked first in the in-memory dispatch
                index.
            internal_scope: Drives the handler grant created at
                `system/capability/grants/{pattern}`. If None, defaults to
                a full-access grant (most entity-native handlers should
                supply a tight scope).

        Returns:
            Self for method chaining.
        """
        from entity_handlers import ComputeExtension
        from entity_handlers.manifest import build_handler_manifest

        # Ensure compute extension is registered (entity-native dispatch
        # requires the evaluator).
        compute_ext: ComputeExtension | None = None
        for ext_config in self._state.extensions:
            if isinstance(ext_config.extension, ComputeExtension):
                compute_ext = ext_config.extension
                break
        if compute_ext is None:
            compute_ext = ComputeExtension()
            self._state.extensions.append(_ExtensionConfig(compute_ext))

        wrapper = compute_ext.make_entity_native_handler(expression_path)

        manifest = build_handler_manifest(
            name=name or pattern,
            pattern=pattern,
            operations=operations,
            expression_path=expression_path,
            internal_scope=(
                [g.to_dict() for g in internal_scope]
                if internal_scope is not None else None
            ),
        )

        class _EntityNativeManifestProvider:
            def manifest(self_inner) -> Any:  # noqa: N805
                return manifest

        self._state.handlers.append(
            _HandlerConfig(
                pattern=pattern,
                handler=wrapper,
                priority=priority,
                name=name,
                # §6.2 — `internal_scope` drives the handler's own grant and
                # that is where it goes. It used to be passed as `max_scope`,
                # i.e. into row 1's ceiling slot, which is a different rule
                # about a different authority (0.8.3.2). With no `max_scope`
                # declared, `serve_bound` defaults to the own grant, so the
                # effective ceiling is unchanged — but it is now the DEFAULT
                # rather than a declaration, which is what the manifest says.
                internal_scope=internal_scope,
                manifest_provider=_EntityNativeManifestProvider(),
            )
        )
        return self

    def with_attestation_handler(self) -> PeerBuilder:
        """Register the attestation substrate handler (EXTENSION-ATTESTATION v1.1).

        The attestation handler at system/attestation provides the
        signed-graph substrate primitive: one entity type
        (system/attestation) plus four ops — :create, :supersede,
        :revoke, :verify. Identity, quorum, group, future VC /
        reputation / provenance / cluster / transaction / governance
        extensions all consume it.

        Returns:
            Self for method chaining.
        """
        from entity_handlers.attestation import (
            ATTESTATION_HANDLER_PATTERN,
            attestation_handler,
        )

        patterns = {h.pattern for h in self._state.handlers}
        if ATTESTATION_HANDLER_PATTERN not in patterns:
            self._state.handlers.append(
                _HandlerConfig(
                    pattern=ATTESTATION_HANDLER_PATTERN,
                    handler=attestation_handler,
                    priority=113,  # Above continuation(112); below identity(111)? no — identity calls into substrate.
                    name="attestation",
                )
            )
        return self

    def with_registry_handler(self) -> PeerBuilder:
        """Register the registry handler (EXTENSION-REGISTRY v1.0).

        The registry handler at ``system/registry`` provides the name→peer
        resolution substrate (`:resolve` / `:invalidate-cache`) plus the v1
        local-name backend (`:bind` / `:unbind` / `:list` / `:update-transports`
        at ``system/registry/local-name``, caught by the same handler via
        prefix-subtree matching).

        The §5 capability surface (7 caps) is covered for the local peer by
        the §6.9a owner-cap full-self-access bootstrap (§5.2 floor) — no
        extra grant seeding is required.

        Returns:
            Self for method chaining.
        """
        from entity_handlers.registry import (
            REGISTRY_HANDLER_PATTERN,
            registry_handler,
        )

        patterns = {h.pattern for h in self._state.handlers}
        if REGISTRY_HANDLER_PATTERN not in patterns:
            self._state.handlers.append(
                _HandlerConfig(
                    pattern=REGISTRY_HANDLER_PATTERN,
                    handler=registry_handler,
                    priority=117,  # Above role(115) — owns system/registry*;
                                   # wins over system/*(100) for these paths.
                    name="registry",
                )
            )
        return self

    def with_discovery_handler(self, *, enable_mdns: bool = True) -> PeerBuilder:
        """Register the discovery handler + DiscoveryExtension
        (EXTENSION-DISCOVERY v1.0).

        The discovery handler at ``system/discovery`` is the peer-finding
        substrate: ``:scan`` (hybrid snapshot + watchable candidate prefix,
        §3.0) / ``:announce`` / ``:announce-stop`` (§3) plus the ``:decide``
        decision-recording surface (§2.1). The v1 mDNS / DNS-SD backend (§3.2)
        is registered when ``enable_mdns`` is set (the default) and ``zeroconf``
        is importable.

        The §4 capability surface (``discovery-scan`` / ``discovery-announce``)
        is covered for the local peer by the §6.9a owner-cap full-self-access
        bootstrap (§4.1 floor) — no extra grant seeding is required.

        Returns:
            Self for method chaining.
        """
        from entity_handlers.discovery import (
            DISCOVERY_HANDLER_PATTERN,
            DiscoveryExtension,
        )

        extension_types = {type(e.extension) for e in self._state.extensions}
        if DiscoveryExtension in extension_types:
            return self

        disc = DiscoveryExtension()
        if enable_mdns:
            try:
                from entity_handlers.discovery_mdns import MdnsBackend
                disc.register_backend(MdnsBackend())
            except Exception:  # zeroconf missing / import failure — substrate still works
                import logging
                logging.getLogger(__name__).warning(
                    "discovery: mDNS backend unavailable (zeroconf import failed); "
                    "substrate registered without it",
                    exc_info=True,
                )

        patterns = {h.pattern for h in self._state.handlers}
        if DISCOVERY_HANDLER_PATTERN not in patterns:
            self._state.handlers.append(
                _HandlerConfig(
                    pattern=DISCOVERY_HANDLER_PATTERN,
                    handler=disc.handler(),
                    priority=116,  # owns system/discovery*; below registry(117),
                                   # above role(115); wins over system/*(100).
                    name="discovery",
                )
            )
        self._state.extensions.append(_ExtensionConfig(disc))
        return self

    def with_relay_handler(self) -> PeerBuilder:
        """Register the relay handler (EXTENSION-RELAY v1.0).

        The relay handler at ``system/relay`` carries opaque, signed,
        capability-bearing envelopes between endpoints (§1). v1 implements the
        floor (§10.1): **Mode F** (``:forward`` — ttl-bounded forwarding with
        intermediate/terminal-hop dispatch and Mode-S fallback for unreachable
        destinations) and **Mode S** (``:put`` / ``:poll`` — namespace-addressed
        store-and-poll with a relay-owned cursor) plus ``:advertise``.

        The §5.2 capability surface (relay-forward / relay-put / relay-poll /
        relay-advertise) is covered for the local peer by the §6.9a owner-cap
        full-self-access floor; the §5.5 self-poll default grant (each peer P
        may poll namespace = P) is seeded per requesting peer for cross-peer
        fallback retrieval.

        Returns:
            Self for method chaining.
        """
        from entity_handlers.relay import (
            RELAY_HANDLER_PATTERN,
            relay_handler,
        )

        patterns = {h.pattern for h in self._state.handlers}
        if RELAY_HANDLER_PATTERN not in patterns:
            self._state.handlers.append(
                _HandlerConfig(
                    pattern=RELAY_HANDLER_PATTERN,
                    handler=relay_handler,
                    priority=114,  # owns system/relay*; below discovery(116)
                                   # /registry(117)/role(115); wins over system/*(100).
                    name="relay",
                )
            )
        return self

    def with_quorum_handler(self) -> PeerBuilder:
        """Register the quorum substrate handler + QuorumExtension
        (EXTENSION-QUORUM v1.1).

        The quorum handler at system/quorum provides the K-of-N node
        primitive: system/quorum entity type, four ops (:create,
        :update, :publish, :verify), the verify_k_of_n_signatures /
        current_signer_set / is_quorum_id validators, the pluggable
        signer-resolution hook (concrete built-in; identity-resolved
        registered by the identity handler at configure time), and the
        per-quorum signer-set cache with §4.2.1 invalidation.

        Returns:
            Self for method chaining.
        """
        from entity_handlers.quorum import (
            QUORUM_HANDLER_PATTERN,
            QuorumExtension,
            quorum_handler,
        )

        patterns = {h.pattern for h in self._state.handlers}
        if QUORUM_HANDLER_PATTERN not in patterns:
            self._state.handlers.append(
                _HandlerConfig(
                    pattern=QUORUM_HANDLER_PATTERN,
                    handler=quorum_handler,
                    priority=114,
                    name="quorum",
                )
            )
        extension_types = {type(e.extension) for e in self._state.extensions}
        if QuorumExtension not in extension_types:
            self._state.extensions.append(_ExtensionConfig(QuorumExtension()))
        return self

    def with_identity_handler(self) -> PeerBuilder:
        """Register the identity handler (EXTENSION-IDENTITY v3.3).

        The identity handler at system/identity provides the convention
        layer over the attestation + quorum substrate primitives:
        - configure: bind peer-config to a trusted quorum + register
          identity-resolved resolver against EXTENSION-QUORUM; issue
          local peer→controller caps for live top-level controllers.
        - create_quorum: delegates to QUORUM:create and writes nothing else
          (repair set §7.8).
        - create_attestation: wraps ATTESTATION:create with identity
          properties shape (kind=identity-cert + function + mode) and
          per-mode storage path resolution.
        - supersede_attestation / revoke_attestation: standard mutations.
        - publish_attestation: promote/demote agent certs across modes.
        - process_attestation: validate via identity_verify_cert + apply
          state updates (cap issue/revoke; cache quorum-publish for
          compromise-recovery validation). **It is the INVOKED half of
          §6.3's convergence point, and the only half installed here**: no
          sync hook judges an identity-context attestation that arrives by
          `system/tree:merge` (`SA-PY-114`). Read this line as the operation
          it installs, not as the MUST it names.

        Identity attestations are NEVER routed through V7's
        verify_capability_chain (three-parallel-mechanisms invariant).

        Identity depends on the attestation + quorum substrate. Calls
        to with_identity_handler() automatically install both.

        Returns:
            Self for method chaining.
        """
        from entity_handlers import (
            IDENTITY_HANDLER_PATTERN,
            IdentityExtension,
            identity_handler,
        )

        # Identity calls into both substrates; ensure they're installed.
        self.with_attestation_handler()
        self.with_quorum_handler()

        # Repair set §7.6 item 4: revoking `peer_config`'s link revokes the
        # controller caps minted from it, however the marker binds. A MUST of
        # the handler, so it is installed with it rather than beside it.
        extension_types = {type(e.extension) for e in self._state.extensions}
        if IdentityExtension not in extension_types:
            self._state.extensions.append(_ExtensionConfig(IdentityExtension()))

        patterns = {h.pattern for h in self._state.handlers}
        if IDENTITY_HANDLER_PATTERN not in patterns:
            self._state.handlers.append(
                _HandlerConfig(
                    pattern=IDENTITY_HANDLER_PATTERN,
                    handler=identity_handler,
                    priority=111,  # Above inbox(110); below continuation(112)
                    name="identity",
                )
            )
        return self

    def with_role_handler(self) -> PeerBuilder:
        """Register the role handler (EXTENSION-ROLE v1.5).

        The role handler at system/role provides named-grant-bundle
        management on top of the V7 capability system. Operations:
        define / assign / unassign / exclude / unexclude / re-derive /
        delegate.

        For the fleet-wide reactive sweep on tree-sync of exclusion
        entities (§6.5 IA8) AND IA11 option (b) re-derive cascade on
        out-of-handler role-definition mutation, also call
        `with_role_extension()`. `with_all_handlers()` chains both.

        Returns:
            Self for method chaining.
        """
        from entity_handlers import role_handler, ROLE_HANDLER_PATTERN

        patterns = {h.pattern for h in self._state.handlers}
        if ROLE_HANDLER_PATTERN not in patterns:
            self._state.handlers.append(
                _HandlerConfig(
                    pattern=ROLE_HANDLER_PATTERN,
                    handler=role_handler,
                    priority=115,  # Above quorum(114) — role manages caps,
                                   # quorum is a substrate primitive.
                    name="role",
                )
            )
        return self

    def with_role_extension(self) -> PeerBuilder:
        """Register the role extension (EXTENSION-ROLE v1.5 — §6.5 IA8 +
        IA11 option (b)).

        Two responsibilities:

        1. Fleet-wide reactive sweep on tree-sync of exclusion entities
           — when `system/role/{context}/excluded/{peer_id}` lands here
           (locally OR via tree-sync), the role-derived caps this peer
           holds for that (context, peer) are deleted. Local-only reach;
           the exclusion entity is the trigger.

        2. IA11 option (b) re-derive cascade on out-of-handler
           role-definition mutation — when a `system/role` entity is
           written by direct `tree:put` (or arrives via tree-sync), the
           role's assignments are re-derived. The `system/role:define`
           op cascades synchronously on its own; the hook
           short-circuits when the change context attributes the write
           to the role handler itself, avoiding double-cascade.

        Idempotent.

        Returns:
            Self for method chaining.
        """
        from entity_handlers import RoleExtension

        extension_types = {type(e.extension) for e in self._state.extensions}
        if RoleExtension not in extension_types:
            self._state.extensions.append(_ExtensionConfig(RoleExtension()))
        return self

    def with_compute_handler(self) -> PeerBuilder:
        """Register the compute handler and extension (EXTENSION-COMPUTE v3.5).

        The compute handler at system/compute/* provides:
        - eval: Evaluate a compute expression
        - install: Register a subgraph for reactive evaluation
        - uninstall: Remove a subgraph from reactive evaluation

        Also registers the ComputeExtension which maintains dependency
        indexes and triggers reactive re-evaluation via EmitPathway.

        Requires the entity-handlers package to be installed.

        Returns:
            Self for method chaining.
        """
        from entity_handlers import ComputeExtension, COMPUTE_HANDLER_PATTERN

        patterns = {h.pattern for h in self._state.handlers}
        if COMPUTE_HANDLER_PATTERN not in patterns:
            compute_ext = ComputeExtension()
            self._state.handlers.append(
                _HandlerConfig(
                    pattern=COMPUTE_HANDLER_PATTERN,
                    handler=compute_ext.handler(),
                    priority=103,
                    name="compute",
                )
            )
            # ⛔ **AND AT THE BARE PATTERN, because a capability written from
            # the published manifest did not cover a dispatch to this
            # handler.** `COMPUTE_HANDLER_MANIFEST` declares
            # `pattern: "system/compute"`; the registration above is
            # `system/compute/*`, which is what `EXTENSION-COMPUTE` §3 says
            # the handler sits at. Both are defensible and they **disagreed**:
            # a grant author reads `system/compute` off the manifest, dispatch
            # resolves `system/compute/*/`, and `check_handler_scope` answers
            # *"capability doesn't allow install on handler
            # system/compute/*/"*.
            #
            # ⚠ **The extension writes the two forms for two different
            # things**, which is why registering both is not a divergence:
            # the owned **operations** are spelled `system/compute:eval` /
            # `system/compute:install`, and the **pattern** `system/compute/*`
            # is what captures the entity-native expression paths
            # (`system/compute/<expr>`). A dispatch to the bare name is the
            # handler's own ops; a dispatch below it is an expression.
            #
            # ⭐ **Found by the gate's `signature_keep_released_at_its_end_event`**,
            # which is the first row anywhere to mint a capability naming the
            # compute handler **explicitly** — every other compute row rides
            # the connection grant's `*`, so a published pattern that no
            # grant could name had nothing to fail against. The reference
            # implementation registers the bare form only, so its own rows
            # could not see it either.
            #
            # No handler scope in this tree names `system/compute/*` (the
            # three that look like it are `resources` scopes), so the exact
            # registration adds coverage and removes none.
            if "system/compute" not in patterns:
                self._state.handlers.append(
                    _HandlerConfig(
                        pattern="system/compute",
                        handler=compute_ext.handler(),
                        priority=104,  # above the glob, so the ops resolve here
                        name="compute-ops",
                    )
                )
            extension_types = {type(e.extension) for e in self._state.extensions}
            if ComputeExtension not in extension_types:
                self._state.extensions.append(_ExtensionConfig(compute_ext))
        return self

    def with_root_tracker(self) -> PeerBuilder:
        """Register the trie root tracker extension (EXTENSION-TREE v3.8 §3.4).

        Watches `system/tree/tracking-config/*` for tracked prefixes and
        keeps `system/tree/root/{prefix}` in sync with the trie root for
        each enabled prefix. No handler operations — tracking configs are
        written via the standard tree `put` operation.

        Position 6 in SYSTEM-COMPOSITION emit ordering — registered after
        history (104) so summaries reflect settled derived state.

        Requires the entity-handlers package to be installed.

        Returns:
            Self for method chaining.
        """
        from entity_handlers.root_tracker import RootTrackerExtension

        extension_types = {type(e.extension) for e in self._state.extensions}
        if RootTrackerExtension not in extension_types:
            self._state.extensions.append(_ExtensionConfig(RootTrackerExtension()))
        return self

    def with_auto_version_extension(self) -> PeerBuilder:
        """Register the auto-version extension (position 7).

        Per-write auto-versioning per PROPOSAL-REVISION-AUTO-VERSION-FIX.
        For each tree write to a path under a tracked prefix (with
        `auto_version: true` revision config) and not matching the config's
        `exclude`, produces one `system/revision/entry` and advances
        `system/revision/head/{prefix}`.

        MUST be registered AFTER with_root_tracker() (position 6 produces
        the tracked root this extension reads) and BEFORE
        with_subscription_extension() (position 8 observes settled head).

        Requires the entity-handlers package to be installed.

        Returns:
            Self for method chaining.
        """
        from entity_handlers.auto_version import AutoVersionExtension

        extension_types = {type(e.extension) for e in self._state.extensions}
        if AutoVersionExtension not in extension_types:
            self._state.extensions.append(_ExtensionConfig(AutoVersionExtension()))
        return self

    def with_subscription_extension(self) -> PeerBuilder:
        """Add the subscription extension for notification delivery.

        The subscription extension monitors tree changes and delivers
        notifications to subscribed callbacks. This is required for
        a peer to actually send notifications (not just receive them).

        Requires the entity-handlers package to be installed.

        Returns:
            Self for method chaining.
        """
        from entity_handlers import SubscriptionExtension

        # Check if extension already added
        extension_types = {type(e.extension) for e in self._state.extensions}
        if SubscriptionExtension not in extension_types:
            self._state.extensions.append(_ExtensionConfig(SubscriptionExtension()))
        return self

    def with_network_handler(self) -> PeerBuilder:
        """Register the system/network handler (EXTENSION-NETWORK §3–§4,
        Amendment 12 rung 3).

        `maintain-peer` / `release-peer` / `status` / `close` plus the
        internal `reconnect` / `restore-subscriptions` operations the §4.1
        reconnect lifecycle continuation graph dispatches (§A5: advertised).
        The handler composes on the §A3 liveness floor (status transition
        writes + §5.4 keepalive, ambient in entity-core) and needs the
        peer's connect/evict seams plus retry-timer state, so it ships as a
        NetworkExtension exposing the handler.

        For the graph to actually run, the peer also needs the inbox,
        continuation, and subscription handlers + the subscription
        extension (`with_all_handlers()` wires everything).

        Requires the entity-handlers package to be installed.

        Returns:
            Self for method chaining.
        """
        from entity_handlers.network import (
            NETWORK_HANDLER_PATTERN,
            NetworkExtension,
        )

        patterns = {h.pattern for h in self._state.handlers}
        if NETWORK_HANDLER_PATTERN in patterns:
            return self
        extension = NetworkExtension()
        self._state.handlers.append(
            _HandlerConfig(
                pattern=NETWORK_HANDLER_PATTERN,
                handler=extension.handler,
                priority=118,  # Owns system/network; wins over system/* (100).
                name="network",
            )
        )
        self._state.extensions.append(_ExtensionConfig(extension))
        return self

    def with_signaling_node_handler(
        self,
        *,
        endpoint: str = "",
        ttl_seconds: int | None = None,
        max_blob_bytes: int | None = None,
        max_bucket_blobs: int | None = None,
        lobby_constant: str | None = None,
        reflection_endpoints: Iterable[str] | None = None,
    ) -> PeerBuilder:
        """Register the `system/signaling` rendezvous node (EXTENSION-SIGNALING
        §4/§5) — `offer` / `collect` / `advertise`.

        §2.1 makes this role OPTIONAL and the client role the conformance
        surface; a peer without it answers 404 on `advertise`, which is
        conformant. It is built here because §2.1 also names the cost of
        declining: *"underspecification stays invisible — one implementation
        cannot disagree with itself."*

        **Deliberately NOT in `with_all_handlers()`** — a peer is a signaling
        *client* by default and only a deployed introducer serves, which is
        also Go's posture (`entity-peer -signaling-node`, off by default).
        Serving means accepting opaque blobs at arbitrary keys from anyone the
        peer's grant policy admits, so it is an operator's call, not a default.
        The caller's grant must then cover
        `system/signaling:{offer,collect,advertise}` (`--open-access` or a seed
        policy) or `advertise` answers 403.

        `endpoint` defaults to wherever the peer actually listens, resolved at
        `build()`/start. Weights in §3.1.1 are computed over the advertised
        bytes exactly as published, so the value is never normalized after.

        The buckets are in-memory: a bucket is ephemeral and TTL-reaped, and
        the peers that deposited into it have long since retried or given up by
        the time a restart matters.

        `reflection_endpoints` (§4.5.1, added v1.1) publishes this node's **own**
        §9.3 STUN listener(s) in `advertise`, each an RFC 7064 `stun:`/`stuns:`
        URI — set it **only if this deployment actually serves reflection** (the
        reference deployment co-locates the reflector on the signaling VM).
        Never another node's: a directory of third-party reflectors is
        `EXTENSION-REGISTRY` §3b's job. Each URI is validated here and emitted
        verbatim, so a malformed one raises at build time rather than reaching a
        browser's `RTCIceServer.urls`, where it throws instead of degrading.
        Omitted (the default) advertises no reflection.

        Requires the entity-handlers package to be installed.

        Returns:
            Self for method chaining.
        """
        from entity_handlers.signaling.constants import PATTERN as SIGNALING_PATTERN
        from entity_handlers.signaling.node import (
            DEFAULT_MAX_BLOB_BYTES,
            DEFAULT_MAX_BUCKET_BLOBS,
            DEFAULT_TTL_SECONDS,
            SignalingNodeExtension,
        )

        patterns = {h.pattern for h in self._state.handlers}
        if SIGNALING_PATTERN in patterns:
            return self
        extension = SignalingNodeExtension(
            endpoint=endpoint,
            ttl_seconds=DEFAULT_TTL_SECONDS if ttl_seconds is None else ttl_seconds,
            max_blob_bytes=(
                DEFAULT_MAX_BLOB_BYTES if max_blob_bytes is None else max_blob_bytes
            ),
            max_bucket_blobs=(
                DEFAULT_MAX_BUCKET_BLOBS
                if max_bucket_blobs is None else max_bucket_blobs
            ),
            lobby_constant=lobby_constant,
            reflection_endpoints=reflection_endpoints,
        )
        self._state.handlers.append(
            _HandlerConfig(
                pattern=SIGNALING_PATTERN,
                handler=extension.handler,
                priority=118,  # Owns system/signaling; wins over system/* (100).
                name="signaling",
            )
        )
        self._state.extensions.append(_ExtensionConfig(extension))
        return self

    def with_substitute_handler(self) -> PeerBuilder:
        """Register the `http` storage-substitute handler (CDN corridor v1).

        Binds ``system/substitute/http`` at priority 101 — sibling slot
        to the content handler (102) since it's the per-type backend
        invoked by chain orchestrator dispatches via ``ctx.execute``.
        Other substitute backends (peer-to-peer, nix-cache, etc.)
        register at their own ``system/substitute/{type}`` patterns and
        compose freely.

        This is **Mechanism A** (inline HTTP GET + hash-verify); no
        BRIDGE-HTTP, no ``bridge-http-fetch`` cap on this path. See
        PROPOSAL-EXTENSION-STORAGE-SUBSTITUTE-HTTP.

        Per the storage-substitute cross-impl rulings: handler URI / `substitute_type` value
        renamed from `static-cdn` → `http` (the publisher's HTTP origin
        could be a bucket, nginx, or stdlib `http.server` — "CDN"
        under-named it).

        Requires the entity-handlers package to be installed.

        Returns:
            Self for method chaining.
        """
        from entity_handlers.substitute import (
            HTTP_HANDLER_PATTERN,
            http_substitute_handler,
        )

        patterns = {h.pattern for h in self._state.handlers}
        if HTTP_HANDLER_PATTERN not in patterns:
            self._state.handlers.append(
                _HandlerConfig(
                    pattern=HTTP_HANDLER_PATTERN,
                    handler=http_substitute_handler,
                    priority=101,
                    name="substitute-http",
                )
            )
        return self

    def with_all_handlers(self) -> PeerBuilder:
        """Register all standard handlers including v7.8 inbox and continuation.

        This is the "standard peer" configuration:
        - system/continuation handler (priority=112) - execution chaining
        - system/inbox handler (priority=110) - inbox delivery (v7.8)
        - system/subscription handler (priority=108) - subscription management
        - system/clock handler (priority=107) - clock operations (EXTENSION-CLOCK)
        - system/tree handler (priority=106) - tree operations
        - system/revision handler (priority=105) - version control (EXTENSION-REVISION v2.1)
        - system/* handler (priority=100) - peer introspection
        - * handler (priority=0) - fallback storage
        - SubscriptionExtension - notification delivery

        Requires the entity-handlers package to be installed.

        Returns:
            Self for method chaining.
        """
        return (
            self
            .with_default_handlers()
            .with_continuation_handler()
            .with_identity_handler()
            .with_role_handler()
            .with_role_extension()
            .with_inbox_handler()
            .with_query_handler()
            .with_subscription_handler()
            .with_clock_handler()
            .with_clock_extension()
            .with_revision_handler()
            .with_history_handler()
            .with_compute_handler()
            .with_type_handler()
            .with_content_handler()
            .with_substitute_handler()
            .with_local_files_handler()
            .with_registry_handler()
            .with_discovery_handler()
            .with_relay_handler()
            .with_network_handler()
            .with_root_tracker()
            .with_auto_version_extension()
            .with_subscription_extension()
        )

    def with_generic_storage(self, pattern: str) -> PeerBuilder:
        """Register generic storage handler at a specific pattern.

        Useful when you don't want the "*" fallback but need storage
        at a specific path.

        Requires the entity-handlers package to be installed.

        Args:
            pattern: Path pattern to register storage handler at.

        Returns:
            Self for method chaining.
        """
        from entity_handlers import storage_handler

        self._state.handlers.append(
            _HandlerConfig(
                pattern=pattern,
                handler=storage_handler,
                priority=0,
                name=f"storage({pattern})",
            )
        )
        return self

    def without_type_registration(self) -> PeerBuilder:
        """Disable automatic type registration.

        By default, built-in types are registered at system/types/*.
        Call this to skip type registration for a minimal peer.

        Returns:
            Self for method chaining.
        """
        self._state.register_types = False
        return self

    def with_extension(
        self,
        extension: Extension,
        max_scope: list[Grant] | None = None,
    ) -> PeerBuilder:
        """Add an extension to the peer.

        Extensions are initialized in order during build().

        Args:
            extension: The extension to add.
            max_scope: Optional list of grants defining max capabilities.
                If set, restricts what operations the extension can perform.

        Returns:
            Self for method chaining.
        """
        self._state.extensions.append(_ExtensionConfig(extension, max_scope))
        return self

    def with_remote_peer(
        self, peer_id: str, address: str, *,
        public_key: bytes | None = None,
    ) -> PeerBuilder:
        """Register a remote peer's TCP transport profile.

        The peer will be reachable via entity://{peer_id}/... URIs.
        Profile is stored at system/peer/transport/{peer_id_hex}/primary
        (V7 v7.64 §1.4 — hex of the remote peer's ``system/peer``
        content_hash). ``public_key`` is OPTIONAL for identity-multihash
        form PeerIDs (V7 v7.64 §1.5 ``hash_type = 0x00``) — derived
        locally from the Base58 PeerID; required only for SHA-256-form.
        """
        self._state.remotes.append(
            _RemoteConfig(
                peer_id=peer_id, address=address,
                public_key=public_key, transport="tcp",
            )
        )
        return self

    def with_remote_peer_http(
        self, peer_id: str, url: str, *,
        public_key: bytes | None = None,
    ) -> PeerBuilder:
        """Register a remote peer's HTTP transport profile.

        Profile is stored at system/peer/transport/{peer_id_hex}/primary-http
        — distinct from the TCP `primary` slot so both transports can be
        advertised for one peer without overwriting each other (G1).
        ``public_key`` is OPTIONAL for identity-multihash form PeerIDs;
        required for SHA-256-form (V7 v7.64 §1.5).
        """
        self._state.remotes.append(
            _RemoteConfig(
                peer_id=peer_id, address=url,
                public_key=public_key, transport="http",
            )
        )
        return self

    def build(self) -> Peer:
        """Build the configured peer.

        Raises:
            ValueError: If keypair is not set.

        Returns:
            Configured Peer instance.
        """
        if self._state.keypair is None:
            raise ValueError("Keypair is required. Call with_keypair() before build().")

        # Import here to avoid circular imports
        from entity_core.peer.peer import Peer

        peer = Peer._from_builder(self._state)
        # The late binding the two declared seams need: a handler built
        # while this builder ran has to reach the peer the builder then
        # made. Set unconditionally, so a future seam does not have to
        # discover that it was only set under one opt-in.
        self._peer = peer
        return peer
