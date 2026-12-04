"""Entity structure and content addressing.

The Entity is the fundamental data unit in the Entity Core Protocol.
Each entity has a type and data, with optional URI.

V4 Changes:
- content_hash is bytes (algorithm byte + digest)
- refs field removed (V4 refless architecture)
- References are now embedded in data as system/hash values
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from entity_core.utils.ecf import (
    SUPPORTED_CONTENT_HASH_FORMATS,
    Hash,
    compute_ecf_hash,
    get_default_hash_algorithm,
    get_hash_algorithm,
    validate_hash,
)

# Top-level wire keys the Entity models explicitly; everything else is an
# unknown/forward-compat field preserved verbatim in `extra` (§1.8 #5).
_RESERVED_WIRE_KEYS = frozenset({"type", "data", "uri", "content_hash"})


@dataclass
class Entity:
    """The fundamental data unit in Entity Core.

    Attributes:
        type: What this entity IS (e.g., "file", "status").
        data: The JSON payload.
        uri: Optional location address.
        content_hash: The *validated* hash carried from the wire (§1.8).
            Set only for entities received over the wire (via
            ``from_wire_dict``, after the framing layer validated it);
            ``None`` for entities constructed locally. When set, it is
            trusted verbatim and MUST NOT be recomputed.
        extra: Unknown top-level fields preserved verbatim from the wire so
            they survive store + forward (§1.8 #5, forward-compat).

    Note: V4 uses refless architecture - references are embedded in data
    as system/hash values, not in a separate refs field.

    Entity fidelity (§1.8): a received entity is validated on receipt and
    then carried unchanged — its claimed hash and any unknown fields ride
    through store + forward without recompute or re-serialization. Do not
    mutate a received entity's ``data`` and then read ``compute_hash()`` —
    it intentionally returns the carried hash, not a fresh one.
    """

    type: str
    data: dict[str, Any]
    uri: str | None = None
    content_hash: Hash | None = field(default=None, compare=False)
    extra: dict[str, Any] = field(default_factory=dict, compare=False)
    # V7 v7.69 §4.5a — the content_hash_format to author this entity under.
    # ``None`` means "use the process-global default" (non-connection-bound
    # authoring). Connection-bound authoring sets this to the connection's
    # negotiated active format so a peer whose home default differs from the
    # negotiated value still authors uniformly on that connection. Ignored for
    # received entities (a carried ``content_hash`` is trusted verbatim, §1.8).
    hash_algorithm: int | None = field(default=None, compare=False)

    def __post_init__(self) -> None:
        """⭐ **§4.5a item 1a — a `system/peer` is pinned to the floor, here.**

        *"Every index keyed by a party … and every field naming one
        (`signer`, `revoked_by`) uses the `system/peer`'s content hash, which
        landed §4.5a item 1a pins to ECFv1-SHA-256 on every peer: the same
        bytes at every peer, under every format."* (S-7, rev 9)

        ⛔ **This was the SHA-384 gate's red, and go called it.** `create_peer_entity`
        pinned the format and **every other construction path did not** —
        `Entity.from_dict({"type": "system/peer", …})` leaves
        `hash_algorithm` as `None`, which resolves to the **process-global
        default**. On a SHA-384 build that is a 49-byte hash for an entity the
        spec pins at 33, and the symptoms were exactly the ones measured:
        four withdrawal records naming a different hash for the constituent
        (the `{signer}` path segment is a party hash) and three carried peer
        revocations not enforced (the `peer` field is a party hash, and the
        index they were looked up in was keyed under the wrong one).

        Revision 8 proposed a *rule* about which format a local party index
        uses; arch withdrew it at revision 9 as **its own error** (F-1,
        upheld), because landed §4.5a 1a already fixed the answer and the
        rule would have made the very miss it meant to close. The code defect
        was ours, under it.

        **One pin, in the constructor, so there is no second place to miss.**
        A carried `content_hash` is untouched: §1.8 says a received entity's
        hash is validated and then trusted, never recomputed, so
        `from_wire_dict` is unaffected by this and must be.
        """
        if (
            self.type == "system/peer"
            and self.hash_algorithm is None
            and self.content_hash is None
        ):
            from entity_core.utils.ecf import ALG_ECFV1_SHA256

            self.hash_algorithm = ALG_ECFV1_SHA256

    def compute_hash(self) -> Hash:
        """Return the content hash: algorithm byte + DIGEST(ECF({type, data})).

        Per §1.8: when a validated hash was carried from the wire
        (``content_hash`` is set), it is trusted and returned as-is — we
        MUST NOT recompute. Otherwise the hash is computed from
        ``{type, data}`` (uri and unknown fields are not part of the hash)
        under ``hash_algorithm`` (or the process-global default when unset).

        Returns:
            Hash as bytes (33 bytes for SHA-256, 49 for SHA-384).
        """
        if self.content_hash is not None:
            return self.content_hash
        algorithm = (
            self.hash_algorithm
            if self.hash_algorithm is not None
            else get_default_hash_algorithm()
        )
        hashable = {"type": self.type, "data": self.data}
        return compute_ecf_hash(hashable, algorithm)

    def to_dict(self, include_hash: bool = True) -> dict[str, Any]:
        """Convert to dictionary for serialization.

        Per I2 (ENTITY-CORE-PROTOCOL v7.11 §1.1): all entities carry
        content_hash. The default includes it. Pass include_hash=False
        only for internal representations that explicitly don't need it.

        For a received entity this reproduces the wire form: the carried
        hash and any preserved unknown top-level fields are re-emitted
        verbatim (§1.8 forward-original).

        Args:
            include_hash: Include content_hash field (default True per I2).

        Returns:
            Dictionary representation with content_hash included by default.
        """
        result: dict[str, Any] = {"type": self.type, "data": self.data}
        if include_hash:
            result["content_hash"] = self.compute_hash()
        if self.uri:
            result["uri"] = self.uri
        # Preserve unknown top-level fields verbatim (never clobber a
        # modeled key).
        for k, v in self.extra.items():
            result.setdefault(k, v)
        return result

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Entity:
        """Create an Entity from a dictionary, keeping the format it is in.

        A dict with no ``content_hash`` is authored here: the hash is computed
        on demand under ``hash_algorithm`` or the home default.

        ⛔ **A dict that carries a ``content_hash`` keeps it when that hash
        verifies under the format it declares** (§1.8 item 1: compute, compare,
        then trust). This constructor used to drop the hash, so every site that
        rebuilt a received entity re-addressed it under the HOME. On a SHA-384
        home with a SHA-256 session, a capability chain the caller carried was
        stored and looked up at an address the caller never used: a
        subscription's deliver token was "not held", a continuation's dispatch
        capability was "not held", and `delegate` returned its parent under a
        second hash that no signature targets. Every single-format run has
        home = active, so none of them could see it.

        A claimed hash that does not verify is ignored, never trusted, and the
        entity is authored here as before. A `system/peer` is never carried:
        item 1a pins it to the floor (``__post_init__``).

        Args:
            d: Dictionary with type, data, and optional uri and content_hash.

        Returns:
            An Entity instance.
        """
        entity = cls(
            type=d["type"],
            data=d["data"],
            uri=d.get("uri"),
        )
        claimed = d.get("content_hash")
        if (
            isinstance(claimed, (bytes, bytearray))
            and entity.content_hash is None
            and entity.type != "system/peer"
        ):
            claimed = bytes(claimed)
            try:
                validate_hash(claimed)
                algorithm = get_hash_algorithm(claimed)
            except ValueError:
                return entity
            if algorithm in SUPPORTED_CONTENT_HASH_FORMATS:
                computed = compute_ecf_hash(
                    {"type": entity.type, "data": entity.data}, algorithm,
                )
                if computed == claimed:
                    entity.content_hash = claimed
        return entity

    @classmethod
    def from_wire_dict(cls, d: dict[str, Any]) -> tuple["Entity", Hash]:
        """Create an Entity from a wire dict, carrying the claimed hash (§1.8).

        This is the *trust* half of §1.8 that pairs with receipt validation
        (``framing.validate_entity_hash``): the hash has already been
        verified against ``{type, data}`` upstream, so we carry it verbatim
        rather than recompute, and we preserve any unknown top-level fields
        so the entity stays byte-faithful through store + forward.

        Args:
            d: Dictionary with type, data, content_hash, and optional uri.

        Returns:
            Tuple of (Entity, claimed_hash).

        Raises:
            ValueError: If content_hash is missing or structurally invalid.
        """
        if "content_hash" not in d:
            raise ValueError("Wire entity must have content_hash")

        # Parse content_hash from wire format (raw bytes: algorithm + digest)
        raw_hash = d["content_hash"]
        if not isinstance(raw_hash, bytes):
            raise ValueError(f"Invalid content_hash format: {type(raw_hash)}")
        validate_hash(raw_hash)

        extra = {k: v for k, v in d.items() if k not in _RESERVED_WIRE_KEYS}
        entity = cls(
            type=d["type"],
            data=d["data"],
            uri=d.get("uri"),
            content_hash=raw_hash,
            extra=extra,
        )
        return entity, raw_hash
