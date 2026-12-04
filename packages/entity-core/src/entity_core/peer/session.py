"""Authenticated session state.

Represents the result of a successful connect handshake.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from entity_core.protocol.entity import Entity


@dataclass
class Session:
    """Authenticated session after successful connect handshake.

    Attributes:
        local_peer_id: This peer's ID.
        remote_peer_id: The other peer's ID.
        remote_public_key: The other peer's raw public key bytes.
        remote_identity_hash: Content hash of the remote peer's identity entity.
    """

    local_peer_id: str
    remote_peer_id: str
    remote_public_key: bytes
    remote_identity_hash: bytes = field(default=b"", repr=False)
    #: §3.13: *"`{session}` is the peer's local identifier for one
    #: session"* — so `system/connection/{peer_id}/{session}` is keyed by it
    #: and *"two peers MAY hold more than one session (§4.2)"* without one
    #: record overwriting the other.
    #:
    #: ⚠ **Locally generated, never read off the wire.** The spec says
    #: *local* identifier, and the alternative — deriving it from the
    #: channel's binding value so both ends pick the same name — would make
    #: a path name computable by anyone who watched the handshake, for a
    #: convenience (correlating two peers' records) that no rule asks for.
    session_id: str = field(default="")

    def __post_init__(self) -> None:  # noqa: D105 — see below
        if not self.session_id:
            import secrets

            self.session_id = secrets.token_hex(8)
        self._derive_identity_hash()

    def _derive_identity_hash(self) -> None:
        if not self.remote_identity_hash and self.remote_public_key:
            # V7 v7.65 §2: system/peer data = (public_key, key_type) only.
            # V7 v7.67 Phase 2 — the remote's key_type is decoded from its
            # peer_id so an Ed448 remote's identity hash matches what the
            # remote itself computes (key_type is in the hashable basis).
            from entity_core.crypto.identity import (
                KEY_TYPE_BYTE_TO_ENTITY_DATA,
                decode_peer_id,
            )

            key_type = "ed25519"
            try:
                kt_byte, _ht, _digest = decode_peer_id(self.remote_peer_id)
                key_type = KEY_TYPE_BYTE_TO_ENTITY_DATA.get(kt_byte, "ed25519")
            except Exception:
                pass
            # §4.5a item 1a — one constructor, floor-pinned.
            from entity_core.protocol.auth import create_peer_entity

            identity_entity = create_peer_entity(self.remote_public_key, key_type)
            self.remote_identity_hash = identity_entity.compute_hash()

    def remote_identity_entity(self) -> dict[str, Any] | None:
        """The peer's `system/peer`, rebuilt from what the handshake proved.

        **§3a's responder identity.** *"The session's peer for a response on a
        session; the request's `audience` for a response forwarded or delivered
        by `deliver_to`."* A caller verifying a response needs the key, and
        this is the one place that always has it: the handshake proved
        possession of `remote_public_key` (§4.6 step 2) and derived the
        `key_type` from the peer-id, so the pair is exactly what
        :meth:`_derive_identity_hash` already hashes.

        ⚠ **Not the `remote_identity` the dial lifted off the authenticate
        response.** That field is the acceptor's entity *verbatim*, which is
        what the §6.5 (b) mint needs — and it is `None` whenever no capability
        was granted, which is a legitimate establishment. A response-verifying
        caller that read it would stop checking signatures on exactly those
        sessions, silently.
        """
        if not self.remote_public_key:
            return None
        from entity_core.crypto.identity import (
            KEY_TYPE_BYTE_TO_ENTITY_DATA,
            decode_peer_id,
        )
        from entity_core.protocol.auth import create_peer_entity

        key_type = "ed25519"
        try:
            kt_byte, _ht, _digest = decode_peer_id(self.remote_peer_id)
            key_type = KEY_TYPE_BYTE_TO_ENTITY_DATA.get(kt_byte, "ed25519")
        except Exception:
            pass
        return create_peer_entity(self.remote_public_key, key_type).to_dict(
            include_hash=True,
        )
