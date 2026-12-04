"""Entity Core Protocol types and messages.

This module exports all protocol message types used in Entity Core.
"""

from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import (
    Execute,
    ExecuteResponse,
    ResourceTarget,
    compute_content_hash,
)
from entity_core.protocol.bounds import Bounds
from entity_core.protocol.auth import (
    create_signature_entity,
)
from entity_core.protocol.framing import (
    send_envelope,
    recv_envelope,
)
from entity_core.protocol.delivery import (
    DeliverySpec,
    InboxDelivery,
    InboxNotification,
)
from entity_core.protocol.transport_ops import (
    ACTIVE_OPS,
    CONTENT_GET,
    EXECUTE,
    GET_CLASS_OPS,
    KNOWN_OPS,
    MANIFEST_GET,
    SUBSCRIBE_RESERVED,
    TREE_GET,
    is_active_op,
    is_known_op,
    validate_http_poll_ops,
    validate_live_ops,
    validate_supported_ops,
)

__all__ = [
    # Entity and Envelope
    "Entity",
    "Envelope",
    # Messages
    "Execute",
    "ExecuteResponse",
    "ResourceTarget",
    "compute_content_hash",
    # Bounds
    "Bounds",
    # Auth
    "create_signature_entity",
    # Framing
    "send_envelope",
    "recv_envelope",
    # Inbox
    "DeliverySpec",
    "InboxDelivery",
    "InboxNotification",
    # D-13 supported_ops vocabulary (EXTENSION-NETWORK §6.5)
    "EXECUTE",
    "TREE_GET",
    "CONTENT_GET",
    "MANIFEST_GET",
    "SUBSCRIBE_RESERVED",
    "ACTIVE_OPS",
    "GET_CLASS_OPS",
    "KNOWN_OPS",
    "is_active_op",
    "is_known_op",
    "validate_supported_ops",
    "validate_http_poll_ops",
    "validate_live_ops",
]
