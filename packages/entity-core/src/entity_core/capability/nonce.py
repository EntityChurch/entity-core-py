"""The -K nonce: a token's identity of its own (core -K §3.4, §3.6).

``PROPOSAL-POST-0.8.3.33-K-LOSING-STATE-NEVER-WIDENS-AUTHORITY-A-ROOT-IS-HONORED-ONLY-WHILE-ITS-ISSUER-HOLDS-ITS-RECORD``
Amendments 2–4. A capability token is the hash of its fields, and ``created_at``
was the only field a minter varied — so a peer that lost its tree and re-minted
the same holder's root with the same fields reproduced the pre-restart bytes,
and the new record re-admitted the revoked root and every child delegated from
it (keystone F280). Every fix that read the clock imported a trust dependency
(a monotone time nobody can set back) the property does not need.

**The rule:** every token this peer mints at runtime — a root, or a child it
delegates itself — carries ``nonce``, 16 bytes from a CSPRNG ``[MUST]``. The
**minter** chooses it, never the request ``[MUST]``: a requester who could set
it could ask for a revoked token's bytes back. A configured grant the peer
re-derives at every start MAY omit it; it stays revoked while its marker is
kept, and its scope returns only by a configuration change.

Nothing verifies the nonce. Any comparison of two tokens' *terms* ignores it.
"""

from __future__ import annotations

import secrets
from typing import Any

#: §3.4: 16 bytes. 128 random bits make an accidental collision negligible.
NONCE_BYTES = 16

#: The token data member.
NONCE_FIELD = "nonce"


def draw_nonce() -> bytes:
    """A fresh nonce for a token this peer mints at runtime."""
    return secrets.token_bytes(NONCE_BYTES)


def terms_of(cap_data: dict[str, Any]) -> dict[str, Any]:
    """A token's terms: its data without the fields the minter varies freely
    (``created_at`` and ``nonce``), for "is this the same grant?" comparisons
    (-K Amendment 3)."""
    return {k: v for k, v in cap_data.items() if k not in ("created_at", NONCE_FIELD)}
