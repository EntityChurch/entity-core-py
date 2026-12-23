"""Core `-E` E6 — a link's validity is decided in one order.

> *"§5.5 *Validity* decides a link in this order `[MUST]`: a `created_at`
> later than `now + S` is `capability_not_yet_valid`, whatever its
> `not_before`; then an empty interval (`start ≥ end`) is
> `capability_expired`; then below `start − S` is `capability_not_yet_valid`;
> then at or past `end + S` is `capability_expired`."*

⛔ **The `created_at` test ran LAST here**, after `temporal_validity`'s
interval verdict, so a future-dated link whose interval was empty or already
over answered `capability_expired`. go had the same order
(`CapabilityValidity`, fixed in its `841dd826`). Each row below is an input
that fails two tests, because only those tell an order from another.
"""

from __future__ import annotations

from typing import Any

import pytest

from entity_core.capability.delegation import (
    find_signatures_by_signer,
    verify_capability_chain,
)
from entity_core.capability.temporal import DEFAULT_SKEW_MS
from entity_core.capability.token import CapabilityToken, Grant
from entity_core.crypto.identity import Keypair
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.utils.ecf import compute_ecf_hash

NOW = 1_800_000_000_000
S = DEFAULT_SKEW_MS
HOUR = 3_600_000


def _walk(**bounds: int) -> tuple[bool, str | None]:
    """A self-rooted token with ``bounds``, walked at ``NOW``."""
    kp = Keypair.generate()
    identity = create_identity_entity(kp).to_dict(include_hash=True)
    ih = identity["content_hash"]
    token = CapabilityToken(
        grants=[Grant.create(handlers=["*"], resources=["*"], operations=["*"])],
        granter=ih,
        grantee=ih,
        **bounds,
    ).to_entity()
    cap = dict(token)
    cap["content_hash"] = compute_ecf_hash({"type": cap["type"], "data": cap["data"]})
    sig = create_signature_entity(
        kp, target_hash=cap["content_hash"], signer_identity_hash=ih,
    ).to_dict(include_hash=True)
    included: list[dict[str, Any]] = [identity, cap, sig]
    by_hash = {bytes(e["content_hash"]): e for e in included}
    result = verify_capability_chain(
        cap,
        lambda h: by_hash.get(bytes(h)),
        lambda t, s: find_signatures_by_signer(t, s, included),
        kp.peer_id,
        now=NOW,
        holds_issuance_record=None,
    )
    return result.valid, result.error_code


@pytest.mark.parametrize(
    ("bounds", "code"),
    [
        # 1 before 2: future-dated AND empty.
        (
            {"created_at": NOW + 2 * S, "expires_at": NOW + 2 * S},
            "capability_not_yet_valid",
        ),
        # 1 before 4: future-dated AND its interval already over.
        (
            {"created_at": NOW + 2 * S, "not_before": NOW - 2 * HOUR,
             "expires_at": NOW - HOUR},
            "capability_not_yet_valid",
        ),
        # 2 before 3: an empty interval that starts in the future (R9).
        (
            {"created_at": NOW, "not_before": NOW + HOUR, "expires_at": NOW + HOUR},
            "capability_expired",
        ),
        # 3 alone, and 4 alone: the controls.
        (
            {"created_at": NOW, "not_before": NOW + HOUR, "expires_at": NOW + 2 * HOUR},
            "capability_not_yet_valid",
        ),
        ({"created_at": NOW - 2 * HOUR, "expires_at": NOW - HOUR}, "capability_expired"),
    ],
    ids=["future+empty", "future+expired", "empty-future", "not-yet", "expired"],
)
def test_the_validity_order(bounds: dict[str, int], code: str) -> None:
    valid, error_code = _walk(**bounds)
    assert not valid
    assert error_code == code, (bounds, error_code)


def test_a_valid_link_passes() -> None:
    assert _walk(created_at=NOW, expires_at=NOW + HOUR) == (True, None)
