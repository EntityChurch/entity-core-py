"""G4-a (h) — every listed signer is tested, threshold met or not (`-41-B` G4).

Arch `-30-n` §1 item 6: M4's K-of-N loop ``break``s once ``threshold``
signatures verify, so a format test made only where a signer is looked up
refuses a root whose `0x02` signer is listed FIRST and admits the same root
with it listed LAST — one input, two answers, chosen by list order. go
measured exactly that here at `84f975b` (go `-30-n` §3: first → `400`, last →
`200`). `signers` sits inside the root its issuers signed, so nobody who can
only add to `included` can add one, and refusing it denies no honest request.

Revert by moving the `_address_refusal` call in `verify_capability_chain`'s
multi-sig arm back inside the counting loop: the ``last`` arm goes red.
"""

from __future__ import annotations

from typing import Any

import pytest

from entity_core.capability.delegation import (
    find_signatures_by_signer,
    verify_capability_chain,
)
from entity_core.capability.token import CapabilityToken, Grant, MultiGranter
from entity_core.crypto.identity import Keypair
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.utils.ecf import compute_ecf_hash

UNRUN = b"\x02" + b"\xab" * 64  # 0x02 is Reserved: every peer refuses it (§1.2)


def _peer() -> tuple[Keypair, dict[str, Any], bytes]:
    kp = Keypair.generate()
    identity = create_identity_entity(kp).to_dict(include_hash=True)
    return kp, identity, identity["content_hash"]


def _verify(position: str | None):
    """A 2-of-N root signed by `local` and `b`; *position* places an unrun signer."""
    local, local_id, lh = _peer()
    b, b_id, bh = _peer()
    signers = [lh, bh]
    if position == "first":
        signers = [UNRUN, *signers]
    elif position == "last":
        signers = [*signers, UNRUN]
    token = CapabilityToken(
        grants=[Grant.create(handlers=["*"], resources=["*"], operations=["*"])],
        granter=MultiGranter(signers=signers, threshold=2).to_dict(),
        grantee=lh,
        created_at=1_700_000_000_000,
    )
    entity = token.to_entity()
    cap = {**entity, "content_hash": compute_ecf_hash({"type": entity["type"], "data": entity["data"]})}
    sigs = [
        create_signature_entity(kp, target_hash=cap["content_hash"], signer_identity_hash=h).to_dict(
            include_hash=True,
        )
        for kp, h in ((local, lh), (b, bh))
    ]
    included = [local_id, b_id, cap, *sigs]
    by_hash = {bytes(e["content_hash"]): e for e in included}
    return verify_capability_chain(
        cap,
        lambda h: by_hash.get(bytes(h)),
        lambda t, s: find_signatures_by_signer(t, s, included),
        local.peer_id,
        local_identity_hash=lh,
        holds_issuance_record=None,
    )


def test_control_the_threshold_is_met_with_no_unrun_signer() -> None:
    result = _verify(None)
    assert result.valid, result.error


@pytest.mark.parametrize("position", ["first", "last"])
def test_an_unrun_format_signer_is_400_wherever_it_is_listed(position: str) -> None:
    result = _verify(position)
    assert not result.valid, f"{position}: admitted with an unrun-format signer listed"
    assert result.error_code == "unsupported_content_hash_format", (position, result.error)
