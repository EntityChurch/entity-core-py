"""`system/validate/dispatch-outbound` sends a presented capability under the hash
it carried (§1.8 item 1).

C1 (the target at a SHA-384 home, the validator at the floor) drove
`t1_2_concurrent_reentry` to `403` on 8/8: the handler rebuilt the floor
`reentry_capability` and its signatures under the home, so the capability had a
second address no signature in the chain targets, and the outbound gate found no
target-minted credential. go's `615dde44` is the same site at go. Every
single-format run passes either way, which is why the row sets the home.
"""

from __future__ import annotations

from contextlib import contextmanager

import pytest

from entity_core.capability.grant import Grant, create_capability_token
from entity_core.crypto.identity import Keypair
from entity_core.protocol.auth import create_identity_entity
from entity_core.protocol.framing import HashValidationError
from entity_core.utils.ecf import (
    ALG_ECFV1_SHA256,
    ALG_ECFV1_SHA384,
    get_default_hash_algorithm,
    set_default_hash_algorithm,
)
from entity_handlers.conformance import _recanonicalize


@contextmanager
def _home(code: int):
    prev = get_default_hash_algorithm()
    set_default_hash_algorithm(code)
    try:
        yield
    finally:
        set_default_hash_algorithm(prev)


def _floor_triple():
    granter, grantee = Keypair.generate(), Keypair.generate()
    return create_capability_token(
        granter, create_identity_entity(grantee),
        [Grant.create(handlers=["system/validate/echo"], operations=["echo"], resources=["*"])],
        expires_in_ms=60_000, algorithm=ALG_ECFV1_SHA256,
    )


def test_a_floor_capability_keeps_its_hash_at_a_sha384_home() -> None:
    cap, granter, sig = _floor_triple()
    carried = [e.to_dict(include_hash=True) for e in (cap, granter, sig)]
    with _home(ALG_ECFV1_SHA384):
        kept = [_recanonicalize(d) for d in carried]
    assert [k["content_hash"] for k in kept] == [d["content_hash"] for d in carried]
    assert kept[0]["content_hash"][0] == ALG_ECFV1_SHA256
    # The signature still targets the capability it is carried with.
    assert kept[2]["data"]["target"] == kept[0]["content_hash"]


def test_a_carried_hash_that_does_not_verify_is_refused() -> None:
    cap, _granter, _sig = _floor_triple()
    forged = cap.to_dict(include_hash=True)
    forged["data"] = {**forged["data"], "grants": []}
    with pytest.raises(HashValidationError):
        _recanonicalize(forged)


def test_an_entity_with_no_hash_is_refused_never_authored() -> None:
    cap, _granter, _sig = _floor_triple()
    bare = {"type": cap.type, "data": cap.data}
    with pytest.raises(ValueError, match="no content_hash"):
        _recanonicalize(bare)
