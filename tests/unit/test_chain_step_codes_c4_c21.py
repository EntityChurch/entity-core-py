"""`0.8.4.3`'s two chain-step codes (`-C` rows 4 and 21), as go relays them.

go `ROUTING-2026-12-06-a` §2 asks each core peer to check its chain step:

* **a link whose granter's signature does not verify** is the walker's
  unannotated DENY, **`403 capability_denied`** — py already answered so;
* **a signature that must verify under a key type this peer does not
  verify** — the request author's, or a link granter's — is **`400
  unsupported_key_type`** (§7.3, §1.5). ⛔ py answered `401
  authentication_failed` at the author and `403 capability_denied` at the
  link: no candidate verified because none could, and the refusal folded into
  the signature one.

`experimental-test` (`0xFE`) is the input: allocated, so it decodes, and
verified by nothing, because its verification is not stated.
"""

from __future__ import annotations

import os
from typing import Any

from entity_core.capability.delegation import (
    find_signatures_by_signer,
    verify_capability_chain,
)
from entity_core.capability.token import CapabilityToken, Grant
from entity_core.crypto.identity import Keypair
from entity_core.protocol.auth import (
    create_identity_entity,
    create_signature_entity,
    verify_request_integrity,
)
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import Execute
from entity_core.utils.ecf import compute_ecf_hash

NOW = 1_800_000_000_000


def _wire(entity_dict: dict[str, Any]) -> dict[str, Any]:
    out = dict(entity_dict)
    out["content_hash"] = compute_ecf_hash(
        {"type": entity_dict["type"], "data": entity_dict["data"]},
    )
    return out


def _unverifiable_identity() -> dict[str, Any]:
    return Entity(
        type="system/peer",
        data={"public_key": os.urandom(32), "key_type": "experimental-test"},
    ).to_dict(include_hash=True)


def _root(granter: bytes, grantee: bytes) -> dict[str, Any]:
    return _wire(CapabilityToken(
        grants=[Grant.create(handlers=["*"], resources=["*"], operations=["*"])],
        granter=granter,
        grantee=grantee,
        created_at=NOW,
    ).to_entity())


def _walk(cap: dict[str, Any], included: list[dict[str, Any]], local_peer_id: str):
    by_hash = {bytes(e["content_hash"]): e for e in included}
    return verify_capability_chain(
        cap,
        lambda h: by_hash.get(bytes(h)),
        lambda t, s: find_signatures_by_signer(t, s, included),
        local_peer_id,
        now=NOW,
        holds_issuance_record=None,
    )


def test_a_link_granter_under_an_unverifiable_key_type_is_400() -> None:
    """⚠ **The unverifiable granter is a LINK under a trusted root**, not the
    root. This row used a root granted by that identity, with no local peer,
    and so measured the signature step ahead of the root's trust. Core `-K`
    K2 runs the root's trust (§5.5 pass 3) before the per-link loop, so that
    input now answers the root's `403`: a root this peer did not grant is
    refused before any link's signature is read."""
    local = Keypair.generate()
    local_ident = create_identity_entity(local).to_dict(include_hash=True)
    lh = local_ident["content_hash"]
    identity = _unverifiable_identity()
    ih = identity["content_hash"]
    root = _root(lh, ih)
    root_sig = create_signature_entity(
        local, target_hash=root["content_hash"], signer_identity_hash=lh,
    ).to_dict(include_hash=True)
    leaf = _wire(CapabilityToken(
        grants=[Grant.create(handlers=["*"], resources=["*"], operations=["*"])],
        granter=ih,
        grantee=ih,
        parent=root["content_hash"],
        created_at=NOW,
    ).to_entity())
    sig = Entity(
        type="system/signature",
        data={"target": leaf["content_hash"], "signer": ih, "signature": os.urandom(64)},
    ).to_dict(include_hash=True)
    result = _walk(
        leaf, [local_ident, identity, root, root_sig, leaf, sig], local.peer_id,
    )
    assert not result.valid
    assert result.error_code == "unsupported_key_type", result.error


def test_a_root_granted_by_an_unverifiable_key_type_is_the_roots_403() -> None:
    """The input the row above used to be: the root's trust answers first
    (`-K` K2), `403 capability_denied`, no subcode."""
    identity = _unverifiable_identity()
    ih = identity["content_hash"]
    cap = _root(ih, ih)
    sig = Entity(
        type="system/signature",
        data={"target": cap["content_hash"], "signer": ih, "signature": os.urandom(64)},
    ).to_dict(include_hash=True)
    result = _walk(cap, [identity, cap, sig], "")
    assert not result.valid
    assert result.error_code is None, (result.error_code, result.error)


def test_a_link_signature_that_does_not_verify_is_the_unannotated_deny() -> None:
    """`403 capability_denied` at the dispatcher: no `error_code`."""
    kp = Keypair.generate()
    identity = create_identity_entity(kp).to_dict(include_hash=True)
    ih = identity["content_hash"]
    cap = _root(ih, ih)
    forged = Entity(
        type="system/signature",
        data={"target": cap["content_hash"], "signer": ih, "signature": os.urandom(64)},
    ).to_dict(include_hash=True)
    result = _walk(cap, [identity, cap, forged], kp.peer_id)
    assert not result.valid
    assert result.error_code is None, (result.error_code, result.error)


def test_a_request_author_under_an_unverifiable_key_type_is_400() -> None:
    identity = _unverifiable_identity()
    ih = identity["content_hash"]
    cap = _root(ih, ih)
    execute = Execute(
        request_id="c21",
        uri="system/tree",
        operation="get",
        params={},
        author=ih,
        capability=cap["content_hash"],
    )
    root = execute.to_entity()
    sig = Entity(
        type="system/signature",
        data={"target": root["content_hash"], "signer": ih, "signature": os.urandom(64)},
    ).to_dict(include_hash=True)
    envelope = Envelope(root=root, included=[identity, cap, sig])
    result = verify_request_integrity(envelope, now=NOW, holds_issuance_record=None)
    assert not result.valid
    assert result.error_code == "unsupported_key_type", (result.error_code, result.error)


def test_the_control_request_still_authenticates() -> None:
    """An honest ed25519 author passes the new check untouched."""
    from entity_core.protocol.auth import create_authenticated_request

    kp = Keypair.generate()
    identity = create_identity_entity(kp).to_dict(include_hash=True)
    ih = identity["content_hash"]
    cap = _root(ih, ih)
    cap_sig = create_signature_entity(
        kp, target_hash=cap["content_hash"], signer_identity_hash=ih,
    ).to_dict(include_hash=True)
    execute = Execute(
        request_id="c21-control", uri=f"entity://{kp.peer_id}/system/tree",
        operation="get", params={}, audience=kp.peer_id,
    )
    envelope = create_authenticated_request(
        kp, execute, cap, [cap_sig], audience=kp.peer_id,
    ).to_envelope()
    result = verify_request_integrity(
        envelope, now=NOW, local_peer_id=kp.peer_id, holds_issuance_record=None,
    )
    assert result.error_code != "unsupported_key_type", result.error
