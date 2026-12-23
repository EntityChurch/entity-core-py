"""Core `-L` L2 — a key the peer cannot verify, at the chain step (§6's rows).

`PROPOSAL-POST-0.8.4-L` L2: *"An identity whose `key_type` the peer does not
verify (§7.3) is refused `400 unsupported_key_type` wherever a verdict rests
on verifying it alone: the request's `author` … and a single-sig `granter`
(§5.5, the link's signature test). **In a multi-granter, a signer whose
`key_type` the peer does not verify is not counted**, as a signer whose
identity is not carried is not; a threshold left unmet is `403
capability_denied` as today."*

This peer already answered all three (go measured KEYTYPE-AUTHOR-1,
-GRANTER-1 and -MULTI-1 passing). The arms:

* author — `verify_request_integrity`'s `key_type_unverifiable(identity_dict)`
  (`protocol/auth.py`), on the wire in
  `tests/integration/test_l1_a_params_the_peer_cannot_hash.py::TestKeytypeAuthor1`;
* single-sig granter — `verify_capability_chain` pass 4's
  `key_type_unverifiable(granter_identity)` (`capability/delegation.py`);
* multi-granter — the same pass's K-of-N loop, where
  `_verify_signer_signed_target` fails closed on a key type with no verifier
  (`verify_for_key_type` raises, caught) and the loop keeps counting.

`tests/unit/test_chain_step_codes_c4_c21.py` pins the first two under
`experimental-test`. These rows are §6's, under the input §6 names
(ML-DSA-65, *"verified nowhere"*, §7.3), each with §6's control.
"""

from __future__ import annotations

import os
from typing import Any

import pytest

from entity_core.capability.delegation import (
    find_signatures_by_signer,
    verify_capability_chain,
)
from entity_core.capability.token import CapabilityToken, MultiGranter
from entity_core.crypto.identity import Keypair
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.utils.ecf import compute_ecf_hash

NOW = 1_800_000_000_000

#: §6: *"ML-DSA-65 is one at every peer (§7.3)"*; `experimental-test` is
#: allocated and verified by nothing here either.
UNVERIFIED_KEY_TYPES = {
    "ml-dsa-65": (1952, 3309),
    "experimental-test": (64, 64),
}


def _wire(entity_dict: dict[str, Any]) -> dict[str, Any]:
    out = dict(entity_dict)
    out["content_hash"] = compute_ecf_hash(
        {"type": entity_dict["type"], "data": entity_dict["data"]},
    )
    return out


#: Absolute resource patterns, so a child granting the same set is covered by
#: its parent (`"*"` is relative and the delegation test refuses it).
ALL = [{
    "handlers": {"include": ["*"]},
    "resources": {"include": ["/*/*"]},
    "operations": {"include": ["*"]},
}]


def _token(granter: Any, grantee: bytes, parent: bytes | None = None) -> dict[str, Any]:
    data: dict[str, Any] = {
        "grants": ALL, "granter": granter, "grantee": grantee, "created_at": NOW,
    }
    if parent is not None:
        data["parent"] = parent
    return _wire({"type": CapabilityToken.TYPE, "data": data})


def _ed25519() -> tuple[Keypair, dict[str, Any], bytes]:
    kp = Keypair.generate()
    identity = create_identity_entity(kp).to_dict(include_hash=True)
    return kp, identity, identity["content_hash"]


def _unverified(key_type: str) -> tuple[dict[str, Any], bytes]:
    key_len, _sig_len = UNVERIFIED_KEY_TYPES[key_type]
    identity = Entity(
        type="system/peer",
        data={"public_key": os.urandom(key_len), "key_type": key_type},
    ).to_dict(include_hash=True)
    return identity, identity["content_hash"]


def _signed_under(key_type: str, target: bytes, signer: bytes) -> dict[str, Any]:
    """A signature of the key type's width that no peer can check (§7.3)."""
    _key_len, sig_len = UNVERIFIED_KEY_TYPES[key_type]
    return Entity(
        type="system/signature",
        data={"target": target, "signer": signer, "signature": os.urandom(sig_len)},
    ).to_dict(include_hash=True)


def _sign(kp: Keypair, target: bytes, signer: bytes) -> dict[str, Any]:
    return create_signature_entity(
        kp, target_hash=target, signer_identity_hash=signer,
    ).to_dict(include_hash=True)


def _walk(
    cap: dict[str, Any], included: list[dict[str, Any]], local_peer_id: str,
    **kwargs: Any,
):
    by_hash = {bytes(e["content_hash"]): e for e in included}
    return verify_capability_chain(
        cap,
        lambda h: by_hash.get(bytes(h)),
        lambda t, s: find_signatures_by_signer(t, s, included),
        local_peer_id,
        now=NOW,
        holds_issuance_record=None,
        **kwargs,
    )


class TestKeytypeGranter1:
    """A two-link chain whose delegating link's single-sig granter is under a
    key type the peer does not verify → `400 unsupported_key_type`."""

    @pytest.mark.parametrize("key_type", sorted(UNVERIFIED_KEY_TYPES))
    def test_the_delegating_links_granter_is_unsupported_key_type(self, key_type):
        local, local_id, lh = _ed25519()
        delegator, dh = _unverified(key_type)
        root = _token(lh, dh)
        leaf = _token(dh, dh, parent=root["content_hash"])
        included = [
            local_id, delegator, root, _sign(local, root["content_hash"], lh),
            leaf, _signed_under(key_type, leaf["content_hash"], dh),
        ]
        result = _walk(leaf, included, local.peer_id)
        assert not result.valid
        assert result.error_code == "unsupported_key_type", (
            key_type, result.error_code, result.error,
        )

    @pytest.mark.parametrize("key_type", [None, 5], ids=["absent", "uint"])
    def test_c_row_69_a_granter_naming_no_key_type_string_is_403(self, key_type):
        """Core `-C` Am. 9 row 69: a single-sig granter whose identity names
        no `key_type` string verifies nothing — the unannotated DENY, `403
        capability_denied` — never `400 unsupported_key_type`."""
        local, local_id, lh = _ed25519()
        data: dict[str, Any] = {"public_key": os.urandom(32)}
        if key_type is not None:
            data["key_type"] = key_type
        delegator = Entity(type="system/peer", data=data).to_dict(include_hash=True)
        dh = delegator["content_hash"]
        root = _token(lh, dh)
        leaf = _token(dh, dh, parent=root["content_hash"])
        included = [
            local_id, delegator, root, _sign(local, root["content_hash"], lh),
            leaf, _signed_under("experimental-test", leaf["content_hash"], dh),
        ]
        result = _walk(leaf, included, local.peer_id)
        assert not result.valid
        assert result.error_code is None, (result.error_code, result.error)

    def test_control_the_same_chain_under_ed25519_with_the_signature_tampered_is_403(self):
        """§6's control: the unannotated DENY, `403 capability_denied`."""
        local, local_id, lh = _ed25519()
        delegator_kp, delegator, dh = _ed25519()
        root = _token(lh, dh)
        leaf = _token(dh, dh, parent=root["content_hash"])
        tampered = _sign(delegator_kp, leaf["content_hash"], dh)
        signature = bytearray(tampered["data"]["signature"])
        signature[0] ^= 0x01
        tampered = Entity(
            type="system/signature",
            data={**tampered["data"], "signature": bytes(signature)},
        ).to_dict(include_hash=True)
        included = [
            local_id, delegator, root, _sign(local, root["content_hash"], lh),
            leaf, tampered,
        ]
        result = _walk(leaf, included, local.peer_id)
        assert not result.valid
        assert result.error_code is None, (result.error_code, result.error)

    def test_control_the_same_chain_signed_honestly_under_ed25519_is_admitted(self):
        """And the fixture is not refused for anything else."""
        local, local_id, lh = _ed25519()
        delegator_kp, delegator, dh = _ed25519()
        root = _token(lh, dh)
        leaf = _token(dh, dh, parent=root["content_hash"])
        included = [
            local_id, delegator, root, _sign(local, root["content_hash"], lh),
            leaf, _sign(delegator_kp, leaf["content_hash"], dh),
        ]
        result = _walk(leaf, included, local.peer_id)
        assert result.valid, result.error


class TestKeytypeMulti1:
    """A 2-of-3 multi-granter root co-signed by the peer and one Ed25519
    signer, the third signer's key type unverified here and LISTED FIRST →
    admitted. Not counted, and nothing refused for it (§5.5's loop)."""

    def _world(self, key_type: str):
        local, local_id, lh = _ed25519()
        b, b_id, bh = _ed25519()
        u_id, uh = _unverified(key_type)
        root = _token(
            MultiGranter(signers=[uh, lh, bh], threshold=2).to_dict(), lh,
        )
        signatures = {
            "local": _sign(local, root["content_hash"], lh),
            "b": _sign(b, root["content_hash"], bh),
            "u": _signed_under(key_type, root["content_hash"], uh),
        }
        return local, lh, root, [u_id, local_id, b_id, root], signatures

    @pytest.mark.parametrize("key_type", sorted(UNVERIFIED_KEY_TYPES))
    def test_an_unverifiable_signer_listed_first_is_not_counted_and_the_root_is_admitted(
        self, key_type,
    ):
        local, lh, root, entities, sigs = self._world(key_type)
        result = _walk(
            root, [*entities, sigs["u"], sigs["local"], sigs["b"]],
            local.peer_id, local_identity_hash=lh,
        )
        assert result.valid, (key_type, result.error_code, result.error)

    @pytest.mark.parametrize("key_type", sorted(UNVERIFIED_KEY_TYPES))
    def test_control_without_the_ed25519_signers_signature_it_is_403(self, key_type):
        """The uncounted signer cannot make up the count: `403`, no subcode —
        never `unsupported_key_type` (L2-d: whether it *would* have verified
        is the one thing the peer cannot know)."""
        local, lh, root, entities, sigs = self._world(key_type)
        result = _walk(
            root, [*entities, sigs["u"], sigs["local"]],
            local.peer_id, local_identity_hash=lh,
        )
        assert not result.valid
        assert result.error_code is None, (result.error_code, result.error)
        assert "threshold" in (result.error or "").lower(), result.error
