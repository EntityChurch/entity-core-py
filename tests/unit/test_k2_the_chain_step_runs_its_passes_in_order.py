"""Core ``-K`` K2: ``verify_capability_chain`` runs §5.5's passes in order.

After collection and the ``minted_under`` test:

1. over every link, the structural tests — the type, M3, a pattern that
   canonicalizes to ``NEVER_MATCH`` → ``403 capability_denied``;
2. over every link, the format of every address it carries — a single-sig
   granter, every listed signer, the grantee → ``400
   unsupported_content_hash_format``;
3. the root's trust;
4. link by link from the leaf: signature (the granter first), grantee,
   validity, delegation.

go had two wrong shapes (``-08-m`` §2): a structural test inside the per-link
loop, and the root's trust run at the root's own step after the other links'
tests. py had a third: a grantee-resolution pass over every link ahead of
M3 and of every granter lookup, so an interior granter that does not resolve
answered its parent's ``401 unresolvable_grantee`` (arch ``-08-r`` §3).

These rows drive the walk directly, with validity judged inside it
(``defer_validity`` off), which is the one configuration where a per-link
test can carry a code of its own ahead of the root's trust. The wire rows are
``tests/integration/test_k_caveat_carrier_and_chain_passes.py``.
"""

from __future__ import annotations

import time
from typing import Any

from entity_core.capability.delegation import verify_capability_chain
from entity_core.crypto.identity import Keypair
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity

TOKEN = "system/capability/token"
ALL = [{
    "handlers": {"include": ["*"]},
    "resources": {"include": ["/*/*"]},
    "operations": {"include": ["*"]},
}]
#: A 33-byte address under format ``0x02``, which no peer runs (§1.2).
UNRUN = b"\x02" + b"\x5a" * 32
#: A well-formed `0x00` address that names nothing anyone carries.
ABSENT = b"\x00" + b"\x77" * 32


def _now() -> int:
    return int(time.time() * 1000)


class _World:
    def __init__(self) -> None:
        self.local = Keypair.generate()
        self.entities: dict[bytes, dict[str, Any]] = {}
        self.sigs: list[dict[str, Any]] = []

    def ident(self, kp: Keypair) -> bytes:
        ent = create_identity_entity(kp).to_dict(include_hash=True)
        self.entities[ent["content_hash"]] = ent
        return ent["content_hash"]

    def token(self, granter: Any, grantee: bytes, **extra: Any) -> dict[str, Any]:
        data = {"grants": ALL, "granter": granter, "grantee": grantee,
                "created_at": _now() - 60_000, **extra}
        ent = Entity(type=TOKEN, data=data).to_dict(include_hash=True)
        self.entities[ent["content_hash"]] = ent
        return ent

    def sign(self, kp: Keypair, ent: dict[str, Any]) -> None:
        signer = create_identity_entity(kp).compute_hash()
        self.sigs.append(
            create_signature_entity(kp, ent["content_hash"], signer).to_dict(),
        )

    def verify(self, leaf: dict[str, Any]):
        def find(target: bytes, signer: bytes) -> list[dict[str, Any]]:
            return [
                s for s in self.sigs
                if bytes(s["data"]["target"]) == bytes(target)
                and bytes(s["data"]["signer"]) == bytes(signer)
            ]

        return verify_capability_chain(
            leaf, lambda h: self.entities.get(bytes(h)) if h else None, find,
            self.local.peer_id, holds_issuance_record=None,
        )


def test_the_roots_trust_precedes_a_link_validity_verdict() -> None:
    """go's second K2 shape. A signed, expired leaf under a root a stranger
    signed: pass 3 refuses first, ``403 capability_denied`` (no subcode),
    not the leaf's ``capability_expired``."""
    w = _World()
    stranger, g, c = Keypair.generate(), Keypair.generate(), Keypair.generate()
    s_h, g_h, c_h = w.ident(stranger), w.ident(g), w.ident(c)
    root = w.token(s_h, g_h)
    leaf = w.token(g_h, c_h, parent=root["content_hash"],
                   expires_at=_now() - 3_600_000)
    w.sign(stranger, root)
    w.sign(g, leaf)

    result = w.verify(leaf)
    assert not result.valid
    assert result.error_code is None, (result.error_code, result.error)
    assert "local peer" in (result.error or ""), result.error


def test_the_structural_pass_precedes_the_format_pass() -> None:
    """CHAIN-PASS-1 at the walk: an M3 root (``threshold: 1``) and a leaf
    granter under an unrun format. Neither link is signed."""
    w = _World()
    c_h = w.ident(Keypair.generate())
    l_h = w.ident(w.local)
    root = w.token({"signers": [l_h, c_h], "threshold": 1}, UNRUN)
    leaf = w.token(UNRUN, c_h, parent=root["content_hash"])

    result = w.verify(leaf)
    assert not result.valid
    assert result.error_code is None, (result.error_code, result.error)

    w2 = _World()
    c2 = w2.ident(Keypair.generate())
    l2 = w2.ident(w2.local)
    root2 = w2.token({"signers": [l2, c2], "threshold": 2}, UNRUN)
    leaf2 = w2.token(UNRUN, c2, parent=root2["content_hash"])
    control = w2.verify(leaf2)
    assert control.error_code == "unsupported_content_hash_format", control


def test_the_structural_pass_precedes_an_unresolvable_grantee() -> None:
    """M3 is structural: it is not reached after a grantee lookup. An M3
    root whose grantee names nothing carried is ``403``, not ``401``."""
    w = _World()
    c_h = w.ident(Keypair.generate())
    l_h = w.ident(w.local)
    root = w.token({"signers": [l_h, c_h], "threshold": 1}, ABSENT)
    leaf = w.token(ABSENT, c_h, parent=root["content_hash"])

    result = w.verify(leaf)
    assert not result.valid
    assert result.error_code is None, (result.error_code, result.error)


def test_a_never_match_pattern_on_the_root_precedes_the_format_pass() -> None:
    w = _World()
    c_h = w.ident(Keypair.generate())
    l_h = w.ident(w.local)
    root = w.token(l_h, UNRUN, grants=[{
        "handlers": {"include": ["*"]},
        "resources": {"include": ["/*/*"], "exclude": ["../escape"]},
        "operations": {"include": ["*"]},
    }])
    leaf = w.token(UNRUN, c_h, parent=root["content_hash"])

    result = w.verify(leaf)
    assert not result.valid
    assert result.error_code not in (
        "unsupported_content_hash_format", "unresolvable_grantee",
    ), (result.error_code, result.error)


def test_the_format_pass_precedes_the_roots_trust() -> None:
    """Pass 2 before pass 3: an untrusted root over a leaf whose granter is
    under an unrun format answers the format's ``400``."""
    w = _World()
    stranger = Keypair.generate()
    s_h, c_h = w.ident(stranger), w.ident(Keypair.generate())
    root = w.token(s_h, UNRUN)
    leaf = w.token(UNRUN, c_h, parent=root["content_hash"])

    assert w.verify(leaf).error_code == "unsupported_content_hash_format"


def test_an_interior_granter_that_does_not_resolve_is_403() -> None:
    """arch ``-08-r`` §3: granter before grantee, link by link from the leaf,
    so the interior link's missing granter is its signature step's ``403``
    and never its parent's ``401 unresolvable_grantee``."""
    w = _World()
    g, g2, c = Keypair.generate(), Keypair.generate(), Keypair.generate()
    l_h, g_h, c_h = w.ident(w.local), w.ident(g), w.ident(c)
    g2_h = create_identity_entity(g2).compute_hash()  # never carried
    root = w.token(l_h, g2_h)
    mid = w.token(g2_h, g_h, parent=root["content_hash"])
    leaf = w.token(g_h, c_h, parent=mid["content_hash"])
    w.sign(w.local, root)
    w.sign(g2, mid)
    w.sign(g, leaf)

    result = w.verify(leaf)
    assert not result.valid
    assert result.error_code is None, (result.error_code, result.error)


def test_control_the_same_chain_with_every_identity_carried_is_valid() -> None:
    """Without this, a walk that refused every three-link chain passes the
    row above."""
    w = _World()
    g, g2, c = Keypair.generate(), Keypair.generate(), Keypair.generate()
    l_h, g_h, c_h, g2_h = w.ident(w.local), w.ident(g), w.ident(c), w.ident(g2)
    root = w.token(l_h, g2_h)
    mid = w.token(g2_h, g_h, parent=root["content_hash"])
    leaf = w.token(g_h, c_h, parent=mid["content_hash"])
    w.sign(w.local, root)
    w.sign(g2, mid)
    w.sign(g, leaf)

    result = w.verify(leaf)
    assert result.valid, result.error
