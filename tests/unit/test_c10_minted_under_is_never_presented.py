"""C-10 — `parent` had two meanings, and the rename needed a refusal beside it.

> **Proposal B DRAFT 3, ruled.** *"`parent` keeps §5.5's meaning only. S-15's
> field is `minted_under`. **A presented capability that carries
> `minted_under` is refused `403 capability_denied`** (§5.2 step 3; one new
> row in §5.2a)."*

.. rubric:: Why the rename alone is a fail-OPEN, which is the whole row

Before C-10 one field carried two unrelated meanings: §5.5's chain link, and
S-15 rule 3's record of *the caller's token that authorized this mint*. A
handler grant carried the second. The collision happened to fail **closed**:
present a stored grant as a `deliver_token` and the walker chain-walked across
`parent`, found a token the grant does not attenuate, and refused linkage.

Rename the field and that accident is gone. The walker then sees **no link**,
so the grant is a **root** — and a handler grant is granted by this peer, to
this peer, signed by this peer. It verifies. The registering token is never
consulted. *The same change that makes rule 3 legible makes the credential
usable,* which is why arch ruled the rename and the refusal as one item and
why both halves are asserted here.

.. rubric:: Mutation-checked

* drop the ``minted_under`` loop in ``verify_capability_chain`` →
  :func:`test_a_stored_grant_presented_as_a_token_is_refused` goes green on a
  *valid* verdict, which is the fail-open above;
* narrow the loop to ``chain[0]`` →
  :func:`test_an_ancestor_carrying_minted_under_is_refused` fails. That is
  C-10's first reading (DRAFT 4): *"a stored grant reached as an ancestor is
  still presented."*
* the positive control, :func:`test_the_same_grant_without_minted_under_verifies`,
  is what makes the two rows above claims about ``minted_under`` rather than
  about a grant that never verified anyway.
"""

from __future__ import annotations

import time
from typing import Any

from entity_core.capability.delegation import verify_capability_chain
from entity_core.capability.grant import Grant
from entity_core.capability.grant_signing import build_signed_handler_grant
from entity_core.crypto.identity import Keypair
from entity_core.protocol.auth import create_identity_entity, create_signature_entity
from entity_core.protocol.entity import Entity

_WIDE = [Grant.create(handlers=["*"], operations=["*"], resources=["/*/*"])]


def _finders(included: dict[bytes, dict[str, Any]]):
    def lookup(h: bytes) -> dict[str, Any] | None:
        return included.get(bytes(h))

    def find_signatures_by_signer(
        target_hash: bytes, signer_hash: bytes,
    ) -> list[dict[str, Any]]:
        # F159 (§5.2 `signature_verifies`, 0.8.3.29): every candidate.
        out = []
        for entity in included.values():
            if entity.get("type") != "system/signature":
                continue
            data = entity.get("data") or {}
            if data.get("target") == target_hash and data.get("signer") == signer_hash:
                out.append(entity)
        return out

    return lookup, find_signatures_by_signer


def _world(minted_under: bytes | None):
    """A handler grant as `register` writes it, offered up as a capability.

    The grant is exactly what :func:`build_signed_handler_grant` produces, so
    the row is about the real artifact and not about a hand-shaped lookalike —
    granter and grantee are both this peer, and this peer signed it.
    """
    kp = Keypair.generate()
    identity = create_identity_entity(kp)
    grant, signature, _ = build_signed_handler_grant(
        kp,
        [g.to_dict() for g in _WIDE],
        expires_at=int(time.time() * 1000) + 3_600_000,
        minted_under=minted_under,
    )
    included = {
        identity.compute_hash(): identity.to_dict(include_hash=True),
        grant.compute_hash(): grant.to_dict(include_hash=True),
        signature.compute_hash(): signature.to_dict(include_hash=True),
    }
    return kp, identity, grant, included


def _registering_token(kp: Keypair, identity: Entity) -> Entity:
    """A token the registrant presented, as `minted_under` would name."""
    return Entity(
        type="system/capability/token",
        data={
            "grants": [g.to_dict() for g in _WIDE],
            "granter": identity.compute_hash(),
            "grantee": identity.compute_hash(),
            "created_at": int(time.time() * 1000) - 1_000,
        },
    )


def test_the_same_grant_without_minted_under_verifies() -> None:
    """The positive control, and it has to come first.

    A handler grant the peer minted for **itself** carries no `minted_under`
    (S-15: *"the peer's own acts … carry no `minted_under`"*), and nothing
    about presenting it is structurally wrong — it is a self-signed root. So
    it verifies, and every refusal below is attributable to the one field.
    """
    kp, identity, grant, included = _world(None)
    lookup, find_signatures = _finders(included)

    result = verify_capability_chain(
        grant.to_dict(include_hash=True),
        lookup,
        find_signatures,
        kp.peer_id,
        local_identity_hash=identity.compute_hash(), holds_issuance_record=None,
    )
    assert result.valid, (
        f"the control grant does not verify ({result.error!r}), so the rows "
        f"below would be measuring something other than `minted_under`"
    )


def test_a_stored_grant_presented_as_a_token_is_refused() -> None:
    """C-10's row: the same grant, with `minted_under`, is refused.

    ⚠ **The status is `403 capability_denied`, and that is the dispatcher's
    default arm** for a chain verdict carrying no more specific code — which
    is why this returns ``error_code is None`` rather than a string. A code of
    its own would put this refusal in the *re-authenticate* family, and
    nothing the caller can present makes a stored grant presentable.
    """
    kp, identity, grant, included = _world(b"\x00" + b"\xab" * 32)
    lookup, find_signatures = _finders(included)

    result = verify_capability_chain(
        grant.to_dict(include_hash=True),
        lookup,
        find_signatures,
        kp.peer_id,
        local_identity_hash=identity.compute_hash(), holds_issuance_record=None,
    )
    assert not result.valid, (
        "a stored handler grant verified as a presented capability: the "
        "rename left §5.5's accidental linkage failure behind and nothing "
        "replaced it (C-10)"
    )
    assert "minted_under" in (result.error or ""), result.error
    assert result.error_code is None, (
        f"error_code {result.error_code!r} routes this away from the "
        f"dispatcher's 403 `capability_denied` arm, which C-10 names"
    )


def test_an_ancestor_carrying_minted_under_is_refused() -> None:
    """Every link of the presented chain — C-10's first reading (DRAFT 4).

    > *"`Presented` means every link of the presented chain, not the leaf
    > alone: a stored grant reached as an ancestor is still presented, and
    > (b) says it never is."*

    A leaf-only check leaves the same credential usable one delegation
    deeper: delegate from the grant, present the child, and the walker reads
    the grant as an ancestor it never examines for the field.
    """
    kp = Keypair.generate()
    identity = create_identity_entity(kp)
    grant, grant_sig, _ = build_signed_handler_grant(
        kp,
        [g.to_dict() for g in _WIDE],
        expires_at=int(time.time() * 1000) + 3_600_000,
        minted_under=b"\x00" + b"\xab" * 32,
    )
    child = Entity(
        type="system/capability/token",
        data={
            "grants": [g.to_dict() for g in _WIDE],
            "granter": identity.compute_hash(),
            "grantee": identity.compute_hash(),
            "parent": grant.compute_hash(),
            "created_at": int(time.time() * 1000) - 1_000,
            # ⚠ **Attenuated, deliberately.** Without this the child is
            # refused for *"no expiration but parent does"* and the row goes
            # red under a leaf-only check **for the wrong reason** — a green
            # whose green comes from another rule. The message assertion
            # below is the second guard on the same hazard.
            "expires_at": int(time.time() * 1000) + 1_800_000,
        },
    )
    child_sig = create_signature_entity(
        kp, child.compute_hash(), identity.compute_hash(),
    )
    included = {
        identity.compute_hash(): identity.to_dict(include_hash=True),
        grant.compute_hash(): grant.to_dict(include_hash=True),
        grant_sig.compute_hash(): grant_sig.to_dict(include_hash=True),
        child.compute_hash(): child.to_dict(include_hash=True),
        child_sig.compute_hash(): child_sig.to_dict(include_hash=True),
    }
    lookup, find_signatures = _finders(included)

    result = verify_capability_chain(
        child.to_dict(include_hash=True),
        lookup,
        find_signatures,
        kp.peer_id,
        local_identity_hash=identity.compute_hash(), holds_issuance_record=None,
    )
    assert not result.valid, (
        "a chain whose ANCESTOR is a stored grant verified: the refusal "
        "reads the leaf only, and C-10's first reading says every link"
    )
    assert "minted_under" in (result.error or ""), result.error
    assert "depth 1" in (result.error or ""), (
        f"the refusal does not name the depth it fired at: {result.error!r}"
    )


def test_a_grant_carrying_minted_under_is_still_a_valid_grant() -> None:
    """The refusal is about PRESENTING, not about the grant being malformed.

    ⛔ **This is the row that stops the refusal being over-applied.** Every
    grant a caller's `register` mints carries `minted_under` — it is rule 3's
    only link back to the authorizing token — so a peer that refused the
    field wherever it read it would refuse **its own dispatch path** for every
    handler a caller ever installed. `verify_handler_grant` and
    `verify_capability_chain` are different functions precisely here.
    """
    from entity_core.capability.grant_signing import verify_handler_grant

    kp = Keypair.generate()
    identity = create_identity_entity(kp)
    token = _registering_token(kp, identity)
    grant, signature, _ = build_signed_handler_grant(
        kp,
        [g.to_dict() for g in _WIDE],
        expires_at=int(time.time() * 1000) + 3_600_000,
        minted_under=token.compute_hash(),
    )
    # Raises on any failure; returning None is the pass.
    verify_handler_grant(grant, signature, identity, identity.compute_hash())
    assert grant.data.get("minted_under") == token.compute_hash()
