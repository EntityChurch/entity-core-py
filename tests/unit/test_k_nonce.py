"""-K Amendments 2–4: every token this peer mints at runtime carries a nonce.

Core ``PROPOSAL-POST-0.8.3.33-K-LOSING-STATE-NEVER-WIDENS-AUTHORITY-A-ROOT-IS-HONORED-ONLY-WHILE-ITS-ISSUER-HOLDS-ITS-RECORD``
§3.4, §3.6, §12.2–§12.4; go ``ROUTING-2026-11-20-c-entity-core-rust-entity-core-py-two-subscription-leaks-first-then-m-the-l-first-pass-and-the-k-nonce-as-go-built-them``
§3 item 6 and ``ROUTING-2026-11-19-e-…`` §1 delta 2 (py is memory-only, so F280 binds here).

* 16 bytes from a CSPRNG on every runtime mint, roots and the children this peer
  delegates itself `[MUST]`;
* the minter chooses it, never the request `[MUST]`;
* configured handler self-grants MAY omit it;
* a term comparison ignores it;
* the handshake loop redraws, never steps the clock, and refuses after 8.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

from entity_core.capability.grant import Grant, create_capability_token
from entity_core.capability.grant_signing import build_signed_handler_grant
from entity_core.capability.nonce import NONCE_BYTES, terms_of
from entity_core.crypto.identity import Keypair
from entity_core.handlers.connect import ConnectError, _mint_unrevoked
from entity_core.protocol.auth import create_identity_entity
from tests.source_index import cached_walk, source_nodes, source_segment, source_text

PACKAGES = pathlib.Path(__file__).resolve().parents[2] / "packages"
GRANTS = [Grant.create(handlers=["system/tree"], operations=["get"], resources=["*"])]

#: Every function that builds a `system/capability/token` entity, and what it is.
#: A new construction site fails the gate until it is classified here — the
#: shape of the defect is a mint site nobody looked at.
MINT_SITES = {
    # runtime mints: MUST draw a nonce
    ("grant.py", "create_capability_token"): "draws",
    ("grant.py", "mint_deliver_token"): "copies",  # re-wraps create_capability_token's data
    ("continuation.py", "_mint_result_deliver_token"): "draws",
    ("identity.py", "_issue_local_peer_to_controller_cap"): "draws",
    ("role.py", "_issue_role_derived_token_pathway"): "draws",
    ("capability.py", "_mint_token"): "draws",
    # draws only on its runtime arm (`minted_under`); the peer's own handler
    # grants are configured and MAY omit it (Amendment 3)
    ("grant_signing.py", "build_signed_handler_grant"): "draws",
    # not a mint: hashes the child's authority (row 64) for `minted_under`
    # and the caller-capability hash a stored authority's chain names
    ("peer.py", "_token_hash"): "not a mint",
    # not a mint: re-forms the capability the installer PRESENTED, kept only
    # when it hashes to the presented hash (compute proposal §3, stored as
    # presented)
    ("compute.py", "_presented_installation_token"): "not a mint",
    # not a mint: wraps the resumer's PRESENTED capability as the window a
    # result deliver_token is bounded by (§3.6a `expires_at`); the token
    # itself is minted by `_mint_result_deliver_token`, which draws
    ("continuation.py", "_handle_resume"): "not a mint",
}


#: `Entity` and every name it is imported as in `packages/`. Row 64 moved
#: `_dispatch_local_execute`'s construction into a nested `_token_hash` built
#: through `Entity as _Entity`, and a gate matching `Entity` alone stopped
#: seeing it and still passed (2026-12-09).
_ENTITY_NAMES = frozenset({"Entity", "_Entity"})


def _construction_sites() -> dict[tuple[str, str], str]:
    found = {}
    for path in PACKAGES.rglob("*.py"):
        if "/tests/" in str(path):
            continue
        text = source_text(path)
        if '"system/capability/token"' not in text:
            continue
        for fn in source_nodes(path):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            src = source_segment(path, fn) or ""
            builds = any(
                isinstance(n, ast.Call)
                and getattr(n.func, "id", None) in _ENTITY_NAMES
                and any(
                    k.arg == "type" and isinstance(k.value, ast.Constant)
                    and k.value.value == "system/capability/token"
                    for k in n.keywords
                )
                for n in cached_walk(fn)
            )
            if builds:
                found[(path.name, fn.name)] = src
    # Keep only the innermost function for nested definitions: drop an outer
    # function whose source contains another site's. (The condition read
    # `v in found[o] and len(found[o]) < len(v)`, which no pair satisfies, so
    # it kept both until a construction first moved into a nested function.)
    return {
        k: v for k, v in found.items()
        if not any(k != o and k[0] == o[0] and found[o] in v and len(found[o]) < len(v)
                   for o in found)
    }


class TestEveryRuntimeMintSiteDrawsANonce:
    def test_every_construction_site_is_classified(self) -> None:
        sites = _construction_sites()
        unknown = sorted(set(sites) - set(MINT_SITES))
        assert not unknown, (
            f"a new `system/capability/token` construction site: {unknown}. "
            "Classify it in MINT_SITES — a runtime mint draws a nonce (-K §3.4)"
        )

    def test_every_classified_site_is_found(self) -> None:
        """The census is live: a scanner that sees nothing would pass both rows
        above, so every classified site must still be found. A site that moved
        or stopped building a token is re-classified, not left as cover."""
        stale = sorted(set(MINT_SITES) - set(_construction_sites()))
        assert not stale, (
            f"classified mint sites not found — the scan did not run, or a site "
            f"moved or stopped minting: {stale}"
        )

    def test_every_drawing_site_calls_draw_nonce(self) -> None:
        sites = _construction_sites()
        missing = [
            k for k, kind in MINT_SITES.items()
            if kind == "draws" and k in sites and "draw_nonce()" not in sites[k]
        ]
        assert not missing, missing

    def test_the_kernel_mint_draws_sixteen_fresh_bytes(self) -> None:
        kp, grantee = Keypair.generate(), create_identity_entity(Keypair.generate())
        a, _, _ = create_capability_token(kp, grantee, GRANTS, now_ms=1_000)
        b, _, _ = create_capability_token(kp, grantee, GRANTS, now_ms=1_000)
        assert len(a.data["nonce"]) == NONCE_BYTES
        assert a.data["nonce"] != b.data["nonce"]
        assert a.compute_hash() != b.compute_hash(), (
            "two roots with identical fields in one millisecond are one token (F280)"
        )

    def test_a_grant_minted_at_a_callers_request_draws_one(self) -> None:
        kp = Keypair.generate()
        under = b"\x00" + b"\x11" * 32
        a, _, _ = build_signed_handler_grant(kp, [], minted_under=under)
        b, _, _ = build_signed_handler_grant(kp, [], minted_under=under)
        assert len(a.data["nonce"]) == NONCE_BYTES and a.data["nonce"] != b.data["nonce"]

    def test_a_configured_handler_grant_may_omit_it(self) -> None:
        a, _, _ = build_signed_handler_grant(Keypair.generate(), [])
        assert "nonce" not in a.data


class TestTheMinterChoosesTheNonce:
    """Amendment 3 `[MUST]`: a requester who could set it could ask for a
    revoked token's bytes back. The capability handler's minter takes no
    nonce from anywhere but `draw_nonce`."""

    def test_the_capability_handler_mint_takes_no_nonce_argument(self) -> None:
        from entity_handlers.capability import _mint_token
        import inspect

        assert "nonce" not in inspect.signature(_mint_token).parameters


class TestTermsIgnoreTheNonce:
    def test_terms_of_drops_the_minters_fields(self) -> None:
        data = {"grants": [], "granter": b"g", "grantee": b"e",
                "created_at": 1, "nonce": b"n" * 16, "expires_at": 9}
        assert terms_of(data) == {"grants": [], "granter": b"g", "grantee": b"e",
                                  "expires_at": 9}


class TestTheHandshakeLoopRedrawsAndRefuses:
    """go `-20-c` §1 item 4 / §3 item 6: the loop redraws, never steps the
    clock, and refuses after 8 rather than returning its last candidate."""

    def _mint(self, revoked):
        return _mint_unrevoked(
            Keypair.generate(), create_identity_entity(Keypair.generate()), GRANTS,
            expires_in_ms=None, algorithm=None, now_ms=5_000,
            hash_is_revoked=revoked,
        )

    def test_a_collision_redraws_without_stepping_the_clock(self) -> None:
        seen = []

        def revoked(h: bytes) -> bool:
            seen.append(h)
            return len(seen) < 3

        cap, _, _ = self._mint(revoked)
        assert len(set(seen)) == 3, "each attempt must be new bytes"
        assert cap.data["created_at"] == 5_000, "the clock was stepped"

    def test_eight_collisions_refuse(self) -> None:
        with pytest.raises(ConnectError) as exc:
            self._mint(lambda _h: True)
        assert exc.value.code == "capability_revoked"

