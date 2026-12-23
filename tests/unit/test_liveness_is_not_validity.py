"""A hygiene gate: every reader of a live statement verifies it too.

⭐ **This is the sweep worth copying, and go's packet says so in as many
words** (`ROUTING-2026-11-02-b` §3a):

> *"The sweep that's worth copying: list every call to your liveness check
> outside the attestation substrate, and require each to verify the statement
> too, or to say where that happens."*

**Three separate defects at go, and three here, were one mistake:** treating
*"this statement is live"* as *"this statement is valid."* `is_attestation_live`
answers a question about **what else exists** — is anything superseding or
revoking this — and it deliberately never checks the subject's own signature,
because `:create` deliberately does not either (ATTESTATION §6.1, §4.3). A
predicate built out of liveness alone therefore admits any attestation an
attacker can bind, with no key involved anywhere. At this seat that reached:

- IDENTITY §3.6's controller walk — one unsigned cert made any key a member's
  controller in **every** identity-resolved group it belongs to;
- ROLE §4.7's recognition — two unsigned certs got a connecting peer past
  `identity_required`;
- `:configure`'s controller enumeration — an unsigned cert minted a real
  local-peer→controller capability, and re-bound a revoked grantee.

⛔ **Fixing them one at a time is what lets the fourth one ship.** So this row
fails any *new* call site, and the ledger below is a ratchet: a caller is
listed with the verifier it pairs with, or with where the verification happens
instead. An entry that **overstates** reality fails too, so the ledger cannot
become cover for a site that was fixed.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

from tests.source_index import cached_walk, source_ast

_HANDLERS = (
    pathlib.Path(__file__).resolve().parents[2]
    / "packages" / "entity-handlers" / "src" / "entity_handlers"
)

#: The liveness predicates. A call to any of these is a site this gate reads.
_LIVENESS = frozenset({
    "is_attestation_live",
    "has_live_transitive_descendant",
    "is_self_revoked",
})

#: Names that count as *and it verifies*: either an `admissible=` keyword whose
#: value is a verifying predicate, or a guard called on the same subject.
_VERIFIERS = frozenset({
    "admissible",
    "identity_admissible",
    "_identity_admissible",
    "default_admissible",
    "predicate",
    "verify_attestation_signature",
    "verified_as_party",
    "verify_specific_signer",
    "_identity_topology_signature_ok",
    "_verifies_over",
})

#: ⚠ **The ledger.** `module -> {function: why this site needs no `admissible=`}`
#: Every row names what verifies instead, and each is argued, not waived.
_ACCOUNTED: dict[str, dict[str, str]] = {
    "attestation.py": {
        "*": (
            "the substrate itself. `is_attestation_live` and its limbs are "
            "DEFINED here, and `default_admissible` — *verified as its "
            "`attesting` party's* — is the default argument, so an internal "
            "call with no keyword already verifies."
        ),
    },
    "identity.py": {
        "_identity_verify_link": (
            "both of its sites verify, by two different routes. Step 2 passes "
            "identity's own `admissible`, and step 4 "
            "(`_identity_topology_signature`) is the sole signature authority "
            "for the subject — item 18 makes it half of that `admissible`. "
            "Step 3's revocation site runs "
            "`verify_attestation_signature(rev, ctx)` on the same statement "
            "immediately before its liveness call, and deliberately NOT "
            "identity's narrowing: a revocation is not an identity kind, so "
            "`identity_topology_for` has no case for it and item 18 read "
            "literally would refuse every revocation (DRAFT 4's correction)."
        ),
    },
}


def _module_sources() -> dict[str, ast.Module]:
    out: dict[str, ast.Module] = {}
    for path in sorted(_HANDLERS.rglob("*.py")):
        out[str(path.relative_to(_HANDLERS))] = source_ast(path)
    return out


def _enclosing_functions(tree: ast.Module) -> list[tuple[str, ast.AST]]:
    """Every function/method body in `tree`, with its name."""
    found: list[tuple[str, ast.AST]] = []
    for node in cached_walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            found.append((node.name, node))
    return found


def _names_in(node: ast.AST) -> set[str]:
    out: set[str] = set()
    for sub in cached_walk(node):
        if isinstance(sub, ast.Name):
            out.add(sub.id)
        elif isinstance(sub, ast.Attribute):
            out.add(sub.attr)
    return out


def _liveness_sites() -> list[tuple[str, str, bool]]:
    """``(module, enclosing function, passes an `admissible=` keyword)``."""
    sites: list[tuple[str, str, bool]] = []
    for module, tree in _module_sources().items():
        for fn_name, fn in _enclosing_functions(tree):
            for call in cached_walk(fn):
                if not isinstance(call, ast.Call):
                    continue
                target = call.func
                name = (
                    target.id if isinstance(target, ast.Name)
                    else target.attr if isinstance(target, ast.Attribute)
                    else None
                )
                if name not in _LIVENESS:
                    continue
                has_admissible = any(
                    kw.arg == "admissible" for kw in call.keywords
                )
                sites.append((module, fn_name, has_admissible))
    return sites


def _accounted(module: str, fn_name: str) -> str | None:
    rows = _ACCOUNTED.get(module)
    if rows is None:
        return None
    return rows.get("*") or rows.get(fn_name)


class TestEveryLivenessReaderVerifies:
    def test_the_gate_can_see_the_sites(self):
        """⚠ **A gate that finds nothing passes.** If the AST walk breaks, or
        the predicate names are renamed out from under it, every assertion
        below is vacuously true and the gate reports clean while switched off.
        """
        sites = _liveness_sites()
        assert len(sites) >= 8, (
            f"only {len(sites)} liveness call sites found — the walk is "
            "probably not seeing the tree"
        )
        # `role_policy.py` left this set at cut H-4: ROLE's recognition is
        # identity's verifier now, and reads no liveness of its own.
        assert {m for m, _f, _a in sites} >= {"attestation.py", "identity.py"}

    def test_every_site_verifies_or_is_accounted_for(self):
        unverified: list[str] = []
        for module, fn_name, has_admissible in _liveness_sites():
            if has_admissible:
                continue
            if _accounted(module, fn_name) is not None:
                continue
            unverified.append(f"{module}::{fn_name}")
        assert not unverified, (
            "these readers call a liveness predicate without passing a "
            "verifying `admissible=`, and are not in the ledger in "
            f"{__file__}:\n  " + "\n  ".join(sorted(set(unverified)))
            + "\n\n*Find the live X* is not *find X* — liveness never checks "
            "the subject's own signature. Pass `admissible=`, or add a ledger "
            "row saying what verifies instead."
        )

    def test_the_ledger_does_not_overstate(self):
        """A ratchet in both directions: a row for a site that no longer
        exists, or that now passes `admissible=` on its own, is cover waiting
        to be reused and fails here."""
        sites = {
            (module, fn_name): has_admissible
            for module, fn_name, has_admissible in _liveness_sites()
        }
        stale: list[str] = []
        for module, rows in _ACCOUNTED.items():
            for fn_name in rows:
                if fn_name == "*":
                    if not any(m == module for m, _f in sites):
                        stale.append(f"{module}::*")
                    continue
                if (module, fn_name) not in sites:
                    stale.append(f"{module}::{fn_name} (no such site)")
                elif sites[(module, fn_name)]:
                    stale.append(
                        f"{module}::{fn_name} (now passes `admissible=`; "
                        "delete the row)",
                    )
        assert not stale, (
            "the ledger overstates reality — remove these rows:\n  "
            + "\n  ".join(sorted(stale))
        )


class TestTheVerifierNamesAreReal:
    """The ledger's prose cites verifier names. If one is renamed away the
    reasoning silently stops being checkable, so pin the ones the gate itself
    depends on."""

    @pytest.mark.parametrize(
        "symbol",
        [
            "is_attestation_live",
            "has_live_transitive_descendant",
            "is_self_revoked",
            "default_admissible",
            "verify_attestation_signature",
            "verified_as_party",
        ],
    )
    def test_attestation_exports_it(self, symbol: str):
        from entity_handlers import attestation

        assert symbol in attestation.__all__
        assert callable(getattr(attestation, symbol))

    def test_identity_exports_its_admissible(self):
        from entity_handlers import identity

        assert callable(identity.identity_admissible)
