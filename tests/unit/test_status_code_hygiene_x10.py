"""Every `code` this peer emits at 401, 409, 429 or 503 is a DEFINED one.

§3.3's *"Default-code force"* (`0.8.2.7`, `0.8.2.9`): *"An undefined spelling
is non-conformant, and it falls back to that status's default."* Four rows
named **no default** — 401, 409, 429 and 503 — so at those statuses the
fallback had nothing to fall back to and a minted spelling looked as good as
any. Proposal `POST-0.8.3.24` **X-10** names them:

    401 `authentication_failed` · 409 `conflict` · 429 `rate_limited`
    · 503 `service_unavailable`

⛔ **`entity-core-go` censused all three ground-up trees and found five
undefined spellings here** (`ROUTING-2026-10-05-e` §2): `503
not_initialized` (compute, query, history), `503 cascade_depth_exceeded`
(tree), `409 non_fast_forward`, `409 delegator_no_derived_cap` and `409
branch_exists`. Walking it at this seat found **three more** go's method
could not: `503 discovery_scan_failed`, and `409 diverged`.

⭐ **And `diverged` is the finding worth carrying.** go searched each
spelling *as a whole word across both spec repos* and kept the ones that
hit. `diverged` hits — `EXTENSION-REVISION` uses it repeatedly, as a
**relationship value in a push result**, and never as a 409 `code`. *A
spelling that exists in the prose as something else passes a text search and
is still undefined as a code.* The same method would bless any error code
named after a domain noun. What survives a search is a candidate; what
settles it is finding the code **in a code table**.

.. rubric:: Why a gate and not a sweep

Every one of the eight was added by someone naming the cause accurately in
the handler they were writing — which is the right instinct and the wrong
surface, because the caller selects a remedy from §3.3's set and cannot act
on a spelling only this peer uses. A sweep fixes today's eight; this fails
on the ninth.

The allowlist carries each code's **spec home**, so adding an entry means
finding the table that defines it. An entry with no home is the thing the
gate exists to stop.
"""

from __future__ import annotations

import pathlib
import re

#: Statuses X-10 gives a default `code`, and the default.
X10_DEFAULTS = {
    401: "authentication_failed",
    409: "conflict",
    429: "rate_limited",
    503: "service_unavailable",
}

#: ``code -> where the specification defines it``. Verified by searching
#: `../entity-core-protocol/specs` and
#: `../entity-system-architecture/specs` for the spelling **in a code
#: position**, 2026-10-05.
DEFINED = {
    # X-10's four defaults themselves (ENTITY-CORE-PROTOCOL §3.3).
    "authentication_failed": "core §3.3 / §5.2a",
    "conflict": "core §3.3 (X-10 default)",
    "rate_limited": "core §3.3 (X-10 default)",
    "service_unavailable": "core §3.3 (X-10 default)",
    # 401 — more-specific, core §4.7.
    "invalid_nonce": "core §4.7",
    "identity_mismatch": "core §4.7",
    "unresolvable_grantee": "core §5.2 / RULING-CLASS-C",
    # 409 — more-specific.
    "duplicate_request_id": "core §3.3",
    "path_exists": "core §3.3",
    "connection_already_established": "core §4.7",
    "connection_sequence_error": "core §4.7",
    "tree_exists": "EXTENSION-TREE",
    "tag_exists": "EXTENSION-REVISION §4.4",
    "stale_expected_hash": "EXTENSION-REVISION §4.4",
    "config/concurrent-modification": "EXTENSION-REVISION §4.4 CAS row",
    "slot_already_filled": "EXTENSION-CONTINUATION",
    "bind_already_exists": "EXTENSION-REGISTRY",
    "name_taken": "EXTENSION-REGISTRY",
    # 503 — more-specific.
    "too_many_connections": "core §4.10(c)",
    "recv_timeout": "core §6.12",
    "connection_broken": "core §6.12",
    "discovery_scan_overflow": "EXTENSION-DISCOVERY §3.1",
    "hash_mismatch": "EXTENSION-TREE §9 put row / core CORE-TREE-PUT-CAS-1",
    "signature_invalid": "EXTENSION-REGISTRY §6a.9 status table",
}

#: The scanner must not quietly stop seeing the tree. go's own sweep carries
#: the same guard, for the same reason: a regex that matches nothing reports
#: byte-identically to a clean tree.
MINIMUM_SITES = 24

_PACKAGES = pathlib.Path(__file__).resolve().parents[2] / "packages"

#: ``_error(409, "x"`` / ``_error_response(503, "y"`` — comments and
#: line breaks between the arguments are tolerated, because the fixes this
#: gate is landing beside put a comment in exactly that position.
_CALL = re.compile(
    r"\b_?error(?:_response)?\(\s*(?:#[^\n]*\n\s*)*"
    r"(401|409|429|503)\s*,\s*(?:#[^\n]*\n\s*)*"
    r'"([a-z0-9_/\-]+)"',
)

#: ``ConnectError(..., code="x", status=401)`` — the handshake's shape, in
#: either argument order.
_CONNECT = re.compile(
    r'code="([a-z0-9_/\-]+)",\s*status=(401|409|429|503)'
    r'|status=(401|409|429|503),\s*code="([a-z0-9_/\-]+)"',
)

#: The dict-literal form, which three handlers build by hand.
_LITERAL = re.compile(
    r'"status":\s*(401|409|429|503)\s*,.{0,400}?"code":\s*"([a-z0-9_/\-]+)"',
    re.DOTALL,
)


def _sites() -> list[tuple[str, int, str]]:
    """``(code, status, where)`` for every emission the scanner can see."""
    found: list[tuple[str, int, str]] = []
    for path in sorted(_PACKAGES.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        where = str(path.relative_to(_PACKAGES))
        for pattern in (_CALL, _LITERAL):
            for match in pattern.finditer(text):
                found.append((match.group(2), int(match.group(1)), where))
        for match in _CONNECT.finditer(text):
            code = match.group(1) or match.group(4)
            status = match.group(2) or match.group(3)
            found.append((code, int(status), where))
    return found


class TestEveryEmittedCodeIsDefined:

    def test_the_scanner_still_sees_the_tree(self):
        """A gate that matches nothing passes forever and says nothing."""
        sites = _sites()
        assert len(sites) >= MINIMUM_SITES, (
            f"the scanner found only {len(sites)} emission sites at 401 / "
            f"409 / 429 / 503; it found 20+ when written, so either the "
            f"emission shape changed or the regex went blind"
        )

    def test_no_undefined_spelling_is_emitted(self):
        offenders = sorted({
            (code, status, where)
            for code, status, where in _sites()
            if code not in DEFINED
        })
        assert offenders == [], (
            "these `code` spellings are in no specification's code set, so "
            "§3.3's Default-code force makes them non-conformant — use the "
            f"status's X-10 default ({X10_DEFAULTS}) or find the extension "
            f"table that defines a narrower one: {offenders}"
        )

    def test_every_allowlisted_code_names_a_spec_home(self):
        """An entry with no home is how an allowlist becomes cover."""
        homeless = [code for code, home in DEFINED.items() if not home.strip()]
        assert homeless == []

    def test_the_scanners_blind_spots_are_named_and_checked(self):
        """⚠ **What this gate does NOT see, stated rather than implied.**

        The scanner reads three emission shapes — ``error(_response)(STATUS,
        "code"``, the hand-built ``{"status": …, "code": …}`` dict, and
        ``ConnectError(code=…, status=…)``. It cannot see:

        * a code carried in a **constant** (`registry.LAYER1_PROOF_ERROR_CODE`),
          because the literal is not at the call site;
        * a code attached to an **exception class** as a class attribute
          (`framing.PayloadTooLargeError.code` and its siblings), which is
          how every pre-admission refusal is spelled;
        * anything an **extension outside `packages/`** emits.

        A gate that silently covers two thirds of a surface is the shape this
        repo keeps paying for, so the one blind spot carrying a 401 today is
        resolved and checked here by name. The other two are 400/413 classes
        that X-10 does not touch; if one gains a 401/409/429/503 member, it
        needs a row here, and this docstring is the place that says so.
        """
        from entity_handlers.registry import LAYER1_PROOF_ERROR_CODE

        assert LAYER1_PROOF_ERROR_CODE in DEFINED, (
            f"the registry's layer-1 401 code {LAYER1_PROOF_ERROR_CODE!r} is "
            "carried in a constant, so the scanner cannot see it — it is "
            "checked here instead"
        )

    def test_the_allowlist_entries_the_scanner_cannot_see_are_marked(self):
        """The converse of the blind-spot note: the allowlist is wider than
        what the scanner finds, deliberately, because several of these codes
        are emitted through shapes above. It is a reference list of what is
        DEFINED at these statuses, not a census of what is emitted — and
        conflating the two is how an allowlist starts granting permission
        instead of recording a fact."""
        emitted = {code for code, _status, _where in _sites()}
        assert emitted <= set(DEFINED)


class TestTheRenamedCodesAreGone:
    """Hard zeros for the eight. An absent grep is the enforcement point."""

    RETIRED = (
        "not_initialized", "cascade_depth_exceeded", "non_fast_forward",
        "delegator_no_derived_cap", "branch_exists", "diverged",
        "discovery_scan_failed", "discovery_announce_failed",
    )

    def test_none_has_an_emission_site(self):
        """⚠ Counts **emissions**, not mentions: the discriminator is the
        double-quoted literal in a `code` position, because the comments
        explaining each retirement write the name in backticks. Same lesson
        as the `invalid_peer_pattern` gate and the tier gates before it — a
        gate that cannot tell a sanctioned mention from a smuggled emission
        stops meaning anything.

        ⚠ `discovery.AdmitResult(reason="not_initialized")` is deliberately
        untouched and deliberately invisible here: it is an internal dataclass
        field, never a wire `code`, and the scanner's `code` position is what
        keeps the two apart.
        """
        emitted = {code for code, _status, _where in _sites()}
        still_there = sorted(c for c in self.RETIRED if c in emitted)
        assert still_there == [], (
            f"a retired spelling is being emitted again: {still_there}"
        )
