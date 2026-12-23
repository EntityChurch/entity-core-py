"""QUORUM and IDENTITY emit only the codes their own tables name — item 47.

Companion DRAFT 14 item 47 `[MUST]`: *"Item 38's reach: core §3.3's
default-code force binds every extension, and this companion's two get their
tables. … A code is in an operation's set when the owning specification's
error-code table names it. A code named in pseudocode with no status (§4.2's
`error: quorum_not_found`, IDENTITY §5.3's `target_cert_not_found`) does not
put that spelling on the wire. … **This is a sweep at every implementation,
not a row per code.**"*

.. rubric:: Why a gate and not a sweep, for the second time

`test_status_code_hygiene_x10.py` says it for the four statuses that had no
default: *"A sweep fixes today's eight; this fails on the ninth."* The same
argument applies per **handler**, and nothing in this tree held it — the two
census files beside this one walk a **status** across every package, which
answers *"does this peer emit an undefined 401?"* and cannot answer *"does
QUORUM emit a code outside QUORUM's table?"*. Those are different questions,
and item 47 asks the second one: the unit of conformance is the slot, and a
slot belongs to an operation's owning specification.

⛔ **The sweep this gate replaces moved SIXTEEN spellings in `identity.py`
alone** — `no_canonical_path`, `missing_contact_id`, `wrong_entity_type`,
`unknown_kind`, `supersede_attesting_attested_mismatch`,
`resource_target_mismatch`, `not_identity_attestation`, `not_an_attestation`,
`missing_target_cert`, `missing_target_attesting`, `invalid_mode`,
`invalid_function`, `predecessor_not_found`, `trusts_quorum_not_found`,
`cap_issue_failed`, and three `*_validation_failed` at 403. Every one was added
by someone naming the cause accurately in the handler they were writing, which
is the right instinct and the wrong surface: a caller selects a remedy from the
defined set and cannot act on a spelling only this peer uses.

.. rubric:: What this gate does NOT establish

It reads **source**, so it bounds the spellings this peer can emit from these
two modules and says nothing about whether each code is right for the condition
at its site. `SA-PY-40`'s distinction holds: *"defined in the corpus" is not
the test; "defined for the operation" is* — this gate is the first half.

⚠ **Two codes here are judgement calls routed as `SA-PY-106` and `SA-PY-107`**,
not settled locally, and they are listed with their reasons below so the next
reader can see which rows are arguable.
"""

from __future__ import annotations

import ast
import pathlib

from tests.source_index import cached_walk, source_ast

HANDLERS = (
    pathlib.Path(__file__).resolve().parents[2]
    / "packages" / "entity-handlers" / "src" / "entity_handlers"
)

#: Core §3.3's default `code` per status — the fallback an undefined spelling
#: takes. Read from `../entity-core-protocol/specs/ENTITY-CORE-PROTOCOL.md`
#: §3.3's status table, 2026-11-04.
CORE_DEFAULTS = {
    400: "invalid_request",
    401: "authentication_failed",
    403: "capability_denied",
    404: "handler_not_found",
    409: "conflict",
    429: "rate_limited",
    500: "internal_error",
    501: "unsupported_operation",
    503: "service_unavailable",
}

#: Core §3.3's **more-specific** codes, per status — defined for every handler
#: because core's own row names them. Read at the same commit.
CORE_ROW = {
    400: {
        "invalid_request", "invalid_path", "invalid_params",
        "unexpected_params", "chain_depth_exceeded", "path_required",
        "signature_path_conflict", "ambiguous_resource", "malformed_resource",
        "hash_mismatch", "incompatible_hash_format", "incompatible_protocol",
        "non_canonical_ecf", "unsupported_content_hash_format",
        "unsupported_key_type",
    },
    403: {"capability_denied", "permission_denied", "request_expired"},
    404: {"handler_not_found"},
    500: {"internal_error", "io_error", "storage_error"},
    501: {"unsupported_operation"},
}

#: `EXTENSION-QUORUM` §6.6, as item 38 and item 47 leave it.
QUORUM_TABLE = {
    409: {"quorum_chain_forked"},          # item 38
    404: {"quorum_not_found"},             # item 47
    400: {"quorum_resolver_unavailable"},  # item 47
}

#: `EXTENSION-IDENTITY` §6's new table — item 47, which *"gathers the codes its
#: text names at a status and adds none."* `403 controller_invalid` is retired
#: (item 36) and is deliberately absent: re-emitting it must redden this gate.
IDENTITY_TABLE = {
    400: {
        "invalid_mode_for_function", "invalid_target_mode",
        "not_publishable_kind", "binding_controller_not_live",
        "binding_cert_wrong_kind", "binding_missing_agent_cert",
        "binding_missing_handle_cert",
        # Item 52 — one code for every verification failure, at
        # `create_attestation`, `supersede_attestation`, `revoke_attestation`
        # and `process_attestation`, §9.4 and item 55's binding included.
        "attestation_not_verified",
    },
    403: {"scope_exceeds_authority"},
    404: {
        "attestation_not_found", "binding_cert_not_found",
        # ⭐ **Item 53 moved this row into IDENTITY's own table**, so it is no
        # longer a cross-extension borrow. See `BORROWED` below for what that
        # retirement cost: nothing, because the ledger was asked to carry it
        # until a ruling arrived, and one did.
        "quorum_not_found",
    },
}

#: Codes a module may emit from **another** extension's table, with the reason.
#: ⚠ Each entry is a cross-extension borrow, which item 47's wording does not
#: explicitly authorize — *"a code is in an operation's set when the OWNING
#: specification's table names it"* — so each is routed rather than assumed.
#: ⭐⭐ **EMPTY, AND THE ONE ENTRY IT HELD WAS RETIRED BY THE RULING IT ASKED
#: FOR.** `("identity", 404, "quorum_not_found")` sat here from 2026-11-04 with
#: the note *"asked, not settled"*, filed as `SA-PY-107`. Companion item 53 put
#: the row in **IDENTITY's own table**, so the borrow is not a borrow any more
#: and the entry would now **overstate** reality.
#:
#: It is deleted rather than kept with a *"(ruled)"* note, because this file's
#: own rule is the ledger rule: **an absent entry is a hard zero, not an
#: unwatched borrow.** Re-adding one is a deliberate act to be argued for.
#:
#: ⚠ **And the same question came from all three seats** — `SA-PY-107` =
#: rust's `A-R35-1` = go's `A-G-03h-4` — which is the strongest argument this
#: ledger has produced for filing a judgement call instead of quietly picking
#: one: three independent peers each invented a local spelling, and the ledger
#: is what made ours visible enough to be ruled on.
BORROWED: dict[tuple[str, int, str], str] = {
    # ⚠ **Argued, and routed (cut B, B-7).** Repair set §7.6 rule 1 has a
    # caller-requested `configure` record `expires_at` per *"core §6.2 rules 2
    # and 3"*, and rule 2 carries revision 15 ruling 5: *"a peer never stores a
    # grant that is already empty"* — `403 capability_expired`. The dispatcher
    # admits a link up to `end + S` (§5.5), so a token inside its skew window
    # reaches `configure` and would write a record born dead and mint caps
    # already expired. IDENTITY's §6 table has no row for it; the ask to add
    # one is in this seat's cut B packet. Delete this entry when it lands.
    ("identity", 403, "capability_expired"): (
        "core §6.2 rule 2's born-empty refusal, which repair set §7.6 rule 1 "
        "imports; IDENTITY §6 has no row yet (routed)"
    ),
}


def _emissions(module: str) -> list[tuple[int, str, int]]:
    """Every ``(status, code, line)`` the module emits, in both shapes.

    Both shapes, because *a gate that budgets one form of a thing reports the
    others clean* — the standing law here, and the 403 census paid for it: a
    scan that read only helper calls missed the two most-dispatched refusals in
    the peer, which were hand-rolled dict literals.
    """
    tree = source_ast(HANDLERS / f"{module}.py")
    out: list[tuple[int, str, int]] = []

    for node in cached_walk(tree):
        # Shape 1: `_error(<status>, "<code>", …)`.
        if isinstance(node, ast.Call):
            name = node.func.id if isinstance(node.func, ast.Name) else (
                node.func.attr if isinstance(node.func, ast.Attribute) else ""
            )
            if name in ("_error", "error_response") and len(node.args) >= 2:
                status, code = node.args[0], node.args[1]
                if (
                    isinstance(status, ast.Constant)
                    and isinstance(status.value, int)
                    and isinstance(code, ast.Constant)
                    and isinstance(code.value, str)
                ):
                    out.append((status.value, code.value, node.lineno))
        # Shape 2: a dict literal carrying both `status` and `code`.
        if isinstance(node, ast.Dict):
            found: dict[str, ast.expr] = {}
            for k, v in zip(node.keys, node.values, strict=False):
                if isinstance(k, ast.Constant) and k.value in ("status", "code"):
                    found[k.value] = v
            if len(found) == 2:
                status, code = found["status"], found["code"]
                if (
                    isinstance(status, ast.Constant)
                    and isinstance(status.value, int)
                    and isinstance(code, ast.Constant)
                    and isinstance(code.value, str)
                ):
                    out.append((status.value, code.value, node.lineno))
    return out


def _allowed(module: str, status: int, code: str) -> bool:
    table = QUORUM_TABLE if module == "quorum" else IDENTITY_TABLE
    if code in CORE_ROW.get(status, set()):
        return True
    if code in table.get(status, set()):
        return True
    if code == CORE_DEFAULTS.get(status):
        return True
    return (module, status, code) in BORROWED


class TestTheTwoCompanionHandlersEmitOnlyTheirSlot:
    """Item 47's sweep, held as a gate."""

    def test_quorum_emits_only_its_code_slot(self):
        offenders = [
            (status, code, line)
            for status, code, line in _emissions("quorum")
            if not _allowed("quorum", status, code)
        ]
        assert not offenders, (
            "EXTENSION-QUORUM §6.6 plus core §3.3 is the whole slot "
            f"(companion item 47). Undefined spellings at quorum.py: "
            f"{offenders}"
        )

    def test_identity_emits_only_its_code_slot(self):
        offenders = [
            (status, code, line)
            for status, code, line in _emissions("identity")
            if not _allowed("identity", status, code)
        ]
        assert not offenders, (
            "EXTENSION-IDENTITY §6's table plus core §3.3 is the whole slot "
            f"(companion item 47). Undefined spellings at identity.py: "
            f"{offenders}"
        )

    def test_the_gate_can_see_an_undefined_spelling(self):
        """The mutation, because a gate whose offender list is always empty is
        indistinguishable from a gate that parses nothing.

        ⛔ **This is the row the 403 census earned**: its `DEFINED` side is
        established by presence, and presence is the direction a grep gets
        wrong. Here the risk is the AST walk silently matching no call shape
        at all — a refactor of `_error`'s name would do it — and every
        assertion above would then pass on an empty list.
        """
        assert _emissions("quorum"), "the walk found no emissions at all"
        assert _emissions("identity"), "the walk found no emissions at all"
        assert not _allowed("quorum", 400, "publish_mismatch")
        assert not _allowed("identity", 403, "controller_invalid"), (
            "item 36 retired this spelling; it must not be allowed back"
        )
        assert _allowed("quorum", 409, "quorum_chain_forked")
        assert _allowed("identity", 400, "not_publishable_kind")

    def test_no_borrowed_entry_is_unused(self):
        """A borrow left in the table after its site goes is permanent cover,
        so this ledger is monotone in both directions like the census ones.
        """
        for (module, status, code), reason in BORROWED.items():
            assert any(
                s == status and c == code
                for s, c, _ in _emissions(module)
            ), (
                f"{module}.py no longer emits {status} {code!r}; delete the "
                f"BORROWED entry rather than leaving it as cover. Reason on "
                f"file: {reason[:60]}…"
            )
