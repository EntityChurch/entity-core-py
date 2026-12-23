"""§3a's gate — no response leaves this peer except through the signing seam.

> **Carried-request proposal DRAFT 3 §3a.** *"Every EXECUTE_RESPONSE is signed
> by its responder `[MUST]`, with a `system/signature` over the response's
> content hash in `included`, and carries `request`."*

.. rubric:: Why this is a GATE and not a behavioural row

**go shipped five unsigned refusals in its own build of §3a** — the `503
session_closing` reply and four the connection reader builds itself — and said
why no row caught them: *"no existing check sent those frames over plain."*
Over a binding that is not secure a caller **discards** an unsigned reply and
waits out its deadline, so the symptom is a hang at the far end, with every
step at this end reporting success.

**This seat had four**, found by looking for the same shape rather than by a
probe: the HTTP path's two refusals (a non-EXECUTE root, and the
pre-establishment `401`), the TCP pre-establishment unknown-root-type refusal
on its `else` arm, and `_handle_connect`'s *"No capability grant for this
peer"* `403`. Three of the four are refusals on paths no cohort probe drives.

**The cause is structural and so is the fix.** A MUST applied at every call
site is one chance per site to forget it, and the sites that get forgotten are
the refusal sites. `Peer._send_locked` is the one seam, it signs, and this gate
says nothing bypasses it. A new refusal path added tomorrow is signed because
it writes there, not because its author read §3a.

.. rubric:: What the gate reads

An ``await send_envelope(...)`` inside ``peer.py`` whose arguments mention
``response`` — the local name every response path in that file uses. The three
legitimate ``send_envelope`` calls left there send an **EXECUTE** (reentry, the
reciprocal grant) or the responder's **`hello` first frame**, which answers no
request. ``_send_locked``'s own call is excluded by name: it is the seam.
"""

from __future__ import annotations

import ast
import pathlib

from tests.source_index import cached_walk, parse_source, source_text

PEER_PY = (
    pathlib.Path(__file__).resolve().parents[2]
    / "packages/entity-core/src/entity_core/peer/peer.py"
)

#: The one function allowed to call `send_envelope` with a response — it is
#: the seam that signs. An empty ledger elsewhere is a **hard zero**, not an
#: unwatched file: re-adding an entry is a deliberate act to be argued for.
SIGNING_SEAM = "_send_locked"


def _enclosing_functions(tree: ast.AST) -> dict[int, str]:
    """Map every line number to the name of the function containing it."""
    owner: dict[int, str] = {}
    for node in cached_walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for line in range(node.lineno, (node.end_lineno or node.lineno) + 1):
                # Innermost wins: a nested def is walked after its parent only
                # by accident of ordering, so prefer the SMALLEST span that
                # covers the line.
                prev = owner.get(line)
                if prev is None or (node.end_lineno or 0) - node.lineno < 10**9:
                    owner[line] = node.name
    return owner


def test_no_response_bypasses_the_signing_seam() -> None:
    source = source_text(PEER_PY)
    tree = parse_source(source)
    lines = source.split("\n")

    # Build an innermost-first ownership map.
    spans: list[tuple[int, int, str]] = [
        (n.lineno, n.end_lineno or n.lineno, n.name)
        for n in cached_walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    spans.sort(key=lambda s: s[1] - s[0])

    def owner_of(line: int) -> str:
        for start, end, name in spans:
            if start <= line <= end:
                return name
        return "<module>"

    offenders: list[str] = []
    for node in cached_walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = (
            func.id if isinstance(func, ast.Name)
            else func.attr if isinstance(func, ast.Attribute)
            else ""
        )
        if name != "send_envelope":
            continue
        if owner_of(node.lineno) == SIGNING_SEAM:
            continue
        # The call's source text, which is where `response` appears.
        end = node.end_lineno or node.lineno
        text = "\n".join(lines[node.lineno - 1 : end])
        if "response" not in text:
            continue
        offenders.append(
            f"peer.py:{node.lineno} — {owner_of(node.lineno)}() writes a "
            f"response without passing through {SIGNING_SEAM}()"
        )

    assert offenders == [], (
        "§3a: every EXECUTE_RESPONSE is signed by its responder, and "
        "`Peer._send_locked` is the one seam that signs. Each site below "
        "writes a response around it, which over a binding that is not "
        "secure means a caller discards the frame and waits out its "
        "deadline — a hang at the far end with every step succeeding here. "
        "go shipped five of these; this seat had four.\n  "
        + "\n  ".join(offenders)
    )


def test_the_seam_itself_signs() -> None:
    """And the gate is only worth anything if the seam does the work.

    ⚠ **Without this row the gate above is satisfiable by deleting the
    signing** — every site would route through a `_send_locked` that signs
    nothing, and the ledger would read clean. A gate that cannot tell a
    working seam from an empty one is the *"check reporting clean while
    switched off"* shape.
    """
    source = source_text(PEER_PY)
    tree = parse_source(source)
    seam = next(
        n for n in cached_walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        and n.name == SIGNING_SEAM
    )
    # ⚠ **A CALL, not a mention.** `ast.dump` over the body also matches the
    # function-local `from … import sign_response_envelope`, so a seam that
    # imported the helper and then called something else read clean — measured
    # by renaming the call and watching this row pass.
    calls = {
        node.func.id
        for node in cached_walk(seam)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert "sign_response_envelope" in calls, (
        f"{SIGNING_SEAM}() no longer CALLS `sign_response_envelope` (it "
        f"calls {sorted(calls)}), so every response routed through it is "
        f"unsigned and the gate above reads clean"
    )
