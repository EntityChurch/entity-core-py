"""S-11 — a key signs only as its holder's decision. K-16.

> *"**A signer is never handed a bare hash:** it obtains the entity, decodes
> it, **recomputes its content hash**, checks its type, and decides from the
> decoded fields, under its own policy, that it makes this statement."*

.. rubric:: This seat has no signing oracle, and that is a measurement

`entity-core-go` found one in its own tree (F-2, `-06-g` §2.5): it *"re-signed
whatever capability sat at `system/capability/grants/{pattern}` 'to reproduce'
a handler grant's signature."* That is a signing oracle in the plainest form —
the bytes come from a tree path **anyone holding a capability on it can
rebind**, and the peer's identity key signs them.

Nothing here does that. Every `create_signature_entity` call signs the hash of
an entity the caller constructed in the same function. So this file's job is
not to fix a defect: it is to make that property **checkable**, because *"a
discipline with no enforcement point is theater."* The property is one AST
query away and the next signing site is one commit away.

.. rubric:: What the gate actually asserts, and what it cannot

It asserts **provenance of the target hash**: a direct `X.compute_hash()`, or
a local name whose assignment in the same function is one. That is the
mechanical half of *"never a bare hash"*.

It cannot assert the *policy* half — *"decides from the decoded fields, under
its own policy, that it makes this statement"* — because that is a judgement,
not a shape. The compensating control is the `ALLOWLIST` below: every target
hash whose provenance the AST cannot follow needs a sentence here saying where
it came from, which is a human reading the policy half once per site.

.. rubric:: K-16's other half is not reachable here yet

*"Every operation a peer exposes that signs an entity or hash supplied by its
caller refuses a bare hash and refuses a `session-proof`, a
`system/peer/revocation`, an EXECUTE and an EXECUTE_RESPONSE."* **This peer
exposes no such operation** — there is no co-sign surface, so there is nothing
for the type refusal to guard. `SDK-IDENTITY-INFRASTRUCTURE` §8.3's
`RequestSignature(…, request_entity_hash)` is the surface S-11's exception
(K-16b) is written for, and it is unbuilt here. Asserted below as an absence,
so that building it fails this file rather than quietly landing without the
guard.
"""

from __future__ import annotations

import ast
import pathlib

from tests.source_index import cached_walk, parse_source, source_text

PACKAGES = pathlib.Path(__file__).resolve().parents[2] / "packages"

SIGNING_FUNCTIONS = frozenset({"create_signature_entity"})

#: Target expressions whose provenance the AST cannot follow, each with the
#: reason it is safe. **A new entry is a claim that needs a reader**, which is
#: the point: the alternative is a gate that passes because its matcher got
#: looser.
ALLOWLIST: dict[tuple[str, int], str] = {}

#: The scanner must not quietly stop seeing the tree. Same guard the X-10
#: census carries, for the same reason: a query that matches nothing reports
#: byte-identically to a clean tree.
MINIMUM_SITES = 14


def _module_sources() -> list[tuple[str, str]]:
    return [
        (str(p.relative_to(PACKAGES)), source_text(p))
        for p in sorted(PACKAGES.rglob("*.py"))
    ]


def _recomputes_a_hash(node: ast.expr) -> bool:
    """Is this expression a `<something>.compute_hash(...)` call?"""
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "compute_hash"
    )


def _local_assignments(fn: ast.AST) -> dict[str, list[ast.expr]]:
    """Every simple-name assignment inside ``fn``, name → assigned values."""
    out: dict[str, list[ast.expr]] = {}
    for node in cached_walk(fn):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    out.setdefault(target.id, []).append(node.value)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.value is not None:
                out.setdefault(node.target.id, []).append(node.value)
    return out


def _unwrap(node: ast.expr) -> ast.expr:
    """Strip one layer of `_normalize_hash(...)` / `bytes(...)`.

    Both are shape-preserving wrappers that cannot change *where* a value
    came from, so unwrapping them keeps the gate's question about provenance
    rather than about spelling.
    """
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in ("_normalize_hash", "normalize_hash", "bytes")
        and node.args
    ):
        return node.args[0]
    return node


def _target_argument(call: ast.Call) -> ast.expr | None:
    """The `target_hash` argument, positionally (index 1) or by keyword."""
    for kw in call.keywords:
        if kw.arg == "target_hash":
            return kw.value
    if len(call.args) >= 2:
        return call.args[1]
    return None


def _signing_sites():
    """Yield ``(path, lineno, target_expr, enclosing_function)``."""
    for path, source in _module_sources():
        try:
            tree = parse_source(source)
        except SyntaxError:  # pragma: no cover - would be a broken file
            continue
        functions = [
            n for n in cached_walk(tree)
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
        for call in (n for n in cached_walk(tree) if isinstance(n, ast.Call)):
            name = (
                call.func.id if isinstance(call.func, ast.Name)
                else call.func.attr if isinstance(call.func, ast.Attribute)
                else None
            )
            if name not in SIGNING_FUNCTIONS:
                continue
            target = _target_argument(call)
            if target is None:
                continue
            enclosing = None
            for fn in functions:
                if fn.lineno <= call.lineno <= (fn.end_lineno or fn.lineno):
                    if enclosing is None or fn.lineno > enclosing.lineno:
                        enclosing = fn
            yield path, call.lineno, target, enclosing


def test_the_scanner_still_sees_the_tree():
    sites = list(_signing_sites())
    assert len(sites) >= MINIMUM_SITES, (
        f"only {len(sites)} signing site(s) found; the matcher has stopped "
        "seeing the tree, which reports byte-identically to a clean one"
    )


def test_no_key_signs_a_hash_it_did_not_recompute():
    """Every signing site's target is a locally recomputed entity hash.

    ⚠ One site **failed this on its first run**:
    `create_authenticated_request` read `execute_wire["content_hash"]` off the
    dict it had just built. The value was right, and right *incidentally* —
    the day `to_entity` returns a `content_hash` that came from anywhere but
    its own bytes, that line signs it. S-11 says *recompute*, and the one-line
    fix is what makes this gate's rule true at every site rather than at
    every site but one.
    """
    offenders: list[str] = []
    for path, lineno, target, enclosing in _signing_sites():
        expr = _unwrap(target)
        if _recomputes_a_hash(expr):
            continue
        if isinstance(expr, ast.Name) and enclosing is not None:
            assignments = _local_assignments(enclosing).get(expr.id, [])
            if assignments and all(
                _recomputes_a_hash(_unwrap(a)) for a in assignments
            ):
                continue
        if (path, lineno) in ALLOWLIST:
            continue
        offenders.append(f"{path}:{lineno} — target is {ast.dump(expr)[:90]}")

    assert offenders == [], (
        "S-11: a signer is never handed a bare hash — it recomputes the "
        "entity's content hash. Each site below signs a value whose "
        "provenance this gate cannot follow; either recompute at the site, "
        "or add it to ALLOWLIST with the sentence saying where it came "
        "from:\n  " + "\n  ".join(offenders)
    )


def test_this_peer_exposes_no_co_sign_surface():
    """K-16/K-16b guard the operation this peer does not have.

    S-11's exception exists for `SDK-IDENTITY-INFRASTRUCTURE` §8.3's
    `RequestSignature(…, request_entity_hash)`, which hands a constituent's
    key a hash chosen by a coordinator — so a compromised coordinator
    substitutes a recovery naming its own key. We implement no such
    operation, so there is nothing for the type refusal and the
    locally-defined-group check to guard.

    This asserts the **absence**, so that adding the surface fails here rather
    than landing quietly without its guard. When it is built, this row is
    replaced by K-16's own: a co-sign path that refuses a bare hash, refuses a
    `session-proof` / `system/peer/revocation` / EXECUTE / EXECUTE_RESPONSE,
    and refuses a multi-granter capability whose `signers` or `threshold`
    differ from a group definition held **locally** — *"checking only 'my hash
    is in `signers`' lets a coordinator pad the set with keys it holds."*
    """
    needles = ("request_entity_hash", "def request_signature", "def co_sign")
    found = [
        f"{path}: {needle}"
        for path, source in _module_sources()
        for needle in needles
        if needle in source
    ]
    assert found == [], (
        "a co-sign surface has appeared and K-16/K-16b's guards are not "
        f"built: {found}. S-11 forbids signing an entity taken from a caller "
        "for every authority-bearing type, with the multi-granter "
        "constituent as the single exception, and that exception requires a "
        "LOCALLY held group definition"
    )


def test_the_authority_bearing_types_are_named_in_one_place():
    """S-11 lists them, and a list nobody holds is not a check.

    ⚠ This is deliberately **not** an enforcement test — there is no code
    path to enforce it on (see the row above). It pins the list itself so
    that whoever builds the co-sign surface inherits the names rather than
    re-deriving them from the proposal, which is where one gets dropped.
    """
    from entity_core.protocol.signing_policy import AUTHORITY_BEARING_TYPES

    assert AUTHORITY_BEARING_TYPES == frozenset({
        "system/protocol/connect/session-proof",
        "system/peer/revocation",
        "system/protocol/execute",
        "system/protocol/execute-response",
        "system/capability/token",
    })
