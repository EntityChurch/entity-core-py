"""Capability verification and pattern matching.

V4 Two-Level Capability Model:
1. Handler scope - capability grants operation on handler via `handlers` field
2. Path scope - capability grants operation on path via `resources` field

Pattern syntax per spec v7.18 §5.4:
- "*" matches everything (recursive base case; bare * canonicalizes to /{local}/*)
- "pattern/*" subtree match (prefix)
- "/*/pattern/*" peer wildcard + subtree match
- "pattern" entity path (exact match)

All paths are absolute after canonicalization (start with /).
Peer-relative paths (no leading /) are resolved to /{local_peer_id}/path.

Handler matching:
- Grants have explicit `handlers` field for handler authorization
- No trailing slash convention - handlers field contains handler patterns directly

V6.0 Changes:
- handlers, resources, operations are now CapabilityScope objects
- Each scope has include/exclude arrays
- Added peers field for peer scope

v7.18 Changes:
- Absolute paths start with / (leading slash convention)
- normalize() produces /peer_id/path from entity://peer_id/path
- canonicalize() uses starts_with("/") instead of is_peer_id heuristic
- matches_pattern() uses /*/ for peer wildcard instead of */
- "self" token removed
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

from entity_core.capability.temporal import temporal_validity
from entity_core.capability.token import CapabilityScope, get_scope
from entity_core.crypto.identity import is_canonical_peer_id
from entity_core.utils.identity import is_peer_id
from entity_core.utils.path import path_rules_defect, validate_absolute_path

# Re-export for backward compatibility (some code may import from here)
__all__ = [
    "is_peer_id",
    "normalize",
    "canonicalize",
    "matches_pattern",
    "matches_scope",
    "matches_id_scope",
    "id_scope_pattern_matches",
    "scope_type_for_dimension",
    "ID_SCOPE",
    "PATH_SCOPE",
    "granter_frame_peer_id",
]

# §3.6's two scope types. A grant dimension's type is fixed by the dimension,
# not carried per value: the spec's pseudocode reads `scope.type` because its
# scope entity is typed by the `type_ref` in the §3.6 field spec, and the field
# spec is what pins `handlers`/`resources` to path-scope and `operations`/
# `peers` to id-scope. Deriving it from the dimension name is the same fact
# read from the same place; nothing on the wire changes.
PATH_SCOPE = "system/capability/path-scope"
ID_SCOPE = "system/capability/id-scope"

_SCOPE_TYPE_BY_DIMENSION = {
    "handlers": PATH_SCOPE,
    "resources": PATH_SCOPE,
    "operations": ID_SCOPE,
    "peers": ID_SCOPE,
}


def scope_type_for_dimension(dimension: str) -> str:
    """The §3.6 scope type of a grant dimension.

    Raises for an unknown dimension rather than defaulting: a new dimension
    silently inheriting one of the two matchers is the F40 defect arriving
    from the other direction, and there is no correct default (a path
    dimension matched literally over-refuses; an id dimension canonicalized
    over-grants — the A-SQL-008 ALLOW-bug class §5.2 names).
    """
    try:
        return _SCOPE_TYPE_BY_DIMENSION[dimension]
    except KeyError:
        raise ValueError(
            f"no scope type declared for grant dimension {dimension!r} — "
            "§3.6 fixes the type per dimension; add it there rather than "
            "picking a matcher at the call site"
        ) from None


# ---------------------------------------------------------------------------
# WITHDRAWN 0.8.2.24 (N1): there is NO matcher-side refusal of a contradicting
# `scope.type`, and re-adding one is a conformance defect, not hardening.
#
# 0.8.2.22's §5.2 had TWO clauses: (1) MUST NOT take the dispatch type from a
# received entity's `scope.type`, and (2) a `scope` whose declared `type`
# contradicts its dimension is a malformed token and MUST be refused
# `403 capability_denied`. This peer satisfied (1) structurally — the type
# comes from `scope_type_for_dimension`, keyed on the dimension name — and
# built (2) at four sites (SA-PY-60), on the argument that *dropping is not
# refusing*.
#
# **0.8.2.24 WITHDRAWS clause 2.** Three parties reached that independently
# (keystone's 45-peer wire census: `403` on zero; go's three-way source read;
# arch's own line-reads). The clause was unsatisfiable for the implementation
# clause 1 prescribes: a peer that does not read `scope.type` cannot observe a
# contradiction in it, so the refusal obliged re-introducing the exact field
# whose absence IS the safety property — plus a MUST-ignore exception — to
# reject a shape no conformant peer produces. Arch's §0: *"when a finding says
# nobody validates X, the fix is a rule about who SUPPLIES X; the refusal is
# what puts the mechanism back."*
#
# The replacement is a **MAY at admission** (`put`, §6.3), where a caller still
# exists to answer and the field has not yet been dropped. Deliberately NOT
# built here: it is a MAY, its cohort cost is zero, and a refusal go and rust
# do not make is a divergence this seat would be manufacturing out of an
# optional clause.
#
# Recorded rather than deleted silently, because a withdrawn rule leaves no
# failing test behind — the comment is the only thing that stops it coming
# back (the 0.8.2.13 `system/*` reservation, same shape, same file family).
# ---------------------------------------------------------------------------


def granter_frame_peer_id(
    capability_data: dict[str, Any],
    local_peer_id: str,
    resolve_identity: Callable[[bytes], dict[str, Any] | None],
) -> str | None:
    """V7 §PR-8: the canonicalization frame for a capability's *own* RESOURCE
    patterns is the **granter's** peer_id, not the verifier's local peer_id.

    A peer-relative grant pattern (bare ``*`` or ``foo/bar``) names the
    granter's namespace. For self-issued caps (granter == local verifier) the
    granter frame is byte-identical to ``local_peer_id``, so the distinction is
    latent — which is why every impl shipped using ``local_peer_id`` throughout
    and passed the same-peer-dominant test path. For a foreign-granter cap
    presented cross-peer (granter A's bare ``*`` evaluated at verifier B) the
    frame is load-bearing: ``*`` MUST resolve to ``/A/*`` (peer-local to the
    granter), never ``/B/*``. Using the verifier's frame admits a peer-local
    cap over a cross-peer surface — an authz under-enforcement (V2(a)).

    Resolves the granter identity via ``resolve_identity(granter_hash)`` and
    derives its wire peer_id.

    ⛔ **A granter that is PRESENT and does not derive returns ``None``, and
    the caller must refuse** (A-41, rev 10). This function used to fall back
    to ``local_peer_id`` in that case, on the argument that every fallback
    *"collapses to the correct self-issued frame"*. That argument holds for
    an **absent** or **multi-valued** granter and is false for an
    unresolvable one, which is the fail-open the clause names: *"a
    resolution that fails there is a refusal, never a fallback to the local
    peer, a default frame, or anything else … at one seat a granter that
    could not be found was framed at the local peer, so a foreign grant
    covered the local namespace."* Revision 9 made it reachable — carriage
    persists nothing, so a foreign granter's identity exists only in the
    request's `included`, and a consumer that reads the store alone finds
    nothing and then frames a foreign `*` on **our** namespace.

    The two fallbacks that remain are kept because each is a frame that is
    local **by construction**, not by failure:

    * **absent** — no granter field at all: nothing to frame but ourselves;
    * **multi-valued** — §5.5 M6 makes a multi-granter root valid only where
      this peer signed it, and S-11 (1) lets this peer sign only a group it
      holds, so the frame is local.

    Args:
        capability_data: The ``data`` field of the capability whose grant
            resource patterns are being matched.
        local_peer_id: The verifier's local peer ID — the frame for the two
            by-construction cases above, and **not** a failure fallback.
        resolve_identity: Callable mapping a granter identity hash to that
            identity entity (a dict carrying ``data.public_key``), or None.
            For a request, it MUST read the request's view before the store.

    Returns:
        The granter's peer_id; ``local_peer_id`` when the granter is absent
        or multi-valued; ``None`` when a present single granter does not
        resolve or does not derive — **refuse the request**.
    """
    granter = capability_data.get("granter")
    if not isinstance(granter, (bytes, bytearray)):
        return local_peer_id
    id_ent = resolve_identity(bytes(granter))
    if not id_ent:
        return None
    from entity_core.crypto.identity import peer_id_from_identity_entity

    return peer_id_from_identity_entity(id_ent) or None


def normalize(uri: str) -> str:
    """Normalize URI to absolute path by stripping entity:// scheme.

    Per spec v7.18 R3: entity://peer_id/path -> /peer_id/path.

    Args:
        uri: URI possibly with entity:// prefix.

    Returns:
        Absolute path (/peer_id/path) or unchanged input if no scheme.
    """
    if uri.startswith("entity://"):
        return "/" + uri[len("entity://"):]
    return uri


NEVER_MATCH = "/never-match"
"""The unmatchable value — §5.4 (0.8.2.20).

A single-segment absolute path whose first segment **cannot** be a peer_id
(``is_peer_id`` requires >= 46 Base58 characters and ``-`` is outside the
Base58 alphabet), so it is unreachable as a canonical path *by construction
rather than by prohibition*. Star-free, plain ASCII, greppable.

Three consumers are ruled, and all three are in this tree:

==================================  ==========================================
consumer                            rule
==================================  ==========================================
:func:`matches_pattern`             MUST return False for **either** operand
``validate_absolute_path``          MUST error — it does, by construction, and
                                    this is the designed destination for the
                                    diagnostic :func:`canonicalize` no longer
                                    raises
storage / tree access               MUST NOT store, key, or resolve it
==================================  ==========================================
"""


def is_pattern(path: str) -> bool:
    """§5.2's ``is_pattern`` — does this path carry a wildcard?

    Named rather than inlined because three rules now key on it: §5.2's
    concrete-target validation (a pattern goes through matching, not tree
    access), §3.3's ``malformed_resource`` arm (a resource-**requiring**
    operation takes a concrete path), and §5.2's pattern-target grant-exclude
    walk.
    """
    return "*" in path


def canonicalize(path: str, local_peer_id: str) -> str:
    """Resolve path to absolute form per V7 §5.4 (R2). **Total** (0.8.2.20).

    .. rubric:: The return domain is *a canonical path OR* :data:`NEVER_MATCH`

    0.8.2.20 (R11) makes this function total: malformed input yields the
    sentinel rather than an error return or a pass-through, *"because every
    normative call site of this function is a matcher with no error channel to
    consume one."* The diagnostic belongs at admission (§6.5), which has a
    caller to answer — here that is `validate_absolute_path` at the dispatch
    boundary, which :data:`NEVER_MATCH` fails by construction.

    **What changed and what did not.** Reserved (``./``, ``../``) and
    ambiguous bare-peer-wildcard (``*/``) input used to pass through
    unchanged, on the argument that a non-absolute string matches no canonical
    ``/{peer_id}/...`` target and is therefore fail-closed anyway. That
    argument is *true of every input we could name* and is exactly the shape
    0.8.2.20 refuses to rest on: §5.4 says safety **MUST NOT** rest on a value
    merely *looking* unmatchable, because :func:`matches_pattern` returns True
    for a bare ``"*"`` operand and one recursion step can produce one. The
    sentinel moves the property from *nothing happens to match it* to *the
    matcher refuses it by name*.

    - Strips entity:// scheme first (via normalize)
    - Reserved ``./`` / ``../`` and bare ``*/`` -> :data:`NEVER_MATCH`
    - Already absolute (starts with /) -> pass through
    - Bare "*" -> /{local_peer_id}/* (peer-relative wildcard)
    - Peer-relative path -> /{local_peer_id}/{path}

    Args:
        path: Path or pattern to canonicalize.
        local_peer_id: The local peer's ID for expansion.

    Returns:
        An absolute path starting with ``/``, or :data:`NEVER_MATCH`.
    """
    # First normalize (strip entity:// if present)
    path = normalize(path)

    # Reserved directory-relative and ambiguous bare-peer-wildcard prefixes
    # are UNREPRESENTABLE, not merely unmatched (§5.4, 0.8.2.20). Returning the
    # sentinel rather than raising is what keeps a malformed *grant* pattern
    # from raising mid-capability-check and dropping the connection (§1.11
    # fail-closed / F5 — the malformed-resource-pattern probe), while making
    # the refusal a matcher rule instead of an accident of string shape.
    if path.startswith("./") or path.startswith("../") or path.startswith("*/"):
        return NEVER_MATCH

    # Already absolute
    if path.startswith("/"):
        return path

    # Bare wildcard -> local peer, all paths
    if path == "*":
        return f"/{local_peer_id}/*"

    # Peer-relative -> prepend /{local_peer_id}/
    return f"/{local_peer_id}/{path}"


def matches_pattern(pattern: str, uri: str) -> bool:
    """Check if URI matches capability pattern per v7.18 R6.

    Both arguments MUST be canonicalized (absolute) before calling.
    The "*" check handles the recursive base case from peer wildcard stripping.

    Args:
        pattern: The canonicalized pattern (may contain wildcards).
        uri: The canonicalized URI to check.

    Returns:
        True if the URI matches the pattern.
    """
    # NEVER_MATCH never matches, in EITHER operand (§5.4, 0.8.2.20). This arm
    # is FIRST and is a matcher rule, not a property of the string: the arm
    # directly below returns True for a bare "*" operand, so safety MUST NOT
    # rest on a value merely looking unmatchable.
    if pattern == NEVER_MATCH or uri == NEVER_MATCH:
        return False

    # Universal match (also base case for /*/* recursion)
    if pattern == "*":
        return True

    # Peer wildcard: /*/rest — match any peer's subtree
    if pattern.startswith("/*/"):
        remainder = pattern[3:]  # Strip "/*/"
        # URI is /{peer_id}/rest — find the second /
        if not uri.startswith("/"):
            return False
        slash = uri.find("/", 1)
        if slash < 0:
            return False
        uri_after_peer = uri[slash + 1:]
        return matches_pattern(remainder, uri_after_peer)

    # Subtree match: pattern/*
    if pattern.endswith("/*"):
        prefix = pattern[:-1]  # Remove trailing *
        return uri.startswith(prefix)

    # Exact match
    return uri == pattern


def strip_wildcard(pattern: str) -> str:
    """§5.2's ``strip_wildcard`` — the prefix a pattern constrains.

    A concrete path is returned unchanged, which is what makes
    :func:`patterns_overlap` correct for the mixed concrete/pattern case.
    """
    if pattern.endswith("/*"):
        return pattern[:-2]
    if pattern == "*":
        return ""
    return pattern


def patterns_overlap(a: str, b: str) -> bool:
    """§5.2's ``patterns_overlap`` — could any concrete path match both?

    Core -M DRAFT 2 (``PROPOSAL-POST-0.8.3.33-M-A-PEER-WILDCARD-OVERLAPS-THE-
    PEER-IT-STANDS-FOR`` §4), transcribed in its order.

    ⛔ **The ERROR DIRECTION is the contract (M2).** A wrong ``True`` refuses
    more than it must; a wrong ``False`` is an authorization hole, because the
    pattern arms of :func:`check_resource_scope` and
    :func:`check_path_permission` ``continue`` past a grant exclude this calls
    disjoint. Compared as characters, ``/*/secret`` and ``/{P}/secret`` share
    no prefix, so a grant ``/*/*`` except ``/*/secret/*`` admitted the target
    ``/{P}/secret/*`` — and SUBSCRIPTION §2.3 then pushed the excluded bodies.

    - **A concrete operand first (M3)** — answered by :func:`matches_pattern`,
      exactly. As prefixes ``/{P}/a`` and ``/{P}/a/*`` overlap, yet §5.4
      gives a subtree no node arm and they share no path; the prefix reading
      refused a target ``/{P}/a/*`` under a grant excluding the node.
    - **The peer wildcard next (M1)** — either operand beginning ``/*/``
      drops the first segment of both, the step ``matches_pattern`` takes.
    - The character-prefix comparison stays for the rest. It over-answers
      (``/{P}/sec/*`` against ``/{P}/secret/*``), which is the safe direction
      and -M §6 item 1's open question.
    """
    # §5.2 writes matches_pattern(path, pattern); this module's order is
    # (pattern, uri) — see `is_covered_by`.
    if not is_pattern(a):
        return matches_pattern(b, a)
    if not is_pattern(b):
        return matches_pattern(a, b)
    if a.startswith("/*/") or b.startswith("/*/"):
        return patterns_overlap(after_peer(a), after_peer(b))
    prefix_a = strip_wildcard(a)
    prefix_b = strip_wildcard(b)
    return prefix_a.startswith(prefix_b) or prefix_b.startswith(prefix_a)


def after_peer(p: str) -> str:
    """-M's ``after_peer``: ``p`` without its first segment.

    ``/{seg}/rest`` → ``rest``; a path of one segment has nothing after it,
    ``""``; bare ``*`` matches everything and is returned unchanged.

    ``/*`` is one segment, but it is a pattern for every path of every peer,
    so what follows its peer is every path: ``*`` (-M Amendment 1). Returned
    as ``""`` it made ``/*`` disjoint from ``/*/secret/*``, and an exclude of
    the second under a grant of the first was skipped.
    """
    if p == "*" or p == "/*":
        return "*"
    second_slash = p.find("/", 1)
    if second_slash < 0:
        return ""
    return p[second_slash + 1:]


def is_covered_by(
    path_or_pattern: str, pattern_set: list[str], local_peer_id: str,
) -> bool:
    """§5.2's ``is_covered_by`` — does some pattern in the set cover the input?

    Note the argument order against :func:`matches_pattern`. The spec writes
    ``matches_pattern(path, pattern)`` and this module writes
    ``matches_pattern(pattern, uri)`` — the two are **reversed**, consistently,
    at every call site in this file. Stated here because this function is the
    one place both orders appear in one expression.
    """
    return any(
        matches_pattern(canonicalize(p, local_peer_id), path_or_pattern)
        for p in pattern_set
    )


#: The frame used when asking whether a pattern is unmatchable. The verdict is
#: **frame-independent** — :func:`canonicalize` decides ``NEVER_MATCH`` on the
#: ``./`` / ``../`` / ``*/`` prefix alone and never consults the peer id — so
#: any frame gives the same answer and passing a real one would imply a
#: dependence that does not exist. Pinned by
#: ``test_the_unmatchable_verdict_is_frame_independent``.
_ANY_FRAME = "1" * 46


def is_unmatchable_pattern(pattern: str) -> bool:
    """True iff *pattern* canonicalizes to :data:`NEVER_MATCH` (§5.4).

    .. rubric:: Why a predicate rather than an inline comparison

    The sentinel's safety is **directional** (§5.4, 0.8.2.21). *Matches
    nothing* is fail-**closed** in an ``include`` — covers nothing, so the
    grant grants nothing — and fail-**OPEN** in an ``exclude``: it carves out
    nothing, so **the grant is silently wider than its author wrote**, with no
    error anywhere, because the sentinel is designed not to raise.

    ``matches_pattern`` therefore stays **uniform over its operands** — it
    cannot know which side it is on, and a matcher that guessed would be
    untranscribable. The position-dependent reading belongs where the position
    is known, which is every ``exclude`` loop in this module.
    """
    return canonicalize(pattern, _ANY_FRAME) == NEVER_MATCH


def inadmissible_resource_path(entry: Any, local_peer_id: str) -> str | None:
    """§6.5 resource admission — **F157**, and it is EXACTLY three causes.

    > *"Each entry of `execute.resource.targets` AND of
    > `execute.resource.exclude`, **as written**, breaking §1.4's path rules
    > (a null byte, an empty segment), or canonicalizing to `NEVER_MATCH` →
    > `400 invalid_path`."* (§6.5, §5.4, 0.8.3.29; amended by D-15 and D-16)

    ``None`` admits. A string admits or is refused on its own text; the
    caller loops both members.

    .. rubric:: ⛔ What F157 rules OUT of admission, and why

    **`validate_absolute_path`'s peer-id test is not an admission rule,
    because an entry MAY BE A PATTERN.** This seat ran the whole of
    `validate_absolute_path` here, so it answered `400 invalid_path` to

    * `targets: ["/*/*"]` and `exclude: ["/*/secret"]` — any pattern whose
      first segment is `*`, which §3.2 permits in terms (*"patterns
      (trailing `*`) are permitted"*, and grant `resources` patterns are the
      same language);
    * `"/"`, and any entry whose first segment is not peer-id-shaped.

    go had the identical defect and fixed it at `13352ad`; its relay says
    *"do not copy go's old admission."* **We had it independently** — which
    is the useful datum, because it means the over-refusal is what a careful
    reader of §5.4 writes, not something one seat mistyped.

    ⚠ **Nothing is admitted that was refused before.** A concrete target
    that is not a usable absolute path still fails **closed**, one step
    later, at `check_resource_scope` — as `403 capability_denied` rather
    than `400 invalid_path`. What moves is which step answers, and with it
    the code: `400` says *"your bytes are wrong"* to a caller whose bytes
    may be a perfectly good pattern.

    ⚠ **Why a test that only drove refusals could not see it.** go's D-14
    test *"drove 12 refused inputs and no admitted one"*, so every refusal
    it asserted was correct and the class it over-refused was invisible.
    Every row in `test_member_types_and_admission_0_8_3_29.py` is paired
    with an admitted one for that reason.

    .. rubric:: ⭐ The control-character question is RULED, and this seat was
       the half that admitted

    §1.4 used to say *"paths MUST NOT contain null bytes"* and nothing about
    the other C0 controls, so `targets: ["a\\x01b"]` was `400 invalid_path`
    at go and admitted here, left for scope to answer. **D-16 rules for the
    wider rule and puts it at admission**, which is this site: the refusal
    is now one answer at every scope, ahead of scope, because an inadmissible
    path is a fault in the caller's own bytes.

    ⚠ **The divergence was recorded here rather than quietly reconciled, and
    that is what got it ruled.** Both seats refused the range at *storage*
    already, each citing a §1.4 sentence that did not exist; the only visible
    disagreement was at admission, and it surfaced because this docstring said
    *"one divergence, deliberate"* instead of matching go. **Arch ruled against
    the reading this seat held** — the argument being that paths cross peers,
    so the path set must be one set — and the cost of having held it was one
    probe row, while the cost of having silently matched go would have been an
    unwritten rule three builds shared.

    ⚠ **go measured the ordering defect this closes, and it was invisible to a
    refusal-only test.** `targets: ["…/a\\x01b"]` under a child whose
    `operations` exclude `get` answered `403 capability_denied` — and so did
    the control on `…/ab`. Two `403`s, one of which should have been a `400`:
    the refusal existed (at storage, under a grant that reached it) and ran
    **after** scope, so the only input that could tell the two apart is one
    whose scope answer differs from its admission answer. **A row that drives
    one grant cannot see where in the chain its answer came from.**
    """
    if not isinstance(entry, str):
        # Member types already refused a non-text entry (`invalid_request`),
        # so this arm is unreachable from the wire. It is here because the
        # in-process sub-dispatch seam reaches admission too, and a
        # fail-closed answer beats a TypeError.
        return f"a resource path is {type(entry).__name__}, and a path is text"

    # ⭐ **§1.4's path rules, on the NORMALIZED entry, in the one predicate
    # that states them** (D-15 ruling 2, D-16 ruling 3, F163).
    #
    # > *"each entry of `targets` and `exclude`, normalized (§1.4) and
    # > otherwise as written, breaking §1.4's path rules, or canonicalizing to
    # > `NEVER_MATCH` → `400 invalid_path`"*
    #
    # This replaces a null-byte test and a hand-rolled empty-segment walk.
    # Both were right about their own cause and neither was §1.4's rule: the
    # null byte is one of **thirty-three** code points the rule names, and
    # D-16 is what closed the distance.
    #
    # ⚠ **Normalizing FIRST is D-15, and the `entity://` scheme's own `//` is
    # why it matters.** Reading the scheme's slashes as an empty segment is a
    # defect this check shipped with for one test run: a target written
    # `entity://<peer>/system/inbox/<id>` — which is what this peer's own
    # subscription delivery writes — was refused `400 invalid_path`, so every
    # notification to an inbox failed. **Found by the suite, not by the
    # probe**: every row in the admission probe spells its targets as paths,
    # so none of them could see it.
    #
    # D-15 now rules that shape in by name — *"the scheme is not a
    # segment"* — and the admitted set grows only by the second spelling of
    # addresses already admitted: `entity://{p}/x` normalizes to `/{p}/x` and
    # is answered by scope, while `entity://{p}//x` → `/{p}//x` and
    # `entity:///x` → `//x` are still refused. The leading-`/` and
    # trailing-`/` trimming the old walk did is gone with it: `"//" in path`
    # is the rule, and `/{p}/x/` was admitted before and is admitted now.
    rules_defect = path_rules_defect(normalize(entry))
    if rules_defect is not None:
        return rules_defect

    # A `NEVER_MATCH` form — `./`, `../`, or a leading `*/`. Refused here so
    # no inbound request ever reaches `effective_targets`' sentinel arm,
    # which is why that arm is in-process only (F156).
    if is_unmatchable_pattern(entry):
        return (
            f"{entry!r} canonicalizes to the NEVER_MATCH sentinel, so it "
            f"names nothing (§5.4)"
        )
    return None


#: The **path-scope** grant dimensions (§5.2). Only these are canonicalized, so
#: only these can yield the sentinel. ``operations`` and ``peers`` are
#: *id-scope* — compared as literal identifiers, and §5.2 says in terms that
#: *"an id dimension canonicalized is a conformance defect"* — so
#: ``canonicalize`` is never applied to them and 0.8.2.21's MUST, which is
#: written as ``canonicalize(pattern) == NEVER_MATCH``, cannot bind them.
#:
#: **An id-scope exclude can nonetheless match nothing** (``*/foo`` is a
#: literal no operation name can equal), which is the same fail-open shape one
#: dimension over and is NOT ruled. Deliberately not invented here — refusing
#: it would refuse capabilities `entity-core-go` and `entity-core-rust` mint.
#: Routed as SA-PY-53.
_PATH_SCOPE_DIMENSIONS = ("handlers", "resources")


def unmatchable_scope_pattern(grants: Any) -> tuple[str, str, str] | None:
    """The first ``(dimension, side, pattern)`` that is unmatchable, or None.

    §5.4 (0.8.2.21): *"a capability any of whose scope patterns canonicalizes
    to ``NEVER_MATCH`` MUST be refused"* — at mint, at delegation, and at chain
    verification.

    **Both sides, not just ``exclude``.** The security argument is about the
    exclude side, but the MUST is written over *any* scope pattern, and an
    unmatchable ``include`` is a grant that grants nothing — dead authority its
    author will debug later. Refusing at authoring is the only moment the
    **granter** — the party a silent widening harms — is still present to be
    told.
    """
    if not isinstance(grants, list):
        return None
    for grant in grants:
        if not isinstance(grant, dict):
            continue
        for dimension in _PATH_SCOPE_DIMENSIONS:
            scope = grant.get(dimension)
            if not isinstance(scope, dict):
                continue
            for side in ("include", "exclude"):
                patterns = scope.get(side)
                if not isinstance(patterns, list):
                    continue
                for pattern in patterns:
                    if isinstance(pattern, str) and is_unmatchable_pattern(pattern):
                        return (dimension, side, pattern)
    return None


def matches_scope(
    scope: CapabilityScope | dict[str, Any],
    value: str,
    local_peer_id: str,
) -> bool:
    """Check if a value matches a **path-scope** capability scope — §5.2
    `matches_scope`.

    A value matches if at least one `include` pattern matches it and no
    `exclude` pattern does.

    .. rubric:: ⛔ BOTH SIDES CANONICALIZE, and omitting it was a live fail-open

    §5.2's `matches_scope` dispatches on the dimension's §3.6 scope type, and
    for a **path-scope** the normative pseudocode is explicit::

        ; path-scope: canonicalize both sides, then pattern-match (§1.4, §5.4).
        return matches_pattern(canonicalize(value, local_peer_id),
                               canonicalize(pattern, local_peer_id))

    This function pattern-matched the **raw** strings. The `handlers` dimension
    is a path-scope and `handler_pattern` arrives peer-relative
    (``system/tree``), so an **absolute** `handlers` exclude could not fire:
    ``exclude: ["/{local}/system/tree"]`` was compared against
    ``"system/tree"``, did not match, and carved out **nothing** — a grant
    written to deny a handler authorized it.

    ⚠ **An exclude that silently carves out nothing is this repo's most
    repeated defect shape** (§2.4 `exclude`, the `peers` dimension, the
    resolver ceiling, the advertisement filter, the listing filter). Here it
    arrived through the *frame* rather than through a missing check: the
    exclude loop was present and correct and was being handed values it could
    never match. `entity-system-architecture` read it off this tree at
    `dev` @ `79883d5` and routed it through go's `ROUTING-2026-10-03-b` §2.

    The `include` side was wrong in the safe direction — an absolute include
    matched nothing, so the grant was narrower than written rather than
    wider — which is why nothing failed and why only the exclude half is a
    security finding.

    .. rubric:: ``local_peer_id`` is REQUIRED and has no default

    Same discipline as §6.3's `handler_pattern` (0.8.2.23): a frame with a
    permissive default is a wire decision with no call site to review it, and
    *"a call site that cannot name its frame"* is the bug. Passing ``""``
    reproduces the old raw-string behaviour, so it is spelled out at the one
    call site that genuinely has no peer context rather than hidden in a
    signature.

    ⚠ **Path-scope ONLY.** `operations` and `peers` are id-scope and take
    :func:`matches_id_scope`; routing an id-scope value here is the 0.8.2.24 N2
    defect, and canonicalizing an operation name would turn it into an address.
    """
    if isinstance(scope, dict):
        scope = CapabilityScope.from_dict(scope)

    canonical_value = canonicalize(value, local_peer_id)

    # Check if any include pattern matches
    matched = False
    for pattern in scope.include:
        if matches_pattern(canonicalize(pattern, local_peer_id), canonical_value):
            matched = True
            break

    if not matched:
        return False

    # Check if any exclude pattern matches
    if scope.exclude:
        for raw_pattern in scope.exclude:
            pattern = canonicalize(raw_pattern, local_peer_id)
            # AN UNMATCHABLE EXCLUDE EXCLUDES EVERYTHING (§5.2, 0.8.2.21;
            # SCOPED TO PATH-SCOPE 0.8.2.24 N2). A granter writing
            # `exclude: ["*/secret"]` for *not `secret`, in any peer's
            # namespace* otherwise gets an exclusion that carves out nothing.
            #
            # ⛔ This comment used to read *"reached by every dimension of
            # every grant, so this is the widest of the three arms"* — and
            # that sentence is why nobody looked. It was FALSE as a design
            # statement (this is the PATH-scope matcher; `operations` and
            # `peers` take `matches_id_scope`) and TRUE as a description of
            # the call graph, because four call sites routed an id-scope
            # value here. 0.8.2.24 N2 is exactly that: the sentinel is a §5.4
            # PATH-canonicalization sentinel, it has no meaning on an id-scope
            # dimension, and applying it there denies the WHOLE dimension on a
            # property unrelated to whether the exclude carves anything out —
            # an `operations` exclude of `*/apply` is an ordinary literal to
            # the matcher that will evaluate it and an escaping path to the
            # canonicalizer. The guard is correct HERE; what was wrong was who
            # was calling here. Keep it path-scope-only by keeping the call
            # sites honest, not by adding a dimension parameter.
            #
            # ⚠ On the RAW pattern: `is_unmatchable_pattern` canonicalizes
            # internally (against its own `_ANY_FRAME`), so handing it an
            # already-canonical value would canonicalize twice and can change
            # the verdict.
            if is_unmatchable_pattern(raw_pattern):
                return False
            if matches_pattern(pattern, canonical_value):
                return False

    return True


def id_scope_pattern_matches(pattern: str, value: str) -> bool:
    """One id-scope pattern against one raw value — §5.2 `scope_value_matches`,
    the ``system/capability/id-scope`` arm.

    Exactly two wildcard forms and no path transforms: bare ``*`` matches any
    value, a trailing ``/*`` matches by **literal** segment-prefix, everything
    else is string equality. The §5.4 transforms are the thing this arm exists
    to refuse — no leading-``/`` universal-scope reading, no ``/*/`` interior
    peer-wildcard, no peer-relative qualification. So ``/*/*`` is a literal
    that matches nothing, not a universal wildcard, and ``entity://…`` is a
    string, not an address.
    """
    if pattern == "*":
        return True
    if pattern.endswith("/*"):
        return value.startswith(pattern[:-1])
    return value == pattern


def matches_id_scope(
    scope: CapabilityScope | dict[str, Any], value: str,
) -> bool:
    """`matches_scope` for a ``system/capability/id-scope`` dimension
    (``operations``, ``peers``) — §5.2, pseudocode corrected at 0.8.2.16.

    Split out from :func:`matches_scope` rather than selected by a parameter
    so that **which matcher a dimension uses is visible at the call site**.
    §5.2 states the split as normative and says an id dimension canonicalized
    is a conformance defect; a defect that consists of reaching for the wrong
    helper is one a reader has to be able to see.

    Note for anyone measuring this: on the values these two dimensions can
    carry, this function and :func:`matches_scope` **agree** — the §5.4
    transforms all require a leading ``/`` on the *value*, and an operation
    name or a peer id never has one. The divergence this split forecloses is
    a future call site that canonicalizes the value before matching, which is
    exactly how the delegation path (:mod:`entity_core.capability.delegation`)
    came to canonicalize operation excludes.
    """
    if isinstance(scope, dict):
        scope = CapabilityScope.from_dict(scope)

    if not any(id_scope_pattern_matches(p, value) for p in scope.include):
        return False
    if scope.exclude:
        for pattern in scope.exclude:
            if id_scope_pattern_matches(pattern, value):
                return False
    return True


#: The pseudocode terminal :func:`extract_peer` returns for a uri that targets
#: NO peer — post-`0.8.3.30` D item 1. A value like `NEVER_MATCH`, never on the
#: wire, and **not a peer-id**, so §3.6's id-scope rule (*"a comparand that is
#: not a peer-id satisfies no grant `[MUST]`"*) refuses it.
#:
#: ⚠ **Deliberately not the local peer and not the raw authority.** D §3
#: rejects both: the local fallback *"reads a malformed authority as local"*,
#: which every unscoped grant then covers; and returning `X` itself *"calls a
#: string that is not a peer a target"* and leaves the function disagreeing
#: with dispatch. Two implementations in the cohort did each.
NO_PEER = "\x00NO_PEER"


def dispatch_path(uri_or_path: str, local_peer_id: str) -> str | None:
    """The dispatch chain, as one function — post-`0.8.3.30` D item 1.

    `normalize`, then `canonicalize`, then `validate_absolute_path`. Returns
    the canonical absolute path, or ``None`` when the chain refuses it.

    ⭐ **It exists so that there is exactly ONE parser of a uri.** D's §1:
    *"Two parsers of one uri are how the disagreement arose. With one,
    `extract_peer` and the dispatch chain cannot disagree, whatever input they
    are given."*
    """
    canonical = canonicalize(normalize(uri_or_path), local_peer_id)
    from entity_core.utils.path import validate_absolute_path

    if validate_absolute_path(canonical) is not None:
        return None
    return canonical


def extract_peer(uri_or_path: str, local_peer_id: str) -> str:
    """The peer a uri targets — §5.2 ``extract_peer``, replaced by D item 1.

    > ```
    > extract_peer(uri, local_peer_id):
    >   canonical = dispatch_path(uri, local_peer_id)
    >   if canonical is error: return NO_PEER
    >   return split(canonical[1:], "/")[0]
    > ```

    ``entity://{R}/system/tree`` and ``/{R}/system/tree`` both target R; a
    peer-relative path targets the local peer, because canonicalization
    qualifies it with ``local_peer_id``.

    ⛔ **`entity://X/p` where `X` is not a peer_id targets NO peer, and this
    function used to answer *the local peer* for it** (F195). §1.4's grammar
    is `"entity://" peer_id "/" path`, and the dispatch chain already refuses
    anything else — `canonicalize` leaves an absolute path alone and
    `validate_absolute_path` refuses a first segment that is not a peer_id,
    `400 invalid_path`. **The one place that read it differently was here**,
    which took the raw uri, split a first segment the text never defines, and
    fell back to local. So the address check and the permission check
    disagreed about one input.

    **Why the fallback is wrong rather than merely odd.** It exists for
    *peer-relative* input: `system/tree` names the local tree. A
    fully-qualified uri is written precisely to name a peer, so a fallback
    there substitutes a target the caller did not write — and on internal
    dispatch that is the class Dimension 4 exists for: a sub-dispatch naming a
    malformed foreign authority was checked against the **local** peer's
    scope, which every unscoped grant covers.
    """
    canonical = dispatch_path(uri_or_path, local_peer_id)
    if canonical is None:
        return NO_PEER
    segment = canonical[1:].split("/", 1)[0]
    return segment or NO_PEER


def peers_scope_readable(peers_scope: dict[str, Any] | Any) -> bool:
    """§5.2 `peers_scope_readable` — can the verifier READ this scope at all?

    0.8.3.21: *"Every value is `*` or a peer-id (§3.6 rule 2). A grant whose
    scope fails this satisfies no dispatch, WHICHEVER position the value sits
    in: an unreadable exclude must not carve out nothing, and an unreadable
    include must not grant. A received capability is signed and is not
    repaired."*

    .. rubric:: ⛔ The include/exclude ASYMMETRY is what this deletes

    The rule this replaces dropped an unresolvable `include` and refused the
    whole grant on an unresolvable `exclude` — two dispositions, because a
    canonicalizer that could fail needed a policy for each position. That
    asymmetry is where the **exclude fail-open** lived: a non-canonical
    `exclude:[Y]` that could not be resolved carved out *nothing*, so Y was
    admitted by a grant written to deny it.

    One disposition now serves both positions and **fails closed in both**:
    authority is never computed from a scope the verifier cannot read. The
    fail-open closes *structurally* — there is no "unresolvable exclude admits
    the peer" path left to guard, which is why no tri-state is needed here.

    .. rubric:: 0.8.3.24 — this is now ONE DIMENSION of :func:`grant_readable`

    `.21` wrote the rule for `peers` alone, because `peers` was the dimension
    whose values could be unreadable. `.24` generalizes it to the whole grant
    and to every dimension, and :func:`grant_readable` is the predicate every
    authority decision runs. This function survives as the ``is_peers=True``
    arm of :func:`scope_readable`; it is **not** an authority gate on its own
    any more.
    """
    return scope_readable(peers_scope, is_peers=True)


def scope_readable(scope: Any, *, is_peers: bool) -> bool:
    """§5.2 `scope_readable` — can the verifier read this one scope? (0.8.3.24)

    *"A scope is readable when it is a map whose `include` is an array of text
    strings and whose `exclude`, if present and not null, is too. On `peers`
    every value is also `*` or a peer-id (§3.6). An absent scope is not a
    map."*

    ⚠ **`include` must be PRESENT and an array**, which is not the same as
    *"if present, an array"*. :meth:`CapabilityScope.from_dict` defaults a
    missing `include` to ``[]`` — fine for a mint-side constructor, fatal as a
    readability test, because an absent `include` then reads as *"grants
    nothing"* where the rule is *"this grant satisfies nothing"*. The two agree
    on an `include` and disagree on an `exclude`.
    """
    if not isinstance(scope, dict):
        return False
    include = scope.get("include")
    if not isinstance(include, list):
        return False
    exclude = scope.get("exclude")
    if exclude is not None and not isinstance(exclude, list):
        return False
    for value in [*include, *(exclude or [])]:
        if not isinstance(value, str):
            return False
        if is_peers and value != "*" and not is_canonical_peer_id(value):
            return False
    return True


def grant_readable(grant: Any) -> bool:
    """§3.6 / §5.2 `grant_readable` — **a grant the verifier cannot read grants
    nothing** `[MUST]` (0.8.3.24).

    A precondition on the grant, *"checked before any dimension is matched, by
    every algorithm that decides authority from a grant"*: `check_permission`,
    `check_grant_covers`, `check_path_permission` and through it every listing
    (§6.3), `grant_subset` (§5.6), and any extension algorithm that filters by
    grant.

    Readable means: a map; `handlers`, `resources` and `operations` each
    present and readable; `peers`, if present and not null, readable and
    holding only ``*`` and peer-ids; `constraints` and `allowances`, if present
    and not null, maps.

    .. rubric:: ⛔ The MISSING-DIMENSION arm is the live security hole, and a
       matcher-level test cannot see it

    §3.6: *"a missing required dimension must not be skipped — `resources` is
    consulted only when a resource is present, so a matcher-level test never
    sees it on a resource-less request."*

    That is the whole mechanism. :func:`get_scope` turns a missing or ill-typed
    dimension into ``CapabilityScope(include=[])`` with **no error**, and a
    ``null`` does the same. Where the dimension is consulted that empty scope
    fails closed and looks correct; where it is **not** consulted — a
    `system/tree` `get` carrying no `resource` never reads `resources` at all —
    it is skipped, and a grant missing `resources` entirely authorizes the
    request. Every test written about the resources matcher passes.

    ⛔ **This was LIVE at `entity-core-go` and is keystone's mechanism exactly**
    (`ROUTING-2026-10-05-a` §1). go's typed decoder turned a missing
    `resources` into an empty scope, the dimension was consulted only when a
    resource was named, and the result was a **fail-open**. This seat answered
    `403` on go's G-2 probe rather than `200`, so it did not have go's defect on
    that input — but it had the same `get_scope` leniency underneath, and *"the
    probe happened to hit a dimension we do match"* is not a property. The
    predicate is the property.

    .. rubric:: Filtering and continuing is wrong in BOTH directions

    §3.6: *"Filtering an unreadable value and continuing narrows an `include`
    but widens through an `exclude`, and treating a missing dimension as empty
    fails closed where the dimension is consulted and open where it is not.
    Both directions are closed by refusing to compute authority from a grant
    the verifier cannot read."*

    A received capability is **signed and is not repaired**.

    .. rubric:: ⚠ Each grant is judged ALONE — and that is a bound on strictness

    §3.6 item 2: *"one unreadable grant does not void a readable sibling in the
    same token, at dispatch or as a delegation parent."* Refusing the whole
    token is fail-closed and **still wrong**: `.24` makes attenuation per grant
    *pair* (§5.6), so voiding the token voids a readable sibling that really
    does cover the child. go hit this building its own share and says so
    (`ROUTING-2026-10-05-a` §3 item 2). Hence a predicate called per grant
    inside each loop, never a validation pass over the token.

    ⛔ **And an unreadable grant is never re-encoded** (go's item 3): marking it
    rather than rejecting it means any path that re-emits it would publish a
    well-formed grant the granter never signed. Nothing here writes grants;
    this predicate only ever answers *"no"*.
    """
    if not isinstance(grant, dict):
        return False
    # Required, no default — `in` rather than `.get() is not None` would admit
    # an explicit `null`, which §3.6 calls unreadable on a required dimension
    # ("a present CBOR null on an OPTIONAL field is absent"). `scope_readable`
    # answers both: `None` is not a map.
    for dimension in ("handlers", "resources", "operations"):
        if not scope_readable(grant.get(dimension), is_peers=False):
            return False
    peers = grant.get("peers")
    if peers is not None and not scope_readable(peers, is_peers=True):
        return False
    # §3.6: *"a non-map `constraints`/`allowances` makes the grant
    # unreadable."* This is the arm go found in its own query handler, where an
    # unreadable `constraints` meant to RESTRICT `type_scope` silently dropped
    # the narrowing and leaked every type (P-1, `ROUTING-2026-10-03-b` §1).
    # Closing it here closes it for every consumer at once, including the ones
    # that read `constraints` raw.
    for narrowing in ("constraints", "allowances"):
        value = grant.get(narrowing)
        if value is not None and not isinstance(value, dict):
            return False
    return True


def readable_grants(capability_data: Any) -> list[dict[str, Any]]:
    """The grants of ``capability_data`` that satisfy :func:`grant_readable`.

    §3.6: *"A received token whose `grants` is absent or not an array holds no
    grants."* Used by the grant loops that iterate rather than index, so the
    precondition is applied **per grant** and a readable sibling survives an
    unreadable one.
    """
    if not isinstance(capability_data, dict):
        return []
    grants = capability_data.get("grants")
    if not isinstance(grants, list):
        return []
    return [g for g in grants if grant_readable(g)]


def entry_has_undeclared_constraint(
    grant: dict[str, Any],
    declared_constraint_keys: frozenset[str] | None,
) -> bool:
    """S-13's predicate for a handler that selects its own grant entry.

    The same function the three authorization algorithms call (see
    :func:`_entry_has_undeclared_constraint`), public so a handler's grant
    selector skips exactly the entries `check_permission` skips.
    """
    return _entry_has_undeclared_constraint(grant, declared_constraint_keys)


def grant_allows_peer(
    grant: dict[str, Any],
    target_peer: str,
    local_peer_id: str,
) -> bool:
    """The §5.2 **peers** dimension for one grant.

    ``peers_scope = grant.peers or {include: [local_peer_id]}`` — an absent
    field defaults to the local peer **and is still checked**. Skipping the
    check on absence is the foreign-namespace privilege escalation: every
    ordinary grant, none of which name `peers`, would authorize a dispatch
    into any peer's namespace.

    `peers` is an ``id-scope`` (§5.2 F40, 0.8.1): values are compared as
    literal identifiers, never canonicalized as paths. Canonicalizing a peer
    id would turn it into ``/{local}/{id}`` and match nothing.

    .. rubric:: The two 0.8.3.21 predicates, and they bind BEFORE the match

    §5.2's grant loop runs both before `matches_scope`, and the order is not
    incidental — a scope the verifier cannot read must not reach a matcher
    that would answer *no-match* and let an `exclude` evaporate:

    1. :func:`peers_scope_readable` — a scope holding a value that is neither
       ``*`` nor a peer-id satisfies **no** dispatch, either position.
    2. :func:`is_canonical_peer_id` on the **target** — a comparand that is
       not a peer-id satisfies **no** grant. §5.2 notes why this one is not
       redundant with the handshake refusal: *"on §1.4's internal-dispatch
       class the target comes from a URI a handler built, which nothing
       received and nothing validated."* The handshake gate cannot see that
       target, so this is the only check that does.

    ⚠ The local default ``{include: [local_peer_id]}`` is synthesized from
    this peer's **own** minted id, which is canonical by construction — so
    predicate 1 cannot fail on an absent field, and a failure there always
    names a value that really arrived in a grant.
    """
    peers_scope = grant.get("peers")
    if peers_scope is None:
        peers_scope = {"include": [local_peer_id]}
    if not peers_scope_readable(peers_scope):
        return False
    if not is_canonical_peer_id(target_peer):
        return False
    return matches_id_scope(peers_scope, target_peer)


#: ``None`` means *"the caller has not resolved the target handler's
#: declarations"*, and the S-13 constraint-key test is then **skipped**.
#:
#: ⚠ That is a bounded fail-open and it needs its enforcement point named.
#: The dispatcher MUST resolve the set and pass it — an empty
#: ``frozenset()`` when the handler declares none, which is a *different*
#: value from ``None`` and makes every entry carrying a constraint key
#: unreadable there. `test_s13_restrictions_fail_closed.py` greps the
#: dispatch call sites for a non-``None`` argument, because *"we meant to
#: pass it"* is exactly what a default like this erases.
#:
#: The sentinel exists because `check_handler_scope` has seven callers and
#: several (registry, compute, inbox) authorize against their **own** pattern
#: from inside a handler that already knows its own declarations; forcing
#: them through a resolver they do not have would be a wider change than the
#: item, and a `None` they pass deliberately is visible in the diff.
UNRESOLVED_CONSTRAINT_KEYS: None = None


#: S-13 **inside** a structured constraint value (rev 6, `SA-PY-75` taken).
#:
#: > *"A handler that declares a key whose value is structured declares that
#: > it understands every field of that value. A field inside it that the
#: > handler does not understand makes the entry unreadable for that handler,
#: > exactly as an undeclared key does."*
#:
#: ⛔ **The rule was keyed on the container, and a structured value is a
#: container too.** `system/compute`'s value is a map and `type_scope`'s is an
#: id-scope, and an unknown field inside either **failed open at all three
#: seats** — we filed it as `SA-PY-75` and arch took it at the handler. The
#: outer-key check is not a bound on a value that carries its own fields.
#:
#: Each row is *"this key's value may carry exactly these fields"*. A key
#: absent from this mapping is **scalar** — nothing to look inside — and a
#: key present with an unknown field inside makes its entry unreadable.
#:
#: ⚠ **The declaration ships with the CODE, which is why this is a literal
#: here and not read from the wire** (rev 6: *"never from the request"*). The
#: wire `constraint_keys` carries key *names* only, which is what go's type
#: definition says and what the cohort's census compares; the shapes are the
#: implementation's own statement about what it enforces. The enforcement
#: point for keeping the two in step is
#: `test_s13_restrictions_fail_closed.py`, which walks every manifest's
#: declared keys and fails on one that is neither listed here nor asserted
#: scalar — so an extension adding a structured key cannot forget this file.
CONSTRAINT_VALUE_FIELDS: dict[str, frozenset[str]] = {
    # `EXTENSION-QUERY` §5.5 — an id-scope (`system/capability/id-scope`).
    "type_scope": frozenset({"include", "exclude"}),
    # `EXTENSION-COMPUTE` §5.5 — the two bounds the compute handler reads.
    "system/compute": frozenset({
        "max_compute_operations", "max_compute_depth",
    }),
}

#: Declared keys whose value is a **scalar** and therefore has nothing to look
#: inside. Listed rather than inferred so that the gate can tell *"scalar"*
#: from *"nobody thought about it"* — the distinction a `dict.get(key, {})`
#: default erases.
SCALAR_CONSTRAINT_KEYS: frozenset[str] = frozenset({
    "max_results",       # EXTENSION-QUERY: a uint
    "source_peer_id",    # EXTENSION-SUBSTITUTE: a peer-id / hash
    "substitute_types",  # EXTENSION-SUBSTITUTE: an array of type names
})


def _entry_has_undeclared_constraint(
    grant: dict[str, Any],
    declared_constraint_keys: frozenset[str] | None,
) -> bool:
    """S-13: is this grant entry unenforceable at the target handler?

    One function so the three authorization algorithms that must apply it
    (`check_handler_scope`, `check_path_permission`, `grant_subset`) cannot
    drift — the five-copies-of-one-predicate shape this repo keeps finding.

    ``None`` declarations skip the test; see
    :data:`UNRESOLVED_CONSTRAINT_KEYS`.

    **Two tests, not one** (rev 6): an undeclared key, *and* an unknown field
    inside a declared key whose value is structured
    (:data:`CONSTRAINT_VALUE_FIELDS`). Both make the entry unreadable here,
    and the entry is then skipped — the request is admitted if another entry
    authorizes it, and `403 capability_denied` otherwise.
    """
    if declared_constraint_keys is None:
        return False
    constraints = grant.get("constraints")
    if not isinstance(constraints, dict) or not constraints:
        return False
    if set(constraints) - declared_constraint_keys:
        return True
    for key, value in constraints.items():
        known = CONSTRAINT_VALUE_FIELDS.get(key)
        if known is None or not isinstance(value, dict):
            continue
        if set(value) - known:
            return True
    return False


def check_handler_scope(
    capability_data: dict[str, Any],
    handler_pattern: str,
    operation: str,
    local_peer_id: str,
    now: int | None = None,
    target_peer: str | None = None,
    relax_peers: bool = False,
    declared_constraint_keys: frozenset[str] | None = UNRESOLVED_CONSTRAINT_KEYS,
) -> bool:
    """Check if capability grants operation on handler scope.

    Per spec §5.2 check_permission. Called after handler resolution
    in the dispatch chain. Uses the `handlers` field to match against
    the resolved handler pattern.

    V6.0: handlers, resources, operations are now CapabilityScope objects.

    Args:
        capability_data: The "data" field of a capability token entity.
        handler_pattern: The resolved handler's pattern (e.g., "system/tree").
        operation: The operation to check.
        local_peer_id: The local peer's ID.
        now: Current timestamp in milliseconds.
        relax_peers: §1.4 PD-2 (0.8.2.19) — **Dimension 4 only**. When a
            credential minted by the target peer has been verified at the
            outbound gate, it relaxes this grant's `peers` dimension to the
            peers that credential covers, *and nothing else*. Set by
            ``Peer._authorize_outbound_sub_dispatch`` and by no other caller.

            **This skips one dimension of the per-grant-entry test, never the
            entry itself.** §5.2 requires all four dimensions to match from a
            *single* grant entry, so the relaxation is applied inside the loop
            rather than by widening the search — a grant entry covering the
            handler and a *different* entry covering the operation still does
            not authorize. Mixing dimensions across entries is the escalation
            §5.2's single-entry rule exists to close, and it is one `or` away
            from here.

    Returns:
        True if the capability grants handler scope access.
    """
    if now is None:
        now = int(time.time() * 1000)

    # ⭐ **REPRESENTABILITY only — the SCOPE step does not judge validity**
    # (core post-0.8.3.25 rev 7 G-1).
    #
    # §6.2 CAP-6a makes an unrepresentable `expires_at` / `not_before` /
    # `created_at` **malformed**, and a malformed token grants nothing, so
    # that stays fail-closed here. **Expiry, not-yet-valid and an empty
    # interval do not**: S-5's order is *chain → scope → validity →
    # revocation*, each its own step with its own code, and a scope check
    # that also refuses an expired capability makes it `403
    # capability_denied` — the code of a scope denial — before the validity
    # step can give it its own.
    #
    # ⛔ **This was a belt-and-braces fail-closed and it became a wrong
    # answer.** go measured both halves: `authz_expired_1` (an expired cap
    # that DOES cover its target → `capability_denied`, want
    # `capability_expired`) and `validity_empty_interval_expired`. The
    # deferred validity verdict the dispatcher applies after this check is
    # what replaces it, and `authz_expired_out_of_scope_denied` is the row
    # that proves the two orders are distinguishable.
    if (temporal_validity(capability_data, now)[1] or "").startswith("malformed:"):
        return False

    # §5.2: `target_peer = extract_peer(execute.uri, local)`. A caller that
    # does not supply it is dispatching locally — passing local_peer_id there
    # is the same value extract_peer would return for a peer-relative URI, not
    # a bypass.
    peer = target_peer if target_peer is not None else local_peer_id

    # §3.6 / §5.2 `grant_readable` (0.8.3.24) — BEFORE any dimension is
    # matched. This is `check_permission`'s precondition; see
    # :func:`grant_readable` for why a matcher-level test cannot see the hole
    # it closes.
    for grant in readable_grants(capability_data):
        # ⭐ **S-13 — a `constraints` key the target handler does not declare
        # makes that grant ENTRY unreadable for that handler.**
        #
        # `check_permission` skips it and tries the next entry, *"as it
        # already does for an entry that fails `grant_readable`"*. That is
        # the shape, and it took a correction to get there: go read §5.7 as
        # denying the whole request on a matching undeclared constraint, and
        # revision 4 **did not take it** — *"the entry is skipped and the
        # next one tried. Grant entries are a union."*
        #
        # The asymmetry with `delegation_caveats` (which denies the whole
        # LINK) follows from what each container restricts: a caveat binds
        # the link, an entry is one term of a union. An entry that cannot be
        # enforced contributes nothing and **takes nothing from its
        # siblings** — so an entry with `handlers: ["*"]` and a
        # handler-specific key is usable only at handlers declaring that key,
        # and grant authors write one entry per handler. That is intended.
        #
        # go measured both rows here: `restriction_undeclared_constraint_
        # denied` red (*"lone undeclared entry admitted `200`"*) and
        # `_entry_skipped` passing **for the wrong reason** — we ignored
        # constraints entirely, so the pair was admitted either way. A row
        # that passes because the mechanism is absent is not evidence of it.
        if _entry_has_undeclared_constraint(grant, declared_constraint_keys):
            continue

        # V6.0: operations is now a CapabilityScope
        operations_scope = get_scope(grant, "operations")
        if not matches_id_scope(operations_scope, operation):
            continue

        # §5.2 peers dimension — the same grant must cover the target peer,
        # unless a verified target-minted credential has relaxed exactly this
        # dimension (§1.4 PD-2, 0.8.2.19).
        if not relax_peers and not grant_allows_peer(grant, peer, local_peer_id):
            continue

        # V6.0: handlers is now a CapabilityScope
        handlers_scope = get_scope(grant, "handlers")
        if matches_scope(handlers_scope, handler_pattern, local_peer_id):
            return True

    return False


def effective_resource_targets(
    resource_targets: list[str],
    resource_exclude: list[str] | None,
    local_peer_id: str,
) -> list[str]:
    """The §5.2 **effective** resource set: targets minus the caller's excludes.

    .. rubric:: F68 — this is the only derivation of the set, by construction

    ``check_resource_scope`` skips a target the caller's own ``exclude``
    covers (§5.2 calls such a target *"redundant but valid"*) and returns
    ALLOW when every target is skipped. A consumer that then reads the **raw**
    ``targets`` acts on a path the authorizer never checked against the grant:
    put the path you want in ``targets``, put it in ``exclude`` as well, and
    the resources dimension is neutralized. Ceiling is the executing handler's
    own grant — ``F67``'s shape one dimension over.

    The transferable rule (arch ``ROUTING-2026-09-10-d`` §2): *a handler MUST
    NOT act on a target the authorization check SKIPPED; where an authorizer
    and a consumer read the same request field they MUST derive the same set
    from it.* **A gate that narrows an input and a consumer that re-widens it
    is a bypass however correct each half is alone.**

    So this function exists to be the *single* derivation. The dispatcher calls
    it once and installs the result as the handler's ``resource_targets``;
    ``check_resource_scope`` calls it for its own loop. Nothing downstream is
    given the caller's ``exclude`` at all, which is what stops a second
    derivation appearing — see
    ``tests/integration/test_effective_resource_target_set_f68.py``.

    .. rubric:: The skip is decided CANONICALLY; the survivor is returned RAW

    §5.2's pseudocode appends the canonical form (``out.append(ct)``). We
    return the caller's spelling, deliberately, and so does ``entity-core-go``
    — independently and for the same reason, which is why it is written down
    here rather than filed as a departure: **§6.13's own worked example does a
    peer-relative prefix check on this return** (``system/handler/{pattern}``),
    and every handler in this tree resolves peer-relative paths through
    ``normalize_uri``. Canonicalizing the return would double-qualify them.

    The *security* property is unaffected: the skip decision is made on
    canonical forms, so the authorizer and every handler agree on WHICH
    targets survive, and the canonical form of the raw survivor is a member of
    the canonical effective set — ``subject ⊆ effective_targets`` holds either
    way. Routed to arch as **SA-PY-50**: two of three seats read a `[MUST]`
    whose literal pseudocode neither implements.

    A target that canonicalizes to :data:`NEVER_MATCH` is **not** skipped
    here — no exclude can cover it (§5.4's matcher rule), so it stays in the
    list and is refused by :func:`check_resource_scope`'s fail-closed
    validation. Dropping it instead would convert a malformed target into an
    *absent* one, i.e. a 400 for the wrong reason.

    Args:
        resource_targets: ``execute.resource.targets`` as sent.
        resource_exclude: ``execute.resource.exclude`` as sent, if any.
        local_peer_id: The verifier's frame — **request**-side paths
            canonicalize against the local peer (§PR-8), both halves of this
            reduction being caller-authored.

    Returns:
        The targets that survive the caller's own exclusions, order preserved,
        in the caller's own spelling.
    """
    if not resource_exclude:
        return list(resource_targets)

    # ⭐ **F156 — AN UNMATCHABLE CALLER EXCLUDE COVERS EVERY TARGET, and it
    # is decided FIRST, before any target is tested** (§5.2, 0.8.3.29):
    #
    # > *"`is_covered_by` cannot see it, because `matches_pattern` is false
    # > on `NEVER_MATCH`, so without this arm the exclude is ignored and the
    # > operation is wider than the request."*
    #
    # The direction is what makes it a defect rather than a curiosity. The
    # sentinel is fail-**closed** in an `include` (covers nothing → grants
    # nothing) and fail-**OPEN** here: it carves out nothing, silently, with
    # no error anywhere, because the sentinel is designed not to raise. The
    # caller asked for *"these targets, minus something"* and got all of
    # them. The set is empty, which is §3.3's narrowed-to-empty.
    #
    # ⚠ **In-process only, and that is not a reason to skip it.** An inbound
    # request cannot reach here with one — §6.5's admission refuses such an
    # exclude at the boundary (`inadmissible_resource_path`) — but
    # sub-dispatch can, and §6.8 binds *"every narrowing seam, inbound wire
    # AND in-process sub-dispatch, alike, or one request receives two
    # different answers according to which door it arrived through."* A unit
    # test is enough, which is also what go and keystone concluded.
    for entry in resource_exclude:
        if isinstance(entry, str) and is_unmatchable_pattern(entry):
            return []

    canonical_excludes = [canonicalize(e, local_peer_id) for e in resource_exclude]
    survivors: list[str] = []
    for target in resource_targets:
        canonical_target = canonicalize(target, local_peer_id)
        if any(matches_pattern(e, canonical_target) for e in canonical_excludes):
            continue
        survivors.append(target)
    return survivors


def check_resource_scope(
    capability_data: dict[str, Any],
    handler_pattern: str,
    operation: str,
    resource_targets: list[str],
    resource_exclude: list[str] | None,
    local_peer_id: str,
    now: int | None = None,
    granter_peer_id: str | None = None,
    target_peer: str | None = None,
    relax_peers: bool = False,
    declared_constraint_keys: frozenset[str] | None = UNRESOLVED_CONSTRAINT_KEYS,
) -> bool:
    """Check if capability grants operation on resource scope at dispatch level.

    Per V7 spec §5.2. When execute.resource is present, the dispatcher checks
    that the same grant matches handler, operation, AND all resource targets.

    Args:
        capability_data: The "data" field of a capability token entity.
        handler_pattern: The resolved handler's pattern (e.g., "system/tree").
        operation: The operation to check.
        resource_targets: List of resource paths from execute.resource.targets.
        resource_exclude: Optional exclusions from execute.resource.exclude.
        local_peer_id: The local peer's ID (frame for the *request* targets).
        now: Current timestamp in milliseconds.
        granter_peer_id: V7 §PR-8 — the frame for the *grant's own* resource
            patterns (the granter's peer_id). Defaults to local_peer_id (the
            self-issued case, where granter == verifier). See
            granter_frame_peer_id.
        relax_peers: §1.4 PD-2 (0.8.2.19) — Dimension 4 only, on the same
            terms as :func:`check_handler_scope`. It is threaded here as well
            as there because both checks run the per-grant-entry peers test,
            and relaxing it in one while the other still refuses would leave
            the resource dimension silently carrying the network bound.

    Returns:
        True if the capability grants access to all resource targets.
    """
    if now is None:
        now = int(time.time() * 1000)

    # §5.2 `[MUST]` (0.8.3.19) — the **sibling** of the §6.3 arm in
    # `check_path_permission`: *"`check_grant_covers` returns DENY on a null or
    # undecodable capability."*
    #
    # `0.8.3.17` guarded the path-level loop and missed this one, and the miss
    # is structural rather than careless: of the grant loops in core, these two
    # are the ones whose capability argument **can be absent** — a dispatch-level
    # check reached before any authority was established, a compute install
    # reading a caller capability out of `included` that was not there. The
    # other loops are handed a capability their caller already resolved.
    #
    # Same failure mode as the arm it mirrors, and the same reason it is not
    # "merely defensive": without it `temporal_validity(None, now)` raises
    # `AttributeError` from the middle of an authorization decision, so the
    # answer to *"does this grant cover this target"* is decided by whichever
    # call site happens to catch it.
    if not isinstance(capability_data, dict):
        return False

    # V7 §PR-8: grant resource patterns canonicalize against the granter's
    # namespace; request targets against the verifier's. Self-issued caps make
    # the two identical (latent), foreign-granter caps make them differ.
    grant_frame = granter_peer_id if granter_peer_id is not None else local_peer_id

    # ⭐ **REPRESENTABILITY only — the SCOPE step does not judge validity**
    # (core post-0.8.3.25 rev 7 G-1).
    #
    # §6.2 CAP-6a makes an unrepresentable `expires_at` / `not_before` /
    # `created_at` **malformed**, and a malformed token grants nothing, so
    # that stays fail-closed here. **Expiry, not-yet-valid and an empty
    # interval do not**: S-5's order is *chain → scope → validity →
    # revocation*, each its own step with its own code, and a scope check
    # that also refuses an expired capability makes it `403
    # capability_denied` — the code of a scope denial — before the validity
    # step can give it its own.
    #
    # ⛔ **This was a belt-and-braces fail-closed and it became a wrong
    # answer.** go measured both halves: `authz_expired_1` (an expired cap
    # that DOES cover its target → `capability_denied`, want
    # `capability_expired`) and `validity_empty_interval_expired`. The
    # deferred validity verdict the dispatcher applies after this check is
    # what replaces it, and `authz_expired_out_of_scope_denied` is the row
    # that proves the two orders are distinguishable.
    if (temporal_validity(capability_data, now)[1] or "").startswith("malformed:"):
        return False

    # Each resource target must be covered by some grant that also matches
    # handler and operation. The caller's own excludes come off first — via
    # `effective_resource_targets`, which is the SAME derivation the dispatcher
    # installs on the handler context. Skipping inline here is what let the two
    # halves disagree (F68); there is now one function and both callers use it.
    for target in effective_resource_targets(
        resource_targets, resource_exclude, local_peer_id
    ):
        # Find a grant that covers this target AND matches handler/operation
        target_covered = False
        canonical_target = canonicalize(target, local_peer_id)

        # G6 (0.8.2.20) — **consume the verdict and fail closed.** A concrete
        # target is validated at the protocol boundary; a pattern target goes
        # through pattern matching rather than tree access, so it is exempt by
        # the same sentence. The spec's own two call sites of this validator
        # invoked it *for effect* and discarded the return — one of them under
        # a comment reading `MUST — reject malformed peer_id segment` — and a
        # validator whose verdict is dropped enforces nothing. This peer had
        # neither the call nor the drop: the refusal was real but rested on
        # *no grant pattern happening to match a non-path*, which is the
        # accident §5.4 now refuses to rest on.
        if not is_pattern(canonical_target):
            if validate_absolute_path(canonical_target) is not None:
                return False

        # §3.6 / §5.2 `grant_readable` (0.8.3.24) — `check_grant_covers`'s
        # precondition, before any dimension.
        for grant in readable_grants(capability_data):
            # F8 (post-`0.8.3.41` -C DRAFT 2/3): `check_grant_covers` reads
            # grant entries too (§3.6 item 2). The target handler is the one
            # `handler_pattern` names; one this peer does not hold declares
            # none, so a constrained entry fails closed for it.
            if _entry_has_undeclared_constraint(grant, declared_constraint_keys):
                continue
            # Check handler scope
            handlers_scope = get_scope(grant, "handlers")
            if not matches_scope(handlers_scope, handler_pattern, local_peer_id):
                continue

            # Check operation scope
            operations_scope = get_scope(grant, "operations")
            if not matches_id_scope(operations_scope, operation):
                continue

            # §5.2 peers dimension — one grant must cover all four axes,
            # unless a verified target-minted credential has relaxed exactly
            # this dimension (§1.4 PD-2, 0.8.2.19).
            if not relax_peers and not grant_allows_peer(
                grant,
                target_peer if target_peer is not None else local_peer_id,
                local_peer_id,
            ):
                continue

            # Check resource scope
            resources_scope = get_scope(grant, "resources")

            # Check if target matches any include pattern (grant-owned ->
            # granter frame per §PR-8)
            matched = False
            for resource in resources_scope.include:
                canonical_resource = canonicalize(resource, grant_frame)
                if matches_pattern(canonical_resource, canonical_target):
                    matched = True
                    break

            if not matched:
                continue

            # Check if target is excluded by grant's exclude (grant-owned ->
            # granter frame per §PR-8)
            grant_excluded = False
            if resources_scope.exclude:
                for excl in resources_scope.exclude:
                    canonical_excl = canonicalize(excl, grant_frame)
                    # Unmatchable exclude excludes everything (§5.2, 0.8.2.21)
                    # — the `CORE-EXCLUDE-UNMATCHABLE-1` arm. Without it a
                    # grant exclude the granter misspelled carves out NOTHING
                    # and the grant is wider than written.
                    if canonical_excl == NEVER_MATCH:
                        grant_excluded = True
                        break

                    if is_pattern(canonical_target):
                        # §5.2's PATTERN arm, which this peer did not have at
                        # all — no `patterns_overlap`, no `is_covered_by`.
                        #
                        # A concrete target is refused by the exact-match test
                        # below; a PATTERN target that SPANS the exclusion was
                        # not, because `matches_pattern(exclude, pattern)`
                        # compares the exclude against the pattern *string*
                        # and a concrete exclude never equals it. So a grant
                        # exclude was neutralized by re-spelling the request:
                        # grant `/{p}/*` except `/{p}/data/secret`, target
                        # `/{p}/data/*` -> ALLOW. Measured.
                        #
                        # Same family as `F68` — a gate caller-controlled
                        # input can make vacuous — with the SPELLING of the
                        # target as the input rather than an `exclude`.
                        #
                        # The rule: for each grant exclude overlapping this
                        # target, the CALLER must carve it out too, or the
                        # effective target includes paths the grant forbids.
                        if not patterns_overlap(canonical_target, canonical_excl):
                            continue
                        if not is_covered_by(
                            canonical_excl, resource_exclude or [], local_peer_id,
                        ):
                            grant_excluded = True
                            break
                        continue

                    if matches_pattern(canonical_excl, canonical_target):
                        grant_excluded = True
                        break

            if grant_excluded:
                continue

            # This grant covers the target
            target_covered = True
            break

        if not target_covered:
            return False

    return True


def check_path_permission(
    capability_data: dict[str, Any],
    operation: str,
    path: str,
    local_peer_id: str,
    handler_pattern: str,
    now: int | None = None,
    granter_peer_id: str | None = None,
    declared_constraint_keys: frozenset[str] | None = UNRESOLVED_CONSTRAINT_KEYS,
) -> bool:
    """Check if capability grants operation on specific path.

    Per spec §6.3 check_path_permission. Called by handlers to verify
    path-level access (the second level of the two-level model).

    .. rubric:: ``handler_pattern`` is REQUIRED and FAIL-CLOSED (§6.3, 0.8.2.23)

        *"An implementation MUST NOT treat an absent, null or empty
        ``handler_pattern`` as "match all handlers". The parameter has no
        permissive default, and a call site that cannot name its frame is a
        defect at that call site. Where an authority genuinely grants handler
        access with no path component, §5.2's ``{include: []}`` construction
        states that **at the grant**, where it is auditable — not at the call,
        where it is invisible."*

    This parameter defaulted to ``None`` here, and ``None`` **skipped the
    handlers filter entirely** — so a grant scoped to any handler at all
    authorized the path. The spec measured that direction: *"Supplying nothing
    widens: a grant scoped to any handler at all authorized a tree read through
    a compute lookup."*

    Two changes implement the MUST, and both are needed. The parameter has **no
    default**, so a site that does not name its frame fails to call rather than
    silently widening — which is what turns *"nobody wrote it"* from an
    invisible policy into a `TypeError` at the defect's own line. And an
    explicitly-passed ``None``/``""`` returns **False** rather than matching
    everything, because the argument can also arrive from a context field
    (:py:attr:`HandlerContext.handler_pattern`) that a caller never typed.

    *SA-PY-58 landed the owning-handler frame as an argument and swept the
    call sites it found; this pass swept the rest and found **five** still
    omitting it — including* ``compute``'s ``check_write_permission``, *whose
    sibling read arm had been fixed in that very commit. A row with two inputs
    censused on one of them, again.*

    Args:
        handler_pattern: The handler that **owns the operation being
            authorized** — never the handler running the check. A tree read
            reached through subscription, history, compute or query frames on
            ``system/tree``; a handler authorizing its own operation frames on
            its own pattern.

    V6.0: handlers, resources, operations are now CapabilityScope objects.

    Args:
        capability_data: The "data" field of a capability token entity.
        operation: The operation to check (get, put, etc.).
        path: The data path being accessed (frame: local_peer_id).
        local_peer_id: The local peer's ID (frame for the *request* path).
        handler_pattern: Optional handler pattern to filter grants by.
        now: Current timestamp in milliseconds.
        granter_peer_id: V7 §PR-8 — the frame for the *grant's own* resource
            patterns (the granter's peer_id). Defaults to local_peer_id (the
            self-issued case). See granter_frame_peer_id.

    Returns:
        True if the capability grants path-level access.
    """
    if now is None:
        now = int(time.time() * 1000)

    # §6.3 `[MUST]` (0.8.3.17) — *"if authority is null or not decodable as a
    # capability: return DENY; an absent authority has no grants — fail
    # closed."*
    #
    # This arm did not exist, and its absence was not a permissive default —
    # it was a **crash**. `capability_data.get(...)` and `temporal_validity`
    # both assume a dict, so a `None` authority raised `AttributeError` out of
    # the middle of an authorization check. Whether that surfaces as a `500`,
    # a dropped connection, or an exception a caller swallows into an `allow`
    # depends entirely on the call site, which is the worst property an
    # authorization primitive can have: the answer to *"may this caller touch
    # this path"* became a question about error handling.
    #
    # Reachable from more than one direction. `ctx.caller_capability` is typed
    # `dict[str, Any]` but an internally-synthesized context can carry an
    # empty or absent one; `serve_bound` resolves to `handler_grant`, which a
    # test harness or a future call site may not have populated; and §6.3's
    # own pseudocode lists *"not decodable as a capability"* beside null,
    # which is a wire-shaped value this function can be handed by any handler
    # that read one out of `included`.
    if not isinstance(capability_data, dict):
        return False

    # V7 §PR-8: grant resource patterns canonicalize against the granter's
    # namespace; the request path against the verifier's.
    grant_frame = granter_peer_id if granter_peer_id is not None else local_peer_id

    # ⭐ **REPRESENTABILITY only — the SCOPE step does not judge validity**
    # (core post-0.8.3.25 rev 7 G-1).
    #
    # §6.2 CAP-6a makes an unrepresentable `expires_at` / `not_before` /
    # `created_at` **malformed**, and a malformed token grants nothing, so
    # that stays fail-closed here. **Expiry, not-yet-valid and an empty
    # interval do not**: S-5's order is *chain → scope → validity →
    # revocation*, each its own step with its own code, and a scope check
    # that also refuses an expired capability makes it `403
    # capability_denied` — the code of a scope denial — before the validity
    # step can give it its own.
    #
    # ⛔ **This was a belt-and-braces fail-closed and it became a wrong
    # answer.** go measured both halves: `authz_expired_1` (an expired cap
    # that DOES cover its target → `capability_denied`, want
    # `capability_expired`) and `validity_empty_interval_expired`. The
    # deferred validity verdict the dispatcher applies after this check is
    # what replaces it, and `authz_expired_out_of_scope_denied` is the row
    # that proves the two orders are distinguishable.
    if (temporal_validity(capability_data, now)[1] or "").startswith("malformed:"):
        return False

    # §6.3 (0.8.2.23) — the frame is REQUIRED and fail-closed. An absent, null
    # or empty frame is NOT "match all handlers": it is a call site that could
    # not name whose authority is being spent, and the spec assigns that a
    # defect rather than a permission. Guarded here as well as in the signature
    # because the value also arrives from `HandlerContext.handler_pattern`,
    # which is `str | None` and which no call site types.
    if not handler_pattern:
        return False

    canonical_path = canonicalize(path, local_peer_id)

    # §3.6 / §5.2 `grant_readable` (0.8.3.24) — `check_path_permission`'s
    # precondition, **and through it every listing** (§6.3): §3.6 names this
    # site and the listing filter in one breath, because the filter calls this
    # per entry.
    for grant in readable_grants(capability_data):
        # F8 (post-`0.8.3.41` -C, §5.6): an entry whose `constraints` carry a
        # key the target handler does not declare is unreadable for it, here
        # as at `check_handler_scope`.
        if _entry_has_undeclared_constraint(grant, declared_constraint_keys):
            continue
        # V6.0: operations is now a CapabilityScope
        operations_scope = get_scope(grant, "operations")
        if not matches_id_scope(operations_scope, operation):
            continue

        # The handlers filter always runs (§6.3, 0.8.2.23): it ran only "if
        # provided" until the frame became mandatory, and "not provided" was
        # the widest possible reading of a dimension the caller never wrote.
        handlers_scope = get_scope(grant, "handlers")
        if not matches_scope(handlers_scope, handler_pattern, local_peer_id):
            continue

        # ⛔ core `-G` G1 — **`peers`, against the local peer, in the same
        # grant.** A path check touches THIS peer's tree, so the peer under
        # test is ``local_peer_id`` on every dispatch class (a path under a
        # foreign peer-id prefix is local namespace, §6.3 *Peers vs
        # resources*). Absent is the default, not a skip (§3.6). §6.8's
        # relaxation of Dimension 4 is for an outbound sub-dispatch and never
        # reaches here. Readability is ``readable_grants``'s, above.
        #
        # This loop matched three dimensions and `check_permission` four, so
        # a token whose grants split them — A covering the prefix except
        # `secret` here, B covering `secret` with `peers: [Q]` — passed
        # dispatch on A and then let B authorize `secret` at this peer: listed,
        # read through `extract` and written through `merge`, each with
        # `resource` absent, where this check is the sole enforcement. The
        # granter wrote *"at Q, and not here."*
        peers_scope = grant.get("peers")
        if peers_scope is None:
            peers_scope = {"include": [local_peer_id]}
        if not matches_id_scope(peers_scope, local_peer_id):
            continue

        # V6.0: resources is now a CapabilityScope with include/exclude
        resources_scope = get_scope(grant, "resources")

        # Check if path matches resources scope (include check; grant-owned ->
        # granter frame per §PR-8)
        matched = False
        for resource in resources_scope.include:
            canonical_resource = canonicalize(resource, grant_frame)
            if matches_pattern(canonical_resource, canonical_path):
                matched = True
                break

        if not matched:
            continue

        # Check excludes from resources scope (grant-owned -> granter frame)
        excluded = False
        if resources_scope.exclude:
            for excl in resources_scope.exclude:
                canonical_exclude = canonicalize(excl, grant_frame)
                # Unmatchable exclude excludes everything (§5.2, 0.8.2.21).
                # 0.8.2.21 enumerates THREE sites — `matches_scope`'s exclude
                # loop, `check_resource_scope`'s concrete arm, and the pattern
                # arm. This is a FOURTH, and it is the **handler-level** check
                # (§6.3), which 0.8.2.20 promoted from defense-in-depth to the
                # enforcement for any subject derived after dispatch. Fixing
                # only the dispatch-level sites would leave the fail-open live
                # on exactly the path that carries the guarantee when the
                # dispatch-level check has been made vacuous. Routed as
                # SA-PY-52.
                if canonical_exclude == NEVER_MATCH:
                    excluded = True
                    break

                if is_pattern(canonical_path):
                    # §5.2's PATTERN arm, at the §6.3 site — the cell
                    # 0.8.2.21's `G-4` does not reach, because §6.3 describes
                    # its subject as *"the path this handler is ABOUT TO
                    # TOUCH"* and that reads as concrete by construction.
                    #
                    # It is not. `EXTENSION-SUBSCRIPTION` §2.3 requires this
                    # exact call on the **subscription pattern** — so the
                    # corpus itself routes a pattern in here, and the concrete
                    # test below then compares a concrete exclude against the
                    # pattern *string*, which no concrete path can equal. A
                    # grant reading *"everything under data except
                    # data/secret"* authorized an `include_payload`
                    # subscription on `data/*`, and delivery re-checks
                    # nothing: the excluded entity's BODY is pushed on every
                    # write to it, for the life of the subscription.
                    #
                    # **No new rule is invented here.** §5.2's arm is *for
                    # each grant exclude overlapping the target, the caller
                    # must also exclude it, else DENY*; §6.3 has no
                    # caller-exclude channel, so `is_covered_by(cge, [])` is
                    # vacuously false and the arm reduces to overlap → DENY.
                    # The missing SENTENCE is still owed — routed as SA-PY-56.
                    if patterns_overlap(canonical_path, canonical_exclude):
                        excluded = True
                        break
                    continue

                if matches_pattern(canonical_exclude, canonical_path):
                    excluded = True
                    break

        if not excluded:
            return True

    return False


def find_matching_grant(
    capability_data: dict[str, Any],
    operation: str,
    handler_pattern: str,
    local_peer_id: str,
    now: int | None = None,
    declared_constraint_keys: frozenset[str] | None = None,
    *,
    resource_targets: list[str] | None = None,
    granter_peer_id: str | None = None,
) -> dict[str, Any] | None:
    """Find the grant entry that authorizes an operation on a handler.

    Like check_path_permission but returns the matching grant dict instead
    of a boolean. Used by handlers that need to read grant constraints
    (e.g., the query handler reads type_scope and max_results from
    system/query/constraints).

    ⛔ **It must pick a grant `check_permission` would match** —
    `EXTENSION-QUERY` §656: *"the handler MAY re-evaluate grant matching
    internally — the result is the same since the same grant must match."*
    It matched `operations` and `handlers` only, so with a token of two
    grants for one operation it could return one dispatch never admitted and
    hand the handler that grant's `allowances`:

    * **`peers`** (core `-G`'s defect, at a selector): a grant scoped to
      another peer was chosen here, its `allowances.scope: content_store`
      included. Matched against the local peer, as at the path check.
    * **an undeclared constraint key** (§3.6, S-13): an entry the target
      handler cannot read is skipped by `check_permission`, and was
      returned here, its narrowing ignored and its `allowances` applied.
      ``declared_constraint_keys`` is the handler's declaration; ``None``
      skips the test, as at every other site.

    ⭐ **`-G` G4 (Amendment 1, §10.2) pins WHICH entry: the first in
    `grants` order that passes every test of `check_permission`'s loop** —
    *"A handler that applies a grant's `allowances` or `constraints` to the
    request applies that entry's."* The loop tests ``resources`` whenever the
    request carries a resource, and this did not: with A covering ``app/a/*``
    and carrying ``allowances.scope: content_store`` and B covering
    ``app/b/*`` with none, a request on ``app/b/x`` matched B at dispatch and
    was handed A's allowances here. ``resource_targets`` is the handler's
    ``ctx.resource_targets`` (the effective set dispatch checked), read with
    the grant's patterns in ``granter_peer_id``'s frame (§5.5a surface 1), as
    at dispatch; every target is covered by the one entry, as §5.2 says.

    Args:
        capability_data: The "data" field of a capability token entity.
        operation: The operation to check (find, count, etc.).
        handler_pattern: The handler pattern to match grants against.
        local_peer_id: The local peer's ID.
        now: Current timestamp in milliseconds.

    Returns:
        The matching grant dict, or None if no grant matches.

    ⚠ **Under core `-P` this is the first PASSING entry, which is not always
    the authorizing one.** A handler that reads `allowances` or `constraints`
    selects from :func:`find_passing_grants` instead; this stays for a
    handler that reads no terms (the first passing entry admits) and for the
    refusal `-P` §1 gives when no entry admits: *"the answer the first passing
    entry gives"*.
    """
    passing = find_passing_grants(
        capability_data, operation, handler_pattern, local_peer_id, now,
        declared_constraint_keys,
        resource_targets=resource_targets, granter_peer_id=granter_peer_id,
    )
    return passing[0] if passing else None


def find_passing_grants(
    capability_data: dict[str, Any],
    operation: str,
    handler_pattern: str,
    local_peer_id: str,
    now: int | None = None,
    declared_constraint_keys: frozenset[str] | None = None,
    *,
    resource_targets: list[str] | None = None,
    granter_peer_id: str | None = None,
) -> list[dict[str, Any]]:
    """Every grant entry that PASSES for an operation on a handler, in order.

    ⭐ **Core `-P` DRAFT 4 §1 (§5.2):** *"A grant grants what each of its
    entries grants."* An entry *passes* when it passes every test of the check
    that authorizes the access; it *admits* when it passes and its terms, as
    the handler interprets them, admit everything the request asks for. The
    authorizing entry is **the first that admits**, so a handler that reads
    terms needs every passing entry, not the first — the first passing entry
    may grant nothing for the access while a later one grants it (`-P` P-1),
    and order may then decide nothing but which admitting entry authorizes.

    This is the loop :func:`find_matching_grant` always ran, keeping every
    entry instead of returning at the first (`-P` §4: *"the handler re-runs
    the loop and keeps the passing ones"*), so the two cannot disagree about
    what passes. The selection among them is the handler's: it alone knows
    what its terms admit.
    """
    if now is None:
        now = int(time.time() * 1000)

    # Representability only — the scope step does not judge validity (rev 7
    # G-1; see the note at the first call site above).
    if (temporal_validity(capability_data, now)[1] or "").startswith("malformed:"):
        return []

    passing: list[dict[str, Any]] = []
    # §3.6 / §5.2 `grant_readable` (0.8.3.24) — this answers *"which grant
    # authorized this"*, so it decides authority and takes the precondition
    # too. Returning an unreadable grant would hand a caller the narrowing
    # fields of a grant that satisfies nothing.
    for grant in readable_grants(capability_data):
        if _entry_has_undeclared_constraint(grant, declared_constraint_keys):
            continue
        operations_scope = get_scope(grant, "operations")
        if not matches_id_scope(operations_scope, operation):
            continue

        handlers_scope = get_scope(grant, "handlers")
        if not matches_scope(handlers_scope, handler_pattern, local_peer_id):
            continue

        peers_scope = grant.get("peers")
        if peers_scope is None:
            peers_scope = {"include": [local_peer_id]}
        if not matches_id_scope(peers_scope, local_peer_id):
            continue

        # G4: the resources dimension, when the request carries a resource —
        # the one test of `check_permission`'s loop this omitted.
        if resource_targets and not check_resource_scope(
            {"grants": [grant]}, handler_pattern, operation, list(resource_targets),
            None, local_peer_id, now=now, granter_peer_id=granter_peer_id,
            declared_constraint_keys=declared_constraint_keys,
        ):
            continue

        passing.append(grant)

    return passing


def check_capability_refs(
    capability_entity: dict[str, Any],
    author_identity_hash: str,
) -> bool:
    """Check that capability grantee matches the request author.

    Args:
        capability_entity: The full capability token entity.
        author_identity_hash: Hash of the request author's identity entity.

    Returns:
        True if the grantee matches the author.
    """
    # Use data.grantee - this is authoritative (included in content_hash)
    data = capability_entity.get("data", {})
    grantee = data.get("grantee", "")
    return grantee == author_identity_hash


