"""Path utilities for the leading-slash absolute path convention.

Per PROPOSAL-PATH-ABSOLUTE-RELATIVE-CONVENTION:
- Absolute paths start with / followed by peer_id: /{peer_id}/rest
- Peer-relative paths have no leading /: system/tree
- Paths starting with ./ or ../ are reserved (rejected)
- Empty segments (consecutive //) are rejected at validation

Per EXTENSION-NETWORK §6.4 D9 (v1.4 Amendment 2,
PROPOSAL-TRANSPORT-FAMILY-CHUNK-C-AMENDMENTS §D9):
``validate_absolute_path`` stays **strict** — the {X} slot MUST be a
valid peer-ID. Reserved-word recognition (``content`` / ``manifest``)
lives in a **separate URL-layer helper** (``http_poll_urls.py``) because
those reserved words are http-poll consumer-URL redirects, NOT tree-path
segments. The strict reject in the path validator is load-bearing for
§6.4's collision-safety argument.
"""

from __future__ import annotations

from entity_core.utils.identity import is_peer_id


def clean_path(path: str) -> str:
    """Normalize path separators per R8.

    - Collapse consecutive '/' into single '/'
    - Preserve single leading '/' (absolute marker)
    - Strip trailing '/' (unless path is just '/')
    - Reject paths starting with './' or '../'

    Does NOT handle entity:// scheme — callers must strip the scheme
    before calling this function.

    Args:
        path: The path to clean.

    Returns:
        Cleaned path.

    Raises:
        ValueError: If path starts with './' or '../'.
    """
    if not path:
        return path

    # Reject reserved directory-relative prefixes
    if path.startswith("./") or path.startswith("../"):
        raise ValueError(f"reserved: directory-relative paths: {path}")

    # Collapse consecutive slashes
    while "//" in path:
        path = path.replace("//", "/")

    # Strip trailing slash (but keep "/" itself)
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
        # Restore leading / if it was stripped
        if not path:
            path = "/"

    return path


def extract_handler_path(uri_or_path: str) -> str:
    """Extract handler-relative path from a URI or absolute path.

    Strips the entity://peer_id/ or /peer_id/ prefix to get the bare
    handler-relative path (e.g., "system/tree").

    Used by handler dispatch and registry matching — handlers register
    at peer-relative patterns and match against bare paths.

    Args:
        uri_or_path: A URI (entity://peer/path), absolute path (/peer/path),
            or bare path (system/tree).

    Returns:
        The handler-relative path portion.
    """
    if uri_or_path.startswith("entity://"):
        parts = uri_or_path[len("entity://"):].split("/", 1)
        return parts[1] if len(parts) > 1 else ""

    if uri_or_path.startswith("/"):
        parts = uri_or_path[1:].split("/", 1)
        return parts[1] if len(parts) > 1 else ""

    return uri_or_path


def path_rules_defect(path: str) -> str | None:
    """§1.4's path rules — **the one site** (post-`0.8.3.29` D-16, F163).

    > *"Paths MUST NOT contain a control character — U+0000 to U+001F, or
    > U+007F — and MUST NOT contain empty segments (consecutive `/`
    > separators). Every other UTF-8 character is valid in a path segment."*

    ``None`` when the rules hold, else the reason. :func:`path_rules_hold` is
    the boolean the spec names; this is the diagnostic form, because every
    caller answers `400 invalid_path` with a message.

    .. rubric:: ⭐ F163 — the rules had no site, so every caller invented one

    §1.4 stated two MUSTs and the pseudocode called them **nowhere**:
    `validate_absolute_path` (§5.4) tested *absolute* and *first segment is a
    peer-id* and nothing else, so each implementation supplied its own site and
    the sites disagreed. D-16 gives them one, and `validate_absolute_path`
    calls it **first** — ahead of the absolute test, because a control
    character is a fault in the bytes whatever shape the rest of the path has.

    .. rubric:: ⭐ D-16 — the control range is REFUSED, and arch ruled it

    §1.4 used to exclude the null byte alone, and *"all other UTF-8
    characters are valid"* read as admitting U+0001. All three reference
    builds refused the whole C0 range and DEL at storage anyway, each citing a
    sentence that did not exist; the split was at **admission**, where go
    refused and this peer admitted (our `inadmissible_resource_path`
    recorded the divergence rather than reconciling it quietly). Arch ruled
    for the wider rule on the argument that decides it: **the path set must be
    one set, because paths cross peers.** A peer caches another's subtree
    under the other's id (§1.4, *local view*), so if one peer stores a path
    another refuses, the subtree does not replicate and the break appears only
    at the seam.

    ⚠ **The boundary is bytes a byte-oriented consumer acts on, not
    "unusual characters".** NUL is excluded because a consumer that terminates
    strings on it mis-reads the path; CR and LF frame lines, ESC drives
    terminals, TAB separates fields, DEL likewise. So:

    * **C1 (U+0080–U+009F) is NOT refused** — in UTF-8 it is two bytes, both
      ``>= 0x80``, and is never a single byte anything acts on.
    * **SPACE (U+0020) is NOT refused** — it is a naming character.

    Those two admissions are load-bearing, not leftovers: `CORE-TREE-PATH-FLEX-1`
    pairs them with the refusals (F165), and a rule that refused them would be
    a different rule.
    """
    # The control-character half has ONE home, and it is
    # :func:`validate_path_chars` — which predates this predicate and is still
    # called directly on two inputs where the empty-segment half would be
    # wrong to apply: a single path SEGMENT (`is_safe_path_segment`, where a
    # `/` is refused outright rather than as a pair) and the RAW caller path
    # at the handler boundary, ahead of the canonicalization that the
    # empty-segment test has to run after. Composing rather than re-scanning
    # is what keeps the two from drifting about which code points are control
    # characters.
    char_defect = validate_path_chars(path)
    if char_defect is not None:
        return char_defect
    if "//" in path:
        return (
            f"an empty path segment in {path!r} (§1.4: paths MUST NOT "
            f"contain consecutive `/` separators)"
        )
    return None


def path_rules_hold(path: str) -> bool:
    """§1.4's path rules as the predicate the spec names (D-16).

    `true` when :func:`path_rules_defect` finds nothing. Both exist because
    §5.4's pseudocode is a boolean and every caller needs the reason.
    """
    return path_rules_defect(path) is None


def validate_absolute_path(path: str) -> str | None:
    """Validate that a path is a well-formed absolute path per R12.

    Called at protocol boundaries (dispatch, resource targets) after
    canonicalization. Defense-in-depth — catches malformed or malicious
    paths that survived canonicalization.

    NOT called on patterns — patterns may have wildcard segments (e.g.,
    /*/*) which are valid pattern syntax but not valid peer IDs.

    Checks:
    - §1.4's path rules (``path_rules_hold``) — control characters, empty
      segments. **First**, per D-16/F163.
    - Starts with /
    - First segment after / is a valid peer_id (>= 46 chars, Base58)

    Per D9 (v1.4 Amendment 2): the {X} slot is peer-ID-only. The §6.4
    ``content`` / ``manifest`` reserved words are an **http-poll
    URL-layer** concept (consumer hits ``/{prefix}/{X}/...`` where {X}
    may be a peer-ID OR a reserved word). They are NOT tree paths and
    are NOT accepted here; that rejection is what makes peer-IDs and
    reserved words structurally collision-safe.

    Args:
        path: The canonicalized absolute path to validate.

    Returns:
        None if valid, or an error message string if invalid.
    """
    # §1.4's path rules FIRST (D-16, F163) — control characters and empty
    # segments, in the one predicate that states them. It runs ahead of the
    # absolute test because a control character is a fault in the caller's
    # bytes whatever shape the rest of the path has, and both answers are
    # `400 invalid_path` at every caller of this function, so hoisting it
    # changes which sentence a caller reads and no status or code.
    rules_defect = path_rules_defect(path)
    if rules_defect is not None:
        return rules_defect

    if not path.startswith("/"):
        return "not absolute: missing leading /"

    # Extract and validate peer_id segment
    segments = path[1:].split("/")  # skip leading /
    if not segments or not segments[0]:
        return "missing peer_id segment"

    if not is_peer_id(segments[0]):
        return f"invalid peer_id segment: {segments[0][:20]}..."

    # §5.4 / §1.5 (0.8.3.21) — *"a segment that decodes as a peer-id in a form
    # §1.5 does not admit names no peer."* The refusal is `400 invalid_path`
    # at the callers of this function, not `unsupported_key_type`: a path is
    # not a `peer_id` field, and the caller's remedy is to write a different
    # path.
    #
    # ⛔ **THE SCOPE HERE IS NARROWER THAN `is_canonical_peer_id`, AND READING
    # IT WIDE BROKE THE UNIVERSAL ADDRESS SPACE.** Routed as `SA-PY-69`.
    #
    # `is_canonical_peer_id` is false for **two** different inputs, and §5.4
    # is about only one of them:
    #
    # * an **allocated** `key_type` carrying a `hash_type` that is not that
    #   key_type's canonical one — §1.5's own example, *"the SHA-256 form of
    #   an Ed25519 key"*. This really is *"a peer-id in a form §1.5 does not
    #   admit"*: a known algorithm, spelled wrong. **Refused here.**
    # * an **unallocated** `key_type` — which is not a peer-id in any form,
    #   admitted or otherwise. §5.4's own `is_peer_id` **shape** check above
    #   (length ≥ 46, Base58 alphabet) is what governs those, and §1.4's
    #   universal address space *depends* on it: a peer-id slot this peer has
    #   never met is addressable by shape alone, because nothing local can
    #   decide whether a stranger's identifier is real.
    #
    # ⚠ The first draft here fired on **both**, following §5.4's pseudocode
    # guard literally (*"decodes and not `is_canonical_peer_id`"*). Since
    # `decode_peer_id` is deliberately form-agnostic and accepts any ≥2-byte
    # Base58 string, that reading refuses **every first segment that is not a
    # canonical peer-id of an allocated algorithm** — and the cohort's own
    # check set addresses foreign namespaces with **synthetic** peer-ids.
    # Measured on `validate-complete.sh python`: 8 failures, including
    # `universal_address_space.foreign_namespace_publish_lands_at_absolute_path`
    # (*"universal address space not addressable"*) and
    # `serving_mode.multi_peer_publish_via_tree_put`, plus a **code
    # regression** on `authz.dispatch_inbound_foreign_namespace_refused`,
    # which wants `invalid_request` at canonicalization and got `invalid_path`
    # from this arm firing first.
    #
    # The narrow reading keeps every security property `.21` is for — the
    # second spelling of a real key is still refused, in a path exactly as in
    # a `peer_id` field — and leaves the address space addressable.
    # ⭐ **0.8.3.24 names the predicate, and it is `has_declared_form` — NOT
    # "this peer implements the algorithm".** §1.5: *"as the first segment of
    # an absolute path, where the `key_type` **has a declared form** in the
    # table above, it fails `validate_absolute_path` (§5.4), `400
    # invalid_path` — a `key_type` with **no** declared form is left
    # addressable, because the universal address space addresses identities
    # this peer cannot verify (§1.4)."*
    #
    # That is the same narrow/wide line `SA-PY-69` drew, now drawn by the
    # spec — and it lands one notch WIDER than the reading above. The guard
    # read `canonical_hash_type(key_type) is None` as *"no declared form"*,
    # but that table holds the three key types this peer can sign with, while
    # §1.5's canonical-form table declares **eleven** — reserved codes
    # included, since the table fixes their form in advance. So every
    # non-canonical spelling under `0x03`–`0x0A` was reaching the
    # *unallocated* branch and staying addressable. `entity-core-go` found the
    # identical gap in its own guard the same way and routed it
    # (`ROUTING-2026-10-05-a` §3 item 5: *"the path guard covers key types you
    # do not implement"*).
    #
    # The digest **length** is half of `in_declared_form` at 0.8.3.24 (U-1):
    # *"a digest of any other length names no key."*
    from entity_core.crypto.identity import (
        decode_peer_id,
        has_declared_form,
        in_declared_form,
    )

    try:
        key_type, hash_type, digest = decode_peer_id(segments[0])
    except Exception:
        return None
    if not digest:
        return None
    if not has_declared_form(key_type):
        # §1.5 declares no form for this `key_type`, so there is no admitted
        # form to have departed from — and §1.4's universal address space
        # *depends* on leaving it addressable. The `is_peer_id` shape check
        # above (length ≥ 46, Base58) is its gate.
        return None
    if not in_declared_form(key_type, hash_type, digest):
        declared_hash_type, declared_length = _declared_form_of(key_type)
        return (
            f"non-canonical peer_id segment: {segments[0][:20]}... — "
            f"key_type {key_type:#x} declares hash_type "
            f"{declared_hash_type:#x} with a {declared_length}-byte digest "
            f"and this carries hash_type {hash_type:#x} with "
            f"{len(digest)} bytes; §1.5 admits one form per key_type and a "
            "value decoding with any other hash_type or digest length is "
            "not a peer-id (0.8.3.21, 0.8.3.24)"
        )

    return None


def _declared_form_of(key_type: int) -> tuple[int, int]:
    """§1.5's declared ``(hash_type, digest_length)`` — for the message above."""
    from entity_core.crypto.identity import DECLARED_FORM_FOR_KEY_TYPE

    return DECLARED_FORM_FOR_KEY_TYPE[key_type]


def validate_path_chars(path: str) -> str | None:
    """Reject ASCII control characters in a path (§1.4, as ruled by D-16).

    Form-agnostic: scans the raw path string for NUL, the C0 control
    range (0x00–0x1F), and DEL (0x7F). Called at the tree-handler write
    boundary before any binding (§9.5a `CORE-TREE-PATH-FLEX-1`), and composed
    into :func:`path_rules_defect`, which is §1.4's one site.

    ⚠ **This refusal pre-dated the sentence that licenses it.** Until
    post-`0.8.3.29` D-16, §1.4 excluded the null byte alone and said *"all
    other UTF-8 characters are valid in path segments"* — so this function,
    and the matching one in every other reference build, cited a §1.4
    sentence that **did not exist**. Arch ruled the wider rule in rather than
    out (the path set must be one set, because paths cross peers), so the
    behaviour is unchanged and is now text. The three builds agreeing is
    *why* it was ruled that way, and is also why none of them noticed for
    months that they were agreeing about something unwritten.

    Returns None if clean, else an error message naming the offending
    byte and its offset.
    """
    for i, ch in enumerate(path):
        c = ord(ch)
        if c < 0x20 or c == 0x7F:
            return (
                f"control character 0x{c:02X} at offset {i} "
                "(V7 §1.4: paths MUST NOT contain control characters)"
            )
    return None


def is_safe_path_segment(segment: str | None) -> bool:
    """Whether ``segment`` is usable as a SINGLE path segment (V7 §1.4).

    Safe means: non-empty, slash-free, neither ``.`` nor ``..``, and free of
    ASCII control characters. Note this is a *segment* predicate — it is
    deliberately stricter than :func:`clean_path`, which only rejects a
    **leading** ``./`` or ``../``. An interior ``..`` is the dangerous form: a
    normalizer RESOLVES it rather than rejecting it, so ``sink/{X}/..`` is
    inside the sink by string prefix while naming somewhere else.
    """
    if not segment:
        return False
    if "/" in segment:
        return False
    if segment in (".", ".."):
        return False
    return validate_path_chars(segment) is None


def sanitize_path_segment(segment: str | None, sentinel: str) -> str:
    """Return ``segment`` if it is path-safe, else collapse it to ``sentinel``.

    For any value that is interpolated into a tree path but originates OUTSIDE
    the local peer's control — a wire-supplied ``bounds.chain_id`` or
    ``request_id``, a remote handler's error ``code``. Such a value MUST NOT be
    trusted as a path component: the §3.10.3 ``rejected`` marker in particular is
    bound *because* the sender's capability check failed, so an unauthorized
    caller reaches that binding site by construction and no capability is
    required to choose where the entity lands.

    Unsafe values **collapse to a fixed sentinel** (arch ruling 13 as amended,
    `ROUTING-2026-07-17-arch-rulings-round2.md` §1) — they are not dropped, and
    NOT hashed. This reverses our earlier hashed ``invalid-<sha256[:16]>`` form,
    for three reasons, of which the third is the one that decides it:

    1. **Distinctness was never at risk.** §3.4/§3.10.1 puts each distinct
       occurrence at its own ``{marker_hash}`` terminal segment. Two hostile
       values collapsing to the same intermediate node still produce distinct
       terminals (different bodies → different hashes). Collapsing loses no
       occurrence — the property our hash construction was protecting was
       already carried one segment down.
    2. **Hashing is a one-way loss.** An operator reading a hashed coordinate
       cannot answer "what did the attacker send?" — in the one marker whose
       whole purpose is to observe a hostile failure. The body must recover it
       (see :func:`_bind_chain_error_marker`).
    3. **Hashing re-opened the hole the injection fix closed.** Each distinct
       hostile value hashes to a distinct node, so an attacker mints unbounded
       path nodes — the tree-pollution vector, one layer up, bounded only by GC.
       A sentinel bounds it to ONE quarantine node per coordinate. See
       ``test_sanitize_does_not_let_an_attacker_mint_nodes``.

    ``sentinel`` is per-coordinate (``unspecified_chain_id`` /
    ``unspecified_step_index`` / §3.10.5's landed ``unspecified_error``) so a
    quarantined marker still says WHICH coordinate was hostile without putting
    the hostile value on the path. Callers MUST preserve the original in the
    entity *body* — where an untrusted value is safe to carry — and MUST
    sanitize before building that body so a marker's recorded coordinate
    matches where it is bound.

    Safe values pass through **byte-identical**, so this changes no conformant
    coordinate and cannot de-converge a peer.

    Mirrors ``store.SanitizePathSegment`` in entity-core-go, whose sentinel
    spellings we adopt for convergence (read as interop context; not copied).
    """
    if is_safe_path_segment(segment):
        return segment  # type: ignore[return-value]
    return sentinel


def invariant_signature_path(signer_peer_id: str, target_hash: bytes) -> str:
    """The V7 §3.5 invariant pointer path for a signature.

    `/{signer_peer_id}/system/signature/{target_hash_hex}` — the single,
    peer-agnostic, V7-general constructable `(signer, target)`→signature
    location (v7.45 "Discovery locality" strategy (B)). This is the ONLY
    path the general chain machinery constructs and consults:
    `collect_chain_bundle` / the receiver's resolver / §2656 envelope
    ingest. A `system/capability/token` that can appear in an authority
    chain transported/re-verified away from its issuer MUST have its
    signature discoverable here (V7 §3.5, v7.44 normative); the extension
    that *locally mints* such a cap binds it here (it MAY additionally
    keep an extension-private copy only for its own bookkeeping).

    Single source so bind and resolve cannot drift (the prior inline
    copies in peer ingest / continuation chain-bundle / identity /
    role-derived minting all route through this).

    `target_hash` is the content hash bytes of the signed entity;
    hex is lowercase and includes the format-code prefix.

    ⛔ **Returned ABSOLUTE, with its leading ``/``.** It was spelled
    ``{signer}/system/…`` and worked only because ``normalize_uri`` decoded a
    peer-id-shaped first segment as a namespace — the guess cut D item D-5
    removes (a path is absolute iff it begins with ``/``). Without the slash
    every pointer lands under the local namespace.
    """
    return f"/{signer_peer_id}/system/signature/{target_hash.hex()}"


#: The segment that makes a path an invariant signature pointer. Keyed by
#: target hash under a *signer's* namespace rather than sitting under one fixed
#: prefix, hence a segment test rather than a prefix test.
SIGNATURE_POINTER_SEGMENT = "system/signature/"


def is_invariant_signature_path(uri: str) -> bool:
    """Is ``uri`` an invariant signature pointer?

    ⚠ **A pure PATH test, carrying no permanence and no write rule.** Both are
    withdrawn (post-`0.8.3.30` C items 1 and 6): nothing is permanent at a
    pointer, a write under `system/signature/` is governed by capability like
    any other path, and `400 signature_path_conflict` raises on no condition.
    This predicate exists for the one caller that still needs to *recognise* a
    pointer — `EXTENSION-REVISION`'s checkout/revert/merge exclusion — and
    replaced a module whose name asserted the rules that are gone.

    Takes a normalized or peer-relative URI. The test is on **segment
    boundaries**, so a sibling subtree whose name merely starts with
    `system/signature` does not inherit it.
    """
    if not uri:
        return False
    normalized = uri.strip("/")
    return (
        normalized.startswith(SIGNATURE_POINTER_SEGMENT)
        or f"/{SIGNATURE_POINTER_SEGMENT}" in f"/{normalized}"
    )
