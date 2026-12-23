"""EXTENSION-ATTESTATION v1.1 — signed-graph substrate primitive.

Defines the edge type in the system's signed graph (`system/attestation`)
plus the generic graph operations consumers compose into their own
validators. The only `properties.kind` value owned by this primitive is
`"revocation"`; all other kinds are consumer-defined.

v1.1 absorbs cross-impl-feedback batch
(`PROPOSAL-IDENTITY-V3.2-MIGRATION-FIXES.md`):
- SI-1: substrate stays signature-agnostic (TV-A8 expected = "A").
- SI-2: transitive supersession (predecessor revival when descendant is
  revoked is intentional).
- SI-7: path-as-resource MUST on `:create` / `:supersede` / `:revoke`.
- SI-8: `walk_attesting_chain` chain[-1] termination semantics pinned.
- SI-17: `IdentityResolver` → `PeerResolver`.

Three-parallel-mechanisms invariant (§10 v1.1): three structurally
distinct entity-validation classes — V7 capability tokens (validated by
`verify_capability_chain`), `system/attestation` entities (validated by
EXTENSION-ATTESTATION helpers + consumer rules), `system/quorum`
entities (validated by EXTENSION-QUORUM's `verify_k_of_n_signatures`).
Cap-chain verification MAY read attestation state via the
`IdentityBindingChecker` hook (read-only, for grantee-binding lookup);
cap-chain verification MUST NOT validate attestations as caps.
Attestation validation MUST NOT call `verify_capability_chain`.
"""

from __future__ import annotations

from contextvars import ContextVar
from typing import Any, Callable, Iterable, Iterator

from entity_core.handlers.context import HandlerContext
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext
from entity_handlers._common import (
    error_response as _error,
    normalize_hash as _normalize_hash,
    now_ms as _now_ms,
    ok_response as _ok,
    params_data as _params_data,
    require_single_resource_target as _require_single_resource_target,
)


# -- Constants --------------------------------------------------------------

ATTESTATION_TYPE = "system/attestation"
ATTESTATION_HANDLER_PATTERN = "system/attestation"

# The only kind owned by this primitive (§3.3). All other kinds are
# consumer-defined.
KIND_REVOCATION = "revocation"

# Default chain-walk depth bound (§5.1 / §9.2).
DEFAULT_MAX_DEPTH = 32

# Operations
_OP_CREATE = "create"
_OP_SUPERSEDE = "supersede"
_OP_REVOKE = "revoke"
_OP_VERIFY = "verify"


# -- Type aliases -----------------------------------------------------------

# Resolves a peer content hash to the corresponding `system/peer` entity
# data dict, or None when unresolvable. Per V7 PR-2: function returns the
# entity (not the pubkey directly); the caller reads .public_key from it.
PeerResolver = Callable[[bytes], "dict[str, Any] | None"]

# Predicate used by find_attestations_* lookups.
AttestationPredicate = Callable[[Entity, HandlerContext], bool]

# Terminate predicate for walk_attesting_chain (§5.1).
TerminatePredicate = Callable[[Entity, HandlerContext], bool]

# Authorization-finder hook for walk_attesting_chain (§5.1). **A LIST**
# since companion item 16: the walk is existential, so the hook offers every
# candidate and the walk decides which chain terminates. A hook returning a
# single entity is still accepted at the call site, because a consumer's own
# filter legitimately has one answer — but it may no longer *choose*.
FindAuthorizingFn = Callable[[bytes, HandlerContext], "list[Entity] | Entity | None"]


# =============================================================================
# Identity / signature resolution
# =============================================================================


def _request_view(ctx: HandlerContext) -> dict[bytes, dict[str, Any]]:
    """This request's `included` map, or ``{}`` for a caller that has none.

    ``getattr``, not attribute access, and the reason is a measured one: the
    quorum sync hook passes a **shim** carrying only `emit_pathway`, and when
    these validators widened to read a request's view the missing attribute
    raised inside that hook's catch-all — reported as *"validation failed"*,
    so the cache silently stopped invalidating. A hook write is not a request
    and has nothing request-scoped to offer; ``{}`` is the honest answer for
    it, not an exception.
    """
    return getattr(ctx, "included", None) or {}


def _request_entity(ctx: HandlerContext, h: bytes) -> Entity | None:
    """An entity by hash: this **request's view** first, then the store.

    Core rev 7 R-1: an inbound EXECUTE's `included` is request-scoped, so the
    content store no longer answers *"did the caller supply this"*.
    """
    carried = _request_view(ctx).get(bytes(h))
    if isinstance(carried, dict):
        try:
            return Entity.from_dict(carried)
        except Exception:
            pass
    return ctx.emit_pathway.content_store.get(bytes(h))


def _build_identity_index(ctx: HandlerContext) -> dict[bytes, dict[str, Any]]:
    """Build a hash→data map of V7 peer-keypair entities (`system/peer`)
    for the Ed25519 resolver.

    Per IDENTITY v3.3 §6.2 (SI-11), peer-keypair entities arriving in
    `envelope.included` are persisted to the content store via
    `put_content_only` (no tree mapping) at the dispatcher layer. They
    must therefore be discoverable from the content store directly,
    not only from tree-bound entities. We index BOTH tree-bound and
    content-only entities so the resolver finds dispatcher-ingested
    peer-keypair entities even before any tree binding exists for them.
    """
    out: dict[bytes, dict[str, Any]] = {}
    # ⭐ **This request's own view first** (core rev 7 R-1). An inbound
    # EXECUTE's `included` is request-scoped: verified, resolvable for this
    # dispatch, and persisted **nowhere** unless the chain's root grantee is
    # operator-chosen. The two store passes below were the whole index while
    # ingestion persisted every inbound entity; now a caller's own
    # `system/peer` is in neither, and the resolver would answer *"unknown
    # signer"* for a signature it is holding.
    for h, raw in _request_view(ctx).items():
        if isinstance(raw, dict) and raw.get("type") == "system/peer":
            data = raw.get("data")
            if isinstance(data, dict):
                out[bytes(h)] = data
    # Tree-bound peer-keypair entities.
    for _uri, h in ctx.emit_pathway.entity_tree.all_bindings():
        entity = ctx.emit_pathway.content_store.get(h)
        if entity is None or entity.type != "system/peer":
            continue
        out.setdefault(h, entity.data)
    # Content-store-only peer-keypair entities (dispatcher-ingested per SI-11).
    # iter_all yields (hash, entity) pairs.
    for h, entity in ctx.emit_pathway.content_store.iter_all():
        if entity.type != "system/peer":
            continue
        out.setdefault(h, entity.data)
    return out


def make_peer_resolver(ctx: HandlerContext) -> PeerResolver:
    """Build a PeerResolver from the current tree state.

    Per V7 PR-1 (system/identity → system/peer): the lookup is from
    peer_hash to peer's public key via the V7 `system/peer` entity. The
    "identity" in v3.2/v3.3 is a graph rooted at a quorum (EXTENSION-IDENTITY
    layer), not the V7 keypair entity — the substrate-attestation resolver
    operates over the V7 layer only.
    """
    index = _build_identity_index(ctx)

    def resolve(signer_hash: bytes) -> dict[str, Any] | None:
        return index.get(signer_hash)

    return resolve


def signed_by_signer(
    ctx: HandlerContext,
    target_hash: bytes,
    signer_hash: bytes,
    *,
    included: Any = None,
    resolver: PeerResolver | None = None,
) -> bool:
    """§4.0's shared lookup — **the fields locate, the math judges** (F178).

    > *"`find_signature_by_signer(target_hash, signer_hash, ctx)` returns the
    > first candidate, from `included` (located by `target` and `signer`) and
    > then the pointer `/{signer_peer_id}/system/signature/{hex(target_hash)}`,
    > whose bytes verify over `target_hash` under the signer's key, dispatched
    > from `key_type`. **At the pointer no field is compared.** If none
    > qualifies, the result is *not found*."*

    ⛔ **Three defects left with the function this replaces**, and each had a
    different cause:

    1. **F178.** The old pair collected candidates from a whole-tree scan
       filtered on `sig.target == target_hash`, then compared `target` and
       `signer` again before verifying. The comparisons can only refuse a
       **genuine** signature — a relabel of P's own bytes at P's pointer read
       as *"P did not sign"* — and can never admit a false one, which the math
       already refuses.
    2. **A single candidate.** `find_signature_by_signer` returns the *first*
       match, so one decoy carried alongside an honest signature denied the
       honest one (F159). `included` is outside the signed root, and at this
       seat the order is the wire map's, so grinding a decoy that sorts first
       is deterministic rather than a coin.
    3. **A whole-tree scan is not a pointer read.** Any bound signature
       anywhere counted, so a signature a caller was authorized to `put` at a
       path of its own choosing was as good as one at the signer's pointer.

    ``False`` is **not found**, never *the signer did not sign* — the caller's
    own operation decides whether that is a refusal or a reason to fetch.
    """
    from entity_core.protocol.signature_binding import signed_by

    if resolver is None:
        resolver = make_peer_resolver(ctx)
    if included is None:
        included = _request_view(ctx)
    return signed_by(
        target_hash,
        signer_hash,
        resolver,
        included=included,
        entity_tree=ctx.emit_pathway.entity_tree,
        content_store=ctx.emit_pathway.content_store,
    )


# =============================================================================
# Signature validation (§4.1, §4.2)
# =============================================================================


#: Statements whose party-verification is already in progress on this stack.
#: See :func:`verified_as_party` for why a guard is needed at all.
_VERIFYING: ContextVar[frozenset] = ContextVar("_VERIFYING", default=frozenset())


def verified_as_party(
    statement: Entity,
    party: bytes,
    ctx: HandlerContext,
    *,
    included: Any = None,
    resolver: PeerResolver | None = None,
) -> bool:
    """Is ``statement`` verified as ``party``'s statement?

    > *"ATTESTATION's default `admissible`, **which is K-of-N under QUORUM
    > §4.1 when that party is a quorum**."* (companion item 18)

    A plain party signs for itself; a **quorum** signs K-of-N over its member
    set. Both are *"verified as this party's statement"*, and conflating them
    with the single-signature form refuses every quorum statement — because a
    quorum has no key and no signature names it as `signer`.

    ⛔ **A quorum's OWN event is judged over item 26's set, not the current
    one** (companion item 43; arch's §2b, found by reading this seat's source
    for DRAFT 13). This function judged every statement of a quorum party over
    `current_signer_set(party)`, including the quorum's own updates and
    publishes — so **`attestation:verify` of a quorum's own event and the walk
    answered the same chain differently.** For a successor the current set is
    the set that event *installs*, which makes a quorum authorise its own
    replacement; for a successor of a *superseded* event it is a set with no
    entitlement at all.

    ⭐ **And it is why `_VERIFYING` was load-bearing, which is the tell.**
    §5.3's `heads_a_branch` asks *"is this successor admissible"* with
    ATTESTATION's default `admissible`, which is this function — so inside a
    quorum walk it asked for the very set the walk was computing, re-entered,
    and fell back to the single-signature form against a party that **holds no
    key**. No successor was ever admissible as a superseding statement, so
    §5.3's live-only filter could not fire inside a quorum walk at all, and the
    DRAFT 12 module records `quorum_chain_of_three_walked_to_its_head` as a row
    that cannot discriminate for exactly that reason. Item 43's point is that
    **no recursion was ever needed**: item 26 reads the judging set from the
    predecessor's *fields*, so the predicate answers the same inside the walk
    and outside it.

    ⚠ **The guard stays for the other branch.** A quorum that signs an
    *ordinary* statement — an identity cert it attests — still goes through
    `current_signer_set`, and that walk can reach a statement about the quorum
    itself by another road.
    """
    key = (statement.compute_hash(), bytes(party))
    in_progress = _VERIFYING.get()
    if key in in_progress:
        return verify_specific_signer(
            statement, party, ctx, included=included, resolver=resolver,
        )

    token = _VERIFYING.set(in_progress | {key})
    try:
        try:
            from entity_handlers.quorum import (
                current_signer_set,
                is_quorum_id,
                is_quorum_own_event,
                verifies_over_own_set,
            )

            if is_quorum_id(party, ctx):
                if is_quorum_own_event(statement, party):
                    # Item 26's branch, read from the predecessor's fields.
                    # Fail-closed: an own event whose entitled set cannot be
                    # determined from bound state is not its quorum's statement.
                    return verifies_over_own_set(
                        statement, ctx, quorum_id=party,
                    )
                signers, threshold, _mode = current_signer_set(party, ctx)
                from entity_handlers.quorum import verify_k_of_n_signatures

                return verify_k_of_n_signatures(
                    statement.compute_hash(), signers, threshold, ctx,
                    included=included,
                )
        except Exception:  # noqa: BLE001 — not a quorum, or unresolvable
            pass
        return verify_specific_signer(
            statement, party, ctx, included=included, resolver=resolver,
        )
    finally:
        _VERIFYING.reset(token)


def verify_attestation_signature(
    att: Entity,
    ctx: HandlerContext,
    *,
    included: list[dict[str, Any]] | dict[bytes, dict[str, Any]] | None = None,
    resolver: PeerResolver | None = None,
) -> bool:
    """§4.1 — is `att` its `attesting` party's statement?

    Reads the signature through :func:`signed_by_signer`, and verifies over
    **the hash the caller asks about** — `att`'s own content hash — never over
    a `target` field a holder can rewrite (companion item 1). When `attesting`
    is a quorum this is K-of-N (:func:`verified_as_party`).
    """
    attesting = _normalize_hash(att.data.get("attesting"))
    if attesting is None:
        return False
    return verified_as_party(
        att, attesting, ctx, included=included, resolver=resolver,
    )


def verify_specific_signer(
    att: Entity,
    expected_signer: bytes,
    ctx: HandlerContext,
    *,
    included: list[dict[str, Any]] | dict[bytes, dict[str, Any]] | None = None,
    resolver: PeerResolver | None = None,
) -> bool:
    """Per §4.2: is `att` ``expected_signer``'s statement?

    The key is the **expected** signer's (core C item 2a), never one a
    signature entity names or carries.
    """
    return signed_by_signer(
        ctx,
        att.compute_hash(),
        expected_signer,
        included=included,
        resolver=resolver,
    )


def entitled_signers_for(ctx: HandlerContext, att: Entity) -> list[bytes]:
    """The signers a statement's own type entitles — companion §0.

    > *"**The entitled signers are the set in effect for the statement**: for
    > an attestation, its `attesting` party; when that party is a quorum, the
    > signer set the quorum's specification says validates this statement,
    > which for a superseding `quorum-publish` is the **previous** publish's
    > `properties.signers` (`EXTENSION-QUORUM` §3.3), not the current set."*

    ⭐ **This is the bound that lets a creating operation keep anything at
    all.** Core C removed auto-binding because it wrote at paths the caller's
    capability does not reach — a signature by any key the caller mints lands
    in that key's namespace. A creating operation is different on both axes:
    **who** is only the signers the statement's type entitles, which the
    caller does not choose, and **what** is only signatures over the statement
    the operation binds. So one statement brings at most its entitled signers'
    signatures, and the growth is bounded by the capability to create
    statements — the same bound as the statements themselves.

    ⚠ **`keep` cannot tell an entitled signer from any other**, so the bound on
    *who* is this function's and nobody else's.
    """
    data = att.data if isinstance(att.data, dict) else {}
    attesting = _normalize_hash(data.get("attesting"))
    if attesting is None:
        return []

    props = data.get("properties") if isinstance(data.get("properties"), dict) else {}

    # ⭐⭐ **An IDENTITY rotation names signers this function cannot see from
    # `attesting` alone** — companion item 54 (a handoff is dual-signed) and
    # item 49 (a recovery answers to the cached publish's set as well as the
    # current one). Delegated to IDENTITY rather than re-derived here, because
    # *which signers a type names* is the owning extension's answer: go took
    # the same shape as an `AddEntitledSigners` hook identity fills in
    # (`ROUTING-2026-11-05-d` §2), after the same two defects.
    #
    # ⚠ **Both were SILENCES here.** A keeper that drops an entitled
    # signature leaves a statement that verifies nowhere, and the reader that
    # needed it cannot tell the difference between *not kept* and *not signed*.
    # Deferred import: IDENTITY builds on this module, so the dependency can
    # only run in this direction at call time.
    identity_extra: list[bytes] = []
    if props.get("kind") in (
        "identity-rotation-handoff", "identity-rotation-recovery",
    ):
        from entity_handlers.identity import identity_entitled_signers

        identity_extra = identity_entitled_signers(att, ctx)
    if props.get("kind") in ("quorum-publish", "quorum-update"):
        # ⭐ **A statement about a quorum's own event is entitled to the set
        # THAT EVENT puts in effect** (companion item 29) — for a successor,
        # its predecessor's `new_signers`/`signers`, read from the predecessor's
        # own fields; for a first event, the quorum entity's own set. Never the
        # current set: a superseding event signed by the set it installs would
        # be a quorum authorising its own replacement.
        #
        # ⛔ **`quorum-update` was missing from this test, and the consequence
        # was that a correctly signed update never took effect.** QUORUM's
        # `:update` carries its signature in the request, this function decides
        # whose signatures the creating operation may keep, and an update whose
        # signer was not *entitled* kept nothing — so the signature ended with
        # the request and the walk, which verifies at read time, found none.
        # Measured by `convergence.quorum_unsigned_update_changes_nothing` at
        # its **control**: the adversarial arm passed and the control did not,
        # so the refusal proved nothing.
        # ⛔ **The set is RESOLVED by the quorum's own mode before it is
        # returned** (companion item 34 `[MUST]`, go's S-39). Item 29 reads
        # this set from an *event's fields*, which gives the member
        # **references**; the reader resolves them and then looks for
        # signatures by the resolved keys. Returning the references kept
        # signatures nobody counts, so under `identity-resolved` a correctly
        # signed `quorum:update` **never took effect**. See
        # :func:`~entity_handlers.quorum.resolve_member_set` for why no wire
        # row at any seat can see this.
        #
        # ⭐ **ONE ANSWER, TWO READERS** (items 29a, 41, 42). The keeper and the
        # verifier ask the same question — *which set is entitled to judge this
        # event* — and this function used to answer it a second time, in its own
        # words. Every divergence between the two copies was a defect that no
        # row could see, because a keeper that keeps for the wrong set is a
        # **silence**: the signature ends with the request and the walk, which
        # verifies at read, finds none.
        #
        # ⛔ **Three of them were live here at once**, and each is now
        # structurally impossible rather than fixed in two places:
        #   - the predecessor and the quorum entity were read from the
        #     **content store**, which is what a write *carries* (item 42);
        #   - a first `quorum-publish` got the quorum entity's set instead of
        #     `current_signer_set` (item 41, arch's §2a);
        #   - a predecessor publish's `signers` were resolved a second time,
        #     which empties every slot under `identity-resolved` (item 41).
        # ⭐ **DRAFT 14 splits this from the verifier's question, and the split
        # is item 41.** A publish's verdict is now a **disjunction** (anchored
        # at C, or continuing a chain that verifies), so there is no single
        # judging set to hand a keeper — and the signatures a later reader
        # needs are the ones *either* clause can use. `entitled_signer_keys_
        # for_own_event` is that answer: the predecessor's snapshot as written,
        # **plus C's when the publish names C**. §3.3's republish after an
        # update is signed by both, so keeping either half alone leaves a
        # publish that verifies here and nowhere else — and silently, because
        # the dropped signature ends with the request.
        from entity_handlers.quorum import entitled_signer_keys_for_own_event

        keys = entitled_signer_keys_for_own_event(att, ctx, quorum_id=attesting)
        # ⭐ **A publish's `published_handle` is an entitled signer too**
        # (companion item 54). Item 54 makes the handle's **own** signature over
        # the publish the sole proof that the anchor being cached is h's, so a
        # keeper that does not keep it leaves a publish that can never seed an
        # empty entry — and leaves it **silently**, because the signature ends
        # with the request and the seeding reader, which looks at read time,
        # finds none. That is the same silence this function's history is made
        # of, one field over.
        #
        # ⚠ The entitlement is narrow and bounded like the rest: the handle is
        # named *by the statement*, the signature must be over *this* publish's
        # content hash, and the caller chooses neither.
        handle = _normalize_hash(props.get("published_handle"))
        handle_signer = [handle] if handle is not None else []
        if keys is None:
            # ⚠ **Fail closed: keep NOTHING but the party itself** (and the
            # handle, whose entitlement does not depend on which quorum set is
            # in effect). The `current_signer_set` fallback below is wrong for
            # a quorum's own event — item 29 exists precisely because the
            # current set must not judge a statement that changes it — so an
            # event whose entitled set cannot be determined from bound state
            # keeps for nobody else.
            return [attesting, *handle_signer]
        return [*keys, attesting, *handle_signer]

    # ⚠ **Whether `attesting` is a quorum is a question about the PARTY, not
    # about the statement's kind.** Scoping this to `quorum-publish` kept
    # nothing for an identity cert attested by a quorum — the K-of-N case that
    # `EXTENSION-IDENTITY` is built on — because the entitled signers are the
    # quorum's members and the only signer the attestation NAMES is the quorum.
    try:
        from entity_handlers.quorum import current_signer_set

        members, _threshold, _mode = current_signer_set(attesting, ctx)
        if members:
            # The quorum itself stays in the set: a party may also sign
            # directly, and `keep` cannot admit a signature that does not
            # verify under the key it is given either way.
            return [*members, attesting, *identity_extra]
    except Exception:  # noqa: BLE001 — not a quorum, or unresolvable. Either
        # way the party the statement names is the only entitled signer, and a
        # reader still verifies what it finds.
        pass
    return [attesting, *identity_extra]


def keep_entitled_signatures(
    ctx: HandlerContext,
    att: Entity,
    *,
    included: Any = None,
) -> None:
    """A creating operation keeps its statement's entitled signatures.

    Companion items 2 and 23 `[MUST]`: *"`attestation:create` (and
    `:supersede`, `:revoke`) keeps the signatures of the entitled signers
    carried with it, **and nothing else**; a signature gathered after create is
    kept by the operation that receives it."*

    ⛔ **Call this AFTER the statement is bound.** `keep` answers `404
    target_not_held` for a target the request merely carries, so keeping first
    stores nothing and reports success. That ordering is also the rule for a
    synced statement: *"the synced statement is bound before its signatures
    are kept."*

    ⚠ **This replaces IDENTITY §6.2's *signature ingestion*, which bound every
    carried signature before validation ran.** That was the dispatcher's
    removed auto-binding in a second place, with the same defect — the caller
    chose both the entity and the signers — plus a `400
    signature_path_conflict` arm on a code that now raises on no condition.
    """
    from entity_core.protocol.signature_binding import (
        keep_signature,
        signatures_over,
    )

    target = att.compute_hash()
    carried: dict[bytes, dict[str, Any]] = {}
    for source in (_request_view(ctx), included):
        if isinstance(source, dict):
            for key, value in source.items():
                if isinstance(value, dict):
                    carried[bytes(key) if isinstance(key, (bytes, bytearray)) else key] = value
        elif isinstance(source, list):
            for value in source:
                if isinstance(value, dict):
                    try:
                        carried[Entity.from_dict(value).compute_hash()] = value
                    except Exception:  # noqa: BLE001
                        continue

    resolver = make_peer_resolver(ctx)
    pathway = ctx.emit_pathway
    for signer in entitled_signers_for(ctx, att):
        identity_data = resolver(signer)
        if identity_data is None:
            continue
        for candidate in signatures_over(target, signer, carried):
            outcome = keep_signature(
                candidate, dict(identity_data), pathway.entity_tree,
                pathway.content_store, is_held=pathway.is_held,
            )
            if outcome.ok:
                break


def keep_arriving_signatures(
    ctx: HandlerContext,
    bound_hashes: Iterable[bytes],
    *,
    included: Any = None,
) -> None:
    """The keeper on the **sync path** — companion items 22, 34 and 42 `[MUST]`.

    > *"A synced statement's signatures are kept by the side that receives it.
    > … the receiving extension, for each synced statement it relies on,
    > obtains its entitled signers' signatures and identities (carried with the
    > sync, or a `get` at the signer's invariant pointer on the peer it synced
    > from) and keeps them."* (item 22)

    ⛔ **This seat had NO keeper on the sync path, and the symptom was a
    silence.** A `tree:merge` ingests its `source_envelope.included` into the
    content store and binds what its snapshot names. A signature's home is
    `/{signer_peer_id}/system/signature/{hex(target)}` — another peer's
    namespace, which item 22 explicitly refuses to widen a sync surface into —
    so a carried signature stayed content-store-only, and
    :func:`signed_by_signer` reads this request's `included` and then **the
    pointer**. A later reader carries nothing and finds nothing. So a correctly
    signed `quorum-update` arriving by merge bound fine, counted for nothing,
    and **the quorum never rotated.** Measured by
    `test_quorum_keeper_selects_from_what_the_merge_binds`.

    ⭐ **Called AFTER every binding of the write is applied, which is how item
    42 holds here by construction.** *"The order in which one write binds its
    bindings MUST NOT change what is kept."* Selection runs once, over the
    whole bind set, so there is no partial state for it to observe — this seat
    needs neither go's carried view nor rust's `entitled_signers_arriving`,
    because `_handle_merge` has no suspension point between its bindings and
    this call. **That property is the mechanism**, so a future `await` placed
    between them breaks item 42 silently; `test_the_merge_keeper_runs_with_no
    _suspension_point_before_it` is what holds it.

    ⚠ **And it is why item 22's *"bound before kept"* is satisfied rather than
    violated here.** Item 22 forbids binding first *because binding first makes
    a statement reachable before it verifies* — a property about **readers**,
    not about statement order within one write. No reader can observe this
    peer's tree between the merge's bindings and its keeping, so nothing is
    reachable-before-verified. The alternative reading (retain, keep, then
    bind) is routed as a question rather than assumed.

    ``bound_hashes`` is what the write **binds**. An entity it merely carries is
    under no authority at this peer and brings no keeper (item 42).
    """
    store = ctx.emit_pathway.content_store
    seen: set[bytes] = set()
    for raw in bound_hashes:
        if not isinstance(raw, (bytes, bytearray)) or not raw:
            continue
        h = bytes(raw)
        if h in seen:
            continue
        seen.add(h)
        att = store.get(h)
        if att is None or att.type != ATTESTATION_TYPE:
            continue
        keep_entitled_signatures(ctx, att, included=included)


# =============================================================================
# Index lookups (scan-based; satisfies I1–I5 by reading current tree state)
# =============================================================================


def _iter_bound_attestations(ctx: HandlerContext) -> Iterator[Entity]:
    """Yield every tree-bound `system/attestation` entity in the local
    tree. Scan-based; production impls SHOULD layer real indexes per
    §5.7 / §9.1. Indexes built off this scan automatically satisfy I1
    (write-then-read) and I2 (atomicity) because they read the
    post-commit tree."""
    seen: set[bytes] = set()
    for _uri, h in ctx.emit_pathway.entity_tree.all_bindings():
        if h in seen:
            continue
        seen.add(h)
        entity = ctx.emit_pathway.content_store.get(h)
        if entity is None or entity.type != ATTESTATION_TYPE:
            continue
        yield entity


def find_attestations_targeting(
    entity_hash: bytes,
    predicate: AttestationPredicate,
    ctx: HandlerContext,
) -> list[Entity]:
    """Per §5.4: all attestations where `attested == entity_hash`
    matching `predicate`."""
    out: list[Entity] = []
    for att in _iter_bound_attestations(ctx):
        if _normalize_hash(att.data.get("attested")) != entity_hash:
            continue
        if predicate(att, ctx):
            out.append(att)
    return out


def find_attestations_by(
    peer_hash: bytes,
    predicate: AttestationPredicate,
    ctx: HandlerContext,
) -> list[Entity]:
    """Per §5.5: all attestations where `attesting == peer_hash`
    matching `predicate`."""
    out: list[Entity] = []
    for att in _iter_bound_attestations(ctx):
        if _normalize_hash(att.data.get("attesting")) != peer_hash:
            continue
        if predicate(att, ctx):
            out.append(att)
    return out


def find_revocations_for(
    attestation_hash: bytes,
    ctx: HandlerContext,
) -> list[Entity]:
    """Per §5.6: all attestations with `properties.kind == "revocation"`
    targeting `attestation_hash`."""
    return find_attestations_targeting(
        attestation_hash,
        lambda a, _ctx: (a.data.get("properties") or {}).get("kind") == KIND_REVOCATION,
        ctx,
    )


def find_attestations_with_supersedes(
    predecessor_hash: bytes,
    ctx: HandlerContext,
) -> list[Entity]:
    """Per §5.6a: inverse of the supersedes pointer — attestations whose
    `supersedes` field equals `predecessor_hash`. Used by `find_live_head`
    and recursive liveness."""
    out: list[Entity] = []
    for att in _iter_bound_attestations(ctx):
        if _normalize_hash(att.data.get("supersedes")) == predecessor_hash:
            out.append(att)
    return out


def find_attestations_with_kind(
    kind_value: str,
    ctx: HandlerContext,
) -> list[Entity]:
    """Per §5.6b: attestations whose `properties.kind == kind_value`.
    Per I5, attestations without a `kind` key are NOT returned."""
    out: list[Entity] = []
    for att in _iter_bound_attestations(ctx):
        props = att.data.get("properties") or {}
        if "kind" not in props:
            continue
        if props.get("kind") == kind_value:
            out.append(att)
    return out


# =============================================================================
# Liveness (§4.3)
# =============================================================================
#
# The §4.3 pseudocode checks direct successors with a recursive call to
# is_attestation_live; that's bistable on chains of length > 2 (a
# grandchild superseding a child leaves the grandparent appearing live).
# We implement the spec's *intent* — "att is dead iff a non-revoked,
# non-expired transitive descendant exists" — by separating "terminally
# dead" (expired or self-revoked) from "superseded" (any transitive
# descendant is alive).


def _is_temporally_invalid(att: Entity, now: int) -> bool:
    expires_at = att.data.get("expires_at")
    if isinstance(expires_at, int) and now >= expires_at:
        return True
    not_before = att.data.get("not_before")
    if isinstance(not_before, int) and now < not_before:
        return True
    return False


def is_temporally_invalid(att: Entity, now: int) -> bool:
    """§4.3's temporal limb on its own — `expires_at`/`not_before` against
    ``now``. Public because a consumer that walks its own chain (QUORUM's
    verified-link walk) needs *is this event in effect* without the
    supersession and revocation limbs, which it decides for itself.
    """
    return _is_temporally_invalid(att, now)


#: ``admissible(att) -> bool`` — does this statement count at all?
Admissible = Callable[[Entity], bool]


def default_admissible(ctx: HandlerContext) -> Admissible:
    """§4.3's default `admissible` — *the statement is verified as its
    `attesting` party's* (§4.0's lookup).

    > *"**The substrate does not choose the authority policy, and it never
    > counts an unverified statement.**"*

    A consumer MAY **narrow** this and never widen it: identity passes steps 1
    and 4 of `identity_verify_cert`, a quorum consumer passes K-of-N. Narrowing
    is safe because every narrowing still requires verification; widening would
    reintroduce the hole below.
    """
    def admissible(att: Entity) -> bool:
        return verify_attestation_signature(att, ctx)

    return admissible


def _is_self_revoked(
    att: Entity,
    ctx: HandlerContext,
    now: int,
    in_progress: frozenset[bytes],
    admissible: Admissible,
) -> bool:
    """Self-revocation only — a non-self revoker is consumer-supplied
    authority and not handled at this layer.

    ⛔ **A self-revocation now counts only if it is VERIFIED as
    `att.attesting`'s statement** (companion item 15 `[MUST]`). The
    `rev.attesting == att.attesting` test below is a **field comparison and
    decides nothing on its own** — `attesting` is a field anyone can write, so
    an unsigned revocation naming the right party killed the statement it
    named.

    ⚠ **And the consequence was worse than one dead certificate**, which is why
    this is a security fix and not hygiene: a normative predecessor-revival rule
    brings back what a revoked successor had superseded. So an unsigned
    self-revocation of a successor **revives the rotated-away predecessor, and
    its key.** Predecessor revival itself stays; only the party entitled to
    revoke the successor can now trigger it.

    ⛔⛔ **AND A SECOND, SINGLE-SIGNER CHECK USED TO RUN AFTER THE K-of-N ONE,
    SO NO QUORUM SELF-REVOCATION EVER COUNTED.** *go's S-33, open against this
    seat since 2026-10-29 and measured at three separate readers — `configure`
    answering `403 controller_invalid` (the code itself is since retired by
    item 36), the controller walk returning a revoked cert, and role
    recognition admitting an agent under it.* `admissible` is
    already *"verified as `att.attesting`'s statement"*, which is **K-of-N
    under QUORUM §4.1 when that party is a quorum** — and a quorum has no key
    and is named as `signer` by no signature, so `verify_specific_signer`
    against it can only ever fail. The line was belt-and-braces over a
    predicate that already decided the question, and the brace refused every
    case the belt was built for.
    **The shape worth recognising: a redundant check added "for safety" after a
    correct one is not free.** It is a second, weaker reading of the same rule,
    and it wins every disagreement — because it runs last and it fails closed
    on exactly the inputs the stronger reading exists to admit.
    """
    self_hash = att.compute_hash()
    self_attesting = _normalize_hash(att.data.get("attesting"))
    for rev in find_revocations_for(self_hash, ctx):
        # Entitlement first: a field comparison, which can only exclude a
        # statement and never admits one.
        if _normalize_hash(rev.data.get("attesting")) != self_attesting:
            continue
        if rev.compute_hash() in in_progress:
            continue
        # And then the math, once — `admissible` is the whole of it.
        if not admissible(rev):
            continue
        if _is_live(rev, ctx, now, in_progress | {rev.compute_hash()}, admissible):
            return True
    return False


def _is_terminally_dead(
    att: Entity,
    ctx: HandlerContext,
    now: int,
    in_progress: frozenset[bytes],
    admissible: Admissible,
) -> bool:
    """Dead from expiration or self-revocation — supersession excluded."""
    if _is_temporally_invalid(att, now):
        return True
    if _is_self_revoked(att, ctx, now, in_progress, admissible):
        return True
    return False


def _entitled_to_supersede(
    superseded: Entity, successor: Entity, ctx: HandlerContext,
) -> bool:
    """Is ``successor`` the statement of a party entitled to supersede?

    > *"by default the superseded attestation's own `attesting` (as
    > `:supersede`'s wrapper already requires, §6.2); a consumer names any
    > other (QUORUM's previous signer set, §3.3)."*

    ⚠ **Note which `attesting` is read: the SUPERSEDED one's.** A successor
    verified as its *own* `attesting` is a correctly signed statement by
    whoever made it — which is not the same as a statement by the party whose
    certificate it claims to replace. Both checks are required and they are
    different; running only the first is how *foreign supersession* kills a
    statement (companion §4's row).

    ⛔⛔ **THE FIELD COMPARISON COMES FIRST, AND IT IS NOT AN OPTIMISATION**
    (companion item 29 `[MUST]`: *"a successor or a revocation whose
    `attesting` is not the party entitled to make it is not a candidate, and
    **no verifier runs for it**. A field comparison can exclude a statement and
    never admits one."*)
    *Measured 2026-11-02 by `convergence.quorum_foreign_successor_not_judged`.*
    Verifying first re-enters the resolution that is asking the question. Take
    an identity-resolved group G whose one member I resolves through controller
    cert C, plus an unsigned `{attesting: G, supersedes: C}`. Asking *"is this
    successor verified as **I**'s statement?"* reaches
    `verified_as_party(s, G)` by way of the statement's own party, which
    resolves G, which resolves I, which runs liveness on C — **the chain the
    outer call is in the middle of walking.** The bound then fires, I's slot
    voids, G resolves to nothing, and a statement signed by the **genuine**
    controller stops being valid as its group's. One unsigned attestation, and
    the group is denied.
    `attesting` is a field anyone can write, so comparing it can only ever
    *exclude* — which is why doing it first is free of the hole item 15
    closed.
    """
    entitled = _normalize_hash(superseded.data.get("attesting"))
    if entitled is None:
        return False
    if _normalize_hash(successor.data.get("attesting")) != entitled:
        return False
    return verified_as_party(successor, entitled, ctx)


def _is_superseded(
    att: Entity,
    ctx: HandlerContext,
    now: int,
    in_progress: frozenset[bytes],
    admissible: Admissible,
) -> bool:
    """True iff some direct successor is itself non-terminally-dead, OR
    a transitive descendant past a dead direct successor is.

    ⛔ **A successor counts only when it is ADMISSIBLE and entitled**
    (companion item 15). §4.3's *"signature validation is not part of
    liveness"* is deleted: an **unsigned** entity naming `supersedes: X`
    killed X, which is a one-entity remote denial of any certificate whose
    hash is public.

    ⚠ **A non-admissible successor is skipped, not treated as dead**, and the
    difference is load-bearing: *dead* would let the walk continue **past** it
    to its own descendants, so a forged link in the middle of a chain would
    still be able to carry a kill from below. Skipping it cuts the branch.
    """
    self_hash = att.compute_hash()
    for s in find_attestations_with_supersedes(self_hash, ctx):
        sh = s.compute_hash()
        if sh in in_progress:
            continue
        # ⚠ **Entitlement BEFORE admissibility** (item 29): the field
        # comparison inside `_entitled_to_supersede` is what keeps a verifier
        # from running on a statement that was never a candidate — and a
        # verifier run here can re-enter the very resolution that is asking.
        # Reversing these two lines is the defect, not a style choice.
        if not _entitled_to_supersede(att, s, ctx) or not admissible(s):
            continue
        new_in_progress = in_progress | {sh}
        if not _is_terminally_dead(s, ctx, now, new_in_progress, admissible):
            return True
        if _is_superseded(s, ctx, now, new_in_progress, admissible):
            return True
    return False


def _is_live(
    att: Entity,
    ctx: HandlerContext,
    now: int,
    in_progress: frozenset[bytes],
    admissible: Admissible,
) -> bool:
    if _is_terminally_dead(att, ctx, now, in_progress, admissible):
        return False
    if _is_superseded(att, ctx, now, in_progress, admissible):
        return False
    return True


def is_attestation_live(
    att: Entity,
    ctx: HandlerContext,
    *,
    as_of: int | None = None,
    admissible: Admissible | None = None,
) -> bool:
    """Per §4.3: composite check — not expired, not superseded by a live
    admissible descendant, not self-revoked by an admissible revocation.

    `as_of` (epoch ms) supports time-traveling validation for cap-chain
    historical state.

    ``admissible`` defaults to :func:`default_admissible`. ⚠ **The subject's
    own signature is NOT checked here** — `att`'s liveness is a question about
    what else exists, and `:create` deliberately does not validate a signature
    (§6.1), so a consumer that wants *"is this a verified statement AND live"*
    asks both questions. What item 15 rules is that the statements which
    **change** the answer — a successor, a revocation — count only when
    verified.
    """
    now = as_of if as_of is not None else _now_ms()
    predicate = admissible if admissible is not None else default_admissible(ctx)
    return _is_live(att, ctx, now, frozenset({att.compute_hash()}), predicate)


def has_live_transitive_descendant(
    att: Entity,
    ctx: HandlerContext,
    *,
    as_of: int | None = None,
    admissible: Admissible | None = None,
) -> bool:
    """§4.3's supersession limb on its own, with the same ``admissible``."""
    now = as_of if as_of is not None else _now_ms()
    predicate = admissible if admissible is not None else default_admissible(ctx)
    return _is_superseded(
        att, ctx, now, frozenset({att.compute_hash()}), predicate,
    )


def is_self_revoked(
    att: Entity,
    ctx: HandlerContext,
    *,
    as_of: int | None = None,
    admissible: Admissible | None = None,
) -> bool:
    """§4.3's self-revocation limb on its own, with the same ``admissible``."""
    now = as_of if as_of is not None else _now_ms()
    predicate = admissible if admissible is not None else default_admissible(ctx)
    return _is_self_revoked(
        att, ctx, now, frozenset({att.compute_hash()}), predicate,
    )


# =============================================================================
# Graph walks (§5.1, §5.2, §5.3)
# =============================================================================


def walk_supersedes_chain(
    start: Entity,
    ctx: HandlerContext,
) -> list[Entity]:
    """Per §5.2: walk back via `supersedes` to the original. Returns
    [start, prev, prev_prev, ..., original]. Stops when the chain
    breaks (predecessor not found in content store)."""
    chain = [start]
    current = start
    visited: set[bytes] = {current.compute_hash()}
    while True:
        prev_hash = _normalize_hash(current.data.get("supersedes"))
        if prev_hash is None:
            break
        if prev_hash in visited:
            break  # cycle protection
        prev = ctx.emit_pathway.content_store.get(prev_hash)
        if prev is None or prev.type != ATTESTATION_TYPE:
            break
        chain.append(prev)
        visited.add(prev_hash)
        current = prev
    return chain


def find_live_head(
    start: Entity,
    ctx: HandlerContext,
    *,
    as_of: int | None = None,
    admissible: Admissible | None = None,
) -> Entity | None:
    """Per §5.3: walk supersedes-chain forward to the current live head.
    Returns the most recent live attestation in the chain, or None if
    none in the chain are live. On forks (multiple alive descendants),
    deterministic tie-break by `(not_before, content_hash)` per §5.3."""
    candidates: list[Entity] = [start]
    visited: set[bytes] = {start.compute_hash()}
    queue: list[Entity] = [start]
    while queue:
        current = queue.pop(0)
        for s in find_attestations_with_supersedes(current.compute_hash(), ctx):
            sh = s.compute_hash()
            if sh in visited:
                continue
            visited.add(sh)
            candidates.append(s)
            queue.append(s)

    alive = [
        c for c in candidates
        if is_attestation_live(c, ctx, as_of=as_of, admissible=admissible)
    ]
    if not alive:
        return None
    return max(
        alive,
        key=lambda a: (a.data.get("not_before") or 0, a.compute_hash()),
    )


def default_find_authorizing(
    peer_hash: bytes,
    ctx: HandlerContext,
    *,
    admissible: Admissible | None = None,
) -> list[Entity]:
    """§5.1 — **every** admissible live head targeting ``peer_hash``, in
    ascending `content_hash` order.

    ⛔ **It used to return the LOWEST-HASH head alone, and that is a remote
    denial of a genuine chain** (companion item 16 `[MUST]`). Any party able to
    bind its **own correctly signed** attestation about a controller, with a
    content hash below the genuine one, made that controller's chain fail —
    because the walk committed to the lower hash and then could not terminate.
    ⚠ **Verification alone does not stop that**, which is why item 16 is a
    separate ruling from item 15: the attacker's attestation verifies
    perfectly. **Only the existential walk stops it.**

    §5.1's own note — *"liveness does NOT include signature validation …
    consumers SHOULD pass a custom `find_authorizing_fn`"* — is deleted: the
    default now verifies.

    ⭐ **And the *multi-context peers* note is resolved rather than advised
    around.** It said a consumer expecting a peer with several contexts SHOULD
    filter by its own. With an existential walk, the walk through the wrong
    identity simply does not terminate and the walk moves to the next
    candidate.

    The order is ascending `content_hash` so that two peers holding the same
    graph try the candidates in the same order and agree on which chain they
    return when more than one terminates.
    """
    predicate = admissible if admissible is not None else default_admissible(ctx)
    candidates = find_attestations_targeting(peer_hash, lambda _a, _c: True, ctx)
    if not candidates:
        return []

    heads: list[Entity] = []
    seen_hashes: set[bytes] = set()
    for att in candidates:
        if not predicate(att):
            continue
        if not is_attestation_live(att, ctx, admissible=predicate):
            continue
        head = find_live_head(att, ctx, admissible=predicate)
        if head is None:
            continue
        h = head.compute_hash()
        if h in seen_hashes:
            continue
        seen_hashes.add(h)
        heads.append(head)

    return sorted(heads, key=lambda a: a.compute_hash())


def walk_attesting_chain(
    start: Entity,
    terminate_predicate: TerminatePredicate,
    ctx: HandlerContext,
    *,
    find_authorizing_fn: FindAuthorizingFn | None = None,
    max_depth: int = DEFAULT_MAX_DEPTH,
    admissible: Admissible | None = None,
) -> list[Entity] | None:
    """§5.1: walk back via `attesting` until `terminate_predicate` matches.

    > *"`walk_attesting_chain` tries them **in that order, depth-first, and
    > returns the first chain that reaches `terminate_predicate`** … **A chain
    > is valid if one exists; the walk does not get to pick a candidate that
    > cannot terminate.**"*

    Returns `[start, …, terminating_attestation]`, or ``None`` when no chain
    terminates within ``max_depth``.

    .. rubric:: The bound is a MUST, and it is the folded §5.1's (X-10′)

    ``POST-0.8.3.31-A`` §3 / ATTESTATION §9.1: *"accepts a chain of at most
    `max_depth` attestations, the starting one included … a 32-attestation
    chain is accepted, a 33-attestation chain is not. An implementation MAY
    lower `max_depth`, and MUST NOT raise it above 32."* So the depth cut
    comes **before** the terminate test, as the pseudocode orders it.

    ⛔ **This walk checked terminate first and accepted 33** — one step past
    go, which is the split arch named (*"one 33-attestation chain splits the
    cohort"*). A caller-supplied ``max_depth`` above 32 is clamped to it.

    ⛔ **And its visited set was path-local** — correct, and exponential in
    depth over a graph any party can bind into. A *global* set is the other
    wrong reading: it prunes an attestation first reached deep that a later
    path reaches shallower, so the folded diamond (S→P1→P2→P3→X, S→Q→X,
    X→T terminates, ``max_depth`` 5) fails. **The folded rule is a min-depth
    map**: an attestation is explored again only when a path reaches it at a
    smaller depth than any earlier one, so each is expanded at most
    ``max_depth`` times, cycles included.
    """
    max_depth = min(max_depth, DEFAULT_MAX_DEPTH)
    predicate = admissible if admissible is not None else default_admissible(ctx)
    if find_authorizing_fn is None:
        def find_authorizing_fn(  # noqa: E306 — the default, inline
            peer_hash: bytes, c: HandlerContext,
        ) -> list[Entity]:
            return default_find_authorizing(peer_hash, c, admissible=predicate)

    visited: dict[bytes, int] = {}  # content_hash -> smallest depth explored

    def _walk(chain: list[Entity], depth: int) -> list[Entity] | None:
        current = chain[-1]
        h = current.compute_hash()
        if visited.get(h, max_depth + 1) <= depth:
            return None
        visited[h] = depth
        if depth >= max_depth:
            return None
        if terminate_predicate(current, ctx):
            return chain
        attesting = _normalize_hash(current.data.get("attesting"))
        if attesting is None:
            return None
        parents = find_authorizing_fn(attesting, ctx)
        if isinstance(parents, Entity):  # a consumer hook returning one
            parents = [parents]
        for parent in parents or []:
            found = _walk([*chain, parent], depth + 1)
            if found is not None:
                return found
        return None

    return _walk([start], 0)


# =============================================================================
# Entity construction
# =============================================================================


def make_attestation(
    *,
    attesting: bytes,
    attested: bytes,
    properties: dict[str, Any],
    supersedes: bytes | None = None,
    not_before: int | None = None,
    expires_at: int | None = None,
) -> Entity:
    """Construct an unsigned `system/attestation` entity. Optional
    fields are only included when set so the canonical encoding stays
    minimal."""
    data: dict[str, Any] = {
        "attesting": attesting,
        "attested": attested,
        "properties": properties,
    }
    if supersedes is not None:
        data["supersedes"] = supersedes
    if not_before is not None:
        data["not_before"] = not_before
    if expires_at is not None:
        data["expires_at"] = expires_at
    return Entity(type=ATTESTATION_TYPE, data=data)


# =============================================================================
# Handler operations (§6)
# =============================================================================


def _structurally_validate(
    ctx: HandlerContext,
    *,
    attesting: bytes | None,
    attested: bytes | None,
    properties: Any,
    supersedes: bytes | None,
) -> str | None:
    """Returns an error message or None on success."""
    if attesting is None:
        return "attesting is required and must be a valid hash"
    if attested is None:
        return "attested is required and must be a valid hash"
    if not isinstance(properties, dict):
        return "properties must be a map"
    if supersedes is not None:
        prev = ctx.emit_pathway.content_store.get(supersedes)
        if prev is None or prev.type != ATTESTATION_TYPE:
            return "supersedes must reference an existing system/attestation entity"
    return None


async def _handle_create(
    ctx: HandlerContext, params: dict[str, Any],
    *, answer: tuple[str, str] = ("system/attestation/create-result", "attestation_hash"),
) -> dict[str, Any]:
    """Per §6.1 (v1.1): produce an attestation entity. Validates
    structural invariants. Tree-binds at the resource target.

    ``answer`` is the result type and the one member naming the hash: §6.1
    `{attestation_hash}`, §6.2 `supersede-result` `{attestation_hash}`, §6.3
    `revoke-result` `{revocation_hash}`. ⛔ All three answered
    `create-result` with a `stored_at` no section defines until 2026-12-11.

    Per SI-7/SI-22: path-as-resource is REQUIRED (V7 §3.2 architectural-
    side MUST). `:create` without a resource target returns
    `path_required`. Content-store-only writes (test fixtures, staging-
    without-tree-binding) use V7 kernel `tree:put` directly.

    Does NOT validate the signature or authority — those are the
    consumer's domain (or `:verify`'s).
    """
    data = _params_data(params)
    attesting = _normalize_hash(data.get("attesting"))
    attested = _normalize_hash(data.get("attested"))
    properties = data.get("properties")
    supersedes = _normalize_hash(data.get("supersedes")) if data.get("supersedes") is not None else None
    not_before = data.get("not_before")
    expires_at = data.get("expires_at")

    target_path, _err = _require_single_resource_target(
        ctx, "system/attestation:create requires a resource target (V7 §3.2)",
    )
    if _err is not None:
        return _err

    err = _structurally_validate(
        ctx,
        attesting=attesting,
        attested=attested,
        properties=properties,
        supersedes=supersedes,
    )
    if err is not None:
        return _error(400, "invalid_params", err)

    att = make_attestation(
        attesting=attesting,
        attested=attested,
        properties=properties,
        supersedes=supersedes,
        not_before=not_before if isinstance(not_before, int) else None,
        expires_at=expires_at if isinstance(expires_at, int) else None,
    )

    emit_ctx = EmitContext.from_handler_grant(ctx, "create")
    ctx.emit_pathway.emit(target_path, att, emit_ctx)

    # ⭐ **THE CREATING OPERATION KEEPS ITS ENTITLED SIGNERS' SIGNATURES, AND
    # IT IS THE SUBSTRATE HANDLER THAT OWES IT** (companion items 2 and 23).
    #
    # ⛔ **The first build put this on IDENTITY's `create_attestation` alone**,
    # because that is where the removed §6.2 *signature ingestion* had been —
    # and the cohort's gate drives `system/attestation:create`. Two rows went
    # red on it, and the second one is the instructive shape: the failure was
    # reported not against the keep row but against **`attestation_unsigned_
    # supersession_does_not_kill`'s CONTROL**, where *"A, created with its
    # attester's signature, is not valid."* An item-15 row cannot establish
    # anything about supersession if its subject does not verify in the first
    # place, so item 15 looked wrong while item 23 was the defect. **A control
    # failing is a report about the fixture, not about the rule under test.**
    #
    # ⚠ **After the bind.** `keep` answers `404 target_not_held` for a target
    # the request merely carries, so keeping first stores nothing and reports
    # success. And §6.1's *"the handler does NOT validate the signature"*
    # stands: a create is not refused for lacking one, which is why this
    # returns no error.
    keep_entitled_signatures(ctx, att, included=data.get("included"))

    result_type, hash_member = answer
    return _ok(result_type, {hash_member: att.compute_hash()})


def _admit_previous(ctx: HandlerContext, h: bytes) -> Entity | None:
    """The entity ``supersede``'s ``previous_hash`` names, when this request
    may read it; ``None`` (answered as not held) otherwise.

    Core §6.8, *A hash the request names*: admitted only when

    1. **supplied** — its bytes arrived in this request's ``included``, under
       the hash this peer computes (never the caller's key); or
    2. **readable** — bound at a path the request names, and a ``get`` of that
       path by the principal passes in ``system/tree``'s frame. The one path
       ``supersede`` names is its resource target; the peer never searches for
       another path the hash happens to be bound at.

    That the content store holds it admits it for no one. The peer's own act
    (no capability, the dispatch marked the peer's, core -C Am. 1) is not
    judged by the rule and reads what it holds.
    """
    from entity_core.capability.checking import check_path_permission
    from entity_core.handlers.context import constraint_keys_declared, peer_own_act

    store = ctx.emit_pathway.content_store
    if peer_own_act(ctx):
        return store.get(h)
    supplied = ctx.resolve_supplied(h)
    if supplied is not None:
        return supplied
    targets = ctx.resource_targets or []
    if len(targets) != 1 or not isinstance(targets[0], str):
        return None
    path = targets[0]
    # The principal is checked before the binding is read, so a refused path
    # is refused whether or not anything is bound there.
    if not check_path_permission(
        ctx.caller_capability, "get", path, ctx.local_peer_id,
        handler_pattern="system/tree",
        granter_peer_id=ctx.caller_capability_granter_peer_id,
        declared_constraint_keys=constraint_keys_declared(ctx, "system/tree"),
    ):
        return None
    tree = ctx.emit_pathway.entity_tree
    if tree.get(tree.normalize_uri(path)) != h:
        return None
    return store.get(h)


async def _handle_supersede(
    ctx: HandlerContext, params: dict[str, Any],
) -> dict[str, Any]:
    """Per §6.2: supersede a previous attestation. Looks up `previous_hash`,
    copies its `attesting` and `attested`, sets `supersedes = previous_hash`."""
    data = _params_data(params)
    previous_hash = _normalize_hash(data.get("previous_hash"))
    if previous_hash is None:
        return _error(400, "invalid_params", "previous_hash is required")

    # `previous_hash` is a hash the caller names: admitted by supplied or
    # readable, and an inadmissible one answers exactly as one not held (core
    # §6.8, *A hash the request names*). An admitted entity that is not an
    # attestation gets the same answer; the caller supplied it or may read it,
    # so saying so discloses nothing.
    prev = _admit_previous(ctx, previous_hash)
    if prev is None or prev.type != ATTESTATION_TYPE:
        # ⚠ `previous_not_found` is UNDEFINED: EXTENSION-ATTESTATION §6.2 names
        # no code for it. Filed (B-507); kept until the amendment names one.
        return _error(404, "previous_not_found", "previous attestation not found")

    properties = data.get("properties")
    if not isinstance(properties, dict):
        return _error(400, "invalid_params", "properties must be a map")

    new_data = {
        "attesting": prev.data.get("attesting"),
        "attested": prev.data.get("attested"),
        "properties": properties,
        "supersedes": previous_hash,
    }
    not_before = data.get("not_before")
    if isinstance(not_before, int):
        new_data["not_before"] = not_before
    expires_at = data.get("expires_at")
    if isinstance(expires_at, int):
        new_data["expires_at"] = expires_at
    # ⚠ **`included` is threaded**, because `:supersede` keeps its entitled
    # signers' signatures too (item 23 names all three operations) and
    # dropping it here would make the keep depend on which operation a caller
    # reached `create` through.
    if data.get("included") is not None:
        new_data["included"] = data["included"]

    return await _handle_create(
        ctx, {"data": new_data},
        answer=("system/attestation/supersede-result", "attestation_hash"),
    )


async def _handle_revoke(
    ctx: HandlerContext, params: dict[str, Any],
) -> dict[str, Any]:
    """Per §6.3: convenience wrapper producing a `kind=revocation`
    attestation targeting `target_hash`."""
    data = _params_data(params)
    target_hash = _normalize_hash(data.get("target_hash"))
    attesting = _normalize_hash(data.get("attesting"))
    if target_hash is None:
        return _error(400, "invalid_params", "target_hash is required")
    if attesting is None:
        return _error(400, "invalid_params", "attesting is required")

    properties: dict[str, Any] = {"kind": KIND_REVOCATION}
    reason = data.get("reason")
    if isinstance(reason, str):
        properties["reason"] = reason

    create_data: dict[str, Any] = {
        "attesting": attesting,
        "attested": target_hash,
        "properties": properties,
    }
    if data.get("included") is not None:
        create_data["included"] = data["included"]
    return await _handle_create(
        ctx, {"data": create_data},
        answer=("system/attestation/revoke-result", "revocation_hash"),
    )


async def _handle_verify(
    ctx: HandlerContext, params: dict[str, Any],
) -> dict[str, Any]:
    """Per §6.4: orchestration helper — single-sig verify + liveness.
    Returns `{valid, reason?}`. Does NOT validate consumer-specific
    authority rules (topology, function-specific, authority-revocation)."""
    data = _params_data(params)
    att_hash = _normalize_hash(data.get("attestation_hash"))
    if att_hash is None:
        return _error(400, "invalid_params", "attestation_hash is required")

    # This request's view, then the store (core rev 7 R-1): an attestation
    # carried in `included` alone is no longer persisted on receipt, so a
    # store-only read answers `404 attestation_not_found` for one the request
    # is holding. §4.0 makes the context a contract surface for exactly this.
    att = _request_entity(ctx, att_hash)
    if att is None or att.type != ATTESTATION_TYPE:
        return _error(404, "attestation_not_found", "attestation not found")

    as_of = data.get("as_of") if isinstance(data.get("as_of"), int) else None

    if not verify_attestation_signature(att, ctx):
        return _ok(
            "system/attestation/verify-result",
            {"valid": False, "reason": "invalid_signature"},
        )
    if not is_attestation_live(att, ctx, as_of=as_of):
        return _ok(
            "system/attestation/verify-result",
            {"valid": False, "reason": "not_live"},
        )
    return _ok("system/attestation/verify-result", {"valid": True})


async def attestation_handler(
    path: str,
    operation: str,
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Dispatch `system/attestation:*` operations per EXTENSION-ATTESTATION
    v1.0 §6."""
    if operation == _OP_CREATE:
        return await _handle_create(ctx, params)
    if operation == _OP_SUPERSEDE:
        return await _handle_supersede(ctx, params)
    if operation == _OP_REVOKE:
        return await _handle_revoke(ctx, params)
    if operation == _OP_VERIFY:
        return await _handle_verify(ctx, params)
    return _error(
        501, "unsupported_operation",
        f"attestation handler does not support {operation!r}",
    )


__all__ = [
    "ATTESTATION_TYPE",
    "ATTESTATION_HANDLER_PATTERN",
    "KIND_REVOCATION",
    "DEFAULT_MAX_DEPTH",
    # Type aliases
    "PeerResolver",
    "AttestationPredicate",
    "TerminatePredicate",
    "FindAuthorizingFn",
    # Resolver / sig helpers (consumer-reusable)
    "make_peer_resolver",
    "signed_by_signer",
    "verified_as_party",
    "Admissible",
    "default_admissible",
    "has_live_transitive_descendant",
    "is_self_revoked",
    "entitled_signers_for",
    "keep_entitled_signatures",
    "keep_arriving_signatures",
    # Validators
    "verify_attestation_signature",
    "verify_specific_signer",
    "is_attestation_live",
    "is_temporally_invalid",
    # Graph walks
    "walk_attesting_chain",
    "walk_supersedes_chain",
    "find_live_head",
    "default_find_authorizing",
    # Lookups
    "find_attestations_targeting",
    "find_attestations_by",
    "find_revocations_for",
    "find_attestations_with_supersedes",
    "find_attestations_with_kind",
    # Construction
    "make_attestation",
    # Handler
    "attestation_handler",
]
