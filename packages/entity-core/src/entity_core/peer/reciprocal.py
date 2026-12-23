"""The reciprocal reentry grant — EXTENSION-SIGNALING §6.5 (b).

On a §6.5 (b) *symmetric* establishment — one reached by meeting at a §3
rendezvous key, which is the mutual-authorization act — the **dialer** mints
a capability for the **acceptor** and sends it over the connection it just
opened. The §6.6 handshake already gives the dialer authority to originate
to the acceptor; this is the one missing mirror, and together they make the
pair symmetric. Without it the acceptor fails closed on any spontaneous
origination.

Trigger (a) — a profile-driven dial to a resolved endpoint — is asymmetric
(one party requested service) and mints nothing. The discriminator is the
rendezvous key, classified **locally** and never carried on the wire (a
field the counterpart sets is the §7.4.1 one-sided-claim failure shape);
meeting proves both peers brought the same key, so both classify
identically by construction.

The wire shape `[cross-impl]`
-----------------------------

::

    EXECUTE  uri=system/protocol/connect  operation=reentry-grant
             request_id=connect-reentry-grant  params=<the cap entity>
    included { cap, cap signature (signer = granter), granter identity }

The frame carries **no author, capability or signature of its own**. It
cannot: it arrives before any authority relationship exists that could
authorize it, and §4.4's default connection grants reach no deposit
handler, so an authorized deposit would be refused `403` by the acceptor's
own advertised grants. It self-verifies instead, through the granter
signature enclosed in the frame. It is fire-and-forget — the acceptor sends
no EXECUTE_RESPONSE and the dialer awaits none.

**This shape is matched to the two shipped impls, not derived from the
spec, and that is a finding, not a convenience.** The folded Carriage
bullet names the ratified §7a.2a in-band-params carriage and forbids both a
new frame and an intercept lane, while naming no URI, no operation and no
response-expectation — three free choices on a cross-peer seam. Both
`entity-core-rust` (`build_reentry_grant_envelope`) and `entity-core-go`
(`core/protocol/reentry_grant.go`, which matched Rust's shipped shape
deliberately) run exactly the frame above; the ruled shape has been built
by nobody. A third implementation reading only the spec diverges on all
three choices, silently — so this one matched the shipped shape to stay
runnable against the cohort, and seconds Go's routed spec issue with a
from-scratch reader's evidence rather than treating cohort agreement as
conformance.
"""

from __future__ import annotations

import logging
from typing import Any

from entity_core.capability.grant import create_capability_token
from entity_core.capability.token import Grant
from entity_core.crypto.identity import ENTITY_DATA_KEY_TYPE_TO_BYTE
from entity_core.crypto.signing import verify_for_key_type
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import Execute
from entity_core.utils.ecf import normalize_hash

logger = logging.getLogger(__name__)

#: The connect-handler operation that carries a reciprocal grant.
REENTRY_GRANT_OPERATION = "reentry-grant"

#: The fixed request_id on the grant frame. Fixed rather than sequenced
#: because the frame is fire-and-forget — nothing correlates a response.
REENTRY_GRANT_REQUEST_ID = "connect-reentry-grant"

#: The connect handler's URI (the frame's carriage target).
class _Unset:
    """Sentinel: *"the caller said nothing"*, distinct from ``None``.

    ``None`` is a real lifetime under S-7 rev 10 — *no* ``expires_at``, which
    is what a key the operator named gets — so it cannot double as *"use the
    default"*.
    """


UNSET = _Unset()

CONNECT_URI = "system/protocol/connect"

#: How long an acceptor waits for the grant before originating anyway —
#: and failing closed. Implementation-local (§6.5 (b) "Delivery + timing"
#: Q3 ruling: pin a floor, not a value).
RECIPROCAL_GRANT_WAIT_SECONDS: float = 2.0

#: The conformance-vector floor, named SEPARATELY from the bound above and
#: deliberately not merged with it. A vector that waits only its own
#: author's bound fails a slower-but-correct peer and calls it the peer's
#: fault; the vector MUST allow at least this long (Q3, 2026-08-05).
RECIPROCAL_GRANT_VECTOR_FLOOR: float = 2.0

CAPABILITY_TOKEN_TYPE = "system/capability/token"
SIGNATURE_TYPE = "system/signature"


class ReentryGrantError(Exception):
    """An inbound reciprocal grant was refused.

    Never a connection error: a refused grant simply leaves the acceptor
    without originating authority — the pre-adoption state, which fails
    closed.
    """


def build_reentry_grant_envelope(
    keypair: Any,
    grantee_identity: Entity,
    grants: list[Grant],
    active_hash_format: int,
    *,
    now_ms: int | None = None,
    expires_in_ms: int | None | _Unset = UNSET,
    held: tuple[Entity, Entity, Entity] | None = None,
    delegation_caveats: dict[str, Any] | None = None,
) -> Envelope:
    """Mint the reciprocal capability and wrap it in its carriage frame.

    ``held`` is a ``(capability, granter identity, signature)`` this peer
    already delivered to the same grantee and may reuse (§4.2, at both ends
    of a handshake). Given, it is wrapped as it is and nothing is minted.

    ``grantee_identity`` MUST be the acceptor's identity entity **as the
    acceptor authored it** — the grantee is its *content hash*, what the
    core verify contract resolves and compares to the author, and never the
    §3.2 rendezvous `system/peer-id`. Conflating the two mints a cap that
    fails `grantee_mismatch` at the far side (the #67 id-encoding hazard,
    one field over).

    ``grants`` is the **assembled** inbound-dialer grant for this
    counterpart (:meth:`Peer.assemble_inbound_grants`), never the flat §4.4
    floor: minting the floor while an inbound dialer receives the assembled
    set gives the establishment whose justification is symmetry asymmetric
    authority (§6.5 (b) Contents, Q2).

    ``active_hash_format`` is the connection's negotiated
    `content_hash_format` (§4.5a): every entity on a connection is authored
    under it, and a cap chain that crosses a format boundary cannot be
    walked.

    ⭐ **This is a handshake mint, so it takes the handshake's lifetime**
    (S-7, rev 9; scoped rev 10). Arch's §2 item 4 and go's §1 both say so
    explicitly — *"the S-4 initiator grant is a handshake mint too"* — and it
    is the one easy to miss, because it is minted at the handshake's **tail**
    by the dialer rather than inside `authenticate` by the acceptor. A
    non-expiring reciprocal capability for a stranger would leave exactly
    the authority revision 9 exists to bound, reachable by anyone who
    completes a rendezvous establishment.

    ``expires_in_ms`` is therefore the same lookup the handshake runs
    (:meth:`Peer.handshake_lifetime_for`), and **``None`` means no
    ``expires_at``** — which a key the operator named is entitled to. That
    is why the parameter has a sentinel default rather than treating ``None``
    as *"use the peer's declared value"*: go reported its own dialer-side
    grant using one fixed lifetime for everyone, and *"None means default"*
    is how a caller that means *"never expires"* silently gets 24 hours, or
    the reverse.

    ``now_ms`` is the minting peer's `F` (S-8, go's T-1): what we stamp is
    judged on the clock we judge validity on, or a seam that moves `F`
    re-issues tokens already expired.

    Raises:
        ReentryGrantError: if there is nothing legitimate to mint.
    """
    if not grants:
        # An empty assembly is a real outcome, not a nil-guard: the
        # advertisement filter can drop every entry on a peer that
        # registers none of what it resolves. An all-denying cap would
        # advertise authority that dispatches to nothing, so decline to
        # mint — the counterpart stays pre-adoption, which fails closed.
        raise ReentryGrantError(
            "assembled grant set is empty (nothing to authorize)"
        )

    from entity_core.handlers.connect import DEFAULT_HANDSHAKE_TTL_MS

    if held is not None:
        cap_entity, granter_identity, cap_signature = held
    else:
        cap_entity, granter_identity, cap_signature = create_capability_token(
            keypair,
            grantee_identity,
            grants,
            expires_in_ms=(
                DEFAULT_HANDSHAKE_TTL_MS
                if isinstance(expires_in_ms, _Unset)
                else expires_in_ms
            ),
            algorithm=active_hash_format,
            now_ms=now_ms,
            # Core -N, §4.4: the reciprocal mint is a handshake mint, so it
            # carries what the handshake's does (Peer.handshake_terms_for).
            delegation_caveats=delegation_caveats,
        )

    execute = Execute(
        request_id=REENTRY_GRANT_REQUEST_ID,
        uri=CONNECT_URI,
        operation=REENTRY_GRANT_OPERATION,
        params=cap_entity.to_dict(),
    )
    # The acceptor's handshake `auth_included` cannot contain these — we
    # authored them — so they travel here, and the acceptor re-injects them
    # when it later originates under this cap.
    return Envelope(
        root=execute.to_entity(),
        included=[
            cap_entity.to_dict(),
            cap_signature.to_dict(),
            granter_identity.to_dict(),
        ],
    )


def is_reentry_grant(envelope: Envelope) -> bool:
    """Is this frame a reciprocal-grant carriage frame?

    Cheap enough to run on every post-handshake EXECUTE: it looks at the
    root's decoded data only when the type already matches.
    """
    root = envelope.root
    if not isinstance(root, dict) or root.get("type") != Execute.TYPE:
        return False
    data = root.get("data")
    if not isinstance(data, dict):
        return False
    return data.get("operation") == REENTRY_GRANT_OPERATION


def _cap_hash_the_root_names(envelope: Envelope) -> bytes | None:
    """The capability hash the carriage frame's **root** names, or ``None``.

    §7a.2a's in-band-params carriage puts the cap entity in the EXECUTE's
    `params`, so the frame names its own subject and the acceptor needs no
    search. This reads the name only — the entity it resolves to is the one
    in `included` that **recomputes** to it (:func:`accept_reentry_grant`),
    never this dict, so a `params` whose `data` was altered in flight names
    a hash nothing in the frame satisfies.

    ⚠ **The root of this frame is unsigned, and that does not make the name
    worthless.** The frame carries no author by construction — it arrives
    before any authority relationship exists — so an on-path party can
    rewrite any part of it, the root included, or drop it. What the name
    buys is that the **sender** chooses the subject rather than whatever
    sorts first in a map a third party can append to, which is the F160
    property; what bounds the authority is unchanged and is checked after
    this: the granter is the peer authenticated on this connection, and its
    signature over the cap verifies under its own key.
    """
    root = envelope.root
    if not isinstance(root, dict):
        return None
    root_data = root.get("data")
    if not isinstance(root_data, dict):
        return None
    params = root_data.get("params")
    if not isinstance(params, dict):
        return None
    if params.get("type") != CAPABILITY_TOKEN_TYPE:
        return None
    try:
        return normalize_hash(params.get("content_hash")) or None
    except Exception:
        return None


def accept_reentry_grant(
    envelope: Envelope,
    remote_identity_hash: bytes,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Validate an inbound reciprocal grant; return (cap, supporting).

    ``remote_identity_hash`` is the identity hash of the peer we
    **authenticated** on this connection — not one read out of the frame. A
    grant claiming any other granter is both useless (the far side roots
    the chain at its own identity) and dishonest to store.

    The checks are exactly the legs the frame carries, and no more
    (§6.5 (b) "The mint"):

    * the capability is **the one the frame's root names**, resolved by hash
      and confirmed by recomputation (below);
    * `granter` **is** the authenticated peer;
    * a signature entity targets the cap, its signer **is** the granter,
      and it verifies under the granter's key.

    .. rubric:: ⛔ F160's THIRD SPELLING — the cap was chosen by TYPE, and
       the root already named it

    This took *the one* `system/capability/token` in `included` and refused a
    second (*"more than one capability token in included"*). Both halves are
    the defect: the pick runs **before anything verifies**, and the refusal
    hands a third party an off switch. §5.2 (post-`0.8.3.29`): *"A check that
    selects one candidate — by target, by signer, by position, by any key —
    and then judges it is non-conformant, because `included` is outside the
    signed root and anyone who can add to it chooses what is selected."*
    **A type is a key.**

    `entity-core-go` found it in its own tree by sweeping for the shape
    rather than for the remedy (36 loops over `included`, 18 in `core/` +
    `ext/`), and reported this line as *"character for character the line go
    just removed"*. It is the eleventh site of the class at this seat, and
    the second found by go asking a question instead of sending a list.

    **The fix is that the frame does not need a search.** The root's `params`
    **are** the cap entity (:func:`build_reentry_grant_envelope`), so the
    hash is named by the frame's own author: resolve by it, recompute to
    confirm, and refuse a root that names none rather than picking something
    out of `included` in its place. Selection by a *named hash* is not
    F160's selection — the sender of the root is the party whose authority
    the frame carries, and a planted entity that is not that hash is simply
    not resolved.

    ⚠ **Narrowly stated, this is not a forgery.** The frame has one author
    and a third party can only plant into it from on path, i.e. over a
    binding that is not secure — and anyone in that position can drop the
    frame instead. The consequence is the loss of originating authority: the
    acceptor stays pre-adoption, which fails closed. go reports it, and this
    seat fixes it, because it is **the class** and not because of its
    severity.

    It deliberately does **not** run the full chain walk. That walk also
    resolves the *grantee* — us — whose identity entity is absent from a
    grant the dialer authored, and it roots at the local peer, so it
    rejects every valid grant. Fail-fast here rather than letting the far
    side's walk be the only thing that ever checks it: an unverifiable
    grant authorizes nothing, so installing it only trades this named local
    drop for a `403 missing_signature` one dispatch later, at the
    cross-peer seam, where it is hardest to attribute.

    Raises:
        ReentryGrantError: with the reason. The caller logs and drops.
    """
    named_hash = _cap_hash_the_root_names(envelope)
    if not named_hash:
        raise ReentryGrantError(
            "the frame's root names no capability (§7a.2a: the `params` ARE "
            "the cap entity), so there is nothing to resolve"
        )
    return accept_named_grant(envelope.included, named_hash, remote_identity_hash)


def accept_named_grant(
    included: list[Any] | None,
    named_hash: bytes,
    remote_identity_hash: bytes,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """:func:`accept_reentry_grant`'s checks, given the hash a signed root
    names: the §6.5 (b) frame's ``params``, or ``authenticate.grant.token``
    (core §4.4, *"Both ends grant by one rule"* — the dialer's grant to the
    peer it dials). Selection is by that named hash only (F160).

    Raises:
        ReentryGrantError: with the reason. The caller logs and drops.
    """
    included = [e for e in (included or []) if isinstance(e, dict)]

    # Resolve by the named hash, and let **recomputation** be the test rather
    # than the claimed `content_hash` — §1.8 item 1, validate then trust. A
    # planted entity carrying the named hash as its own claim is therefore
    # not selected *and* not a refusal: it simply does not recompute to the
    # name, and the honest entity beside it does. That is why the quantifier
    # is over every candidate and the loop cannot commit early.
    cap_dict = None
    for entity_dict in included:
        if entity_dict.get("type") != CAPABILITY_TOKEN_TYPE:
            continue
        try:
            candidate, _ = Entity.from_wire_dict(entity_dict)
            rebuilt = Entity(
                type=candidate.type,
                data=candidate.data,
                hash_algorithm=named_hash[0],
            )
        except Exception:
            continue
        if rebuilt.compute_hash() == named_hash:
            cap_dict = entity_dict
            break
    if cap_dict is None:
        raise ReentryGrantError(
            "the capability the frame's root names is not in `included` "
            "(no candidate recomputes to it)"
        )
    claimed_hash = named_hash

    cap_data = cap_dict.get("data")
    if not isinstance(cap_data, dict):
        raise ReentryGrantError("capability data is not a map")
    granter_hash = normalize_hash(cap_data.get("granter"))
    if not granter_hash:
        raise ReentryGrantError("capability names no single granter")
    if granter_hash != remote_identity_hash:
        raise ReentryGrantError(
            "granter is not the peer authenticated on this connection"
        )

    _verify_granter_signature(included, claimed_hash, granter_hash)

    supporting = [
        e for e in included
        if normalize_hash(e.get("content_hash")) != claimed_hash
    ]
    return cap_dict, supporting


def _verify_granter_signature(
    included: list[dict[str, Any]],
    cap_hash: bytes,
    granter_hash: bytes,
) -> None:
    """The single-sig signature leg of the §5.5 walk, run against the frame.

    Resolve the granter identity out of the same frame, then ask §5.2's
    `signature_verifies`: does **any** signature over the cap by the granter
    verify under the granter's key? A single-sig root cap without one is
    rejected `missing_signature` at the far side's chain walk anyway (§5.5).

    .. rubric:: ⛔ F160's EIGHTH site at this seat, and the sweep that found it

    This loop took the first signature matching `(target, signer)`, verified
    it, and **raised on failure inside the loop** — so it never reached a
    second candidate. `target` and `signer` are plain data members that
    anyone able to add to `included` can write, so a decoy carrying the right
    pair and garbage signature bytes, sorted ahead of the honest signature,
    denied a legitimate reentry grant. Deterministic here, as every F160 site
    at this seat is: `included` is a list in the received map's order
    (ECF §1.3).

    ⚠ **The previous round swept seven sites and missed this one, because the
    sweep was for the wrong string.** F159 was read as *"the signature
    lookup helpers"*, and this site has no helper — it inlines the walk. What
    found it is go's reframing of F160 as a question to ask of each site
    rather than a list to check off (*"is anything selected before the verify
    runs?"*), applied to **every** verification in the tree rather than to
    the ones already known to be in the class.
    """
    granter_identity = next(
        (
            e for e in included
            if normalize_hash(e.get("content_hash")) == granter_hash
        ),
        None,
    )
    if granter_identity is None:
        raise ReentryGrantError("granter identity entity not in included")
    identity_data = granter_identity.get("data")
    if not isinstance(identity_data, dict):
        raise ReentryGrantError("granter identity data is not a map")
    public_key = identity_data.get("public_key")
    key_type = identity_data.get("key_type", "ed25519")
    if not isinstance(public_key, (bytes, bytearray)) or not public_key:
        raise ReentryGrantError("granter identity carries no public key")
    key_type_byte = ENTITY_DATA_KEY_TYPE_TO_BYTE.get(key_type)
    if key_type_byte is None:
        raise ReentryGrantError(f"granter key_type {key_type!r} not supported")

    from entity_core.protocol.signature_binding import signatures_over

    candidates = signatures_over(cap_hash, granter_hash, included)
    if not candidates:
        raise ReentryGrantError("no granter signature targeting the capability")
    for entry in candidates:
        sig_data = entry.get("data")
        if not isinstance(sig_data, dict):
            continue
        signature = sig_data.get("signature")
        if not isinstance(signature, (bytes, bytearray)):
            continue
        # ⛔ **The `algorithm` condition is GONE, not merely moved inside the
        # quantifier** (C item 7a). Keeping it as a per-candidate filter was
        # the right half of the fix and still read a field the signature does
        # not cover: a third party rewriting it made a candidate invisible,
        # and with one candidate that is a refusal of a genuine grant.
        if verify_for_key_type(
            key_type_byte, bytes(public_key), cap_hash, bytes(signature),
        ):
            return
    # **Absent and invalid are the same failure** (§4.6's wording, and the
    # same reason applies here): reporting them apart would tell a caller
    # which of its forgeries was closer.
    raise ReentryGrantError("granter signature does not verify")
