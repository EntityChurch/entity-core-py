"""Main Peer implementation.

The Peer class provides a full Entity Core peer that can:
- Accept incoming connections
- Handle EXECUTE requests
- Dispatch to registered handlers

Connect uses EXECUTE messages for handshake.
"""

from __future__ import annotations

import asyncio
import functools
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from entity_core.capability.grant import (
    Grant,
    create_connect_grants,
    create_full_access_grant,
)
from entity_core.capability.issuance import IssuedRoots, holds_issuance_record

if TYPE_CHECKING:
    from entity_core.capability.record_lifetime import HandshakeTerms
    from entity_core.handlers.registry import RegisteredHandler
    from entity_core.peer.builder import _BuilderState
    from entity_core.peer.extensions import Extension
from entity_core.channel import DEFAULT_CHANNEL
from entity_core.channel.noise import NoiseError
from entity_core.crypto.identity import Keypair
from entity_core.handlers.connect import (
    ADVERTISED_PROTOCOLS,
    CONNECT_URI,
    DEFAULT_ADVERTISED_KEY_TYPES,
    IMPLEMENTED_CONNECT_OPERATIONS,
    ConnectError,
    ConnectState,
    _grants_fingerprint,
    handle_connect_authenticate,
)
from entity_core.handlers.context import (
    DispatchOrigin,
    ExecuteResult,
    HandlerContext,
    capability_absent,
)
from entity_core.protocol.first_frame import build_responder_first_frame
from entity_core.protocol.session_transport import (
    SESSION_DRAIN_DEADLINE_S,
    SessionStream,
    SessionTransportError,
)
from entity_core.protocol.signed_response import PendingCall, accept_response
from entity_core.utils.ecf import default_advertised_hash_formats

#: §4.10 (g) — *"bytes received before establishment (RECOMMENDED 64 KiB)"*,
#: counted **from the first transport byte, the channel's own handshake
#: included** (channel proposal §6, keystone F106). Finite and declared is
#: the contract; the value is an informative default and a deployment MAY
#: change it. 64 KiB covers both registered bindings' handshakes with room
#: to spare: `ecs` spends 1,216 + 1,152 bytes plus the offer.
PRE_ESTABLISHMENT_BYTE_BOUND = 64 * 1024

#: §4.10 (f) — *"time from accept to a verified `authenticate` (RECOMMENDED
#: 10 s)"*. Past it, close with no byte.
#:
#: ⚠ **What this bounds is a session nobody authenticates — NOT the number
#: of proof attempts.** The nonce's consumption rule gave one attempt per
#: issued challenge; with the nonce gone, the thing that bounds attempts is
#: §4.2's *"a refused `authenticate` is answered, then the responder drains
#: and closes"* — one attempt per **channel** — and then (h)'s handshake rate
#: on the channels. This deadline governs the other shape: a caller that
#: completes the channel, says nothing, and stays. Delete it and nothing
#: bounds an unauthenticated session's lifetime.
#:
#: ⛔ This note read *"a caller may retry a proof as often as it likes, and
#: what stops that being unbounded is this deadline together with (g)"* — a
#: reading of §4.10 (f) that the §4.2 close contradicts, written while the
#: close was unbuilt here. Two integration rows asserted the retry on the
#: refused session and passed.
PRE_AUTHENTICATION_DEADLINE_S = 10.0

#: §4.10 (e) — *"concurrent sessions whose initiator is not yet
#: authenticated"*, finite and declared. **SHOULD drop the oldest or a
#: random one as the bound nears**; this peer drops the oldest, which is the
#: choice that cannot be steered: dropping a random one lets an attacker
#: raise the chance of evicting a specific honest handshake by opening more
#: of its own.
#:
#: It is also what bounds the `system/connection` entry count, which is why
#: C-2 can remove the retention rule and say *"the count is bounded by §4.10
#: (e)'s session bounds."*
UNAUTHENTICATED_SESSION_BOUND = 64

#: §4.10 (h) — *"handshakes begun per second, SHOULD also per source"*.
#: `connect:renew` counts against it and is refused **429 `rate_limited`**
#: past it (§4.4).
#:
#: ⚠ **The two limbs are not the same check, and only one of them can refuse
#: a conformant caller.** The global limb protects this peer; the per-source
#: limb is what stops one source consuming the global budget. Implementing
#: the global alone makes a single noisy source a denial of service against
#: every other, which is the shape §4.10 (c) hands to an external admission
#: layer — but (h) is a MUST here, so both limbs are bound.
#: ⚠ **The VALUES are chosen so that legitimate use is never the thing they
#: refuse**, and they were set an order of magnitude lower first. §4.10 is
#: explicit that *"values are informative recommended defaults, not normative
#: constants"* and that the contract is *"enforce a finite **declared** bound
#: and reject over-limit cleanly while continuing to serve — never pick this
#: number."*
#:
#: ⛔ **A tight per-source bound breaks the conformance harness, and that is
#: not a hypothetical**: a validator opens one connection per check, in
#: sequence, from one address — so `8/s` refused a row that drives one
#: handshake per registered handler, and it refused it with a connection
#: reset. A bound whose first victim is the instrument that measures
#: conformance is a bound set wrong, and the failure reads as a defect in the
#: peer rather than as a policy.
#:
#: The purpose is to stop a **flood**, so the numbers are sized to admit any
#: plausible honest burst and still bound the work an attacker can cause:
#: each refused handshake costs a `monotonic()` and a scan, while an admitted
#: one costs an ML-KEM encapsulation.
HANDSHAKES_PER_SECOND = 512
HANDSHAKES_PER_SECOND_PER_SOURCE = 128

#: §4.2's drain after a **refused** `authenticate`, and §4.0's *"a drain MAY
#: be cut off after a declared deadline"*. Below the 30 s §4.0 recommends,
#: because that recommendation is for a drain that still owes answers to
#: admitted requests and this one owes none: it waits for the initiator's
#: `CLOSE` (`-42-A` DRAFT 6), which an honest initiator sends on reading ours.
#:
#: ⛔ **It was 0.25 s**, sized for bytes already in flight. DRAFT 6 ends the
#: drain at the initiator's `CLOSE`, and go's P4-b writes 128 KiB more after
#: reading our `CLOSE` and then sends its own: a drain that ends before that
#: write lands closes with input unread, and the initiator reads a reset.
#: 2 s matches go's declared drain.
#:
#: ⚠ **A drain whose length the refused caller chooses is a pre-authenticated
#: session with no deadline**, which is what §4.10 (e) and (f) exist to stop —
#: so it is declared here rather than left to *"until the peer stops
#: sending"*.
REFUSED_DRAIN_S = 2.0

#: 0.8.4 §4.2 — *"the responder MUST end the refused session within a
#: finite time it declares, the refusal's write and the `CLOSE`'s included;
#: its value, and where it is counted from, no later than the responder's
#: decision on the `authenticate`, are the responder's"*. **Declared: 12 s,
#: counted from accept**, which precedes the decision. (f) bounds both
#: writes, then the drain gets `REFUSED_DRAIN_S`; see
#: `Peer._close_refused_authenticate`.
REFUSED_SESSION_BOUND_S = PRE_AUTHENTICATION_DEADLINE_S + REFUSED_DRAIN_S


def _handshake_source(observed_address: str | None) -> str:
    """§4.10 (h)'s *"per source"* key: the host, without the port.

    ⚠ **The port must come off, and that is the whole of this function.**
    An accepted connection's source port is ephemeral and different every
    time, so a window keyed by `host:port` counts every handshake as its own
    source and the per-source limb never fires — a bound that is present,
    declared, measured green by its own unit row, and enforcing nothing.
    """
    return (observed_address or "").rsplit(":", 1)[0]


#: Marks a §4.10 (h) source that is a session's peer rather than an address
#: (:func:`_renew_source`). No host a transport reports begins with it, so the
#: two kinds of source never share a per-source bucket.
PEER_SOURCE_PREFIX = "peer:"


def _renew_source(conn_state: "PeerConnectionState") -> str:
    """The source a `connect:renew` counts against in §4.10 (h)'s per-source limb.

    At the responder it is the address the session was accepted from, keyed as
    the accept path keys it. **At the dialing end it is the session's peer** —
    `-M` Amendment 1 §9.4: *"at the dialing end, the per-source limb's source
    is the session's peer"*.

    ⛔ **Every dialed session counted as ONE source** (RENEW-DIALER-1, our
    SA-PY-159). A dialed connection observes no address (``observed_address``
    is ``None`` there, by EXTENSION-NETWORK §6.7.1), and the host of ``None``
    is ``""`` — so the renewals of every peer this one had dialed landed in
    one bucket, and one noisy counterpart was refused on behalf of all of them.
    """
    if conn_state.dialed:
        session = conn_state.session
        peer_id = session.remote_peer_id if session is not None else ""
        return PEER_SOURCE_PREFIX + (peer_id or conn_state.connect.remote_peer_id or "")
    return _handshake_source(conn_state.observed_address)


class _EndSessionWithNoFrame(Exception):
    """§4.2's disposition for a pre-establishment frame that is not
    `authenticate`: *"anything else ends the session with no frame."*

    An exception rather than a return, because the decision is taken deep in
    the connect branch and the **only** conformant action is at the message
    loop: stop reading, write nothing. A return value would have to be
    threaded through two layers that both have an `await send_envelope` in
    them, and the one thing this must not do is answer.
    """
from entity_core.handlers.registry import HandlerRegistry
from entity_core.peer.published_root import (
    PUBLISHER_HANDLER_PATTERN,
    PublishedRootRepublisher,
)
from entity_core.peer.reciprocal import is_reentry_grant
from entity_core.peer.session import Session
from entity_core.peer.session_entity import (
    SessionWriteRefusedError,
    read_minted_capability,
    write_session,
)
from entity_core.primitives import Uint
from entity_core.protocol.bounds import (
    BUDGET_EXHAUSTED_CODE,
    BUDGET_EXHAUSTED_MESSAGE,
    CHAIN_DEPTH_BRAKE_CODE,
    MAX_CHAIN_DEPTH,
    TTL_EXHAUSTED_CODE,
    TTL_EXHAUSTED_MESSAGE,
    Bounds,
)
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.framing import (
    PayloadTooLargeError,
    recv_envelope,
    send_envelope,
    skip_frame_body,
)
from entity_core.protocol.messages import (
    Execute,
    ExecuteResponse,
    execute_member_types_refusal,
    readable_request_id,
)
from entity_core.storage.content_store import NotifyingContentStore
from entity_core.storage.emit import EmitContext, EmitPathway
from entity_core.storage.entity_tree import EntityTree
from entity_core.types import register_types
from entity_core.types.registry import register_handlers

logger = logging.getLogger(__name__)


def _identity_hash_from_authenticate_params(
    params: dict[str, Any], remote_peer_id: str,
) -> bytes | None:
    """Recompute the connecting peer's `system/peer` content hash from
    the AUTHENTICATE params. Mirrors the entity construction in
    `handle_connect_authenticate` so the resolver and the cap-issuance
    path agree on the same hash. Returns None when params are
    malformed; the resolver treats that as "no identity to recognize.
    """
    params_data = params.get("data", params) if isinstance(params, dict) else None
    if not isinstance(params_data, dict):
        return None
    public_key_raw = params_data.get("public_key")
    key_type = params_data.get("key_type", "ed25519")
    if isinstance(public_key_raw, bytes):
        pkey = public_key_raw
    elif isinstance(public_key_raw, str):
        try:
            import base64
            pkey = base64.b64decode(public_key_raw)
        except Exception:
            return None
    else:
        return None
    if not remote_peer_id or not pkey:
        return None
    # V7 v7.65 §2: system/peer data = (public_key, key_type) only
    # §4.5a item 1a: floor-pinned via the one constructor.
    from entity_core.protocol.auth import create_peer_entity

    return create_peer_entity(pkey, key_type).compute_hash()


def _grantee_identity_hash(
    envelope: Envelope, params: dict[str, Any], remote_peer_id: str,
) -> bytes | None:
    """V7 v7.69 §1.8 — the connecting peer's *authored* identity hash.

    The authenticate signature's ``signer`` field is the authored content_hash
    of the connecting peer's ``system/peer`` entity, freshly verified in
    `handle_connect_authenticate`. That is the byte-exact hash used as the cap
    grantee (§4.5a), so the grant resolver and R6 session key MUST key on the
    same value — never on a local recompute, which would manufacture a second
    form under a different content_hash_format (the M3 mismatch).

    Falls back to the params recompute only when the signature is absent (a
    malformed envelope that the handshake will reject downstream anyway).
    """
    from entity_core.utils.ecf import normalize_hash as _nh

    params_data = params.get("data", params) if isinstance(params, dict) else None
    auth_hash = _nh(params.get("content_hash")) if isinstance(params, dict) else None
    if auth_hash:
        sig = envelope.find_signature_for_target(auth_hash)
        if sig:
            signer = _nh(sig.get("data", {}).get("signer"))
            if signer:
                return signer
    return _identity_hash_from_authenticate_params(params, remote_peer_id)


def _normalize_hash_value(value: Any) -> bytes | None:
    """Coerce a hash-shaped value (raw bytes, {algorithm, digest} dict,
    or hex string) to its canonical byte form. Used by SI-11 dispatcher-
    level signature binding."""
    if isinstance(value, bytes):
        return value
    if isinstance(value, dict):
        algorithm = value.get("algorithm")
        digest = value.get("digest")
        if isinstance(algorithm, int) and isinstance(digest, bytes):
            return bytes([algorithm]) + digest
    if isinstance(value, str):
        try:
            return bytes.fromhex(value)
        except ValueError:
            return None
    return None


@dataclass
class _DispatchDenied:
    """A resolve/authorize-stage refusal: HTTP-style status + message.

    Returned by the shared dispatch helpers so each caller can map it onto
    its own response shape (a wire ExecuteResponse for the external request
    path, an ExecuteResult for internal handler-to-handler dispatch).
    """

    status: int
    message: str
    #: The §3.3 `result.data.code` this refusal carries, when it is more
    #: specific than the caller's default. K-38 needs it: a handler whose
    #: registering token was **revoked** is `403 capability_revoked`, not the
    #: generic `permission_denied` a missing-or-invalid grant gets, and the
    #: code is what tells a caller which remedy it needs.
    code: str | None = None


@dataclass(frozen=True)
class _Unreachable:
    """*"The connect that would deliver the credential did not happen."*

    A third outcome beside *"here is a credential"* and *"it granted me
    nothing"*, and it exists because arch's **C-4** turns on the difference:
    a failed connect ends the dispatch **before** the authorization gate,
    where a completed one that granted nothing leaves the gate's denial
    standing. One return value cannot carry both without the caller
    inventing the distinction, which is how the collapsed form shipped.

    Carries the transport error so the answer can state what was measured —
    `502 bad_gateway` is the §3.3 default for an upstream failure (Y-1) and
    the status cannot say which peer or why.
    """

    error: BaseException


@dataclass(frozen=True)
class _NoOpenConnection:
    """*"No session is open to the target, and none may be begun."*

    SDK open-only S1: the outcome of a dispatch marked ``open_connection_only``
    that found no session to carry it. It is neither :class:`_Unreachable`
    (no attempt to reach the target was made) nor a credential.
    """


class NoOpenConnectionError(ConnectionError):
    """No open session to the peer, and the dispatch may not begin one.

    SDK open-only S1: raised where a dispatch marked ``open_connection_only``
    would otherwise dial. Answered to the code that called as ``503
    no_open_connection`` (`SDK-OPERATIONS` §12.6).
    """


def _no_open_connection(uri: str) -> ExecuteResult:
    """``503 no_open_connection`` (SDK open-only S2, `SDK-OPERATIONS` §12.6).

    **Where it lives now.** Core 0.8.4.15 removed the mark (`-O`) and NETWORK
    1.26 its rung; py keeps the mode as its own, and arch's open-only SDK draft
    (`PROPOSAL-SDK-AN-OPEN-ONLY-EXECUTE-BEGINS-NO-SESSION-FOR-ANYTHING-IT-CAUSES-AND-NEVER-REACHES-THE-WIRE`,
    DRAFT 1) gives it its home: S1 is `SDK-OPERATIONS` §4.1.4, and S2's
    `503 no_open_connection` is §12.6's, the SDK's code and not the core's.

    Its own code, and not ``connection_broken`` or ``bad_gateway``: no frame
    was sent and no attempt to reach the target was made, and a caller that
    retries on the one or reconnects on the other would dial — the act the
    mark forbids.
    """
    return ExecuteResult(
        status=503, code="no_open_connection",
        error=(
            f"no session is open to the peer named by {uri}, and this dispatch "
            f"is marked open_connection_only, so none was begun "
            f"(SDK-OPERATIONS §12.6)"
        ),
    )


def _send_failed(uri: str, cause: BaseException | None) -> ExecuteResult:
    """A send that failed under a request: the transport's code (core §6.12).

    ``recv_timeout`` when the request's deadline fired, else
    ``connection_broken``: the transport closed under the request, so the
    target may have admitted it and the outcome is unknown (§6.11(c)). Marked
    or not, the code is the same, and nothing resends the request: a caller
    resends only as a new request (core §6.11(c), §6.12; SDK open-only S1's
    failed-send clause, draft §6 row SDK-OPEN-ONLY-5).

    A ``RuntimeError`` is this peer refusing to send at all (no capability to
    present), before any frame, and keeps §3.3's upstream default.
    """
    if isinstance(cause, TimeoutError):  # asyncio.TimeoutError since 3.11
        return ExecuteResult(
            status=503, code="recv_timeout",
            error=f"no valid response from the peer named by {uri} before the deadline",
        )
    if isinstance(cause, RuntimeError):
        return ExecuteResult(
            status=502, code="bad_gateway", error=f"Remote execute failed: {cause}",
        )
    return ExecuteResult(
        status=503, code="connection_broken",
        error=f"the session to the peer named by {uri} closed under the request: {cause}",
    )


def _pre_establishment_refusal(
    request_id: str, *, uri: str = "", local_peer_id: str = "",
) -> ExecuteResponse:
    """The §4.2 third-bullet refusal: a non-connect EXECUTE before the handshake.

    .. rubric:: Address before authentication (0.8.2.6 Q1)

    ``uri``/``local_peer_id`` are read **first**. A pre-establishment EXECUTE
    naming a **foreign** namespace is `400 invalid_request` — §1.4's
    canonicalization gate — and never reaches the 401 below. The ruling's own
    argument is remedy-selection, which is the same argument 0.8.2.4 used to
    split `connection_sequence_error` out of `invalid_request`: **a 401 says
    *authenticate and retry*, and for a foreign address that retry is
    guaranteed to fail at every authentication state**, so the 401 invites a
    caller into a loop that cannot terminate. `400` says *this frame is not a
    request to me*, which is true and actionable. §6.5 step 3 calls the address
    refusal *"a gate, not an ordering preference"* — it is a property of the
    frame, not of the sender, so authentication state cannot change the answer
    and evaluating it first can only mislead.

    **This is the row that tells a real CE-1 fix from a rename**, which is why
    rust asked for it to be written down: a peer that "fixes" CE-1 by
    relabelling its pre-establishment catch-all to `authentication_failed`
    passes every own-namespace row and fails only this one. This peer was
    exactly that shape — the catch-all below answered 401 for every address —
    and no row here could see it, because CE-1's own rows deliberately target
    the responder's **own** namespace so their measurement attributes. *The
    control that makes a measurement attributable is also what stops it
    covering the neighbour.*

    Both parameters are keyword-only and default to empty, which is a
    deliberate narrow exception to this file's own *"a default argument is a
    wire decision with no call site to review it"* rule: an absent ``uri``
    means *the caller could not determine an address*, and the only safe answer
    to that is the 401 — a `400 invalid_request` would claim the address was
    foreign, which is a fact we do not have. The two live call sites both pass
    them.

    **401 `authentication_failed`**, and the status is the half that carries the
    meaning. §4.2 bullet 3 routes this input to §5.2a: *"a missing/unverifiable
    `author` or signature is auth-class **401**; an authenticated request lacking
    a covering capability is authz-class **403**"*. A frame arriving before the
    handshake has no verified signer at all, so it is the first arm — §5.2a's
    *"Author absent → 401 `authentication_failed`"* row. 0.8.2.5 restates this
    under §4.7 and names the codes two seats were minting in its place
    (`connection_required`, `handshake_failed`) **non-conformant**.

    This peer answered **403 `capability_denied`** — the blanket 403 F32 retired
    at **0.8.1**, so the gap is two releases old — and it was not a chosen wrong
    answer but an *unchosen* one: both call sites reached
    ``ExecuteResponse.forbidden``, which hardcodes both halves, so nothing at
    either site named a status or a code. The same shape as the
    ``bad_request`` default one commit ago, in a helper rather than a default
    argument. A 403 here is a false claim about the input: it asserts the caller
    authenticated and then lacked authority, when the caller never authenticated.

    Shared by **both** boundaries deliberately. There are two — the TCP frame
    loop and the HTTP transport — and a conformance probe dials TCP, so the HTTP
    one is not reachable by any check in the cohort. Two hand-rolled copies of
    one refusal is how §4.7 row 10 came to be classified two different ways at
    two boundaries in this same file; the fix there was one shared set, and this
    is the same fix applied before the divergence rather than after it.
    """
    if uri and local_peer_id:
        from entity_core.capability.checking import canonicalize, extract_peer
        from entity_core.utils.path import validate_absolute_path

        # ⭐ **P-5 (0.8.3.24) — the PATH arm comes FIRST, and it is a third arm
        # rather than a relabelling.** §4.7's refusal order, drawn explicitly at
        # `.24` under *"Connection not established?"*:
        #
        #     +- path fails validate_absolute_path (§5.4) → 400 invalid_path
        #     +- foreign namespace (§1.4)                → 400 invalid_request
        #     +- otherwise                               → 401 authentication_failed
        #
        # ⛔ **The order is the whole fix, because the two lower arms both
        # SWALLOW this input.** A first segment that is not a peer-id, and a
        # peer segment in a form §1.5 does not admit, each `extract_peer` to
        # something that is not `local_peer_id` — so the foreign-namespace arm
        # fired and answered `400 invalid_request`. That is a claim about the
        # *address* (*"this frame is not a request to me"*) made about a path
        # that names no peer at all, and it sends the caller to fix their
        # routing when what is wrong is their syntax. go measured exactly this
        # at this seat on both of its rows
        # (`execute_{noncanonical_peer,non_peer}_segment_before_established_invalid_path`,
        # `ROUTING-2026-10-05-a` §2).
        #
        # ⚠ §4.7's own note says this is *"drawn here 0.8.3.24; not a new
        # rule"* — the established branch has owed `invalid_path` since
        # 0.8.2.20, and the pre-establishment branch simply never had the step.
        # The rule was not un-implemented, it was **unreached on one arm**:
        # whichever path check the established branch runs, a frame refused
        # before the handshake never gets there.
        canonical = canonicalize(uri, local_peer_id)
        if validate_absolute_path(canonical) is not None:
            return ExecuteResponse.bad_request(
                request_id=request_id,
                message=(
                    f"EXECUTE uri {uri!r} canonicalizes to {canonical!r}, "
                    "which fails validate_absolute_path (§5.4) — it names no "
                    "peer, so there is no address to route it to and no "
                    "authentication state that would change the answer. The "
                    "address is evaluated before authentication (§4.7, "
                    "0.8.3.24)."
                ),
                code="invalid_path",
            )

        target_peer = extract_peer(uri, local_peer_id)
        if target_peer != local_peer_id:
            return ExecuteResponse.bad_request(
                request_id=request_id,
                message=(
                    f"EXECUTE targets peer {target_peer}, not this peer "
                    f"{local_peer_id} (§1.4 inbound dispatch; address is "
                    "evaluated before authentication per 0.8.2.6)"
                ),
                code="invalid_request",
            )

    return ExecuteResponse.unauthorized(
        request_id=request_id,
        message=(
            "Connect required before sending requests: no verified signer "
            "(V7 §4.2 pre-authorization, §5.2a auth-class)"
        ),
        code="authentication_failed",
    )


def _forbidden_with_rejected_marker(
    request_id: str,
    message: str,
    rejected_marker_hash: bytes | None,
) -> ExecuteResponse:
    """Build a 403 response with the optional ``rejected_marker`` mirror.

    Per EXTENSION-CONTINUATION v1.20 §3.10.4 mirror-pointer SHOULD: when
    the dispatcher binds a rejected marker (chain-dispatch cap rejection
    per §3.10.3), the marker's content hash rides on the wire response
    as ``ErrorData.rejected_marker`` so cross-peer audit can walk the
    pair. Python's response result is an untyped dict so the field is
    additive — older receivers ignore the unknown key. When
    ``rejected_marker_hash`` is None (non-chain rejection, or marker
    bind itself failed per §3.10.8), the response is byte-identical to
    a bare ``ExecuteResponse.forbidden``.
    """
    return _attach_rejected_marker(
        ExecuteResponse.forbidden(request_id=request_id, message=message),
        rejected_marker_hash,
    )


def _permission_denied_with_rejected_marker(
    request_id: str,
    message: str,
    rejected_marker_hash: bytes | None,
) -> ExecuteResponse:
    """The same 403 shape for §6.8's **handler-grant** refusal.

    A second named function rather than a ``code=`` parameter on the one
    above, on :meth:`ExecuteResponse.handler_not_found`'s precedent and for
    the same two reasons: *a default argument is a wire decision with no call
    site to review it*, and *a helper named for a status silently enrols
    every caller in a class.* The six callers of
    :func:`_forbidden_with_rejected_marker` are §5.2's caller-DENY set and
    this one is not — §3.3's 403 row puts `permission_denied` **outside** it,
    and the two split on whether a coverage check ran at all (0.8.3.13). An
    optional `code=` would have made that distinction invisible at five of
    the seven call sites.
    """
    return _attach_rejected_marker(
        ExecuteResponse.permission_denied(request_id=request_id, message=message),
        rejected_marker_hash,
    )


def _attach_rejected_marker(
    response: ExecuteResponse, rejected_marker_hash: bytes | None,
) -> ExecuteResponse:
    """Hang the §3.10.4 mirror pointer on a 403, whatever its code."""
    if rejected_marker_hash is not None and isinstance(response.result, dict):
        response.result["rejected_marker"] = rejected_marker_hash
    return response


async def _no_runnable_body(path, operation, params, ctx):  # noqa: ARG001
    """Sentinel body for a handler §6.6's tree walk RESOLVED but whose
    implementation cannot be bound — no compiled function and no
    `expression_path`.

    It is never invoked: `_resolve_for_dispatch` recognises it and answers
    **`501 unsupported_operation`** (§6.1, 0.8.3.6; ordered after
    `check_permission`, 0.8.3.13). It exists as a *resolved handler* rather
    than as a `None` so that the resolution genuinely stops here.

    ⚠ **It used to return `None` and fall through to the registry lookup**,
    with a `logger.warning` and a docstring claiming *"return None so
    dispatch can respond 501"* — which nothing did. Two outcomes, both wrong:
    the fall-through reached a shorter-prefix wildcard handler and **a
    different handler served the request**, or it matched nothing and the
    answer was `404 handler_not_found`, which denies the handler exists when
    its manifest is right there in the tree. arch routed this to us as
    *"drive it; the answer must be 501 after check_permission"* (packet
    `2026-10-01-b` §5 item 2).
    """
    raise AssertionError(
        "_no_runnable_body must never be dispatched — §6.1/0.8.3.6 requires "
        "501 at resolution-plus-permission, which _resolve_for_dispatch does"
    )


def _chain_depth_brake_message(depth: int | None) -> str:
    return (
        f"continuation chain depth {depth} exceeds maximum {MAX_CHAIN_DEPTH} "
        "(EXTENSION-CONTINUATION §3.9)"
    )


def _no_runnable_body_denial(registered: Any) -> _DispatchDenied | None:
    """§6.1 *No runnable body* — **501 `unsupported_operation`**, for a
    resolved handler with no body (:func:`_no_runnable_body`), or ``None``.

    Asked only AFTER ``check_permission`` (all four dimensions) and the
    handler-grant validation: *"after `check_permission` and the handler-grant
    validation (§6.5) — so a handler with neither a body nor a valid grant
    answers `403 permission_denied`"* (§6.1; §5.2's order, *the handler's grant
    → operation-existence*). Testing body-existence before permission would
    also make the answer an oracle over which manifests have implementations.
    """
    if getattr(registered, "handler", None) is _no_runnable_body:
        return _DispatchDenied(
            501,
            f"Handler {registered.pattern} has no runnable body (§6.1; 0.8.3.6)",
        )
    return None


def _serve_bound_grants(registered: Any) -> list[dict[str, Any]] | None:
    """§6.3 `serve_bound`'s declared half — the manifest's `max_scope`, as
    wire dicts, or ``None`` when none is declared (0.8.3.2).

    ``None`` is not a permissive default: `HandlerContext.serve_bound`
    resolves it to the handler's own grant, which is what `serve_bound` says
    to do, and §6.8's dispatch-time validation guarantees that grant exists.
    So the ceiling is *"never absent"* without this function ever having to
    invent one.
    """
    max_scope = getattr(registered, "max_scope", None)
    # ⛔ **`[]` is a present value: the handler serves no one** (post-
    # `0.8.3.41` -A Z6, §1.3; Z6's own example). `if not max_scope` read it as
    # absent, and absent is *"the handler's own grant is the bound"* (§3.7) —
    # widening a handler that declared it serves nothing to its whole grant.
    if max_scope is None:
        return None
    return [g.to_dict() if hasattr(g, "to_dict") else g for g in max_scope]


def _collect_wire_included(
    result: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    """Drain the handler's ``envelope_included`` field for the wire.

    DOMAIN-LOCAL-FILES v1.2 §4.1 / §4.3 (and any handler that
    follows the spec's ``ctx.include(...)`` shape rather than
    Python's self-contained-``system/envelope`` shape) push entities
    into a top-level ``envelope_included`` field on the handler return
    dict. The peer dispatches lifts those entries into the outer wire
    envelope's ``included`` list at send time so cross-impl
    receivers (Go validate-peer, Rust ditto) find them in the wire
    envelope where the spec text places them.

    Accepts a dict-keyed-by-hash, a list of entity dicts, or None.
    Returns a list of entity dicts (the wire envelope's ``included``
    shape).
    """
    if not isinstance(result, dict):
        return []
    raw = result.get("envelope_included")
    if raw is None:
        return []
    out: list[dict[str, Any]] = []
    if isinstance(raw, dict):
        for ent_dict in raw.values():
            if isinstance(ent_dict, dict):
                out.append(ent_dict)
    elif isinstance(raw, list):
        for ent_dict in raw:
            if isinstance(ent_dict, dict):
                out.append(ent_dict)
    return out


#: EXTENSION-REGISTRY §4 — where the resolver chain lives.
_RESOLVER_CONFIG_PATH = "system/registry/resolver-config"


def _install_peer_issued_registries(
    peer: Peer, registries: list[tuple[str, str]],
) -> None:
    """Pin peer-issued registries: the trust root **and** the §4 chain entry.

    Split out because the two halves fail differently and only together mean
    "pinned". With the identity but no chain entry the registry is never
    dialed and every resolve is `chain_exhausted`; with the chain entry but no
    identity every binding it serves fails `signature_failed`, since §2.1 step
    3 verifies against the pinned key and there is nothing to verify against.

    The local-name store keeps priority 0 — a peer's own names win over a
    remote registry's — and pinned registries follow in declaration order.
    """
    from entity_core.crypto.identity import (
        KEY_TYPE_BYTE_TO_ENTITY_DATA,
        derive_peer_from_peer_id,
    )
    from entity_core.protocol.auth import create_peer_entity
    from entity_core.storage.emit import EmitContext

    ctx = EmitContext.bootstrap()
    chain: list[dict[str, Any]] = [
        {
            "backend_kind": "local-name",
            "priority": 0,
            "backend_id": peer.peer_id,
            "accepted_trust_anchors": ["local_name"],
        },
    ]
    for index, (registry_peer_id, endpoint) in enumerate(registries, start=1):
        derived = derive_peer_from_peer_id(registry_peer_id)
        if derived is None:
            # A SHA-256-form PeerID carries no public key, so there is nothing
            # to pin. Refusing loudly beats installing a chain entry whose
            # every answer would fail `signature_failed` for a reason that
            # looks like the registry's fault.
            raise ValueError(
                f"cannot pin peer-issued registry {registry_peer_id!r}: the "
                "PeerID is not identity-multihash form, so it carries no "
                "public key to verify bindings against"
            )
        public_key, key_type_byte = derived
        # `derive_peer_from_peer_id` returns the wire key-type BYTE; a
        # `system/peer`'s `key_type` is the entity-data STRING. Putting the
        # byte in would hash to a different identity than the one the registry
        # authored, so the pin would silently match nothing.
        key_type = KEY_TYPE_BYTE_TO_ENTITY_DATA.get(key_type_byte)
        if key_type is None:
            raise ValueError(
                f"cannot pin peer-issued registry {registry_peer_id!r}: "
                f"unknown key type byte {key_type_byte:#04x}"
            )
        identity = create_peer_entity(public_key, key_type)
        # The trust root goes to the CONTENT store: it is looked up by hash
        # (`_resolve_pubkey` / `_signer_peer_id`), not by path, and it is a
        # local pin rather than published tree state.
        peer.content_store.put(identity)
        chain.append({
            "backend_kind": "peer-issued",
            "priority": index,
            "backend_id": registry_peer_id,
            "accepted_trust_anchors": [f"peer_issued:{registry_peer_id}"],
            "hints": {"endpoint": endpoint},
        })
        logger.info(
            "peer-issued registry pinned: %s -> %s",
            registry_peer_id[:16], endpoint,
        )
    peer.emit_pathway.emit(
        _RESOLVER_CONFIG_PATH,
        Entity(
            type="system/registry/resolver-config",
            data={
                "resolver_chain": chain,
                "pinned_bindings": [],
                "name_format_dispatch": [],
            },
        ),
        ctx,
    )


def _peername_of(writer: asyncio.StreamWriter) -> str | None:
    """The transport source of an accepted connection, as ``"host:port"``.

    EXTENSION-NETWORK §6.7.1's whole mechanism: what the responder's transport
    reported as the source of this connection *is* the requester's public NAT
    mapping. IPv6 is bracketed so the string round-trips as a dialable
    authority (``[2001:db8::1]:51820``) — §6.7.2 dials this value back, and an
    unbracketed v6 literal is ambiguous at the colon.

    ``None`` when the transport reports nothing usable; callers answer 400
    rather than inventing an address.
    """
    try:
        peername = writer.get_extra_info("peername")
    except Exception:  # pragma: no cover - defensive; transport-dependent
        return None
    if not isinstance(peername, tuple) or len(peername) < 2:
        return None
    host, port = peername[0], peername[1]
    if not isinstance(host, str) or not isinstance(port, int):
        return None
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


@dataclass
class PeerConnectionState:
    """State for an active connection."""

    connect: ConnectState = field(default_factory=ConnectState)
    #: ⭐ **§3.3's *"discarded **and counted**"*** — response frames that
    #: failed the receive boundary and were therefore not answered, and
    #: responses to this peer's own reentry requests that failed the caller's
    #: test (`accept_response`).
    #:
    #: ⚠ **Counted because the discard is otherwise INVISIBLE**, which is
    #: the same argument §3a makes for the caller's own counter: *"it is
    #: the only sign that someone on the path is writing them."* A
    #: responder that silently drops malformed response frames and a
    #: responder that never received any look identical from every
    #: instrument there is.
    discarded_response_frames: int = 0
    #: ⭐ **§4.0 / G1: this session ends with NO byte, not a `CLOSE`.** Set
    #: where a message failed protection or was malformed on an established
    #: session; before establishment no `CLOSE` is sent at all (post-
    #: `0.8.3.41` -B G1 DRAFT 6). ⛔ The `finally` below sent a protected
    #: `CLOSE` (19 bytes) on every exit, so every *"no byte"* arm logged
    #: *"no byte is sent"* and sent one (go `-29-c` §4, `-30-d` G1).
    end_without_byte: bool = False
    #: The retention of the connection grant this handshake minted, released
    #: when the connection ends (companion item 6: *"an extension that
    #: declares a retention names the event that ends it"*). `keep` refuses a
    #: target that is not held and the grant is bound at no path, so the
    #: retention is what lets its own signature be kept at all.
    connection_grant_effect: Any | None = None
    session: Session | None = None
    # Capability we granted to the remote peer
    granted_capability: Entity | None = None
    # Per V7 v7.48 §4.8 (A.2): serializes outbound frame writes so multiple
    # in-flight handler tasks on the same connection cannot interleave
    # bytes mid-frame. Constructed lazily on first send (must be created
    # inside the running event loop). The reader does NOT acquire it — it
    # only reads inbound frames; the lock guards the WRITER only.
    write_lock: asyncio.Lock | None = None
    # GUIDE-CONFORMANCE §7a.2a / V7 §6.11(b): demux slots for EXECUTE_RESPONSE
    # frames that arrive on this *accepted* (inbound) connection in reply to an
    # outbound EXECUTE this peer originated back over the same wire (reentry to
    # a caller that dialed us and has no listener — the conformance validator's
    # B-no-listener case). Keyed by request_id, each slot holding the name of
    # the envelope sent, because §3.3's caller test accepts a response only
    # when its `request` is that name (`accept_response`). Empty on
    # connections that never reenter.
    pending_reentry: dict[str, PendingCall] = field(
        default_factory=dict,
    )
    #: `EXTENSION-NETWORK` 1.15 ① — has the INITIATOR shown it serves inbound
    #: requests on this connection?
    #:
    #: *"The accepting end does not ping a client-style initiator `[MUST]`. A
    #: ping is a request, and core forbids a responder to send an unsolicited
    #: request to an initiator that has not indicated it accepts inbound
    #: dispatch: such a client-style initiator does not read inbound EXECUTEs,
    #: and the request corrupts its next read (core §4.1)."*
    #:
    #: ⛔ **This flag is the gate 1.12 did not have.** py built the acceptor
    #: loop at 1.12 and started it unconditionally at establishment, which is
    #: precisely the input 1.15 forbids: a dial-only client gets an
    #: unsolicited EXECUTE it never reads. The damage is not a failed ping —
    #: it is the *initiator's* next read, which now begins mid-frame.
    #:
    #: §5.0 names **two** qualifying signals and this records either:
    #:
    #: * **core's inbound-dispatch signal** — a §6.11 reentry binding on this
    #:   connection. A client-style initiator never establishes one.
    #: * **the initiator sent a `connect:ping` of its own** — sufficient
    #:   because *"every end that implements this extension serves pings"*, so
    #:   an end that pings has proved it reads inbound requests.
    #:
    #: Until one arrives the accepting end detects loss of this connection by
    #: **transport failure alone**, which the spec states as the accepted cost:
    #: *"A core-only client that never pings is never probed, and a silent one
    #: is detected only when the transport fails."* Between two peers nothing
    #: is lost — the dialer's loop runs from establishment, so its first ping
    #: arrives within one idle interval.
    initiator_serves_inbound: bool = False
    #: ⭐ **§4.0 *Close* (1): this peer intends to close, so it admits
    #: nothing new.** Set by :meth:`Peer.drain`; the serving loop then answers
    #: every EXECUTE `503 session_closing` until its `CLOSE` is out, and
    #: discards every one after it. ⛔ Nothing wrote that refusal until
    #: 2026-12-11: `stop()` cancelled the serving loop, so an EXECUTE that
    #: arrived while admitted ones were still being answered was never read,
    #: and over `plain` its caller could not learn *not admitted*.
    draining: bool = False
    #: The handler tasks this session admitted and has not finished: the
    #: *"admitted, unanswered"* requests a `CLOSE` must not be sent over.
    pending_handlers: set[asyncio.Task[None]] = field(default_factory=set)
    #: The task serving this session, which ends when the session does.
    serve_task: asyncio.Task[Any] | None = None
    #: `EXTENSION-NETWORK` 1.12 — the acceptor half of the keepalive.
    #:
    #: ``last_activity`` is a monotonic stamp bumped by **inbound traffic we
    #: answered**, which the spec names in terms: *"an answered inbound ping
    #: is activity, a loop's own ping is not."* The asymmetry is the whole
    #: mechanism — a loop that counted its own pings as activity would
    #: suppress itself forever and detect nothing.
    #:
    #: ``keepalive_task`` is the per-connection loop. Per-connection and not
    #: per-peer: `RemoteConnectionPool` keys its loops by peer-id because a
    #: pool holds one outbound connection per peer, and an acceptor may hold
    #: several from the same peer at once.
    last_activity: float = 0.0
    keepalive_task: asyncio.Task[None] | None = None
    # Ruling C (full tier): content hash of the `system/connection` entity
    # this connection's authenticate-complete wrote — the close-transition's
    # no-clobber token (a re-handshake's fresh `active` write must not be
    # flipped `closed` by a stale handler's teardown).
    connection_entity_hash: bytes | None = None
    # EXTENSION-SIGNALING §6.5 (b) "Where the grant lives" [MUST] — the
    # connection-scoped originating authority. A reciprocal grant minted by
    # the counterpart for a rendezvous establishment lives HERE and nowhere
    # else: it is establishment-scoped and drop-on-disconnect, deliberately
    # NOT written to `system/peer/session/{peer}` (EXTENSION-NETWORK §6.6
    # records only the durable handshake cap). Not persisting IS the
    # security property — a stale grant reused on reconnect, without
    # re-meeting at the key, would authorize outside the establishment that
    # justified it. Distinct slot from the durable `held_capability`
    # (dialer-side reconnect-skip authority); where both exist, THIS one
    # wins, because a durable cap can predate the live establishment and
    # MUST NOT shadow it.
    originating_capability: dict[str, Any] | None = None
    #: Entities the far side needs to walk that cap's chain (its granter
    #: identity and the cap signature) — absent from either handshake,
    #: because the counterpart authored them after it.
    originating_included: list[dict[str, Any]] | None = None
    #: Set when a grant is installed, so an origination that races the
    #: ≈1-round-trip delivery window waits instead of dispatching under
    #: authority it does not yet hold.
    originating_ready: asyncio.Event | None = None
    # §6.5 (b) discriminator, acceptor side. Locally classified, never
    # wire-carried. Only a rendezvous-established acceptor expects a grant
    # and pays the bounded wait; a dial-by-address acceptor is asymmetric
    # and must not.
    established_via_rendezvous_key: bool = False
    # EXTENSION-NETWORK §6.7.1 — the transport-layer source address this peer
    # observed when it ACCEPTED this connection ("203.0.113.7:51820"), read
    # once from the socket at accept and held for the connection's life.
    #
    # This is the whole of the narrow, NETWORK-scoped accept-side path §6.7.1
    # calls for: the fact rides from the accepted connection to the handler,
    # so `observe-address` / `check-reachability` read no address from the
    # request body at all — which forecloses the body-supplied-address
    # laundering seam structurally rather than by a validation check. Mirrors
    # Go's `protocol.ConnectionState.ObservedAddress`.
    #
    # `None` on a DIALED connection: the observed source is a responder-side
    # fact, and the dialer observes nothing about itself. §6.7.1 MUST 2 — it
    # is never copied out of here into `system/connection.address`, a
    # `system/peer/transport/*` profile, or `system/peer/status`; those mean
    # "the endpoint I dial to reach this peer", and an ephemeral NAT source
    # port written there is a routable-LOOKING value that routes nowhere.
    observed_address: str | None = None
    #: This peer DIALED the connection (``_attach_dialed_connection``): it is
    #: the initiator, and the session's serving half was attached after the
    #: handshake. Read by :func:`_renew_source` — at the dialing end §4.10
    #: (h)'s per-source limb keys on the session's peer (`-M` Am. 1 §9.4).
    dialed: bool = False
    # ⛔ **THERE WAS A SECOND `channel` FIELD HERE AND IT WAS THE `plain` RED.**
    #
    # The binding this connection runs over lives on `connect` — one field,
    # `conn_state.connect.channel`, written by whichever `_establish_*` ran
    # and read by the session proof (K-1), by
    # `system/connection.parameters.channel`, and by §4.2a. This class
    # carried a *second* `channel: str = DEFAULT_CHANNEL`, and it had **zero
    # writers**: the handshake set `conn_state.connect.channel` and §4.2a's
    # `_request_is_unprotected` read `conn_state.channel`, which therefore
    # answered `ecs` for **every** connection.
    #
    # ⚠ **It failed OPEN, and it defaulted to the answer that fails open.**
    # `ecs` is in `SECURE_BINDINGS`, so a request on its author's own session
    # over `plain` was judged channel-protected and executed with no
    # `expires_at` — go's `session_own_request_without_expires_at`, `200`
    # where §4.2a says `400 invalid_request`. The §4.2a logic was correct in
    # every line; it was reading a different fact with the same name.
    #
    # ⚠ **A duplicated field whose default is the common case is invisible to
    # a suite.** Nothing failed while one binding was registered, because the
    # dead field and the live one agreed on every connection. `plain` is what
    # made them disagree, and the comment that used to sit here argued the
    # field was safe *because* one binding was registered — the condition
    # that had just stopped holding.
    #
    # The fix is the deletion, not a second assignment: two fields that must
    # agree are a defect even while they do.

    def get_originating_ready(self) -> asyncio.Event:
        """Lazy in-loop accessor for the grant-received signal."""
        if self.originating_ready is None:
            self.originating_ready = asyncio.Event()
        return self.originating_ready

    def install_originating_capability(
        self,
        capability: dict[str, Any],
        supporting: list[dict[str, Any]] | None,
    ) -> None:
        """Install this connection's reciprocal grant (§6.5 (b))."""
        self.originating_capability = capability
        self.originating_included = list(supporting) if supporting else None
        self.get_originating_ready().set()

    @property
    def is_connected(self) -> bool:
        """Whether connect handshake has completed and session is established."""
        return self.connect.is_complete and self.session is not None

    def get_write_lock(self) -> asyncio.Lock:
        if self.write_lock is None:
            self.write_lock = asyncio.Lock()
        return self.write_lock


# Per-request deadline for an outbound-over-inbound reentry EXECUTE. The
# caller (validator) services the reentrant request on its own background
# reader; a stuck socket surfaces as a bounded timeout rather than parking
# the handler task. Mirrors Connection.DEFAULT_REQUEST_TIMEOUT_SECONDS.
REENTRY_REQUEST_TIMEOUT_SECONDS: float = 60.0


def _wire_bounds_for_dispatch(bounds: Bounds | None) -> Bounds | None:
    """PROPOSAL-CONTINUATION-BOUNDS-PROPAGATION Delta 1 / §5 — which cross-peer
    dispatches carry ``system/bounds`` on the wire.

    Bounds ride the wire ONLY for a continuation advancement: the dispatch whose
    bounds carry a ``chain_depth`` (stamped at the §5 increment site,
    ``_step6_chain_context``). ``chain_depth`` presence is the O1 signal — not
    the trigger type. A causal advancement inherited a depth here; a standing
    continuation on a fresh trigger rooted at 0 and stamped depth 1; both carry
    their bounds so the receiver inherits the *global* count.

    Ordinary remote dispatch has no ``chain_depth`` → returns ``None`` → the
    wire EXECUTE is byte-identical to before (bounds dropped). This is Go's
    ``TestOrdinaryRemoteDispatchAddsNoBounds`` convergence anchor: no bounds are
    invented for a dispatch that was never part of a bounded chain.
    """
    if bounds is not None and bounds.chain_depth is not None:
        return bounds
    return None


@dataclass
class ReentryChannel:
    """V7 §6.11(b) / GUIDE-CONFORMANCE §7a.2a — outbound-over-inbound seam.

    Originates exactly one EXECUTE back over an *accepted* connection to the
    peer that dialed us. This is the only channel to a caller with no
    listener (the conformance validator playing B-role on the same wire it
    opened). The reply EXECUTE_RESPONSE is demuxed by the serve loop
    (:meth:`Peer._handle_connection`) into ``conn_state.pending_reentry`` and
    resolved on the Future this method awaits.

    This is NOT the normal outbound path: a peer reachable via a transport
    profile is dialed through :class:`RemoteConnectionPool` as before.
    Reentry fires only when pool resolution misses for the inbound peer, so
    a genuinely bidirectional peer keeps its pooled outbound connection
    (matches the Go §6.11(b) ruling — reentry fallback is pool-miss-only and
    does not disturb the bidirectional-pooled path).
    """

    remote_peer_id: str
    writer: asyncio.StreamWriter
    conn_state: PeerConnectionState
    keypair: Keypair
    active_hash_format: int

    async def execute(
        self,
        uri: str,
        operation: str,
        params: dict[str, Any] | None,
        *,
        capability: dict[str, Any] | None,
        capability_chain: list[dict[str, Any]] | None = None,
        resource_targets: list[str] | None = None,
        bounds: Bounds | None = None,
        included: list[dict[str, Any]] | None = None,
        result_delivery: dict[str, Any] | None = None,
    ) -> ExecuteResponse:
        """Send one authenticated EXECUTE over the inbound wire; await reply.

        ``capability`` authorizes the EXECUTE (its grantee is this peer —
        the caller minted it for us); ``capability_chain`` (granter identity,
        cap signature) is bundled into the envelope ``included`` so the
        caller's verifier can resolve it.

        When the caller supplies none, the connection-scoped **reciprocal
        grant** is used (EXTENSION-SIGNALING §6.5 (b) "Where the grant
        lives"): on a symmetric rendezvous establishment the dialer minted
        exactly this authority for us and it is held with the live
        connection. It **wins** over any durable `held_capability` for the
        same peer — a durable cap can predate this establishment and MUST
        NOT shadow it. Absent both, there is no authority on the inbound
        direction (we never dialed the caller) and origination fails closed
        rather than dispatching something guaranteed to `401`.
        """
        if capability is None:
            capability = self.conn_state.originating_capability
            if capability is not None and capability_chain is None:
                capability_chain = self.conn_state.originating_included
        if capability is None:
            raise RuntimeError(
                "reentry EXECUTE requires a capability — no §6.5 (b) "
                "reciprocal grant is installed on this connection and the "
                "inbound (accepted) direction carries no connection cap of "
                "its own"
            )

        from entity_core.protocol.auth import create_authenticated_request
        from entity_core.protocol.messages import ResourceTarget

        # §3.3 (0.8.2.25) — `is not None`, not truthiness: an explicitly empty
        # target list is a `resource` the caller sent, and dropping the field
        # re-spells it as an absent one. See `_remote_execute`.
        resource_target = (
            ResourceTarget.from_dict({"targets": resource_targets})
            if resource_targets is not None else None
        )
        deliver_to_spec = None
        deliver_token_hash = None
        if result_delivery:
            from entity_core.protocol.delivery import DeliverySpec

            deliver_to_spec = DeliverySpec.from_dict(result_delivery["deliver_to"])
            deliver_token_hash = result_delivery["token"].get("content_hash")
        # Core §4.2a, the sending half on this road (keystone K-09c-3): over a
        # binding that is not secure this request is unprotected and carries
        # its own `expires_at`. The rule is shared with the dialed road.
        from entity_core.peer import connection as _connection

        execute = Execute.create(
            uri, operation, params, resource=resource_target, bounds=bounds,
            deliver_to=deliver_to_spec, deliver_token=deliver_token_hash,
            expires_at=_connection.unprotected_request_deadline(
                self.conn_state.connect.channel,
            ),
        )
        auth_request = create_authenticated_request(
            self.keypair,
            execute,
            capability,
            capability_chain,
            algorithm=self.active_hash_format,
            # §3.2: `audience` is required with `author`, and for a
            # peer-relative uri it is the RECEIVING peer (§4.3) — a fact
            # only this side holds.
            # The reentry channel originates back to the peer that dialed
            # us, so the audience is that peer — read off the connection
            # state this channel was built for.
            audience=(
                self.conn_state.session.remote_peer_id
                if self.conn_state.session else None
            ),
        )
        envelope = auth_request.to_envelope()
        if included:
            envelope.included.extend(included)
        if result_delivery:
            # CONTINUATION §3.6a *Transport*: the token and its chain ride the
            # dispatched EXECUTE's `included`.
            envelope.included.append(result_delivery["token"])
            envelope.included.extend(result_delivery.get("chain") or [])

        loop = asyncio.get_running_loop()
        future: asyncio.Future[Envelope] = loop.create_future()
        request_id = execute.request_id
        if request_id in self.conn_state.pending_reentry:
            raise RuntimeError(
                f"duplicate reentry request_id {request_id!r} on this connection"
            )
        self.conn_state.pending_reentry[request_id] = PendingCall.sent(
            future, envelope,
        )
        try:
            async with self.conn_state.get_write_lock():
                await send_envelope(self.writer, envelope)
            response_env = await asyncio.wait_for(
                future, timeout=REENTRY_REQUEST_TIMEOUT_SECONDS,
            )
        finally:
            self.conn_state.pending_reentry.pop(request_id, None)

        response = ExecuteResponse.from_entity(response_env.root)
        # Surface the wire envelope's `included` map on the response (mirror
        # Connection.execute) so the originating handler can resolve any
        # bundle the reentrant reply delivered.
        if response_env.included:
            included_map: dict[bytes, dict[str, Any]] = {}
            for ent_dict in response_env.included:
                if not isinstance(ent_dict, dict):
                    continue
                h = ent_dict.get("content_hash")
                if isinstance(h, (bytes, bytearray)) and h:
                    included_map[bytes(h)] = ent_dict
            response.envelope_included = included_map or None
        return response


def _remote_execute_result(response: Any) -> ExecuteResult:
    """A remote peer's ``EXECUTE_RESPONSE`` as this peer's ``ExecuteResult``.

    ⛔ **The remote's error code is carried, not dropped.** Under core -I the
    target judges a presented credential on arrival, so the target's refusal
    is the verdict a sub-dispatch's caller sees. Both sites that built this
    by hand set no ``code`` and read ``message`` from the top of the result,
    where a ``system/protocol/error`` carries it under ``data``: a remote
    ``403 capability_denied`` arrived as ``(403, None, '')``.
    """
    result = response.result if isinstance(response.result, dict) else None
    error = code = None
    if response.status >= 400 and result is not None:
        body = result.get("data") if isinstance(result.get("data"), dict) else result
        error = body.get("message", body.get("error", ""))
        raw_code = body.get("code")
        code = raw_code if isinstance(raw_code, str) else None
    return ExecuteResult(
        status=response.status, result=result, code=code, error=error, remote=True,
    )


def _connect_member_refusal(
    data: dict[str, Any], request_id: str,
) -> ExecuteResponse | None:
    """§4.7 step 4: a connect EXECUTE carries none of the four (0.8.3.29, D-6).

    > *"A connect EXECUTE carries none of `author`, `capability`, `audience`
    > and `expires_at` `[MUST]`: any of them is `400 invalid_request` at this
    > step."*

    ONE check for both connect paths — the establishing `authenticate` and an
    operation on an established session — because the second copy is what
    was missing.
    """
    for forbidden in ("author", "capability", "audience", "expires_at"):
        if data.get(forbidden) is not None:
            return ExecuteResponse.bad_request(
                request_id=request_id,
                message=(
                    f"a connect EXECUTE carries no `{forbidden}` "
                    f"(§4.7 step 4, §4.2a): a connect operation has "
                    f"no author and no signature, so it would be a "
                    f"claim nobody signed"
                ),
                code="invalid_request",
            )
    return None


class Peer:
    """Entity Core peer implementation.

    Attributes:
        keypair: This peer's cryptographic identity.
        content_store: Content-addressed storage.
        entity_tree: URI-based storage index.
        emit_pathway: Consolidated write entry point with change events.
        handlers: Handler registry for request dispatch.
        admin_peer_ids: Set of peer IDs with admin access.
        debug_mode: If True, grant full access to all peers (insecure).
        default_grants: Default grants to give connecting peers.

    Construction:
        Use PeerBuilder to construct peers:
            peer = PeerBuilder().with_keypair(kp).with_default_handlers().build()
    """

    #: ⭐ **`ENTITY-CHANNEL-PLAIN` §4 rule 3 — the operator's consent, and
    #: a CLASS-LEVEL default so the accept path can read it unconditionally.**
    #:
    #: `_from_builder` sets it from `PeerBuilder.accept_plain()`. The default
    #: lives here rather than only there because `_establish_channel` reads
    #: it on the first byte of every connection: a peer constructed by some
    #: future path that forgot the assignment would raise `AttributeError`
    #: **inside the channel accept**, where every exception is a close with
    #: no byte — so the symptom would be *"this peer refuses all
    #: connections"* with nothing in the frame to say why. Fail-closed is the
    #: right default; failing closed by accident is not the way to get it.
    accepts_plain: bool = False

    def __init__(self) -> None:
        """Direct construction not supported - use PeerBuilder.

        Raises:
            TypeError: Always. Use PeerBuilder instead.
        """
        raise TypeError(
            "Direct Peer() construction is not supported. "
            "Use PeerBuilder().with_keypair(kp).with_default_handlers().build()"
        )

    @classmethod
    def _from_builder(cls, state: _BuilderState) -> Peer:
        """Internal constructor used by PeerBuilder.

        Args:
            state: Builder state with all configuration.

        Returns:
            Configured Peer instance.
        """
        # Create instance without calling __init__
        peer = object.__new__(cls)

        # Set required attributes
        assert state.keypair is not None
        peer.keypair = state.keypair
        peer.admin_peer_ids = state.admin_peer_ids
        peer.debug_mode = state.debug_mode
        # `ENTITY-CHANNEL-PLAIN` §4 rule 3 — the operator's consent.
        peer.accepts_plain = state.accept_plain
        peer.default_grants = state.default_grants or create_full_access_grant()

        # Optional grant resolver (post-construction wiring per
        # HANDOFF-RECOGNIZE-ON-ATTESTATION §4): consulted at AUTHENTICATE
        # time before the static fallback fires. Signature:
        # (peer_id, identity_hash) -> list[Grant] | None.
        peer._grant_resolver = state.grant_resolver

        # Initialize storage layers — NotifyingContentStore enables content-store events
        peer.content_store = NotifyingContentStore()
        peer.entity_tree = EntityTree(peer.keypair.peer_id)
        peer.emit_pathway = EmitPathway(peer.content_store, peer.entity_tree)

        # Initialize outbound connection pool. Pass `emit_pathway` so the
        # pool can persist client-side session entities at
        # `system/peer/session/{remote_peer_id}` after successful dials
        # (R6, PROPOSAL §7.1 #1).
        from entity_core.peer.remote import RemoteConnectionPool
        peer._remote_pool = RemoteConnectionPool(
            peer.keypair, peer.content_store, peer.entity_tree,
            emit_pathway=peer.emit_pathway,
            keepalive_config=state.keepalive_config,
        )
        # EXTENSION-SIGNALING §6.5 (b) reach-back serving [MUST] + the
        # reciprocal mint: every connection this peer DIALS gets a serving
        # path for inbound EXECUTE and, on a symmetric establishment, mints
        # the acceptor's grant. Wired as a hook so the pool keeps no
        # back-reference to the peer.
        peer._remote_pool.on_dialed = peer._attach_dialed_connection
        # §6.5 (0.8.2.19) — see `Peer.ingest_received_envelope`. Same hook
        # shape as `on_dialed` and for the same reason.
        peer._remote_pool.envelope_ingest = peer.ingest_received_envelope
        peer._remote_pool.grant_for = peer._dial_grant_for
        # §6.5 (b) discriminator, acceptor side: peer-ids whose establishment
        # this peer classified as "met at a §3 rendezvous key". Local, never
        # wire-read — see `mark_rendezvous_establishment`.
        peer._rendezvous_peers: set[str] = set()
        # V7 §6.11(b) origination seams: accepted connections, by peer-id.
        peer._inbound_reentry: dict[str, ReentryChannel] = {}

        # R3a (granter idempotency) — R6 (PROPOSAL §7.1 #1):
        # the held cap for a remote peer lives in the entity tree at
        # `system/peer/session/{remote_peer_id}` (`entity_core.peer.
        # session_entity`). Per-process state is now bounded to a small
        # fingerprint guard so we don't reuse a tree-cached cap when the
        # configured grants for a peer change at runtime.

        # Initialize handler registry
        peer.handlers = HandlerRegistry()

        # Server state
        peer._server = None
        peer._connections = set()

        # ⚠ **S-9's two stores are GONE** (revision 12). `revoked_key_cache`
        # was the bounded third tier of peer-key revocation, and
        # `_live_sessions` existed so that *"binding a revocation ends every
        # session with that key"* could be carried out at all. The proposal
        # withdraws S-9 entirely (§0.4): **a stolen identity key *is* that
        # identity**, and what it holds beyond any fresh identity is exactly
        # what policy entries and tokens grant it — so the operator withdraws
        # the entry and `revoke`s the tokens, and a broadcast self-revocation
        # every peer honours automatically belongs to `EXTENSION-IDENTITY` if
        # anywhere. `_live_sessions` is kept below: it is now plain connection
        # bookkeeping rather than S-9's instrument.
        # ⛔ **The CARRIAGE BINDING HOOK IS GONE with §6.5's auto-binding
        # bullet** (post-`0.8.3.30` C item 3). It implemented S-10 rev 9's
        # *"an operation that binds an entity also binds the verified
        # signatures its `included` carries over that entity — the caller's
        # capability for the operation authorizes both"* as an emit consumer,
        # inline on every write, scoped to the request by a contextvar.
        #
        # C removes the bullet and corrects its reason: the caller's
        # capability for the operation does **not** authorize both. A carried
        # signature by signer S lands in S's namespace, for any S the caller
        # can mint a key for, outside every bound keyed to the caller's grant
        # — and scoping it to signatures over the entity the operation binds
        # does not bound it, because the caller picks the entity too.
        #
        # ⚠ **An emit consumer was the right place for the rule it had**, and
        # that is what makes its removal worth a note rather than a deletion:
        # it covered every write path by construction, which is the property a
        # threaded parameter would have lost silently. Nothing replaces it,
        # because nothing carried is kept any more.
        # ⚠ **S-9's authority-promotion watcher is GONE with S-9** (revision
        # 12). It watched the four places authority is conferred so a cached
        # key revocation stopped being evictable once it had something here
        # to cancel. With no key revocation there is nothing to promote.
        #
        # ⚠ **And no clock object either.** Revisions 4–10 grew `F`, `R` and
        # `D` — a validity clock, a discard record and a monotonic discard
        # guard — so that K-21 and K-24's boundary arms could be driven from
        # the wire through a declared seam. §0.4 withdraws all of it: *"the
        # only clock the core reads is the verifier's, for a capability's
        # validity interval."* Every site that judges an interval calls
        # `time.time()` again, which is what S-8 means by *"the verifier's
        # clock"*.
        peer._live_sessions: dict[int, tuple[Any, Any]] = {}
        # Per V7 v7.48 §4.8 (A.2): bounds concurrent inbound handler
        # tasks per peer process. The reader is never blocked by this
        # semaphore — only handler dispatch awaits a slot. A modest cap
        # keeps memory bounded; pushers experiencing back-pressure see
        # their next outbound frame's response queued, not lost. Created
        # lazily so it binds to the running event loop on first acquire.
        peer._inbound_semaphore_size = 64
        peer._inbound_semaphore_obj: asyncio.Semaphore | None = None

        # PROPOSAL-PEER-MANIFEST §4 republisher, installed by
        # `enable_root_republish()` when the operator asks for a signed root.
        peer._root_republisher = None
        # The published-root this peer last bound: the only one it serves,
        # seeds from, or chains from (arch -24-c §2).
        peer._last_published_root = None

        # Extensions list
        peer._extensions: list[Extension] = []
        #: §4.10 (h)'s sliding window: `(monotonic, source)` per handshake
        #: begun in the last second.
        peer._handshake_starts: list[tuple[float, str]] = []
        #: §4.10 (e)'s set of sessions whose initiator is not yet
        #: authenticated, oldest first.
        peer._unauthenticated: list[Any] = []

        # Register handlers from builder state and process protocols
        type_providers = []
        manifest_providers = []
        handler_grants_to_create = []

        from entity_core.capability.builtin_scopes import declared_scopes_for

        for handler_config in state.handlers:
            # ⭐ **S-15 (revision 14): a built-in declares what it reaches.**
            #
            # With no default self-grant, a built-in that declares nothing
            # gets an empty grant and a serve bound that admits nothing — so
            # every built-in's declaration is in one auditable table,
            # `entity_core.capability.builtin_scopes`, with the reason beside
            # it. Only consulted when the registration passed neither scope,
            # so an explicit `with_handler(..., max_scope=…)` still wins and
            # an application handler is unaffected.
            declared_max = handler_config.max_scope
            declared_own = handler_config.internal_scope
            if declared_max is None and declared_own is None:
                found = declared_scopes_for(handler_config.pattern)
                if found is not None:
                    declared_max, declared_own = found

            peer.handlers.register(
                handler_config.pattern,
                handler_config.handler,
                priority=handler_config.priority,
                name=handler_config.name,
                max_scope=declared_max,
            )
            # Collect protocol implementations
            if handler_config.type_provider is not None:
                type_providers.append(handler_config.type_provider)
            if handler_config.manifest_provider is not None:
                manifest_providers.append(
                    (handler_config.name, handler_config.manifest_provider)
                )
            # Collect handler grant info for later creation.
            #
            # **`internal_scope`, not `max_scope` (0.8.3.2).** This read the
            # ceiling and minted the handler's own signed grant from it, so a
            # declared `max_scope` silently rewrote the handler's authority
            # instead of bounding its callers — one object in two slots.
            # `serve_bound` still defaults to this grant when no `max_scope`
            # is declared, which is why nothing observed the conflation.
            handler_grants_to_create.append(
                (handler_config.pattern, declared_own)
            )

        # Register built-in types via emit pathway (unless disabled)
        if state.register_types:
            register_types(peer.emit_pathway)
            # Register handler manifests (decomposed into interface + handler entities)
            from entity_handlers import ALL_HANDLER_MANIFESTS

            # ⛔ **Never a manifest that declares a grant scope for a handler
            # this peer does not run** (§6.8 item 1; go `-13-e` §2 item 2). Such
            # a manifest holds no grant, so it is a broken install, refused
            # `403 permission_denied` — or, while `_handler_is_installed`
            # counted only a bound grant, served by the `*` catch-all, whose
            # `501` said the operation does not exist. `system/signaling` was
            # the one: its manifest was written on every peer, running the
            # node or not. Not written, its path falls to the catch-all as it
            # did, and the peer no longer advertises a handler it does not run.
            built = {pattern for pattern, _own in handler_grants_to_create}
            register_handlers(peer.emit_pathway, [
                m for m in ALL_HANDLER_MANIFESTS
                if m.data.get("pattern") in built or not any(
                    m.data.get(member) for member in ("requested_scope", "internal_scope")
                )
            ])

        # Process TypeProvider protocols - register custom types
        from entity_core.types.registry import TypeRegistry
        type_registry = TypeRegistry(peer.emit_pathway)
        for provider in type_providers:
            provider.register_types(type_registry)

        # Process ManifestProvider protocols - decompose manifests into
        # interface + handler entities per PROPOSAL-HANDLER-NORMALIZATION
        for name, provider in manifest_providers:
            if not name:
                logger.warning("ManifestProvider without name - skipping manifest registration")
                continue
            manifest_entity = provider.manifest()
            register_handlers(peer.emit_pathway, [manifest_entity])

        # Create handler grants per IMPLEMENTATION-SPEC §5.3
        # Each handler gets a grant stored at system/capability/grants/{pattern}
        peer._create_handler_grants(handler_grants_to_create)
        # Core -C Am. 8 §14: a handler's own code writes under the grant just
        # minted, resolved and verified exactly as dispatch resolves it.
        peer.emit_pathway.handler_grant_resolver = (
            lambda pattern: peer._resolve_handler_grant(pattern)[0]
        )

        # V7 §6.9a peer-authority-bootstrap (F27): materialize the
        # principal-level owner cap + any declared seed-policy entries at
        # L0, alongside (not replacing) the per-handler self-grants above
        # (§6.9a.4 coexistence). Read back at authenticate via the existing
        # v7.62 §8 / v7.64 dual-form policy path.
        peer._bootstrap_peer_authority(
            state.owner_identity_hash, state.seed_policy,
        )

        # ⭐ **C-2: `system/connection` is NEVER PERSISTED — a peer holds no
        # entry at boot.** See :meth:`_sweep_stale_connection_entries`.
        peer._sweep_stale_connection_entries()
        # -K DRAFT 2 §3.2: a record SHOULD drop after its root's
        # `expires_at + S`. At boot for a store that kept records, and on a
        # timer while listening (`_record_sweep_loop`).
        peer._sweep_expired_issuance_records()

        # PROPOSAL-PEER-ISSUED-REGISTRY-BACKEND §2: pin each declared registry
        # — the trust root AND the §4 chain entry that makes it consulted.
        if state.peer_issued_registries:
            _install_peer_issued_registries(peer, state.peer_issued_registries)

        # Initialize extensions
        if state.extensions:
            from entity_core.peer.extensions import ExtensionContext

            # Create extension execute callback that uses a system grant
            async def extension_execute(
                uri: str,
                operation: str,
                params: dict[str, Any] | None = None,
                resource_targets: list[str] | None = None,
                bounds: Bounds | None = None,
                included: dict[bytes, dict[str, Any]] | None = None,
                *,
                reactive_trigger: bool = False,
                presenting: dict[str, Any] | None = None,
                ceiling_pattern: str | None = None,
                open_connection_only: bool = False,
                acting_as: str | None = None,
            ) -> ExecuteResult:
                """Execute a request from an extension's own code.

                Extensions use a full-access grant for internal operations
                like notification delivery. ``included`` carries request-side
                envelope entities (V7 §3.3 v7.51) — e.g. the subscription
                engine bundling an ``include_payload`` entity so the
                subscriber's continuation can ``deref_included`` it.

                ``reactive_trigger`` (STANDING-MODEL §3): an extension that
                advances a continuation as a delivery/timer poke (the network
                retry-timer re-arm, a subscription poke) declares it reactive,
                so the advance runs under the continuation's own authority
                rather than being treated as an administrative invoke.

                ``presenting`` (deliver-token DRAFT 2 §2.4; arch's ruling of
                SA-PY-142): an act the peer performs FOR a principal — a
                subscriber's notification — runs under that principal's
                credential, checked where it arrives, and the full-access
                grant below is not used. ``ceiling_pattern`` names the handler
                whose own grant confines what may be sent (§6.8).

                ``open_connection_only`` (SDK open-only S1): an extension
                starting a pass that may not dial — a timer's — marks it here.

                ``acting_as`` (core -C Am. 8 §14, arch -10-c ①): with nothing
                presented, the dispatch is the named handler's own code and
                runs under that handler's grant, verified as dispatch verifies
                it. ⛔ **It ran under a full-access grant of this peer's**: a
                timer, *"dispatching or not"*, is its handler's act and never
                the peer's (rust moved the same NETWORK timer off its peer
                root). A non-presenting call that names no handler is refused.
                """
                if presenting is not None:
                    ceiling: dict[str, Any] = {}
                    if ceiling_pattern is not None:
                        authorized = peer._authorize_handler_grant(ceiling_pattern)
                        if isinstance(authorized, _DispatchDenied):
                            return ExecuteResult(
                                status=authorized.status,
                                code="permission_denied",
                                error=authorized.message,
                            )
                        ceiling = authorized[0]
                    return await peer._dispatch_local_execute(
                        uri, operation, params, ceiling, bounds, None,
                        resource_targets=resource_targets,
                        included=included,
                        reactive_trigger=reactive_trigger,
                        origin=DispatchOrigin.REQUEST,
                        presenting=presenting,
                        open_connection_only=open_connection_only,
                    )
                if acting_as is None:
                    return ExecuteResult(
                        status=403, code="permission_denied",
                        error="an extension's own dispatch names the handler it "
                              "acts as (core -C Am. 8 §14)",
                    )
                own = peer._authorize_handler_grant(acting_as)
                if isinstance(own, _DispatchDenied):
                    return ExecuteResult(
                        status=own.status, code="permission_denied", error=own.message,
                    )
                handler_grant = own[0]
                return await peer._dispatch_local_execute(
                    uri, operation, params, handler_grant, bounds, None,
                    resource_targets=resource_targets,
                    included=included,
                    reactive_trigger=reactive_trigger,
                    origin=DispatchOrigin.REQUEST,
                    open_connection_only=open_connection_only,
                )

            for ext_config in state.extensions:
                ctx = ExtensionContext(
                    keypair=peer.keypair,
                    max_scope=ext_config.max_scope,
                    emit_pathway=peer.emit_pathway,
                    execute=extension_execute,
                    peer=peer,
                    constraint_keys_for=peer._declared_constraint_keys,
                )
                ext_config.extension.initialize(ctx)
                peer._extensions.append(ext_config.extension)

        # Register remote peers (TCP or HTTP profile per transport tag).
        # V7 v7.64 §1.4: peer_id_hex is derived locally for identity-form
        # PeerIDs (§1.5 hash_type = 0x00); public_key only required for
        # SHA-256-form PeerIDs.
        for remote in state.remotes:
            if remote.transport == "http":
                peer.register_remote_http(
                    remote.peer_id, remote.address,
                    public_key=remote.public_key,
                )
            else:
                peer.register_remote(
                    remote.peer_id, remote.address,
                    public_key=remote.public_key,
                )

        return peer

    @property
    def peer_id(self) -> str:
        """This peer's ID (Base58 — V7 §1.5 universal-tree-start form)."""
        return self.keypair.peer_id

    @property
    def peer_id_hex(self) -> str:
        """V7 v7.64 §1.4 ``peer_id_hex`` form — lowercase hex of this
        peer's ``system/peer`` content_hash. 66 chars starting with ``00``.
        Used as the path segment for every "peer reference inside a tree"
        surface: ``system/peer/session/{peer_id_hex}``,
        ``system/peer/transport/{peer_id_hex}/...`` etc."""
        return self._get_local_identity_hash().hex()

    def _create_handler_grants(
        self, handler_configs: list[tuple[str, list[Grant] | None]]
    ) -> None:
        """Create and store handler grants per IMPLEMENTATION-SPEC §5.3
        and spec-gap §S1.

        Each handler gets a capability grant stored at
        `system/capability/grants/{pattern}`, signed by the local peer
        (granter = grantee = local identity hash). A separate
        `system/signature` entity is emitted at the §3.5 invariant-pointer
        path `system/signature/{grant_hash}` (v7.74 v0.4 §3.4) so
        dispatch-time validation can verify it (spec-gap §S2).

        Args:
            handler_configs: List of ``(pattern, internal_scope)`` tuples.
                ``internal_scope`` is §6.2's *"the `grants` array is built
                from `requested_scope` (or `internal_scope` when absent)"*.
                It is **not** `max_scope`: that is row 1's ceiling, is
                unsigned, and is read through
                :attr:`HandlerContext.serve_bound` (0.8.3.2).
        """
        from entity_core.capability.grant_signing import (
            build_signed_handler_grant,
            grant_signature_path,
        )
        from entity_core.storage.emit import EmitContext

        ctx = EmitContext.bootstrap()

        # Ensure the local identity entity is in the content store so the
        # granter hash referenced by every grant resolves.
        self._ensure_local_identity_in_store()

        for pattern, internal_scope in handler_configs:
            # ⭐ **S-15: there is NO DEFAULT SELF-GRANT** (revision 14).
            #
            # `grant_scope = requested_scope or internal_scope or []`. A
            # handler that declares nothing gets an **empty** grant — *"every
            # handler, the peer's built-ins included, receives exactly the
            # scope it declares"* — and §6.2's *Default self-grant shape
            # (normative, 0.8.2.3)* paragraph plus its three rationale
            # paragraphs are deleted from the text.
            #
            # ⛔ **What stood here was the confused deputy S-15 names.** The
            # default was any handler, any operation, the whole LOCAL store
            # including the foreign-namespace regions it holds, with `peers`
            # omitted so §5.2 Dimension 4 still bound it to the local peer.
            # An operator granting Alice `system/handler:register` on
            # `app/foo` and nothing else therefore got: Alice registers a
            # handler whose code she wrote, declares no scope, and the peer
            # runs her code over the whole store. *"A grant no one asked for
            # is fail-open."*
            #
            # ⚠ **An empty grant must fail CLOSED at every reader, and that
            # is the part a unit suite does not show.** go deleted this and
            # its unit suite stayed green while 56 gate checks went red: the
            # default had quietly been doing three jobs nobody wrote down —
            # sub-dispatch authority, the **serve bound** of every handler
            # with no `max_scope`, and one handler presenting another's grant
            # as a caller capability. Each built-in now declares what it
            # reaches; see `builder.py`.
            grants = internal_scope if internal_scope else []

            # ⭐ **B-2, as split (proposal B DRAFT 3): a handler the peer
            # installs ITSELF whose grant scope is empty receives NO
            # GRANT.** Revision 14 made it an empty grant; B-2 removes the
            # entity.
            #
            # ⛔ **Our own `SA-PY-90` is why.** With no default self-grant,
            # every built-in that declares nothing minted a grant whose
            # bytes were **identical** to its neighbours' — same empty
            # `grants`, same granter, same grantee — so the entity has one
            # content hash, and **a revocation marker is keyed by hash**.
            # One `revoke` therefore named every no-scope handler on the
            # peer at once. *"An entity that authorizes nothing and exists
            # only to be identical to its neighbours is state without a
            # job."*
            #
            # ⚠ **The absence must admit exactly what the empty grant
            # admitted, or this trades a marker collision for a fail-open.**
            # §6.8 reads it as admitting nothing, and at this seat that
            # holds by construction: `check_path_permission` answers `False`
            # for a non-dict authority, for `{}` and for `{"grants": []}`
            # alike, and `_resolve_handler_grant` returns `(None, None)` for
            # an absent grant — the same refusal with no code, not a
            # bypass. go's own serve-bound check read a *nil* bound as
            # *"none populated"* and applied no ceiling, which is this
            # mistake in the other direction.
            #
            # **F107: `max_scope` does not count as a declaration.** It is
            # the serve bound, unsigned, intersected with the caller's
            # capability, and it never enters the grant — so `system/tree`,
            # which declares `max_scope` alone, gets **no grant** and its
            # serve bound is its `max_scope`. go and M1 had read this two
            # ways and the wire cannot tell; the ruling is go's.
            grant_dicts = [g.to_dict() for g in grants]

            # ⛔ **TWO DECLARATIONS OF ONE FACT, AND THEY DISAGREED.**
            #
            # A handler's grant scope is declared in **two** places here:
            # `entity_core.capability.builtin_scopes` (read above, into
            # `internal_scope`) and the handler's own **manifest**, which
            # `register_handlers` writes into the tree a few lines before
            # this runs. §6.2 says which is canonical — *"the `grants` array
            # is built from `requested_scope` (or `internal_scope` when
            # absent)"*, on the manifest (§3.7) — so the table is the second
            # statement, and the second statement had drifted.
            #
            # `host/filesystem` and `system/signaling` declare an
            # `internal_scope` in their manifests and appear in no table
            # entry, so **the tree said they needed four grants and the
            # install gave them none.** Dispatch then ran them with
            # `{"grants": []}`, so every declared need was unauthorized —
            # silently, because such a handler answers and simply does
            # nothing that needs authority.
            #
            # ⭐ **0.8.3.29's narrowing is what surfaced it**, and that is
            # §6.8's own argument for the narrowing: *"a compiled handler
            # with any grant scope whose grant is absent is refused `403
            # permission_denied` — the refusal is what reports a broken
            # install."* Nothing here was reachable from a unit test; 13
            # integration rows named it the moment the refusal existed.
            #
            # So the manifest is read when the table says nothing, which
            # makes the tree the single source and the disagreement
            # unrepresentable rather than merely fixed.
            # `test_a_declared_grant_scope_has_a_grant.py` holds it.
            if not grant_dicts:
                grant_dicts = self._declared_grant_scope_from_tree(pattern)

            # ⚠ B-2 as DRAFT 4 narrows it: *"An entity-native handler always
            # receives its grant, empty or not"* — its grant is the only
            # evidence its code came through `register` (§6.8 item 1), and
            # dispatch refuses one without. Only a COMPILED own handler with an
            # empty scope goes without.
            if not grant_dicts and not self._handler_is_entity_native(pattern):
                continue

            grant_entity, signature_entity, _ = build_signed_handler_grant(
                self.keypair, grant_dicts,
            )

            grant_path = f"system/capability/grants/{pattern}"
            self.emit_pathway.emit(grant_path, grant_entity, ctx)
            self.emit_pathway.emit(
                grant_signature_path(grant_entity.compute_hash()),
                signature_entity, ctx,
            )
            # -K §5.1, by subject (go's R1): this seat PRESENTS handler
            # grants — network's lifecycle and release-peer dispatches, and
            # compute's evaluation capability — so each is a root this peer
            # would honor if presented, and is recorded.
            self._record_issuance(grant_entity)

    def _bootstrap_peer_authority(
        self,
        owner_identity_hash: bytes | None,
        seed_policy: dict[str, list[Grant]] | None,
    ) -> None:
        """V7 §6.9a peer-authority-bootstrap (F27): materialize the
        principal-level owner capability + any declared seed-policy entries
        as L0 writes.

        The owner cap is a ``system/capability/policy-entry`` written at
        ``system/capability/policy/{owner_identity_hash_hex}`` (v7.64 hex
        form — the local peer always has its own public key, so the
        canonical form is written directly; §6.9a.1). Its grant is full
        authority over ``/{peer_id}/*`` (``create_owner_grant``). The owner
        identity defaults to this peer's own identity (axiom A1); an
        operator override may name a distinct identity.

        Read back at §4.6 authenticate-time by ``_get_grants_for_peer`` →
        ``_read_policy_grants_for`` (the existing v7.62 §8 + v7.64 dual-form
        substrate) when the key-holder operator connects over the wire. For
        in-process peers the entry is the L0 supply of operable authority
        regardless of any wire authenticate (§6.9a in-process clause).

        Per §6.9a.4 this COEXISTS with the per-handler self-grants written
        by ``_create_handler_grants`` — it does not replace or touch them.
        Eager declaration is mandatory (A5 inspectability); the entry is
        always present and queryable via ``tree:get system/capability/policy/``.

        Args:
            owner_identity_hash: Content hash of the owner's ``system/peer``
                identity entity. ``None`` → this peer's own identity (self).
            seed_policy: Optional operator-declared map of policy key
                (identity-hash hex, Base58 PeerID, or the literal
                ``"default"``) → list of grants. Materialized alongside the
                owner entry; a ``"default"`` key supplies the §6.9a default
                entry for un-named identities.
        """
        from entity_core.capability.grant import create_owner_grant
        from entity_core.storage.emit import EmitContext

        ctx = EmitContext.bootstrap()
        self._ensure_local_identity_in_store()

        # Owner entry: the self-owner cap, keyed by the owner identity hash
        # (hex form). Defaults to self per axiom A1.
        owner_hash = owner_identity_hash or self._get_local_identity_hash()
        entries: dict[str, list[Grant]] = {
            owner_hash.hex(): create_owner_grant(self.peer_id),
        }

        # Operator-declared seed-policy entries layer on top. An explicit
        # entry for the owner key overrides the default owner cap.
        if seed_policy:
            for key, grants in seed_policy.items():
                entries[key] = grants

        for key, grants in entries.items():
            entry_entity = Entity(
                type="system/capability/policy-entry",
                data={
                    "peer_pattern": key,
                    "grants": [g.to_dict() for g in grants],
                },
            )
            self.emit_pathway.emit(
                f"system/capability/policy/{key}", entry_entity, ctx,
            )

    def _sweep_stale_connection_entries(self) -> int:
        """Remove every `system/connection` entry. Returns the count — C-2.

        > *"It is written at establishment and removed at close or failure,
        > and it is **never persisted: a peer holds no `system/connection`
        > entry at boot** (a crash is a failure no close runs for)."*

        ⚠ **The parenthesis is the whole reason this exists.** Removal at
        close covers an orderly shutdown; a **crash** runs no close, so a
        peer restarting from a durable tree would come up claiming live
        sessions it does not have — and §3.13's consumers read this entity
        as *"active session state"*. Construction is the only moment this
        peer knows it holds no sessions at all, which is why the sweep is
        here and not on a timer.
        """
        from entity_core.peer.liveness import CONNECTION_PATH_PREFIX
        from entity_core.storage.emit import EmitContext

        stale = list(
            self.entity_tree.list_prefix(
                self.entity_tree.normalize_uri(CONNECTION_PATH_PREFIX),
            ),
        )
        if not stale:
            return 0
        ctx = EmitContext.bootstrap()
        for uri in stale:
            self.emit_pathway.delete(uri, ctx)
        logger.info(
            "[boot] removed %d stale `system/connection` entries — C-2: none "
            "is persisted, and a crash runs no close", len(stale),
        )
        return len(stale)

    def _sweep_expired_issuance_records(self) -> int:
        """Drop the records of roots past ``expires_at + S`` (-K DRAFT 2 §3.2)."""
        from entity_core.capability.issuance import sweep_expired_issuance_records
        from entity_core.capability.temporal import DEFAULT_SKEW_MS

        dropped = sweep_expired_issuance_records(
            self.emit_pathway, now_ms=int(time.time() * 1000), skew_ms=DEFAULT_SKEW_MS,
        )
        if dropped:
            logger.info("[issuance] dropped %d records of expired roots", dropped)
        return dropped

    async def _record_sweep_loop(self) -> None:
        from entity_core.capability.issuance import RECORD_SWEEP_INTERVAL_S

        while True:
            await asyncio.sleep(RECORD_SWEEP_INTERVAL_S)
            try:
                self._sweep_expired_issuance_records()
            except Exception as e:  # noqa: BLE001 — a failed sweep keeps records; the next one retries
                logger.warning("[issuance] record sweep failed: %s", e)

    def _ensure_local_identity_in_store(self) -> None:
        """Persist the local peer's identity entity so its content hash
        resolves at validation time. Idempotent."""
        from entity_core.protocol.auth import create_identity_entity

        identity_entity = create_identity_entity(self.keypair)
        self.content_store.put(identity_entity)
        self._local_identity_hash = identity_entity.compute_hash()

    def _get_handler_grant(self, handler_pattern: str) -> dict[str, Any] | None:
        """The handler's validated own grant, or ``None``.

        The grant alone, for callers that do not need to know *why* a
        refusal happened. :meth:`_resolve_handler_grant` is the same work
        with the §3.3 code attached — see K-38 there.
        """
        grant, _code = self._resolve_handler_grant(handler_pattern)
        return grant

    def _resolve_handler_grant(
        self, handler_pattern: str,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Resolve and validate a handler's grant from the tree.

        Per V7 §6.2 + spec-gap §S2: the grant entity at
        `system/capability/grants/{pattern}` MUST be signed by the local
        peer. Dispatch validates the granter, the signature, and
        temporal bounds. Any failure → caller MUST treat as
        permission_denied (same as §7.1 fail-closed).

        Returns the grant data dict on successful validation, or None
        on missing/invalid grant (rejection).
        """
        from entity_core.capability.grant_signing import (
            GrantValidationError,
            grant_signature_path,
            verify_handler_grant,
        )

        grant_path = f"system/capability/grants/{handler_pattern}"
        full_uri = self.entity_tree.normalize_uri(grant_path)
        hash_str = self.entity_tree.get(full_uri)
        if not hash_str:
            logger.debug("Handler grant missing for %s", handler_pattern)
            return None, None
        grant_entity = self.content_store.get(hash_str)
        if grant_entity is None:
            logger.debug("Handler grant entity not in content store for %s", handler_pattern)
            return None, None

        # v7.74 v0.4 §3.4: signature lives at the §3.5 invariant-pointer
        # path keyed by the grant's own content hash (the trusted tree
        # value, §1.8 — not recomputed), not colocated with the grant.
        sig_uri = self.entity_tree.normalize_uri(grant_signature_path(hash_str))
        sig_hash = self.entity_tree.get(sig_uri)
        signature_entity = self.content_store.get(sig_hash) if sig_hash else None

        granter = grant_entity.data.get("granter")
        granter_identity = (
            self.content_store.get(granter) if isinstance(granter, bytes) else None
        )

        local_identity_hash = self._get_local_identity_hash()

        try:
            verify_handler_grant(
                grant_entity, signature_entity, granter_identity,
                local_identity_hash,
            )
        except GrantValidationError as e:
            logger.warning(
                "Handler grant rejected for %s: %s", handler_pattern, e.message,
            )
            return None, None

        # ⭐ **S-15 rule 3 — dispatch reads the grant's `minted_under`, from
        # durable state, BEFORE the grant's own interval.**
        #
        # > *"It records the presented capability's content hash as
        # > `minted_under`, and whatever reads it — dispatch reading a
        # > handler's grant, a mint reading a policy entry — checks that
        # > link's validity and revocation (S-7, S-8). **Revoking the
        # > caller's token revokes what it minted.**"*
        #
        # ⭐ **The field was `parent` until C-10** (proposal B DRAFT 3,
        # ruled). `parent` is §5.5's chain link and keeps that meaning alone;
        # this link is `minted_under`. **A reader left on the old name reads
        # an absent link**, and an absent link means *"the peer wrote this
        # itself, bounded by what it declares"* — so the rename, missed here,
        # would silently retire rule 3 at the one site that enforces it.
        #
        # This is what makes S-15 more than a scope check: before it, *"a
        # one-hour token leaves a permanent handler, and revoking the token
        # leaves the handler running."*
        #
        # ⭐ **F99 is RULED (revision 15 ruling 2): landed §6.8 stands, so
        # this refusal is `403 permission_denied`.** K-38 is corrected and
        # no core text changed.
        #
        # **Why the parent-link codes are wrong here, said precisely so
        # nobody splits it the other way** (go's own wording): the
        # parent-link codes — `capability_revoked`, `capability_expired` —
        # still apply when the **caller's presented chain** fails (§5.2
        # steps 4–5). `permission_denied` is for the **executing handler's
        # own** grant, when that grant or its `parent` is not valid. The
        # distinction is whose credential failed, and the caller's remedy
        # differs: *re-authenticate with a fresh token* versus *this
        # handler cannot act at all, and nothing you present will change
        # that.*
        #
        # ⚠ **Order still matters, and it is still K-38's.** The parent is
        # checked before the grant's own interval, so the refusal is
        # attributed to the registrant's authority rather than to a grant
        # that is itself perfectly valid. Unresolvable is treated as
        # revoked — a chain whose ancestry cannot be read cannot be shown to
        # be unrevoked (S-7's `is_revoked`, same arm). What the ruling
        # changed is the code, not the sequence.
        #
        # ⚠ **Read from DURABLE state, never from a request view.** The grant
        # is persisted and so is its parent chain (S-10's *"a handler that
        # stores authority for later persists exactly what verifying it later
        # needs"*), and a `minted_under` a caller could satisfy by carrying it
        # is a link that bounds nothing.
        parent = grant_entity.data.get("minted_under")
        if isinstance(parent, bytes) and parent:
            # ⭐ **One predicate, every reader** (core `-F` F6 and F8,
            # :func:`~entity_core.capability.record_lifetime.minted_under_is_live`):
            # still held, EVERY link's revocation, EVERY link's interval
            # (`-41-C` F9), and **not** the root's issuance record (§5.1; `-F`
            # §10.1 strikes it from §6.8 item 5). This site had its own copy,
            # which read the record while the policy-entry reader did not
            # (SA-PY-150): two readings at one peer that no wire row could see.
            # Signatures and linkage are named by content hash and cannot
            # change; they are not re-read.
            from entity_core.capability.record_lifetime import minted_under_is_live

            if not minted_under_is_live(
                parent, self.entity_tree, self.content_store,
                now_ms=int(time.time() * 1000),
            ):
                logger.warning(
                    "Handler grant for %s: the chain it was minted under is "
                    "revoked, not held, or has a link outside its interval "
                    "(S-15 rule 3; F99 `permission_denied`)", handler_pattern,
                )
                return None, "permission_denied"

        return grant_entity.data, None

    def _request_is_unprotected(
        self, data: dict[str, Any], conn_state: PeerConnectionState | None,
    ) -> bool:
        """Must this authored request carry its own `expires_at`? (§4.2a)

        > *"A request whose `author` is the session's peer, **on a session
        > whose binding is secure** (§4.0, C-2), is protected by the channel:
        > it cannot be replayed onto this session or another (P-3), so it
        > needs no `expires_at`. **Every other authored request is
        > *unprotected*:** a **carried** request, one whose `author` is not the
        > session's peer, and **any authored request on a session whose binding
        > is not secure**. An unprotected request MUST carry `expires_at`, and
        > is refused without one, `400 invalid_request`. *The receiver knows
        > its own binding, so this needs no field: a request the channel cannot
        > protect protects itself.*"*

        ⚠ ***Carried* and *unprotected* are TWO WORDS** (DRAFT 3, F111), and
        conflating them is a measured defect: *"one reading refused an author's
        own session grant over `plain`."* **Carried** carries the authority
        rule — a carried request runs under its own capability and nothing
        else. **Unprotected** names only what must carry `expires_at`. A
        request whose `author` is the session's peer runs under that session's
        grant on **every** binding, `plain` included; over a binding that is
        not secure it merely also needs a deadline.

        ⚠ **No session at all counts as unprotected**, which is the
        fail-closed direction: an authored request arriving with no
        authenticated counterpart has nothing whose replay protection could be
        relied on.
        """
        from entity_core.channel import SECURE_BINDINGS
        from entity_core.utils.ecf import normalize_hash

        session = conn_state.session if conn_state is not None else None
        if session is None:
            return True
        # The ONE place the binding is recorded — written by whichever
        # `_establish_*` ran. This read `conn_state.channel`, a duplicate
        # field on `PeerConnectionState` that nothing ever wrote, so it
        # answered `ecs` for every connection and this predicate reported
        # *protected* over `plain`. See the note where that field was.
        channel = conn_state.connect.channel or DEFAULT_CHANNEL
        if channel not in SECURE_BINDINGS:
            return True
        session_peer_hash = session.remote_identity_hash
        if not session_peer_hash:
            return True
        author_hash = normalize_hash(data.get("author"))
        if not author_hash:
            return True
        return bytes(author_hash) != bytes(session_peer_hash)

    def _author_deadline_defect(self, data: dict[str, Any]) -> str | None:
        """§5.2 step 4 — has the author's `expires_at` passed? (§3, M-1)

        ``None`` when the request is still within its author's deadline, or
        carries none. A string is `403 request_expired`.

        ⭐ **Judged by S-8's ONE validity predicate**, which keystone's M-1
        asked for and arch ruled in: *"it is judged by §5.5's one validity
        predicate: the request is expired at or past `expires_at + S`."* S-8
        collapsed **four** expiry inequalities that were all live in this code
        base at once, and *"two verifiers that apply different inequalities to
        the same instant disagree on whether a request is authorized."* S-5's
        request deadline was one of the four, so reaching for
        `temporal_validity` here is not reuse for its own sake — it is the
        rule.

        ⚠ **`S` widens validity at both ends**, so a request *"expired one
        second ago"* is still inside the skew. That is the predicate's
        behaviour for every other temporal bound here, and a request deadline
        that applied a tighter rule than a capability's would make the two
        disagree about the same millisecond.

        ⚠ **A malformed `expires_at` is NOT an expiry.** An unrepresentable
        bound is a structural defect (`400`), and this function reports
        nothing for it: under Python a bignum compares cleanly rather than
        failing to decode, so a *"malformed"* verdict answered as `403
        request_expired` would tell a caller to re-sign a request whose field
        no conformant peer can read.
        """
        expires_at = data.get("expires_at")
        if not isinstance(expires_at, int) or isinstance(expires_at, bool):
            return None

        from entity_core.capability.temporal import temporal_validity

        ok, reason = temporal_validity(
            {"expires_at": expires_at}, int(time.time() * 1000),
        )
        if ok or reason != "expired":
            return None
        return (
            f"the author's deadline has passed: `expires_at` is {expires_at} "
            f"and this verifier's clock is past it by more than its declared "
            f"skew (§3, §5.5's validity predicate). A resend is a new "
            f"request under a new `request_id` (§4.2a)"
        )

    def _unprotected_structure_defect(
        self, data: dict[str, Any], conn_state: PeerConnectionState | None,
    ) -> str | None:
        """§5.2 step 2's structural members, over a non-connect EXECUTE.

        ``None`` when the request's structure is sound. Every return is a
        `400 invalid_request`, and each is judged **without a signature**
        because that is what makes the step the same at every peer.
        """
        expires_at = data.get("expires_at")
        has_expiry = isinstance(expires_at, int) and not isinstance(
            expires_at, bool,
        )

        # `once` left the core at 0.8.3.40 (§4.2b removed): `once: true` is an
        # unknown member and is ignored (§2.10), so it has no structural arm.
        if data.get("author") is None:
            # Unauthored: nothing structural here applies. §5.2's signature
            # step is what an absent author fails (C-14).
            return None

        if self._request_is_unprotected(data, conn_state) and not has_expiry:
            return (
                "an unprotected request carries `expires_at` (§4.2a): this "
                "request's author is not this session's peer, or the session's "
                "binding is not secure, so the channel cannot bound its "
                "replay and the request must bound its own — a request the "
                "channel cannot protect protects itself"
            )
        return None

    def _handler_is_entity_native(self, handler_pattern: str) -> bool:
        """Does the stored handler at this pattern run code from the tree?

        **B-2's discriminator, as DRAFT 4 narrows it (`SA-PY-92`): the
        presence of `expression_path` on the stored `system/handler`.**

        > *"What decides which case applies is recorded in the stored
        > handler, namely whether it has `expression_path`. Who installed the
        > handler is not recorded, and is not the test."*

        ⚠ **Read from the TREE, never from the in-memory registry.** The
        question is what the peer's durable state says this handler *is*, and
        the registry is a process-lifetime binding — a handler written into
        the tree by a party with write authority appears in no registry at
        all, and that is precisely the party this discriminator exists to
        catch. An absent or unreadable handler entity answers ``False``: with
        nothing to dispatch there is no code to install, and the dispatch path
        refuses it for its own reasons.
        """
        h = self.entity_tree.get(self.entity_tree.normalize_uri(handler_pattern))
        if not h:
            return False
        entity = self.content_store.get(h)
        if entity is None or entity.type != "system/handler":
            return False
        return entity.data.get("expression_path") is not None

    def _declared_grant_scope_from_tree(
        self, handler_pattern: str,
    ) -> list[dict[str, Any]]:
        """The grant scope the stored handler declares, as §6.2 reads it.

        *"The `grants` array is built from `requested_scope` (or
        `internal_scope` when absent)"* (§6.2, §3.7). Returns ``[]`` when the
        handler declares neither, which is the no-grant case (B-2).

        ⚠ **`max_scope` is deliberately not consulted** — F107: it is the
        serve bound, unsigned, and it never enters the grant.
        """
        h = self.entity_tree.get(self.entity_tree.normalize_uri(handler_pattern))
        if not h:
            return []
        entity = self.content_store.get(h)
        if entity is None or entity.type != "system/handler":
            return []
        for member in ("requested_scope", "internal_scope"):
            declared = entity.data.get(member)
            if isinstance(declared, (list, tuple)) and len(declared) > 0:
                return [dict(g) for g in declared if isinstance(g, dict)]
        return []

    def _handler_is_installed(self, handler_pattern: str) -> bool:
        """A handler §6.8's grant validation reads: a grant entity is bound at
        its grant path, which `register` always writes (§6.2, empty or not).
        Such a handler with no body is §6.1's *No runnable body* at its own
        pattern, and is never served by a shorter-prefix fallback
        (:meth:`_resolve_handler`). Read from the tree.

        **A declared grant scope with NO grant counts too** (§6.8 item 1: such
        a handler is a broken install, `403 permission_denied`; go `-13-e` §2
        item 2). It did not, because this peer wrote a manifest for every
        standard handler, `system/signaling` included, whether or not it ran
        it, and the catch-all then served that slot `501`. ``build`` no longer
        writes a scope-declaring manifest for a handler it does not run; see
        ``test_no_built_in_manifest_loses_its_wildcard_body``."""
        tree = self.entity_tree
        grant_uri = tree.normalize_uri(f"system/capability/grants/{handler_pattern}")
        return bool(tree.get(grant_uri)) or self._handler_declares_grant_scope(handler_pattern)

    def _handler_declares_grant_scope(self, handler_pattern: str) -> bool:
        """Does the stored handler declare a non-empty **grant** scope?

        §6.8 item 1 (0.8.3.29): dispatch with no grant is only for a handler
        *"whose `requested_scope` and `internal_scope` are each absent or
        empty."* Anything else with an absent grant is a broken install and
        is refused.

        ⚠ **`max_scope` is NOT a declaration, and that is F107's ruling.**
        It is the **serve bound**: unsigned, intersected with the caller's
        own capability, and it never enters the grant. So `system/tree`,
        which declares `max_scope` alone, declares no grant scope — and
        under the opposite reading every built-in in this peer would be
        refused, because none of them has a grant. go and M1 had read this
        two ways and the wire cannot tell them apart; the ruling is go's.

        Read from the **tree**, never from the in-memory registry — see
        :meth:`_handler_is_entity_native` for why. An absent or unreadable
        handler entity answers ``False``: with nothing stored there is no
        declaration to honour, and the dispatch path refuses it for its own
        reasons.
        """
        h = self.entity_tree.get(self.entity_tree.normalize_uri(handler_pattern))
        if not h:
            return False
        entity = self.content_store.get(h)
        if entity is None or entity.type != "system/handler":
            return False
        for member in ("requested_scope", "internal_scope"):
            declared = entity.data.get(member)
            if isinstance(declared, (list, tuple)) and len(declared) > 0:
                return True
        return False

    def _get_local_identity_hash(self) -> bytes:
        """Cached hash of the local peer's identity entity."""
        cached = getattr(self, "_local_identity_hash", None)
        if cached is not None:
            return cached
        from entity_core.protocol.auth import create_identity_entity

        identity = create_identity_entity(self.keypair)
        self._local_identity_hash = identity.compute_hash()
        return self._local_identity_hash

    def _resolve_handler(self, path: str):
        """Resolve a handler for `path` (V7 §6.6).

        Per spec: the tree is the source of truth. Resolution order:
          1. Tree walk — find longest-prefix `system/handler` entity. The
             tree carries the canonical handler entity for every registered
             handler, so this is the authoritative match.
          2. Look up the bound function in the in-memory registry by the
             tree-walked pattern. Compiled handlers (PeerBuilder) bind here.
          3. If no compiled function but the tree entity has
             `expression_path`: synthesize an entity-native wrapper.
          4. Tree walk failed → fall back to in-memory pattern matching for
             wildcard catchall handlers (`*`, `system/*`) which Python
             implements as in-memory-only conveniences.

        Returns a `RegisteredHandler` (possibly synthesized) or None.
        """
        from entity_core.handlers.registry import RegisteredHandler

        walked = self._tree_walk_resolve(path)
        if walked is not None:
            handler_entity, pattern = walked
            bound = self.handlers.find_exact(pattern)
            if bound is not None:
                return bound
            handler_fn = self._handler_for_tree_entity(handler_entity, pattern)
            if handler_fn is not None:
                # ⛔ The manifest's `max_scope` rides along: it is §6.3
                # `serve_bound`'s declared half, read off this object by
                # `_serve_bound_grants`. Dropped, every handler registered
                # over the wire was ceilinged by its grant on its caller's
                # behalf whatever it declared (core -C rows 65/70; go -21-q
                # G-21q-1, `test_c_row_70_caller_behalf_serve_bound_on_the_wire`).
                return RegisteredHandler(
                    pattern=pattern,
                    priority=0,
                    handler=handler_fn,
                    name=f"tree-walked:{pattern}",
                    max_scope=handler_entity.data.get("max_scope"),
                )
            # Tree has a manifest and nothing can be bound to it. This IS a
            # resolved handler (§6.6's walk found it), so resolution stops
            # here — §6.1/0.8.3.6's `501 unsupported_operation`, answered by
            # `_resolve_for_dispatch` after `check_permission`.
            #
            # It used to fall through to the registry lookup, which could
            # reach a SHORTER-PREFIX wildcard handler: a different handler
            # then served the request under this one's pattern. Where no
            # wildcard matched, the answer was `404 handler_not_found` —
            # denying the handler's existence while its manifest sits in the
            # tree, which is also the §6.5 existence question answered the
            # wrong way round.
            # **The fall-through stays, and it is load-bearing.** A
            # shorter-prefix registered handler is a runnable body: this peer
            # registers `system/*` and `*`, and the tree carries a
            # `system/handler` manifest at `system/compute`, `system/type`
            # and others whose implementation is the wildcard. Stopping here
            # answered 501 for forty live rows, which is the measurement that
            # scoped this rule: *"no runnable body"* means nothing runnable
            # resolves at all, not *"no body bound at this exact pattern"*.
            #
            # ⛔ **But never for a handler that holds a grant** (conformance
            # finding 7: `CORE-MINTED-UNDER-REVOKED-REGISTER-1` arm n,
            # `CORE-EXISTENCE-LEVEL2-1` arm pd). That is an INSTALLED handler
            # — `register` wrote its grant — not a manifest whose
            # implementation is a wildcard, and §6.8 *Dispatch-time grant
            # validation* is about ITS grant: *"A grant carrying
            # `minted_under` is checked …: the capability it names is valid
            # and unrevoked"*, and *"A grant that is present and fails any
            # check is refused 403 `permission_denied`"*. The fallback served
            # it under the fallback's own pattern, so its grant was never read
            # and the fallback's `501` for an operation it lacks came first,
            # where §6.1 orders *No runnable body* after *"the handler-grant
            # validation (§6.5)"*.
            fallback = (
                None if self._handler_is_installed(pattern)
                else self.handlers.find_handler_info(path)
            )
            if fallback is not None:
                return fallback
            # Nothing runnable anywhere, and §6.6's walk DID resolve a
            # manifest. §6.1/§3.3's 501 row (0.8.3.6): a resolved handler
            # with no runnable body is `501 unsupported_operation`, after
            # `check_permission` — never `404`, which denies the handler
            # exists while its manifest sits in the tree.
            logger.debug(
                "Tree-walked handler at %s has no runnable body and no "
                "fallback (no compiled binding, no expression_path) -> 501",
                pattern,
            )
            return RegisteredHandler(
                pattern=pattern,
                priority=0,
                handler=_no_runnable_body,
                name=f"no-body:{pattern}",
            )

        return self.handlers.find_handler_info(path)

    def _tree_walk_resolve(self, path: str):
        """V7 §6.6 tree walk. Walks path segments backward, returns the
        longest-prefix `system/handler` entity (NOT `system/handler/interface`
        — those are discovery-index entries, not dispatch targets)."""
        from entity_core.utils.path import extract_handler_path

        handler_relative = extract_handler_path(path)
        if not handler_relative:
            return None
        segments = [s for s in handler_relative.split("/") if s]
        while segments:
            prefix = "/".join(segments)
            h = self.entity_tree.get(prefix)
            if h is not None:
                entity = self.content_store.get(h)
                if entity is not None and entity.type == "system/handler":
                    return entity, prefix
            segments = segments[:-1]
        return None

    def _handler_for_tree_entity(self, handler_entity: Entity, pattern: str):
        """Build a callable handler for a tree-resolved handler entity.

        - Entity-native (`expression_path` set) → wrapper from a registered
          extension that provides `make_entity_native_handler` (the compute
          extension). The wrapper enforces V7 §7.1 fail-closed grant checks at
          dispatch time. Resolved by capability (duck-typed) rather than by
          importing the concrete extension class, so the core dispatch runtime
          carries no dependency on the handlers package.
        - Otherwise → no implementation bound; return None so dispatch
          can respond 501.
        """
        expression_path = handler_entity.data.get("expression_path")
        if expression_path is not None:
            for ext in self._extensions:
                make_native = getattr(ext, "make_entity_native_handler", None)
                if callable(make_native):
                    return make_native(expression_path)
            logger.warning(
                "Tree-walked handler at %s has expression_path but no "
                "entity-native handler factory (compute extension) is "
                "registered on this peer",
                pattern,
            )
            return None

        # No expression_path and not in in-memory registry → no implementation.
        logger.debug(
            "Tree-walked handler at %s has no expression_path and no "
            "in-memory binding — returning 501",
            pattern,
        )
        return None

    async def ensure_connected(
        self, peer_id: str, *, open_connection_only: bool = False,
    ) -> None:
        """Connect-if-needed seam (EXTENSION-NETWORK §4.1 step 1).

        Reuses the pooled outbound binding when one exists, else resolves
        the peer's transport profiles, dials, and handshakes. The establish
        path writes the §3.13 ``connected`` status and starts the §5.4
        keepalive loop — callers (the network handler's reconnect graph)
        double-build nothing (§A4). Raises ``ConnectionError`` when no
        profile connects.

        This is the impl-internal reconnect target the §4.1 graph uses
        instead of the pseudocode's ``system/protocol/connect hello``
        (which is the responder-side handshake op and cannot dial — Go
        spec-issue 4, converged on cohort-wide).

        ``open_connection_only`` (SDK open-only S1): connected already, by a
        pooled session or one the peer opened to us, or
        :class:`NoOpenConnectionError` — nothing is dialed.
        """
        if open_connection_only:
            if (
                self._remote_pool.open_connection(peer_id) is None
                and self._inbound_for_reentry(peer_id) is None
            ):
                raise NoOpenConnectionError(peer_id)
            return
        await self._remote_pool.get_connection(peer_id)

    def evict_remote_connection(self, peer_id: str, *, drain: bool = False) -> bool:
        """Evict the pooled outbound connection to ``peer_id``, if any.

        Cancels its keepalive loop; the next dispatch re-dials. Returns
        whether an eviction happened. Liveness writes are the caller's
        concern — this is the bare pool seam (§4.2/§4.4 close paths write
        their own terminal transitions).

        ``drain``: close it by core §4.0's two phases (`Connection.drain`),
        in the background — what the other end sent and we admitted is
        answered first. NETWORK `close` is the caller that wants it.
        """
        return self._remote_pool.remove_connection(peer_id, drain=drain)

    def is_connected(self, peer_id: str) -> bool:
        """Whether an outbound connection to ``peer_id`` is currently pooled."""
        return peer_id in self._remote_pool._connections

    def register_remote(
        self,
        peer_id: str,
        address: str,
        *,
        public_key: bytes | None = None,
        profile_id: str = "primary",
        priority: int | None = None,
        channel: str | None = None,
    ) -> None:
        """Register a remote peer's TCP transport profile.

        Writes a `system/peer/transport/tcp` profile entity to
        `system/peer/transport/{peer_id_hex}/{profile_id}` (V7 v7.64 §1.4 —
        hex of the remote peer's ``system/peer`` content_hash) per
        EXTENSION-NETWORK §6.5.1 + §6.5.1a (v1.4 Amendment 2 D1, v1.5
        path-encoding alignment).

        ``public_key`` is OPTIONAL for identity-multihash form PeerIDs
        (V7 v7.64 §1.5 ``hash_type = 0x00``): the key is decodable from
        the Base58 PeerID directly. Required only for SHA-256-form
        PeerIDs (legacy/privacy choice; key bytes can't be recovered
        from Base58 alone).

        ``channel`` is §3.13's ``system/transport.channel`` — the binding
        this address names (§4.0a). ``None`` omits the field, which is how
        ``ecs`` is spelled: *"absent means `ecs`, so an address published
        without it keeps its meaning, and giving up confidentiality is a
        choice made by writing `"plain"`."* It is a parameter here because
        the READ side grew it first (S-26) and a field only one side can
        express leaves an operator reaching past this API to a raw tree
        put — which is where protocol knowledge escapes into callers.
        """
        self._publish_tcp_profile(
            peer_id, address,
            public_key=public_key, profile_id=profile_id, priority=priority,
            channel=channel,
        )

    def _publish_tcp_profile(
        self,
        peer_id: str,
        address: str,
        *,
        public_key: bytes | None = None,
        profile_id: str,
        priority: int | None = None,
        channel: str | None = None,
    ) -> None:
        """Emit a TCP profile entity at the §6.5.1 path
        (``system/peer/transport/{peer_id_hex}/{profile_id}`` per V7 v7.64 §1.4)."""
        import time

        from entity_core.protocol.auth import compute_peer_identity_hash
        from entity_core.protocol.transport_ops import EXECUTE

        data: dict[str, Any] = {
            "peer_id": peer_id,
            "transport_type": "tcp",
            "endpoint": {"url": f"tcp://{address}"},
            "supported_ops": [EXECUTE],
            "freshness": "live",
            "nonce_required": True,
            "cap_flow": "both",
            "advertised_at": int(time.time() * 1000),
        }
        # Q1 (PROPOSAL §8.9): optional uint priority; omit when None per
        # `omitempty`. Selection defaults handled by the consumer
        # (primary→0, others→100) so absence is meaningful.
        if priority is not None:
            data["priority"] = priority
        # §4.0a / §3.13: omitted means `ecs`. Writing `"ecs"` explicitly
        # would be a second spelling of the default on the wire, and §1.8
        # preserves what we write — so the absent form is the only one
        # authored for the floor.
        if channel is not None:
            data["channel"] = channel
        entity = Entity(type="system/peer/transport/tcp", data=data)
        ctx = EmitContext.bootstrap()
        peer_id_hex = compute_peer_identity_hash(peer_id, public_key).hex()
        self.emit_pathway.emit(
            f"system/peer/transport/{peer_id_hex}/{profile_id}", entity, ctx
        )

    def register_remote_http(
        self,
        peer_id: str,
        url: str,
        *,
        public_key: bytes | None = None,
        profile_id: str = "primary-http",
        priority: int | None = None,
    ) -> None:
        """Register a remote peer's HTTP transport profile (Chunk D).

        Writes a ``system/peer/transport/http`` profile entity at
        ``system/peer/transport/{peer_id_hex}/{profile_id}`` per §6.5.1 + D1
        (V7 v7.64 §1.4 / EXTENSION-NETWORK v1.5 path-encoding alignment).
        Mirrors ``register_remote`` (which is TCP) — the consumer-side
        selector treats `tcp` and `http` profiles as parallel transports;
        an operator/dispatcher policy picks which to dial when both are
        published for the same peer.

        Args:
            peer_id: The remote peer's Base58 ID (body field).
            url: Live HTTP endpoint URL (e.g., ``https://api.example.com/entity``
                or ``http://127.0.0.1:8080/entity`` for dev). Must use
                ``http://`` or ``https://`` scheme per D4.
            public_key: The remote peer's raw 32-byte Ed25519 public key
                (used to derive the ``peer_id_hex`` path segment).
            profile_id: Per-peer-unique profile identifier (D1). Defaults
                to ``primary-http`` — kept distinct from ``primary`` so a
                peer can publish both ``tcp`` (primary) and ``http``
                (primary-http) profiles without colliding.
        """
        self._publish_http_profile(
            peer_id, url,
            public_key=public_key, profile_id=profile_id, priority=priority,
        )

    def _publish_http_profile(
        self,
        peer_id: str,
        url: str,
        *,
        public_key: bytes | None = None,
        profile_id: str,
        priority: int | None = None,
    ) -> None:
        """Emit an HTTP profile entity at the §6.5.1 path
        (``system/peer/transport/{peer_id_hex}/{profile_id}`` per V7 v7.64 §1.4)."""
        import time

        from entity_core.protocol.auth import compute_peer_identity_hash
        from entity_core.protocol.transport_ops import EXECUTE

        if not (url.startswith("http://") or url.startswith("https://")):
            raise ValueError(
                f"http endpoint url must use http:// or https:// scheme: {url}"
            )
        data: dict[str, Any] = {
            "peer_id": peer_id,
            "transport_type": "http",
            "endpoint": {"url": url},
            "supported_ops": [EXECUTE],
            "freshness": "live",
            "nonce_required": True,
            "cap_flow": "both",
            "advertised_at": int(time.time() * 1000),
        }
        if priority is not None:
            data["priority"] = priority
        entity = Entity(type="system/peer/transport/http", data=data)
        ctx = EmitContext.bootstrap()
        peer_id_hex = compute_peer_identity_hash(peer_id, public_key).hex()
        self.emit_pathway.emit(
            f"system/peer/transport/{peer_id_hex}/{profile_id}", entity, ctx
        )

    def _publish_websocket_profile(
        self,
        peer_id: str,
        url: str,
        *,
        public_key: bytes | None = None,
        profile_id: str,
        priority: int | None = None,
        channel: str | None = None,
    ) -> None:
        """Emit a `websocket` profile — `EXTENSION-NETWORK` §6.5.2b.

        At `system/peer/transport/{peer_id_hex}/{profile_id}`, which is
        post-`0.8.3.30` B §3a item 2: *"`{peer_id_hex}` is the hex of the
        identity entity's content hash (§3.5). All three reference builds write
        that form."* §6.5.1a's `{peer_id}` is corrected to it as wording.

        ⚠ **`channel` is OMITTED for `ecs`, not written.** §6.5.1 makes it
        OPTIONAL with *"absent means `ecs`"*, so writing it would be a member
        the floor does not need and a second place for the binding to drift
        from what the listener actually speaks.

        ⚠ **And the TLS of a `wss://` URL is the TRANSPORT'S, not a channel
        binding** (§6.5.2b, v1.18): `ecs` over `wss://` is the browser's floor,
        and no property of the session rests on the outer TLS.
        """
        import time

        from entity_core.protocol.auth import compute_peer_identity_hash
        from entity_core.protocol.transport_ops import EXECUTE

        if not (url.startswith("ws://") or url.startswith("wss://")):
            raise ValueError(
                f"websocket endpoint url must use ws:// or wss:// scheme: {url}"
            )
        data: dict[str, Any] = {
            "peer_id": peer_id,
            "transport_type": "websocket",
            "endpoint": {"url": url},
            "supported_ops": [EXECUTE],
            "freshness": "live",
            "nonce_required": True,
            "cap_flow": "both",
            "advertised_at": int(time.time() * 1000),
        }
        if priority is not None:
            data["priority"] = priority
        if channel is not None:
            data["channel"] = channel
        entity = Entity(type="system/peer/transport/websocket", data=data)
        ctx = EmitContext.bootstrap()
        peer_id_hex = compute_peer_identity_hash(peer_id, public_key).hex()
        self.emit_pathway.emit(
            f"system/peer/transport/{peer_id_hex}/{profile_id}", entity, ctx
        )

    def _publish_http_poll_profile(
        self,
        peer_id: str,
        base_url: str,
        *,
        public_key: bytes | None = None,
        profile_id: str,
        tree_leaf_suffix: str = ".bin",
        priority: int | None = None,
    ) -> None:
        """Emit an http-poll profile entity at the §6.5.1 path (Chunk E E.2).

        Per CHUNK-E-IMPL-PLAN §5 E.2: the serving listener self-publishes a
        ``system/peer/transport/http-poll`` profile so peers (and the cohort
        validate-peer harness) can discover it via the standard transport
        resolver. supported_ops covers what the route answers for — CONTENT_GET
        (E.3 v1) + TREE_GET. MANIFEST_GET is reserved (§7 — pending
        EXTENSION-MANIFEST §4) and stays off `supported_ops` until then.

        Endpoint shape: the §6.5.3 / cross-impl rich `system/substitute/endpoint`
        (prefix-based), NOT the single-`{url}` shape the live `http`/`tcp`
        profiles carry (cross-impl matrix F3). The prefixes point
        at this peer's live GET routes:
          - ``tree_url_prefix``     = ``{base_url}`` (the §6.4 ``{prefix}/{X}/…``
                                      root; ``{X}`` is a peer-id or the reserved
                                      ``content`` / ``manifest`` word)
          - ``content_url_prefix``  = ``{base_url}/content`` (the flat
                                      ``/content/{hex33}`` route — would be the
                                      §6.4 default, emitted explicitly so a
                                      strict decoder needs no derivation)
          - ``content_layout``      = ``"flat"`` (the route is ``/content/{hash}``;
                                      no shard directories)
          - ``tree_leaf_suffix``    = the server's leaf suffix (default ``.bin``)

        ``freshness`` = ``"live"`` (this is the live serving mode, §6.5.6) and
        ``cap_flow`` = ``"egress"`` (the GET-class fetch/serving face). Both
        are within the ratified §6.5.1 enums — ``freshness ∈ {live, async,
        static-immutable+signed-pointer}``, ``cap_flow ∈ {egress, ingress,
        both}`` — per RULING-CYCLE-CLOSEOUT-0.3 R3 (which retired the
        pre-ruling ``cap_flow: "none"``). The two are orthogonal axes:
        ``freshness`` is the connection-liveness model (live vs static
        snapshot), ``cap_flow`` is the fetch direction; a live serving peer is
        still ``egress`` (it serves out, consumers fetch). There is no separate
        "live-poll" type — the same profile type carries either freshness.
        """
        import time

        from entity_core.protocol.auth import compute_peer_identity_hash

        if not (base_url.startswith("http://") or base_url.startswith("https://")):
            raise ValueError(
                "http-poll endpoint url must use http:// or https:// scheme: "
                f"{base_url}"
            )
        base = base_url.rstrip("/")
        data: dict[str, Any] = {
            "peer_id": peer_id,
            "transport_type": "http-poll",
            "endpoint": {
                "tree_url_prefix": base,
                "content_url_prefix": base + "/content",
                "content_layout": "flat",
                "tree_leaf_suffix": tree_leaf_suffix,
            },
            "supported_ops": ["CONTENT_GET", "TREE_GET"],
            # freshness "live" = live serving mode (§6.5.6); in the ratified
            # §6.5.1 enum {live, async, static-immutable+signed-pointer}.
            "freshness": "live",
            # Poll routes are uncapability-gated by nature (arch ruling
            # §1.1 Axis 1) — hash-knowledge IS the read authority. The
            # serving scope predicate is the lever (§1.2 Axis 2).
            "nonce_required": False,
            # cap_flow "egress" — the GET-class fetch/serving face: the
            # provider serves, consumers fetch (RULING-CYCLE-CLOSEOUT-0.3 R3;
            # §6.5.3 static example, L921). Ratified enum is {egress, ingress,
            # both} — the pre-ruling "none" was outside it. The egress/etc.
            # axis is the fetch direction, orthogonal to the freshness axis.
            "cap_flow": "egress",
            "advertised_at": int(time.time() * 1000),
        }
        if priority is not None:
            data["priority"] = priority
        entity = Entity(type="system/peer/transport/http-poll", data=data)
        ctx = EmitContext.bootstrap()
        peer_id_hex = compute_peer_identity_hash(peer_id, public_key).hex()
        self.emit_pathway.emit(
            f"system/peer/transport/{peer_id_hex}/{profile_id}", entity, ctx
        )

    def publish_root(self, root_hash: bytes | None = None) -> Entity:
        """Mint + bind a signed ``system/peer/published-root`` (Phase P / C1).

        ``root_hash`` lets a caller supply an already-computed trie root.
        `PublishedRootRepublisher` maintains one incrementally, because the
        default full rebuild is O(bindings) *and* persists an intermediate
        node at every insertion step — fine once at startup, ruinous per
        root change (measured: 300 writes → 22 s and 200 880 stored
        entities, against 0.01 s and 1 508 with no republishing).

        The producer half of `PROPOSAL-PEER-MANIFEST-STATIC-HANDSHAKE.md`
        §4. Computes the CHAMP trie root over this peer's current bindings,
        mints a signed ``system/peer/published-root`` pointing at it, and
        binds:
          - the root at ``system/peer/published-root`` (served by
            ``MANIFEST_GET``), and
          - its signature at ``system/signature/{hex(pr_hash)}`` (the V7
            §989 invariant pointer, so a cold http-poll consumer can
            target-match it without round-tripping the publisher).

        Re-publishing after the tree changes advances ``seq`` monotonically
        and links ``predecessor`` to the prior root (rollback defence +
        chain audit, per snapshot-manifest §3-RES.4). The trie root is
        computed *before* the published-root binding is added, so the root
        anchors the tree state at publish time and never tries to commit to
        itself.

        Returns the published-root entity.
        """
        import time

        from entity_core.peer.published_root import (
            PUBLISHED_ROOT_TYPE,
            PublishedRootError,
            build_published_root,
        )
        from entity_core.storage.trie import build_trie

        if root_hash is None:
            # The tracked-root set, left out by path on this road and the
            # republisher's alike (`entity_core.storage.summary_set`).
            from entity_core.storage.summary_set import summary_excludes

            bindings = sorted(
                (uri, h) for uri, h in self.entity_tree.all_bindings()
                if not summary_excludes(uri, h, self.content_store)
            )
            root_hash = build_trie(bindings, self.content_store)

        # Monotonic seq + predecessor chain from the prior published-root
        # **this peer published** — never from whatever is bound at the path.
        #
        # ⛔ **It read the binding** (arch `-24-c` §2, go `f273392f`): who may
        # write `system/peer/published-root` is whoever the grant says, and a
        # principal holding `put` there chose the `seq` this peer signed next
        # and put a hash of its choosing into the signed predecessor chain.
        # *A peer signs, serves under closure, or builds on as its own root
        # only a root it computed.*
        prev_seq = -1
        predecessor: bytes | None = None
        prev = self._last_published_root
        if prev is not None and prev.type == PUBLISHED_ROOT_TYPE:
            prior_seq = prev.data.get("seq")
            if isinstance(prior_seq, int):
                prev_seq = prior_seq
            predecessor = prev.compute_hash()
        seq = prev_seq + 1

        pr_entity, sig_entity = build_published_root(
            self.keypair,
            root_hash,
            seq,
            int(time.time() * 1000),
            predecessor=predecessor,
        )
        # Self-tag both writes so `PublishedRootRepublisher` can tell its own
        # bindings from an operator's. Without the tag the publisher's two
        # emits look like ordinary root changes, re-fire the hook, and the
        # seq counter runs away with no external traffic at all (Go measured
        # ~55/s before they added the same guard) — and each spin invalidates
        # the served closure before any consumer's CONTENT_GET can complete.
        ctx = EmitContext(
            source="bootstrap", handler_pattern=PUBLISHER_HANDLER_PATTERN
        )
        # ORDER IS LOAD-BEARING: the signature is bound BEFORE the head.
        #
        # A consumer's verify cycle is two fetches — MANIFEST_GET hands it the
        # head, then it fetches that head's signature and MUST verify before
        # walking (§1.1). Publishing the head first opens a window in which the
        # head this peer is already serving has no signature bound yet, so the
        # consumer 404s on a root that was never invalid. Binding the signature
        # first makes the pair consistent at every instant a consumer can
        # observe: any head that is visible is already verifiable.
        #
        # `published_root_signature_path` keys on the pr entity's own content
        # hash, which is fixed before either emit, so the signature has
        # somewhere to go before the head exists — the two writes have no
        # ordering dependency in the other direction.
        #
        # `entity-core-go` reached the same ordering (`ext/httplive/
        # closure_scope.go`: "the publisher now binds the signature before the
        # head to close the window"), and keeps a bounded recent-signature ring
        # as the second line of defence. This peer keeps both halves too — see
        # `LivePublishedRootScope._ANCHOR_RETENTION`. The ordering closes the
        # window at the publisher; retention covers the consumer that was
        # already mid-cycle when the head moved. Neither subsumes the other.
        # ⭐ **And the signature goes through `keep`, which is what forced the
        # retention below** (companion item 25 `[MUST]`: TREE §3.3a's publisher
        # is one of the *kept already* sites that must now keep through
        # `system/signature:keep`).
        #
        # `keep` refuses a target that is not held — and the published-root is
        # not bound yet, deliberately, per the ordering above. So the order
        # needs a retention rather than a reordering: retain the root, keep the
        # signature, bind the root, release. That is exactly the shape the
        # reference implementation has asked arch to word into item 25: *"keep
        # the publisher's signature before the head binds … retain the
        # statement until its binding holds it, then release."*
        from entity_core.protocol.signature_binding import keep_signature
        from entity_core.storage.retention import Effect

        pr_hash = pr_entity.compute_hash()
        if not self.content_store.has(pr_hash):
            self.content_store.put(pr_entity)
        spanning = Effect("published-root-publish", "system/peer/published-root")
        self.emit_pathway.retentions.retain(pr_hash, spanning)
        try:
            from entity_core.protocol.auth import create_identity_entity

            identity = create_identity_entity(self.keypair)
            outcome = keep_signature(
                sig_entity,
                dict(identity.data or {}),
                self.emit_pathway.entity_tree,
                self.content_store,
                is_held=self.emit_pathway.is_held,
            )
            if not outcome.ok:
                raise PublishedRootError(
                    "invalid_published_root",
                    f"the published-root's own signature was not kept: "
                    f"{outcome.detail} ({outcome.code})",
                )
            self.emit_pathway.emit("system/peer/published-root", pr_entity, ctx)
        finally:
            self.emit_pathway.retentions.release(spanning)
        self._last_published_root = pr_entity
        return pr_entity

    def own_published_root(self) -> Entity | None:
        """The published-root this peer last bound, while the path still binds
        it; ``None`` otherwise.

        A binding at `system/peer/published-root` that this peer did not write
        is data from whoever wrote it (arch `-24-c` §2), so every consumer that
        signs, serves or builds on the peer's own root asks this rather than
        the tree.
        """
        last = self._last_published_root
        if last is None:
            return None
        bound = self.entity_tree.get("system/peer/published-root")
        if bound is None or bytes(bound) != bytes(last.compute_hash()):
            return None
        return last

    def enable_root_republish(self) -> PublishedRootRepublisher:
        """Republish the signed root on **every** tree-root change (§4).

        `PROPOSAL-PEER-MANIFEST` §4: the peer mints a signed
        ``system/peer/published-root`` *on every tree-root change*. Without
        this the root is minted once at startup, `seq` stays 0, no
        `predecessor` chain forms, and — under the §6.5.6 Amendment 10
        timing ruling — the served closure is frozen at boot, so every
        entity written afterwards is permanently unservable.

        Idempotent: calling twice installs one republisher.
        """
        if self._root_republisher is None:
            self._root_republisher = PublishedRootRepublisher(self)
            self.emit_pathway._add_internal_hook(
                self._root_republisher,
                pattern=None,
                name=PUBLISHER_HANDLER_PATTERN,
            )
        return self._root_republisher

    async def start_http(
        self,
        host: str = "127.0.0.1",
        port: int = 8080,
        *,
        base_url: str | None = None,
        url_path: str = "/entity",
        poll_prefix: str | None = None,
        scope_predicate: ScopePredicate | None = None,  # noqa: F821
        poll_base_url: str | None = None,
    ) -> HttpServer:  # noqa: F821 (forward ref to avoid top-level import)
        """Bind a live HTTP listener (Chunk D — POST EXECUTE / EXECUTE-RESPONSE).

        Self-publishes a ``system/peer/transport/http`` profile entity at
        the §6.5.1 path under profile-id ``primary-http`` (D1 SHOULD)
        unless an operator-provided profile already exists. The server
        may be operated alongside ``start()`` (the TCP listener) on the
        same peer — they share dispatch state.

        Chunk E (Posture 2): pass ``poll_prefix`` + ``scope_predicate`` to
        also serve GET poll routes on the SAME listener. Use
        ``start_http_poll()`` for Posture 1 (isolated port).

        Args:
            host: Bind address.
            port: Bind port.
            base_url: Public URL prefix to advertise in the live profile.
            url_path: Live POST path. Default ``/entity``.
            poll_prefix: Optional — mount poll routes under this prefix
                on the same listener. Default ``/poll`` per cohort plan §3
                when passed without an explicit value at the CLI.
            scope_predicate: Required iff ``poll_prefix`` is set.
            poll_base_url: Public URL advertised in the http-poll profile.

        Returns:
            The bound HttpServer (for ``await server.stop()`` on teardown).
        """
        from entity_core.peer.http_server import HttpServer

        http_server = HttpServer(
            self,
            base_url=base_url,
            url_path=url_path,
            poll_prefix=poll_prefix,
            scope_predicate=scope_predicate,
            poll_base_url=poll_base_url,
        )
        await http_server.start(host, port)
        if not hasattr(self, "_http_servers"):
            self._http_servers: list[HttpServer] = []
        self._http_servers.append(http_server)
        return http_server

    async def start_websocket(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        *,
        advertised_url: str | None = None,
        profile_id: str = "primary-websocket",
        url_path: str = "/ws",
    ) -> Any:  # the WebSocketListener; imported locally, like HttpServer
        """Accept `ecs` over a WebSocket — `EXTENSION-NETWORK` §6.5.2b.

        Post-`0.8.3.30` B §3 item 2, a **SHOULD**: *"a peer that wants browser
        dialers SHOULD accept `ecs` over a WebSocket."* It was a MUST in
        DRAFT 1 and 2; DRAFT 3 demoted it, because *"a MUST does not deliver
        what it was for"* — a listener publishing `ws://` is refused as mixed
        content by a browser on an `https` page, so reaching browsers is a
        deployment with a certificate in it either way.

        ⛔ **Its own port, by §3a item 1.** A byte stream on the stream port
        that does not open with a Flight 1 — *"an HTTP request line
        included"* — is closed with no byte (S-1/K-1), so an upgrade could
        never complete there. `port=0` takes an ephemeral one.

        Args:
            host: Bind address.
            port: Bind port; ``0`` for an ephemeral one.
            advertised_url: The URL to publish. Defaults to the bound address,
                and **nothing is published for an unspecified bind address**
                (§3a item 3) — pass this to publish a reachable one.
            profile_id: The §6.5.1a profile-id segment.
            url_path: The upgrade path. Cosmetic: the handshake accepts any
                path, because a dialer reads the path out of the profile.

        Returns:
            The bound listener, for ``await listener.stop()`` on teardown.
        """
        from entity_core.peer.websocket_listener import WebSocketListener

        listener = WebSocketListener(
            self,
            advertised_url=advertised_url,
            profile_id=profile_id,
            url_path=url_path,
        )
        await listener.start(host, port)
        if not hasattr(self, "_websocket_listeners"):
            self._websocket_listeners: list[Any] = []
        self._websocket_listeners.append(listener)
        return listener

    async def start_http_poll(
        self,
        host: str = "127.0.0.1",
        port: int = 9201,
        *,
        scope_predicate: ScopePredicate,  # noqa: F821
        poll_prefix: str = "",
        poll_base_url: str | None = None,
    ) -> HttpServer:  # noqa: F821
        """Bind a Chunk E serving listener on its OWN port (Posture 1).

        Per CHUNK-E-IMPL-PLAN §2 Posture 1 (RECOMMENDED): isolated port for
        serving — clean abstraction, CDN-friendly, trivial reverse-proxy
        fronting. Routes mount at the top level by default
        (`/content/{hex(H)}`, `/tree/{absolute-path}`).

        Use ``start_http(..., poll_prefix=...)`` for Posture 2 (mount on
        the live POST listener under a prefix like ``/poll``).
        """
        from entity_core.peer.http_server import HttpServer

        http_server = HttpServer(
            self,
            url_path=None,  # poll-only listener; no live POST route.
            poll_prefix=poll_prefix,
            scope_predicate=scope_predicate,
            poll_base_url=poll_base_url,
        )
        await http_server.start(host, port)
        if not hasattr(self, "_http_servers"):
            self._http_servers: list[HttpServer] = []
        self._http_servers.append(http_server)
        return http_server

    async def _http_dispatch_envelope(
        self,
        envelope: Envelope,
        conn_state: PeerConnectionState,
        writer: asyncio.StreamWriter,
    ) -> None:
        """Answer one envelope POSTed to the live ``http`` endpoint: always
        ``501 unsupported_operation``.

        ⛔ **Live ``http`` is fenced until NETWORK's redesign** (arch `-16-h`,
        relayed by go `-16-i` §2). Core §4.0 runs every session over an
        ordered byte stream, and NETWORK §6.5.2c never says how a binding's
        flights cross separate POSTs, so landed text gives live ``http`` no
        handshake. One behaviour at all three seats: **every POST, whatever
        its operation, is answered with an envelope carrying ``501
        unsupported_operation``**, nothing is dispatched, and no live profile
        is advertised. The client half is :class:`HttpConnection`'s refusal.

        This ran connect and answered a sessionless EXECUTE ``401
        authentication_failed``, so the fence row read *hello 501, EXECUTE
        401*: two answers for one fenced surface. ``http-poll`` is untouched.

        ``writer`` is the HTTP layer's ``_CollectingWriter``; the signed
        response written here becomes the response body.
        """
        from entity_core.protocol.messages import Execute, ExecuteResponse

        data = envelope.root.get("data", {})
        is_execute = envelope.root.get("type", "") == Execute.TYPE
        request_id = data.get("request_id", "") if is_execute and isinstance(data, dict) else ""
        response = ExecuteResponse.unsupported_operation(
            request_id=request_id if isinstance(request_id, str) else "",
            message=(
                "live `http` carries no session and is fenced: no handshake "
                "is defined for it (core §4.0, EXTENSION-NETWORK §6.5.2c). "
                "Use TCP or WebSocket, or the http-poll fetch surface."
            ),
        )
        # §3a: signed, like every other response. An EXECUTE's refusal names
        # its request; anything else is §4.11's uncorrelated refusal.
        await self._send_locked(
            writer, conn_state, Envelope(root=response.to_entity()),
            request=envelope if is_execute else None,
        )

    def _is_remote_uri(self, uri: str) -> bool:
        """Check if a URI targets a different peer.

        Args:
            uri: Entity URI (entity://peer_id/path) or absolute path (/peer_id/path).

        Returns:
            True if the URI targets a peer other than this one.
        """
        if uri.startswith("entity://"):
            parts = uri[len("entity://"):].split("/", 1)
            target_peer_id = parts[0] if parts else ""
            return target_peer_id != "" and target_peer_id != self.peer_id
        if uri.startswith("/"):
            parts = uri[1:].split("/", 1)
            target_peer_id = parts[0] if parts else ""
            return target_peer_id != "" and target_peer_id != self.peer_id
        return False

    async def _remote_execute(
        self,
        uri: str,
        operation: str,
        params: dict[str, Any] | None,
        resource_targets: list[str] | None = None,
        *,
        dispatch_capability_entity: dict[str, Any] | None = None,
        dispatch_capability_chain: list[dict[str, Any]] | None = None,
        bounds: Bounds | None = None,
        included: dict[bytes, dict[str, Any]] | None = None,
        reentry: ReentryChannel | None = None,
        result_delivery: dict[str, Any] | None = None,
        open_connection_only: bool = False,
    ) -> ExecuteResult:
        """Execute an operation on a remote peer.

        Resolves the peer from the URI, gets or creates a pooled connection,
        and sends the EXECUTE over the wire.

        Args:
            uri: Target URI (entity://peer_id/path).
            operation: Operation to perform.
            params: Operation parameters.
            resource_targets: Resource paths for the target handler.
            dispatch_capability_entity: EXTENSION-CONTINUATION §4.2 case 3
                cross-peer dispatch only — the scoped, B-rooted
                `dispatch_capability` entity that authorizes this EXECUTE
                (grantee = this host peer). When None (every non-continuation
                remote call) the wire EXECUTE is byte-identical to before:
                authorized by the connection cap.
            dispatch_capability_chain: full authority chain for the above
                (collect_chain_bundle output) → dispatched envelope
                `included` per §4.3. Ignored unless the entity is set.
            open_connection_only: SDK open-only S1 (NETWORK §10 step 1 only) —
                carried by a session already open to the target, either
                direction, or ``503 no_open_connection``. See
                :meth:`_remote_execute_open_only`.

        Returns:
            ExecuteResult with status and result/error.
        """
        # Parse peer_id from URI or absolute path
        if uri.startswith("entity://"):
            peer_id = uri[len("entity://"):].split("/", 1)[0]
        elif uri.startswith("/"):
            peer_id = uri[1:].split("/", 1)[0]
        else:
            peer_id = uri.split("/", 1)[0]

        # Build resource dict for wire format if targets provided.
        #
        # §3.3 (0.8.2.25) — `is not None`, NOT truthiness. An empty list here
        # is a `resource` the caller SENT whose effective set is empty, and
        # omitting the field converts it into an absent resource for the
        # receiving peer — the one narrowing seam that would give a cross-peer
        # dispatch a different answer from the in-process one, which §3.3
        # forbids by name: *"Every seam that narrows is exempted alike,
        # inbound-wire and in-process sub-dispatch, or one request receives
        # two different answers according to which door it arrived through."*
        resource = None
        if resource_targets is not None:
            resource = {"targets": resource_targets}

        # PROPOSAL-CONTINUATION-BOUNDS-PROPAGATION Delta 1 / §5 gate — see
        # _wire_bounds_for_dispatch: system/bounds ride the wire ONLY for a
        # continuation advancement (chain_depth present). Ordinary remote
        # dispatch stays byte-identical (bounds dropped).
        wire_bounds = _wire_bounds_for_dispatch(bounds)

        async def via_inbound(channel: ReentryChannel) -> ExecuteResult:
            """Originate over an accepted inbound connection (§6.11 (b))."""
            # EXTENSION-SIGNALING §6.5 (b) "Delivery + timing": on a
            # symmetric rendezvous establishment our originating
            # authority IS the reciprocal grant, and it lands ≈1 round
            # trip after the channel opens. Originating inside that
            # window would dispatch under the cap we minted for THEM —
            # `grantee != author`, a guaranteed 401. So gate on
            # grant-received, bounded: on expiry we fall through and let
            # the dispatch fail closed rather than block. A counterpart
            # that never adopts the grant therefore degrades to
            # one-directional, not to a hang.
            #
            # Only on a rendezvous establishment: a dial-by-address
            # acceptor is asymmetric, expects no grant, and must not pay
            # the wait.
            await self._await_reciprocal_grant(channel.conn_state, peer_id)
            try:
                response = await channel.execute(
                    uri, operation, params,
                    capability=dispatch_capability_entity,
                    capability_chain=dispatch_capability_chain,
                    resource_targets=resource_targets,
                    bounds=wire_bounds,
                    included=list(included.values()) if included else None,
                    result_delivery=result_delivery,
                )
            except Exception as re:
                logger.warning(
                    "Reentry execute to %s failed: %s", peer_id[:16], re,
                )
                # A send over the accepted session that failed under the
                # request: the transport's code, as over a dialed one
                # (core 0.8.4.12 §6.12). It was `502 bad_gateway` (Y-1),
                # which §6.12's table now names more specifically.
                return _send_failed(uri, re)
            return _remote_execute_result(response)

        async def via_pool(conn: Any) -> ExecuteResult | None:
            """Send over a pooled outbound connection.

            ``None`` is a transport error on a connection believed active,
            already demoted and evicted (Amendment 12 §A1): the caller decides
            what the redispatch may do.
            """
            try:
                response = await conn.execute(
                    uri, operation, params, resource=resource,
                    capability_override=dispatch_capability_entity,
                    capability_chain_override=dispatch_capability_chain,
                    bounds=wire_bounds,
                    # V7 §3.3 v7.51: forward the request envelope's included to the
                    # wire — a dispatcher routing locally-originated entities to a
                    # remote peer MUST NOT drop them.
                    included=list(included.values()) if included else None,
                    deliver_to=(result_delivery or {}).get("deliver_to"),
                    deliver_token_entity=(result_delivery or {}).get("token"),
                    deliver_token_chain=(result_delivery or {}).get("chain"),
                )
            except Exception as e:
                # Amendment 12 §A1: transport error on a connection believed
                # active — the §10-step-1 direct-dispatch seam. Evict the dead
                # conn AND demote peer liveness to `suspect` (idempotent under
                # the no-clobber guard). This is the seam that both observes
                # the send error and holds peer_id (seam rule); the RELAY
                # terminal-hop below MUST NOT demote (ruling E). The mark does
                # not change what this observation means (SDK open-only S1).
                self._remote_pool.demote_on_transport_error(peer_id, conn, e)
                logger.warning("Remote execute to %s failed: %s", peer_id[:16], e)
                nonlocal transport_error
                transport_error = e
                return None
            # §5.4 adaptive suppression: a successful exchange counts as
            # liveness — keepalive pings are skipped while active.
            self._remote_pool.note_activity(peer_id)
            return _remote_execute_result(response)

        transport_error: BaseException | None = None

        if open_connection_only:
            return await self._remote_execute_open_only(
                uri, peer_id, reentry, via_pool, via_inbound,
                lambda: transport_error,
            )

        # Resolve a dialable outbound connection. Pool first: a peer reachable
        # via a transport profile (incl. a genuinely bidirectional one that
        # also dialed us) keeps its pooled outbound path unchanged.
        try:
            conn = await self._remote_pool.get_connection(peer_id)
        except Exception as e:
            # V7 §6.11(b) / GUIDE-CONFORMANCE §7a.2a reentry fallback: pool
            # resolution missed. If the target is the peer connected to us on
            # the inbound connection this dispatch descends from, originate the
            # EXECUTE back over that same wire — it is the only channel to a
            # caller that dialed us and has no listener (the conformance
            # validator's B-no-listener case).
            # The seam is either the inbound connection this dispatch
            # descends from (the conformance B-no-listener case) or — for a
            # §6.5 (b) acceptor originating spontaneously under its
            # reciprocal grant — any live accepted connection from the
            # target peer.
            if reentry is None or peer_id != reentry.remote_peer_id:
                reentry = self._inbound_for_reentry(peer_id)
            if reentry is not None and peer_id == reentry.remote_peer_id:
                logger.debug(
                    "[dispatch:reentry] no outbound route to %s; "
                    "originating over inbound connection", peer_id[:16],
                )
                return await via_inbound(reentry)
            logger.warning(
                "Remote execute to %s failed (no route): %s", peer_id[:16], e,
            )
            # Y-1: **a `502` carries `bad_gateway`**: no route, so no frame
            # was sent and this peer, acting for the caller, got no usable
            # answer. A send that failed under a request is `_send_failed`'s.
            # ⚠ `network_error` is **not a wire code** (go `-06-c` §1).
            return ExecuteResult(
                status=502, code="bad_gateway",
                error=f"Remote execute failed: {e}",
            )

        result = await via_pool(conn)
        if result is not None:
            return result
        return _send_failed(uri, transport_error)

    async def _remote_execute_open_only(
        self,
        uri: str,
        peer_id: str,
        reentry: ReentryChannel | None,
        via_pool: Callable[[Any], Awaitable[ExecuteResult | None]],
        via_inbound: Callable[[ReentryChannel], Awaitable[ExecuteResult]],
        transport_error_of: Callable[[], BaseException | None],
    ) -> ExecuteResult:
        """SDK open-only S1: a marked dispatch takes NETWORK §10 step 1 or nothing.

        Core 0.8.4.15 removed the mark (`-O`) and NETWORK 1.26 its rung; py
        keeps the mode as its own, and arch's open-only SDK draft
        (`PROPOSAL-SDK-AN-OPEN-ONLY-EXECUTE-BEGINS-NO-SESSION-FOR-ANYTHING-IT-CAUSES-AND-NEVER-REACHES-THE-WIRE`,
        DRAFT 1) gives it its home: S1 is `SDK-OPERATIONS` §4.1.4, and S2's
        `503 no_open_connection` is §12.6's, the SDK's code and not the core's.
        Built first against core `-I` I1 and NETWORK 1.25's §10 step 1a
        (N1–N3), both since removed; what it does is unchanged:

        1. **An open session this peer dialed** — pooled, its transport not
           ended (:meth:`RemoteConnectionPool.open_connection`). An
           establishment another dispatch has in flight is not awaited.
        2. **Else a full-duplex session the target opened to us** — the
           inbound connection this dispatch descends from, or any live one
           accepted from the target. Under the mark this is a MUST, not
           §6.5.1b's MAY: the only alternative is a refusal.
        3. **Else ``503 no_open_connection``**, which writes no peer status,
           evicts nothing and opens no failure episode (N3): no send was
           attempted, so nothing about the target was observed.

        A transport error on rung 1's send is still the seam's demotion —
        ``via_pool`` has demoted and evicted before it returns ``None`` — and
        it answers the transport's code, ``connection_broken`` or
        ``recv_timeout``, as an unmarked send does (core §6.11(c), §6.12; S1's
        *"A failed send"* clause, draft §6 row SDK-OPEN-ONLY-5). ⛔ **There is
        no second pass through rung 1.** This made one until 2026-12-08: it answered
        ``503 no_open_connection``, whose *"no frame was sent"* is false once a
        send failed, or it sent the request again over an accepted session, so
        a request the target may have admitted ran twice. The caller's resend
        is a new marked dispatch, which reaches rung 1 and still dials nothing.
        """
        conn = self._remote_pool.open_connection(peer_id)
        if conn is not None:
            result = await via_pool(conn)
            if result is not None:
                return result
            return _send_failed(uri, transport_error_of())
        if reentry is None or peer_id != reentry.remote_peer_id:
            reentry = self._inbound_for_reentry(peer_id)
        if reentry is not None and peer_id == reentry.remote_peer_id:
            return await via_inbound(reentry)
        logger.debug(
            "[dispatch:open-only] no open session to %s; nothing dialed "
            "(SDK open-only S1)", peer_id[:16],
        )
        return _no_open_connection(uri)

    async def _relay_deliver_inner(
        self, destination: str, inner_entity: Any, *, open_connection_only: bool = False,
    ) -> bool:
        """EXTENSION-RELAY §3.1.1 terminal-hop delivery hookpoint — raw-frame.

        Push the source's *original inner-envelope bytes* to ``destination`` as
        a normal inbound frame — byte-identical to a direct connection (§9 /
        §10.4). Per §3.1 the inner is a ``system/envelope``-typed entity whose
        ``.data`` is the ECF-encoded ``{root, included}`` of the source's signed
        envelope; we write those bytes verbatim. We do NOT decode the inner as
        an entity, re-encode it, or re-sign — the destination verifies the
        source's signature + capability chain exactly as on a direct connection
        (§5.1) and needs **no RELAY extension to receive**. The async response,
        if any, rides via the inner envelope's INBOX ``deliver_to`` (§6.2), so
        this is fire-and-forget — the relay tracks no per-request correlation.

        Returns True on delivery over a live/dialable session, False when the
        destination is unreachable or the inner is malformed (→ the caller
        performs the Mode-S fallback, §6.2.1).

        Matches the Go reference ``peerwiring.PeerDispatcher.DeliverInner`` and
        Rust ``PeerRelayForwarder``: require ``inner.type == system/envelope``,
        forward ``inner.data`` verbatim, translate unreachable → fallback.
        """
        from entity_core.utils.ecf import ecf_encode

        # §3.1 invariant: the raw-frame terminal hop requires a materialized
        # system/envelope inner. Anything else is a malformed forward-request
        # (e.g. a bare EXECUTE that was never wrapped) — fail rather than
        # silently re-wrap (the prior double-wrap bug surfaced by mp2).
        if inner_entity is None or getattr(inner_entity, "type", None) != "system/envelope":
            logger.warning(
                "relay terminal-hop: inner type %r, expected system/envelope (§3.1)",
                getattr(inner_entity, "type", None),
            )
            return False

        # The frame is inner.data verbatim: ECF({root, included}). inner.data
        # was carried opaque in `included` and its content_hash validated on
        # receipt, so canonical re-encode reproduces the source's original
        # bytes (the same property entity-hash validation already depends on).
        try:
            frame = ecf_encode(inner_entity.data)
        except Exception as e:  # pragma: no cover - defensive
            logger.warning("relay terminal-hop: encode inner envelope failed: %s", e)
            return False
        if not frame:
            return False

        if open_connection_only:
            # SDK open-only S1: a terminal hop under the mark uses an open
            # session or none — unreachable, and the Mode-S fallback owns it.
            conn = self._remote_pool.open_connection(destination)
            if conn is None:
                return False
        else:
            try:
                conn = await self._remote_pool.get_connection(destination)
            except Exception:
                # Unreachable (no live session + no dialable transport
                # profile) → caller does the §6.2.1 Mode-S fallback.
                return False
        send_raw = getattr(conn, "send_raw_frame", None)
        if send_raw is None:
            # Transport with no raw-frame primitive — treat as unreachable for
            # terminal delivery; the fallback queues at Mode-S. Both live
            # transports now expose it: TCP Connection (connection.py) and
            # HTTP-live HttpConnection (http_client.py). http-poll is a
            # read-only consumer profile and never yields a pooled live
            # connection here, so this rung is effectively defensive.
            return False
        try:
            await send_raw(frame)
            return True
        except Exception as e:
            # Ruling E (Amendment 12 §A1, pinned normative): the RELAY
            # terminal-hop forward MUST NOT demote peer liveness — a
            # store-and-forward target is not "a connection believed
            # active"; Mode-S fallback owns this path's failure semantics.
            # Guarded eviction only (no status write).
            self._remote_pool.remove_connection(destination, expected=conn)
            logger.warning(
                "relay terminal-hop deliver to %s failed: %s", destination[:16], e
            )
            return False

    async def start(self, host: str = "127.0.0.1", port: int = 9000) -> None:
        """Start listening for connections.

        Args:
            host: Host to bind to.
            port: Port to bind to.

        Per §6.5.1a D1 (SHOULD self-publication): also writes our own
        `system/peer/transport/tcp` profile at
        `system/peer/transport/{self.peer_id_hex}/primary` (V7 v7.64 §1.4)
        so consumers walking our tree can discover us. Operators MAY
        override the advertised address by registering a profile manually
        before ``start()`` (the bind address may differ from the
        externally reachable address — NAT, port-forwarding).
        """
        self._server = await asyncio.start_server(
            self._handle_connection,
            host,
            port,
        )
        # SHOULD per D1: self-publish if no operator-provided profile
        # already exists. Don't clobber a manually-registered profile,
        # since the operator may have set a public address.
        self_profile_uri = self.entity_tree.normalize_uri(
            f"system/peer/transport/{self.peer_id_hex}/primary"
        )
        if self.entity_tree.get(self_profile_uri) is None:
            self._publish_tcp_profile(
                self.peer_id, f"{host}:{port}",
                public_key=self.keypair.public_key_bytes(),
                profile_id="primary",
            )
        if getattr(self, "_record_sweep_task", None) is None:
            self._record_sweep_task = asyncio.create_task(self._record_sweep_loop())
        logger.info(f"Peer {self.peer_id[:8]}... listening on {host}:{port}")

    async def stop(self) -> None:
        """Stop the peer and close all connections."""
        sweep = getattr(self, "_record_sweep_task", None)
        if sweep is not None:
            sweep.cancel()
            await asyncio.gather(sweep, return_exceptions=True)
            self._record_sweep_task = None
        # Shut down any live HTTP listeners first.
        if hasattr(self, "_http_servers"):
            for http_server in self._http_servers:
                try:
                    await http_server.stop()
                except Exception as e:
                    logger.warning(f"HTTP server stop error: {e}")
            self._http_servers.clear()

        if self._server:
            self._server.close()

        # Cancel all connection handlers BEFORE awaiting wait_closed():
        # on Python 3.12+ Server.wait_closed() waits for every live
        # connection handler to finish, so awaiting it first deadlocks
        # whenever a remote peer still holds an open connection — local
        # shutdown must never depend on remote goodwill. (Each handler's
        # finally closes its writer, so remotes observe EOF and their §A1
        # / §5.4 liveness paths demote us reactively.)
        for task in self._connections:
            task.cancel()
        if self._connections:
            await asyncio.gather(*self._connections, return_exceptions=True)
        self._connections.clear()

        if self._server:
            await self._server.wait_closed()

        # The WebSocket listeners go with the TCP one: a second listener left
        # bound after `stop()` holds a port for the process's lifetime, which
        # is the shape this repo has paid for seven times on the gate's ports.
        for ws_listener in getattr(self, "_websocket_listeners", []):
            try:
                await ws_listener.stop()
            except Exception as e:  # noqa: BLE001
                logger.warning(f"WebSocket listener stop error: {e}")

        # Close outbound connections
        if hasattr(self, "_remote_pool"):
            await self._remote_pool.close_all()

        # Shutdown extensions in reverse order
        for ext in reversed(self._extensions):
            try:
                ext.shutdown()
            except Exception as e:
                logger.warning(f"Extension shutdown error: {e}")

    async def drain(self, deadline_s: float = SESSION_DRAIN_DEADLINE_S) -> None:
        """§4.0 *Close*, both halves, on every established session it serves.

        > *"(1) A peer that intends to close stops admitting: a later EXECUTE
        > is refused `503 session_closing` … (2) When it holds no admitted,
        > unanswered request, it sends `CLOSE` … afterwards it reads and
        > discards every EXECUTE without admitting it, and still delivers to
        > its caller a response that arrives for a request of its own."*

        So a caller learns *not admitted* for what it sent late, rather than
        *outcome unknown* when the transport goes. Returns when every session
        it began draining has ended, or at ``deadline_s``, when what is left
        is ended with no further byte. **It closes nothing else**:
        :meth:`stop` follows it, as go's ``Drain`` precedes ``Close``. Not run
        by :meth:`stop` itself, which must stay prompt for an embedder that
        wants no drain.

        Scope: the sessions this peer **accepted**. A dialed connection ends
        through its own teardown, which sends its `CLOSE` (`Connection`).
        """
        sessions = [
            conn_state
            for conn_state, stream in list(self._live_sessions.values())
            if isinstance(stream, SessionStream)
            and conn_state.is_connected
            and not stream.close_sent
            and conn_state.serve_task is not None
        ]
        if not sessions:
            return
        deadline = asyncio.get_running_loop().time() + deadline_s
        await asyncio.gather(
            *(self._drain_session(c, deadline) for c in sessions),
            return_exceptions=True,
        )

    async def _drain_session(
        self, conn_state: PeerConnectionState, deadline: float,
    ) -> None:
        """One session's drain (:meth:`drain`), ended by ``deadline``."""
        loop = asyncio.get_running_loop()
        _, stream = self._live_sessions.get(id(conn_state), (None, None))
        serve_task = conn_state.serve_task
        if not isinstance(stream, SessionStream) or serve_task is None:
            return
        conn_state.draining = True
        # A ping is a request of our own, and nothing is written after our
        # `CLOSE`: the loop is the connection's, and the connection is ending.
        self._cancel_accepted_keepalive(conn_state)
        pending = set(conn_state.pending_handlers)
        if pending:
            await asyncio.wait(pending, timeout=max(0.0, deadline - loop.time()))
        if not conn_state.pending_handlers and not serve_task.done():
            # ⚠ **Under the session's write lock**: the serving loop may be
            # writing a `503` at this moment, and a `CLOSE` must sit on a
            # frame boundary. An admitted request still unanswered at the
            # deadline gets no `CLOSE` at all — sending one would state that
            # none is outstanding — and the session is ended below.
            try:
                async with conn_state.get_write_lock():
                    await stream.send_close()
            except Exception as exc:  # noqa: BLE001 — the transport went
                logger.debug("[drain] no `CLOSE` sent (%s)", exc)
        # The session ends at the other end's `CLOSE` (the loop reads it as
        # the stream's clean end) — or at the deadline, with no more bytes.
        remaining = max(0.0, deadline - loop.time())
        done, _ = await asyncio.wait({serve_task}, timeout=remaining)
        if not done:
            logger.info(
                "[conn-close] reason=drain_deadline — §4.0: the drain is cut "
                "off at its declared deadline",
            )
            stream.end_now()

    async def serve_forever(self) -> None:
        """Serve until cancelled."""
        if self._server:
            await self._server.serve_forever()

    def ingest_received_envelope(self, envelope: Envelope) -> None:
        """§6.5 envelope-`included` ingestion over **any** received envelope
        (0.8.2.19, generalizing 0.8.2.18's D7 — keystone F64 / go E4).

        *"Ingestion binds ANY received envelope carrying an `included` map —
        it is a property of the envelope, not of a surface `[MUST]`."*

        The two steps are the ones the inbound EXECUTE path has always run:
        store the entities (§1.5 provenance), then — under post-`0.8.3.30` C
        — keep a **held capability's** link signatures, which is all that is
        left of the second step. This method exists so the *response* path
        runs one algorithm rather than a second copy of it.

        .. rubric:: What was unbound here, and why it is invisible until it
           is not

        A signature that arrives unbound is unreachable to chain-bundle
        collection, which resolves signatures solely through the §3.5
        invariant pointer — so **every chain rooted at that grant is
        unverifiable locally**, while remaining perfectly verifiable at the
        issuer, where its own signature is bound. Nothing surfaces that until
        a peer must verify a target-minted credential *locally* on an
        **attenuated** chain — i.e. a presented-authority sub-dispatch (§1.4)
        — where it presents as a missing root signature and reads as a
        capability defect rather than an ingestion one.

        Measured here before the fix: `Connection` lifted the connect
        capability, its signature and the granter identity into **in-memory
        fields** and stored none of them; the `EXECUTE_RESPONSE` path hoisted
        `included` onto the response object for callers to read and likewise
        stored nothing. §6.2 requires the `request`/`delegate` result envelope
        to carry exactly those three entities, and that is *"the runtime entry
        point for in-band capability management"* — so the carrier a
        presented-authority sub-dispatch depends on most was the one still
        unbound.
        """
        self._store_included_entities(envelope)
        self._keep_received_capability_chains(envelope)

    @staticmethod
    def _envelope_own_signature_hashes(envelope: Envelope) -> set[bytes]:
        """The `included` entries that are **this envelope's own signature**.

        §6.5 `[MUST]` (0.8.3.18): *"A signature whose `target` is the
        envelope's root entity — the request's, or the response's — is
        consumed from `included` by `verify_request` (§5.2) and dereferenced
        by nothing after it; binding it would persist one entry per request,
        which §4.10(b) forbids. It is skipped in the content store and the
        tree alike, so every peer holds the same post-state for one
        envelope."*

        **We ingested it, in both places.** Every signed EXECUTE this peer
        received left a permanent `system/signature/{hex(execute hash)}`
        binding plus a content-store entry, and nothing ever read either —
        the request hash is unique per request, so no second lookup can
        name it. That is unbounded growth proportional to traffic, which is
        exactly what §4.10(b)'s resource bound forbids, and it also means
        two peers that saw different numbers of requests hold different
        post-states for the same envelope.

        It is returned as a set of **signature-entity** hashes rather than
        tested inline at each site so the content store and the tree cannot
        disagree about which entry is the envelope's own — the spec names
        both surfaces in one sentence, and skipping it in one would leave
        the other still growing.
        """
        root_hash = envelope.root.get("content_hash")
        if not isinstance(root_hash, (bytes, bytearray)):
            return set()
        root_hash = bytes(root_hash)
        own: set[bytes] = set()
        for entity_dict in envelope.included:
            if entity_dict.get("type") != "system/signature":
                continue
            target = entity_dict.get("data", {}).get("target")
            if isinstance(target, (bytes, bytearray)) and bytes(target) == root_hash:
                sig_hash = entity_dict.get("content_hash")
                if isinstance(sig_hash, (bytes, bytearray)):
                    own.add(bytes(sig_hash))
        return own

    def _store_included_entities(self, envelope: Envelope) -> None:
        """Store all included entities in the content store.

        Per spec §1.5 (Provenance Model), implementations MUST store included
        entities from envelopes in the content store. This preserves:
        - Signature entities (for later cryptographic verification)
        - Identity entities (for peer ID verification)
        - Capability chain entities (for delegation verification)

        The content store is safe for this—it's inert (no events triggered).
        Entities are already hash-validated by the framing layer.

        Args:
            envelope: The received envelope with included entities.
        """
        own_signatures = self._envelope_own_signature_hashes(envelope)
        for entity_dict in envelope.included:
            # §6.5 (0.8.3.18) — the envelope's OWN signature is skipped here
            # as well as in the tree. `verify_request` reads it out of
            # `included` directly; nothing dereferences it afterwards.
            wire_hash_peek = entity_dict.get("content_hash")
            if (
                isinstance(wire_hash_peek, (bytes, bytearray))
                and bytes(wire_hash_peek) in own_signatures
            ):
                continue
            # §1.8: these entities were validated on receipt by the framing
            # layer, so carry the claimed hash + any unknown top-level fields
            # verbatim (trust the validated hash, MUST NOT recompute) rather
            # than reconstructing and re-hashing. Fall back to from_dict only
            # for an entity that somehow arrived without a content_hash.
            #
            # H-G3 / F2b Layer 2 receiver-side write-amp guard: peek the
            # wire content_hash (carried verbatim per §1.8) and skip the
            # whole reconstruct + put if the hash is already in the content
            # store. Identity + signature entities repeat across deliveries
            # on a subscription stream; without this each delivery would pay
            # `Entity.from_wire_dict` + `put_content_only` for entities we
            # already have. Layer 1 short-circuits the put itself; this
            # guard additionally skips the reconstruct work above it.
            #
            # Best-effort, inert ingestion (§1.5): a single malformed included
            # entity (an unexpected wire shape from another impl) MUST NOT
            # crash the connection — log and skip it. The request it rode with
            # is still validated downstream and rejected with a clean error.
            try:
                wire_hash = entity_dict.get("content_hash")
                if (
                    isinstance(wire_hash, (bytes, bytearray))
                    and self.content_store.has(bytes(wire_hash))
                ):
                    continue
                try:
                    entity, _ = Entity.from_wire_dict(entity_dict)
                except ValueError:
                    entity = Entity.from_dict(entity_dict)
                # Use put_content_only - no tree mapping, no events
                self.emit_pathway.put_content_only(entity)
            except Exception as e:
                logger.warning(
                    "skipping malformed included entity during ingestion: %s", e
                )

    def _identity_index_for(self, envelope: Envelope) -> dict[bytes, dict[str, Any]]:
        """hash → `system/peer` data, from this envelope's ``included``."""
        index: dict[bytes, dict[str, Any]] = {}
        for entity_dict in envelope.included:
            if entity_dict.get("type") != "system/peer":
                continue
            try:
                entity = Entity.from_dict(entity_dict)
            except (KeyError, TypeError):
                continue
            index[entity.compute_hash()] = entity.data
        return index

    def ingest_inbound_execute(self, envelope: Envelope) -> None:
        """§6.5 ingestion for an **inbound EXECUTE** — S-10, rev 9.

        > *"Carrying a thing persists nothing `[MUST]`. What an envelope's
        > `included` carries — signatures, `system/peer` entities, capability
        > links — is scoped to processing that envelope: verified, and visible
        > at its invariant pointer through the request's view (`ctx`) for that
        > dispatch alone … Being carried writes it to neither the content
        > store nor the tree."*

        ⛔ **This was unconditional, and had been since `0.8.3.18`.** Landed
        §6.5 bound every `system/signature` in any received envelope's
        `included` other than the envelope's own, *"before any handler is
        selected"* — a durable write per signature for any authenticated
        caller. A fresh identity signs N targets of its choosing, carries
        them on a floor `type:get`, and N bindings are permanent, with the
        published root moved N times (K-33 broken). Keystone found it
        adversarially (R-1).

        **Revision 7 and 8's answer was a condition**: bind for a chain
        rooted at a party the operator chose, charge each binding to that
        party's quota, and keep a separate bound for a solicited envelope.
        Revision 9 withdraws the condition instead of refining it — *"an
        operation persists what it binds"* — and the bound that is left is
        the operation's own grant, which the operator already chose when it
        granted the operation. **There is nothing here to configure, nothing
        to count, and nothing left to leak.**

        ⚠ **And nothing is ingested here at all any more.** Until revision 12
        this method still took **carried peer revocations**, on S-9's open
        acceptance: *"a revocation is accepted from the `included` of ANY
        envelope, including one whose request is then refused"* — defended as
        not-carriage-persisting because a revocation is self-certifying. S-9
        is withdrawn, so the one exception to *"carrying a thing persists
        nothing"* is gone and this method is now a no-op kept for its name at
        the call sites.
        """
        return

    def _keep_received_capability_chains(self, envelope: Envelope) -> None:
        """§6.5's auto-binding bullet is GONE; this is what replaces it.

        ⛔ **The removed rule:** *"an operation that binds an entity binds the
        verified signatures `included` carries over it."* C item 3 removes it
        outright rather than making it a MAY, and the reason is not storage
        hygiene: **auto-binding wrote at paths the caller's capability does not
        cover.** A carried signature by signer S lands at
        `/{S}/system/signature/…` — in S's namespace, for any S the caller can
        mint a key for, outside every bound keyed to the caller's grant. A
        `put` of the same bytes is bounded by the capability that admits it;
        auto-binding had no capability behind it at all. Scoping it to
        signatures over the entity the operation binds does not help, because
        the caller picks both the entity and the signers.

        **What the core still owes is one row, and only one** (C §3a, §3b):
        *"The holder of a capability keeps its links' signatures while it holds
        the capability, so that it can bundle them when the chain leaves it."*
        That is this peer holding a capability it solicited — through
        `capability:request`, `capability:delegate` or the handshake — and
        intending to **present it onward** in a sub-dispatch. The links are
        retained as this peer's own effect and each granter signature goes
        through `system/signature:keep`, which verifies before it stores and
        stores the signer's identity with it.

        ⚠ **Nothing else from `included` is kept.** Not an arbitrary carried
        signature, not a signature by a signer this peer never heard of, not
        the envelope's own signature (which `verify_request` consumes and
        nothing dereferences after it). A party that needs any of those keeps
        them as its own effect, which is what `keep` is for.

        ⚠ **The retention's declared end is the capability's own expiry or
        revocation** (`EXTENSION-NETWORK` §6.6, informative). **No sweeper
        runs it here**, so in practice a held capability's links last the
        peer's lifetime. That is stated rather than left to be discovered: a
        retention whose end never fires is a target held forever, and so is
        every signature over it.
        """
        from entity_core.capability.delegation import (
            ChainCollectStatus,
            collect_authority_chain,
        )
        from entity_core.protocol.signature_binding import (
            keep_signature,
            signatures_over,
        )
        from entity_core.storage.retention import Effect

        carried: dict[bytes, dict[str, Any]] = {}
        capabilities: list[tuple[bytes, dict[str, Any]]] = []
        for entity_dict in envelope.included:
            if not isinstance(entity_dict, dict):
                continue
            try:
                entity = Entity.from_dict(entity_dict)
            except (KeyError, TypeError):
                continue
            entity_hash = entity.compute_hash()
            carried[entity_hash] = entity.to_dict(include_hash=True)
            # ⚠ **Both spellings.** A capability is authored as
            # `system/capability/token` by every local mint here and as
            # `system/capability` by the connect handshake and the grant
            # surface, and a filter on one of them keeps nothing for the
            # other — which is the dialer's connect capability, i.e. exactly
            # the chain a presented-authority sub-dispatch depends on most.
            if entity.type in ("system/capability", "system/capability/token"):
                capabilities.append((entity_hash, carried[entity_hash]))

        if not capabilities:
            return

        def _lookup(h: bytes) -> dict[str, Any] | None:
            found = carried.get(bytes(h))
            if found is not None:
                return found
            stored = self.content_store.get(bytes(h))
            return stored.to_dict(include_hash=True) if stored is not None else None

        def _identity_data(h: bytes) -> dict[str, Any] | None:
            found = carried.get(bytes(h))
            if isinstance(found, dict) and found.get("type") == "system/peer":
                data = found.get("data")
                return dict(data) if isinstance(data, dict) else None
            stored = self.content_store.get(bytes(h))
            if stored is not None and stored.type == "system/peer":
                return dict(stored.data or {})
            return None

        pathway = self.emit_pathway
        for leaf_hash, leaf in capabilities:
            try:
                collected = collect_authority_chain(leaf, _lookup)
            except Exception:  # noqa: BLE001 — a failed walk keeps nothing
                continue
            if collected.status != ChainCollectStatus.OK or not collected.chain:
                continue
            effect = Effect("held-capability", leaf_hash.hex())
            for link_dict in collected.chain:
                try:
                    link = Entity.from_dict(link_dict)
                except Exception:  # noqa: BLE001
                    continue
                link_hash = link.compute_hash()
                if self.content_store.get(link_hash) is None:
                    self.content_store.put(link)
                pathway.retentions.retain(link_hash, effect)

                granter = (link.data or {}).get("granter")
                signers: list[bytes] = []
                from entity_core.capability.token import get_multi_granter

                multi = get_multi_granter(granter)
                if multi is not None:
                    signers = [
                        bytes(x) for x in multi.signers
                        if isinstance(x, (bytes, bytearray)) and x
                    ]
                elif isinstance(granter, (bytes, bytearray)) and granter:
                    signers = [bytes(granter)]

                for signer in signers:
                    identity = _identity_data(signer)
                    if identity is None:
                        continue
                    for candidate in signatures_over(link_hash, signer, carried):
                        outcome = keep_signature(
                            candidate, identity, pathway.entity_tree,
                            self.content_store, is_held=pathway.is_held,
                        )
                        if outcome.ok:
                            break
                        logger.debug(
                            "did not keep a held capability's link signature "
                            "at %s: %s (%s)",
                            outcome.path, outcome.detail, outcome.code,
                        )

    async def _establish_channel(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        conn_state: PeerConnectionState,
    ) -> SessionStream:
        """§4.0's responder side: read flight 1, answer flight 2, wrap.

        ⛔ **Every failure here is a CLOSE WITH NO BYTE**, and the list in
        §4.0 is exhaustive because each member is a distinct parser state: a
        wrong prefix, `n` outside 1–16, a bad or duplicate suite name, a
        truncated offer, an `M1` of the wrong length under a supported
        `offer[0]`, and a failed FIPS 203 §7.2 check. The caller turns any
        exception into that close — which is why this method raises rather
        than answering.

        ⚠ **Under an UNSUPPORTED `offer[0]` the responder must skip `M1` by
        its `len16`** and answer a retry or `0xFF`, rather than refusing the
        stream. That is the one arm where a responder keeps reading after a
        value it cannot use, and it exists so a peer offering a newer suite
        first gets told which of its offers to fall back to instead of a
        bare close.

        **§4.10 (g) counts from the FIRST TRANSPORT BYTE, the channel's own
        handshake included** (channel proposal §6 / keystone F106): the two
        spike peers counted two ways, and counting from the first byte is
        what makes the bound mean the same thing to a responder under every
        binding. 64 KiB covers both registered handshakes.
        """
        from entity_core.channel import DEFAULT_CHANNEL
        from entity_core.channel.ecs import (
            ECS_MAGIC,
            M1_BYTES,
            EcsError,
            EcsHandshake,
            parse_offer,
            select_suite,
        )
        from entity_core.channel.plain import PLAIN_MAGIC
        from entity_core.protocol.session_transport import (
            SessionStream,
        )

        budget = PRE_ESTABLISHMENT_BYTE_BOUND

        async def _take(count: int) -> bytes:
            nonlocal budget
            budget -= count
            if budget < 0:
                raise EcsError(
                    f"more than {PRE_ESTABLISHMENT_BYTE_BOUND} bytes received "
                    f"before establishment (§4.10 (g)); closing with no byte",
                )
            return await reader.readexactly(count)

        # ⭐ **WHICH BINDING IS THIS STREAM? — decided BYTE BY BYTE**
        # (`ENTITY-CHANNEL-PLAIN` §2):
        #
        # > *"The opening differs from every other registered binding's
        # > (`"ECS"` for `ecs`, a TLS `ClientHello`, `"ECP"`), so a listener
        # > that serves several bindings tells them apart within the first
        # > three bytes: `0x16` is TLS, and `"ECS"` and `"ECP"` differ at the
        # > third. A responder checks each byte as it arrives and **closes at
        # > the first that fits no binding it serves**, without waiting for a
        # > whole opening."*
        #
        # ⚠ **Per byte, not three at a time**, and the difference is
        # observable: §7's check set drives *"an HTTP request line or any
        # other foreign opening at a responder that serves `plain` →
        # closed at the first byte that fits no binding it serves."* A
        # `readexactly(3)` on `GET ` waits for bytes a conformant peer will
        # never send, and on a short foreign opening it blocks instead of
        # closing.
        prefix = bytearray()
        for position, candidates in enumerate(
            # The registered openings this responder serves, one byte-column
            # at a time. `plain` enters the set only when the operator
            # enabled it — §4 rule 3: *"a responder accepts `"ECP"` only if
            # its operator enabled `plain`; otherwise it closes with no
            # byte."* Publishing a `plain` address is the consent.
            zip(ECS_MAGIC, PLAIN_MAGIC, strict=True),
        ):
            byte = (await _take(1))[0]
            prefix.append(byte)
            serves_ecs = byte == candidates[0]
            serves_plain = self.accepts_plain and byte == candidates[1]
            if not serves_ecs and not serves_plain:
                raise EcsError(
                    f"byte {position} of the opening is {byte:#04x}, which "
                    f"fits no binding this responder serves "
                    f"({'ecs, plain' if self.accepts_plain else 'ecs'}); "
                    f"closing with no byte "
                    f"(`ENTITY-CHANNEL-PLAIN` §2)",
                )

        if bytes(prefix) == PLAIN_MAGIC:
            # `plain`: one more byte of version, then `r_i`.
            stream = await self._establish_plain(
                reader, writer, conn_state, _take,
            )
            # (g) continues through the session's first frame, on what the
            # handshake left (`SessionStream.first_frame_past_bound`).
            stream.arm_pre_establishment_bound(budget)
            return stream

        # `"ECS" 0x01 ‖ n`, then `n` length-prefixed names. The count has to
        # be read before the names can be, which is why the offer is parsed
        # incrementally rather than by one `readexactly`.
        head = bytes(prefix) + await _take(2)
        if bytes(head[:3]) != ECS_MAGIC:
            raise EcsError("stream does not begin with the `ECS` prefix")
        count = head[4]
        if not 1 <= count <= 16:
            raise EcsError(f"offer declares {count} suites, outside 1–16")
        body = bytearray()
        for _ in range(count):
            length_byte = await _take(1)
            body += length_byte
            body += await _take(length_byte[0])
        offer = bytes(head) + bytes(body)
        suites = parse_offer(offer)

        index = select_suite(suites)
        m1_len = int.from_bytes(await _take(2), "big")
        if index < 0:
            # No offered suite is supported: `0xFF`, then close. The `M1`
            # bytes are skipped so the refusal is answered rather than
            # being a desynchronized read.
            await _take(m1_len)
            writer.write(b"\xff")
            await writer.drain()
            raise EcsError(
                f"no offered suite is supported: {[s.decode() for s in suites]}",
            )
        if index != 0:
            # A suite we support, but not the one offered first: §4.0's
            # retry. The initiator re-sends `M1′` under `offer[k]` with
            # fresh ephemerals, and the prologue becomes `P ‖ k`.
            await _take(m1_len)
            writer.write(bytes([index]))
            await writer.drain()
            m1_len = int.from_bytes(await _take(2), "big")
            handshake = EcsHandshake(
                initiator=False, offer=offer, retry_k=index,
            )
        else:
            handshake = EcsHandshake(initiator=False, offer=offer)

        if m1_len != M1_BYTES:
            raise EcsError(
                f"M1 is {m1_len} bytes, not {M1_BYTES} (§4.0 *Lengths*)",
            )
        handshake.read_m1(await _take(m1_len))

        m2 = handshake.write_m2()
        writer.write(b"\x00" + len(m2).to_bytes(2, "big") + m2)
        await writer.drain()

        conn_state.connect.binding = handshake.binding
        conn_state.connect.channel = DEFAULT_CHANNEL
        stream = SessionStream(reader, writer, handshake)
        # ⛔ **(g) stopped at the handshake**: `_take` was its only charge,
        # so the `authenticate` was never counted and one carrying 96 KiB
        # was answered `200` (go `ROUTING-2026-12-02-d-…` P-02d-1). The
        # stream counts on from what the handshake left.
        stream.arm_pre_establishment_bound(budget)
        return stream

    async def _establish_plain(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        conn_state: PeerConnectionState,
        take,
    ) -> SessionStream:
        """`ENTITY-CHANNEL-PLAIN` §2's responder side, past the `"ECP"`.

        One round trip: read the version byte and `r_i`, answer `0x00 ‖
        r_r`, settle the binding value. *"The channel is established when
        the responder's opening is sent and received."*

        ⚠ **`take` is the caller's §4.10 (g) accountant**, passed in rather
        than re-derived, so the pre-establishment byte bound counts this
        binding's own handshake exactly as it counts `ecs`'s. Three bytes of
        prefix are already spent against it.

        ⚠ **Every failure is a close with no byte**, as on `ecs`: the caller
        turns the exception into that close. A channel is beneath the layer
        that can answer a frame.
        """
        from entity_core.channel.plain import (
            PLAIN_MAGIC,
            PLAIN_NAME,
            PLAIN_VERSION,
            RANDOM_LEN,
            PlainError,
            PlainHandshake,
        )
        from entity_core.protocol.session_transport import SessionStream

        version = (await take(1))[0]
        if version != PLAIN_VERSION:
            raise PlainError(
                f"`plain` version {version:#04x} is not {PLAIN_VERSION:#04x}, "
                f"and the version byte is never negotiated (§2, §4.0a)",
            )
        handshake = PlainHandshake(initiator=False)
        handshake.read_opening(
            PLAIN_MAGIC + bytes([version]) + await take(RANDOM_LEN),
        )
        writer.write(handshake.write_opening())
        await writer.drain()

        conn_state.connect.binding = handshake.binding
        # §4 rule 4, **recorded**: both proofs carry `channel: "plain"` and
        # `system/connection.parameters.channel` records it. This is the one
        # line that makes every §4.2a and §1.12 reader downstream answer
        # honestly for this connection — `plain` is not in `SECURE_BINDINGS`,
        # so an authored request over it needs its own `expires_at`.
        conn_state.connect.channel = PLAIN_NAME
        return SessionStream(reader, writer, handshake)

    def _drop_unauthenticated(self, conn_state: PeerConnectionState) -> None:
        """Discharge ``conn_state`` from §4.10 (e)'s set. Idempotent.

        ⛔ **THE LEAK THIS CLOSES SATURATED THE BOUND AND THEN KILLED LIVE
        SESSIONS.** (e) counts *"concurrent sessions whose initiator is not
        yet authenticated"*, so every exit from the pre-authentication period
        has to discharge the entry — and two of them did not: the channel
        refusal and the failed first frame both popped `_live_sessions` and
        returned, leaving the entry behind **forever**. A refused channel is
        the single most common thing a hostile or a probing caller does, so
        the set filled with dead entries, `len > bound` became permanently
        true, and from then on *every* accepted connection evicted the oldest
        **live** one.
        Measured against the cohort validator: 133 channel refusals, and 199
        live connections dropped by a bound meant to drop pre-authentication
        strangers.
        **A bound whose own bookkeeping leaks is worse than no bound** — it
        refuses honest callers at a rate set by how often it is attacked.
        """
        try:
            self._unauthenticated.remove(conn_state)
        except ValueError:
            pass

    @staticmethod
    def _first_frame_past_bound(reader: Any) -> bool:
        """§4.10 (g) on the session's first frame; ``False`` once judged."""
        return isinstance(reader, SessionStream) and reader.first_frame_past_bound()

    async def _close_refused_authenticate(
        self, stream: Any, deadline_task: asyncio.Future | None,
    ) -> None:
        """§4.2's close after a refused `authenticate`, already answered.

        > *"The `authenticate` the responder refuses — for any §4.7 or §4.11
        > cause — is answered with §4.7's coded refusal, and the responder
        > then closes as §4.0 closes a session: it sends `CLOSE`, then
        > drains, discarding each transport message as it reads it and
        > assembling no frame."* — `-42-A` DRAFT 6 §4.2

        ⛔ **No `CLOSE` was sent**: teardown sends one only on an
        established session, so every refused `authenticate` ended as a
        truncation — 16 of go's rows (`ROUTING-2026-12-02-f-…` P-02f-1). And
        the drain assembled frames with `recv_envelope`, so it ended at
        whatever frame failed to decode rather than at the initiator's
        `CLOSE`.

        **0.8.4 §4.2 — the refused session MUST end within a declared time,
        *"the refusal's write and the `CLOSE`'s included"*.** Ours is
        `REFUSED_SESSION_BOUND_S` from accept: **(f) stays armed through
        both writes**, and is cancelled only once the `CLOSE` is out; the
        drain then gets `REFUSED_DRAIN_S`, and the transport is ended with
        `end_now()`, which resets it if anything is still unsent.

        ⛔ **(f) was cancelled first, so neither write had a timer**, and
        (f)'s own end was a flushing `close()` that could not have ended
        one anyway: an initiator that sent a refused `authenticate` and
        never read held the session open for as long as it liked (go
        `ROUTING-2026-12-03-a-…` P-03a-1). (e) still holds the session until
        teardown, and an eviction ends the transport under the drain.
        """
        if not isinstance(stream, SessionStream):
            if deadline_task is not None and not deadline_task.done():
                deadline_task.cancel()
            return
        try:
            await stream.send_close()
        except Exception as exc:  # noqa: BLE001 — the transport is gone
            logger.debug("[conn-close] refused: no `CLOSE` sent (%s)", exc)
            stream.end_now()
            return
        finally:
            if deadline_task is not None and not deadline_task.done():
                deadline_task.cancel()
        try:
            ended = await asyncio.wait_for(
                stream.discard_until_end(), timeout=REFUSED_DRAIN_S,
            )
        except TimeoutError:
            ended = "the drain deadline"
        except Exception as exc:  # noqa: BLE001 — a reset, or (e)
            ended = f"{type(exc).__name__}"
        stream.end_now()
        logger.info(
            "[conn-close] peer=<refused> the refused `authenticate`'s drain "
            "ended at %s (§4.2)", ended,
        )

    def _handshake_rate_admit(self, source: str) -> bool:
        """§4.10 (h) — is one more handshake admissible from ``source`` now?

        **One derivation, two callers**: the accept path and
        `connect:renew`, because §4.10 (h) says *"`connect:renew` counts
        against it"*. A second window beside this one would make the bound
        mean two different things depending on which door the work came
        through, and the door a flood uses is the attacker's choice.

        ⚠ **The callers differ only in the REFUSAL, and that asymmetry is
        the spec's.** At accept nothing is authenticated, so the bound
        *"closes with no byte"* — there is nothing an answer could be
        authenticated as. `renew` arrives on an established session, so it
        is answered: *"refused **429 `rate_limited`**"*. One counter, two
        dispositions.

        Admitting is what appends, so a refused handshake costs a
        `monotonic()` and a scan rather than an entry — a flood cannot grow
        the window it is measured against.

        ⚠ **It logs WHICH limb refused, and that is not decoration.** The
        first version logged one `reason=handshake_rate` for both, and a run
        that refused 137 handshakes could not say whether a deployment should
        raise the global number or the per-source one — the two have
        completely different meanings (*this peer is saturated* versus *one
        caller is noisy*), and a bound you cannot tune from its own log is
        tuned by guessing.
        """
        now = time.monotonic()
        self._handshake_starts = [
            (t, src) for (t, src) in self._handshake_starts if now - t < 1.0
        ]
        if len(self._handshake_starts) >= HANDSHAKES_PER_SECOND:
            logger.info(
                "[rate] §4.10 (h) GLOBAL limb refused: %d handshakes in the "
                "last second, bound %d (source=%s)",
                len(self._handshake_starts), HANDSHAKES_PER_SECOND, source,
            )
            return False
        from_source = sum(
            1 for (_t, src) in self._handshake_starts if src == source
        )
        if from_source >= HANDSHAKES_PER_SECOND_PER_SOURCE:
            logger.info(
                "[rate] §4.10 (h) PER-SOURCE limb refused: %d handshakes "
                "from %s in the last second, bound %d (global %d/%d)",
                from_source, source, HANDSHAKES_PER_SECOND_PER_SOURCE,
                len(self._handshake_starts), HANDSHAKES_PER_SECOND,
            )
            return False
        self._handshake_starts.append((now, source))
        return True

    async def _handle_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        """Handle incoming connection.

        Uses EXECUTE-based connect for handshake.

        Per V7 v7.48 §4.8 (A.2): inbound frame processing MUST be
        concurrent with outbound dispatch initiated from handlers. EXECUTE
        handling for authenticated frames is spawned as a task so the
        reader immediately loops back to receive the next frame — without
        this, a handler that itself awaits an outbound dispatch on the
        same connection (cross-peer continuation, fetch-back, etc.)
        deadlocks because the response it's waiting on can't be read.
        Concurrency is bounded by ``self._inbound_semaphore``. The connect
        handshake remains strictly serial (it MUST complete before any
        authenticated EXECUTE can run).
        """
        task = asyncio.current_task()
        if task:
            self._connections.add(task)

        conn_state = PeerConnectionState()
        # S-9: register the live connection so a peer-key revocation can end
        # it. Keyed by `id(conn_state)` because two connections to the same
        # remote are independent sessions (§4.2) and both must end.
        self._live_sessions[id(conn_state)] = (conn_state, writer)
        # EXTENSION-NETWORK §6.7.1: the observed transport source, captured at
        # accept. Read here — not at dispatch — because it is a property of
        # the socket, and by the time a handler runs the peer must not have to
        # ask the transport anything to answer honestly.
        conn_state.observed_address = _peername_of(writer)
        # Tracks in-flight handler tasks for this connection so we can
        # drain them on close (and so the GC doesn't reap them mid-run).
        # On the state, because `Peer.drain` reads it too.
        pending_handlers = conn_state.pending_handlers
        conn_state.serve_task = task

        # ------------------------------------------------------------------
        # ⭐ **§4.10 (e), (f) and (h) — THE PRE-AUTHENTICATION BOUNDS**, each
        # *"finite and declared; past each, close with no byte"*.
        #
        # They are taken **at accept**, before the channel's own exchange,
        # because (g) *"counts every byte received from the first transport
        # byte, the channel's own handshake included"* (channel proposal §6,
        # keystone F106) — and a bound applied after the exchange would let
        # an attacker spend the exchange's 2.4 KB and its KEM arithmetic for
        # free. **The whole point of these bounds is the work before
        # authentication**, so they have to precede it.
        # ------------------------------------------------------------------
        source = _handshake_source(conn_state.observed_address)
        if not self._handshake_rate_admit(source):
            # §4.10 (h). No byte: nothing has been authenticated, so there is
            # nothing an answer could be authenticated as — and `429
            # rate_limited` is the code for a `renew` on an **established**
            # session, which this is not.
            logger.info(
                "[conn-close] peer=<pre-channel> reason=handshake_rate "
                "source=%s — §4.10 (h), closing with no byte", source,
            )
            self._live_sessions.pop(id(conn_state), None)
            writer.close()
            return

        # §4.10 (e): drop the OLDEST unauthenticated session as the bound
        # nears, which is the arm an attacker cannot steer — see the
        # constant's note.
        self._unauthenticated.append(conn_state)
        while len(self._unauthenticated) > UNAUTHENTICATED_SESSION_BOUND:
            victim = self._unauthenticated.pop(0)
            victim_writer = self._live_sessions.get(id(victim), (None, None))[1]
            if victim_writer is not None:
                # ⚠ **`established` in this line should always read `False`**,
                # and it is printed because the first build could not say.
                # (e) counts the un-authenticated, so an established session
                # in this set is the discharge failing — and the symptom
                # (sessions dying under load) is indistinguishable from the
                # bound working as designed unless the line says which.
                logger.info(
                    "[conn-close] peer=<pre-auth> reason=unauthenticated_"
                    "session_bound — §4.10 (e), oldest of %d dropped "
                    "(bound %d, established=%s)",
                    len(self._unauthenticated) + 1,
                    UNAUTHENTICATED_SESSION_BOUND,
                    victim.connect.is_complete,
                )
                # Mid-handshake the victim's writer is still the raw
                # `StreamWriter`; only a `SessionStream` has `end_now`.
                try:
                    if isinstance(victim_writer, SessionStream):
                        victim_writer.end_now()
                    else:
                        victim_writer.close()
                except Exception:  # noqa: BLE001 — teardown races a reset
                    pass

        # ------------------------------------------------------------------
        # §4.0 — THE CHANNEL, BEFORE ANYTHING ELSE. *"Every connection
        # begins with a key exchange, and nothing crosses it in the clear:
        # there is no plaintext mode, because a protection that can be
        # negotiated off is removed by whoever is on the path."*
        #
        # Every refusal in this block is **a close with no byte** (§4.0,
        # §4.11 *Inside a session*): before the responder's first frame has
        # been sent no frame can be authenticated, so there is nothing a
        # coded answer could be authenticated as.
        # ------------------------------------------------------------------
        try:
            session_stream = await self._establish_channel(
                reader, writer, conn_state,
            )
        except Exception as exc:
            logger.info(
                "[conn-close] peer=<pre-channel> reason=channel_refused "
                "exc=%s msg=%s", type(exc).__name__, exc,
            )
            self._live_sessions.pop(id(conn_state), None)
            self._drop_unauthenticated(conn_state)
            writer.close()
            return

        try:
            # §4.1 — *"immediately after `M2` the responder sends its first
            # frame"*, unprompted: its `hello`, its identity, its proof over
            # this channel's binding, and the signature. It answers no
            # request and receives no response.
            await send_envelope(
                session_stream,
                build_responder_first_frame(
                    self.keypair,
                    conn_state.connect.binding,
                    channel=conn_state.connect.channel,
                    protocols=list(ADVERTISED_PROTOCOLS),
                    hash_formats=default_advertised_hash_formats(),
                    key_types=list(DEFAULT_ADVERTISED_KEY_TYPES),
                    now_ms=int(time.time() * 1000),
                ),
            )
            await session_stream.drain()
        except Exception as exc:
            logger.info(
                "[conn-close] peer=<pre-auth> reason=first_frame_failed "
                "exc=%s msg=%s", type(exc).__name__, exc,
            )
            self._live_sessions.pop(id(conn_state), None)
            self._drop_unauthenticated(conn_state)
            writer.close()
            return

        # §4.10 (f) — *"time from accept to a verified `authenticate`
        # (RECOMMENDED 10 s)"*. A task rather than a read timeout, because
        # the deadline is on the **whole** pre-authentication period, not on
        # any one read: a caller that sends a byte every nine seconds would
        # defeat a per-read timeout and is exactly the shape this bounds.
        async def _authentication_deadline() -> None:
            try:
                await asyncio.sleep(PRE_AUTHENTICATION_DEADLINE_S)
            except asyncio.CancelledError:
                return
            if not conn_state.connect.is_complete:
                logger.info(
                    "[conn-close] peer=<pre-auth> reason=authentication_"
                    "deadline after %.0fs — §4.10 (f), closing with no byte",
                    PRE_AUTHENTICATION_DEADLINE_S,
                )
                try:
                    session_stream.end_now()
                except Exception:  # noqa: BLE001 — teardown races a reset
                    pass

        deadline_task = asyncio.ensure_future(_authentication_deadline())

        # From here the loop reads and writes the §1.6 frame stream through
        # the channel. Nothing below this line knows which binding it is.
        reader = writer = session_stream  # type: ignore[assignment]
        self._live_sessions[id(conn_state)] = (conn_state, session_stream)

        try:
            # Message loop - connect is handled inline
            while True:
                # Frame decode. A desynced/undecodable frame is fatal to the
                # stream — framing can no longer be trusted — so close.
                # Gap-B (PROPOSAL §8.6): log the close-reason at
                # INFO with the peer-id prefix so cross-impl runs (Rust↔Python
                # validate-peer) self-report what Python rejected rather than
                # leaving the other side with a bare broken-pipe.
                try:
                    envelope = await recv_envelope(reader)
                except SessionTransportError as exc:
                    # ⭐ **§4.0: a malformed or undecryptable transport
                    # message ENDS THE SESSION WITH NO BYTE SENT** — *"an
                    # unknown type, a `CLOSE` with a body or not on a frame
                    # boundary, anything after `CLOSE` in that direction …
                    # nothing the receiver could send would be authenticated
                    # as an answer."*
                    #
                    # ⛔ **This peer answered `400 invalid_request` to all of
                    # them**, because the generic handler below treats any
                    # read failure as a frame-level refusal and §4.11 owes a
                    # coded frame for those. A malformed transport message is
                    # one layer lower: §4.11's class is *frames*, and a
                    # message that fails to decrypt or breaks the session's
                    # own grammar never produced one. The arm has to sit
                    # **above** the generic one, which is the whole reason it
                    # is a distinct exception type rather than a flag.
                    #
                    # Found by a row driving a `CLOSE` on a half-written
                    # frame (`SA-PY-91`'s neighbourhood): the peer answered,
                    # and an answer there is a frame authenticated under keys
                    # whose session the sender has just broken.
                    who = (
                        conn_state.session.remote_peer_id[:8]
                        if conn_state.session else "<pre-connect>"
                    )
                    logger.info(
                        "[conn-close] peer=%s reason=malformed_transport_"
                        "message exc=%s msg=%s — §4.0: no byte is sent",
                        who, type(exc).__name__, exc,
                    )
                    conn_state.end_without_byte = True
                    break
                except asyncio.IncompleteReadError:
                    who = (
                        conn_state.session.remote_peer_id[:8]
                        if conn_state.session else "<pre-connect>"
                    )
                    logger.info(
                        "[conn-close] peer=%s reason=incomplete_read "
                        "(peer hung up cleanly)", who,
                    )
                    break
                except asyncio.CancelledError:
                    break
                except NoiseError as exc:
                    # §4.0: a message that fails protection (a tampered AEAD
                    # tag) ends the session with no byte — no coded refusal,
                    # no `CLOSE` (go `-29-c` §4,
                    # `session_tampered_transport_ends_session`).
                    logger.info(
                        "[conn-close] reason=failed_protection exc=%s — §4.0: "
                        "no byte is sent", exc,
                    )
                    conn_state.end_without_byte = True
                    break
                except Exception as e:
                    who = (
                        conn_state.session.remote_peer_id[:8]
                        if conn_state.session else "<pre-connect>"
                    )
                    logger.info(
                        "[conn-close] peer=%s reason=undecodable_frame "
                        "exc=%s msg=%s",
                        who, type(e).__name__, e,
                    )
                    # §5.2a (0.8.2.24 N4): A DECODE-BOUNDARY REFUSAL IS A
                    # REFUSAL, NOT SILENCE.
                    #
                    #   *"A peer that refuses at the decode boundary MUST emit
                    #   the coded response … correlated by `request_id` where
                    #   the id is available, and otherwise MUST make a
                    #   best-effort coded frame before closing. Dropping the
                    #   frame with no response and no close is non-conformant,
                    #   and SO IS CLOSING WITH NO CODED FRAME."*
                    #
                    # This `break` was the whole handler until 0.8.2.24: a bare
                    # socket close, which §4.6 says is indistinguishable from a
                    # network fault. §4.9(c)'s deliver-or-signal rule does not
                    # reach here — it is scoped to *"every request the peer
                    # ADMITS"*, and a frame refused at decode was never
                    # admitted. §4.11 (0.8.2.25) is the normative home for
                    # that narrow seam and states the obligation for the whole
                    # pre-admission class.
                    # ⭐ **§4.11's obligation is SCOPED TO AN ESTABLISHED
                    # SESSION now** (0.8.3.26, *Inside a session*): *"this
                    # section's coded-frame obligation applies on an
                    # established session, and to `authenticate` and what is
                    # pipelined behind it."*
                    #
                    # Before establishment there is nothing to answer as a
                    # request — §4.2 admits only `authenticate` — and a frame
                    # that failed **pre-admission** cannot be shown to be one:
                    # by definition it never became an Envelope, so its
                    # operation is unreadable. So *"anything else ends the
                    # session with no frame"* is the only disposition it can
                    # be given, and answering it would put a frame on the
                    # wire for an input the responder cannot classify.
                    #
                    # ⚠ **This is a narrowing, not a relaxation, and the
                    # whole-frame members are unaffected**: on an established
                    # session every one of them still answers, which is what
                    # `test_preadmission_refusal_4_11.py` drives. What is lost
                    # is an answer the specification no longer asks for — and
                    # Gap B's own point is kept in the log line above, where a
                    # validator can still read what was refused.
                    if not conn_state.connect.is_complete:
                        # G1 (post-`0.8.3.41` -B DRAFT 5/6): an `authenticate`
                        # that fails a §4.11 cause is §4.7 step 1's coded
                        # refusal — so the dialer can correct its handshake;
                        # every other frame ends with no byte. A frame refused
                        # for its size or depth is judged before its `uri`
                        # can be read (`recv_envelope` never tags it), so it
                        # is never answered (DRAFT 6) — and so is one past
                        # (g), *"whatever the frame"* (`-42-A` DRAFT 6 §4.2).
                        # ⛔ This answered none of them (go `-30-d` G1-c: EOF).
                        if (
                            getattr(e, "names_authenticate", False)
                            and not self._first_frame_past_bound(reader)
                        ):
                            await self._emit_decode_refusal(writer, conn_state, e)
                            await self._close_refused_authenticate(
                                writer, deadline_task,
                            )
                            break
                        logger.info(
                            "[conn-close] peer=%s reason=pre_admission_before_"
                            "establishment — G1: no further byte", who,
                        )
                        conn_state.end_without_byte = True
                        break
                    # ⭐ **A RESPONSE THAT FAILS THE BOUNDARY IS DISCARDED,
                    # NEVER ANSWERED** (§3.3, §6.5; 0.8.3.27 F125).
                    #
                    # > *"A frame whose root type is
                    # > `system/protocol/execute/response` and that fails
                    # > any arm above is **DISCARDED and counted, never
                    # > answered**."*
                    #
                    # ⛔ **This peer answered it**, and go's
                    # `session_fold_response_never_answered` caught the
                    # consequence rather than the act: *"the next frame
                    # (400/hash_mismatch) does not answer the follow-up — a
                    # response was answered."* The coded refusal we wrote
                    # for the bad **response** was then read by the
                    # counterpart as the answer to its **next request**,
                    # because a refusal that names nothing correlates with
                    # nothing. One wrongly-answered frame desynchronizes
                    # every request after it.
                    #
                    # ⚠ **The root `type` is a CLAIM, and a claim is the
                    # right input here.** The frame failed, so nothing in
                    # it is verified — but the rule is about what the
                    # sender said the frame was, and answering something
                    # that claims to be a response is the act §3.3
                    # forbids. Fail-safe runs the same direction: an
                    # attacker who mislabels a bad EXECUTE as a response
                    # buys silence, which is what they would get by not
                    # sending it.
                    if getattr(e, "root_type", None) == ExecuteResponse.TYPE:
                        conn_state.discarded_response_frames += 1
                        logger.warning(
                            "§3.3: a response frame failed the receive "
                            "boundary and is DISCARDED, not answered "
                            "(%d so far on this connection): %s",
                            conn_state.discarded_response_frames, e,
                        )
                    else:
                        await self._emit_decode_refusal(writer, conn_state, e)

                    # §4.11 + §9 arm (f), 0.8.2.25 — AND WHETHER WE MAY STAY
                    # IS NOT A PREFERENCE, IT IS A PROPERTY OF THE FRAME.
                    #
                    # §4.11 says the close is *"its own choice"*; arm (f) says
                    # a pre-admission refusal on a MULTIPLEXED connection MUST
                    # NOT cost an admitted in-flight request its response.
                    # Both hold only where the refusal left the stream on a
                    # frame boundary. `stream_synchronized` is that property,
                    # decided where the frame was read (see `FramingError`):
                    #
                    # * whole payload, bad CBOR -> synchronized, so we STAY.
                    #   Closing here would destroy every admitted request on a
                    #   multiplexed connection to punish one bad frame.
                    # * oversize -> answered at its prefix, then its body
                    #   is skipped, unbuffered, and the session stays (go
                    #   `-09-b` G-09b-2). If the stream ends inside the body
                    #   it is truncated, and the close is forced.
                    # * truncated payload -> NOT synchronized. The next byte
                    #   is not a length prefix, so a peer that kept reading
                    #   would parse the following frame's head as this
                    #   frame's tail. The close is forced, not chosen.
                    #
                    # ⚠ This peer closed on ALL of them, so the coded frame
                    # landed and the connection died anyway — arm (f) fails on
                    # a peer that emits the frame and closes, which is why the
                    # arm exists separately from (a).
                    if isinstance(e, PayloadTooLargeError):
                        if await skip_frame_body(reader, e.declared_length):
                            logger.info(
                                "[conn-rx] peer=%s refused an oversize frame "
                                "(%d bytes), skipped its body and STAYED "
                                "(§4.11 arm (f))", who, e.declared_length,
                            )
                            continue
                        break
                    if getattr(e, "stream_synchronized", False):
                        logger.info(
                            "[conn-rx] peer=%s refused an undecodable frame "
                            "and STAYED (stream is on a frame boundary; "
                            "§4.11 arm (f))", who,
                        )
                        continue
                    break

                # §4.10 (g), judged on the session's first frame as soon as
                # it is whole and before anything acts on it: past the bound,
                # the session ends with no byte, an honest `authenticate`
                # included (keystone K-02b-6, `-42-A` P4-c).
                if self._first_frame_past_bound(reader):
                    logger.info(
                        "[conn-close] peer=<pre-auth> reason=pre_establishment_"
                        "bytes — §4.10 (g): the first frame ends past the "
                        "bound, no byte is sent",
                    )
                    conn_state.end_without_byte = True
                    break

                # Per-request processing. A single bad request — malformed
                # included entities, an unexpected cap-chain wire shape from
                # another impl, etc. — MUST NOT tear down the connection.
                # Recover with an error response and keep serving (a graceful
                # reject, not a broken pipe).
                try:
                    msg_type = envelope.root.get("type", "")

                    # ⛔ **G1 (post-`0.8.3.41` -B DRAFT 5/6): before
                    # establishment only an EXECUTE can be an `authenticate`,
                    # so any other root ends the session with no byte — and
                    # nothing it carries is ingested.** An EXECUTE_RESPONSE
                    # root was logged and the session KEPT, after its
                    # `included` had been stored (go `-30-d` G1-b).
                    if not conn_state.connect.is_complete and msg_type != Execute.TYPE:
                        logger.info(
                            "[conn-close] reason=pre_establishment_non_execute "
                            "root=%s — G1: no byte is sent", msg_type,
                        )
                        conn_state.end_without_byte = True
                        break

                    # ⭐ **An inbound EXECUTE is NOT ingested here any more**
                    # (rev 7 R-1). Its `included` is request-scoped until
                    # `verify_request` has shown the chain is rooted at a
                    # party the operator chose; the dispatcher then ingests
                    # it durably, charged to that party
                    # (`ingest_inbound_execute`). **Nothing** is taken from an
                    # inbound EXECUTE's `included` now: S-9's carried peer
                    # revocation was the one exception and revision 12
                    # withdraws it.
                    #
                    # Everything else — an `EXECUTE_RESPONSE` to our own
                    # request, a notification on our own subscription — is an
                    # envelope **this peer solicited**, and is ingested as
                    # landed: those are the surfaces the generalization in
                    # `0.8.2.19` was written for, a target-minted credential
                    # that must later verify locally.
                    if msg_type != Execute.TYPE:
                        # Store all included entities in content store for
                        # provenance (§1.5), then bind any envelope-included
                        # signatures at V7 invariant pointer paths so
                        # substrate ops see them regardless of arrival path.
                        self._store_included_entities(envelope)
                        self._keep_received_capability_chains(envelope)

                    if msg_type == Execute.TYPE and conn_state.draining:
                        # ⭐ **§4.0 *Close*: a closing session admits
                        # nothing.** *"(1) … a later EXECUTE is refused
                        # `503 session_closing` … (2) … afterwards it reads
                        # and discards every EXECUTE without admitting it."*
                        # §5.2 places it *"before anything in it is read"*,
                        # so above member types: an EXECUTE whose `uri` is
                        # not text is answered `503` here, not `400`.
                        await self._refuse_session_closing(
                            writer, conn_state, envelope,
                        )
                        continue

                    if msg_type == Execute.TYPE:
                        data = envelope.root.get("data", {})
                        uri = data.get("uri", "")

                        # `EXTENSION-NETWORK` 1.12 §5.4 adaptive
                        # suppression: an inbound EXECUTE we are about to
                        # answer is activity, and *"an answered inbound ping
                        # is activity"* — so this stamp covers the
                        # counterpart's own keepalive, which is the common
                        # case on an otherwise-idle connection and the
                        # reason both ends pinging is not wasteful.
                        #
                        # Stamped on INBOUND frames only. Our own loop's
                        # ping does not come through here, which is what
                        # keeps the suppression window from silencing the
                        # loop on a connection whose only traffic is the
                        # loop itself.
                        conn_state.last_activity = time.monotonic()

                        # ------------------------------------------------
                        # ⭐ **MEMBER TYPES, AND IT RUNS HERE — BEFORE THE
                        # `uri` IS READ AS A PATH** (§5.2's first step;
                        # §4.7 **step 1a**, 0.8.3.29 D-1).
                        #
                        # > *"No later step can read a member it cannot
                        # > type: the address gate cannot gate a `uri` that
                        # > is not text."*
                        #
                        # ⛔ **Taken literally at this seat, and it had to
                        # be.** `extract_handler_path(uri)` on the integer
                        # `5` raises `TypeError`, the handler task dies and
                        # **nothing is written back** — go's
                        # `session_fold_member_types_before_signature`
                        # measured `500 internal_error` where the rule is
                        # `400 invalid_request`. `_handle_execute` already
                        # ran member types, but the discrimination **above**
                        # it reads the `uri` first, so the step was in the
                        # right order inside the wrong function.
                        #
                        # ⚠ **The two states answer differently, and §4.7
                        # says so in one sentence:** *"Before establishment,
                        # a frame is an `authenticate` when its `uri` and
                        # `operation` say so … A frame whose `uri` or
                        # `operation` is not text is **anything else**, and
                        # ends the session (§4.2)."* So an untypeable
                        # address is a coded `400` on an established
                        # session and a silent end before one — because
                        # before establishment nothing but `authenticate`
                        # is answered at all.
                        untypeable_address = not isinstance(
                            uri, str,
                        ) or not isinstance(data.get("operation"), str)
                        if untypeable_address and conn_state.is_connected:
                            await self._send_locked(
                                writer, conn_state,
                                Envelope(root=ExecuteResponse.bad_request(
                                    request_id=readable_request_id(data),
                                    message=(
                                        "`uri` and `operation` are "
                                        "`primitive/string`; member types "
                                        "precedes the address gate and the "
                                        "signature (§5.2, §4.7 step 1a)"
                                    ),
                                    code="invalid_request",
                                ).to_entity()),
                                request=envelope,
                            )
                            continue

                        # Extract handler-relative path from URI.
                        #
                        # ⚠ **`None` for an untypeable address, never a
                        # raise** — and letting this fall through is what
                        # keeps §4.2's disposition at ONE decision site.
                        # §4.7: *"a frame whose `uri` or `operation` is not
                        # text is **anything else**"*, so it is not
                        # `CONNECT_URI`, so it reaches the
                        # `not conn_state.is_connected` arm below, which is
                        # already §4.2's close-with-no-frame and is the only
                        # place that performs it.
                        #
                        # ⛔ **A second raise here failed
                        # `test_the_section_4_2_close_has_one_decision_site`,
                        # which is the gate working.** Its argument —
                        # *"a second raise-and-close pair is how one rule
                        # becomes two answers"* — is the §4.7-row-10 lesson,
                        # and the right response to it was to route the new
                        # input into the existing site rather than to move
                        # the gate's count.
                        from entity_core.utils.path import extract_handler_path
                        path = (
                            extract_handler_path(uri)
                            if not untypeable_address else None
                        )

                        # Connect path - special-cased per spec. Stays
                        # INLINE: connect must complete (and write the
                        # AUTH response) before authenticated EXECUTEs
                        # can race.
                        if path == CONNECT_URI and not conn_state.is_connected:
                            try:
                                await self._handle_connect(
                                    envelope, conn_state, writer
                                )
                            except _EndSessionWithNoFrame as ended:
                                # §4.2: the one disposition that is not an
                                # answer. Breaking here, rather than inside
                                # the connect branch, is what guarantees
                                # nothing is written — the branch has two
                                # `send_envelope` calls after the decision
                                # point.
                                logger.info(
                                    "[conn-close] peer=<pre-auth> "
                                    "reason=not_authenticate_before_"
                                    "establishment op=%s", ended,
                                )
                                break
                            # ⭐ **§4.10 (e) and (f) are DISCHARGED HERE, and
                            # this is the only site that can discharge them.**
                            # A verified `authenticate` is the event both
                            # bounds are defined against — *"concurrent
                            # sessions whose initiator is not yet
                            # authenticated"* and *"time from accept to a
                            # verified `authenticate`"* — and until this
                            # revision nothing removed a session from either.
                            #
                            # ⛔ **Leaving an established session in the (e)
                            # list inverts the bound**: the eviction drops the
                            # OLDEST entry, so the longest-lived
                            # *authenticated* session is the first thing the
                            # next stranger's handshake tears down. A bound
                            # written to protect this peer becomes a lever for
                            # closing its established sessions, from
                            # unauthenticated input, at no cost.
                            #
                            # The deadline task re-reads `is_complete` when it
                            # fires, so cancelling is not what makes it
                            # correct — it is what stops one pending timer per
                            # live session for the whole deadline window.
                            if conn_state.connect.is_complete:
                                self._drop_unauthenticated(conn_state)
                                if not deadline_task.done():
                                    deadline_task.cancel()
                            else:
                                # ⭐ **§4.2's second half, which was built as
                                # a half: *"a refused `authenticate` is
                                # answered, THEN THE RESPONDER DRAINS AND
                                # CLOSES."*** The answer was built and the
                                # discard of pipelined frames was built; the
                                # close was not, so a refused stranger kept
                                # an open session — seven of go's
                                # `session_authenticate_*` rows failed as
                                # *"answered 401/… but then: the session
                                # stayed open past 5s"*, and the one row
                                # that passed did so only because its
                                # pipelined frame closed the session for a
                                # different reason.
                                #
                                # ⚠ **The drain is read-and-discard, not a
                                # sleep and not an immediate close.** Its
                                # purpose is the pipelined EXECUTEs §4.6
                                # lets an initiator send behind its
                                # `authenticate`: consuming them is what
                                # keeps the close from resetting a socket
                                # with unread bytes, which on this platform
                                # can discard the coded refusal we just
                                # wrote. Nothing read here is admitted.
                                #
                                # ⚠ **Every return that is not an
                                # establishment is a refusal**, not only a
                                # `ConnectError`: `_handle_connect` answers
                                # nothing but an `authenticate` now, and its
                                # step 1a and step 4 refusals returned with
                                # the session still reading — so a second
                                # `authenticate` behind them was answered.
                                await self._close_refused_authenticate(
                                    writer, deadline_task,
                                )
                                break
                        elif (
                            conn_state.is_connected
                            and is_reentry_grant(envelope)
                        ):
                            # EXTENSION-SIGNALING §6.5 (b): the dialer's
                            # reciprocal grant — the capability it minted FOR
                            # US, which is what lets this acceptor originate
                            # back over this same channel.
                            #
                            # Intercepted here rather than dispatched because
                            # the frame carries no author, capability or
                            # signature of its own. It CANNOT: it arrives
                            # before any authority relationship exists that
                            # would cover a deposit handler, and §4.4's
                            # default connection grants reach none. It
                            # self-verifies through the granter signature
                            # enclosed in the frame. (A departure from the
                            # folded carriage sentence, matching both shipped
                            # impls — see peer/reciprocal.py.)
                            #
                            # Best-effort by design: a malformed or
                            # mis-granted frame is logged and dropped,
                            # leaving us without originating authority — the
                            # pre-adoption state — and never breaks the
                            # connection. Fire-and-forget: no response.
                            self._accept_reciprocal_grant(envelope, conn_state)
                        elif not conn_state.is_connected:
                            # ⭐ **§4.2, rewritten by the session fold: before
                            # establishment the responder accepts ONLY
                            # `authenticate` and what is pipelined behind
                            # it. Anything else ENDS THE SESSION WITH NO
                            # FRAME.**
                            #
                            # ⛔ **This answered `401
                            # authentication_failed`** (CE-1, ruled at
                            # 0.8.2.5 and measured three-way on the wire),
                            # and that answer is withdrawn: §4.11 now scopes
                            # its coded-frame obligation to *"an established
                            # session, and to `authenticate` and what is
                            # pipelined behind it"*, because **before the
                            # responder's first frame no frame can be
                            # authenticated** — and after it, a frame that is
                            # not `authenticate` is not a request this
                            # responder has any way to answer as one.
                            #
                            # ⚠ **The pipelined arm is not here any more**, and
                            # it is not gone: §4.6 lets the initiator pipeline
                            # EXECUTEs behind its `authenticate`, and §4.2
                            # says a refused `authenticate` is answered and
                            # then *"EXECUTEs pipelined behind it are
                            # discarded, never admitted"*. This branch used to
                            # `continue` on such a frame — which discarded it
                            # correctly and then **waited for the next one
                            # forever**, so the refused session stayed open.
                            # The discard now runs inside
                            # `_close_refused_authenticate`, which is bounded
                            # and ends in the close §4.2 asks for; the loop
                            # never reaches this point with a refusal
                            # outstanding.
                            logger.info(
                                "[conn-close] peer=<pre-auth> "
                                "reason=not_authenticate_before_establishment "
                                "uri=%s — §4.2: the session ends with no "
                                "frame", uri[:64],
                            )
                            break
                        else:
                            # Normal authenticated EXECUTE — spawn so the
                            # reader is free to consume the next frame
                            # concurrently. Bounded by the semaphore.
                            handler_task = asyncio.create_task(
                                self._run_handler_task(
                                    envelope, conn_state, writer,
                                )
                            )
                            pending_handlers.add(handler_task)
                            handler_task.add_done_callback(
                                pending_handlers.discard,
                            )

                    elif msg_type == ExecuteResponse.TYPE:
                        # V7 §6.11(b) / GUIDE-CONFORMANCE §7a.2a: a response on
                        # an accepted connection is the reply to a reentry
                        # EXECUTE this peer originated back over the same wire
                        # (outbound-to-a-caller-with-no-listener), resolved
                        # only if it passes §3.3's caller test.
                        #
                        # ⛔ **This popped by `request_id` and tested nothing**
                        # (go `-09-b` G-09b-4): an unsigned forgery naming a
                        # request py sent back over this session ended the
                        # wait, while the dialer's reader loop, one function
                        # away, ran the full test. One function now serves
                        # both. A response that fails it is discarded and
                        # counted, the request stays outstanding, and nothing
                        # is written back (§3.3).
                        verdict = accept_response(
                            conn_state.pending_reentry, envelope,
                            responder_identity=(
                                conn_state.session.remote_identity_entity()
                                if conn_state.session else None
                            ),
                        )
                        if verdict is not None:
                            conn_state.discarded_response_frames += 1
                            logger.warning(
                                "§3.3: EXECUTE_RESPONSE request_id=%r "
                                "discarded (%s), %d so far on this connection",
                                envelope.root.get("data", {}).get("request_id"),
                                verdict, conn_state.discarded_response_frames,
                            )

                    else:
                        # Unknown root message type. Gap-B (PROPOSAL §8.6):
                        # respond with a clean error envelope
                        # rather than silently dropping the connection — a
                        # validator probe should see "unknown_message_type"
                        # in the response, not a broken pipe. Stay on the
                        # connection: framing is intact; only the root type
                        # is unrecognized.
                        who = (
                            conn_state.session.remote_peer_id[:8]
                            if conn_state.session else "<pre-connect>"
                        )
                        # ⭐ **§4.2: before establishment this is *"anything
                        # else"* and the session ends with no frame.** An
                        # unknown root type is not `authenticate` by
                        # construction — `authenticate` is an EXECUTE — so
                        # there is nothing here the responder may answer as a
                        # request, and §4.11's coded-frame obligation is
                        # scoped to an established session (0.8.3.26).
                        #
                        # ⚠ **Gap B's finding is intact and its remedy moved
                        # one surface.** The defect it was written for was a
                        # *silent* `break` that reached a validator as a
                        # broken pipe with no diagnostic. The diagnostic is
                        # the log line below, which is where it has to live
                        # when the wire is not available to carry it — and
                        # the established arm still answers, which is the
                        # surface Gap B's probe runs on once peers have the
                        # session.
                        if not conn_state.connect.is_complete:
                            logger.info(
                                "[conn-close] peer=%s reason=unknown_root_type_"
                                "before_establishment type=%s — §4.2: the "
                                "session ends with no frame", who, msg_type,
                            )
                            break
                        logger.info(
                            "[conn-rx] peer=%s rejecting unknown root type=%s "
                            "(staying open)", who, msg_type,
                        )
                        # G2 (post-`0.8.3.41` -B): the id read, if it is
                        # text; otherwise `""`.
                        request_id = readable_request_id(envelope.root.get("data"))
                        response = ExecuteResponse.bad_request(
                            request_id=request_id,
                            message=f"unknown message type: {msg_type!r}",
                        )
                        try:
                            # ⛔ **The `else` arm here wrote this refusal
                            # UNSIGNED**, which is §3a's defect class exactly:
                            # a refusal on a path no probe drives. The split
                            # existed to skip the write lock before
                            # establishment, and the lock is harmless there —
                            # so both arms take the one signing seam.
                            #
                            # **F117 names the request here too, when it can
                            # be hashed.** This root is not an EXECUTE at all,
                            # which under DRAFT 3 put it in the `request_id`
                            # arm; under DRAFT 4 *"whatever it is refused
                            # for"* includes *"this is not a message type I
                            # serve"*. A root with no `type` still falls to
                            # the id arm, which is the one case left.
                            await self._send_locked(
                                writer, conn_state,
                                Envelope(root=response.to_entity()),
                                request=envelope,
                            )
                        except Exception as send_err:
                            logger.info(
                                "[conn-close] peer=%s reason=write_failed "
                                "while_responding_to=unknown_type exc=%s",
                                who, send_err,
                            )
                            break

                except asyncio.CancelledError:
                    break
                except Exception as e:
                    # Recoverable: this request blew up in pre-dispatch
                    # processing. Log it, answer with a clean error so the
                    # peer is not left hanging on a broken pipe, and continue
                    # serving the connection.
                    logger.exception(
                        "Request processing error (responding with error): "
                        "%s: %s", type(e).__name__, e,
                    )
                    await self._reject_request_with_error(
                        writer, conn_state, envelope, e,
                    )
                    if not conn_state.connect.is_complete:
                        # Before establishment the only frame that reaches
                        # here is the first `authenticate`, and it was just
                        # answered with a refusal.
                        await self._close_refused_authenticate(
                            writer, deadline_task,
                        )
                        break
                    continue

        except Exception as e:
            logger.exception(f"Connection error: {type(e).__name__}: {e}")
        finally:
            # Wake any reentry waiter so an in-flight outbound-over-inbound
            # EXECUTE doesn't hang for its full deadline when the connection
            # drops (V7 §6.11(b)). Mirrors Connection._reader_loop's finally.
            for rid, call in list(conn_state.pending_reentry.items()):
                if not call.future.done():
                    call.future.set_exception(
                        ConnectionError(
                            "connection closed before reentry response for "
                            f"request_id={rid!r}"
                        )
                    )
            conn_state.pending_reentry.clear()
            # `EXTENSION-NETWORK` 1.12 — the loop is scoped to the
            # connection *"for as long as it is held"*, so it ends here.
            # Cancelled BEFORE the reentry slots are cleared above would
            # race its in-flight ping; after, its future is already
            # resolved with the ConnectionError and the loop exits on its
            # own next tick regardless. Cancelling explicitly means the task
            # cannot outlive the writer it holds.
            self._cancel_accepted_keepalive(conn_state)
            # The §6.11(b) seam and the §6.5 (b) connection-scoped grant it
            # carries both die with the connection.
            self._unregister_inbound_reentry(conn_state)
            # Drain pending handler tasks before tearing down the writer.
            # If a peer disconnects mid-dispatch we let the handler finish
            # (it may have already produced its result; the write will
            # simply fail through the closed writer and the task will log
            # and exit). A short cap keeps shutdown bounded.
            if pending_handlers:
                done, still = await asyncio.wait(
                    pending_handlers, timeout=5.0,
                )
                for t in still:
                    t.cancel()
                if still:
                    await asyncio.gather(*still, return_exceptions=True)
            # ⭐ **§4.0 *Close* — OUR DIRECTION'S AUTHENTICATED END, and
            # nothing sent one until now.** *"(3) The other end, on `CLOSE`,
            # answers what it admitted and sends its own `CLOSE`. (4) The
            # transport ends after a peer has sent and received `CLOSE`;
            # ended otherwise, it was **truncated**."*
            #
            # ⛔ `SessionStream.send_close` had **no caller in this file**, so
            # every session this peer ended — an orderly `peer.stop()`, a
            # received `CLOSE`, a refused `authenticate` — ended as a
            # **truncation** at the counterparty, whose outstanding requests
            # then fail `connection_broken` *"outcome unknown"* instead of
            # the *"not admitted"* a clean close states. go's
            # `session_close_answers_admitted_then_closes` reads exactly
            # this: *"after answering, the peer did not send its own CLOSE
            # (EOF)"*.
            #
            # It goes **after** the handler drain, which is the ordering the
            # rule is about: `CLOSE` says *"I hold no admitted, unanswered
            # request"*, and sending it before those tasks finish would be a
            # false statement with their responses still to come.
            if (
                isinstance(writer, SessionStream)
                and not writer.close_sent
                and conn_state.connect.is_complete
                and not conn_state.end_without_byte
            ):
                try:
                    await writer.send_close()
                except Exception as close_err:  # noqa: BLE001
                    # Mid-frame, or the transport is already gone. Both are
                    # ends with no `CLOSE`, which is what a truncation IS —
                    # so there is nothing to repair here, only to record.
                    logger.debug(
                        "[conn-close] no `CLOSE` sent (%s): this direction "
                        "ends as a truncation", close_err,
                    )
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            # Ruling C (full tier): the responder's close transition —
            # flip `system/connection` to `closed` when the inbound
            # connection ends (EOF, error, cancel). CAS-guarded on the
            # entity this handler wrote at establish so a re-handshake's
            # fresh `active` is never clobbered. NOT a status demotion:
            # peer-status demotions stay at the §A1/§5.4 seams only.
            if (
                conn_state.session is not None
                and conn_state.connection_entity_hash is not None
            ):
                from entity_core.peer import liveness
                liveness.remove_connection_entry(
                    self.emit_pathway,
                    self.content_store,
                    self.entity_tree,
                    conn_state.session.remote_identity_hash,
                    session=conn_state.session.session_id,
                    expected_hash=conn_state.connection_entity_hash,
                )
            # The connection ends, so its grant's retention ends with it
            # (companion item 6). ⚠ **In the `finally`**, because a connection
            # that dies mid-frame is the common case and a retention that only
            # releases on a clean close holds its grant for the peer's
            # lifetime — one entry per connection, which §4.10(b) is about.
            if conn_state.connection_grant_effect is not None:
                self.emit_pathway.retentions.release(
                    conn_state.connection_grant_effect,
                )
                conn_state.connection_grant_effect = None
            if task:
                self._connections.discard(task)
            self._live_sessions.pop(id(conn_state), None)
            self._drop_unauthenticated(conn_state)
            if not deadline_task.done():
                deadline_task.cancel()

    def _declared_constraint_keys(self, handler_pattern: str) -> frozenset[str]:
        """S-13: the `constraints` keys ``handler_pattern`` declares it enforces.

        Read from the **stored `system/handler`**, as S-13 pins it — not from
        the manifest. The manifest path is writable by anyone holding a
        capability on it, so reading declarations there would let a caller
        widen what a grant entry may carry by rebinding one entity.

        Returns an **empty frozenset** for a handler that declares none, which
        is deliberately a different value from ``None``: empty means *"this
        handler enforces no constraint key, so any entry carrying one is
        unreadable here"*, and `None` means *"declarations were never
        resolved"* and skips the test entirely.
        """
        registered = self._resolve_handler(handler_pattern)
        pattern = registered.pattern if registered is not None else handler_pattern
        bound = self.entity_tree.get(pattern)
        if isinstance(bound, (bytes, bytearray)) and bound:
            stored = self.content_store.get(bytes(bound))
            if stored is not None and stored.type == "system/handler":
                declared = stored.data.get("constraint_keys")
                if isinstance(declared, list):
                    return frozenset(
                        k for k in declared if isinstance(k, str)
                    )
        # A handler with no stored `system/handler` entity (the built-ins
        # before `register` runs, and the bootstrap connect handler) declares
        # nothing. Falling back to the in-process manifest would read a
        # declaration the dispatcher is told not to trust; falling back to
        # `None` would switch the check off for every built-in, which is the
        # majority of this peer's surface.
        return frozenset()

    # ⚠ **`_key_refuses_authentication` is GONE** (revision 12). It answered
    # *"is this key revoked, or denied without `before`"* for `authenticate`
    # (§4.6 step 4) and `connect:renew`. S-9 is withdrawn, both call sites
    # are deleted, and the predicate goes with them rather than staying as a
    # named `False` nothing reads.

    def _record_issuance(self, token: Any) -> bytes:
        """Write the issuance record of a root this peer just signed (-K §5.1).

        The one recorder every kernel mint site calls before the root leaves
        the peer. Raises :class:`~entity_core.capability.issuance.IssuanceRecordError`
        when the write does not land; the site then delivers nothing.
        """
        from entity_core.capability.issuance import record_issuance

        return record_issuance(self.emit_pathway, token)

    def issued_roots_for(self, identity_hash: bytes) -> IssuedRoots:
        """Every unrevoked root this peer issued to ``identity_hash``, and what
        it could not judge (core `-F` F3, as F14 restates it).

        The tokens `authenticate`, `renew` and the dialer's grant delivered and
        those `request` minted alike, named from the issuance records and from
        the chains this peer's stored authority rests on. A peer operator
        withdrawing an identity writes its policy entry first, then `revoke`s
        every hash in ``.roots`` (§6.2 *Withdrawal reaches live connections*):
        a `revoke` before the write can be undone by a renewal that mints from
        the old entry.

        ⛔ **The withdrawal is not complete unless ``.complete``** — each entry
        in ``.unjudged`` may rest on one of the identity's roots, and stays
        a gap until it is repaired or removed and the naming is run again.
        """
        from entity_core.capability.issuance import issued_roots_for

        return issued_roots_for(
            self.entity_tree, self.content_store, identity_hash,
            now_ms=int(time.time() * 1000),
            is_revoked=self._capability_hash_is_revoked,
        )

    def _capability_hash_is_revoked(self, link_hash: bytes) -> bool:
        """Does a marker or the bounded cache name ``link_hash``? (S-7, rev 9)

        The handshake's reuse and mint guards need *"is this exact token
        revoked"* — **not** `is_revoked`, which walks a chain and asks about
        keys as well. Here the question is about one hash: the token we are
        about to hand back, or the bytes we have just computed for a fresh
        one.

        ⚠ **One store to read, since revision 10.** This check read the
        bounded marker cache beside the subtree while a revoke of unknown
        lifetime was held rather than bound; that revoke is refused now, so
        the subtree is the whole answer.
        """
        from entity_core.capability.revocation import marker_exists

        return marker_exists(self.entity_tree, bytes(link_hash))

    def _inbound_sem(self) -> asyncio.Semaphore:
        """Lazy accessor for the per-peer inbound concurrency semaphore.

        Constructed inside the running event loop on first use so it
        binds to the correct loop.
        """
        if self._inbound_semaphore_obj is None:
            self._inbound_semaphore_obj = asyncio.Semaphore(
                self._inbound_semaphore_size,
            )
        return self._inbound_semaphore_obj

    async def _reject_request_with_error(
        self,
        writer: asyncio.StreamWriter,
        conn_state: PeerConnectionState,
        envelope: Envelope,
        exc: Exception,
    ) -> None:
        """Send a clean error response for a request that raised in
        pre-dispatch processing, so a single bad request yields a graceful
        rejection rather than a torn-down connection (broken pipe).

        Best-effort: only EXECUTE requests get a response (others have no
        request_id to answer); write failures are swallowed — the connection
        loop continues regardless.
        """
        try:
            root = envelope.root if isinstance(envelope.root, dict) else {}
            if root.get("type") != Execute.TYPE:
                return
            # G2: a non-text `request_id` is answered with `""`.
            request_id = readable_request_id(root.get("data"))
            # §3a / DRAFT 6: the refusal names **the envelope** (its `name`,
            # set at admission and nowhere else, read by `_send_locked`). Not
            # the root's hash — F117's reading, withdrawn — because a name
            # that does not cover `included` lets a broken copy of this
            # request collect a refusal under its name (F120).
            from entity_core.storage.errors import StorageError

            if isinstance(exc, StorageError):
                # §3.3's `500` row: a store failure is `storage_error` (or
                # `507 storage_full`), as at the handler-path catch — never
                # `internal_error`, and never the absence it could not read.
                response = ExecuteResponse(
                    request_id=request_id,
                    status=Uint(exc.status),
                    result={"code": exc.code, "message": str(exc)},
                )
            else:
                response = ExecuteResponse.error(
                    request_id=request_id,
                    message=f"request processing failed: {type(exc).__name__}",
                )
            await self._send_locked(
                writer, conn_state, Envelope(root=response.to_entity()),
                request=envelope,
            )
        except Exception:
            logger.debug(
                "failed to send error response for rejected request",
                exc_info=True,
            )

    async def _emit_decode_refusal(
        self,
        writer: asyncio.StreamWriter,
        conn_state: PeerConnectionState,
        exc: BaseException,
    ) -> None:
        """§5.2a (0.8.2.24 N4) — the coded frame a decode-boundary refusal owes.

        .. rubric:: Two failures reach this seam and they are NOT the same row

        ``recv_envelope`` refuses for two reasons, and this peer answers them
        with two codes:

        * a **hash-binding** failure (``HashValidationError``) →
          **400 ``hash_mismatch``**. This is N3's subject, pinned in the
          imperative at 0.8.2.24 and the same code+condition
          ``EXTENSION-CONTENT`` §6.3 and ``EXTENSION-TREE`` Appendix A already
          define for a mis-keyed ``included`` entry. ``400
          non_canonical_ecf`` is explicitly non-conformant here: ``§5.4``
          defines that code for CBOR **tag-policy** violations, and a
          mis-keyed entry carries no tag — its encoding is canonical and what
          is false is the claim the key makes.
        * a **framing** failure (undecodable CBOR, a truncated payload) →
          **400 ``invalid_request``**, §3.3's declared default for 400.

        ⚠ **The second arm is this seat reading N4 narrowly, and it is
        routed.** N4's sentence says a decode-boundary refusal *"MUST emit the
        coded response above"*, and the response above is ``hash_mismatch``.
        Read literally that answers ``hash_mismatch`` to a caller whose bytes
        were truncated — which is the exact defect arch corrected in the same
        delta when it refused ``non_canonical_ecf``: *"the remedy the code
        selects sends an honest caller to the wrong layer."* Telling someone
        with a short read to go check their hashes is that sentence again.

        ``entity-core-go`` does not have to make this choice: their edit sits
        at ``validateRecv → ValidateAll``, which is the hash step alone, and
        their own note says *"every ``ValidateAll`` failure is a hash-binding
        failure."* py's decode boundary carries both, so py is the seat that
        has to answer it. Filed rather than papered over.

        .. rubric:: Best-effort, and it really is best-effort

        Framing is untrusted by the time we get here, and the connection is
        about to close, so a failure to write is swallowed: the obligation is
        to *try* before closing, and a peer that raised out of its own refusal
        path would turn a coded refusal back into a bare close.
        """
        from entity_core.protocol.framing import FramingError, HashValidationError

        status = 400
        if isinstance(exc, HashValidationError):
            code = "hash_mismatch"
            # None when the ROOT is what failed — §4.10(a)'s "otherwise MUST
            # make a best-effort coded frame" arm, with an empty id.
            request_id = exc.request_id or ""
            message = (
                "entity hash binding is false at the decode boundary "
                f"(§5.2a, 0.8.2.24): {exc}"
            )
        elif isinstance(exc, FramingError):
            # §4.11 (0.8.2.25) — THE FRAME OBLIGATION BELONGS TO THE CLASS;
            # THE CODE BELONGS TO THE CAUSE. The pair travels on the
            # exception, so a fourth cause added to `recv_envelope` cannot
            # inherit a third cause's remedy by falling through to an `else`.
            #
            # ⛔ This branch used to be that `else`, and it answered `400
            # invalid_request` for EVERY FramingError — including the oversize
            # check, which §4.10(a) has always given `413
            # payload_too_large`. One code for three causes is the defect
            # §4.11 was written to state generally: *"a code that is merely in
            # the right family is still wrong."*
            status = exc.status
            code = exc.code
            # §5.2a — **and the CORRELATION belongs to the cause too** (0.8.3.23).
            # This was a flat `""` for every `FramingError`, which was right
            # while every one of them meant *the bytes did not parse*: there is
            # no id to read in a truncated or undecodable frame. `.23` adds a
            # member whose frame **decoded** — a non-canonical encoding — and
            # that one is carrying a readable `request_id`.
            #
            # ⛔ Measured while landing `.23`: with the id dropped, a caller
            # that sent a non-canonical frame got a **`TimeoutError`**, not a
            # `400`. The peer logged *"unmatched EXECUTE_RESPONSE
            # request_id=''"* and the refusal was correct and unreceivable —
            # §4.11's *"a drop blocks the caller to its own §6.11(c)
            # deadline"* reached through a coded frame that was actually sent.
            #
            # `getattr`, not `isinstance`, because the question is *"does this
            # cause know its id"* and the answer belongs to each exception
            # class rather than to a list maintained here. A fifth cause that
            # can correlate opts in by carrying the attribute.
            request_id = getattr(exc, "request_id", None) or ""
            message = f"frame did not decode (§4.11): {exc}"
        else:
            status = 400
            code = "invalid_request"
            request_id = ""
            message = f"frame did not decode (§4.11): {exc}"

        # ⭐ **A PRE-ADMISSION REFUSAL NAMES NOTHING — DRAFT 6 §1, and this is
        # a WITHDRAWAL of what this seat shipped two rounds running.**
        #
        # > *"The responder names an envelope only after it has established it:
        # > canonical over the whole frame, the root is an entity, every hash
        # > binds. **Short of that, the response carries no `request`.**"*
        #
        # Every refusal reaching this seam is by definition short of that — it
        # is raised *by* the admission boundary — so there is no name to carry
        # and the `request` argument is omitted rather than computed.
        #
        # ⛔ **F114 then F117 both named these refusals, and DRAFT 6 unnames
        # them.** F114 gave a decoded-but-unhashable root its `request_id`;
        # F117 widened it to *"a root whose content hash the responder can
        # compute is named by that hash, whatever it is refused for"*, and this
        # peer shipped both. F120 is why neither survives: `request` did not
        # cover `included`, so a **copy** of an honest request — same root,
        # author's signature altered — carried the honest request's name, and
        # its refusal ended the honest request's wait. Anyone on the path could
        # write one. The name now covers the whole envelope and is issued only
        # on establishment, which costs exactly this: *"a request that fails its
        # own hash, is not canonical, or names a format the responder does not
        # run is refused with no name, and its sender waits to its deadline.
        # Only a broken sender, or someone on the path, makes one."*
        #
        # ⚠ **The `request_id` survives and is NOT a second way to name.**
        # DRAFT 6 withdrew the id-only *match* (*"nothing is matched by
        # `request_id` alone"*), so this value is §5.2a correlation for a log
        # and a human, carried because *"a refusal MAY carry the `request_id`
        # it read; nothing depends on it"* — and it is the only diagnostic a
        # sender of a bad frame gets, which is the one real cost of the rule.
        #
        # ⛔ **Signed either way.** §4.11's uncorrelated refusal is *"signed, it
        # ends nothing"* — not decoration: over a binding that is not secure an
        # unsigned refusal is discarded by a conformant caller, which turns a
        # coded refusal back into the timeout §4.11 exists to remove. Five of
        # go's own refusals shipped unsigned on exactly these paths.
        try:
            response = ExecuteResponse(
                request_id=request_id,
                status=Uint(status),
                result={"code": code, "message": message},
            )
            await self._send_locked(
                writer, conn_state, Envelope(root=response.to_entity()),
            )
            logger.debug(
                "[decode-refusal] -> response status=%d code=%s request_id=%s "
                "request=<none> (DRAFT 6: a frame short of establishment is "
                "not named)",
                status, code, request_id or "<none>",
            )
        except Exception as write_error:  # pragma: no cover - best effort
            logger.info(
                "[decode-refusal] could not put the coded frame on the wire "
                "before closing: %s", write_error,
            )

    async def _send_locked(
        self,
        writer: asyncio.StreamWriter,
        conn_state: PeerConnectionState,
        envelope: Envelope,
        *,
        request: Envelope | None = None,
    ) -> None:
        """Serialized outbound write helper (V7 v7.48 §4.8, A.2) — **and §3a**.

        Acquires the per-connection write lock so multiple concurrent
        handler tasks cannot interleave bytes mid-frame on the same
        StreamWriter. Failures are logged at debug; the caller's task
        context decides whether to escalate.

        .. rubric:: §3a is applied HERE, and that placement is the design

        > *"Every EXECUTE_RESPONSE is signed by its responder `[MUST]` … and
        > carries `request`, the content hash of the EXECUTE it answers."*

        ⛔ **go shipped FIVE unsigned refusals** in its own build of §3a — the
        `503 session_closing` and four replies the connection reader builds
        itself — *"and no existing check sent those frames over plain."* Over
        plain a caller throws an unsigned reply away and waits out its
        timeout, so the defect is a hang rather than an error. The cause is
        structural: a MUST applied at 38 call sites is 38 chances to forget
        it, and the paths that get forgotten are the refusal paths no probe
        drives.

        **So every response this peer writes to a connection passes through
        this one function, and this function signs it.** A new refusal path
        added tomorrow is signed because it writes here, not because its
        author read §3a.

        ``request`` is the envelope being answered, **as received**: its
        :attr:`Envelope.name` (set at admission and nowhere else, F112) is the
        `request` the response carries. ``None`` is §4.11's uncorrelated
        refusal, a frame with nothing to answer, and is never *"the caller did
        not thread it through"*; the signature is produced either way.

        .. rubric:: `-M` M2 is applied here too, for the same reason

        > *"A response that carries `request` and answers a request whose
        > `author` is not the session's peer carries the responder's identity
        > entity in `included` `[MUST]`: the `202`, and every refusal from
        > member types on (§5.2)."* (§3.3, `-M` Am. 1 §9.2)

        The request and the session are both in hand here and nowhere else
        that every response passes, so a refusal path added tomorrow carries
        the identity because it writes here, as it is signed because it
        writes here. RESP-IDENT-2 holds it at member types and at the chain
        (`test_m2_a_response_to_another_author_carries_the_responders_
        identity.py`); go's peer missed the member-types refusal because its
        replies before dispatch did not pass one function.
        """
        if (
            isinstance(envelope.root, dict)
            and envelope.root.get("type") == ExecuteResponse.TYPE
        ):
            from entity_core.protocol.auth import create_identity_entity
            from entity_core.protocol.signed_response import (
                responder_identity_travels,
                sign_response_envelope,
            )

            session = conn_state.session
            responder_identity = (
                create_identity_entity(self.keypair).to_dict(include_hash=True)
                if responder_identity_travels(
                    request,
                    session.remote_identity_hash if session is not None else None,
                )
                else None
            )
            # §4.5a item 1: framing follows the CONNECTION's format, never the
            # home. Before `authenticate` negotiates it this is the floor
            # default, which is item 1b's format for a pre-establishment
            # refusal. The identity is item 1a's: pinned to the floor.
            envelope = sign_response_envelope(
                self.keypair,
                self._get_local_identity_hash(),
                envelope,
                request.name if request is not None else None,
                algorithm=conn_state.connect.active_hash_format,
                responder_identity=responder_identity,
            )
        async with conn_state.get_write_lock():
            await send_envelope(writer, envelope)

    async def _refuse_session_closing(
        self,
        writer: Any,
        conn_state: PeerConnectionState,
        envelope: Envelope,
    ) -> None:
        """§4.0 *Close* (1)–(2) for one EXECUTE a closing session read.

        Refused `503 session_closing` while this end has not sent its
        `CLOSE`; read and discarded once it has, since nothing is written
        after `CLOSE` in a direction. One function for both ends of a
        session: the serving loop of one this peer accepted, and the reader
        of one it dialed (`Connection.drain`).
        """
        if getattr(writer, "close_sent", False):
            return
        await self._send_locked(
            writer, conn_state,
            Envelope(root=ExecuteResponse.session_closing(
                readable_request_id(envelope.root.get("data")),
            ).to_entity()),
            request=envelope,
        )

    async def _run_handler_task(
        self,
        envelope: Envelope,
        conn_state: PeerConnectionState,
        writer: asyncio.StreamWriter,
    ) -> None:
        """Per-frame handler task wrapper (V7 v7.48 §4.8, A.2).

        Acquires the inbound semaphore to bound concurrent handler
        execution per peer, then dispatches. Exceptions are logged here
        so they don't propagate into the reader loop and tear the
        connection down.
        """
        from entity_core.storage.errors import StorageError

        sem = self._inbound_sem()
        try:
            async with sem:
                await self._handle_execute(envelope, conn_state, writer)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.exception(
                "inbound handler task failed: %s: %s",
                type(exc).__name__, exc,
            )
            # ⛔ **A store failure in pre-dispatch verification is answered,
            # `500 storage_error`** (-K §3.3's `500` row; DRAFT 3 Amendment 1
            # item 3). A marker, record or chain-parent read that fails inside
            # `verify_request_integrity` raised to here, and here only logged
            # it: the caller got NO response at all. Never `not revoked`, and
            # never silence either.
            if isinstance(exc, StorageError):
                await self._reject_request_with_error(
                    writer, conn_state, envelope, exc,
                )

    async def _handle_connect(
        self,
        envelope: Envelope,
        conn_state: PeerConnectionState,
        writer: asyncio.StreamWriter,
    ) -> None:
        """Handle connect EXECUTE messages.


        Args:
            envelope: The EXECUTE envelope.
            conn_state: Connection state with connect tracking.
            writer: Stream writer for sending responses.
        """
        data = envelope.root.get("data", {})
        request_id = data.get("request_id", "")
        operation = data.get("operation", "")
        # ⭐ **§3a: every response names the request it answers**, and the
        # `authenticate` response is one of them
        # (`session_authenticate_response_signed_names_its_request`). The hash
        # is the root's **as received** (F112): *"the `authenticate` EXECUTE is
        # hashed under ECFv1-SHA-256 (§4.5a item 1b) even when the response is
        # authored under another format"* — which holds here by construction,
        # because the value is the one the wire carried and the admission
        # boundary validated (`envelope.name`), not a local re-encode under
        # the active format. Every response below passes `request=envelope`.
        # Per §3.4, params is entity-shaped on the wire. We keep it
        # entity-shaped for handlers — connect authenticate needs the
        # envelope (including content_hash) for signature verification,
        # and other handlers already use a ``params.get("data", params)``
        # shim to tolerate both forms.
        params = data.get("params", {})

        # ⭐ **§4.2: before establishment the responder answers ONE frame,
        # the session's first `authenticate`; anything else ends the session
        # with no frame** — and that is decided by `uri` and `operation`
        # alone, BEFORE step 1a. §4.7: *"Before establishment, a frame is an
        # `authenticate` when its `uri` and `operation` say so; every other
        # member is judged by member types"* — so member types are judged
        # only on a frame that IS one.
        #
        # ⛔ **This sat in the last `else` of the operation dispatch**, below
        # step 1a, `501` and step 4, so a pre-establishment `renew` whose
        # `expires_at` was text was answered `400 invalid_request` (762
        # bytes) instead of ending with no byte (`-42-A` P3-a, go
        # `ROUTING-2026-12-02-d-…` P-02d-2), and an unimplemented operation
        # was answered `501`. It replaced `409 connection_sequence_error`,
        # retired at 0.8.3.26.
        if not conn_state.connect.is_complete and operation != "authenticate":
            logger.info(
                "[conn-close] peer=<pre-auth> reason=%s_before_"
                "establishment — §4.2: the session ends with no frame",
                operation,
            )
            raise _EndSessionWithNoFrame(operation)

        # ------------------------------------------------------------------
        # ⭐ **§4.7 STEP 1a — MEMBER TYPES, ON THE CONNECT PATH TOO**
        # (0.8.3.29 D-1), and it precedes steps 2, 3 and 4.
        #
        # > *"**Member types** (§5.2's first step, here too `[MUST]`) — a
        # > member of the EXECUTE's `data` that does not have its declared
        # > type, typed to the depth §5.2 states: `400 invalid_request`. No
        # > later step can read a member it cannot type, and every EXECUTE
        # > path shares this one rule. … **Before establishment, a frame is
        # > an `authenticate` when its `uri` and `operation` say so; every
        # > other member is judged by member types, and an `authenticate`
        # > refused there is refused as this section refuses an
        # > `authenticate`.**"*
        #
        # ⛔ **This peer judged NO member on the connect path**, and go's
        # `session_amend_d1_authenticate_member_types` measured the cost in
        # the plainest possible terms: an `authenticate` carrying
        # `audience: 1` before establishment answered **`200`** — *"200
        # means the member was never judged"*, and the session established.
        #
        # ⚠ **Step 1a is a DIFFERENT step from step 4, and the distinction
        # is the order.** Step 4 refuses a connect EXECUTE for *carrying*
        # `author`/`capability`/`audience`/`expires_at` at all, **after**
        # `501` and `409` (D-6, D-13). Step 1a refuses a member that does
        # not **type**, **before** them. So a mistyped `audience` on a
        # second `authenticate` is `400` (step 1a) while a well-typed one is
        # `409` first (step 3) and `400` second (step 4) — one field, two
        # steps, and only the order tells them apart. Both of go's rows
        # drive exactly that pair.
        # ------------------------------------------------------------------
        # Core `-L` L1: a `params` under a format this peer does not run is
        # member types' last test, `400 unsupported_content_hash_format`,
        # reached only once every member typed (malformed wins).
        connect_member_refusal = execute_member_types_refusal(data)
        if connect_member_refusal is not None:
            member_code, connect_member_defect = connect_member_refusal
            response = ExecuteResponse.bad_request(
                request_id=readable_request_id(data),
                message=(
                    f"{connect_member_defect} (§4.7 step 1a, §5.2's member "
                    f"types — judged before `501`, `409` and step 4)"
                ),
                code=member_code,
            )
            await self._send_locked(
                writer, conn_state, Envelope(root=response.to_entity()),
                request=envelope,
            )
            return

        # §4.7's own row, and **step 2 of its refusal order**: "a well-formed
        # connect operation the responder does not implement — `501
        # unsupported_operation`, in any state" (0.8.3.10). State-independent,
        # so it is classified before any phase is read: the alternative is a
        # peer that answers one row for `frobnicate` pre-hello and
        # `connection_already_established` for the same frame one round-trip
        # later, which is two rows for one input.
        #
        # ⚠ **This was `400 invalid_request` until 0.8.3.10 was absorbed**, and
        # the code was wrong for the reason §4.7 gives: `invalid_request` names
        # the remedy *fix your request*, which a well-formed call to an
        # operation that exists in no state does not have. The connect handler
        # IS registered at this path and does not implement the named
        # operation, which is §3.3's 501 row. 0.8.2.4 had put both this and the
        # state conflict on one row with one code; 0.8.3.10 split them.
        #
        # §3.3's "501 only after `check_permission`" ordering is vacuous here
        # and deliberately so: connect is pre-authorized in **every** state
        # (§4.2; §6.5's chart said "AND not established" and was stale since
        # 0.8.2.6, corrected at 0.8.3.14), so there is no permission check this
        # could leak past.
        if operation not in IMPLEMENTED_CONNECT_OPERATIONS:
            response = ExecuteResponse.unsupported_operation(
                request_id=request_id,
                message=f"Unimplemented connect operation: {operation}",
            )
            await self._send_locked(writer, conn_state, Envelope(root=response.to_entity()),
                request=envelope,
            )
            return

        if conn_state.connect.is_complete:
            # ⛔ **The `401 invalid_nonce` arm for a second `authenticate` is
            # GONE** (0.8.3.26): the code is retired and MUST NOT be emitted.
            # §4.7 step 3 is the one answer for an implemented operation the
            # state forbids, and a second `authenticate` is its named
            # example — *"a second `authenticate` is 409
            # `connection_already_established`."* The old split existed
            # because a consumed nonce and an established session were two
            # states; with no nonce there is one.
            response = ExecuteResponse.conflict(
                request_id=request_id,
                message=(
                    "a second `authenticate` on an established session "
                    "(§4.7 refusal order step 3)"
                ),
                code="connection_already_established",
            )
            await self._send_locked(writer, conn_state, Envelope(root=response.to_entity()),
                request=envelope,
            )
            return

        # §4.7 STEP 4 on the ESTABLISHING `authenticate` too — it is a connect
        # EXECUTE. ⛔ Only the established-session path ran it, so an
        # `authenticate` carrying `author`, `capability`, `audience` or
        # `expires_at` established the session (conformance
        # `ROUTING-2026-11-28-f-entity-core-py-five-session-rules-the-peer-breaks-at-0-8-3-40`,
        # `CORE-CONNECT-BARE-2`); `renew` was refused correctly.
        refusal = _connect_member_refusal(data, request_id)
        if refusal is not None:
            await self._send_locked(
                writer, conn_state, Envelope(root=refusal.to_entity()),
                request=envelope,
            )
            return

        try:
            # ⛔ **There is no `hello` branch** (0.8.3.26): the hello is the
            # responder's first frame, sent unprompted at establishment, and
            # `hello` is not in `IMPLEMENTED_CONNECT_OPERATIONS` — so a
            # `connect:hello` arriving here is answered `501` by the gate
            # above, which is §3.3's row for a registered handler and an
            # unimplemented operation.
            if operation == "authenticate":
                # ⚠ **The claimed `peer_id` comes from THIS frame now.** It
                # used to be `conn_state.connect.remote_peer_id`, set when
                # the initiator's `hello` arrived — and there is no such
                # hello: `authenticate` is the first and only place the
                # initiator names itself (§4.6).
                #
                # It is **claimed, not authenticated**, at this point. That
                # is safe here and the reason is structural rather than a
                # judgement: nothing below is put on the wire or written to
                # the tree until `handle_connect_authenticate` returns, and
                # it raises on every §4.6 failure. The grant assembly that
                # follows is a *read* keyed by a value a caller supplied, so
                # the worst a false claim buys is the assembly's cost — and
                # the token it would authorize is never minted.
                claimed_peer_id = (params.get("data") or {}).get("peer_id", "")
                conn_state.connect.remote_peer_id = claimed_peer_id

                # V7 v7.69 §1.8 — the connecting peer's authored identity hash
                # (the session proof's `signer`). Keying the resolver and R6
                # session on this wire-authored value (not a local recompute)
                # keeps it byte-equal to the cap grantee under §4.5a.
                remote_identity_hash = _grantee_identity_hash(
                    envelope, params, claimed_peer_id,
                )
                # Determine grants based on peer identity. The §4.4 assembly
                # (floor ∪ policy, advertisement-filtered) — the SAME one the
                # §6.5 (b) reciprocal mint runs, keyed on its counterpart.
                grants = self.assemble_inbound_grants(
                    conn_state.connect.remote_peer_id,
                    remote_identity_hash,
                )

                if grants is None:
                    # No grants - connect fails
                    response = ExecuteResponse.forbidden(
                        request_id=request_id,
                        message="No capability grant for this peer",
                    )
                    await self._send_locked(
                        writer, conn_state,
                        Envelope(root=response.to_entity()),
                        request=envelope,
                    )
                    return

                # R6 — granter-side R3a lookup. Read the cap we previously
                # minted for this peer from the session entity's
                # `minted_capability` field (§9.1 R6-a / R6-e). The
                # grants_fingerprint guard rejects a tree-cached cap whose
                # underlying grants no longer match what the resolver
                # returns now (so a runtime grants widen/narrow re-mints).
                #
                # §9.1 R6-d: the session entity's `chain` is the cap
                # delegation chain only (leaf→root) — it does NOT carry
                # the granter identity or cap signature. Reconstruct
                # those on reuse: granter identity is built from our own
                # keypair (we ARE the granter); cap signature is
                # deterministic ed25519 over the cap hash, so re-signing
                # produces a byte-identical signature entity.
                remote_peer_id = conn_state.connect.remote_peer_id
                grants_fp = _grants_fingerprint(grants)
                held_capability_arg = None
                # V7 v7.64 §1.4: session path is keyed on hex of the remote
                # `system/peer` content_hash. Both the read-cached-minted and
                # the later write_session below use the same identity-hash key.
                cached = (
                    read_minted_capability(
                        self.content_store, self.entity_tree, remote_identity_hash,
                    ) if remote_identity_hash else None
                )
                # V7 v7.69 §4.5a item 5 — a persistent cap cache does NOT
                # traverse a format downgrade: a cached cap authored under a
                # format other than the connection's active one MUST NOT be
                # reused. ⛔ **That guard is decided in
                # `handle_connect_authenticate`, not here.** Since 0.8.3.26 the
                # format is negotiated inside it (`check_declarations`), so
                # `conn_state.connect.active_hash_format` read here is still
                # the SHA-256 default: every SHA-384 reconnect minted fresh,
                # and R3a held only at the floor.
                if cached is not None:
                    cap_entity_c, _chain_c, _session_c = cached
                    cached_format = cap_entity_c.compute_hash()[0]
                    cap_grants = cap_entity_c.data.get("grants", []) or []
                    from entity_core.capability.grant import Grant
                    from entity_core.protocol.auth import (
                        create_identity_entity,
                        create_signature_entity,
                    )
                    try:
                        cap_grant_objs = [Grant.from_dict(g) for g in cap_grants]
                        cap_fp = _grants_fingerprint(cap_grant_objs)
                    except Exception:
                        cap_fp = None
                    if cap_fp == grants_fp:
                        # V7 v7.65 §2: system/peer data = (public_key, key_type) only.
                        # The cap signature is reconstructed under the cap's
                        # own format (reused only if that is the active one);
                        # the granter identity is not — §4.5a item 1a
                        # floor-pins it whatever the active value.
                        granter_id_c = create_identity_entity(self.keypair)
                        cap_sig_c = create_signature_entity(
                            self.keypair,
                            cap_entity_c.compute_hash(),
                            granter_id_c.compute_hash(),
                            algorithm=cached_format,
                        )
                        held_capability_arg = (cap_entity_c, granter_id_c, cap_sig_c)

                # ⛔ **One clock read for the mint and everything bounded
                # relative to it** (core -N; entity-core-go's trap): the
                # lifetime the entry's `expires_at` gives is a remainder the
                # mint adds to ITS `now`, so reading the two apart lets the
                # token outlive its entry by the gap.
                mint_now = int(time.time() * 1000)
                terms = self.handshake_terms_for(
                    remote_identity_hash, remote_peer_id, now_ms=mint_now,
                )
                (
                    conn_state.connect,
                    response,
                    response_envelope,
                    cap_triple,
                    minted_fresh,
                ) = handle_connect_authenticate(
                    conn_state.connect,
                    params,
                    envelope,
                    self.keypair,
                    grants,
                    held_capability=held_capability_arg,
                    # S-7/S-8, rev 9 — **the two things the mint needs from
                    # the peer, and neither is reachable from the handler.**
                    #
                    # `now_ms` is the verifier's clock, which under S-8 is
                    # the only clock the core reads. Revisions 4-10 read `F`
                    # from a `ValidityClock` here so a declared seam could
                    # move it; §0.4 withdraws that machinery.
                    #
                    # `hash_is_revoked` is the marker subtree **and the
                    # bounded cache**, which is what makes R3a's reuse rule
                    # meet revocation (R9-3). The handler holds no tree, so a
                    # `None` here is the check switched off — and that is the
                    # defect, not a configuration.
                    now_ms=mint_now,
                    hash_is_revoked=self._capability_hash_is_revoked,
                    # -K: reuse needs the record; a fresh mint writes it.
                    holds_issuance_record=lambda h: holds_issuance_record(self.entity_tree, h),
                    record_issuance=self._record_issuance,
                    # ⭐ **S-7 rev 10 — a stranger's authority expires, and a
                    # named key's lifetime is its policy entry's.** A lookup
                    # by key, never a reading of the grants assembled above:
                    # `_get_grants_for_peer` short-circuits on `debug_mode`
                    # and `admin_peer_ids` before it consults the policy
                    # table, so a lifetime derived from those grants would
                    # call a key the operator plainly named a stranger — on
                    # exactly the peer a conformance run uses.
                    expires_in_ms=terms.lifetime_ms,
                    # Core -N, §4.4: bounded by the caveats of the chain the
                    # live policy entry was minted under.
                    delegation_caveats=terms.delegation_caveats,
                )

                # R6 persistence: record the minted cap in the per-peer
                # session entity's `minted_capability` field (§9.1 R6-a
                # — granter side). Chain = [leaf] only (root cap has no
                # parent). Supporting entities (granter identity, cap
                # signature) are reconstructed on reuse — NOT in chain.
                # ⭐ **THE PEER KEEPS THE SIGNATURE OVER THE GRANT IT JUST
                # MINTED, AND WITHOUT IT NO DELEGATED SUB-DISPATCH VERIFIES.**
                #
                # C §3a: *"A peer keeps the signatures over its own handler
                # grants and seed capability at its own invariant pointers."*
                # The connection capability is the same row, and it is the
                # **parent of every chain a client presents** — so with the
                # signature unkept the chain walk answers *"no signature over
                # this capability by its granter verifies (depth 1)"* about a
                # signature this peer wrote itself, one second earlier.
                #
                # ⛔ **Found by the gate, and reported two layers from its
                # cause.** `signature_keep_released_at_its_end_event` mints a
                # child under the connection grant and presents it to
                # `compute:install`; the row's message was *"install under the
                # delegated link answered 403/capability_denied — the release
                # below is unattributable"*. A retention row, failing on an
                # authorization defect, failing on an unkept signature.
                #
                # ⚠ **`keep` refuses a target that is not held, and the
                # connection capability is bound at no path** — the content
                # store is not *held* (C item 3c). So this is a retention with
                # a real end event: the grant is retained for as long as the
                # connection, and `_handle_connection`'s teardown releases it.
                from entity_core.protocol.signature_binding import keep_signature
                from entity_core.storage.retention import Effect

                cap_entity, granter_id, cap_sig = cap_triple
                cap_hash_minted = cap_entity.compute_hash()
                if not self.content_store.has(cap_hash_minted):
                    self.content_store.put(cap_entity)
                connection_effect = Effect(
                    "connection-grant", f"session:{remote_peer_id}",
                )
                conn_state.connection_grant_effect = connection_effect
                self.emit_pathway.retentions.retain(
                    cap_hash_minted, connection_effect,
                )
                keep_outcome = keep_signature(
                    cap_sig, dict(granter_id.data or {}),
                    self.entity_tree, self.content_store,
                    is_held=self.emit_pathway.is_held,
                )
                if not keep_outcome.ok:
                    logger.warning(
                        "the connection grant's own signature was not kept at "
                        "%s: %s (%s) — a client's delegated chain will not "
                        "verify",
                        keep_outcome.path, keep_outcome.detail, keep_outcome.code,
                    )

                if minted_fresh:
                    # -F F1, §4.2 [MUST]: a mint revokes nothing. The slot
                    # names the new token for reuse; every earlier token of
                    # the identity stays as it was. A slot that cannot be
                    # written fails the mint: nothing is delivered.
                    try:
                        self._record_handshake_token(
                            remote_identity_hash, cap_entity,
                            remote_peer_id=remote_peer_id,
                            remote_public_key=conn_state.connect.remote_public_key_bytes,
                        )
                    except SessionWriteRefusedError as exc:
                        logger.warning(
                            "authenticate: the new handshake token could not "
                            "be recorded, so nothing is delivered: %s", exc,
                        )
                        await self._send_locked(
                            writer, conn_state,
                            Envelope(root=ExecuteResponse.error(
                                request_id=request_id,
                                message=(
                                    "the new handshake token could not be "
                                    "recorded (§4.2)"
                                ),
                            ).to_entity()),
                            request=envelope,
                        )
                        return

                # Set request_id on the response
                response.request_id = request_id
                # Rebuild envelope with correct request_id
                response_envelope = Envelope(
                    root=response.to_entity(),
                    included=response_envelope.included,
                )

                await self._send_locked(writer, conn_state, response_envelope,
                    request=envelope,
                )

                # Create session from connect state
                conn_state.session = Session(
                    local_peer_id=self.keypair.peer_id,
                    remote_peer_id=conn_state.connect.remote_peer_id,
                    remote_public_key=conn_state.connect.remote_public_key_bytes,
                )
                # EXTENSION-SIGNALING §6.5 (b): our own local classification
                # of this establishment (see `mark_rendezvous_establishment`).
                # Read from what WE know about how we met this peer — never
                # from the wire. Only a rendezvous-established acceptor
                # expects a reciprocal grant and pays the bounded wait.
                conn_state.established_via_rendezvous_key = (
                    conn_state.connect.remote_peer_id in self._rendezvous_peers
                )
                # V7 §6.11(b): register this accepted connection as an
                # origination seam for its peer. Until now reentry only
                # existed for a dispatch DESCENDING from an inbound request
                # (the conformance validator's B-no-listener case); a §6.5 (b)
                # acceptor originates SPONTANEOUSLY under the reciprocal
                # grant, with no inbound request to descend from, so the
                # seam has to be findable by peer-id.
                self._register_inbound_reentry(conn_state, writer)

                # Core §4.4, the other end of *"Both ends grant by one
                # rule"*: the dialer's `authenticate.grant` is its capability
                # for us, the authority we originate under on this
                # connection. Checked as go's `AcceptGrant` checks it — the
                # token the signed declaration names (never one picked out
                # of `included`), granted by the peer just authenticated, to
                # us — and connection-scoped, never written to the tree. A
                # grant that fails confers nothing and refuses nothing.
                self._accept_authenticate_grant(
                    conn_state, params, envelope, remote_identity_hash,
                )

                # `EXTENSION-NETWORK` 1.12 — the acceptor's own keepalive
                # loop, started at the same point the seam is registered
                # because both are properties of an *established* connection
                # and neither is reachable before it. Until this, the loop
                # ran on the dial path only, so a counterpart that stopped
                # without closing left this peer holding a dead socket with
                # no read error to notice.
                self._start_accepted_keepalive(conn_state, writer)

                # Amendment 12 §A3: `connected` on establish — the
                # responder end of the handshake (the dialer end writes
                # its own in RemoteConnectionPool). Soft-fail inside the
                # helpers; skipped when the identity hash isn't derivable.
                # Ruling C (full tier): the responder's `system/connection`
                # establish transition, written first so the status entity
                # can carry the path ref (mirrors the dialer's shape).
                from entity_core.peer import liveness
                ts = liveness.now_ms()
                # TCP hands us a real StreamWriter with a peername; the
                # HTTP layer hands a _CollectingWriter shim (no socket,
                # no peer address — one POST per envelope).
                peername = (
                    writer.get_extra_info("peername")
                    if hasattr(writer, "get_extra_info") else None
                )
                # `address` is EMPTY on the responder, deliberately.
                # EXTENSION-NETWORK §6.7.1 MUST 2: the observed transport
                # source MUST NOT be persisted to `system/connection.address`.
                # That field means *the endpoint I dial to reach this peer*
                # and is dialer-side state — the responder holds no dialable
                # address for the remote and correctly records nothing. An
                # accepted connection's ephemeral source port written here is
                # a routable-LOOKING value that routes nowhere, and both §10
                # dispatch and `system/peer/status` consume this field as
                # dialable. (This peer previously wrote `tcp://{peername}`
                # here; caught by the §6.7 MUST-2 vector. Go writes no
                # responder-side connection entity at all — we keep ours,
                # because the `active`→`closed` transition is a Ruling C
                # surface this peer ships, but it records no address.)
                conn_state.connection_entity_hash = (
                    liveness.write_connection_status(
                        self.emit_pathway,
                        remote_peer_id=conn_state.connect.remote_peer_id,
                        remote_identity_hash=(remote_identity_hash or b""),
                        transport="tcp" if peername else "http",
                        address="",
                        status="active",
                        established_at=ts,
                        # §3.13: keyed by session (C-2).
                        session=(
                            conn_state.session.session_id
                            if conn_state.session else ""
                        ),
                    )
                )
                liveness.write_peer_status(
                    self.emit_pathway,
                    local_peer_id=self.keypair.peer_id,
                    remote_peer_id=conn_state.connect.remote_peer_id,
                    remote_identity_hash=(remote_identity_hash or b""),
                    status=liveness.STATUS_CONNECTED,
                    connected_at=ts,
                    # C-2: the LIVE session's path, absent when none is
                    # live — see the dialer's own site for the full note.
                    connection_ref=(
                        liveness.connection_path(
                            remote_identity_hash,
                            conn_state.session.session_id
                            if conn_state.session else "",
                        )
                        if conn_state.connection_entity_hash is not None
                        and remote_identity_hash
                        else None
                    ),
                )

                logger.info(
                    f"Connect complete with {conn_state.session.remote_peer_id[:8]}..."
                )

        except ConnectError as e:
            logger.warning(f"Connect error: {e}")
            # V7 §4.7 — emit the canonical wire (status, code) PAIR. The code
            # half was fixed once already (e.g. "unsupported_key_type" for
            # v7.66 §4.4 surface 6, rather than collapsing every connect
            # failure to "bad_request"); the STATUS half was still collapsed
            # to 400 here, which is not a cosmetic difference — §4.7's table
            # is a list of (failure, code, status) triples and three of its
            # ten rows are 401. A pre-hello `authenticate` (FM-1, row 6) is
            # `401 invalid_nonce`, and emitting `400 invalid_nonce` for it
            # would be as non-conformant as the `400 bad_request` it replaced.
            #
            # Unset status keeps the §4.7 default: 400. A refusal that wants
            # another status says so at the raise, where the failure mode is
            # known — deriving it here from the code would put the §4.7 table
            # in two places.
            #
            code = getattr(e, "code", "invalid_request")
            status = getattr(e, "status", None) or 400
            if status == 401:
                response = ExecuteResponse.unauthorized(
                    request_id=request_id, message=str(e), code=code,
                )
            elif status == 409:
                response = ExecuteResponse.conflict(
                    request_id=request_id, message=str(e), code=code,
                )
            elif status == 400:
                response = ExecuteResponse.bad_request(
                    request_id=request_id, message=str(e), code=code,
                )
            else:
                # ⛔ **Any other status the raise named is the status sent.**
                # This arm answered everything that was not 401/409 as `400`,
                # so `_mint_unrevoked`'s `403 capability_revoked` went out as
                # `400 capability_revoked`, and -K's failed record write as
                # `400 storage_error` where §3.3 says `500` (or `507`).
                response = ExecuteResponse(
                    request_id=request_id, status=Uint(status),
                    result={"code": code, "message": str(e)},
                )
            await self._send_locked(writer, conn_state, Envelope(root=response.to_entity()),
                request=envelope,
            )

    async def establish_via_rendezvous(self, peer_id: str) -> Any:
        """Establish with ``peer_id`` as a §3-rendezvous-met counterpart.

        The EXTENSION-SIGNALING §6.5 (b) trigger-(b) entry point: both
        peers agreed a rendezvous key out of band, met at it, and *that*
        mutual bringing of the key is the authorization act — so after the
        channel opens either peer may originate, and this dial mints the
        acceptor's half of that authority.

        Classifies **both** roles locally, because either side may end up
        the dialer: the dial carries the discriminator (which fires the
        mint), and `mark_rendezvous_establishment` records the peer so a
        connection *they* open is classified the same way. Nothing about
        the classification is exchanged.

        Callers: the signaling meet driver today; the §7 punch at the same
        site when it lands.
        """
        self.mark_rendezvous_establishment(peer_id)
        return await self._remote_pool.get_connection(
            peer_id, established_via_rendezvous_key=True,
        )

    def _register_inbound_reentry(
        self,
        conn_state: PeerConnectionState,
        writer: asyncio.StreamWriter,
    ) -> None:
        """Record an accepted connection as an origination seam (§6.11(b))."""
        session = conn_state.session
        if session is None or not session.remote_peer_id:
            return
        self._inbound_reentry[session.remote_peer_id] = ReentryChannel(
            remote_peer_id=session.remote_peer_id,
            writer=writer,
            conn_state=conn_state,
            keypair=self.keypair,
            active_hash_format=conn_state.connect.active_hash_format,
        )

    def _start_accepted_keepalive(
        self,
        conn_state: PeerConnectionState,
        writer: asyncio.StreamWriter,
    ) -> None:
        """`EXTENSION-NETWORK` 1.12 — run the keepalive on an **accepted**
        connection.

        *"Every established full-duplex connection runs the keepalive at
        both ends, inbound or outbound, for as long as it is held"*
        (`tcp`, `websocket`, `webrtc`, `quic`). On `http` only the
        originating end runs it; `http-poll` carries no EXECUTE, so neither
        does — and this seam is reached only from the full-duplex serve
        loop, so neither case arrives here.

        ⚠ **This peer ran the loop on the dial path only**
        (`RemotePeerPool._start_keepalive`, one call site), and 1.11 — the
        revision before the correction — agreed with us: it scoped the
        keepalive to *"the pool"*. **1.12 says that scoping is the defect,
        and the reasoning is what makes it one rather than a preference:**
        the argument for not needing it was that the serve loop sees an
        inbound connection die as a read error. A counterpart that stops
        *without closing* — a dropped NAT mapping, a frozen host, a stalled
        loop — produces **no read error at all** on an idle connection. The
        acceptor then holds a dead socket indefinitely, believing it has a
        live peer, and the §5.4 demotion that should have fired never does.

        The plumbing was already here and that is worth recording, because
        `entity-core-keystone` reviewed the sibling implementation and
        concluded the accepted side *"has no way to send a request and match
        its reply"* — which arch checked and corrected (packet
        `2026-10-01-d` §3.2). The same correction holds for us:
        ``pending_reentry`` already demuxes `EXECUTE_RESPONSE` by
        `request_id` on this exact wire. **It was a missing loop, not
        missing plumbing.**
        """
        self._cancel_accepted_keepalive(conn_state)
        conn_state.last_activity = time.monotonic()
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:  # pragma: no cover - no loop under test harness
            return
        conn_state.keepalive_task = loop.create_task(
            self._accepted_keepalive_loop(conn_state, writer)
        )

    @staticmethod
    def _cancel_accepted_keepalive(conn_state: PeerConnectionState) -> None:
        task = conn_state.keepalive_task
        conn_state.keepalive_task = None
        if task is not None and not task.done():
            task.cancel()

    def _initiator_serves_inbound(self, conn_state: PeerConnectionState) -> bool:
        """`EXTENSION-NETWORK` 1.15 ① — may we send this initiator a request?

        §5.0 offers two qualifying signals: *"by core's inbound-dispatch
        signal, or by sending a `connect:ping` of its own."*

        ⛔ **Only the second is implementable, and that is a finding, not a
        shortcut.** Core **§4.1 defers the first**, in terms: *"The signalling
        mechanism by which a serving initiator opts into leg 3 (a `hello`
        "accepts-inbound" capability, or initiator-requested reverse
        capability) is **deferred** — no reference impl currently sends leg 3."*
        There is no field to read and no state to observe, so a peer that
        believes it is gating on core's signal is gating on something else.
        Routed as `SA-PY-68`.

        **This was measured here, not reasoned about.** The first draft read
        py's §6.11 reentry binding as the inbound-dispatch signal, on the same
        reasoning `entity-core-go` gives for its own gate (*"a client-style
        initiator never establishes one"* —
        `ROUTING-2026-10-02-d` §2, routed to arch for confirmation as their
        `-c` §3.1). ⚠ **At this seat that binding is registered for EVERY
        accepted established connection** (`_register_inbound_reentry`, called
        unconditionally at establishment), so the gate was **vacuous** — and
        the end-to-end test caught the acceptor still pinging an idle
        client-style initiator. A gate whose predicate is always true is worse
        than no gate: it reads as compliance.

        So the signal is the inbound `connect:ping` alone, which is sound
        because *"every end that implements this extension serves pings"* — an
        end that pings has demonstrated it reads inbound requests. The cost is
        the one §5.0 states and accepts: *"A core-only client that never pings
        is never probed, and a silent one is detected only when the transport
        fails."*
        """
        return conn_state.initiator_serves_inbound

    async def _accepted_ping(
        self,
        conn_state: PeerConnectionState,
        writer: asyncio.StreamWriter,
        sequence: int,
        timeout_s: float,
    ) -> bool:
        """One unauthenticated connect `ping` out over an accepted wire.

        **Deliberately not routed through :class:`ReentryChannel`**, which
        requires a capability and fails closed without one. A connect `ping`
        needs none: connect is **pre-authorized in every state** (§4.2, and
        §6.5's chart said *"AND not established"* until 0.8.3.14 corrected
        it), so the frame carries no `author` and no `capability` — exactly
        as the dialer's loop sends it. Demanding a reciprocal grant here
        would make the keepalive work only on rendezvous establishments,
        which is the subset that least needs it.
        """
        from entity_core.peer import liveness

        execute = Execute.create(
            uri=f"entity://{conn_state.session.remote_peer_id}/{CONNECT_URI}"
            if conn_state.session else f"entity://unknown/{CONNECT_URI}",
            operation="ping",
            params={
                "type": "system/network/ping",
                "data": {
                    "timestamp": liveness.now_ms(),
                    "sequence": sequence,
                },
            },
        )
        loop = asyncio.get_running_loop()
        future: asyncio.Future[Envelope] = loop.create_future()
        request_id = execute.request_id
        if request_id in conn_state.pending_reentry:
            return False
        ping_envelope = Envelope(
            root=execute.to_entity(conn_state.connect.active_hash_format),
        )
        conn_state.pending_reentry[request_id] = PendingCall.sent(
            future, ping_envelope,
        )
        try:
            await self._send_locked(writer, conn_state, ping_envelope)
            response_env = await asyncio.wait_for(future, timeout=timeout_s)
        finally:
            conn_state.pending_reentry.pop(request_id, None)
        # `EXTENSION-NETWORK` 1.14 — **ANY correlated response is an answer.**
        #
        # ⛔ This read `== 200`. §5.4 now says the loop *"counts any correlated
        # EXECUTE_RESPONSE as an answer, whatever its status, and counts a miss
        # only when none arrives within `timeout_ms` or the connection fails."*
        #
        # The reasoning is what makes the status irrelevant rather than
        # lenient: a `501 unsupported_operation` from a core-only end *"arrives
        # on the connection, correlated to the ping, from an end whose dispatch
        # is running — which is everything a keepalive exists to learn."* A
        # `429 rate_limited` is the same fact. Counting either as a miss
        # demotes a demonstrably live counterpart and closes a connection that
        # was never broken, with no error at either end.
        #
        # Reaching this line at all means the future resolved with a
        # correlated frame; a timeout or transport failure raised past it.
        # So the answer is unconditionally True, and the `status` is read only
        # to log what kind of answer it was.
        status = int(ExecuteResponse.from_entity(response_env.root).status)
        if status != 200:
            logger.debug(
                "keepalive ping %d answered %d — a correlated response is an "
                "answer (EXTENSION-NETWORK 1.14), not a miss",
                sequence, status,
            )
        return True

    async def _accepted_keepalive_loop(
        self,
        conn_state: PeerConnectionState,
        writer: asyncio.StreamWriter,
    ) -> None:
        """§5.4 failure detection for one **accepted** connection.

        Mirrors `RemotePeerPool._keepalive_loop`'s contract — idle-period
        ping, adaptive suppression, demote after ``max_missed`` — with three
        differences 1.12 pins:

        * **The sleep is jittered** within ``[0.75 × interval, interval]``
          (SHOULD). Both ends now run a loop against each other on the same
          wire; unjittered, two peers that established together stay in
          lockstep and ping simultaneously forever.
        * **Duplicate pings are conformant.** Both ends pinging is the
          intended steady state, not a fault to suppress.
        * **Only inbound traffic counts as activity.** Our own ping must
          not reset the suppression window, or the loop silences itself.

        On exhaustion the connection is closed rather than demoted in place:
        the acceptor does not own the pool binding that `_write_demotion`
        updates, and closing is what drives the serve loop's `finally` into
        the teardown that writes the close transition. One mechanism, one
        owner.
        """
        cfg = self._remote_pool._keepalive_config
        interval_s = cfg.interval_ms / 1000.0
        timeout_s = cfg.timeout_ms / 1000.0
        missed = 0
        sequence = 0
        # Per-connection phase offset, so two peers that established at the
        # same instant do not stay in lockstep. Derived from the object's
        # identity rather than a RNG: deterministic under test, and distinct
        # per connection, which is all the jitter has to achieve.
        phase = (id(conn_state) % 1000) / 1000.0
        try:
            while True:
                await asyncio.sleep(interval_s * (0.75 + 0.25 * phase))
                if conn_state.keepalive_task is not asyncio.current_task():
                    return  # superseded by a re-handshake on this state
                # `EXTENSION-NETWORK` 1.15 ① — DO NOT PING A CLIENT-STYLE
                # INITIATOR. The loop stays armed and silent until the
                # counterpart has shown it serves inbound requests, by either
                # of §5.0's two signals: an inbound ping (stamped by the ping
                # handler) or a §6.11 reentry binding (core's inbound-dispatch
                # signal — a client-style initiator never establishes one).
                #
                # ⚠ `continue`, not `return`. The gate is not a decision made
                # once at establishment: the dialer's loop runs from
                # establishment, so for a real peer its first ping arrives
                # within one idle interval and this unlocks on its own. A
                # `return` here would make the acceptor's loop depend on
                # losing a race it has no reason to lose.
                #
                # ⚠ And `missed` is NOT advanced while gated. A counterpart we
                # are forbidden to probe cannot be missing a probe; counting
                # it would demote every dial-only client after the detection
                # bound, which is the 1.14 defect in a different costume.
                if not self._initiator_serves_inbound(conn_state):
                    missed = 0
                    continue
                # §5.4 adaptive suppression. `last_activity` is bumped by
                # inbound frames only — see `PeerConnectionState`.
                if time.monotonic() - conn_state.last_activity < interval_s:
                    missed = 0
                    continue

                sequence += 1
                ok = False
                try:
                    ok = await self._accepted_ping(
                        conn_state, writer, sequence, timeout_s,
                    )
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    logger.debug(
                        "accepted-connection keepalive ping %d failed: %s",
                        sequence, e,
                    )

                if ok:
                    missed = 0
                    # NOT `last_activity` — a pong to our own ping is the
                    # loop talking to itself. Resetting the window here
                    # would suppress the next ping on a connection whose
                    # only traffic is this loop, which is precisely the idle
                    # connection the loop exists to watch.
                    continue

                missed += 1
                if missed < cfg.max_missed:
                    continue

                logger.info(
                    "accepted connection to %s missed %d keepalives; closing",
                    (conn_state.session.remote_peer_id[:16]
                     if conn_state.session else "<unknown>"),
                    missed,
                )
                try:
                    writer.close()
                except Exception:  # pragma: no cover - already torn down
                    pass
                return
        except asyncio.CancelledError:
            raise

    def _unregister_inbound_reentry(
        self,
        conn_state: PeerConnectionState,
    ) -> None:
        """Drop the seam when its connection ends.

        The connection-scoped reciprocal grant dies with it, by
        construction — nothing wrote it anywhere else, which is the §6.5 (b)
        security property, not an omission.
        """
        session = conn_state.session
        if session is None:
            return
        existing = self._inbound_reentry.get(session.remote_peer_id)
        if existing is not None and existing.conn_state is conn_state:
            self._inbound_reentry.pop(session.remote_peer_id, None)

    def _inbound_for_reentry(self, peer_id: str) -> ReentryChannel | None:
        """The accepted connection from ``peer_id``, if one is live."""
        channel = self._inbound_reentry.get(peer_id)
        if channel is None:
            return None
        if channel.conn_state.session is None:
            return None
        return channel

    def mark_rendezvous_establishment(self, peer_id: str) -> None:
        """Classify establishments with ``peer_id`` as §3-rendezvous-met.

        EXTENSION-SIGNALING §6.5 (b) "The discriminator is the rendezvous
        key, locally-derived, never wire-carried" `[MUST]`. The test is
        **positive and on the key** — was a §3 rendezvous key mutually
        brought? — not "rendezvous-driven vs profile-driven" (not exclusive)
        and not on substrate: a §7 punch derives its `pair_key` from the two
        peer-ids and therefore mints; only a direct dial to a resolved
        transport endpoint does not.

        Whoever drives the establishment calls this — today the signaling
        meet driver, and the punch when it lands, at the same site. It is
        deliberately **not** a wire field the counterpart sets: that is the
        §7.4.1 one-sided-claim failure shape. It need not be, because
        meeting proves both peers brought the same key, so each classifies
        independently and they agree by construction.

        This is the acceptor half (an accepted connection reads it at
        authenticate-complete). The dialer half is
        ``Connection.connect(..., established_via_rendezvous_key=True)``,
        which is what actually fires the mint.
        """
        self._rendezvous_peers.add(peer_id)

    async def _await_reciprocal_grant(
        self,
        conn_state: PeerConnectionState,
        peer_id: str,
    ) -> bool:
        """Bounded wait for the §6.5 (b) grant. Never blocks indefinitely.

        Returns whether a grant is in hand. A rendezvous-established
        acceptor waits up to the implementation-local bound; anything else
        returns immediately, since only a symmetric establishment mints.
        """
        from entity_core.peer.reciprocal import RECIPROCAL_GRANT_WAIT_SECONDS

        if conn_state.originating_capability is not None:
            return True
        if not conn_state.established_via_rendezvous_key:
            return False
        try:
            await asyncio.wait_for(
                conn_state.get_originating_ready().wait(),
                timeout=RECIPROCAL_GRANT_WAIT_SECONDS,
            )
            return True
        except TimeoutError:
            logger.debug(
                "[§6.5] reciprocal grant from %s not in hand within %ss — "
                "originating fails closed",
                peer_id[:16], RECIPROCAL_GRANT_WAIT_SECONDS,
            )
            return False

    async def _attach_dialed_connection(self, endpoint: Any) -> None:
        """Give a freshly dialed connection its serving half.

        EXTENSION-SIGNALING §6.5 (b) **reach-back serving** `[MUST]` /
        V7 §6.11(b) dialer-side reentry. A peer that serves inbound EXECUTE
        only on connections it *accepted* has built exactly half of a
        symmetric establishment: the counterpart's origination arrives on
        the wire we opened, finds no serving path, and is dropped as an
        orphan response — silently, with every step reporting success
        (`§11.5.1` loopback-invisible, the `fire_at` failure shape).

        So the dialed connection gets the same handler path an accepted one
        gets: the same per-peer inbound semaphore, the same included-entity
        storage and signature binding, and — critically — the **same write
        lock**, so a reach-back response cannot interleave bytes with an
        outbound EXECUTE of our own on that wire.

        On a §6.5 (b) *symmetric* establishment this is also where the
        reciprocal grant is minted and delivered (dialer → acceptor), at the
        handshake's tail, because the grantee we must name is the acceptor's
        authored identity hash and the authenticate-response is where we
        learn it.
        """
        from entity_core.peer.connection import Connection

        if not isinstance(endpoint, Connection):
            # HTTP / http-poll endpoints are request-response substrates:
            # there is no persistent inbound frame path to serve on, and no
            # §6.5 (b) establishment rides them.
            return
        if endpoint.session is None:
            return

        conn_state = PeerConnectionState()
        conn_state.dialed = True
        conn_state.session = endpoint.session
        conn_state.connect.phase = "established"
        # ⚠ **§4.10 (e), (f) and (h) do not reach here, and the reason is
        # worth stating rather than leaving to the reader.** All three bound
        # *inbound* handshakes — *"concurrent sessions whose initiator is not
        # yet authenticated"*, *"time from accept"*, *"handshakes begun"* —
        # and they are taken in `_handle_connection`, at accept. This state
        # serves a connection **we** dialed and already authenticated, so it
        # was never in the (e) list and no deadline was ever armed for it.
        #
        # ⛔ A removal here was the first version of this, and it was dead
        # code that read as the discharge: this `conn_state` is freshly
        # constructed, so `remove` could only ever raise and be swallowed.
        # The real discharge is in `_handle_connection`, on the accept path,
        # where the authenticate that satisfies the bound is verified.
        conn_state.connect.remote_peer_id = endpoint.session.remote_peer_id
        conn_state.connect.remote_public_key_bytes = (
            endpoint.session.remote_public_key
        )
        conn_state.connect.active_hash_format = endpoint.active_hash_format
        # ⛔ **The binding this connection was DIALED over, or §4.2a fails open
        # here.** `ConnectState.channel` defaults to `ecs`, and this state is
        # built fresh rather than by the handshake that knows the binding, so
        # until this line every connection this peer dialed — `plain`
        # included — was judged secure by `_request_is_unprotected`: an
        # authored request from the session's peer with no `expires_at`
        # was served `200` where core §4.2a says `400 invalid_request`. The
        # same class as the dead `PeerConnectionState.channel` field above:
        # a default that is the common case, read in place of the fact.
        # Found by keystone's K-09c-3 reentry row, driven py to py.
        conn_state.connect.channel = endpoint.channel
        # ONE lock per wire, shared with Connection.execute (see
        # Connection.get_write_lock) — two locks over one writer is a
        # byte-interleaving bug that only shows under concurrency.
        conn_state.write_lock = endpoint.get_write_lock()
        endpoint.serving_state = conn_state

        writer = endpoint.writer

        async def _serve(envelope: Envelope) -> None:
            # Same pre-dispatch processing the accepted path runs — which
            # since rev 9 means: an inbound EXECUTE's `included` is
            # **request-scoped** and persists nothing, and since revision 12
            # that is now without exception. The verifier resolves the
            # origination's own authority chain out of the envelope, not out
            # of the store.
            if envelope.root.get("type", "") != Execute.TYPE:
                self._store_included_entities(envelope)
                self._keep_received_capability_chains(envelope)
            await self._run_handler_task(envelope, conn_state, writer)

        endpoint.inbound_dispatcher = _serve

        async def _refuse(envelope: Envelope) -> None:
            await self._refuse_session_closing(writer, conn_state, envelope)

        # §4.0 *Close* (1) at the end that DIALED: the connection's reader
        # routes an EXECUTE here, not to `_serve`, once it stops admitting.
        endpoint.closing_refuser = _refuse

        if endpoint.established_via_rendezvous_key:
            await self._send_reciprocal_grant(endpoint)

    def _get_grants_for_peer(
        self,
        remote_peer_id: str,
        remote_identity_hash: bytes | None = None,
    ) -> list[Grant] | None:
        """Determine what grants to give a peer.

        Resolution order (per HANDOFF-RECOGNIZE-ON-ATTESTATION §4
        "Static FIRST so explicit per-peer overrides win over policy"):

          1. admin_peer_ids → default_grants (explicit per-peer
             override; always wins).
          2. `_grant_resolver` returns non-None → those grants win,
             including over debug_mode so a deployed policy fires even
             when the peer is started with --debug for verbose logging.
          3. debug_mode → default_grants (dev-only full access for
             un-policied peers).
          4. Static fallback → V7 §4.4 SHOULD floor (read system/type/*,
             system/handler/*; system/capability:request) UNIONed with
             the policy-table entry for this caller per V7 §4.4 v7.62.

        Args:
            remote_peer_id: The connecting peer's Base58 ID.
            remote_identity_hash: The peer's `system/peer` content hash.
                Passed to the grant resolver (the role extension keys
                tree state by this hash, not the peer-id).

        Returns:
            List of grants, or None if no grants should be given.
        """
        # ⭐ **The open-access shortcuts never SHADOW the operator's own
        # exact-match entry.**
        #
        # ⚠ **The seam half of this rule is GONE.** Until revision 11 this
        # method also stripped every `system/validate/` handler include from
        # the floor and from a `default` fall-through — the mint-side half of
        # go's reading (c), which all three seats built on 2026-10-10. The
        # proposal withdrew the whole restriction the next morning: *"a token
        # grants what it grants"*, and §0.2 now forbids any rule that decides
        # by who a party is. Nothing is subtracted from a grant here any
        # more.
        #
        # **The union below stays, and it was always the independent half.**
        # `debug_mode` and `admin_peer_ids` answer *"give this peer
        # everything"* and returned `default_grants` **instead of** the
        # policy table — so an exact-match entry the operator wrote was
        # absent from the token entirely. That is a defect on its own terms,
        # whatever reads the token afterwards: an open-access shortcut may
        # widen what a peer receives, but it must not subtract what the
        # operator wrote down.
        named = self._read_exact_policy_grants_for(
            remote_identity_hash, remote_peer_id,
        )

        def _with_named(base: list[Grant]) -> list[Grant]:
            return base + named if named else base

        if remote_peer_id in self.admin_peer_ids:
            return _with_named(self.default_grants)
        if self._grant_resolver is not None:
            resolved = self._grant_resolver(
                remote_peer_id, remote_identity_hash,
            )
            if resolved is not None:
                # A resolver that answered has made a deliberate per-peer
                # decision (`EXTENSION-ROLE` §4.7's initial-grant policy), so
                # it is not an open-access shortcut and nothing is unioned
                # onto it.
                return resolved
        if self.debug_mode:
            return _with_named(self.default_grants)
        # V7 §4.4 v7.64: SHOULD floor ∪ matched policy-table entry
        # (dual-form resolution per PROPOSAL-V7-POLICY-DUAL-FORM §2.5).
        floor = create_connect_grants()
        policy_grants = self._read_policy_grants_for(
            remote_identity_hash, remote_peer_id,
        )
        if policy_grants:
            return floor + policy_grants
        return floor

    def _handshake_grant_for(
        self,
        who: str,
        grantee_identity: Entity,
        active_hash_format: int,
    ) -> Envelope:
        """The handshake token this peer delivers to ``who``, as a §6.5 (b)
        carriage frame: minted or reused, recorded, the token it replaces
        revoked, and the slot written — or raised.

        One function for both places a DIALING peer grants (core §4.4, *"Both
        ends grant by one rule"*): ``authenticate.grant`` at the dial, and the
        §6.5 (b) reciprocal frame after a rendezvous establishment. go's
        ``handshakeGrantFor`` is the same split. They share one slot per
        remote (-P), so the second of the two reuses the first's token.

        Raises:
            ReentryGrantError: the assembly is empty — a peer that serves
                nothing grants nothing (§4.4).
            Exception: a record or marker that did not land; nothing is
                delivered.
        """
        from entity_core.peer.reciprocal import build_reentry_grant_envelope

        grantee_hash = grantee_identity.compute_hash()
        # The contents are the grant we would issue this peer as an
        # INBOUND dialer — the same assembly, keyed on the counterpart,
        # not the flat §4.4 floor (Q2). Running the assembly rather than
        # copying our own §6.6 cap is the point: the mirror is symmetric
        # construction, and this peer's policy table governs what it
        # hands out in both directions.
        grants = self.assemble_inbound_grants(who, grantee_hash) or []
        # One clock read for the mint and its terms (core -N; see the
        # authenticate site): the lifetime was read before the mint's clock.
        mint_now = int(time.time() * 1000)
        terms = self.handshake_terms_for(grantee_hash, who, now_ms=mint_now)
        lifetime = terms.lifetime_ms
        # §4.2, at the DIALING end: *"a token the dialing peer delivers
        # to the peer it dials is a handshake token that peer holds."* So
        # it shares the remote's one slot with the authenticate mint and
        # the same reuse rule. Every token it mints is recorded at issuance
        # (§5.1), so a withdrawal names it by grantee (-F F3,
        # :meth:`issued_roots_for`); the slot is only the reuse index.
        held = (
            self._reusable_handshake_token(
                grantee_hash, grants, active_hash_format, lifetime,
                terms.delegation_caveats, now_ms=mint_now,
            ) if grants else None
        )
        envelope = build_reentry_grant_envelope(
            self.keypair, grantee_identity, grants, active_hash_format,
            # S-7 rev 9: a handshake mint, stamped on `F`.
            now_ms=mint_now,
            # S-7 rev 10: *"the reciprocal mint is a handshake mint"* —
            # so it reads the same lifetime function, not one fixed
            # value for everyone. go found exactly that in its own
            # dialer-side grant while building this revision.
            expires_in_ms=lifetime,
            held=held,
            delegation_caveats=terms.delegation_caveats,
        )
        # Keep what we authored. The ruled Wielding shape (§6.5 (b)
        # Carriage phase 2) has the acceptor cite the cap / granter /
        # signature by REFERENCE and the dialer resolve all three "from
        # its own content store, because it authored them" — which is
        # only true if we actually kept them. Costs three entities and
        # makes a reference-only origination verifiable here whether or
        # not the counterpart also inlines them.
        minted: Entity | None = None
        for entity_dict in envelope.included:
            stored, _ = Entity.from_wire_dict(entity_dict)
            self.content_store.put(stored)
            # -K §5.1: the acceptor presents this root back to us, so it
            # is recorded before it leaves. A failed write raises, the
            # best-effort arm below logs it, and nothing is sent.
            if stored.type == "system/capability/token" and held is None:
                self._record_issuance(stored)
                minted = stored
        if minted is not None:
            # -F F1: the slot names the new token and nothing is revoked,
            # at the dialing end as at the accepting one. A refused slot
            # write raises, and the arm below sends nothing.
            self._record_handshake_token(
                grantee_hash, minted,
                remote_peer_id=who,
                remote_public_key=bytes(
                    (grantee_identity.data or {}).get("public_key") or b"",
                ) or None,
            )
        return envelope

    def _dial_grant_for(
        self,
        who: str,
        identity: dict[str, Any] | None,
        active_hash_format: int,
    ) -> tuple[bytes, list[dict[str, Any]]] | None:
        """``authenticate.grant`` for the peer being dialed (G-25m-1).

        Core §4.4: *"A serving peer that dials sends `grant` with at least its
        floor."* The grantee is ``identity``, the `system/peer` the
        responder's first frame proved. Returns ``(token hash, entities for
        included)``, or ``None`` to send no grant. **A failure here never
        fails the dial**: the grant is authority the dialed peer does not yet
        hold, and without it it sits where a peer that serves nothing leaves
        it.
        """
        from entity_core.peer.reciprocal import ReentryGrantError

        if not isinstance(identity, dict):
            return None
        try:
            grantee_identity, _ = Entity.from_wire_dict(identity)
            envelope = self._handshake_grant_for(
                who, grantee_identity, active_hash_format,
            )
        except ReentryGrantError as exc:
            logger.debug("[§4.4] no dial grant for %s: %s", who[:16], exc)
            return None
        except Exception as exc:  # noqa: BLE001 — best-effort by design
            logger.debug("[§4.4] dial grant not built for %s: %s", who[:16], exc)
            return None
        # `included[0]` is the token, authored under the active format; its
        # own `content_hash` names it (the builder computed it).
        token = envelope.included[0].get("content_hash")
        if not isinstance(token, (bytes, bytearray)) or not token:
            return None
        return bytes(token), list(envelope.included)

    async def _send_reciprocal_grant(self, conn: Any) -> None:
        """Mint the §6.5 (b) reciprocal capability and put it on the wire.

        Dialer side only, at the handshake's tail: the grantee we must name
        is the acceptor's authored identity hash, and the
        authenticate-response is where we learn it — so the grant cannot
        ride the handshake's own `auth_included`.

        Every failure here is a log, never an error. The grant is an
        authority the counterpart does not yet have, so failing to send it
        leaves them exactly where a non-adopting peer sits — one-directional
        and fail-closed. Breaking a working connection over it would trade a
        degradation for an outage.
        """
        from entity_core.peer.reciprocal import ReentryGrantError

        who = conn.session.remote_peer_id
        try:
            if conn.remote_identity is None:
                # We never saw the acceptor's authored identity entity (it
                # granted us no cap, or the chain was absent). We cannot
                # name the grantee the way verify compares it, and naming it
                # any other way mints a cap that fails `grantee_mismatch`.
                logger.debug(
                    "[§6.5] reciprocal grant skipped for %s: no authored "
                    "grantee identity on this connection", who[:16],
                )
                return
            grantee_identity, _ = Entity.from_wire_dict(conn.remote_identity)
            envelope = self._handshake_grant_for(
                who, grantee_identity, conn.active_hash_format,
            )
            async with conn.get_write_lock():
                await send_envelope(conn.writer, envelope)
            logger.debug(
                "[§6.5] sent reciprocal reentry grant — %s may now "
                "originate to us", who[:16],
            )
        except ReentryGrantError as exc:
            logger.debug(
                "[§6.5] reciprocal grant not minted for %s: %s", who[:16], exc,
            )
        except Exception as exc:  # noqa: BLE001 — best-effort by design
            logger.debug(
                "[§6.5] reciprocal grant not sent to %s: %s", who[:16], exc,
            )

    def _accept_authenticate_grant(
        self,
        conn_state: PeerConnectionState,
        params: dict[str, Any],
        envelope: Envelope,
        remote_identity_hash: bytes | None,
    ) -> None:
        """Install the dialer's ``authenticate.grant`` (G-25m-1). Responder side."""
        from entity_core.peer.reciprocal import ReentryGrantError, accept_named_grant
        from entity_core.utils.ecf import normalize_hash

        grant = ((params or {}).get("data") or {}).get("grant")
        if not isinstance(grant, dict) or not remote_identity_hash:
            return
        token = normalize_hash(grant.get("token"))
        if not token:
            return
        try:
            capability, supporting = accept_named_grant(
                envelope.included, bytes(token), bytes(remote_identity_hash),
            )
        except ReentryGrantError as exc:
            logger.debug("[§4.4] authenticate.grant dropped: %s", exc)
            return
        cap_data = capability.get("data") or {}
        grantee = normalize_hash(cap_data.get("grantee"))
        if grantee is None or bytes(grantee) != bytes(self._get_local_identity_hash()):
            logger.debug("[§4.4] authenticate.grant names another grantee — dropped")
            return
        # The token's own bundle — its signatures and its granter's identity —
        # not the rest of `authenticate`'s `included` (the session proof),
        # which is not this capability's chain (go's `grantBundle`).
        granter = normalize_hash(cap_data.get("granter"))
        bundle = [
            e for e in supporting
            if normalize_hash(e.get("content_hash")) == granter
            or (
                e.get("type") == "system/signature"
                and normalize_hash((e.get("data") or {}).get("target")) == bytes(token)
            )
        ]
        conn_state.install_originating_capability(capability, bundle)

    def _accept_reciprocal_grant(
        self,
        envelope: Envelope,
        conn_state: PeerConnectionState,
    ) -> None:
        """Validate an inbound §6.5 (b) grant and install it. Acceptor side.

        The granter is checked against the peer we **authenticated** on this
        connection, not against anything the frame claims: a grant from any
        other granter is both useless (the far side roots the chain at its
        own identity) and dishonest to store.
        """
        from entity_core.peer.reciprocal import (
            ReentryGrantError,
            accept_reentry_grant,
        )

        session = conn_state.session
        if session is None or not session.remote_identity_hash:
            logger.debug(
                "[§6.5] reentry-grant before authentication — dropped",
            )
            return
        try:
            capability, supporting = accept_reentry_grant(
                envelope, session.remote_identity_hash,
            )
        except ReentryGrantError as exc:
            logger.debug("[§6.5] reentry-grant dropped: %s", exc)
            return
        conn_state.install_originating_capability(capability, supporting)
        logger.debug(
            "[§6.5] accepted reciprocal reentry grant — we may now "
            "originate to %s", session.remote_peer_id[:16],
        )

    def assemble_inbound_grants(
        self,
        remote_peer_id: str,
        remote_identity_hash: bytes | None = None,
    ) -> list[Grant] | None:
        """The grant set this peer issues a peer that dials IN.

        The §4.4 assembly — floor (or resolver/admin/debug override) ∪ that
        peer's policy-table entry — then **advertisement-filtered** (V7 §3;
        `entity_core.capability.advertisement`).

        It has exactly two call paths, deliberately:

        * :meth:`_handle_connect` — the §6.6 handshake mint, acceptor →
          dialer;
        * :meth:`_handshake_grant_for` — dialer → acceptor: core §4.4's
          ``authenticate.grant`` on every dial of a serving peer
          (:meth:`_dial_grant_for`), and the EXTENSION-SIGNALING §6.5 (b)
          reciprocal frame on a rendezvous establishment.

        One assembly with two callers is the Q2 ruling itself. "The mirror
        of what an inbound dialer receives" names the grant an inbound
        dialer *actually* receives — this assembled set — not the flat §4.4
        floor. Minting the bare floor while an inbound dialer gets the
        assembled set gives the establishment *whose justification is
        symmetry* asymmetric authority: the reciprocal direction `403`s on
        anything out-of-floor (measured by `entity-core-go`, 2026-08-05 —
        both shipped impls had exactly that defect). A second copy of the
        assembly is how the two directions drifted apart in the first place.

        The mirror is symmetric **construction**, not identical grant sets:
        each peer runs its own assembly against the counterpart, so A→B and
        B→A differ exactly as A's and B's policy tables differ. That is
        correct — authority is target-owned.
        """
        grants = self._get_grants_for_peer(remote_peer_id, remote_identity_hash)
        if not grants:
            return grants
        from entity_core.capability.advertisement import filter_advertised_grants

        return filter_advertised_grants(
            grants, self.advertised_served_scope(), self.peer_id,
        )

    def advertised_served_scope(self) -> list[Grant]:
        """What this peer advertises it SERVES, as grant entries.

        One entry per registered handler: the handler's pattern, its
        interface's declared operations (`system/handler/interface`), and
        an **unconstraining** resource axis — a handler advertises its whole
        namespace and is narrowed by resources at grant time, not here.

        "Unconstraining" is why the axis carries `/*/*` alongside `*` and
        not `*` alone. `covers_four_axes` canonicalizes both sides (V7 §5.4),
        and bare `*` canonicalizes to `/{local_peer_id}/*` — the LOCAL
        namespace, not everything. Advertising `*` alone therefore said "I
        serve only my own namespace", which is false: this peer serves the
        universal address space (a `tree:put` at `/{other_peer}/foo` lands
        and is readable — the `universal_address_space` category exercises
        exactly that). The understatement was silent and had teeth: every
        assembled grant claiming cross-namespace resources failed the
        resource axis and was **dropped**, including the query-specific
        entry `create_full_access_grant()` mints to carry v7.14
        `constraints`/`allowances`. An open-access peer then handed its
        counterpart only the universal `handlers:["*"]` entry (retained by
        the carve-out, which skips the resource check), so the query
        constraint/allowance pathway was unreachable from the wire — and
        any delegation narrowed FROM those constraints read as a child
        adding keys its parent lacked, and 403'd.

        A handler whose interface is not resolvable (registered without a
        manifest, or before the tree is seeded) advertises `operations: *`:
        it is registered, so it serves *something*, and inventing a narrower
        set would drop grants for operations it does in fact serve. A
        handler that declares an interface with **no** operations advertises
        none — it names nothing callable, and keeping an `operations: *`
        entry there would re-open the axis this ruling closed.
        """
        from entity_core.types.registry import get_handler_interface

        scope: list[Grant] = []
        for registered in self.handlers.list_handlers():
            pattern = registered.pattern
            operations: list[str] = ["*"]
            try:
                interface = get_handler_interface(
                    pattern.rstrip("/*") if pattern.endswith("/*") else pattern,
                    self.content_store,
                    self.entity_tree,
                )
            except Exception:  # noqa: BLE001 — a lookup failure is "unknown"
                interface = None
            if interface is not None:
                declared = interface.data.get("operations")
                if isinstance(declared, dict):
                    operations = sorted(declared.keys())
            scope.append(
                Grant.create(
                    handlers=[pattern],
                    resources=["*", "/*/*"],
                    operations=operations,
                )
            )
        return scope

    def _read_policy_grants_for(
        self,
        remote_identity_hash: bytes | None,
        remote_peer_id: str | None = None,
    ) -> list[Grant]:
        """V7 §4.4 v7.64: consult ``system/capability/policy/{peer_pattern}``.

        Dual-form resolution per PROPOSAL-V7-POLICY-DUAL-FORM §2.2 / §2.5:
        try hex form first (canonical), then Base58 form
        (pre-configuration affordance), then ``default``. Returns the
        matched entry's grants (as ``Grant`` objects) or ``[]`` when no
        entry exists.

        ⭐ **F98 (revision 15): a dead entry MATCHES and grants nothing.**
        This method used to read an expired entry — or one whose `parent`
        had been revoked — as *no entry* and fall through to `default`, so
        an operator's expired restriction lapsed into the **wider**
        baseline at the one moment it mattered. `default` is now reached
        only when nothing is bound for this identity at all; the liveness
        question decides what the matched entry contributes, and the answer
        for a dead one is `[]`. `entity_core.capability.record_lifetime` is
        the single derivation, shared with `request` and with the lifetime
        lookup.
        """
        from entity_core.capability.grant import Grant as _Grant
        from entity_core.capability.record_lifetime import match_policy_entry

        patterns: list[str] = []
        if isinstance(remote_identity_hash, bytes) and remote_identity_hash:
            patterns.append(remote_identity_hash.hex())
        if remote_peer_id:
            patterns.append(remote_peer_id)

        match = match_policy_entry(
            self.entity_tree, self.content_store, patterns,
        )
        if match is None:
            return []
        return [
            _Grant.from_dict(g) if isinstance(g, dict) else g
            for g in match.grants
        ]

    def _read_exact_policy_grants_for(
        self,
        remote_identity_hash: bytes | None,
        remote_peer_id: str | None = None,
    ) -> list[Grant]:
        """The **exact-match** entry's grants only — no `default` fall-back.

        `default` names no one, so it cannot be *"the operator named this
        key"*.

        ⚠ **Every rule that read this distinction is withdrawn.** S-9's
        retention tier, S-7 rev 10's named-key lifetime and §7's seam rule
        each turned on it, and revisions 11/12 delete all three. What is left
        is the one job it still has: the open-access shortcuts
        (`debug_mode`, `admin_peer_ids`) must not **shadow** an exact-match
        entry the operator wrote, so `_get_grants_for_peer` unions this onto
        them. An entry with empty `grants` yields `[]` here, because an
        emptied entry is a withdrawal of authority rather than a naming — and
        under F98 a **dead** entry yields `[]` for the same reason, without
        the search moving on to the entry's other spelling.
        """
        from entity_core.capability.grant import Grant as _Grant
        from entity_core.capability.record_lifetime import match_policy_entry

        patterns: list[str] = []
        if isinstance(remote_identity_hash, bytes) and remote_identity_hash:
            patterns.append(remote_identity_hash.hex())
        if remote_peer_id:
            patterns.append(remote_peer_id)

        match = match_policy_entry(
            self.entity_tree, self.content_store, patterns,
            include_default=False,
        )
        if match is None:
            return []
        return [
            _Grant.from_dict(g) if isinstance(g, dict) else g
            for g in match.grants
        ]

    async def _serve_connect_renew(
        self,
        conn_state: PeerConnectionState,
        writer: asyncio.StreamWriter,
        request_id: str,
        request: Envelope | None = None,
    ) -> None:
        """S-6 — `connect:renew` on this established session `[MUST]`.

        > *"It returns what the authenticate exchange would deliver now … It
        > needs neither `author` nor `capability`: it is the session's own
        > (S-12)."*

        Served here, beside `ping` and **ahead of capability verification**,
        for the reason S-12 gives: the session itself is the authority, and a
        renewal that required a live capability would be unreachable by the
        one holder that needs it — the one whose capability has expired.

        One refusal of its own, after the rate bound below:

        * **the mint** — every candidate hash is already revoked → the
          `ConnectError` from `_mint_unrevoked`, surfaced as its own status.

        ⛔ **The policy refusal is GONE** (`-M` Am. 1 §9.4): an empty §4.4
        assembly was `403`, and is now `200` with a grant whose token's
        `grants` is `[]`, as the `authenticate` response mints it.

        ⚠ **A key refusal stood first and is GONE** (revision 12): a key
        revoked or denied here was `401 peer_revoked`, which S-9 named for
        this surface in terms. S-9 is withdrawn, so a renewal is never
        refused on account of the caller's key — policy decides only what the
        grant covers.

        ⭐ **And one refusal is FIRST: §4.10 (h)'s rate bound**,
        which *"`connect:renew` counts against"*. This docstring read *"the
        handshake-rate bound is unbuilt at this seat, so the sentence has
        nothing to count against yet — the line to come back to when S-1
        lands"*. S-1 landed in this same change, and coming back to it is
        what this is: a bound built at the accept path alone would have left
        renewal as the one door an **authenticated** caller can flood
        through without limit, which is the case the sentence exists for.
        """
        from entity_core.handlers.connect import ConnectError, handle_connect_renew
        from entity_core.protocol.auth import create_peer_entity

        session = conn_state.session
        if session is None:  # pragma: no cover - established path only
            # §4.7 step 3's code, since `connection_sequence_error` is
            # retired. Unreachable: `renew` is dispatched from the
            # established boundary, so a `None` session here is a defect in
            # this peer's own state keeping rather than anything the caller
            # did — which is why the message says so instead of describing
            # the request.
            response = ExecuteResponse.conflict(
                request_id=request_id,
                message=(
                    "connect:renew needs an established session, and this "
                    "connection holds none — a local state defect"
                ),
                code="connection_already_established",
            )
            await self._send_locked(
                writer, conn_state, Envelope(root=response.to_entity()),
                request=request,
            )
            return

        # ⭐ **§4.10 (h) counts `renew`, and this is the refusal it names.**
        # *"`connect:renew` counts against it and is refused 429
        # `rate_limited` past it."* It is taken FIRST, ahead of both refusals
        # below, because it is an admission bound: the point of counting a
        # renewal is to not do the work, and the policy assembly and the mint
        # are the work. Renewal is also the one connect operation an
        # established caller can repeat without limit, so the bound that does
        # not count it is the bound an authenticated peer walks around.
        # At the dialing end the source is the session's peer (-M Am. 1 §9.4).
        source = _renew_source(conn_state)
        if not self._handshake_rate_admit(source):
            response = ExecuteResponse(
                request_id=request_id,
                status=Uint(429),
                result={
                    "code": "rate_limited",
                    "message": (
                        "`connect:renew` counts against the handshake rate "
                        "bound (§4.10 (h)) and this source is past it"
                    ),
                },
            )
            await self._send_locked(
                writer, conn_state, Envelope(root=response.to_entity()),
                request=request,
            )
            return

        remote_peer_id = session.remote_peer_id
        identity_hash = bytes(session.remote_identity_hash or b"")

        # ⭐ **An empty assembly is an empty grant, never a refusal** (`-M`
        # Am. 1 §9.4, RENEW-EMPTY-1): *"A peer whose floor and policy give
        # the other end nothing returns `200` with a grant whose token covers
        # nothing (`grants: []`), recorded as any root is (§5.1), as its
        # `authenticate` response does; never a refusal, and never no grant."*
        #
        # ⛔ **This answered `403`** (our SA-PY-159), reading S-6's
        # *"withdrawal is a policy change"* as *"an empty assembly refuses"*.
        # Nothing was refused: the granter's posture is empty, and the
        # acceptor's `authenticate` already minted `grants: []` for the same
        # assembly — so one input got two answers depending on which
        # operation asked. ``None`` (no assembly) is the same posture here.
        grants = self.assemble_inbound_grants(remote_peer_id, identity_hash) or []

        # The grantee is the identity this session authenticated. §4.5a item
        # 1a pins a `system/peer`'s hash to the floor whatever the
        # connection's active format, so the reconstruction here is the same
        # entity the handshake named — and `Session` computes
        # `remote_identity_hash` from exactly this constructor, so a mismatch
        # would be a bug in one of two places rather than a wire variant.
        from entity_core.crypto.identity import (
            KEY_TYPE_BYTE_TO_ENTITY_DATA,
            decode_peer_id,
        )

        key_type = "ed25519"
        try:
            kt_byte, _ht, _digest = decode_peer_id(remote_peer_id)
            key_type = KEY_TYPE_BYTE_TO_ENTITY_DATA.get(kt_byte, "ed25519")
        except Exception:  # noqa: BLE001 - a malformed peer-id is not fatal here
            pass
        grantee_identity = create_peer_entity(
            session.remote_public_key, key_type,
        )

        # S-7 rev 10 — the same lookup the handshake runs. A renewal that
        # re-read a fixed default would quietly undo the scoping for every
        # long-lived client of a key the operator named.
        #
        # ⛔ **Read at the mint's own `now`** (core -N; entity-core-go's
        # trap): this read the lifetime first and stamped the mint after, so
        # a token under a live entry's `expires_at` outlived the entry by
        # the gap between the two clock reads.
        mint_now = int(time.time() * 1000)
        terms = self.handshake_terms_for(
            identity_hash, remote_peer_id, now_ms=mint_now,
        )
        lifetime = terms.lifetime_ms
        # §4.2's reuse rule, the one authenticate and the §6.5 (b) dialer run:
        # renew *"returns what the authenticate exchange would deliver now"*.
        # §4.2: a granter MAY return a token it already delivered.
        held = self._reusable_handshake_token(
            identity_hash, grants, conn_state.connect.active_hash_format,
            lifetime, terms.delegation_caveats, now_ms=mint_now,
        )
        try:
            response, included, cap_entity = handle_connect_renew(
                self.keypair,
                grantee_identity,
                grants,
                active_format=conn_state.connect.active_hash_format,
                expires_in_ms=lifetime,
                # S-8 / go's T-1: stamped by `F`, the clock validity is
                # judged on — the whole point of renewal through a stepped
                # seam is that the token it mints is valid on that clock.
                now_ms=mint_now,
                hash_is_revoked=self._capability_hash_is_revoked,
                record_issuance=self._record_issuance,
                held=held,
                delegation_caveats=terms.delegation_caveats,
            )
        except ConnectError as exc:
            response = ExecuteResponse(
                request_id=request_id,
                status=Uint(getattr(exc, "status", 403) or 403),
                result={
                    "code": getattr(exc, "code", "capability_revoked"),
                    "message": str(exc),
                },
            )
            await self._send_locked(
                writer, conn_state, Envelope(root=response.to_entity()),
                request=request,
            )
            return

        response.request_id = request_id
        # -F F1, §4.2 [MUST]: a mint revokes nothing, and a renewal never
        # implies revocation (§5.1).
        try:
            # R6 / §9.1 R6-a — the granter side records what it minted, so
            # the next handshake's R3a lookup finds the token the holder is
            # actually using. A held token is already what the slot names.
            if held is None:
                self._record_handshake_token(
                    identity_hash, cap_entity,
                    remote_peer_id=remote_peer_id,
                    remote_public_key=session.remote_public_key,
                )
        except SessionWriteRefusedError as exc:
            response = ExecuteResponse(
                request_id=request_id,
                status=Uint(getattr(exc, "status", 500) or 500),
                result={
                    "code": getattr(exc, "code", "internal_error"),
                    "message": (
                        f"the renewed token could not be recorded, so none "
                        f"is delivered (§4.2): {exc}"
                    ),
                },
            )
            await self._send_locked(
                writer, conn_state, Envelope(root=response.to_entity()),
                request=request,
            )
            return
        await self._send_locked(
            writer, conn_state,
            Envelope(root=response.to_entity(), included=included),
            request=request,
        )
        logger.debug(
            "[connect] renew -> %s grant for %s",
            "held" if held is not None else "fresh", remote_peer_id[:8],
        )

    def _record_handshake_token(
        self,
        remote_identity_hash: bytes | None,
        token: Entity,
        *,
        remote_peer_id: str,
        remote_public_key: bytes | None,
    ) -> None:
        """Record a freshly minted handshake token in the remote's slot.

        Core `-F` F1, §4.2: *"**A mint revokes nothing `[MUST]`.** A token
        minted for an identity, at `authenticate` or `renew`, leaves every
        earlier token of that identity as it was: the granter neither revokes
        one nor drops its record because it minted another."* So this writes
        the slot and nothing else.

        The slot (`minted_capability`) is an index for §4.2's reuse and names
        the **latest** token, not every live one (`EXTENSION-NETWORK` §6.6 as
        corrected with `-F`). Every root this peer issued to the identity is
        named from the issuance records instead: :meth:`issued_roots_for`.
        Every fresh mint here (authenticate, renew, the dialer's grant)
        records through this method.

        ⛔ **This revoked the token the slot named before** (`-P`, re-keyed by
        `-39-B` B1), and that revoke is what `-F` withdraws: it let a `renew`
        on one session end the token another session was using (§4.0), and
        ended every handler and policy entry registered or configured under
        the old token at each re-mint (`-F` §1 C2).
        ``test_p_a_replaced_handshake_token_is_revoked`` and
        ``test_b1_one_live_handshake_token`` assert the inverse now.

        Raises :class:`SessionWriteRefusedError`; the caller delivers nothing,
        and the fresh token's issuance record is removed, so a token that was
        never delivered is not left recorded.
        """
        from entity_core.capability.issuance import issuance_record_path

        tree = self.entity_tree
        record_uri = tree.normalize_uri(issuance_record_path(token.compute_hash()))
        try:
            write_session(
                self.emit_pathway,
                self.content_store,
                self.entity_tree,
                remote_peer_id=remote_peer_id,
                remote_identity_hash=(remote_identity_hash or b""),
                remote_public_key=remote_public_key,
                minted_capability=(token, []),
            )
        except BaseException:
            if tree.get(record_uri) is not None:
                tree.remove(record_uri)
            raise

    def _reusable_handshake_token(
        self,
        remote_identity_hash: bytes,
        grants: list[Any],
        active_format: int,
        expires_in_ms: int | None,
        delegation_caveats: dict[str, Any] | None,
        *,
        now_ms: int | None = None,
    ) -> tuple[Entity, Entity, Entity] | None:
        """The slot's token, when §4.2 lets the granter hand it back.

        The same conditions the authenticate exchange applies: same scope
        (the grants fingerprint), minted under the active format (§4.5a item
        5), its issuance record held (-K), and R3a's reusability guards
        (unexpired, unrevoked, lifetime as current policy, half-life).
        Returns ``(capability, granter identity, signature)``; the signature
        is re-derived, being deterministic over the token's hash.
        """
        from entity_core.capability.grant import Grant
        from entity_core.capability.issuance import holds_issuance_record
        from entity_core.handlers.connect import _handshake_token_is_reusable
        from entity_core.protocol.auth import (
            create_identity_entity,
            create_signature_entity,
        )

        cached = read_minted_capability(
            self.content_store, self.entity_tree, remote_identity_hash,
        )
        if cached is None:
            return None
        cap = cached[0]
        cap_hash = cap.compute_hash()
        try:
            cap_fp = _grants_fingerprint(
                [Grant.from_dict(g) for g in cap.data.get("grants", []) or []],
            )
        except Exception:  # noqa: BLE001 — an unreadable token is not reused
            return None
        if cap_fp != _grants_fingerprint(grants) or cap_hash[0] != active_format:
            return None
        if not holds_issuance_record(self.entity_tree, cap_hash):
            return None
        if not _handshake_token_is_reusable(
            cap,
            int(time.time() * 1000) if now_ms is None else now_ms,
            self._capability_hash_is_revoked,
            expires_in_ms,
            delegation_caveats,
        ):
            return None
        granter = create_identity_entity(self.keypair)
        sig = create_signature_entity(
            self.keypair, cap_hash, granter.compute_hash(), algorithm=cap_hash[0],
        )
        return cap, granter, sig

    def handshake_terms_for(
        self,
        remote_identity_hash: bytes | None,
        remote_peer_id: str | None = None,
        *,
        now_ms: int,
    ) -> HandshakeTerms:
        """What the handshake, `connect:renew` and the §6.5 (b) reciprocal
        mint carry for this key, read at the mint's ``now_ms``: the lifetime
        (S-6) and core ``-N``'s ``delegation_caveats`` (§4.4) — see
        :func:`entity_core.capability.record_lifetime.handshake_terms`.
        """
        from entity_core.capability.record_lifetime import handshake_terms

        return handshake_terms(
            self.entity_tree,
            self.content_store,
            remote_identity_hash,
            peer_id=remote_peer_id,
            now_ms=now_ms,
        )

    def handshake_lifetime_for(
        self,
        remote_identity_hash: bytes | None,
        remote_peer_id: str | None = None,
    ) -> int | None:
        """The lifetime of what the handshake mints for this key (S-6).

        ``None`` means no ``expires_at``. One method, three call sites — the
        handshake, `connect:renew` (S-6) and the §6.5 (b) reciprocal mint —
        because *"the reciprocal mint is a handshake mint"*: go found its own
        dialer-side grant using one fixed lifetime for everyone, and a
        second lifetime function is how the two answers drift.

        ⚠ **No `peer_default_ms` any more** (revision 12). Revisions 9/10
        forced an `expires_at` on what the floor alone grants, so this passed
        the peer's own `DEFAULT_HANDSHAKE_TTL_MS` as the lifetime for a key
        no policy entry named. The floor's forced expiry is deleted: a token
        carries its policy entry's `ttl_ms` or no `expires_at` at all, and
        **the floor is minted as landed §4.4 says**.
        """
        from entity_core.capability.record_lifetime import handshake_lifetime_ms

        return handshake_lifetime_ms(
            self.entity_tree,
            self.content_store,
            remote_identity_hash,
            peer_id=remote_peer_id,
        )

    def set_grant_resolver(
        self,
        resolver: Callable[[str, bytes | None], list[Grant] | None] | None,
    ) -> None:
        """Install (or clear) the AUTHENTICATE-time grant resolver.

        Wired after peer construction because the role policy resolver
        needs the peer's EmitPathway. Setting `None` reverts to the
        static fallback (debug_mode / admin_peer_ids / connect-scope).
        """
        self._grant_resolver = resolver

    # ------------------------------------------------------------------
    # Shared dispatch core (used by both the external request path,
    # `_handle_execute`, and internal handler-to-handler dispatch,
    # `_dispatch_local_execute`). Keeping the resolve+authorize sequence in
    # one place means the dispatch authorization model has a single
    # definition rather than two copies that must be kept in lockstep.
    # ------------------------------------------------------------------

    def _resolve_for_dispatch(
        self,
        path: str,
        operation: str,
        caller_capability: dict[str, Any],
        *,
        target_peer: str,
        self_certifying: bool = False,
        peer_root: bool = False,
    ) -> RegisteredHandler | _DispatchDenied:
        """Resolve the handler for `path` (V7 §6.6) and check that
        `caller_capability` permits `operation` on the matched handler scope.

        ``peer_root``: the dispatch the peer itself makes, presenting nothing
        — §6.8 row 3, *"no check"*. Resolution still runs; the scope check
        does not, since an absent capability would refuse every handler.

        Args:
            path: The **handler-relative** path (`system/tree`) — handlers
                register at peer-relative patterns.
            target_peer: V7 §5.2 `extract_peer(execute.uri, local)` — the peer
                whose namespace this dispatch names. **Required, and required
                separately from `path`**: by the time dispatch resolves a
                handler the peer segment has already been stripped
                (`extract_handler_path`), so deriving it here would read
                `system/tree` and answer "local" for every request, including
                the foreign-namespace ones this dimension exists to refuse.
                Keyword-only and non-defaulted so a new call site has to say
                which peer it means rather than silently getting a pass.

        Returns the resolved handler, or a `_DispatchDenied` (404 no handler,
        403 handler scope).
        """
        from entity_core.capability.checking import check_handler_scope

        registered = self._resolve_handler(path)
        if registered is None:
            # §3.3's 404 row, spelled once here for every road that resolves
            # (the wire, a handler's sub-dispatch, a presented dispatch):
            # never a domain `not_found` (go `-09-j` section 3.1 item 3).
            return _DispatchDenied(
                404, f"No handler for path: {path}", code="handler_not_found",
            )

        # ⭐ **S-7 case (b) needs no capability, so the four-dimension scope
        # check does not run on it.**
        #
        # *"Case (b) needs no capability: it is self-certifying, and a granter
        # can only shrink authority it conferred."* The `capability` a
        # case-(b) revoke carries **is the target** — the link being revoked —
        # whose grant covers whatever it was delegated for and not
        # `system/capability:revoke`. So `check_handler_scope` refuses it.
        #
        # ⛔ **This was the half that was missing**, and it cost two validator
        # rows: `verify_request` authorized the request as case (b) and then
        # the scope check refused it `403 capability_denied` anyway, which
        # from the wire is indistinguishable from not having built case (b)
        # at all (`revocation_by_granter_without_revoke_cap`,
        # `_of_expired_link`). The local tests passed because they exercised
        # the *predicate* and never the dispatch path behind it — a unit test
        # of an authorizer cannot see a second authorizer downstream of it.
        #
        # The bypass is narrow by construction: `self_certifying` is set only
        # from `verify_request`'s own case-(b) verdict, which required the
        # author to be a granter on a chain rooted at this peer.
        if not (self_certifying or peer_root) and not check_handler_scope(
            caller_capability, registered.pattern, operation, self.peer_id,
            target_peer=target_peer,
            # S-13: resolved, never `None`, at every dispatch site.
            declared_constraint_keys=self._declared_constraint_keys(
                registered.pattern,
            ),
        ):
            return _DispatchDenied(
                403,
                f"Capability doesn't allow {operation} on handler "
                f"{registered.pattern}/"
                + (
                    f" in peer {target_peer}'s namespace"
                    if target_peer != self.peer_id else ""
                ),
            )
        # ⚠ §6.1's *No runnable body* `501` is NOT answered here. It is
        # operation-existence, which §5.2's order puts after ALL of
        # `check_permission` (the resource dimension included) and after the
        # handler's grant — so each dispatch site asks
        # `_no_runnable_body_denial` once `_authorize_handler_grant` has passed.
        # It was answered here, ahead of both, and a handler with neither a
        # body nor a valid grant answered `501` where the text says `403
        # permission_denied` (arch `-08-r` §3).
        return registered

    def _authorize_outbound_sub_dispatch(
        self,
        uri: str,
        operation: str,
        caller_capability: dict[str, Any],
        *,
        resource_targets: list[str] | None,
        dispatch_capability_entity: dict[str, Any] | None,
        dispatch_capability_chain: list[dict[str, Any]] | None,
        included: dict[bytes, dict[str, Any]] | None = None,
    ) -> _DispatchDenied | None:
        """§1.4 PD-2 (0.8.2.19) — authorize a locally-originated sub-dispatch
        **before it leaves the peer**. Returns a denial, or None to proceed.

        .. rubric:: One gate, one exemption

        §1.4, as corrected at 0.8.2.19: *"The executing handler's grant is the
        gate, on all four dimensions (§6.8). A valid credential minted by the
        TARGET peer relaxes Dimension 4 — and only Dimension 4 — to the peers
        that credential covers, and must additionally authorize the request on
        its own four dimensions."* **The target answers where; the handler's
        grant still answers what.**

        So there is exactly one authorizer below — ``check_handler_scope`` /
        ``check_resource_scope`` against ``caller_capability``, the executing
        handler's grant — and the presented credential contributes a **bit**,
        not a verdict. A credential is **not** a grant: with no handler grant
        there is nothing to supply Dimensions 1-3 and the dispatch is refused
        however good the credential is.

        .. rubric:: F67 — what this function did until 0.8.2.19, and why it
           was a confused deputy

        The 0.8.2.17 wording said the presented capability's *"own four
        dimensions authorize the sub-dispatch"* while exempting only the
        handler's ``peers`` scope by name. **All three ground-up peers
        resolved that ambiguity as a bypass of the whole grant** — here, an
        early ``return None`` the moment ``_presented_authority`` answered.
        Because the credential arrives as a **caller-supplied parameter**
        (the §7a scaffold reads it out of ``params``, and capabilities travel
        on the wire in ``included`` maps), a caller holding a copy of any
        ``target -> this peer`` capability could steer **any** handler on this
        peer past its own grant, bounded only by that credential's dimensions.
        The caller cannot wield the credential itself — the leaf ``grantee``
        is us — which is exactly the confused-deputy shape, with the ceiling
        §1.4 names removed by name. Found by `entity-core-keystone` auditing
        the ruling it had itself authored; routed by `entity-core-go`.

        **The structure is the fix, not the condition.** The credential path
        must have **no route to "authorized"** of its own: reintroducing the
        bypass has to require *adding a new early return*, not flipping an
        operator. That is why the predicate below returns ``bool`` and is
        named for what it does to one dimension.

        A presented credential failing **any** verification relaxes nothing
        and the handler grant gates unrelaxed — it is not an error in its own
        right, because a caller who supplies a bad credential is in exactly
        the position of one who supplied none.

        .. rubric:: This is disjoint from §6.2's confused-deputy rule — and
           that is only half of §6.8

        §6.2 forbids falling back to the *propagated caller capability*, and a
        target-minted credential is a different object with a different
        granter, so that specific prohibition does not reach it. **The half it
        is not is the operative one:** §6.8 states positively and
        unconditionally that the decision is made on the executing handler's
        grant. Note the argument this function receives is
        ``caller_capability``, which on this path is the **executing handler's
        grant** (``ctx.handler_grant``), not the propagated caller's — the two
        are named confusingly and are opposite sides of the authorization
        (see this function's caller).

        .. rubric:: Frames, per arm (§1.4 ``[MUST]``, 0.8.2.19)

        **The handler's grant canonicalizes in the LOCAL frame** — the grant
        being evaluated is local, and the target is carried by Dimension 4
        alone. The presented credential canonicalizes in the **target's**
        frame (see the predicate). Generalizing the credential's frame to the
        grant would resolve Dimension 1 against the target while the grant's
        own pattern resolves against us, so the gate would refuse even a
        handler legitimately scoped ``peers: {include: [target]}`` — the
        *looks-implemented-and-denies-everything* failure, reached from the
        opposite direction. Hence ``self.peer_id`` below and ``target_peer``
        there, and neither is a default.

        .. rubric:: Which handler pattern the check runs against — our call,
           filed as SA-PY-42

        §5.2's ``check_permission`` takes ``handler_pattern``, and on the local
        arm that is the *resolved* pattern from the tree walk. A remote peer's
        handler table is not resolvable from here, so there is no resolved
        pattern to hand it and the spec does not say what to substitute. We use
        the **peer-relative path the dispatch names** (``extract_handler_path``
        of the uri), because it is the only value available locally, it is what
        a grant author writes into a `handlers` scope, and it errs toward
        refusal rather than permission: a grant naming exactly ``system/tree``
        covers a uri naming exactly that handler, while a deeper path needs a
        ``/*`` scope. Fail-closed is the right direction for an authorization
        check, and a peer that refuses too much is visible where one that
        permits too much is not.
        """
        from entity_core.capability.checking import (
            NEVER_MATCH,
            check_handler_scope,
            check_resource_scope,
            extract_peer,
            granter_frame_peer_id,
        )
        from entity_core.utils.path import extract_handler_path

        target_peer = extract_peer(uri, self.peer_id)
        handler_path = extract_handler_path(uri)

        # The ONE exemption, computed as a bit. This block cannot authorize:
        # its only output is `relax_peers`, and every `return` below is a
        # denial or the tail of the single gate. Reintroducing F67 requires
        # adding an early return here, which is the property the structural
        # row in the PD-2 test file asserts.
        relax_peers = False
        if dispatch_capability_entity is not None:
            relax_peers = self._presented_credential_relaxes_peers(
                dispatch_capability_entity,
                dispatch_capability_chain,
                target_peer=target_peer,
                operation=operation,
                handler_path=handler_path,
                resource_targets=resource_targets,
                included=included,
            )
            logger.debug(
                "[dispatch:outbound] presented credential: relax_peers=%s "
                "target=%s op=%s", relax_peers, target_peer[:16], operation,
            )

        # NOTE (SA-PY-45, withdrawn): a hold on Dimension 4 sat here for one
        # commit, for what looked like a third authority case §1.4 has no arm
        # for — `EXTENSION-CONTINUATION` §4.2 case 3's cross-peer dispatch
        # capability. **There is no third case.** That credential is rooted at
        # the target and granted to this peer, so it *is* presented authority;
        # what refused it was our own leaf-granter reading, above. The hold was
        # removed with the reading that made it necessary. A carve-out that
        # stops matching anything is cover for nothing while reading as a live
        # exception, so it is deleted rather than left in place.

        # THE GATE — the executing handler's grant, all four dimensions, with
        # Dimension 4 relaxed iff a target-minted credential verified above.
        # Same two calls, in the same order, as the local arm below —
        # handler/operation/peers, then the resource dimension when a resource
        # is named. One predicate, and a sub-dispatch that names no resource
        # has no resource (§5.2, 0.8.2), so the second check is gated on the
        # field exactly as it is there.
        if not check_handler_scope(
            caller_capability, handler_path, operation, self.peer_id,
            target_peer=target_peer,
            relax_peers=relax_peers,
            declared_constraint_keys=self._declared_constraint_keys(handler_path),
        ):
            # Which dimension to name. `check_handler_scope` covers 1
            # (handlers), 2 (operations) and 4 (peers), so naming Dimension 4
            # unconditionally is wrong exactly when a credential relaxed it —
            # the one case where 4 CANNOT be the reason. A refusal that names
            # the wrong dimension sends the next reader to the wrong grant
            # field, and this message is the only artifact a cross-impl
            # debugger has.
            dimension = (
                "§5.2 Dimensions 1-2 (handlers/operations) — a target-minted "
                "credential relaxed Dimension 4, and the handler's grant "
                "still refuses: the target answers WHERE, the handler's "
                "grant answers WHAT (§6.8)"
                if relax_peers
                else "§5.2 Dimension 4 (peers), or 1-2"
            )
            return _DispatchDenied(
                403,
                f"Outbound sub-dispatch refused: the executing handler's "
                f"grant does not authorize {operation} on {handler_path} in "
                f"peer {target_peer}'s namespace (§1.4 PD-2, {dimension})",
            )
        if resource_targets and not check_resource_scope(
            caller_capability, handler_path, operation, resource_targets,
            None, self.peer_id,
            granter_peer_id=granter_frame_peer_id(
                caller_capability, self.peer_id, self._resolve_identity_entity,
            # §PR-8: an unresolvable granter cannot be framed. `NEVER_MATCH`
            # is the unmatchable frame, so the resource check refuses rather
            # than falling back to ours (A-41, rev 10).
            ) or NEVER_MATCH,
            target_peer=target_peer,
            relax_peers=relax_peers,
            declared_constraint_keys=self._declared_constraint_keys(handler_path),
        ):
            return _DispatchDenied(
                403,
                f"Outbound sub-dispatch refused: the executing handler's "
                f"grant does not authorize {operation} on those resource "
                f"targets at peer {target_peer} (§1.4 PD-2, §5.2 Dimension 3)",
            )
        return None

    def _dimension_4_would_cure(
        self,
        uri: str,
        operation: str,
        caller_capability: dict[str, Any] | None,
        *,
        resource_targets: list[str] | None,
    ) -> bool:
        """Is **Dimension 4 the whole obstacle** to this sub-dispatch?

        Asked after the gate has denied, to decide whether connecting to the
        target to receive its grant (§6.9a.2) could change the answer. A
        target-minted credential relaxes Dimension 4 **and only Dimension 4**
        (:meth:`_presented_credential_relaxes_peers`), so this re-runs the
        same gate with the relaxation already granted and reports whether it
        would then pass.

        ⚠ **This is not an authorization and must never become one.** It
        answers *"is it worth dialing?"* — the verdict is always taken from
        :meth:`_authorize_outbound_sub_dispatch` re-run with a credential
        that actually verified. Returning ``True`` here authorizes nothing;
        it only permits a connection attempt. Written as its own function,
        with the relaxation hardcoded rather than taken as a parameter, so it
        cannot be called in place of the gate.
        """
        from entity_core.capability.checking import (
            NEVER_MATCH,
            check_handler_scope,
            check_resource_scope,
            extract_peer,
            granter_frame_peer_id,
        )
        from entity_core.utils.path import extract_handler_path

        target_peer = extract_peer(uri, self.peer_id)
        handler_path = extract_handler_path(uri)
        if not check_handler_scope(
            caller_capability, handler_path, operation, self.peer_id,
            target_peer=target_peer,
            relax_peers=True,
            declared_constraint_keys=self._declared_constraint_keys(handler_path),
        ):
            return False
        if resource_targets and not check_resource_scope(
            caller_capability, handler_path, operation, resource_targets,
            None, self.peer_id,
            granter_peer_id=granter_frame_peer_id(
                caller_capability, self.peer_id, self._resolve_identity_entity,
            ) or NEVER_MATCH,
            target_peer=target_peer,
            relax_peers=True,
            declared_constraint_keys=self._declared_constraint_keys(handler_path),
        ):
            return False
        return True

    async def _target_minted_credential(
        self, uri: str, *, open_connection_only: bool = False,
    ) -> (
        tuple[dict[str, Any], list[dict[str, Any]] | None]
        | None | _Unreachable | _NoOpenConnection
    ):
        """Connect to the target and return the grant it minted for us.

        Under the SDK open-only mode (S1) it connects to nothing:
        the grant of an open pooled session, else ``None`` if an accepted
        session is live, else :class:`_NoOpenConnection`.

        §6.9a.2 / DRAFT 2 §5 — the `authenticate` response's grant, which the
        target minted and which names this peer. It is PD-2's presented
        credential, obtained by the ordinary route rather than handed in by a
        caller.

        Three outcomes, and the third one is C-4:

        * **a credential** — re-run the gate with it;
        * ``None`` — *reachable, and it granted us nothing*. The gate runs
          unrelaxed and its denial is the answer. **Reachable includes a hop
          this peer can only reach by reentry** (§6.11 (b)), which the
          outbound pool does not know about — see the branch below;
        * :class:`_Unreachable` — **there is no route at all**, so there is
          no credential to evaluate and the dispatch never reached the gate.

        ⛔ **Those last two were ONE return value, and collapsing them is the
        defect arch ruled as C-4** (`ROUTING-2026-10-20-b` §1): *"PD-2 runs
        after the connect that delivers the credential, so a connect that
        fails ends before the gate: unreachable, never `403`."* This docstring
        used to say the two were *"the same fact for the caller"*. They are
        the same fact about **authority** and opposite facts about **what was
        measured**, and RELAY §6.2.1's fallback keys on the second one.

        **Connecting spends no handler's grant.** DRAFT 2 §5: *"`authenticate`
        carries no capability — so it is outside PD-2's scope test."* That is
        what makes this safe to do on a denial rather than a permission.
        """
        from entity_core.capability.checking import extract_peer

        target_peer = extract_peer(uri, self.peer_id)
        if target_peer == self.peer_id:
            return None
        try:
            if open_connection_only:
                open_endpoint = self._remote_pool.open_connection(target_peer)
                if open_endpoint is None:
                    raise NoOpenConnectionError(target_peer)
                endpoint = open_endpoint
            else:
                endpoint = await self._remote_pool.get_connection(target_peer)
        except Exception as e:
            # ⛔ **UNREACHABLE MEANS *NO ROUTE*, NOT *THE POOL COULD NOT
            # DIAL*, AND ASKING THE POOL ALONE IS THE SAME ERROR C-4 CORRECTS
            # ONE FLOOR DOWN.** `_remote_execute` resolves a route in two
            # steps: the outbound pool, and then — §6.11 (b) — the **inbound
            # connection this peer accepted from the target**, over which it
            # originates by reentry. A hop this peer can reach that way is
            # reachable, whatever the pool says, so answering the transport
            # fact for it would claim a failure that is not a fact.
            #
            # ⚠ **Found by go's gate on the first run after C-4 landed, and
            # it is the whole class in miniature.**
            # `origination.dispatch_outbound_ambient_refused` points the
            # sub-dispatch at the **validator's own** echo handler — a peer
            # that is a connected client and has no dialable address — so the
            # pool fails and the reentry channel is right there. The row
            # neither passed nor failed: it fell through to a `SkipCheck`
            # whose stated reason is a param-validation refusal, which is not
            # what happened. **A ruling adopted at one seam can turn a
            # counterpart's PASS into a skip that misreports its own cause**,
            # and a skip counts as a failure.
            #
            # So the question is the one `_remote_execute` asks, and the
            # answer here is *"reachable, and it gave us nothing"* — the gate
            # runs unrelaxed and its denial stands, which is C-4's other arm
            # rather than an exception to it.
            if self._inbound_for_reentry(target_peer) is not None:
                logger.debug(
                    "[dispatch:outbound] no outbound route to %s, but an "
                    "inbound connection is live (§6.11 (b)): reachable, and "
                    "no credential", target_peer[:16],
                )
                return None
            if isinstance(e, NoOpenConnectionError):
                return _NoOpenConnection()
            logger.debug(
                "[dispatch:outbound] %s could not be reached to receive its "
                "grant: %s", target_peer[:16], e,
            )
            return _Unreachable(e)
        capability = getattr(endpoint, "capability", None)
        if not isinstance(capability, dict):
            return None
        chain = getattr(endpoint, "capability_chain", None)
        return capability, chain if isinstance(chain, list) else None

    def _presented_credential_relaxes_peers(
        self,
        capability: dict[str, Any],
        chain: list[dict[str, Any]] | None,
        *,
        target_peer: str,
        operation: str,
        handler_path: str,
        resource_targets: list[str] | None,
        included: dict[bytes, dict[str, Any]] | None = None,
    ) -> bool:
        """§1.4 PD-2 (0.8.2.19) — does this presented credential relax the
        executing handler's grant on **Dimension 4, and only Dimension 4**?

        **This is a predicate, not an authorizer, and the name says so.** It
        returns a bit that feeds ``relax_peers`` at the single gate in
        :meth:`_authorize_outbound_sub_dispatch`; it has no route to
        "authorized". It was ``_presented_authority`` and returned the
        credential's ``data`` for the caller to accept — that shape is F67,
        the cohort-wide confused deputy, and the rename is load-bearing: the
        old name invited exactly the early return that was the defect.

        §1.4: *"The presented credential MUST be verified as follows, or it is
        forgeable."* Every check already existed; this composes them.

        1. The chain's **ROOT** is a single-signature root whose ``granter``
           resolves to the **target peer's** identity.
        2. The **leaf's** ``grantee`` resolves to the **local peer's**
           identity.
        3. Its **chain** verifies: signatures, linkage, attenuation.

        A credential failing any of these relaxes nothing, and the handler's
        grant gates unrelaxed.

        ⛔ **The sender does not judge what the credential covers** (core -I,
        arch `-16-h` §4, relayed by go `-16-i` §1). Its own ``handlers``,
        ``operations``, ``peers`` and ``resources``, its validity interval and
        its revocation are the **target's** to decide on arrival. This arm
        judged all of them, and refused the V4a pair (an unreadable ``peers``,
        ``constraints: 7``) at the sender. The handler's own grant still
        decides all four dimensions at the gate.

        .. rubric:: Root, not leaf — and the asymmetry with `grantee` is
           deliberate (0.8.2.18)

        Check 1 is read at the chain's **root**. *"Minted by the target"* is a
        property of the chain's origin: a credential the target granted and
        the holder then **re-attenuated** — the ordinary cross-peer
        continuation shape, ``EXTENSION-CONTINUATION`` §4.2 case 3 — has a
        leaf whose ``granter`` is the holder and is still a credential the
        target minted. Reading it at the leaf accepts only the unattenuated
        grant and refuses every narrowing of it. We shipped the leaf reading
        for one commit (SA-PY-45); the ruling took the root reading, which is
        what the chain verification below already enforces in the target's
        frame.
        """
        from entity_core.capability.delegation import (
            find_signatures_by_signer as _find,
        )
        from entity_core.capability.provenance import minted_for
        from entity_core.utils.ecf import normalize_hash

        if not isinstance(capability.get("data"), dict):
            return False

        # The granter/grantee identities and the chain's parents ride with the
        # dispatch rather than the store — this credential may never have been
        # received over the wire. Resolve from the outgoing bundle first, then
        # the request envelope's `included`, then the store.
        bundle: dict[bytes, dict[str, Any]] = {}
        for ent in list(chain or []) + [capability]:
            if not isinstance(ent, dict):
                continue
            h = normalize_hash(ent.get("content_hash"))
            if h is not None:
                bundle[bytes(h)] = ent
        if included:
            for h, ent in included.items():
                bundle.setdefault(bytes(h), ent)

        def lookup(h: bytes | str) -> dict[str, Any] | None:
            key = normalize_hash(h)
            if key is None:
                return None
            found = bundle.get(bytes(key))
            if found is not None:
                return found
            stored = self.content_store.get(bytes(key))
            return stored.to_dict() if stored is not None else None

        # F159 (§5.2 `signature_verifies`, 0.8.3.29): EVERY signature over
        # the target by the named signer, not the first one found. This
        # bundle is assembled from a presented credential, so a party able
        # to add to it could otherwise deny a chain that verifies.
        def find_signatures_by_signer(
            target_hash: bytes, signer_hash: bytes,
        ) -> list[dict[str, Any]]:
            return _find(target_hash, signer_hash, list(bundle.values()))

        # (1) rooted at the target, (2) granted to this peer, (3) the chain
        # verifies in the target's frame, (3a) a multi-granter root is the
        # target itself. One definition, shared with `subscribe`'s
        # deliver-token provenance (deliver-token DRAFT 2 §2): see
        # :func:`entity_core.capability.provenance.minted_for` for why the root
        # and not the leaf is read (SA-PY-42(c)) and why a K-of-N root whose
        # signers merely include the target is not minted by it (0.8.2.19).
        if not minted_for(
            capability,
            lookup=lookup,
            find_signatures_by_signer=find_signatures_by_signer,
            minting_peer=target_peer,
            local_peer_id=self.peer_id,
        ):
            logger.debug(
                "[dispatch:outbound] presented credential is not one %s "
                "minted for this peer; it relaxes nothing (§1.4 PD-2)",
                target_peer[:16],
            )
            return False

        # Verified. The ONLY thing this buys is Dimension 4 at the gate — the
        # credential's `data` is deliberately NOT returned, because a caller
        # holding it is one line from authorizing on it, which is F67.
        return True

    def _resolve_identity_entity(self, h: bytes) -> dict[str, Any] | None:
        """Resolve an identity (system/peer) entity by hash for §PR-8 granter
        framing. Returns a dict carrying `data` (what peer_id_from_identity_entity
        consumes), or None if the hash is not in the content store.

        ⚠ **The content store alone is no longer enough on the wire path**
        (rev 7 R-1): an inbound EXECUTE's `included` is request-scoped, so a
        foreign granter's identity is not there. Use
        :meth:`_identity_resolver_for` wherever a request's view is in reach;
        this remains the resolver for the paths that have none (an in-process
        self-dispatch, an already-persisted chain).
        """
        ent = self.content_store.get(h)
        return {"data": ent.data} if ent is not None else None

    async def discovery_dial(
        self, host: str, port: int, decide: Any,
    ) -> tuple[str, bool]:
        """One **discovery dial** to ``host:port`` (S-2, rev 6 #6).

        A dial by address alone authenticates *a* key, not a peer the caller
        chose, so the caller supplies ``decide`` — a predicate over the
        `peer_id` the responder proves — and it is evaluated **after** the
        hello's own checks pass and **before** `authenticate` is sent.
        Returns ``(peer_id, accepted)``.

        ⚠ **A refused dial sends no frame**, which is K-17's whole
        observable: the check set's responder sees the exchange and then
        nothing. That is why the refusal travels as
        :class:`DiscoveryDialRefusedError` rather than as a status — there is no
        session on which to answer.
        """
        from entity_core.handlers.connect import DiscoveryDialRefusedError
        from entity_core.peer.connection import Connection

        seen: dict[str, str] = {}

        def _accept(peer_id: str) -> bool:
            seen["peer_id"] = peer_id
            return bool(decide(peer_id))

        try:
            # Bounded like every dial road (rust `-30-b` §3: this one was not).
            from entity_core.peer.remote import (
                _bounded,
                _establishment_deadline,
            )

            conn = await _bounded(Connection.connect(
                host, port, self.keypair,
                accept_identity=_accept,
                envelope_ingest=self.ingest_received_envelope,
                # §4.4: every dial of a serving peer grants. The grant is
                # what this peer would hand the other were it dialed by it,
                # and the one slot per remote makes a repeat dial reuse it.
                grant_for=self._dial_grant_for,
            ), _establishment_deadline())
        except DiscoveryDialRefusedError as refused:
            return refused.peer_id, False
        conn.close()
        await conn.wait_closed()
        return seen.get("peer_id", ""), True

    def _identity_resolver_for(
        self, included: dict[bytes, dict[str, Any]] | None,
    ) -> Any:
        """:meth:`_resolve_identity_entity` over a request's view first.

        The request's own `included` **then** the content store, because
        under rev 7 R-1 a request's entities may exist in no other place —
        and because a store lookup would otherwise resolve a *stale* key for
        a peer whose entity arrived in this very envelope.
        """

        def resolve(h: bytes) -> dict[str, Any] | None:
            if included:
                carried = included.get(bytes(h))
                if (
                    isinstance(carried, dict)
                    and carried.get("type") == "system/peer"
                    and isinstance(carried.get("data"), dict)
                ):
                    return {"data": carried["data"]}
            return self._resolve_identity_entity(h)

        return resolve

    def _bind_chain_rejected_marker(
        self,
        *,
        bounds: Bounds | None,
        request_id: str,
        message: str,
        requesting_peer_id: str | None,
        attempted_uri: str | None,
        code: str = "capability_denied",
    ) -> bytes | None:
        """Bind a WB-27 ``rejected`` chain-error marker per v1.20 §3.10.3.

        Gated on the spec scope rule: ONLY fires when the inbound EXECUTE
        carries ``Bounds.chain_id`` (i.e., is a chain dispatch). Ordinary
        point-to-point EXECUTE cap-rejections surface only via the 403
        response — the caller synchronously sees them, so no marker is
        needed. Chain dispatches are fire-and-forget at the originating
        step, so without the marker the rejection is silent on the
        originator's side (the WB-27 observability gap).

        Per §3.10.7 + Q-C: dispatcher-side bind uses Peer's own identity
        (the ``core/chain-errors`` internal_scope analog in Python), NOT
        the caller's propagated cap (which was just rejected; binding
        under it would also be rejected by definition).

        Returns the bound marker's ``content_hash`` for §3.10.4
        mirror-pointer inclusion in the response, or ``None`` when:
        the request was not a chain dispatch (gate failed), OR the bind
        itself failed (§3.10.8 best-effort; logged via F11 surface).
        """
        if bounds is None or not bounds.chain_id:
            return None
        # Defer import to call site so the peer module doesn't impose a
        # hard dependency on entity_handlers at import time (the SDK
        # registers continuation handlers lazily; bind is best-effort).
        from entity_handlers.continuation import bind_dispatcher_rejected_marker

        return bind_dispatcher_rejected_marker(
            self.emit_pathway,
            self.peer_id,
            chain_id=bounds.chain_id,
            request_id=request_id,
            code=code,
            status=403,
            requesting_peer_id=requesting_peer_id,
            attempted_uri=attempted_uri,
            extra_body={"message": message} if message else None,
        )

    def _handler_pattern_for(self, path: str) -> str | None:
        """The pattern of the handler that serves ``path`` here (§6.6), or
        ``None``. ``HandlerContext.handler_pattern_for``: a mint that names a
        handler (CONTINUATION §3.6a's deliver_token) names the RESOLVED one.
        """
        from entity_core.utils.path import extract_handler_path

        registered = self._resolve_handler(extract_handler_path(path))
        return registered.pattern if registered is not None else None

    def _serve_bound_for(self, handler_pattern: str) -> dict[str, Any] | None:
        """§6.3 `serve_bound` of the handler at ``handler_pattern``, computed
        as dispatch computes it: the manifest's `max_scope`, else the
        handler's own **validated** grant. ``None`` when there is no such
        handler or its grant does not validate — a bound that cannot be read,
        which every reader of this refuses on (``POST-0.8.3.31-A`` §2.4).
        """
        registered = self._resolve_handler(handler_pattern)
        if registered is None:
            return None
        declared = _serve_bound_grants(registered)
        if declared is not None:
            return {"grants": declared}
        authorized = self._authorize_handler_grant(registered.pattern)
        if isinstance(authorized, _DispatchDenied):
            return None
        return authorized[0]

    def _authorize_handler_grant(
        self, handler_pattern: str,
    ) -> tuple[dict[str, Any], bytes | None] | _DispatchDenied:
        """Resolve and validate the handler's own grant (V7 §6.2 + spec-gap
        §S2 — granter must be local, signature must verify) and compute its
        content hash for history recording (W1/W6).

        Returns `(grant, grant_hash)`, or a `_DispatchDenied` (403) when the
        grant is missing or invalid — the same fail-closed treatment as §7.1.
        """
        handler_grant, refusal_code = self._resolve_handler_grant(handler_pattern)

        # ⭐ **B-2's exception, and it is the half that makes B-2 safe: an
        # ABSENT grant is an empty authority, not a refusal.**
        #
        # > *"A handler grant is mandatory at every dispatch — except an own
        # > handler with an empty scope, whose absence admits nothing."*
        # > (§6.8, as B-2 amends it)
        #
        # ⛔ **Removing the empty own-handler grant without this took 311
        # integration rows down**, which is the same shape as revision 14's
        # 174 and go's 56: the unit suite was green both times, because what
        # breaks is *dispatch*, and a unit test of the resolver cannot see
        # it. The grant is gone for `system/tree`, `system/query`,
        # `system/type` and every other handler that declares only a serve
        # bound, so without this arm the peer refuses its own built-ins.
        #
        # ⚠ **Absent is NOT the same as unreadable, and conflating them is
        # the fail-open.** Only an **unbound path** reaches the empty
        # authority. A grant that is bound but missing from the store, or
        # one whose signature or granter or interval fails, or one whose
        # `parent` has died, is still a refusal with a code — that is
        # corruption or revocation, and answering it with *"admits
        # nothing"* would turn a tampered grant into a working handler.
        #
        # **And the empty authority is not a widening.** It authorizes
        # nothing by itself: `check_path_permission` answers `False` for
        # `{"grants": []}` exactly as it does for `None`. What still works
        # is what §6.8 says should — the serve bound (`max_scope`,
        # intersected with the caller's own capability) and a built-in's
        # direct writes, which are its operation's semantics and were never
        # grant-authorized.
        if handler_grant is None and refusal_code is None:
            grant_uri = self.emit_pathway.entity_tree.normalize_uri(
                f"system/capability/grants/{handler_pattern}"
            )
            if not self.emit_pathway.entity_tree.get(grant_uri):
                # ⭐ **B-2 NARROWED — the no-grant case is a COMPILED own
                # handler only** (proposal B DRAFT 4, from our own
                # `SA-PY-92`; arch confirmed go's
                # `entity_native.missing_grant_fail_closed`).
                #
                # > *"An entity-native handler always receives its grant,
                # > empty or not, and dispatch refuses an entity-native
                # > handler whose grant is absent, `403 permission_denied`."*
                #
                # ⛔ **The authority this separates is INSTALLING CODE from
                # WRITING DATA, and the grant is where the two are told
                # apart.** Without the refusal, a party holding tree write at
                # a path — and **not** `register` — writes a `system/handler`
                # entity with an `expression_path`, makes tree-supplied code
                # dispatchable there, and has it run with **each caller's**
                # authority up to its own `max_scope`. Being able to write a
                # path would mean being able to install code.
                #
                # ⚠ **The discriminator is `expression_path`, NOT who
                # installed the handler** — and that choice is the whole of
                # `SA-PY-92`'s answer. Nothing in the stored state records the
                # installer: `register` writes the handler entity and the
                # grant, and a direct tree write produces the same handler
                # entity with no grant. **A rule keyed on the installer
                # cannot be checked.** What the state *does* record is
                # whether the code came from the tree.
                #
                # ⚠ **And a compiled handler's missing grant opens nothing**,
                # which is why the line falls here and not elsewhere: a
                # handler with no `expression_path` runs only code the peer
                # bound itself, and one written into the tree directly has no
                # body at all and is `501` (§6.1, *No runnable body*).
                if self._handler_is_entity_native(handler_pattern):
                    return _DispatchDenied(
                        403,
                        f"The entity-native handler {handler_pattern} has no "
                        f"grant entity. An entity-native handler always "
                        f"receives one at `register`, so its absence is "
                        f"revocation, a partial restore or damage — and its "
                        f"grant is the only evidence its code came through "
                        f"`register` rather than through a tree write "
                        f"(§6.8, proposal B B-2 as DRAFT 4 narrows it)",
                        code="permission_denied",
                    )
                # ⭐ **0.8.3.29 NARROWS IT AGAIN, to an EMPTY GRANT SCOPE.**
                #
                # > *"Dispatch with no grant is only for a compiled handler
                # > whose `requested_scope` and `internal_scope` are each
                # > absent or empty. **A compiled handler with any grant
                # > scope whose grant is absent is refused `403
                # > permission_denied`**: the refusal is what reports a
                # > broken install."* (§6.8 item 1, §6.1, §6.2)
                #
                # ⛔ **Without this, a broken install is a SILENT
                # downgrade.** A handler that declares a scope and has lost
                # its grant — revoked, half-restored, a partial write — ran
                # here with `{"grants": []}`: no authority, so no escalation,
                # but every impure operation failing its own per-op check
                # for a reason nothing reports. The operator sees a handler
                # that answers and does nothing. §6.8's own words for why
                # the code matters: *"the refusal is what reports a broken
                # install."*
                #
                # ⚠ **The declaration is read from the TREE**, like
                # `_handler_is_entity_native` and for the same reason: the
                # question is what this peer's durable state says the
                # handler *is*, and the in-memory registry is a
                # process-lifetime binding that a directly-written handler
                # never appears in at all.
                if self._handler_declares_grant_scope(handler_pattern):
                    return _DispatchDenied(
                        403,
                        f"The handler {handler_pattern} declares a grant "
                        f"scope and has no grant entity. An install writes "
                        f"both, so the absence is revocation, a partial "
                        f"restore or damage — and dispatching it with no "
                        f"authority would hide a broken install behind a "
                        f"handler that answers and does nothing (§6.8 item "
                        f"1, 0.8.3.29)",
                        code="permission_denied",
                    )
                return {"grants": []}, None

        if handler_grant is None:
            # ⭐ **F99, ruled: one code for the executing handler's own grant
            # — `403 permission_denied` (§6.8).** K-38 asked for the
            # parent's own code here and the ruling corrected it: those codes
            # belong to the **caller's** presented chain (§5.2 steps 4–5),
            # and reusing them for the handler's grant tells the caller to
            # re-authenticate when nothing it can present would help.
            #
            # ⚠ The *message* still distinguishes the two causes, because the
            # operator's remedies differ — re-register the handler under a
            # live token, versus look at why its grant is missing. A code is
            # for the caller's control flow; a message is for the human.
            return _DispatchDenied(
                403,
                f"Handler grant missing or invalid for {handler_pattern} "
                "(V7 §6.2)" if refusal_code is None else
                f"The capability {handler_pattern}'s grant was minted under "
                f"is no longer valid (S-15 rule 3; F99 `permission_denied`)",
                code=refusal_code,
            )
        grant_uri = self.emit_pathway.entity_tree.normalize_uri(
            f"system/capability/grants/{handler_pattern}"
        )
        return handler_grant, self.emit_pathway.entity_tree.get(grant_uri)

    def _make_execute_dispatcher(
        self,
        seed_attribution_capability: dict[str, Any],
        seed_author_peer_id: str | None,
        seed_author_identity_hash: bytes | None,
        seed_included: dict[bytes, dict[str, Any]] | None = None,
        reentry: ReentryChannel | None = None,
        seed_open_connection_only: bool = False,
    ) -> Callable[..., Any]:
        """Build the `_execute_dispatcher` closure handed to a HandlerContext.

        Per V7 §6.8, when a handler dispatches a sub-request the original
        caller's capability and identity propagate to the child context — for
        ATTRIBUTION only. The closure forwards explicit ``propagated_*`` values
        when a caller supplies them, otherwise falls back to the seed values
        (the chain initiator at every level). ⛔ The propagated capability is
        never the child's authority (core -C Amendment 6 row 64): the child's
        ``caller_capability`` is the ``capability`` this closure is called
        with — see ``_dispatch_local_execute``.

        Per V7 §3.3 (v7.51) the request envelope's ``included`` map likewise
        propagates: a sub-dispatch defaults to the parent's ``included`` (so a
        downstream continuation can resolve a bundled entity), unless the
        caller passes its own ``included`` to bundle (e.g. the subscription
        engine attaching an ``include_payload`` entity).

        ⛔ **The dispatch origin does NOT propagate: every sub-dispatch this
        closure makes is ``REQUEST``** — core ``-C`` Amendment 7, section
        13.1 (A-64-1 (1)): *"The peer's own act is the dispatch the peer
        makes. Every sub-dispatch beneath it is made by a handler, and runs
        under §5.2 state (b), the dispatching handler's authority, as any
        other sub-dispatch does."* §6.8: the authority is selected *"never by
        who initiated the chain"*. Until 2026-12-10 the origin was seeded down
        the chain, so a handler the peer started (a timer, a hook, work at
        startup) sub-dispatched with no check at all. A chain the peer starts
        that then fails because a handler's grant does not cover what it
        touches is a finding about that grant, never a reason to propagate.

        SDK open-only S1: the ``open_connection_only`` mark of the context this
        closure serves is ORed into every sub-dispatch it makes. A caller may
        add the mark; no argument removes it.
        """

        async def execute_dispatcher(
            uri: str,
            operation: str,
            params: dict[str, Any] | None,
            capability: dict[str, Any],
            request_bounds: Bounds | None,
            request_chain_id: str | None,
            request_resource_targets: list[str] | None = None,
            *,
            propagated_caller_capability: dict[str, Any] | None = None,
            propagated_author_peer_id: str | None = None,
            propagated_author_identity_hash: bytes | None = None,
            dispatch_capability_entity: dict[str, Any] | None = None,
            dispatch_capability_chain: list[dict[str, Any]] | None = None,
            included: dict[bytes, dict[str, Any]] | None = None,
            reactive_trigger: bool = False,
            result_delivery: dict[str, Any] | None = None,
            presenting: dict[str, Any] | None = None,
            open_connection_only: bool = False,
        ) -> ExecuteResult:
            return await self._dispatch_local_execute(
                uri,
                operation,
                params,
                capability,
                request_bounds,
                request_chain_id,
                request_resource_targets,
                propagated_caller_capability=(
                    propagated_caller_capability
                    if propagated_caller_capability is not None
                    else seed_attribution_capability
                ),
                propagated_author_peer_id=(
                    propagated_author_peer_id
                    if propagated_author_peer_id is not None
                    else seed_author_peer_id
                ),
                propagated_author_identity_hash=(
                    propagated_author_identity_hash
                    if propagated_author_identity_hash is not None
                    else seed_author_identity_hash
                ),
                dispatch_capability_entity=dispatch_capability_entity,
                dispatch_capability_chain=dispatch_capability_chain,
                included=included if included is not None else seed_included,
                reentry=reentry,
                reactive_trigger=reactive_trigger,
                result_delivery=result_delivery,
                presenting=presenting,
                open_connection_only=seed_open_connection_only or open_connection_only,
                # -C Am. 7 section 13.1: never the peer's own act.
                origin=DispatchOrigin.REQUEST,
            )

        return execute_dispatcher

    async def _handle_execute(
        self,
        envelope: Envelope,
        conn_state: PeerConnectionState,
        writer: asyncio.StreamWriter,
    ) -> None:
        """Handle EXECUTE request.

        The Execute Protocol Handler processes all EXECUTE messages:
        - get/put: Direct entity tree access (no handler dispatch)
        - other operations: Dispatch to path-matched handler
        """
        execute_entity = envelope.root
        data = execute_entity.get("data", {})
        request_id = data.get("request_id", "")
        uri = data.get("uri", "")
        operation = data.get("operation", "")
        # ⭐ **§3a — every response from this function answers `envelope`**,
        # and passes it as `request=envelope`: `_send_locked` reads its name
        # and, for `-M` M2, its `author` (Am. 1 §9.2).
        #
        # **As received** (F112): the name is `envelope.name`, set by the
        # admission boundary over the envelope the author sent (§1.8 item 1,
        # §5.2a) and never re-derived. §1.8's rule is not advice here — *"trust
        # it: MUST NOT recompute"* — and a local re-encode under the
        # connection's **active** format would answer a floor-authored request
        # with a `request` naming bytes the author never signed.
        # Per §3.4, params is entity-shaped on the wire. Handlers use a
        # ``params.get("data", params)`` shim to extract the payload.
        params = data.get("params", {})

        # ------------------------------------------------------------------
        # ⭐ **F114 — DOES THIS ROOT DECODE AS AN EXECUTE AT ALL?**
        #
        # > *"A frame whose root did not decode but whose `request_id` was read
        # > is refused with `request_id` and no `request`."* (§3a, DRAFT 3)
        #
        # ⛔ **The seat that has to write this check is this one.** go decodes
        # the root into a typed `ExecuteData`, so a member of the wrong CBOR
        # type fails before dispatch; here `data.get("operation")` returns
        # whatever arrived. An `operation` that is the integer `5` flowed to
        # `verify_request_integrity` and came back `401 authentication_failed`
        # for having no `author` — the right status for the wrong reason, from
        # the wrong layer, telling a caller with a malformed frame to
        # authenticate. Measured by go's
        # `session_undecoded_root_refused_with_request_id`.
        #
        # ⚠ **First, before the address gate**, because this is §4.11's
        # frame class and not §6.5's: nothing in the frame can be read as a
        # request, so there is no address to evaluate.
        #
        # ⚠ **It NAMES the recomputed hash — F117, which withdrew the reading
        # this seat shipped first.** DRAFT 3's F114 said a root that did not
        # decode *as an EXECUTE* was named by `request_id` alone, and go and
        # keystone's spike read it the same way. DRAFT 4 replaced all three
        # with one rule: *"a root whose content hash the responder can compute,
        # under the format received, is named by that hash, **whatever it is
        # refused for**: its encoding, its hash, fields that do not type as an
        # EXECUTE, a required member missing."* This root decoded as an
        # entity, so it can be hashed, so it is named.
        #
        # ⭐ **Why that is the better rule**, in arch's words, because it is
        # not obvious from either previous position: *"a response names its
        # request by the strongest name the responder holds."* The hash matches
        # exactly the bytes the author sent, so it needs **no *exactly one
        # outstanding id* test** — and it is one rule instead of a judgement
        # about how far a frame decoded, which is a judgement three seats made
        # three ways.
        #
        # ⭐ **Core `-L` L1: member types' last test** — a `params` whose
        # `content_hash` is under a format this peer does not run is `400
        # unsupported_content_hash_format`, carrying `request`, never `400
        # invalid_request`: the peer cannot know whether it binds (§1.2). It
        # is reached only by a request whose every member typed, so a
        # mistyped `resource` or `bounds` beside it is still
        # `invalid_request` (malformed wins, §5.2 *How deep member types
        # goes*); a non-text `uri` never gets here (the serve loop's own
        # member-types arm, above the address gate).
        member_refusal = execute_member_types_refusal(data)
        if member_refusal is not None:
            member_code, decode_defect = member_refusal
            response = ExecuteResponse.bad_request(
                request_id=readable_request_id(data),
                message=(
                    f"the EXECUTE root does not decode: {decode_defect} "
                    f"(§4.11 pre-admission refusal; carried-request §3a, "
                    f"F114/F117)"
                    if member_code == "invalid_request"
                    else f"{decode_defect} (§5.2 member types; core `-L` L1)"
                ),
                code=member_code,
            )
            await self._send_locked(
                writer, conn_state, Envelope(root=response.to_entity()),
                request=envelope,
            )
            return

        # V1: Validate dispatch path per R12
        # Canonicalize(normalize(uri)) then validate_absolute_path
        from entity_core.capability.checking import canonicalize, extract_peer
        from entity_core.capability.checking import normalize as normalize_uri
        from entity_core.utils.path import extract_handler_path, validate_absolute_path

        # Canonicalize is a pure transform (§5.4); validate_absolute_path is the
        # rejection point — a reserved ./ ../ or bare */ request path passes
        # through canonicalize unchanged, then fails validate (not absolute) -> 400.
        canonical_path = canonicalize(normalize_uri(uri), self.peer_id)

        # Validate the canonicalized absolute path
        validation_error = validate_absolute_path(canonical_path)
        if validation_error is not None:
            response = ExecuteResponse.bad_request(
                request_id=request_id,
                message=f"Invalid path: {validation_error}",
                # §3.3 names `invalid_path` in its 400 set "where one applies",
                # and this is where. `entity-core-go` emits it at the same seam
                # (`core/protocol/execute.go`, `core/tree/handler.go`); we
                # emitted the generic here only because we never stated a code.
                code="invalid_path",
            )
            await self._send_locked(writer, conn_state, Envelope(root=response.to_entity()),
                request=envelope,
            )
            return

        # V7 §5.2 peers dimension: the target peer is read from the request
        # URI, and it has to be read HERE — `extract_handler_path` below drops
        # the peer segment, so anything downstream sees `system/tree` and can
        # only ever answer "local".
        target_peer = extract_peer(canonical_path, self.peer_id)

        # §1.4 inbound-dispatch routing gate (PD-1h, 0.8.2.2). An inbound
        # EXECUTE whose HANDLER uri names a peer that is not us is refused
        # here, at canonicalization — before handler resolution and before
        # `check_permission`.
        #
        # §6.5 step 3 makes this a GATE, not an ordering preference: it MUST
        # NOT be reached by stripping the peer id, resolving the local handler
        # and letting §5.2 decide. That is what this peer did, and it is
        # observable — under a grant whose `peers` scope covered the named
        # peer we answered 200, having executed our own handler under someone
        # else's address; under a narrower grant we answered 403, which is the
        # right refusal for the wrong reason and from the wrong layer. §6.2
        # forbids `404 handler_not_found` here too: 404 asserts "this peer has
        # no such handler", which is false of a peer refusing the ADDRESS.
        #
        # Scope, and it is the whole design of the rule: this reads the
        # handler uri and nothing else. A foreign `resource.targets` entry
        # under a LOCAL handler uri is the §1.4 universal-address-space slot —
        # the store is one local address space keyed by peer id, so a write to
        # `/{them}/…` is a local write (a follow-mirror), not a remote reach,
        # and it stays conformant. 0.8.2.3 withdrew a proposed `resources`
        # narrowing on exactly that argument. In-process sub-dispatch does not
        # pass through here at all, so §5.2 Dimension 4 remains the decider on
        # §1.4's internal-dispatch class — which, post-gate, is the only class
        # in which that dimension is still live.
        if target_peer != self.peer_id:
            response = ExecuteResponse.bad_request(
                request_id=request_id,
                message=(
                    f"EXECUTE targets peer {target_peer}, not this peer "
                    f"{self.peer_id} (§1.4 inbound dispatch)"
                ),
                code="invalid_request",
            )
            await self._send_locked(writer, conn_state, Envelope(root=response.to_entity()),
                request=envelope,
            )
            return

        # ------------------------------------------------------------------
        # ⭐ **§4.2a, REPLACED — WHAT A SESSION CARRIES** (carried-request
        # proposal DRAFT 3; it retires `401 not_session_author`).
        #
        # > *"A session carries frames. An EXECUTE on a session either targets
        # > `system/protocol/connect` with no `author` (the session's own
        # > operations), or carries `author`, `capability`, `audience` and a
        # > signature, and is verified on them (§5.2), **whoever sent it**."*
        #
        # ⛔ **`401 not_session_author` IS GONE, and the thing it protected has
        # moved into the object.** The rule it came from — *"a session carries
        # only frames its authenticated peer authored"* — became load-bearing
        # at revision 13, when the core's record of every request was deleted
        # and the session became the only replay defense. Its consequences were
        # the cost: the relay's last hop had to become an INBOX deposit; a peer
        # without INBOX could receive no relayed request; nothing carried by
        # hand or stored could run in core; two identities needed two sessions.
        # go measured §4.2a as the cause of **nine** multi-peer failures.
        #
        # **What replaces it is `expires_at`, signed by the author** (below):
        # a request that leaves its author's session carries its own deadline,
        # and *"the replay that remains is bounded by what the author signed,
        # and the core says so."* No receiver stores anything.
        #
        # ⚠ **The confused deputy `not_session_author` prevented BY ACCIDENT is
        # named here so its removal does not reopen it:** *"a carried request
        # runs under its own `capability` and nothing else. The carrying
        # session's grant, the floor and the policy entry for the session's
        # peer never apply to it."* At this seat that holds **by
        # construction** — authority comes only from `execute.capability`, and
        # nothing in this function consults the session's grant — which is why
        # there is no check here and a test asserts the absence instead.
        #
        # ⚠ **C-14's arm stands unchanged**: an EXECUTE with no `author` is
        # `401 authentication_failed` at §5.2's signature step, *"because
        # §5.2's signature step is what an absent author fails"*. It was never
        # `not_session_author`'s, so retiring that code does not touch it.
        #
        # ⚠ **Two authors on one session may now choose the same
        # `request_id`.** §3.2's *"`(author, request_id)` uniquely identifies a
        # request"* becomes *"`request_id` is chosen by the author"*, and
        # `request` on the response (§3a) is what tells their answers apart.
        # ------------------------------------------------------------------
        path = extract_handler_path(canonical_path)
        author = data.get("author")
        if path != CONNECT_URI:
            # ⭐ **§6.5's ADDRESS GATE: `audience` ≠ the local peer is `400
            # invalid_request`** (§3.2, §6.5, and its own row in §4.7's
            # table). It is first because §4.7 says so — *"an EXECUTE's
            # address is evaluated before session authorship (§4.2a) and
            # before `verify_request`"* — and because the refusal is
            # **pre-authz**: there is no verdict to map, the request is
            # refused before authorization is consulted at all.
            #
            # ⛔ **We built the EMISSION of `audience` and the check for its
            # ABSENCE, and never compared the value.** So a request signed
            # for another peer executed here and answered `200` — the exact
            # portability the field exists to remove, and the reason §3.2
            # puts it *inside* the signed entity. go's
            # `session_request_audience_other_400` reads it in one line:
            # *"answered 200/'', want 400/invalid_request."*
            #
            # ⚠ **Checked whenever it is PRESENT, not only when authored.**
            # §6.5's row is unconditional (*"`audience` ≠ the local peer"*);
            # requiring an author first would let an unauthored frame carry
            # an address for somebody else and be served anyway, which is
            # the same defect with one field removed.
            audience = data.get("audience")
            if audience is not None and audience != self.peer_id:
                response = ExecuteResponse.bad_request(
                    request_id=request_id,
                    message=(
                        f"`audience` names {audience!r}, which is not this "
                        f"peer: a request is executed only at its audience "
                        f"(§3.2, §6.5's address gate)"
                    ),
                    code="invalid_request",
                )
                await self._send_locked(
                    writer, conn_state, Envelope(root=response.to_entity()),
                    request=envelope,
                )
                return
            # **C-6, ruled: `audience` is required with `author` (§3.2), so
            # its absence is STRUCTURE** — `400 invalid_request` at the
            # address gate. keystone found it had no code at all; all five
            # M1 peers answer this, and so do we now.
            if author is not None and data.get("audience") is None:
                response = ExecuteResponse.bad_request(
                    request_id=request_id,
                    message=(
                        "an authored EXECUTE carries `audience` (§3.2), and "
                        "its absence is structure rather than a routing "
                        "failure (C-6)"
                    ),
                    code="invalid_request",
                )
                await self._send_locked(
                    writer, conn_state, Envelope(root=response.to_entity()),
                    request=envelope,
                )
                return

            # --------------------------------------------------------------
            # ⭐ **§5.2's ORDER, STEP 2 — STRUCTURE** (carried-request DRAFT 3
            # §3, F110; the whole order is placed, and these are its
            # structural `400 invalid_request` members).
            #
            # > *address gate (`400`) → **structure** (`400 invalid_request`:
            # > an unprotected request with no `expires_at`) → signature
            # > (`401`) → the author's deadline (`403 request_expired`) →
            # > chain, scope, validity, revocation → … → the handler.*
            # (DRAFT 3's `once` members left with §4.2b at 0.8.3.40.)
            #
            # **Structure needs no signature to judge**, which is why it sits
            # ahead of one: *"a request that fails it is refused at the same
            # step everywhere."* The deadline itself is the opposite case and
            # is judged after the signature — see the `request_expired` site.
            # --------------------------------------------------------------
            # The `expires_at` arm reads `author` itself, inside the
            # predicate, where the rule it comes from is stated.
            structure_defect = self._unprotected_structure_defect(
                data, conn_state,
            )
            if structure_defect is not None:
                response = ExecuteResponse.bad_request(
                    request_id=request_id,
                    message=structure_defect,
                    code="invalid_request",
                )
                await self._send_locked(
                    writer, conn_state, Envelope(root=response.to_entity()),
                    request=envelope,
                )
                return

        # Post-connect operations on the connection handler:
        # §5.1 keepalive is an EXECUTE/EXECUTE_RESPONSE exchange on
        # `system/protocol/connect` op `ping`. Like the handshake itself,
        # it is special-cased ahead of capability verification — protocol-
        # level liveness is a property of the established connection, not
        # of any granted resource. Everything else on the connect path is
        # rejected after connect is complete.
        if path == CONNECT_URI:
            # §4.7 refusal order step 2 — "in any state", and this is the other
            # state. An operation name this peer does not implement is `501
            # unsupported_operation` here exactly as it is pre-handshake
            # (0.8.3.10); it fell through to `connection_already_established`
            # below, which says the frame was refused for the connection's
            # STATE when the defect is its NAME — the misdirected remedy the
            # row split exists to stop, arriving on the established side where
            # no probe drove it. The classifier is the same set the pre-connect
            # boundary reads, so the two cannot disagree about which operations
            # exist, and the code is now the same one too.
            if operation not in IMPLEMENTED_CONNECT_OPERATIONS:
                response = ExecuteResponse.unsupported_operation(
                    request_id=request_id,
                    message=f"Unimplemented connect operation: {operation}",
                )
                await self._send_locked(
                    writer, conn_state, Envelope(root=response.to_entity()),
                    request=envelope,
                )
                return
            # ⭐ **§4.7 STEP 3 — SESSION STATE, hoisted above step 4.**
            #
            # A second `authenticate` is `409 connection_already_established`
            # whatever its members hold: *"because this step follows steps 2
            # and 3, an unimplemented operation is still `501` and a second
            # `authenticate` still `409`, whatever these members hold"*
            # (§4.7 step 4, 0.8.3.29). It used to be the fall-through at the
            # bottom of this branch, which put it **after** nothing — and
            # adding step 4 below a fall-through would have inverted the two.
            #
            # *"An operation refused by state has the fields of its
            # parameters (step 4) not evaluated."*
            if operation == "authenticate":
                response = ExecuteResponse.conflict(
                    request_id=request_id,
                    message=(
                        "`authenticate` is refused by session state "
                        "(§4.7 refusal order step 3)"
                    ),
                    code="connection_already_established",
                )
                await self._send_locked(
                    writer, conn_state, Envelope(root=response.to_entity()),
                    request=envelope,
                )
                return

            # ⭐ **§4.7 STEP 4 — A CONNECT EXECUTE CARRIES NONE OF THE FOUR**
            # (0.8.3.29, D-6; §4.2a states the sender's half).
            #
            # > *"A connect EXECUTE carries none of `author`, `capability`,
            # > `audience` and `expires_at` `[MUST]`: any of them is `400
            # > invalid_request` at this step. Each binds a request to an
            # > author, and a connect operation has no author and no
            # > signature, so on one they are claims nobody signed;
            # > honouring one and ignoring it answer one input two ways."*
            #
            # ⛔ **This peer IGNORED all four.** A connect EXECUTE carrying an
            # `author` and a `capability` was served as the session's own —
            # the same input go served until it built D-6 — so the fields
            # were decoration on one seat and authority on another, and
            # nothing on the wire could tell which.
            #
            # ⚠ **`once: true` is NOT refused here any more.** It was the
            # fifth member until 0.8.3.40 took `once` out of the core; it is
            # now an unknown member, ignored (§2.10), and a `renew` carrying
            # it is served.
            refusal = _connect_member_refusal(data, request_id)
            if refusal is not None:
                await self._send_locked(
                    writer, conn_state,
                    Envelope(root=refusal.to_entity()),
                    request=envelope,
                )
                return

            if operation == "ping":
                # `EXTENSION-NETWORK` 1.15 ① — an inbound ping is one of the
                # two signals that unlock OUR loop toward this counterpart.
                # §5.0: the accepting end probes an initiator *"once the
                # initiator has shown it serves inbound requests on that
                # connection — by core's inbound-dispatch signal, or by
                # sending a `connect:ping` of its own, since every end that
                # implements this extension serves pings."*
                #
                # Set here rather than at the loop, because this is the only
                # place that knows a ping arrived. The flag is sticky: having
                # served one inbound request, the counterpart reads inbound
                # frames, and nothing it does later un-proves that.
                conn_state.initiator_serves_inbound = True
                payload = params.get("data", params) if isinstance(params, dict) else {}
                pong = {
                    "type": "system/network/pong",
                    "data": {
                        # §5.3: echo timestamp + sequence from the ping.
                        "timestamp": int(payload.get("timestamp", 0) or 0),
                        "sequence": int(payload.get("sequence", 0) or 0),
                        "server_time": int(time.time() * 1000),
                    },
                }
                response = ExecuteResponse.success(request_id, pong)
                await self._send_locked(
                    writer, conn_state, Envelope(root=response.to_entity()),
                    request=envelope,
                )
                return
            if operation == "renew":
                await self._serve_connect_renew(
                    conn_state, writer, request_id, envelope,
                )
                return
            # ⛔ **The `401 invalid_nonce` arm for a second `authenticate`
            # is GONE from this surface too** (0.8.3.26), and it mattered
            # that it was found: the retired code had **two** emission
            # sites, this one and `_handle_connect`'s, and fixing one would
            # have left the peer answering two different codes to one input
            # depending on which boundary read the frame. *"A pre-admission
            # refusal specified twice, independently, reaches two different
            # strengths"* is this repo's own §4.11 lesson, arriving on a
            # retirement rather than on an addition.
            #
            # §4.7 step 3 is the one answer: `409
            # connection_already_established`. The nonce-replay reasoning
            # (*"a 409 under-signals a replay"*) is withdrawn with the
            # nonce — a proof naming this channel's binding is not
            # replayable onto another session at all.
            #
            # ⚠ **`authenticate` is answered ABOVE, by name**, so that step 3
            # precedes step 4 (0.8.3.29). This arm is now unreachable for
            # every member of `IMPLEMENTED_CONNECT_OPERATIONS`, and it stays
            # as the fail-closed floor: an operation added to that set
            # without a serving arm is refused by state rather than falling
            # off the end of the branch and into the dispatch path below.
            response = ExecuteResponse.conflict(
                request_id=request_id,
                message=(
                    f"`{operation}` is refused by session state "
                    f"(§4.7 refusal order step 3)"
                ),
                code="connection_already_established",
            )
            await self._send_locked(writer, conn_state, Envelope(root=response.to_entity()),
                request=envelope,
            )
            return

        # Build detailed execute log
        log_parts = [f"req={request_id[:16] if request_id else 'none'}", f"uri={uri}", f"op={operation}"]
        if data.get("resource"):
            res = data["resource"]
            if res.get("targets"):
                log_parts.append(f"targets={res['targets']}")
            if res.get("exclude"):
                log_parts.append(f"exclude={res['exclude']}")
        if data.get("deliver_to"):
            deliver = data["deliver_to"]
            log_parts.append(f"deliver_to={deliver.get('uri', '?')}")
        if params:
            param_keys = list(params.keys())[:5]  # First 5 keys
            if len(params) > 5:
                param_keys.append(f"...+{len(params)-5}")
            log_parts.append(f"params=[{', '.join(str(k) for k in param_keys)}]")
        logger.debug("[dispatch] execute: %s", " ".join(log_parts))

        # Parse and enforce bounds (V2 section 5.3)
        bounds_data = data.get("bounds")
        bounds = Bounds.from_dict(bounds_data) if bounds_data else Bounds()
        bounds.apply_defaults()

        if bounds_data:
            # chain_depth is the continuation causal-chain axis (§3.9), inherited
            # across the wire and independent of the per-hop TTL. Logged here so
            # the *inbound* depth is observable on the cross-peer path — without
            # it, a cross-impl probe cannot see the global depth accumulate vs.
            # TTL decrement (the Go↔Python anchor-1 "no chain_depth in the line").
            logger.debug("[dispatch] bounds: ttl=%s budget=%s chain=%s chain_depth=%s",
                        bounds.ttl, bounds.budget,
                        bounds.chain_id[:12] if bounds.chain_id else "none",
                        bounds.chain_depth if bounds.chain_depth is not None else "none")
            # Cross-peer cascade tracking (SYSTEM-COMPOSITION §3.4)
            if bounds.chain_id and bounds.cascade_depth is not None:
                self.emit_pathway.track_chain_depth(bounds.chain_id, bounds.cascade_depth)

        # Pre-dispatch check: reject if bounds exhausted.
        #
        # The wire response MUST name the bound that terminated the request
        # (`ttl_exhausted` / `budget_exhausted`), NOT a generic `bad_request`:
        # a cross-peer continuation chain that hits a bound at a peer's ingress
        # is refused *here*, before any handler runs, so this is the only site
        # that spells the terminal the *caller* observes. The sender-side lost
        # marker the continuation handler attributes (§4a O1) never reaches this
        # wire code. An unattributed `bad_request` is what left the Go↔Python
        # cross-impl anchor-1 probe unable to tell a bounds brake from a
        # malformed request (entity-core-go
        # 2026-07-18-crosspeer-continuation-bounds-anchor1-cohort.md, finding 2).
        # Same wire surface `relay.py` already emits for source-route `ttl_hops`.
        if bounds.ttl_exhausted:
            response = ExecuteResponse.bad_request(
                request_id=request_id,
                message=TTL_EXHAUSTED_MESSAGE,
                code=TTL_EXHAUSTED_CODE,
            )
            await self._send_locked(writer, conn_state, Envelope(root=response.to_entity()),
                request=envelope,
            )
            return

        if bounds.budget_exhausted:
            response = ExecuteResponse.bad_request(
                request_id=request_id,
                message=BUDGET_EXHAUSTED_MESSAGE,
                code=BUDGET_EXHAUSTED_CODE,
            )
            await self._send_locked(writer, conn_state, Envelope(root=response.to_entity()),
                request=envelope,
            )
            return

        # Decrement TTL on dispatch
        bounds.decrement_ttl()

        # Two-level verification
        # Step 1: Verify request integrity (signature, chain, grantee,
        # revocation — V7 §5.2 v7.63 Step 4 wired via revocation_ctx).
        from entity_core.capability.revocation import DefaultRevocationContext
        from entity_core.protocol.auth import verify_request_integrity

        # Build the envelope-included map (by content_hash) so is_revoked
        # can walk chains whose intermediate caps haven't been persisted yet.
        included_by_hash: dict[bytes, dict[str, Any]] = {}
        for ent in envelope.included:
            h = ent.get("content_hash")
            if isinstance(h, bytes) and h:
                included_by_hash[h] = ent

        revocation_ctx = DefaultRevocationContext(
            entity_tree=self.entity_tree,
            content_store=self.content_store,
            included=included_by_hash,
            # G7 (post-`0.8.3.41` -B DRAFT 6): `is_revoked` walks the links
            # the request carries; only the markers come from this peer.
            chain_from_request_only=True,
            # ⚠ **No `any_key_revoked` and no key cache** — S-9 is withdrawn
            # (revision 12). S-7's chain walk now asks exactly one question
            # per link: *"is there a marker at
            # `system/capability/revocations/{hex(h)}`"*. Markers are the only
            # revocation authority, and a key is no longer a revocable thing.
        )
        # ⭐ **A request's chain is what it carries, and nothing else**
        # (post-`0.8.3.41` -B G7, DRAFT 5/6; §6.5 *"a capability that is not
        # carried and is named only by hash is not presented"*, §6.8 *"that
        # the content store holds it admits it for no one"*). Links, the
        # `system/peer` of every granter, signer and grantee, and the
        # signatures over the links are read from `included` alone.
        #
        # ⛔ **This fell back to the store for any `system/capability/*`**,
        # so that a client could present a child of the connect grant this
        # peer minted it without carrying the grant. The cost was a store
        # probe from a name: an unsigned leaf granted to the caller, whose
        # `parent` is any hash P, made collection walk the store from P —
        # `400 chain_depth_exceeded` when this peer held a chain 64+ deep
        # under P, `403` otherwise (go `-30-d` G7-b). The sender is obliged
        # to carry its chain (§5.8), and a holder keeps its links' signatures
        # to bundle them (§6.5), so an honest request loses nothing.
        def _chain_lookup(hash_ref: Any) -> dict[str, Any] | None:
            return envelope.find_included(hash_ref)

        verification = verify_request_integrity(
            envelope,
            entity_lookup=_chain_lookup,
            # The verifier's own clock (S-8). Revisions 4-10 read `F` from a
            # `ValidityClock` so the rev-6 seam could move it; §0.4 withdraws
            # the machinery and the clock is the wall clock again.
            now=int(time.time() * 1000),
            local_peer_id=self.peer_id,
            revocation_ctx=revocation_ctx,
            local_identity_hash=self._get_local_identity_hash(),
            # -K §5.5: a root this peer signed is honored only while it holds
            # the root's issuance record. The issuer's frame, so the issuer's
            # tree.
            holds_issuance_record=lambda h: holds_issuance_record(self.entity_tree, h),
            # S-5's order is pinned and total (rev 7 G-1): **chain → scope →
            # validity → revocation.** Scope is checked below, so the chain's
            # validity and revocation verdicts come back deferred and are
            # applied once the scope checks have passed — see
            # `_apply_deferred_verdict`. Revision 3 wrote *"chain, scope and
            # expiry"* as one step carrying three codes, which is why an
            # expired capability presented outside its scope answered
            # `capability_expired` here and `capability_denied` at a seat
            # that happened to check the other way round.
            defer_validity_and_revocation=True,
            # ⭐ **§5.2 STEP 4, invoked from inside the order** (F110). It
            # runs after the signature step and before the chain step, and
            # both of those live in `verify_request_integrity` — so handing
            # it in is what puts it in the right place. Applying it to the
            # RESULT instead put `capability_denied` ahead of
            # `request_expired`, which is the order inverted; see the
            # parameter's own docstring.
            author_deadline=lambda: self._author_deadline_defect(data),
        )
        if not verification.valid:
            logger.warning("[dispatch] auth failed: %s", verification.error)
            # PR-3 (V7 v7.39 §3.3): chain-validation subcodes that need
            # a non-default status (e.g. `unresolvable_grantee` → 401)
            # come through verification.error_code.
            # V7 v7.71 §3.3 verdict-to-status discriminator. The §5.2 verdict
            # carries an error_code naming which half of the check failed:
            #   - authentication_failed → 401 (step-1/step-2: content hash +
            #     signature/author/identity resolution — the wire-side identity
            #     half; v7.71 §A4-AUTHZ Class B-Common).
            #   - unresolvable_grantee → 401 (PR-3 single 401 carve-out).
            #   - revoked → 403 capability_revoked (Class C / RULING-CLASS-C:
            #     the verifier KNOWS the cap was revoked, so it
            #     surfaces the defined code rather than the opaque default —
            #     v7.71 "don't catch-all where a defined code applies").
            #   - everything else → 403 capability_denied (authz default).
            if verification.error_code == "unresolvable_grantee":
                logger.debug("[dispatch] -> response status=401 code=unresolvable_grantee")
                response = ExecuteResponse(
                    request_id=request_id,
                    status=Uint(401),
                    result={
                        "code": "unresolvable_grantee",
                        "message": verification.error or "Capability grantee unresolvable",
                    },
                )
            elif verification.error_code == "authentication_failed":
                logger.debug("[dispatch] -> response status=401 code=authentication_failed")
                response = ExecuteResponse(
                    request_id=request_id,
                    status=Uint(401),
                    result={
                        "code": "authentication_failed",
                        "message": verification.error or "Authentication failed",
                    },
                )
            elif verification.error_code == "revoked":
                logger.debug("[dispatch] -> response status=403 code=capability_revoked")
                # WB-27 / v1.20 §3.10.3: rejected marker still fires for a
                # chain-dispatch rejection; only the surfaced code differs.
                msg = verification.error or "Capability revoked"
                marker_hash = self._bind_chain_rejected_marker(
                    bounds=bounds, request_id=request_id, message=msg,
                    requesting_peer_id=(
                        conn_state.session.remote_peer_id
                        if conn_state.session else None
                    ),
                    attempted_uri=path,
                )
                response = _forbidden_with_rejected_marker(
                    request_id, msg, marker_hash,
                )
                if isinstance(response.result, dict):
                    response.result["code"] = "capability_revoked"
            elif verification.error_code == "request_expired":
                # ⭐ **§5.2 step 4 — `403 request_expired`, a NEW code** (Q-2,
                # ruled): *"the author's deadline and the capability's
                # lifetime are different facts with different owners."* The
                # remedies differ too — re-sign the request versus get a fresh
                # token — which is the whole reason it is not
                # `capability_expired`.
                #
                # ⚠ **No rejected marker.** The WB-27 marker records a
                # *chain-dispatch denial*, and nothing of the chain was read
                # here: the request was refused for a field its own author
                # set. A marker would file this under the caller's authority
                # having failed, which it did not.
                logger.debug(
                    "[dispatch] -> response status=403 code=request_expired",
                )
                response = ExecuteResponse(
                    request_id=request_id,
                    status=Uint(403),
                    result={
                        "code": "request_expired",
                        "message": verification.error or "Request expired",
                    },
                )
            elif verification.error_code in (
                "capability_expired", "capability_not_yet_valid",
            ):
                # S-6/S-8: expiry and not-yet-valid get their **own** codes,
                # both at 403. Both answered `capability_denied` — the code of
                # a scope denial — so a holder could not tell *renew* from
                # *ask for more*. §3.3's 403 paragraph gains both, and *"there
                # is no separate `capability_expired` string"* is deleted.
                #
                # Still a chain-dispatch denial, so the WB-27 rejected marker
                # fires exactly as for `capability_revoked`: the surfaced code
                # differs, the disposition does not.
                code = verification.error_code
                logger.debug("[dispatch] -> response status=403 code=%s", code)
                msg = verification.error or "Capability not valid at this time"
                marker_hash = self._bind_chain_rejected_marker(
                    bounds=bounds, request_id=request_id, message=msg,
                    requesting_peer_id=(
                        conn_state.session.remote_peer_id
                        if conn_state.session else None
                    ),
                    attempted_uri=path,
                )
                response = _forbidden_with_rejected_marker(
                    request_id, msg, marker_hash,
                )
                if isinstance(response.result, dict):
                    response.result["code"] = code
            # ⚠ **The `403 peer_revoked` arm is GONE** (revision 12). A
            # request authored by a key this peer had stopped trusting was
            # refused here as an authorization verdict, paired with the
            # `401 peer_revoked` at `authenticate`. S-9 is withdrawn and
            # `verify_request_integrity` never returns the code now.
            elif verification.error_code == "unsupported_content_hash_format":
                # G4 (post-`0.8.3.41` -B DRAFT 6, §1.2 Reserved): an address
                # under a format this peer does not run, refused named where
                # it is resolved. A request-shape answer: no rejected marker.
                response = ExecuteResponse.bad_request(
                    request_id=request_id,
                    message=verification.error or "unsupported content_hash_format",
                    code="unsupported_content_hash_format",
                )
            elif verification.error_code == "unsupported_key_type":
                # §7.3 / §1.5: a signature this peer must verify is under a
                # key type it does not verify — the author's, or a link
                # granter's. A request-shape answer: no rejected marker.
                response = ExecuteResponse.bad_request(
                    request_id=request_id,
                    message=verification.error or "unsupported key_type",
                    code="unsupported_key_type",
                )
            elif verification.error_code == "chain_depth_exceeded":
                # V7 §4.10(b) (v7.75 resource-bounds floor): a capability
                # chain deeper than the declared max_chain_depth is a
                # client-correctable structural excess, NOT an authz verdict.
                # Keystone V7.75 ruling: 400, not 403 — a 403
                # would conflate "chain too deep" with "you lack the cap" and
                # the caller couldn't distinguish them. No rejected marker:
                # this is a request-shape error, not a chain-dispatch denial.
                logger.debug("[dispatch] -> response status=400 code=chain_depth_exceeded")
                response = ExecuteResponse.bad_request(
                    request_id=request_id,
                    message=verification.error or "Capability chain too deep",
                    code="chain_depth_exceeded",
                )
            else:
                logger.debug("[dispatch] -> response status=403 code=capability_denied")
                # WB-27 / v1.20 §3.10.3: rejected marker fires only when
                # the rejected inbound EXECUTE is a chain dispatch.
                msg = verification.error or "Authentication failed"
                marker_hash = self._bind_chain_rejected_marker(
                    bounds=bounds, request_id=request_id, message=msg,
                    requesting_peer_id=(
                        conn_state.session.remote_peer_id
                        if conn_state.session else None
                    ),
                    attempted_uri=path,
                )
                response = _forbidden_with_rejected_marker(
                    request_id, msg, marker_hash,
                )
            await self._send_locked(writer, conn_state, Envelope(root=response.to_entity()),
                request=envelope,
            )
            return

        capability_data: dict[str, Any] = {}
        capability_hash: bytes | None = None
        if verification.capability_entity:
            capability_data = verification.capability_entity.data
            capability_hash = verification.capability_entity.compute_hash()

        # ⭐ **The request's VIEW, and under rev 7 R-1 it is load-bearing.**
        #
        # Everything an inbound EXECUTE carries is request-scoped until the
        # chain's root grantee turns out to be operator-chosen, so this map
        # is the only place the request's own entities exist. go wrote down
        # exactly what that covers (`-08-b` §4.2): *"every entity in
        # `included`, keyed by its own hash, resolvable by hash for that
        # request, and none of it persisted."*
        #
        # ⛔ **And forgetting one site is a FAIL-OPEN, not a lookup miss.**
        # §PR-8 frames a presented capability's bare `*` on **its granter's**
        # namespace, resolved by `_resolve_identity_entity` — which read the
        # content store, where ingestion used to have put the granter's
        # identity. With nothing stored, a foreign granter stopped resolving,
        # the frame fell back to *this* peer, and a bare `*` on a
        # foreign-granted cap authorized our whole namespace. Two integration
        # rows caught it; both exist because go found the same shape on the
        # wire months ago.
        envelope_included: dict[bytes, dict[str, Any]] = {
            ent["content_hash"]: ent
            for ent in envelope.included
            if isinstance(ent, dict) and "content_hash" in ent
        }
        resolve_identity = self._identity_resolver_for(envelope_included)

        # The cryptographically-verified author of THIS EXECUTE
        # (`ctx.execute.data.author`, V7 §5.2). Distinct from the
        # connect-time session identity for cross-peer flows where the
        # connection is authenticated by one identity but the request is
        # authored by the in-chain cap holder (EXTENSION-CONTINUATION
        # §3.1a/§8.1 — the continuation install writer check).
        verified_author_hash: bytes | None = None
        if verification.identity_entity is not None:
            verified_author_hash = verification.identity_entity.compute_hash()

        # Log auth success with capability summary
        cap_summary = "none"
        if capability_data.get("grants"):
            grants = capability_data["grants"]
            cap_summary = f"{len(grants)} grant(s)"
            # Show first grant's scope for context
            if grants and isinstance(grants, list) and len(grants) > 0 and isinstance(grants[0], dict):
                g = grants[0]
                handlers = g.get("handlers", ["*"])
                ops = g.get("operations", ["*"])
                h_str = handlers[0] if isinstance(handlers, list) and handlers else "*"
                o_str = ops[0] if isinstance(ops, list) and ops else "*"
                cap_summary += f" [{h_str}:{o_str}]"
        logger.debug("[dispatch] auth ok: peer=%s cap=%s", conn_state.session.remote_peer_id[:12] if conn_state.session else "?", cap_summary)

        # Resolve handler first, then check handler scope.
        # V7 §6.6: in-memory dispatch index, falling back to tree walk
        # for runtime-registered handlers (entity-native handlers
        # installed via system/handler:register).
        assert conn_state.session is not None
        # check_handler_scope is also used below for the deliver_token check;
        # check_resource_scope for the resource-target check.
        from entity_core.capability.checking import (
            check_handler_scope,
            check_resource_scope,
            effective_resource_targets,
            granter_frame_peer_id,
        )

        # V7 §PR-8: the presented (leaf) capability's own resource patterns are
        # peer-local to *its granter*, not to this verifier. Resolve the granter
        # frame once and use it for every grant-pattern match below; the request
        # targets stay framed on self.peer_id. For self-issued caps the two are
        # identical, so this is a no-op except in the foreign-granter case.
        granter_frame = granter_frame_peer_id(
            capability_data, self.peer_id, resolve_identity
        )
        if granter_frame is None:
            # ⛔ **A-41 (rev 10): a granter that does not derive REFUSES the
            # request.** It used to fall back to this peer's frame, and that
            # fallback is the fail-open the clause names — a foreign grant's
            # bare `*` framed here covers OUR namespace. Carriage persists
            # nothing since revision 9, so the only place a foreign granter's
            # identity exists is this request's `included`; a request that
            # presents a foreign capability and not its granter is a request
            # whose authority cannot be framed, and the answer to that is a
            # refusal, not a guess.
            msg = (
                "the presented capability's granter does not resolve from "
                "this request's view or the store, so its resource patterns "
                "cannot be framed (§PR-8, S-10 rev 10): present the "
                "granter's `system/peer` with the capability"
            )
            logger.warning("[dispatch] granter frame unresolvable: %s", msg)
            marker_hash = self._bind_chain_rejected_marker(
                bounds=bounds, request_id=request_id, message=msg,
                requesting_peer_id=conn_state.session.remote_peer_id,
                attempted_uri=path,
            )
            response = _forbidden_with_rejected_marker(
                request_id, msg, marker_hash,
            )
            await self._send_locked(
                writer, conn_state, Envelope(root=response.to_entity()),
                request=envelope,
            )
            return

        # §6.5 ingestion, rev 9 — **carriage persists nothing, for every
        # caller.** Everything this envelope's `included` carries stays
        # request-scoped: verified, resolvable at its invariant pointer
        # through `ctx` for this dispatch, and written to neither the content
        # store nor the tree. What *does* persist is an operation's own
        # effect, which binds the signatures carried over the entity it binds
        # (`HandlerContext.bind_carried_signatures_for`).
        #
        # Revision 7 made this conditional on the chain being rooted at a
        # party the operator chose, and charged each binding to that party's
        # quota. Both are withdrawn (§15): *"carrying is not an effect."*
        self.ingest_inbound_execute(envelope)

        # ⚠ **The revoke record-lifetime decision stood here and is GONE**
        # (revision 12). A revoke whose target chain this peer could not
        # resolve had its marker held in a bounded cache rather than bound in
        # the grow-only subtree, and case (b) was always treated as known.
        # Revision 10 had already replaced the cache with a `404
        # target_unresolved` refusal (our `SA-PY-82`); revision 12 deletes
        # case (b), the grow-only reservation and the refusal alike. **A
        # marker is now simply the write `revoke`'s authority caused**, kept
        # as landed: a bare-hash revoke of an unknown link is `200` with a
        # marker carrying no `expires_at`.

        # ⚠ **The two seam refusals that stood here are GONE** (revision 11).
        # A `system/validate/` path answered `404` with the conformance
        # surface unloaded and `403 capability_denied` for a caller whose
        # chain root did not name the seams. The proposal withdrew the whole
        # restriction: *"a token grants what it grants"*, and a conformance
        # handler is now authorized exactly like every other handler — by a
        # capability covering it. A build that does not register one answers
        # through the ordinary `_resolve_for_dispatch` path below, which is
        # where an unregistered path has always belonged.

        # ⭐ **RESOURCE ADMISSION, and it comes HERE — before handler
        # resolution** (§5.2's order, 0.8.3.29; §6.5's chain).
        #
        # > *"… the chain → **resource admission** (`400 invalid_path`) →
        # > **handler resolution** (`404`) → scope …"*
        #
        # ⚠ **The position is argued in the text, not a preference:** *"an
        # inadmissible path is a fault in the caller's own bytes: its answer
        # depends on nothing the caller is or holds, so it is the same for
        # every caller and reveals nothing about authority or existence."*
        # It stood **after** resolution here, so a caller sending `a//b` at
        # an unregistered handler learned `404` — *"nothing is registered
        # there"* — which is a fact about this peer's tree, disclosed to a
        # request that should never have been read that far.
        #
        # ⛔ **And what it ran was `validate_absolute_path` entire, peer-id
        # test included** — F157's over-refusal, live at this seat and
        # arrived at independently of go's. See
        # :func:`entity_core.capability.checking.inadmissible_resource_path`
        # for which three causes survive, and why the arms that leave become
        # a `403` at `check_resource_scope` rather than disappearing.
        _resource_data = data.get("resource")
        if isinstance(_resource_data, dict):
            from entity_core.capability.checking import (
                inadmissible_resource_path,
            )

            # **Both members**, which is the half 0.8.3.29 adds: an `exclude`
            # entry is *"admitted as a target is"* (§3.2). An unadmitted
            # exclude is how a request reached `effective_targets` carrying a
            # sentinel the matcher cannot see — F156's fail-open, arriving
            # from the wire rather than from in-process sub-dispatch.
            for _member in ("targets", "exclude"):
                for _entry in _resource_data.get(_member) or []:
                    _admission_defect = inadmissible_resource_path(
                        _entry, self.peer_id,
                    )
                    if _admission_defect is None:
                        continue
                    response = ExecuteResponse.bad_request(
                        request_id=request_id,
                        message=(
                            f"inadmissible `resource.{_member}` entry: "
                            f"{_admission_defect} (§6.5, §5.4; F157)"
                        ),
                        code="invalid_path",
                    )
                    await self._send_locked(
                        writer, conn_state,
                        Envelope(root=response.to_entity()),
                        request=envelope,
                    )
                    return
        # Steps 1-2: resolve handler (V7 §6.6) + handler-scope check (shared).
        resolved = self._resolve_for_dispatch(
            path, operation, capability_data, target_peer=target_peer,
            # `self_certifying` is always False now: S-7 case (b) was the
            # only self-certifying request and revision 12 deletes it.
            self_certifying=False,
        )
        if isinstance(resolved, _DispatchDenied):
            if resolved.status == 404:
                # §3.3 / §6.2's 404 row: no handler is registered at the
                # resolved path, on a path targeting the local peer. This is
                # the ONE call site of the row in this tree.
                logger.debug(
                    "[dispatch] -> response status=404 code=handler_not_found"
                )
                response = ExecuteResponse.handler_not_found(
                    request_id=request_id, message=resolved.message,
                )
            else:
                logger.warning(
                    "[dispatch] handler scope denied: op=%s path=%s", operation, path
                )
                logger.debug("[dispatch] -> response status=403 code=capability_denied")
                marker_hash = self._bind_chain_rejected_marker(
                    bounds=bounds, request_id=request_id,
                    message=resolved.message,
                    requesting_peer_id=conn_state.session.remote_peer_id,
                    attempted_uri=path,
                )
                response = _forbidden_with_rejected_marker(
                    request_id, resolved.message, marker_hash,
                )
                # K-38: a refusal that named its own code keeps it. The
                # default here is `capability_denied` (a coverage check that
                # ran and denied); a handler whose registering token was
                # revoked is `capability_revoked`, which is a different
                # failure with a different remedy.
                if resolved.code and isinstance(response.result, dict):
                    response.result["code"] = resolved.code
                    if isinstance(response.result.get("data"), dict):
                        response.result["data"]["code"] = resolved.code
            await self._send_locked(writer, conn_state, Envelope(root=response.to_entity()),
                request=envelope,
            )
            return

        handler = resolved.handler
        handler_pattern = resolved.pattern
        logger.debug("[dispatch] handler matched: pattern=%s name=%s", handler_pattern, resolved.name)

        # V7: Extract resource targets from EXECUTE
        resource_data = data.get("resource")
        resource_targets: list[str] | None = None
        if resource_data:
            resource_targets = resource_data.get("targets", [])
            resource_exclude = resource_data.get("exclude")

            # ⚠ **The admission check that stood here is GONE, and it has
            # moved UP rather than away** (§5.2's order / F157). It ran
            # `validate_absolute_path(canonicalize(target))` — the whole of
            # it, peer-id test included — over `targets` only, **after**
            # handler resolution. All three of those are wrong at 0.8.3.29:
            # the causes (F157 names exactly three), the members (`exclude`
            # too) and the position (before `404`). See the admission block
            # above `_resolve_for_dispatch`.
            #
            # What a concrete-but-unusable target now gets is a `403` from
            # `check_resource_scope` below, which is the fail-closed answer
            # it always had underneath — the `400` was shadowing it.

            # V7 §5.2: Dispatch-level resource check when resource is present
            # The same grant must match handler, operation, AND resource.
            #
            # ⚠ **No case-(b) exemption any more** (revision 12). A
            # self-certifying revoke skipped this dimension with the other
            # three; case (b) is deleted, so every request is checked here.
            # And `revoke`'s own resource is now its **marker path**
            # (`system/capability/revocations/{hex(target)}`), which is what
            # a `revoke` grant's `resources` must cover.
            if resource_targets:
                if not check_resource_scope(
                    capability_data, handler_pattern, operation, resource_targets,
                    resource_exclude, self.peer_id, granter_peer_id=granter_frame,
                    target_peer=target_peer,
                    declared_constraint_keys=self._declared_constraint_keys(handler_pattern),
                ):
                    logger.warning("[dispatch] resource scope denied: targets=%s", resource_targets)
                    logger.debug("[dispatch] -> response status=403 code=capability_denied")
                    msg = f"Capability doesn't grant {operation} on resource targets"
                    marker_hash = self._bind_chain_rejected_marker(
                        bounds=bounds, request_id=request_id, message=msg,
                        requesting_peer_id=conn_state.session.remote_peer_id,
                        attempted_uri=path,
                    )
                    response = _forbidden_with_rejected_marker(
                        request_id, msg, marker_hash,
                    )
                    await self._send_locked(writer, conn_state, Envelope(root=response.to_entity()),
                        request=envelope,
                    )
                    return

            # F68 — the handler is handed the EFFECTIVE set, never the raw one.
            #
            # §5.2's check SKIPS a target the caller's own `exclude` covers
            # ("redundant but valid") and ALLOWs when every target is skipped.
            # A handler reading the raw list then acts on a path that was never
            # checked against the grant: name it in `targets`, name it in
            # `exclude`, and the resources dimension is neutralized — F67's
            # shape one dimension over, ceiling the handler's own grant.
            #
            # The reduction is HERE and not in the handler-tier helper, which
            # is where the routed remedy put it. Two reasons, and the second is
            # the load-bearing one:
            #   * `HandlerContext` carries no `resource_exclude` and must not
            #     gain one — the defect IS two derivations of one set, so
            #     plumbing the field downstream re-creates it with an
            #     authorization decision on one side;
            #   * ~20 sites across 8 modules read `ctx.resource_targets`
            #     directly rather than through the helper — `tree.py` first
            #     among them, the most-dispatched handler in the peer. A
            #     helper-only fix closes the sites already censused and leaves
            #     the rest, and every handler written after it re-opens the
            #     class.
            #
            # Narrowing at the gate makes §3.3's effective-set table fall out
            # of the EXISTING arity checks unchanged: effective 0 is literally
            # `targets == []` (-> `path_required`) and effective >1 is
            # `len(targets) != 1` (-> `ambiguous_resource`). No handler edit.
            #
            # The dispatcher does NOT refuse an emptied request. §5.2 called
            # the exclusion valid one layer down, so a 403 here would
            # contradict it; the 400 belongs to the operations whose own spec
            # requires a resource, and they now raise it by seeing nothing.
            if resource_targets:
                resource_targets = effective_resource_targets(
                    resource_targets, resource_exclude, self.peer_id,
                )

        # ⭐ **Step 3 and step 4 of S-5's pinned order: VALIDITY, then
        # REVOCATION — and they come HERE, after scope** (rev 7 G-1).
        #
        # The four steps are *chain → scope → validity → revocation*, each
        # its own step with its own codes. Revision 3 pinned the order with
        # *"chain, scope and expiry"* as **one** step carrying three codes,
        # and never split it — so an expired capability presented outside its
        # scope got a different code at different seats. go measured ours:
        # `authz_expired_out_of_scope_denied`, where this peer answered
        # `capability_expired` and the answer is `capability_denied`.
        #
        # Scope precedes validity for the same reason landed §6.5 puts
        # permission before operation-existence: **the answer to a request
        # the grant does not cover is the grant's refusal**, whatever else is
        # true of the capability.
        if verification.deferred_error_code is not None:
            code = verification.deferred_error_code
            msg = verification.deferred_error or "Capability not valid"
            if code == "revoked":
                code = "capability_revoked"
                msg = verification.deferred_error or "Capability revoked"
            logger.debug("[dispatch] -> response status=403 code=%s", code)
            marker_hash = self._bind_chain_rejected_marker(
                bounds=bounds, request_id=request_id, message=msg,
                requesting_peer_id=conn_state.session.remote_peer_id,
                attempted_uri=path,
            )
            response = _forbidden_with_rejected_marker(
                request_id, msg, marker_hash,
            )
            if isinstance(response.result, dict):
                response.result["code"] = code
            await self._send_locked(
                writer, conn_state, Envelope(root=response.to_entity()),
                request=envelope,
            )
            return

        # V7.8: Extract and validate deliver_to/deliver_token for async delivery
        from entity_core.protocol.delivery import DeliverySpec

        deliver_to_data = data.get("deliver_to")
        deliver_token = data.get("deliver_token")
        deliver_to: DeliverySpec | None = None

        if deliver_to_data:
            deliver_to = DeliverySpec.from_dict(deliver_to_data)

            # Validate deliver_token is required with deliver_to
            if deliver_token is None:
                logger.warning("[dispatch] deliver_to without deliver_token")
                # The log named `missing_deliver_token` and the wire carried the
                # generic code — a debug line stating a `(status, code)` pair the
                # response does not have is the first thing a cross-impl debug
                # reads, and no spec names that code. §3.3: an extension-surface
                # structural refusal is the generic `invalid_request`.
                logger.debug("[dispatch] -> response status=400 code=invalid_request")
                response = ExecuteResponse.bad_request(
                    request_id=request_id,
                    message="deliver_to requires deliver_token",
                )
                await self._send_locked(writer, conn_state, Envelope(root=response.to_entity()),
                    request=envelope,
                )
                return

            # ⛔ **Resolved through the REQUEST'S VIEW, not the store** — S-10
            # rev 8/9, and this was the first thing rev 9 broke here.
            #
            # *"Every consumer resolves a request's entities through the
            # request's view. The view (`ctx`) holds `included` by verified
            # content hash **beside** the store."*
            #
            # The deliver token is a capability the **caller mints and
            # carries**. Until revision 9 it was in the store by the time
            # this ran, because ingestion wrote every `included` entity for
            # any chain the operator had chosen — and the conformance
            # harness is such a chain. With carriage persisting nothing the
            # store read returns `None`, and a `subscribe` with a
            # `deliver_to` answers **`400 deliver_token not found`**.
            #
            # ⭐ **That is the mirror image of the fail-open go warned about
            # last round** (`-08-a` §4.2: *"the request needs the view to
            # resolve anything at all"*). There, a granter that stopped
            # resolving fell back to **this** peer and a foreign grant
            # covered our namespace. Here the same removal fails **closed**,
            # which is why the cohort gate found it and a 5,400-green local
            # suite did not: our own tests construct the handler context
            # directly and never go through this dispatch branch.
            token_entity = self.content_store.get(deliver_token)
            if token_entity is None:
                carried = envelope_included.get(bytes(deliver_token))
                if isinstance(carried, dict):
                    try:
                        token_entity, _h = Entity.from_wire_dict(carried)
                    except (KeyError, TypeError, ValueError):
                        token_entity = None
            if token_entity is None:
                logger.warning(
                    "[dispatch] deliver_token resolves in neither the "
                    "request's view nor the store",
                )
                logger.debug("[dispatch] -> response status=400 code=invalid_request")
                response = ExecuteResponse.bad_request(
                    request_id=request_id,
                    message="deliver_token not found",
                )
                await self._send_locked(writer, conn_state, Envelope(root=response.to_entity()),
                    request=envelope,
                )
                return

            # Check token authorizes inbox handler with receive operation
            token_data = token_entity.data
            inbox_path = deliver_to.uri
            from entity_core.utils.path import extract_handler_path
            inbox_path = extract_handler_path(inbox_path)

            # S-13 here too. ⭐ **This site was missed on the first pass and
            # `test_the_dispatcher_always_resolves_declarations` found it** —
            # a one-line call on one line, which is exactly the shape a
            # review of the three multi-line sites walks past. The counting
            # gate is the point: *"we meant to pass it"* is what a `None`
            # default erases.
            if not check_handler_scope(
                token_data, "system/inbox", deliver_to.operation, self.peer_id,
                declared_constraint_keys=self._declared_constraint_keys(
                    "system/inbox",
                ),
            ):
                logger.warning("[dispatch] deliver_token doesn't authorize inbox handler")
                logger.debug("[dispatch] -> response status=403 code=capability_denied")
                msg = "deliver_token doesn't authorize inbox handler"
                marker_hash = self._bind_chain_rejected_marker(
                    bounds=bounds, request_id=request_id, message=msg,
                    requesting_peer_id=conn_state.session.remote_peer_id,
                    attempted_uri=path,
                )
                response = _forbidden_with_rejected_marker(
                    request_id, msg, marker_hash,
                )
                await self._send_locked(writer, conn_state, Envelope(root=response.to_entity()),
                    request=envelope,
                )
                return

        # Step 2.5 — resolve and validate the executing handler's OWN grant
        # (§6.2, §6.8 + spec-gap §S2: granter must be the local peer, the
        # signature must verify). Missing, or failing §6.8 validation →
        # **`403 permission_denied`** (0.8.3.6, code pinned 0.8.3.13).
        #
        # ⚠ **This answered `capability_denied` and that was wrong in the one
        # way that matters to a caller.** The debug line below said *"handler
        # grant missing or invalid"* — so the code and the log disagreed
        # about what had happened, and the code is the half that goes on the
        # wire. §3.3's 403 row now states the discriminator: the two codes
        # split on **whether a coverage check ran.** `capability_denied` says
        # one was evaluated and denied — the caller's capability, or the
        # serve bound it was evaluated under, does not cover the access.
        # Here nothing of the caller's was read at all; the handler holds no
        # valid credential, so no check can be evaluated on its authority.
        # Answering `capability_denied` told the caller to present a wider
        # capability, which is a remedy no caller can act on.
        #
        # Ordered **after** `check_permission` and before the handler step
        # (§6.8 `[MUST]`) — which is where it already sat; only the code
        # moved. arch's census found no seat in the cohort emitting the right
        # one, which is why 0.8.3.13 pinned it rather than assuming it.
        # ⭐ **K-38 splits this 403 one level further.** `permission_denied`
        # is right for *"the handler holds no valid credential"* — nothing of
        # the caller's was read, so no coverage check could run. But a handler
        # whose **registering token was revoked** is a different failure with
        # a different remedy: the grant is well-formed and signed, and what
        # died is the authority S-15 rule 3 bound it to. That is `403
        # capability_revoked` (expired: `capability_expired`), and the code is
        # the only thing distinguishing *"re-register under a live token"*
        # from *"this handler is broken"*.
        authorized = self._authorize_handler_grant(handler_pattern)
        if isinstance(authorized, _DispatchDenied):
            refusal_code = authorized.code or "permission_denied"
            logger.debug(
                "[dispatch] -> response status=403 code=%s "
                "(handler grant missing or invalid)", refusal_code,
            )
            marker_hash = self._bind_chain_rejected_marker(
                bounds=bounds, request_id=request_id, message=authorized.message,
                requesting_peer_id=conn_state.session.remote_peer_id,
                attempted_uri=path,
                # §3.10.5's single rule: the marker's `{reason}` IS the body
                # code. Leaving the default here would have the audit trail
                # record a different failure from the one the wire reported.
                code=refusal_code,
            )
            response = _permission_denied_with_rejected_marker(
                request_id, authorized.message, marker_hash,
            )
            if (
                refusal_code != "permission_denied"
                and isinstance(response.result, dict)
            ):
                response.result["code"] = refusal_code
                if isinstance(response.result.get("data"), dict):
                    response.result["data"]["code"] = refusal_code
            await self._send_locked(writer, conn_state, Envelope(root=response.to_entity()),
                request=envelope,
            )
            return
        handler_grant, handler_grant_hash = authorized

        # §6.1 *No runnable body* / §5.2's order: operation-existence follows
        # the handler's grant — see `_no_runnable_body_denial`.
        no_body = _no_runnable_body_denial(resolved)
        if no_body is not None:
            logger.debug("[dispatch] -> response status=501 code=unsupported_operation")
            response = ExecuteResponse.unsupported_operation(
                request_id=request_id, message=no_body.message,
            )
            await self._send_locked(writer, conn_state, Envelope(root=response.to_entity()),
                request=envelope,
            )
            return

        # EXTENSION-CONTINUATION §3.9: chain_depth is inherited across peer
        # boundaries, and past the peer's maximum *the dispatch layer* answers
        # 429 bounds_exceeded. So an inbound request already past it is braked
        # here, not only inside CONTINUATION's advance. No suspension handler
        # is registered (a MAY), so no suspended_at. Until 2026-12-13 such a
        # request was served (go -11-c G-11c-1; RESUME-AUTHOR-1's scored skip).
        if bounds.chain_depth_exceeded:
            response = ExecuteResponse.bounds_exceeded(
                request_id=request_id,
                message=_chain_depth_brake_message(bounds.chain_depth),
            )
            await self._send_locked(writer, conn_state, Envelope(root=response.to_entity()),
                request=envelope,
            )
            return

        # Step 3: Dispatch to handler (handler does path-level checks)
        # Extract chain_id/parent_chain_id from bounds for tracing
        chain_id = bounds.chain_id if bounds else None
        parent_chain_id = bounds.parent_chain_id if bounds else None

        # Create dispatcher closure for this request context.
        # Per V7 §6.8: when a handler dispatches a sub-request, the original
        # external caller's capability and identity propagate to the child
        # context. At this top-level entry point, the caller IS the external
        # caller — so we seed the dispatcher with the request's capability_data
        # and the verified remote peer identity.
        # V7 §3.3 v7.51: preserve the request envelope's `included` map and
        # make it available to the handler + its downstream sub-dispatches
        # (keyed by content_hash). A pure transform (deref_included) reads
        # this map, distinct from content-store ingestion.
        request_included = {
            ent["content_hash"]: ent
            for ent in envelope.included
            if isinstance(ent, dict) and "content_hash" in ent
        }
        # V7 §6.11(b) / GUIDE-CONFORMANCE §7a.2a: the inbound connection this
        # EXECUTE arrived on, available as the outbound channel if the handler
        # originates a reentry EXECUTE back to the caller (a peer that dialed
        # us and may have no listener). Built per-dispatch; cheap, no I/O.
        reentry_channel = ReentryChannel(
            remote_peer_id=conn_state.session.remote_peer_id,
            writer=writer,
            conn_state=conn_state,
            keypair=self.keypair,
            active_hash_format=conn_state.connect.active_hash_format,
        )
        execute_dispatcher = self._make_execute_dispatcher(
            capability_data,
            conn_state.session.remote_peer_id,
            conn_state.session.remote_identity_hash,
            request_included,
            reentry=reentry_channel,
        )

        ctx = HandlerContext(
            local_peer_id=self.peer_id,
            remote_peer_id=conn_state.session.remote_peer_id,
            handler_grant=handler_grant,
            # §6.3 / §6.7 (0.8.3.2, 0.8.3.3) — row 1's ceiling, carried
            # separately from the grant because they are different objects
            # the moment a manifest declares `max_scope`.
            serve_bound_grants=_serve_bound_grants(resolved),
            serve_bound_for=self._serve_bound_for,
            handler_pattern_for=self._handler_pattern_for,
            constraint_keys_for=self._declared_constraint_keys,
            caller_capability=capability_data,
            # Core -C Amendment 1: the wire entry is a caller's request, its
            # capability verified at §5.2 (an absent one never gets here).
            origin=DispatchOrigin.REQUEST,
            emit_pathway=self.emit_pathway,
            bounds=bounds,
            received_bounds=dict(bounds_data) if isinstance(bounds_data, dict) else None,
            chain_id=chain_id,
            parent_chain_id=parent_chain_id,
            request_id=request_id,  # CONTINUATION v1.14: marker step_index source
            # F68: the EFFECTIVE set (caller excludes already removed above),
            # never the raw one. A handler must not see a target the
            # authorizer skipped.
            resource_targets=resource_targets,
            handler_pattern=handler_pattern,
            # S-7 case (b): the authorizer's verdict, carried to the handler
            # that has to write the right record.
            # S-7's record-lifetime rule (rev 9): decided HERE, from the
            # chain, and handed to the handler — because the handler holds no
            # envelope and cannot resolve the target's chain itself.
            caller_capability_hash=capability_hash,
            caller_capability_granter_peer_id=granter_frame,  # V7 §PR-8
            remote_identity_hash=conn_state.session.remote_identity_hash,
            author_identity_hash=verified_author_hash,
            active_hash_format=conn_state.connect.active_hash_format,
            handler_grant_hash=handler_grant_hash,
            deliver_to=deliver_to,  # V7.8: pass to handler
            deliver_token=deliver_token,  # V7.8: pass to handler
            # EXTENSION-NETWORK §6.7.1: the accept-side transport source. This
            # is the ONLY site that populates it — sub-dispatches built by
            # `_make_execute_dispatcher` and self-dispatch leave it None, so a
            # handler can never mistake an in-process call for an observation.
            observed_source_address=conn_state.observed_address,
            _execute_dispatcher=execute_dispatcher,
            keypair=self.keypair,
            included=request_included,
            relay_send=self._relay_deliver_inner,
            admit_carried=self._admit_carried,  # EXTENSION-INBOX §3.2a step 5
        )

        # Precise check: an inbox handler registered at exactly
        # `system/inbox` — NOT a `system/*`/`*` catchall, which cannot
        # honor a delivered `receive`.
        inbox_available = (
            deliver_to is None
            or self.handlers.find_exact("system/inbox") is not None
        )

        # V7.8: Async delivery — return 202 immediately, process in
        # background. Only when an inbox handler can actually honor
        # deliver_to; otherwise fall through to a synchronous return so
        # the result stays observable (never a 202 followed by silent loss).
        if deliver_to is not None and inbox_available:
            logger.debug("[dispatch] async delivery: returning 202, processing in background")
            response_202 = ExecuteResponse(
                request_id=request_id,
                status=202,
                result=None,
            )
            await self._send_locked(writer, conn_state, Envelope(root=response_202.to_entity()),
                request=envelope,
            )

            # Launch async processing task
            asyncio.create_task(
                self._process_async_delivery(
                    handler, path, operation, params, ctx, request_id,
                )
            )
            return

        # Synchronous handler execution. Reached when: no deliver_to; OR
        # a deliver_to no inbox handler can honor (degrade to a sync
        # return, never silent loss).
        try:
            # S-10 rev 9: every write this handler makes — and every write a
            # handler it sub-dispatches to makes — binds the signatures this
            # request carries over the entity it binds (K-34).
            result = await handler(path, operation, params, ctx)
            status = result.pop("status", 200)
            # Log response with error details if present
            if status >= 400:
                error_info = result.get("error", result.get("result", {}).get("message", ""))
                logger.debug("[dispatch] -> response status=%d error=%s", status, error_info[:100] if error_info else "none")
            else:
                logger.debug("[dispatch] -> response status=%d", status)
            response = ExecuteResponse(
                request_id=request_id,
                status=status,
                result=result.get("result"),
            )
        except Exception as e:
            from entity_core.storage.errors import StorageError

            logger.exception("[dispatch] handler error: %s", e)
            if isinstance(e, StorageError):
                # -K §3.2 / §3.3: a mint whose issuance record did not land
                # fails as the store failure it is — `500 storage_error` or
                # `507 storage_full` — and delivers nothing, at whichever
                # handler raised it. Never `internal_error`. So does a read
                # that did not complete (DRAFT 2 §11.1): a listing walk does
                # not catch it, so it never answers a shorter `200`. A trie
                # walk that met an unresolvable node is one too, as `502
                # incomplete_walk` with its cut point (EXTENSION-TREE §3.8).
                response = ExecuteResponse(
                    request_id=request_id,
                    status=Uint(e.status),
                    result={
                        "code": e.code,
                        "message": str(e),
                        **getattr(e, "error_fields", {}),
                    },
                )
            else:
                logger.debug("[dispatch] -> response status=500 code=internal_error")
                response = ExecuteResponse.error(
                    request_id=request_id,
                    message=str(e),
                )
            # On the exception path `result` was never assigned. Skip
            # the envelope-include drain (an error response has no
            # bundle); the wire envelope's `included` stays empty.
            result = None

        # V7 §3.3 wire shape: handlers MAY return a top-level
        # ``envelope_included`` field alongside ``result`` to push
        # entities into the outer wire envelope's ``included`` map —
        # the cross-impl convention the spec text uses for
        # multi-entity results (e.g. DOMAIN-LOCAL-FILES v1.2 §4.1's
        # ``ctx.include(blob_hash, blob)`` semantics, where the file
        # entity is ``result`` and the blob+chunks ride in the outer
        # envelope). Handlers without ``envelope_included`` keep
        # Python's prior "self-contained ``system/envelope`` packed
        # inside ``result``" shape — preserved across every internal
        # dispatch surface.
        wire_included_list = _collect_wire_included(result)
        await self._send_locked(
            writer,
            conn_state,
            Envelope(
                root=response.to_entity(),
                included=wire_included_list,
            ),
            request=envelope,
        )

    async def _process_async_delivery(
        self,
        handler: Any,
        path: str,
        operation: str,
        params: dict[str, Any],
        ctx: HandlerContext,
        request_id: str,
    ) -> None:
        """Process a handler asynchronously and deliver result to inbox.

        Called when an EXECUTE has deliver_to set. The 202 has already been
        sent on the wire. This runs the handler and delivers the result
        to the inbox via ctx.deliver_async().

        Args:
            handler: The handler to invoke.
            path: Handler path.
            operation: Operation name.
            params: Operation parameters.
            ctx: Handler context (contains deliver_to).
            request_id: Original request ID for correlation.
        """
        try:
            # S-10 rev 9, as on the synchronous path. The contextvar is
            # **inherited by this task from the dispatcher that created it**,
            # so re-entering the scope here is what keeps the async-delivery
            # path from being the one that binds nothing.
            result = await handler(path, operation, params, ctx)
            status = result.pop("status", 200)
            logger.debug(
                "[dispatch:async] handler completed: status=%d request=%s",
                status, request_id[:16],
            )
        except Exception as e:
            logger.exception("[dispatch:async] handler error: %s", e)
            return

        # Deliver result to inbox
        try:
            delivery_result = await ctx.deliver_async(
                request_id, status, result.get("result"),
            )
            if not delivery_result.ok:
                logger.warning(
                    "[dispatch:async] inbox delivery failed: status=%d error=%s",
                    delivery_result.status, delivery_result.error,
                )
            else:
                logger.debug(
                    "[dispatch:async] delivered to inbox: request=%s",
                    request_id[:16],
                )
        except Exception as e:
            logger.exception("[dispatch:async] delivery error: %s", e)

    async def _admit_carried(
        self,
        envelope: Envelope,
        *,
        active_hash_format: int | None = None,
    ) -> int:
        """EXTENSION-INBOX §3.2a step 5 — run an admitted carried EXECUTE.

        > *"Dispatch the EXECUTE as its author's, verified as the core verifies
        > a carried request: every step of §5.2's `verify_request` order, its
        > own `expires_at` included. It runs under its own `capability` and never under the
        > depositor's. Its response is delivered by the EXECUTE's `deliver_to`,
        > never on the depositor's session, **and a refusal is a response
        > `[MUST]`**."*

        ⭐ **One verifier, not a second copy of it.** This runs the request
        through :meth:`_handle_execute` — the function every direct EXECUTE
        goes through — on a connection state of its own whose binding is
        :data:`~entity_core.channel.UNBOUND_POST`. That binding is not secure,
        so §4.2a's *unprotected* predicate holds by construction and the
        request must carry its own `expires_at` (structure, `400`) and is
        judged on it (`403 request_expired`), exactly as go's `AdmitCarried`
        stopped skipping in G-16b-2. The session it names is the **author's**
        — the identity steps 1–4 already verified signed both entities — so
        nothing of the depositor's session, grant or policy entry reaches the
        request. Authority still comes from `execute.capability` alone.

        The response frame is written to a private collector and never reaches
        any wire: a `202` means the handler runs and its result goes by
        `deliver_to` (the ordinary async path); a status ≥ 400 is a refusal of
        `verify_request`, and it is delivered once, by `deliver_to`, under the
        EXECUTE's own `deliver_token` (:meth:`_deliver_carried_refusal`).

        A carried request never reaches the connect handler: connect is a
        session's own exchange (core §4.2a). That refusal is delivered too.

        Returns the status the carried EXECUTE was answered with.
        """
        from entity_core.capability.checking import canonicalize
        from entity_core.capability.checking import normalize as normalize_uri
        from entity_core.channel import UNBOUND_POST
        from entity_core.crypto.identity import peer_id_from_identity_entity
        from entity_core.peer.http_server import _CollectingWriter
        from entity_core.protocol.messages import Execute
        from entity_core.utils.ecf import normalize_hash
        from entity_core.utils.path import extract_handler_path

        root = envelope.root if isinstance(envelope.root, dict) else {}
        if root.get("type") != Execute.TYPE:
            logger.warning(
                "[carried] root is %r, not %s", root.get("type"), Execute.TYPE,
            )
            return 400
        data = root.get("data") if isinstance(root.get("data"), dict) else {}
        request_id = data.get("request_id", "")
        if not isinstance(request_id, str):
            request_id = ""

        included_by_hash: dict[bytes, dict[str, Any]] = {
            bytes(ent["content_hash"]): ent
            for ent in envelope.included
            if isinstance(ent, dict) and isinstance(ent.get("content_hash"), bytes)
        }

        # The author, as steps 1–4 verified it: the `system/peer` in included.
        author_hash = normalize_hash(data.get("author"))
        author_identity = (
            included_by_hash.get(bytes(author_hash)) if author_hash else None
        )

        uri = data.get("uri", "")
        handler_path = ""
        if isinstance(uri, str):
            try:
                handler_path = extract_handler_path(
                    canonicalize(normalize_uri(uri), self.peer_id),
                )
            except Exception:  # noqa: BLE001 — `_handle_execute` refuses it
                handler_path = ""
        if handler_path == CONNECT_URI or handler_path.startswith(CONNECT_URI + "/"):
            await self._deliver_carried_refusal(
                data, included_by_hash, author_identity, 400, {
                    "type": "system/protocol/error",
                    "data": {
                        "code": "invalid_request",
                        "message": (
                            f"a carried EXECUTE cannot target {CONNECT_URI}: "
                            f"connect is a session's own exchange (core §4.2a)"
                        ),
                    },
                },
            )
            return 400

        conn_state = PeerConnectionState()
        conn_state.connect.channel = UNBOUND_POST
        if active_hash_format is not None:
            conn_state.connect.active_hash_format = active_hash_format
        if author_identity is not None:
            try:
                author_peer_id = peer_id_from_identity_entity(author_identity)
                public_key = (author_identity.get("data") or {}).get("public_key")
                conn_state.session = Session(
                    local_peer_id=self.peer_id,
                    remote_peer_id=author_peer_id,
                    remote_public_key=bytes(public_key or b""),
                    remote_identity_hash=bytes(author_hash),
                )
            except Exception as e:  # noqa: BLE001 — refused below, by verify
                logger.warning("[carried] author identity unusable: %s", e)

        carried_envelope = Envelope(
            root=root,
            included=list(envelope.included),
            name=bytes(root["content_hash"])
            if isinstance(root.get("content_hash"), bytes) else None,
        )
        collector = _CollectingWriter()
        await self._handle_execute(carried_envelope, conn_state, collector)  # type: ignore[arg-type]

        # The answer is read back through the canonical frame ingress, not a
        # private decode: one admission function for every frame (§1.8 DR-5).
        try:
            body = collector.take_envelope_bytes()
            reader = asyncio.StreamReader()
            reader.feed_data(len(body).to_bytes(4, "big") + body)
            reader.feed_eof()
            answered = await recv_envelope(reader)
            response_data = answered.root["data"]
            status = int(response_data["status"])
        except Exception as e:  # noqa: BLE001
            logger.warning("[carried] no readable response: %s", e)
            return 500
        logger.debug(
            "[carried] %s dispatched as its author's: status %d",
            request_id[:16], status,
        )
        # A request that reaches its handler names `deliver_to`, so it is
        # answered 202 and its result goes there on the async path. Anything
        # at or above 400 is a step of `verify_request` refusing it.
        if status >= 400:
            error_entity = response_data.get("result")
            if not (
                isinstance(error_entity, dict) and "type" in error_entity
            ):
                error_entity = {
                    "type": "system/protocol/error",
                    "data": error_entity if isinstance(error_entity, dict) else {},
                }
            await self._deliver_carried_refusal(
                data, included_by_hash, author_identity, status, error_entity,
            )
        return status

    async def _deliver_carried_refusal(
        self,
        data: dict[str, Any],
        included: dict[bytes, dict[str, Any]],
        author_identity: dict[str, Any] | None,
        status: int,
        error_entity: dict[str, Any],
    ) -> None:
        """INBOX 5.13 §3.2a step 5: *"a refusal is a response"* — delivered
        once, by the carried EXECUTE's `deliver_to`, as a
        `system/inbox/delivery` whose `status` is the refusal's and whose
        `result` is its `system/protocol/error`.

        ⚠ **Under the EXECUTE's own `deliver_token`, never the depositor's
        authority.** One that is absent or not carried cannot authorize the
        delivery, so it is logged and nothing is sent another way. *"Once"* is
        the admission record's: inbox step 3 refuses the same carried entity
        again before it reaches here.

        ⚠ **The same delivery path a 202 takes** — `HandlerContext.deliver_async`
        — so a refusal and a result cannot drift into two constructions.
        """
        from entity_core.crypto.identity import peer_id_from_identity_entity
        from entity_core.protocol.delivery import DeliverySpec
        from entity_core.utils.ecf import normalize_hash

        deliver_to_data = data.get("deliver_to")
        if not isinstance(deliver_to_data, dict):
            return  # inbox step 1 refuses a carried EXECUTE with no deliver_to
        deliver_token = normalize_hash(data.get("deliver_token"))
        if not deliver_token or bytes(deliver_token) not in included:
            logger.warning(
                "[carried] refusal %d not delivered: the EXECUTE carries no "
                "deliver_token to deliver it under", status,
            )
            return
        try:
            deliver_to = DeliverySpec.from_dict(deliver_to_data)
        except (KeyError, TypeError, ValueError) as e:
            logger.warning("[carried] refusal %d not delivered: %s", status, e)
            return

        author_peer_id = ""
        author_hash: bytes | None = None
        if author_identity is not None:
            try:
                author_peer_id = peer_id_from_identity_entity(author_identity)
                author_hash = bytes(author_identity["content_hash"])
            except Exception:  # noqa: BLE001
                pass
        # ⛔ **The author's deliver_token is the principal of this delivery**
        # (-C Am. 1): it is the authority the author supplied for exactly this
        # act, so it seeds the dispatch. An empty seed is "no principal", and
        # the dispatcher refuses it, which is right for every other caller.
        token_data = included[bytes(deliver_token)].get("data") or {}
        delivery_ctx = HandlerContext(
            local_peer_id=self.peer_id,
            remote_peer_id=author_peer_id,
            handler_grant={},
            caller_capability=token_data,
            emit_pathway=self.emit_pathway,
            deliver_to=deliver_to,
            deliver_token=bytes(deliver_token),
            included=included,
            keypair=self.keypair,
            origin=DispatchOrigin.REQUEST,
            _execute_dispatcher=self._make_execute_dispatcher(
                token_data, author_peer_id or None, author_hash, included,
            ),
        )
        request_id = data.get("request_id", "")
        try:
            delivered = await delivery_ctx.deliver_async(
                request_id if isinstance(request_id, str) else "",
                status,
                error_entity,
            )
        except Exception as e:  # noqa: BLE001
            logger.warning("[carried] refusal %d delivery error: %s", status, e)
            return
        if not delivered.ok:
            logger.warning(
                "[carried] refusal %d delivery answered %d: %s",
                status, delivered.status, delivered.error,
            )

    async def _dispatch_presenting(
        self,
        uri: str,
        operation: str,
        params: dict[str, Any] | None,
        ceiling: dict[str, Any] | None,
        presenting: dict[str, Any],
        bounds: Bounds | None,
        chain_id: str | None,
        resource_targets: list[str] | None,
        *,
        included: dict[bytes, dict[str, Any]] | None = None,
        reentry: ReentryChannel | None = None,
        reactive_trigger: bool = False,
        open_connection_only: bool = False,
    ) -> ExecuteResult:
        """A dispatch a peer makes FOR a principal, under that principal's
        credential, checked where it arrives (deliver-token DRAFT 2 §2.4).

        > *"A delivery into a local inbox presents the deliver token through
        > the local dispatch chain `[MUST]`, exactly as a remote one is
        > presented at its inbox's peer. The deliverer's own handler grant
        > confines what it may send (core §6.8); it never authorizes the
        > arrival."*

        arch's ruling of SA-PY-142 is the same sentence from the other side:
        *an act a peer performs for a principal is authorized by that
        principal's authority, never a grant of the peer's own.*

        - **Remote:** the outbound gate runs on ``ceiling`` with Dimension 4
          relaxed by ``presenting`` when the target minted it for us (§1.4
          PD-2), and the EXECUTE goes on the wire **under ``presenting``**,
          its chain bundled. Until DRAFT 2 the subscription engine's remote
          deliveries rode the connection's grant: the token was stored and
          never sent.
        - **Local:** ``ceiling`` first (what the deliverer may send), then
          ``presenting`` is verified as the wire entry verifies an arriving
          capability — chain, root this peer issued, validity, revocation,
          issuance record (:func:`verify_standing_capability`) — and its
          ``grantee`` must be this peer, the author of the delivery. The
          dispatch then runs with ``presenting`` as its authority, so the
          resolved handler, the operation and the resource are judged on it,
          in its granter's frame (§5.5a).

        A ``ceiling`` that is empty confines nothing: it is the caller's
        statement that no handler grant stands between it and the principal
        (``deliver_async`` for the request's own ``deliver_token``).
        """
        from entity_core.capability.checking import extract_peer
        from entity_core.capability.delegation import collect_chain_bundle
        from entity_core.capability.standing import verify_standing_capability
        from entity_core.crypto.identity import peer_id_from_identity_entity
        from entity_core.protocol.auth import create_identity_entity
        from entity_core.utils.ecf import normalize_hash
        from entity_core.utils.path import invariant_signature_path

        def _refused(status: int, code: str, message: str) -> ExecuteResult:
            return ExecuteResult(
                status=status, code=code, error=message,
                result={
                    "type": "system/protocol/error",
                    "data": {"code": code, "message": message},
                },
            )

        data = presenting.get("data")
        if not isinstance(data, dict) or normalize_hash(
            presenting.get("content_hash"),
        ) is None:
            return _refused(
                403, "capability_denied",
                "the presented capability is not an entity with a content "
                "hash, so nothing can verify it",
            )

        def _entity_lookup(h: Any) -> dict[str, Any] | None:
            key = normalize_hash(h)
            if key is None:
                return None
            carried = (included or {}).get(bytes(key))
            if isinstance(carried, dict):
                return carried
            ent = self.content_store.get(bytes(key))
            return ent.to_dict(include_hash=True) if ent is not None else None

        def _bound_sig_lookup(signer_peer_id: str, target: bytes) -> dict[str, Any] | None:
            path = invariant_signature_path(signer_peer_id, target)
            sig_hash = self.entity_tree.get(self.entity_tree.normalize_uri(path))
            if sig_hash is None:
                return None
            ent = self.content_store.get(sig_hash)
            return ent.to_dict(include_hash=True) if ent is not None else None

        bundle = collect_chain_bundle(
            presenting,
            entity_lookup=_entity_lookup,
            bound_signature_lookup=_bound_sig_lookup,
        )

        if self._is_remote_uri(uri) and capability_absent(ceiling):
            # ⭐ **A RESULT DELIVERY: no handler grant is spent, so PD-2 does
            # not run** (A-25q-2; arch `-25-q`, relayed by go `-25-za` §3).
            # *"A result delivery under `deliver_to` is authorized at the
            # recipient by the `deliver_token` the recipient minted. Do not
            # consult the servicing handler's grant for it."* The empty
            # ceiling is `deliver_async`'s statement that it delivers the
            # request's own token and spends nothing of ours; every other
            # presenter (a subscription notification) names its handler's
            # grant as the ceiling and keeps the gate.
            #
            # ⛔ Routed through the gate on an empty ceiling, the empty grant
            # refused every remote result delivery, with Dimension 4 relaxed
            # and nothing left to pass Dimensions 1-2
            # (`convergence.bisync_a_to_b` at py, go `-25-z` §2).
            #
            # ⚠ **What still binds, at the sender:** the token is one the
            # recipient minted for this peer — the same predicate that relaxes
            # Dimension 4 — so a requester cannot have this peer carry a
            # stranger's credential to a third peer. What it covers is the
            # recipient's to judge on arrival (core -I).
            target_peer = extract_peer(uri, self.peer_id)
            if not self._presented_credential_relaxes_peers(
                presenting, bundle,
                target_peer=target_peer, operation=operation,
                handler_path="", resource_targets=resource_targets,
                included=included,
            ):
                return _refused(
                    403, "capability_denied",
                    f"the deliver_token was not minted for this peer by "
                    f"{target_peer}, the peer whose inbox it names, so this "
                    f"peer has no authority to deliver there (CONTINUATION "
                    f"§3.6a, INBOX §2.3)",
                )
            return await self._remote_execute(
                uri, operation, params, resource_targets,
                dispatch_capability_entity=presenting,
                dispatch_capability_chain=bundle,
                open_connection_only=open_connection_only,
                bounds=bounds,
                included=included,
                reentry=reentry,
            )

        if self._is_remote_uri(uri):
            return await self._dispatch_local_execute(
                uri, operation, params, ceiling or {}, bounds, chain_id,
                resource_targets,
                # The principal is the credential's holder-for, not the
                # ceiling: an empty ceiling still serves someone.
                propagated_caller_capability=data,
                dispatch_capability_entity=presenting,
                dispatch_capability_chain=bundle,
                included=included,
                reentry=reentry,
                origin=DispatchOrigin.REQUEST,
                open_connection_only=open_connection_only,
            )

        if ceiling and not capability_absent(ceiling):
            # The same two checks the local arm runs, on the ceiling: the
            # RESOLVED handler with its operation, then the resource in the
            # ceiling's granter's frame.
            from entity_core.capability.checking import (
                NEVER_MATCH,
                check_resource_scope,
                granter_frame_peer_id,
            )
            from entity_core.utils.path import extract_handler_path

            resolved = self._resolve_for_dispatch(
                extract_handler_path(uri), operation, ceiling,
                target_peer=self.peer_id,
            )
            # Resolution precedes the ceiling's scope check (§5.2's order):
            # no handler is §3.3's 404 row, not the ceiling refusing. The one
            # 404 resolution gives is `handler_not_found`, spelled here so the
            # 404 census reads it.
            if isinstance(resolved, _DispatchDenied) and resolved.status == 404:
                return _refused(404, "handler_not_found", resolved.message)
            denied = (
                resolved.message if isinstance(resolved, _DispatchDenied)
                else None
            )
            if denied is None and resource_targets and not check_resource_scope(
                ceiling, resolved.pattern, operation, resource_targets,
                None, self.peer_id,
                granter_peer_id=granter_frame_peer_id(
                    ceiling, self.peer_id, self._resolve_identity_entity,
                ) or NEVER_MATCH,
                target_peer=self.peer_id,
                declared_constraint_keys=self._declared_constraint_keys(resolved.pattern),
            ):
                denied = "its grant does not cover those resource targets"
            if denied is not None:
                return _refused(
                    403, "capability_denied",
                    f"the deliverer's own grant does not let it send this "
                    f"(§6.8): {denied}",
                )

        view: dict[bytes, dict[str, Any]] = dict(included or {})
        for ent in bundle:
            h = normalize_hash(ent.get("content_hash"))
            if h is not None:
                view.setdefault(bytes(h), ent)
        refusal = verify_standing_capability(
            presenting,
            content_store=self.content_store,
            entity_tree=self.entity_tree,
            local_peer_id=self.peer_id,
            view=view,
        )
        if refusal is not None:
            code, message = refusal
            return _refused(403, code, f"refused on local arrival: {message}")

        own_identity = create_identity_entity(self.keypair)
        own_identity_hash = own_identity.compute_hash()
        grantee = _entity_lookup(data.get("grantee"))
        try:
            grantee_peer = (
                peer_id_from_identity_entity(grantee) if grantee else None
            )
        except Exception:  # noqa: BLE001 — an identity that does not derive names no one
            grantee_peer = None
        if grantee_peer != self.peer_id or extract_peer(uri, self.peer_id) != self.peer_id:
            return _refused(
                403, "capability_denied",
                "refused on local arrival: the presented capability is not "
                "granted to this peer, which authors the delivery",
            )

        return await self._dispatch_local_execute(
            uri, operation, params, data, bounds, chain_id, resource_targets,
            propagated_caller_capability=data,
            propagated_author_peer_id=self.peer_id,
            propagated_author_identity_hash=own_identity_hash,
            included=included,
            reentry=reentry,
            reactive_trigger=reactive_trigger,
            origin=DispatchOrigin.REQUEST,
            open_connection_only=open_connection_only,
        )

    async def _dispatch_local_execute(
        self,
        uri: str,
        operation: str,
        params: dict[str, Any] | None,
        caller_capability: dict[str, Any],
        bounds: Bounds | None,
        chain_id: str | None,
        resource_targets: list[str] | None = None,
        *,
        propagated_caller_capability: dict[str, Any] | None = None,
        propagated_author_peer_id: str | None = None,
        propagated_author_identity_hash: bytes | None = None,
        dispatch_capability_entity: dict[str, Any] | None = None,
        dispatch_capability_chain: list[dict[str, Any]] | None = None,
        included: dict[bytes, dict[str, Any]] | None = None,
        reentry: ReentryChannel | None = None,
        reactive_trigger: bool = False,
        result_delivery: dict[str, Any] | None = None,
        origin: DispatchOrigin = DispatchOrigin.REQUEST,
        presenting: dict[str, Any] | None = None,
        open_connection_only: bool = False,
    ) -> ExecuteResult:
        """Dispatch an internal execute request to handlers.

        This is used by ctx.execute() for handler-to-handler calls.
        Routes to remote peers when the URI targets a different peer,
        otherwise dispatches locally through the handler registry.

        Authority note: `caller_capability` is the AUTHORITY this dispatch is
        checked against (the calling handler's own grant, ctx.handler_grant).
        It is distinct from the `target_handler_grant` resolved below — the
        authority the *target* handler runs with (V7 §6.2). The two are
        opposite sides of the authorization and must not be conflated. The
        `propagated_*` values are attribution-only (V7 §6.8) and MUST NOT gate
        this dispatch — they seed the child context's identity for history,
        not the handler-scope/resource-scope decision.

        Args:
            uri: Target URI.
            operation: Operation to perform.
            params: Operation parameters.
            caller_capability: The calling handler's authority — checked
                against the resolved handler scope.
            bounds: Resource bounds.
            chain_id: Chain ID for tracing.
            resource_targets: Resource paths for the target handler.
            origin: Whose act this dispatch is (core -C Amendment 1). The
                default is a caller's request, so a dispatch that serves no
                principal and does not say it is the peer's own is refused.
            presenting: A capability ENTITY (with its ``content_hash``) that
                authorizes this dispatch **where it arrives** — a deliver
                token, presented for a principal (deliver-token DRAFT 2 §2.4).
                ``caller_capability`` is then only the ceiling on what the
                deliverer may send, and may be empty. See
                :meth:`_dispatch_presenting`.
            open_connection_only: SDK open-only S1 — this dispatch, and every
                sub-dispatch it causes here, begins no session: a remote
                target is reached over a session already open to it, or the
                answer is ``503 no_open_connection``. Never on the wire.

        Returns:
            ExecuteResult with status and result/error.
        """
        # A presented credential IS the principal: the dispatch re-enters
        # below with it as the authority, and every check here runs then.
        if presenting is not None:
            return await self._dispatch_presenting(
                uri, operation, params, caller_capability, presenting,
                bounds, chain_id, resource_targets,
                included=included, reentry=reentry,
                reactive_trigger=reactive_trigger,
                open_connection_only=open_connection_only,
            )

        # ⛔ **No principal, and not the peer's own act: no authority** — core
        # -C Amendment 1 / H-13 (go `makeLocalExecute`). The principal is the
        # dispatch authority (the capability the dispatching handler supplied,
        # else its grant: §5.2 state (b)), else a principal the dispatch serves
        # (`propagated_caller_capability`: a delivery under an empty ceiling).
        # With neither, and the dispatch not the peer's own, nothing it causes
        # runs — locally or outbound — so it is refused here, before routing
        # and before any handler: §5.2 state (c), *"a sub-dispatch whose parent
        # holds no handler grant and for which no explicit capability was
        # supplied. This MUST deny (403)"*.
        #
        # ⚠ The authority is read FIRST (-C Am. 7 section 13.1): beneath a
        # peer-root dispatch the initiator propagates as `{}` and the
        # dispatching handler's grant is the whole authority, so reading the
        # propagated value first refused every such sub-dispatch.
        principal = (
            caller_capability
            if not capability_absent(caller_capability)
            else propagated_caller_capability
        )
        if capability_absent(principal) and origin != DispatchOrigin.PEER:
            return ExecuteResult(
                status=403,
                error=(
                    f"no principal: a dispatch of {operation!r} on {uri!r} that "
                    f"is not the peer's own act presents no capability, so it "
                    f"has no authority (core -C Amendment 1)"
                ),
                code="capability_denied",
            )

        # ⛔ **An ADDRESS THAT NAMES NO PEER IS REFUSED, before local versus
        # outbound is decided** — post-`0.8.3.30` D item 1 (F195).
        #
        # `entity://X/p` where `X` is not a peer_id is not a URI: §1.4's
        # grammar is `"entity://" peer_id "/" path`. `extract_peer` used to
        # answer *the local peer* for it, so **a sub-dispatch naming a
        # malformed foreign authority was checked against the local peer's
        # scope, which every unscoped grant covers.** That is the class
        # Dimension 4 exists for, and it is fail-open wherever the request is
        # then also routed locally.
        #
        # ⚠ **The refusal goes HERE, in front of the routing decision**, and
        # not inside either arm. D: *"a sub-dispatch at `entity://X/…` where X
        # is not a peer_id → `400 invalid_path` before you decide local versus
        # outbound. Nothing is dispatched."* Behind the decision it would be
        # two checks that have to agree, which is the two-parsers shape the
        # whole ruling removes.
        from entity_core.capability.checking import NO_PEER, extract_peer

        if extract_peer(uri, self.peer_id) == NO_PEER:
            return ExecuteResult(
                status=400,
                error=(
                    f"the sub-dispatch uri {uri!r} targets no peer: its "
                    f"authority is not a peer_id, so §1.4's grammar does not "
                    f"admit it and the dispatch chain refuses it (§5.4). "
                    f"Nothing was dispatched."
                ),
                code="invalid_path",
            )

        # Route remote URIs through outbound connection pool
        if self._is_remote_uri(uri):
            logger.debug("[dispatch:remote] uri=%s op=%s", uri, operation)
            # §1.4 PD-2 (0.8.2.17): `check_permission` MUST run BEFORE a
            # locally-originated sub-dispatch leaves the peer. This is the
            # enforcement point SA-PY-29 pinned as missing — the branch below
            # used to be the first statement in this function, so the four
            # dimensions ran only on the local arm and `target_peer` was
            # computed after the return, i.e. could only ever be the local
            # peer. The check goes IN FRONT of the early return, not inside
            # `_remote_execute`, because the authority being spent is a
            # dispatch-time fact and `_remote_execute` is a transport.
            outbound_denied = self._authorize_outbound_sub_dispatch(
                uri, operation, caller_capability,
                resource_targets=resource_targets,
                dispatch_capability_entity=dispatch_capability_entity,
                dispatch_capability_chain=dispatch_capability_chain,
                included=included,
            )
            # ⭐ **CONNECT, RECEIVE THE GRANT, THEN THE GATE RUNS.** PD-2's
            # *"presented credential"* is not something a caller has to think
            # to supply: §6.9a.2 says the `authenticate` response's grant *"is
            # the path by which a remote peer receives authority over the
            # local peer's namespace"*, and post-0.8.3.29 DRAFT 2 §5 makes the
            # identity explicit — that grant *"is minted by the target and
            # names the connecting peer, which is §1.4 PD-2's presented
            # credential word for word"*, and **an implementation that refuses
            # before it has connected to receive the credential departs from
            # PD-2 as written.**
            #
            # ⛔ **What that cost us: every handler dispatching at a peer it is
            # HANDED needed `peers: ["*"]` to work at all.** `system/relay`'s
            # next hop comes from a source route, a route table or the caller,
            # so no scope written at build time can enumerate it — and with
            # the gate running before the connection existed, the only grant
            # that passed Dimension 4 was the one that names every peer. We
            # wrote `["*"]` and argued for it, and the argument was sound
            # given the ordering; the ordering was the defect. arch rules the
            # open-relay posture conformant either way, so this does not
            # change what we are allowed to declare — it changes whether a
            # narrow declaration can function, and a rule only the widest
            # grant can satisfy is not a rule.
            if outbound_denied is not None:
                relaxed = self._dimension_4_would_cure(
                    uri, operation, caller_capability,
                    resource_targets=resource_targets,
                )
                if relaxed and dispatch_capability_entity is None:
                    # ⚠ **Only when Dimension 4 is the WHOLE obstacle, and
                    # only when the caller presented nothing.** A credential
                    # relaxes Dimension 4 and nothing else, so a denial on
                    # handlers, operations or resources cannot be cured by
                    # fetching one — and dialing to re-ask a question whose
                    # answer cannot move would let any handler with no
                    # authority at all make this peer open connections to
                    # peers of its choosing. Refusing those without a dial is
                    # the same answer reached without the reach, which is not
                    # what the ruling forbids.
                    credential = await self._target_minted_credential(
                        uri,
                        # Only when set: an unmarked call is made as before.
                        **({"open_connection_only": True} if open_connection_only else {}),
                    )
                    if isinstance(credential, _NoOpenConnection):
                        # SDK open-only S1: the credential rides the session
                        # that would carry the dispatch, and under the mark
                        # none may be begun. Nothing was dialed.
                        return _no_open_connection(uri)
                    if isinstance(credential, _Unreachable):
                        # ⭐ **C-4: A CONNECT THAT FAILS ENDS BEFORE THE GATE
                        # — UNREACHABLE, NEVER `403`.** arch
                        # `ROUTING-2026-10-20-b` §1, deciding `SA-PY-98`:
                        # *"PD-2 runs after the connect that delivers the
                        # credential, so a connect that fails ends before the
                        # gate: unreachable, never `403`. An unreachable
                        # intermediate hop is RELAY §3.1.1 routing, and
                        # §6.2.1 is the terminal hop's fallback."*
                        #
                        # ⛔ **This seat shipped the opposite reading and
                        # argued for it.** The argument was that answering a
                        # transport code from an authorization gate is the
                        # gate ceasing to fail closed — and it still is, for
                        # a denial a credential could not cure. What the
                        # argument missed is that **there is no gate verdict
                        # to keep here**: PD-2's input is the target's own
                        # minted grant, and an input that never arrived was
                        # never evaluated. Reporting the unrelaxed denial
                        # reports a check that did not run.
                        #
                        # ⚠ **The fail-closed property is preserved by what
                        # is NOT in this branch.** A denial on handler,
                        # operation or resource never reaches here —
                        # `_dimension_4_would_cure` is the guard, and those
                        # dimensions refuse with no dial at all. So the only
                        # dispatch that can answer a transport code is one
                        # whose single remaining obstacle was a credential
                        # the target alone could issue. A handler with no
                        # authority still cannot make this peer open a
                        # connection of its choosing, and that bound is
                        # asserted as a property rather than inferred.
                        #
                        # The answer is the transport fact, in the shape
                        # `_remote_execute` would have produced had the gate
                        # not been in front of it: `502 bad_gateway` (Y-1,
                        # §3.3's default for an upstream failure), bodyless.
                        # That is what RELAY §6.2.1's fallback keys on, which
                        # is how `relay_hop_to_a_dead_address_is_unreachable_
                        # and_falls_back` reaches `queued-fallback` under a
                        # grant that does not name the hop.
                        logger.debug(
                            "[dispatch:outbound] %s unreachable; the PD-2 "
                            "gate has no credential to evaluate (C-4)", uri,
                        )
                        return ExecuteResult(
                            status=502, code="bad_gateway",
                            error=(
                                f"Remote execute failed: the peer named by "
                                f"{uri} could not be reached to receive the "
                                f"grant §1.4 PD-2 evaluates (§6.9a.2), so no "
                                f"authorization decision was taken (C-4): "
                                f"{credential.error}"
                            ),
                        )
                    if credential is None:
                        # **Connected, and it granted us nothing** — the gate
                        # ran on the credential the target delivered, which is
                        # the empty one, so the UNRELAXED denial stands and
                        # keeps PD-2's own code. This is the arm C-4 does
                        # *not* move: a completed handshake is a measured
                        # answer to PD-2's question, and the answer is no.
                        outbound_denied = _DispatchDenied(
                            outbound_denied.status,
                            f"{outbound_denied.message} — and the peer named "
                            f"by {uri} granted this peer nothing on the "
                            f"connection that would carry the credential "
                            f"§1.4 PD-2 evaluates (§6.9a.2), so the grant was "
                            f"evaluated unrelaxed",
                        )
                    else:
                        entity, chain = credential
                        outbound_denied = (
                            self._authorize_outbound_sub_dispatch(
                                uri, operation, caller_capability,
                                resource_targets=resource_targets,
                                dispatch_capability_entity=entity,
                                dispatch_capability_chain=chain,
                                included=included,
                            )
                        )
            if outbound_denied is not None:
                logger.debug(
                    "[dispatch:outbound] -> status=%d %s",
                    outbound_denied.status, outbound_denied.message,
                )
                return ExecuteResult(
                    status=outbound_denied.status,
                    # ⭐ **§3.3's 403 row: a coverage check that RAN and
                    # DENIED is `capability_denied`** — which is exactly what
                    # this gate is. This site returned a bare status and a
                    # prose message, i.e. the shape `ExecuteResult.code` was
                    # added for (arch `2026-10-01-d` §4.3) and then not given
                    # to the one caller that most needs it.
                    #
                    # ⛔ **Without it a REFUSAL and a TRANSPORT FAILURE were
                    # the same object in process**: both non-ok, both
                    # bodyless, both `code=None`. `system/relay` read that
                    # pair as *"next hop unreachable"* and answered `200
                    # queued-fallback` — a delivery it claimed to have queued
                    # for a hop it was never authorized to make. A caller
                    # cannot discriminate what the producer did not say.
                    code="capability_denied",
                    error=outbound_denied.message,
                )
            return await self._remote_execute(
                uri, operation, params, resource_targets,
                dispatch_capability_entity=dispatch_capability_entity,
                dispatch_capability_chain=dispatch_capability_chain,
                # PROPOSAL-CONTINUATION-BOUNDS-PROPAGATION Delta 1: a continuation
                # advancement's cross-peer EXECUTE MUST carry system/bounds so
                # chain_depth is inherited (and the global count is tested, not a
                # per-peer one). Gated on chain_depth presence in _remote_execute
                # so ordinary remote dispatch stays byte-identical (no bounds
                # invented — Go's TestOrdinaryRemoteDispatchAddsNoBounds).
                bounds=bounds,
                # V7 §3.3 v7.51: forward the request envelope's included to the
                # remote peer — MUST NOT drop it before the wire.
                included=included,
                # V7 §6.11(b): the inbound connection this dispatch descends
                # from, used as the outbound channel when the target is the
                # caller and has no dialable route.
                reentry=reentry,
                result_delivery=result_delivery,
                open_connection_only=open_connection_only,
            )

        # Extract handler-relative path from URI or absolute path
        from entity_core.capability.checking import extract_peer
        from entity_core.utils.path import extract_handler_path
        # §5.2 peers: read the target peer before the peer segment is stripped
        # (see handle_execute). An in-process caller reaching a foreign
        # namespace is the same escalation as a wire one.
        target_peer = extract_peer(uri, self.peer_id)
        path = extract_handler_path(uri)

        logger.debug("[dispatch:internal] uri=%s op=%s params=[%s]",
                    uri, operation, ", ".join(list((params or {}).keys())[:5]))

        # ⭐ **A peer-root dispatch is judged by "no check"** — §6.8's row
        # table, row 3 (*"a **peer-root** dispatch — the peer acting as tree
        # owner"*). It is the dispatch the peer itself makes: marked the
        # peer's own, presenting no capability and propagating none. The
        # handler's own grant is still validated below (§6.5); the scope
        # checks are not run, because an absent capability would refuse every
        # handler and turn row 3's "no check" into a 403 (go `-10-b` section 3
        # item 1 found its own peer-root dispatch refused so).
        peer_root = (
            origin == DispatchOrigin.PEER
            and capability_absent(caller_capability)
            and capability_absent(propagated_caller_capability)
        )

        # Steps 1-2: resolve handler (V7 §6.6) + handler-scope check (shared).
        resolved = self._resolve_for_dispatch(
            path, operation, caller_capability, target_peer=target_peer,
            peer_root=peer_root,
        )
        if isinstance(resolved, _DispatchDenied):
            logger.debug(
                "[dispatch:internal] -> status=%d %s",
                resolved.status, resolved.message,
            )
            # The §3.3 code for each status this resolution can refuse with,
            # so the in-process surface classifies the same input the same way
            # the wire does (see `ExecuteResult.code`). 404 is the dispatch
            # boundary's row, not a domain `not_found`; 501 is §6.1's no-body
            # row (0.8.3.6); 403 here is the handler-scope check, which ran
            # and denied.
            return ExecuteResult(
                status=resolved.status,
                error=resolved.message,
                # K-38 again: a refusal carrying its own code keeps it.
                code=resolved.code or {
                    404: "handler_not_found",
                    501: "unsupported_operation",
                    403: "capability_denied",
                }.get(resolved.status),
            )

        handler = resolved.handler
        handler_pattern = resolved.pattern
        logger.debug("[dispatch:internal] handler matched: pattern=%s name=%s", handler_pattern, resolved.name)

        # Step 2.2: §5.2 resource dimension. The wire path has run this since
        # V7; this path accepted `resource_targets`, forwarded them into the
        # child context, and consulted `grant.resources` nowhere — so on an
        # internal sub-dispatch the check §5.2 calls *primary* was absent and
        # the only thing left was the handler's own optional secondary check,
        # which 7 of 76 handler modules implement. `system/handler:register` is
        # the sharp end: §6.2 assigns the authorization of the install path to
        # this check and the handler performs none, so a sub-dispatch could
        # install a handler at any pattern its own grant did not name.
        if resource_targets and not peer_root:
            from entity_core.capability.checking import (
                NEVER_MATCH,
                check_resource_scope,
                granter_frame_peer_id,
            )

            if not check_resource_scope(
                caller_capability, handler_pattern, operation, resource_targets,
                None, self.peer_id,
                granter_peer_id=granter_frame_peer_id(
                    caller_capability, self.peer_id, self._resolve_identity_entity,
                # ⚠ **The fallback is taken HERE and says so.** This is
                # in-process sub-dispatch: the capability is one this peer
                # minted for a handler, or one already framed at the wire
                # boundary above, so an unresolvable granter means this peer
                # cannot resolve its own identity. `NEVER_MATCH` keeps the
                # refusal direction anyway — A-41's rule is that a failed
                # resolution is never a fallback to the local frame, and a
                # site that "knows" it is local is exactly where that gets
                # assumed wrongly.
                ) or NEVER_MATCH,
                target_peer=target_peer,
                declared_constraint_keys=self._declared_constraint_keys(handler_pattern),
            ):
                msg = (
                    f"Capability doesn't grant {operation} on resource targets"
                )
                logger.warning(
                    "[dispatch:internal] resource scope denied: targets=%s",
                    resource_targets,
                )
                # `capability_denied`, and it is the control for the
                # `permission_denied` below: a coverage check **ran here**
                # and denied. Giving only one of the two a code would leave
                # the pair indistinguishable in exactly the direction the
                # 0.8.3.13 split cares about.
                return ExecuteResult(
                    status=403, error=msg, code="capability_denied",
                )

        # Step 2.5: resolve + validate the target handler's grant (shared).
        # The in-process twin of the wire site above, and it now carries the
        # same code — `permission_denied` (0.8.3.13), not the 403 default.
        # The two surfaces answering one input with two classifications is
        # the shape §6.8 exists to prevent, and until `ExecuteResult.code`
        # existed this side could not state a classification at all.
        authorized = self._authorize_handler_grant(handler_pattern)
        if isinstance(authorized, _DispatchDenied):
            logger.debug(
                "[dispatch:internal] -> status=403 code=permission_denied "
                "(handler grant missing/invalid) for %s",
                handler_pattern,
            )
            return ExecuteResult(
                status=authorized.status,
                error=authorized.message,
                code="permission_denied",
            )
        target_handler_grant, target_handler_grant_hash = authorized

        # §6.1 *No runnable body*, after the handler's grant (the wire's twin).
        no_body = _no_runnable_body_denial(resolved)
        if no_body is not None:
            return ExecuteResult(
                status=no_body.status, error=no_body.message,
                code="unsupported_operation",
            )

        # Check and decrement bounds. The code is the wire ingress's for the
        # same bounds (`_handle_execute`), so the in-process refusal is the
        # same `(status, code)` pair — §3.3 dispatch-surface equivalence. It
        # carried none, and `resume` forwards this refusal to a remote resumer.
        # `-D` Am. 5 §10.3: what this dispatch received, before the decrement.
        received_bounds = bounds.to_dict() if bounds is not None else None
        if bounds is not None:
            bounds = bounds.copy()  # Don't mutate caller's bounds
            if bounds.chain_depth_exceeded:
                return ExecuteResult(
                    status=429, error=_chain_depth_brake_message(bounds.chain_depth),
                    code=CHAIN_DEPTH_BRAKE_CODE,
                )
            if bounds.ttl_exhausted:
                return ExecuteResult(
                    status=400, error=TTL_EXHAUSTED_MESSAGE, code=TTL_EXHAUSTED_CODE,
                )
            if bounds.budget_exhausted:
                return ExecuteResult(
                    status=400, error=BUDGET_EXHAUSTED_MESSAGE, code=BUDGET_EXHAUSTED_CODE,
                )
            bounds.decrement_ttl()

        # Compute local peer identity hash for internal dispatch author tracking
        local_identity_hash: bytes | None = None
        if self.keypair:
            # V7 v7.65 §2: system/peer data = (public_key, key_type) only
            # §4.5a item 1a: floor-pinned via the one constructor.
            from entity_core.protocol.auth import create_identity_entity

            local_identity_hash = create_identity_entity(self.keypair).compute_hash()

        # ⛔ **The child's `caller_capability` is THIS DISPATCH'S AUTHORITY,
        # never the propagated initiator** — core -C Amendment 6 row 64 (§5.2
        # state (b); §6.8 *Propagated caller capability is not a dispatch
        # gate*): *"Every check the serving handler runs at an in-process
        # sub-dispatch is judged under the sub-dispatch's authority: … the
        # dispatching handler's grant, and never the propagated caller
        # capability."* The authority is `caller_capability` here — the
        # explicit capability the dispatching handler supplied
        # (`execute_with_capability(capability_data=…)`: compute's `apply`,
        # continuation `resume`, an advance's stored capability), else its own
        # grant (`ctx.execute`). It is what the scope checks above ran on.
        #
        # ⛔ Until 2026-12-09 the child got `propagated_caller_capability`
        # whenever one was present — and the closure seeds one at every
        # nested dispatch — so a handler whose grant is narrower than its
        # caller sub-dispatched `revoke`, `configure`, `request`, `register`,
        # a tree write's path check, … with its CALLER's authority: the
        # confused deputy §6.8 forbids, and wire-invisible (*"both readings
        # produce a well-formed response"*). Every handler-side check reads
        # `ctx.caller_capability`, so the fix is here, where the child is
        # built, and not at each check (go's lesson, `makeLocalExecute`).
        #
        # The initiator still propagates, unchanged, for ATTRIBUTION only
        # (§6.8: history's `caller_capability`) — `attribution_capability`
        # seeds the child's own dispatcher and its hash rides as
        # `propagated_caller_capability_hash`, which no check reads
        # (`tests/unit/test_row64_no_check_reads_the_propagated_capability.py`).
        #
        # The peer's own act is the ROOT only (-C Am. 7 section 13.1): no
        # initiator and marked `PEER` → the handler the peer dispatched to
        # presents none (§6.8 row 3, no check). Only the peer's own direct
        # call reaches here marked `PEER` — the closure marks every
        # sub-dispatch `REQUEST` — so beneath the root each child is handed
        # its dispatching handler's authority, as any sub-dispatch is.
        attribution_capability = (
            propagated_caller_capability
            if propagated_caller_capability is not None
            else caller_capability
        )
        child_peer_own_act = (
            capability_absent(attribution_capability)
            and origin == DispatchOrigin.PEER
        )
        child_caller_capability: dict[str, Any] = (
            {} if child_peer_own_act else caller_capability
        )
        effective_author_peer_id = (
            propagated_author_peer_id
            if propagated_author_peer_id is not None
            else self.peer_id
        )
        effective_author_identity_hash = (
            propagated_author_identity_hash
            if propagated_author_identity_hash is not None
            else local_identity_hash
        )

        # The child's capability hash and granter frame are its AUTHORITY's
        # (row 64): `minted_under`, a stored authority's chain and a
        # caller-authorized write's `capability` all name what authorized the
        # act. §PR-8: the frame its resource patterns are read in.
        from entity_core.capability.checking import (
            NEVER_MATCH,
            granter_frame_peer_id,
        )
        from entity_core.protocol.entity import Entity as _Entity

        def _token_hash(data: dict[str, Any]) -> bytes | None:
            if capability_absent(data):
                return None
            return _Entity(type="system/capability/token", data=data).compute_hash()

        caller_cap_hash = _token_hash(child_caller_capability)
        caller_cap_granter_frame: str | None = None
        if caller_cap_hash is not None:
            # §PR-8 / A-41: unresolvable means unframeable, and the
            # handler-level path check must then match nothing rather than
            # match our own namespace.
            caller_cap_granter_frame = granter_frame_peer_id(
                child_caller_capability, self.peer_id, self._resolve_identity_entity,
            ) or NEVER_MATCH
        # W6 attribution: the initiator's hash, for history only.
        attribution_cap_hash = _token_hash(attribution_capability)

        # Nested dispatch propagates the effective author + the INITIATOR
        # (attribution) unchanged; the child's own authority is not
        # propagated — its sub-dispatches run under its grant (row 64).
        # V7 §3.3 v7.51: the request envelope's included reaches this handler
        # and propagates to its sub-dispatches (so a downstream continuation's
        # deref_included resolves a bundled entity from the map).
        sub_included = included or {}
        execute_dispatcher = self._make_execute_dispatcher(
            attribution_capability,
            effective_author_peer_id,
            effective_author_identity_hash,
            sub_included,
            reentry=reentry,
            seed_open_connection_only=open_connection_only,
        )

        # Create context for handler with its own grant
        ctx = HandlerContext(
            local_peer_id=self.peer_id,
            remote_peer_id=effective_author_peer_id,
            handler_grant=target_handler_grant,
            serve_bound_grants=_serve_bound_grants(resolved),
            serve_bound_for=self._serve_bound_for,
            handler_pattern_for=self._handler_pattern_for,
            constraint_keys_for=self._declared_constraint_keys,
            # -C Amendment 6 row 64: the sub-dispatch's authority, never the
            # propagated initiator (see `child_caller_capability` above).
            caller_capability=child_caller_capability,
            # Attribution only (§6.8): history's `caller_capability`.
            propagated_caller_capability_hash=attribution_cap_hash,
            # Core -C Amendment 1: carried from the dispatching context, never
            # inferred from the capability above being empty.
            origin=origin,
            emit_pathway=self.emit_pathway,
            bounds=bounds,
            received_bounds=received_bounds,
            chain_id=chain_id,
            parent_chain_id=bounds.parent_chain_id if bounds else None,
            resource_targets=resource_targets,
            handler_pattern=handler_pattern,
            # STANDING-MODEL §3: the explicit reactive-trigger marker, sourced
            # per-dispatch from the caller (the inbox/subscription delivery
            # route sets it True on the advance it initiates). NOT inherited —
            # a fresh child context is built per sub-dispatch and defaults
            # False, so the marker tags only the one advance the delivery
            # mechanism initiated, never the continuation's onward dispatches.
            reactive_trigger=reactive_trigger,
            # SDK open-only S1: inherited, unlike the marker above.
            open_connection_only=open_connection_only,
            caller_capability_hash=caller_cap_hash,
            caller_capability_granter_peer_id=caller_cap_granter_frame,  # V7 §PR-8
            remote_identity_hash=effective_author_identity_hash,
            author_identity_hash=effective_author_identity_hash,
            handler_grant_hash=target_handler_grant_hash,
            _execute_dispatcher=execute_dispatcher,
            keypair=self.keypair,
            included=sub_included,
            # A marked context's terminal hop dials nothing (SDK open-only S1).
            relay_send=(
                functools.partial(self._relay_deliver_inner, open_connection_only=True)
                if open_connection_only else self._relay_deliver_inner
            ),
            admit_carried=self._admit_carried,  # EXTENSION-INBOX §3.2a step 5
            # A sub-dispatch of a wire request answers on the same connection.
            active_hash_format=(
                reentry.active_hash_format if reentry is not None else None
            ),
        )

        try:
            result = await handler(path, operation, params or {}, ctx)
            status = result.pop("status", 200)
            if status >= 400:
                error_info = result.get("error", "")
                logger.debug("[dispatch:internal] -> status=%d error=%s", status, error_info[:100] if error_info else "none")
            else:
                logger.debug("[dispatch:internal] -> status=%d", status)
            # The result is carried unchanged across every dispatch surface
            # (V7 §3.3). A multi-entity result is a system/envelope whose own
            # data.included holds the bundle, so it rides inside `result` —
            # no out-of-band channel needed for surface-equivalence.
            # v3.6 F4-cycle: thread envelope_included through internal
            # dispatch so in-process consumers (compute expressions,
            # continuations) can resolve hash refs the result body
            # points at — same shape the wire path receives via the
            # outer envelope drain.
            # ⭐ **`SA-PY-34` CLOSED HERE: the §3.3 `code` now crosses the
            # in-process surface.**
            #
            # This read `error=result.get("error")` and set no `code` at
            # all — and a handler's refusal is
            # `{"status", "result": {"type": "system/protocol/error",
            # "data": {"code", "message"}}}`, so **both the code and the
            # message live INSIDE `result`.** `result.get("error")` is a
            # top-level key almost no handler writes, so `error` read
            # `None` and `code` was never populated.
            #
            # ⛔ **What that cost, measured by go's F128 row:** the `*`
            # storage handler forwards an upstream refusal as
            # `{"error": result.error}` — which became `{"error": None}`,
            # **a 404 with no code and no message.** §3.3 requires a code
            # on every error, and the row reported exactly that:
            # *"answered 404/<no-code-field; raw=map[error:<nil>]>"*. The
            # control failed, so the admission-order assertion it guarded
            # could not even run — **a dropped field made an unrelated
            # ordering row unmeasurable.**
            #
            # ⚠ `ExecuteResult.code` was added for arch's `2026-10-01-d`
            # §4.3 and was *"given a code as the rows that need it arrive"*.
            # This is the choke point every internal dispatch passes
            # through, so filling it here is what makes that additive field
            # actually carry — rather than 13 call sites each remembering.
            error_entity = result.get("result")
            error_data = (
                error_entity.get("data")
                if isinstance(error_entity, dict)
                and error_entity.get("type") == "system/protocol/error"
                else None
            )
            carried_code = result.get("code")
            carried_error = result.get("error")
            if isinstance(error_data, dict):
                carried_code = carried_code or error_data.get("code")
                carried_error = carried_error or error_data.get("message")
            return ExecuteResult(
                status=status,
                result=error_entity,
                envelope_included=result.get("envelope_included"),
                error=carried_error,
                code=carried_code,
            )
        except Exception as e:
            from entity_core.storage.errors import StorageError

            logger.exception("[dispatch:internal] handler error: %s", e)
            if isinstance(e, StorageError):
                # The wire twin's code (§3.3's `500` row), so a store failure
                # reads as one in process too, not as an uncoded `500`.
                return ExecuteResult(status=e.status, error=str(e), code=e.code)
            return ExecuteResult(
                status=500,
                error=str(e),
            )
