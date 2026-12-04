"""Connect protocol handler.

Connect uses EXECUTE messages for the handshake:
1. Initiator -> EXECUTE(uri="system/protocol/connect", op="hello", params={...})
2. Responder -> EXECUTE_RESPONSE with hello data
3. Initiator -> EXECUTE(uri="system/protocol/connect", op="authenticate", params={...})
4. Responder -> EXECUTE_RESPONSE with capability grant

Architecture:
- Refless architecture: signature found via target-matching
- Token in data, not refs
- nonce and public_key are primitive/bytes on wire
- Signatures sign full hash bytes (algorithm + digest)

Connect is special-cased in dispatch (per spec), not a normal handler.
"""

from __future__ import annotations

import hashlib
import logging
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from entity_core.capability.grant import (
    Grant,
    create_capability_token,
)
from entity_core.crypto.identity import Keypair
from entity_core.crypto.signing import (
    verify_for_key_type,
)
from entity_core.primitives import Uint
from entity_core.protocol.auth import (
    create_identity_entity,
    create_peer_entity,
    create_signature_entity,
)
from entity_core.protocol.entity import Entity
from entity_core.protocol.entity import Entity as _Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import Execute, ExecuteResponse
from entity_core.utils.ecf import (
    ALG_ECFV1_SHA256,
    DEFAULT_ADVERTISED_KEY_TYPES,
    SUPPORTED_CONTENT_HASH_FORMATS,
    Hash,
    default_advertised_hash_formats,
    hash_equals,
    hash_format_name,
    negotiate_active_hash_format,
    normalize_hash,
)
from entity_core.utils.ecf import ecf_encode as _ecf_encode

logger = logging.getLogger(__name__)

CONNECT_URI = "system/protocol/connect"

#: The connect-URI operations **this responder implements**, in any state.
#:
#: V7 §4.7 (0.8.2.4) splits what used to be one row on exactly this predicate:
#: *"an operation the responder implements, arriving in a forbidden state,
#: emits **409 `connection_sequence_error`**; an operation it does not
#: implement emits **400 `invalid_request`**"* — and the unknown-operation row
#: says **"in any state"**, so membership here, not the connection's phase, is
#: what picks the row. §4.6 step 1 / §4.7 row 6 carve the pre-hello
#: ``authenticate`` out of the 409 side and pin it to ``401 invalid_nonce``;
#: that carve-out lives at the raise in :func:`handle_connect_authenticate`,
#: not here, because it is a rule about one input rather than about the set.
#:
#: **This is a set, not a chain of ``==`` comparisons, because the two wire
#: boundaries were classifying by different means.** ``ping`` is served
#: post-connect in ``_handle_execute`` and was unnamed in ``_handle_connect``,
#: so a pre-hello ping fell through to the unknown-operation arm and answered
#: ``400 invalid_request`` — the row for an operation this peer *does*
#: implement (`entity-core-go`'s ``connect_ping_before_hello``, routed
#: 2026-09-02; go had the same defect wearing a different costume, ``403
#: connection_required``, a code in no spec). The next operation added to the
#: connect surface is classified by adding it here, once.
#:
#: ⭐ **`renew` (S-6) is the operation that proved the sentence above.** It is
#: served post-connect, like `ping`, and adding it here is the whole of its
#: state handling: the pre-connect boundary's fall-through on this set gives
#: it *"on an established session only (before: **409
#: `connection_sequence_error`**)"* with no new branch, and the established
#: boundary stops answering `501` for it.
IMPLEMENTED_CONNECT_OPERATIONS = frozenset(
    {"hello", "authenticate", "ping", "renew"},
)

#: V7 §8.4 *Protocol Version* — the wire identifier advertised in a hello's
#: ``protocols`` and echoed by the responder. §4.5 negotiates it as
#: *"Intersection, must be non-empty"*, so it is the one hello field whose
#: **string** is the contract rather than its meaning.
#:
#: **This peer advertised ``entity-core/7.0`` until 2026-09-01, and nothing
#: could see it.** The spec's own §8.4 and §4.4 hello example, `entity-core-go`
#: and `entity-core-rust` all say ``entity-core/1.0``; the "7" was almost
#: certainly read off the specification's *title* (``ENTITY-CORE-PROTOCOL-V7``,
#: §-cited as v7.69 throughout) — which is the same conflation this repo's own
#: `AGENTS.md` versioning section exists to refuse, arriving on the wire
#: instead of on a package. **A document's version and the identifier it pins
#: are two numbers, and one of them is a string a peer compares byte for byte.**
#:
#: It survived because §4.5's *"must be non-empty"* had no implementer: the
#: field was carried on every hello in the cohort and read by nobody, and a
#: dead field cannot diverge observably. Measured the day the first seat
#: implemented the check — a py initiator against an `entity-core-go` peer at
#: `7262f17` gets `400 incompatible_protocol`, i.e. the cohort partitions along
#: this constant.
#:
#: **One home, deliberately.** The value was four literals (both hellos, the
#: `system/peer` advertisement, a CLI help string) and the cost of a fifth is a
#: peer that negotiates one string and advertises another.
PROTOCOL_VERSION = "entity-core/1.0"

#: What we advertise. A list because §4.5 negotiates a set; one element because
#: one version exists. A second entry here is a wire commitment, not a default.
ADVERTISED_PROTOCOLS = [PROTOCOL_VERSION]

# Use shared normalize_hash from ecf module
_normalize_hash = normalize_hash


@dataclass
class ConnectState:
    """State tracking for the connect handshake.

    Attributes:
        phase: Current phase - "awaiting_hello", "awaiting_authenticate", or "complete".
        our_nonce: The nonce we sent in our hello (for verifying their signature).
        their_nonce: The nonce they sent in their hello.
        remote_peer_id: Remote peer's ID from their hello.
        remote_public_key_bytes: Remote peer's public key bytes (set after authenticate).
    """

    phase: str = "awaiting_hello"
    our_nonce: bytes = b""
    their_nonce: bytes = b""
    remote_peer_id: str = ""
    remote_public_key_bytes: bytes = b""
    # V7 v7.69 §4.5/§4.5a — the connection's negotiated active
    # content_hash_format, computed at hello time (responder side) and read at
    # authenticate time so every entity authored for this connection (cap mint,
    # cap signature, our identity/authenticate) uses one format. Defaults to
    # SHA-256 (the §4.5 floor) until hello negotiation overwrites it.
    active_hash_format: int = ALG_ECFV1_SHA256

    @property
    def is_complete(self) -> bool:
        """Whether connect has completed."""
        return self.phase == "complete"


class ConnectError(Exception):
    """Connect handshake failed.

    ``code`` is the V7 §4.7 wire response code (defaults to
    ``"invalid_request"``, §3.3's declared generic 400 and the code
    0.8.2.4 names for a malformed connect request); call sites set it
    to a more specific value (e.g. ``"unsupported_key_type"``) so the
    wire-boundary handler in ``peer.py`` emits the canonical error code
    rather than collapsing every connect failure to the generic one.
    The default was ``"bad_request"`` — a synonym no spec code set
    contains — until 2026-09-02; see ``ExecuteResponse.bad_request``.

    **Both directions carry the code.** Responder-side that was fixed once
    already (the cohort sweep caught Python answering a generic
    ``bad_request`` for an unallocated key type). Dialer-side it was still
    collapsing: ``Connection.connect`` / ``HttpConnection.connect`` folded a
    refusal into a message string and dropped the remote's ``code`` and
    ``status`` entirely, so a check of a pinned handshake-refusal row could
    only ever assert that *something* was raised. Same defect class as
    core-go's R-7 extractor, on the other side of the same seam — which is
    why the audit had to reach past the checks to the layer beneath them.
    ``status`` is the §4.7 wire status of the refusal, and it reads the same
    way from both seats: dialer-side it is what the remote answered, ``None``
    when the failure was purely local (nothing was refused, so there is
    nothing to carry); responder-side it is what the wire boundary in
    ``peer.py`` will answer, ``None`` meaning §4.7's 400 default. It exists on
    the responder side because §4.7's table is a list of ``(failure, code,
    status)`` triples and three of its ten rows are 401 — a boundary that
    carried the code and hardcoded the status could only ever emit two thirds
    of a row (FM-1).
    """

    def __init__(
        self, message: str, *, code: str = "invalid_request", status: int | None = None
    ) -> None:
        super().__init__(message)
        self.code = code
        self.status = status


class DiscoveryDialRefusedError(ConnectError):
    """A discovery dial's decision refused the `peer_id` it received.

    S-2 (rev 6 #6): *"a refusal ends the session with no frame."* It is a
    `ConnectError` so every existing caller's handling still applies, and a
    **distinct type** because it is the one connect failure that is not a
    failure at all — the caller's own policy declined an identity, and a
    caller doing trust-on-first-use needs to tell that apart from a handshake
    that went wrong. ``peer_id`` is carried so the caller can offer it (SSH's
    fingerprint prompt is the shape).
    """

    def __init__(self, peer_id: str) -> None:
        super().__init__(
            f"discovery dial: the caller's decision refused the responder's "
            f"`peer_id` {peer_id!r}; the session ends with no frame (S-2)",
        )
        self.peer_id = peer_id


#: §3.8's `system/protocol/connect/hello` members declared **without**
#: ``optional: true`` — `peer_id`, `nonce`, `protocols`, `timestamp`.
#: `hash_formats`, `key_types`, `compression` and `encryption` all carry
#: ``optional: true`` and are therefore absent-legal.
#:
#: One home for the membership question, because 0.8.3.24 makes **both legs**
#: of the handshake check it and two hand-rolled lists would drift. §3.8 binds
#: each leg: *"both legs of `hello` are `hello` entities and §3.8 binds
#: each."*
HELLO_REQUIRED_MEMBERS = ("peer_id", "nonce", "protocols", "timestamp")


def hello_membership_defect(hello_data: dict) -> str | None:
    """The §3.8 declaration a `hello` entity's data fails, or ``None``.

    Membership and declared type, for the four non-optional members. Used by
    the **initiator** on the response leg (P-4, 0.8.3.24); the responder's own
    step-4 arms carry §4.7's ordering and their own codes, and
    :data:`HELLO_REQUIRED_MEMBERS` is what keeps the two from disagreeing about
    *which* members are required.

    .. rubric:: ⚠ `bool` is an `int` in Python and is not a `primitive/uint`

    The same hazard the responder's `timestamp` arm names: the obvious
    predicate is wrong on exactly one input, and `True` is not an unsigned
    integer on any other peer's reading of the wire.
    """
    if not isinstance(hello_data, dict):
        return "hello result carries no `data` map"
    for member in HELLO_REQUIRED_MEMBERS:
        if member not in hello_data:
            return f"`{member}` is absent and §3.8 declares it required"
    if not hello_data["peer_id"]:
        return "`peer_id` is empty"
    if not hello_data["nonce"]:
        return "`nonce` is empty"
    protocols = hello_data["protocols"]
    if not isinstance(protocols, list) or not protocols:
        # §4.5: *"a hello carrying no `protocols` field, or an empty one"* is
        # one input, and the responder refuses it as structure.
        return "`protocols` must be a non-empty array (§4.5)"
    timestamp = hello_data["timestamp"]
    if isinstance(timestamp, bool) or not isinstance(timestamp, int) or timestamp < 0:
        return (
            "`timestamp` must be an unsigned integer, got "
            f"{type(timestamp).__name__} {timestamp!r}"
        )
    return None


def connect_refusal(prefix: str, response: ExecuteResponse) -> ConnectError:
    """Build a ``ConnectError`` from a remote's non-200 handshake response,
    preserving what the remote actually said.

    The dialer-side extractor. Both transports route their refusals through
    here so neither can quietly go back to collapsing the answer into prose:
    the remote's ``code`` and ``status`` land on the exception AND in its
    message, so an assertion can reach either.
    """
    # The fallback is deliberately NOT a wire code. This value reports what the
    # *remote* said, so filling an absent `code` with a plausible one (the
    # generic `invalid_request`, say) would have this extractor fabricate a
    # claim about a peer that made none — and a non-conformant peer answering a
    # coded status with no code is exactly the case worth being able to see.
    # It was `"bad_request"`, which read as a code and is not one.
    code = ""
    message = ""
    if isinstance(response.result, dict):
        data = response.result.get("data")
        body = data if isinstance(data, dict) else response.result
        raw_code = body.get("code")
        if isinstance(raw_code, str) and raw_code:
            code = raw_code
        message = body.get("message", body.get("error", "")) or ""
    return ConnectError(
        f"{prefix} (status {int(response.status)} {code}): {message}",
        code=code,
        status=int(response.status),
    )


def handle_connect_hello(
    state: ConnectState,
    params: dict[str, Any],
    local_keypair: Keypair,
    request_id: str = "",
) -> tuple[ConnectState, ExecuteResponse]:
    """Handle a connect hello from the remote peer (responder side).

    Validates the hello params, stores state, and returns an EXECUTE_RESPONSE
    with our hello data in the result.

    Connect uses request-response pattern throughout.
    Hello EXECUTE receives EXECUTE_RESPONSE with hello data as result.

    Args:
        state: Current connect state.
        params: Hello params from the remote peer.
        local_keypair: Our keypair.
        request_id: Request ID from the incoming EXECUTE.

    Returns:
        Tuple of (updated state, EXECUTE_RESPONSE with hello data).

    Raises:
        ConnectError: If state is invalid for receiving a hello.
    """
    logger.debug("[connect] op=hello phase=%s", state.phase)

    if state.phase != "awaiting_hello":
        # §4.7 row 10 — "Out-of-order operation — e.g. a second `hello` after
        # `hello_done`" is `connection_sequence_error`. A second hello on an
        # ESTABLISHED connection is row 9 instead and never reaches here: the
        # wire boundary answers `409 connection_already_established` first. So
        # the only phase arriving here is a re-hello mid-handshake, which is
        # row 10's own example.
        #
        # arch ruled 2026-09-01 (FM-2 Edit D) that this — a valid operation
        # arriving in a state that forbids it — is a STATE CONFLICT and takes
        # **409**, not the landed table's 400. Row 9's precedent is the
        # derivation: `connection_already_established` is already 409 for the
        # same class, and §4.6's Hardening block presumes 409 is what a state
        # conflict gets when it rules that a 409 *under-signals a replay*. The
        # unknown-operation half of row 10 is the opposite case — nothing is out
        # of order there — and stays 400, in `peer/peer.py`.
        #
        # Landed ahead of the FM-2 fold, matching `entity-core-go` (which has
        # emitted 409 here all along) and `entity-core-rust`. The code half was
        # never contested; `bad_request`, which this raise carried before G-28,
        # is in no §4.7 row at all.
        raise ConnectError(
            f"connection_sequence_error: unexpected hello in phase {state.phase}",
            code="connection_sequence_error",
            status=409,
        )

    # ------------------------------------------------------------------
    # §4.7 refusal order step 4 — STRUCTURE. `400 invalid_request`.
    #
    # The order below is §4.7's and it is a `[MUST]` (0.8.3.5, made total at
    # 0.8.3.10 and 0.8.3.14): pre-admission · operation · state · **structure**
    # · `protocols` · `hash_formats` · key types. An input failing more than
    # one row is refused by the FIRST, "the order in which the responder can
    # know each fact".
    #
    # ⚠ **The key-type gate used to sit HERE, above `protocols`, and that was
    # the defect 0.8.3.10 names.** The reasoning that put it here was §4.5's
    # "canonical earliest reject point for an unsupported `key_type`", which
    # is true about *which surface* (hello, not authenticate) and says nothing
    # about *which step*. §4.7 now settles the step and the whole cohort moves
    # together: every hello field except the three structural ones is "defined
    # by the protocol version, so it is evaluated only once a version is
    # shared". A peer that answers `unsupported_key_type` to a caller it
    # shares no protocol version with has told it about a vocabulary neither
    # of them agreed to use.
    # ------------------------------------------------------------------
    params_data = params.get("data", {})
    remote_peer_id = params_data.get("peer_id", "")
    their_nonce = params_data.get("nonce", b"")

    if not remote_peer_id:
        raise ConnectError("Missing peer_id in hello")
    if not their_nonce:
        raise ConnectError("Missing nonce in hello")
    # The membership half of the step, shared with the INITIATOR's P-4 check
    # (0.8.3.24). The arms below carry §4.7's ordering and their own messages;
    # this one exists so that *which members are required* has a single home
    # and the two legs cannot drift on it. See `hello_membership_defect`.

    # Step 4 — `timestamp` absent or not an unsigned integer is STRUCTURE
    # (§4.7 step 4, 0.8.3.22). `ConnectHello` has declared it a required
    # `Uint` since the type was written, with the genuinely optional members
    # carrying `= None` beside it — so §3.8's declaration was already right
    # and only the check was missing. **That is the shape 0.8.3.22 widens the
    # step for**: *"§3.8's declarations define membership and the members
    # named here are illustrative; the connect handler owes this step at every
    # §2.11 level."*
    #
    # ⛔ The pre-state was `params_data.get("timestamp", 0)` — a **default**,
    # on a required field. An absent `timestamp` became `0` and the hello was
    # answered `200`, so a sender that omitted a MUST field learned nothing
    # and the next peer it spoke to might refuse it. A default is the
    # strictly worse half of the two ways to be wrong about a required field:
    # refusing it loudly is visible, substituting a value is not.
    if "timestamp" not in params_data:
        raise ConnectError(
            "Missing timestamp in hello — §3.8 declares it required and "
            "§4.7 step 4 refuses its absence as structure (0.8.3.22)",
            code="invalid_request",
        )
    timestamp = params_data["timestamp"]
    # `bool` is an `int` subclass in Python, and `True` is not a `primitive/uint`
    # on any other peer's reading of the wire. Excluding it here rather than
    # trusting `isinstance(x, int)` is the same class of hazard as the two
    # `CBORTag` spellings: the obvious predicate is wrong on exactly one input.
    if isinstance(timestamp, bool) or not isinstance(timestamp, int) or timestamp < 0:
        raise ConnectError(
            f"hello `timestamp` must be an unsigned integer, got "
            f"{type(timestamp).__name__} {timestamp!r} (§4.7 step 4, 0.8.3.22)",
            code="invalid_request",
        )

    # ⚠ **And that is the END of what this responder may do with the value.**
    # §4.6 (0.8.3.22): *"its value is informational: a responder MUST NOT
    # refuse a `hello` for its value, including for clock skew, and it is not
    # an anti-replay input."* So there is deliberately no bound, no skew
    # window and no monotonicity check here, and `timestamp` is read for the
    # type gate above and then never consulted in a refusal decision. The
    # anti-replay mechanism is §4.6's single-use nonce, which is a different
    # field with a different lifetime. A skew check here would make two
    # correctly-configured peers unable to connect across a clock difference
    # neither of them can observe, which is why the MUST runs this direction.

    # Step 4 — "a `peer_id` that does not decode as a peer-id" is STRUCTURE
    # (0.8.3.14), and 0.8.3.16 draws the line the other side of it: an
    # undecodable peer_id is `400 invalid_request`; one that decodes to a
    # value the version does not allocate is step 7's `unsupported_key_type`.
    #
    # This arm previously did not exist. An undecodable hello peer_id was
    # waved through with `_hello_key_type = None` on the reasoning that it is
    # §4.6 step 3's identity binding — but step 3 is an **`authenticate`**
    # step, so on a connection that never sent one the refusal simply never
    # happened, and the hello was answered `200` with an unreadable peer-id
    # recorded as the connection's remote identity.
    from entity_core.crypto.identity import (
        UnsupportedKeyTypeError,
    )
    from entity_core.crypto.identity import (
        decode_peer_id as _decode_peer_id_hello,
    )
    from entity_core.crypto.identity import (
        in_declared_form as _in_declared_form_hello,
    )
    from entity_core.crypto.identity import (
        validate_supported_hash_type as _validate_hash_type_hello,
    )
    from entity_core.crypto.identity import (
        validate_supported_key_type as _validate_key_type_hello,
    )

    try:
        _hello_key_type, _hello_hash_type, _hello_digest = _decode_peer_id_hello(
            remote_peer_id,
        )
    except Exception as exc:
        raise ConnectError(
            f"peer_id {remote_peer_id!r} does not decode as a peer-id: {exc} "
            "(§4.7 refusal order step 4 — structure)",
            code="invalid_request",
        ) from exc

    # Step 4 — "a `hello` authored under a supported format other than the
    # floor" is `400 invalid_request` (§4.5a, 0.8.3.14). There is no active
    # format yet, so **both legs of `hello` are authored at the floor
    # (`0x00`)** and the value every party must read first is pinned, exactly
    # as §4.5a item 1a pins the identity entity. A hello in a format the
    # responder does NOT support is a different row — step 1's
    # `unsupported_content_hash_format` — and is refused pre-admission, so it
    # is not reached here.
    _hello_hash = params.get("content_hash")
    if isinstance(_hello_hash, (bytes, bytearray)) and len(_hello_hash) >= 1:
        _hello_format = _hello_hash[0]
        if (
            _hello_format in SUPPORTED_CONTENT_HASH_FORMATS
            and _hello_format != ALG_ECFV1_SHA256
        ):
            raise ConnectError(
                f"hello is authored under content_hash_format "
                f"{_hello_format:#x} ({hash_format_name(_hello_format)}); both "
                "legs of hello MUST be authored at the floor 0x00 "
                "(§4.5a, §4.7 step 4)",
                code="invalid_request",
            )

    # V7 §4.5 — `protocols` is "Intersection, must be non-empty"; §4.7 row 1
    # pins the refusal as `400 incompatible_protocol`. Both halves are LANDED
    # text (§4.5's negotiation table, §4.7's row), which is why this lands now
    # rather than with the rest of FM-2: arch's ruling records that the row
    # "needs no spec change — it needs the check §4.5 already requires", and
    # FM-2's Edit B leaves the row itself untouched. Nothing here is downstream
    # of the draft.
    #
    # **The absent case is RULED, and it went the other way from what we
    # shipped (0.8.2.4, §4.5 + §4.7; SA-PY-31 closed).** We shipped reading 1 —
    # an omitted or empty list is UNCONSTRAINED — matching `entity-core-go`,
    # and filed the gap rather than settling it, because on this surface a
    # divergence is a *refused connection* and two seats declining to widen it
    # is not the same as agreement.
    #
    # §4.5 now carries the arm in normative text: `protocols` is Required with
    # **no default**, so unlike `hash_formats` and `key_types` there is no floor
    # to fall back to, and "a hello carrying no `protocols` field, or an empty
    # list, MUST be rejected with `400 invalid_request`". §4.7's row 1 was
    # narrowed in the same fold to a **non-empty** disjoint set.
    #
    # Our filing's own argument is what carried it and it is worth keeping,
    # because it is the half a reader can re-derive: `incompatible_protocol`
    # says *"we compared and share nothing"*, which cannot be said to a caller
    # that named no version — the remedies differ (send the field vs. change the
    # version) and §4.7 exists so the code selects the remedy. That is arch's
    # row-10 split applied one row up. What the filing got wrong was the
    # *fallback*: we reasoned from the two ground-up seats and reading 1 was
    # never the cohort position — keystone's `csharp` and `typescript` peers
    # already required the field and passed conformance, so reading 1 would have
    # made 46 generated peers non-conformant.
    #
    # Ordered with the rest of STRUCTURE (step 4) and BEFORE the intersection
    # (step 5), matching `entity-core-go`: the empty set is refused as
    # malformed before anything tries to compare it, so
    # `incompatible_protocol` can only ever be answered about a comparison
    # that actually happened.
    #
    # Absent and empty are ONE input here by ruling ("no `protocols` field, or
    # an empty list") — the `or []` fold that used to be a silent second ruling
    # is now the ruled shape. Both arms keep their own row in the tests.
    initiator_protocols = params_data.get("protocols") or []
    if not initiator_protocols:
        raise ConnectError(
            "protocols is required and MUST be non-empty (§4.5): a hello that "
            "names no protocol version is a malformed request, not a version "
            "incompatibility",
            code="invalid_request",
        )
    if not (set(initiator_protocols) & set(ADVERTISED_PROTOCOLS)):
        raise ConnectError(
            f"no common protocol version: initiator {initiator_protocols}, "
            f"responder {ADVERTISED_PROTOCOLS}",
            code="incompatible_protocol",
        )

    # V7 v7.69 §4.5 — negotiate the connection's active content_hash_format and
    # check key_type mutual verifiability. Absent fields take the §4.5 floor
    # defaults (initiator that predates v7.69 advertises nothing → SHA-256 /
    # Ed25519). Our advertised sets derive from this peer's default format
    # (a SHA-384 peer advertises ["ecfv1-sha384","ecfv1-sha256"]).
    initiator_hash_formats = params_data.get("hash_formats") or ["ecfv1-sha256"]
    initiator_key_types = params_data.get("key_types") or ["ed25519"]
    our_hash_formats = default_advertised_hash_formats()
    our_key_types = DEFAULT_ADVERTISED_KEY_TYPES

    # Single active value (§4.5): first match in the INITIATOR's order.
    active_format = negotiate_active_hash_format(initiator_hash_formats, our_hash_formats)
    if active_format is None:
        raise ConnectError(
            f"no common hash format: initiator {initiator_hash_formats}, "
            f"responder {our_hash_formats}",
            code="incompatible_hash_format",
        )

    # ------------------------------------------------------------------
    # §4.7 refusal order step 7 — KEY TYPES. `400 unsupported_key_type`.
    #
    # The step covers two inputs and §4.7 gives them one row: *"the key type
    # the hello's `peer_id` encodes, and the `key_types` accept-set (§4.5
    # mutual verifiability)"*. Both land here, last, because a value the
    # protocol version does not allocate is only meaningful once a version is
    # shared (step 5) and a hash format is agreed (step 6).
    #
    # Steps 6 and 7 are ORDERED although neither depends on the other
    # (0.8.3.10) — leaving them free lets one conformant responder answer
    # `incompatible_hash_format` and another `unsupported_key_type` to the
    # same hello, which is the cross-peer divergence §4.6's step order exists
    # to prevent, in a table clients key error handling off.
    # ------------------------------------------------------------------

    # The key type the `peer_id` encodes. §4.5 names hello "the canonical
    # earliest reject point for an unsupported `key_type`" — that is about
    # the surface, and this is its step on that surface.
    try:
        _validate_key_type_hello(_hello_key_type)
    except UnsupportedKeyTypeError as exc:
        raise ConnectError(str(exc), code="unsupported_key_type") from exc

    # 0.8.3.16 — and the peer_id's OTHER code, which had no gate at all. A
    # `peer_id`'s code is its `key_type` **and** its `hash_type`, §1.5
    # allocates `0x00` and `0x01` and nothing else, and an unallocated or
    # unimplemented one is this row rather than `400 invalid_request`: it
    # decoded fine, it just names something the version does not define.
    try:
        _validate_hash_type_hello(_hello_hash_type, _hello_key_type)
    except UnsupportedKeyTypeError as exc:
        raise ConnectError(str(exc), code="unsupported_key_type") from exc

    # ⛔ **X-6 (proposal POST-0.8.3.24, C-16) — and the DIGEST LENGTH, which
    # had no gate at any peer-id field. This peer COMPLETED the handshake on
    # `Base58(varint(0x01) ‖ varint(0x00) ‖ 33 B)`.**
    #
    # The two checks above ask *which codes*; §1.5's form is codes **and**
    # length — *"a digest of any other length names no key"* (0.8.3.24,
    # `in_declared_form`). `0.8.3.24` landed that predicate and wired it into
    # the §5.4 path guard and `is_canonical_peer_id`; the handshake, where a
    # `peer_id` is most literally *"presented"*, kept the two code checks it
    # already had. A rule added to the predicate does not reach a call site
    # that never called the predicate.
    #
    # Why it is step 7 and `unsupported_key_type`, not step 4: the value
    # **decodes** (§7.4's decode is form-agnostic by design), so it is not
    # structure. X-6: *"a value that decodes in a form §1.5 does not admit,
    # including a wrong digest length, is step 7."* `entity-core-go` had the
    # same defect and fixed it this round (`766d51c`); keystone's five answer
    # `invalid_request`.
    #
    # ⚠ What it cost here is worse than a code: a 33-byte "Ed25519 identity"
    # digest is not a public key, so the connection recorded a remote
    # identity that names no peer, and every later byte-equality comparison
    # against it — `peers` scopes, grant targets, the §4.6 step 3 binding —
    # was being made against a string §1.5 says is not a peer-id.
    if not _in_declared_form_hello(
        _hello_key_type, _hello_hash_type, _hello_digest,
    ):
        raise ConnectError(
            f"hello `peer_id` {remote_peer_id!r} decodes with a "
            f"{len(_hello_digest)}-byte digest; §1.5's declared form for "
            f"key_type {_hello_key_type:#04x} fixes the length, and a digest "
            "of any other length names no key (§4.7 step 7, X-6)",
            code="unsupported_key_type",
        )

    # Accept-set (§4.5): key_type is identity-bound — our own key_type MUST be
    # in the initiator's advertised verify-set (mutual verifiability). The
    # symmetric direction (initiator's key_type in ours) is structurally
    # satisfied because we advertise the full accept-set; a custom-set
    # initiator omitting an allocated key_type lands on the authenticate-side
    # reject (§4.6).
    if local_keypair.key_type not in initiator_key_types:
        raise ConnectError(
            f"key_type {local_keypair.key_type!r} not in initiator verify-set "
            f"{initiator_key_types}",
            code="unsupported_key_type",
        )

    # Generate our nonce (32 random bytes)
    our_nonce = secrets.token_bytes(32)
    now_ms = int(time.time() * 1000)

    # Update state
    state.remote_peer_id = remote_peer_id
    state.their_nonce = their_nonce
    state.our_nonce = our_nonce
    state.active_hash_format = active_format
    state.phase = "awaiting_authenticate"

    # Create hello entity as result — advertise our negotiation sets so the
    # initiator computes the same active format and authors its authenticate
    # under it.
    #
    # **Authored at the FLOOR, explicitly** (§4.5a, §4.7; 0.8.3.14): *"both
    # legs of `hello` are authored under the floor, ECFv1-SHA-256 (`0x00`)"*
    # — there is no active format yet, so the value every party must read
    # first is pinned. This was the process-global default, which is the same
    # byte on a floor peer and a different one the moment a deployment sets
    # its default to SHA-384: that peer's own hello is then the input its
    # counterpart refuses `400 invalid_request` at step 4, and it is
    # unreachable from any test whose peers share a default.
    hello_entity = Entity(
        type="system/protocol/connect/hello",
        data={
            "peer_id": local_keypair.peer_id,
            "nonce": our_nonce,
            "protocols": ADVERTISED_PROTOCOLS,
            "timestamp": Uint(now_ms),
            "hash_formats": our_hash_formats,
            "key_types": our_key_types,
        },
        hash_algorithm=ALG_ECFV1_SHA256,
    )

    # Hello receives EXECUTE_RESPONSE with hello data as result
    hello_response = ExecuteResponse(
        request_id=request_id,
        status=Uint(200),
        result=hello_entity.to_dict(),
    )

    return state, hello_response


def _grants_fingerprint(grants: list[Grant]) -> bytes:
    """Deterministic SHA256 over ECF-encoded grant dicts.

    Used as a cache key for granter idempotency (R3a) — same `(grantee_peer_id,
    grants)` tuple → same minted token (rather than fresh `created_at: now()`
    each handshake). The fingerprint covers the full grant shape so a re-grant
    with widened/narrowed scope does NOT hit the cache and hand out a stale
    cap.
    """
    payload = [g.to_dict() for g in grants]
    return hashlib.sha256(_ecf_encode(payload)).digest()


#: This peer's declared lifetime for a capability the handshake or
#: `connect:renew` mints **for a key no policy entry names** (S-7, rev 9;
#: scoped rev 10). **Declared and finite is the MUST; the value is local
#: policy** — S-0 is explicit that *"the values of bounds are the
#: operator's"*. 24 hours matches go's default, which costs nothing and means
#: a cross-impl run does not have to reason about two horizons.
#:
#: ⚠ **It is the stranger's lifetime, not every caller's.** A key an
#: exact-match policy entry names takes that entry's ``ttl_ms``, and none
#: when the entry sets none — see
#: :func:`entity_core.capability.record_lifetime.handshake_lifetime_ms`,
#: which is what the peer passes as ``expires_in_ms``. Revision 9 applied
#: this value unconditionally and thereby expired the operator's own remote
#: authority.
DEFAULT_HANDSHAKE_TTL_MS = 24 * 60 * 60 * 1000


def _handshake_token_is_reusable(
    capability: _Entity,
    now_ms: int,
    hash_is_revoked: Callable[[bytes], bool] | None,
    expires_in_ms: int | None,
) -> bool:
    """R3a's reuse, with revision 9's three guards (go's R9-3) and rev 10's.

    Reuse is an optimisation — it saves a mint and keeps one token per
    (grantee, grants) — so **every guard fails toward minting fresh**, which
    is always correct and never less authority than the caller asked for.

    ⚠ **``expires_in_ms`` is not defaulted, on purpose.** A guard with a
    default is a guard a new call site switches off by saying nothing, and
    this one decides whether a token whose lifetime no longer matches policy
    is handed back.

    ``expires_in_ms`` is the lifetime **policy gives this key now**
    (:func:`entity_core.capability.record_lifetime.handshake_lifetime_ms`),
    and guard 0 is rev 10's: a token may only be reused while its lifetime
    still agrees with it. Without that, changing a policy entry's ``ttl_ms``
    — or adding the entry at all — would not take effect until the old token
    aged out, and *"no `expires_at`"* and *"24 hours"* are not
    interchangeable answers to a probe that reads the token. go reported the
    same guard from its own build.
    """
    data = capability.data or {}
    created_at = data.get("created_at")
    expires_at = data.get("expires_at")
    has_expiry = isinstance(expires_at, int) and not isinstance(expires_at, bool)

    # Guard 0 (rev 10): the token's lifetime must be the one policy gives
    # now. Both directions are real — a key the operator has just named
    # holds a token that expires, and a key whose entry has just been
    # shortened holds one that outlives the new ceiling.
    if expires_in_ms is None:
        if has_expiry:
            return False
    else:
        if not has_expiry:
            return False
        remaining = expires_at - now_ms
        if remaining <= 0 or remaining > expires_in_ms:
            return False

    # Guard 3: minted under a clock since set back. Such a token is
    # not-yet-valid on the clock we judge it on, so handing it back delivers
    # authority the next request cannot use.
    if isinstance(created_at, int) and not isinstance(created_at, bool):
        if created_at > now_ms:
            return False

    # Guard 2: more than half its lifetime must remain, so that reconnecting
    # extends authority rather than handing back a token about to die.
    if isinstance(expires_at, int) and not isinstance(expires_at, bool):
        if expires_at <= now_ms:
            return False
        if isinstance(created_at, int) and not isinstance(created_at, bool):
            lifetime = expires_at - created_at
            if lifetime > 0 and (expires_at - now_ms) * 2 <= lifetime:
                return False

    # Guard 1: never hand back a token a revocation marker names.
    if hash_is_revoked is not None and hash_is_revoked(capability.compute_hash()):
        return False
    return True


def _mint_unrevoked(
    local_keypair: Keypair,
    grantee_identity: _Entity,
    grants: list[Grant],
    *,
    expires_in_ms: int | None,
    algorithm: int | None,
    now_ms: int,
    hash_is_revoked: Callable[[bytes], bool] | None,
    attempts: int = 8,
) -> tuple[_Entity, _Entity, _Entity]:
    """Mint a connection capability whose hash is not already revoked.

    ⛔ **A fresh mint can be born revoked**, and that is not a race — it is
    arithmetic. The token's bytes are `{grants, granter, grantee, created_at,
    expires_at}`; reconnect inside the same millisecond as a revoked token
    and every field matches, so the content hash matches, so the marker that
    revoked the old one names the new one. go found it below its own reuse
    layer (R9-3) and steps `created_at` until no marker names the result.

    ⭐ **We step BACKWARD, and go steps forward.** Forward is the obvious
    direction and it can mint a token that is **not yet valid**: `created_at`
    = `F + 1` fails S-8's *started* test for a millisecond, and the declared
    skew is what saves it rather than the design. Backward is strictly in the
    past, so the token is valid the instant it exists, and the only thing it
    shortens is the token's own life by a millisecond. The value of
    `created_at` is local policy either way, so the divergence is unobservable
    — it is reported to go as a finding, not built as a disagreement.
    """
    created = now_ms
    for _ in range(max(1, attempts)):
        triple = create_capability_token(
            local_keypair,
            grantee_identity,
            grants,
            expires_in_ms=expires_in_ms,
            algorithm=algorithm,
            now_ms=created,
        )
        if hash_is_revoked is None or not hash_is_revoked(triple[0].compute_hash()):
            return triple
        created -= 1
    # Every attempt collided with a revoked hash. Returning the last one
    # would hand back a token the peer refuses; the honest outcome is to
    # fail the handshake, because a connection whose capability is revoked
    # authorizes nothing and saying otherwise is the lie R9-3 is about.
    raise ConnectError(
        "could not mint an unrevoked connection capability: every candidate "
        "hash is named by a revocation marker (S-7, rev 9)",
        code="capability_revoked",
        status=403,
    )


def handle_connect_authenticate(
    state: ConnectState,
    params: dict[str, Any],
    envelope: Envelope,
    local_keypair: Keypair,
    grants: list[Grant],
    expires_in_ms: int | None = DEFAULT_HANDSHAKE_TTL_MS,
    *,
    held_capability: tuple[_Entity, _Entity, _Entity] | None = None,
    key_revoked: Callable[[bytes], bool] | None = None,
    now_ms: int | None = None,
    hash_is_revoked: Callable[[bytes], bool] | None = None,
) -> tuple[ConnectState, ExecuteResponse, Envelope, tuple[_Entity, _Entity, _Entity], bool]:
    """Handle a connect authenticate from the remote peer (responder side).

    Verifies their signature over the AUTHENTICATE hash, creates our authenticate
    response with capability, and marks connect as complete.

    Uses target-matching to find signature (not refs).
    Signatures sign full hash bytes.

    Args:
        state: Current connect state.
        params: Authenticate params from the remote peer.
        envelope: The envelope containing the AUTHENTICATE (for signature lookup).
        local_keypair: Our keypair.
        grants: Permission grants for the connect capability.
        expires_in_ms: The connection capability's lifetime, in
            milliseconds, or ``None`` for no ``expires_at`` at all.
            **Authority a stranger can obtain expires (S-7, rev 9; scoped
            rev 10, MUST)**: for a key no policy entry names the value is
            local policy and this peer declares
            :data:`DEFAULT_HANDSHAKE_TTL_MS`; for a key an exact-match entry
            names it is that entry's ``ttl_ms``, and ``None`` when the entry
            sets none. The caller computes it —
            :func:`entity_core.capability.record_lifetime.handshake_lifetime_ms`
            — because the decision is a **lookup by key** in this peer's
            configuration and this module holds no tree.

            ⚠ **``None`` is now a legitimate value again, for one reason
            only**: the operator named the key. It is not the old default
            coming back (below); it is the rule that keeps a continuation's
            cross-peer dispatch chain, a compute installation grant and a
            remotely derived role token alive past 24 hours.

            ⛔ **This defaulted to `None`, which minted a NON-EXPIRING
            connection capability**, and that was the half of go's own threat
            model nobody had closed. The threat go filed on 2026-10-06 was
            *"one holder of a **delegable, non-expiring** capability mints
            links to throwaway keys offline and revokes each, leaving N
            permanent markers."* Four revisions answered it with a quota;
            revision 9 answers it by making the authority **anyone can get
            without an operator's act** expire, which is exactly what this
            parameter mints. The quota is withdrawn and this default is what
            replaces it.

            The old docstring's reason for `None` is now the consequence to
            expect, not an argument against: a caller delegating below a
            connection capability **must** clamp to the parent's expiry, and
            one that delegates with no expiry is widening (nil under finite,
            landed §5.6) and gets `403`. go hit it in its own harness twice
            (T-3, R9-11). The remedy is the delegator's, and S-6's
            `connect:renew` is how a live holder keeps authority.

    Args (continued):
        held_capability: Optional pre-fetched ``(capability_entity,
            granter_identity, cap_signature)`` triple. When the caller has a
            live cap for this peer (e.g. from the R6
            ``system/peer/session/{peer_id}`` tree entity), it SHOULD pass it
            here to honor R3a idempotency — same authorization, same entity,
            until expiry. When ``None``, a fresh cap is minted.

    Returns:
        Tuple of ``(updated state, ExecuteResponse, full Envelope,
        (capability_entity, granter_identity, cap_signature), minted_fresh)``.
        ``minted_fresh`` is ``True`` when this call minted a new cap (and the
        caller SHOULD persist the session entity), ``False`` when the
        ``held_capability`` was reused as-is.

    Raises:
        ConnectError: If verification fails or state is invalid.
    """
    logger.debug("[connect] op=authenticate phase=%s", state.phase)

    # ------------------------------------------------------------------
    # STATE, and it precedes everything — §4.7 refusal order step 3, and
    # §4.6 step 1's no-live-nonce arm, which 0.8.3.10 places **before step
    # 0**. *"An `authenticate` on a connection holding no live issued nonce —
    # none issued yet, or the issued one already consumed — is refused by the
    # connection's state, and state precedes content: no value of its fields
    # makes it runnable. It answers 401 `invalid_nonce` whatever else it
    # carries, including an unsupported `key_type`."*
    #
    # So the predicate is **the nonce, not the phase**. It used to be the
    # phase alone, which answered the pre-hello input correctly (0.8.2.1,
    # FM-1) and could not see the consumed-nonce one at all, because nothing
    # consumed a nonce on a refusal — see the consumption below.
    #
    # The status is carried, not just the code: the wire boundary emits
    # whatever `ConnectError.status` says, and setting the code alone would
    # produce `400 invalid_nonce` — a pair in no §4.7 row, on the surface
    # whose entire defect was a pair in no §4.7 row.
    # ------------------------------------------------------------------
    if state.phase != "awaiting_authenticate" or not state.our_nonce:
        raise ConnectError(
            f"invalid_nonce: no live issued nonce on this connection "
            f"(phase {state.phase}, nonce "
            f"{'consumed' if state.phase == 'awaiting_authenticate' else 'never issued'})",
            code="invalid_nonce",
            status=401,
        )

    # **The nonce is consumed HERE, on admission, before any step can refuse
    # the frame `[MUST]` (0.8.3.14).** *"Every admitted `authenticate` on a
    # connection holding a live nonce consumes it, whether it is accepted or
    # refused at any later step"* — one proof attempt per issued challenge,
    # and a connection whose nonce is consumed without establishing is dead
    # to the handshake. Consuming at the top rather than on each exit is what
    # makes that total: an early `return`/`raise` added later cannot forget.
    #
    # Two observable consequences, both of them the point: a refused
    # `authenticate` followed by a *valid* one answers `401 invalid_nonce`
    # (the state arm above), and a second `hello` after it answers `409
    # connection_sequence_error` (the phase is no longer `awaiting_hello`).
    # Before this, a caller got unlimited signature attempts against one
    # issued challenge.
    issued_nonce = state.our_nonce
    state.our_nonce = b""

    # Params is a full entity per spec - data contains the actual fields
    params_data = params.get("data", {})
    params_hash = params.get("content_hash")
    remote_peer_id = params_data.get("peer_id", "")
    public_key_raw = params_data.get("public_key")
    key_type = params_data.get("key_type", "ed25519")

    # ------------------------------------------------------------------
    # §4.7 refusal order step 4 — STRUCTURE. `400 invalid_request`.
    #
    # The line drawn here, stated because it decides inputs no probe has
    # driven: a §4.6 numbered step names a failure, so its inputs take that
    # step's row; a frame that cannot be read far enough to REACH a step is
    # not any row of §4.7 and takes the table's 400 class. Widening the 401
    # rows to cover frame shape would put an authentication verdict on a
    # caller who never presented a claim to authenticate.
    # ------------------------------------------------------------------
    if not remote_peer_id or not public_key_raw:
        raise ConnectError("Missing required authenticate fields")

    # public_key is raw bytes
    if not isinstance(public_key_raw, bytes):
        raise ConnectError(f"Invalid public_key format: {type(public_key_raw)}")
    public_key_bytes = public_key_raw

    # **An ABSENT `nonce` field is structure, step 4 — not step 1 `[MUST]`
    # (0.8.3.14).** §4.7's `invalid_nonce` row now says so in the row itself.
    # This peer defaulted the field to `b""` and let it fall into the
    # mismatch comparison below, which answered `401 invalid_nonce`: a caller
    # that simply forgot a required field was told its *authentication*
    # failed, and the remedy that names (*get a fresh nonce and retry*) is
    # not the one it needs (*send the field*).
    if "nonce" not in params_data:
        raise ConnectError(
            "Missing nonce field in authenticate params (§4.7 step 4 — "
            "structure; an absent field is not a nonce failure)",
            code="invalid_request",
        )
    nonce = params_data.get("nonce", b"")

    # Params is a full entity per spec - use its content_hash for verification
    if not params_hash:
        raise ConnectError("Missing content_hash in authenticate params")

    # Normalize hash to bytes
    authenticate_hash = _normalize_hash(params_hash)
    if not authenticate_hash:
        raise ConnectError("Invalid content_hash format")

    from entity_core.crypto.identity import (
        UnsupportedKeyTypeError,
        _peer_id_from_bytes,
        in_declared_form,
        validate_supported_hash_type,
        validate_supported_key_type,
    )
    from entity_core.crypto.identity import (
        decode_peer_id as _decode_peer_id,
    )

    # Step 4 — a `peer_id` that does not decode is STRUCTURE (0.8.3.14), and
    # 0.8.3.16 confirms the boundary: `400 invalid_request` *"only if it does
    # not decode"*. This answered `401 identity_mismatch`, on the reasoning
    # that an undecodable peer_id cannot equal the derived one — true, and it
    # reaches the wrong row: step 3 is about **which key**, and these bytes
    # never named one.
    try:
        presented_key_type, presented_hash_type, presented_digest = _decode_peer_id(
            remote_peer_id,
        )
    except Exception as exc:
        raise ConnectError(
            f"peer_id {remote_peer_id!r} does not decode as a peer-id: {exc} "
            "(§4.7 refusal order step 4 — structure)",
            code="invalid_request",
        ) from exc

    # ------------------------------------------------------------------
    # §4.6 steps 0 → 1 → 2 → 3, **in that order**, and the order is the
    # normative part (0.8.2.4): *"for an input that fails more than one step
    # the responder MUST emit the code of the lowest-numbered failing step."*
    #
    # ⚠ **This block used to run 3 → 0 → 3 → 1 → 2**, which is conformant on
    # every input that fails exactly one step and wrong on every input that
    # fails two. An `authenticate` carrying an unallocated key type *and* a
    # peer-id that does not match the hello answered `identity_mismatch`
    # where step 0 owns it; one carrying a bad signature *and* a mismatched
    # identity answered `identity_mismatch` where step 2 owns it. The spec is
    # explicit that an implementation MAY do the underlying work in any
    # order: the constraint is on the emitted `(status, code)`. Doing the
    # work in the order too is simply the cheapest way not to get it wrong
    # again.
    # ------------------------------------------------------------------

    # Step 0 — key-type support (0.8.1 UN-b/F48), hoisted above the identity
    # binding so an unknown algorithm is never reported as a mismatched
    # identity. `400 unsupported_key_type`.
    try:
        validate_supported_key_type(presented_key_type)
    except UnsupportedKeyTypeError as exc:
        raise ConnectError(str(exc), code="unsupported_key_type") from exc

    # Step 0, the `hash_type` half (0.8.3.16) — a `peer_id`'s code is its
    # `key_type` **and** its `hash_type`. §4.6 step 3's place in the §4.7
    # order is where a key-type fact lands at `authenticate`, and this is one.
    try:
        validate_supported_hash_type(presented_hash_type, presented_key_type)
    except UnsupportedKeyTypeError as exc:
        raise ConnectError(str(exc), code="unsupported_key_type") from exc

    # Step 0, the LENGTH half (X-6, proposal POST-0.8.3.24). §1.5's form is
    # codes **and** digest length, and `authenticate` is the other `peer_id`
    # field §1.5 names — see the long note at the `hello` site. Ordered with
    # the other key-type facts, ahead of the nonce and the signature, because
    # a value that names no key cannot be the subject of either.
    if not in_declared_form(
        presented_key_type, presented_hash_type, presented_digest,
    ):
        raise ConnectError(
            f"authenticate `peer_id` {remote_peer_id!r} decodes with a "
            f"{len(presented_digest)}-byte digest; §1.5's declared form for "
            f"key_type {presented_key_type:#04x} fixes the length "
            "(§4.6 step 0 / §4.7 step 7, X-6)",
            code="unsupported_key_type",
        )

    # Step 1 — nonce echo, the MISMATCH arm. A live nonce exists (the state
    # check admitted this frame) and the presented one differs: that is "a
    # comparison of content and keeps its place after step 0" (0.8.3.10). A
    # captured authenticate replayed against a fresh nonce is exactly this
    # input. `401 invalid_nonce`.
    if nonce != issued_nonce:
        raise ConnectError(
            f"invalid_nonce: expected {issued_nonce[:8].hex()}..., got "
            f"{nonce[:8].hex() if nonce else 'empty'}...",
            code="invalid_nonce",
            status=401,
        )

    # Step 2 — proof of possession. Find signature via target-matching (not refs).
    #
    # Everything from here to the end of the verification block is §4.6 step 2,
    # and §4.7 row 7 pins the whole step to `401 authentication_failed`. Step 2
    # says in terms that an **absent** signature and an **invalid** signature
    # take the SAME pair, so the not-found arm below is not a malformed-frame
    # 400 — it is the row's first named input. (§4.7 also records that
    # `invalid_signature`, the pre-v7.61 spelling, is superseded here; this peer
    # has never emitted it on this surface and MUST NOT start.)
    signature_dict = envelope.find_signature_for_target(authenticate_hash)
    if not signature_dict:
        raise ConnectError(
            "authentication_failed: no system/signature in `included` targets "
            "the authenticate entity (§4.6 step 2 — absent signature)",
            code="authentication_failed",
            status=401,
        )

    #Verify signature over hash bytes
    try:
        sig_data = signature_dict.get("data", {})
        signature_raw = sig_data.get("signature")

        #signature is raw bytes
        if not isinstance(signature_raw, bytes):
            # A signature entity whose `signature` is not bytes cannot be
            # verified against `authenticate.public_key`, which is step 2's
            # "invalid signature" arm — not a separate frame-shape class.
            raise ConnectError(
                f"authentication_failed: signature field is {type(signature_raw)}, "
                f"not bytes (§4.6 step 2 — unverifiable signature)",
                code="authentication_failed",
                status=401,
            )
        signature_bytes = signature_raw

        # Verify target matches the AUTHENTICATE entity hash
        sig_target = _normalize_hash(sig_data.get("target"))
        if not hash_equals(sig_target, authenticate_hash):
            raise ConnectError(
                "authentication_failed: signature target does not match the "
                "authenticate entity hash (§4.6 step 2)",
                code="authentication_failed",
                status=401,
            )

        # V7 v7.67 Phase 2 — dispatch the verifier on the presented key_type
        # (decoded from the peer_id above) so an Ed448 peer is verified with
        # Ed448. Ed25519 remains the default for key_type=0x01.
        if not verify_for_key_type(
            presented_key_type, public_key_bytes, authenticate_hash, signature_bytes,
        ):
            # §4.7 row 7's headline input: a well-formed authenticate whose
            # signature does not verify. `401 authentication_failed`.
            raise ConnectError(
                "authentication_failed: signature does not verify against "
                "authenticate.public_key (§4.6 step 2)",
                code="authentication_failed",
                status=401,
            )
    except ConnectError:
        raise
    except Exception as e:
        # A verifier that *raised* has not verified the signature; the outcome
        # for the caller is step 2's invalid-signature arm, and routing it to a
        # 400 would let a malformed key or a backend fault read as a malformed
        # request. Fail closed, on the row.
        raise ConnectError(
            f"authentication_failed: signature verification raised: {e}",
            code="authentication_failed",
            status=401,
        )

    # ------------------------------------------------------------------
    # Step 3 — IDENTITY BINDING. `401 identity_mismatch`.
    #
    # §4.7 row 8 names TWO inputs — *"`peer_id` not derived from
    # `public_key`, **or** `hello`/`authenticate` peer_id mismatch"* — and
    # pins both to one pair. Both are below, and both are here rather than
    # above step 2 because the numbering is the normative order: an
    # unverifiable signature is step 2's and outranks either of them.
    # ------------------------------------------------------------------

    # Binding. Without this, step 2 proves possession of *some* private key
    # but not the key for the identity the caller claims — an attacker claims
    # a victim's peer_id, presents their own public_key, echoes the nonce and
    # signs with their own key, and mints a connection authorized as the
    # victim (G-A identity spoofing). Derive with the SAME (key_type,
    # hash_type) the presented peer_id encodes so identity-form and
    # SHA-256-form peers both pass: this step tests the BINDING, not the FORM
    # (0.8.2.29), and a non-canonical but well-formed wire form that decodes
    # to the presented public_key binds correctly and MUST NOT be refused.
    derived_peer_id = _peer_id_from_bytes(
        public_key_bytes,
        key_type=presented_key_type,
        hash_type=presented_hash_type,
    )
    if remote_peer_id != derived_peer_id:
        raise ConnectError(
            f"identity_mismatch: peer_id {remote_peer_id} does not derive from "
            f"presented public_key (derived {derived_peer_id})",
            code="identity_mismatch",
            status=401,
        )

    # The connection's claimed identity does not change mid-handshake;
    # combined with the binding above this ties the whole handshake to one
    # key. §4.6 states it directly after step 3 and §4.7 rows it with the
    # binding, so it carries that row's pair.
    if remote_peer_id != state.remote_peer_id:
        raise ConnectError(
            f"identity_mismatch: authenticate peer_id {remote_peer_id} does not "
            f"match the hello peer_id {state.remote_peer_id} on this connection",
            code="identity_mismatch",
            status=401,
        )

    # ------------------------------------------------------------------
    # Step 4 — REVOCATION (S-9). `401 peer_revoked`.
    #
    # *"A key that is revoked, or denied without `before`: its `authenticate`
    # is **401 `peer_revoked`**."* Last of §4.6's five steps, and the
    # position is normative: a revoked key's `authenticate` must be refused
    # as a revocation and not as any of the four failures above, because the
    # four above are all *"we cannot establish who you are"* and this one is
    # *"we know exactly who you are and have stopped trusting that key."*
    #
    # ⚠ **401, not 403.** The pair is deliberate and splits across the two
    # surfaces: at `authenticate` and `connect:renew` there is no
    # authorization question yet, so a revoked key fails **authentication**
    # (§3.3's 401 row gains `peer_revoked`); a *request* authored by a
    # revoked key is `403 peer_revoked` (§3.3's 403 paragraph gains it too),
    # because that key authenticated fine and this peer is refusing to act
    # on its authority. Two statuses, one code, and the code is what tells a
    # caller which remedy it needs.
    #
    # The predicate is injected: this module holds no tree. A caller that
    # passes `None` has **S-9 switched off at the handshake**, which is why
    # `test_s9_peer_key_revocation.py` counts the peer's call site.
    if key_revoked is not None:
        from entity_core.crypto.identity import KEY_TYPE_BYTE_TO_ENTITY_DATA

        identity_hash = create_peer_entity(
            public_key_bytes,
            KEY_TYPE_BYTE_TO_ENTITY_DATA.get(presented_key_type, "ed25519"),
        ).compute_hash()
        if key_revoked(identity_hash):
            raise ConnectError(
                f"peer_revoked: the key behind peer_id {remote_peer_id} is "
                "revoked or denied at this peer (§4.6 step 4, S-9)",
                code="peer_revoked",
                status=401,
            )

    state.remote_public_key_bytes = public_key_bytes

    # V7 v7.69 §4.5a — author every entity for this connection under the
    # negotiated active format (computed at hello). A SHA-384 home peer that
    # negotiated down to SHA-256 with a SHA-256-only initiator authors SHA-256
    # here, so grantee == author holds on this connection (§5.2).
    active_format = state.active_hash_format

    # Create our AUTHENTICATE entity for the response
    #Type is "system/protocol/connect/authenticate"
    #No refs - signature found via target-matching
    #nonce and public_key are raw bytes
    our_authenticate_entity = Entity(
        type="system/protocol/connect/authenticate",
        data={
            "peer_id": local_keypair.peer_id,
            "public_key": local_keypair.public_key_bytes(),
            "key_type": local_keypair.key_type,
            "nonce": state.their_nonce,
        },
        hash_algorithm=active_format,
    )
    our_authenticate_hash = our_authenticate_entity.compute_hash()

    # V7 v7.65 §2: system/peer data = (public_key, key_type) only
    # V7 v7.77 §4.5a item 1a: floor-pinned, not authored under active_format
    our_identity_entity = create_identity_entity(local_keypair)
    our_identity_hash = our_identity_entity.compute_hash()

    # Sign our AUTHENTICATE hash (V4: hash bytes, not string)
    #signer is identity hash, not peer_id
    our_signature_entity = create_signature_entity(
        local_keypair, our_authenticate_hash, our_identity_hash, algorithm=active_format,
    )

    # V7 v7.69 §1.8 (Task 1) — the capability grantee is the connecting peer's
    # *authored* identity hash, carried on the wire as the authenticate
    # signature's ``signer``. Use that entity verbatim; do NOT reconstruct the
    # grantee identity from wire (public_key, key_type) and re-hash it under a
    # local format — that manufactures a second content_hash form and is the
    # precise M3 cross-format mismatch (grantee ≠ author). Under §4.5a the
    # connecting peer authored its identity under this connection's active
    # format, so the authored grantee and our reconstruction would coincide;
    # using the wire form is the §1.8 safety rail that keeps them coincident.
    signer_hash = _normalize_hash(signature_dict.get("data", {}).get("signer"))
    grantee_identity = None
    if signer_hash:
        grantee_dict = envelope.find_included(signer_hash)
        if grantee_dict:
            grantee_identity, _ = Entity.from_wire_dict(grantee_dict)
    if grantee_identity is None:
        # Fallback (signer not in included): reconstruct at the floor, which
        # under §4.5a item 1a is where a conformant peer authored it — this is
        # the derive-to-meet route, and it now yields the authored bytes on
        # every connection rather than only floor-active ones.
        grantee_identity = create_peer_entity(public_key_bytes, key_type)

    # R3a — granter idempotency (PROPOSAL-TRANSPORT-FAMILY §7.3):
    # reuse a live cap for this grantee+grants rather than emitting a fresh
    # `created_at: now()` triple per handshake. R6: the held cap
    # lives in the tree at `system/peer/session/{remote_peer_id}` — the caller
    # passes it via `held_capability` (looked up via
    # `entity_core.peer.session_entity.read_held_capability`). When absent,
    # mint fresh and report ``minted_fresh=True`` so the caller persists the
    # session entity.
    #
    # ⭐ **Three guards on reuse, and one below it** — go's trap T-2 / its
    # unruled finding R9-3, which revision 9 creates by asking a holder to
    # revoke its own handshake token (K-23 rev 9). Landed R3a says *"two
    # handshakes resolve to the same token"*; it was written before a
    # handshake token could be revoked or could expire, and the three ways it
    # now goes wrong are each a live defect:
    #
    #   1. **A revoked token handed straight back.** A holder revokes its own
    #      handshake token by case (a), reconnects, and R3a returns the same
    #      one — authority the peer has already been told to stop honouring.
    #      Observable: go's `revocation_case_a_own_handshake_token_bound`.
    #   2. **Reuse with almost no lifetime left.** A token reused at 99 % of
    #      its life is authority that dies seconds after the handshake that
    #      delivered it, so reconnecting stops being a way to stay
    #      authorized. Reuse only while **more than half** remains, which
    #      makes renewal extend authority rather than merely restate it.
    #      (A *value*, so it is ours: the rule is that reuse must not
    #      shorten authority.)
    #   3. **A token minted under a clock since set back** — `created_at`
    #      ahead of now, which is not-yet-valid on the clock we judge it on.
    #
    # And below the reuse layer: a **fresh** mint in the same millisecond as
    # a revoked token is byte-identical to it (content addressing plus a
    # millisecond stamp), so it is already revoked the moment it is minted.
    now_for_mint = int(time.time() * 1000) if now_ms is None else now_ms
    minted_fresh = False
    if held_capability is not None and _handshake_token_is_reusable(
        held_capability[0], now_for_mint, hash_is_revoked, expires_in_ms,
    ):
        capability_entity, granter_identity, cap_signature = held_capability
    else:
        capability_entity, granter_identity, cap_signature = _mint_unrevoked(
            local_keypair,
            grantee_identity,
            grants,
            expires_in_ms=expires_in_ms,
            algorithm=active_format,
            now_ms=now_for_mint,
            hash_is_revoked=hash_is_revoked,
        )
        minted_fresh = True

    cap_hash = capability_entity.compute_hash()

    state.phase = "complete"

    #result.data.token contains the capability token hash
    #result type is "system/capability/grant"
    grant_result_entity = Entity(
        type="system/capability/grant",
        data={
            "token": cap_hash,  #bytes - the capability token hash
        },
    )

    response = ExecuteResponse(
        request_id="",  # Caller will set this
        status=Uint(200),
        result=grant_result_entity.to_dict(),
    )

    # Build envelope with included entities
    #Signatures are found via target-matching
    included = [
        # Our authenticate entity and signature (for client verification)
        our_authenticate_entity.to_dict(),
        our_identity_entity.to_dict(),
        our_signature_entity.to_dict(),
        # Capability chain
        capability_entity.to_dict(),
        granter_identity.to_dict(),
        grantee_identity.to_dict(),
        cap_signature.to_dict(),
    ]

    response_envelope = Envelope(
        root=response.to_entity(),
        included=included,
    )

    return (
        state,
        response,
        response_envelope,
        (capability_entity, granter_identity, cap_signature),
        minted_fresh,
    )


def handle_connect_renew(
    local_keypair: Keypair,
    grantee_identity: _Entity,
    grants: list[Grant],
    *,
    active_format: int | None,
    expires_in_ms: int | None,
    now_ms: int,
    hash_is_revoked: Callable[[bytes], bool] | None = None,
) -> tuple[ExecuteResponse, list[dict[str, Any]], _Entity]:
    """S-6 — `connect:renew` on an established session `[MUST]`.

    > *"New operation `system/protocol/connect:renew`. On an established
    > session only (before: **409 `connection_sequence_error`**). It needs
    > neither `author` nor `capability`: it is the session's own (S-12). It
    > returns what the authenticate exchange would deliver now."*

    Returns ``(response, included, capability_entity)``. The caller owns the
    state questions it cannot see from here — whether the session is
    established, whether the key is revoked — and the §4.4 assembly, which
    is the peer's.

    .. rubric:: Why this landed now, and why it was ours to ask for

    S-6 has been in the proposal since revision 1 and the build order put it
    last. Revision 9 then made every handshake mint expire, which turned
    *"no refresh path"* from a convenience gap into the thing a long-lived
    client has instead of authority: we filed it as `SA-PY-84`, and revision
    10 ruled **S-6 builds with S-7** — *"S-7 makes a stranger's authority
    expire, and renewal is how a live holder keeps it."* A seat with S-7 and
    no S-6 is conformant in the interim and its clients' remedy is to
    reconnect; that remedy is exactly what a harness stepping the declared
    clock seam past its own token's lifetime cannot use, because
    re-handshaking on a stepped clock mints a token that is not valid on the
    corrected one.

    .. rubric:: It mints fresh, every time

    *"`revoke` alone withdraws the tokens it names and nothing else: the
    next renewal mints a new token from unchanged policy, because policy is
    the authority and a token is its instance."* So no reuse layer here —
    reusing the held token would answer K-8's *"after `revoke` alone, renew
    returns a **new** token"* with the revoked one. Withdrawal is a policy
    change (the entry's `grants`, or a deny entry); the mint below reads the
    assembly the caller just ran, so a scope the operator removed is simply
    not in what it returns.
    """
    capability_entity, granter_identity, cap_signature = _mint_unrevoked(
        local_keypair,
        grantee_identity,
        grants,
        expires_in_ms=expires_in_ms,
        algorithm=active_format,
        now_ms=now_ms,
        hash_is_revoked=hash_is_revoked,
    )
    grant_result = Entity(
        type="system/capability/grant",
        data={"token": capability_entity.compute_hash()},
    )
    response = ExecuteResponse(
        request_id="",  # the caller sets it
        status=Uint(200),
        result=grant_result.to_dict(),
    )
    included = [
        capability_entity.to_dict(),
        granter_identity.to_dict(),
        grantee_identity.to_dict(),
        cap_signature.to_dict(),
    ]
    return response, included, capability_entity


def create_connect_hello_execute(keypair: Keypair) -> tuple[Execute, bytes]:
    """Create a connect hello EXECUTE message (initiator/client side).

    Args:
        keypair: Our keypair.

    Returns:
        Tuple of (Execute message, our nonce for later verification).
    """
    #nonce is raw bytes (32 bytes)
    nonce = secrets.token_bytes(32)
    now_ms = int(time.time() * 1000)

    # Create HELLO entity - params is a full entity per spec
    #type is system/protocol/connect/hello
    # V7 v7.69 §4.5 — advertise preference-ordered hash_formats (single active
    # value) and the key_types accept-set so the responder can negotiate.
    #
    # Authored at the floor (§4.5a, 0.8.3.14) — the initiator's leg of the
    # same rule the responder's hello above carries. The `hash_formats` list
    # is how this peer says it can do better; the hello carrying it may not.
    hello_entity = Entity(
        type="system/protocol/connect/hello",
        data={
            "peer_id": keypair.peer_id,
            "nonce": nonce,
            "protocols": ADVERTISED_PROTOCOLS,
            "timestamp": Uint(now_ms),
            "hash_formats": default_advertised_hash_formats(),
            "key_types": DEFAULT_ADVERTISED_KEY_TYPES,
        },
        hash_algorithm=ALG_ECFV1_SHA256,
    )

    execute = Execute.create(
        uri=CONNECT_URI,
        operation="hello",
        params=hello_entity.to_dict(),
    )

    return execute, nonce


def create_connect_authenticate_execute(
    keypair: Keypair,
    their_nonce: bytes,
    *,
    algorithm: int | None = None,
) -> tuple[Execute, Entity, Entity]:
    """Create a connect authenticate EXECUTE message (initiator/client side).

Signature is found via target-matching, not refs.
    Signature signs full hash bytes.
Type is "system/protocol/connect/authenticate".

    Args:
        keypair: Our keypair.
        their_nonce: The nonce from the responder's hello (bytes).
        algorithm: V7 v7.69 §4.5a — the connection's active
            content_hash_format (computed by the initiator from the responder's
            advertised hello sets). The authenticate entity, our identity
            entity, and the signature are all authored under it so the
            responder's grantee reference (= our authored identity hash) matches
            our ``author`` on subsequent EXECUTEs. ``None`` → process-global
            default.

    Returns:
        Tuple of (Execute message, signature entity, identity entity to include).
    """
    #nonce and public_key are raw bytes
    #Type is "system/protocol/connect/authenticate"
    authenticate_entity = Entity(
        type="system/protocol/connect/authenticate",
        data={
            "peer_id": keypair.peer_id,
            "public_key": keypair.public_key_bytes(),
            "key_type": keypair.key_type,
            "nonce": their_nonce,
        },
        hash_algorithm=algorithm,
    )
    authenticate_hash = authenticate_entity.compute_hash()

    # V7 v7.65 §2: system/peer data = (public_key, key_type) only
    # V7 v7.77 §4.5a item 1a: floor-pinned, not authored under `algorithm`
    identity_entity = create_identity_entity(keypair)
    identity_hash = identity_entity.compute_hash()

    #Sign the hash bytes (not string)
    #signer is identity hash, not peer_id
    signature_entity = create_signature_entity(
        keypair, authenticate_hash, identity_hash, algorithm=algorithm,
    )

    # Create Execute with params as full entity (per spec)
    #operation is "authenticate"
    execute = Execute.create(
        uri=CONNECT_URI,
        operation="authenticate",
        params=authenticate_entity.to_dict(),
    )

    #Caller includes signature and identity entities in envelope.included
    # Verifier finds signature via target-matching

    return execute, signature_entity, identity_entity


def verify_connect_authenticate_response(
    response_result: dict[str, Any],
    envelope: Envelope,
    our_nonce: bytes,
    expected_peer_id: str | None = None,
) -> tuple[str, bytes, Hash]:
    """Verify the authenticate response from the responder's EXECUTE_RESPONSE.

The result is system/capability/grant with token in data.
    The granter's identity is in the envelope's included entities (via capability.data.granter).

    The server's identity (peer_id, public_key) is extracted from the granter identity
    entity, since the server is the granter of the connect capability.

    Args:
        response_result: The result dict from the EXECUTE_RESPONSE (system/capability/grant).
        envelope: The response envelope (for capability and identity lookup).
        our_nonce: Our nonce (unused in new flow, kept for API compatibility).
        expected_peer_id: Optional expected peer ID for verification.

    Returns:
        Tuple of (remote_peer_id, remote_public_key_bytes, capability_token_hash).

    Raises:
        ConnectError: If verification fails.
    """
    #Result is system/capability/grant with token in data
    result_type = response_result.get("type", "")
    result_data = response_result.get("data", {})

    if result_type != "system/capability/grant":
        raise ConnectError(f"Expected result type system/capability/grant, got {result_type}")

    token_hash = result_data.get("token")
    if not token_hash:
        raise ConnectError("Missing token in authenticate response result")

    token_hash = _normalize_hash(token_hash)
    if not token_hash:
        raise ConnectError("Invalid token hash format")

    # Find the capability token in included
    capability_dict = envelope.find_included(token_hash)
    if not capability_dict:
        raise ConnectError("Capability token not found in included")

    capability_data = capability_dict.get("data", {})
    granter_hash = capability_data.get("granter")
    if not granter_hash:
        raise ConnectError("Capability missing granter field")

    granter_hash = _normalize_hash(granter_hash)
    if not granter_hash:
        raise ConnectError("Invalid granter hash format")

    # Find the granter's identity entity in included
    granter_identity = envelope.find_included(granter_hash)
    if not granter_identity:
        raise ConnectError("Granter identity not found in included")

    granter_data = granter_identity.get("data", {})
    public_key_raw = granter_data.get("public_key")
    if not public_key_raw:
        raise ConnectError("Missing public_key in granter identity")
    # v7.65 §2: peer_id no longer in entity data — derive canonical wire form
    from entity_core.crypto.identity import peer_id_from_identity_entity
    remote_peer_id = peer_id_from_identity_entity(granter_identity)
    if not remote_peer_id:
        raise ConnectError("Could not derive peer_id from granter identity")

    if expected_peer_id and remote_peer_id != expected_peer_id:
        raise ConnectError(
            f"Expected peer {expected_peer_id}, got {remote_peer_id}"
        )

    #public_key is raw bytes
    if not isinstance(public_key_raw, bytes):
        raise ConnectError(f"Invalid public_key format: {type(public_key_raw)}")
    public_key_bytes = public_key_raw

    # Optionally verify capability signature (granter signed the capability)
    capability_hash = capability_dict.get("content_hash")
    if capability_hash:
        capability_hash = _normalize_hash(capability_hash)
        signature_dict = envelope.find_signature_for_target(capability_hash)
        if signature_dict:
            try:
                sig_data = signature_dict.get("data", {})
                signature_raw = sig_data.get("signature")

                #signature is raw bytes
                if not isinstance(signature_raw, bytes):
                    raise ConnectError(f"Invalid signature format: {type(signature_raw)}")
                signature_bytes = signature_raw

                # V7 v7.67 Phase 2 — the granter (remote server) signed the
                # capability; dispatch the verifier on the server's key_type,
                # decoded from its peer_id.
                from entity_core.crypto.identity import decode_peer_id
                granter_key_type, _ht, _d = decode_peer_id(remote_peer_id)
                if not verify_for_key_type(
                    granter_key_type, public_key_bytes, capability_hash, signature_bytes,
                ):
                    raise ConnectError("Invalid capability signature")
            except ConnectError:
                raise
            except Exception as e:
                logger.warning(f"Capability signature verification failed: {e}")

    return remote_peer_id, public_key_bytes, token_hash
