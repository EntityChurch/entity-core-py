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
#: ⛔ **`hello` is NOT in this set, and that is 0.8.3.26's deletion.** The
#: hello is the responder's **first frame** (§4.1), not an operation: §9's
#: floor names the connection handler with *"`authenticate` and `renew`"*,
#: and §6.2's manifest example still listing `hello` is proposal B's C-8
#: (stale text). A peer that kept serving `connect:hello` would answer `200`
#: to a frame no conformant initiator sends, and — worse — would offer a
#: second, nonce-shaped authentication path beside the proof.
#:
#: ⚠ **go's own check set still asserts the old shape** (keystone `-10-13-a`
#: §3 item 1: *"missing required operations [hello] (has [authenticate
#: renew])"*), so this row is expected to be red at the oracle until go cuts
#: it. That is a known, reported divergence and not a defect here.
IMPLEMENTED_CONNECT_OPERATIONS = frozenset(
    {"authenticate", "ping", "renew"},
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

    ⛔ **`our_nonce` and `their_nonce` are GONE** (0.8.3.26). The channel's
    binding value replaces them, and it is not issued by this layer — the
    channel hands it over once, at establishment, and it is fixed for the
    session. *"Freshness of the exchange is `h`."*

    ⚠ **`phase` has two values now, not three.** `"awaiting_hello"` named a
    state in which this peer had received nothing and owed an answer to a
    `hello` **operation**; there is no such operation and no such state. A
    connection is `"awaiting_authenticate"` from the moment its channel is
    established — the responder's first frame goes out immediately and
    unprompted — and `"established"` after `authenticate` is accepted.

    Attributes:
        phase: ``"awaiting_authenticate"`` or ``"established"``.
        binding: The channel's binding value (`h` for `ecs`), which §4.6
            step 1 compares the presented proof against. Empty only on a
            connection whose channel has not been established, which the
            wire boundary does not produce.
        channel: The registered binding this session runs on (K-1), which
            the proof must name.
        remote_peer_id: The remote's id, set when `authenticate` is accepted.
        remote_public_key_bytes: Remote peer's public key bytes (set after authenticate).
    """

    phase: str = "awaiting_authenticate"
    binding: bytes = b""
    channel: str = "ecs"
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
        """Whether the session is established.

        ⚠ The sentinel is `"established"`, which is §4.2's own word for this
        state and the one §4.7 step 3 refuses a second `authenticate` in.
        It read `"complete"` while the phases were named after a handshake
        this revision deleted.
        """
        return self.phase == "established"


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


# ⚠ **`HELLO_REQUIRED_MEMBERS` and `hello_membership_defect` MOVED** to
# `entity_core.protocol.first_frame`, which owns the responder's first frame
# — and `nonce` left the list with the fold. They are still one home for the
# membership question, and still read by both legs for the reason 0.8.3.24
# gave: *"a rule only one end of a handshake checks lets two permissive peers
# agree on a defect."* What changed is that only one leg now sends a hello at
# all, so the module that builds it is where the declaration belongs.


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


def check_declarations(
    state: ConnectState,
    params: dict[str, Any],
    local_keypair: Keypair,
) -> int:
    """§4.6 step 0 — the declarations, in §4.7's order. Returns the active format.

    > *"**Negotiation (0.8.3.26)** is computed from the two declarations: the
    > responder's `hello`, in its first frame, and the initiator's
    > `authenticate`. The responder evaluates the declarations at
    > `authenticate` (§4.6 step 0) and refuses one it cannot satisfy with the
    > coded error (§4.7)."*

    ⚠ **This was `handle_connect_hello`, and almost all of it survives the
    fold unchanged.** What changed is *which frame* carries the initiator's
    declaration — the `hello` **operation** is gone, so the fields arrive on
    `authenticate` — and that the function no longer answers anything: the
    responder's own declaration went out unprompted in its first frame
    (§4.1), so there is no hello response to build and no nonce to issue.
    The §4.7 ordering arguments, the `timestamp`-is-informational MUST, the
    floor-authoring rule and the three negotiation rows are the same text
    they were, which is why they are kept rather than rewritten: each one
    cost a cross-impl divergence.

    ⚠ **Every refusal here is a §4.6 step 0 refusal, which IS answered** —
    coded, on the wire, before the responder drains and closes. That is the
    difference between this and the initiator's checks on the first frame: a
    failed declaration is a refused *request*, and a failed first frame is
    not a request at all.

    Args:
        state: Current connect state.
        params: The `authenticate` params entity (the initiator's declaration).
        local_keypair: Our keypair.

    Returns:
        Tuple of (updated state, EXECUTE_RESPONSE with hello data).

    Raises:
        ConnectError: If state is invalid for receiving a hello.
    """
    # ⛔ **`connection_sequence_error` was raised here and is RETIRED**
    # (§4.7, 0.8.3.26): *"implementations MUST NOT emit either."* It refused a
    # second `hello` on a connection past `awaiting_hello`, and there is no
    # `hello` operation to send twice. Its surviving sibling is §4.7 step 3's
    # `409 connection_already_established`, raised by the caller of this
    # function for a second `authenticate`.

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

    if not remote_peer_id:
        raise ConnectError(
            "Missing peer_id in the declaration (§4.7 step 4 — structure)",
            code="invalid_request",
        )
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

    # ⭐ **Step 4 — `grant` IS A BARE RECORD `{token}`**, and keystone's
    # G-K30-2 is the ask (relayed as go `ROUTING-2026-10-18-c` §5).
    #
    # §3.8 declares `grant: {type_ref: "system/capability/grant", optional:
    # true}`, and §3.6 declares that type as `{token: system/hash}` — a bare
    # record. `ENTITY-NATIVE-TYPE-SYSTEM` §2.8: **a named `type_ref` is never
    # wrapped.** So the envelope form `{type, data, content_hash}` is a
    # declared field not of its declared type, which §4.7 step 4 refuses
    # `400 invalid_request`.
    #
    # ⛔ **THIS SEAT'S ANSWER WAS A THIRD SHAPE: IT NEVER LOOKED.** keystone's
    # five-way matrix found four of five servers accepting only the **envelope**
    # form; go had the inverse — an envelope decoded to a zero token, go read
    # it as *no grant*, and the session established. This peer reads
    # `authenticate.grant` **nowhere**, so it neither honoured nor refused
    # one. Ignoring a mistyped declared field is the quietest of the three
    # wrong answers: a sender learns nothing, and the next peer it speaks to
    # refuses it.
    #
    # ⚠ **Typed here; read after establishment.** The type gate is step 4's
    # and judges the field whether or not anything acts on it. What it means
    # is read by the peer once the session is up
    # (`Peer._accept_authenticate_grant`), and this seat now sends one too
    # (`Peer._dial_grant_for`, core §4.4; G-25m-1). Until 2026-11-25 it sent
    # none and read none.
    grant = params_data.get("grant")
    if grant is not None:
        if not isinstance(grant, dict):
            raise ConnectError(
                f"`grant` is {type(grant).__name__}; §3.6 declares "
                f"`system/capability/grant` as a record (§4.7 step 4)",
                code="invalid_request",
            )
        if "type" in grant or "content_hash" in grant:
            raise ConnectError(
                "`grant` is written as an entity envelope `{type, data, "
                "content_hash}`; `system/capability/grant` is a named "
                "`type_ref` and is never wrapped (NTS §2.8, §3.6, §3.8) — "
                "it is the bare record `{token}` (§4.7 step 4; keystone "
                "G-K30-2)",
                code="invalid_request",
            )
        token = grant.get("token")
        if not isinstance(token, (bytes, bytearray)) or not token:
            raise ConnectError(
                f"`grant.token` is {type(token).__name__}, and §3.6 declares "
                f"it a `system/hash` (§4.7 step 4)",
                code="invalid_request",
            )
        # ⭐ **`ZERO_HASH` here establishes, and the grant confers nothing**
        # (arch CSF-14; post-`0.8.3.41` -A Z-h). Nothing at `authenticate`
        # resolves `token` (§4.4), so a well-formed hash that names nothing
        # is refused nowhere: what it would grant is decided once the session
        # is up (`Peer._accept_authenticate_grant`), where it names no grant.
        # ⛔ This refused it `400` on 0.8.3.29 G-I-3's reading (*"never a
        # valid content hash"*), which go measured as an over-refusal (go
        # `-29-c` §4). `h''` and a grant with no `token` are still `400`,
        # above: those are not of the declared type (Z-i).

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
    #
    # ⛔ **Only ABSENT takes the default; a present `[]` intersects nothing**
    # (post-`0.8.3.41` -A Z6 / Z-j, §1.3: a zero value is a present value).
    # `or [default]` read `[]` as absent and negotiated the default, so an
    # initiator declaring no format established under one it never named.
    _hf = params_data.get("hash_formats")
    _kt = params_data.get("key_types")
    initiator_hash_formats = ["ecfv1-sha256"] if _hf is None else _hf
    initiator_key_types = ["ed25519"] if _kt is None else _kt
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

    # §4.5/§4.5a — the connection's one active `content_hash_format`, from
    # here on, for every entity this connection authors.
    state.active_hash_format = active_format
    return active_format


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


def _record_or_fail(record_issuance: Callable[[_Entity], Any], token: _Entity) -> None:
    """Write a handshake token's issuance record, or fail the exchange.

    -K §3.2: *"If the write fails, the mint fails … and nothing is
    delivered."* The two callers answer a :class:`ConnectError` with its own
    status and code, so the failure reaches the wire as ``500 storage_error``
    (or ``507 storage_full``) and the token never does.
    """
    from entity_core.capability.issuance import IssuanceRecordError

    try:
        record_issuance(token)
    except IssuanceRecordError as exc:
        raise ConnectError(str(exc), code=exc.code, status=exc.status) from exc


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

    ⛔ **A fresh mint can be born revoked** when its bytes reproduce a revoked
    token's (R9-3). This stepped `created_at` backward until no marker named
    the result; under -K Amendments 2–4 every attempt draws a fresh nonce
    instead (`create_capability_token`'s default), **and the clock is never
    stepped** — a nonce-bearing collision is negligible, so a loop that keeps
    colliding is a fault, and it refuses after ``attempts`` rather than
    returning its last candidate (go `-20-c` §3 item 6; rust's loop did).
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
    now_ms: int | None = None,
    hash_is_revoked: Callable[[bytes], bool] | None = None,
    holds_issuance_record: Callable[[bytes], bool],
    record_issuance: Callable[[_Entity], Any],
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
    # ⛔ **THE WHOLE NONCE MECHANISM IS GONE** (0.8.3.26).
    #
    # What stood here: a connection held a 32-byte nonce issued by its own
    # `hello`; an `authenticate` arriving with none live was `401
    # invalid_nonce`; the nonce was consumed on admission so one challenge
    # bought one proof attempt; and `authenticate` echoed it back for the
    # signature to cover.
    #
    # The session replaces all of it with **`h`, the channel's binding
    # value**: §4.6 — *"a proof cannot be reflected (`role`), replayed on
    # another session (`binding`), or claimed by another key (`peer_id`) …
    # **freshness of the exchange is `h`**."* `h` is not issued, so there is
    # nothing to run out of and nothing to consume; a replayed
    # `authenticate` carries another channel's binding and fails step 1.
    #
    # **`invalid_nonce` and `connection_sequence_error` are RETIRED and
    # implementations MUST NOT emit either** (§4.7). The two states they
    # described are now someone else's: before establishment nothing but
    # `authenticate` is admitted at all (§4.2, enforced at the wire
    # boundary, which closes with no frame), and a **second** authenticate
    # on an established session is §4.7 step 3's `409
    # connection_already_established`.
    #
    # ⚠ **One property was lost with the nonce and is worth naming**: the
    # consumed-on-admission rule bounded proof attempts per connection. §4.6
    # does not reinstate it, and it does not need to — a proof that does not
    # verify cannot be made to verify by retrying, because `h` is fixed for
    # the channel's lifetime. What bounds the *attempts* now is §4.10 (f)
    # and (g), time and bytes before establishment.
    # ------------------------------------------------------------------
    if state.phase == "established":
        raise ConnectError(
            "connection_already_established: a second `authenticate` on an "
            "established session (§4.7 refusal order step 3)",
            code="connection_already_established",
            status=409,
        )
    # §4.7 step 4 — *"an `authenticate` authored under a supported format
    # other than the floor (§4.5a item 1b)"* is `400 invalid_request`. The
    # format judged is the EXECUTE root's: it crosses before anything is
    # negotiated. An unsupported format never reaches here (step 1's
    # `unsupported_content_hash_format`, at ingress). After the 409 above,
    # because step 3 comes first.
    #
    # ⛔ Absent until go `6bd9be7f`'s PASS 9: a `0x01` authenticate was
    # answered 200, invisibly, because a single-format run cannot send one
    # to a peer that supports `0x01` without the floor also being `0x01`'s
    # peer's home.
    _auth_root_hash = (
        envelope.root.get("content_hash")
        if isinstance(envelope.root, dict) else None
    )
    if isinstance(_auth_root_hash, (bytes, bytearray)) and len(_auth_root_hash) >= 1:
        _auth_format = _auth_root_hash[0]
        if (
            _auth_format in SUPPORTED_CONTENT_HASH_FORMATS
            and _auth_format != ALG_ECFV1_SHA256
        ):
            raise ConnectError(
                f"authenticate is authored under content_hash_format "
                f"{_auth_format:#x} ({hash_format_name(_auth_format)}); it "
                "crosses before a format is negotiated and MUST be authored "
                "at the floor 0x00 (§4.5a item 1b, §4.7 step 4)",
                code="invalid_request",
            )
    if not state.binding:
        # Unreachable over the wire: the channel is established before the
        # responder's first frame is sent, so every admitted `authenticate`
        # has a binding. It is a `500` rather than a handshake row because a
        # peer that reached here has a defect in its own accept path, and
        # answering a §4.7 code would describe the caller's frame instead.
        raise ConnectError(
            "internal_error: no channel binding on this connection, so "
            "§4.6 step 1 has nothing to compare",
            code="internal_error",
            status=500,
        )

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

    # ⚠ **The `nonce` field is gone from `authenticate` (0.8.3.26).** Its
    # structure arm lived here — an absent field was step 4's
    # `400 invalid_request`, not step 1's `401 invalid_nonce`, because *"a
    # caller that simply forgot a required field was told its
    # authentication failed, and the remedy that names (get a fresh nonce
    # and retry) is not the one it needs (send the field)."* The reasoning
    # is kept because it is the general rule: **a missing field is
    # structure, whatever the field's subject matter.**
    #
    # ⚠ **And `authenticate.content_hash` is no longer load-bearing.** It
    # was the signature's target; the signature now covers the **session
    # proof** (§4.6 step 2), so a missing or malformed `content_hash` on
    # this entity refuses nothing of its own — the admission boundary
    # already validates every entity's hash (§1.8 item 1, §5.2a), which is
    # where that check belongs and where it applies to every frame rather
    # than to this one.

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

    # ⭐ **Step 0's DECLARATIONS, which now arrive here** (0.8.3.26 §4.5):
    # *"negotiation is computed from the two declarations: the responder's
    # `hello`, in its first frame, and the initiator's `authenticate`."*
    #
    # `check_declarations` is the old `handle_connect_hello`'s body, which
    # held §4.7's whole ordered negotiation — structure, then `protocols`,
    # then `hash_formats`, then the key types — and every one of its
    # ordering arguments cost a cross-impl divergence to learn. It runs
    # **after** this function's own structure checks above and **before**
    # §4.6 steps 1-3 below, which is §4.7's order exactly: all of step 4
    # precedes step 5.
    check_declarations(state, params, local_keypair)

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

    # ------------------------------------------------------------------
    # Steps 1 and 2 — SESSION BINDING and PROOF OF POSSESSION, over the
    # **session proof** (0.8.3.26 §4.6).
    #
    # > 1. *"the included proof's `role` is `"initiator"`, its `peer_id` is
    # >    `authenticate.peer_id`, and its `binding` is the responder's own
    # >    `h`; else **401 `authentication_failed`**."*
    # > 2. *"a `system/signature` in `included` whose `target` is **the
    # >    proof's content hash**, whose `signer` is the content hash of the
    # >    identity built from `{public_key, key_type}`, and which verifies
    # >    against `authenticate.public_key`. An **absent** signature and an
    # >    **invalid** one are both **401 `authentication_failed`**."*
    #
    # ⚠ **The signature's target MOVED.** It used to be the `authenticate`
    # entity's own hash; it is now the proof's. An implementation that kept
    # the old target would still verify a correct signature over the wrong
    # object, and the object it covered — `authenticate`, which carries no
    # channel binding — is replayable on any session. The proof is what is
    # bound to `h`, so the proof is what has to be signed.
    #
    # ⚠ **And a signature over the authenticate entity is no longer looked
    # for at all.** Keeping both targets "for compatibility" would accept
    # exactly the replayable shape this revision removes, which is why
    # `AGENTS.md` forbids the dual-format path rather than merely
    # discouraging it.
    #
    # Both steps are one predicate (`verify_session_proof`), shared with the
    # initiator's §4.7 checks, so the two legs cannot drift about what a
    # sound proof is — *"a rule only one end of a handshake checks lets two
    # permissive peers agree on a defect."* C-5's exactly-one rule is inside
    # it: more than one proof here is this same `401`.
    # ------------------------------------------------------------------
    from entity_core.protocol.session_proof import (
        ROLE_INITIATOR,
        verify_session_proof,
    )

    # ⭐ **K-2's step-1 clause** (channel §3, DRAFT 3): *"and its
    # `declarations` is the content hash of the `authenticate` it arrived
    # with."* **Recomputed from the received `data`**, never read off
    # `params["content_hash"]` — §5.2's validate-before-trust, and here it is
    # load-bearing in a way it was not before: the wire hash is a field the
    # sender controls, so trusting it would let an initiator nominate which
    # declaration its proof covers and K-2 would assert nothing.
    #
    # Authored at the floor (§4.5a item 1b), as the proof is, because
    # `authenticate` crosses before a format is negotiated.
    declarations_hash = Entity(
        type="system/protocol/connect/authenticate",
        data=params_data,
        hash_algorithm=ALG_ECFV1_SHA256,
    ).compute_hash()

    proof_defect = verify_session_proof(
        envelope.included,
        expected_role=ROLE_INITIATOR,
        expected_peer_id=remote_peer_id,
        expected_binding=state.binding,
        expected_channel=state.channel,
        expected_declarations=declarations_hash,
        public_key=public_key_bytes,
        key_type=key_type,
    )
    if proof_defect is not None:
        raise ConnectError(
            f"authentication_failed: {proof_defect} (§4.6 steps 1–2)",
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

    # ⚠ **The "authenticate peer_id vs the hello peer_id" arm is GONE**, and
    # its absence is a consequence of the fold rather than a relaxation.
    # The initiator sent no `hello`, so the connection holds **no earlier
    # claim** for this to disagree with: `authenticate` is the first and
    # only place the initiator names itself. What tied the handshake to one
    # key was never really this comparison anyway — it is the proof's
    # `binding`, which is fixed for the channel, plus step 3's derivation
    # above. A peer that kept this check would be comparing a field against
    # a value it had just assigned from the same field.

    # ------------------------------------------------------------------
    # ⚠ **Step 4, REVOCATION, is GONE** (revision 12). S-9 made a revoked
    # key's `authenticate` a `401 peer_revoked` — the last of §4.6's five
    # steps, and the position was normative: *"we know exactly who you are
    # and have stopped trusting that key"*, refused as a revocation rather
    # than as any of the four identification failures above. The proposal
    # withdraws S-9 (§0.4): **a stolen identity key is that identity**, and
    # to whoever dials its `peer_id` the thief *is* that peer (P-1
    # authenticates it) until the operator withdraws what policy and tokens
    # grant that identity. There are four steps again, and the injected
    # `key_revoked` predicate is off the signature entirely — a parameter
    # nothing reads is where a withdrawn mechanism quietly survives.

    state.remote_public_key_bytes = public_key_bytes

    # V7 v7.69 §4.5a — author every entity for this connection under the
    # negotiated active format (computed at hello). A SHA-384 home peer that
    # negotiated down to SHA-256 with a SHA-256-only initiator authors SHA-256
    # here, so grantee == author holds on this connection (§5.2).
    active_format = state.active_hash_format

    # ⛔ **THE RESPONDER NO LONGER AUTHENTICATES ITSELF HERE** (0.8.3.26).
    #
    # This built the responder's own `authenticate` entity — echoing the
    # initiator's nonce — and signed it, so the initiator could verify the
    # responder from the authenticate *response*. §4.1 moves that proof to
    # the **first frame**: *"the initiator authenticates the responder from
    # that frame (§4.7) **before it identifies itself**."*
    #
    # ⚠ **The order is the security property, not a tidying.** Under the old
    # flow the initiator sent its identity and its signature to a party it
    # had not authenticated, so any listener that completed a TCP connection
    # learned who was dialing. Now the responder proves itself first, and
    # §4.7's discovery-dial rule gives the caller a decision point before a
    # single identifying byte leaves.
    #
    # §4.4 is explicit about what is left here: *"the initial capability is
    # delivered in the EXECUTE_RESPONSE to the authenticate operation:
    # `result` is an entity of type `system/capability/grant`"*, with the
    # token, the granter identity and the capability signature in `included`.
    # That is all this response carries.
    our_identity_entity = create_identity_entity(local_keypair)

    # V7 v7.69 §1.8 (Task 1) — the capability grantee is the connecting peer's
    # *authored* identity hash, carried on the wire as the **session proof's**
    # signature `signer`. Use that entity verbatim; do NOT reconstruct the
    # grantee identity from wire (public_key, key_type) and re-hash it under a
    # local format — that manufactures a second content_hash form and is the
    # precise M3 cross-format mismatch (grantee ≠ author).
    #
    # ⚠ **The `signer` is read off the PROOF's signature now**, because that
    # is the signature §4.6 step 2 requires; the authenticate entity carries
    # none. The value is the same — one identity, floor-authored (§4.5a item
    # 1a) — and the §1.8 rail is the same: take the bytes the peer authored
    # rather than bytes we derived.
    # ⛔ **THIS TOOK THE FIRST `system/signature` IN `included`, AND THE
    # COMMENT ABOVE SAYS IT TAKES THE PROOF'S.** The two are the same only
    # when the frame carries exactly one signature — and `included` is the
    # initiator's to fill. A frame with a junk signature ahead of the real one
    # made `signer_hash` that junk's `signer`, so the **grantee of the
    # capability this handshake mints** was read from a field the caller
    # chose. The authority does not widen (a token whose grantee is not the
    # session's peer fails `grantee == author` at every later request, so it is
    # a self-denial rather than an escalation) but the session's own grant then
    # names an identity that is not its peer, and `system/peer/session`
    # records it.
    #
    # ⭐ **Found from `entity-core-rust`'s `ROUTING-2026-10-15-b` §5(b)**, which
    # flags the class for all three seats because §3a now puts a **second**
    # signature in every response's `included`: *"a `find(|e| e.entity_type ==
    # SIGNATURE)` anywhere near a response is now a coin flip."* This site is
    # on a **request** path, so §3a does not reach it — the defect predates
    # §3a and the packet is what made us look.
    #
    # **Target-matched, like every other signature in this protocol.** §4.6
    # step 2's signature is the one whose `target` is the proof's content
    # hash; `find_session_proof` already names the one admissible proof (C-5),
    # and the hash is recomputed rather than read off the wire for §5.2's
    # validate-before-trust.
    from entity_core.protocol.session_proof import PROOF_TYPE, find_session_proof

    _proof_dict, _proof_defect = find_session_proof(envelope.included)
    _proof_sig = None
    if _proof_defect is None and _proof_dict is not None:
        _proof_hash = _Entity(
            type=PROOF_TYPE,
            data=_proof_dict.get("data"),
            hash_algorithm=ALG_ECFV1_SHA256,
        ).compute_hash()
        _proof_sig = envelope.find_signature_for_target(_proof_hash)
    signer_hash = _normalize_hash(
        (_proof_sig or {}).get("data", {}).get("signer"),
    )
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
    #
    # -K §4.2: a previously minted token is handed back only while **its
    # issuance record is held** — after a restart under the same key the
    # session entity may name a token this peer no longer honors.
    #
    # §4.5a item 5: a held token authored under another format is never
    # reused. Decided here because `active_format` is negotiated in this
    # function; the caller cannot know it yet.
    if (
        held_capability is not None
        and held_capability[0].compute_hash()[0] == active_format
        and holds_issuance_record(held_capability[0].compute_hash())
        and _handshake_token_is_reusable(
            held_capability[0], now_for_mint, hash_is_revoked, expires_in_ms,
        )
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
        _record_or_fail(record_issuance, capability_entity)
        minted_fresh = True

    cap_hash = capability_entity.compute_hash()

    state.phase = "established"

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
        # Our identity, which the initiator already verified from the first
        # frame — carried because the capability's `granter` names it and a
        # verifier resolves the chain from `included` (§5.5).
        our_identity_entity.to_dict(),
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


#: core `-E` E1: `connect:renew`'s params type, beside `authenticate`'s (§3.8).
RENEW_TYPE = "system/protocol/connect/renew"


def renew_replaces(params: Any) -> bytes | None:
    """§4.7 step 4 (Structure) over a `renew`'s params: its `replaces`, or ``None``.

    Core `-E` Amendment 1 ruling 3: *"params whose entity `type` is not
    `system/protocol/connect/renew`, or whose `replaces` is absent or not a
    `system/hash`, are **400 `invalid_request`**"*, judged **before** the
    proof steps. Returns ``ZERO_HASH`` itself when the params name it, so the
    caller compares one value with the last-delivered record.

    A `replaces` under a format this peer does not run is refused here too:
    it could never equal a token this peer delivered, and go judges it the
    same way (``renewReplaces``, its ``hash.FromBytes`` failing).
    """
    from entity_core.utils.ecf import HASH_OK, ZERO_HASH, hash_form, is_zero_hash

    if not isinstance(params, dict) or params.get("type") != RENEW_TYPE:
        return None
    data = params.get("data")
    if not isinstance(data, dict):
        return None
    replaces = data.get("replaces")
    if is_zero_hash(replaces):
        return ZERO_HASH
    if not isinstance(replaces, (bytes, bytearray)) or hash_form(replaces) != HASH_OK:
        return None
    return bytes(replaces)


def renew_declarations(params: dict[str, Any], active_format: int) -> bytes:
    """The content hash a `renew` proof's `declarations` must name.

    **Recomputed from the received `{type, data}`**, never read off
    ``params["content_hash"]`` (§5.2 validate-before-trust, as K-2's
    `authenticate` arm does), and under the session's **active** format:
    Amendment 1 ruling 2 says the params are authored under it, so params
    authored under another format are named by no proof this accepts.

    ⚠ go recomputes under the format the params carry
    (``renewDeclarationsHold``), so a `renew` authored under a supported
    format other than the active one is `200` there and `401` here. Logged as
    `SA-PY-149` and routed, not settled locally.
    """
    data = params.get("data")
    return Entity(
        type=RENEW_TYPE,
        data=data if isinstance(data, dict) else {},
        hash_algorithm=active_format,
    ).compute_hash()


def handle_connect_renew(
    local_keypair: Keypair,
    grantee_identity: _Entity,
    grants: list[Grant],
    *,
    active_format: int | None,
    expires_in_ms: int | None,
    now_ms: int,
    hash_is_revoked: Callable[[bytes], bool] | None = None,
    record_issuance: Callable[[_Entity], Any],
) -> tuple[ExecuteResponse, list[dict[str, Any]], _Entity]:
    """S-6 — the mint `connect:renew` delivers, once §4.6's three steps pass.

    Returns ``(response, included, capability_entity)``. The caller owns
    everything this cannot see: the session, the rate bound, the params'
    structure, the proof (steps 1–2), the token replaced (step 3), and the
    §4.4 assembly.

    ⭐ **A `renew` always mints `[MUST]`** (core `-E` Amendment 1 ruling 1):
    §4.2's *"MAY return a previously minted token"* is `authenticate`'s only.
    A held token handed back would leave `replaces` the last-delivered token,
    so the same `renew` would pass step 3 again, and two conformant granters
    would answer its second presentation `200` and `403`.

    ⛔ **This handed back the held token under unchanged policy** (validator
    pass 7b, ``xsubd_an_owner_rooted_token_delivers_under_default_grants``),
    because an unsigned `renew` minting fresh revoked, under -P, a token its
    holder was still using. A signed `renew` is the holder's own act naming
    the token it replaces, so that revocation is what it asked for, and the
    reuse is gone.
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
    # -K §4.2: *"The token it mints, at `authenticate` or `renew`, is
    # recorded before the response is sent."*
    _record_or_fail(record_issuance, capability_entity)
    return _renew_response(
        capability_entity, granter_identity, grantee_identity, cap_signature,
    )


def _renew_response(
    capability_entity: _Entity,
    granter_identity: _Entity,
    grantee_identity: _Entity,
    cap_signature: _Entity,
) -> tuple[ExecuteResponse, list[dict[str, Any]], _Entity]:
    """`connect:renew`'s grant result and its ``included``."""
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


# ⛔ **`create_connect_hello_execute` is GONE** (0.8.3.26). The initiator
# sends no hello: the responder's first frame carries the only one, and the
# initiator's declaration rides on `authenticate`. With it goes the 32-byte
# nonce it generated — `h` is the freshness now, and it is not issued by
# anybody.


def create_connect_authenticate_execute(
    keypair: Keypair,
    binding: bytes,
    *,
    channel: str = "ecs",
    algorithm: int | None = None,
    protocols: list[str] | None = None,
    hash_formats: list[str] | None = None,
    key_types: list[str] | None = None,
    now_ms: int | None = None,
    grant: tuple[bytes, list[dict[str, Any]]] | None = None,
) -> tuple[Execute, list[dict[str, Any]]]:
    """The initiator's `authenticate`, with its declaration and its proof.

    ``grant`` is ``(token hash, the token's entities)``: §3.8's
    ``authenticate.grant``, the bare record ``{token}``, with the token, its
    signature and the granter's identity carried in ``included`` (core §4.4,
    *"Both ends grant by one rule"*; G-25m-1).

    > *"Having authenticated the responder (§4.7), the initiator sends
    > `authenticate` — an EXECUTE on `system/protocol/connect` with no
    > `author` and no `capability`, params the `authenticate` entity (§3.8),
    > `included` its `system/peer`, its `session-proof` (`role:
    > "initiator"`) and the signature — and MAY pipeline EXECUTEs behind
    > it."*

    Returns the EXECUTE and the three entities for `envelope.included`.

    ⚠ **The declaration is part of this frame now**, which is the half an
    implementer carrying the old shape forward would miss: §4.5's
    negotiation is *"computed from the two declarations: the responder's
    `hello` … and the initiator's `authenticate`"*, so `protocols` and
    `timestamp` are required members here (§3.8) and `hash_formats` /
    `key_types` are how this peer says what it can do. The pre-fold
    `authenticate` carried `{peer_id, public_key, key_type, nonce}` and
    nothing else, because the declaration had already crossed on a hello
    this revision deleted.

    ⚠ **Authored at the floor** (§4.5a item 1b): `authenticate` crosses
    before a format is negotiated. ``algorithm`` therefore does **not**
    author this entity — it is the active format for everything *after*
    establishment, and it is a parameter only so a caller that has computed
    it does not have to thread it separately.
    """
    now = now_ms if now_ms is not None else int(time.time() * 1000)
    data: dict[str, Any] = {
        "peer_id": keypair.peer_id,
        "public_key": keypair.public_key_bytes(),
        "key_type": keypair.key_type,
        "protocols": list(protocols) if protocols else list(ADVERTISED_PROTOCOLS),
        "timestamp": Uint(now),
        "hash_formats": (
            list(hash_formats) if hash_formats is not None
            else default_advertised_hash_formats()
        ),
        "key_types": (
            list(key_types) if key_types is not None
            else list(DEFAULT_ADVERTISED_KEY_TYPES)
        ),
    }
    if grant is not None:
        # In the declaration, before the proof is built over it (K-2).
        data["grant"] = {"token": bytes(grant[0])}
    authenticate_entity = Entity(
        type="system/protocol/connect/authenticate",
        data=data,
        hash_algorithm=ALG_ECFV1_SHA256,
    )

    # The proof is what the signature covers (§4.6 step 2), and its
    # `binding` is this channel's value — so this frame is usable on exactly
    # one session.
    from entity_core.protocol.session_proof import (
        ROLE_INITIATOR,
        build_session_proof,
    )

    # K-2 (channel §3, DRAFT 3): the proof covers the declaration it travels
    # with — here the `authenticate` params entity, built immediately above,
    # so the proof and the declaration cannot disagree by construction.
    proof = build_session_proof(
        keypair, ROLE_INITIATOR, binding, channel,
        authenticate_entity.compute_hash(),
    )

    execute = Execute.create(
        uri=CONNECT_URI,
        operation="authenticate",
        params=authenticate_entity.to_dict(),
    )
    # ⛔ The params entity above was floor-authored and the ROOT was not: a
    # caller's `execute.to_entity()` hashed it under the home, so a SHA-384
    # py's authenticate reached go `6bd9be7f` at 0x01 and was refused at step
    # 4. The floor is pinned on the Execute, so no caller can forget it.
    execute.hash_algorithm = ALG_ECFV1_SHA256
    included = proof.included()
    if grant is not None:
        seen = {bytes(e["content_hash"]) for e in included if e.get("content_hash")}
        for entity_dict in grant[1]:
            h = entity_dict.get("content_hash")
            if h is None or bytes(h) not in seen:
                included.append(entity_dict)
    return execute, included


def create_connect_renew_execute(
    keypair: Keypair,
    binding: bytes,
    *,
    channel: str,
    replaces: bytes,
    algorithm: int = ALG_ECFV1_SHA256,
) -> tuple[Execute, list[dict[str, Any]]]:
    """A signed `connect:renew` (core `-E` E1, with Amendment 1).

    > *"Its params are a `system/protocol/connect/renew` entity and its
    > `included` carries the sender's `system/peer`, one `session-proof` with
    > `role: "renew"`, and the signature over it."*

    ``replaces`` is the handshake token this peer holds from the granter, or
    ``ZERO_HASH`` when it holds none. ``algorithm`` is the session's active
    format: the params, the proof and the signature are authored under it
    (Amendment 1 ruling 2), and the carried identity stays the floor's.
    Returns the EXECUTE (no `author`, no `capability`, §4.2a) and the three
    entities for `envelope.included`.
    """
    from entity_core.protocol.session_proof import ROLE_RENEW, build_session_proof

    params = Entity(
        type=RENEW_TYPE,
        data={"replaces": bytes(replaces)},
        hash_algorithm=algorithm,
    )
    proof = build_session_proof(
        keypair, ROLE_RENEW, binding, channel, params.compute_hash(),
        algorithm=algorithm,
    )
    execute = Execute.create(
        uri=CONNECT_URI, operation="renew", params=params.to_dict(),
    )
    execute.hash_algorithm = algorithm
    return execute, proof.included()


def verify_connect_authenticate_response(
    response_result: dict[str, Any],
    envelope: Envelope,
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
        expected_peer_id: Optional expected peer ID for verification.

    ⚠ **`our_nonce` is gone from the signature, and it had already been dead
    for a release line** — its own docstring said *"unused in new flow, kept
    for API compatibility"*. There is no API to be compatible with here (this
    is an internal handshake helper), and a parameter nothing reads is a
    parameter the next caller passes something wrong to.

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
    #
    # ⛔ **F159's shape, initiator side** (§5.2 `signature_verifies`,
    # 0.8.3.29). This took the first signature over the capability *by
    # target alone* and raised `ConnectError` if it did not verify — so one
    # planted signature over the granted capability's hash aborted the
    # initiator's own handshake. The named signer here is the granter: the
    # remote server, whose key type comes from its `peer_id`.
    capability_hash = capability_dict.get("content_hash")
    if capability_hash:
        capability_hash = _normalize_hash(capability_hash)
        from entity_core.crypto.identity import decode_peer_id
        from entity_core.protocol.signature_binding import signatures_over

        # `granter_hash` above is the capability's own `granter` — the
        # named signer, already resolved to the identity whose key is
        # `public_key_bytes`.
        candidates = signatures_over(
            capability_hash, granter_hash, envelope.included,
        )
        if candidates:
            try:
                granter_key_type, _ht, _d = decode_peer_id(remote_peer_id)
                if not any(
                    isinstance(sig.get("data", {}).get("signature"), bytes)
                    and verify_for_key_type(
                        granter_key_type,
                        public_key_bytes,
                        capability_hash,
                        sig["data"]["signature"],
                    )
                    for sig in candidates
                ):
                    raise ConnectError("Invalid capability signature")
            except ConnectError:
                raise
            except Exception as e:
                logger.warning(f"Capability signature verification failed: {e}")

    return remote_peer_id, public_key_bytes, token_hash
