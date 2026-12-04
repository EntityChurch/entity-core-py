"""Core Protocol message types.

Protocol Messages (only two wire message types):
- EXECUTE: Universal operation request
- EXECUTE_RESPONSE: Operation result

Connect hello/authenticate are carried as EXECUTE operations, not separate types.

Architecture:
- Refless architecture: author and capability are in data, not refs
- Signature found via target-matching in envelope's included map
- author, capability, and token are bytes (Hash), not strings
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

# Forward declaration for type hints
from typing import TYPE_CHECKING, Any

from entity_core.primitives import TreePath, Uint
from entity_core.protocol.bounds import Bounds
from entity_core.utils.ecf import (
    Hash,
    compute_ecf_hash,
    get_default_hash_algorithm,
)

if TYPE_CHECKING:
    from entity_core.protocol.delivery import DeliverySpec
    from entity_core.protocol.durability import DurabilityRequest, DurabilityResult


@dataclass
class ResourceTarget:
    """system/protocol/resource-target.

    Enables dispatch-level resource authorization by specifying which
    resources the request intends to access.

    Attributes:
        targets: List of resource path patterns the request targets.
        exclude: Optional list of patterns to exclude from targets.
    """

    TYPE_NAME = "system/protocol/resource-target"

    targets: list[TreePath]
    exclude: list[TreePath] | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert to wire format."""
        result: dict[str, Any] = {"targets": self.targets}
        if self.exclude:
            result["exclude"] = self.exclude
        return result

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ResourceTarget:
        """Parse from wire format."""
        return cls(
            targets=data.get("targets", []),
            exclude=data.get("exclude"),
        )


def compute_content_hash(
    type_str: str, data: Any, algorithm: int | None = None,
) -> Hash:
    """Compute content hash for an entity.

    Args:
        type_str: Entity type.
        data: Entity data (dict, or any CBOR-encodable value for
            primitive-typed entities).
        algorithm: V7 v7.69 §4.5a content_hash_format to author under.
            ``None`` uses the process-global default (connection-bound
            callers thread the negotiated active format).

    Returns:
        Hash as bytes (algorithm byte + digest).
    """
    if algorithm is None:
        algorithm = get_default_hash_algorithm()
    hashable = {"type": type_str, "data": data}
    return compute_ecf_hash(hashable, algorithm)


#: Each declared member of `system/protocol/execute`, and the Python type its
#: wire type decodes to. **This mirrors the type definition and nothing else** —
#: a member added there without a row here is a member nothing checks.
_EXECUTE_MEMBER_TYPES: dict[str, tuple[type, ...]] = {
    "request_id": (str,),
    "uri": (str,),
    "operation": (str,),
    "bounds": (dict,),
    "author": (bytes, bytearray),
    "capability": (bytes, bytearray),
    "audience": (str,),
    "expires_at": (int,),
    "once": (bool,),
    "resource": (dict,),
    "deliver_to": (dict,),
    "deliver_token": (bytes, bytearray),
    "durability_request": (dict,),
}


def execute_root_decode_defect(data: Any) -> str | None:
    """Does this EXECUTE's `data` decode as an EXECUTE? ``None`` if it does.

    > **§4.11 / §3a's F114.** *"A frame whose root did not decode but whose
    > `request_id` was read is refused with `request_id` and no `request`."*

    ⛔ **This check exists because PYTHON IS THE SEAT THAT HAS TO WRITE IT.**
    In go the root is decoded into `ExecuteData` and a member of the wrong CBOR
    type fails the decode before any dispatch runs — the refusal is free. Here
    `data.get("operation")` returns whatever arrived, so an `operation` that is
    the **integer 5** flows all the way to `verify_request_integrity` and is
    refused `401 authentication_failed` for having no `author`: *the right
    status for the wrong reason, from the wrong layer, with a remedy
    (authenticate) that cannot help a caller whose frame is malformed.*
    Measured by go's `session_undecoded_root_refused_with_request_id`.

    ⚠ **Type mismatches on PRESENT members only, which is exactly what "does
    not decode" means in the typed seats.** A *missing* `request_id` decodes in
    go to `""` and dispatches, so refusing absence here would make this peer
    stricter than the cohort on an input no rule names — and the whole point of
    mirroring the typed decode is that the three seats refuse the same frames.

    ⚠ **`bool` is checked before `int`** by listing it in its own row: in
    Python `True` *is* an `int`, so an `expires_at` of `True` would pass an
    `isinstance(..., int)` test. The guard is below, not in the table.
    """
    if not isinstance(data, dict):
        return "the EXECUTE root carries no `data` object"
    for member, expected in _EXECUTE_MEMBER_TYPES.items():
        if member not in data:
            continue
        value = data[member]
        if expected == (int,):
            # `primitive/uint`: an integer, and **not** a bool masquerading as
            # one. Negative is a defect too — the declared type is unsigned.
            if isinstance(value, bool) or not isinstance(value, int):
                return (
                    f"`{member}` is {type(value).__name__}, and the type "
                    f"declares `primitive/uint`"
                )
            if value < 0:
                return f"`{member}` is negative, and `primitive/uint` is not"
            continue
        if expected == (bool,):
            if not isinstance(value, bool):
                return (
                    f"`{member}` is {type(value).__name__}, and the type "
                    f"declares `primitive/bool`"
                )
            continue
        if not isinstance(value, expected):
            return (
                f"`{member}` is {type(value).__name__}, and the type declares "
                f"{' or '.join(t.__name__ for t in expected)}"
            )
    return None


def recomputable_root_hash(root: Any) -> bytes | None:
    """The `request` a pre-admission refusal names (§3a, **F117**), or ``None``.

    > **Carried-request DRAFT 4, F117.** *"**A root whose content hash the
    > responder can compute, under the format received, is named by that
    > hash**, whatever it is refused for: its encoding, its hash, fields that
    > do not type as an EXECUTE, a required member missing. … A root whose hash
    > **cannot** be computed but whose `request_id` was read is refused with
    > `request_id` and no `request`."*
    >
    > *"A response names its request by the strongest name the responder holds.
    > The hash matches exactly the bytes the author sent and needs no *exactly
    > one* test; the `request_id` match is the fallback for a root no one can
    > hash, **never a second way to name one that can be**. One rule instead of
    > a judgement of how far a frame decoded."*

    ⛔ **F117 WITHDREW the reading this seat shipped first**, which was DRAFT
    3's F114: name the hash when the root decoded *as an EXECUTE*, and fall to
    `request_id` otherwise. go and keystone's spike read it the same way, and
    arch replaced all three with one rule. The old reading made the naming
    depend on **how far a frame decoded** — a judgement each seat made
    differently, and go's `session_undecoded_root_refused_with_request_id`
    still asserts it.

    **The predicate is simply "can this be hashed":** a `type` string and a
    `data` value. ``None`` is a root that never became an entity at all, which
    is the fallback arm and, at this seat, is only reachable for a root with no
    `type` — see `SA-PY-93` for why the arm may be empty in practice.

    ⚠ **Hashed under the root's CLAIMED format**, read off the format byte of
    whatever `content_hash` it presented. *"Under the format received"* — a
    refusal naming a hash computed under some other format names a value the
    caller computed for nothing, and the format byte is the one part of a
    failed `content_hash` that is still information (§1.2).

    ⚠ **Recomputed, never read off `content_hash`.** On the path this rule
    exists for, the frame was refused *because* a hash did not bind, so the
    carried value is precisely the one not to trust. The two agree everywhere
    else, which is exactly why reading the field would pass every test but the
    one that matters. (rust found the same shape at its own naming sites and
    says so in its `-15-b` §3.)
    """
    if not isinstance(root, dict):
        return None
    root_type = root.get("type")
    root_data = root.get("data")
    if not isinstance(root_type, str) or root_data is None:
        return None
    claimed = root.get("content_hash")
    algorithm = (
        claimed[0] if isinstance(claimed, (bytes, bytearray)) and claimed else None
    )
    try:
        return compute_content_hash(root_type, root_data, algorithm)
    except Exception:
        # Best-effort by construction: these bytes are untrusted and the
        # connection may be closing. A root that cannot be hashed names
        # nothing, which is F117's fallback arm, not a failure to report.
        return None


def readable_request_id(data: Any) -> str:
    """The `request_id` a refusal of an undecodable root can correlate by.

    ``""`` when there is none to read, which is §4.11's uncorrelated refusal.
    **A non-string id is not coerced** — correlating by `str(42)` would answer
    a caller that never asked, and the honest alternative is an empty id.
    """
    if not isinstance(data, dict):
        return ""
    candidate = data.get("request_id")
    return candidate if isinstance(candidate, str) else ""


def _as_entity(value: Any) -> dict[str, Any]:
    """Normalize a value to entity shape ``{type, data, content_hash}``.

    Per ENTITY-CORE-PROTOCOL-V7 §3.4, the ``params`` field of EXECUTE and
    the ``result`` field of EXECUTE_RESPONSE are typed as ``entity`` —
    they MUST appear on the wire as materialized entities, not raw data
    values. Internal handler code commonly passes raw dicts or produces
    partial entity shapes (``{type, data}`` without ``content_hash``);
    this helper normalizes both into a spec-compliant envelope.

    Rules:
    - dict with ``type`` + ``data`` keys -> keep the shape; fill in
      ``content_hash`` if missing.
    - anything else -> wrap as ``primitive/any`` with the original value
      as ``data``.

    This is the send-side shim. Receivers that see legacy raw-dict
    params on the wire still work because every handler has a
    ``params.get("data", params)`` fallback.
    """
    if isinstance(value, dict) and "type" in value and "data" in value:
        entity_type = value["type"]
        entity_data = value["data"]
        return {
            "type": entity_type,
            "data": entity_data,
            "content_hash": value.get("content_hash")
            or compute_content_hash(entity_type, entity_data),
        }
    return {
        "type": "primitive/any",
        "data": value,
        "content_hash": compute_content_hash("primitive/any", value),
    }


def unwrap_entity(value: Any) -> Any:
    """Inverse of :func:`_as_entity` for use on the receive side.

    If ``value`` is an entity envelope ``{type, data, content_hash}``,
    returns the inner ``data``. Otherwise returns ``value`` unchanged —
    tolerates legacy raw-dict senders during the transition.

    Keeping internal code (handlers, protocol consumers) working against
    raw dicts simplifies the change: the wire contract is fixed in one
    place without rippling through every handler.
    """
    if (
        isinstance(value, dict)
        and "type" in value
        and "data" in value
        and "content_hash" in value
    ):
        return value["data"]
    return value


@dataclass
class Execute:
    """Operation request message.

    The universal operation message. Uses path-based routing to dispatch
    to appropriate handlers.

    Required fields: request_id, uri, operation, params
    Optional fields: author, capability, audience, expires_at, once, resource,
    deliver_to, deliver_token

    ⛔ **`stream` is GONE** (2026-10-15). It was declared on this dataclass and
    written to the wire whenever set — and **§3.2 declares no such member**,
    nothing in this tree ever set it, and no counterpart reads it. An invented
    wire field with no producer is exactly what *"do not invent wire formats,
    primitives, opcodes or handler semantics with no proposal behind them"*
    forbids, and `AGENTS.md` says to delete rather than keep it.
    **Found by `tests/unit/test_a_published_type_matches_the_wire.py` on its
    first run** — and it is the one member of the class **go's §12.3 census
    cannot see**, because the census compares two *declarations* and neither
    seat declared `stream`: only a check that reads the WRITER finds a field
    nobody admits.

    - author and capability are bytes (Hash) in data, not refs
    - Signature found via target-matching, not in refs
    - resource field enables dispatch-level resource authorization
    - deliver_to/deliver_token enable async result delivery (v7.8 inbox)
    """

    request_id: str
    uri: TreePath
    operation: str
    params: Any  # Any JSON value (required per spec 2.4)
    bounds: Bounds | None = None  # Resource bounds

    # Authentication fields (in data per refless architecture)
    author: Hash | None = None  # Hash of author identity
    capability: Hash | None = None  # Hash of capability token
    #: ⭐ **§3.2 `audience` — the peer this request is for, REQUIRED with
    #: `author` (0.8.3.26), and this peer did not carry it at all.**
    #:
    #: > *"`audience` names the peer the request is for `[MUST]` … It is
    #: > inside the signed entity, so a request taken off its session is
    #: > valid at no other peer; §6.5's address gate refuses `audience` ≠ the
    #: > local peer **`400 invalid_request`**."*
    #:
    #: ⛔ **It is the per-request half of the property the session gives per
    #: connection**, and without it an authored EXECUTE this peer signs is
    #: valid at **every** peer that does not check — so a counterpart that
    #: relays or replays one elsewhere is presenting a correctly signed
    #: request to a peer it was never for. The session makes the *carrier*
    #: unforgeable; `audience` makes the *request* unportable. Having one
    #: without the other is exactly the gap a reader of §4.2a alone would
    #: not notice, because §4.2a is about the session.
    #:
    #: A `system/peer-id` string (§3.2's declaration), not a hash — the one
    #: authentication field on this type that is not a `system/hash`.
    audience: str | None = None

    #: ⭐ **§3 — the AUTHOR'S DEADLINE, signed with the request.**
    #:
    #: > *"`expires_at` is the author's deadline, signed with the request. It
    #: > is judged by §5.5's one validity predicate: the request is expired at
    #: > or past `expires_at + S`, and is refused `403 request_expired`
    #: > **immediately after the signature step**."*
    #:
    #: ⛔ **This is what replaces the core record of every request.** Revisions
    #: 1–12 kept one for up to 7 days in every peer; revision 13 deleted it and
    #: made the session the only replay defense, which forced *"a session
    #: carries only frames its authenticated peer authored"* — and with it the
    #: relay's last hop becoming an INBOX deposit, no relayed request at a peer
    #: without INBOX, nothing carried by hand or stored runnable in core, and
    #: two identities needing two sessions. **The bound moves into the object,
    #: where the author sets it and no receiver stores anything.**
    #:
    #: ⚠ **It is the AUTHOR's, so it is judged AFTER the signature.** Judged
    #: earlier it is a field anyone on the path could have set — *"a request
    #: that is both forged and expired is a forgery first."*
    expires_at: int | None = None

    #: ⭐ **§4.2b — AT-MOST-ONCE, at the author's request.**
    #:
    #: > *"A request with `once: true` executes at most once at its `audience`
    #: > before its `expires_at`, or is refused."*
    #:
    #: **The receiver cannot know which requests need it; the author can.** A
    #: receiver-side guarantee has to record all of them, which is the cost
    #: this proposal exists to remove. One signed field moves the choice to the
    #: party that knows.
    #:
    #: ⚠ **This peer does NOT offer `once`** — it refuses it, `501
    #: once_unsupported`, which §6 Q-5 makes the floor: *"a peer MAY offer it
    #: and MUST refuse it if it does not. The refusal is what keeps the
    #: guarantee honest."* The field is carried on this type so the refusal can
    #: read it; nothing in this peer sets it, because *"an author MUST NOT send
    #: `once` to a peer that has not declared it"* (RP-2) and we have no
    #: counterpart declaring `once_max_ms` to send it to.
    once: bool | None = None

    # Resource authorization
    resource: ResourceTarget | None = None  # Resource targets for dispatch-level auth

    # V7.8 Inbox Extension: Async delivery
    deliver_to: DeliverySpec | None = None  # Where to deliver async results
    deliver_token: Hash | None = None  # Capability authorizing inbox delivery

    # EXTENSION-DURABILITY §2: optional request-side durability marker.
    # Additive and independent of deliver_to — durability-unaware callers
    # never set it and are unaffected. The extension is exploratory and
    # optional; peers that don't install it are unaffected by this field.
    durability_request: DurabilityRequest | None = None

    TYPE = "system/protocol/execute"

    @classmethod
    def create(
        cls,
        uri: str,
        operation: str,
        params: dict[str, Any] | None = None,
        bounds: Bounds | None = None,
        resource: ResourceTarget | None = None,
        deliver_to: DeliverySpec | None = None,
        deliver_token: Hash | None = None,
        durability_request: DurabilityRequest | None = None,
    ) -> Execute:
        """Create an EXECUTE with fresh request_id.

        Args:
            uri: Target entity URI.
            operation: Operation to perform (read, write, list, etc.).
            params: Operation-specific parameters.
            bounds: Resource bounds.
            resource: Resource targets for dispatch-level auth.
            deliver_to: Async delivery destination (v7.8 inbox).
            deliver_token: Capability authorizing inbox delivery.

        Returns:
            An Execute message ready to send.
        """
        return cls(
            request_id=str(uuid.uuid4()),
            uri=uri,
            operation=operation,
            params=params if params is not None else {},
            bounds=bounds,
            resource=resource,
            deliver_to=deliver_to,
            deliver_token=deliver_token,
            durability_request=durability_request,
        )

    def to_entity(self, algorithm: int | None = None) -> dict[str, Any]:
        """Convert to entity dictionary for wire transmission.

        Per §3.4, ``params`` is entity-typed on the wire: emit as
        ``{type, data, content_hash}`` even when handlers passed a raw
        dict internally.

        ``algorithm`` (V7 v7.69 §4.5a) is the connection's active
        content_hash_format; ``None`` uses the process-global default.
        The execute root hash is what the request signature targets, so a
        connection-bound caller MUST pass the negotiated active format.
        """
        data: dict[str, Any] = {
            "request_id": self.request_id,
            "uri": self.uri,
            "operation": self.operation,
            "params": _as_entity(self.params),
        }
        if self.bounds is not None:
            bounds_dict = self.bounds.to_dict()
            if bounds_dict:  # Only include if non-empty
                data["bounds"] = bounds_dict
        if self.author:
            data["author"] = self.author
        if self.capability:
            data["capability"] = self.capability
        if self.audience:
            data["audience"] = self.audience
        if self.expires_at is not None:
            data["expires_at"] = Uint(self.expires_at)
        if self.once is not None:
            data["once"] = self.once
        if self.resource is not None:
            data["resource"] = self.resource.to_dict()
        if self.deliver_to is not None:
            data["deliver_to"] = self.deliver_to.to_dict()
        if self.deliver_token is not None:
            data["deliver_token"] = self.deliver_token
        if self.durability_request is not None:
            data["durability_request"] = self.durability_request.to_dict()
        h = compute_content_hash(self.TYPE, data, algorithm)
        return {
            "type": self.TYPE,
            "data": data,
            "content_hash": h,
        }

    @classmethod
    def from_entity(cls, entity: dict[str, Any]) -> Execute:
        """Parse from entity dictionary.

        Per §3.4 ``params`` is entity-shaped on the wire. We keep it
        entity-shaped here — connect authenticate needs the envelope's
        ``content_hash`` for signature target-matching, and handlers
        that want just the payload use ``params.get("data", params)``.
        """
        from entity_core.protocol.delivery import DeliverySpec
        from entity_core.protocol.durability import DurabilityRequest

        data = entity["data"]
        bounds_data = data.get("bounds")
        resource_data = data.get("resource")
        deliver_to_data = data.get("deliver_to")
        durability_data = data.get("durability_request")
        return cls(
            request_id=data["request_id"],
            uri=data["uri"],
            operation=data["operation"],
            params=data.get("params", {}),
            bounds=Bounds.from_dict(bounds_data) if bounds_data else None,
            author=data.get("author"),
            capability=data.get("capability"),
            audience=data.get("audience"),
            expires_at=data.get("expires_at"),
            once=data.get("once"),
            resource=ResourceTarget.from_dict(resource_data) if resource_data else None,
            deliver_to=DeliverySpec.from_dict(deliver_to_data) if deliver_to_data else None,
            deliver_token=data.get("deliver_token"),
            durability_request=(
                DurabilityRequest.from_dict(durability_data)
                if durability_data
                else None
            ),
        )


@dataclass
class ExecuteResponse:
    """Operation result message.

    Contains the result of an EXECUTE request.
    Status codes follow HTTP conventions (200=success, 403=forbidden, etc.).

    EXECUTE_RESPONSE has exactly 3 fields: request_id, status, result.
    For connect authenticate, the token is in result.data.token (not at this level).
    """

    request_id: str
    status: Uint  # HTTP-style: 200, 403, 404, 500 (always positive)
    result: Any  # Entity (with type, data, content_hash) or error details

    # EXTENSION-DURABILITY §5: the pinned durability field. Optional
    # and additive — present only when a durability/deliver_to request
    # was reconciled; durability-unaware consumers ignore it.
    durability: DurabilityResult | None = None

    #: ⭐ **§3a — the content hash of the EXECUTE this answers.**
    #:
    #: > *"Every EXECUTE_RESPONSE is signed by its responder `[MUST]`, with a
    #: > `system/signature` over the response's content hash in `included`,
    #: > found by target-matching exactly as an EXECUTE's is, and **carries
    #: > `request`**, the content hash of the EXECUTE it answers, computed over
    #: > the bytes received, under the format they were encoded in."*
    #:
    #: ⛔ **A response was the only statement on the wire that claimed an
    #: origin and verified by nothing of its own.** Before `0.8.3.26` a party
    #: on the path could alter one; since `0.8.3.26` only the channel prevents
    #: it. §3a closes a gap every version has had, and it is the request's own
    #: rule turned around (DC-4): *a thing verifies by its own bytes, whatever
    #: carried it.*
    #:
    #: ⚠ **Correlation, not just integrity.** On a session a caller routes by
    #: `request_id` (§6.11 (b)) — and **two authors on one session may choose
    #: the same `request_id`**, which §4.2a now permits. `request` is what
    #: tells them apart, so a caller that verified the signature and skipped
    #: this field would accept the wrong author's answer.
    #:
    #: ⚠ **Set at the WIRE boundary, not by the handlers.** It is
    #: :meth:`Peer._send_locked`'s, so no response path can forget it — and
    #: that is deliberate: 38 call sites each remembering a MUST is 38 chances
    #: to ship an unsigned refusal, which is exactly the defect go found in
    #: its own build (five unsigned refusals, all on paths no check drove).
    request: bytes | None = None

    # v3.6 F4-cycle wire-shape: the outer wire envelope's `included`
    # map, surfaced on the response object so wire-level consumers
    # (Connection.execute callers) can read the bundle that handlers
    # delivered via the envelope_included hoist. Populated by
    # Connection.execute from response_env.included; None for
    # responses that didn't carry an outer envelope bundle. This is
    # not part of the wire entity itself (which has exactly 3 fields
    # per V4 §3.3) — it's an out-of-band carry-along for receiver
    # convenience, mirroring ExecuteResult.envelope_included on the
    # in-process side.
    envelope_included: dict[bytes, dict[str, Any]] | None = None

    TYPE = "system/protocol/execute/response"

    @classmethod
    def success(cls, request_id: str, result: Any) -> ExecuteResponse:
        """Create a successful response."""
        return cls(request_id=request_id, status=Uint(200), result=result)

    @classmethod
    def not_found(cls, request_id: str, message: str = "Not found") -> ExecuteResponse:
        """A 404 raised **inside** a registered handler — the entity is absent.

        §3.3's 404 row (0.8.2.7) draws the line explicitly: this is *"a domain
        outcome carrying the domain's own code, not this row"*, and it stays
        `not_found`. The row's default `handler_not_found` belongs to the
        dispatch boundary and is :meth:`handler_not_found` below.
        """
        return cls(request_id=request_id, status=Uint(404), result={"code": "not_found", "message": message})

    @classmethod
    def handler_not_found(
        cls, request_id: str, message: str = "No handler registered"
    ) -> ExecuteResponse:
        """The §3.3 / §6.2 404 row: **no handler is registered** at the path.

        Named for its **input**, not for its status, and that is the whole
        point of it being a second constructor rather than a `code=` parameter
        on :meth:`not_found`. Two lessons converge here:

        * *A default argument is a wire decision with no call site to review
          it* — `bad_request` and CE-1's `forbidden()` both hid a spec value
          behind a construct the call site does not write. A `code=` default on
          `not_found` would have rebuilt that hiding place at the third site in
          three weeks.
        * *A helper named for a status silently enrolls every caller in a
          class.* `not_found` had four call sites: **one** is this row and
          three are entity-level domain 404s. They are indistinguishable at a
          status-named factory and self-evident at an input-named one.

        `handler_not_found` was already normative in five homes before §3.3
        tabulated it (§6.2 twice, §5.2a's MUST NOT, §6.7 RT-8, §9.1), and
        `entity-core-rust` — which holds two tests pinning the string —
        `entity-core-keystone`'s 46 peers and `entity-browser-rust` all emit
        it. py emitted `not_found` and was, with go, the divergence.
        """
        return cls(
            request_id=request_id,
            status=Uint(404),
            result={"code": "handler_not_found", "message": message},
        )

    @classmethod
    def forbidden(cls, request_id: str, message: str = "Forbidden") -> ExecuteResponse:
        """Create a 403 forbidden response.

        V7 §3.3 line 736 canonical example for 403 `code` is
        `capability_denied`. Used as both the wire response body code and
        the EXTENSION-CONTINUATION v1.20 §3.10.3 `{reason}` for the
        rejected-variant chain-error marker (the `{reason}` IS the body
        `code` per §3.10.5 single-rule). Three-way concur cross-impl as of
        v1.19 ratification — Python migrated from the prior HTTP-family
        `forbidden` to the V7-canonical identifier in the same PR as
        WB-27 receiver-side rejected-marker bind.
        """
        return cls(
            request_id=request_id, status=Uint(403),
            result={"code": "capability_denied", "message": message},
        )

    @classmethod
    def permission_denied(
        cls, request_id: str, message: str = "Handler grant missing or invalid",
    ) -> ExecuteResponse:
        """The §6.1 / §6.8 403 row: **the executing handler's own grant** is
        missing or fails §6.8 validation (0.8.3.6, code pinned 0.8.3.13).

        Named for its input, on :meth:`handler_not_found`'s precedent, because
        it shares a status with :meth:`forbidden` and shares nothing else.
        §3.3's 403 row states the discriminator and it is not a shade of
        meaning: **the two codes split on whether a coverage check ran.**
        `capability_denied` says one was evaluated and denied — the caller's
        capability, or the serve bound it was evaluated under (§6.3), does not
        cover the access. `permission_denied` says the handler holds no valid
        credential, so **no check can be evaluated on its authority at all**.
        A valid handler grant that does not cover an access is therefore
        `capability_denied`, never this.

        It is **outside** §3.3's §5.2 caller-DENY set, and §6.8 orders it
        **after** `check_permission` and **before** the handler step — so a
        caller `check_permission` refuses never learns whether the handler it
        addressed holds a grant.

        This peer answered `capability_denied` here until 0.8.3.13 was
        absorbed, which told a caller its *own* capability had been evaluated
        and rejected when nothing of the caller's had been read — the remedy
        it names (*present a wider capability*) is one no caller can act on.
        `entity-core-rust` had the identical defect at
        `dispatch_tree_only_handler`; arch's census found no seat emitting the
        right code, which is why the code was pinned rather than assumed.
        """
        return cls(
            request_id=request_id, status=Uint(403),
            result={"code": "permission_denied", "message": message},
        )

    @classmethod
    def unsupported_operation(
        cls, request_id: str, message: str = "Operation not implemented",
    ) -> ExecuteResponse:
        """§3.3's 501 row: a handler **is** registered at the path and does not
        implement the named operation — **including a handler that resolves
        with no runnable body** (§6.1, 0.8.3.6), and including a well-formed
        **connect** operation this responder does not implement (§4.2, §4.7's
        refusal order step 2; 0.8.3.10).

        Two rules ride on this constructor and both are MUSTs:

        * **`unknown_operation` is a synonym and MUST NOT be emitted**
          (0.8.2.6), and §9.1 extends that to `not_implemented`,
          `not_supported` and `not_available`. The code is a literal here so
          there is one place to be wrong.
        * **501 is reachable only after `check_permission` passes `[MUST]`**
          (0.8.2.30, §6.5, §6.7). Testing operation-existence first makes the
          response a two-valued oracle over the handler's manifest for any
          caller holding *any* grant on the path, and §6.5's chain is
          normative, not illustrative. The connect surface is the one place
          this ordering is vacuous — connect is pre-authorized in every state
          (§4.2, §6.5's chart corrected at 0.8.3.14) — so the connect call
          sites may classify by operation name before reading any state.

        This peer answered **`400 invalid_request`** for an unimplemented
        connect operation at both wire boundaries until 0.8.3.10 was absorbed:
        a code whose remedy (*fix your request*) a well-formed call does not
        have.
        """
        return cls(
            request_id=request_id, status=Uint(501),
            result={"code": "unsupported_operation", "message": message},
        )

    @classmethod
    def bad_request(
        cls, request_id: str, message: str = "Bad request",
        *, code: str = "invalid_request",
    ) -> ExecuteResponse:
        """Create a 400 response.

        ``code`` defaults to **``"invalid_request"``**, which is what §3.3's
        status table declares as *"Default `code`"* for 400 — and what
        0.8.2.4's §4.7 paragraph then names normatively as the generic
        malformed-request code, adding *"MUST NOT mint a synonym"*. Callers
        emitting a more specific 400 subcode pass it explicitly: §3.3's
        enumerated set is ``invalid_path``, ``invalid_params``,
        ``unexpected_params``, ``chain_depth_exceeded``,
        ``signature_path_conflict``, plus the §4.7 connect-error codes
        (``unsupported_key_type``, ``incompatible_protocol``, …).

        **This default was ``"bad_request"`` until 2026-09-02 — a code in no
        spec code set, i.e. exactly the synonym 0.8.2.4 forbids.** It is the
        version-string finding in a third shape: a constant *we* chose, on a
        wire surface, that no test could see because both sides of every local
        assertion spelled it our way (six of them did). What makes the default
        the dangerous place for it is that a default has **no call site to
        review** — the same peer emits the correct ``invalid_params`` from
        eighty handler sites, which state their code, and the wrong generic
        from twelve kernel sites, which do not.
        """
        return cls(request_id=request_id, status=Uint(400), result={"code": code, "message": message})

    @classmethod
    def unauthorized(
        cls, request_id: str, message: str = "Unauthorized",
        *, code: str = "unauthorized",
    ) -> ExecuteResponse:
        """Create a 401 unauthorized response.

        ``code`` defaults to the generic ``"unauthorized"`` but callers
        emitting a V7 §4.6/§4.7 connect-auth or §5.5 authz-boundary
        subcode (e.g. ``"invalid_nonce"``, ``"authentication_failed"``,
        ``"identity_mismatch"``, ``"unresolvable_grantee"``) pass the
        spec-canonical identifier so cross-impl conformance vectors see
        the right wire surface.
        """
        return cls(request_id=request_id, status=Uint(401), result={"code": code, "message": message})

    @classmethod
    def conflict(
        cls, request_id: str, message: str = "Conflict",
        *, code: str = "conflict",
    ) -> ExecuteResponse:
        """Create a 409 conflict response.

        ``code`` defaults to the generic ``"conflict"`` but callers emitting
        a V7 §4.7 connection-error subcode (e.g.
        ``"connection_already_established"``) pass the spec-canonical
        identifier so cross-impl conformance vectors see the right wire
        surface.
        """
        return cls(request_id=request_id, status=Uint(409), result={"code": code, "message": message})

    @classmethod
    def error(cls, request_id: str, message: str) -> ExecuteResponse:
        """Create a 500 internal error response."""
        return cls(request_id=request_id, status=Uint(500), result={"code": "internal_error", "message": message})

    @classmethod
    def accepted(
        cls,
        request_id: str,
        result: Any = None,
        durability: DurabilityResult | None = None,
    ) -> ExecuteResponse:
        """Create a 202 Accepted response (EXTENSION-INBOX §7.1; reused
        by EXTENSION-DURABILITY §5 for the async-completion verdict).

        Accepted; completion is asynchronous and observed elsewhere. When
        a durability request committed to an async pathway, ``durability``
        carries the committed strength (its ``committed`` field) and the
        ``handle`` naming where the committed entry will land."""
        return cls(
            request_id=request_id,
            status=Uint(202),
            result=result,
            durability=durability,
        )

    @classmethod
    def precondition_failed(
        cls,
        request_id: str,
        durability: DurabilityResult | None = None,
        message: str = "Required durability precondition unmet",
    ) -> ExecuteResponse:
        """Create a 412 Precondition Failed response (EXTENSION-DURABILITY §5).

        A required durability precondition could not be met; the operation
        was NOT performed (refused at acceptance) — safe to retry, no
        double-execution. ``durability`` carries ``max_available``.
        412 is reserved by EXTENSION-DURABILITY within its own surface;
        V7 v7.46 does not reserve it at the core level.

        Per V7 §3.3 ("Error responses use ``system/protocol/error`` as the
        result entity type"), ``result`` is emitted as that typed entity
        so a durability-unaware consumer branching on the result entity
        type still sees a refusal — not an operation result.
        """
        return cls(
            request_id=request_id,
            status=Uint(412),
            result={
                "type": "system/protocol/error",
                "data": {
                    "code": "durability_required_unmet",
                    "message": message,
                },
            },
            durability=durability,
        )

    def to_entity(self) -> dict[str, Any]:
        """Convert to entity dictionary for wire transmission.

        V4 §3.3: EXECUTE_RESPONSE has exactly 3 fields.
        Per §3.4, ``result`` is entity-typed on the wire.

        V7 §3.3: error responses MUST use ``system/protocol/error`` as the
        result entity type. The error helpers (``bad_request``/``forbidden``/
        etc.) keep a bare ``{code, message}`` dict in memory so in-process
        readers and mutators stay simple; here — the single send-side
        serialization point — any error result (status >= 400, still a bare
        untyped dict) is materialized as ``system/protocol/error`` rather than
        falling through ``_as_entity`` to the generic ``primitive/any`` wrapper.
        That generic wrapper is what made strict cross-impl decoders read
        ``code=""`` (forcing the v7.75 Go probe permissiveness fallback). The
        unwrapped ``data`` payload is byte-identical either way, so receivers
        that ``unwrap_entity`` the result are unaffected — only the wire
        ``type`` string changes. Results already entity-shaped (e.g.
        ``precondition_failed``'s explicit ``system/protocol/error``, or a
        handler's typed error like ``compute/error``) are left untouched.
        """
        result = self.result
        if (
            int(self.status) >= 400
            and isinstance(result, dict)
            and "type" not in result
            and "data" not in result
        ):
            result = {"type": "system/protocol/error", "data": result}
        data: dict[str, Any] = {
            "request_id": self.request_id,
            "status": self.status,
            "result": _as_entity(result),
        }
        if self.durability is not None:
            data["durability"] = self.durability.to_dict()
        # §3a. Absent in exactly two cases (§4.11's uncorrelated refusal, and
        # F114's id-only refusal of a frame whose root did not decode) and
        # nowhere else — which is a rule, not a type constraint, so `None`
        # here means *one of those two*, never *nobody set it*.
        if self.request is not None:
            data["request"] = bytes(self.request)
        h = compute_content_hash(self.TYPE, data)
        return {
            "type": self.TYPE,
            "data": data,
            "content_hash": h,
        }

    @property
    def result_data(self) -> Any:
        """Payload of ``result``, unwrapping the entity envelope if present.

        Per §3.4 ``result`` is entity-shaped on the wire
        (``{type, data, content_hash}``). This property returns the
        ``data`` payload for callers that don't care about the envelope.
        Handlers that need the type or content_hash should read
        ``result`` directly.
        """
        return unwrap_entity(self.result)

    @classmethod
    def from_entity(cls, entity: dict[str, Any]) -> ExecuteResponse:
        """Parse from entity dictionary. Per §3.4 ``result`` is
        entity-shaped on the wire; we keep it that way so consumers
        that need ``type`` or ``content_hash`` have access. Use
        :attr:`result_data` for the unwrapped payload."""
        from entity_core.protocol.durability import DurabilityResult

        data = entity["data"]
        durability_data = data.get("durability")
        return cls(
            request_id=data["request_id"],
            status=Uint(data["status"]),
            result=data.get("result"),
            durability=(
                DurabilityResult.from_dict(durability_data)
                if durability_data
                else None
            ),
            request=data.get("request"),
        )
