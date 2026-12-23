"""§3a — every response is signed by its responder and names its request.

> **Carried-request proposal DRAFT 2 §3a, DRAFT 6 §12c.** *"Every
> EXECUTE_RESPONSE is signed by its responder `[MUST]`, with a
> `system/signature` over the response's content hash in `included`, found by
> target-matching exactly as an EXECUTE's is (§3.2), and **carries `request`**,
> the name of the envelope it answers."*

⛔ **`request` NAMES THE ENVELOPE, NOT THE ROOT** — DRAFT 6, and it withdrew
F112/F114/F117, all three of which this peer had shipped. The name is
:func:`entity_core.protocol.request_name.request_name`, issued only by the
admission boundary and carried on :attr:`Envelope.name`; **nothing in this module
computes it**, which is the point. F120 is the reason: `request` over the root
alone does not cover `included`, so a copy of a request with its author's
signature altered has the honest request's name, and its refusal ends the honest
request's wait.

.. rubric:: What this closes, and it had been open in every version

A response was the only statement on the wire that **claimed an origin and
verified by nothing of its own**. Before `0.8.3.26` a party on the path could
alter one; since `0.8.3.26` only the channel prevents it. The operator's design
rule is what forced the fix: *the protocol is secure on any channel, and a
secure channel adds guarantees on top of it.* Over a secure binding §3a is
depth of defense — an attacker who breaks the channel can read, but to alter or
forge a response must also forge a signature. Over a binding that is not
secure, it is the only integrity a response has.

.. rubric:: The caller's test, and why a failure must not end the wait

> *"A caller accepts a response only when its signature verifies under the
> identity key of the peer the request was sent to, and its `request` is the
> content hash of a request the caller sent and has not had answered. A
> response that fails either test is **discarded**, and the request it claims
> to answer **stays outstanding**; at the request's deadline it fails as
> §6.12's `recv_timeout`. A forged response must not be able to end a wait it
> could not answer."*

That sentence is the design: *discard*, not *fail*. A caller that surfaced a
bad response as an error would let anyone on the path end any wait with one
frame, which is the denial §3a is meant to remove rather than relocate.

.. rubric:: Two details borrowed from go's build, both load-bearing

* **Every signature targeting the root is tried, never the first.** *"A
  verifier that took the first would let the sender choose which one is
  checked"* — the same defect C-5 names for session proofs, in a second place.
* **A response carrying EITHER field is held to BOTH, always.** The transitional
  case is a response carrying **neither**, which is what a peer built to the
  landed §3.3 sends. Anything else is a peer that has built §3a and got it
  wrong.
"""

from __future__ import annotations

import asyncio
from collections.abc import MutableMapping
from dataclasses import dataclass
from typing import Any

from entity_core.protocol.auth import create_signature_entity
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import ExecuteResponse

__all__ = [
    "PendingCall",
    "ResponseVerdict",
    "accept_response",
    "responder_identity_travels",
    "response_signatures",
    "sign_response_envelope",
    "verify_response",
]


class ResponseVerdict:
    """§3a's caller verdicts. ``None`` from :func:`verify_response` is accept.

    The names are the reasons, because the reason decides what the caller does
    next and the four outcomes are not interchangeable.
    """

    #: Neither a signature nor `request`, where absence is refused.
    UNSIGNED = "unsigned"
    #: No signature over this response by the peer the request was sent to.
    SIGNATURE = "signature"
    #: `request` names another request, or one already answered.
    REQUEST = "request"
    #: Validly signed and naming **no** request. **Discarded, on every
    #: binding** (DRAFT 6 §1: *"a signed response with no `request` is
    #: discarded"*, *"nothing is matched by `request_id` alone"*).
    #:
    #: ⛔ **This was `ID_ONLY` and it was a MATCH.** DRAFT 3's F114 let a caller
    #: accept such a refusal on a session when exactly one outstanding request
    #: carried its `request_id`, and this peer implemented that. DRAFT 5
    #: withdrew it over F120 and DRAFT 6 keeps it withdrawn: the id is a
    #: sender-chosen string covered by no hash, so a party on the path who can
    #: read one frame can end the wait for the request it names. The refusal
    #: still carries the id — *"a refusal MAY carry the `request_id` it read.
    #: Nothing depends on it"* — and *nothing depends on it* is the whole
    #: change. The wait now ends at §6.12's `recv_timeout`.
    UNNAMED = "unnamed"
    #: No request outstanding under the response's `request_id`: answered
    #: already, timed out, or never sent.
    UNMATCHED = "unmatched"


def responder_identity_travels(
    request: Envelope | None,
    session_peer_identity: bytes | None,
) -> bool:
    """Does the response to ``request`` carry the responder's `system/peer`?

    Core §3.3 *The responder's identity*, as `-M` Amendment 1 §9.2 words M2:
    *"**A response that carries `request` and answers a request whose
    `author` is not the session's peer carries the responder's identity
    entity in `included` `[MUST]`**: the `202`, and every refusal from member
    types on (§5.2). The responder decides this from its own state."*

    ⛔ **`deliver_to` made it travel too**, DRAFT 1's second condition. §9.2
    drops it: *"A delivery to `deliver_to` is not a response"* — it is an
    EXECUTE its sender authors and signs, verified as a request (§5.2) — and
    the session peer's own request naming `deliver_to` is answered on that
    session, under the session's key.

    The caller of such a response verifies it under the key of a carried
    `system/peer` whose derived `peer_id` (§7.4) is the request's `audience`,
    and for a SHA-256-form identity (§1.5) the key is not in the `peer_id`:
    without the entity the verdict depends on whether that author happened to
    have met this peer.

    ``session_peer_identity`` is the identity hash the session authenticated
    (`Session.remote_identity_hash`), ``None`` or empty with no session. An
    `author` that is present and is not that hash — a hash of another
    identity, or a value that is not a hash at all — is not the session's
    peer. A request with no `author` (the session's own connect operations,
    an unauthored read) is answered as on any session.
    """
    from entity_core.utils.ecf import normalize_hash

    if request is None or not isinstance(request.root, dict):
        return False
    data = request.root.get("data")
    if not isinstance(data, dict):
        return False
    if data.get("author") is None:
        return False
    author = normalize_hash(data.get("author"))
    if author is None or not session_peer_identity:
        return True
    return bytes(author) != bytes(session_peer_identity)


def sign_response_envelope(
    keypair,
    identity_hash: bytes,
    envelope: Envelope,
    request_hash: bytes | None,
    *,
    algorithm: int | None = None,
    responder_identity: dict[str, Any] | None = None,
) -> Envelope:
    """Set `request` on an EXECUTE_RESPONSE root and sign it (§3a).

    ``algorithm`` is the connection's **active** format (§4.5a item 1): the
    root and the signature over it are wire surface, so both are authored
    under it. ⛔ **``None`` is the process default — the HOME**, which is what
    every response carried at go `6bd9be7f`'s PASS 9: a SHA-384 home answering
    on a SHA-256 connection framed its responses at `0x01`. Every
    single-format run has home = active, so no other row could see it.

    Returns a **new** envelope: the root is re-encoded (its content hash
    changes when `request` is added, and the signature targets the final
    hash), and the signature is appended to whatever `included` already
    carried.

    ``request_hash`` is the **envelope's name** (:attr:`Envelope.name`), and it
    is ``None`` for every frame that did not establish — a wrapper that is not
    §3.1's shape, a root that is not an entity, a hash that does not bind, a
    non-canonical encoding. **The signature is produced either way**: such a
    refusal *"is signed, it ends nothing"*, which under DRAFT 6 is literal —
    the caller discards it and the request stays outstanding to its deadline.

    A root that is not an EXECUTE_RESPONSE is returned unchanged. The one
    caller that can hit that arm is the responder's `hello` first frame, which
    carries its own proof and is not a response to anything.

    ``responder_identity`` is this peer's own `system/peer` (wire dict), given
    exactly when :func:`responder_identity_travels` says the response carries
    it (core §3.3, `-M` M2), and ``None`` otherwise. On a session the caller
    already verified this key at `authenticate`, so a response there carries
    no identity (`-M` §3 M2-c, rejected). Off it — a request of another
    author, or one that names `deliver_to` — the caller verifies under the key
    of a carried `system/peer` whose derived `peer_id` is its `audience`, and
    the entity proves itself by that derivation, so carrying it adds no trust.
    """
    root = envelope.root
    if not isinstance(root, dict) or root.get("type") != ExecuteResponse.TYPE:
        return envelope
    data = root.get("data")
    if not isinstance(data, dict):
        return envelope

    out_data = dict(data)
    if request_hash is not None:
        out_data["request"] = bytes(request_hash)
    else:
        out_data.pop("request", None)
    # S-11: *"a signer is never handed a bare hash — it obtains the entity,
    # decodes it, **recomputes its content hash**, checks its type, and decides
    # from the decoded fields."* The entity is built here and hashed here, in
    # one expression, so there is no second value that could be the one signed.
    response_entity = Entity(
        type=ExecuteResponse.TYPE, data=out_data, hash_algorithm=algorithm,
    )
    signature = create_signature_entity(
        keypair, response_entity.compute_hash(), identity_hash,
        algorithm=algorithm,
    )
    carried = [*(envelope.included or [])]
    if responder_identity is not None:
        carried.append(responder_identity)
    return Envelope(
        root=response_entity.to_dict(include_hash=True),
        included=[*carried, signature.to_dict(include_hash=True)],
    )


def response_signatures(envelope: Envelope) -> list[dict[str, Any]]:
    """Every `system/signature` in `included` whose target is the root.

    ⚠ **All of them, and the plural is the point.** *"A verifier that took the
    first would let the sender choose which one is checked"* — append a junk
    signature ahead of the real one and a first-match verifier refuses a sound
    response; append a real one ahead of a junk one and it accepts a response
    it should not have. C-5 refuses *more than one session proof* for the same
    reason; here the right answer is to try them all, because unlike a proof a
    response has no *"exactly one"* rule to lean on.
    """
    root = envelope.root if isinstance(envelope.root, dict) else {}
    target = root.get("content_hash")
    if not isinstance(target, (bytes, bytearray)) or not target:
        return []
    out: list[dict[str, Any]] = []
    for entity in envelope.included or []:
        if not isinstance(entity, dict) or entity.get("type") != "system/signature":
            continue
        sig_data = entity.get("data")
        if not isinstance(sig_data, dict):
            continue
        if sig_data.get("target") == bytes(target):
            out.append(sig_data)
    return out


def verify_response(
    envelope: Envelope,
    *,
    responder_identity: dict[str, Any] | None,
    request_hash: bytes | None,
) -> str | None:
    """§3a's caller test. ``None`` accepts; a :class:`ResponseVerdict` refuses.

    Args:
        envelope: the response envelope as received.
        responder_identity: the `system/peer` entity dict of **the peer the
            request was sent to** — the session's peer on a session. ``None``
            means the caller cannot name a responder, and then no signature
            can be attributed, so a signed response is refused rather than
            accepted on the strength of a signature by nobody in particular.
        request_hash: the content hash of the request the caller sent.

    ⭐ **`require_signed` IS GONE, AND THAT IS THE SWITCH** (0.8.3.27 §3.3,
    folded; go's relay §1 item 1: *"turn on all of it, on every binding, and
    remove the off arm"*). It carried channel DRAFT 4's *emit first, enforce
    second* trigger for the one transitional input — a response carrying
    **neither** a signature nor `request`, which was a peer conformant to the
    landed §3.3 over a secure binding. At `0.8.3.27` that peer is a peer at a
    superseded revision, and the fold is a declared wire break with
    `0.8.3.26`. Unsigned is now refused on **every** binding.
    """
    root = envelope.root if isinstance(envelope.root, dict) else {}
    data = root.get("data") if isinstance(root.get("data"), dict) else {}
    carried_request = data.get("request")
    signatures = response_signatures(envelope)

    if not signatures and carried_request is None:
        return ResponseVerdict.UNSIGNED

    if responder_identity is None:
        return ResponseVerdict.SIGNATURE
    identity_data = responder_identity.get("data")
    if not isinstance(identity_data, dict):
        return ResponseVerdict.SIGNATURE
    public_key = identity_data.get("public_key")
    key_type = identity_data.get("key_type", "ed25519")
    if not isinstance(public_key, (bytes, bytearray)) or not public_key:
        return ResponseVerdict.SIGNATURE
    identity_hash = Entity(
        type="system/peer", data=identity_data,
    ).compute_hash()

    from entity_core.crypto.identity import (
        UnsupportedKeyTypeError,
        key_type_byte_from_entity_data,
    )
    from entity_core.crypto.signing import verify_for_key_type

    try:
        key_type_byte = key_type_byte_from_entity_data(key_type)
    except UnsupportedKeyTypeError:
        return ResponseVerdict.SIGNATURE

    target = root.get("content_hash")
    verified = False
    for sig_data in signatures:
        if sig_data.get("signer") != identity_hash:
            continue
        # `algorithm` is not read: the field is removed (C item 7a) and the
        # verifier is dispatched from `identity_hash`'s own `key_type`.
        sig_bytes = sig_data.get("signature")
        if not isinstance(sig_bytes, (bytes, bytearray)):
            continue
        if verify_for_key_type(
            key_type_byte, bytes(public_key), bytes(target), bytes(sig_bytes),
        ):
            verified = True
            break
    if not verified:
        return ResponseVerdict.SIGNATURE

    if carried_request is None:
        # DRAFT 6: validly signed and naming nothing. There is no longer a
        # decision for the caller to make — it is discarded on every binding.
        return ResponseVerdict.UNNAMED
    if request_hash is None or bytes(carried_request) != bytes(request_hash):
        return ResponseVerdict.REQUEST
    return None


@dataclass
class PendingCall:
    """One request a caller is waiting on: the Future, and the name it sent.

    The name is why this is a pair and not a bare Future. §3.3's caller test is
    *"its `request` names an envelope the caller sent and has not had
    answered"*, which only the sender knows, and *"no response is matched by
    `request_id` alone"*.
    """

    future: asyncio.Future[Envelope]
    request_hash: bytes | None
    #: The request's `audience` as sent: the peer the request was sent to,
    #: which §3.3's acceptance rule verifies the response under. ``None`` for a
    #: request with no `audience` — the session's own connect operations —
    #: which only the session's peer answers.
    audience: str | None = None

    @classmethod
    def sent(cls, future: asyncio.Future[Envelope], envelope: Envelope) -> PendingCall:
        """The wait for ``envelope``, read off the envelope as it is sent.

        Both values come from the one envelope, so the name the caller tests
        `request` against and the `audience` it verifies under cannot describe
        two different requests. The name is computed from the wire form, by
        the function the responder uses: a caller-side name that drifts from
        the responder's reads as every response being forged.
        """
        from entity_core.protocol.request_name import request_name

        root = envelope.root if isinstance(envelope.root, dict) else {}
        data = root.get("data") if isinstance(root.get("data"), dict) else {}
        audience = data.get("audience")
        return cls(
            future,
            request_name(envelope.to_dict()),
            audience=audience if isinstance(audience, str) else None,
        )


def _identities_deriving_to(envelope: Envelope, peer_id: str) -> list[dict[str, Any]]:
    """Every `system/peer` in `included` whose derived `peer_id` is ``peer_id``.

    §7.4: *"A `system/peer`'s `peer_id` is derived, never read"*, by the one
    derivation the handshake uses (`peer_id_from_identity_entity`). All of
    them, never the first: a decoy sorted first must not decide which one is
    tried, as with the response's signatures.
    """
    from entity_core.crypto.identity import peer_id_from_identity_entity

    out: list[dict[str, Any]] = []
    for entity in envelope.included or []:
        if not isinstance(entity, dict) or entity.get("type") != "system/peer":
            continue
        try:
            derived = peer_id_from_identity_entity(entity)
        except Exception:  # noqa: BLE001 — an entity that does not derive is no candidate
            continue
        if derived and derived == peer_id:
            out.append(entity)
    return out


def _verify_under_carried(
    envelope: Envelope,
    *,
    audience: str,
    request_hash: bytes | None,
) -> str | None:
    """§3.3's test for a response not on a session: under a carried identity.

    `-M` M2: *"otherwise the key of a carried `system/peer` whose derived
    `peer_id` (§7.4) is the request's `audience`"*. The carried entity proves
    itself by that derivation, so it adds no trust; one that does not derive
    to `audience`, or whose key does not verify the response, decides
    nothing. A response carrying no such entity is refused as a response
    with no signature by the peer it was sent to.
    """
    verdicts = [
        verify_response(
            envelope, responder_identity=candidate, request_hash=request_hash,
        )
        for candidate in _identities_deriving_to(envelope, audience)
    ]
    if any(v is None for v in verdicts):
        return None
    # A candidate whose key verified and whose `request` did not match says
    # more than one whose key did not: report that one.
    for verdict in verdicts:
        if verdict != ResponseVerdict.SIGNATURE:
            return verdict
    if not verdicts:
        return verify_response(
            envelope, responder_identity=None, request_hash=request_hash,
        )
    return ResponseVerdict.SIGNATURE


def _is_session_closing(data: dict[str, Any]) -> bool:
    """Is this response the drain's `503 session_closing` (core §4.0)?

    Read off the response's own `status` and its error's `code`; the
    signature check that follows decides whether the session's peer said it.
    """
    if data.get("status") != 503:
        return False
    result = data.get("result")
    error = result.get("data") if isinstance(result, dict) else None
    return isinstance(error, dict) and error.get("code") == "session_closing"


def accept_response(
    pending: MutableMapping[str, PendingCall],
    envelope: Envelope,
    *,
    responder_identity: dict[str, Any] | None,
) -> str | None:
    """§3.3's caller test, applied: resolve the wait this response answers.

    ``None`` means accepted: the call is removed from ``pending`` and its
    Future resolved. Otherwise the :class:`ResponseVerdict` the response was
    discarded for, and ``pending`` is unchanged, so the request stays
    outstanding until its deadline.

    ⭐ **Every path that waits on a response resolves it here**, the dialer's
    reader loop and the serving loop's reentry slots both. The serving loop
    had its own demux and it popped by `request_id` with no test at all, so a
    forged, unsigned response naming a request py sent back over a session
    the other end opened ended that wait (go `-09-b` G-09b-4,
    `security.caller_discards_a_response_that_fails_acceptance`).

    ⚠ **Peeked, not popped.** Popping first and refusing after would hand
    anyone on the path a one-frame denial of every request, which relocates
    the attack rather than closing it.

    .. rubric:: Whose key — `-M` M2's acceptance rule

    ``responder_identity`` is the `system/peer` **the session established**
    (``None`` with no session). §3.3, as `-M` M2 amends it: the signature
    verifies *"under the identity key of the peer the request was sent to —
    on a session, the key the session established; otherwise the key of a
    carried `system/peer` whose derived `peer_id` (§7.4) is the request's
    `audience`"*. A request sent to the session's peer (its `audience` is
    that peer, or it has none) is answered on the session and verifies under
    the session's key only, whatever the response carries. A request whose
    `audience` is another peer — forwarded, or answered by `deliver_to` — is
    answered by that peer, so the session's key decides nothing about it:
    a response the session's peer signed itself is discarded, and the
    response verifies under a carried identity that derives to `audience`.

    **Except the drain's `503 session_closing`, which verifies under the
    session's key whatever the `audience`** (`-M` Am. 2 §10.1, R-M1): *"A
    refusal judged before member types, the drain's `503 session_closing`
    among them, is the session's peer's own, and M2 does not bind it."* A
    carrier that is closing refuses the carried request before reading it
    (core §4.0, §5.2); no peer `audience` names judged anything. It is the one
    such refusal that names its request (§3.3) — the others carry no
    `request` and are discarded as :attr:`ResponseVerdict.UNNAMED` — and
    §3.3's `request` test still applies to it. ⛔ **It was verified under a
    carried identity deriving to `audience` and discarded**, so the caller
    waited out its deadline holding *"not admitted, send it again"* (§4.2a) —
    go's defect 4 (go `-10-b` §2 item 2), in this peer too.
    """
    from entity_core.crypto.identity import peer_id_from_identity_entity

    root = envelope.root if isinstance(envelope.root, dict) else {}
    data = root.get("data") if isinstance(root.get("data"), dict) else {}
    request_id = data.get("request_id", "")
    call = pending.get(request_id) if isinstance(request_id, str) else None
    if call is None:
        return ResponseVerdict.UNMATCHED
    session_peer_id = (
        peer_id_from_identity_entity(responder_identity)
        if isinstance(responder_identity, dict) else None
    )
    if (
        call.audience is None
        or call.audience == session_peer_id
        or _is_session_closing(data)
    ):
        verdict = verify_response(
            envelope,
            responder_identity=responder_identity,
            request_hash=call.request_hash,
        )
    else:
        verdict = _verify_under_carried(
            envelope, audience=call.audience, request_hash=call.request_hash,
        )
    if verdict is not None:
        return verdict
    pending.pop(request_id, None)
    if not call.future.done():
        call.future.set_result(envelope)
    return None
