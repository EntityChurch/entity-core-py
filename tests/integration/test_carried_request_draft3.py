"""The carried-request proposal, DRAFT 3 — over the wire, as status/code pairs.

> *"A session may carry a request its peer did not author. Such a request is
> verified exactly as a direct one: its own signature, its `audience`, its
> capability chain. It must also carry an **expiry its author signed**, and it
> is refused once that expiry has passed. **The core keeps no record of
> requests.**"*

.. rubric:: What this replaces, and why the replacement is smaller

Revision 13 deleted the core's record of every request and made the session
the only replay defense — which forced *"a session carries only frames its
authenticated peer authored"* and, with it: the relay's last hop becoming an
INBOX deposit, no relayed request at a peer without INBOX, nothing carried by
hand or stored runnable in core, and two identities needing two sessions. go
measured §4.2a as the cause of **nine** multi-peer failures.

`401 not_session_author` is retired. What bounds the replay instead is one
signed field — *"the replay that remains is bounded by what the author signed,
and the core says so"* — and **no receiver stores anything**.

.. rubric:: Why these rows are over a socket and not in-process

§4.7 and §5.2's order are tables of **(failure, code, status) triples**, and
the status half is applied at the wire boundary. A row driven in-process can
only ever assert the code, which is how this repo shipped two thirds of a row
twice (FM-1, and again at G-28). Every row here reads both.

.. rubric:: The order rows are the ones that found divergence in the cohort

go had the deadline **and** the `501` before the signature step and moved both
at DRAFT 3's F110; keystone's spike had placed them differently again. So
three rows here assert *which refusal wins* rather than that a refusal
happened: an expired request with a bad signature is `401`; an expired one
outside its capability is `403 request_expired`; a `once` outside its
capability is `403`, never `501`.
"""

from __future__ import annotations

import asyncio
import time

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer.builder import PeerBuilder
from entity_core.protocol.auth import create_authenticated_request
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import Execute, ExecuteResponse
from entity_core.protocol.request_name import request_name
from entity_core.protocol.signed_response import (
    ResponseVerdict,
    verify_response,
)
from tests.session_helpers import SessionUnderTest, open_channel, open_established

PORT = 19512

#: Past the 30 s skew S-8 allows at both ends, so an "expired" row is expired
#: under the predicate rather than within its tolerance.
WELL_PAST = 120_000


async def _established(keypair: Keypair) -> tuple[SessionUnderTest, dict, list[dict]]:
    """An established session, plus the capability its `authenticate` granted.

    ⚠ **Raw, not a `Connection`.** `Connection.connect` starts the
    multiplexing reader at its tail, and a row that hand-builds an envelope
    then reads the reply with `recv_envelope` races that task — the symptom is
    *"readexactly() called while another coroutine is already waiting"*, which
    is a harness fault that looks like a peer fault. Every row here sends
    something a conformant `Connection` would never send, so none of them can
    use `Connection.execute`.
    """
    session, response_env = await open_established("127.0.0.1", PORT, keypair)
    response = ExecuteResponse.from_entity(response_env.root)
    assert int(response.status) == 200, response.result
    token_hash = (response.result.get("data") or {}).get("token")
    capability = response_env.find_included(token_hash)
    assert capability is not None, "the authenticate response carried no token"
    chain: list[dict] = []
    cap_sig = response_env.find_signature_for_target(capability["content_hash"])
    if cap_sig:
        chain.append(cap_sig)
    granter = (capability.get("data") or {}).get("granter")
    if granter:
        granter_identity = response_env.find_included(granter)
        if granter_identity:
            chain.append(granter_identity)
    return session, capability, chain


def _responder_identity(session: SessionUnderTest) -> dict:
    """The responder's `system/peer`, from its first frame.

    §3a's responder identity for a response on a session. Taken from the
    frame whose proof the initiator verified, which is the same key by
    construction rather than a second lookup that could resolve elsewhere.
    """
    for entity in session.first_frame.included or []:
        if isinstance(entity, dict) and entity.get("type") == "system/peer":
            return entity
    raise AssertionError("the first frame carried no `system/peer`")


async def _send(
    session: SessionUnderTest, envelope: Envelope,
) -> tuple[int, str, Envelope]:
    """One frame out, one response back: `(status, code, envelope)`."""
    await session.send(envelope)
    response_env = await asyncio.wait_for(session.recv(), timeout=5)
    response = ExecuteResponse.from_entity(response_env.root)
    data = response.result.get("data", {}) if isinstance(response.result, dict) else {}
    return int(response.status), str(data.get("code", "")), response_env


@pytest.fixture
async def server_peer():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT)
    yield peer
    await peer.stop()


#: A handler path nothing is registered at.
#:
#: ⚠ **This is NOT "outside the capability", and measuring that was the first
#: attempt.** This peer registers `*` and `system/*` as catchall handlers, so
#: the §6.6 walk resolves *something* here and the assembled grant's
#: `handlers: ["*"]` covers it — the refusal that follows comes from the
#: handler, not from `check_permission`. The two order rows below therefore
#: reach their out-of-capability refusal by presenting a capability whose
#: **grantee is another identity**, which §5.2's chain step refuses whatever
#: the policy grants.
UNREGISTERED_HANDLER = "app/nothing-registered-here"


def _authored(
    peer,
    author: Keypair,
    capability: dict,
    capability_chain: list[dict] | None,
    *,
    expires_at: int | None = None,
    once: bool | None = None,
    path: str = "data/probe",
    operation: str = "get",
    audience: str | None = None,
    handler: str = "system/tree",
) -> Envelope:
    """An EXECUTE authored by `author`, under its own capability."""
    execute = Execute.create(
        uri=f"entity://{peer.peer_id}/{handler}",
        operation=operation,
        params={"data": {"path": path}},
    )
    execute.expires_at = expires_at
    execute.once = once
    auth = create_authenticated_request(
        author, execute, capability, capability_chain,
        audience=audience if audience is not None else peer.peer_id,
    )
    return auth.to_envelope()


# ---------------------------------------------------------------------------
# §4.2a — a session carries a request its peer did not author
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_carried_request_executes(server_peer) -> None:
    """⭐ **The row `401 not_session_author` made impossible.**

    B authenticates (so the server has granted B a capability), and its
    request is then presented on **A's** session. Under the landed §4.2a that
    is `401 not_session_author`; under DRAFT 3 it is verified exactly as a
    direct request — *"its own signature, its `audience`, its capability
    chain"* — plus the deadline its author signed.
    """
    session_a, _cap_a, _chain_a = await _established(Keypair.generate())
    kp_b = Keypair.generate()
    session_b, cap_b, chain_b = await _established(kp_b)
    try:
        envelope = _authored(
            server_peer, kp_b, cap_b, chain_b,
            expires_at=int(time.time() * 1000) + WELL_PAST,
        )
        status, code, _ = await _send(session_a, envelope)
        assert (status, code) == (200, ""), (
            f"a carried request answered {status}/{code!r}; §4.2a as DRAFT 3 "
            f"replaces it says a session carries frames 'whoever sent it'"
        )
    finally:
        await session_a.aclose()
        await session_b.aclose()


@pytest.mark.asyncio
async def test_a_carried_request_with_no_deadline_is_400(server_peer) -> None:
    """The deadline is what makes carrying it sound (§4.2a, §5.2 step 2).

    > *"An unprotected request MUST carry `expires_at`, and is refused without
    > one, `400 invalid_request`. The receiver knows its own binding, so this
    > needs no field: **a request the channel cannot protect protects
    > itself**."*
    """
    session_a, _cap_a, _chain_a = await _established(Keypair.generate())
    kp_b = Keypair.generate()
    session_b, cap_b, chain_b = await _established(kp_b)
    try:
        envelope = _authored(
            server_peer, kp_b, cap_b, chain_b,
        )
        assert (await _send(session_a, envelope))[:2] == (400, "invalid_request")
    finally:
        await session_a.aclose()
        await session_b.aclose()


@pytest.mark.asyncio
async def test_a_carried_request_past_its_deadline_is_403(server_peer) -> None:
    """`403 request_expired` — a NEW code, not `capability_expired` (Q-2).

    *"The author's deadline and the capability's lifetime are different facts
    with different owners"*, and the remedies differ: re-sign the request
    versus get a fresh token.
    """
    session_a, _cap_a, _chain_a = await _established(Keypair.generate())
    kp_b = Keypair.generate()
    session_b, cap_b, chain_b = await _established(kp_b)
    try:
        envelope = _authored(
            server_peer, kp_b, cap_b, chain_b,
            expires_at=int(time.time() * 1000) - WELL_PAST,
        )
        assert (await _send(session_a, envelope))[:2] == (403, "request_expired")
    finally:
        await session_a.aclose()
        await session_b.aclose()


@pytest.mark.asyncio
async def test_a_request_on_its_authors_own_session_needs_no_deadline(
    server_peer,
) -> None:
    """The protected case: the channel bounds its replay, so nothing else need.

    ⚠ **This row is what keeps the `400` above from being a blanket
    requirement.** Over a secure binding a request on its author's own session
    *"cannot be replayed onto this session or another (P-3), so it needs no
    `expires_at`"* — and every ordinary client call is this case, so a peer
    that required the field everywhere would refuse its whole cohort.
    """
    kp = Keypair.generate()
    session, cap, chain = await _established(kp)
    try:
        envelope = _authored(
            server_peer, kp, cap, chain,
        )
        assert (await _send(session, envelope))[:2] == (200, "")
    finally:
        await session.aclose()


@pytest.mark.asyncio
async def test_the_carriers_authority_is_never_lent(server_peer) -> None:
    """⭐ **M-2 — the confused deputy `not_session_author` prevented by
    accident, named so its removal does not reopen it.**

    > *"A carried request runs under its own `capability` and nothing else.
    > The carrying session's grant, the floor and the policy entry for the
    > session's peer never apply to it. A peer that resolved authority through
    > the session would lend the carrier's authority to the author."*

    B presents a capability it is **not** the grantee of — A's. Its own
    signature is sound and the carrier holds that very capability, so a peer
    that reached for the session's authority would answer `200`.
    """
    kp_a = Keypair.generate()
    session_a, cap_a, chain_a = await _established(kp_a)
    kp_b = Keypair.generate()
    session_b, _cap_b, _chain_b = await _established(kp_b)
    try:
        envelope = _authored(
            server_peer, kp_b,
            cap_a,          # the CARRIER's capability
            chain_a,
            expires_at=int(time.time() * 1000) + WELL_PAST,
        )
        status, _code, _ = await _send(session_a, envelope)
        assert status == 403, (
            f"a carried request wielding the carrier's capability answered "
            f"{status}: the session's authority was lent to another author "
            f"(M-2)"
        )
    finally:
        await session_a.aclose()
        await session_b.aclose()


# ---------------------------------------------------------------------------
# §5.2's order (F110) — WHICH refusal wins
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_expired_and_badly_signed_answers_401(server_peer) -> None:
    """*"A request that is both forged and expired is a forgery first."*

    The deadline sits **after** the signature step because `expires_at` is the
    author's only once the signature says the author wrote it. go had it
    before, and moved it at F110.
    """
    kp = Keypair.generate()
    session, cap, chain = await _established(kp)
    try:
        envelope = _authored(
            server_peer, kp, cap, chain,
            expires_at=int(time.time() * 1000) - WELL_PAST,
        )
        # Break the signature without touching anything else: the root's own
        # bytes are unchanged, so `expires_at` is still past and still the
        # only other defect.
        #
        # ⚠ **The signature entity is REBUILT so its own `content_hash` is
        # right.** Mutating `data` in place leaves a mis-keyed `included`
        # entry, and the admission boundary answers that `400 hash_mismatch`
        # (§1.8 / §5.2a) — a refusal before §5.2's order runs at all, so the
        # row would read as measuring F110 while measuring the hash gate.
        from entity_core.protocol.entity import Entity as _Entity

        for index, entity in enumerate(envelope.included):
            if entity.get("type") == "system/signature":
                data = dict(entity["data"])
                data["signature"] = bytes(
                    (b ^ 0xFF) for b in data["signature"]
                )
                envelope.included[index] = _Entity(
                    type="system/signature", data=data,
                ).to_dict(include_hash=True)
                break
        status, code, _ = await _send(session, envelope)
        assert status == 401, (
            f"an expired request with a bad signature answered {status}/"
            f"{code!r}; the deadline was judged before the signature, which "
            f"judges a field anyone could have set (F110)"
        )
    finally:
        await session.aclose()


@pytest.mark.asyncio
async def test_expired_and_outside_its_capability_answers_request_expired(
    server_peer,
) -> None:
    """The deadline comes **before** the authority steps (F110).

    A validly signed, expired request that is also outside its capability
    answers `403 request_expired` — not `capability_denied`. The two codes
    send the caller to different remedies and only one of them is reachable.
    """
    kp_a = Keypair.generate()
    session_a, cap_a, chain_a = await _established(kp_a)
    kp_b = Keypair.generate()
    session_b, _cap_b, _chain_b = await _established(kp_b)
    try:
        # B authors it and presents **A's** capability — a grantee its chain
        # step refuses whatever the policy grants (the same construction the
        # lent-authority row above proves reaches `403`). And it is expired.
        envelope = _authored(
            server_peer, kp_b, cap_a, chain_a,
            expires_at=int(time.time() * 1000) - WELL_PAST,
        )
        status, code, _ = await _send(session_a, envelope)
        assert (status, code) == (403, "request_expired"), (
            f"answered {status}/{code!r}: the authority steps ran before the "
            f"author's deadline (F110)"
        )
    finally:
        await session_a.aclose()
        await session_b.aclose()


# ---------------------------------------------------------------------------
# §4.2b — `once`, which this peer refuses
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_once_is_refused_501_once_unsupported(server_peer) -> None:
    """⭐ **§6 Q-5: the refusal is the floor.**

    > *"A peer that does not offer `once` refuses the request (`501
    > once_unsupported`). **It MUST NOT execute it as if the field were
    > absent: an ignored `once` is a guarantee the author was told it had.**
    > This is why the field is core and not an extension's: an unknown field
    > is ignored (ADR-0002), so only a core field can oblige a refusal."*

    So the row that matters is not that `once` works — it is that a peer which
    does not offer it **says so** instead of silently succeeding.
    """
    kp = Keypair.generate()
    session, cap, chain = await _established(kp)
    try:
        envelope = _authored(
            server_peer, kp, cap, chain,
            expires_at=int(time.time() * 1000) + WELL_PAST,
            once=True,
        )
        assert (await _send(session, envelope))[:2] == (501, "once_unsupported")
    finally:
        await session.aclose()


@pytest.mark.asyncio
async def test_once_outside_its_capability_answers_403_not_501(
    server_peer,
) -> None:
    """⭐ **The `once` step is LAST, and this row is why that is normative.**

    > *"The `once` step comes last, after every refusal that could stop the
    > handler. §3.3 makes every `501` reachable only after `check_permission`
    > passes … **a record written for a request that is then refused would
    > make a later `409` say "it was admitted" when it was not.**"*

    A peer that refused `once` early would answer `501` here — telling the
    caller *"I don't support this"* about a request it would have refused
    anyway, and misdirecting the remedy.
    """
    kp_a = Keypair.generate()
    session_a, cap_a, chain_a = await _established(kp_a)
    kp_b = Keypair.generate()
    session_b, _cap_b, _chain_b = await _established(kp_b)
    try:
        envelope = _authored(
            server_peer, kp_b, cap_a, chain_a,   # not B's capability
            expires_at=int(time.time() * 1000) + WELL_PAST,
            once=True,
        )
        status, code, _ = await _send(session_a, envelope)
        assert status == 403, (
            f"a `once` request outside its capability answered {status}/"
            f"{code!r}; the `once` step ran before the authority steps (F110)"
        )
    finally:
        await session_a.aclose()
        await session_b.aclose()


@pytest.mark.asyncio
async def test_once_with_no_deadline_is_400(server_peer) -> None:
    """§4.2b item 1 — the record's lifetime is the author's deadline.

    A `once` with no deadline asks for an unbounded record, which is exactly
    the cost the whole proposal exists to remove.
    """
    kp = Keypair.generate()
    session, cap, chain = await _established(kp)
    try:
        envelope = _authored(
            server_peer, kp, cap, chain,
            once=True,
        )
        assert (await _send(session, envelope))[:2] == (400, "invalid_request")
    finally:
        await session.aclose()


@pytest.mark.asyncio
async def test_once_with_no_author_is_400(server_peer) -> None:
    """keystone O-7 — *"`once` on an EXECUTE with no `author` has no key."*

    The record is keyed `(author, request_id)`. **This arm is only reachable
    on an unauthored frame**, which is why the structure step is not gated on
    `author`: a guard there would delete the row while reading as a
    simplification.
    """
    kp = Keypair.generate()
    session, cap, chain = await _established(kp)
    try:
        execute = Execute.create(
            uri=f"entity://{server_peer.peer_id}/system/tree",
            operation="get",
            params={"data": {"path": "data/probe"}},
        )
        execute.once = True
        execute.expires_at = int(time.time() * 1000) + WELL_PAST
        status, code, _ = await _send(
            session, Envelope(root=execute.to_entity()),
        )
        assert (status, code) == (400, "invalid_request"), (
            f"an unauthored `once` answered {status}/{code!r}: with no key to "
            f"record it under this is structure, not an authentication "
            f"failure (O-7)"
        )
    finally:
        await session.aclose()


@pytest.mark.asyncio
async def test_this_peer_declares_no_once_max_ms(server_peer) -> None:
    """§4.2b item 7, the other half of the refusal above.

    *"Present means offered"*, in **both** `hello` and `authenticate` because
    the session is symmetric — so a peer that does not offer `once` says
    nothing, and *"an author MUST NOT send `once` to a peer that has not
    declared it"* (RP-2). The declaration and the refusal have to agree, and
    this row is what makes that agreement checkable rather than assumed.
    """
    session = await open_channel("127.0.0.1", PORT)
    try:
        hello = session.first_frame.root.get("data") or {}
        assert "once_max_ms" not in hello, (
            "this peer declares `once_max_ms` and refuses `once` with `501 "
            "once_unsupported` — a declaration that invites exactly the "
            "request it then refuses"
        )
    finally:
        await session.aclose()


# ---------------------------------------------------------------------------
# §3a — every response signed, naming its request
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_every_response_is_signed_and_names_its_request(
    server_peer,
) -> None:
    """The emission half, driven over the wire and verified by the caller's own
    predicate — so the row measures interoperability rather than our encoder.
    """
    kp = Keypair.generate()
    session, cap, chain = await _established(kp)
    try:
        envelope = _authored(
            server_peer, kp, cap, chain,
        )
        status, _code, response_env = await _send(session, envelope)
        assert status == 200
        verdict = verify_response(
            response_env,
            responder_identity=_responder_identity(session),
            request_hash=request_name(envelope.to_dict()),
        )
        assert verdict is None, (
            f"the response failed §3a's caller test ({verdict}); over a "
            f"binding that is not secure a conformant caller discards it and "
            f"waits out its deadline"
        )
    finally:
        await session.aclose()


@pytest.mark.asyncio
async def test_a_refusal_is_signed_too(server_peer) -> None:
    """⛔ **The arm that shipped broken at go, five times, and here four.**

    *"No existing check sent those frames over plain."* A refusal is a
    response: unsigned, a conformant caller throws it away and the exchange
    becomes a timeout at the far end with every step succeeding here.
    """
    kp = Keypair.generate()
    session, cap, chain = await _established(kp)
    try:
        envelope = _authored(
            server_peer, kp, cap, chain,
            handler=UNREGISTERED_HANDLER,
        )
        status, _code, response_env = await _send(session, envelope)
        assert status >= 400
        verdict = verify_response(
            response_env,
            responder_identity=_responder_identity(session),
            request_hash=request_name(envelope.to_dict()),
        )
        assert verdict is None, f"an unsigned refusal ({verdict})"
    finally:
        await session.aclose()


@pytest.mark.asyncio
async def test_the_response_to_a_carried_request_names_that_request(
    server_peer,
) -> None:
    """Correlation, which is the half a signature alone does not give.

    §4.2a now lets **two authors share one session**, so two outstanding
    requests may carry the same `request_id`. `request` is what tells their
    answers apart — and a caller that verified the signature and skipped the
    field would accept the wrong author's answer.
    """
    session_a, _cap_a, _chain_a = await _established(Keypair.generate())
    kp_b = Keypair.generate()
    session_b, cap_b, chain_b = await _established(kp_b)
    try:
        envelope = _authored(
            server_peer, kp_b, cap_b, chain_b,
            expires_at=int(time.time() * 1000) + WELL_PAST,
        )
        _status, _code, response_env = await _send(session_a, envelope)
        # ⚠ **The ENVELOPE's name, not the root's hash** (DRAFT 6). This row
        # asserted the root's hash and was right until F120: `request` over the
        # root alone does not cover `included`, so B's request and a **copy** of
        # it with the author's signature altered had one name — and the copy's
        # refusal ended B's wait. Which is a sharper version of this row's own
        # subject: correlation is the half a signature does not give, and a name
        # that does not cover what it travels with is not correlation.
        assert response_env.root["data"]["request"] == request_name(
            envelope.to_dict(),
        )
    finally:
        await session_a.aclose()
        await session_b.aclose()


# ---------------------------------------------------------------------------
# F108 — a resend is a new request
# ---------------------------------------------------------------------------


def test_a_resend_is_a_new_request() -> None:
    """⭐ **F108, and at this seat it holds by construction.**

    > *"An author that sends a request again, after any answer or none, sends
    > it under a **new `request_id`**, and so as new bytes, unless the request
    > carries `once`. **Why:** a response names the bytes it answers (§3a), not
    > which arrival of them. Two presentations of one request share every
    > answer, so a party that kept an answer to the first (a `503
    > session_closing`, a refusal, a result) can write it onto the second, and
    > its signature and `request` both verify."*

    `Execute.create` mints a fresh `request_id` per call and **no path in this
    peer retries under an old one** — there is no retry loop to get wrong. The
    row exists so that adding one is a visible change rather than a silent
    reopening of the defect.
    """
    ids = {
        Execute.create("system/tree", "get", {}).request_id for _ in range(64)
    }
    assert len(ids) == 64, "`Execute.create` reused a `request_id`"


# ---------------------------------------------------------------------------
# F114 — a pre-admission refusal names what it can
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_decoded_root_that_fails_its_hash_is_named_by_nothing(
    server_peer,
) -> None:
    """⭐ **F114's and F117's first half, WITHDRAWN by DRAFT 6.**

    > **DRAFT 6 §1.** *"The responder names an envelope only after it has
    > established it: canonical over the whole frame, the root is an entity,
    > **every hash binds**. Short of that, the response carries no `request`."*

    ⛔ **This row asserted the opposite and was right for two drafts.** F114
    said a root refused for its hash is named by *"the hash recomputed over the
    bytes received"*, F117 widened it to any root the responder can hash, and
    this peer shipped both. **F120 is why neither survives**: `request` over the
    root alone does not cover `included`, so a copy of an honest request — same
    root, author's signature altered — carried the honest request's name and its
    refusal ended the honest request's wait. The remedy covers the whole
    envelope and is issued only on establishment, so a root whose hash does not
    bind is named by nothing at all.

    ⚠ **What this row now pins is the pair** — no `request`, and a
    `request_id` that IS carried. The second half is the MAY *"a refusal MAY
    carry the `request_id` it read. Nothing depends on it"*, and after the
    name is withheld it is the only diagnostic an honest sender gets: without
    it a stamped-hash mistake presents as a bare timeout with no cause
    anywhere. go carries it on both shapes of
    `session_unhashable_root_refused_with_request_id`; py carried it on one,
    which is the WARN go reported in `-15-i` §3.
    """
    kp = Keypair.generate()
    session, cap, chain = await _established(kp)
    try:
        envelope = _authored(server_peer, kp, cap, chain)
        envelope.root = {**envelope.root, "content_hash": b"\x00" + b"\x11" * 32}

        await session.send(envelope)
        response_env = await asyncio.wait_for(session.recv(), timeout=5)
        data = response_env.root["data"]
        assert int(data["status"]) == 400
        assert "request" not in data, (
            f"the refusal NAMES something ({data.get('request')!r}). Under "
            f"DRAFT 6 a frame that did not establish is named by nothing — "
            f"naming it hands anyone on the path a refusal under an honest "
            f"envelope's name (F120)"
        )
        assert data["request_id"] == "rid-" or data["request_id"], (
            "the refusal carries no `request_id` either, so a sender whose "
            "stamped hash is wrong gets a bare timeout with the cause recorded "
            "nowhere. The id is a MAY that nothing depends on, and it is the "
            "only diagnostic left once the name is withheld"
        )
        # ⚠ **Still signed, and the verdict is `UNNAMED` rather than accept.**
        # *"It is signed, it ends nothing"* — which under DRAFT 6 is literal:
        # the caller discards it and the request stays outstanding. An unsigned
        # refusal would be discarded for a *different* reason, so the two
        # verdicts have to be told apart.
        assert verify_response(
            response_env,
            responder_identity=_responder_identity(session),
            request_hash=None,
        ) == ResponseVerdict.UNNAMED, (
            "the pre-admission refusal is unsigned, or it named something: "
            "either way the caller cannot tell a refusal from the peer apart "
            "from one written by a party on the path"
        )
    finally:
        await session.aclose()


@pytest.mark.asyncio
async def test_a_root_with_no_type_is_refused_and_names_nothing(
    server_peer,
) -> None:
    """⭐ **F114's second half is GONE, and DRAFT 6 §3 replaces it with a code.**

    This row drove the `request_id`-only **match**: *"on a session a caller
    matches it by `request_id` alone … it then means not admitted."* DRAFT 5
    withdrew that over F120 and DRAFT 6 keeps it withdrawn — *"nothing is
    matched by `request_id` alone"* — because the id is a sender-chosen string
    covered by no hash, so a party on the path who can read one frame can end
    the wait for the request it names.

    **What is left is a code**, from DRAFT 6 §3's table: *"no `type`, or a
    `type` that is not text → `400 invalid_request`"*, with the parenthetical
    *"(was `hash_mismatch` at go)"* — and it was `hash_mismatch` here too, for
    a reason worth keeping: the old ladder ran `validate_entity_hash` on a root
    with no `type`, which hashed `{"type": None, "data": …}` and reported a
    mismatch. A true statement about the wrong question.

    ⚠ **rust reported this arm may be empty in practice** (`-15-b` §3): the
    `request_id` lives *inside* the root's `data`, so recovering it means
    holding the `type` and `data` that are the hash's own input, *"so the two
    arms have the same precondition and the hash arm always wins."* The frame
    below is the exception they could not construct — readable `data`, absent
    `type` — and under DRAFT 6 the distinction it was built to measure no
    longer exists: both arms name nothing.
    """
    session, _cap, _chain = await _established(Keypair.generate())
    try:
        await session.send(Envelope(root={"data": {"request_id": "rid-f114"}}))
        response_env = await asyncio.wait_for(session.recv(), timeout=5)
        data = response_env.root["data"]
        result = data.get("result") or {}
        code = (result.get("data") or {}).get("code")
        assert int(data["status"]) == 400
        assert code == "invalid_request", (
            f"answered {code!r}. DRAFT 6 §3: a root with no `type` is not an "
            f"entity, so `invalid_request`; `hash_mismatch` says the hash "
            f"binding is false about a root that presented no hashable content"
        )
        assert data["request_id"] == "rid-f114", (
            "the refusal carries no `request_id` — the MAY that is now the "
            "sender's only diagnostic (go's row carries it on both shapes)"
        )
        assert "request" not in data, (
            f"the refusal names a request ({data.get('request')!r}): a root "
            f"that is not an entity never established, so it has no name"
        )
        # The verdict is a discard now, not a match: `UNNAMED` replaced
        # `ID_ONLY`, and the caller acts on neither.
        assert verify_response(
            response_env,
            responder_identity=_responder_identity(session),
            request_hash=None,
        ) == ResponseVerdict.UNNAMED
    finally:
        await session.aclose()


@pytest.mark.asyncio
async def test_a_root_that_does_not_decode_as_an_execute_is_400(
    server_peer,
) -> None:
    """⭐ **go's `session_undecoded_root_refused_with_request_id`, and the
    seat that has to write the check is this one.**

    The root below is a valid, canonical, correctly-hashed
    `system/protocol/execute` entity whose **`operation` is the integer 5**.
    In go that fails the typed decode of `ExecuteData` before dispatch runs;
    here `data.get("operation")` returns `5` and the frame flowed all the way
    to `verify_request_integrity`, which refused it `401
    authentication_failed` for having no `author` — *the right status for the
    wrong reason, from the wrong layer, telling a caller with a malformed
    frame to authenticate.*

    ⭐ **AND IT NAMES THE ENVELOPE — the one row in DRAFT 6 §3's table that
    still carries a name.** *"A root with an integer `operation`, every hash
    bound → `400 invalid_request`, **the envelope's name**."* Everything else
    in that table names nothing, and the discriminator is establishment: this
    frame is canonical, its root IS an entity, and every hash binds. What fails
    is a **field's type**, which is a question about the request rather than
    about the envelope — so the caller's wait ends on this frame, with no
    *exactly one outstanding id* test.

    ⚠ **Two withdrawn readings are buried here.** DRAFT 3's F114 put this frame
    in the `request_id`-only arm and all three seats read it that way; F117
    replaced that with *"a root whose content hash the responder can compute is
    named by that hash"*, which this row then asserted. DRAFT 6 keeps F117's
    *answer* for this input and changes the *value*: the name covers the
    `included` keys too, so a copy of this frame carrying different entities is
    a different envelope with a different name (F120).
    """
    session, _cap, _chain = await _established(Keypair.generate())
    try:
        root = Entity(
            type="system/protocol/execute",
            data={
                "request_id": "rid-undecodable",
                "uri": f"entity://{server_peer.peer_id}/system/tree",
                "operation": 5,          # declared `primitive/string`
            },
        ).to_dict(include_hash=True)

        status, code, response_env = await _send(session, Envelope(root=root))
        data = response_env.root["data"]
        assert (status, code) == (400, "invalid_request"), (
            f"answered {status}/{code!r}: a root that does not decode as an "
            f"EXECUTE is §4.11's frame class, not §5.2's signature step"
        )
        assert data["request_id"] == "rid-undecodable"
        assert data["request"] == request_name(Envelope(root=root).to_dict()), (
            f"the refusal names {data.get('request')!r}; DRAFT 6 names an "
            f"established envelope by its own name — the root's hash and every "
            f"`included` key — and this frame established, so it is named"
        )
    finally:
        await session.aclose()


@pytest.mark.asyncio
async def test_a_sound_root_is_not_caught_by_the_decode_check(
    server_peer,
) -> None:
    """The control, and it is the one that bounds the check's appetite.

    ⭐ **AND ONE HALF OF IT INVERTED AT 0.8.3.29, WHICH SETTLED THE ARGUMENT
    IT USED TO MAKE.** This row read:

    > *"A **missing** required member is NOT a decode failure, deliberately:
    > in go an absent `request_id` decodes to `""` and dispatches, so
    > refusing absence here would make this peer stricter than the cohort on
    > an input no rule names."*

    The reasoning was sound and the conclusion is now wrong, because the
    rule the input *"no rule names"* got named: §5.2 refuses an **absent**
    required member, and §3.2 makes **`request_id: ""`** `400
    invalid_request` in the same revision. So the two inputs converge rather
    than diverge — go's absent field decodes to `""` and is refused for
    being `""`, and this seat refuses the absence directly. **The seats
    still refuse the same frames**, which was the property the old row was
    protecting; what changed is that the cohort now refuses more of them.
    """
    from entity_core.protocol.messages import execute_root_decode_defect

    kp = Keypair.generate()
    session, cap, chain = await _established(kp)
    try:
        envelope = _authored(server_peer, kp, cap, chain)
        assert execute_root_decode_defect(envelope.root["data"]) is None
        assert (await _send(session, envelope))[:2] == (200, "")
    finally:
        await session.aclose()

    # Absence — refused since 0.8.3.29, and the message names the member so
    # a caller can fix it without guessing which one.
    absent_request_id = execute_root_decode_defect(
        {"uri": "x", "operation": "get", "params": {}},
    )
    assert absent_request_id is not None and "request_id" in absent_request_id
    assert execute_root_decode_defect({}) is not None
    # And the empty string, which §3.2 reserves for an unnamed refusal.
    assert execute_root_decode_defect({
        "request_id": "", "uri": "x", "operation": "get", "params": {},
    }) is not None
    # And `True` is not a `primitive/uint`, which `isinstance(_, int)` says it
    # is — the one Python-specific trap in the table.
    assert execute_root_decode_defect({"expires_at": True}) is not None
    assert execute_root_decode_defect({"expires_at": -1}) is not None


# ---------------------------------------------------------------------------
# rust's §5(b) class — a signature picked by TYPE rather than by target
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_junk_signature_does_not_decide_the_grantee(server_peer) -> None:
    """⛔ **The responder read `signer` off the FIRST `system/signature` in
    `included`, and the comment above it said it read the proof's.**

    The two are the same only when the frame carries exactly one signature,
    and `included` is the **initiator's** to fill — so `signer_hash` became
    some other signature's `signer`, and that value decided the **grantee of
    the capability this handshake mints**.

    ⚠ **"First" is HASH ORDER, not wire position, and that is what makes the
    row have to grind.** The wire `included` is a map keyed by content hash
    (§4.5), canonical ECF sorts map keys, and `Envelope.from_dict` rebuilds
    the list as `included_raw.values()` — so iteration order is by content
    hash ascending and a caller cannot simply put its entity first. **It can
    make its entity sort first**, by varying one field until the hash lands
    below the real signature's. That is a few dozen hashes, which is to say it
    is free. *A defect reachable only by grinding is still reachable; what the
    ordering buys is that the defect is a coin flip rather than a constant,
    which is worse for finding it than for exploiting it.*

    **The consequence, stated honestly:** the authority does not widen. A
    token whose grantee is not the session's peer fails `grantee == author` at
    every later request, so it is a self-denial rather than an escalation.
    What it does break is that the session's own grant names an identity that
    is not its peer, and `system/peer/session` records it.

    ⭐ **Found from `entity-core-rust`'s `ROUTING-2026-10-15-b` §5(b)**, which
    flags the class for all three seats because §3a now puts a **second**
    signature in every response's `included`: *"a `find(|e| e.entity_type ==
    SIGNATURE)` anywhere near a response is now a coin flip."* This site is on
    a **request** path, so §3a does not reach it — the defect predates §3a and
    rust's packet is what made us look.

    ⚠ **The row asserts the GRANTEE, not the status.** A first-match peer
    still answers `200`: the handshake completes, the proof verifies, and the
    only thing wrong is which identity the minted token names. Asserting the
    status would pass on the defect.
    """
    from entity_core.handlers.connect import create_connect_authenticate_execute
    from entity_core.protocol.auth import create_identity_entity
    from entity_core.utils.ecf import ALG_ECFV1_SHA256

    kp = Keypair.generate()
    stranger = Keypair.generate()
    stranger_identity = create_identity_entity(stranger)

    session = await open_channel("127.0.0.1", PORT)
    try:
        execute, included = create_connect_authenticate_execute(
            kp, session.binding,
        )
        real_sig_hash = min(
            e["content_hash"] for e in included
            if e.get("type") == "system/signature"
        )

        # Grind the junk signature's `target` until its own content hash sorts
        # BELOW the real one, so `included.values()` yields it first. Each
        # attempt is one hash; the loop is bounded and the bound is asserted.
        junk = None
        for nonce in range(4096):
            target = b"\x00" + nonce.to_bytes(32, "big")
            candidate = Entity(
                type="system/signature",
                data={
                    "target": target,
                    "algorithm": stranger.key_type,
                    "signature": stranger.sign(target),
                    "signer": stranger_identity.compute_hash(),
                },
                hash_algorithm=ALG_ECFV1_SHA256,
            ).to_dict(include_hash=True)
            if candidate["content_hash"] < real_sig_hash:
                junk = candidate
                break
        assert junk is not None, (
            "no junk signature sorted below the real one in 4096 draws, which "
            "is implausible — the ordering assumption behind this row is wrong"
        )

        await session.send(Envelope(
            root=execute.to_entity(),
            included=[
                junk,
                stranger_identity.to_dict(include_hash=True),
                *included,
            ],
        ))
        response_env = await asyncio.wait_for(session.recv(), timeout=5)
        response = ExecuteResponse.from_entity(response_env.root)
        assert int(response.status) == 200, response.result

        token_hash = (response.result.get("data") or {}).get("token")
        capability = response_env.find_included(token_hash)
        assert capability is not None
        grantee = (capability.get("data") or {}).get("grantee")
        assert grantee == create_identity_entity(kp).compute_hash(), (
            "the minted capability's grantee was read from a signature that "
            "merely sorted first rather than from the one targeting the "
            "session proof, so a caller ground its own session's grant into "
            "naming a stranger (rust `-15-b` §5(b))"
        )
        assert grantee != stranger_identity.compute_hash()
    finally:
        await session.aclose()
