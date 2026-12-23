"""§5.2 member types and §6.5 resource admission, as 0.8.3.29 states them.

Three rules land together here because they are one walk down the EXECUTE's
declared members, and splitting them produced the defect at go:

* **member types** (§5.2, D-9) — *"the EXECUTE's declared types in full,
  through every type that declaration names"*, judging presence and the two
  stated minimums, and judging **only** the members §3.2 declares;
* **resource admission** (§6.5, §5.4, F157) — each entry of `targets`
  **and of `exclude`**, as written, refused for a null byte, an empty
  segment, or a `NEVER_MATCH` form. **Nothing else.**
* **`effective_targets`' sentinel arm** (§5.2, F156) — an unmatchable caller
  exclude covers every target, decided *before* any target is tested.

.. rubric:: ⛔ The trap, and it is go's own, named in its relay

> *"go ran the whole of `ValidateAbsolutePath` here and refused
> `exclude: ["/*/secret"]` with 400 until `13352ad`. Do not copy go's old
> admission."*

`validate_absolute_path`'s **peer-id test is not an admission rule**, because
an entry may be a pattern. go's D-14 test *"drove 12 refused inputs and no
admitted one"* — so the over-refusal was invisible to it. **Every refusal row
below is paired with an admitted one**, and the admitted half is the half that
catches this class.

.. rubric:: Why over the wire

§5.2 and §6.5 are tables of `(failure, code, status)` triples and the status
half is applied at the wire boundary. A row driven in-process asserts the code
only, which is how this repo shipped two thirds of a row twice.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer.builder import PeerBuilder
from entity_core.protocol.auth import (
    create_identity_entity,
    create_signature_entity,
)
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import Execute, ExecuteResponse
from tests.peer_ids import fixture_peer_id
from tests.session_helpers import SessionUnderTest, open_established

PORT = 19533


@pytest.fixture
async def server_peer():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT)
    yield peer
    await peer.stop()


async def _established(keypair: Keypair) -> tuple[SessionUnderTest, dict, list[dict]]:
    """An established session plus the capability its `authenticate` granted."""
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


async def _send(
    session: SessionUnderTest, envelope: Envelope,
) -> tuple[int, str]:
    await session.send(envelope)
    response_env = await asyncio.wait_for(session.recv(), timeout=5)
    response = ExecuteResponse.from_entity(response_env.root)
    data = response.result.get("data", {}) if isinstance(response.result, dict) else {}
    return int(response.status), str(data.get("code", ""))


def _raw_request(
    peer,
    author: Keypair,
    capability: dict,
    chain: list[dict],
    *,
    forge: bool = False,
    **overrides: Any,
) -> Envelope:
    """A signed EXECUTE whose `data` is built by hand.

    ⚠ **Hand-built on purpose.** Every member type row drives a member the
    dataclass cannot hold — `targets: 5`, `request_id: ""`, a `params` whose
    hash does not bind — so going through `Execute` would coerce the input
    away and the row would measure the constructor.
    """
    identity = create_identity_entity(author)
    identity_hash = identity.compute_hash()
    data: dict[str, Any] = {
        "request_id": "probe-1",
        "uri": f"entity://{peer.peer_id}/system/tree",
        "operation": "get",
        "params": Entity(
            type="system/protocol/params", data={"path": "data/probe"},
        ).to_dict(include_hash=True),
        "author": identity_hash,
        "capability": capability["content_hash"],
        "audience": peer.peer_id,
    }
    for key, value in overrides.items():
        if value is _ABSENT:
            data.pop(key, None)
        else:
            data[key] = value
    root = Entity(type=Execute.TYPE, data=data)
    root_hash = root.compute_hash()
    signature = create_signature_entity(
        Keypair.generate() if forge else author,
        target_hash=root_hash, signer_identity_hash=identity_hash,
    )
    return Envelope(
        root=root.to_dict(include_hash=True),
        included=[
            identity.to_dict(include_hash=True),
            capability,
            signature.to_dict(include_hash=True),
            *chain,
        ],
    )


class _Absent:
    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "<absent>"


#: Sentinel for *"omit this member"*, so a row can drive an absent required
#: member as distinctly as a mistyped one.
_ABSENT = _Absent()


# ---------------------------------------------------------------------------
# Member types — presence, cardinality, and depth
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
class TestMemberTypesJudgesPresenceAndCardinality:
    """§5.2 (0.8.3.29): *"An absent required member is refused here."*"""

    async def test_an_empty_targets_list_is_invalid_request(self, server_peer):
        """⭐ *"`targets: []` and `request_id: ""` are each `400 invalid_request`."*

        §3.2 states the minimum — `resource.targets` *"MUST contain at least
        one entry"* — and the reason is an authority check, not tidiness:
        *"an empty `targets` list would make `check_resource_scope` vacuous,
        since it loops over no target and returns `true`, and
        caller-controlled input that makes an authority check vacuous is
        refused before authority."*
        """
        kp = Keypair.generate()
        session, cap, chain = await _established(kp)
        try:
            pair = await _send(session, _raw_request(
                server_peer, kp, cap, chain, resource={"targets": []},
            ))
            assert pair == (400, "invalid_request"), pair
        finally:
            session.close()

    async def test_a_resource_with_no_targets_is_invalid_request(self, server_peer):
        """An absent *required* member of a declared type — not `invalid_path`."""
        kp = Keypair.generate()
        session, cap, chain = await _established(kp)
        try:
            pair = await _send(session, _raw_request(
                server_peer, kp, cap, chain, resource={},
            ))
            assert pair == (400, "invalid_request"), pair
        finally:
            session.close()

    async def test_an_empty_request_id_is_invalid_request(self, server_peer):
        """§3.2: *"any non-empty string"*, and the empty string has one meaning.

        It is *"the value a refusal that read no `request_id` carries
        (§3.3), and it keeps that one meaning"* — so a sender MUST NOT write
        it, and a peer that admitted it would make a refusal
        indistinguishable from an answer to a request that chose the name.
        """
        kp = Keypair.generate()
        session, cap, chain = await _established(kp)
        try:
            pair = await _send(session, _raw_request(
                server_peer, kp, cap, chain, request_id="",
            ))
            assert pair == (400, "invalid_request"), pair
        finally:
            session.close()

    async def test_targets_that_is_not_a_list_is_invalid_request(self, server_peer):
        """Depth: `resource` is typed *through* `targets` to each path.

        *"This is the requirement, not a floor: a floor lets
        `resource: {targets: 5}` be `400 invalid_request` at one peer and
        something else at another."*
        """
        kp = Keypair.generate()
        session, cap, chain = await _established(kp)
        try:
            pair = await _send(session, _raw_request(
                server_peer, kp, cap, chain, resource={"targets": 5},
            ))
            assert pair == (400, "invalid_request"), pair
        finally:
            session.close()

    async def test_a_target_that_is_not_text_is_invalid_request(self, server_peer):
        """The leaf of the walk: each entry is a `system/tree/path`.

        ⚠ *"Typing a path checks that it is text and never calls
        `validate_absolute_path`, so the `invalid_path` arms stay
        reachable."*
        """
        kp = Keypair.generate()
        session, cap, chain = await _established(kp)
        try:
            pair = await _send(session, _raw_request(
                server_peer, kp, cap, chain,
                resource={"targets": [f"/{server_peer.peer_id}/data", 7]},
            ))
            assert pair == (400, "invalid_request"), pair
        finally:
            session.close()

    async def test_an_exclude_that_is_not_a_list_is_invalid_request(self, server_peer):
        """`exclude` is typed to the same depth as `targets`."""
        kp = Keypair.generate()
        session, cap, chain = await _established(kp)
        try:
            pair = await _send(session, _raw_request(
                server_peer, kp, cap, chain,
                resource={
                    "targets": [f"/{server_peer.peer_id}/data"],
                    "exclude": "not-a-list",
                },
            ))
            assert pair == (400, "invalid_request"), pair
        finally:
            session.close()

    async def test_params_whose_hash_does_not_bind_is_invalid_request(
        self, server_peer,
    ):
        """*"`params` is an entity whose `content_hash` binds it (§1.8)."*

        ⚠ **And it is refused at member types, BEFORE the signature** (D-2),
        which is the half a late `invalid_params` got wrong.
        """
        kp = Keypair.generate()
        session, cap, chain = await _established(kp)
        try:
            broken = Entity(
                type="system/protocol/params", data={"path": "data/probe"},
            ).to_dict(include_hash=True)
            broken["content_hash"] = bytes([0x00]) + b"\x5a" * 32
            pair = await _send(session, _raw_request(
                server_peer, kp, cap, chain, params=broken,
            ))
            assert pair == (400, "invalid_request"), pair
        finally:
            session.close()

    async def test_params_that_is_not_an_entity_is_invalid_request(self, server_peer):
        """A bare scalar where §3.4 declares an entity."""
        kp = Keypair.generate()
        session, cap, chain = await _established(kp)
        try:
            pair = await _send(session, _raw_request(
                server_peer, kp, cap, chain, params=7,
            ))
            assert pair == (400, "invalid_request"), pair
        finally:
            session.close()

    async def test_an_extensions_member_is_not_refused_at_core_member_types(
        self, server_peer,
    ):
        """⛔ **D-9, and it is the half a thorough walk gets wrong.**

        > *"A peer MUST NOT refuse an extension's member at core member
        > types: that would answer one input with a code that differs by
        > which extensions a peer runs, ahead of the signature, deadline and
        > chain every peer emits."*

        An EXECUTE member no core type declares is inside the signed root
        and is MUST-ignore for a peer not running the extension (§2.10). So
        this row asserts a **non**-refusal, and it is the row that stops the
        rows above from being implemented as a whitelist of known keys.
        """
        kp = Keypair.generate()
        session, cap, chain = await _established(kp)
        try:
            status, code = await _send(session, _raw_request(
                server_peer, kp, cap, chain,
                an_extension_nobody_here_runs={"shape": ["whatever", 7]},
            ))
            assert (status, code) != (400, "invalid_request"), (
                "an extension's own member was refused at core member "
                "types; the code for one input would then differ by which "
                "extensions a peer runs (D-9)"
            )
        finally:
            session.close()

    async def test_c_row_66_a_mistyped_deliver_token_is_400_ahead_of_the_signature(
        self, server_peer,
    ):
        """Core `-C` Am. 9 row 66: `deliver_token` has been a §3.2 member
        since 0.8.4.11 (`-E`), and member types judges every member §3.2
        declares — so `deliver_token: 5` under a signature that does not
        verify is `400 invalid_request`. D-9's rule is about members §3.2
        does NOT declare (the row above). py held it out of the table on the
        older reading and answered `401`."""
        kp = Keypair.generate()
        session, cap, chain = await _established(kp)
        try:
            pair = await _send(session, _raw_request(
                server_peer, kp, cap, chain, forge=True, deliver_token=5,
            ))
            assert pair == (400, "invalid_request"), pair
        finally:
            session.close()

    async def test_c_row_66_control_deliver_token_absent_is_401(self, server_peer):
        kp = Keypair.generate()
        session, cap, chain = await _established(kp)
        try:
            status, _code = await _send(session, _raw_request(
                server_peer, kp, cap, chain, forge=True,
            ))
            assert status == 401, status
        finally:
            session.close()

    @pytest.mark.parametrize("value", [True, 5])
    async def test_once_is_an_unknown_member_and_is_ignored(
        self, server_peer, value,
    ):
        """0.8.3.40 took `once` out of the core (§4.2b removed;
        `EXTENSION-ONCE` 0.1 holds the analysis and no seat builds it).

        So `once` is an unknown member, ignored (§2.10): the request executes,
        and **the same envelope again executes again** — never `501
        once_unsupported`, never `409 duplicate_request_id`. go's
        `session_once_is_an_unknown_member` drives `True` twice; `5` is the
        row that the core-typed `(bool,)` entry would have refused `400`.
        """
        kp = Keypair.generate()
        session, cap, chain = await _established(kp)
        try:
            # A path every peer holds, so "executed" reads as `200`.
            envelope = _raw_request(
                server_peer, kp, cap, chain, once=value,
                params=Entity(
                    type="system/protocol/params", data={"path": "system"},
                ).to_dict(include_hash=True),
            )
            for what in ("the first send", "the same envelope again"):
                pair = await _send(session, envelope)
                assert pair == (200, ""), (what, pair)
        finally:
            session.close()


# ---------------------------------------------------------------------------
# Resource admission — F157, both halves
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
class TestResourceAdmissionIsExactlyF157:
    """§6.5/§5.4: a null byte, an empty segment, or a `NEVER_MATCH` form.

    **Nothing else**, and the admitted rows are what hold that.
    """

    async def _pair(self, server_peer, resource: dict) -> tuple[int, str]:
        kp = Keypair.generate()
        session, cap, chain = await _established(kp)
        try:
            return await _send(session, _raw_request(
                server_peer, kp, cap, chain, resource=resource,
            ))
        finally:
            session.close()

    async def test_an_empty_segment_in_a_target_is_invalid_path(self, server_peer):
        pair = await self._pair(
            server_peer, {"targets": [f"/{server_peer.peer_id}/a//b"]},
        )
        assert pair == (400, "invalid_path"), pair

    async def test_an_empty_segment_in_an_exclude_is_invalid_path(self, server_peer):
        """⭐ **The new half at 0.8.3.29: admission covers `exclude` too.**

        > *"`CORE-TREE-PATH-FLEX-1` and §5.4 no longer allow admitting such
        > a request."*
        """
        pair = await self._pair(server_peer, {
            "targets": [f"/{server_peer.peer_id}/data"],
            "exclude": [f"/{server_peer.peer_id}/a//b"],
        })
        assert pair == (400, "invalid_path"), pair

    async def test_a_null_byte_in_a_target_is_invalid_path(self, server_peer):
        pair = await self._pair(
            server_peer, {"targets": [f"/{server_peer.peer_id}/a\x00b"]},
        )
        assert pair == (400, "invalid_path"), pair

    async def test_a_null_byte_in_an_exclude_is_invalid_path(self, server_peer):
        pair = await self._pair(server_peer, {
            "targets": [f"/{server_peer.peer_id}/data"],
            "exclude": [f"/{server_peer.peer_id}/a\x00b"],
        })
        assert pair == (400, "invalid_path"), pair

    async def test_a_never_match_form_in_an_exclude_is_invalid_path(self, server_peer):
        """`./`, `../` and a leading `*/` canonicalize to `NEVER_MATCH`."""
        for form in ("./x", "../x"):
            pair = await self._pair(server_peer, {
                "targets": [f"/{server_peer.peer_id}/data"],
                "exclude": [form],
            })
            assert pair == (400, "invalid_path"), (form, pair)

    # -- the admitted half: go's own trap ----------------------------------

    async def test_a_pattern_exclude_whose_first_segment_is_a_star_is_admitted(
        self, server_peer,
    ):
        """⛔ **`exclude: ["/*/secret"]` MUST NOT be `400`.**

        This is the input go refused until `13352ad`, because its admission
        ran the whole of `ValidateAbsolutePath` including the peer-id test.
        F157 rules that test out of admission: **an entry may be a
        pattern**, and `*` is not a peer id.

        The row asserts only *"not `invalid_path`"*: what the request then
        answers is scope's business, and pinning a status here would make
        the row fail for a policy change rather than for the defect.
        """
        status, code = await self._pair(server_peer, {
            "targets": [f"/{server_peer.peer_id}/data"],
            "exclude": ["/*/secret"],
        })
        assert code != "invalid_path", (
            f"`exclude: ['/*/secret']` was refused `invalid_path` "
            f"({status} {code}); admission is F157's arm only, and a "
            f"pattern's first segment is not a peer id"
        )

    async def test_a_pattern_target_whose_first_segment_is_a_star_is_admitted(
        self, server_peer,
    ):
        """The same input on `targets`, since admission reads both members."""
        status, code = await self._pair(server_peer, {"targets": ["/*/*"]})
        assert code != "invalid_path", (status, code)

    async def test_a_concrete_target_at_another_peer_is_not_an_admission_refusal(
        self, server_peer,
    ):
        """*"A concrete target that is not a usable absolute path still fails
        closed later, at `check_resource_scope`, as `403`."*

        So the refusal stays — what moves is **which step** makes it, and
        with it the code. A `400 invalid_path` here would be the peer-id
        test back inside admission under another name.

        ⭐ **Tightened to the PAIR at DRAFT 3's F171** (keystone's G-K33-6,
        arch `ROUTING-2026-10-20-b` §1): F164's *"answered by scope"* now
        reads *"`check_resource_scope` validates every concrete target
        (§5.2), so it is `403 capability_denied`"*. This row asserted only
        *"not `invalid_path`"* — which is satisfied by **any** other answer,
        a `500` and a `200` included, and go's report of this seat says so
        in terms: *"F171 conforms by static trace; your only test asserts
        `code != invalid_path`, so nothing pins the `403`."* A negative
        assertion is not a pin, and the way to tell is to ask what else
        passes it.
        """
        pair = await self._pair(
            server_peer, {"targets": ["/not-a-peer-id/data"]},
        )
        assert pair == (403, "capability_denied"), pair

    async def test_an_admitted_pattern_exclude_reaches_the_handler(self, server_peer):
        """The end-to-end half: admitted, and then actually served.

        go's row drives `exclude: ["/*/secret"]` to `200`. Here the target
        is this peer's own tree under a capability the handshake granted, so
        a `2xx`/`404` is the handler answering and a `400` is admission
        refusing — which is the only distinction this row needs.
        """
        kp = Keypair.generate()
        session, cap, chain = await _established(kp)
        try:
            status, code = await _send(session, _raw_request(
                server_peer, kp, cap, chain,
                resource={
                    "targets": [f"/{server_peer.peer_id}/data/probe"],
                    "exclude": ["/*/secret"],
                },
            ))
            assert status != 400, (
                f"an admissible pattern exclude was refused at the boundary "
                f"({status} {code})"
            )
        finally:
            session.close()


# ---------------------------------------------------------------------------
# D-16 — control characters, at admission, ahead of scope
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
class TestControlCharactersAreRefusedAtAdmissionAheadOfScope:
    """post-`0.8.3.29` **D-16**, and this seat was the half that admitted.

    > *"§1.4 refuses U+0000–U+001F and U+007F with one predicate,
    > `path_rules_hold`. It is called from `validate_absolute_path`
    > (dispatch, storage, entity-data path fields) and from §6.5 admission,
    > on each normalized entry. C1 (U+0080–U+009F) and SPACE are not
    > refused."*

    .. rubric:: ⛔ What go measured here, and why one grant could not see it

    > **P-19-1:** *"`targets: ["…/a\\x01b"]` under a child whose operations
    > exclude `get` answered `403 capability_denied`. The control on
    > `…/ab` was also `403`. Under the session grant the same entry is `400
    > invalid_path`, so `validate_path_chars` runs, but after scope."*

    The refusal **existed** and ran in the wrong place. Under a grant that
    reaches the handler the answer looked right; under a grant that does not,
    scope answered first and the control character was never read. So the row
    that finds it is one whose **scope answer differs from its admission
    answer** — and the discriminator below is a target in ANOTHER peer's
    namespace, which `check_resource_scope` refuses `403`. A `400` proves
    admission answered; a `403` proves scope did.

    ⚠ **That is cheaper than go's delegated child and asks the same
    question.** What D-16 rule 3 requires is *one answer at every scope*, and
    any two scopes whose answers differ establish it.
    """

    #: A peer this session holds no authority over, so scope refuses a target
    #: under it. Canonical, because a hand-typed one is not a peer-id.
    OTHER = fixture_peer_id("d16-foreign-namespace")

    async def _pair(self, server_peer, resource: dict) -> tuple[int, str]:
        kp = Keypair.generate()
        session, cap, chain = await _established(kp)
        try:
            return await _send(session, _raw_request(
                server_peer, kp, cap, chain, resource=resource,
            ))
        finally:
            session.close()

    # -- refused ------------------------------------------------------------

    async def test_a_c0_control_in_a_target_is_invalid_path(self, server_peer):
        pair = await self._pair(
            server_peer, {"targets": [f"/{server_peer.peer_id}/a\x01b"]},
        )
        assert pair == (400, "invalid_path"), pair

    async def test_del_in_a_target_is_invalid_path(self, server_peer):
        """U+007F is in the set and is not a C0 control — D-16 names it apart."""
        pair = await self._pair(
            server_peer, {"targets": [f"/{server_peer.peer_id}/a\x7fb"]},
        )
        assert pair == (400, "invalid_path"), pair

    async def test_a_c0_control_in_an_exclude_is_invalid_path(self, server_peer):
        """Admission reads both members, so D-16 binds both."""
        pair = await self._pair(server_peer, {
            "targets": [f"/{server_peer.peer_id}/data"],
            "exclude": [f"/{server_peer.peer_id}/a\x01b"],
        })
        assert pair == (400, "invalid_path"), pair

    async def test_the_refusal_is_the_same_answer_at_a_scope_that_would_deny(
        self, server_peer,
    ):
        """⭐ **The ordering row — D-16 rule 3, and the one go's probe found.**

        A target in a namespace this session has no authority over. Before
        the fix admission did not read control characters, so scope answered
        **first** and this input was `403 capability_denied` — identical to
        its own control (below), which is what made the defect invisible to a
        row that drove one grant.

        `400 invalid_path` is the whole claim: *an inadmissible path is a
        fault in the caller's own bytes, so its answer depends on nothing the
        caller is or holds.*
        """
        pair = await self._pair(
            server_peer, {"targets": [f"/{self.OTHER}/a\x01b"]},
        )
        assert pair == (400, "invalid_path"), (
            f"a control character under a foreign namespace answered {pair}; "
            f"D-16 puts the refusal at admission, ahead of scope, so it is "
            f"one answer at every scope"
        )

    async def test_its_control_without_the_control_character_is_refused_by_scope(
        self, server_peer,
    ):
        """⭐ **The admitted half of the row above (F165), and it must DIFFER.**

        The same foreign target with the control character removed. This one
        *is* scope's to answer, so it must NOT be `invalid_path` — and the
        pair of rows is what distinguishes *"admission refuses control
        characters"* from *"this peer refuses foreign namespaces at
        admission"*, which would be F164's over-refusal wearing D-16's name.
        """
        status, code = await self._pair(
            server_peer, {"targets": [f"/{self.OTHER}/ab"]},
        )
        assert code != "invalid_path", (
            f"a clean foreign target was refused `invalid_path` "
            f"({status} {code}); admission tests §1.4's path rules and does "
            f"not test the first segment (F164)"
        )

    # -- admitted: the boundary of the set, and it is load-bearing ----------

    async def test_a_c1_control_is_admitted(self, server_peer):
        """⚠ **U+0085 is NOT in the set**, and the reason is mechanical.

        > *"C1 (U+0080–U+009F) is not in the set. In UTF-8 it is two bytes,
        > both ≥ 0x80, and is never a single byte a byte-oriented consumer
        > acts on."*

        A rule that refused it would be a different rule — this row is what
        stops the predicate drifting into *"unusual characters"*.
        """
        status, code = await self._pair(
            server_peer, {"targets": [f"/{server_peer.peer_id}/ab"]},
        )
        assert code != "invalid_path", (status, code)

    async def test_a_space_is_admitted(self, server_peer):
        """⚠ **SPACE is a naming character**, and D-16 says so in terms."""
        status, code = await self._pair(
            server_peer, {"targets": [f"/{server_peer.peer_id}/a b"]},
        )
        assert code != "invalid_path", (status, code)


# ---------------------------------------------------------------------------
# D-15 — the scheme is not a segment
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
class TestTheSchemeIsNotASegment:
    """post-`0.8.3.29` **D-15**: `entity://{p}/x` is admitted, and answers as
    `/{p}/x`.

    > *"§5.4 `canonicalize` normalizes first. §6.5 admission tests §1.4's
    > path rules on the **normalized** entry. `entity://{p}/x` is admitted
    > and answers as `/{p}/x`. `entity://{p}//x` and `entity:///x` are `400
    > invalid_path`."*

    ⚠ **The admitted half is the one that matters at this seat**, because the
    refusing reading breaks something only this peer sends: a target written
    `entity://<peer>/system/inbox/<id>` is what our own subscription delivery
    writes, and reading the scheme's `//` as an empty segment refused every
    notification to an inbox. **No admission probe row could see it** — they
    all spell their targets as paths.

    go measured D-15 as holding here; these rows are what keep it holding,
    and the refused pair is what stops the fix becoming *"strip `//`
    anywhere"*.
    """

    async def _pair(self, server_peer, resource: dict) -> tuple[int, str]:
        kp = Keypair.generate()
        session, cap, chain = await _established(kp)
        try:
            return await _send(session, _raw_request(
                server_peer, kp, cap, chain, resource=resource,
            ))
        finally:
            session.close()

    async def test_the_uri_form_of_a_target_is_admitted(self, server_peer):
        status, code = await self._pair(server_peer, {
            "targets": [f"entity://{server_peer.peer_id}/data/probe"],
        })
        assert code != "invalid_path", (
            f"the fully-qualified URI spelling was refused ({status} {code}); "
            f"§5.5a requires a cross-peer capability to be able to write its "
            f"resources this way, so refusing it makes that address "
            f"inexpressible in a `resource`"
        )

    async def test_both_spellings_give_the_same_answer_under_one_grant(
        self, server_peer,
    ):
        """⭐ **D-15's own check-set input 3** — *"`/{p}/x` and
        `entity://{p}/x` give the same answer under the same grant."*

        The forms are one address, so the pair must be indistinguishable at
        the boundary. Comparing the two answers rather than pinning either
        one keeps the row about the equivalence, which is what D-15 rules.
        """
        path_pair = await self._pair(server_peer, {
            "targets": [f"/{server_peer.peer_id}/data/probe"],
        })
        uri_pair = await self._pair(server_peer, {
            "targets": [f"entity://{server_peer.peer_id}/data/probe"],
        })
        assert path_pair == uri_pair, (
            f"the two spellings of one address answered differently: "
            f"path {path_pair}, uri {uri_pair}"
        )

    async def test_a_doubled_separator_after_the_authority_is_invalid_path(
        self, server_peer,
    ):
        """`entity://{p}//x` normalizes to `/{p}//x` and is **still** refused.

        The refused half of D-15: normalizing first admits a second spelling
        of addresses already admitted, and widens nothing.
        """
        pair = await self._pair(server_peer, {
            "targets": [f"entity://{server_peer.peer_id}//x"],
        })
        assert pair == (400, "invalid_path"), pair

    async def test_an_empty_authority_is_invalid_path(self, server_peer):
        """`entity:///x` normalizes to `//x` — an empty segment, refused.

        ⚠ **This is the input rust still answers `403` for** (go's R-19-1),
        so the row is a cohort divergence as much as a local rule.
        """
        pair = await self._pair(server_peer, {"targets": ["entity:///x"]})
        assert pair == (400, "invalid_path"), pair
