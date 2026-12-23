"""V7 §4.5 `protocols` intersection and §4.7 row 1 — and the constant it turns on.

**The gap and the partition are two findings, and only the first was routed.**
`entity-core-go` landed §4.7 row 1 (a responder MUST refuse a hello whose
`protocols` set is disjoint from its own) and relayed *"both siblings owe the
`handleHello` intersection check."* True. What the relay could not contain is
what the check makes visible: **this peer advertised `entity-core/7.0` while go,
rust and the spec's own §8.4 say `entity-core/1.0`.** Measured against a live go
peer at `7262f17`, a py initiator gets

    Connect hello failed (status 400 incompatible_protocol):
      no common protocol version: initiator=[entity-core/7.0] responder=[entity-core/1.0]

so implementing the row as relayed — without the constant — would have converted
a dormant disagreement into a **mutual refusal**: they reject us today, we would
have started rejecting them.

**Why nobody saw it for the life of the project.** §4.5 pins `protocols` as
*"Intersection, must be non-empty"* and **no seat implemented it**, so the field
was carried on every hello in the cohort and read by nothing. A dead field
cannot diverge observably — the divergence is created by the first
implementation, not revealed by it. That is the *validator-vs-consumer* law
(a field with a producer and no consumer) with the missing consumer in **every**
implementation at once, which is why no cross-impl run could catch it: the
cohort agreed on the behaviour (ignore it) and disagreed on the value.

**These rows are the responder half.** The initiator half is only observable
against a peer that checks, and lives in
`tests/interop/test_go_peer_connect_negotiation.py` — deliberately not here,
because a row asserting our conformance must not need a sibling's peer to run.
"""

from __future__ import annotations

import ast
import hashlib
import re
from pathlib import Path
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.connect import (
    ADVERTISED_PROTOCOLS,
    PROTOCOL_VERSION,
    ConnectError,
    ConnectState,
    check_declarations,
)
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.entity import Entity
from entity_core.protocol.messages import Execute
from entity_core.utils.ecf import (
    DEFAULT_ADVERTISED_KEY_TYPES,
    default_advertised_hash_formats,
)
from tests.dial import accept_any_peer
from tests.session_helpers import declare_over_the_wire
from tests.source_index import cached_walk, source_ast

PORT = 19093
CONNECT_URI_PATH = "system/protocol/connect"


@pytest.fixture
async def server_peer():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT)
    yield peer
    await peer.stop()


def _hello_execute(peer_id: str, protocols: Any) -> Execute:
    """A hello whose `protocols` is whatever the row needs — including absent.

    ``protocols=...`` (Ellipsis) omits the key entirely, which is a different
    input from ``[]`` and the two are separate rows below: §4.5 marks the field
    Required, so *"omitted"* and *"present but empty"* are not obviously one
    case and an implementation that folds them has made a second silent ruling.
    """
    data: dict[str, Any] = {
        "peer_id": peer_id,
        "nonce": b"\x07" * 32,
        # §3.8 requires `timestamp`; §4.6 forbids refusing a hello for its
        # VALUE, so a fixed past instant is the correct fixture. It must be
        # present here or the responder refuses at step 4 and this file's
        # subject — step 5, `protocols` — is never reached.
        "timestamp": 1760000000000,
        "hash_formats": default_advertised_hash_formats(),
        "key_types": list(DEFAULT_ADVERTISED_KEY_TYPES),
    }
    if protocols is not ...:
        data["protocols"] = protocols
    return Execute.create(
        uri=f"entity://{peer_id}/{CONNECT_URI_PATH}",
        operation="hello",
        params=Entity(type="system/protocol/connect/hello", data=data).to_dict(),
    )


async def _hello_over_the_wire(protocols: Any) -> tuple[int, str]:
    """Drive one declaration and return the responder's `(status, code)`.

    ⚠ **The declaration moved from `hello` to `authenticate`** (0.8.3.26
    §4.5): there is no `hello` operation, and the negotiation is computed
    *"from the two declarations: the responder's `hello`, in its first
    frame, and the initiator's `authenticate`"*. Every row below is
    unchanged — the fields, the codes and the statuses are the same §4.7
    triples — because what moved is which frame carries them.
    """
    # `...` is this file's spelling for *absent from the entity*, and §4.5
    # answers absent and empty differently — so it maps to `None`, which the
    # helper deletes, never to "use the default".
    return await declare_over_the_wire(
        "127.0.0.1", PORT,
        protocols=None if protocols is ... else protocols,
    )


class TestRow1TheIntersectionIsChecked:
    """§4.5 *"Intersection, must be non-empty"* → §4.7 row 1, on the wire."""

    async def test_a_disjoint_non_empty_set_is_400_incompatible_protocol(
        self, server_peer
    ) -> None:
        """The headline row, asserted as a PAIR.

        Both halves are checked separately on purpose: a peer can answer
        `400 bad_request` (the code half missing — what this peer did until
        today) or `500 incompatible_protocol` (the status half wrong) and
        satisfy a row that only looks at one. G-28 measured four §4.7 rows here
        that were each half-right in exactly that way.
        """
        status, code = await _hello_over_the_wire(["entity-core/99.0"])
        assert (status, code) == (400, "incompatible_protocol"), (
            f"§4.7 row 1 pins (400, 'incompatible_protocol'); got ({status}, {code!r})"
        )

    async def test_the_matching_set_still_completes(self, server_peer) -> None:
        """The control, and it is what makes the row above attributable.

        Without it a peer that refuses *every* hello — a broken harness, a bad
        nonce, a peer that is down — scores the row above green.
        """
        status, code = await _hello_over_the_wire(list(ADVERTISED_PROTOCOLS))
        assert status == 200, f"a conformant hello was refused: ({status}, {code!r})"

    async def test_an_overlapping_superset_completes(self, server_peer) -> None:
        """Intersection, not equality.

        A peer offering a version we speak **and** one we do not has a non-empty
        intersection and MUST be accepted. An implementation that compares the
        sets for equality, or takes the initiator's first entry, passes both
        rows above and fails this one — and it is the shape a future second
        protocol version arrives in.
        """
        status, _ = await _hello_over_the_wire(
            ["entity-core/99.0", PROTOCOL_VERSION]
        )
        assert status == 200


class TestTheAbsentArmIsARuling:
    """The arm `min`-style code writes as a null check — RULED, and the other way.

    **The retirement condition fired.** These rows were written to accept
    (reading 1, matching `entity-core-go`) with the condition stated in the
    docstring: *they flip to a refusal iff FM-2 or a successor rules the absent
    case, for the cohort at once.* 0.8.2.4 ruled it — §4.5 in normative text, and
    §4.7's row 1 narrowed to a **non-empty** disjoint set in the same fold — so
    the rows flip and keep pinning the arm. That is what a test written as a
    decision rather than as an outcome is for.

    **What the flip cost, and it is the reusable half:** our filing's *argument*
    carried the ruling and our *fallback* was wrong. We reasoned "two ground-up
    seats both accept, so refusing manufactures a partition" — but the cohort is
    not the ground-up seats: keystone's generated `csharp` and `typescript`
    peers already **required** the field and passed conformance, so reading 1
    would have made 46 peers non-conformant. **A cohort-consistency argument is
    only as good as the census behind it**, and ours had counted two of three
    families. Same shape as this repo's standing *"the conjunction of two
    readings bounds the disagreement, not the error"* entry: the seats we polled
    agreed, and the rows nobody re-examines are exactly the ones they agree on.

    Absent and empty are one input by ruling ("no `protocols` field, or an empty
    list"), so the `or []` fold that used to be a silent second ruling is now the
    ruled shape — the two rows stay separate anyway, because a fold that happens
    to be correct is still a fold, and the next arm to move needs somewhere
    visible to move.
    """

    async def test_an_omitted_protocols_list_is_400_invalid_request(
        self, server_peer
    ) -> None:
        """§4.5: Required with no default, so there is no floor to fall back to."""
        status, code = await _hello_over_the_wire(...)
        assert (status, code) == (400, "invalid_request"), (
            "§4.5 (0.8.2.4) pins an absent `protocols` as a malformed hello — "
            f"(400, 'invalid_request'); got ({status}, {code!r})"
        )

    async def test_an_empty_protocols_list_is_400_invalid_request(
        self, server_peer
    ) -> None:
        """Present-but-empty, kept as its own row."""
        status, code = await _hello_over_the_wire([])
        assert (status, code) == (400, "invalid_request"), (
            "§4.5 (0.8.2.4) names the empty list alongside the absent field; got "
            f"({status}, {code!r})"
        )

    async def test_it_is_not_incompatible_protocol(self, server_peer) -> None:
        """The discriminating row: the ruling is about WHICH code, not whether.

        **Mutation-verified, and the prediction was wrong in the useful
        direction.** Deleting the guard was predicted to restore reading 1 and
        leave this row green; it turned the peer into **reading 3** instead and
        this row went red — because narrowing the guard leaves the intersection
        comparison *unguarded*, and an empty set trivially fails it. Reading 1
        needs a second edit (re-guarding the comparison with `initiator_protocols
        and`), and that mutation fails the two rows above and NOT this one. So
        the two wrong readings are caught by different rows, and reading 3 —
        the one an author reaches for by deleting a line — is the one only this
        row can see.


        Reading 3 — an empty set intersects to empty, so answer row 1 — is the
        tidy implementation and the one an author reaches for when narrowing the
        `or []`. It refuses the same hello with the same status, so a row
        asserting only `status == 400` scores it green. The whole content of the
        ruling is that a caller who named no version cannot be told the
        comparison failed: the remedy is *send the field*, not *change the
        version*, and §4.7 exists so the code selects the remedy.
        """
        _, absent_code = await _hello_over_the_wire(...)
        _, empty_code = await _hello_over_the_wire([])
        assert "incompatible_protocol" not in (absent_code, empty_code), (
            "row 1 is reserved for a NON-EMPTY set that does not intersect "
            "(§4.7, narrowed at 0.8.2.4)"
        )


class TestTheVersionStringItself:
    """The constant is wire contract, and it had four homes.

    A matcher inside a hash-determining function is wire contract; so is a
    **string a peer compares byte for byte to decide whether to talk to you**.
    These rows are the enforcement point for the finding, because the
    behavioural rows above pass against *any* string as long as both sides of
    the test use the same one — which is precisely the configuration that hid
    this for the life of the project.
    """

    def test_the_advertised_version_is_the_one_8_4_pins(self) -> None:
        """Pinned against the spec, not against what we happen to emit.

        `AGENTS.md` on `PINNED_ROOT_HASH`: updating a pin to whatever the code
        currently emits is how a pin stops meaning anything. So this row names
        the literal §8.4 declares — the check that would have failed on day one.
        """
        assert PROTOCOL_VERSION == "entity-core/1.0", (
            "V7 §8.4 *Protocol Version* is `entity-core/1.0`. This peer shipped "
            "`entity-core/7.0` — the specification's title version — until "
            "2026-09-01, and §4.5's intersection had no implementer to notice."
        )
        assert ADVERTISED_PROTOCOLS == [PROTOCOL_VERSION]

    def test_no_second_literal_of_the_version_string_exists_in_the_packages(
        self,
    ) -> None:
        """A ratchet at ZERO: the value has one home.

        It diverged because it had four — both hello builders, the
        `system/peer/info` advertisement, and a renderer docstring — and four
        literals of one wire value is the two-representations bug waiting for
        someone to edit three of them. An absent ledger entry is a hard zero
        (the presentation-purity gate's rule), so a new literal here is a
        deliberate act to be argued for, not an oversight to be tolerated.

        **It counts string literals in CODE, via the AST, not lines matching a
        regex** — and the difference is not pedantry: the first draft of this
        row read lines, and its first run flagged `display.py`'s docstring,
        which renders an example of the field for a human. That is the standing
        *"a gate that cannot tell a sanctioned mention from a smuggled call is
        not a gate"* shape, which has now inflated a count in this repo three
        times (`entity://` in docstrings, the `fnmatch` call-site comment, and
        here). Comments and docstrings are prose about the value; an
        `ast.Constant` in an expression is a second source of truth.

        The definition site is exempt by the name it is assigned to, so moving
        the constant to another module does not widen the exemption.
        """
        root = Path(__file__).resolve().parents[2] / "packages"
        offenders: list[str] = []
        definitions = 0

        for path in root.rglob("*.py"):
            tree = source_ast(path)

            docstrings = set()
            for node in cached_walk(tree):
                if isinstance(
                    node,
                    (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef),
                ):
                    body = getattr(node, "body", None)
                    if (
                        body
                        and isinstance(body[0], ast.Expr)
                        and isinstance(body[0].value, ast.Constant)
                        and isinstance(body[0].value.value, str)
                    ):
                        docstrings.add(id(body[0].value))

            sanctioned = {
                id(target.value)
                for target in cached_walk(tree)
                if isinstance(target, ast.Assign)
                and isinstance(target.value, ast.Constant)
                and any(
                    isinstance(t, ast.Name) and t.id == "PROTOCOL_VERSION"
                    for t in target.targets
                )
            }

            definitions += len(sanctioned)
            for node in cached_walk(tree):
                if not (isinstance(node, ast.Constant) and isinstance(node.value, str)):
                    continue
                if not re.fullmatch(r"entity-core/[0-9].*", node.value):
                    continue
                if id(node) in docstrings or id(node) in sanctioned:
                    continue
                offenders.append(
                    f"{path.relative_to(root)}:{node.lineno}: {node.value!r}"
                )

        # The scan is live: it must find the one sanctioned definition.
        assert definitions == 1, (
            f"found {definitions} `PROTOCOL_VERSION = <literal>` definitions; "
            "expected exactly one — a scan that saw nothing would pass below"
        )
        assert offenders == [], (
            "a second literal of the protocol version string appeared:\n  "
            + "\n  ".join(offenders)
            + "\nUse `ADVERTISED_PROTOCOLS` / `PROTOCOL_VERSION`."
        )

    async def test_the_peer_info_advertisement_matches_what_hello_negotiates(
        self, server_peer
    ) -> None:
        """The two surfaces a peer states its version on, compared.

        `system/peer/info` is what a *client* reads; the hello set is what the
        handshake *negotiates*. They were separate literals, so a peer could
        advertise one version and refuse connections on another — and no test
        in either surface's suite could see it, because each asserted its own
        literal. This is the row that compares them.
        """
        conn = await Connection.connect(
            "127.0.0.1", PORT, Keypair.generate(), wait_for_capability=True, accept_identity=accept_any_peer
        )
        try:
            response = await conn.execute(
                uri=f"entity://{server_peer.keypair.peer_id}/system/peer/info",
                operation="get",
            )
            advertised = response.result["data"]["protocols"]
        finally:
            conn.close()

        assert advertised == list(ADVERTISED_PROTOCOLS), (
            f"system/peer/info advertises {advertised}, hello negotiates "
            f"{list(ADVERTISED_PROTOCOLS)}"
        )


class TestTheDialerSurfacesAHelloRefusal:
    """The seam that made row 1 nearly unmeasurable from our own seat.

    `connect_refusal` is the dialer-side extractor and its docstring says *"both
    transports route their refusals through here."* That was true of the
    **authenticate** response and false of the **hello** response in both
    transports: the hello leg read `peer_id`/`nonce` straight out of the result
    and raised *"Missing peer_id or nonce in hello response"* — a correct
    statement about the response's shape that says nothing about the refusal,
    and drops the remote's `(status, code)` on the floor.

    Four §4.7 rows refuse at hello (1, 2, 4, and 10's re-hello), so this seam
    was eating the code for **all** of them. It surfaced only when we dialed a
    go peer that refuses at hello — i.e. it needed a sibling to have implemented
    a row we had not, which is why no amount of green here would have found it.
    """

    async def test_a_declaration_refusal_arrives_with_its_status_and_code(
        self, server_peer, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """⚠ **The leg this guards moved, and the seam did not.**

        The refusal it was written about arrived on the **hello** response,
        and there is no hello: the declaration is on `authenticate`, whose
        refusal always went through `connect_refusal`. So the defect this
        row pins cannot recur on the same frame — but the row is kept and
        re-pointed rather than deleted, because what it actually asserts is
        that a dialer surfaces a **remote** `(status, code)` instead of a
        local complaint about response shape, and that claim is as true of
        this leg as it was of the other.
        """
        from entity_core.handlers import connect as connect_handlers
        from entity_core.peer import connection as connection_mod

        original = connect_handlers.create_connect_authenticate_execute

        def _disjoint(keypair, binding, **kwargs):  # type: ignore[no-untyped-def]
            kwargs["protocols"] = ["entity-core/99.0"]
            return original(keypair, binding, **kwargs)

        # Patched in the CALLER's namespace: `connection.py` from-imports the
        # builder, so rebinding it on `handlers.connect` changes an attribute
        # nothing reads and the row passes having driven the normal frame.
        monkeypatch.setattr(
            connection_mod, "create_connect_authenticate_execute", _disjoint
        )

        with pytest.raises(ConnectError) as caught:
            await Connection.connect(
                "127.0.0.1", PORT, Keypair.generate(), wait_for_capability=True, accept_identity=accept_any_peer
            )

        assert caught.value.code == "incompatible_protocol", (
            f"the dialer reported code={caught.value.code!r}; the responder sent "
            "`incompatible_protocol`"
        )
        assert caught.value.status == 400


class TestTheHelloSideKeyTypeGate:
    """§4.5's *canonical earliest reject point*, which we were not honoring.

    §4.5: *"Hello negotiation is the canonical earliest reject point for an
    unsupported `key_type` … hello-time reject is the canonical guidance for new
    implementations (matches Rust's choice)."* This peer rejected only at
    `authenticate` (§4.6 step 0), which **AGILITY-UNKNOWN-1 tolerates** — the
    vector is satisfied *"at any handshake surface"* — so a real gap against
    §4.5's named guidance sat behind a green conformance row.

    **It was the protocols check that exposed it**, and only because go's probe
    frame is malformed in two dimensions at once: its hello encodes key_type
    `0xFD` *and* advertises `entity-core/v7`. Refuse on the version and the
    key-type vector never reaches a surface. The lesson is the standing one —
    *adding a check that should always have run is a behaviour change; budget
    for the second finding it exposes* — and the fix is what §4.5 already asked
    for, not a reordering chosen to make a probe pass.

    ⚠ **The gate is still at hello and it is no longer first (0.8.3.10).** We
    also inferred a *position* from §4.5's "canonical earliest", and that half
    was ours rather than the spec's: §4.7's refusal order is now total and
    `[MUST]`, and key types are **step 7**, below `protocols` (5) and
    `hash_formats` (6). Both rows below are kept and one of them inverted —
    see `test_a_bad_key_type_with_a_bad_version_reports_the_protocol`.
    """

    async def test_an_unallocated_key_type_is_refused_in_the_declaration(
        self, server_peer
    ) -> None:
        """⚠ **The surface moved from `hello` to `authenticate`** (§4.5), and
        that reads oddly against this class's *"canonical earliest reject
        point"* heading — so, precisely: the **earliest** point is now the
        only point, because the initiator's declaration arrives once. §4.5's
        guidance was about not deferring the check to a later *surface*, and
        there is no later surface left to defer it to.
        """
        import base58

        from entity_core.crypto.identity import (
            HASH_TYPE_SHA256,
            encode_peer_id_varint,
        )

        keypair = Keypair.generate()
        digest = hashlib.sha256(keypair.public_key_bytes()).digest()
        # §7.4: `varint(0xFD)` is two bytes. A fixed-width spelling does not
        # decode, which would make this row measure step 4 rather than 7.
        bad_peer_id = base58.b58encode(
            encode_peer_id_varint(0xFD)
            + encode_peer_id_varint(HASH_TYPE_SHA256)
            + digest
        ).decode()

        status, code = await declare_over_the_wire(
            "127.0.0.1", PORT,
            claimed_peer_id=bad_peer_id,
            keypair=keypair,
        )
        assert (status, code) == (400, "unsupported_key_type"), (
            f"§4.7 step 7 pins (400, 'unsupported_key_type') for a peer-id "
            f"naming an unallocated key type; got ({status}, {code!r})"
        )

    async def test_a_bad_key_type_with_a_bad_version_reports_the_protocol(
        self, server_peer
    ) -> None:
        """⭐ **The ordering row, and it is the one that was inverted once.**

        §4.7's refusal order is total and `[MUST]`: an input failing more
        than one row is refused by the **first**, and `protocols` is step 5
        while key types are step 7. So a declaration wrong in both
        dimensions — go's own probe frame — must report the **protocol**.

        *"Every declared field except the structural ones is defined by the
        protocol version, so it is evaluated only once a version is
        shared"*: a peer answering `unsupported_key_type` here has told its
        counterpart about a vocabulary neither of them agreed to use.
        """
        import base58

        from entity_core.crypto.identity import (
            HASH_TYPE_SHA256,
            encode_peer_id_varint,
        )

        keypair = Keypair.generate()
        digest = hashlib.sha256(keypair.public_key_bytes()).digest()
        bad_peer_id = base58.b58encode(
            encode_peer_id_varint(0xFD)
            + encode_peer_id_varint(HASH_TYPE_SHA256)
            + digest
        ).decode()

        status, code = await declare_over_the_wire(
            "127.0.0.1", PORT,
            claimed_peer_id=bad_peer_id,
            keypair=keypair,
            protocols=["entity-core/v7"],
        )
        assert (status, code) == (400, "incompatible_protocol"), (
            f"§4.7 refuses by the FIRST failing row, and `protocols` (5) "
            f"precedes key types (7); got ({status}, {code!r})"
        )


class TestTheCheckRunsBeforeTheOtherNegotiations:
    """Ordering, asserted because it is not observable from a single row.

    §4.5 lists `protocols` first and it is the coarsest of the three: a peer
    speaking no common *version* has nothing to say about hash formats or key
    types, and answering `incompatible_hash_format` to it points the client at
    the wrong remedy — the same argument arch used to split §4.7 row 10.
    """

    def test_a_hello_disjoint_on_both_reports_the_protocol(self) -> None:
        state = ConnectState()
        keypair = Keypair.generate()
        params = Entity(
            type="system/protocol/connect/hello",
            data={
                "peer_id": keypair.peer_id,
                "nonce": b"\x07" * 32,
                # §3.8 requires `timestamp`; §4.6 forbids refusing a hello for
                # its VALUE, so a fixed past instant is the correct fixture.
                "timestamp": 1760000000000,
                "protocols": ["entity-core/99.0"],
                # Also disjoint: if the protocols check moved below this one,
                # the row reports `incompatible_hash_format` instead.
                "hash_formats": ["ecfv1-sha999"],
                "key_types": list(DEFAULT_ADVERTISED_KEY_TYPES),
            },
        ).to_dict()

        with pytest.raises(ConnectError) as caught:
            check_declarations(state, params, keypair)

        assert caught.value.code == "incompatible_protocol", (
            f"got {caught.value.code!r} — the protocols check must precede the "
            "hash-format negotiation"
        )
