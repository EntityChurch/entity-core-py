"""Core `-M` Amendment 2 §10.2–§10.5: `validate`'s `field` at two more edges,
its 64 levels, and `map_of`'s keys.

go's rows (`entity-core-go` `cmd/internal/validate/m_am2_violation_field_
rows.go`), driven the way go drives them: each type is INSTALLED by a
`system/tree:put` at `system/type/{name}`, then judged by
`system/type:validate`.

* **VIOLATION-FIELD-5** (§10.2, R-M3) — a `system/type` entity whose
  `extends` names a parent that does not resolve, or whose chain cycles, met
  in the narrowing walk → `valid: false`, `field: "extends"`. Control: a held
  parent the narrowing satisfies → `valid: true`.
* **VIOLATION-FIELD-6** (§10.3, R-M4) — *"`validate` uses exactly 64. A level
  is one step of resolution or descent: an `extends` link followed, or a
  `type_ref` followed into a nested value."* Past it: `valid: false`, `field`
  the top-level member it was under. go drives it on the wire through 65
  `extends` links; the row's own input, a type nesting itself through
  `array_of`, is driven in process here (a received frame cannot carry it:
  see :class:`TestTheRowAsWordedCannotCrossTheWire`).
* **VIOLATION-FIELD-7** (§10.4, R-M8) — `map_of` (its keys and its values):
  a text key under `key_type: primitive/uint` → `valid: false`, `field: "m"`.
* **VIOLATION-FIELD-8** (§10.2 with §9.5 (d), (e)) — the entity's own type has
  no fields and `data` is `5` → `valid: false`, `field: ""`.

And go `-10-b` §5 item 1: a stored `extends` cycle ended go's peer, because
its narrowing walk had no seen-set and no bound. Every walk over `extends` in
this peer is pinned against a stored cycle here.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import cbor2
import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.entity import Entity
from entity_core.protocol.messages import Execute
from tests.dial import accept_any_peer
from tests.session_helpers import open_established

GRANT = {"grants": [{
    "handlers": {"include": ["*"]},
    "operations": {"include": ["*"]},
    "resources": {"include": ["/*/*"]},
}]}

#: §10.3's number.
LEVELS = 64


@pytest.fixture
def peer():
    return PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()


async def _install(peer, name: str, **definition: Any) -> None:
    """go's ``installType``: a `tree:put` of the definition at its path."""
    path = f"system/type/{name}"
    put = await peer._dispatch_local_execute(
        "system/tree", "put",
        {"data": {"entity": Entity(
            type="system/type", data={"name": name, **definition},
        ).to_dict()}},
        GRANT, None, None, resource_targets=[path],
    )
    assert int(put.status) == 200, (
        f"installing {name} at {path} answered {put.status}: {put.result} — "
        f"go's row would SKIP here, and a skip is a failure"
    )


async def _validate(peer, type_name: str, data: Any, *, entity_type: str | None = None) -> dict:
    response = await peer._dispatch_local_execute(
        "system/type", "validate",
        {"data": {
            "type_name": type_name,
            "entity": {"type": entity_type or type_name, "data": data},
        }},
        GRANT, None, None,
    )
    assert int(response.status) == 200, response.result
    assert response.result["type"] == "system/type/validate-result"
    return response.result["data"]


def _assert_fails_on(result: dict, field: str) -> None:
    assert result["valid"] is False, result
    named = [
        v for v in result["violations"]
        if v["kind"] == "structural" and v["field"] == field
    ]
    assert named, f"valid: false, and no structural violation names {field!r}: {result}"


def _assert_only(result: dict, field: str) -> None:
    """`valid: false` with exactly one violation: `structural`, on ``field``."""
    assert result["valid"] is False, result
    assert [(v["kind"], v["field"]) for v in result["violations"]] == [
        ("structural", field),
    ], result


# ---------------------------------------------------------------------------
# VIOLATION-FIELD-5 — the narrowing walk names `extends`
# ---------------------------------------------------------------------------


class TestViolationField5:
    @pytest.fixture
    async def held(self, peer):
        await _install(peer, "validate/vf5-parent", fields={"a": {"type_ref": "primitive/uint"}})
        await _install(peer, "validate/vf5-cy1", extends="validate/vf5-cy2")
        await _install(peer, "validate/vf5-cy2", extends="validate/vf5-cy1")
        # validate/vf5-l<n> extends … validate/vf5-l0: n links.
        await _install(peer, "validate/vf5-l0")
        for i in range(1, LEVELS + 1):
            await _install(peer, f"validate/vf5-l{i}", extends=f"validate/vf5-l{i - 1}")
        return peer

    @staticmethod
    async def _validate_child(peer, extends: str, **more: Any) -> dict:
        return await _validate(
            peer, "system/type",
            {"name": "validate/vf5-child", "extends": extends, **more},
        )

    @pytest.mark.asyncio
    async def test_the_row_a_parent_the_peer_does_not_hold(self, held) -> None:
        """go's row verbatim: a fresh absent name, so no earlier run can make it
        resolve. ⛔ py answered `valid: true` — the walk returned nothing,
        leaving it to an `_effective_fields` walk that runs over the ENTITY's
        type (`system/type`), never over the subject's `extends`."""
        absent = f"validate/vf5-absent-{time.time_ns()}"
        _assert_only(await self._validate_child(held, absent), "extends")

    @pytest.mark.asyncio
    async def test_control_a_held_parent_the_narrowing_satisfies(self, held) -> None:
        result = await self._validate_child(
            held, "validate/vf5-parent",
            fields={"b": {"type_ref": "primitive/string"}},
        )
        assert result == {"valid": True}, result

    @pytest.mark.asyncio
    async def test_a_stored_cycle_terminates_and_names_extends(self, held) -> None:
        """go `-10-b` §5 item 1: the walk that took go's peer down."""
        _assert_only(await self._validate_child(held, "validate/vf5-cy1"), "extends")

    @pytest.mark.asyncio
    async def test_a_type_that_extends_itself(self, held) -> None:
        _assert_only(await self._validate_child(held, "validate/vf5-child"), "extends")

    @pytest.mark.asyncio
    async def test_65_links_the_subjects_own_then_64(self, held) -> None:
        """§10.3: an `extends` link followed is a level, and the subject's own
        link is the first one followed."""
        _assert_only(await self._validate_child(held, f"validate/vf5-l{LEVELS}"), "extends")

    @pytest.mark.asyncio
    async def test_control_64_links(self, held) -> None:
        result = await self._validate_child(held, f"validate/vf5-l{LEVELS - 1}")
        assert result == {"valid": True}, result


# ---------------------------------------------------------------------------
# VIOLATION-FIELD-6 — exactly 64 levels, counted as §10.3 counts them
# ---------------------------------------------------------------------------


class TestViolationField6:
    @pytest.mark.asyncio
    async def test_the_row_as_reworded_64_extends_links_above_uint(self, peer) -> None:
        """VIOLATION-FIELD-6 as `-M` Am. 5 §13 rewords it: ``m`` typed 64
        `extends` links above `primitive/uint`, holding 7, is 65 levels — `m`'s
        own `type_ref`, then 64 links — so `field: "m"`; 63 links (64 levels)
        → valid. ⛔ This row drove go's old span (65 links, 63-link control)
        and py answered `valid: true` at 64 links: it did not count `m`'s own
        `type_ref`, which reaches a primitive."""
        await _install(peer, "validate/vf6-p1", extends="primitive/uint")
        for i in range(2, 66):
            await _install(peer, f"validate/vf6-p{i}", extends=f"validate/vf6-p{i - 1}")
        for k in (63, 64, 65):
            await _install(peer, f"validate/vf6-outer{k}",
                           fields={"m": {"type_ref": f"validate/vf6-p{k}"}})

        for k in (64, 65):
            _assert_only(await _validate(peer, f"validate/vf6-outer{k}", {"m": 7}), "m")
        assert await _validate(peer, "validate/vf6-outer63", {"m": 7}) == {
            "valid": True,
        }, "63 links"

    @staticmethod
    def _records(n: int) -> dict:
        """``n`` records, each the one element of its parent's ``c``."""
        value: dict = {}
        for _ in range(1, n):
            value = {"c": [value]}
        return value

    @pytest.mark.asyncio
    @pytest.mark.parametrize(("n", "valid"), [
        (1, True), (33, True), (34, True), (63, True), (64, True),
        (65, False), (66, False),
    ])
    async def test_the_rows_own_input_a_type_nesting_itself_through_array_of(
        self, peer, n, valid,
    ) -> None:
        """The row as §10.5 words it, in process: a level is a `type_ref`
        followed into a nested value, so each record is one and the array
        between two records is none.

        ⛔ **py counted the array's element as a level too** — go's defect 5
        (`-10-b` §2 item 3), in this peer as well: every record cost two, so
        a value of 34 records already failed closed, where §10.3 admits 64.
        """
        await _install(peer, "validate/vf6-node", fields={
            "c": {"array_of": {"type_ref": "validate/vf6-node"}, "optional": True},
        })
        await _install(peer, "validate/vf6-arr", fields={"m": {"type_ref": "validate/vf6-node"}})
        result = await _validate(peer, "validate/vf6-arr", {"m": self._records(n)})
        if valid:
            assert result == {"valid": True}, f"{n} records: {result}"
        else:
            _assert_only(result, "m")
            assert "unevaluated_fields" not in result, result

    @pytest.mark.asyncio
    async def test_a_map_of_value_is_no_level_either(self, peer) -> None:
        await _install(peer, "validate/vf6-mnode", fields={
            "c": {"map_of": {"type_ref": "validate/vf6-mnode"}, "optional": True},
        })
        await _install(peer, "validate/vf6-map", fields={"m": {"type_ref": "validate/vf6-mnode"}})

        def nest(n: int) -> dict:
            value: dict = {}
            for _ in range(1, n):
                value = {"c": {"k": value}}
            return value

        assert await _validate(peer, "validate/vf6-map", {"m": nest(LEVELS)}) == {"valid": True}
        _assert_only(await _validate(peer, "validate/vf6-map", {"m": nest(LEVELS + 1)}), "m")

    @pytest.mark.asyncio
    async def test_the_count_runs_along_the_path_links_then_a_record(self, peer) -> None:
        """k links above a record, then the descent into it, is k+1 levels."""
        await _install(peer, "validate/vf6-r0")
        for i in range(1, LEVELS + 1):
            await _install(peer, f"validate/vf6-r{i}", extends=f"validate/vf6-r{i - 1}")
        for k in (63, 64):
            await _install(peer, f"validate/vf6-rk{k}",
                           fields={"m": {"type_ref": f"validate/vf6-r{k}"}})
        assert await _validate(peer, "validate/vf6-rk63", {"m": {}}) == {"valid": True}
        _assert_only(await _validate(peer, "validate/vf6-rk64", {"m": {}}), "m")

    @pytest.mark.asyncio
    async def test_the_entitys_own_type_64_links_and_65(self, peer) -> None:
        """The entity's own type is resolution too; past 64 the failure is
        under no member, so `field: ""`.

        ⛔ py stopped one link short: the 64th link followed already failed.
        """
        await _install(peer, "validate/vf6-o0")
        for i in range(1, LEVELS + 2):
            await _install(peer, f"validate/vf6-o{i}", extends=f"validate/vf6-o{i - 1}")
        assert await _validate(peer, f"validate/vf6-o{LEVELS}", {}) == {"valid": True}
        _assert_only(await _validate(peer, f"validate/vf6-o{LEVELS + 1}", {}), "")

    @pytest.mark.asyncio
    async def test_the_own_types_links_count_toward_a_members_levels(self, peer) -> None:
        """One path from the entity's own type: 64 links, then any member's
        `type_ref` — a record's or a primitive's — is 65 (§12, §13)."""
        await _install(peer, "validate/vf6-s0", fields={
            "n": {"type_ref": "validate/vf6-leaf", "optional": True},
            "u": {"type_ref": "primitive/uint", "optional": True},
        })
        await _install(peer, "validate/vf6-leaf")
        for i in range(1, LEVELS + 1):
            await _install(peer, f"validate/vf6-s{i}", extends=f"validate/vf6-s{i - 1}")
        head = f"validate/vf6-s{LEVELS}"
        assert await _validate(peer, head, {}) == {"valid": True}
        _assert_only(await _validate(peer, head, {"u": 1}), "u")
        _assert_only(await _validate(peer, head, {"n": {}}), "n")
        for value in ({"n": {}}, {"u": 1}):
            assert await _validate(peer, f"validate/vf6-s{LEVELS - 1}", value) == {
                "valid": True,
            }, value

    @pytest.mark.asyncio
    @pytest.mark.parametrize(("links", "valid"), [(40, False), (20, True)])
    async def test_violation_field_9_one_count_along_one_path(self, peer, links, valid) -> None:
        """VIOLATION-FIELD-9 (`-M` Am. 4 §12, SA-PY-176 ruled in arch `-10-d`),
        go's shape: the entity's own type ``links`` `extends` links above the
        type declaring ``m``, ``m``'s type ``links`` above `primitive/uint`,
        ``m`` holding 7. 40 + 40 is one path past 64 → `field: "m"`; a
        per-walk counter answers `valid: true`. 20 + 20 is the control."""
        tag = f"vf9-{links}"
        await _install(peer, f"validate/{tag}-m1", extends="primitive/uint")
        for i in range(2, links + 1):
            await _install(peer, f"validate/{tag}-m{i}", extends=f"validate/{tag}-m{i - 1}")
        await _install(peer, f"validate/{tag}-decl",
                       fields={"m": {"type_ref": f"validate/{tag}-m{links}"}})
        await _install(peer, f"validate/{tag}-o1", extends=f"validate/{tag}-decl")
        for i in range(2, links + 1):
            await _install(peer, f"validate/{tag}-o{i}", extends=f"validate/{tag}-o{i - 1}")
        result = await _validate(peer, f"validate/{tag}-o{links}", {"m": 7})
        if valid:
            assert result == {"valid": True}, result
        else:
            _assert_only(result, "m")


class TestTheRowAsWordedCannotCrossTheWire:
    """go `-10-b` §3 item 3, as evidence for arch: VIOLATION-FIELD-6's own
    input, sent as a `validate` over a session, never reaches `validate`.

    Core §4.10(d): *"A peer MUST enforce a finite, declared bound on the
    nesting depth of a received frame"*; py declares §4.10's recommended 64
    (`MAX_RECEIVE_NESTING_DEPTH`). A record nested through `array_of` costs
    two CBOR heads per level, under the envelope's own six, so the row's
    63-level CONTROL is refused at the boundary as surely as its 65.
    """

    @staticmethod
    def _records(n: int) -> dict:
        value: dict = {}
        for _ in range(1, n):
            value = {"c": [value]}
        return value

    def _frame(self, peer, n: int) -> bytes:
        """A `validate` EXECUTE carrying the row's ``n``-level value, as bytes.

        Unsigned: the §4.10(d) bound runs before every walk of the frame, so
        nothing after it is read."""
        execute = Execute.create(
            uri=f"entity://{peer.peer_id}/system/type", operation="validate",
            params={"data": {
                "type_name": "validate/vf6-arr",
                "entity": {"type": "validate/vf6-arr", "data": {"m": self._records(n)}},
            }},
        )
        payload = cbor2.dumps({"root": execute.to_entity(), "included": []}, canonical=True)
        return len(payload).to_bytes(4, "big") + payload

    @pytest.mark.asyncio
    @pytest.mark.parametrize("n", [65, 63], ids=["the row (65)", "its control (63)"])
    async def test_the_receive_boundary_refuses_it_uncorrelated(self, n) -> None:
        """What the peer writes: `400 invalid_request`, naming no request
        (`request_id` empty, no `request`) — it read nothing of the frame."""
        peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
        await peer.start("127.0.0.1", 0)
        port = peer._server.sockets[0].getsockname()[1]
        session, _ = await open_established("127.0.0.1", port)
        try:
            await session.send_raw(self._frame(peer, n))
            body = await session.read_raw_frame(timeout=5.0)
            assert body is not None, "the peer answered nothing (§4.11)"
            data = cbor2.loads(body)["root"]["data"]
            assert (int(data["status"]), data["result"]["data"]["code"]) == (400, "invalid_request")
            assert "nesting depth" in data["result"]["data"]["message"], data
            assert data["request_id"] == "" and "request" not in data, data
        finally:
            await session.aclose()
            await peer.stop()

    @pytest.mark.asyncio
    async def test_a_caller_waits_it_out_and_the_session_survives(self, monkeypatch) -> None:
        """What the caller sees: nothing it may accept. A refusal that names no
        request ends no wait (§3.3), so the call fails at its deadline; and the
        same session then answers the next request."""
        from entity_core.peer import connection as connection_module

        monkeypatch.setattr(connection_module, "DEFAULT_REQUEST_TIMEOUT_SECONDS", 1.0)
        peer = PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()
        await peer.start("127.0.0.1", 0)
        port = peer._server.sockets[0].getsockname()[1]
        conn = await Connection.connect("127.0.0.1", port, peer.keypair, accept_identity=accept_any_peer)
        uri = f"entity://{peer.peer_id}/system/type"
        try:
            with pytest.raises((TimeoutError, asyncio.TimeoutError)):
                await conn.execute(uri, "validate", {
                    "type_name": "validate/vf6-arr",
                    "entity": {"type": "validate/vf6-arr", "data": {"m": self._records(65)}},
                })
            follow = await conn.execute(uri, "validate", {
                "type_name": "primitive/uint", "entity": {"type": "primitive/uint", "data": 7},
            })
            assert int(follow.status) == 200, follow.result
            assert follow.result["data"] == {"valid": True}
        finally:
            conn.close()
            await conn.wait_closed()
            await peer.stop()


# ---------------------------------------------------------------------------
# VIOLATION-FIELD-7 — `map_of` (its keys and its values)
# ---------------------------------------------------------------------------


class TestViolationField7:
    @pytest.fixture
    async def maps(self, peer):
        bools = {"type_ref": "primitive/bool"}
        await _install(peer, "validate/vf7-outer",
                       fields={"m": {"map_of": bools, "key_type": "primitive/uint"}})
        await _install(peer, "validate/vf7-s", fields={"m": {"map_of": bools}})
        await _install(peer, "validate/vf7-bytes", extends="primitive/bytes")
        await _install(peer, "validate/vf7-h",
                       fields={"m": {"map_of": bools, "key_type": "validate/vf7-bytes"}})
        await _install(peer, "validate/vf7-u",
                       fields={"m": {"map_of": bools, "key_type": "validate/vf7-absent"}})
        await _install(peer, "validate/vf7-rec")
        await _install(peer, "validate/vf7-r",
                       fields={"m": {"map_of": bools, "key_type": "validate/vf7-rec"}})
        return peer

    @pytest.mark.asyncio
    async def test_the_row_a_text_key_under_key_type_uint(self, maps) -> None:
        _assert_only(await _validate(maps, "validate/vf7-outer", {"m": {"k": True}}), "m")

    @pytest.mark.asyncio
    async def test_control_an_unsigned_integer_key(self, maps) -> None:
        assert await _validate(maps, "validate/vf7-outer", {"m": {3: True}}) == {"valid": True}

    @pytest.mark.asyncio
    @pytest.mark.parametrize(("type_name", "value"), [
        ("validate/vf7-outer", {-3: True}),
        ("validate/vf7-outer", {1: True, 2: True, "x": True}),
        ("validate/vf7-outer", {1: "no"}),
        ("validate/vf7-s", {3: True}),
        ("validate/vf7-u", {"k": True}),
        ("validate/vf7-r", {"k": True}),
        ("validate/vf7-h", {"k": True}),
    ], ids=[
        "a negative key under uint", "one bad key among good", "the value still checked",
        "default key type, an integer key", "key_type that does not resolve",
        "key_type a record: no key satisfies it", "key_type extends bytes, a text key",
    ])
    async def test_go_s_in_process_arms(self, maps, type_name, value) -> None:
        _assert_only(await _validate(maps, type_name, {"m": value}), "m")

    @pytest.mark.asyncio
    @pytest.mark.parametrize(("type_name", "value"), [
        ("validate/vf7-s", {"k": True}),
        ("validate/vf7-outer", {}),
        ("validate/vf7-h", {b"\x01\x02": True}),
    ], ids=["default key type, a text key", "an empty map", "key_type extends bytes, a byte key"])
    async def test_go_s_in_process_controls(self, maps, type_name, value) -> None:
        assert await _validate(maps, type_name, {"m": value}) == {"valid": True}


# ---------------------------------------------------------------------------
# VIOLATION-FIELD-8 — a fieldless own type's non-map `data` names ""
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("data", [5, "x", []], ids=["5 (the row)", "a text string", "an array"])
async def test_violation_field_8_a_fieldless_own_type_non_map_data(peer, data) -> None:
    await _install(peer, "validate/vf8-empty")
    _assert_only(await _validate(peer, "validate/vf8-empty", data), "")


@pytest.mark.asyncio
async def test_violation_field_8_control_data_an_empty_map(peer) -> None:
    await _install(peer, "validate/vf8-empty")
    assert await _validate(peer, "validate/vf8-empty", {}) == {"valid": True}


# ---------------------------------------------------------------------------
# go `-10-b` §5 item 1 — every walk over `extends`, against a stored cycle
# ---------------------------------------------------------------------------


class TestEveryExtendsWalkTerminatesOnAStoredCycle:
    """A stored cycle must cost a bounded walk and an answer, at every walk.

    The four walks: `validate`'s own-type walk (`_effective_fields`), its
    member walk (`_Descent`), the narrowing walk (`verify_narrowing`, pinned
    by :class:`TestViolationField5`), and the analysis operations' walk
    (`type_analysis._effective_fields`). Each is a loop with a seen-set, never
    recursion.
    """

    @pytest.fixture
    async def cycle(self, peer):
        await _install(peer, "validate/cyc-a", extends="validate/cyc-b",
                       fields={"a": {"type_ref": "primitive/uint"}})
        await _install(peer, "validate/cyc-b", extends="validate/cyc-a")
        await _install(peer, "validate/cyc-holder", fields={"h": {"type_ref": "validate/cyc-a"}})
        return peer

    @pytest.mark.asyncio
    async def test_the_own_type_walk(self, cycle) -> None:
        _assert_only(await _validate(cycle, "validate/cyc-a", {"a": 1}), "")

    @pytest.mark.asyncio
    async def test_the_member_walk(self, cycle) -> None:
        _assert_only(await _validate(cycle, "validate/cyc-holder", {"h": {"a": 1}}), "h")

    @pytest.mark.asyncio
    @pytest.mark.parametrize(("op", "params"), [
        ("compare", {"type_a": "validate/cyc-a", "type_b": "validate/cyc-b"}),
        ("compatible", {"type_a": "validate/cyc-a", "type_b": "validate/cyc-b"}),
        ("converge", {"type_paths": ["validate/cyc-a", "validate/cyc-b"]}),
        ("reconcile", {"type_paths": ["validate/cyc-a", "validate/cyc-b"],
                       "strategy": "union"}),
    ])
    async def test_the_analysis_walk(self, cycle, op, params) -> None:
        response = await cycle._dispatch_local_execute(
            "system/type", op, {"data": params}, GRANT, None, None,
        )
        assert int(response.status) == 200, response.result

    @pytest.mark.asyncio
    async def test_the_analysis_walk_over_definitions_a_caller_stored_without_a_text_name(
        self, peer,
    ) -> None:
        """⛔ **This hung the peer.** The analysis walk's seen-set was keyed on
        each definition's ``data.name``; a `tree:put` stores a `system/type`
        whose `name` is not text, so two such definitions extending each other
        were a synchronous loop with no end, on the event loop."""
        for path, data in (
            ("validate/nn-a", {"name": 1, "extends": "validate/nn-b"}),
            ("validate/nn-b", {"name": 2, "extends": "validate/nn-a"}),
        ):
            put = await peer._dispatch_local_execute(
                "system/tree", "put",
                {"data": {"entity": Entity(type="system/type", data=data).to_dict()}},
                GRANT, None, None, resource_targets=[f"system/type/{path}"],
            )
            assert int(put.status) == 200, put.result
        response = await peer._dispatch_local_execute(
            "system/type", "compare",
            {"data": {"type_a": "validate/nn-a", "type_b": "validate/nn-b"}},
            GRANT, None, None,
        )
        assert int(response.status) == 200, response.result
