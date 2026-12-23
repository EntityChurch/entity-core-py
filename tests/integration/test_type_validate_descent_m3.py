"""`system/type:validate` descends a member whose declared type is a record —
core §3.10 as core PROPOSAL-POST-0.8.4-M DRAFT 1 M3 states it, and go's ask
G-09e-6.

M3: *"`field` names the member of the entity's `data` whose check failed
`[MUST]` — for a failure inside a member, that member. Only `valid` is compared
across validators."* §3.10: the core's `validate` reports *"a field not of its
declared type"*, and a nested defect makes its top-level member not of its
declared type.

**Before this, py answered `valid: true` for VIOLATION-FIELD-1's CONTROL arm** —
`rec` declared `type_ref: validate/vf-inner` holding the string
`"not-a-record"` — because only `primitive/*` type_refs were checked at all.

Rows (go's fixture names, `entity-core-go` `cmd/internal/validate/typeext.go`):

* VIOLATION-FIELD-1 main + control — both `valid: false`, `field: "rec"`.
* `array_of` / `map_of` elements descended; a `map_of` key holding `.` is why
  the name is the top-level member and never a dotted path.
* a record's fields include those inherited through `extends`.
* a self-referential record type is walked as deep as the VALUE goes; an
  `extends` cycle in a referenced type terminates.
* a type extending a primitive is validated as that primitive
  (NATIVE-TYPE-SYSTEM §5.5.2), including a structured primitive that declares
  `fields` (`system/hash`, §5.5.3) — never as a record.
* `union_of`: of the union's type when of any variant's (§7.3.1).
* a definition the walk cannot resolve — a `type_ref` naming no type, an
  `extends` cycle under it — fails the member CLOSED (NATIVE-TYPE-SYSTEM §6.1,
  §6.2; EXTENSION-TYPE §1.5 invariant 3), as the top-level type already does.
* only this validator's own gap — a `type_param` (§6.6 unbuilt here) — goes
  to `unevaluated_fields` and leaves `valid` alone; a value past the depth
  bound fails closed (-M Am. 1 §9.5).
"""

from __future__ import annotations

from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.peer import PeerBuilder
from entity_core.protocol.entity import Entity
from entity_core.storage.emit import EmitContext


@pytest.fixture
def peer():
    return PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()


def _ctx(peer) -> HandlerContext:
    blanket = {
        "grants": [
            {
                "handlers": {"include": ["*"]},
                "resources": {"include": ["*"]},
                "operations": {"include": ["*"]},
            }
        ]
    }
    return HandlerContext(
        local_peer_id=peer.keypair.peer_id,
        remote_peer_id="test-remote",
        handler_grant=blanket,
        caller_capability=blanket,
        emit_pathway=peer.emit_pathway,
        _execute_dispatcher=peer._dispatch_local_execute,
    )


def _install(peer, name: str, **data: Any) -> None:
    entity = Entity(type="system/type", data={"name": name, **data})
    peer.emit_pathway.emit(f"system/type/{name}", entity, EmitContext.bootstrap())


async def _validate(peer, type_name: str, data: dict[str, Any]) -> dict[str, Any]:
    handler = peer.handlers.find_handler("system/type")
    assert handler is not None
    response = await handler(
        "system/type",
        "validate",
        {"data": {"entity": {"type": type_name, "data": data}}},
        _ctx(peer),
    )
    assert response["status"] == 200, response
    assert response["result"]["type"] == "system/type/validate-result"
    return response["result"]["data"]


def _fields(result: dict[str, Any]) -> list[str]:
    return [v["field"] for v in result.get("violations", [])]


def _assert_names_only(result: dict[str, Any], member: str) -> None:
    """`valid: false`, and every violation is `structural` on `member` itself."""
    assert result["valid"] is False, result
    assert _fields(result) == [member], result
    assert all(v["kind"] == "structural" for v in result["violations"]), result


@pytest.fixture
def vf(peer):
    """go's VIOLATION-FIELD-1 fixture, verbatim."""
    _install(peer, "validate/vf-inner", fields={"x": {"type_ref": "primitive/uint"}})
    _install(peer, "validate/vf-outer", fields={"rec": {"type_ref": "validate/vf-inner"}})
    return peer


class TestViolationField1:
    @pytest.mark.asyncio
    async def test_a_nested_member_of_the_wrong_type_names_the_top_level_member(self, vf):
        result = await _validate(vf, "validate/vf-outer", {"rec": {"x": "not-a-uint"}})
        _assert_names_only(result, "rec")

    @pytest.mark.asyncio
    async def test_control_the_member_itself_not_a_record_names_the_same_member(self, vf):
        result = await _validate(vf, "validate/vf-outer", {"rec": "not-a-record"})
        _assert_names_only(result, "rec")

    @pytest.mark.asyncio
    async def test_a_required_member_absent_inside_the_record(self, vf):
        result = await _validate(vf, "validate/vf-outer", {"rec": {}})
        _assert_names_only(result, "rec")

    @pytest.mark.asyncio
    async def test_a_valid_nested_record_is_valid(self, vf):
        result = await _validate(vf, "validate/vf-outer", {"rec": {"x": 3, "extra": "open"}})
        assert result == {"valid": True}, result


class TestCollections:
    @pytest.fixture
    def coll(self, vf):
        _install(
            vf,
            "validate/vf-coll",
            fields={
                "recs": {"array_of": {"type_ref": "validate/vf-inner"}},
                "byname": {"map_of": {"type_ref": "validate/vf-inner"}},
                "tags": {"array_of": {"type_ref": "primitive/string"}, "optional": True},
            },
        )
        return vf

    @pytest.mark.asyncio
    async def test_a_bad_record_in_an_array_names_the_array_member_once(self, coll):
        result = await _validate(
            coll,
            "validate/vf-coll",
            {"recs": [{"x": 1}, {"x": "bad"}, {"x": "bad"}], "byname": {}},
        )
        _assert_names_only(result, "recs")

    @pytest.mark.asyncio
    async def test_a_bad_primitive_element_in_an_array(self, coll):
        result = await _validate(
            coll, "validate/vf-coll", {"recs": [], "byname": {}, "tags": ["ok", 7]},
        )
        _assert_names_only(result, "tags")

    @pytest.mark.asyncio
    async def test_a_bad_record_in_a_map_names_the_map_member_not_a_dotted_path(self, coll):
        # The key holds a `.` — the reason -M rejects M3-b's dotted path.
        result = await _validate(
            coll, "validate/vf-coll", {"recs": [], "byname": {"a.b": {"x": "bad"}}},
        )
        _assert_names_only(result, "byname")

    @pytest.mark.asyncio
    async def test_a_map_key_not_of_its_key_type(self, coll):
        result = await _validate(
            coll, "validate/vf-coll", {"recs": [], "byname": {7: {"x": 1}}},
        )
        _assert_names_only(result, "byname")

    @pytest.mark.asyncio
    async def test_valid_collections_are_valid(self, coll):
        result = await _validate(
            coll,
            "validate/vf-coll",
            {"recs": [{"x": 1}], "byname": {"a.b": {"x": 2}}, "tags": ["t"]},
        )
        assert result == {"valid": True}, result


class TestExtends:
    @pytest.fixture
    def ext(self, peer):
        _install(peer, "validate/vf-base", fields={"x": {"type_ref": "primitive/uint"}})
        _install(
            peer,
            "validate/vf-child",
            extends="validate/vf-base",
            fields={"y": {"type_ref": "primitive/string"}},
        )
        _install(peer, "validate/vf-holder", fields={"c": {"type_ref": "validate/vf-child"}})
        return peer

    @pytest.mark.asyncio
    async def test_an_inherited_field_of_the_wrong_type(self, ext):
        result = await _validate(ext, "validate/vf-holder", {"c": {"x": "bad", "y": "ok"}})
        _assert_names_only(result, "c")

    @pytest.mark.asyncio
    async def test_an_inherited_required_field_absent(self, ext):
        result = await _validate(ext, "validate/vf-holder", {"c": {"y": "ok"}})
        _assert_names_only(result, "c")

    @pytest.mark.asyncio
    async def test_the_inherited_record_valid(self, ext):
        result = await _validate(ext, "validate/vf-holder", {"c": {"x": 1, "y": "ok"}})
        assert result == {"valid": True}, result


class TestCycles:
    @pytest.fixture
    def node(self, peer):
        _install(
            peer,
            "validate/vf-node",
            fields={
                "v": {"type_ref": "primitive/uint"},
                "next": {"type_ref": "validate/vf-node", "optional": True},
            },
        )
        return peer

    @staticmethod
    def _chain(depth: int, leaf: Any) -> dict[str, Any]:
        value: dict[str, Any] = {"v": leaf}
        for _ in range(depth):
            value = {"v": 0, "next": value}
        return value

    @pytest.mark.asyncio
    async def test_a_self_referential_type_is_walked_as_deep_as_the_value(self, node):
        result = await _validate(node, "validate/vf-node", self._chain(5, "bad"))
        _assert_names_only(result, "next")

    @pytest.mark.asyncio
    async def test_a_self_referential_value_that_conforms(self, node):
        result = await _validate(node, "validate/vf-node", self._chain(5, 9))
        assert result == {"valid": True}, result

    @pytest.mark.asyncio
    @pytest.mark.parametrize("leaf", ["bad", 9])
    async def test_a_value_deeper_than_the_bound_fails_closed(self, node, leaf):
        """-M Am. 1 §9.5 (a)/(b): descent is bounded by NATIVE-TYPE-SYSTEM
        §15.3, and *"`valid: true` there would claim a check nobody ran"* —
        so a member cut off by the bound fails, whatever lies below it.

        ⛔ It was `valid: true` with `fields.next` in `unevaluated_fields`.
        Built locally — a received frame cannot nest this deep (§4.10(d)).
        """
        result = await _validate(node, "validate/vf-node", self._chain(200, leaf))
        _assert_names_only(result, "next")
        assert "deeper than" in result["violations"][0]["reason"], result
        assert "unevaluated_fields" not in result, result

    @pytest.mark.asyncio
    async def test_control_a_value_inside_the_bound_is_judged_to_the_bottom(self, node):
        assert await _validate(node, "validate/vf-node", self._chain(30, 9)) == {
            "valid": True,
        }

    @pytest.mark.asyncio
    async def test_an_extends_cycle_in_a_referenced_type_terminates_and_fails_closed(self, peer):
        _install(peer, "validate/vf-loop-a", extends="validate/vf-loop-b",
                 fields={"a": {"type_ref": "primitive/uint"}})
        _install(peer, "validate/vf-loop-b", extends="validate/vf-loop-a",
                 fields={"b": {"type_ref": "primitive/uint"}})
        _install(peer, "validate/vf-loop-holder",
                 fields={"l": {"type_ref": "validate/vf-loop-a"}})
        result = await _validate(peer, "validate/vf-loop-holder", {"l": {"a": 1, "b": 2}})
        _assert_names_only(result, "l")
        assert "cycle" in result["violations"][0]["reason"], result


class TestPrimitiveExtendingTypes:
    @pytest.fixture
    def prim(self, peer):
        _install(peer, "validate/vf-ts", extends="primitive/uint")
        _install(
            peer,
            "validate/vf-prim",
            fields={
                "ts": {"type_ref": "validate/vf-ts"},
                "h": {"type_ref": "system/hash"},
            },
        )
        return peer

    @pytest.mark.asyncio
    async def test_an_extended_primitive_is_validated_as_the_primitive(self, prim):
        result = await _validate(prim, "validate/vf-prim", {"ts": "nope", "h": b"\x00" * 33})
        _assert_names_only(result, "ts")

    @pytest.mark.asyncio
    async def test_a_structured_primitive_is_a_byte_string_not_a_record(self, prim):
        # system/hash declares `fields` (§5.5.3) and is still `primitive/bytes`.
        ok = await _validate(prim, "validate/vf-prim", {"ts": 5, "h": b"\x00" * 33})
        assert ok == {"valid": True}, ok
        bad = await _validate(
            prim, "validate/vf-prim", {"ts": 5, "h": {"format_code": 0, "digest": b""}},
        )
        _assert_names_only(bad, "h")


class TestUnion:
    @pytest.fixture
    def uni(self, vf):
        _install(
            vf,
            "validate/vf-union",
            fields={
                "u": {
                    "union_of": [
                        {"type_ref": "primitive/string"},
                        {"type_ref": "validate/vf-inner"},
                    ]
                }
            },
        )
        return vf

    @pytest.mark.asyncio
    @pytest.mark.parametrize("value", ["s", {"x": 1}])
    async def test_of_the_union_when_of_any_variant(self, uni, value):
        result = await _validate(uni, "validate/vf-union", {"u": value})
        assert result == {"valid": True}, result

    @pytest.mark.asyncio
    @pytest.mark.parametrize("value", [{"x": "bad"}, 7])
    async def test_of_no_variant(self, uni, value):
        result = await _validate(uni, "validate/vf-union", {"u": value})
        _assert_names_only(result, "u")


class TestZeroFieldRecord:
    @pytest.mark.asyncio
    async def test_a_named_type_with_no_fields_is_still_a_record(self, peer):
        # §2.8: a non-primitive named type is a "bare value record".
        _install(peer, "validate/vf-marker")
        _install(peer, "validate/vf-marked", fields={"m": {"type_ref": "validate/vf-marker"}})
        ok = await _validate(peer, "validate/vf-marked", {"m": {}})
        assert ok == {"valid": True}, ok
        bad = await _validate(peer, "validate/vf-marked", {"m": "not-a-record"})
        _assert_names_only(bad, "m")


class TestWhatTheWalkCannotResolve:
    @pytest.mark.asyncio
    async def test_an_unresolvable_type_ref_fails_the_member_closed(self, peer):
        _install(
            peer,
            "validate/vf-dangling",
            fields={
                "d": {"type_ref": "validate/vf-never-registered"},
                "n": {"type_ref": "primitive/uint"},
            },
        )
        result = await _validate(peer, "validate/vf-dangling", {"d": {}, "n": 1})
        _assert_names_only(result, "d")
        assert "does not resolve" in result["violations"][0]["reason"], result
        assert "unevaluated_fields" not in result, result

    @pytest.mark.asyncio
    async def test_a_type_param_is_unevaluated_and_does_not_move_valid(self, peer):
        # §6.6 `resolve_generic` is not built here: the gap is this validator's.
        _install(
            peer,
            "validate/vf-generic",
            type_params=["T"],
            fields={"t": {"type_param": "T"}, "n": {"type_ref": "primitive/uint"}},
        )
        result = await _validate(peer, "validate/vf-generic", {"t": "anything", "n": 1})
        assert result["valid"] is True, result
        assert result["unevaluated_fields"] == ["fields.t"], result

        # A value defect beside it still decides `valid`.
        bad = await _validate(peer, "validate/vf-generic", {"t": "anything", "n": "x"})
        _assert_names_only(bad, "n")
        assert bad["unevaluated_fields"] == ["fields.t"], bad
