"""Core `-M` Amendment 1 §9.5 — `validate` descends, fails closed, and names
`field` where no member or a narrowing failed.

go's rows (`entity-core-go` `cmd/internal/validate/m_am1_violation_field_
rows.go`), driven the way go drives them: each type is INSTALLED by a
`system/tree:put` at `system/type/{name}` — so a peer that refused to hold a
type whose `type_ref` dangles would leave VIOLATION-FIELD-2 unrunnable, and a
skip counts as a failure — then judged by `system/type:validate` with
`type_name`.

* VIOLATION-FIELD-2 — `m` declared with a type the peer does not hold →
  `valid: false`, `structural`, `field: "m"`; control: a held type and a
  value that satisfies it → `valid: true`. (§9.5 (b))
* VIOLATION-FIELD-3 — `m` declared with a type extending `primitive/uint`
  holding a text string → `valid: false`, `field: "m"`; control: a uint.
  (§9.5 (c))
* VIOLATION-FIELD-4 — `m` declared with a fieldless named type holding `5`
  → `valid: false`, `field: "m"`; control: `{}`. (§9.5 (d))

And the three readings §9.5 settles that the rows do not drive:

* (e) a failure inside no member — the type does not resolve, its `extends`
  chain does not, `data` is not a map — names `field: ""`;
* (c) at the top level — an entity whose type extends a primitive is its
  primitive, `data` and all;
* (f) a narrowing violation on a `system/type` names `field: "fields"`;
* (a) an `extends` chain past NATIVE-TYPE-SYSTEM §15.3's 64 fails closed.
"""

from __future__ import annotations

import time
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.protocol.entity import Entity

GRANT = {"grants": [{
    "handlers": {"include": ["*"]},
    "operations": {"include": ["*"]},
    "resources": {"include": ["/*/*"]},
}]}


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


# ---------------------------------------------------------------------------
# VIOLATION-FIELD-2..4 — go's fixtures, verbatim
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_violation_field_2_an_unresolved_member_type_fails_closed(peer) -> None:
    absent = f"validate/vf2-absent-{time.time_ns()}"
    await _install(peer, "validate/vf2-held", fields={"x": {"type_ref": "primitive/uint"}})
    await _install(peer, "validate/vf2-outer", fields={"m": {"type_ref": absent}})
    await _install(peer, "validate/vf2-control", fields={"m": {"type_ref": "validate/vf2-held"}})

    _assert_fails_on(await _validate(peer, "validate/vf2-outer", {"m": {"x": 1}}), "m")
    assert await _validate(peer, "validate/vf2-control", {"m": {"x": 1}}) == {"valid": True}


@pytest.mark.asyncio
async def test_violation_field_3_an_extended_primitive_validates_as_the_primitive(peer) -> None:
    await _install(peer, "validate/vf3-count", extends="primitive/uint")
    await _install(peer, "validate/vf3-outer", fields={"m": {"type_ref": "validate/vf3-count"}})

    _assert_fails_on(await _validate(peer, "validate/vf3-outer", {"m": "seven"}), "m")
    assert await _validate(peer, "validate/vf3-outer", {"m": 7}) == {"valid": True}


@pytest.mark.asyncio
async def test_violation_field_4_a_fieldless_named_type_holds_a_bare_record(peer) -> None:
    await _install(peer, "validate/vf4-empty")
    await _install(peer, "validate/vf4-outer", fields={"m": {"type_ref": "validate/vf4-empty"}})

    _assert_fails_on(await _validate(peer, "validate/vf4-outer", {"m": 5}), "m")
    assert await _validate(peer, "validate/vf4-outer", {"m": {}}) == {"valid": True}


# ---------------------------------------------------------------------------
# (e) a failure inside no member names ""
# ---------------------------------------------------------------------------


class TestNoMemberFailed:
    @pytest.mark.asyncio
    async def test_data_not_a_map(self, peer) -> None:
        await _install(peer, "validate/e-rec", fields={"n": {"type_ref": "primitive/uint"}})
        _assert_fails_on(await _validate(peer, "validate/e-rec", 5), "")

    @pytest.mark.asyncio
    async def test_the_type_does_not_resolve(self, peer) -> None:
        _assert_fails_on(await _validate(peer, "validate/e-never-held", {}), "")

    @pytest.mark.asyncio
    async def test_the_types_extends_chain_does_not_resolve(self, peer) -> None:
        await _install(peer, "validate/e-orphan", extends="validate/e-missing")
        _assert_fails_on(await _validate(peer, "validate/e-orphan", {}), "")

    @pytest.mark.asyncio
    async def test_control_a_member_that_failed_is_named(self, peer) -> None:
        await _install(peer, "validate/e-rec2", fields={"n": {"type_ref": "primitive/uint"}})
        _assert_fails_on(await _validate(peer, "validate/e-rec2", {"n": "x"}), "n")


# ---------------------------------------------------------------------------
# (c) at the top level
# ---------------------------------------------------------------------------


class TestATopLevelExtendedPrimitive:
    @pytest.mark.asyncio
    async def test_data_is_validated_as_the_primitive(self, peer) -> None:
        await _install(peer, "validate/c-count", extends="primitive/uint")
        assert await _validate(peer, "validate/c-count", 7) == {"valid": True}

    @pytest.mark.asyncio
    async def test_data_not_of_the_primitive_fails_on_no_member(self, peer) -> None:
        await _install(peer, "validate/c-count2", extends="primitive/uint")
        _assert_fails_on(await _validate(peer, "validate/c-count2", "seven"), "")
        # A map is a record, which this type is not.
        _assert_fails_on(await _validate(peer, "validate/c-count2", {}), "")


# ---------------------------------------------------------------------------
# (f) a narrowing violation names `fields`
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_narrowing_violation_names_the_fields_member(peer) -> None:
    def _min(value: int) -> dict:
        # `constraints` is `array_of core/entity`: all three keys (NTS §2.8).
        return Entity(
            type="system/type/constraint/min", data={"min": value},
        ).to_dict(include_hash=True)

    await _install(peer, "validate/f-base", fields={
        "age": {"type_ref": "primitive/uint", "constraints": [_min(18)]},
    })
    child = {
        "name": "validate/f-child",
        "extends": "validate/f-base",
        "fields": {"age": {"type_ref": "primitive/uint", "constraints": [_min(5)]}},
    }
    result = await _validate(peer, "system/type", child)
    narrowing = [v for v in result["violations"] if "narrowing violation" in v["reason"]]
    assert result["valid"] is False and narrowing, result
    assert {v["field"] for v in narrowing} == {"fields"}, (
        f"a narrowing violation on a system/type named {narrowing[0]['field']!r}: "
        f"the member of its data whose check failed is `fields` (-M Am. 1 §9.5 (f))"
    )
    # The finer location is the validator's own, in the reason.
    assert narrowing[0]["reason"].startswith("fields.age: "), narrowing[0]

    # Control: a child that narrows has no narrowing violation.
    child["fields"]["age"]["constraints"] = [_min(21)]
    assert await _validate(peer, "system/type", child) == {"valid": True}


# ---------------------------------------------------------------------------
# (a) the bound: NATIVE-TYPE-SYSTEM §15.3's 64, failed closed
# ---------------------------------------------------------------------------


async def _chain(peer, prefix: str, links: int) -> str:
    """``links`` record types, each extending the next; returns the head."""
    await _install(peer, f"{prefix}/0", fields={"x": {"type_ref": "primitive/uint"}})
    for i in range(1, links):
        await _install(peer, f"{prefix}/{i}", extends=f"{prefix}/{i - 1}")
    return f"{prefix}/{links - 1}"


@pytest.mark.asyncio
async def test_an_extends_chain_past_the_bound_fails_closed(peer) -> None:
    head = await _chain(peer, "validate/a-deep", 70)
    await _install(peer, "validate/a-holder", fields={"m": {"type_ref": head}})
    _assert_fails_on(await _validate(peer, "validate/a-holder", {"m": {"x": 1}}), "m")
    _assert_fails_on(await _validate(peer, head, {"x": 1}), "")


@pytest.mark.asyncio
async def test_control_an_extends_chain_inside_the_bound_resolves(peer) -> None:
    head = await _chain(peer, "validate/a-shallow", 10)
    await _install(peer, "validate/a-holder2", fields={"m": {"type_ref": head}})
    assert await _validate(peer, "validate/a-holder2", {"m": {"x": 1}}) == {"valid": True}
    _assert_fails_on(await _validate(peer, "validate/a-holder2", {"m": {"x": "no"}}), "m")
