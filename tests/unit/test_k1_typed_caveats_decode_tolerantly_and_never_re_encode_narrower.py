"""Core ``-K`` K1's two decode traps, at py's typed token (go ``-08-m`` §3).

go had both: *"a mistyped known key (`no_delegation: 1`), or a value that is
not a map, failed the typed decode of the whole token"*, which made the
carrier undecodable — refused for its own caveats again, by another road. And
*"go decodes caveats tolerantly now, and refuses to re-encode a value with
something unread. Dropping it on a re-encode would widen the link."*

py's chain walk reads the raw map and never decodes a received token into
:class:`CapabilityToken`, so neither trap is on the wire path here. The typed
class is public API, though, and both traps were in it: ``5`` raised at
``from_entity``, ``{no_delegation: 1}`` read as delegable, and an unknown key
was dropped by ``to_entity``.
"""

from __future__ import annotations

import pytest

from entity_core.capability.token import CapabilityToken, DelegationCaveats


def _entity(caveats):
    return {"type": "system/capability/token", "data": {
        "grants": [], "granter": b"\x00" + b"\x01" * 32,
        "grantee": b"\x00" + b"\x02" * 32, "created_at": 1,
        "delegation_caveats": caveats,
    }}


@pytest.mark.parametrize("caveats", [
    5, [True], "no_delegation", {"no_delegation": 1},
    {"k_unknown": True}, {"max_delegation_depth": -1},
])
def test_an_unreadable_container_decodes_and_is_marked_unread(caveats) -> None:
    token = CapabilityToken.from_entity(_entity(caveats))
    assert token.delegation_caveats is not None
    assert token.delegation_caveats.unread is not None


@pytest.mark.parametrize("caveats", [
    5, {"no_delegation": 1}, {"k_unknown": True},
])
def test_what_is_unread_forbids_delegation_rather_than_permitting_it(caveats) -> None:
    """``{no_delegation: 1}`` read as *not* ``True`` is the one reading that
    widens (§5.7). A container not understood denies delegation from it."""
    token = CapabilityToken.from_entity(_entity(caveats))
    assert token.has_caveat("no_delegation") is True


@pytest.mark.parametrize("caveats", [
    5, {"no_delegation": 1}, {"k_unknown": True},
    {"no_delegation": False, "k_unknown": 3},
])
def test_a_token_with_something_unread_refuses_to_re_encode(caveats) -> None:
    token = CapabilityToken.from_entity(_entity(caveats))
    with pytest.raises(ValueError, match="re-encode"):
        token.to_entity()


@pytest.mark.parametrize("caveats", [
    {"no_delegation": False},
    {"max_delegation_depth": 2, "max_delegation_ttl": 60_000},
    {"no_delegation": True, "max_delegation_depth": 0},
])
def test_control_known_caveats_round_trip_unchanged(caveats) -> None:
    token = CapabilityToken.from_entity(_entity(caveats))
    assert token.delegation_caveats.unread is None
    assert token.to_entity()["data"]["delegation_caveats"] == caveats


def test_control_a_minted_caveat_struct_encodes() -> None:
    assert DelegationCaveats(no_delegation=True).to_dict() == {"no_delegation": True}
