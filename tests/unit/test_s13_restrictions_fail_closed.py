"""S-13 — a restriction a verifier does not understand denies. K-29.

> *"MUST-ignore is the right rule for **extensibility** — an unknown field
> that a reader skips costs nothing — and the wrong rule for **restriction**,
> where skipping is widening."*

Two containers, **two different scopes**, and the asymmetry is the item's:

* an unknown `delegation_caveats` key denies **every link delegated from
  its carrier** (`403 capability_denied`) and never the carrier (core `-K`
  K1);
* a `constraints` key the target handler does not declare makes that **grant
  entry** unreadable, and `check_permission` skips it and tries the next.

It follows from what each container restricts. A caveat binds the link; a
grant entry is one term of a **union**, so *"an entry that cannot be enforced
contributes nothing, and takes nothing from its siblings"*. go read §5.7 as
denying the whole request on a matching undeclared constraint and revision 4
**did not take it**.

.. rubric:: Two of go's three "passing" rows were passing for the wrong reason

`restriction_undeclared_constraint_entry_skipped` passed at both ground-up
seats *"because you ignore constraints, so the pair is admitted for the wrong
reason"*. A row that passes because the mechanism is **absent** is not
evidence of the mechanism, and each such row is built to pair with one that
is red. That is why every row below has a positive control beside it.
"""

from __future__ import annotations

import inspect

from entity_core.capability.checking import check_handler_scope
from entity_core.capability.delegation import (
    KNOWN_DELEGATION_CAVEATS,
    check_caveats,
    unreadable_caveat_container,
)
from entity_core.handlers.context import DispatchOrigin

# ---------------------------------------------------------------------------
# `delegation_caveats` — denies the LINK
# ---------------------------------------------------------------------------


def _parent(caveats: dict) -> dict:
    return {"data": {"delegation_caveats": caveats}}


def _child(**data) -> dict:
    return {"data": {"created_at": 1_000, **data}}


def test_an_unknown_caveat_key_denies_the_link():
    """The predicate: a key this verifier does not know is not understood.

    A delegator that writes a restriction the root verifier does not
    implement has issued a link **wider than it wrote** if the key is
    skipped, and no test at the issuer can see it. ⚠ **Where it is read moved
    at core `-K` K1:** on the PARENT, inside `check_caveats`, so it denies
    what is delegated from the carrier and never the carrier itself.
    """
    reason = unreadable_caveat_container(
        {"delegation_caveats": {"max_geofence_radius_km": 5}},
    )
    assert reason is not None
    assert "does not understand" in reason


import pytest  # noqa: E402


@pytest.mark.parametrize(
    "caveats",
    [
        {"no_delegation": 1},
        {"no_delegation": "true"},
        {"max_delegation_depth": -1},
        {"max_delegation_depth": True},
        {"max_delegation_depth": "3"},
        {"max_delegation_ttl": 1.5},
        5,
        [True],
        "no_delegation",
    ],
)
def test_a_mistyped_caveat_or_container_denies_the_link(caveats):
    """F1 (post-0.8.3.41 -C, §5.7): not understood → the link is denied.

    ⛔ `{no_delegation: 1}` delegated here (go `-30-d` F1-a, `200`):
    `is True` against `1` is false, the one reading that widens.
    """
    assert unreadable_caveat_container({"delegation_caveats": caveats}) is not None


@pytest.mark.parametrize(
    "caveats",
    [None, {}, {"no_delegation": False}, {"max_delegation_depth": 0},
     {"max_delegation_ttl": 60_000}, {"no_delegation": None}],
)
def test_a_well_typed_caveat_container_is_read(caveats):
    """F1's control: `{no_delegation: false}` verifies; a null caveat is absent."""
    assert unreadable_caveat_container({"delegation_caveats": caveats}) is None


def _signed_chain(root_caveats, *, with_child: bool):
    """A root this peer grants to E carrying ``root_caveats``, signed; with
    ``with_child``, E's self-delegation beneath it, signed by E."""
    from entity_core.crypto.identity import Keypair
    from entity_core.protocol.auth import (
        create_identity_entity,
        create_signature_entity,
    )
    from entity_core.protocol.entity import Entity

    local = Keypair.from_seed(b"g" * 32)
    grantee = Keypair.from_seed(b"e" * 32)
    g = create_identity_entity(local).to_dict(include_hash=True)
    e = create_identity_entity(grantee).to_dict(include_hash=True)
    grant = {
        "handlers": {"include": ["*"]},
        "resources": {"include": ["/*/*"]},
        "operations": {"include": ["read"]},
    }
    root = Entity(type="system/capability/token", data={
        "granter": g["content_hash"], "grantee": e["content_hash"],
        "created_at": 1_000, "grants": [grant],
        "delegation_caveats": root_caveats,
    }).to_dict(include_hash=True)
    entities = {x["content_hash"]: x for x in (g, e, root)}
    sigs = [create_signature_entity(local, root["content_hash"], g["content_hash"]).to_dict()]
    leaf = root
    if with_child:
        leaf = Entity(type="system/capability/token", data={
            "granter": e["content_hash"], "grantee": e["content_hash"],
            "parent": root["content_hash"], "created_at": 2_000, "grants": [grant],
        }).to_dict(include_hash=True)
        entities[leaf["content_hash"]] = leaf
        sigs.append(create_signature_entity(
            grantee, leaf["content_hash"], e["content_hash"],
        ).to_dict())

    def find(target, signer):
        return [s for s in sigs if s["data"]["target"] == target
                and s["data"]["signer"] == signer]

    return leaf, entities.get, find, local.peer_id


def test_a_carrier_is_not_denied_for_its_own_unknown_caveat():
    """Core ``-K`` K1, through the real walk — and this row asserted the
    opposite until -K.

    It drove a one-link chain carrying an unknown caveat and wanted the walk
    to refuse it, because go's oracle row did (and every measured peer
    passed it). ``-K`` K1: *"an unknown key in a link's caveats denies every
    link delegated from it … The carrier itself is not denied for its own
    caveats."* The carrier is admitted for its grants; the caveat binds what
    is delegated from it (the next row).
    """
    from entity_core.capability.delegation import verify_capability_chain

    leaf, lookup, find, local = _signed_chain(
        {"max_geofence_radius_km": 5}, with_child=False,
    )
    result = verify_capability_chain(
        leaf, lookup, find, local, now=10_000, holds_issuance_record=None,
    )
    assert result.valid, result.error


def test_a_link_delegated_from_the_carrier_is_denied():
    """The other half of K1: the caveat is read on the PARENT at the
    delegation step (§5.7 ``check_delegation_caveats``), ``403``."""
    from entity_core.capability.delegation import verify_capability_chain

    leaf, lookup, find, local = _signed_chain(
        {"max_geofence_radius_km": 5}, with_child=True,
    )
    result = verify_capability_chain(
        leaf, lookup, find, local, now=10_000, holds_issuance_record=None,
    )
    assert not result.valid
    assert "does not understand" in (result.error or ""), result.error
    assert result.error_code == "capability_denied"


def test_control_a_child_under_known_caveats_verifies():
    from entity_core.capability.delegation import verify_capability_chain

    leaf, lookup, find, local = _signed_chain(
        {"max_delegation_depth": 3}, with_child=True,
    )
    result = verify_capability_chain(
        leaf, lookup, find, local, now=10_000, holds_issuance_record=None,
    )
    assert result.valid, result.error


def test_a_known_caveat_that_passes_still_admits():
    """The positive control. A deny-everything implementation passes the row
    above; this is what tells the two apart."""
    assert unreadable_caveat_container(
        {"delegation_caveats": {"max_delegation_depth": 5}},
    ) is None
    result = check_caveats(
        _parent({"max_delegation_depth": 5}), _child(), 0, 1_000,
    )
    assert result.valid, result.error


def test_a_known_caveat_that_fails_still_fails_for_its_own_reason():
    """And the refusal must stay attributable: *"depth exceeds limit"*, not
    *"we could not read your restriction"*."""
    result = check_caveats(
        _parent({"max_delegation_depth": 1}), _child(), 3, 1_000,
    )
    assert not result.valid
    assert "depth" in (result.error or "").lower()


def test_an_unknown_key_beside_known_ones_still_denies():
    """A link whose caveats are *mostly* understood is not mostly enforced.

    This is the shape a real delegator produces — it narrows on three axes,
    two of which this verifier implements — and the tempting reading is
    *"apply what you know"*. That is the widening.
    """
    reason = unreadable_caveat_container({"delegation_caveats": {
        "no_delegation": False,
        "max_delegation_depth": 9,
        "max_rate_per_minute": 10,
    }})
    assert reason is not None
    assert "max_rate_per_minute" in reason


def test_the_known_set_is_exactly_what_this_verifier_enforces():
    """The set is a whitelist, so adding to it is a claim.

    This row is the reason the set sits next to the function that reads it:
    a key added to stop a deny, without the check beside it, is the fail-open
    S-13 closes, re-created by hand. Each name below must appear in
    `check_caveats`'s body.
    """
    body = inspect.getsource(check_caveats)
    for key in KNOWN_DELEGATION_CAVEATS:
        assert f'"{key}"' in body or f"'{key}'" in body, (
            f"`{key}` is declared known and `check_caveats` never reads it — "
            "a declaration with no check is the widening S-13 closes"
        )


# ---------------------------------------------------------------------------
# `constraints` — skips the ENTRY
# ---------------------------------------------------------------------------


def _grant(constraints: dict | None = None, *, ops: list[str] | None = None) -> dict:
    grant: dict = {
        "handlers": {"include": ["*"]},
        "resources": {"include": ["*"]},
        "operations": {"include": ops or ["read"]},
    }
    if constraints is not None:
        grant["constraints"] = constraints
    return grant


def _cap(*grants: dict) -> dict:
    return {"grants": list(grants), "created_at": 1_000}


LOCAL = "2KANcoiXUWmdEwiNVedVQJoPBoctxjhobYyyfu1JFhBofg"


def test_a_lone_entry_with_an_undeclared_constraint_authorizes_nothing():
    """`security.restriction_undeclared_constraint_denied` — admitted `200`.

    With one entry and nothing to fall through to, skipping the entry leaves
    no entry that authorizes, so the request is refused.
    """
    cap = _cap(_grant({"type_scope": ["system/*"]}))
    assert check_handler_scope(
        cap, "system/tree", "read", LOCAL,
        declared_constraint_keys=frozenset(),
    ) is False


def test_the_same_entry_authorizes_where_the_key_is_declared():
    """The positive control, and it is the whole mechanism: *"an entry with
    `handlers: ["*"]` and a handler-specific key is usable only at handlers
    that declare that key. That is intended."*"""
    cap = _cap(_grant({"type_scope": ["system/*"]}))
    assert check_handler_scope(
        cap, "system/query", "read", LOCAL,
        declared_constraint_keys=frozenset({"type_scope"}),
    ) is True


def test_a_sibling_entry_still_authorizes_the_request():
    """`restriction_undeclared_constraint_entry_skipped` — the row that was
    passing for the wrong reason.

    Grant entries are a **union**. The unenforceable entry contributes
    nothing and must take nothing from its sibling. go's deny-on-match
    reading would refuse this, and revision 4 moved it to skip.
    """
    cap = _cap(
        _grant({"type_scope": ["system/*"]}),
        _grant(),
    )
    assert check_handler_scope(
        cap, "system/tree", "read", LOCAL,
        declared_constraint_keys=frozenset(),
    ) is True


def test_an_entry_whose_keys_are_all_declared_is_not_skipped():
    cap = _cap(_grant({"type_scope": ["x"], "max_results": 5}))
    assert check_handler_scope(
        cap, "system/query", "read", LOCAL,
        declared_constraint_keys=frozenset({"type_scope", "max_results"}),
    ) is True


def test_one_undeclared_key_among_declared_ones_skips_the_entry():
    """Partially-enforceable is not enforceable. Same reasoning as the caveat
    row: applying the subset you understand is the widening."""
    cap = _cap(_grant({"type_scope": ["x"], "max_geofence": 1}))
    assert check_handler_scope(
        cap, "system/query", "read", LOCAL,
        declared_constraint_keys=frozenset({"type_scope", "max_results"}),
    ) is False


def test_an_empty_constraints_map_is_not_a_restriction():
    """`constraints: {}` narrows nothing, so there is nothing to fail closed
    on. Treating it as unenforceable would refuse a grant that says *"no
    constraints"* the long way."""
    cap = _cap(_grant({}))
    assert check_handler_scope(
        cap, "system/tree", "read", LOCAL,
        declared_constraint_keys=frozenset(),
    ) is True


def test_unresolved_declarations_skip_the_test_and_say_so():
    """`None` ≠ empty frozenset, and the difference is the bounded fail-open.

    `None` means *the caller never resolved declarations*; empty means *this
    handler declares none*. Collapsing them either breaks every non-dispatch
    caller or switches the check off at the dispatcher, and the gate below is
    what stops the second.
    """
    cap = _cap(_grant({"type_scope": ["system/*"]}))
    assert check_handler_scope(
        cap, "system/tree", "read", LOCAL, declared_constraint_keys=None,
    ) is True


def test_the_dispatcher_always_resolves_declarations():
    """The enforcement point for the `None` default.

    Every `check_handler_scope` call in `peer.py` — the dispatch sites — must
    pass `declared_constraint_keys`. *"We meant to pass it"* is exactly what
    a default like this erases, so it is counted rather than reviewed.
    """
    from entity_core.peer import peer as peer_module

    source = inspect.getsource(peer_module)
    # F8 (post-0.8.3.41 -C): `check_grant_covers` (`check_resource_scope`)
    # reads grant entries too, so its dispatch sites are counted with these.
    calls = source.count("check_handler_scope(") + source.count("check_resource_scope(")
    passed = source.count("declared_constraint_keys=")
    assert calls == passed, (
        f"{calls} `check_handler_scope`/`check_resource_scope` call(s) in "
        f"peer.py and {passed} pass `declared_constraint_keys`; a dispatch site "
        "that omits it runs S-13's constraint arm switched off"
    )


def test_the_handlers_that_enforce_keys_declare_them():
    """A manifest declaration is a claim the handler applies the key.

    The reverse claim is the one worth gating: a handler that **reads** a
    constraint key and does not declare it has every grant entry carrying
    that key skipped at its own dispatch — so it silently stops working. The
    three handlers that read one are asserted here by name, because the grep
    that found them (`constraints.get(`) is not a predicate a test can run.
    """
    from entity_handlers.manifest import (
        COMPUTE_HANDLER_MANIFEST,
        QUERY_HANDLER_MANIFEST,
        SUBSTITUTE_HTTP_HANDLER_MANIFEST,
    )

    expected = {
        "query": {"type_scope", "max_results"},
        "compute": {"system/compute"},
        "substitute-http": {"source_peer_id", "substitute_types"},
    }
    for manifest in (
        QUERY_HANDLER_MANIFEST,
        COMPUTE_HANDLER_MANIFEST,
        SUBSTITUTE_HTTP_HANDLER_MANIFEST,
    ):
        name = manifest.data["name"]
        declared = set(manifest.data.get("constraint_keys") or [])
        assert declared == expected[name], (
            f"{name} declares {sorted(declared)}, expected "
            f"{sorted(expected[name])}"
        )


def test_register_carries_constraint_keys_into_the_stored_handler():
    """S-13: *"the dispatcher reads it from the stored `system/handler`."*

    Not from the manifest — that path is writable by anyone holding a
    capability on it, so reading declarations there lets a caller widen what
    a grant entry may carry by rebinding one entity.
    """
    import asyncio
    from unittest.mock import MagicMock

    from entity_core.crypto.identity import Keypair
    from entity_core.storage.content_store import ContentStore
    from entity_core.storage.emit import EmitPathway
    from entity_core.storage.entity_tree import EntityTree
    from entity_handlers.handlers import (
        HANDLERS_HANDLER_PATTERN,
        handlers_handler,
    )

    kp = Keypair.generate()
    store = ContentStore()
    tree = EntityTree(kp.peer_id)
    pathway = EmitPathway(store, tree)
    ctx = MagicMock()
    ctx.caller_capability = None  # no caller: the peer's own act, never a present mock
    ctx.origin = DispatchOrigin.PEER
    ctx.emit_pathway = pathway
    ctx.local_peer_id = kp.peer_id
    ctx.handler_pattern = HANDLERS_HANDLER_PATTERN
    ctx.bounds = None
    ctx.keypair = kp
    ctx.resource_targets = ["system/handler/local/withkeys"]

    manifest = {
        "type": "system/handler/manifest",
        "data": {
            "pattern": "local/withkeys",
            "name": "withkeys",
            "operations": {"do": {}},
            "constraint_keys": ["my_key"],
        },
    }
    result = asyncio.run(handlers_handler(
        HANDLERS_HANDLER_PATTERN, "register",
        {"data": {"manifest": manifest}}, ctx,
    ))
    assert result["status"] == 200, result

    stored = store.get(tree.get("local/withkeys"))
    assert stored is not None and stored.type == "system/handler"
    assert stored.data.get("constraint_keys") == ["my_key"]


# ---------------------------------------------------------------------------
# Rev 6: fail-closed reaches INSIDE a structured constraint value
# ---------------------------------------------------------------------------


def _query_entry(constraints: dict | None) -> dict:
    """A `system/query:find` grant entry, optionally carrying `constraints`."""
    return _grant(constraints, ops=["find"])


_QUERY_KEYS = frozenset({"type_scope", "max_results"})


def _query_admits(entries: list[dict]) -> bool:
    return check_handler_scope(
        _cap(*entries),
        "system/query",
        "find",
        LOCAL,
        declared_constraint_keys=_QUERY_KEYS,
    )


def test_an_unknown_field_inside_a_declared_structured_value_skips_the_entry():
    """Rev 6 / `SA-PY-75`: *"a constraint value is fail-closed all the way
    down."*

    `type_scope`'s value is an **id-scope**, which is a container, and the
    rule was keyed on the outer container only — so an unknown field inside
    it failed open at **all three seats**. We filed it and arch took it: a
    handler that declares a structured key declares it understands every
    field of that value, and a field it does not understand makes the entry
    unreadable exactly as an undeclared key does.

    `type_scope` is *declared* here, so the old check passed the entry and
    the narrowing inside it simply stopped applying — which is the shape of
    every S-13 defect: a restriction that silently widens.
    """
    nested = _query_entry({
        "type_scope": {"include": ["*"], "k29_rev6_unknown": "x"},
    })
    assert not _query_admits([nested]), (
        "an entry whose `type_scope` carries a field the handler does not "
        "understand is unreadable, so a lone one authorizes nothing"
    )


def test_the_same_structured_value_without_the_unknown_field_authorizes():
    """The positive control. Without it a check that refused every
    `type_scope` entry — the over-correction — would pass the row above."""
    assert _query_admits([
        _query_entry({"type_scope": {"include": ["*"]}}),
    ])


def test_a_readable_sibling_still_authorizes_past_a_nested_unknown_field():
    """It is an **entry** skip, not a link denial.

    Same distinction as for an undeclared key: a caveat binds the link, an
    entry is one term of a union. go's row drives exactly this pair — `403`
    alone, admitted beside a readable sibling.
    """
    nested = _query_entry({
        "type_scope": {"include": ["*"], "k29_rev6_unknown": "x"},
    })
    assert _query_admits([nested, _query_entry(None)])


def test_a_scalar_constraint_value_is_not_looked_inside():
    """`max_results` is a uint. A declared key with no structured shape has
    nothing to look inside, and reading one as a container would refuse every
    entry that carries it."""
    assert _query_admits([_query_entry({"max_results": 10})])


def test_every_declared_constraint_key_states_whether_it_is_structured():
    """The enforcement point that keeps the shapes in step with the keys.

    The field sets ship with the **code** (rev 6: *"never from the
    request"*), so they live in `checking.py` rather than on the wire — and a
    literal in one file is exactly the thing a later extension forgets. This
    walks every manifest's declared keys and fails on one that is neither
    listed as structured nor asserted scalar, so *"nobody thought about it"*
    cannot read as *"scalar"*.
    """
    from entity_core.capability.checking import (
        CONSTRAINT_VALUE_FIELDS,
        SCALAR_CONSTRAINT_KEYS,
    )
    from entity_handlers.manifest import ALL_HANDLER_MANIFESTS

    unclassified: list[tuple[str, str]] = []
    for manifest in ALL_HANDLER_MANIFESTS:
        name = manifest.data.get("name", "?")
        for key in manifest.data.get("constraint_keys") or []:
            if key in CONSTRAINT_VALUE_FIELDS or key in SCALAR_CONSTRAINT_KEYS:
                continue
            unclassified.append((name, key))
    assert not unclassified, (
        "these declared constraint keys say nothing about their value's "
        "shape, so S-13's fail-closed rule cannot reach inside them: "
        f"{unclassified}"
    )


def test_check_path_permission_skips_an_entry_with_an_undeclared_constraint():
    """F8 (post-0.8.3.41 -C, §5.6/§6.3): the skip binds at every reader of a
    grant entry for a handler — `check_path_permission` and through it every
    listing. ⛔ It bound only at `check_handler_scope`, so a listing showed a
    path only the constrained entry covered (go `-30-d` F8-a)."""
    from entity_core.capability.checking import check_path_permission

    cap = {"grants": [{
        "handlers": {"include": ["system/tree"]},
        "resources": {"include": ["app/p"]},
        "operations": {"include": ["get"]},
        "constraints": {"k": 1},
    }]}
    args = dict(local_peer_id="1" * 46, handler_pattern="system/tree")
    assert not check_path_permission(
        cap, "get", "app/p", declared_constraint_keys=frozenset(), **args,
    )
    assert check_path_permission(
        cap, "get", "app/p", declared_constraint_keys=frozenset({"k"}), **args,
    )
