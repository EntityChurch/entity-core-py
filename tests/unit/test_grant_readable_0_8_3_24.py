"""0.8.3.24 — a grant the verifier cannot read grants nothing (§3.6, §5.2).

The fold's largest item, and the one that was a **live security hole** at
`entity-core-go`: a grant missing its `resources` dimension authorized any
request that did not name a resource. go's typed decoder turned the absence
into an empty scope with no error, and the resources dimension is consulted
*only* when a request carries a resource — so the dimension that was missing
was also the dimension nothing read. It is keystone's mechanism exactly, and go
routed it to this seat as **G-2** (`ROUTING-2026-10-05-a` §1).

⚠ **py answered `403` on go's G-2 probe, and that is not the same as not having
the defect.** `get_scope` here has the identical leniency — a missing or
ill-typed dimension becomes ``CapabilityScope(include=[])`` silently — and the
probe refused because the *handlers* dimension of that particular child did not
match. *"The probe happened to hit a dimension we do match"* is a coincidence,
not a property, and the whole content of §3.6 is that the property has to be a
precondition on the grant rather than an outcome of the matchers.

.. rubric:: What this file holds that a matcher-level test cannot

§3.6: *"a missing required dimension must not be skipped — `resources` is
consulted only when a resource is present, so a matcher-level test never sees
it on a resource-less request."* So the load-bearing cells here drive
`check_handler_scope` with **no resource**, which is the arm every
resources-matcher test in the tree leaves untouched.

The four named sites (§3.6 item 2) are `check_permission`,
`check_grant_covers`, `check_path_permission` (and through it every listing),
and `grant_subset` — each gets a cell, because a predicate wired at three of
four sites is a predicate the fourth site's callers bypass.
"""

from __future__ import annotations

from typing import Any

import base58
import pytest

from entity_core.capability.checking import (
    check_handler_scope,
    check_path_permission,
    check_resource_scope,
    find_matching_grant,
    grant_readable,
    readable_grants,
    scope_readable,
)
from entity_core.capability.delegation import grant_covered_by, grant_subset
from entity_core.crypto.identity import (
    ALLOCATED_KEY_TYPES,
    DECLARED_FORM_FOR_KEY_TYPE,
    HASH_TYPE_IDENTITY,
    HASH_TYPE_SHA256,
    declared_digest_length,
    has_declared_form,
    in_declared_form,
    is_canonical_peer_id,
)
from tests.peer_ids import fixture_peer_id

LOCAL = fixture_peer_id("grant-readable-local")
FOREIGN = fixture_peer_id("grant-readable-foreign")


def _scope(include=("*",), **kw):
    out = {"include": list(include)}
    out.update(kw)
    return out


def _grant(**overrides):
    """A fully readable grant. ``overrides`` replace or delete dimensions.

    ``_grant(resources=None)`` **deletes** the dimension (the G-2 input);
    ``_grant(resources=NULL)`` sets an explicit CBOR null.
    """
    grant = {
        "handlers": _scope(),
        "resources": _scope(),
        "operations": _scope(),
    }
    for key, value in overrides.items():
        if value is _DELETE:
            grant.pop(key, None)
        else:
            grant[key] = value
    return grant


class _Delete:
    def __repr__(self) -> str:
        return "<absent>"


_DELETE = _Delete()


def _cap(*grants, **extra):
    data = {"grants": list(grants)}
    data.update(extra)
    return data


def _path_allows(cap, path: str, operation: str = "get") -> bool:
    """§6.3 `check_path_permission`, with its arguments in the right order.

    ``handler_pattern`` is **required and fail-closed** (§6.3, 0.8.2.23) — it
    sits after ``local_peer_id``, which is easy to get wrong positionally, and
    getting it wrong is a `TypeError` rather than a permissive call. Named here
    once so every cell below reads the same way.
    """
    return check_path_permission(
        cap, operation, path, LOCAL, handler_pattern="system/tree",
    )


# ---------------------------------------------------------------- scope_readable


class TestScopeReadable:
    """§5.2 `scope_readable` — *"a map whose `include` is an array of text
    strings and whose `exclude`, if present and not null, is too."*"""

    @pytest.mark.parametrize("scope", [
        None,                                   # absent is not a map
        "system/tree",                          # a bare string
        ["system/tree"],                        # an array, not a map
        7,
        {},                                     # a map with no `include`
        {"exclude": ["x"]},                     # `exclude` only
        {"include": "system/tree"},             # `include` not an array
        {"include": 7},
        {"include": None},                      # null on a required member
        {"include": ["ok"], "exclude": "delete"},   # keystone's P-1 input
        {"include": ["ok"], "exclude": 7},
        {"include": [7]},                       # a non-text-string value
        {"include": ["ok"], "exclude": [7]},    # ...in the exclude position
    ])
    def test_unreadable(self, scope):
        assert scope_readable(scope, is_peers=False) is False

    @pytest.mark.parametrize("scope", [
        {"include": []},                        # empty, and readable
        {"include": ["system/tree"]},
        {"include": ["a"], "exclude": []},
        {"include": ["a"], "exclude": None},    # §1 — a present null is absent
        {"include": ["a"], "exclude": ["b"]},
    ])
    def test_readable(self, scope):
        assert scope_readable(scope, is_peers=False) is True

    def test_an_absent_include_is_not_an_empty_one(self):
        """⛔ The asymmetry that makes `CapabilityScope.from_dict` unusable here.

        ``from_dict`` defaults a missing `include` to ``[]`` — right for a
        mint-side constructor, fatal as a readability test. The two agree on an
        `include` (*nothing is granted either way*) and **disagree on an
        `exclude`**: read as empty, an unreadable exclude carves out nothing
        and the grant's `include` applies in full. That is the fail-open
        direction §3.6 names.
        """
        assert scope_readable({}, is_peers=False) is False
        assert scope_readable({"exclude": ["secret"]}, is_peers=False) is False

    @pytest.mark.parametrize("value", ["*", FOREIGN, LOCAL])
    def test_peers_admits_star_and_peer_ids(self, value):
        assert scope_readable({"include": [value]}, is_peers=True) is True

    @pytest.mark.parametrize("value", [
        "peer123",                              # not a peer-id
        "1LocalPeerRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRR",  # a placeholder
        "/*/*",                                 # a path pattern
        "**",
        FOREIGN + "a",                          # a real id, mutated
    ])
    def test_peers_refuses_a_non_peer_id_in_either_position(self, value):
        """§3.6 rule 2, both positions — *"an unreadable exclude must not carve
        out nothing, and an unreadable include must not grant."*"""
        assert scope_readable({"include": [value]}, is_peers=True) is False
        assert scope_readable(
            {"include": [FOREIGN], "exclude": [value]}, is_peers=True,
        ) is False
        # ...and the same values are fine on a dimension that is not `peers`.
        assert scope_readable({"include": [value]}, is_peers=False) is True


# ---------------------------------------------------------------- grant_readable


class TestGrantReadable:

    def test_the_baseline_grant_is_readable(self):
        assert grant_readable(_grant()) is True

    @pytest.mark.parametrize("dimension", ["handlers", "resources", "operations"])
    def test_a_missing_required_dimension_is_unreadable(self, dimension):
        """⭐ **G-2.** *"A missing required dimension must not be skipped."*"""
        assert grant_readable(_grant(**{dimension: _DELETE})) is False

    @pytest.mark.parametrize("dimension", ["handlers", "resources", "operations"])
    def test_an_explicit_null_on_a_required_dimension_is_unreadable(self, dimension):
        """§3.6: *"A present CBOR `null` on an optional field is absent (§1); on
        a required dimension it is unreadable."*

        go reports this as the second half of its own decoder's fail-open:
        *"a null decodes to an empty list with no error"*, which is the same
        value the absence produced.
        """
        assert grant_readable(_grant(**{dimension: None})) is False

    def test_peers_null_is_ABSENT_and_the_grant_stays_readable(self):
        """The one place a null is benign, and the asymmetry is normative.

        `peers` is optional, so §1's *"a present null is absent"* applies and
        the grant takes `peers`' default (`{include: [local_peer_id]}`).
        Treating this as unreadable would refuse a conformant grant.
        """
        assert grant_readable(_grant(peers=None)) is True

    def test_an_unreadable_peers_scope_makes_the_grant_unreadable(self):
        assert grant_readable(_grant(peers=_scope(["peer123"]))) is False
        assert grant_readable(_grant(peers="*")) is False  # not a scope map

    def test_peers_present_and_readable(self):
        assert grant_readable(_grant(peers=_scope([FOREIGN]))) is True
        assert grant_readable(_grant(peers=_scope(["*"]))) is True

    @pytest.mark.parametrize("field", ["constraints", "allowances"])
    def test_a_non_map_narrowing_field_is_unreadable(self, field):
        """go's **P-1**, and it was a confirmed leak in their query handler.

        A non-map `constraints` meant to restrict `type_scope` had its
        narrowing *silently dropped*, so the grant leaked every type
        (`ROUTING-2026-10-03-b` §1). The class lives wherever a scope field is
        raw/untyped, and the remedy §3.6 chooses is to make the **grant**
        unreadable rather than to fix each consumer — which closes it for the
        consumers that read `constraints` raw as well.
        """
        for bad in ("narrow", ["narrow"], 7):
            assert grant_readable(_grant(**{field: bad})) is False

    @pytest.mark.parametrize("field", ["constraints", "allowances"])
    def test_an_absent_or_null_narrowing_field_is_fine(self, field):
        assert grant_readable(_grant(**{field: None})) is True
        assert grant_readable(_grant(**{field: {}})) is True
        assert grant_readable(_grant(**{field: {"max": 1}})) is True

    @pytest.mark.parametrize("grant", [None, "grant", ["handlers"], 7])
    def test_a_grant_that_is_not_a_map_is_unreadable(self, grant):
        assert grant_readable(grant) is False


class TestReadableGrants:
    """§3.6: *"A received token whose `grants` is absent or not an array holds
    no grants"* — and *"each grant is judged alone."*"""

    @pytest.mark.parametrize("data", [
        {},                         # absent
        {"grants": None},
        {"grants": "all"},
        {"grants": {"handlers": {}}},   # a map, not an array
        None,
        "capability",
    ])
    def test_no_grants_at_all(self, data):
        assert readable_grants(data) == []

    def test_an_unreadable_grant_does_not_void_its_readable_sibling(self):
        """§3.6 item 2, and it is a bound on strictness, not a concession.

        *"Each grant is judged alone: one unreadable grant does not void a
        readable sibling in the same token, at dispatch or as a delegation
        parent."* Refusing the whole token is fail-closed and still wrong.
        """
        good = _grant()
        bad = _grant(resources=_DELETE)
        assert readable_grants(_cap(bad, good)) == [good]
        assert readable_grants(_cap(good, bad)) == [good]
        assert readable_grants(_cap(bad, bad)) == []


# ------------------------------------------------- the four authority decisions


class TestTheFailOpenAtEverySite:
    """⭐ The cells that matter: a grant missing `resources`, on a request that
    names **no** resource — the arm a resources-matcher test cannot reach.

    Each of §3.6 item 2's four named algorithms gets its own cell. A predicate
    wired at three of four sites is a predicate the fourth site's callers
    bypass, and all four are reachable from the wire.
    """

    def test_check_permission_refuses(self):
        """`check_handler_scope` is §5.2 `check_permission`.

        The control proves the cell is live: the same grant **with**
        `resources` present authorizes, so the deny is attributable to the
        missing dimension and not to the fixture.
        """
        missing = _cap(_grant(resources=_DELETE))
        present = _cap(_grant())
        assert check_handler_scope(present, "system/tree", "get", LOCAL) is True
        assert check_handler_scope(missing, "system/tree", "get", LOCAL) is False

    def test_check_grant_covers_refuses(self):
        """`check_resource_scope` is §5.2 `check_grant_covers`."""
        target = f"/{LOCAL}/data/x"
        present = _cap(_grant())
        missing = _cap(_grant(operations=_DELETE))
        assert check_resource_scope(
            present, "system/tree", "get", [target], None, LOCAL,
        ) is True
        assert check_resource_scope(
            missing, "system/tree", "get", [target], None, LOCAL,
        ) is False

    def test_check_path_permission_refuses(self):
        """§6.3 — *"and through it every listing."* The listing filter calls
        this per entry, so closing it here closes the filter."""
        present = _cap(_grant())
        missing = _cap(_grant(resources=_DELETE))
        assert _path_allows(present, "data/x") is True
        assert _path_allows(missing, "data/x") is False

    @pytest.mark.parametrize("peers,listed", [
        (["not-a-peer"], False),       # unreadable, and matches nothing either
        (["*", "not-a-peer"], False),  # matches via `*`, refused as UNREADABLE
        (["*"], True),                 # control: the same grant, readable
    ])
    def test_a_listing_omits_a_child_only_an_unreadable_peers_grant_covers(
        self, peers, listed,
    ):
        """Arch `-06-k` row 30 (`0.8.4.3`): *"an unreadable `peers` value
        satisfies no authority check, listings included"*. Rust's shape (rust
        `-07-a` §3): grant A covers `app/*` except `app/secret`; grant B covers
        `app/secret` with an unreadable `peers`. Rust's listing path never
        read `peers`; this pins that py's does, since every listing filters
        through `check_path_permission`."""
        a = _grant(resources=_scope(["app/*"], exclude=["app/secret"]))
        b = _grant(resources=_scope(["app/secret"]), peers=_scope(peers))
        cap = _cap(a, b)
        assert _path_allows(cap, "app/x") is True
        assert _path_allows(cap, "app/secret") is listed

    def test_find_matching_grant_refuses(self):
        """It answers *"which grant authorized this"*, so it decides authority.

        Returning an unreadable grant would hand a caller the narrowing fields
        of a grant that satisfies nothing.
        """
        assert find_matching_grant(_cap(_grant()), "system/tree", "get", LOCAL) is not None
        assert find_matching_grant(
            _cap(_grant(resources=_DELETE)), "system/tree", "get", LOCAL,
        ) is None

    def test_grant_subset_refuses_on_either_side(self):
        """§5.6 `grant_subset` — *"per grant pair."*"""
        good = _grant()
        bad = _grant(resources=_DELETE)
        assert grant_subset(good, good, LOCAL) is True
        assert grant_subset(bad, good, LOCAL) is False
        assert grant_subset(good, bad, LOCAL) is False

    def test_an_unreadable_dimension_in_an_exclude_denies_too(self):
        """The fail-open direction: an `exclude` the verifier cannot read must
        not carve out *nothing*.

        Read-and-continue would drop the ill-typed exclude and apply
        `include: ["*"]` in full — admitting exactly what the grant was written
        to deny.
        """
        cap = _cap(_grant(resources=_scope(["*"], exclude="data/secret")))
        assert _path_allows(cap, "data/secret") is False
        assert _path_allows(cap, "data/public") is False


class TestP1KeystonesIllTypedScopeMatrix:
    """**P-1**, driven as the named ask rather than as a reading.

    go's `ROUTING-2026-10-03-b` §1, relaying arch's P-1:

        *"Drive keystone's inputs — `exclude: [7]` and `exclude: "delete"` (a
        text string, not an array) on **each** of `operations`, `handlers`,
        `resources`, at dispatch **and** as a parent link in a delegation
        chain. A seat that answers `200` has a live fail-open; fix it now,
        whatever the fold date."*

    ⛔ **go's validator does not send these over the wire** — *"the probe is
    brand new, so a clean cross-impl run says nothing about your P-1
    posture. You each run it yourselves."* This class is that run.

    ⚠ The hazard P-1 names is a **lenient** decoder: one that drops a bad
    `exclude` and keeps the `include`. That is the 0.8.2.21 sentinel shape
    reached through the *type* of the value instead of its content, and it
    fails **open** — the grant applies in full, minus an exclusion the granter
    wrote and the verifier discarded. `grant_readable` refuses to compute
    authority from the grant at all, which closes both positions at once.
    """

    #: keystone's two inputs. An array of a non-text-string, and a bare text
    #: string where an array is declared — the two ways a scope member can be
    #: ill-typed rather than merely wrong.
    ILL_TYPED = [7, "delete"]
    DIMENSIONS = ["operations", "handlers", "resources"]

    @pytest.mark.parametrize("dimension", DIMENSIONS)
    @pytest.mark.parametrize("bad", ILL_TYPED)
    @pytest.mark.parametrize("position", ["include", "exclude"])
    def test_at_dispatch(self, dimension, bad, position):
        """18 cells. Every one must DENY, in either position."""
        scope: dict[str, Any] = {"include": ["*"]}
        scope[position] = bad
        cap = _cap(_grant(**{dimension: scope}))
        assert check_handler_scope(cap, "system/tree", "get", LOCAL) is False, (
            f"ill-typed {dimension}.{position}={bad!r} authorized a dispatch"
        )

    @pytest.mark.parametrize("dimension", DIMENSIONS)
    @pytest.mark.parametrize("bad", ILL_TYPED)
    def test_as_a_delegation_PARENT_link(self, dimension, bad):
        """The second half of the ask, and the one that matters more.

        A parent grant is *"a link in a delegation chain"*: if an ill-typed
        parent still covers a child, the child is minted with authority nobody
        can read — and a delegation chain is re-checked by nobody downstream.
        `grant_subset` takes the precondition per pair (§5.6), so the link
        fails.
        """
        parent = _grant(**{dimension: {"include": ["*"], "exclude": bad}})
        assert grant_subset(_grant(), parent, LOCAL) is False, (
            f"an ill-typed parent {dimension}.exclude={bad!r} covered a child"
        )

    @pytest.mark.parametrize("dimension", DIMENSIONS)
    @pytest.mark.parametrize("bad", ILL_TYPED)
    def test_as_a_delegation_CHILD(self, dimension, bad):
        child = _grant(**{dimension: {"include": ["*"], "exclude": bad}})
        assert grant_subset(child, _grant(), LOCAL) is False

    def test_the_control_a_WELL_typed_exclude_still_excludes(self):
        """⛔ The row that fails a peer reading P-1 as *"deny everything"*.

        A readable `exclude` must still carve out exactly what it names, and
        nothing more. Without this control the whole class above is satisfied
        by a grant_readable that always returns False.
        """
        cap = _cap(_grant(operations={"include": ["*"], "exclude": ["put"]}))
        assert check_handler_scope(cap, "system/tree", "put", LOCAL) is False
        assert check_handler_scope(cap, "system/tree", "get", LOCAL) is True

    def test_the_control_a_narrowing_constraints_map_is_not_dropped(self):
        """go's own P-1 finding, which was in `constraints` rather than in a
        scope dimension: *"a non-map `constraints` meant to restrict
        `type_scope` leaked every type (confirmed)."*

        The class lives *"wherever a scope field is raw/untyped"*, so the
        remedy §3.6 chooses is to make the **grant** unreadable — which closes
        it for the consumers that read `constraints` raw as well, without each
        of them needing its own guard.
        """
        readable = _cap(_grant(constraints={"type_scope": ["system/peer"]}))
        unreadable = _cap(_grant(constraints="system/peer"))
        assert check_handler_scope(readable, "system/tree", "get", LOCAL) is True
        assert check_handler_scope(unreadable, "system/tree", "get", LOCAL) is False


class TestTheHandlersDimensionCanonicalizes:
    """§5.2 `matches_scope` — **both sides canonicalize** for a path-scope.

    ⭐ The py-only item in go's relay, and it was a live fail-open:

        *"`handlers` matcher does not canonicalize → a fail-open at py.
        `check_path_permission` passes the raw `handler_pattern` and the raw
        scope patterns to `matches_pattern`, so an absolute `handlers` exclude
        (`/*/x`, `/{local}/x`) **does not fire**."*
        — `entity-system-architecture`, read off `dev` @ `79883d5`, relayed in
        go's `ROUTING-2026-10-03-b` §2

    §5.2's pseudocode is explicit: *"path-scope: canonicalize both sides, then
    pattern-match (§1.4, §5.4)."* `handlers` and `resources` are the two
    path-scope dimensions (§3.6); `resources` was canonicalized at its call
    sites and `handlers` was not.

    ⚠ **go's gate does not drive this**, so it was invisible to every
    cross-impl run — go said so in terms: *"go's gate does not drive it, so we
    cannot tell you its state."* These cells are the whole enforcement point.
    """

    HANDLER = "system/tree"

    def _allows(self, scope) -> bool:
        return check_handler_scope(
            _cap(_grant(handlers=scope)), self.HANDLER, "get", LOCAL,
        )

    def test_an_absolute_handlers_EXCLUDE_fires(self):
        """⛔ The security half. A granter writing *"everything except the tree
        handler, in any namespace"* got an exclusion that carved out
        **nothing**.

        And nothing else could have caught it: 0.8.2.21's
        unmatchable-exclude rule does not reach an already-absolute pattern
        (`canonicalize` passes it through, so it is not the NEVER_MATCH
        sentinel), and the exclude loop itself was present and correct the
        whole time — it was being handed a value it could never match. **The
        defect was in the frame, which is a place no exclude-specific check
        looks.**
        """
        assert self._allows({"include": ["*"], "exclude": ["/*/system/tree"]}) is False
        assert self._allows(
            {"include": ["*"], "exclude": [f"/{LOCAL}/system/tree"]},
        ) is False

    def test_a_peer_relative_handlers_exclude_still_fires(self):
        """The regression control: the form that already worked must keep
        working. A fix that only handled absolute patterns would pass the row
        above and silently stop excluding the common case."""
        assert self._allows({"include": ["*"], "exclude": ["system/tree"]}) is False

    def test_an_absolute_handlers_INCLUDE_grants(self):
        """The other half, which was wrong in the *safe* direction — an
        absolute include matched nothing, so the grant was narrower than
        written. That is why nothing failed and why only the exclude half is a
        security finding."""
        assert self._allows({"include": ["/*/system/tree"]}) is True
        assert self._allows({"include": [f"/{LOCAL}/system/tree"]}) is True

    def test_a_foreign_absolute_include_does_NOT_grant(self):
        """The control that keeps the fix from being *"absolute matches
        anything"*: a pattern rooted at another peer must not cover a handler
        dispatched here."""
        assert self._allows({"include": [f"/{FOREIGN}/system/tree"]}) is False

    def test_a_non_matching_handler_is_still_denied(self):
        assert self._allows({"include": ["/*/other/tree"]}) is False

    def test_every_matches_scope_CALL_SITE_names_its_frame(self):
        """§6.3's `handler_pattern` lesson, applied to the frame (0.8.2.23):
        *"the parameter has no permissive default, and a call site that cannot
        name its frame is a bug."*

        A default would have made this fix invisible at the sites that did not
        get updated — which is exactly how the dimension came to be matched
        frame-less in the first place. The signature has three required
        positional parameters, so an un-updated call site is a `TypeError` at
        import-adjacent time rather than a silent fail-open.
        """
        import inspect

        from entity_core.capability import checking

        params = inspect.signature(checking.matches_scope).parameters
        assert list(params) == ["scope", "value", "local_peer_id"]
        assert params["local_peer_id"].default is inspect.Parameter.empty, (
            "a frame with a default is a wire decision with no call site to "
            "review it"
        )

    def test_the_RES_and_HAN_dimensions_now_agree(self):
        """⭐ The tell that the old asymmetry was never semantic.

        `tests/integration/test_tranche_a_l2_scope_cells.py` carried the
        contrast as a note — *"same operand, opposite outcome"* between
        `L2-RES-IN-Sinterior` and `L2-HAN-IN-Sinterior`. §3.6 makes both
        dimensions path-scope, so one operand must behave one way on both, and
        the contrast dissolving is the fix.
        """
        handlers_ok = check_handler_scope(
            _cap(_grant(handlers={"include": ["/*/system/tree"]})),
            "system/tree", "get", LOCAL,
        )
        resources_ok = _path_allows(
            _cap(_grant(resources={"include": ["/*/data/file"]})), "data/file",
        )
        assert handlers_ok is resources_ok is True


class TestG5PerPairAttenuation:
    """**G-5** (check-set `C-11`) — the arm that fails a seat which refuses the
    whole token.

    go used to refuse the entire capability's decode on one ill-typed scope.
    Fail-closed, and it voids a readable sibling parent grant that really does
    cover the child — so `C-11`'s *"readable sibling still covers the child"*
    arm reddens. go reports the correction as item 2 of what building `.24`
    taught it (`ROUTING-2026-10-05-a` §3).
    """

    def test_a_readable_sibling_parent_still_covers_the_child(self):
        child = _grant(handlers=_scope(["system/tree"]))
        unreadable_parent = _grant(operations=_DELETE)
        readable_parent = _grant()
        assert grant_covered_by(
            child, [unreadable_parent, readable_parent], LOCAL,
        ) is True
        # Order must not matter — a loop that aborted on the first unreadable
        # parent would pass the cell above and fail this one.
        assert grant_covered_by(
            child, [readable_parent, unreadable_parent], LOCAL,
        ) is True

    def test_no_readable_parent_covers_nothing(self):
        child = _grant(handlers=_scope(["system/tree"]))
        assert grant_covered_by(
            child, [_grant(operations=_DELETE), _grant(resources=None)], LOCAL,
        ) is False

    def test_an_unreadable_child_is_covered_by_nothing(self):
        assert grant_covered_by(
            _grant(resources=_DELETE), [_grant(), _grant()], LOCAL,
        ) is False


# ----------------------------------------------- §1.5 declared form (U-1 / P-3)


def _peer_id(key_type: int, hash_type: int, digest: bytes) -> str:
    """A peer-id string from its three parts, bypassing every mint guard.

    The mint path refuses to *construct* a non-canonical form (§1.5 *"MUST NOT
    construct one"*), which is correct and makes it useless for driving the
    receive-side predicate. A wire peer does not go through our mint.

    ⚠ Assembled through §7.4's **varint** framing, not fixed-width bytes —
    the two agree for every code below `0x80` (which is every caller here)
    and the fixed-width spelling is what produced go's `C-15` red. See
    `tests/unit/test_peer_id_varint_7_4.py`.
    """
    from entity_core.crypto.identity import encode_peer_id_varint

    return base58.b58encode(
        encode_peer_id_varint(key_type)
        + encode_peer_id_varint(hash_type)
        + digest
    ).decode("ascii")


class TestDeclaredForm:
    """§1.5 / §5.2 `in_declared_form` + `has_declared_form` (0.8.3.24)."""

    def test_the_table_is_eleven_rows_and_matches_1_5(self):
        """§1.5's canonical-form table, verbatim. A row dropped here silently
        re-opens the §5.4 guard for that `key_type`."""
        assert DECLARED_FORM_FOR_KEY_TYPE == {
            0x01: (HASH_TYPE_IDENTITY, 32),
            0x02: (HASH_TYPE_SHA256, 32),
            0x03: (HASH_TYPE_SHA256, 32),
            0x04: (HASH_TYPE_IDENTITY, 32),
            0x05: (HASH_TYPE_SHA256, 32),
            0x06: (HASH_TYPE_SHA256, 32),
            0x07: (HASH_TYPE_SHA256, 32),
            0x08: (HASH_TYPE_SHA256, 32),
            0x09: (HASH_TYPE_IDENTITY, 33),
            0x0A: (HASH_TYPE_IDENTITY, 33),
            0xFE: (HASH_TYPE_SHA256, 32),
        }

    def test_ed448_declares_32_not_57(self):
        """⚠ The digest length is the one the **`hash_type`** fixes, not the
        key's own size. Ed448's raw key is 57 B, which is precisely why §1.5
        forces it to SHA-256-form — so its declared digest is 32."""
        assert declared_digest_length(0x02) == 32

    def test_declared_form_is_wider_than_what_this_peer_implements(self):
        """⭐ **P-3 / go's item 5.** A guard keyed on the implementable set
        leaves `0x03`–`0x0A` addressable in a non-canonical spelling.

        *"A fact about the protocol version, not about which algorithms this
        peer can sign or verify."*
        """
        from entity_core.crypto.identity import CANONICAL_HASH_TYPE_FOR_KEY_TYPE

        implementable = set(CANONICAL_HASH_TYPE_FOR_KEY_TYPE)
        declared = set(DECLARED_FORM_FOR_KEY_TYPE)
        assert implementable < declared
        assert declared - implementable == {0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A}
        for code in declared:
            assert has_declared_form(code) is True

    @pytest.mark.parametrize("code", [0x00, 0x0B, 0x7F, 0xF0, 0xFD, 0xFF])
    def test_codes_outside_the_table_have_no_declared_form(self, code):
        """§1.4 depends on this: *"a `key_type` with no declared form is left
        addressable, because the universal address space addresses identities
        this peer cannot verify."*"""
        assert has_declared_form(code) is False
        assert declared_digest_length(code) is None

    def test_allocated_is_a_different_question_from_declared(self):
        """⚠ `0x04`–`0x0A` are **Reserved**: declared form, not allocated.

        That pair is what makes the two sets observably different, and reading
        one for the other is how the §5.4 guard went wrong in both go and py.
        """
        assert ALLOCATED_KEY_TYPES == frozenset({0x01, 0x02, 0x03, 0xFE})
        for code in (0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A):
            assert has_declared_form(code) is True
            assert code not in ALLOCATED_KEY_TYPES

    @pytest.mark.parametrize("key_type,hash_type,length", [
        (0x01, HASH_TYPE_IDENTITY, 32),
        (0x02, HASH_TYPE_SHA256, 32),
        (0x09, HASH_TYPE_IDENTITY, 33),
    ])
    def test_in_declared_form_accepts_the_declared_triple(
        self, key_type, hash_type, length,
    ):
        assert in_declared_form(key_type, hash_type, b"\xab" * length) is True

    def test_the_wrong_hash_type_is_not_a_peer_id(self):
        """`0.8.3.21`'s rule — §1.5's own example, *"the SHA-256 form of an
        Ed25519 key."*"""
        assert in_declared_form(0x01, HASH_TYPE_SHA256, b"\xab" * 32) is False

    @pytest.mark.parametrize("length", [0, 1, 31, 33, 57, 64, 200])
    def test_the_wrong_digest_LENGTH_is_not_a_peer_id(self, length):
        """⭐ **U-1**, and it was a real hole, not a tidy-up.

        `.21` made the `hash_type` the whole question, so a value with the
        right `hash_type` and a digest of any length was a peer-id here. It
        then compared by byte equality against real ids — matching nothing,
        which is fail-closed at a matcher and fail-**open** through an
        `exclude`. Same mechanism `.21` closed, on the axis `.21` did not name.
        """
        assert in_declared_form(0x01, HASH_TYPE_IDENTITY, b"\xab" * length) is False

    def test_is_canonical_peer_id_enforces_both_halves(self):
        good = _peer_id(0x01, HASH_TYPE_IDENTITY, b"\xab" * 32)
        assert is_canonical_peer_id(good) is True
        assert is_canonical_peer_id(
            _peer_id(0x01, HASH_TYPE_SHA256, b"\xab" * 32),
        ) is False
        assert is_canonical_peer_id(
            _peer_id(0x01, HASH_TYPE_IDENTITY, b"\xab" * 31),
        ) is False

    def test_a_reserved_key_type_is_not_a_peer_id_even_in_its_declared_form(self):
        """*"A peer that does not implement one still refuses it (§1.5)."* So
        `0x09` in perfect form is still not a peer-id — it is not allocated."""
        well_formed_secp256k1 = _peer_id(0x09, HASH_TYPE_IDENTITY, b"\xab" * 33)
        assert in_declared_form(0x09, HASH_TYPE_IDENTITY, b"\xab" * 33) is True
        assert is_canonical_peer_id(well_formed_secp256k1) is False

    def test_ml_dsa_65_is_allocated_so_its_canonical_form_IS_a_peer_id(self):
        """`0x03` is *"Allocated; cross-impl validation deferred"* — a status
        other than Reserved, so it is allocated, and this peer cannot verify it
        yet either way. The predicate is about the string, not about our
        key store."""
        assert is_canonical_peer_id(
            _peer_id(0x03, HASH_TYPE_SHA256, b"\xcd" * 32),
        ) is True


class TestTheFiveFourPathGuard:
    """§5.4 / §1.5 — *"as the first segment of an absolute path, where the
    `key_type` **has a declared form**, it fails `validate_absolute_path`,
    `400 invalid_path`."*"""

    @staticmethod
    def _verdict(peer_id: str):
        from entity_core.utils.path import validate_absolute_path

        return validate_absolute_path(f"/{peer_id}/data/x")

    def test_a_declared_form_spelled_wrong_is_refused(self):
        assert self._verdict(_peer_id(0x01, HASH_TYPE_SHA256, b"\xab" * 32)) is not None

    def test_a_reserved_but_DECLARED_key_type_spelled_wrong_is_refused(self):
        """⭐ The gap. `0x09` declares identity-form; the SHA-256 spelling of
        it was staying addressable because the guard read the three-row
        implementable table."""
        bad = _peer_id(0x09, HASH_TYPE_SHA256, b"\xab" * 32)
        assert self._verdict(bad) is not None

    def test_a_declared_form_with_a_wrong_digest_length_is_refused(self):
        """U-1 reaching the path surface."""
        assert self._verdict(_peer_id(0x02, HASH_TYPE_SHA256, b"\xab" * 48)) is not None

    def test_an_UNDECLARED_key_type_stays_ADDRESSABLE(self):
        """⛔ `SA-PY-69`, now ruled: §1.4's universal address space addresses
        identities this peer cannot verify, and the cohort's own check set
        addresses foreign namespaces with synthetic peer-ids. Reading the guard
        wide cost 8 pass-1 failures and a code regression."""
        for code in (0x0B, 0x7F, 0xF0, 0xFD):
            segment = _peer_id(code, HASH_TYPE_SHA256, b"\xab" * 32)
            assert self._verdict(segment) is None, (
                f"key_type {code:#x} has no declared form and must stay "
                "addressable (§1.4)"
            )

    def test_a_canonical_segment_is_accepted(self):
        assert self._verdict(LOCAL) is None


# ------------------------------------------------- the mint side (P-2 / P-8)


class TestP2TheMintSideGate:
    """§3.6 item 1 — *"at mint, `configure`, `request` and `delegate` MUST
    refuse … `400 invalid_request`. The test runs **before** the subset
    bound."*

    Driven through the handler's own helper rather than over a socket, because
    the code precedence is the thing under test and a socket adds nothing to
    it. The wire arms are in `tests/integration/test_capability_handler.py`
    and `test_v764_policy_dual_form.py`.
    """

    @staticmethod
    def _refusal(grants):
        from entity_handlers.capability import _reject_unreadable_grants

        return _reject_unreadable_grants(grants, "mint")

    def _code(self, grants) -> str | None:
        refusal = self._refusal(grants)
        if refusal is None:
            return None
        assert refusal["status"] == 400
        return refusal["result"]["data"]["code"]

    def test_a_readable_grant_list_passes(self):
        assert self._refusal([_grant()]) is None
        assert self._refusal([]) is None

    @pytest.mark.parametrize("grants", [None, "all", {"handlers": {}}, 7])
    def test_grants_absent_or_not_an_array(self, grants):
        assert self._code(grants) == "invalid_request"

    @pytest.mark.parametrize("dimension", ["handlers", "resources", "operations"])
    def test_a_missing_dimension_is_invalid_request(self, dimension):
        assert self._code([_grant(**{dimension: _DELETE})]) == "invalid_request"

    @pytest.mark.parametrize("field", ["constraints", "allowances"])
    def test_a_non_map_narrowing_field_is_invalid_request(self, field):
        assert self._code([_grant(**{field: "narrow"})]) == "invalid_request"

    def test_a_peers_VALUE_that_is_no_peer_id_keeps_the_key_type_code(self):
        """*"A grant unreadable **only** because a `peers` value decodes as a
        peer-id in a form §1.5 does not admit is `400 unsupported_key_type`."*

        §1.5 lists this surface by name: *"in a `peers` value at mint (§3.6)
        the refusal is `400 unsupported_key_type`."* The remedy is a different
        identity string, so the code points at the identity.
        """
        sha256_form_of_an_ed25519_key = _peer_id(0x01, HASH_TYPE_SHA256, b"\xab" * 32)
        assert self._code(
            [_grant(peers=_scope([sha256_form_of_an_ed25519_key]))],
        ) == "unsupported_key_type"
        # Either position — §3.6 rule 2 binds both.
        assert self._code(
            [_grant(peers=_scope([FOREIGN], exclude=[sha256_form_of_an_ed25519_key]))],
        ) == "unsupported_key_type"

    def test_a_truncated_varint_does_not_decode_so_it_is_invalid_request(self):
        """⚠ **This row asserted ``unsupported_key_type`` for a value that does
        not decode** (in both positions), which is the defect arch ``-08-r`` §3
        names: it is not *"a peer-id in a form §1.5 does not admit"*, it is
        rule 1's *"any other defect"*. Its input was ``"peer123"``, which a
        two-byte varint reader refused and §7.3 decodes (the next row); a
        continuation bit with nothing after it is malformed under §7.3."""
        import base58

        from entity_core.crypto.identity import decode_peer_id

        truncated = base58.b58encode(bytes([0xFE])).decode("ascii")
        with pytest.raises(ValueError):
            decode_peer_id(truncated)
        assert self._code([_grant(peers=_scope([truncated]))]) == "invalid_request"
        assert self._code(
            [_grant(peers=_scope([FOREIGN], exclude=[truncated]))],
        ) == "invalid_request"

    def test_peer123_decodes_in_a_form_1_5_does_not_admit(self):
        """``"peer123"`` is the bytes ``01 A6 57 5E AB 14``: Ed25519, a minimal
        two-byte ``hash_type`` (11174) and a three-byte digest. §7.3 decodes
        it, and §1.5 admits no such form: ``unsupported_key_type``."""
        from entity_core.crypto.identity import decode_peer_id

        assert decode_peer_id("peer123") == (0x01, 11174, bytes([0x5E, 0xAB, 0x14]))
        assert self._code([_grant(peers=_scope(["peer123"]))]) == "unsupported_key_type"

    @pytest.mark.parametrize("value", [
        "0OIl-not-base58",   # outside the Base58 alphabet
        "a/b",               # a `/` is no Base58 character
        "",                  # decodes to no bytes: no varint at all
        5,                   # not a text string
    ])
    def test_a_peers_value_that_does_not_decode_is_invalid_request(self, value):
        """arch ``-08-r`` §3: *"a `peers` value that does not decode as a
        peer-id, at mint"* answered ``400 unsupported_key_type`` here.

        §3.6 rule 1 keeps ``unsupported_key_type`` for a grant unreadable
        **only** because a `peers` value *"decodes as a peer-id in a form §1.5
        does not admit"*; a value that does not decode at all is any other
        defect, ``400 invalid_request`` — as §1.2 keeps ``invalid_request``
        for *"a `peer_id` that does not decode — not Base58, a truncated
        varint, an empty digest"*. The remedies differ: *send a peer-id*,
        not *use another key type*.
        """
        assert self._code([_grant(peers=_scope([value]))]) == "invalid_request"
        # Beside a value that does decode in a refused form, still any
        # other defect.
        refused_form = _peer_id(0x01, HASH_TYPE_SHA256, b"\xab" * 32)
        assert self._code([_grant(peers=_scope([refused_form, value]))]) == "invalid_request"

    def test_any_OTHER_defect_present_wins_the_code(self):
        """⭐ The precedence half, and it was free to get wrong.

        *"...with any other defect present, `400 invalid_request`."* A grant
        that is **also** missing `operations` has a structural problem, and
        answering *"unsupported key type"* points the caller at the wrong
        field entirely.
        """
        both = _grant(peers=_scope(["peer123"]), operations=_DELETE)
        assert self._code([both]) == "invalid_request"

    def test_a_peers_SHAPE_defect_is_invalid_request_not_a_key_type_fact(self):
        """A `peers` that is not a scope map at all is a shape defect.

        Narrower than *"`peers` is unreadable"* on purpose: only a **value**
        that fails the peer-id test is the key-type fact §1.5 gives a code to.
        """
        assert self._code([_grant(peers="*")]) == "invalid_request"
        assert self._code([_grant(peers={"include": None})]) == "invalid_request"
        assert self._code([_grant(peers={"include": "all"})]) == "invalid_request"
        assert self._code([_grant(peers={"exclude": [FOREIGN]})]) == "invalid_request"

    def test_the_index_of_the_offending_grant_is_named(self):
        """A mint refusal the granter cannot localize is a worse refusal: the
        whole value of refusing at the mint is that *"it is the only moment the
        granter can be told."*"""
        refusal = self._refusal([_grant(), _grant(resources=_DELETE)])
        assert "grant[1]" in refusal["result"]["data"]["message"]


class TestP8ThePolicyPeerPatternCodes:
    """§6.2 / §1.5 P-8 — the three forms, and the **two** refusal codes.

    go's gate reds at this seat were all three `poldf_configure_*` cells, and
    the cause was one invented code. Each cell below is one of go's inputs,
    verbatim (`policy_dual_form.go` at `a977b8f`), so a divergence here is a
    divergence there.
    """

    @staticmethod
    def _verdict(pattern):
        from entity_handlers.capability import classify_peer_pattern

        return classify_peer_pattern(pattern)

    @pytest.mark.parametrize("pattern", [
        "default",
        "00" + "ab" * 32,       # the floor-width identity hash hex
    ])
    def test_the_accepted_forms(self, pattern):
        assert self._verdict(pattern) == "ok"

    def test_a_canonical_base58_peer_id_is_accepted(self):
        """go's `poldf_configure_canonical_base58_form_accepted` — a peer-id
        for a peer this impl has never contacted. `.21` withdrew the
        lazy-canonicalization carve-out, so the pattern is simply stored."""
        assert self._verdict(LOCAL) == "ok"

    def test_the_sha256_spelling_of_an_ed25519_key_is_a_key_type_fact(self):
        """go's `poldf_configure_sha256_form_peer_pattern_rejected`.

        §1.5: *"as the Base58 form of a policy `peer_pattern` at `configure`
        (§6.2) the refusal is `400 unsupported_key_type`."* It **decodes** as a
        peer-id, in a form §1.5 does not admit — a known algorithm spelled
        wrong — so the caller's remedy is a different identity string.
        """
        sha = _peer_id(0x01, HASH_TYPE_SHA256, b"\xab" * 32)
        assert is_canonical_peer_id(sha) is False   # go's own precondition
        assert self._verdict(sha) == "unsupported_key_type"

    def test_an_unallocated_key_type_is_also_a_key_type_fact(self):
        """go: *"(the SHA-256 spelling of an Ed25519 key, **or an unallocated
        key_type**)"*.

        ⚠ Note this is the **opposite** disposition from the §5.4 path guard,
        where an undeclared `key_type` stays addressable. The surfaces differ:
        a path is an address in §1.4's universal space and must stay reachable;
        a policy pattern is a local configuration naming a key this peer is
        expected to recognize, and `unsupported_key_type` is exactly what it
        does not.
        """
        assert self._verdict(_peer_id(0x0B, HASH_TYPE_SHA256, b"\xab" * 32)) == (
            "unsupported_key_type"
        )

    @pytest.mark.parametrize("pattern,why", [
        ("not/a/valid/peer/pattern", "go's garbage cell — carries a `/`"),
        ("*", "go's wildcard cell — use `default`"),
        ("", "§6.2 names the empty string"),
        (None, "not a string at all"),
        ("00abc*", "a partial prefix"),
        ("01" + "cd" * 48, "98 hex — another length (§4.5a item 1a)"),
        ("00" + "ab" * 31, "64 hex — another length"),
        ("not-a-valid-pattern!@#$", "outside the Base58 alphabet"),
        ("0O0O0O", "`0` and `O` are both outside Base58"),
    ])
    def test_none_of_the_three_forms_is_invalid_request(self, pattern, why):
        """§6.2: *"No other code is defined for these refusals; an
        implementation MUST NOT mint one."*"""
        assert self._verdict(pattern) == "invalid_request", why

    def test_invalid_peer_pattern_has_no_emission_site_left(self):
        """⛔ A **hard zero**, asserted rather than assumed.

        `invalid_peer_pattern` is defined in no specification — P-8 calls it a
        synonym of `invalid_request`, which §4.7 forbids minting. It had four
        emission sites in this tree. An absent grep result is the enforcement
        point: re-adding one is a deliberate act to be argued for, not a
        regression that slips in behind a green suite.

        .. rubric:: ⚠ The gate counts EMISSIONS, not mentions

        The first cut grepped the bare substring and flagged
        `entity_handlers/capability.py` — on the three comments that **explain
        the retirement**. That is this repo's own tier-gate lesson arriving on a
        new surface: *"a gate must be able to tell a sanctioned call from a
        smuggled one"*, and a budget correct code cannot reach stops meaning
        anything. The discriminator is the **double-quoted literal**, which is
        the only form that can reach `_error(400, …)`; prose writes the name in
        backticks. A ``400 invalid_peer_pattern`` left in a docstring is not an
        emission, but it *was* still stating the retired rule as the rule, and
        that was fixed rather than exempted.
        """
        import pathlib

        root = pathlib.Path(__file__).resolve().parents[2] / "packages"
        offenders = [
            str(path.relative_to(root))
            for path in root.rglob("*.py")
            if '"invalid_peer_pattern"' in path.read_text(encoding="utf-8")
        ]
        assert offenders == [], (
            "`invalid_peer_pattern` is in no spec code set (P-8, 0.8.3.24) "
            f"and must have no emission site: {offenders}"
        )


class TestX7TheClassificationOrder:
    """X-7 (post-`0.8.3.24`) — `configure` classifies in ONE stated order.

    §6.2 listed three forms and two refusal codes and gave no order for
    deciding which form a value is *attempting*, so two conformant peers
    could answer different codes to one string. The ruled order is:

        1. `default` · 2. `is_canonical_peer_id` · 3. all-lowercase-hex
        (`00` + 64 hex ⇒ accept, else `invalid_request`) ·
        4. `decode_peer_id` decodes ⇒ `unsupported_key_type` ·
        5. otherwise `invalid_request`.

    ⭐ **This seat already answered the ruled code on every input, and these
    rows exist because that is not the same as implementing the order.** We
    ran hex before Base58; X-7 runs Base58 first. The two cannot disagree
    under the current allocations — no canonical form in §1.5's table is 66
    characters long — so the delta is zero today and is one allocation away
    from not being. `entity-core-go` measured the four `poldf_c17_*` rows
    against this peer: all PASS, before and after.
    """

    @staticmethod
    def _verdict(pattern):
        from entity_handlers.capability import classify_peer_pattern

        return classify_peer_pattern(pattern)

    def test_c17_the_sha384_width_hex_string_is_invalid_request(self):
        """go's `poldf_c17_sha384_width_hex_refused`: `"ab"×49`.

        98 lowercase hex characters — the SHA-384 width. X-1: the policy key
        is a `system/peer` identity hash and §4.5a item 1a floor-authors
        identities on **every** home, so 66 is the only width that can ever
        match and any other hex entry is a policy the operator believes is in
        force when it is not. Step 3, `invalid_request` — **not** step 4's
        `unsupported_key_type`, even though the string also Base58-decodes.
        """
        assert self._verdict("ab" * 49) == "invalid_request"

    def test_c17_a_44_character_base58_peer_id_is_unsupported_key_type(self):
        """go's second C-17 input: `Base58(varint(0x01) ‖ varint(0x00) ‖ 31 B)`.

        It decodes, in a form §1.5 does not admit (a 31-byte Ed25519 digest),
        which is step 4. keystone answers `invalid_request` here because it
        classifies by `is_peer_id`'s 46-character path-segment floor — and
        X-7 rules `is_peer_id` out at this surface: it is a §5.4 path-segment
        pre-filter, not a form test.
        """
        short = _peer_id(0x01, 0x00, b"\xab" * 31)
        assert self._verdict(short) == "unsupported_key_type"

    def test_c17_a_66_character_hex_not_starting_00_is_invalid_request(self):
        """The fourth C-17 input. Right width, wrong format code: `01` names
        ECFv1-SHA-384, and an identity hash is authored at the floor."""
        assert self._verdict("01" + "ab" * 32) == "invalid_request"

    def test_step_2_precedes_step_3_and_cannot_be_shadowed(self):
        """X-7's own argument, asserted rather than trusted.

        The order is safe *because* no canonical peer-id is 66 lowercase-hex
        characters. If a future allocation produced one, step 3 would claim
        it and the order would start to matter — so this row states the
        premise the ordering rests on, over every allocated `key_type`.
        """
        from entity_core.crypto.identity import (
            ALLOCATED_KEY_TYPES,
            DECLARED_FORM_FOR_KEY_TYPE,
        )

        for key_type in sorted(ALLOCATED_KEY_TYPES):
            hash_type, length = DECLARED_FORM_FOR_KEY_TYPE[key_type]
            peer_id = _peer_id(key_type, hash_type, b"\xab" * length)
            assert self._verdict(peer_id) == "ok"
            is_hex_66 = (
                len(peer_id) == 66
                and all(c in "0123456789abcdef" for c in peer_id)
            )
            assert not is_hex_66, (
                f"key_type {key_type:#04x} mints a 66-character all-hex "
                "peer-id, so §6.2's hex form and Base58 form now overlap and "
                "X-7's ordering argument no longer holds — this needs routing"
            )

    def test_a_value_carrying_a_slash_fails_at_step_5(self):
        """X-7: *"a value carrying a `/` fails step 5, because `/` is neither
        a hex digit nor a Base58 character."*"""
        assert self._verdict("00ab/cd") == "invalid_request"
