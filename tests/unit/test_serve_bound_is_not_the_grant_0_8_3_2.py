"""§6.3 `serve_bound` — row 1's ceiling is NOT the handler's own grant (0.8.3.2).

    serve_bound(handler, handler_grant):
      ; §6.8 ROW 1's CEILING — how far a caller may direct this handler.
      ; The manifest's max_scope when declared; otherwise the handler's own
      ; grant. Never absent. A bound is not an authority: it is only ever
      ; intersected with a principal's capability, so it is not signed and
      ; confers nothing.

.. rubric:: What this peer held

**One object in two slots.** `_create_handler_grants` read `max_scope` and
minted the handler's own **signed** grant from it (`if max_scope: grants =
max_scope`), and `with_entity_native_handler` passed its `internal_scope`
parameter straight into the `max_scope` one. Both directions of the same
conflation, in the same call chain.

Under 0.8.3.2 the two are different things with different natures:

==================  ==========================  =========================
                    own grant                   serve bound
==================  ==========================  =========================
built from          `internal_scope` (§6.2)     `max_scope` (§3.7)
signed              yes                         **no** — confers nothing
row 2 authority     **sole**                    not consulted
row 1 role          default ceiling             declared ceiling
==================  ==========================  =========================

.. rubric:: Why nothing could see it

They **coincide** whenever no `max_scope` is declared, because `serve_bound`'s
own default is the own grant. Every handler this peer registers takes §6.2's
default self-grant, and the one that does declare a narrow scope
(`system/validate/dispatch-outbound`) wanted *both* narrow — so the conflated
field produced the right answer for it. The divergence needs a handler with a
**narrow ceiling and a wide own grant**, which the old API could not express:
asking for the narrow ceiling rewrote the grant.

That is the shape below, and it is the shape the extension corpus now ships —
`EXTENSION-COMPUTE` 3.33 declares `max_scope` (tree get/put on `/*/*`) while
keeping its own grant narrow, and TRANSACTION, REVISION and SUBSCRIPTION do
the same. Arch's note on 0.8.3.2 says there is "no observable change today …
**until the extensions below declare theirs**". These rows are what makes the
peer ready for that rather than newly wrong.
"""

from __future__ import annotations

from entity_core.capability.grant import Grant
from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree

# A real peer-id: §5.4 path canonicalization validates the peer segment, so a
# hand-written placeholder makes every check DENY for the wrong reason.
#
# Two drafting mistakes worth recording, because both made the NEGATIVE rows
# pass while the mechanism was untested: a placeholder peer-id, and a `*`
# wildcard used as though it spanned segments. `*` is ONE segment, so
# `/{peer}/*` does not cover `/{peer}/app/thing` and every check denied. A
# deny-only file is the failure mode a ceiling test is most prone to — which
# is why every class below carries its positive row.
_KP = Keypair.generate()
PEER = _KP.peer_id
_CALLER = Keypair.generate().peer_id


def _grant(resources: list[str]) -> dict:
    """A grant BODY scoped to `resources` on the tree handler.

    `{"grants": [...]}`, not `{"data": {"grants": [...]}}`: this peer's
    `check_path_permission` takes the grant body, and `ctx.handler_grant` is
    already the entity's `data`. The first draft of this file used the spec
    pseudocode's nesting, every check denied, and only the positive rows
    said so.
    """
    return {
        "grants": [
            {
                "handlers": {"include": ["system/tree"]},
                "operations": {"include": ["get", "put"]},
                "resources": {"include": resources},
            }
        ]
    }


#: `/*/*` is the universal scope (§5.4's leading-slash form) and is what §6.2's
#: default self-grant uses. A relative pattern matches a relative path of the
#: same depth; `*` is ONE segment.
#:
#: These are module constants rather than inline literals because getting them
#: wrong is silent: an over-narrow "wide" grant makes every row DENY and only
#: the positive rows notice. Two drafts of this file did exactly that — first
#: with `/{peer}/*` as "wide" (one segment, so it never covered a two-segment
#: path), then with peer-prefixed patterns against relative subjects.
WIDE = _grant(["/*/*"])
NARROW = _grant(["app/*"])
ALLOWED = "app/thing"
DENIED = "secret/x"


def _ctx(
    *,
    handler_grant: dict,
    caller_capability: dict,
    serve_bound_grants: list[dict] | None,
) -> HandlerContext:
    store = ContentStore()
    tree = EntityTree(PEER)
    return HandlerContext(
        local_peer_id=PEER,
        remote_peer_id=_CALLER,
        handler_grant=handler_grant,
        caller_capability=caller_capability,
        emit_pathway=EmitPathway(store, tree),
        handler_pattern="system/tree",
        serve_bound_grants=serve_bound_grants,
    )


class TestServeBoundDefaultsToTheOwnGrant:
    """*"…otherwise the handler's own grant. Never absent."*

    This is the case the whole cohort has been running, and it must not
    change: `None` here is *"no `max_scope` declared"*, not *"no ceiling"*.
    """

    def test_with_no_max_scope_the_bound_is_the_grant(self) -> None:
        own = NARROW
        ctx = _ctx(
            handler_grant=own,
            caller_capability=NARROW,
            serve_bound_grants=None,
        )
        assert ctx.serve_bound is own, (
            "with no declared max_scope the serve bound must BE the own "
            "grant object; a `None` ceiling that skipped the check would make "
            "row 1 single-authority, which is the pre-0.8.2.22 shape"
        )

    def test_the_default_ceiling_still_binds(self) -> None:
        """The default is a real ceiling, not a formality.

        A caller granted more than the handler's own grant is refused — which
        is *"Both MUST pass"* with the default on the ceiling side.
        """
        ctx = _ctx(
            handler_grant=NARROW,
            caller_capability=WIDE,
            serve_bound_grants=None,
        )
        assert ctx.check_caller_permission("get", ALLOWED) is True, (
            "a caller inside the handler's own grant was refused — the "
            "default ceiling must ALLOW here, or the negative row below "
            "passes for the wrong reason"
        )
        assert ctx.check_caller_permission("get", DENIED) is False, (
            "a caller reaching outside the handler's own grant was allowed; "
            "the default ceiling must bind"
        )


class TestADeclaredMaxScopeIsTheCeiling:
    """The divergence, and the configuration the old API could not express:
    **a narrow declared ceiling over a wide own grant.**"""

    def test_a_caller_cannot_be_directed_past_the_declared_ceiling(self) -> None:
        """Row 1. The caller holds authority and the handler holds authority;
        the **bound** is what refuses.

        Before the split this configuration was unreachable — declaring the
        narrow `max_scope` rewrote the own grant to match it, so the refusal
        would have come from the grant and the ceiling would have been doing
        nothing.
        """
        ctx = _ctx(
            # Wide own grant: the handler can reach anything on its own behalf.
            handler_grant=WIDE,
            # The caller is also broadly authorized.
            caller_capability=WIDE,
            # …but a caller may only direct this handler within `app/`.
            serve_bound_grants=NARROW["grants"],
        )
        assert ctx.check_caller_permission("get", ALLOWED) is True, (
            "a caller inside the declared ceiling was refused"
        )
        assert ctx.check_caller_permission("get", DENIED) is False, (
            "a caller was directed OUTSIDE the declared max_scope and "
            "allowed. The ceiling is the only thing refusing here: both the "
            "caller's capability and the handler's own grant cover this path"
        )

    def test_the_bound_is_not_signed_and_carries_no_identity(self) -> None:
        """*"A bound is not an authority … it is not signed and confers
        nothing."*

        Asserted because the shape is the guarantee: a serve bound with a
        `granter` and a signature would be indistinguishable from a grant,
        and the next reader to pass one where a credential is expected would
        get an authority out of a bound. `check_path_permission` reads
        `data.grants` and nothing else, which is the whole surface a bound is
        allowed to have.
        """
        ctx = _ctx(
            handler_grant=WIDE,
            caller_capability=WIDE,
            serve_bound_grants=NARROW["grants"],
        )
        bound = ctx.serve_bound
        assert set(bound.keys()) == {"grants"}, (
            f"the serve bound carries {sorted(bound.keys())}; a `granter`, "
            f"`grantee` or signature here would make a bound look like a "
            f"credential"
        )
        assert bound is not ctx.handler_grant, (
            "a declared max_scope returned the own grant — the two slots are "
            "still one object"
        )


class TestTheOwnGrantIsBuiltFromInternalScope:
    """The other half of the split, at the builder seam.

    `PeerBuilder.with_handler` now has both parameters, and the one that
    mints the signed grant is `internal_scope`. A test that asserted on
    `max_scope` here would pass against the conflated code.
    """

    def test_internal_scope_mints_the_grant_and_max_scope_does_not(self) -> None:
        from entity_core.peer import PeerBuilder

        async def _handler(path, operation, params, ctx):  # pragma: no cover
            return {"status": 200, "result": {}}

        narrow = [
            Grant.from_dict(
                {
                    "handlers": {"include": ["system/tree"]},
                    "operations": {"include": ["get"]},
                    "resources": {"include": ["app/narrow/*"]},
                }
            )
        ]

        # Declare ONLY the ceiling. **F107: `max_scope` is not a declaration
        # of scope, so there is NO grant.** This row has moved three times
        # and the moves are the whole history of the rule: §6.2's default
        # self-grant (the whole local store) → revision 14's empty grant →
        # B-2's no grant at all. What never changed is the claim it makes:
        # `max_scope` is an unsigned ceiling and it mints nothing.
        peer = (
            PeerBuilder().with_keypair(Keypair.generate())
            .with_handler("app/*", _handler, max_scope=narrow)
            .build()
        )
        assert peer._get_handler_grant("app/*") is None, (
            "a handler that declared only `max_scope` holds a grant — F107 "
            "rules that `max_scope` neither causes a grant nor is one, "
            "because it confers nothing (§6.8) and never enters the grant "
            "(§6.2 step 3). go and M1 had read this two ways"
        )

        # Declare the own grant. Now it IS narrow.
        peer2 = (
            PeerBuilder().with_keypair(Keypair.generate())
            .with_handler("app/*", _handler, internal_scope=narrow)
            .build()
        )
        grant2 = peer2._get_handler_grant("app/*")
        assert grant2 is not None
        assert grant2["grants"][0]["resources"]["include"] == ["app/narrow/*"], (
            "`internal_scope` did not reach the handler's own grant, which is "
            "the one thing it is for (§6.2)"
        )


class TestANullAuthorityDenies:
    """§6.3 `[MUST]` (0.8.3.17) — *"if authority is null or not decodable as a
    capability: return DENY; an absent authority has no grants — fail
    closed."*

    **The arm did not exist, and its absence was a crash rather than a
    permissive default.** `check_path_permission` reached
    `capability_data.get("grants", ...)` and `temporal_validity`, both of
    which assume a dict, so a `None` authority raised `AttributeError` out of
    the middle of an authorization check. Where that lands — a `500`, a
    dropped connection, or an exception a caller swallows into an allow —
    depends on the call site, which is the worst property an authorization
    primitive can have: *"may this caller touch this path"* became a question
    about error handling.

    Driven at the primitive rather than through a peer because that is where
    the rule is stated and where every one of its call sites meets it.
    """

    def test_a_null_authority_denies(self) -> None:
        from entity_core.capability.checking import check_path_permission

        assert check_path_permission(
            None, "get", ALLOWED, PEER, handler_pattern="system/tree",
        ) is False, "a null authority must DENY, not raise and not allow"

    def test_an_undecodable_authority_denies(self) -> None:
        """*"or not decodable as a capability"* — a non-map is this arm too.

        Reachable by any handler that pulls a value out of `included` and
        passes it on without re-validating its shape.
        """
        from entity_core.capability.checking import check_path_permission

        for junk in ("not-a-capability", 42, [], b"\x00" * 33):
            assert check_path_permission(
                junk, "get", ALLOWED, PEER, handler_pattern="system/tree",
            ) is False, f"an undecodable authority {junk!r} did not DENY"

    def test_a_real_authority_still_allows(self) -> None:
        """The control. The rows above are satisfied by a primitive that
        denies everything, which would fail closed and break the peer."""
        from entity_core.capability.checking import check_path_permission

        assert check_path_permission(
            NARROW, "get", ALLOWED, PEER, handler_pattern="system/tree",
        ) is True, "the guard denied a well-formed authority"


class TestTheSiblingGrantLoopDeniesToo:
    """§5.2 `[MUST]` (0.8.3.19) — the arm `0.8.3.17` missed.

    `.17` guarded the **path-level** loop; `check_grant_covers` — the
    dispatch-level one that tests handler + operation + resource together — is
    its sibling and had no null case until `.19`. py's loop is
    `check_resource_scope`, and it had the same crash the `.17` arm removed:
    `temporal_validity(None, now)` raises before any decision is reached.

    **Not scoped to one seat.** arch's earlier relay priced `.19` as *"none in
    a seat that already refuses the compute handler-target arm on an absent
    caller capability"*, which is true of the **reachable** call sites here and
    says nothing about the primitive. The two loops are the only ones in core
    whose capability argument can be absent, so guarding one of them is the
    shape of the defect, not a fix for it.
    """

    def _covers(self, cap, target=ALLOWED) -> bool:
        from entity_core.capability.checking import check_resource_scope

        return check_resource_scope(
            cap,
            handler_pattern="system/tree",
            operation="get",
            resource_targets=[target],
            resource_exclude=None,
            local_peer_id=PEER,
        )

    def test_a_null_capability_denies(self) -> None:
        assert self._covers(None) is False, (
            "a null capability must DENY at the dispatch-level loop, not raise"
        )

    def test_an_undecodable_capability_denies(self) -> None:
        for junk in ("not-a-capability", 42, [], b"\x00" * 33):
            assert self._covers(junk) is False, (
                f"an undecodable capability {junk!r} did not DENY"
            )

    def test_a_real_capability_still_covers(self) -> None:
        """The control, and it is the row that would catch *"deny
        everything"* — which at this loop refuses every dispatch the peer
        receives."""
        assert self._covers(NARROW) is True, (
            "the guard denied a well-formed capability"
        )
