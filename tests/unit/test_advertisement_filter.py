"""V7 §3 advertisement discipline — the assembly filter's ruled semantics.

`EXTENSION-SIGNALING.md` §6.5 (b) "Contents" (arch `977667f`) pins the
matching rule for both the §4.4 inbound-dialer assembly and the §6.5 (b)
reciprocal mint: an assembled entry is retained iff the advertised
served-scope **covers** it on four axes — handlers ∧ operations ∧ resources
∧ peers, `entry ⊆ advertised` — with the chain's own pattern semantics, and
an uncovered entry is **dropped, not narrowed**.

Each pin below is a place two implementations could silently disagree, so
each is asserted rather than assumed.
"""

from __future__ import annotations

from entity_core.capability.advertisement import (
    advertised_covers,
    filter_advertised_grants,
    is_universal_handler_claim,
    is_universal_operations_claim,
)
from entity_core.capability.token import Grant
from tests.peer_ids import fixture_peer_id

# §1.5 (0.8.3.21) — minted, not typed: a fabricated Base58 string decodes,
# so `is_canonical_peer_id` judges its form and refuses it, and the path /
# scope-readability / dispatch-target gates then deny. See tests/peer_ids.py.
PEER = fixture_peer_id("advertisement-filter")


def _adv(handlers: list[str], operations: list[str] | None = None) -> Grant:
    return Grant.create(
        handlers=handlers, resources=["*"], operations=operations or ["*"],
    )


def test_an_entry_naming_an_unregistered_handler_drops() -> None:
    """The discipline's whole point: never grant what we do not serve.

    The cross-peer behaviour of granting it is `404 handler_not_found` at
    the dispatch boundary, which breaks the contract the grant implied.
    """
    advertised = [_adv(["system/tree"]), _adv(["system/capability"])]
    entry = Grant.create(
        handlers=["host/filesystem"], resources=["*"], operations=["get"],
    )
    assert not advertised_covers(advertised, entry, PEER)
    assert filter_advertised_grants([entry], advertised, PEER) == []


def test_an_entry_the_peer_serves_is_retained() -> None:
    advertised = [_adv(["system/tree"], ["get", "put"])]
    entry = Grant.create(
        handlers=["system/tree"],
        resources=["system/type/*"],
        operations=["get"],
    )
    assert advertised_covers(advertised, entry, PEER)


def test_the_matching_rule_is_pattern_match_not_prefix_or_exact() -> None:
    """The named divergence: `foo/bar` against an advertised `foo/*`.

    A namespace-prefix or exact-op matcher splits here — one impl drops
    `system/tree:put` on `foo/bar`, another keeps it — which is precisely
    the latent interop bug the MUST forecloses. Under the chain's
    `matches_pattern` the entry is covered.
    """
    advertised = [_adv(["foo/*"], ["*"])]
    entry = Grant.create(
        handlers=["foo/bar"], resources=["*"], operations=["put"],
    )
    assert advertised_covers(advertised, entry, PEER)


def test_an_operation_the_peer_does_not_serve_drops_the_entry() -> None:
    """The operations axis is consulted, not just handlers.

    Go's pre-ruling filter checked the handlers axis only, so a grant
    naming an operation the peer does not serve survived and produced its
    404 at the dispatch boundary — the failure the discipline exists to
    prevent.
    """
    advertised = [_adv(["system/tree"], ["get"])]
    entry = Grant.create(
        handlers=["system/tree"], resources=["*"], operations=["put"],
    )
    assert not advertised_covers(advertised, entry, PEER)


def test_a_grant_carrying_allowances_survives_the_filter() -> None:
    """Four axes means four — NOT the full attenuation relation.

    `grant_subset` also enforces constraint/allowance attenuation, under
    which a child "adding an allowance key the parent lacks" is a
    violation. An advertisement is a statement about what this peer serves,
    not a parent capability: it carries no allowances, so running the full
    relation would drop every `query`-category grant (v7.14 entries carry
    `constraints`/`allowances` by requirement).
    """
    advertised = [_adv(["system/query"], ["find", "count"])]
    entry = Grant.create(
        handlers=["system/query"],
        resources=["*"],
        operations=["find"],
        constraints={"type_scope": {"include": ["*"]}},
        allowances={"scope": "content_store"},
    )
    assert advertised_covers(advertised, entry, PEER)

    # And the relation it is NOT: the full delegation check rejects it.
    from entity_core.capability.delegation import grant_subset

    assert not grant_subset(
        entry.to_dict(), advertised[0].to_dict(), PEER, PEER, PEER,
    )


def test_a_universal_handler_claim_is_carved_out() -> None:
    """`handlers: ["*"]` is retained iff this peer serves anything at all.

    No finite advertised scope can cover the whole handler space, so a
    literal "drop, not narrow" deletes every open-access grant and an
    open-access peer hands its counterparts exactly nothing. The ruling's
    worked example is a *narrower* mismatch; dropping the universal case
    closes no divergence (a `*` grant dispatched at a registered handler
    works and at an unregistered one 404s — the same outcome an absent
    grant produces, one layer later). Carve-out filed and routed by
    `entity-core-go`; seconded here.
    """
    star = Grant.create(handlers=["*"], resources=["*", "/*/*"], operations=["*"])
    assert is_universal_handler_claim(star)
    assert advertised_covers([_adv(["system/tree"])], star, PEER)
    # ... and nothing at all is served → nothing is granted.
    assert not advertised_covers([], star, PEER)


def test_a_universal_operations_claim_is_carved_out_too() -> None:
    """`operations: ["*"]` on a named handler is retained — rev 10's doing.

    This peer advertises each handler's **declared** operations, so no
    advertised entry can cover a literal `*`, and *"drop, not narrow"* then
    deletes the entry. `operations: ["*"]` is how an operator writes *"every
    operation on this handler"* — it is what the cohort's own validator
    writes into a policy entry — and it produced **nothing** here. The
    symptom was invisible until revision 10 made the seam gate read the
    token: the harness's seam-naming entry never reached the token at all.

    The carve-out is argued on the same test as the handlers one: dropping
    it closes no divergence, because a `*` operations grant dispatched at an
    operation the handler does not serve answers **501**, §3.3's own row,
    which a caller can tell from the 404 this filter prevents.

    ⚠ **A concrete claim is still dropped**, which is what keeps this
    narrower than go's route to the same place (go advertises `*`
    operations per handler, so its subset test retains both).
    """
    advertised = [Grant.create(
        handlers=["system/validate/clock"], resources=["*", "/*/*"],
        operations=["read", "step"],
    )]
    star_ops = Grant.create(
        handlers=["system/validate/clock"], resources=["*", "/*/*"],
        operations=["*"],
    )
    assert is_universal_operations_claim(star_ops)
    assert advertised_covers(advertised, star_ops, PEER)

    concrete_but_unserved = Grant.create(
        handlers=["system/validate/clock"], resources=["*", "/*/*"],
        operations=["discard"],
    )
    assert not advertised_covers(advertised, concrete_but_unserved, PEER)


def test_a_universal_operations_claim_is_not_carved_out_against_no_operations() -> None:
    """A handler that declares **no** operations advertises none.

    *"It names nothing callable, and keeping an `operations: *` entry there
    would re-open the axis this ruling closed."* The carve-out is for the
    case where a finite declared set cannot express `*`, not for the case
    where there is nothing to express.
    """
    advertised = [Grant.create(
        handlers=["system/opaque"], resources=["*", "/*/*"], operations=[],
    )]
    star_ops = Grant.create(
        handlers=["system/opaque"], resources=["*", "/*/*"], operations=["*"],
    )
    assert not advertised_covers(advertised, star_ops, PEER)


def test_an_empty_advertised_scope_drops_everything() -> None:
    """Fail closed when the served-scope is unknown.

    Passing entries through when we know least would reinstate exactly the
    unfiltered behaviour the discipline removes.
    """
    entries = [
        Grant.create(handlers=["system/tree"], resources=["*"], operations=["get"]),
        Grant.create(handlers=["*"], resources=["*"], operations=["*"]),
    ]
    assert filter_advertised_grants(entries, [], PEER) == []


def test_the_peers_axis_is_optional_on_both_sides() -> None:
    """An advertisement naming no peer scope constrains none."""
    advertised = [_adv(["system/tree"])]
    entry = Grant.create(
        handlers=["system/tree"],
        resources=["*"],
        operations=["get"],
        peers=["*"],
    )
    assert advertised_covers(advertised, entry, PEER)


def test_bare_star_on_the_resource_axis_does_not_cover_cross_namespace() -> None:
    """`*` is NOT "everything" on the resource axis — it is local-only.

    V7 §5.4 canonicalization resolves bare `*` to `/{granter}/*`, and
    `covers_four_axes` canonicalizes both sides. So an advertisement
    offering `resources=["*"]` offers the LOCAL namespace and cannot cover
    an entry claiming `/*/*`. This is the trap that silently emptied the
    assembled grant set of everything except the universal carve-out.
    """
    advertised = [_adv(["system/query"], ["find", "count"])]
    entry = Grant.create(
        handlers=["system/query"],
        resources=["*", "/*/*"],
        operations=["find"],
    )
    assert not advertised_covers(advertised, entry, PEER)


def test_advertised_scope_covers_the_universal_address_space() -> None:
    """The peer serves foreign namespaces, so it must advertise them.

    `Peer.advertised_served_scope()` offers `["*", "/*/*"]` precisely so
    the resource axis is unconstraining, as its contract says. Asserted
    against the real peer rather than a hand-built advertisement, because
    the defect was in what the peer offered, not in the matching rule.
    """
    from entity_core.crypto.identity import Keypair
    from entity_core.peer.builder import PeerBuilder

    peer = (
        PeerBuilder()
        .with_keypair(Keypair.generate())
        .with_all_handlers()
        .debug_mode(True)
        .build()
    )
    entry = Grant.create(
        handlers=["system/query"],
        resources=["*", "/*/*"],
        operations=["find", "count"],
        peers=["*"],
    )
    assert advertised_covers(
        peer.advertised_served_scope(), entry, peer.peer_id,
    )


def test_open_access_assembly_keeps_the_query_constraint_entry() -> None:
    """QUERY §5.5 / v7.14: the counterpart MUST receive a query-specific
    grant carrying `constraints` and `allowances`.

    `create_full_access_grant()` has always minted one, but the assembly
    filter dropped it on the resource axis, so an open-access peer handed
    its counterpart only the universal `handlers:["*"]` entry. Three
    consequences, all measured against a live peer before this was found:
    the query constraint/allowance pathway was unreachable from the wire
    (`grant_query_entry` + 2 dependents), and a delegation narrowed from
    those constraints looked like a child adding keys its parent lacked,
    so it 403'd (`deleg_narrowed_ops_find`, `deleg_add_constraint_key` +
    1 dependent). Six failures, one cause.
    """
    from entity_core.crypto.identity import Keypair
    from entity_core.peer.builder import PeerBuilder

    peer = (
        PeerBuilder()
        .with_keypair(Keypair.generate())
        .with_all_handlers()
        .debug_mode(True)
        .build()
    )
    grants = peer.assemble_inbound_grants(Keypair.generate().peer_id, None)

    query_entries = [
        g for g in grants if "system/query" in list(g.handlers.include)
    ]
    assert query_entries, (
        "no query-specific grant entry survived assembly — v7.14 requires "
        "constraints/allowances on query grants"
    )
    entry = query_entries[0]
    assert entry.constraints is not None
    assert entry.allowances is not None
    assert entry.constraints["type_scope"]["include"] == ["*"]
    assert entry.allowances["scope"] == "content_store"


class TestTheExcludeArmIsInertToday:
    """The `G-3` shape at a third site — a reader of a scope's ``include``
    that dropped its ``exclude`` — and the reachability row that keeps the fix
    honest.

    Found sweeping the H1 exclude matrix past the four coordinates 0.8.2.21
    enumerates (`entity-core-go`'s ``ROUTING-2026-09-11-f``). ``_scope_covered``
    read ``include`` alone on all four axes, so an advertisement withholding a
    handler retained an assembled entry claiming it, and the **minted**
    reciprocal grant carried authority this peer advertises it does not serve.

    .. rubric:: Why there is no behavioural row above this one

    There cannot be. :meth:`Peer.advertised_served_scope` mints one
    include-only entry per registered handler and has no channel for an
    exclude, so the fixed arm is **unreachable** and a mutation of it reddens
    nothing — the standing *a mutation that reddens NOTHING is a finding about
    the code* law, in its third shape: the rule is neither redundant nor
    under-fixtured, it is fail-closed by an absence somewhere else. The
    prescribed artifact is this reachability row, so the day an operator
    policy gains a withhold list the arm becomes live **and someone is told**,
    rather than the widening returning with nothing watching it.
    """

    def test_nothing_in_the_advertised_scope_carries_an_exclude_today(self):
        from entity_core.crypto.identity import Keypair
        from entity_core.peer.builder import PeerBuilder

        peer = (
            PeerBuilder()
            .with_keypair(Keypair.generate())
            .with_all_handlers()
            .debug_mode(True)
            .build()
        )
        carrying = [
            (entry, axis)
            for entry in peer.advertised_served_scope()
            for axis in ("handlers", "operations", "resources", "peers")
            if getattr(entry, axis) is not None and getattr(entry, axis).exclude
        ]
        assert carrying == [], (
            "the advertised served-scope now carries an exclude, so "
            "`_scope_covered`'s withhold arm has become REACHABLE. It is "
            "believed correct and has never been exercised by a behavioural "
            "row — drive it before trusting it, and replace this row with one"
        )

    def test_the_arm_exists_and_withholds_when_it_is_given_something(self):
        """The arm's own unit, driven directly — the only way to exercise it
        while the production scope cannot produce its input.

        Labelled for what it is: this is **not** evidence that the filter
        withholds anything in this peer. It is evidence that the code is
        there and does the right thing when reached.
        """
        from entity_core.capability.advertisement import advertised_covers
        from entity_core.capability.token import Grant

        advertised = [Grant.create(
            handlers=["*"], operations=["*"], resources=["*", "/*/*"],
            handler_exclude=["system/network"],
        )]
        withheld = Grant.create(
            handlers=["system/network"], operations=["get"], resources=["*"],
        )
        allowed = Grant.create(
            handlers=["system/tree"], operations=["get"], resources=["*"],
        )
        peer_id = "2KTestAdvertisementExcludePeerJdaaaaaaaaaaaaaa"

        assert advertised_covers(advertised, withheld, peer_id) is False
        assert advertised_covers(advertised, allowed, peer_id) is True
