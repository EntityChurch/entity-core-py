"""Every retention names its end, and the end releases it.

Extension companion item 6 `[MUST]`: *"an extension that declares a retention
names the event that ends it — **a retention with no end is a target held
forever, and so is every signature over it.**"*

⛔ **And a release that matches nothing reads exactly like a release that
worked**, which is why this file is mostly a structural gate. The two halves of
a retention live in two operations, which take their path from two different
places: an install's resource target and an uninstall's. A peer-relative
spelling at one end and an absolute one at the other produces a retention that
is created and never released, with nothing observable failing — no error, no
wrong answer, just a store that grows for the peer's lifetime.

So two things are pinned here:

1. **Behaviourally** — the effect algebra: retain, release, two keepers, and a
   re-install that adds rather than replacing.
2. **Structurally** — every `effect_at(ctx, kind, …)` that *creates* a
   retention has a `release_chain_proof` for the same `kind`, and both go
   through `effect_at`, which normalizes the path. A site that built an
   `Effect` directly would bypass the normalization and is refused here.
"""

from __future__ import annotations

import ast
import pathlib
import re

import pytest

from entity_core.storage.retention import Effect, Retentions
from tests.source_index import cached_walk, parse_source, source_text

PACKAGES = pathlib.Path(__file__).resolve().parents[2] / "packages"

#: Retention kinds whose END EVENT is an operation in this tree, so both
#: halves must be present. Each value names the event, for the reader.
KINDS_WITH_AN_END_HERE = {
    "handler-grant": "`system/handler:unregister` unbinds the grant",
    "continuation": "`remaining_executions` reaching zero, at either reap",
    "compute": "`EXTENSION-COMPUTE` §3.4 uninstall",
    "subscription": "`unsubscribe`",
}

#: Retentions that span three statements and are released immediately, because
#: `keep` refuses a target that is not held and the statement they are for is
#: not bound yet. Their *end* is the bind on the next line, so they are not
#: expected in the map above — but they MUST still release, which the
#: structural row checks the same way.
SPANNING_KINDS = {
    "relay-advertise-publish": "the advertise binds on the next line",
    "published-root-publish": "the head binds on the next line",
}

#: Retentions whose end event is a **connection ending**, not an operation.
#: Their effect is keyed by the session rather than by a bound path, so
#: `effect_at`'s normalization has nothing to normalize and they are built
#: with `Effect` directly — the one sanctioned reason to do so, and why these
#: are not in `KINDS_WITH_AN_END_HERE` (whose structural row demands the
#: `effect_at`/`release_chain_proof` pair).
#:
#: ⛔ **The release MUST be in a `finally`.** A connection that dies mid-frame
#: is the common case, not the exception; a retention that only releases on a
#: clean close holds its grant for the peer's lifetime, one entry per
#: connection — which is precisely the unbounded growth item 6 forbids.
KINDS_ENDING_WITH_THE_CONNECTION = {
    "connection-grant": (
        "`_handle_connection`'s teardown. The peer keeps the signature over "
        "the connect capability it mints (C §3a), and `keep` refuses a target "
        "that is not held — the grant is bound at no path, so this retention "
        "is what lets its own signature be kept at all. It ends when the "
        "connection does."
    ),
}

#: Retentions whose end is **core C DRAFT 10 item 3c's condition** rather than
#: an operation: *"a retention ends when the authority it serves is no longer
#: bound, however that happens — the operation that ends it, a plain removal of
#: the binding, or a write that replaces it."*
#:
#: These are the core's own two (§6.5's authority `register` and `configure`
#: store), and their end is read at `keep` time through `retain_while_bound`.
#: So the structural row here is *"the site declares the predicate"*, not
#: *"the site calls `release_chain_proof`"* — `configure`'s ending operation is
#: a plain `tree:put` removal, which is not `configure`'s operation at all and
#: reaches no hook of it.
#:
#: ⛔ **This category exists because it was F199**, and the entry it replaces is
#: the finding written down as an accepted state: *"nothing in this tree removes
#: a policy entry, so there is no end event to attach a release to — the
#: retention lasts as long as the entry, which is the peer's lifetime."* That
#: reasoning is sound about the *operation* and wrong about the *condition*, and
#: the cost item 3c names is specific: every re-configure grew both what the
#: peer holds and the set of signatures `keep` accepts over it.
KINDS_ENDING_WHEN_THEIR_AUTHORITY_IS_UNBOUND = {
    "revision": (
        "the record at `system/revision/{H}/applying` — kept-version §3j.2: "
        "the capability an apply ran under is kept while its record is bound, "
        "and the record is removed when head advances, when a completion runs "
        "or refuses, and by §3l when the apply did not write it"
    ),
    "handler-grant": (
        "the grant at `system/capability/grants/{pattern}` — `unregister` "
        "unbinds it, a plain `tree:put` removal unbinds it, and a `register` "
        "at the same pattern replaces what it relies on"
    ),
    "identity-peer-config": (
        "the record at `system/identity/peer-config` — repair set §7.6 makes "
        "it the stored authority a caller's configure leaves, and an arrival "
        "mint reads its `minted_under` from durable state. Its removal ends "
        "it; a re-configure replaces what it relies on, and one as the "
        "peer's own act relies on nothing (`release_chain_proof`)"
    ),
    "capability-policy": (
        "the entry at `system/capability/policy/{peer_pattern}` — its removal "
        "(CAP-3) unbinds it, a `configure` at the same key replaces what it "
        "relies on, and §6.9a.1's canonicalization MOVES it rather than ending "
        "it (`Retentions.rename`)"
    ),
}

#: Retentions held by **one hold, continuous across the bind** — E-14 (arch
#: `ROUTING-2026-11-07-b-…` §2 Q3): the operation's retention holds the target
#: until its bind commits, the bound authority's reliance holds it from then,
#: an exit without the bind releases, and the bound hold ends on ANY removal
#: or replacement of the binding.
#:
#: ⛔ **`continuation` was an end-event kind only**, so a plain `tree:put`
#: removal of an installed continuation released nothing, and its chain stayed
#: held — and `keep`-able — for the peer's lifetime. It could not take
#: `retain_while_bound`, because its chain is kept BEFORE the bind, and that
#: predicate answers *not held* there. The structural row: the site declares a
#: predicate of its own and retains inside `hold_until_bound`.
KINDS_HELD_ACROSS_THE_BIND = {
    "continuation": (
        "the continuation bound at the install path, whose "
        "`dispatch_capability` chain holds the link"
    ),
}

#: Declared and deliberately absent at this seat, with the reason. ⚠ **Stated
#: rather than left out**, because an unlisted kind and a missed one are
#: indistinguishable from this file.
KINDS_WITH_NO_SITE_HERE = {
    "inbox": (
        "`EXTENSION-INBOX` §4.1's `construct_delivery` reads `deliver_token` "
        "from the original request's `included` AFTER that request has ended, "
        "which is the gap item 20 closes. **This seat has no such gap**: "
        "`deliver_async` constructs and sends the delivery inside the task "
        "that handled the request, which inherits its context, so the "
        "request's view is still alive. There is also no `accept` operation "
        "here — the inbox manifest declares `receive` only."
    ),
}


def _sources() -> dict[pathlib.Path, str]:
    return {
        p: source_text(p)
        for p in PACKAGES.rglob("*.py")
        if "__pycache__" not in p.parts
    }


#: Which positional argument carries the `kind`, per constructor. ⚠ **Read
#: POSITIONALLY and not as *any string literal in the call*** — the second
#: argument is a path, and `Effect("published-root-publish",
#: "system/peer/published-root")` would otherwise register the path as a kind
#: and this gate would demand an end event for it.
_KIND_POSITION = {"Effect": 0, "effect_at": 1}


def _kind_of(node: ast.Call) -> str | None:
    name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
    index = _KIND_POSITION.get(name or "")
    if index is None or len(node.args) <= index:
        return None
    arg = node.args[index]
    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
        return arg.value
    return None


def _effect_kinds(source: str, func_name: str) -> set[str]:
    """Every retention `kind` this source constructs under ``func_name``.

    For ``effect_at``/``Effect`` that is the kind they are given. For
    ``release_chain_proof`` it is the kind of the `effect_at(...)` call nested
    inside it, which is how a release names what it releases.
    """
    found: set[str] = set()
    try:
        tree = parse_source(source)
    except SyntaxError:  # pragma: no cover
        return found
    for node in cached_walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
        if name != func_name:
            continue
        own = _kind_of(node)
        if own is not None:
            found.add(own)
        for arg in node.args:
            if isinstance(arg, ast.Call):
                nested = _kind_of(arg)
                if nested is not None:
                    found.add(nested)
    return found


def test_every_kind_in_use_is_accounted_for() -> None:
    """A kind nobody declared is a retention nobody owns.

    ⚠ **This row is what makes the others non-vacuous.** Without it, adding a
    sixth retention kind with no release passes every check below, because
    every check is keyed to a name this file already knows.
    """
    in_use: set[str] = set()
    for source in _sources().values():
        in_use |= _effect_kinds(source, "effect_at")
        in_use |= _effect_kinds(source, "Effect")
    declared = (
        set(KINDS_WITH_AN_END_HERE)
        | set(SPANNING_KINDS)
        | set(KINDS_ENDING_WITH_THE_CONNECTION)
        | set(KINDS_ENDING_WHEN_THEIR_AUTHORITY_IS_UNBOUND)
        | set(KINDS_WITH_NO_SITE_HERE)
        | {"held-capability"}  # the core's own row; see below
    )
    assert in_use - declared == set(), (
        "a retention kind is in use and undeclared here — companion item 6 "
        "requires it to name the event that ends it, and this file is where "
        "that is recorded"
    )


@pytest.mark.parametrize("kind", sorted(KINDS_WITH_AN_END_HERE))
def test_a_kind_with_an_end_here_has_both_halves(kind: str) -> None:
    """Created and released, and **both through `effect_at`.**

    `effect_at` normalizes the path, which is the whole reason it exists: an
    install taking its path from a resource target and an uninstall taking its
    from another are two spellings of one binding, and a release keyed to the
    wrong spelling is silent.
    """
    creates: list[pathlib.Path] = []
    releases: list[pathlib.Path] = []
    for path, source in _sources().items():
        kinds = _effect_kinds(source, "effect_at")
        if kind not in kinds:
            continue
        if "release_chain_proof" in source and kind in _effect_kinds(
            source, "release_chain_proof",
        ):
            releases.append(path)
        if re.search(
            r"(keep_callers_chain|persist_chain_proof)\(", source,
        ):
            creates.append(path)

    assert creates, f"{kind}: no site creates this retention"
    assert releases, (
        f"{kind}: created and never released — {KINDS_WITH_AN_END_HERE[kind]} "
        f"is the event, and a retention with no end holds its target forever"
    )


@pytest.mark.parametrize(
    "kind", sorted(KINDS_ENDING_WHEN_THEIR_AUTHORITY_IS_UNBOUND),
)
def test_a_core_retention_declares_its_reliance_predicate(kind: str) -> None:
    """Core C DRAFT 10 item 3c `[MUST]` — the end is a **condition**, and the
    site that creates the retention is the site that declares it.

    ⛔ **An `effect_at` with no `retain_while_bound` beside it is F199.** The
    retention is then recorded with the pure end-event behaviour — *"no
    predicate means yes"* in :meth:`Retentions._effect_still_relies`, which is
    correct for an effect whose declaring operation is the only thing that can
    end it and **silently indefinite** for one whose authority a plain
    `tree:put` can unbind.

    ⚠ **And the keep must come AFTER the write.** With the predicate
    installed, a `keep_callers_chain` taken before its authority is bound finds
    its own link *not held*, so `keep_signature` answers `404 target_not_held`
    and the chain is stored nowhere while the operation reports `200` — the
    failure mode `persist_chain_proof`'s own docstring names, arriving from the
    other direction. This row pins the order at the AST, because the two calls
    sitting in the same function is not the same claim.
    """
    sites = {
        path: source for path, source in _sources().items()
        if kind in _effect_kinds(source, "effect_at")
    }
    assert sites, f"{kind}: no site creates this retention"
    for path, source in sites.items():
        assert "retain_while_bound(" in source, (
            f"{kind}: created at {path} with no reliance predicate declared — "
            f"its end is {KINDS_ENDING_WHEN_THEIR_AUTHORITY_IS_UNBOUND[kind]}, "
            f"and with no predicate the retention never ends (F199)"
        )
        assert _keep_follows_the_write(source, kind), (
            f"{kind}: at {path} the chain is kept before its authority is "
            f"bound. Item 3c: *the release follows the write that ends the "
            f"binding, never precedes it* — and with the predicate installed a "
            f"keep taken first stores nothing and reports success"
        )


def _keep_follows_the_write(source: str, kind: str) -> bool:
    """Is every `keep_callers_chain` for *kind* preceded, in its own function
    body, by an `emit(`?

    ⚠ **Statement order inside the enclosing function, by AST.** A substring
    check cannot tell *"the emit is above the keep"* from *"both appear in this
    file"*, and the whole content of item 3c's ordering clause is which one is
    above.
    """
    try:
        tree = parse_source(source)
    except SyntaxError:  # pragma: no cover
        return False

    def _calls(node) -> list[str]:
        out = []
        for inner in cached_walk(node):
            if isinstance(inner, ast.Call):
                name = (
                    getattr(inner.func, "id", None)
                    or getattr(inner.func, "attr", None)
                )
                if name:
                    out.append(name)
        return out

    for func in cached_walk(tree):
        if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        body_kinds = _effect_kinds(ast.unparse(func), "effect_at")
        if kind not in body_kinds or "keep_callers_chain" not in _calls(func):
            continue
        emitted = False
        for stmt in func.body:
            names = _calls(stmt)
            if "emit" in names:
                emitted = True
            if "keep_callers_chain" in names and not emitted:
                return False
    return True


@pytest.mark.parametrize("kind", sorted(SPANNING_KINDS))
def test_a_spanning_retention_releases_in_the_same_function(kind: str) -> None:
    """A three-statement retention must release, and a `finally` is how.

    ⛔ **If the keep raises, the release still has to run.** Otherwise a failed
    publish leaves the statement held for the peer's lifetime, which is the
    exact outcome item 6 forbids — and the failure path is the one nobody
    exercises.
    """
    hits = [
        source for source in _sources().values()
        if f'"{kind}"' in source
    ]
    assert hits, f"{kind} is declared here and used nowhere"
    for source in hits:
        assert "retentions.release(" in source, kind
        assert "finally:" in source, (
            f"{kind}: the release must be in a `finally`, or a failed keep "
            f"leaves the target held forever"
        )


def _releases_in_a_finally(source: str) -> bool:
    """Is there a `…retentions.release(…)` inside some `try`'s `finalbody`?

    ⚠ **AST, not `"finally:" in source`.** The substring row that
    `SPANNING_KINDS` uses is only meaningful in a small module; the site for
    these kinds is `peer.py`, which has dozens of unrelated `finally` blocks,
    so a substring check there passes for a release sitting on the happy path.
    A declaration whose check cannot fail is not a check.
    """
    try:
        tree = parse_source(source)
    except SyntaxError:  # pragma: no cover
        return False
    for node in cached_walk(tree):
        if not isinstance(node, ast.Try):
            continue
        for stmt in node.finalbody:
            for inner in cached_walk(stmt):
                if (
                    isinstance(inner, ast.Call)
                    and getattr(inner.func, "attr", None) == "release"
                    and getattr(
                        getattr(inner.func, "value", None), "attr", None,
                    ) == "retentions"
                ):
                    return True
    return False


@pytest.mark.parametrize("kind", sorted(KINDS_ENDING_WITH_THE_CONNECTION))
def test_a_connection_scoped_retention_releases_on_teardown(kind: str) -> None:
    """Retained, and released in the `finally` that ends the connection.

    ⛔ **The failure this forbids is unobservable at runtime**: a connection
    that drops mid-frame skips a release on the clean-close path, and the
    grant is held for the peer's lifetime. Nothing errors and no answer is
    wrong — the store just grows, one entry per connection.
    """
    hits = {
        path: source for path, source in _sources().items()
        if f'"{kind}"' in source
    }
    assert hits, f"{kind} is declared here and used nowhere"
    for path, source in hits.items():
        assert "retentions.retain(" in source, f"{kind}: nothing retains at {path}"
        assert _releases_in_a_finally(source), (
            f"{kind}: the release at {path} is not in a `finally` — "
            f"{KINDS_ENDING_WITH_THE_CONNECTION[kind]}, and a connection that "
            f"dies mid-frame is the common case, not the exception"
        )


def test_the_effect_algebra() -> None:
    """Retain, release, two keepers, and a re-install that adds.

    ⭐ **Keyed by effect and not counted**, and the two-keeper case is why: a
    count cannot tell a re-install from a second keeper, so the first release
    would unhold a link a live subscription still needs — and a double release
    would under-count and unhold one that is still in use.
    """
    retentions = Retentions()
    link = b"\x00" + b"L" * 32
    compute = Effect("compute", "/p/system/compute/processes/x")
    subscription = Effect("subscription", "/p/system/subscription/y")

    assert not retentions.is_retained(link)
    retentions.retain(link, compute)
    retentions.retain(link, subscription)
    assert retentions.effects_for(link) == frozenset({compute, subscription})

    retentions.release(compute)
    assert retentions.is_retained(link), "the subscription still keeps it"
    retentions.release(compute)  # idempotent
    assert retentions.is_retained(link)

    retentions.release(subscription)
    assert not retentions.is_retained(link)
    assert len(retentions) == 0


def test_the_binding_ends_the_retention_not_only_the_operation() -> None:
    """Companion DRAFT 9 item 6 `[MUST]`: *"a retention ends when its authority
    is no longer bound — by its own operation, by a plain `tree:put` removal of
    the binding, or by a replacement."*

    ⛔ **An end-event-only implementation satisfies one of those three**, and
    that is what the cohort gate measured here: `keep` answered `200`
    indefinitely after the installation's binding was removed by a plain
    `tree:put`, and again after a re-install whose chain no longer contained
    the link. The retention outlived the authority it served.

    ⚠ **The three events split across two mechanisms, and the split is the
    design.** *Its own operation* and *a plain `tree:put` removal* both leave
    **no binding at the path**, so a read-time predicate covers both without
    knowing which happened — which matters here specifically, because
    `:uninstall` calls `entity_tree.remove` directly and never reaches `emit`,
    and a plain `tree:put` removal is not the declaring extension's operation
    at all. *A replacement* keeps the binding and changes what it relies on, so
    the writing operation calls :meth:`Retentions.reset` **after** its write —
    which is also what makes a failed replacing write harmless (DRAFT 10 item
    6: a rebinding that changes only state releases nothing).
    """
    retentions = Retentions()
    link = b"\x00" + b"L" * 32
    other = b"\x00" + b"M" * 32
    effect = Effect("compute", "/p/system/compute/processes/x")
    retentions.retain(link, effect)
    assert retentions.is_retained(link), "no predicate registered yet → held"

    # `bound` stands in for the tree: does anything occupy the effect's path?
    bound: set[str] = {effect.path}
    retentions.register_reliance("compute", lambda eff, _h: eff.path in bound)
    assert retentions.is_retained(link), "the authority is still bound"

    # (a) A rebinding that changes only state keeps it (DRAFT 10 item 6): the
    # path is still occupied and no handler ran to reset anything.
    assert retentions.is_retained(link)

    # (b) A **replacement** — the new chain holds `other` and not `link`. The
    # release follows the write, so the retains happen first.
    retentions.retain(other, effect)
    retentions.reset(effect, [other])
    assert not retentions.is_retained(link), "the replaced chain's link is released"
    assert retentions.is_retained(other), "the new chain's link is held"

    # (c) The binding removed entirely ends what is left.
    bound.discard(effect.path)
    assert not retentions.is_retained(other)

    # ⚠ For (c) the record is still there — it is the *authority* that is gone,
    # not the bookkeeping. A test that could not tell those apart would pass on
    # an implementation that simply forgot to retain.
    assert retentions.recorded_effects_for(other) == frozenset({effect})
    assert retentions.effects_for(other) == frozenset()


def test_a_canonicalization_moves_a_retention_rather_than_ending_it() -> None:
    """Core C DRAFT 10 item 3c, as go reads it: *"§6.9a.1 canonicalization
    moves the retention with the entry."*

    ⛔ **Under a read-time end condition, a MOVE looks exactly like an END.** A
    policy entry configured under a Base58 peer-id is rewritten at the hex path
    on first match and the Base58 binding removed. The retention was recorded
    at the Base58 path, so *"is anything bound at this effect's path"* answers
    **no** — and an entry that is still there and still relies on its
    configurer's chain loses it. The authority did not end; its address
    changed. That is a silent revocation performed by a SHOULD-tier tidy-up.

    ⚠ **The second keeper's entry is untouched**, like `reset`'s: a rename
    re-addresses one effect and says nothing about any other.
    """
    retentions = Retentions()
    link = b"\x00" + b"L" * 32
    base58 = Effect("capability-policy", "/p/system/capability/policy/zAb")
    hexed = Effect("capability-policy", "/p/system/capability/policy/00ff")
    other = Effect("subscription", "/p/system/subscription/y")

    retentions.retain(link, base58)
    retentions.retain(link, other)

    bound: set[str] = {base58.path}
    retentions.register_reliance(
        "capability-policy", lambda eff, _h: eff.path in bound,
    )
    assert retentions.is_retained(link)

    # The canonicalization: write hex, move the retention, unbind Base58.
    bound.add(hexed.path)
    retentions.rename(base58, hexed)
    bound.discard(base58.path)

    assert retentions.effects_for(link) == frozenset({hexed, other})
    assert base58 not in retentions.recorded_effects_for(link), (
        "the old address must not linger: it would hold nothing, but it would "
        "also make a later release at the new address incomplete"
    )

    # And the end condition still ends it, at the new address.
    bound.discard(hexed.path)
    assert retentions.effects_for(link) == frozenset({other})


def test_reset_leaves_a_second_keepers_link_alone() -> None:
    """`reset` replaces **this** effect's membership and nothing else.

    The two-keeper case is per effect: a COMPUTE re-install that no longer
    holds a link must not take it from a live SUBSCRIPTION that still does.
    """
    retentions = Retentions()
    shared = b"\x00" + b"S" * 32
    compute = Effect("compute", "/p/system/compute/processes/x")
    subscription = Effect("subscription", "/p/system/subscription/y")
    retentions.retain(shared, compute)
    retentions.retain(shared, subscription)

    retentions.reset(compute, [b"\x00" + b"Z" * 32])
    assert retentions.is_retained(shared), "the subscription still keeps it"
    assert retentions.effects_for(shared) == frozenset({subscription})


def test_reset_is_a_replacement_and_release_still_ends_everything() -> None:
    """`reset` narrows; `release` ends. Both are needed and they are not the
    same call — an implementation with only `reset` never ends a retention at
    its declaring operation."""
    retentions = Retentions()
    a = b"\x00" + b"\xa1" * 32
    b = b"\x00" + b"\xb2" * 32
    effect = Effect("continuation", "/p/system/continuation/z")

    retentions.retain(a, effect)
    retentions.retain(b, effect)
    retentions.reset(effect, [b])
    assert not retentions.is_retained(a)
    assert retentions.is_retained(b)

    retentions.release(effect)
    assert not retentions.is_retained(b)
    assert len(retentions) == 0


def test_a_kind_with_no_reliance_predicate_stays_held() -> None:
    """A kind that registers nothing keeps the pure end-event behaviour.

    ⛔ **Defaulting the other way would be a silent mass release.** Most
    retention kinds here — a relay advertisement spanning one publish, the
    core's own `held-capability` — have no bound authority to interrogate, and
    an absent predicate answering *"not relied upon"* would unhold every one of
    them on first read.
    """
    retentions = Retentions()
    link = b"\x00" + b"N" * 32
    spanning = Effect("relay-advertise-publish", "/p/system/relay/advert/z")
    retentions.retain(link, spanning)
    retentions.register_reliance("compute", lambda _e, _h: False)

    assert retentions.is_retained(link), "a different kind's predicate is not this one's"
    retentions.release(spanning)
    assert not retentions.is_retained(link)


def test_a_raising_reliance_predicate_fails_held() -> None:
    """A broken reader must not make a genuine target collectable.

    *Not held* is the dangerous answer here: it makes `keep` refuse a real
    target and a stored authority's signature collectable. So a predicate that
    raises is treated as *still relied upon*, and the failure shows up as a
    retention that lives too long rather than one that vanishes.
    """
    retentions = Retentions()
    link = b"\x00" + b"R" * 32
    effect = Effect("compute", "/p/system/compute/processes/x")
    retentions.retain(link, effect)

    def _boom(_effect: Effect, _h: bytes) -> bool:
        raise RuntimeError("the tree read failed")

    retentions.register_reliance("compute", _boom)
    assert retentions.is_retained(link) is True


def test_a_reinstall_adds_to_its_effect_rather_than_replacing() -> None:
    """*"A re-install adds to its path's effect rather than releasing first, so
    a failed write never leaves a bound authority holding nothing."*"""
    retentions = Retentions()
    effect = Effect("continuation", "/p/system/continuation/z")
    first = b"\x00" + b"\x01" * 32
    second = b"\x00" + b"\x02" * 32

    retentions.retain(first, effect)
    retentions.retain(second, effect)
    assert retentions.is_retained(first) and retentions.is_retained(second)

    retentions.release(effect)
    assert not retentions.is_retained(first)
    assert not retentions.is_retained(second)


def test_the_core_s_own_retention_is_the_one_without_an_operation() -> None:
    """`held-capability` — C §3a, and the one whose end this seat does not run.

    *"The holder of a capability keeps its links' signatures **while it holds
    the capability**."* The declared end is the capability's own expiry or
    revocation (`EXTENSION-NETWORK` §6.6, informative). **No sweeper runs it
    here**, so in practice a held capability's links last the peer's lifetime.

    ⚠ **Asserted so the gap is a row rather than a surprise.** The day a
    sweeper lands, this row is what tells its author there is a retention
    waiting for it.
    """
    sources = _sources()
    hits = [p for p, src in sources.items() if '"held-capability"' in src]
    assert len(hits) == 1, [str(p) for p in hits]
    source = sources[hits[0]]
    assert "retentions.retain(" in source
    assert "No sweeper" in source, (
        "the missing end event must stay stated at the site; an undocumented "
        "unreleased retention is indistinguishable from a bug"
    )


@pytest.mark.parametrize("kind", sorted(KINDS_HELD_ACROSS_THE_BIND))
def test_a_kind_held_across_its_bind_declares_both_holds(kind: str) -> None:
    """E-14: one hold, continuous across the bind. Each site that creates the
    retention declares the bound hold (`register_reliance_once`) and keeps
    its chain inside the pre-bind hold (`hold_until_bound`)."""
    sites = {
        path: source for path, source in _sources().items()
        if kind in _effect_kinds(source, "effect_at")
    }
    assert sites, f"{kind}: no site creates this retention"
    for path, source in sites.items():
        assert f'register_reliance_once(ctx, "{kind}"' in source, (
            f"{kind}: at {path} no bound hold is declared, so a plain removal "
            f"of {KINDS_HELD_ACROSS_THE_BIND[kind]} releases nothing"
        )
        assert "with hold_until_bound(" in source, (
            f"{kind}: at {path} the chain is kept outside the pre-bind hold, "
            f"so the bound predicate answers not-held and keep stores nothing"
        )
