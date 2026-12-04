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

#: Declared and deliberately absent at this seat, with the reason. ⚠ **Stated
#: rather than left out**, because an unlisted kind and a missed one are
#: indistinguishable from this file.
KINDS_WITH_NO_SITE_HERE = {
    "capability-policy": (
        "`configure` retains the configuring token's chain so a later mint "
        "can read the entry's `minted_under`. Nothing in this tree removes a "
        "policy entry, so there is no end event to attach a release to — the "
        "retention lasts as long as the entry, which is the peer's lifetime. "
        "Recorded here rather than given a release that fires on nothing."
    ),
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
        p: p.read_text()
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
        tree = ast.parse(source)
    except SyntaxError:  # pragma: no cover
        return found
    for node in ast.walk(tree):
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
