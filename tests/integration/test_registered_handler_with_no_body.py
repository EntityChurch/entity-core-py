"""F60 / N-4 — what this peer answers for *"registered handler, no body"*.

`entity-core-go` asked the cohort, as ruling input: when a handler **is**
registered, its operation **is** in the manifest, but **no body is bound to
run**, what `code` does each seat emit? go spells it `no_handler_body`; the
specification defines none; and the open question is whether an implementation
may mint a code at all.

**This file exists so our answer is a measurement rather than a source read,
and the first draft is why.** Reading the site, I predicted `404
handler_not_found`: `_handler_for_tree_entity` returns `None` when it can bind
no implementation, and the request falls through to handler resolution. The
measured answer is **`501 unsupported_operation`**. The prediction was wrong
and the reply to a cohort poll would have been wrong with it — and a poll is
ruling input, so a wrong answer here does not fail a test, it moves a
specification.

.. rubric:: RULED — `0.8.3.6`, and our own argument carried

§6.1 / §3.3's 501 row now says it: **a resolved handler with no runnable body
answers `501 unsupported_operation`**, after `check_permission` (ordered at
0.8.3.13). So the status we measured is the status, and go's `no_handler_body`
spelling is not conformant — the 501 slot carries no synonym (§9.1).

What this file routed was never the status, though; it was that our 501 came
from the **wildcard fallback's own vocabulary** rather than from a decision,
so *"a conformance row keyed on this code would be measuring which handlers a
deployment happens to register."* **That argument carried, and the fix is
here:** resolution now answers 501 *because* a resolved manifest has no
runnable body, in both configurations. The second row below used to assert
`404` for the no-fallback peer and now asserts `501`, which is the whole
change.

⚠ **The fall-through to a shorter-prefix handler stays**, and scoping that
correctly is the measurement worth keeping. *"No runnable body"* means nothing
runnable resolves **at all** — not *"nothing bound at this exact pattern"*. A
first attempt stopped resolution at the tree walk and answered 501 for **forty
live rows**: this peer registers `system/*` and `*`, and the tree carries
`system/handler` manifests at `system/compute`, `system/type` and others whose
implementation *is* the wildcard. Those have a body; it is just not at their
own pattern.

.. rubric:: The state, and why it is reachable rather than exotic

A `system/handler` entity is bound in the tree whose `data` carries a manifest
but neither an `expression_path` (§3.7 entity-native) nor any compiled binding
in this process. That is the ordinary shape after a peer restarts holding a
tree another process wrote, and it is what `register` produces for a pattern
whose implementation lives in a package this peer does not load.
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.protocol.entity import Entity

PATTERN = "app/bodyless"


def _bind_bodyless(peer):
    """Bind a `system/handler` entity carrying a manifest and no body: no
    `expression_path` (§3.7 entity-native) and nothing in this process's
    registry for the pattern."""
    tree = peer.entity_tree
    handler = Entity(type="system/handler", data={
        "name": "bodyless", "pattern": PATTERN,
        "operations": {"ping": {
            "input_type": "primitive/any", "output_type": "primitive/any",
        }},
    })
    peer.content_store.put(handler)
    tree.set(tree.normalize_uri(PATTERN), handler.compute_hash())
    tree.set(
        tree.normalize_uri(f"system/handler/{PATTERN}"), handler.compute_hash(),
    )
    return peer


async def _dispatch(peer):
    return await peer._dispatch_local_execute(
        PATTERN, "ping", {"data": {}},
        {"grants": [{
            "handlers": {"include": ["*"]},
            "operations": {"include": ["*"]},
            "resources": {"include": ["/*/*"]},
        }]},
        None, None,
    )


@pytest.fixture
def peer_with_a_bodyless_handler():
    return _bind_bodyless(
        PeerBuilder().with_keypair(Keypair.generate())
        .with_all_handlers().build()
    )


def _code(result) -> str:
    if isinstance(result.result, dict):
        return (result.result.get("data") or {}).get("code", "")
    return ""


@pytest.mark.asyncio
async def test_what_this_peer_answers(peer_with_a_bodyless_handler):
    """The measurement. Asserted, so the reply to arch is reproducible and so
    a later change to it is a visible one.

    **py answers `501 unsupported_operation`, and does not mint a code.**

    The part that matters for the poll is *where that answer comes from*: it
    is not a decision about the bodyless handler at all. The tree-walk
    resolver declines to bind, resolution falls through to the wildcard `*`
    handler this peer registers by default (`entity_handlers.storage`), and
    that handler answers `501 unsupported_operation` because `ping` is not an
    operation **it** implements. The status is a coincidence of the fallback's
    own vocabulary.

    **Both of those are now closed, and the history is the point of keeping
    this docstring.** We routed two arguments: that the code was a property of
    the peer's handler table rather than of the request, and that `501` is a
    claim this peer does not implement an operation its own manifest says it
    does. 0.8.3.6 ruled the status `501` and this peer now answers it **by
    decision** at resolution, so the first argument no longer describes us —
    see the row below, which changed from `404` to `501`. The second was an
    argument for a distinct code and did not carry; §9.1 keeps the 501 slot
    free of synonyms, so `no_handler_body` is non-conformant for go and
    minting one here would be too.
    """
    result = await _dispatch(peer_with_a_bodyless_handler)

    assert (result.status, _code(result)) == (501, "unsupported_operation"), (
        "py's answer to F60 moved. It is cohort ruling input, so update the "
        f"routed measurement before changing it: got {result.status} "
        f"{_code(result)!r} / {result.error!r}"
    )


@pytest.mark.asyncio
async def test_the_answer_is_a_decision_and_not_the_wildcard_fallback():
    """The finding this file routed, **now closed** — and inverted, which is
    why the row is kept rather than deleted.

    It used to assert `404`: without the `*` fallback the identical input got
    a different answer, which is what made our `501` unsuitable as evidence
    about what a peer *should* say. A conformance row keyed on it would have
    been measuring which handlers a deployment happens to register, and two
    conformant peers would have disagreed with no rule broken.

    0.8.3.6 ruled the status, so resolution now answers it directly: a
    resolved manifest with no runnable body anywhere is `501`, fallback or no
    fallback. **This row is the one that proves the answer no longer depends
    on the handler table** — which is the property that was missing, and the
    reason the two rows in this file are not duplicates.

    Built with `with_capability_handler()` only, so nothing is bound at `*`.
    """
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_capability_handler().build()
    )
    assert "*" not in [h.pattern for h in peer.handlers.list_handlers()], (
        "this peer has a wildcard fallback after all — the row below would "
        "then be measuring the same thing as the row above"
    )
    _bind_bodyless(peer)

    result = await _dispatch(peer)

    assert result.status == 501, (
        f"a resolved manifest with no runnable body and no fallback answered "
        f"{result.status} {_code(result)!r} ({result.error!r}); 0.8.3.6 pins "
        f"501, and 404 would deny the handler exists while its manifest sits "
        f"in the tree"
    )
    assert result.code == "unsupported_operation", (
        f"the in-process result carries code {result.code!r}; the wire and "
        f"in-process surfaces must classify this input the same way"
    )
