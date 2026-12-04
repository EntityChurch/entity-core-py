"""`extract_peer` is the first segment of `dispatch_path` — post-`0.8.3.30` D.

> *"`entity://X/p` where `X` is not a peer_id is not a URI. §1.4's grammar is
> `"entity://" peer_id "/" path`. The dispatch chain already refuses it …
> **The one place that reads it differently is `extract_peer`**, which takes
> the raw uri, calls a `first_segment` the text never defines, and returns the
> **local** peer for anything that is not a peer_id. So the address check and
> the permission check disagree about the same input, and a peer that follows
> the pseudocode treats a foreign-looking authority as itself."* (F195)

⛔ **Why the local fallback is fail-open and not merely odd.** The fallback
exists for peer-relative input — `system/tree` names the local tree. A
*fully-qualified* uri is written precisely to name a peer, so falling back
there substitutes a target the caller did not write. On internal dispatch that
is the class Dimension 4 exists for: a sub-dispatch naming a malformed foreign
authority is checked against the **local** peer's scope, **which every
unscoped grant covers.**

⭐ **And the fix is one parser, not a second check.** *"Two parsers of one uri
are how the disagreement arose. With one, `extract_peer` and the dispatch chain
cannot disagree, whatever input they are given."* Three implementations already
answered this input three ways — one local, two returning `X` itself.
"""

from __future__ import annotations

import pytest

from entity_core.capability.checking import (
    NO_PEER,
    canonicalize,
    dispatch_path,
    extract_peer,
    grant_allows_peer,
    normalize,
)
from entity_core.crypto.identity import Keypair, is_canonical_peer_id
from entity_core.utils.path import validate_absolute_path

LOCAL = Keypair.from_seed(b"l" * 32).peer_id
REMOTE = Keypair.from_seed(b"r" * 32).peer_id


@pytest.mark.parametrize("uri", [
    "entity://NOT-A-PEER-ID/system/tree",
    "entity://x/system/tree",
    "/NOT-A-PEER-ID/system/tree",
    "entity://0000000000000000000000000000000000/system/tree",
])
def test_an_authority_that_is_not_a_peer_id_targets_no_peer(uri: str) -> None:
    """Not the local peer, and not `X` itself — both are rejected by name.

    D §3 rejects the local fallback (*"reads a malformed authority as local"*)
    and rejects returning `X` (*"calls a string that is not a peer a target,
    and leaves the function disagreeing with dispatch"*), even though the
    second one happens to fail closed today.
    """
    assert extract_peer(uri, LOCAL) == NO_PEER
    assert extract_peer(uri, LOCAL) != LOCAL


def test_no_peer_is_not_a_peer_id_so_it_satisfies_no_grant() -> None:
    """§3.6 gains one clause: *"`NO_PEER` is not a peer-id."*

    ⚠ **Asserted against the grant check, not against the constant**, because
    the clause is about what a grant does with it. The grant below has an
    **absent** `peers` scope — which defaults to the local peer and is what
    *"every unscoped grant covers the local peer"* means — so this is exactly
    the grant the old fallback would have let through.
    """
    assert not is_canonical_peer_id(NO_PEER)
    unscoped = {
        "handlers": {"include": ["*"]},
        "operations": {"include": ["*"]},
        "resources": {"include": ["*"]},
    }
    assert grant_allows_peer(unscoped, LOCAL, LOCAL), "the control: local is covered"
    assert not grant_allows_peer(unscoped, NO_PEER, LOCAL)
    assert not grant_allows_peer({"peers": {"include": ["*"]}}, NO_PEER, LOCAL), (
        "even a bare `*` must not cover NO_PEER: §3.6's rule is about the "
        "comparand, not about the pattern"
    )


def test_a_peer_relative_uri_still_targets_the_local_peer() -> None:
    """The fallback's legitimate case, which the ruling keeps.

    *"A peer-relative uri is still local, because canonicalization qualifies
    it."* — so the local answer comes from the one parser rather than from a
    fallback the parser disagrees with.
    """
    assert extract_peer("system/tree", LOCAL) == LOCAL
    assert extract_peer("app/thing", LOCAL) == LOCAL


def test_a_fully_qualified_uri_targets_the_peer_it_names() -> None:
    assert extract_peer(f"entity://{REMOTE}/system/tree", LOCAL) == REMOTE
    assert extract_peer(f"/{REMOTE}/system/tree", LOCAL) == REMOTE


def test_extract_peer_and_the_dispatch_chain_cannot_disagree() -> None:
    """⭐ **The property the ruling is actually about.**

    For every input, `extract_peer` answers `NO_PEER` exactly when the
    dispatch chain refuses the path — because it reads the chain's own result.
    Asserted as a round-trip over the chain's three steps rather than by
    trusting the composition, so a future `dispatch_path` that stopped calling
    one of them would fail here.
    """
    inputs = [
        "system/tree",
        "app/a/b",
        f"entity://{REMOTE}/system/tree",
        f"/{REMOTE}/system/tree",
        "entity://NOT-A-PEER/system/tree",
        "../escape",
        "*/wild",
        "",
    ]
    for uri in inputs:
        chain_refuses = (
            validate_absolute_path(canonicalize(normalize(uri), LOCAL)) is not None
        )
        assert (dispatch_path(uri, LOCAL) is None) is chain_refuses, uri
        assert (extract_peer(uri, LOCAL) == NO_PEER) is chain_refuses, uri
