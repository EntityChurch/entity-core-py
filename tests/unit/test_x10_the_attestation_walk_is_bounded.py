"""X-10′ — the attestation walk's depth and work bounds are MUSTs (ATTESTATION §5.1, §9.1).

``POST-0.8.3.31-A`` DRAFT 2 §3 and §5: *"A terminator at depth `max_depth − 1`
→ accept; at `max_depth` → reject; the min-depth diamond … → accept."*

This seat accepted a 33-attestation chain (terminate tested before the depth
cut) and walked with a path-local visited set (exponential). go's packets name
both: 11-06-b §1 (the diamond) and 11-06-d §1 (*"you are one depth step off,
so please pin it with a unit row"*). The wire row — a 32- and a
33-attestation identity chain — is go's to build; these are the unit pins.
"""

from __future__ import annotations

import hashlib

from entity_core.protocol.entity import Entity
from entity_handlers.attestation import DEFAULT_MAX_DEPTH, walk_attesting_chain


def _key(name: str) -> bytes:
    return b"\x00" + hashlib.sha256(name.encode()).digest()


class _Graph:
    """Named attestations; ``edge(a, b)`` means b authorizes a's `attesting`."""

    def __init__(self) -> None:
        self.nodes: dict[str, Entity] = {}
        self.parents: dict[bytes, list[str]] = {}
        self.expanded: list[str] = []

    def node(self, name: str) -> Entity:
        if name not in self.nodes:
            self.nodes[name] = Entity(
                type="system/attestation",
                data={"name": name, "attesting": _key(f"by:{name}")},
            )
        return self.nodes[name]

    def edge(self, child: str, parent: str) -> None:
        self.node(child)
        self.node(parent)
        self.parents.setdefault(_key(f"by:{child}"), []).append(parent)

    def find(self, peer_hash: bytes, _ctx) -> list[Entity]:
        names = self.parents.get(peer_hash, [])
        for n in names:
            self.expanded.append(n)
        return [self.nodes[n] for n in names]

    def walk(self, start: str, terminator: str, **kw):
        return walk_attesting_chain(
            self.node(start),
            lambda e, _c: e.data.get("name") == terminator,
            None,  # ctx: unused with an explicit finder and admissible
            find_authorizing_fn=self.find,
            admissible=lambda *_a, **_k: True,
            **kw,
        )


def _line(n: int) -> _Graph:
    """A chain of ``n`` attestations a0 → a1 → … → a{n-1}; a{n-1} terminates."""
    g = _Graph()
    for i in range(n - 1):
        g.edge(f"a{i}", f"a{i + 1}")
    g.node(f"a{n - 1}")
    return g


def test_a_32_attestation_chain_is_accepted() -> None:
    chain = _line(32).walk("a0", "a31")
    assert chain is not None and len(chain) == 32


def test_a_33_attestation_chain_is_not() -> None:
    """The step this seat was off by: terminate was tested before the cut."""
    assert _line(33).walk("a0", "a32") is None


def test_max_depth_may_be_lowered() -> None:
    assert _line(5).walk("a0", "a4", max_depth=5) is not None
    assert _line(6).walk("a0", "a5", max_depth=5) is None


def test_max_depth_must_not_be_raised() -> None:
    """§9.1: *"MUST NOT raise it above 32"* — a caller's 64 is clamped to 32."""
    assert DEFAULT_MAX_DEPTH == 32
    assert _line(33).walk("a0", "a32", max_depth=64) is None


def test_the_min_depth_diamond_is_accepted() -> None:
    """S→P1→P2→P3→X and S→Q→X, X→T terminates, max_depth 5 → accept.

    The long branch is tried first (ascending order), reaches X at depth 4 and
    T at depth 5 — past the bound. A global visited set then refuses X at depth
    2 via Q and the walk fails; the min-depth map re-explores it and accepts.
    """
    g = _Graph()
    for c, p in [("S", "P1"), ("P1", "P2"), ("P2", "P3"), ("P3", "X"),
                 ("S", "Q"), ("Q", "X"), ("X", "T")]:
        g.edge(c, p)
    chain = g.walk("S", "T", max_depth=5)
    assert chain is not None
    assert [e.data["name"] for e in chain] == ["S", "Q", "X", "T"]


def test_a_cycle_terminates() -> None:
    g = _Graph()
    g.edge("a", "b")
    g.edge("b", "a")
    assert g.walk("a", "never") is None


def test_the_work_is_bounded_not_exponential() -> None:
    """A ladder of 20 rungs, two edges per rung into the next: 2^20 paths.

    A path-local set expands every one; the min-depth map expands each node at
    most once here, because every node is first reached at its smallest depth.
    """
    g = _Graph()
    for i in range(20):
        for side in ("l", "r"):
            g.edge(f"{side}{i}", f"l{i + 1}")
            g.edge(f"{side}{i}", f"r{i + 1}")
    g.edge("l0", "r0")  # give the start a second entry rung
    assert g.walk("l0", "never") is None
    assert len(g.expanded) < 200, len(g.expanded)
