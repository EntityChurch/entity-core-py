"""The per-file merge: `EXTENSION-REVISION` 4.0's, and the only one.

Folded from `PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-OWN-WRITES-A-SYNC-MERGE-
DECIDES-NOTHING-AND-A-CONFLICT-TRAVELS-IN-THE-VERSION` (DRAFT 9 to 13, whose
section numbers the comments below cite): a path's state is a
function of its **frontier**, the writes to it that no later write to it
descends from (§2.2). Going in is a **sync merge**, which decides nothing, so
two peers holding the same writes mint one version (§3). An open conflict is
recorded **inside the version**, at ``.conflicts/{p}`` (§4), and a person
closes it by writing. A merge a person asks for is the sync merge plus that
person's decisions, each a write (§5).

It ran behind a switch while the draft was unfolded; 4.0 retired the 3.21
merge with no dual mode (arch A-19h-1), and the switch with it.

What a version carries, and the draft's section for it:

- the version entry gains ``derived: true``, written only when true (§9.2);
  a version whose root is the sync merge of its two or more parents carries
  it, and its parents are its **cover** (§10.4);
- ``system/revision/conflict`` is ``{path, frontier: [{version, entity?}],
  shown?}``, ``frontier`` sorted by version, ``entity`` absent for a delete,
  ``shown`` absent where ``p`` binds nothing (§16.5, ``PF-RECORD-SHAPE``);
- a delete is a binding of the canonical deletion marker, and absence is no
  opinion (§10.5, §10.6);
- a writing version binds under ``.conflicts/`` exactly what its base state
  binds there, less the record of each unit it writes, for which it binds the
  marker (§12.3, §15.2).

Every computation here raises rather than reads a miss as absent (§13.1): a
version not held is :class:`_ShallowHistoryError`, an entity not held
:class:`IncompleteWalk` naming the trie node that names it (§14.2).
"""

from __future__ import annotations

import weakref
from collections.abc import Awaitable, Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from entity_core.protocol.entity import Entity
from entity_core.storage.own_code import real_pathway
from entity_core.storage.trie import (
    IncompleteWalk,
    build_trie,
    collect_all_bindings,
    trie_diff,
    trie_lookup,
    trie_put,
    trie_remove,
)
from entity_core.types.deletion_marker import (
    deletion_marker_entity,
    deletion_marker_hash,
    is_deletion_marker,
)
from entity_core.utils.ecf import get_hash_digest
from entity_handlers._common import error_response
from entity_handlers.revision import (
    _ABSENT,
    CONFLICT_TYPE,
    DELETION_RESOLUTION_DEFAULT,
    MERGE_RULE_PATH,
    MERGE_RULE_TYPE,
    MERGE_STRATEGY_HANDLER,
    VERSION_ENTRY_TYPE,
    _field_state,
    _floor_bytes,
    _floor_hex,
    _parse_rule_record,
    _RuleRecord,
    _ShallowHistoryError,
    _uint_field,
    keep_both_name,
    sorted_parents,
)

if TYPE_CHECKING:
    pass

#: Where a prefix's conflict records live: the trie-relative top level only
#: (§4, §9.5 item 1). A `.conflicts` inside a directory is an ordinary path.
CONFLICTS_DIR = ".conflicts/"

_KEEP_BOTH_MARK = ".keep-both-"


# =============================================================================
# The switch
# =============================================================================

# =============================================================================
# Small readings
# =============================================================================


def kept_copy_owner(q: str) -> str | None:
    """The path a kept copy's name was made from (`keep_both_name` read
    backwards), when ``q`` has that shape."""
    directory, sep, segment = q.rpartition("/")
    directory = directory + sep
    i = segment.find(_KEEP_BOTH_MARK)
    if i <= 0 or len(segment) < i + len(_KEEP_BOTH_MARK) + 8:
        return None
    return directory + segment[:i] + segment[i + len(_KEEP_BOTH_MARK) + 8:]


def is_display_path(p: str) -> bool:
    """A conflict record or a kept copy's name (§11.2): computed from a
    frontier, written by nobody, ended when the frontier stops showing it."""
    return p.startswith(CONFLICTS_DIR) or kept_copy_owner(p) is not None


def copy_name(p: str, entity: bytes) -> str:
    """§2.3's kept-copy name for ``entity`` beside ``p``."""
    return keep_both_name(p, get_hash_digest(entity)[:4].hex())


def _marker() -> bytes:
    return deletion_marker_hash()


@dataclass(frozen=True)
class FrontierMember:
    version: bytes
    entity: bytes | None


@dataclass(frozen=True)
class ConflictRecord:
    """§4's record, as §16.5 `PF-RECORD-SHAPE` rules it."""

    path: str
    frontier: tuple[FrontierMember, ...]
    shown: bytes | None

    def to_entity(self) -> Entity:
        frontier: list[dict[str, Any]] = []
        for m in self.frontier:
            item: dict[str, Any] = {"version": m.version}
            if m.entity is not None:
                item["entity"] = m.entity
            frontier.append(item)
        data: dict[str, Any] = {"path": self.path, "frontier": frontier}
        if self.shown is not None:
            data["shown"] = self.shown
        return Entity(type=CONFLICT_TYPE, data=data)


def record_from_entity(entity: Entity | None) -> ConflictRecord | None:
    """A record, or ``None`` for anything that is not one (another type, the
    retired peer-local shape, no frontier)."""
    if entity is None or entity.type != CONFLICT_TYPE or not isinstance(entity.data, dict):
        return None
    path, frontier = entity.data.get("path"), entity.data.get("frontier")
    if not isinstance(path, str) or not isinstance(frontier, list) or not frontier:
        return None
    members: list[FrontierMember] = []
    for item in frontier:
        if not isinstance(item, dict) or not isinstance(item.get("version"), bytes):
            return None
        ent = item.get("entity")
        members.append(FrontierMember(item["version"], ent if isinstance(ent, bytes) else None))
    shown = entity.data.get("shown")
    return ConflictRecord(path, tuple(members), shown if isinstance(shown, bytes) else None)


@dataclass
class PfUnit:
    """§4's conflict unit: ``p``, its record, and the kept copies its version
    binds for it."""

    path: str
    members: list[str]


@dataclass
class PfState:
    """The state at a path: what it binds (``None``: unbound), whether a
    delete decides (the root binds the marker, §10.6), and for an open
    conflict its record and the copies kept beside it."""

    bind: bytes | None = None
    delete: bool = False
    record: ConflictRecord | None = None
    copies: dict[str, bytes] = field(default_factory=dict)


@dataclass
class PfMerge:
    """A sync merge's result: the root, the cover, the paths whose conflict
    is open in it, and the paths where the cover's members differ (§3 step 2),
    which are the only ones its answer counts (§16.1)."""

    root: bytes
    cover: list[bytes]
    open: list[str]
    differ: set[str]

    def said(self, open_paths: Iterable[str]) -> list[str]:
        """The open paths a merge's answer names (§16.1): those it computes.
        A conflict every member already records is inherited, and
        `.conflicts/` shows it; the answer does not."""
        return sorted(p for p in open_paths if p in self.differ)


@dataclass
class DerivedMismatch:
    """§9.2's and §12.3's refusal: a part of a version that is computed does
    not recompute. ``path`` is the first in byte order where the two differ,
    where the receiver holds the claimed tree (§16.5 `PF-MISMATCH-PATH`)."""

    version: bytes
    path: str | None = None


@dataclass(frozen=True)
class OwnConfig:
    """A peer's own configuration as its own resolution reads it (§9.3:
    §5.1 steps 1 and 2 only; the default three-way is no configuration).
    ``entry`` is ``(strategy, handler_path)`` at a path for the first of the
    types that has one, or ``None``; ``deletion`` the configured
    `deletion_resolution`, or ``None``; ``resolve`` dispatches the handler
    (§10.2's request) and answers the entity it resolved to, or ``None``."""

    entry: Callable[[str, list[str]], tuple[str, str | None] | None]
    deletion: Callable[[str], str | None]
    resolve: Callable[[str, str, bytes | None, bytes, bytes], Awaitable[bytes | None]]


class _FixedRule:
    """A rule that answers one strategy and one deletion resolution at every
    path: §5's rule *with the call's value in it*."""

    def __init__(
        self, strategy: str, deletion: str | None, base: _RuleRecord | None,
        kb_fields: Any, kb_order: Any, kb_beside: Any,
    ) -> None:
        self._strategy = strategy
        self._deletion = deletion
        self.keep_both_fields = kb_fields if kb_fields is not None else (
            base.keep_both_fields if base is not None else None)
        self.keep_both_order = kb_order or (base.keep_both_order if base is not None else None)
        self.keep_both_order_beside = kb_beside or (
            base.keep_both_order_beside if base is not None else None)

    def strategy_for(self, _path: str) -> str:
        return self._strategy

    def deletion_for(self, _path: str) -> str:
        return self._deletion or DELETION_RESOLUTION_DEFAULT


# =============================================================================
# Stores
# =============================================================================


class ScratchStore:
    """A content store that reads through to ``base`` and keeps what is put
    in memory: a dry run, or a check, stores nothing (§16.1, §16.3).
    ``held`` is what the computation made, for a receiver to keep."""

    def __init__(self, base: Any) -> None:
        self._base = base
        self.held: dict[bytes, Entity] = {}

    def get(self, h: bytes) -> Entity | None:
        got = self.held.get(h)
        return got if got is not None else self._base.get(h)

    def has(self, h: bytes) -> bool:
        return h in self.held or self._base.has(h)

    def put(self, entity: Entity) -> bytes:
        h = entity.compute_hash()
        if not self._base.has(h):
            self.held.setdefault(h, entity)
        return h


@dataclass
class PfCache:
    """What a peer keeps across operations, each keyed by a content hash and
    so never stale (§12.1's means): which versions were checked (§9.2), each
    writing version's write set, and each version's generation. Nothing that
    names a computed tree by hash is kept (§16.3)."""

    checked: set[bytes] = field(default_factory=set)
    writes: dict[bytes, frozenset[str]] = field(default_factory=dict)
    gens: dict[bytes, int] = field(default_factory=dict)


_CACHES: weakref.WeakKeyDictionary[Any, PfCache] = weakref.WeakKeyDictionary()


def cache_of(emit: Any) -> PfCache:
    return _CACHES.setdefault(real_pathway(emit), PfCache())


# =============================================================================
# The walk
# =============================================================================


#: ``PfWalk.reach3``'s three answers (4.2 §3.4 ``descends``).
YES, NO, UNKNOWN = "yes", "no", "unknown"


class _BaseAtBoundaryError(_ShallowHistoryError):
    """The per-path base walk reached a boundary no write common to the
    frontier supersedes (4.2 §3.5 *At a shallow boundary*, the first case's
    second clause). ``reached``: every boundary the walk reached; ``found``:
    whether it found any write; ``names``: the boundaries a failure names.
    :meth:`PfWalk.decide` tries the third case on it; any other reader of the
    base meets it as the `409` it is."""

    def __init__(self, reached: frozenset[bytes], found: bool, names: frozenset[bytes]) -> None:
        super().__init__(min(names))
        self.reached = reached
        self.found = found
        self.names = names




class PfWalk:
    """One operation's walk over the history."""

    def __init__(self, cs: Any, cache: PfCache | None = None) -> None:
        self.cs = cs
        self.cache = cache
        self._ents: dict[bytes, dict[str, Any]] = {}
        self._gens: dict[bytes, int] = {}
        self._desc: dict[tuple[bytes, bytes], bool] = {}
        self._fr: dict[tuple[bytes, str], list[bytes]] = {}
        self._units: dict[tuple[bytes | None, str], PfUnit | None] = {}
        self._ws: dict[bytes, frozenset[str]] = {}
        self._base: dict[bytes, bytes | None] = {}
        self._named: dict[bytes, bytes] = {}
        self._bindings: dict[bytes, dict[str, bytes]] = {}
        # A shallow history (4.2 §3.4, §3.5 *At a shallow boundary*).
        self._shallow = False
        self._held: dict[bytes, bool] = {}
        self._clear: dict[bytes, bool] = {}
        self._r3: dict[tuple[bytes, bytes], tuple[str, frozenset[bytes]]] = {}
        self._hp: dict[tuple[bytes, bytes], bool] = {}
        self._base_at: dict[str, bytes] = {}

    # -- versions ----------------------------------------------------------

    def entry(self, v: bytes) -> dict[str, Any]:
        got = self._ents.get(v)
        if got is not None:
            return got
        ent = self.cs.get(v)
        if ent is None or ent.type != VERSION_ENTRY_TYPE or not isinstance(ent.data, dict):
            raise _ShallowHistoryError(v)
        self._ents[v] = ent.data
        return ent.data

    def parents(self, v: bytes) -> list[bytes]:
        return [p for p in (self.entry(v).get("parents") or []) if p]

    def root(self, v: bytes) -> bytes:
        return self.entry(v)["root"]

    def is_derived(self, v: bytes) -> bool:
        """§9.2: derived when it carries `derived: true`; nothing is
        recomputed to classify."""
        return self.entry(v).get("derived") is True

    def gen(self, v: bytes) -> int:
        """``v``'s generation: 0 with no parent, else one more than its
        highest parent's. Only an ancestor's is lower."""
        if v in self._gens:
            return self._gens[v]
        if self.cache is not None and v in self.cache.gens:
            self._gens[v] = self.cache.gens[v]
            return self._gens[v]
        stack = [v]
        while stack:
            x = stack[-1]
            if x in self._gens:
                stack.pop()
                continue
            pending = [p for p in self.parents(x) if p not in self._gens
                       and not (self.cache is not None and p in self.cache.gens)]
            if pending:
                stack.extend(pending)
                continue
            stack.pop()
            g = 0
            for p in self.parents(x):
                pg = self._gens.get(p)
                if pg is None and self.cache is not None:
                    pg = self.cache.gens[p]
                    self._gens[p] = pg
                g = max(g, pg + 1)
            self._gens[x] = g
            if self.cache is not None:
                self.cache.gens[x] = g
        return self._gens[v]

    def descends(self, b: bytes, a: bytes) -> bool:
        """Whether ``b`` strictly descends from ``a`` (§3.2's walk). Over a
        shallow history, three-valued: an unanswered descent is no answer."""
        if a == b:
            return False
        if self._shallow:
            answer, ends = self.reach3(b, a)
            if answer is UNKNOWN:
                raise _ShallowHistoryError(min(ends))
            return answer is YES
        key = (b, a)
        if key in self._desc:
            return self._desc[key]
        ga = self.gen(a)
        found = False
        if self.gen(b) > ga:
            seen: set[bytes] = set()
            stack = [b]
            while stack and not found:
                x = stack.pop()
                for p in self.parents(x):
                    if p == a:
                        found = True
                        break
                    if p not in seen and self.gen(p) > ga:
                        seen.add(p)
                        stack.append(p)
        self._desc[key] = found
        return found

    def reaches(self, n: bytes, v: bytes) -> bool:
        return n == v or self.descends(n, v)

    def maximal(self, members: Iterable[bytes]) -> list[bytes]:
        """The members no other member descends from, sorted."""
        if self._shallow:
            return self.maximal3(members)
        uniq = set(members)
        return sorted(
            v for v in uniq if not any(o != v and self.descends(o, v) for o in uniq)
        )

    # -- trees -------------------------------------------------------------

    def raw(self, root: bytes | None, path: str) -> tuple[bytes | None, bool]:
        """``root``'s binding at ``path`` as bound, the marker included."""
        if root is None:
            return None, False
        h, holder = trie_lookup(root, path, self.cs)
        if h is None:
            return None, False
        self._named.setdefault(h, holder)
        return h, True

    def at(self, root: bytes | None, path: str) -> bytes | None:
        """``root``'s binding at ``path``; ``None`` where it binds nothing or
        the marker: both are unbound."""
        h, _found = self.raw(root, path)
        return None if h is None or is_deletion_marker(h) else h

    def get(self, h: bytes) -> Entity:
        """The entity ``h``, which the walk read at a path. One not held is
        no answer (§13.1): `incomplete_walk`, declared by the trie node that
        names it (§14.2)."""
        ent = self.cs.get(h)
        if ent is None:
            raise IncompleteWalk(h, self._named.get(h))
        return ent

    def bindings(self, root: bytes) -> dict[str, bytes]:
        got = self._bindings.get(root)
        if got is None:
            got = dict(collect_all_bindings(root, "", self.cs))
            self._bindings[root] = got
        return got

    def record(self, root: bytes | None, p: str) -> ConflictRecord | None:
        h = self.at(root, CONFLICTS_DIR + p)
        if h is None:
            return None
        return record_from_entity(self.get(h))

    def unit_of(self, root: bytes | None, q: str) -> PfUnit | None:
        """The conflict unit ``root`` holds that ``q`` is a member of (§4):
        ``p``, its record, and each kept copy ``root`` binds for it."""
        key = (root, q)
        if key in self._units:
            return self._units[key]
        owners = [q]
        if q.startswith(CONFLICTS_DIR):
            owners = [q[len(CONFLICTS_DIR):]]
        elif (o := kept_copy_owner(q)) is not None:
            owners.append(o)
        found: PfUnit | None = None
        for p in owners:
            rec = self.record(root, p)
            if rec is None:
                continue
            members = [p, CONFLICTS_DIR + p]
            for m in rec.frontier:
                if m.entity is None or m.entity == rec.shown:
                    continue
                c = copy_name(p, m.entity)
                if self.at(root, c) == m.entity:
                    members.append(c)
            if q in members:
                found = PfUnit(p, members)
                break
        self._units[key] = found
        return found

    def is_unit_copy(self, root: bytes | None, q: str) -> bool:
        """Is ``q`` a live kept copy in ``root``: copy-shaped **and** binding
        the frontier entity its name was made from (§18.1)? An edited copy,
        or a file that only carries the shape, is not (DRAFT 11 §19.2)."""
        if kept_copy_owner(q) is None:
            return False
        u = self.unit_of(root, q)
        return u is not None and u.path not in (q, q.removeprefix(CONFLICTS_DIR))

    # -- writes ------------------------------------------------------------

    def writing_under(self, v: bytes) -> list[bytes]:
        """The writing versions under ``v`` no other one there descends from:
        ``v`` itself, unless it is derived."""
        if not self.is_derived(v):
            return [v]
        out: list[bytes] = []
        for p in self.parents(v):
            out.extend(self.writing_under(p))
        return self.maximal(out)

    def base_root(self, v: bytes) -> bytes | None:
        """``v``'s base state (§2.1): nothing, its one parent's tree, or the
        sync merge of its parents. A derived version's is its own root: it is
        checked to be that before anything reads it."""
        if v in self._base:
            return self._base[v]
        parents = self.parents(v)
        if not parents:
            out = None
        elif self.is_derived(v):
            out = self.root(v)
        elif len(parents) == 1:
            out = self.root(parents[0])
        else:
            out = self.sync_merge(parents).root
        self._base[v] = out
        return out

    def writes_at(self, root: bytes, base: bytes | None, q: str) -> bool:
        """Whether a writing version's ``root`` writes ``q`` against its base
        state. A binding that differs is a write, and a delete is a binding
        of the marker; a root that omits ``q`` has no opinion (§10.5). Under
        `.conflicts/` nothing present is a write: only a marker where the
        base state binds a record, a person's accept (§11.2, §13.2)."""
        if q.startswith(CONFLICTS_DIR):
            if self.at(base, q) is None:
                return False
            h, found = self.raw(root, q)
            return found and is_deletion_marker(h)
        h, found = self.raw(root, q)
        if not found:
            return False
        if is_deletion_marker(h):
            h = None
        return h != self.at(base, q)

    def write_set(self, v: bytes) -> frozenset[str]:
        """Every path ``v`` writes (§2.1), from one diff of its root against
        its base state (§12.1): a written member of a unit its base state
        holds writes the unit's path and every member, and a written record
        writes its path."""
        if v in self._ws:
            return self._ws[v]
        if self.cache is not None and v in self.cache.writes:
            self._ws[v] = self.cache.writes[v]
            return self._ws[v]
        if self.is_derived(v):
            self._ws[v] = frozenset()
            return self._ws[v]
        root = self.root(v)
        base = self.base_root(v)
        if base is None:
            touched = list(self.bindings(root))
        elif base == root:
            touched = []
        else:
            added, removed, changed = trie_diff(base, root, self.cs)
            touched = [k for k, _ in added] + [k for k, _ in removed] + [k for k, _, _ in changed]
        out: set[str] = set()
        for k in touched:
            if not self.writes_at(root, base, k):
                continue
            out.add(k)
            if k.startswith(CONFLICTS_DIR):
                out.add(k[len(CONFLICTS_DIR):])
            if (u := self.unit_of(base, k)) is not None:
                out.add(u.path)
                out.update(u.members)
        result = frozenset(out)
        self._ws[v] = result
        if self.cache is not None:
            self.cache.writes[v] = result
        return result

    def frontier(self, q: str, v: bytes) -> list[bytes]:
        """``q``'s frontier under ``v`` (§2.2)."""
        if self._shallow:
            return self._frontier_shallow(q, [v])
        key = (v, q)
        if key in self._fr:
            return self._fr[key]
        stack = [v]
        while stack:
            x = stack[-1]
            if (x, q) in self._fr:
                stack.pop()
                continue
            if q in self.write_set(x):
                self._fr[(x, q)] = [x]
                stack.pop()
                continue
            pending = [p for p in self.parents(x) if (p, q) not in self._fr]
            if pending:
                stack.extend(pending)
                continue
            stack.pop()
            union: list[bytes] = []
            for p in self.parents(x):
                union.extend(self._fr[(p, q)])
            self._fr[(x, q)] = self.maximal(union)
        return self._fr[key]

    def frontier_of(self, q: str, heads: Iterable[bytes]) -> list[bytes]:
        union: list[bytes] = []
        for h in heads:
            union.extend(self.frontier(q, h))
        return self.maximal(union)

    def direct_writes(self, q: str, x: bytes) -> list[bytes]:
        """The writes to ``q`` immediately below the write ``x``."""
        union: list[bytes] = []
        for p in self.parents(x):
            union.extend(self.frontier(q, p))
        return self.maximal(union)

    def below_writes(self, q: str, x: bytes) -> set[bytes]:
        """Every write to ``q`` strictly under the write ``x``."""
        out: set[bytes] = set()
        stack = list(self.direct_writes(q, x))
        while stack:
            y = stack.pop()
            if y in out:
                continue
            out.add(y)
            stack.extend(self.direct_writes(q, y))
        return out

    def per_path_base(self, q: str, frontier: list[bytes]) -> list[bytes]:
        """§9.3's ``B``: the writes to ``q`` every member of the frontier
        descends from, that no other such write descends from."""
        if q in self._base_at:
            return [self._base_at[q]]
        if not frontier:
            return []
        if self._shallow:
            return self._per_path_base_shallow(q, frontier)
        common = self.below_writes(q, frontier[0])
        for f in frontier[1:]:
            common &= self.below_writes(q, f)
        return self.maximal(common)

    def ent_at(self, v: bytes, q: str) -> bytes | None:
        """The entity the write ``v`` makes at ``q`` (``None``: a delete). A
        writing version that writes ``q`` only through another member of its
        unit, and omits ``q``, holds what its base state binds there (§15.3)."""
        root = self.root(v)
        _h, found = self.raw(root, q)
        if not found and not self.is_derived(v) and self.parents(v):
            return self.at(self.base_root(v), q)
        return self.at(root, q)

    # -- deciding ----------------------------------------------------------

    def content_key(self, h: bytes | None) -> tuple[int, bytes, bytes]:
        """FOLLOWING §22.3's order: the floor-format content hash as unsigned
        bytes, the entity's own bytes breaking a tie. A delete sorts first."""
        if h is None:
            return (0, b"", b"")
        return (1, _floor_bytes(self.cs, h), h)

    def distinct_ents(self, q: str, frontier: list[bytes]) -> list[bytes | None]:
        seen: list[bytes | None] = []
        for f in frontier:
            h = self.ent_at(f, q)
            if h not in seen:
                seen.append(h)
        return sorted(seen, key=self.content_key)

    def _rank(self, kb: Any, ent: bytes, v: bytes) -> int | None:
        """One write's `keep_both_order` rank (KEPT §3r.1): the field of its
        entity, or, with a beside path, of the entity its own version binds at
        the smallest key under `{beside}{entity_hex}/`."""
        order = kb.keep_both_order
        beside = kb.keep_both_order_beside
        if not beside:
            return _uint_field(self.cs, ent, order)
        entity_hex = _floor_hex(self.cs, ent)
        if entity_hex is None:
            return None
        under = f"{beside}{entity_hex}/"
        keys = [k for k in self.bindings(self.root(v)) if k.startswith(under)]
        if not keys:
            return None
        return _uint_field(self.cs, self.bindings(self.root(v))[min(keys)], order)

    def open_state(
        self, q: str, frontier: list[bytes], edits: list[bytes], kb: Any, keep_both: bool,
    ) -> PfState:
        """An open conflict's state (§2.3): an edit shown while any edit is in
        the frontier, by `keep_both_order` where every edit has a rank and one
        is greatest, else the smallest content hash; under keep-both every
        other edit beside it; and the record."""
        ents = [e for e in self.distinct_ents(q, edits) if e is not None]
        shown = ents[0] if ents else None
        if ents and kb is not None and kb.keep_both_order:
            best: bytes | None = None
            best_rank = 0
            unique, ranked = False, True
            for v in edits:
                e = self.ent_at(v, q)
                assert e is not None
                r = self._rank(kb, e, v)
                if r is None:
                    ranked = False
                    break
                if best is None or r > best_rank:
                    best, best_rank, unique = e, r, True
                elif r == best_rank and e != best:
                    unique = False
            if ranked and unique:
                shown = best
        members = sorted(
            (FrontierMember(f, self.ent_at(f, q)) for f in frontier), key=lambda m: m.version,
        )
        st = PfState(bind=shown, record=ConflictRecord(q, tuple(members), shown))
        if keep_both:
            for e in ents:
                if e != shown:
                    st.copies[copy_name(q, e)] = e
        return st

    def field_merge_n(self, q: str, frontier: list[bytes]) -> tuple[str, dict, dict] | None:
        """§9.3's N-way field merge: ``(type, decided, conflicts)``, or
        ``None`` where it does not apply. One base write, and it and every
        write in the frontier one type with map `data`. For each key, the
        distinct states among the frontier that differ from the base's: none,
        the base's; one, it; more, a conflict."""
        bases = self.per_path_base(q, frontier)
        if len(bases) != 1:
            return None
        b = self.ent_at(bases[0], q)
        if b is None:
            return None
        base_ent = self.get(b)
        if not isinstance(base_ent.data, dict):
            return None
        maps: list[dict[str, Any]] = []
        for h in self.distinct_ents(q, frontier):
            if h is None:
                return None
            ent = self.get(h)
            if ent.type != base_ent.type or not isinstance(ent.data, dict):
                return None
            maps.append(ent.data)
        decided: dict[str, Any] = {}
        conflicts: dict[str, Any] = {}
        keys = set(base_ent.data)
        for m in maps:
            keys |= set(m)
        for key in keys:
            bstate = _field_state(base_ent.data, key)
            changed: list[tuple[Any, Any]] = []
            for m in maps:
                s = _field_state(m, key)
                if s == bstate or any(s == c for c, _ in changed):
                    continue
                changed.append((s, m.get(key)))
            if not changed:
                if key in base_ent.data:
                    decided[key] = base_ent.data[key]
            elif len(changed) == 1:
                if changed[0][0] is not _ABSENT:
                    decided[key] = changed[0][1]
            else:
                conflicts[key] = None
        return base_ent.type, decided, conflicts

    def decide(self, q: str, frontier: list[bytes], rule: Any) -> PfState:
        """The state at ``q`` from its frontier (§2.2, §9.3), under the rule
        record bound in the state (``None``: the default three-way).

        Over a shallow history, 4.2 §3.5's third case where the base walk
        could not be certified: the frontier descends from **one writing
        boundary that binds** ``q``, and the walk down from it found no write
        and reached no other boundary. That boundary's binding is then a base
        of one member. Where it leaves ``q`` open it is the state, since a base
        of several leaves it open too; where it resolves there is no answer."""
        try:
            return self._decide(q, frontier, rule)
        except _BaseAtBoundaryError as at:
            x = next(iter(at.reached)) if len(at.reached) == 1 and not at.found else None
            if x is None or self.is_derived(x) or not self.raw(self.root(x), q)[1]:
                raise _ShallowHistoryError(min(at.names)) from None
            names: set[bytes] = set()
            if not all(self._yes(f, x, names) for f in frontier):
                raise _ShallowHistoryError(min(names | {x})) from None
            self._base_at[q] = x
            try:
                st = self._decide(q, frontier, rule)
            finally:
                del self._base_at[q]
            if st.record is None:
                raise _ShallowHistoryError(x) from None
            return st

    def _decide(self, q: str, frontier: list[bytes], rule: Any) -> PfState:
        if not frontier:
            return PfState()
        distinct = {self.ent_at(f, q) for f in frontier}
        if len(distinct) == 1:
            (h,) = distinct
            return PfState(bind=h, delete=h is None)
        strategy, dr = "three-way", DELETION_RESOLUTION_DEFAULT
        if rule is not None:
            strategy = rule.strategy_for(q)
            dr = rule.deletion_for(q)
        edits = [f for f in frontier if self.ent_at(f, q) is not None]
        if None in distinct:
            if dr == "deletion-wins":
                return PfState(delete=True)
            if dr == "deterministic":
                low = _marker()
                for h in distinct:
                    if h is not None and self.content_key(h) < self.content_key(low):
                        low = h
                return PfState(delete=True) if is_deletion_marker(low) else PfState(bind=low)
            if dr == "three-way-fallthrough":
                return self.open_state(q, frontier, edits, rule, False)
            # preserve-on-conflict: decide on the edits.
            frontier = edits
            ents = self.distinct_ents(q, frontier)
            if len(ents) == 1:
                return PfState(bind=ents[0])
        if strategy == "three-way":
            plan = self.field_merge_n(q, frontier)
            if plan is not None and not plan[2]:
                return PfState(bind=self.cs.put(Entity(type=plan[0], data=plan[1])))
            return self.open_state(q, frontier, edits, rule, False)
        if strategy == "keep-both":
            st = self.open_state(q, frontier, edits, rule, True)
            plan = self.field_merge_n(q, frontier)
            if plan is not None:
                fields = rule.keep_both_fields if rule is not None else None
                named = any(fields is None or key in fields for key in plan[2])
                if not named:
                    data = dict(plan[1])
                    shown = self.get(st.bind) if st.bind is not None else None
                    if shown is not None and isinstance(shown.data, dict):
                        for key in plan[2]:
                            if key in shown.data:
                                data[key] = shown.data[key]
                        return PfState(bind=self.cs.put(Entity(type=plan[0], data=data)))
            return st
        # manual; lww, source-wins and target-wins have nothing to decide by.
        return self.open_state(q, frontier, edits, rule, False)

    def decide_at(self, p: str, cover: list[bytes], rule: Any) -> PfState:
        """The state at ``p`` over the cover, where the deciding members do
        not already agree (§15.1 read by reachability, §16.2): the deciding
        members are those that hold every write in ``p``'s frontier, or
        every member where none does. Where every deciding member binds one
        entity at ``p`` and none a record for it, the state is that binding;
        elsewhere the frontier is read."""
        if self._shallow:
            return self._decide_at_shallow(p, cover, rule)
        frontier = self.frontier_of(p, cover)
        if len(cover) < 2 or not frontier or is_display_path(p):
            return self.decide(p, frontier, rule)
        deciding = [m for m in cover if all(self.reaches(m, f) for f in frontier)] or list(cover)
        bind: bytes | None = None
        for i, m in enumerate(deciding):
            root = self.root(m)
            h, found = self.raw(root, p)
            if not found or self.at(root, CONFLICTS_DIR + p) is not None or (i > 0 and h != bind):
                return self.decide(p, frontier, rule)
            bind = h
        if bind is not None and is_deletion_marker(bind):
            return PfState(delete=True)
        return PfState(bind=bind)

    def read_rule(self, h: bytes | None) -> _RuleRecord | None:
        if h is None:
            return None
        ent = self.get(h)
        return _parse_rule_record(ent.data) if ent.type == MERGE_RULE_TYPE else None

    def rule_in(self, root: bytes) -> _RuleRecord | None:
        """The rule record a state gives — the ONE reader every merge reads
        it through (§2.3a, v4.1; arch A-19l-4, rust R-19f-1). **`.merge-rule`
        held open is no rule record, to every reader**: while the state binds
        a record at `.conflicts/.merge-rule`, the entity at `.merge-rule` is
        its display, and the default rule decides."""
        rec = self.at(root, CONFLICTS_DIR + MERGE_RULE_PATH)
        if rec is not None and not is_deletion_marker(rec):
            return None
        return self.read_rule(self.at(root, MERGE_RULE_PATH))

    def sync_merge(self, heads: list[bytes]) -> PfMerge:
        """§3 over ``heads``: the cover, and the state at every path where the
        cover's members differ or any of them records a conflict. The state
        is computed over the cover, never over the heads asked for: one
        cover, one version, so the peer that mints it and every peer that
        checks it compute from one input."""
        # A history with a boundary under these heads is walked as 4.2 §3.5
        # walks it; one with none, exactly as before (`reaches_boundary`).
        with self.over(heads):
            return self._sync_merge(heads)

    def _sync_merge(self, heads: list[bytes]) -> PfMerge:
        under: list[bytes] = []
        for h in heads:
            under.extend(self.writing_under(h))
        cover = self.maximal(under)
        roots = [self.root(c) for c in cover]
        bound = set(self.bindings(roots[0]))
        cand: set[str] = set()
        for r in roots[1:]:
            added, removed, changed = trie_diff(roots[0], r, self.cs)
            for k, _ in added:
                cand.add(k)
                bound.add(k)
            cand.update(k for k, _ in removed)
            cand.update(k for k, _, _ in changed)
        differ: set[str] = set()
        for k in cand:
            if k.startswith(CONFLICTS_DIR):
                differ.add(k[len(CONFLICTS_DIR):])
            else:
                differ.add(k)
                if (o := kept_copy_owner(k)) is not None:
                    differ.add(o)
        cand.update(k for k in bound if k.startswith(CONFLICTS_DIR))
        paths: set[str] = set()
        for k in cand:
            if k.startswith(CONFLICTS_DIR):
                paths.add(k[len(CONFLICTS_DIR):])
                continue
            paths.add(k)
            if (o := kept_copy_owner(k)) is not None:
                paths.add(o)
        # A kept copy some member binds, of a path decided here, is decided too.
        for k in bound:
            o = kept_copy_owner(k)
            if o is not None and o in paths:
                cand.add(k)
                paths.add(k)

        # §3.6 step 2: the rule is the state at `.merge-rule`, decided first
        # and under the default rule; open, it is no rule record, and the
        # default decides every other path (§2.3a). Its decision is ITS state
        # — never re-decided under the rule it yields, which would let that
        # rule's entry for `.merge-rule` bind a record other than the one the
        # rule was read from — and open, it is displayed like any path, with
        # its record at `.conflicts/.merge-rule` (arch A-19h-3, B-607).
        rule_state: PfState | None = None
        if MERGE_RULE_PATH in paths:
            rule_state = self.decide_at(MERGE_RULE_PATH, cover, None)
            rule = None if rule_state.record is not None else self.read_rule(rule_state.bind)
        else:
            rule = self.rule_in(roots[0])

        state: dict[str, bytes | None] = {}
        dele: dict[str, bool] = {}
        display: dict[str, bytes] = {}
        open_paths: list[str] = []
        for p in sorted(paths):
            st = rule_state if p == MERGE_RULE_PATH and rule_state is not None else self.decide_at(p, cover, rule)
            state[p] = st.bind
            dele[p] = st.delete
            if st.record is not None:
                display[CONFLICTS_DIR + p] = self.cs.put(st.record.to_entity())
                open_paths.append(p)
            display.update(st.copies)
        for k, v in display.items():
            # A display binds a copy only where the path's own state is
            # unbound and not a delete (§16.5 `PF-COPY-OVER-A-WRITE`).
            if k.startswith(CONFLICTS_DIR) or (state.get(k) is None and not dele.get(k)):
                state[k] = v
                dele[k] = False
        for k in cand:
            state.setdefault(k, None)
        # The root is a function of the state alone (§10.6, §11.5): the marker
        # where a delete decides, nothing where no write ever was or a display
        # ended, whatever any member binds there.
        root = roots[0]
        puts: list[tuple[str, bytes]] = []
        unbind: list[str] = []
        for k, v in state.items():
            if v is not None:
                puts.append((k, v))
            elif dele.get(k):
                puts.append((k, _marker()))
            else:
                unbind.append(k)
        root = _apply(self.cs, root, puts, unbind)
        return PfMerge(root=root, cover=cover, open=open_paths, differ=differ)

    # -- a shallow history (4.2 §3.4, §3.5 *At a shallow boundary*) --------
    #
    # A boundary is a held version whose parents are not all held (§3.3). It
    # stands for the history below it, of which a walk knows two things: every
    # version there is the boundary's ancestor, and where the boundary binds
    # `p` the writes to `p` at or below it are one write binding that, or
    # several. **A walk never asks whether a boundary writes `p`**, and a
    # descent test has three answers. The state at `p` is found in §3.5's three
    # cases only; elsewhere, and wherever a descent the state needs has no
    # answer, `_ShallowHistoryError` names a boundary and the merge answers `409
    # shallow_history`. So a shallow peer's state is a deep peer's or none.
    #
    # Entered only where a boundary lies under the heads (`reaches_boundary`):
    # a fully held history is walked by the code above, unchanged.

    def held(self, v: bytes) -> bool:
        got = self._held.get(v)
        if got is None:
            try:
                self.entry(v)
                got = True
            except _ShallowHistoryError:
                got = False
            self._held[v] = got
        return got

    def is_boundary(self, v: bytes) -> bool:
        """A held version whose parents are not all held (§3.3)."""
        return any(not self.held(p) for p in self.parents(v))

    def reaches_boundary(self, heads: Iterable[bytes]) -> bool:
        """Whether any version under ``heads`` is a boundary. A version whose
        generation a walk has computed had its whole history held then."""
        for v in heads:
            stack = [v]
            while stack:
                x = stack[-1]
                if x in self._clear:
                    stack.pop()
                    continue
                if self.cache is not None and x in self.cache.gens:
                    self._clear[x] = True
                    stack.pop()
                    continue
                if self.is_boundary(x):
                    self._clear[x] = False
                    stack.pop()
                    continue
                pending = [p for p in self.parents(x) if p not in self._clear]
                if pending:
                    stack.extend(pending)
                    continue
                stack.pop()
                self._clear[x] = all(self._clear[p] for p in self.parents(x))
            if not self._clear[v]:
                return True
        return False

    def _held_path(self, t: bytes, v: bytes) -> bool:
        """§3.4's ``held_path(t, v)``: ``v`` is ``t`` or its ancestor through
        held versions only."""
        key = (t, v)
        got = self._hp.get(key)
        if got is not None:
            return got
        got = False
        if self.held(t):
            seen: set[bytes] = set()
            stack = [t]
            while stack:
                x = stack.pop()
                if x == v:
                    got = True
                    break
                if x in seen:
                    continue
                seen.add(x)
                stack.extend(p for p in self.parents(x) if self.held(p))
        self._hp[key] = got
        return got

    def reach3(self, u: bytes, t: bytes) -> tuple[str, frozenset[bytes]]:
        """§3.4's ``descends(u, t)``: ``u`` is ``t`` or descends from it —
        ``YES``, ``NO`` or ``UNKNOWN``, never ``NO`` for unknown — and, with
        ``UNKNOWN``, the boundaries where a line ended with no answer. A line
        that reaches a boundary ``t`` descends from through held versions
        ends with *no*: ``t`` lies nowhere below it."""
        if u == t:
            return YES, frozenset()
        key = (u, t)
        got = self._r3.get(key)
        if got is not None:
            return got
        seen: set[bytes] = set()
        stack = [u]
        ends: set[bytes] = set()
        answer = NO
        while stack:
            v = stack.pop()
            if v in seen:
                continue
            seen.add(v)
            if v == t:
                answer = YES
                break
            parents = self.parents(v)
            held = [p for p in parents if self.held(p)]
            if len(held) < len(parents):
                if self._held_path(t, v):
                    continue
                ends.add(v)
            stack.extend(held)
        if answer is NO and ends:
            answer = UNKNOWN
        got = (answer, frozenset(ends) if answer is UNKNOWN else frozenset())
        self._r3[key] = got
        return got

    def _yes(self, u: bytes, t: bytes, names: set[bytes]) -> bool:
        """``reach3(u, t)`` is ``YES``; an unanswered one adds where its
        lines ended to ``names``."""
        answer, ends = self.reach3(u, t)
        names |= ends
        return answer is YES

    def maximal3(self, members: Iterable[bytes]) -> list[bytes]:
        """:meth:`maximal` over three-valued descent: a member is dropped only
        where another is found to descend from it, and one neither found nor
        ruled out is no answer."""
        uniq = sorted(set(members))
        out: list[bytes] = []
        names: set[bytes] = set()
        for v in uniq:
            pending: set[bytes] = set()
            if not any(o != v and self._yes(o, v, pending) for o in uniq):
                if pending:
                    names |= pending
                else:
                    out.append(v)
        if names:
            raise _ShallowHistoryError(min(names))
        return out

    @contextmanager
    def over(self, heads: Iterable[bytes]) -> Iterator[None]:
        """Walk the history under ``heads`` as 4.2 §3.5 walks it where a
        boundary lies under them, and as before where none does."""
        previous = self._shallow
        self._shallow = self.reaches_boundary(list(heads))
        try:
            yield
        finally:
            self._shallow = previous

    def _frontier_shallow(self, q: str, heads: list[bytes]) -> list[bytes]:
        """``q``'s frontier under ``heads`` where every boundary the walk
        reaches is superseded by a write it finds (§3.5's first case); else
        no answer, naming the boundary."""
        found, reached = self._walk_writes(q, heads, every=False)
        frontier = self.maximal3(found)
        for b in sorted(reached):
            pending: set[bytes] = set()
            if not any(self._yes(w, b, pending) for w in frontier):
                raise _ShallowHistoryError(min(pending | {b}))
        return frontier

    def _walk_writes(
        self, q: str, starts: Iterable[bytes], *, every: bool,
    ) -> tuple[set[bytes], set[bytes]]:
        """Walking down from ``starts``: the writes to ``q`` found (the first
        on each line, or with ``every`` all of them) and the boundaries
        reached. A boundary ends its line and is never asked whether it
        writes ``q``."""
        found: set[bytes] = set()
        reached: set[bytes] = set()
        seen: set[bytes] = set()
        stack = list(starts)
        while stack:
            x = stack.pop()
            if x in seen:
                continue
            seen.add(x)
            if self.is_boundary(x):
                reached.add(x)
                continue
            if q in self.write_set(x):
                found.add(x)
                if not every:
                    continue
            stack.extend(self.parents(x))
        return found, reached

    def _per_path_base_shallow(self, q: str, frontier: list[bytes]) -> list[bytes]:
        """The per-path base where the rule reads it: §3.5's first case asks
        that every boundary the walk down from the frontier reaches be
        superseded by a write common to the frontier. Otherwise
        :class:`_BaseAtBoundaryError`, for the third case to try."""
        common: set[bytes] | None = None
        reached: set[bytes] = set()
        found_any = False
        for f in frontier:
            found, r = self._walk_writes(q, self.parents(f), every=True)
            found_any = found_any or bool(found)
            reached |= r
            common = set(found) if common is None else common & found
        common = common or set()
        names: set[bytes] = set()
        for b in sorted(reached):
            pending: set[bytes] = set()
            if not any(self._yes(c, b, pending) for c in common):
                names |= {b} | pending
        if names:
            raise _BaseAtBoundaryError(frozenset(reached), found_any, frozenset(names))
        return self.maximal3(common)

    def _decide_at_shallow(self, p: str, cover: list[bytes], rule: Any) -> PfState:
        """:meth:`decide_at` over a history with a boundary under the cover
        (4.2 §3.5's three cases)."""
        found, reached = self._walk_writes(p, cover, every=False)
        frontier = self.maximal3(found)
        unsuperseded: list[bytes] = []
        names: set[bytes] = set()
        for b in sorted(reached):
            pending: set[bytes] = set()
            if not any(self._yes(w, b, pending) for w in frontier):
                unsuperseded.append(b)
                names |= pending
        if names:
            # A descent the state needs has no answer.
            raise _ShallowHistoryError(min(names | set(unsuperseded)))
        if unsuperseded:
            # The second case: every member descends from each boundary not
            # superseded and holds every write found; where every member
            # binds one entity at `p` and none a record, that binding.
            fail = set(unsuperseded)
            for b in unsuperseded:
                for m in cover:
                    if not self._yes(m, b, fail) or not all(self._yes(m, w, fail) for w in frontier):
                        raise _ShallowHistoryError(min(fail))
            bind: bytes | None = None
            for i, m in enumerate(cover):
                root = self.root(m)
                h, bound = self.raw(root, p)
                if not bound or self.at(root, CONFLICTS_DIR + p) is not None or (i > 0 and h != bind):
                    raise _ShallowHistoryError(min(unsuperseded))
                bind = h
            if bind is not None and is_deletion_marker(bind):
                return PfState(delete=True)
            return PfState(bind=bind)
        # The first case (and the third, through the base): every boundary
        # the frontier walk reached is superseded by a write it found.
        if len(cover) < 2 or not frontier or is_display_path(p):
            return self.decide(p, frontier, rule)
        names = set()
        deciding = [m for m in cover if all(self._yes(m, f, names) for f in frontier)]
        if names:
            raise _ShallowHistoryError(min(names))
        deciding = deciding or list(cover)
        bind = None
        for i, m in enumerate(deciding):
            root = self.root(m)
            h, bound = self.raw(root, p)
            if not bound or self.at(root, CONFLICTS_DIR + p) is not None or (i > 0 and h != bind):
                return self.decide(p, frontier, rule)
            bind = h
        if bind is not None and is_deletion_marker(bind):
            return PfState(delete=True)
        return PfState(bind=bind)

    # -- checks ------------------------------------------------------------

    def is_checked(self, v: bytes) -> bool:
        return self.cache is not None and v in self.cache.checked

    def mark_checked(self, *vs: bytes) -> None:
        if self.cache is not None:
            self.cache.checked.update(vs)

    def check_history(self, v: bytes) -> DerivedMismatch | None:
        """§9.2 and §12.3 over every version in ``v``'s history not yet
        checked, oldest first. A history not held leaves it unchecked, and is
        no refusal (§10.3); nothing is marked then."""
        todo: list[bytes] = []
        seen: set[bytes] = set()
        stack = [v]
        try:
            while stack:
                x = stack.pop()
                if x in seen or self.is_checked(x):
                    continue
                seen.add(x)
                self.entry(x)
                todo.append(x)
                stack.extend(self.parents(x))
            todo.sort(key=self.gen)
            for x in todo:
                data = self.entry(x)
                if "derived" in data and data["derived"] is not True:
                    # §16.5 `PF-DERIVED-FALSE`: a mark has one value.
                    return DerivedMismatch(x)
                bad = self.check_one(x) if self.is_derived(x) else self.check_records(x)
                if bad is not None:
                    return bad
        except _ShallowHistoryError:
            return None
        self.mark_checked(*todo)
        return None

    def check_one(self, v: bytes) -> DerivedMismatch | None:
        """§9.2's check of one derived version, with §10.4: its parents are
        its cover — two or more, sorted, none derived, none under another —
        and its root is their sync merge's."""
        parents = self.parents(v)
        if len(parents) < 2:
            return DerivedMismatch(v)
        for i, p in enumerate(parents):
            if i > 0 and not parents[i - 1] < p:
                return DerivedMismatch(v)
            if self.is_derived(p):
                return DerivedMismatch(v)
        if len(self.maximal(parents)) != len(parents):
            return DerivedMismatch(v)
        m = self.sync_merge(parents)
        if m.root == self.root(v):
            return None
        return DerivedMismatch(v, self._first_difference(m.root, self.root(v)))

    def _first_difference(self, a: bytes, b: bytes) -> str | None:
        try:
            added, removed, changed = trie_diff(a, b, self.cs)
        except IncompleteWalk:
            return None  # the claimed tree is not held: name the version alone
        diff = [k for k, _ in added] + [k for k, _ in removed] + [k for k, _, _ in changed]
        return min(diff, key=lambda k: k.encode()) if diff else None

    def check_records(self, v: bytes) -> DerivedMismatch | None:
        """§12.3's check of a writing version: under `.conflicts/` it binds
        exactly what its base state binds there, less the record of every
        unit it writes, for which it binds the marker (§15.2). A marker is
        compared as a binding."""
        if not self.parents(v):
            return None
        root = self.root(v)
        base = self.base_root(v)
        if base is None or base == root:
            return None
        ws = self.write_set(v)
        added, removed, changed = trie_diff(base, root, self.cs)
        cand = {k for k, _ in added} | {k for k, _ in removed} | {k for k, _, _ in changed}
        cand = {k for k in cand if k.startswith(CONFLICTS_DIR)}
        cand |= {k for k in ws if k.startswith(CONFLICTS_DIR)}
        bad: list[str] = []
        for k in cand:
            want = self.raw(base, k)
            if k in ws and self.at(base, k) is not None:
                want = (_marker(), True)
            if self.raw(root, k) != want:
                bad.append(k)
        if not bad:
            return None
        return DerivedMismatch(v, min(bad, key=lambda k: k.encode()))

    # -- what a merge decides beyond the sync merge -----------------------

    def is_resolution(self, v: bytes, p: str) -> bool:
        """§10.1: ``v`` writes ``p`` and its base state records a conflict
        there. Read from the history, so it needs no field."""
        return p in self.write_set(v) and self.record(self.base_root(v), p) is not None

    def side(self, p: str, frontier: list[bytes], from_: bytes, not_: bytes) -> bytes | None:
        """The one entity the writes reachable from ``from_`` and not from
        ``not_`` bind at ``p`` (the marker for a delete); ``None`` where there
        is no such write or several entities among them (§16.4)."""
        ents: set[bytes] = set()
        for v in frontier:
            if self.reaches(not_, v) or not self.reaches(from_, v):
                continue
            e = self.ent_at(v, p)
            ents.add(e if e is not None else _marker())
        return next(iter(ents)) if len(ents) == 1 else None

    def asked_merge(
        self, m: PfMerge, local: bytes, remote: bytes, call: dict[str, Any],
    ) -> tuple[bytes | None, list[str]]:
        """:meth:`_asked_merge`, over the history under both heads as §3.5
        walks it."""
        with self.over([local, remote]):
            return self._asked_merge(m, local, remote, call)

    def _asked_merge(
        self, m: PfMerge, local: bytes, remote: bytes, call: dict[str, Any],
    ) -> tuple[bytes | None, list[str]]:
        """§5 as §16.4 states it: the caller's decision at each conflict the
        sync merge ``m`` leaves open. One writing version on the cover, or
        ``None`` where nothing was decided, and the paths still open."""
        if not m.open:
            return None, m.open
        base = self.rule_in(m.root)
        strategy = call.get("strategy")
        puts: list[tuple[str, bytes]] = []
        unbind: list[str] = []
        still: list[str] = []
        for p in m.open:
            frontier = self.frontier_of(p, m.cover)
            pick: bytes | None = None
            if strategy == "source-wins":
                pick = self.side(p, frontier, remote, local)
            elif strategy == "target-wins":
                pick = self.side(p, frontier, local, remote)
            else:
                entry = base._match(p) if base is not None else None
                st = self.decide(p, frontier, _FixedRule(
                    strategy or (base.strategy_for(p) if base is not None else "three-way"),
                    call.get("deletion_resolution") or (entry.deletion_resolution if entry else None),
                    base, call.get("keep_both_fields"), call.get("keep_both_order"),
                    call.get("keep_both_order_beside"),
                ))
                if st.record is None:
                    pick = st.bind if st.bind is not None else (_marker() if st.delete else None)
            if pick is None:
                still.append(p)
                continue
            if (u := self.unit_of(m.root, p)) is not None:
                unbind.extend(c for c in u.members if c not in (p, CONFLICTS_DIR + p))
            puts += [(p, pick), (CONFLICTS_DIR + p, _marker())]
        if not puts:
            return None, still
        root = _apply(self.cs, m.root, puts, unbind)
        root = writer_records(self.cs, m.root, root)
        entry_ = Entity(type=VERSION_ENTRY_TYPE, data={
            "root": root, "parents": sorted_parents(list(m.cover)),
        })
        return self.cs.put(entry_), still

    async def own_resolutions(self, d: bytes, open_paths: list[str], own: OwnConfig) -> bytes | None:
        """:meth:`_own_resolutions`, over the history under ``d`` as §3.5
        walks it: a frontier or base a boundary leaves unanswered is `409`."""
        with self.over([d]):
            return await self._own_resolutions(d, open_paths, own)

    async def _own_resolutions(self, d: bytes, open_paths: list[str], own: OwnConfig) -> bytes | None:
        """A peer's own resolution of what the sync merge ``d`` left open
        (§9.3): one version on top of ``d``, a write. Only where no frontier
        member is a resolution (§10.1). A handler is handed only two
        entities, both edits, with at most one base, `local` the lower
        content hash (§10.2: entities, not writes). A built-in entry decides
        as the rule record would with it in, and a delete in the frontier is
        the peer's own `deletion_resolution`'s, never a handler's (§11.5).
        A resolved unit's kept copies are unbound (§11.3, §19.3)."""
        d_root = self.root(d)
        rule = self.rule_in(d_root)
        puts: list[tuple[str, bytes]] = []
        unbind: list[str] = []
        for p in open_paths:
            frontier = self.frontier(p, d)
            if any(self.is_resolution(f, p) for f in frontier):
                continue
            ents, has_delete = self.own_entities(p, frontier)
            configured = own.entry(p, self.types_of(ents))
            strategy, handler_path = configured if configured is not None else (None, None)
            deletion = own.deletion(p) if has_delete else None
            h: bytes | None
            if strategy == MERGE_STRATEGY_HANDLER and deletion is None:
                if has_delete or len(ents) != 2 or not handler_path:
                    continue
                bases = self.per_path_base(p, frontier)
                if len(bases) > 1:
                    continue
                b = self.ent_at(bases[0], p) if bases else None
                h = await own.resolve(p, handler_path, b, ents[0], ents[1])
            elif strategy is None and deletion is None:
                continue
            else:
                entry = rule._match(p) if rule is not None else None
                st = self.decide(p, frontier, _FixedRule(
                    strategy if strategy not in (None, MERGE_STRATEGY_HANDLER)
                    else (rule.strategy_for(p) if rule is not None else "three-way"),
                    deletion or (entry.deletion_resolution if entry else None),
                    rule, None, None, None,
                ))
                if st.record is not None:
                    continue
                h = st.bind if st.bind is not None else (_marker() if st.delete else None)
            if h is None:
                continue
            puts += [(p, h), (CONFLICTS_DIR + p, _marker())]
            if (u := self.unit_of(d_root, p)) is not None:
                unbind.extend(c for c in u.members if c not in (p, CONFLICTS_DIR + p))
        if not puts:
            return None
        root = _apply(self.cs, d_root, puts, unbind)
        root = writer_records(self.cs, d_root, root)
        return self.cs.put(Entity(type=VERSION_ENTRY_TYPE, data={"root": root, "parents": [d]}))

    def own_entities(self, p: str, frontier: list[bytes]) -> tuple[list[bytes], bool]:
        """The distinct edits ``frontier``'s writes bind at ``p``, in content
        order, and whether it holds a delete. Two writes of one entity are
        one value (§2.2; rust R-18j-1)."""
        ents: list[bytes] = []
        has_delete = False
        for f in frontier:
            e = self.ent_at(f, p)
            if e is None:
                has_delete = True
            elif e not in ents:
                ents.append(e)
        return sorted(ents, key=self.content_key), has_delete

    def types_of(self, ents: list[bytes]) -> list[str]:
        """The types of the held entities in ``ents``, in order, each once:
        what §5.1 step 1 reads."""
        out: list[str] = []
        for e in ents:
            ent = self.cs.get(e)
            if ent is not None and ent.type not in out:
                out.append(ent.type)
        return out

    def open_at(self, v: bytes) -> list[str]:
        """The paths whose conflict ``v``'s tree records open."""
        return sorted(
            k[len(CONFLICTS_DIR):] for k, h in self.bindings(self.root(v)).items()
            if k.startswith(CONFLICTS_DIR) and not is_deletion_marker(h)
        )


# =============================================================================
# Writers
# =============================================================================


def _apply(cs: Any, root: bytes, puts: list[tuple[str, bytes]], unbind: list[str]) -> bytes:
    """``root`` with ``puts`` bound and ``unbind`` removed. The marker is
    stored where a binding names it: a trie that binds an entity this peer
    does not hold cannot be served or walked."""
    if any(is_deletion_marker(h) for _, h in puts):
        cs.put(deletion_marker_entity())
    for k, h in sorted(puts):
        root = trie_put(root, k, h, cs)
    for k in sorted(unbind):
        root = trie_remove(root, k, cs)
    return root


def writer_records(cs: Any, parent_root: bytes | None, root: bytes) -> bytes:
    """A one-parent writing version's records (§12.3, §15.2): its base
    state's, since a record is computed and nothing present under
    `.conflicts/` is a write, less the record of each unit it writes, for
    which it binds the marker. A record the live tree held where the parent
    binds none, or other bytes, is a display left behind and is in no
    version: unbound, or the parent's again — never dropped, which would be
    the accept §11.2 reads. A marker the parent binds there is carried."""
    if parent_root is None or parent_root == root:
        return root
    added, removed, changed = trie_diff(parent_root, root, cs)
    w = PfWalk(cs)
    units: dict[str, PfUnit] = {}
    for k in [k for k, _ in added] + [k for k, _ in removed] + [k for k, _, _ in changed]:
        if (u := w.unit_of(parent_root, k)) is not None:
            units[u.path] = u
    written = {
        CONFLICTS_DIR + p for p, u in units.items()
        if any(w.writes_at(root, parent_root, m) for m in u.members)
    }
    puts: list[tuple[str, bytes]] = []
    unbind = [k for k, _ in added if k.startswith(CONFLICTS_DIR)]
    for k, base_h, target_h in changed:
        if not k.startswith(CONFLICTS_DIR) or is_deletion_marker(target_h) or k in written:
            continue
        puts.append((k, base_h))
    for k in written:
        h, found = w.raw(root, k)
        if not (found and is_deletion_marker(h)):
            puts.append((k, _marker()))
    puts += [(k, h) for k, h in removed if k.startswith(CONFLICTS_DIR) and is_deletion_marker(h)]
    return _apply(cs, root, puts, unbind)


#: The only per-call values a pick admits (DRAFT 10 §18.3).
PICK_STRATEGIES = ("source-wins", "target-wins")


def pick_root(
    cs: Any, base: bytes, theirs: bytes, local: bytes | None, strategy: str | None,
) -> tuple[bytes | None, list[str], int]:
    """A pick's version root over the local head's root ``local`` (DRAFT 10
    §18.3, DRAFT 11 §19): the change from ``base`` to ``theirs`` applied —
    for `cherry-pick` the picked version's parent and the picked version, for
    `revert` the reverse. Returns ``(root, undecided, written)``.

    The pick writes ``q`` where what it would bind differs from what the head
    binds, the marker included. Such a path needs the caller's decision where
    the head binds other than ``base`` does, or holds an open conflict there —
    judged by value, not by a walk of history (§19.1). `source-wins` binds
    what the pick applies and closes the unit: its record and its unedited
    kept copies end, as `resolve` ends them (§19.3). `target-wins` leaves the
    head's binding, and an open conflict stays open. With no strategy every
    such path is returned and ``root`` is ``None``: the pick writes nothing.
    Where nothing is written, ``written`` is 0 and ``root`` is ``local``: the
    caller mints no version (§19.5).

    A pick computes no conflict: it binds no record and writes no kept copy.
    The version's records are its parent's less those of the units it writes
    (:func:`writer_records`). It does not apply a record, or a live kept copy
    of a unit open in ``base`` or ``theirs``; every other path, whatever its
    name, is a file and is applied (§19.2)."""
    w = PfWalk(cs)
    added, removed, diff = trie_diff(base, theirs, cs)
    changed = {k for k, _ in added} | {k for k, _ in removed} | {k for k, _, _ in diff}
    writes: dict[str, bytes | None] = {}
    undecided: list[str] = []
    for q in sorted(changed):
        if q.startswith(CONFLICTS_DIR) or w.is_unit_copy(base, q) or w.is_unit_copy(theirs, q):
            continue
        b, t = w.at(base, q), w.at(theirs, q)
        if b == t:
            continue  # a marker against an absence: no change
        lh = w.at(local, q)
        if lh == t:
            continue  # the head already binds it: nothing to write
        if lh != b or w.record(local, q) is not None:
            if strategy == "source-wins":
                writes[q] = t
            elif strategy != "target-wins":
                undecided.append(q)
            continue
        writes[q] = t
    if undecided:
        return None, undecided, 0
    # §19.3: a unit the pick writes in the head is closed, and its kept
    # copies end with it. ``unit_of`` names only copies that still bind the
    # entity their name was made from: an edited copy is a write and stands.
    unbind: set[str] = set()
    for q in writes:
        if (u := w.unit_of(local, q)) is not None and u.path == q and w.record(local, q) is not None:
            unbind.update(c for c in u.members if c not in (q, CONFLICTS_DIR + q))
    unbind -= writes.keys()
    puts: list[tuple[str, bytes]] = []
    for q, t in writes.items():
        if t is not None:
            puts.append((q, t))
        elif w.raw(local, q)[1]:
            puts.append((q, _marker()))
    if not puts:
        return local, [], 0
    if local is None:
        return build_trie(sorted(puts), cs), [], len(puts)
    return writer_records(cs, local, _apply(cs, local, puts, sorted(unbind))), [], len(puts)


def derived_mismatch_response(bad: DerivedMismatch) -> dict[str, Any]:
    """`409 derived_mismatch`, naming the version and, where one is known,
    the first path in byte order where the two roots differ (§9.2)."""
    msg = f"version {bad.version.hex()} does not recompute"
    named: dict[str, Any] = {"version": bad.version}
    if bad.path is not None:
        msg += f" at {bad.path}"
        named["path"] = bad.path
    return error_response(409, "derived_mismatch", msg, **named)
