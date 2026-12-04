"""*Held* — what `system/signature:keep` reads, and nothing else.

Core §6.2 under post-`0.8.3.30` C item 3c:

> *"**A target is held** while it is bound at a path in the peer's tree, or
> retained as an effect a specification declares (an extension's stored
> authority, a version a history extension retains, the peer's own grants and
> seed capability). Content in the content store for no declared reason is not
> held: when it is collected is the implementation's choice (§6.3), and `keep`
> never reads it. **`keep` reads nothing from its envelope's `included`:** a
> target or an identity carried only by the `keep` request is not held."*

.. rubric:: Why not content-store presence, which is the obvious answer

Collection is implementation-defined. So after a `delete`, a peer that has not
collected `T` would answer one `keep` `200` and a peer that has would answer
`404` — **two conformant peers scoring one request differently**, which is the
whole thing the rule exists to prevent (F184). The same test kills the
request's own `included` one step earlier: a peer that counted it would accept
what another refuses, and the target would become collectable the moment the
request ended.

So *held* is defined by what a request can see — a binding — or by what a
specification declares — a retention. Both are facts this peer can state.

.. rubric:: Every retention names the event that ends it

The extension companion's item 6 `[MUST]`: *"an extension that declares a
retention names the event that ends it — a retention with no end is a target
held forever, and so is every signature over it."* An effect is therefore
addressed by **what declared it**, not by what it holds:
:class:`Effect` is `(kind, path)`, and the end event calls
:meth:`Retentions.release` with the same effect.

⭐ **Two keepers, one signature.** *"A link two effects retain stays held until
both end"* (companion §4). A COMPUTE install and a SUBSCRIPTION subscribe that
rely on the same delegated link both retain it; removing the installation must
leave the subscription's next delivery verifying. So a hash is held while
**any** effect retains it, and release is per effect rather than per hash.

⚠ **A re-install adds to its path's effect rather than releasing first**, so a
failed write never leaves a bound authority holding nothing.

.. rubric:: And the retention ends with the BINDING, not only with the operation

Companion DRAFT 9 item 6 `[MUST]`, which is the clause an end-event-only
implementation misses: *"a retention ends when its authority is no longer
bound — by its own operation, by a plain `tree:put` removal of the binding, or
by a replacement."* Paired with DRAFT 10 item 6: *"a target stays held while an
authority the extension still binds relies on it, so a rebinding that changes
only state (a frozen subgraph, a decremented `remaining_executions`) releases
nothing."*

⛔ **Read together, those two are a PRESENT-TENSE CONDITION, not an event**, and
that is what makes them implementable without chasing write paths. An
event-driven release has to fire on `:uninstall`, on a `tree:put` removal, on a
`tree:put` replacement and on every future path that unbinds an authority — and
this peer's `:uninstall` calls `entity_tree.remove` directly, bypassing `emit`
and therefore every hook. **Three of those four paths released nothing here, so
a retention outlived the authority it served and `keep` answered `200`
indefinitely.**

So a kind MAY register a predicate — *does the authority bound at this effect's
path still rely on this hash?* — and the retention is conditional on it at read
time. A kind with no predicate keeps the pure end-event behaviour, which is
correct for an effect whose declaring operation is the only thing that can end
it (a relay advertisement spanning one publish).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

__all__ = ["Effect", "Retentions", "ReliancePredicate"]

#: ``(effect, content_hash) -> bool`` — does the authority **currently bound**
#: at ``effect.path`` still rely on ``content_hash``? Registered per effect
#: kind by the declaring extension, which is the only party that knows what its
#: own authority relies on.
ReliancePredicate = Callable[["Effect", bytes], bool]


@dataclass(frozen=True)
class Effect:
    """What declared a retention — an extension's effect at one address.

    ``kind`` names the declaring specification's effect (``"continuation"``,
    ``"compute"``, ``"subscription"``, ``"inbox"``, ``"substitute"``,
    ``"registry-binding"``, ``"published-root"``, …) and ``path`` the binding
    the effect lives at. The pair is the handle the end event releases, which
    is why it is a value and not an opaque token: the uninstall knows its own
    path and must not have to carry a token from the install.
    """

    kind: str
    path: str

    def __str__(self) -> str:  # pragma: no cover — diagnostics only
        return f"{self.kind}@{self.path}"


class Retentions:
    """The peer's declared retentions — hash → the effects retaining it.

    Deliberately not a reference count. A count cannot tell a re-install from
    a second keeper, so a re-install that incremented and an uninstall that
    decremented would leave a live subscription's link collectable; and an
    effect releasing twice would under-count. The effect is the identity.
    """

    def __init__(self) -> None:
        self._by_hash: dict[bytes, set[Effect]] = {}
        self._reliance: dict[str, ReliancePredicate] = {}

    # --- Reliance predicates (companion DRAFT 9 item 6) ---

    def register_reliance(self, kind: str, predicate: ReliancePredicate) -> None:
        """Declare how to tell whether *kind*'s authority still relies on a
        hash. The declaring extension registers at install.

        Re-registering the same callable is a no-op; a different one replaces
        it, because an extension re-initialized on a fresh pathway legitimately
        installs a new closure over that pathway.
        """
        if kind:
            self._reliance[kind] = predicate

    def _effect_still_relies(self, effect: Effect, content_hash: bytes) -> bool:
        """Is *effect* still a reason to hold *content_hash*?

        ⚠ **No predicate means yes**, and that is deliberate rather than
        permissive: an effect whose kind registers nothing is one whose
        declaring operation is the only event that can end it, and that event
        calls :meth:`release`. Defaulting to *no* would make every such
        retention vanish on its first read.
        """
        predicate = self._reliance.get(effect.kind)
        if predicate is None:
            return True
        try:
            return bool(predicate(effect, content_hash))
        except Exception:  # noqa: BLE001
            # ⛔ **Fail HELD, not unheld.** A predicate that raises is a broken
            # reader, and answering *"not held"* would make `keep` refuse a
            # genuine target and, worse, make a stored authority's signature
            # collectable. The conservative direction here is to keep holding.
            return True

    def retain(self, content_hash: bytes, effect: Effect) -> None:
        """Retain *content_hash* under *effect*. Idempotent."""
        if not content_hash:
            return
        self._by_hash.setdefault(bytes(content_hash), set()).add(effect)

    def retain_all(self, hashes, effect: Effect) -> None:
        """Retain each of *hashes* under one effect — a chain's links, say."""
        for content_hash in hashes:
            if isinstance(content_hash, (bytes, bytearray)) and content_hash:
                self.retain(bytes(content_hash), effect)

    def reset(self, effect: Effect, hashes) -> None:
        """*effect* now retains exactly *hashes* — **a replacement, after the
        write that establishes it has succeeded.**

        Companion DRAFT 9 item 6: *"a retention ends … by a replacement"*, and
        *"the release follows the write, so a failed replacing write leaves the
        bound authority holding what it held."* So this is called **after** the
        new authority is bound and its own links retained: a re-install whose
        chain no longer contains a link drops that link, and *"a link the new
        chain also holds stays held."*

        ⚠ **Not the same call as :meth:`retain`, and the difference is the
        failure mode each protects against.** `retain` adds, which is what
        makes a failed write harmless — nothing is released speculatively.
        `reset` is the deliberate second step that drops what the new chain
        does not hold. An implementation with only `retain` grows forever; one
        that released first and retained after loses everything on a failed
        write.

        A hash another **effect** also retains is untouched: the two-keeper
        case is per effect, and this replaces only this effect's membership.
        """
        wanted = {
            bytes(h) for h in hashes
            if isinstance(h, (bytes, bytearray)) and h
        }
        empty: list[bytes] = []
        for content_hash, effects in self._by_hash.items():
            if content_hash in wanted:
                continue
            effects.discard(effect)
            if not effects:
                empty.append(content_hash)
        for content_hash in empty:
            del self._by_hash[content_hash]
        for content_hash in wanted:
            self.retain(content_hash, effect)

    def rename(self, old: Effect, new: Effect) -> None:
        """*new* now retains everything *old* did, and *old* retains nothing —
        **a binding that MOVED, not one that ended.**

        Core C DRAFT 10 item 3c: *"§6.9a.1's canonicalization counts too"* as
        an event that ends a retention — but go's reading of the same clause is
        the one to build, because it is the one that keeps the authority
        working: *"§6.9a.1 canonicalization moves the retention with the
        entry."*

        ⛔ **Without this the canonicalization is a silent revocation.** A
        policy entry configured under a Base58 peer-id is rewritten at the hex
        path on first match and the Base58 binding removed. The retention was
        recorded at the Base58 path, so an end condition read as *"is anything
        bound at this effect's path"* answers **no** — and the entry, which is
        still there and still relies on its configurer's chain, loses it. The
        authority did not end; its address changed.

        ⚠ **Not `release` then `retain`**: a rename must not have a window in
        which the hash is retained by nobody, because `is_retained` is read at
        `keep` time and a concurrent read in that window answers `404
        target_not_held` for a target that is held.
        """
        if old == new:
            return
        for effects in self._by_hash.values():
            if old in effects:
                effects.discard(old)
                effects.add(new)

    def release(self, effect: Effect) -> None:
        """The end event: *effect* retains nothing any more.

        Whatever was retained **only** by it becomes unheld; anything a second
        effect also retains stays held.
        """
        empty: list[bytes] = []
        for content_hash, effects in self._by_hash.items():
            effects.discard(effect)
            if not effects:
                empty.append(content_hash)
        for content_hash in empty:
            del self._by_hash[content_hash]

    def is_retained(self, content_hash: bytes) -> bool:
        """Is *content_hash* retained by at least one **live** effect?

        Live in DRAFT 9 item 6's sense: the authority the effect's kind binds
        at `effect.path` still relies on it. An effect recorded here whose
        authority is gone or replaced holds nothing — *"the binding, not the
        operation, ends the retention."*
        """
        target = bytes(content_hash)
        return any(
            self._effect_still_relies(effect, target)
            for effect in self._by_hash.get(target, ())
        )

    def effects_for(self, content_hash: bytes) -> frozenset[Effect]:
        """Which **live** effects retain this hash — for diagnostics and for
        tests that need to assert *which* keeper is left, not merely that one
        is.

        ⚠ Filtered the same way :meth:`is_retained` filters, so the two cannot
        disagree. A test asserting *"one keeper left"* against the unfiltered
        set would pass while `keep` answered `404`.
        """
        target = bytes(content_hash)
        return frozenset(
            effect for effect in self._by_hash.get(target, ())
            if self._effect_still_relies(effect, target)
        )

    def recorded_effects_for(self, content_hash: bytes) -> frozenset[Effect]:
        """Every effect recorded against this hash, live or not — for a test
        that needs to tell *"the record is gone"* from *"the record is there
        and its authority is not."*"""
        return frozenset(self._by_hash.get(bytes(content_hash), ()))

    def __len__(self) -> int:
        return len(self._by_hash)
