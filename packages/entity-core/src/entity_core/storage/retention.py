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
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["Effect", "Retentions"]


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
        return bool(self._by_hash.get(bytes(content_hash)))

    def effects_for(self, content_hash: bytes) -> frozenset[Effect]:
        """Which effects retain this hash — for diagnostics and for tests
        that need to assert *which* keeper is left, not merely that one is."""
        return frozenset(self._by_hash.get(bytes(content_hash), ()))

    def __len__(self) -> int:
        return len(self._by_hash)
