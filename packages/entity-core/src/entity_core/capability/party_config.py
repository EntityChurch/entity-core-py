"""S-9's configuration tier is **wider than the core can enumerate** (rev 9).

> *"**Configuration** — this peer's own configuration names the key: a policy
> entry, a deny entry, a held group, or **any entry an extension keys by a
> party**, such as a role assignment."*

That last clause is a hole in any implementation that reads only the core's
own two indexes, and it is a **fail-open**: a key the configuration names has
authority here that outlives any chain, so its revocation must be permanent.
Put the revocation in the evictable cache instead and, on eviction, the key
gets its authority back.

go found it in its own build and routed it as **R9-9** — *"go's configuration
test did not read role assignments. A role-holding key whose revocation was
cached would get its role back on eviction."* Both seats answer it the same
way, with a registration seam, because the alternative is that `entity-core`
grows a list of every extension's paths and the tier boundary stops holding.

.. rubric:: Why a registry and not an import

`entity-core` is tier 0 and **may not import `entity-handlers`**
(`tests/unit/test_package_layering.py` gate 1, which counts function-local
imports precisely so that this shape cannot sneak in). ROLE's assignments
live in `entity-handlers`. So the dependency has to point the other way:
the extension **registers** a predicate, and the kernel calls what it was
given.

.. rubric:: The shape of a registration

A predicate answers *"does this peer's configuration name this party?"* from
**durable state only** — the entity tree and the content store, never a
request's view. A party-keyed entry is a configuration fact, and a question
about configuration answered through an overlay reads the request's own
request-scoped entities as configured (go's trap, which cost a run).

Registration is **idempotent by name**, because an extension installed on two
peers in one process registers twice and a list that grew each time would run
the same read N times per accepted revocation.
"""

from __future__ import annotations

from typing import Callable

from entity_core.storage.content_store import ContentStore
from entity_core.storage.entity_tree import EntityTree

__all__ = [
    "PartyConfigProbe",
    "configuration_names_party",
    "register_party_config",
    "registered_party_configs",
]

#: ``(entity_tree, content_store, party_hash) -> bool``, over durable state.
PartyConfigProbe = Callable[[EntityTree, ContentStore, bytes], bool]

_PROBES: dict[str, PartyConfigProbe] = {}


def register_party_config(name: str, probe: PartyConfigProbe) -> None:
    """Declare that ``name``'s configuration is keyed by a party (S-9).

    ``name`` is the extension's own label — ``"role.assignments"`` — and it
    is the idempotency key. Registering the same name twice replaces the
    probe rather than adding a second one.
    """
    if not name:
        raise ValueError("a party-config registration needs a name")
    _PROBES[name] = probe


def registered_party_configs() -> dict[str, PartyConfigProbe]:
    """The registrations, for a test that asserts an extension made one.

    ⭐ **This is the enforcement point for R9-9 at this seat.** The finding is
    not *"we forgot role assignments"* — it is that **nothing could tell**
    whether a party-keyed configuration had been declared. A test that walks
    the handler set and requires a registration for every index keyed by a
    party is what makes the next one visible, and a copy of this dict is what
    it reads.
    """
    return dict(_PROBES)


def configuration_names_party(
    entity_tree: EntityTree,
    content_store: ContentStore,
    party_hash: bytes,
    *,
    include_held_groups: bool = True,
) -> bool:
    """Does any **extension** configuration entry name ``party_hash``?

    The core's own two limbs — an exact-match policy entry and a deny entry —
    are :func:`~entity_core.capability.record_lifetime.policy_names_key` and a
    direct read, and they stay at the call site. This answers the rest: the
    held multi-granter groups, plus every registered probe.
    """
    if not party_hash:
        return False
    party = bytes(party_hash)

    if include_held_groups and _held_group_names(
        entity_tree, content_store, party,
    ):
        return True

    for probe in _PROBES.values():
        try:
            if probe(entity_tree, content_store, party):
                return True
        except Exception:  # noqa: BLE001 - a probe must never break retention
            # A broken probe must not make a revocation un-retainable: the
            # failure direction that matters is *"we did not keep it"*, and
            # that is the fail-open. Treated as "does not name it" and left
            # to the remaining probes, because one extension's bug is not a
            # reason to discard another extension's answer.
            continue
    return False


def _held_group_names(
    entity_tree: EntityTree, content_store: ContentStore, party: bytes,
) -> bool:
    """Is ``party`` a constituent of a multi-granter group this peer holds?

    A held group is the operator's binding (S-7), so a constituent named by
    one is named by the configuration — which is why a constituent's
    revocation is permanent and not cached.
    """
    from entity_core.capability.multi_granter import MULTI_GRANTERS_ROOT

    for path in entity_tree.list_prefix(MULTI_GRANTERS_ROOT + "/"):
        bound = entity_tree.get(path)
        if not isinstance(bound, (bytes, bytearray)) or not bound:
            continue
        group = content_store.get(bytes(bound))
        if group is None:
            continue
        signers = (group.data or {}).get("signers")
        if not isinstance(signers, list):
            continue
        for signer in signers:
            if isinstance(signer, (bytes, bytearray)) and bytes(signer) == party:
                return True
    return False
