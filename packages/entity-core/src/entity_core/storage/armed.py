"""*Armed* — which stored records may wield the authority they name.

`PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ`
Am. 7 §20.1 `[MUST]`: *"only a record that the validating operation itself
wrote arms anything, and the handler can tell such a record by something a tree
`put` cannot produce."* A record that names authority stored for someone other
than its writer (a retained `dispatch_capability`, an installation grant, an
`applying` version, `minted_under`) beside a parameter that authority does not
check is the class: a `put`-holder who plants one spends another principal's
authority on a parameter of the planter's choosing.

.. rubric:: The proof

The validating operation records the record's **generation** when it writes it:
a digest of the record's type and data with the members its own life mutates
removed (a continuation's `remaining_executions`, a join's round state). A
reader arms only a record whose generation is recorded at that path for that
kind. The proof covers the path and the content together, because some free
parameters are in the path. **No record arms by an absent field**: a record the
validating operation never wrote has no generation here, whatever it says.

Am. 9 §22.1: code that writes such a record from its own code (NETWORK's
`maintain-peer` graph) is that record's validating operation for that write,
and records the same generation.

.. rubric:: Why in memory

This peer's stores are in memory, so a generation needs to outlive nothing the
record does not. go keeps the same proof in its durable retention store
(`store.RetainsUnder(…, BoundEffect(path, ContinuationAuthority(record)))`).

The end event calls :meth:`ArmedRecords.disarm` (abandon, exhaustion). A record
replaced by a tree `put` has a different generation and so arms nothing without
one; re-binding the identical record after its end arms nothing either, because
the end removed the generation.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from entity_core.utils.ecf import compute_ecf_hash

__all__ = ["ArmedRecords", "record_generation"]


def record_generation(
    entity_type: str, data: Any, mutable: Iterable[str] = (),
) -> bytes:
    """The digest a validating operation records for a record it wrote.

    ``mutable`` names the members the record's own life rewrites, which the
    proof does not cover. Anything else in ``data`` is covered, so a record that
    differs from the one written in any other member has another generation.
    """
    body = data
    drop = frozenset(mutable)
    if drop and isinstance(data, dict):
        body = {k: v for k, v in data.items() if k not in drop}
    return compute_ecf_hash({"type": entity_type, "data": body})


class ArmedRecords:
    """``(kind, absolute path) -> generation`` — one per path, per kind.

    One generation per path because one record is bound at a path: a
    validating operation writing over a bound record replaces its generation.
    """

    def __init__(self) -> None:
        self._by_path: dict[tuple[str, str], bytes] = {}

    def arm(self, kind: str, path: str, generation: bytes) -> None:
        """The validating operation wrote the record with this generation."""
        self._by_path[(kind, path)] = bytes(generation)

    def disarm(self, kind: str, path: str) -> None:
        """The record's end event: nothing at this path arms any more."""
        self._by_path.pop((kind, path), None)

    def is_armed(self, kind: str, path: str, generation: bytes) -> bool:
        """Did the validating operation write a record of this generation here?"""
        held = self._by_path.get((kind, path))
        return held is not None and held == bytes(generation)

    def __len__(self) -> int:
        return len(self._by_path)
