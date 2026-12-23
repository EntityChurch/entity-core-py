"""The never-armed rule for continuation records, shared by every writer.

binding-admits Am. 7 §20.1 and Am. 9 §22.1–§22.2 (CONTINUATION-PLANT-1,
NETWORK-OWN-RECORD-1): an advance dispatches a continuation's target,
operation and params under its `dispatch_capability`, and mints its
`deliver_to` token. A continuation bound by tree `put` over an installed one,
naming the capability this peer retains for it beside a target of the writer's
choosing, would spend that capability on the writer's choice. So only a record
its validating operation wrote arms: `install`, or NETWORK's `maintain-peer`
writing its own graph (§22.1). See :mod:`entity_core.storage.armed`.
"""

from __future__ import annotations

from typing import Any

from entity_core.storage.armed import record_generation

__all__ = [
    "arm_continuation",
    "continuation_is_armed",
    "disarm_continuation",
]

_KIND = "continuation"

#: The members a continuation's own life rewrites, per type: the forward
#: decrement, and a join's accumulation and round. The proof covers the rest.
_MUTABLE: dict[str, tuple[str, ...]] = {
    "system/continuation": ("remaining_executions",),
    "system/continuation/join": (
        "remaining_executions", "received", "round_id", "round_started_at_ms",
    ),
}


def _generation(entity_type: str, data: Any) -> bytes | None:
    mutable = _MUTABLE.get(entity_type)
    if mutable is None:
        return None
    return record_generation(entity_type, data, mutable)


def arm_continuation(pathway, full_uri: str, entity) -> None:
    """The validating operation bound ``entity`` at ``full_uri`` (absolute)."""
    generation = _generation(entity.type, entity.data)
    if generation is not None:
        pathway.armed_records.arm(_KIND, full_uri, generation)


def continuation_is_armed(pathway, full_uri: str, entity) -> bool:
    """Is the record bound at ``full_uri`` one its validating operation wrote?"""
    generation = _generation(entity.type, entity.data)
    return generation is not None and pathway.armed_records.is_armed(
        _KIND, full_uri, generation,
    )


def disarm_continuation(pathway, full_uri: str) -> None:
    """The continuation's end: abandon, exhaustion."""
    pathway.armed_records.disarm(_KIND, full_uri)
