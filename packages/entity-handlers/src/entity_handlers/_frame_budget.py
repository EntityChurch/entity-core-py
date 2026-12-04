"""The frame budget a responder builds a response under, and the one rule for
filling it.

`PROPOSAL-A-RESPONSE-THAT-STOPS-AT-THE-FRAME-BUDGET-DEFERS-THE-REST-AND-MISSING-STAYS-TERMINAL`
(DRAFT 3), K1 step 2. Two responders read it: `system/content` `get`
(`EXTENSION-CONTENT` §6.2) and `system/revision` `fetch-entities`
(`EXTENSION-REVISION` §4.4.7). They share it so the two cannot disagree about
what *fits* means.

- **D-1:** requested entities go in, in request order, while they fit. A servable
  hash that did not fit is `deferred`, never `missing`.
- **D-2 / D-5:** an entity that by itself exceeds the budget is `missing` **and**
  `too_large`, so a response always makes progress and a caller never asks for it
  again on this connection.

The budget is this peer's `MAX_MESSAGE_SIZE` less an envelope reserve. Core
`PROPOSAL-POST-0.8.3.38-C-…` (DRAFT 1, not for the tag) makes it the receiver's
declared `max_payload`; until then every connection here has the same one, and a
test lowers it by replacing :func:`response_budget`, which both responders call
through this module.
"""

from __future__ import annotations

from typing import Any

from entity_core.protocol.framing import MAX_MESSAGE_SIZE
from entity_core.utils.ecf import ecf_encode


def response_budget() -> int:
    """Bytes of entities a response may carry.

    The ~12% reserve covers the response's outer scaffold (root entity, map keys,
    signatures, transport framing), so the receiver's frame guard does not trip on
    the last entity.
    """
    return max(MAX_MESSAGE_SIZE - (MAX_MESSAGE_SIZE // 8), 64 * 1024)


def entity_size(entity_dict: dict[str, Any]) -> int:
    """The ECF-encoded length of an entity, which is what it occupies on the wire.

    An entity ECF cannot encode is counted as a whole frame, so it is never
    included (and so is `too_large`, not a frame overflow).
    """
    try:
        return len(ecf_encode(entity_dict))
    except Exception:  # noqa: BLE001
        return MAX_MESSAGE_SIZE


class BudgetFill:
    """One response's running budget, and the three lists D-1 adds a hash to.

    The caller resolves each requested hash to an entity (or not) and calls
    :meth:`offer`. ``found`` and ``missing`` are the caller's lists, so a hash it
    files under ``missing`` for its own reasons (not held, not admitted) keeps its
    place in request order.
    """

    def __init__(
        self,
        found: list[Any],
        missing: list[Any],
        included: dict[bytes, dict[str, Any]],
    ) -> None:
        self.budget = response_budget()
        self.used = 0
        self.found = found
        self.missing = missing
        self.included = included
        self.deferred: list[Any] = []
        self.too_large: list[Any] = []

    def offer(self, h: bytes, entity_dict: dict[str, Any]) -> bool:
        """File a servable requested hash. True when it was included."""
        size = entity_size(entity_dict)
        if size > self.budget:
            # D-5: held, servable, and too large for this connection by itself.
            # It is an answer about one entity, inside the 200, never a status.
            self.missing.append(h)
            self.too_large.append(h)
            return False
        if self.used + size > self.budget:
            # D-1: it would fit a fresh response. A later, smaller one may still
            # go in here, which D-1 allows.
            self.deferred.append(h)
            return False
        self.included[h] = entity_dict
        self.used += size
        self.found.append(h)
        return True

    def sidecars(self) -> dict[str, list[Any]]:
        """`deferred` and `too_large`, each only when non-empty (go writes both
        `omitempty`)."""
        out: dict[str, list[Any]] = {}
        if self.deferred:
            out["deferred"] = self.deferred
        if self.too_large:
            out["too_large"] = self.too_large
        return out
