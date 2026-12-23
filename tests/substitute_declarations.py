"""The `constraints` keys the substitute consult's grant entries are read under.

`EXTENSION-SUBSTITUTE` §8: the consult-cap is a grant on
``system/substitute/sources`` that MAY narrow by ``source_peer_id`` and
``substitute_types``, and core §5.6 makes those keys readable only where that
handler declares them. **A built py peer does not declare them there**, for two
reasons, each held strict-xfail in ``tests/unit/test_substitute_consult_declarations.py``:

1. py lists both keys on ``system/substitute/http``'s manifest, and stores no
   ``system/handler`` at ``system/substitute/sources``;
2. a declaration stored there is not read either: ``Peer._declared_constraint_keys``
   reads the declaration of the RUNNABLE body ``_resolve_handler`` returns, and
   for a manifest with no body that is the ``system/*`` wildcard's.

So the consult rows cannot run under the production resolver and still test the
narrowing they exist for. :func:`consult_declarations` is the declaration py
means to make — the keys its one manifest lists, at the consult's pattern, and
nothing at any other. When those xfail rows flip, replace it with a built peer's
``_declared_constraint_keys``.
"""

from __future__ import annotations

from entity_handlers.manifest import SUBSTITUTE_HTTP_HANDLER_MANIFEST
from entity_handlers.substitute.chain import SUBSTITUTE_SOURCES_HANDLER


def consult_declarations(handler_pattern: str) -> frozenset[str]:
    if handler_pattern == SUBSTITUTE_SOURCES_HANDLER:
        return frozenset(SUBSTITUTE_HTTP_HANDLER_MANIFEST.data["constraint_keys"])
    return frozenset()
