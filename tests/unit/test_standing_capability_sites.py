"""Every ``execute_with_capability`` call site says what authority it spends.

Core §6.8 *Capability validity*. The local dispatcher checks a capability's
**scope** and nothing else, so a site that passes it a capability the handler
merely holds — not its own grant, not one ``verify_request`` verified on this
request — spends it unverified. That bit this repo twice, in two shapes:
continuation's stored ``dispatch_capability`` (T8), then compute's
``apply.capability`` and the SDK dispatcher override (go
``ROUTING-2026-11-14-d`` item 5). Both are now verified through
``entity_core.capability.standing.verify_standing_capability``.

This ledger is the enforcement point. **A new call site fails here until it is
added with the authority it spends**, and a removed one fails until its entry
goes — a ratchet in both directions, like the tier gates.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CALL = re.compile(r"await\s+[\w.]*execute_with_capability\(")

#: file (relative to ``packages/``) → (call count, the authority each spends)
LEDGER: dict[str, tuple[int, str]] = {
    "entity-core/src/entity_core/sdk/dispatcher.py": (
        1, "an override: verified by verify_standing_capability on a local "
           "target; a remote one by the outbound gate and the target",
    ),
    "entity-handlers/src/entity_handlers/compute.py": (
        1, "apply.capability: verified at the apply, or the caller_capability "
           "verify_request verified on this request (v3.9 E1 binding)",
    ),
    "entity-handlers/src/entity_handlers/continuation.py": (
        5, "three advances under the stored dispatch_capability, verified by "
           "_verify_stored_dispatch_capability; the on_error delivery under "
           "the same, verified the same way on a local sink (v1.33); resume "
           "under the resumer's presented capability (v1.27 §3.7, ruled to "
           "stay)",
    ),
    "entity-handlers/src/entity_handlers/revision.py": (
        1, "the merge-handler dispatch under the caller's capability (REVISION "
           "v3.11, ruled to stay)",
    ),
    "entity-handlers/src/entity_handlers/network.py": (
        2, "the handler's own grant (no capability_data): lifecycle "
           "subscribe/unsubscribe authored as the local identity",
    ),
    "entity-handlers/src/entity_handlers/conformance.py": (
        1, "the handler's own grant locally; the cap rides only as "
           "dispatch_capability_entity to a remote target, gated outbound",
    ),
}


def _measured() -> dict[str, int]:
    found: dict[str, int] = {}
    for path in (ROOT / "packages").rglob("*.py"):
        n = len(CALL.findall(path.read_text(encoding="utf-8")))
        if n:
            found[path.relative_to(ROOT / "packages").as_posix()] = n
    return found


def test_every_call_site_is_in_the_ledger_with_its_count() -> None:
    measured = _measured()
    expected = {f: n for f, (n, _) in LEDGER.items()}
    assert measured == expected, (
        "execute_with_capability call sites moved. A capability spent here is "
        "checked for scope alone, so say what authority each new site spends "
        "and, if it is one the handler holds, verify it with "
        "verify_standing_capability first (§6.8 Capability validity). "
        f"measured={measured} ledger={expected}"
    )


DELIVER = re.compile(r"\bdeliver_async\(")


def _call_text(src: str, start: int) -> str:
    """The argument text of the call whose ``(`` ends at ``start``."""
    depth, i = 1, start
    while depth and i < len(src):
        depth += {"(": 1, ")": -1}.get(src[i], 0)
        i += 1
    return src[start:i]


def test_every_handler_deliver_async_names_its_authority() -> None:
    """⛔ ``ctx.deliver_async`` with no ``delivery_capability`` falls back to
    the trigger's deliver token, else **the serving handler's own grant** —
    for ``system/continuation``, every inbox on this peer. Four `on_error`
    sites delivered that way (CONTINUATION 1.33's fix, py `1c223cf`): an
    installer named any local inbox as `on_error` and this peer wrote it.

    So a handler that delivers names the authority it spends, or does not
    call ``deliver_async`` at all (continuation's `on_error` dispatches under
    its `dispatch_capability` through ``execute_with_capability``)."""
    unnamed: list[str] = []
    for path in (ROOT / "packages" / "entity-handlers").rglob("*.py"):
        src = path.read_text(encoding="utf-8")
        for m in DELIVER.finditer(src):
            if src[: m.start()].rstrip().endswith("def"):
                continue
            if "delivery_capability=" not in _call_text(src, m.end()):
                line = src.count("\n", 0, m.start()) + 1
                unnamed.append(f"{path.relative_to(ROOT).as_posix()}:{line}")
    assert unnamed == [], (
        "deliver_async called without delivery_capability= — it would spend "
        f"the handler's own grant: {unnamed}"
    )
