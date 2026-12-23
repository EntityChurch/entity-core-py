"""Every `system/revision/*` type the landed EXTENSION-REVISION declares, field
by field against the definition this peer publishes.

⛔ **Two drifted and no test saw it.** `fetch-params` still declared `since` as
one `system/hash` after 3.21 made it `array_of`, and had no `frontier` at all;
`pull-params` lagged the same way. The handler read both fields correctly, so
every behavior row passed while the type a peer reads from us, and its hash,
said otherwise. Found building FOLLOWING Am. 16 §28.2 (2026-12-17).

The comparison is a field's name, whether it is optional, whether it is an
array or a map, and the type it names. A spec field written across several lines is
compared by name and optionality only. A block that inherits another's fields
(*"every field of `X` except `f`"*) is expanded.

⛔ **This file reads a SIBLING repository and therefore skips at RUNTIME, never
at collection.** The canonical `make test` runs in a container that cannot see
the sibling tree, and a collection-time skip hides the row from the count
instead of reporting it as unmeasured.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest

from entity_core.types.definitions import get_all_type_entities

_SPEC = (
    Path(__file__).resolve().parents[2].parent
    / "entity-system-architecture"
    / "specs"
    / "extensions"
    / "EXTENSION-REVISION.md"
)

_BLOCK = re.compile(r"^(system/revision/[a-z0-9/-]+) := \{$")
_FIELD = re.compile(r"^\s+([a-z_][a-z0-9_]*):\s+(\{.*)$")
_INHERIT = re.compile(r"every field of (system/revision/[a-z0-9/-]+).*?(?:except `([a-z_]+)`)?,")
_REQUIRED = re.compile(r"`([a-z_]+)` is required")

#: (kind, type named, optional): kind is ``scalar``, ``array_of`` or
#: ``map_of``; ``None`` for kind and type where the spec writes the field
#: across lines.
Shape = tuple[str | None, str | None, bool]


#: Names a spec block uses for a shape that is no type of its own, and what
#: a peer publishes for it. `FrontierWrite` is *"a CBOR map inside the
#: record's data, not an entity type"* (REVISION 4.0 §2.2).
_INLINE = {"FrontierWrite": "primitive/any"}


def _spec_shape(text: str) -> Shape:
    if text.count("{") != text.count("}"):
        return (None, None, "optional: true" in text)
    ref = re.search(r'"([^"]+)"', text)
    if ref and ref.group(1) in _INLINE:
        kind = next((k for k in ("array_of", "map_of") if text.startswith("{" + k)), "scalar")
        return (kind, _INLINE[ref.group(1)], "optional: true" in text)
    kind = next((k for k in ("array_of", "map_of") if text.startswith("{" + k)), "scalar")
    return (kind, ref.group(1) if ref else None, "optional: true" in text)


def _spec_types() -> dict[str, dict[str, Shape]]:
    if not _SPEC.is_file():
        pytest.skip(
            f"the landed EXTENSION-REVISION is not on this host ({_SPEC}); "
            f"the census is UNMEASURED, not passing",
        )
    types: dict[str, dict[str, Shape]] = {}
    inherits: dict[str, tuple[str, str | None]] = {}
    required: dict[str, list[str]] = {}
    name: str | None = None
    for line in _SPEC.read_text().splitlines():
        if name is None:
            if m := _BLOCK.match(line):
                name = m.group(1)
                types.setdefault(name, {})
            continue
        if line.startswith("}"):
            name = None
            continue
        if line.startswith("    ") and line.strip().startswith(";"):
            if m := _INHERIT.search(line):
                inherits[name] = (m.group(1), m.group(2))
            required.setdefault(name, []).extend(_REQUIRED.findall(line))
            continue
        if line.startswith("    ") and not line.startswith("     ") and (m := _FIELD.match(line)):
            types[name][m.group(1)] = _spec_shape(m.group(2).split(";")[0].strip())
    for child, (parent, excepted) in inherits.items():
        inherited = {k: v for k, v in types[parent].items() if k != excepted}
        types[child] = {**inherited, **types[child]}
        for f in required.get(child, []):
            kind, ref, _ = types[child][f]
            types[child][f] = (kind, ref, False)
    return types


def _our_shape(field: dict[str, Any]) -> Shape:
    optional = bool(field.get("optional", False))
    for kind in ("array_of", "map_of"):
        if kind in field:
            inner = field[kind]
            return (kind, inner.get("type_ref") if isinstance(inner, dict) else inner, optional)
    return ("scalar", field.get("type_ref"), optional)


def _ours() -> dict[str, dict[str, Shape]]:
    return {
        e.data["name"]: {k: _our_shape(v) for k, v in (e.data.get("fields") or {}).items()}
        for e in get_all_type_entities()
        if e.data.get("name", "").startswith("system/revision/")
    }


#: Differences measured 2026-12-17 and NOT yet traced, each to be decided as
#: ours (fix the definition) or the spec's (a CDDL block the body has moved
#: past: route it). A ratchet in both directions: a new difference fails, and
#: so does an entry that no longer differs. Retired by the revision type
#: audit, which traces each to the body text before moving a type hash.
_LEDGER = frozenset({
    "system/revision/checkout-result.head: missing",
    "system/revision/checkout-result.target_version: missing",
    "system/revision/checkout-result.cascade_warnings: not in the spec",
    "system/revision/checkout-result.version: not in the spec",
    "system/revision/cherry-pick-result.conflicts: missing",
    "system/revision/cherry-pick-result.cascade_warnings: not in the spec",
    "system/revision/cherry-pick-result.version: spec ('scalar', 'system/hash', True), "
    "ours ('scalar', 'system/hash', False)",
    "system/revision/commit-params.message: missing",
    "system/revision/config.checkout_under_auto_version: not in the spec",
    "system/revision/config-params.prefix: missing",
    "system/revision/fetch-diff-params.base: spec ('scalar', 'system/hash', False), "
    "ours ('scalar', 'system/hash', True)",
    "system/revision/fetch-entities-result.deferred: not in the spec",
    "system/revision/fetch-entities-result.too_large: not in the spec",
    "system/revision/fetch-entities-result.missing: spec ('array_of', 'system/hash', True), "
    "ours ('array_of', 'system/hash', False)",
    "system/revision/fetch-result.versions: spec ('array_of', 'system/hash', True), "
    "ours ('array_of', 'system/hash', False)",
    "system/revision/log-result.has_more: spec ('scalar', 'primitive/bool', False), "
    "ours ('scalar', 'primitive/bool', True)",
    "system/revision/merge-config.pattern: spec ('scalar', 'system/tree/path', False), "
    "ours ('scalar', 'system/tree/path', True)",
    "system/revision/merge-config.strategy: spec ('scalar', 'primitive/string', False), "
    "ours ('scalar', 'primitive/string', True)",
    "system/revision/merge-result.deleted_count: missing",
    "system/revision/merge-result.merged_count: missing",
    "system/revision/merge-result.dry_run: not in the spec",
    "system/revision/merge-result.prefix: not in the spec",
    "system/revision/merge-rule: not published",
    "system/revision/push-params.versions: missing",
    "system/revision/push-params.force: not in the spec",
    "system/revision/push-result.message: missing",
    "system/revision/push-result.versions: missing",
    "system/revision/push-result.prefix: not in the spec",
    "system/revision/push-result.pushed: not in the spec",
    "system/revision/push-result.remote: not in the spec",
    "system/revision/revert-result.conflicts: missing",
    "system/revision/revert-result.cascade_warnings: not in the spec",
    "system/revision/revert-result.version: spec ('scalar', 'system/hash', True), "
    "ours ('scalar', 'system/hash', False)",
    "system/revision/status.keep_both_paths: not in the spec",
})


def test_the_census_reads_every_block() -> None:
    """A parser that silently stopped matching would make the row below vacuous."""
    spec = _spec_types()
    assert len(spec) >= 40, sorted(spec)
    assert all(spec[n] for n in ("system/revision/entry", "system/revision/fetch-params",
                                 "system/revision/pull-params"))
    assert "frontier" not in spec["system/revision/pull-params"]
    assert "since" in spec["system/revision/pull-params"]


def test_every_spec_type_is_published_as_the_spec_declares_it() -> None:
    spec, ours = _spec_types(), _ours()
    drift: list[str] = []
    for name, fields in sorted(spec.items()):
        if name not in ours:
            drift.append(f"{name}: not published")
            continue
        mine = ours[name]
        for f in sorted(fields.keys() - mine.keys()):
            drift.append(f"{name}.{f}: missing")
        for f in sorted(mine.keys() - fields.keys()):
            drift.append(f"{name}.{f}: not in the spec")
        for f in sorted(fields.keys() & mine.keys()):
            want, got = fields[f], mine[f]
            if want[0] is None:
                want, got = (None, None, want[2]), (None, None, got[2])
            if want != got:
                drift.append(f"{name}.{f}: spec {want}, ours {got}")
    assert not set(drift) - _LEDGER, "new drift:\n" + "\n".join(sorted(set(drift) - _LEDGER))
    assert not _LEDGER - set(drift), "fixed, drop from the ledger:\n" + "\n".join(sorted(_LEDGER - set(drift)))
