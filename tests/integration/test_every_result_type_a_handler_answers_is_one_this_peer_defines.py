"""Every `*-result` type named in handler source is one this peer publishes.

`ENTITY-CORE-PROTOCOL` §3.3: a handler's `result` is an entity of the
operation's declared `output_type`, and §3.7's convention names an extension's
own output types `{handler-path}/{op-name}-result`, installed at
`system/type/{name}`. An operation that declares no output type has no
`-result` type to answer with, and a peer that answers one anyway has invented
a type a typed caller cannot decode.

This was gated for CONTINUATION alone
(`test_continuation_answers_and_suspensions_are_typed_as_the_spec_types_them.py`,
after `advance-result`, `resume-result` and `abandon-result`). The same defect
stood in INBOX: `receive` answered `system/inbox/receive-result`, which INBOX
§3.1 does not declare (`receive: {input_type: "primitive/any"}`) and no spec
defines. One handler at a time is how the next one is found by a sibling's
gate instead of ours, so this scans every package.

The oracle is the type set this peer publishes (`get_all_type_entities`), the
transcription of the spec's types. ``LEDGER`` holds the names that are not in
it, each with its reason; it is exact in both directions — a new name fails,
and an entry no longer named fails — so it cannot grow into cover.
"""

from __future__ import annotations

import ast
import pathlib
import re

from entity_core.types.definitions import get_all_type_entities
from tests.source_index import source_nodes

PACKAGES = pathlib.Path(__file__).resolve().parents[2] / "packages"

#: A type name ending in ``-result``: at least two segments, lowercase.
_RESULT_TYPE = re.compile(r"^[a-z][a-z0-9-]*(?:/[a-z0-9-]+)+-result$")

#: Named in source and not published here, each for a stated reason.
LEDGER = {
    "system/compute/install-result":
        "EXTENSION-COMPUTE defines it; this peer answers it and does not publish "
        "the type (a publish gap, not an invented name)",
    "system/discovery/decision-result":
        "PROPOSAL-DISCOVERY-RECORDS-A-DECISION-THROUGH-ITS-OWN-OPERATION… defines "
        "it (a draft); not published here",
    "system/registry/renew-result":
        "no spec names it: EXTENSION-REGISTRY §6a.9 names the request types only "
        "— undefined, unfiled",
    "system/registry/revoke-result":
        "no spec names it: EXTENSION-REGISTRY §6a.9 names the request types only "
        "— undefined, unfiled",
}

#: Retired: answer types a spec never defined, held at zero.
RETIRED = frozenset({
    "system/inbox/receive-result",       # INBOX §3.1 declares no output type
    "system/continuation/advance-result",  # CONTINUATION §3.1: `install` alone
    "system/continuation/resume-result",
    "system/continuation/abandon-result",
})


def _named_result_types() -> dict[str, set[str]]:
    named: dict[str, set[str]] = {}
    for path in sorted(PACKAGES.glob("*/src/**/*.py")):
        rel = path.relative_to(PACKAGES).as_posix()
        for node in source_nodes(path):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and _RESULT_TYPE.match(node.value)
            ):
                named.setdefault(node.value, set()).add(rel)
    return named


def _published() -> set[str]:
    return {e.data["name"] for e in get_all_type_entities()}


class TestEveryResultTypeIsPublished:
    def test_no_result_type_is_named_outside_the_published_set_and_the_ledger(self) -> None:
        named = _named_result_types()
        stray = {
            name: sorted(sites) for name, sites in named.items()
            if name not in _published() and name not in LEDGER
        }
        assert not stray, (
            f"an answer type no spec defines, or one this peer does not publish: "
            f"{stray}. An operation with no declared output_type answers no "
            "`-result` type (core §3.3, §3.7)"
        )

    def test_every_ledger_entry_is_still_named_and_still_unpublished(self) -> None:
        named, published = _named_result_types(), _published()
        stale = sorted(n for n in LEDGER if n not in named or n in published)
        assert not stale, f"ledger entries that no longer describe the tree — drop them: {stale}"

    def test_the_retired_names_are_at_zero(self) -> None:
        named = _named_result_types()
        back = {n: sorted(named[n]) for n in RETIRED if n in named}
        assert not back, f"a retired, undefined answer type is named again: {back}"


class TestTheScanSeesWhatItClaims:
    def test_floor(self) -> None:
        """A scanner whose pattern stopped matching would pass every row above."""
        named = _named_result_types()
        assert len(named) >= 50, len(named)
        assert {"system/signature/keep-result", "system/handler/register-result"} <= set(named)
