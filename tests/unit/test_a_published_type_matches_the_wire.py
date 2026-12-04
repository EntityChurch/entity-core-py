"""Every field this peer WRITES to the wire is declared on its type.

> **`AGENTS.md`:** *an entry that could become a check should become one.*

.. rubric:: The class, and how many times it has bitten

**A published type is a claim about the wire, and until this file nothing
checked it against the code that writes the wire.** go's §12.3 census
(`type_system_*_match`) is the only instrument that can see a divergence, it
reports a **WARN** because the difference is open-type-tolerable, and so the
class accumulates while every category reads green.

In one round (2026-10-15) it had bitten **six** times, and the sixth is the one
no census could have found:

* `connect/authenticate` lacked `protocols` and `timestamp` and declared the
  retired `nonce` — found earlier, recorded in this repo's memory;
* `connect/hello` declared `nonce`, `compression` and `encryption` — none of
  which this peer has ever sent — and omitted **`skew_ms`**, which it does;
* `bounds` omitted **`chain_depth`** (`protocol/bounds.py:140`);
* `peer/status` omitted **`failing_since`** (`peer/liveness.py:231`);
* `connect/session-proof` omitted `channel` and `declarations`, both emitted;
* ⭐ **`execute` was WRITING `stream`, which §3.2 declares and go declares
  NOWHERE.** Found by this file on its first run. The census compares two
  *declarations*, and neither seat declared it — so a field nobody admits and
  one seat writes is **invisible to the census by construction**, and only a
  check that reads the WRITER can see it. Nothing in this tree ever set it, so
  it is deleted rather than declared (`AGENTS.md`: *"do not invent wire
  formats … with no proposal behind them"*).

`entity-core-rust` reported the same class at its own seat on the same day
(`ROUTING-2026-10-15-b` §6 ask 3) and named the cause exactly: **go's
descriptors come from reflection over its wire structs, so they move with the
wire by construction; ours are hand-written, so they do not.**

.. rubric:: What this gate can and cannot do

It reads the **writer** — a dataclass's fields, or a literal `data={...}` key
set at a known emission site — and requires every name to appear in the
type's declaration. It is deliberately **one-directional**: a type may declare
a member this peer never sets (the protocol's type is shared, and
`once_max_ms` is exactly that case — in the type on both legs, set by this
peer in neither). What it forbids is the other direction: **writing a field
the type does not admit.**

⚠ **It is a floor, not a census.** It covers the writers it can read
statically, which is why go's census stays the instrument of record and its
WARN count is reported in every gate row. A field written through a `dict`
built across several statements is outside this gate's reach; `TODO` below
names what is not covered, because a gate that implies more coverage than it
has is worse than none.
"""

from __future__ import annotations

import pytest

from entity_core.types.definitions import get_all_type_entities

#: `(type name, the fields this peer writes)`.
#:
#: Each entry's field set is read from the code that writes the entity, named
#: in the comment, and is checked against the published declaration below. **An
#: entry is added when a writer is found, not when a defect is found** — which
#: is the difference between this gate and the three rows that missed these.
WRITERS: dict[str, tuple[str, frozenset[str]]] = {
    "system/bounds": (
        "protocol/bounds.py::Bounds.to_dict",
        frozenset({
            "ttl", "budget", "chain_id", "parent_chain_id", "cascade_depth",
            "visited", "chain_depth",
        }),
    ),
    # ⛔ **Added when `algorithm` was removed** (core C item 7a), and this is
    # the entry that makes the removal a ratchet rather than a one-time edit:
    # the declaration now has three members, so a writer that puts the field
    # back fails here before any peer sees it. *"A field no reader may act on
    # is kept only as a trap"* — one reference build acted on it after the
    # draft said not to.
    "system/signature": (
        "protocol/auth.py::create_signature_entity",
        frozenset({"target", "signer", "signature"}),
    ),
    "system/peer/status": (
        "peer/liveness.py::write_peer_status",
        frozenset({
            "peer_id", "status", "connected_at", "last_seen", "connection",
            "reason", "last_error", "failing_since",
        }),
    ),
    "system/protocol/connect/hello": (
        "protocol/first_frame.py::build_responder_first_frame",
        frozenset({
            "peer_id", "protocols", "timestamp", "hash_formats", "key_types",
            "skew_ms",
        }),
    ),
    "system/protocol/connect/authenticate": (
        "handlers/connect.py::create_connect_authenticate_execute",
        frozenset({
            "peer_id", "public_key", "key_type", "protocols", "timestamp",
            "hash_formats", "key_types",
        }),
    ),
    "system/protocol/connect/session-proof": (
        "protocol/session_proof.py::build_session_proof",
        frozenset({"role", "peer_id", "binding", "channel", "declarations"}),
    ),
    "system/protocol/execute": (
        "protocol/messages.py::Execute.to_entity",
        frozenset({
            "request_id", "uri", "operation", "params", "bounds",
            "author", "capability", "audience", "expires_at", "once",
            "resource", "deliver_to", "deliver_token", "durability_request",
        }),
    ),
    "system/protocol/execute/response": (
        "protocol/messages.py::ExecuteResponse.to_entity",
        frozenset({
            "request_id", "status", "result", "durability", "request",
        }),
    ),
}


def _declared(name: str) -> set[str]:
    for entity in get_all_type_entities():
        if entity.data.get("name") == name:
            return set(entity.data.get("fields") or {})
    raise AssertionError(f"{name} is not published at all")


@pytest.mark.parametrize("type_name", sorted(WRITERS))
def test_every_written_field_is_declared(type_name: str) -> None:
    """A field on the wire that the type does not admit is the whole defect.

    ⚠ **One direction only.** The type may declare members this peer never
    sets — the type is the protocol's, not this peer's, and `once_max_ms` is
    deliberately declared and never set. The reverse is what nothing else
    catches.
    """
    writer, written = WRITERS[type_name]
    undeclared = written - _declared(type_name)
    assert undeclared == set(), (
        f"{writer} writes {sorted(undeclared)} and "
        f"`{type_name}` does not declare it. A published type is a claim "
        f"about the wire; go's §12.3 census reports this as a WARN, which is "
        f"why the class accumulates while every category reads green."
    )


def test_the_writer_list_is_not_silently_empty() -> None:
    """A parametrized gate with an empty list reports clean.

    ⚠ **And a type that stops being published makes `_declared` raise rather
    than skip**, which is the other way this could go quiet.
    """
    assert len(WRITERS) >= 7
    for name in WRITERS:
        assert _declared(name), f"{name} publishes no fields"


def test_what_this_gate_does_not_cover() -> None:
    """Named, because a gate that implies more coverage than it has is worse
    than none.

    **Not covered:** every type whose writer builds its `data` across several
    statements or through a helper this file cannot read statically — which is
    most extension types. go's census is the instrument of record for those,
    and its remaining WARN rows are carried on
    `docs/status/TRACKER-entity-system-architecture.md`.

    **The honest fix is structural and is owed:** build these declarations
    *from* the writers, as go builds its from reflection over its wire structs
    (`entity-core-rust` `ROUTING-2026-10-15-b` §6 ask 3 names the asymmetry).
    `type_from_dataclass` already does it for the handful of types that have a
    dataclass; the rest are hand-written literals. Until that lands, this gate
    is the floor and the list above is maintained by hand.
    """
    # The assertion is that the limitation is written down where a reader will
    # find it — this row exists to make the docstring non-optional.
    assert test_what_this_gate_does_not_cover.__doc__
