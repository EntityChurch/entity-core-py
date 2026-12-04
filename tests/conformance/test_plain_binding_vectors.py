"""`plain` against the cohort's binding-value vectors.

The vector file is `entity-core-protocol/specs/test-vectors/channel-bindings/
plain-binding-vectors.json`, sha256 `7dc8943c…e1dea1e`, named in go's relay
`ROUTING-2026-10-18-c` §3. Its own `status` line says what makes it worth
driving:

> *"draft vector; every binding value computed two ways (Python hashlib, and
> a from-scratch FIPS 180-4 SHA-256 in `verify.py` beside this file)."*

⚠ **So one of the two routes is `hashlib`, which is also ours.** That makes
the agreement below weaker than the `ecs` vectors' three-independent-
derivations — what it establishes is the **label bytes, the concatenation
order and the opening layout**, which is exactly what a reimplementation
gets wrong, and not the correctness of SHA-256. The from-scratch route is
what covers the rest, and it is the vector author's, not ours.

.. rubric:: Why the openings are checked and not only the binding value

A peer can compute §2's hash correctly and still put the wrong bytes on the
wire — a version byte in the wrong position, `r_i` and `r_r` swapped in the
hash while the openings are right, or a missing `0x00` on the responder's.
The vector carries `initiator_opening_hex` and `responder_opening_hex` for
that reason, and each is driven against what this binding actually writes.

⚠ **The file is read from a sibling repository, read-only.** Absent, the
rows **skip loudly**: a missing oracle is not a pass, and it is also not a
failure of this tree.
"""

from __future__ import annotations

import json
import pathlib

import pytest

from entity_core.channel.plain import (
    PLAIN_BINDING_LABEL,
    PlainHandshake,
    plain_binding_value,
)

#: The sibling checkout, pinned as a path because `AGENTS.md` says it is not
#: guessable. Read-only, always.
_VECTORS = (
    pathlib.Path(__file__).resolve().parents[2].parent
    / "entity-core-protocol" / "specs" / "test-vectors"
    / "channel-bindings" / "plain-binding-vectors.json"
)


def _load() -> dict:
    if not _VECTORS.exists():
        pytest.skip(
            f"the cohort's `plain` binding vectors are not checked out at "
            f"{_VECTORS} — a missing oracle is not a pass. Ask the operator "
            f"to pull `entity-core-protocol`."
        )
    return json.loads(_VECTORS.read_text())


def _rows() -> list[dict]:
    """Every vector row, or a skip.

    ⛔ **NOT a `@pytest.mark.parametrize` source, and the container is why.**
    The first draft parametrized over this, which calls `pytest.skip` at
    **collection** time when the sibling tree is absent — and a skip outside
    a test skips the whole module, which pytest reports as a **collection
    error**. `make test` runs in a container with no sibling repos mounted,
    so the canonical gate went from green to `1 error` while the local run
    stayed green, because the local run can see the sibling on disk.

    That is `AGENTS.md`'s *"`make test` is the gate"* arriving on a test
    file: a row that reads a sibling repository must degrade to a **runtime**
    skip, exactly as `test_ecs_handshake_vectors.py` does, or it is not
    collectable where the gate runs.
    """
    try:
        return list(_load()["vectors"])
    except KeyError:  # pragma: no cover - a malformed oracle is a skip
        pytest.skip(f"{_VECTORS} does not carry a `vectors` array")


def test_the_prefix_matches_the_vectors_declaration() -> None:
    """The label, from the oracle rather than from our own constant."""
    data = _load()
    assert PLAIN_BINDING_LABEL == data["prefix_utf8"].encode()
    assert PLAIN_BINDING_LABEL.hex() == data["prefix_hex"]


def test_every_vectors_binding_value() -> None:
    rows = _rows()
    assert rows, "the oracle carries no vectors"
    for row in rows:
        r_i = bytes.fromhex(row["r_i_hex"])
        r_r = bytes.fromhex(row["r_r_hex"])
        assert plain_binding_value(r_i, r_r).hex() == row["binding_value_hex"], (
            f"vector {row['id']}: {row.get('note', '')}"
        )


def test_every_vectors_openings_as_this_binding_writes_them() -> None:
    """§2's two openings, byte for byte, from the handshake itself.

    Driven through `PlainHandshake` rather than by concatenating constants,
    because the thing worth checking is what this peer **sends**: a peer can
    compute §2's hash correctly and still put the version byte in the wrong
    position, swap `r_i` and `r_r` in the hash while the openings are right,
    or omit the responder's leading `0x00`.
    """
    rows = _rows()
    assert rows, "the oracle carries no vectors"
    for row in rows:
        r_i = bytes.fromhex(row["r_i_hex"])
        r_r = bytes.fromhex(row["r_r_hex"])

        initiator = PlainHandshake(initiator=True, random=r_i)
        assert initiator.write_opening().hex() == row["initiator_opening_hex"], (
            f"vector {row['id']}: the initiator's opening"
        )

        responder = PlainHandshake(initiator=False, random=r_r)
        responder.read_opening(bytes.fromhex(row["initiator_opening_hex"]))
        assert responder.write_opening().hex() == row["responder_opening_hex"], (
            f"vector {row['id']}: the responder's opening"
        )

        # And the value both ends settle on is the vector's.
        initiator.read_opening(bytes.fromhex(row["responder_opening_hex"]))
        assert initiator.binding.hex() == row["binding_value_hex"]
        assert responder.binding.hex() == row["binding_value_hex"]
