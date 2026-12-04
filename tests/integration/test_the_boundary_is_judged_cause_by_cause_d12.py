"""D-12 — the receive boundary is judged cause by cause, not entity by entity.

`ENTITY-CORE-PROTOCOL` 0.8.3.29, §4.11 / §6.5:

> *"The receive boundary is judged cause by cause: size → framing → depth →
> non-canonical ECF → the wrapper → the entity test → hash format → the
> root's binding → the `included` key bindings."*
> *"Each cause over EVERY entity or hash before the next."*
> *"Within hash format, **a malformed hash wins** over an unsupported one,
> so a frame gets one code whatever its map order."*

.. rubric:: ⛔ Why this is a security-shaped defect and not tidiness

This peer walked the boundary **per entity**: the root's ladder, then for
each `included` entry its entity test, its hash, its key's format, its key's
binding. So a frame carrying two different defects was answered by whichever
came **first in the map** — and `Envelope`'s map order is the order the
bytes arrived in, which is ECF §1.3 key order, which the **sender** chooses.
go answered *"either, by map order"* before the fold; Go's map order is
random, so go's answer was a coin. Ours was the sender's to pick.

.. rubric:: How a row proves the order is DRIVEN

Every row below sends **two** defects at once and asserts which code wins.
A row with one defect passes under any ordering — that is keystone G-K32's
trap (*"an order row has to drive the input a wrongly placed earlier check
would refuse"*), and it is the reason go's own tests passed with two checks
out of order.

The pairs are built so the loser is in the **root** and the winner in
`included`, and then again the other way round, because a peer that happens
to walk the root first would otherwise pass half the rows for free.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer.builder import PeerBuilder
from entity_core.protocol.entity import Entity
from entity_core.protocol.messages import Execute, ExecuteResponse
from entity_core.utils.ecf import ecf_encode
from tests.session_helpers import open_established
from tests.wire_frames import frame

#: ⚠ **Checked free in both senses before it was written down**: `ss -ltnp`
#: for a live listener and `grep -rn` across `tests/` for another file's
#: literal — the fixed-port class `PEERS-PORTS-AND-THE-VALIDATOR.md` records
#: as having cost seven sessions.
PORT = 19551

#: A well-formed hash under a format code nobody has allocated — so it is
#: `unsupported_content_hash_format`, the cause that must LOSE to a
#: malformed one.
UNSUPPORTED = bytes([0x7E]) + b"\xab" * 32

#: Not a hash at all: a bare format byte with no digest. ⚠ **A width defect
#: is not a format defect**, which is the distinction that made the first
#: draft of this fix answer `hash_mismatch` here — the format validator read
#: the leading varint and stopped.
MALFORMED_WIDTH = bytes([0x00])

#: A non-minimal leading varint — `0x80 0x00` names no format (Y-2).
MALFORMED_VARINT = bytes([0x80, 0x00]) + b"\xcd" * 32


@pytest.fixture
async def server_peer():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT)
    yield peer
    await peer.stop()


def _sound_root(peer) -> dict[str, Any]:
    return Entity(
        type=Execute.TYPE,
        data={
            "request_id": "d12",
            "uri": f"entity://{peer.peer_id}/system/tree",
            "operation": "get",
            "params": Entity(
                type="primitive/any", data={},
            ).to_dict(include_hash=True),
        },
    ).to_dict(include_hash=True)


def _entity_with_hash(claimed: Any) -> dict[str, Any]:
    """An otherwise sound entity carrying *claimed* as its `content_hash`."""
    entity = Entity(type="primitive/any", data={"n": 1}).to_dict(include_hash=True)
    entity["content_hash"] = claimed
    return entity


async def _pair(wrapper: dict[str, Any]) -> tuple[int, str, str]:
    """``(status, code, request_id)`` from the frame the peer writes back.

    ⚠ Read as a **frame**, never through a `Connection`: every refusal here
    is pre-admission and names nothing, so §3a's caller test discards it and
    a conformant client is structurally unable to report what these rows
    measure.
    """
    session, _first = await open_established(
        "127.0.0.1", PORT, Keypair.generate(),
    )
    try:
        await session.send_raw(frame(ecf_encode(wrapper)))
        response_env = await asyncio.wait_for(session.recv(), timeout=5)
        response = ExecuteResponse.from_entity(response_env.root)
        result = (
            response.result.get("data", {})
            if isinstance(response.result, dict) else {}
        )
        return (
            int(response.status),
            str(result.get("code", "")),
            str(response_env.root["data"].get("request_id", "<absent>")),
        )
    finally:
        session.close()


@pytest.mark.asyncio
class TestWithinHashFormatMalformedWins:
    """D-12, with both defects present in every row."""

    async def test_a_malformed_key_beats_an_unsupported_entity_hash(
        self, server_peer,
    ):
        root = _sound_root(server_peer)
        unsupported = _entity_with_hash(UNSUPPORTED)
        malformed = _entity_with_hash(b"\x00" * 33)
        status, code, _ = await _pair({
            "root": root,
            "included": {
                UNSUPPORTED: unsupported,
                MALFORMED_WIDTH: malformed,
            },
        })
        assert (status, code) == (400, "invalid_request"), (status, code)

    async def test_a_malformed_entity_hash_beats_an_unsupported_key(
        self, server_peer,
    ):
        """The same pair with the roles swapped across the two positions."""
        root = _sound_root(server_peer)
        status, code, _ = await _pair({
            "root": root,
            "included": {
                UNSUPPORTED: _entity_with_hash(MALFORMED_VARINT),
            },
        })
        assert (status, code) == (400, "invalid_request"), (status, code)

    async def test_a_malformed_root_hash_beats_an_unsupported_included_hash(
        self, server_peer,
    ):
        root = _sound_root(server_peer)
        root["content_hash"] = MALFORMED_VARINT
        status, code, _ = await _pair({
            "root": root,
            "included": {UNSUPPORTED: _entity_with_hash(UNSUPPORTED)},
        })
        assert (status, code) == (400, "invalid_request"), (status, code)

    async def test_an_unsupported_root_hash_loses_to_a_malformed_included_one(
        self, server_peer,
    ):
        """⛔ **The row map order used to decide.**

        The malformed hash is in `included` and the unsupported one is the
        **root**, so a per-entity walk reaches the root's format first and
        answers `unsupported_content_hash_format`. Only a cause-ordered walk
        — every hash tested for malformedness before any is tested for
        support — answers `invalid_request`.
        """
        root = _sound_root(server_peer)
        root["content_hash"] = UNSUPPORTED
        status, code, _ = await _pair({
            "root": root,
            "included": {MALFORMED_WIDTH: _entity_with_hash(b"\x00" * 33)},
        })
        assert (status, code) == (400, "invalid_request"), (status, code)

    async def test_an_unsupported_format_alone_still_answers_its_own_code(
        self, server_peer,
    ):
        """The control: the losing cause must still be reachable.

        A fix that answered `invalid_request` to everything would pass every
        row above and destroy the distinction. `unsupported_content_hash_format`
        says *this peer cannot speak your format*; `invalid_request` says
        *these bytes are not a hash*. Only one is actionable per input.
        """
        root = _sound_root(server_peer)
        root["content_hash"] = UNSUPPORTED
        status, code, _ = await _pair({"root": root})
        assert (status, code) == (400, "unsupported_content_hash_format"), (
            status, code,
        )


@pytest.mark.asyncio
class TestTheEntityTestPrecedesHashFormat:
    """*"… the wrapper → the entity test → hash format …"*"""

    async def test_an_included_value_that_is_not_an_entity_beats_a_bad_format(
        self, server_peer,
    ):
        """A non-entity in `included` and an unsupported root hash together."""
        root = _sound_root(server_peer)
        root["content_hash"] = UNSUPPORTED
        status, code, _ = await _pair({
            "root": root,
            "included": {bytes([0x00]) + b"\x01" * 32: {"not": "an entity"}},
        })
        assert (status, code) == (400, "invalid_request"), (status, code)


@pytest.mark.asyncio
class TestTheBindingCausesComeLast:
    """*"… hash format → the root's binding → the `included` key bindings."*"""

    async def test_an_unsupported_format_beats_a_root_that_does_not_bind(
        self, server_peer,
    ):
        """Format is an earlier cause than the root's own binding."""
        root = _sound_root(server_peer)
        status, code, _ = await _pair({
            "root": root,
            "included": {UNSUPPORTED: _entity_with_hash(UNSUPPORTED)},
        })
        assert (status, code) == (400, "unsupported_content_hash_format"), (
            status, code,
        )

    async def test_the_roots_binding_beats_a_miskeyed_included_entry(
        self, server_peer,
    ):
        """And the root's binding precedes the `included` key bindings."""
        root = _sound_root(server_peer)
        root["content_hash"] = bytes([0x00]) + b"\x5a" * 32  # sound shape, wrong value
        sound = _entity_with_hash(bytes([0x00]) + b"\x5b" * 32)
        status, code, _ = await _pair({
            "root": root,
            "included": {bytes([0x00]) + b"\x5c" * 32: sound},
        })
        assert (status, code) == (400, "hash_mismatch"), (status, code)


@pytest.mark.asyncio
async def test_a_refusal_that_read_no_request_id_carries_the_empty_string(
    server_peer,
) -> None:
    """⭐ **D-8** (§3.3, 0.8.3.29).

    > *"A refusal that read no `request_id` carries the empty string
    > `[MUST]`: §3.3's schema makes the member required, and §4.11, §4.10
    > (a) and (d) and the drain's `503 session_closing` may read none; no
    > response is matched by `request_id` alone, because a `request_id` is
    > bound to nothing the responder judged."*

    The member must be **present and empty**, not absent — a refusal that
    omitted it would not satisfy §3.3's schema, and this seat reads the id
    best-effort precisely so it has something to carry.
    """
    root = Entity(
        type=Execute.TYPE,
        data={"uri": f"entity://{server_peer.peer_id}/system/tree"},
    ).to_dict(include_hash=True)
    root["content_hash"] = MALFORMED_VARINT
    status, _code, request_id = await _pair({"root": root})
    assert status == 400
    assert request_id == "", (
        f"a refusal that read no `request_id` carried {request_id!r}; §3.2 "
        f"reserves the empty string for exactly this case"
    )
