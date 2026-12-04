"""`hello.timestamp` — required, and its VALUE is never a refusal (0.8.3.22).

Two halves of one fold, and they point in opposite directions, which is why
both need teeth:

* **§4.7 step 4 / §3.8** — `timestamp` absent, or present and not an unsigned
  integer, is **`400 invalid_request`**. Structure, not step 6 or 7: a declared
  field of the wrong type is shape.
* **§4.6** — *"a responder MUST NOT refuse a `hello` for the timestamp's
  value, including for clock skew, and it is not an anti-replay input."* So no
  bound, no window, no monotonicity.

⛔ **The pre-state was `params_data.get("timestamp", 0)`** — a default on a
required field. An absent `timestamp` silently became `0` and the hello was
answered `200`. That is the worse of the two ways to be wrong about a MUST
field: a loud refusal is visible to the sender, a substituted value is visible
to nobody, and the sender learns it is conformant from a peer that is not
checking.

Driven over a real socket rather than by calling `handle_connect_hello`,
because §4.7 is a table of `(failure, code, status)` **triples** and the status
half only exists at the wire boundary.
"""

from __future__ import annotations

import asyncio
import os

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.connect import ADVERTISED_PROTOCOLS
from entity_core.peer import PeerBuilder
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.framing import recv_envelope, send_envelope
from entity_core.protocol.messages import Execute, ExecuteResponse
from entity_core.utils.ecf import (
    DEFAULT_ADVERTISED_KEY_TYPES,
    default_advertised_hash_formats,
)

CONNECT_URI_PATH = "system/protocol/connect"


@pytest.fixture
async def server_peer():
    peer = (
        PeerBuilder()
        .with_keypair(Keypair.generate())
        .with_default_handlers()
        .debug_mode(True)
        .build()
    )
    # Port 0, not a literal. A fixed port in this repo has cost seven sessions
    # to a foreign listener (see docs/agents/memory/PEERS-PORTS-AND-THE-VALIDATOR.md),
    # and nothing here needs a predictable one.
    await peer.start("127.0.0.1", 0)
    host, port = peer._server.sockets[0].getsockname()[:2]
    yield peer, host, port
    await peer.stop()


def _hello(peer_id: str, timestamp: object, *, omit: bool = False) -> Execute:
    data: dict = {
        "peer_id": peer_id,
        "nonce": os.urandom(32),
        "protocols": list(ADVERTISED_PROTOCOLS),
        "hash_formats": default_advertised_hash_formats(),
        "key_types": list(DEFAULT_ADVERTISED_KEY_TYPES),
    }
    if not omit:
        data["timestamp"] = timestamp
    return Execute.create(
        uri=f"entity://{peer_id}/{CONNECT_URI_PATH}",
        operation="hello",
        params=Entity(type="system/protocol/connect/hello", data=data).to_dict(),
    )


async def _drive(bound, hello: Execute) -> tuple[int, str]:
    """One hello over the wire; returns the responder's `(status, code)`."""
    _peer, host, port = bound
    reader, writer = await asyncio.open_connection(host, port)
    try:
        await send_envelope(writer, Envelope(root=hello.to_entity()))
        env = await asyncio.wait_for(recv_envelope(reader), timeout=5.0)
        response = ExecuteResponse.from_entity(env.root)
        code = ""
        if isinstance(response.result, dict):
            code = response.result.get("data", {}).get("code", "")
        return int(response.status), code
    finally:
        writer.close()
        await writer.wait_closed()


class TestAbsenceIsStructure:
    """§4.7 step 4 — the field is declared Required, so its absence is shape."""

    async def test_an_absent_timestamp_is_400_invalid_request(self, server_peer):
        status, code = await _drive(
            server_peer, _hello(server_peer[0].keypair.peer_id, None, omit=True),
        )
        assert (status, code) == (400, "invalid_request"), (
            f"an absent `timestamp` answered {(status, code)}; §3.8 declares "
            "it required and §4.7 step 4 refuses its absence as structure. "
            "A `200` here means the handler is substituting a default for a "
            "MUST field, which is what 0.8.3.22 found at this seat"
        )

    @pytest.mark.parametrize(
        "bad",
        [
            pytest.param("1760000000000", id="text-string"),
            pytest.param(-1, id="negative-int"),
            pytest.param(True, id="bool"),
            pytest.param(1.5, id="float"),
            pytest.param(None, id="null"),
        ],
    )
    async def test_a_non_uint_timestamp_is_400_invalid_request(self, server_peer, bad):
        """⚠ `bool` is the one that needs saying.

        `True` is an `int` in Python — `isinstance(True, int)` is `True` — so
        the obvious type predicate admits it, and no other peer in this cohort
        reads `true` as a `primitive/uint`. This is the same shape as the two
        `CBORTag` spellings in `utils/ecf`: the natural check is wrong on
        exactly one input and correct-looking everywhere else.
        """
        status, code = await _drive(
            server_peer, _hello(server_peer[0].keypair.peer_id, bad),
        )
        assert (status, code) == (400, "invalid_request"), (
            f"`timestamp` = {bad!r} ({type(bad).__name__}) answered "
            f"{(status, code)}; a declared field of the wrong type is §4.7 "
            "step 4 structure"
        )


class TestTheValueIsNeverARefusal:
    """§4.6 — *"MUST NOT refuse a `hello` for its value, including for clock
    skew, and it is not an anti-replay input."*

    The MUST runs this direction because skew is not observable by either
    party: two correctly-configured peers would become unable to connect over
    a difference neither can see, and the failure would look like a network
    fault. Anti-replay is §4.6's single-use nonce — a different field with a
    different lifetime.
    """

    @pytest.mark.parametrize(
        "ts",
        [
            pytest.param(0, id="epoch"),
            pytest.param(1, id="one-ms-after-epoch"),
            pytest.param(1760000000000, id="years-stale"),
            pytest.param(4102444800000, id="year-2100-far-future"),
            pytest.param((1 << 64) - 1, id="uint64-max"),
        ],
    )
    async def test_any_representable_value_establishes(self, server_peer, ts):
        status, code = await _drive(
            server_peer, _hello(server_peer[0].keypair.peer_id, ts),
        )
        assert status == 200, (
            f"`timestamp` = {ts} answered {(status, code)}; §4.6 forbids "
            "refusing a hello for the value, so there is no skew window, no "
            "bound and no monotonicity check this may fail"
        )

    async def test_a_second_hello_may_carry_an_earlier_timestamp(self, server_peer):
        """Not an anti-replay input — so a decreasing value is not a replay.

        A responder that quietly treated `timestamp` as freshness would pass
        every test above and fail only here, on the input that distinguishes
        *"I validate the type"* from *"I validate the clock"*.
        """
        later = await _drive(
            server_peer, _hello(server_peer[0].keypair.peer_id, 1_800_000_000_000),
        )
        assert later[0] == 200, later
        earlier = await _drive(
            server_peer, _hello(server_peer[0].keypair.peer_id, 1_700_000_000_000),
        )
        assert earlier[0] == 200, (
            f"a hello carrying an EARLIER timestamp on a new connection "
            f"answered {earlier}; `timestamp` is not an anti-replay input "
            "(§4.6) and a decreasing value is not a replay"
        )
