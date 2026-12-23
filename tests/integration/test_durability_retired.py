"""EXTENSION-DURABILITY is retired: `durability_request` is an unknown member.

The architecture seat deprecated and archived EXTENSION-DURABILITY
(2026-11-17): no spec references it and no validator drives it. So this peer
neither emits, parses, honours nor models it, and a received
`durability_request` is what any member §3.2 does not declare is — **ignored**
(ADR-0002 MUST-ignore). The request answers exactly what the same request
without the key answers, with the handler run once each time.

The rows, in order:

1. **Decode** — an EXECUTE carrying the member decodes, and the member is not
   modelled anywhere on the decoded message.
2. **Dispatch** — over a real session, a well-formed `must_have`, an unknown
   level and a mistyped value each answer what the bare request answers. This
   is the row that matters: the former extension answered `412`, `409` and
   `400` here.
3. **The gate** — no source file under `packages/` mentions durability. An
   allow-list would go here if something core ever genuinely needed the word;
   it is empty, so a re-introduction fails rather than slipping past.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder
from entity_core.peer.connection import Connection
from entity_core.protocol.messages import Execute, ExecuteResponse
from entity_core.types.definitions import get_all_type_entities
from tests.dial import accept_any_peer

PORT = 19537

#: What the retired extension's §2 marker looked like, and two shapes it
#: refused: an unknown level, and a value that is not a map at all.
_DURABILITY_REQUESTS: dict[str, Any] = {
    "well_formed_must_have": {"level": "stored", "must_have": True},
    "unknown_level": {"level": "carved-in-stone", "must_have": True},
    "mistyped": 5,
}


class _Probe:
    """A handler that counts its calls — a refusal would leave it unrun."""

    def __init__(self) -> None:
        self.calls = 0

    async def __call__(
        self, path: str, operation: str, params: dict[str, Any], ctx: Any,
    ) -> dict[str, Any]:
        self.calls += 1
        return {
            "status": 200,
            "result": {"type": "primitive/any", "data": {"ok": True}},
        }


@pytest.fixture
async def probe_peer():
    probe = _Probe()
    peer = (
        PeerBuilder()
        .with_keypair(Keypair.generate())
        .with_default_handlers()
        .with_handler("test/probe", probe, priority=200, name="probe")
        .debug_mode(True)
        .build()
    )
    await peer.start("127.0.0.1", PORT)
    try:
        yield peer, probe
    finally:
        await peer.stop()


def _carrying(value: Any) -> dict[str, Any]:
    entity = Execute.create(uri="entity://x/test/probe", operation="poke").to_entity()
    entity["data"]["durability_request"] = value
    return entity


# -- 1. Decode ---------------------------------------------------------------


@pytest.mark.parametrize("shape", sorted(_DURABILITY_REQUESTS))
def test_an_execute_carrying_durability_request_decodes(shape: str) -> None:
    decoded = Execute.from_entity(_carrying(_DURABILITY_REQUESTS[shape]))

    assert decoded.operation == "poke"
    assert not hasattr(decoded, "durability_request"), (
        "the decoded EXECUTE still models `durability_request`; the member "
        "is unknown and is ignored, not read"
    )
    assert "durability_request" not in decoded.to_entity()["data"]


def test_the_response_models_no_durability_field() -> None:
    response = ExecuteResponse.success("r", {"ok": True})
    assert not hasattr(response, "durability")
    assert "durability" not in response.to_entity()["data"]


def test_no_durability_type_is_published() -> None:
    names = {e.data.get("name", "") for e in get_all_type_entities()}
    assert not {n for n in names if "durabilit" in n}
    for name in ("system/protocol/execute", "system/protocol/execute/response"):
        fields = next(
            e.data.get("fields") or {}
            for e in get_all_type_entities() if e.data.get("name") == name
        )
        assert not {f for f in fields if "durabilit" in f}, name


# -- 2. Dispatch -------------------------------------------------------------


async def _poke(peer_id: str) -> ExecuteResponse:
    conn = await Connection.connect("127.0.0.1", PORT, Keypair.generate(), accept_identity=accept_any_peer)
    try:
        return await conn.execute(
            uri=f"entity://{peer_id}/test/probe",
            operation="poke",
            params={"hello": "world"},
            authenticated=True,
        )
    finally:
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
@pytest.mark.parametrize("shape", sorted(_DURABILITY_REQUESTS))
async def test_a_received_durability_request_is_ignored(
    probe_peer, monkeypatch, shape: str,
) -> None:
    peer, probe = probe_peer

    bare = await _poke(peer.peer_id)
    assert probe.calls == 1

    # Put the member on the wire the only way left: inside the signed EXECUTE
    # entity, so the signature covers it and the peer cannot drop it as
    # tampering. `Connection.execute` no longer has a parameter for it.
    original = Execute.to_entity
    injected: list[dict[str, Any]] = []

    def to_entity_with_member(self: Execute, algorithm: int | None = None):
        entity = original(self, algorithm)
        if self.operation != "poke":
            return entity
        from entity_core.protocol.messages import compute_content_hash

        data = dict(entity["data"])
        data["durability_request"] = _DURABILITY_REQUESTS[shape]
        injected.append(data)
        return {
            "type": entity["type"],
            "data": data,
            "content_hash": compute_content_hash(entity["type"], data, algorithm),
        }

    monkeypatch.setattr(Execute, "to_entity", to_entity_with_member)
    carried = await _poke(peer.peer_id)

    assert injected, "the member never reached the wire; the row measured nothing"
    assert probe.calls == 2, (
        f"the handler did not run for a request carrying a {shape} "
        f"`durability_request`; an unknown member is ignored, never refused"
    )
    assert int(carried.status) == int(bare.status) == 200
    assert carried.result_data == bare.result_data
    assert "durability" not in carried.to_entity()["data"]


# -- 3. The gate -------------------------------------------------------------

_PACKAGES = Path(__file__).resolve().parents[2] / "packages"

#: Source files allowed to mention durability. Empty: nothing core needs it.
_ALLOWED: frozenset[str] = frozenset()

#: `durabilit` and not `durab`: "durable" is an ordinary English word for
#: persisted state, used across the kernel with no relation to the extension.
_SUBJECT = re.compile(r"durabilit", re.IGNORECASE)


def test_the_durability_module_is_gone() -> None:
    assert importlib.util.find_spec("entity_core.protocol.durability") is None


def test_no_source_file_under_packages_mentions_durability() -> None:
    sources = sorted(_PACKAGES.rglob("*.py"))
    assert sources, f"no sources found under {_PACKAGES}; the gate saw nothing"
    hits = [
        f"{path.relative_to(_PACKAGES)}:{n}: {line.strip()}"
        for path in sources
        if str(path.relative_to(_PACKAGES)) not in _ALLOWED
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if _SUBJECT.search(line)
    ]
    assert not hits, (
        "EXTENSION-DURABILITY is retired; these lines still mention it:\n"
        + "\n".join(hits)
    )
