"""0.8.4 §4.10 / §4.2: the responder DECLARES its session bounds. The README is
where they are declared, so each row there is held to the constant it states —
a declaration that drifts from the code is a false one, and nothing else reads
it."""

from __future__ import annotations

from pathlib import Path

import entity_core.peer.peer as peer

README = (Path(__file__).resolve().parents[2] / "README.md").read_text()


def _row(label: str) -> str:
    lines = [ln for ln in README.splitlines() if ln.startswith(f"| {label} |")]
    assert len(lines) == 1, f"README declares no single row {label!r}"
    return lines[0].split("|")[2].strip()


def _s(value: float) -> str:
    return f"{value:g} s"


def test_each_declared_bound_is_the_constant() -> None:
    assert _row("Bytes accepted before a session is established") == (
        f"{peer.PRE_ESTABLISHMENT_BYTE_BOUND // 1024} KiB"
    )
    assert _row("Time from accepting a connection to a verified `authenticate`") == (
        _s(peer.PRE_AUTHENTICATION_DEADLINE_S)
    )
    assert _row("Sessions not yet authenticated, held at once").startswith(
        f"{peer.UNAUTHENTICATED_SESSION_BOUND};"
    )
    assert _row("Handshakes begun per second") == (
        f"{peer.HANDSHAKES_PER_SECOND} in total, "
        f"{peer.HANDSHAKES_PER_SECOND_PER_SOURCE} per source address"
    )
    assert _row("Drain after a refused `authenticate`") == _s(peer.REFUSED_DRAIN_S)
    assert _row("A session whose `authenticate` is refused ends within") == (
        f"{_s(peer.REFUSED_SESSION_BOUND_S)} of the connection being accepted"
    )
