"""Count the frames a listening peer reads, per peer, after its channel.

Shared by the origination rows go's oracle drives through `dispatch-outbound`
(`a_dial_that_names_a_peer_refuses_a_listener_answering_as_another`,
`a_send_the_transport_breaks_under_answers_503_and_is_not_resent`). Their
verdict is a frame count at the harness peer, not the code the dialer answers,
so the harness peer has to count what it reads.

**How.** A responder's §4.0 channel is :meth:`Peer._establish_channel`; every
frame after it is read by ``entity_core.peer.peer.recv_envelope`` off the
stream that method returned. So the watcher records each listener's streams,
and the patched ``recv_envelope`` counts only envelopes read off a recorded
stream. The dialing side reads through ``entity_core.peer.connection``'s own
binding of the function, so in-process dialers are never counted.

Every listener binds port 0: :func:`bound_address` reads the port back.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from entity_core.peer import peer as peer_module


def bound_address(peer: Any) -> str:
    """``host:port`` of a peer started on port 0."""
    host, port = peer._server.sockets[0].getsockname()[:2]
    return f"{host}:{port}"


@dataclass
class Counts:
    """What one listening peer accepted and read."""

    accepts: int = 0
    frames: list[tuple[str, str]] = field(default_factory=list)
    #: When not zero, the ordinal of the `echo` EXECUTE under which this peer
    #: ends every transport its listener accepted, after reading it and before
    #: answering: to the dialer, a transport that ended under an outstanding
    #: request (core §4.0, §6.12 `connection_broken`). go's `breakAt`.
    break_at_echo: int = 0
    breaks: int = 0
    raw_writers: list[Any] = field(default_factory=list)

    def break_transports(self) -> None:
        """End every accepted transport with no CLOSE and no answer."""
        for writer in self.raw_writers:
            writer.close()
        self.breaks += 1

    @property
    def authenticates(self) -> int:
        return sum(1 for _, op in self.frames if op == "authenticate")

    def executes(self, operation: str | None = None) -> int:
        """Non-connect EXECUTEs read, of ``operation`` when one is named."""
        return sum(
            1 for _, op in self.frames
            if op not in ("", "authenticate") and (operation is None or op == operation)
        )

    def __str__(self) -> str:
        return (
            f"accepted {self.accepts} connection(s), read {len(self.frames)} "
            f"frame(s): {self.authenticates} authenticate, "
            f"{self.executes()} other EXECUTE ({self.executes('echo')} echo)"
        )


class FrameWatcher:
    """Counts, per watched listener, the frames read after its channel."""

    def __init__(self, monkeypatch: Any) -> None:
        self._streams: dict[int, Counts] = {}
        real = peer_module.recv_envelope

        async def counting(reader: Any, *args: Any, **kwargs: Any) -> Any:
            envelope = await real(reader, *args, **kwargs)
            counts = self._streams.get(id(reader))
            if counts is not None:
                root = getattr(envelope, "root", None) or {}
                data = root.get("data") if isinstance(root, dict) else None
                op = data.get("operation", "") if isinstance(data, dict) else ""
                counts.frames.append((str(root.get("type", "")), str(op or "")))
                if op == "echo" and counts.break_at_echo == counts.executes("echo"):
                    counts.break_transports()
            return envelope

        monkeypatch.setattr(peer_module, "recv_envelope", counting)

    def watch(self, peer: Any) -> Counts:
        """Count ``peer``'s accepts and post-channel frames. Call before ``start``."""
        counts = Counts()
        establish = peer._establish_channel
        handle = peer._handle_connection

        async def counting_handle(reader: Any, writer: Any) -> None:
            counts.accepts += 1
            counts.raw_writers.append(writer)
            await handle(reader, writer)

        async def recording_establish(reader: Any, writer: Any, conn_state: Any) -> Any:
            stream = await establish(reader, writer, conn_state)
            self._streams[id(stream)] = counts
            return stream

        peer._handle_connection = counting_handle
        peer._establish_channel = recording_establish
        return counts
