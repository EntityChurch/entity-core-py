"""A test's dial decision, made explicitly.

``Connection.connect`` refuses a dial that names no peer and makes no
discovery decision (core §4.7; go ``-13-e`` §2 item 1). A test that dials a
peer it started, and does not care to pin the id, says so with
:func:`accept_any_peer` — trust on first use, the decision the CLI makes when
``--peer-id`` is not given — rather than by passing neither.
"""


def accept_any_peer(_remote_peer_id: str) -> bool:
    """A discovery dial's decision: accept whoever answered."""
    return True
