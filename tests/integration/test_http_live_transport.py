"""Live `http` carries no session, and `0.8.3.26` is where that was settled.

⛔ **This file drove the two-POST `http` handshake and every row of it is
withdrawn.** It opened a connection with `connect:hello` then
`connect:authenticate`, correlated by an `X-Entity-Session` header, and then
POSTed authenticated EXECUTEs against the same connection-id.

Three landed rules remove it, and none of them is about HTTP:

* §4.0: *"every connection begins with a key exchange, and nothing crosses it
  in the clear … **there is no plaintext mode**: a protection that can be
  negotiated off is removed by whoever is on the path."* A POST per request is
  not a channel — there is no exchange for a session proof to bind to, so
  §4.6 has nothing to compare;
* `hello` is not an operation (§9's floor names *"`authenticate` and
  `renew`"*);
* the nonce this handshake signed does not exist.

.. rubric:: The cohort has RULED on it, rather than left it open

`EXTENSION-NETWORK` §6.5.2c's live `http` is keystone's **D-3** and proposal
B's **C-16**, and the ruling is *"theirs: both"* — the channel proposal says a
POST is not a channel, and the replay proposal decides what a POSTed request
may be (a **carried** request, verified on its own signature rather than on a
session). **The replay proposal is held by the operator** (2026-10-14), so the
surface stays undefined until it resumes.

.. rubric:: What is NOT withdrawn, and the distinction is §4.0's own

> *"**Scope.** A *connection* carries EXECUTEs. A fetch that carries none and
> whose every byte verifies by content hash, or against a statement its owner
> signed, **is not a connection**."*

So published-root fetch and the HTTP poll client are unaffected and keep their
own rows (`test_publish_fetch_http_poll.py`). That sentence is what makes this
deletion a scoping rather than a loss: the thing being removed is the one that
carried EXECUTEs.

**The rows are deleted rather than skipped.** `AGENTS.md`: *"as the spec
lands, delete legacy / deprecated / dual-format paths — and tests that only
assert them — rather than preserving them."* A skip would read as *"not
measured yet"*, which is the opposite of what happened. What replaces them is
one row asserting the refusal, so a future seat that re-adds the handshake
has to argue with the citation rather than with silence.
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.connect import ConnectError
from entity_core.peer.http_client import HttpConnection


@pytest.mark.asyncio
async def test_opening_a_live_http_connection_is_refused_by_citation() -> None:
    """`501 unsupported_operation`, with the sections in the message.

    ⚠ **It refuses before any I/O**, which is deliberate: a peer that tried
    and failed would leave a caller unable to tell *"this surface is
    undefined"* from *"that host is down"*, and those have opposite
    remedies. The refusal names §4.0, the missing `hello` operation and
    C-16 so the caller can find the ruling.
    """
    with pytest.raises(ConnectError) as caught:
        await HttpConnection.connect(
            "http://127.0.0.1:1/entity", Keypair.generate(),
        )

    assert caught.value.status == 501
    assert caught.value.code == "unsupported_operation"
    message = str(caught.value)
    assert "§4.0" in message
    assert "C-16" in message


def test_the_fetch_surface_is_not_what_was_withdrawn() -> None:
    """§4.0's *Scope* sentence, pinned as a source assertion.

    A fetch carries no EXECUTEs and verifies by content hash, so it *"is not
    a connection"* and nothing above withdraws it. This row exists because
    the two surfaces share a module and a transport name, and the cheapest
    mistake available to the next reader is to delete both.
    """
    from entity_core.peer import http_poll_client

    assert hasattr(http_poll_client, "HttpPollClient"), (
        "the HTTP fetch/poll surface is unaffected by the live-`http` "
        "withdrawal — §4.0 *Scope*: a fetch is not a connection"
    )
