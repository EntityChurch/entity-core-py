"""keystone G-K30-2 — `authenticate.grant` is a bare record `{token}`.

§3.8 declares `grant: {type_ref: "system/capability/grant", optional: true}`
and §3.6 declares that type as `{token: system/hash}`.
`ENTITY-NATIVE-TYPE-SYSTEM` §2.8: **a named `type_ref` is never wrapped.**
So the envelope form `{type, data, content_hash}` is a declared field not of
its declared type, and §4.7 step 4 refuses it `400 invalid_request`.

.. rubric:: ⛔ Three seats, three different wrong answers — and ours was the
   quietest

keystone's five-way matrix found **four of its five servers accepting only
the envelope form**. go had the inverse defect: an envelope decoded to a
**zero token**, go read that as *no grant*, and the session established.

**This seat read `authenticate.grant` nowhere at all.** It neither honoured
nor refused one, which is the quietest of the three wrong answers: a sender
that writes the field wrongly learns nothing here and is refused by the next
peer it speaks to. go's row `session_fold_authenticate_grant_is_a_record`
drives both halves.

.. rubric:: What this does NOT build, said plainly

§4.4 — *"a serving peer that dials sends `grant` with at least its floor"* —
is **unbuilt at this seat**: this peer sends no `authenticate.grant`. So the
initiator half of keystone's question has the answer *"we write neither
form"*, and building the send side is a separate change with its own
authority questions. What step 4 owes regardless is the **type gate**: a
declared field is judged whether or not this peer acts on it, or the field's
meaning differs by which peer reads it.
"""

from __future__ import annotations

from typing import Any

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer.builder import PeerBuilder
from entity_core.protocol.entity import Entity
from entity_core.utils.ecf import ALG_ECFV1_SHA256
from tests.session_helpers import declare_over_the_wire

PORT = 19557

#: A plausible `system/hash` for the record's `token`.
TOKEN = bytes([ALG_ECFV1_SHA256]) + b"\x5a" * 32


@pytest.fixture
async def server_peer():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT)
    yield peer
    await peer.stop()


async def _authenticate_with_grant(grant: Any) -> tuple[int, str]:
    """Drive one `authenticate` whose declaration carries *grant*."""
    return await declare_over_the_wire(
        "127.0.0.1", PORT, extra={"grant": grant},
    )


@pytest.mark.asyncio
async def test_the_bare_record_is_accepted(server_peer) -> None:
    """`{token}` is the declared shape, so it must not be refused."""
    status, code = await _authenticate_with_grant({"token": TOKEN})
    assert status == 200, (status, code)


@pytest.mark.asyncio
async def test_the_envelope_form_is_refused_invalid_request(server_peer) -> None:
    """⛔ The half this peer answered by ignoring it.

    This is also go's own former defect inverted: go decoded the envelope to
    a zero token and **established the session**.
    """
    wrapped = Entity(
        type="system/capability/grant",
        data={"token": TOKEN},
    ).to_dict(include_hash=True)
    status, code = await _authenticate_with_grant(wrapped)
    assert (status, code) == (400, "invalid_request"), (status, code)


@pytest.mark.asyncio
async def test_a_record_whose_token_is_not_a_hash_is_refused(server_peer) -> None:
    """The field is typed through to `token`, not only at the wrapper.

    ⚠ **This is the arm go's defect actually turned on**: its envelope
    decoded to a *zero* token, and a peer that checks the wrapper and not
    the token reads that as *no grant*.
    """
    for token in ("not-bytes", b"", 7, None):
        status, code = await _authenticate_with_grant({"token": token})
        assert (status, code) == (400, "invalid_request"), (token, status, code)


@pytest.mark.asyncio
async def test_a_grant_that_is_not_a_map_is_refused(server_peer) -> None:
    for value in (7, "token", [TOKEN]):
        status, code = await _authenticate_with_grant(value)
        assert (status, code) == (400, "invalid_request"), (value, status, code)


@pytest.mark.asyncio
async def test_an_absent_grant_is_still_accepted(server_peer) -> None:
    """`optional: true`, and this peer's own `authenticate` carries none."""
    status, code = await declare_over_the_wire("127.0.0.1", PORT)
    assert status == 200, (status, code)


def test_this_peer_sends_no_authenticate_grant() -> None:
    """The initiator half of keystone's question, as a fact in the tree.

    ⚠ **Recorded as a row rather than as prose** because it is the half go
    asked about and the honest answer is *"neither form"* — §4.4's *"a
    serving peer that dials sends `grant` with at least its floor"* is
    unbuilt here. When it is built, this row fails and is replaced by one
    asserting the bare record goes out.
    """
    from entity_core.handlers.connect import create_connect_authenticate_execute

    kp = Keypair.generate()
    execute, _included = create_connect_authenticate_execute(
        kp, binding=b"\x11" * 32, channel="ecs",
    )
    params = execute.params
    payload = params.get("data", params) if isinstance(params, dict) else {}
    assert "grant" not in payload, (
        "this peer now sends `authenticate.grant`; keystone G-K30-2 asks "
        "which form, and the answer must become `{token}` — a bare record, "
        "never the envelope (NTS §2.8)"
    )


# ---------------------------------------------------------------------------
# post-0.8.3.41 -A: Z-h, Z-i (CSF-14) and Z-j (Z6's wire check)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_zero_hash_grant_token_establishes(server_peer) -> None:
    """Z-h: `grant: {token: ZERO_HASH}` establishes; the grant confers nothing.

    ⛔ This peer refused it `400 invalid_request` (go `-29-c` §4,
    `session_zero_authenticate_grant_token_establishes`). Nothing at
    `authenticate` resolves `token` (§4.4), so a well-formed hash naming
    nothing is refused nowhere (arch CSF-14).
    """
    from entity_core.utils.ecf import ZERO_HASH

    status, code = await _authenticate_with_grant({"token": ZERO_HASH})
    assert status == 200, (status, code)


@pytest.mark.asyncio
async def test_an_empty_hash_formats_declaration_intersects_nothing(server_peer) -> None:
    """Z-j: `hash_formats: []` is a present value, never the absent default.

    ⛔ `or ["ecfv1-sha256"]` read `[]` as absent and established (go `-30-d`
    §3, `session_authenticate_empty_hash_formats_400_incompatible`).
    """
    status, code = await declare_over_the_wire("127.0.0.1", PORT, hash_formats=[])
    assert (status, code) == (400, "incompatible_hash_format"), (status, code)


@pytest.mark.asyncio
async def test_an_empty_key_types_declaration_intersects_nothing(server_peer) -> None:
    """Z-j: `key_types: []` → `400 unsupported_key_type` (§4.7 step 7)."""
    status, code = await declare_over_the_wire("127.0.0.1", PORT, key_types=[])
    assert (status, code) == (400, "unsupported_key_type"), (status, code)
