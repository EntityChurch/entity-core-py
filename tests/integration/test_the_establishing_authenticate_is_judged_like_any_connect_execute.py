"""The establishing `authenticate` answers §1.8's pre-admission cause and §4.7 step 4.

conformance ``ROUTING-2026-11-28-f-entity-core-py-five-session-rules-the-peer-breaks-at-0-8-3-40``,
two of its five items, measured at py ``1bb1230`` and still live at ``432fcd3``:

- **``CORE-AUTHN-STEP-ORDER-3``.** A mis-keyed `included` entry, *"referenced or
  not"*, is ``400 hash_mismatch``, *"a pre-admission refusal (§4.11)"* (§1.8),
  and §4.7 step 1 puts pre-admission first. ⛔ py closed with no answer: the
  boundary tagged only a ``FramingError`` as naming an `authenticate`, and a
  hash-binding failure is a ``HashValidationError``.
- **``CORE-CONNECT-BARE-2``.** *"A connect EXECUTE is sent with none of
  `author`, `capability`, `audience` and `expires_at` … a receiver refuses one
  that carries any (§4.7 step 4)"* (§4.2a). ⛔ py ran step 4 only on an
  established session, so an `authenticate` carrying any of them established.
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.connect import create_connect_authenticate_execute
from entity_core.peer import PeerBuilder
from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.session_proof import PROOF_TYPE
from entity_core.utils.ecf import ALG_ECFV1_SHA256, ecf_decode, ecf_encode
from tests.session_helpers import open_channel
from tests.wire_frames import frame, root_entity

#: ⚠ Checked free: `ss -ltnp` and `grep -rn` across `tests/`.
PORT = 19571
UNBOUND_KEY = b"\x00" + b"\x77" * 32


@pytest.fixture
async def server_peer():
    peer = (
        PeerBuilder().with_keypair(Keypair.generate())
        .with_default_handlers().debug_mode(True).build()
    )
    await peer.start("127.0.0.1", PORT)
    yield peer
    await peer.stop()


def _authenticate_wrapper(binding: bytes) -> dict:
    execute, included = create_connect_authenticate_execute(
        Keypair.generate(), binding,
    )
    return Envelope(
        root=execute.to_entity(ALG_ECFV1_SHA256), included=included,
    ).to_dict()


def _rehash(entity: dict) -> dict:
    entity["content_hash"] = Entity(
        type=entity["type"], data=entity["data"],
        hash_algorithm=ALG_ECFV1_SHA256,
    ).compute_hash()
    return entity


def _proof_claims_the_responder_role(wrapper: dict) -> None:
    """§4.6 step 1's failure: the proof's role is the other end's. Its hash
    moves, so the signature over the old one no longer verifies either —
    every cause here is §4.6's, which §4.7 orders after pre-admission."""
    for key, entity in list(wrapper["included"].items()):
        if entity["type"] == PROOF_TYPE:
            del wrapper["included"][key]
            entity["data"]["role"] = "responder"
            _rehash(entity)
            wrapper["included"][entity["content_hash"]] = entity
            return
    raise AssertionError("no proof in the authenticate's `included`")


async def _binding_and_wrapper() -> tuple[object, dict]:
    session = await open_channel("127.0.0.1", PORT)
    return session, _authenticate_wrapper(session.binding)


async def _answer_on(session, wrapper: dict) -> tuple[int, str, dict]:
    try:
        await session.send_raw(frame(ecf_encode(wrapper)))
        raw = await session.read_raw_frame(timeout=3.0)
        assert raw is not None, "closed with no answer"
        body = ecf_decode(raw)["root"]["data"]
        data = (body.get("result") or {}).get("data") or {}
        return int(body["status"]), data.get("code", ""), data
    finally:
        await session.aclose()


# -- CORE-AUTHN-STEP-ORDER-3 -------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("responder_role", [False, True])
async def test_a_mis_keyed_included_entry_is_400_hash_mismatch_naming_nothing(
    server_peer, responder_role,
) -> None:
    session, wrapper = await _binding_and_wrapper()
    if responder_role:
        _proof_claims_the_responder_role(wrapper)
    wrapper["included"][UNBOUND_KEY] = root_entity("primitive/any", {"x": 1})
    status, code, data = await _answer_on(session, wrapper)
    assert (status, code) == (400, "hash_mismatch"), (
        f"answered {status}/{code!r}: §1.8's mis-keyed entry is a "
        f"pre-admission refusal, and §4.7 step 1 runs it first"
    )
    assert "request" not in data, "a frame short of establishment names nothing"


@pytest.mark.asyncio
async def test_control_the_responder_role_alone_is_401(server_peer) -> None:
    session, wrapper = await _binding_and_wrapper()
    _proof_claims_the_responder_role(wrapper)
    status, code, _ = await _answer_on(session, wrapper)
    assert (status, code) == (401, "authentication_failed")


# -- CORE-CONNECT-BARE-2 -----------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(("member", "value"), [
    ("author", b"\x00" + b"\x11" * 32),
    ("capability", b"\x00" + b"\x22" * 32),
    ("audience", "some-peer"),
    ("expires_at", 4_102_444_800_000),
], ids=["author", "capability", "audience", "expires_at"])
async def test_an_authenticate_carrying_an_authoring_member_is_400(
    server_peer, member, value,
) -> None:
    session, wrapper = await _binding_and_wrapper()
    wrapper["root"]["data"][member] = value
    _rehash(wrapper["root"])
    status, code, _ = await _answer_on(session, wrapper)
    assert (status, code) == (400, "invalid_request"), (
        f"an `authenticate` carrying `{member}` answered {status}/{code!r}; "
        f"§4.7 step 4 refuses every connect EXECUTE that carries one"
    )


@pytest.mark.asyncio
async def test_control_a_bare_authenticate_establishes(server_peer) -> None:
    session, wrapper = await _binding_and_wrapper()
    status, _, _ = await _answer_on(session, wrapper)
    assert status == 200
