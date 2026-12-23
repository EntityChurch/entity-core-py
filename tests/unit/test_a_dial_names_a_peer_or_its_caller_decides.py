"""Core §4.7 and `SDK-OPERATIONS` §7.1 step 3: a dial names a peer, or its caller decides.

*"A dial by address alone is a **discovery dial** … An implementation never
makes one implicitly; on one, it sends nothing after the exchange until its
caller has accepted the received `peer_id`."*

``entity_sdk.connect`` and the CLI both dialed by address alone with no
decision anywhere, so a client reached whatever key answered at the address.
The SDK now refuses a dial that names neither, before anything is dialed; the
CLI names the peer with ``--peer-id`` or makes the discovery dial's decision
itself, and says which identity it accepted.
"""

from __future__ import annotations

import pytest

from entity_cli.main import _dial_identity, build_parser
from entity_core.crypto.identity import Keypair
from entity_sdk import connect


@pytest.mark.asyncio
@pytest.mark.parametrize("named, decides", [(False, False), (True, True)])
async def test_sdk_connect_refuses_a_dial_that_names_neither_or_both(named, decides):
    kwargs = {}
    if named:
        kwargs["expected_peer_id"] = Keypair.generate().peer_id
    if decides:
        kwargs["accept_identity"] = lambda _pid: True
    # Port 9 on loopback: nothing should be dialed at all, so the refusal must
    # come before any transport error could.
    with pytest.raises(ValueError, match="discovery dial"):
        async with connect("127.0.0.1", 9, Keypair.generate(), **kwargs):
            pass


def test_cli_with_peer_id_makes_a_named_dial():
    pid = Keypair.generate().peer_id
    assert _dial_identity(pid) == {"expected_peer_id": pid}


def test_cli_without_peer_id_decides_the_discovery_dial_and_says_so(capsys):
    kwargs = _dial_identity(None)
    assert set(kwargs) == {"accept_identity"}
    pid = Keypair.generate().peer_id
    assert kwargs["accept_identity"](pid) is True
    err = capsys.readouterr().err
    assert pid in err and "--peer-id" in err


@pytest.mark.parametrize(
    "argv",
    [
        ["ls", "127.0.0.1:1/"], ["tree", "127.0.0.1:1/"], ["cat", "127.0.0.1:1/x"],
        ["info", "127.0.0.1:1/x"], ["get", "127.0.0.1:1/x"], ["rm", "127.0.0.1:1/x"],
        ["exec", "127.0.0.1:1/x", "get"],
        ["connect", "127.0.0.1:1"], ["compare-types", "127.0.0.1:1"],
    ],
)
def test_every_dialing_command_takes_peer_id(argv):
    pid = Keypair.generate().peer_id
    args = build_parser().parse_args([*argv, "--peer-id", pid])
    assert args.peer_id == pid
