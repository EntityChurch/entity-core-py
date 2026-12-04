"""The four published types arch ruled wrong at all three seats, read as a peer
publishes them.

Arch `ROUTING-2026-11-27-a-…-THE-FIFTEEN-TYPE-ROWS-ARE-RULED` §3.2, relayed by go
`ROUTING-2026-11-27-a-…-four-type-rows-are-ruled-yours` §3. Each row reads the
descriptor at `system/type/{name}` on a built peer, which is what go's census
reads, and compares the field against the spec's block:

| type | the block | was at py |
|---|---|---|
| `compute/error` | `message` optional (COMPUTE §2.4) | required |
| `system/delivery-spec` | `operation` optional, default `receive` (core §3.11, NATIVE §10.7) | required |
| `system/protocol/execute/response` | `budget_consumed` optional `uint` (core §3.3) | absent |
| `system/peer` | no `peer_id` field `[MUST]` (NATIVE §10.1) | published |

None of the four changes a byte py sends: each is a descriptor, not an entity's
content.
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.peer import PeerBuilder


@pytest.fixture(scope="module")
def peer():
    return PeerBuilder().with_keypair(Keypair.generate()).with_all_handlers().build()


def _fields(peer, name: str) -> dict:
    h = peer.entity_tree.get(f"entity://{peer.peer_id}/system/type/{name}")
    assert h is not None, f"{name} is not published"
    entity = peer.content_store.get(h)
    assert entity.type == "system/type" and entity.data["name"] == name
    return entity.data["fields"]


def test_compute_error_message_is_optional(peer):
    fields = _fields(peer, "compute/error")
    assert fields["message"] == {"type_ref": "primitive/string", "optional": True}
    assert "optional" not in fields["code"]


def test_delivery_spec_operation_is_optional(peer):
    fields = _fields(peer, "system/delivery-spec")
    assert fields["operation"] == {"type_ref": "primitive/string", "optional": True}
    assert "optional" not in fields["uri"]


def test_execute_response_publishes_budget_consumed(peer):
    fields = _fields(peer, "system/protocol/execute/response")
    assert fields["budget_consumed"] == {"type_ref": "primitive/uint", "optional": True}


def test_system_peer_has_no_peer_id(peer):
    fields = _fields(peer, "system/peer")
    assert "peer_id" not in fields
    assert set(fields) == {"public_key", "key_type"}, fields


# go `-27-b` §2 (G-27b-2): at go an absent `operation` was a functional bug,
# refused a deliver token and dispatched as `""`. At py every read site gets the
# spec through `DeliverySpec.from_dict`, which defaults it. The two rows keep
# that true: the default, and that nothing builds one from wire data any other
# way.


def test_an_absent_delivery_operation_reads_as_receive():
    from entity_core.protocol.delivery import DeliverySpec

    spec = DeliverySpec.from_dict({"uri": "entity://p/system/inbox/x"})
    assert spec.operation == "receive"
    assert spec.to_dict()["operation"] == "receive", "never written as an empty string"


def test_every_delivery_spec_is_parsed_through_from_dict():
    import pathlib
    import re

    root = pathlib.Path(__file__).resolve().parents[2] / "packages"
    direct = [
        f"{p.relative_to(root)}:{n}"
        for p in root.rglob("*.py")
        if p.name != "delivery.py"
        for n, line in enumerate(p.read_text().splitlines(), 1)
        if re.search(r"\bDeliverySpec\((?!\))", line) and not line.lstrip().startswith("#")
    ]
    assert direct == [], f"a DeliverySpec built without from_dict's default: {direct}"
