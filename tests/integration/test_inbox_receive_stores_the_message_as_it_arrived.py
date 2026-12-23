"""EXTENSION-INBOX §3.1, §3.2 step 1: `receive` stores the message entity as it arrived.

§3.1: *"Single `receive` operation accepts any typed entity. The entity's type
carries the semantic information"*; §3.2's pseudocode stores `message_entity`
itself at `inbox_path/<id>`. py re-wrapped any message that was not a
`system/inbox/delivery` as a new delivery holding it in `result`, so a reader
of the inbox path found a delivery where the message should be.

go's RESUME-MERGE-1 (CONTINUATION resume DRAFT 1 R3) found it at oracle
`f4b4340e`: its control resumes a `receive` at an inbox path and reads back
`{a: 1, b: 2, c: 3}`, and py had stored
`{result: {a: 1, b: 2, c: 3}, status: 200, original_request_id: …}`.
"""

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.handlers.context import HandlerContext
from entity_core.protocol.delivery import InboxDelivery
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree

from entity_handlers.inbox import inbox_handler


@pytest.fixture
def world() -> tuple[EmitPathway, HandlerContext]:
    keypair = Keypair.generate()
    emit_pathway = EmitPathway(ContentStore(), EntityTree(keypair.peer_id))
    ctx = HandlerContext(
        local_peer_id=keypair.peer_id,
        remote_peer_id="remote-peer-id",
        handler_grant={},
        caller_capability={},
        emit_pathway=emit_pathway,
    )
    return emit_pathway, ctx


def _stored(emit_pathway: EmitPathway, response: dict):
    stored_at = response["result"]["data"]["stored_at"]
    content_hash = emit_pathway.entity_tree.get(
        emit_pathway.entity_tree.normalize_uri(stored_at)
    )
    assert content_hash is not None, "receive stored nothing"
    return emit_pathway.content_store.get(content_hash)


@pytest.mark.asyncio
async def test_a_message_of_another_type_is_stored_as_itself(world) -> None:
    emit_pathway, ctx = world
    response = await inbox_handler(
        "system/inbox/validate-rm1-c",
        "receive",
        {"type": "app/note", "data": {"a": 1, "b": 2, "c": 3}},
        ctx,
    )
    assert response["status"] == 200
    entity = _stored(emit_pathway, response)
    assert entity.type == "app/note"
    assert entity.data == {"a": 1, "b": 2, "c": 3}, (
        f"the message was re-wrapped: {entity.data!r}"
    )


@pytest.mark.asyncio
async def test_a_delivery_is_stored_with_every_member_it_carried(world) -> None:
    emit_pathway, ctx = world
    data = {
        "original_request_id": "req-1",
        "status": 200,
        "result": {"x": 1},
        "note": "an unknown member is kept",
    }
    response = await inbox_handler(
        "system/inbox/mailbox",
        "receive",
        {"type": InboxDelivery.TYPE, "data": data},
        ctx,
    )
    entity = _stored(emit_pathway, response)
    assert entity.type == InboxDelivery.TYPE
    assert entity.data == data
