"""T8 row 7 — the content store does not file an entity under a hash it is not.

``ContentStore.put`` keys by ``Entity.compute_hash()``, which returns a carried
``content_hash`` verbatim (§1.8's trust half). So every caller that built an
``Entity`` with a carried hash it had not validated could plant arbitrary
``{type, data}`` at any address — ``system/content:ingest`` was one such caller.
The receive boundaries validate first; this is the guard under all of them, so
a boundary that forgets is refused here rather than silently corrupting the
store. A hash already present short-circuits before the check (H-G3), which
stores nothing and so cannot plant anything.
"""

from __future__ import annotations

import pytest

from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import (
    ContentHashMismatchError,
    ContentStore,
    NotifyingContentStore,
)

_HONEST = Entity(type="custom/honest", data={"value": 1})
_HONEST_HASH = _HONEST.compute_hash()


@pytest.mark.parametrize("store_cls", [ContentStore, NotifyingContentStore])
def test_a_carried_hash_that_does_not_bind_is_refused(store_cls):
    store = store_cls()
    forged = Entity(
        type="custom/forged", data={"value": 2}, content_hash=_HONEST_HASH,
    )
    with pytest.raises(ContentHashMismatchError):
        store.put(forged)
    assert store.get(_HONEST_HASH) is None
    assert len(store) == 0


@pytest.mark.parametrize("store_cls", [ContentStore, NotifyingContentStore])
def test_a_carried_hash_that_binds_is_stored_under_it(store_cls):
    store = store_cls()
    carried = Entity(
        type=_HONEST.type, data=dict(_HONEST.data), content_hash=_HONEST_HASH,
    )
    assert store.put(carried) == _HONEST_HASH
    assert store.get(_HONEST_HASH) is carried
