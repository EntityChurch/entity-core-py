"""§9.5: *"A core block determines its published entity `[MUST]`"*.

go's oracle compares the 54 floor types to their blocks exactly since
`227ca862` (arch `-08-r` §1): `extends`, the field set, and every field-spec
member, where it had flattened and only WARNed. At `a72593ae` three of py's
were not their blocks. Each row below holds the block as
`ENTITY-CORE-PROTOCOL.md` 0.8.4.13 writes it.

- `system/handler` (§3.7): `-J` folded at 0.8.4.13 and the block gained
  `expression`. py stored it from `-J`'s build and published the 0.8.4.12
  block until the fold.

- `system/handler/manifest` (§3.7): no `extends`, and `pattern` optional. py
  published `extends: system/handler/interface` (go had the same defect).
- `system/protocol/connect/session-proof` (§3.8): `channel` and
  `declarations` required. py published both optional, from when go had not
  built them; this peer emits both.
- `system/protocol/error` (§3.3): `code` and `message`. py published five
  more optional fields that extensions carry on an error (`rejected_marker`,
  `now`, `bound`, `missing_hash`, `declared_by`). They are still emitted where
  their extension says so; the core block is what is published.
"""

from __future__ import annotations

import pytest

from entity_core.types.definitions import get_all_type_entities

_BLOCKS = {
    "system/handler": {
        "name": "system/handler",
        "fields": {
            "interface": {"type_ref": "system/tree/path"},
            "max_scope": {"array_of": {"type_ref": "system/capability/grant-entry"}, "optional": True},
            "internal_scope": {"array_of": {"type_ref": "system/capability/grant-entry"}, "optional": True},
            "constraint_keys": {"array_of": {"type_ref": "primitive/string"}, "optional": True},
            "expression_path": {"type_ref": "system/tree/path", "optional": True},
            "expression": {"type_ref": "system/hash", "optional": True},
        },
    },
    "system/handler/manifest": {
        "name": "system/handler/manifest",
        "fields": {
            "pattern": {"type_ref": "system/tree/path", "optional": True},
            "name": {"type_ref": "primitive/string"},
            "operations": {"map_of": {"type_ref": "system/handler/operation-spec"}},
            "max_scope": {"array_of": {"type_ref": "system/capability/grant-entry"}, "optional": True},
            "internal_scope": {"array_of": {"type_ref": "system/capability/grant-entry"}, "optional": True},
            "constraint_keys": {"array_of": {"type_ref": "primitive/string"}, "optional": True},
            "expression_path": {"type_ref": "system/tree/path", "optional": True},
        },
    },
    "system/protocol/connect/session-proof": {
        "name": "system/protocol/connect/session-proof",
        "fields": {
            "role": {"type_ref": "primitive/string"},
            "peer_id": {"type_ref": "system/peer-id"},
            "binding": {"type_ref": "primitive/bytes"},
            "channel": {"type_ref": "primitive/string"},
            "declarations": {"type_ref": "system/hash"},
        },
    },
    "system/protocol/error": {
        "name": "system/protocol/error",
        "fields": {
            "code": {"type_ref": "primitive/string"},
            "message": {"type_ref": "primitive/string", "optional": True},
        },
    },
}


@pytest.mark.parametrize("name", sorted(_BLOCKS))
def test_the_published_definition_is_the_block(name):
    published = next(e for e in get_all_type_entities() if e.data["name"] == name)
    assert published.data == _BLOCKS[name]
