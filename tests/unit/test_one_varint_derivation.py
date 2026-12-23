"""§7.3's multicodec varint has one derivation in the peer: ``utils/varint.py``.

⛔ **Bit twice, in two shapes.** (1) The peer-id *encoder* wrote fixed bytes
where §7.4 writes varints, so a `0xFE` peer-id decoded with a 33-byte digest
here and a signed grant was void at py and live at go and rust (go `C-15`).
(2) The peer-id *reader*, rewritten after (1), read two bytes at most under a
`uint8` bound §1.5 does not state, so a minimal three-byte `key_type` at
`authenticate` was `invalid_request` where the cohort answers
`unsupported_key_type` (rust found the twin, rust `-09-b` §2 item 1; py
`06fbdeb`). Each time the drifted copy was a second derivation of one
encoding, beside a correct one.

The gate: 7-bit group arithmetic (``& 0x7F`` beside ``0x80`` or ``<< 7`` /
``>> 7``) appears only where it is sanctioned. Two homes are: the codec, and the
conformance emitter, which is a deliberately independent derivation from the
spec text and is pinned against the codec by
``tests/unit/test_peer_id_varint_7_4.py``. Two more files carry the bit pattern
for something that is not a varint, and are named with what it is.
"""

from __future__ import annotations

import re
from pathlib import Path

PACKAGES = Path(__file__).resolve().parents[2] / "packages"
SEVEN_BIT = re.compile(r"&\s*0x7[fF]\b")

SANCTIONED = {
    "utils/varint.py": "the codec",
    "conformance/emit.py": "the emitter's independent derivation, pinned against the codec",
    "peer/websocket_listener.py": "RFC 6455 payload length, not a varint",
    "crypto/strict.py": "an Ed448 encoding's low seven bits (§7.3 strict verification)",
}


def _hits() -> set[str]:
    found = set()
    for path in PACKAGES.rglob("*.py"):
        if SEVEN_BIT.search(path.read_text(encoding="utf-8")):
            rel = path.as_posix().split("/src/")[1].split("/", 1)[1]
            found.add(rel)
    return found


def test_seven_bit_arithmetic_lives_only_where_it_is_sanctioned() -> None:
    stray = sorted(_hits() - set(SANCTIONED))
    assert stray == [], (
        f"7-bit group arithmetic outside the codec: {stray}. Use "
        f"entity_core.utils.varint (encode_leb128 / decode_leb128), or name "
        f"what the bits are if they are not a varint"
    )


def test_every_sanctioned_entry_is_still_needed() -> None:
    stale = sorted(set(SANCTIONED) - _hits())
    assert stale == [], f"sanctioned entries with no hit: {stale}"
