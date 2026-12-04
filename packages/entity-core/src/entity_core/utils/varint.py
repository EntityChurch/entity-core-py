"""Multicodec-style LEB128 varint codec per V7 §7.3.

V7 v7.67 §5 ties two normative properties to this codec:

1. **Multi-byte decode mandatory** — encodings with leading-byte ``≥ 0x80``
   are normal multi-byte LEB128 sequences and impls MUST decode them
   correctly even when no current production allocation exceeds ``0x7F``.
2. **Value 255 reserved** on both the ``key_type`` axis and the
   ``content_hash_format`` axis — SHALL NOT be allocated as an algorithm
   code. The LEB128 encoding of value 255 happens to be the two-byte
   sequence ``0xFF 0x01`` (``0xFF`` has the continuation bit set; ``0x01``
   carries the high bits); what's forbidden is the integer value 255.

Codes 0–127 encode as a single byte (no continuation bit); codes ≥ 128
chain with the continuation bit (MSB) set on every non-final byte. Not
the same as CBOR's argument encoding — CBOR uses major-type-bits +
fixed-length argument, multicodec chains 7-bit groups.
"""

from __future__ import annotations


def encode_leb128(n: int) -> bytes:
    """Encode a non-negative integer as a multicodec-style LEB128 varint.

    Single-byte happy path for ``n < 0x80``; multi-byte sequences chain
    7-bit groups with the continuation bit (MSB) on every non-final byte.
    """
    if n < 0:
        raise ValueError(f"negative varint not supported: {n}")
    if n < 0x80:
        return bytes([n])
    out = bytearray()
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


class NonMinimalVarintError(ValueError):
    """A varint carrying a value some shorter encoding also carries (Y-2).

    A distinct class because the two refusals it feeds answer **different
    codes**: in a ``peer_id`` the value *does not decode* and in a
    ``content_hash`` it *is not a hash* — both ``400 invalid_request`` — where
    an unallocated-but-minimal code is ``400 unsupported_content_hash_format``
    / step 7's ``unsupported_key_type``. A caller that cannot tell the two
    apart answers the wrong one, which is how ``0x80 0x00`` got read as the
    allocated format ``0x00`` here with a two-byte prefix.
    """


def decode_leb128(data: bytes, *, offset: int = 0, max_bytes: int = 9) -> tuple[int, int]:
    """Decode a multicodec-style LEB128 varint from ``data`` starting at
    ``offset``; return ``(value, bytes_consumed)``.

    ``max_bytes`` caps the chain length at 9 bytes, which is now the
    normative bound as well as a practical one (Y-2).

    **One encoding per value, MUST (post-`0.8.3.25` Y-2).** A varint of more
    than one byte whose final byte is ``0x00`` carries a value the shorter
    encoding already carries, and is **malformed**:
    :class:`NonMinimalVarintError`. Without this, one identity has two
    ``peer_id`` strings and one content hash two byte strings — and a `peers`
    scope that matches by byte equality then excludes a peer at a seat that
    compares bytes and admits it at a seat that decodes first. That is a
    cross-peer split on an exclusion, which is why minimality is the
    *decoder's* rule and not the encoder's alone.

    Raises ``ValueError`` on truncated input (continuation bit set at the
    last byte read), on a chain longer than ``max_bytes``, and
    :class:`NonMinimalVarintError` on a non-minimal encoding.
    """
    if offset >= len(data):
        raise ValueError(f"varint truncated: no bytes at offset {offset}")
    value = 0
    shift = 0
    consumed = 0
    while consumed < max_bytes:
        if offset + consumed >= len(data):
            raise ValueError(
                f"varint truncated at byte {consumed}: continuation bit set "
                f"but no further bytes available"
            )
        b = data[offset + consumed]
        value |= (b & 0x7F) << shift
        consumed += 1
        if (b & 0x80) == 0:
            # Y-2: the terminating group of a multi-byte chain must carry at
            # least one bit, or a shorter encoding said the same thing.
            if consumed > 1 and b == 0x00:
                raise NonMinimalVarintError(
                    f"non-minimal varint: {consumed} bytes terminating in 0x00 "
                    f"encodes {value}, which {value.bit_length() // 7 + 1} "
                    "byte(s) already encode (Y-2: one encoding per varint)"
                )
            return value, consumed
        shift += 7
    raise ValueError(
        f"varint exceeds maximum {max_bytes} bytes; refusing to decode"
    )
