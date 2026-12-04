"""Hand-built wire frames for the probes that drive the receive boundary.

⛔ **WHY THIS MODULE EXISTS, AND IT IS A FINDING RATHER THAN A CONVENIENCE.**

Every probe in this suite that drives the decode boundary built its frame as a
raw dict literal, and **all of them wrote two things a conformant sender never
writes**: `included: {}` (DRAFT 7 F121/F122 — an envelope with nothing to include
is written `{root}`) and a root with **no `content_hash`** (§1.1's *"all entities
MUST include `content_hash`"*, arch F119). Under carried-request DRAFT 7 both are
refused, so every one of those probes was asserting a verdict about the *fixture*
rather than about the thing under test — and the fixtures agreed with the
defective decoder, which is the class `AGENTS.md` records as *"a test written
from the implementation rather than from the text cannot witness this class."*

go hit the same thing in their own tree the same week (*"I also fixed a probe of
ours that was writing `included: {}` as filler; that was the go frame keystone
asked about"*), which makes it two of three seats.

So the legal shapes live here, once. A probe that wants an **illegal** shape says
so by name — :func:`frame_with_extra_envelope_key` and friends — and the illegal
frames are built by mutating a legal one, so a probe can never be illegal by
accident in a second way it did not mean.
"""

from __future__ import annotations

import struct
from typing import Any

from entity_core.protocol.entity import Entity
from entity_core.protocol.envelope import Envelope
from entity_core.protocol.messages import Execute
from entity_core.utils.ecf import ecf_encode

__all__ = [
    "frame",
    "frame_with_empty_included",
    "frame_with_extra_entity_key",
    "frame_with_extra_envelope_key",
    "frame_with_integer_envelope_key",
    "frame_with_unhashed_root",
    "legal_wrapper",
    "root_entity",
    "valid_execute_frame",
    "valid_execute_wrapper",
]


def frame(payload: bytes) -> bytes:
    """One length-prefixed frame (§1.6)."""
    return struct.pack(">I", len(payload)) + payload


def root_entity(type_name: str, data: dict[str, Any]) -> dict[str, Any]:
    """An entity map in §1.1's shape — `{type, data, content_hash}`, hashed.

    ⚠ Built through :class:`Entity` rather than by writing a `content_hash`
    literal, so the hash is right by construction and a probe that means to test
    a *bad* hash has to break it on purpose.
    """
    return Entity(type=type_name, data=data).to_dict(include_hash=True)


def legal_wrapper(
    root: dict[str, Any], included: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """The frame wrapper a conformant sender writes (§3.1, DRAFT 7 §1)."""
    return Envelope(root=root, included=list(included or [])).to_dict()


def valid_execute_wrapper(
    request_id: str,
    *,
    uri: str = "entity://x/system/tree",
    operation: str = "get",
) -> dict[str, Any]:
    """A structurally valid EXECUTE frame's wrapper.

    ``Execute.TYPE`` is read from the protocol module rather than written as a
    literal: an earlier draft of these probes spelled it ``"system/execute"`` and
    every *"valid"* frame was silently taking the **wrong-root-type** branch, so
    the arm (f) rows were proving that a connection survives a refusal by driving
    two more refusals.

    It is refused at the **request** layer — with no handshake, §4.2/§5.2a answer
    ``401 authentication_failed`` (CE-1). That is the point: any answer carrying
    this ``request_id`` proves the frame was *admitted* and the connection lived.
    """
    return legal_wrapper(root_entity(Execute.TYPE, {
        "request_id": request_id,
        "uri": uri,
        "operation": operation,
    }))


def valid_execute_frame(request_id: str, **kwargs: Any) -> bytes:
    return frame(ecf_encode(valid_execute_wrapper(request_id, **kwargs)))


# ---------------------------------------------------------------------------
# The illegal wrappers, each by the name of what makes it illegal. DRAFT 7 §1 /
# §12d's F121 shapes, which go's `session_wrapper_closed_extra_keys_name_nothing`
# drives as ①–④.
# ---------------------------------------------------------------------------


def frame_with_extra_envelope_key(
    request_id: str = "req-extra-key", key: str = "extra",
) -> bytes:
    """① a text key in the envelope map beside `root`/`included`."""
    wrapper = valid_execute_wrapper(request_id)
    wrapper[key] = 1
    return frame(ecf_encode(wrapper))


def frame_with_integer_envelope_key(request_id: str = "req-int-key") -> bytes:
    """① an **integer** key — *"match keys on their encoded bytes"*."""
    wrapper: dict[Any, Any] = dict(valid_execute_wrapper(request_id))
    wrapper[7] = "x"
    return frame(ecf_encode(wrapper))


def frame_with_extra_entity_key(request_id: str = "req-entity-key") -> bytes:
    """② a key in the root's entity map beside `type`/`data`/`content_hash`.

    ⚠ `uri` is used deliberately: it is the key this peer's own
    :meth:`Entity.to_dict` can still emit, so this shape is reachable from local
    construction and not only from a hostile sender.
    """
    wrapper = valid_execute_wrapper(request_id)
    wrapper["root"] = {**wrapper["root"], "uri": "system/tree"}
    return frame(ecf_encode(wrapper))


def frame_with_empty_included(request_id: str = "req-empty-included") -> bytes:
    """④ `{root, included: {}}` — one name, two envelopes (F121)."""
    wrapper = valid_execute_wrapper(request_id)
    wrapper["included"] = {}
    return frame(ecf_encode(wrapper))


def frame_with_unhashed_root(
    request_id: str = "req-no-hash", type_name: str | None = None,
) -> bytes:
    """A root with no `content_hash` — arch F119, *"never run it"*.

    ``type_name=None`` omits `type` as well, which is DRAFT 6 §3's *"no `type`,
    or a `type` that is not text"* row.
    """
    root: dict[str, Any] = {"data": {"request_id": request_id}}
    if type_name is not None:
        root["type"] = type_name
    return frame(ecf_encode({"root": root}))
