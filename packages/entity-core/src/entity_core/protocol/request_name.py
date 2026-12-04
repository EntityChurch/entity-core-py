"""§3a's `request` — the name of an envelope, and the closed wrapper it needs.

> **Carried-request DRAFT 6 §12c, DRAFT 7 §12d.** *"`request` = SHA-256 over the
> ECF array `[root.content_hash, k1, k2, …]`. The `k`s are every `included` key,
> in ECF §1.3 order (encoded length, then bytewise). The result is a
> `system/hash` under `0x00`. **Hash the hashes. Never re-hash the content.**"*

.. rubric:: What DRAFT 6 replaced, and why one name instead of two

DRAFT 4's F117 named a request by **the root's** content hash — *"a root whose
content hash the responder can compute is named by that hash, whatever it is
refused for"* — and this seat shipped it. F120 broke it: `request` does not cover
`included`, so a **copy** of a request R with its author's signature altered has
R's root and therefore R's name. A responder refuses the copy and the refusal
names R, and R's caller reads *refused* for a request that ran. Anyone on the
path can make one.

DRAFT 5 answered with a second field (`envelope_hash`) and was withdrawn in a
day: it re-hashed the whole envelope, which is the pass over every message the
*"transport optimization"* removed years ago, and it left the carried case with
two names. DRAFT 6 is the old Merkle form instead — **the hashes the envelope
already carries**, constant size per entity, one name everywhere.

.. rubric:: ⛔ The name is forgeable unless every listed hash BINDS

*"An attacker alters an entry and keeps its key, or the root's `content_hash`
field, or the encoding: the hashes listed are unchanged, so the name would be the
honest one."* (§12c.) So the name is issued **only** when every listed hash binds
and the envelope is canonical — which is why :func:`request_name` is a pure
function of the wire map and the *establishment* is the caller's obligation,
discharged in one place at the receive boundary.

⚠ **That requirement lands on this seat harder than on go or rust, and it is
filed.** py **was** mechanism (b) under §1.8 item 1: the wire `included` keys were
discarded at decode, and 0.8.2.26 blesses that and forbids a check set from
asserting a refusal on an *unreferenced* mis-keyed entry. A name computed over
every `included` key cannot be issued by a peer that does not inspect every
`included` key, so DRAFT 6 **requires mechanism (a)** — see `SA-PY-95`.

.. rubric:: The sender's half is the same function

The caller names the envelope **it wrote**, and accepts a response only if
`request` equals that name. Running the same function over
:meth:`Envelope.to_dict` rather than a second construction is deliberate: this
repo has lost a round to *"one repo, two derivations of one encoding, and the one
that drifted is the one no cohort probe drives"* (§7.4's peer-id varint), and a
caller-side name that drifts from the responder's reads as every response being
forged.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Any

from entity_core.utils.ecf import ALG_ECFV1_SHA256, ecf_encode

__all__ = [
    "ENTITY_WRAPPER_KEYS",
    "ENVELOPE_WRAPPER_KEYS",
    "closed_wrapper_violation",
    "request_name",
    "sort_key_encodings",
]

#: §3.1 — the frame's envelope map holds these and nothing else. `included` only
#: when it has entries (DRAFT 7 §12d, F121).
ENVELOPE_WRAPPER_KEYS: frozenset[str] = frozenset({"root", "included"})

#: §1.1 — ``Entity := {type, data, content_hash}``, and *"all entities MUST
#: include `content_hash`"*. Nothing else, in an entity map **directly in the
#: frame's wrapper**.
#:
#: ⚠ **`uri` is NOT in this set and this peer used to emit it.**
#: :meth:`entity_core.protocol.entity.Entity.to_dict` models a top-level `uri`
#: key and writes it when set. §1.1's grammar has three members and the core
#: spec defines no entity-level `uri` anywhere (§1.4 is about the `uri` *inside*
#: an EXECUTE's `data`); it is local legacy, and under DRAFT 7 it is a key a
#: conformant peer refuses. The send-side gate below is what makes that
#: unshippable rather than discovered by a counterpart.
ENTITY_WRAPPER_KEYS: frozenset[str] = frozenset({"type", "data", "content_hash"})


def sort_key_encodings(keys: list[bytes]) -> list[bytes]:
    """`included` keys in ECF §1.3 order: encoded length first, then bytewise.

    > **ECF §1.3 / RFC 8949 §4.2.3 (*Length-First Map Key Ordering*), NOT
    > §4.2.1.** *"The two orderings coincide for pure text keys and diverge for
    > keys of different CBOR major types."*

    ⚠ **Length-first over the ENCODINGS, not bytewise over the key contents**,
    and go's discriminating pair is the whole reason to say so: a 33-byte key
    beginning `0x00 0xff` and a 49-byte key beginning `0x00 0x00`. Sorting the
    raw key bytes puts the 49-byte one first; sorting their encodings — which
    carry the length in the head — puts the 33-byte one first. A cohort that
    disagreed here would disagree on the name of every mixed-format envelope and
    agree on every single-format one, which is a divergence a same-home test
    cannot see.

    The two keys are compared by ``(len(encoding), encoding)``. For byte strings
    the second term alone would do — CBOR puts the length in the head, so
    head-then-content bytewise *is* length-first — and the tuple is written out
    anyway because the equivalence is a property of this major type and not of
    the rule.
    """
    return sorted(keys, key=lambda k: (len(ecf_encode(k)), ecf_encode(k)))


def request_name(wire: Mapping[str, Any] | Any) -> bytes | None:
    """This envelope's `request` name, or ``None`` if it has none to give.

    ``wire`` is the envelope **as it travels**: ``{"root": …}`` with an optional
    ``"included"`` map keyed by content hash. On the receive side that is the
    decoded frame; on the send side it is :meth:`Envelope.to_dict`.

    ``None`` means *there is no name*, which happens only for a root carrying no
    usable `content_hash`. **It does not mean the envelope established** — this
    function hashes what it is given and makes no claim about binding. The
    establishment is the boundary's, and a caller that issues a name without it
    has reopened F120 (§12c: *"the name is issued only when every listed hash
    binds and the envelope is canonical"*).

    ⚠ **Always `0x00`/SHA-256, on every home format.** DRAFT 6 fixes the name's
    own format code while the *elements* are 33 or 49 bytes as they arrived, so a
    SHA-384 peer's envelope still has a 33-byte name. A name authored under the
    home format would make the same envelope have two names at two peers, which
    is the one property the name exists to deny.
    """
    if not isinstance(wire, Mapping):
        return None
    root = wire.get("root")
    if not isinstance(root, Mapping):
        return None
    root_hash = root.get("content_hash")
    if not isinstance(root_hash, (bytes, bytearray)) or not root_hash:
        return None

    included = wire.get("included")
    keys: list[bytes] = []
    if isinstance(included, Mapping):
        for key in included:
            if not isinstance(key, (bytes, bytearray)):
                # A non-bstr `included` key is not a `system/hash`, so the
                # envelope does not establish and never reaches a name. Refusing
                # here as well would be a second verdict on one input.
                return None
            keys.append(bytes(key))

    preimage = ecf_encode([bytes(root_hash), *sort_key_encodings(keys)])
    return bytes([ALG_ECFV1_SHA256]) + hashlib.sha256(preimage).digest()


def closed_wrapper_violation(wire: Any) -> str | None:
    """The frame wrapper's shape (DRAFT 7 §12d / §3.1). ``None`` if it is legal.

    > *"The **envelope map** holds `root` and, **only when it has entries**,
    > `included`. Nothing else. Each **entity map directly in it** (the root, and
    > each `included` value) holds `type`, `data`, `content_hash`. Nothing else.
    > **Match keys on their encoded bytes** — a byte string or an integer
    > spelling `root` is not `root`. Anything else → `400 invalid_request` with
    > no `request`."*

    .. rubric:: Why CLOSED and not MUST-ignore, which is the question worth asking

    §2.10 open typing says an entity is never refused for an unknown field, and
    ADR-0002 makes unknowns MUST-ignore. Both are about fields **in `data`**, and
    their reason is that the hash covers them. **The frame's wrapper is covered
    by no hash** (§3.1's transport optimization: the envelope's own hash stopped
    being validated on the wire), so an extra key beside `root` is unauthenticated
    bytes travelling under an honest envelope's name. MUST-ignore would make
    *"one name, one judgment"* a claim about every seat's decoder, and one strict
    decoder anywhere reopens F120. Closed makes it a check at the single site that
    issues the name, run by the party the name protects. arch ruled it at §12d and
    answered the open-typing question there directly.

    **Scope: the frame's own wrapper, and nothing deeper.** An envelope or an
    entity carried **inside `data`** stays open (§2.10) — a `system/envelope` in
    `data` is hashed, so its wrapper is covered and the argument above does not
    reach it. Getting that scope wrong is how this check would break `ext/inbox`'s
    carried requests, which is the one thing it must not do.

    .. rubric:: ⚠ Run on the SEND side too

    The same predicate gates what this peer writes, because the failure mode is
    silent: an entity map carrying a `uri` (see :data:`ENTITY_WRAPPER_KEYS`)
    produces a frame every DRAFT 7 peer refuses **with no name**, so the caller
    sees a timeout and not a code. One derivation, both directions — the standing
    discipline after §7.4's two framings of one encoding.
    """
    if not isinstance(wire, Mapping):
        return f"frame is not an envelope map: {type(wire).__name__}"

    for key in wire:
        # "Match keys on their encoded bytes": in a decoded CBOR map a text key
        # is `str` and a byte-string key is `bytes`, so an `int` or a `bytes`
        # spelling `root` is simply not the text key `root` and lands here.
        if not isinstance(key, str) or key not in ENVELOPE_WRAPPER_KEYS:
            return (
                f"envelope map carries {key!r}, which is not `root` or "
                "`included` (§3.1; the wrapper is closed, DRAFT 7 F121)"
            )
    if "root" not in wire:
        return "envelope map has no `root` (§3.1)"

    if "included" in wire:
        included = wire["included"]
        if not isinstance(included, Mapping):
            return (
                "envelope `included` is not a map: "
                f"{type(included).__name__} (§3.1)"
            )
        if not included:
            return (
                "envelope carries `included` with no entries; an envelope with "
                "nothing to include is written `{root}` (DRAFT 7 F121/F122)"
            )

    entity_maps: list[tuple[str, Any]] = [("root", wire.get("root"))]
    if isinstance(wire.get("included"), Mapping):
        for key, value in wire["included"].items():
            label = key.hex() if isinstance(key, (bytes, bytearray)) else repr(key)
            entity_maps.append((f"included[{label[:16]}…]", value))

    for label, entity in entity_maps:
        if not isinstance(entity, Mapping):
            return (
                f"{label} is not an entity map: {type(entity).__name__} (§1.1)"
            )
        for key in entity:
            if not isinstance(key, str) or key not in ENTITY_WRAPPER_KEYS:
                return (
                    f"{label} carries {key!r}, which is not `type`, `data` or "
                    "`content_hash` (§1.1's three members; the wrapper is "
                    "closed, DRAFT 7 F121)"
                )
    return None
