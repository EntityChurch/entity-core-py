"""The grow-only reservation — S-7, proposal `POST-0.8.3.25` revisions 4–5.

> *"Markers are written only by revocation; the tree handler refuses, for
> **every** caller, a `put` or delete that would unbind or overwrite an entry
> under `system/capability/revocations/` (`403 permission_denied`) … **The
> reservation binds every write path, not one handler**: it is enforced where
> every bind passes — `tree`, merge, revision, `system/handler`'s
> `unregister`, and every handler that writes. A merge that writes the index
> directly does not bypass it."*

.. rubric:: Why the predicate lives here and not in the tree handler

A revocation is a fact that only accumulates, so its record must only grow,
and **it must be the one thing a verifier reads** (S-7 deletes the storage-path
check for exactly this reason). A record that can be unbound is not an
authority — and *"the tree handler refuses it"* is a check on one of at least
five write paths. `entity-core-go` found the same thing from the other
direction: its single tree-bind choke point was where S-10's verify-before-bind
had to go, and *"a deny entry the operator writes through `tree:put` ends
sessions too"* only works if the hook sits where **every** bind passes.

So the enforcement point is :class:`~entity_core.storage.emit.EmitPathway`'s
`emit`/`emit_hash` and :meth:`EntityTree.remove`, with this module holding the
predicate. The handler tier still pre-checks, because a pre-check produces the
wire code with a message naming the subtree; the choke point is what makes the
absence of a pre-check a loud failure rather than a bypass.

.. rubric:: Grow-only is not write-once

Three dispositions, and conflating any two of them breaks something:

* **a first write** — creating an entry where none exists — is the revocation
  itself, and is **allowed**;
* **the identical hash again** is idempotent and **allowed**, because a
  revocation delivered twice (in two envelopes' `included`, say) must not
  become an error;
* **a different hash, or an unbind** is refused. That covers `put(path, null)`,
  a delete, a revision revert that would restore the pre-marker state, and a
  merge writing the index directly.

.. rubric:: The five subtrees, and why signature slots are among them

S-7 (rev 4) names `system/capability/revocations/`,
`system/capability/withdrawals/`, `system/peer/revocations/`,
`system/peer/successions/` *"and the signature slots S-10 governs."* The last
one reads oddly next to four revocation stores until you read S-10: *"a
verified binding is never displaced."* A signature slot is grow-only in the
same sense — once something verified landed there, nothing may overwrite it —
and the two rules enforce each other. S-10's own reclaim case (a slot holding
a signature that does **not** verify may be taken by one that does) is
therefore handled in the S-10 bind path, which passes the replacement here
only after it has decided the incumbent was never valid.
"""

from __future__ import annotations

__all__ = [
    "GROW_ONLY_PREFIXES",
    "SIGNATURE_SLOT_SEGMENT",
    "GrowOnlyError",
    "is_grow_only",
    "grow_only_refusal",
]

#: The four revocation stores. Each is matched as a **path segment prefix** on
#: the normalized URI, so `/{peer}/system/capability/revocations/{hex}` and the
#: peer-relative spelling both match.
GROW_ONLY_PREFIXES: tuple[str, ...] = (
    "system/capability/revocations/",
    "system/capability/withdrawals/",
    "system/peer/revocations/",
    "system/peer/successions/",
)

#: The S-10 signature slots, which are keyed by target hash under a signer's
#: namespace (`…/system/signature/{hex(target)}`) rather than sitting under one
#: fixed prefix — hence a segment test rather than a prefix.
SIGNATURE_SLOT_SEGMENT = "system/signature/"


class GrowOnlyError(PermissionError):
    """A write that would unbind or overwrite a reserved entry.

    A ``PermissionError`` because the wire code is `403 permission_denied`
    (ruled: go `-06-f` §4, §10.2) and because a write path that reaches this
    without a pre-check should fail loudly rather than return a status its
    caller may drop.
    """

    def __init__(self, uri: str, reason: str) -> None:
        super().__init__(
            f"{uri} is under the S-7 grow-only reservation and {reason} "
            "(403 permission_denied)",
        )
        self.uri = uri
        self.reason = reason


def is_grow_only(uri: str) -> bool:
    """Whether ``uri`` falls under the reservation.

    Takes a normalized or peer-relative URI. The test is on **segment
    boundaries**: a path like `system/capability/revocations-archive/x` is not
    reserved, and a sibling subtree whose name merely starts with a reserved
    one must not inherit the refusal.
    """
    if not uri:
        return False
    normalized = uri.strip("/")
    for prefix in GROW_ONLY_PREFIXES:
        if normalized.startswith(prefix) or f"/{prefix}" in f"/{normalized}":
            return True
    return (
        normalized.startswith(SIGNATURE_SLOT_SEGMENT)
        or f"/{SIGNATURE_SLOT_SEGMENT}" in f"/{normalized}"
    )


def grow_only_refusal(
    uri: str,
    previous_hash: bytes | None,
    new_hash: bytes | None,
) -> str | None:
    """The reason this write is refused, or ``None`` when it is allowed.

    Args:
        uri: The path being written (normalized or peer-relative).
        previous_hash: What is bound there now, or ``None``.
        new_hash: What the write would bind, or ``None`` for an unbind.
    """
    if not is_grow_only(uri):
        return None
    if previous_hash is None:
        if new_hash is None:
            # Unbinding something that is not there changes nothing, and
            # refusing it would turn an idempotent cleanup into an error.
            return None
        return None  # a first write IS the revocation
    # The two families get different wording, because the remedies differ and
    # a message naming the wrong one sends the reader to the wrong rule. A
    # signature slot refusal is S-10 (*"a verified binding is never
    # displaced"*); the four revocation stores are S-7's grow-only set.
    kind = (
        "a verified signature binding (S-10)"
        if SIGNATURE_SLOT_SEGMENT in f"/{uri.strip('/')}"
        else "a revocation record (S-7)"
    )
    if new_hash is None:
        return f"an unbind would remove {kind}"
    if bytes(previous_hash) == bytes(new_hash):
        return None  # idempotent redelivery
    return (
        f"an overwrite would displace {kind} "
        f"({previous_hash.hex()[:16]}… → {new_hash.hex()[:16]}…)"
    )
