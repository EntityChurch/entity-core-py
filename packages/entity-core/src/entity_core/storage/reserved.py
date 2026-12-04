"""S-10's signature slots: a verified binding is never displaced.

> *"A signature is bound at its invariant pointer only after it verifies. A
> slot holding one that does not verify is reclaimed by one that does; **a
> verified binding is never displaced**."*

A signature slot is grow-only in exactly that sense: once something that
verified landed there, nothing may overwrite it. S-10's own reclaim case — a
slot holding a signature that does **not** verify may be taken by one that
does — is handled in the S-10 bind path, which passes the replacement here
only after it has decided the incumbent was never valid.

.. rubric:: ⚠ The four revocation stores are GONE from this reservation

S-7 (rev 4) reserved `system/capability/revocations/`,
`system/capability/withdrawals/`, `system/peer/revocations/`,
`system/peer/successions/` *"and the signature slots S-10 governs"*, and this
module refused an unbind or a displacing overwrite at all five.

**Revisions 12 and 14 delete the four.** Two of them have no writer left at
all — withdrawals and peer-key revocation/succession are S-7's withdrawal
mechanism, S-9 and S-14, every one withdrawn. And for markers the proposal
now says the **opposite** of a reservation, in two places:

* S-7: *"A marker is written by `revoke` under the capability handler's own
  grant; **raw `tree:put` there is allowed as everywhere**, and unbinding a
  marker restores what it revoked."*
* A-52, the sentence revision 14 added: *"Write authority over
  `system/capability/revocations/` is authority to restore anything
  revoked."* Granted *"as you would grant administration"* — and with **no
  content check added to `tree:put`**.

So un-revocation by write authority is now a stated property of the design
rather than a hole this module closed. Refusing the unbind here would make
this peer refuse a write the text allows.
"""

from __future__ import annotations

__all__ = [
    "SIGNATURE_SLOT_SEGMENT",
    "GrowOnlyError",
    "is_grow_only",
    "grow_only_refusal",
]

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
            f"{uri} holds a verified signature binding (S-10) and {reason} "
            "(403 permission_denied)",
        )
        self.uri = uri
        self.reason = reason


def is_grow_only(uri: str) -> bool:
    """Whether ``uri`` is an S-10 signature slot.

    Takes a normalized or peer-relative URI. The test is on **segment
    boundaries**, so a sibling subtree whose name merely starts with
    `system/signature` does not inherit the refusal.
    """
    if not uri:
        return False
    normalized = uri.strip("/")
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
        return None  # a first write is the binding itself
    kind = "a verified signature binding (S-10)"
    if new_hash is None:
        return f"an unbind would remove {kind}"
    if bytes(previous_hash) == bytes(new_hash):
        return None  # idempotent redelivery
    return (
        f"an overwrite would displace {kind} "
        f"({previous_hash.hex()[:16]}… → {new_hash.hex()[:16]}…)"
    )
