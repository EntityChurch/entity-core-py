"""Message envelope with included entities.

The Envelope is the wire format for Entity Core messages.
It contains a root message (the main protocol message) and
an optional list of included entities that are referenced.

V4 Changes:
- content_hash is bytes (algorithm byte + digest)
- included map keys are bytes (the hash)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from entity_core.utils.ecf import Hash, hash_equals, normalize_hash

# Use shared normalize_hash from ecf module
_normalize_hash = normalize_hash


@dataclass
class Envelope:
    """Wire format envelope containing root message and included entities.

    Attributes:
        root: The main protocol message (HELLO, EXECUTE, etc.).
        included: Referenced entities (capabilities, identities, signatures).
    """

    root: dict[str, Any]
    included: list[dict[str, Any]] = field(default_factory=list)
    #: ⭐ **§3a / carried-request DRAFT 6 — this envelope's `request` name**, set
    #: by :func:`entity_core.protocol.framing.admit_decoded_frame` and **only**
    #: there, because that is the one site that has both the wire `included`
    #: keys and the verdict that every one of them binds. ``None`` on every
    #: locally-constructed envelope and on every received frame that did not
    #: establish: *"short of that, the response carries no `request`."*
    #:
    #: ⚠ Excluded from equality: it is a property of the bytes a frame arrived
    #: in, not of the envelope's content, and two envelopes with one name are
    #: one envelope precisely because the name is derived.
    name: bytes | None = field(default=None, compare=False)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for serialization.

        Per spec §4.5: included is a map keyed by hash bytes (33 bytes).

        .. rubric:: ⛔ `included` IS OMITTED WHEN EMPTY, AND THIS WAS AN INTEROP STOP

        > **Carried-request DRAFT 7 §12d (F121, found by arch).** *"`{root}` and
        > `{root, included: {}}` have one name and are two envelopes. **`included`
        > is present only when it has entries.**"*

        This encoder wrote the key unconditionally, under the comment *"always
        include `included` for wire compatibility"* — a sentence with no spec
        behind it that was true of nothing. Under DRAFT 7 the frame's wrapper is
        closed, so a go peer at `8dab8b9` **refuses every request this peer sent**
        with a no-name `400`, and a go caller **discards every response**: the
        caller then waits to its own deadline, so the symptom is a timeout on
        every row rather than a coded refusal. go read it off our source and put
        it first in `ROUTING-2026-10-16-d` §0 item 2 — *"go↔py does not work
        until that one encoder changes."* rust omitted it all along.

        ⚠ **arch's stated reason for the rule is false, and that is F122** —
        *"no request meets it honestly, since every request carries its author's
        signature in `included`"*. `ping` and an unauthored read have no author
        and so nothing to carry; this peer sends both. (`renew` was the third
        until core `-E` E1 made it carry a session proof.) The **rule**
        is right and uniform (one value, one encoding — ECF's own principle
        applied to the wrapper); only the reason needed replacing, and go carries
        that to arch as Q-4.

        Returns:
            Dictionary suitable for CBOR serialization.
        """
        result: dict[str, Any] = {"root": self.root}
        if self.included:
            # Convert list to dict keyed by hash bytes for wire format
            # Per spec §4.5: hash on wire is bytes (algorithm byte + digest)
            included_dict: dict[bytes, dict[str, Any]] = {}
            for entity_dict in self.included:
                # Use existing content_hash if present (for received entities)
                # Only compute if missing (for entities we created)
                if "content_hash" in entity_dict:
                    entity_hash = entity_dict["content_hash"]
                    # Ensure it's bytes for the key
                    key = _normalize_hash(entity_hash)
                    if key is not None:
                        included_dict[key] = entity_dict
                else:
                    from entity_core.protocol.entity import Entity
                    entity = Entity.from_dict(entity_dict)
                    h = entity.compute_hash()
                    wire_entity = entity_dict.copy()
                    wire_entity["content_hash"] = h
                    included_dict[h] = wire_entity
            result["included"] = included_dict
        return result

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Envelope:
        """Create Envelope from dictionary.

        Per spec §3.1: included is a map keyed by system/hash.
        Keys are bytes in V4.

        Args:
            d: Dictionary with root and optional included.

        Returns:
            An Envelope instance.
        """
        included_raw = d.get("included", {})

        # Wire `included` is a map {hash: entity, ...}; internal repr is a list.
        if isinstance(included_raw, dict):
            included = list(included_raw.values())
        else:
            included = []

        return cls(
            root=d["root"],
            included=included,
        )

    def find_included(self, hash_ref: bytes | str | dict[str, Any]) -> dict[str, Any] | None:
        """Find an included entity by its hash.

        Uses the content_hash from the received entity - does NOT recompute.
        Entities should have been validated on receipt.

        Args:
            hash_ref: The hash to search for (bytes, string, or structured).

        Returns:
            The matching entity dict, or None if not found.
        """
        # Normalize the search key to bytes
        search_hash = _normalize_hash(hash_ref)
        if search_hash is None:
            return None

        for entity_dict in self.included:
            # Use the content_hash from the wire (validated on receipt)
            # Do NOT recompute - that could produce different results
            entity_hash = entity_dict.get("content_hash")
            if entity_hash is not None:
                entity_hash_normalized = _normalize_hash(entity_hash)
                if hash_equals(entity_hash_normalized, search_hash):
                    return entity_dict
        return None

    def find_signature_for_target(self, target_hash: bytes | str | dict[str, Any]) -> dict[str, Any] | None:
        """Find a signature entity that signs the given target.

        V4 target-matching: scan included entities for a signature
        whose data.target matches the target_hash.

        Args:
            target_hash: The target hash to find a signature for.

        Returns:
            The matching signature entity dict, or None if not found.
        """
        target_normalized = _normalize_hash(target_hash)
        if target_normalized is None:
            return None

        for entity_dict in self.included:
            # Check if this is a signature entity
            if entity_dict.get("type") == "system/signature":
                sig_data = entity_dict.get("data", {})
                sig_target = sig_data.get("target")
                if sig_target is not None:
                    sig_target_normalized = _normalize_hash(sig_target)
                    if hash_equals(sig_target_normalized, target_normalized):
                        return entity_dict
        return None

    def signatures_by_signer(
        self,
        target_hash: bytes | str | dict[str, Any],
        signer_hash: bytes | str | dict[str, Any],
    ) -> list[dict[str, Any]]:
        """EVERY signature over *target_hash* by *signer_hash* — **F159**.

        §5.2 (0.8.3.29): a verification by a named signer is true when
        **any** such signature verifies. The two singular finders beside
        this one locate a candidate and cannot decide a verification,
        because `included` is outside the signed root and a planted entry
        is located first. Every verification decision uses this one.
        """
        target_normalized = _normalize_hash(target_hash)
        signer_normalized = _normalize_hash(signer_hash)
        if target_normalized is None or signer_normalized is None:
            return []

        out: list[dict[str, Any]] = []
        for entity_dict in self.included:
            if entity_dict.get("type") != "system/signature":
                continue
            sig_data = entity_dict.get("data", {})
            if not isinstance(sig_data, dict):
                continue
            sig_target = sig_data.get("target")
            sig_signer = sig_data.get("signer")
            if sig_target is None or sig_signer is None:
                continue
            if not hash_equals(_normalize_hash(sig_target), target_normalized):
                continue
            if not hash_equals(_normalize_hash(sig_signer), signer_normalized):
                continue
            out.append(entity_dict)
        return out

    def find_signature_by_signer(
        self,
        target_hash: bytes | str | dict[str, Any],
        signer_hash: bytes | str | dict[str, Any],
    ) -> dict[str, Any] | None:
        """Find a signature entity that signs the given target by a specific signer.

        PROPOSAL-MULTISIG-CORE-PRIMITIVE §4.0: multi-sig verification needs to
        locate signatures by *both* target and signer, since multiple
        constituents sign the same target. This is the by-signer variant of
        `find_signature_for_target`.

        Args:
            target_hash: The target hash to find a signature for.
            signer_hash: The identity hash of the required signer.

        Returns:
            The matching signature entity dict, or None if not found.
        """
        target_normalized = _normalize_hash(target_hash)
        signer_normalized = _normalize_hash(signer_hash)
        if target_normalized is None or signer_normalized is None:
            return None

        for entity_dict in self.included:
            if entity_dict.get("type") != "system/signature":
                continue
            sig_data = entity_dict.get("data", {})
            sig_target = sig_data.get("target")
            sig_signer = sig_data.get("signer")
            if sig_target is None or sig_signer is None:
                continue
            if not hash_equals(_normalize_hash(sig_target), target_normalized):
                continue
            if not hash_equals(_normalize_hash(sig_signer), signer_normalized):
                continue
            return entity_dict
        return None
