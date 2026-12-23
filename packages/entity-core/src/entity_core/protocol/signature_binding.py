"""Core §3.5's read recipe — **the fields locate, the math judges.**

Post-`0.8.3.30` C, items 1, 2 and 2a:

> *"To find whether Peer B signed an entity with content hash H: construct path
> `bob_id/system/signature/{hex(H)}`, get the entity at the path, and verify its
> `signature` bytes over H under B's key, dispatched from B's `key_type`. **The
> fields locate; the math judges.** At a pointer no field of the entity is
> compared, its `type` included: the path already names B and H, and the bytes
> verify over H under B's key or they do not. … In `included`, a candidate is a
> `system/signature` whose `target` is H and whose `signer` is B, and nothing
> else carried is one."*

.. rubric:: Why each place has exactly ONE locator, and they are different

**At a pointer the path is the locator.** It already names B and H, so there is
nothing left for a field to decide — and `target`, `signer` and the removed
`algorithm` all sit **outside** the signature bytes, so anyone holding the
entity can rewrite them. A comparison against a field a third party controls
can only refuse a genuine signature and can never admit a false one, which the
math already refuses. That asymmetry is the whole argument, and F173 is what
the comparisons cost: P's own signature bytes, `signer` relabelled by a passer-by,
read at P's pointer as *"P did not sign T"*.

**In `included` the fields are the locator**, because there is no path. A reader
that instead verified every carried signature against every key it needs would
find a relabel that a field-filtering reader does not, and the two would answer
one chain `200` and `403`; it would also verify a number of pairs the caller
chooses. A relabel carried in `included` is a signature filed under the wrong
name, and the holder that has it can carry the honest copy.

.. rubric:: Not found is not unsigned

An empty path, or bytes that do not verify, means **B's signature was not found
there** — never *B did not sign*. A reader that needs it looks in what it holds
or asks for the same path at B or at any peer holding B's tree. Which of those
a caller does is the caller's operation's business, which is why nothing here
returns a verdict about B's conduct.

.. rubric:: ⛔ What this module used to be

S-10's signature slots: *"a signature is bound only after it verifies; a slot
holding one that does not verify is reclaimed by one that does; **a verified
binding is never displaced**"*, plus `0.8.3.30`'s write rule
(`400 signature_path_conflict`), its *held* pointer and the term *signature
slot*. **All of it is withdrawn.** Each rule answered a real finding and each
assumed the rule before it; F173 is what the stack produced, and three drafts
of *fix what a pointer may hold* each closed one free field while the next
review found another. Nothing is permanent at a pointer, so a planted entity
suppresses nothing and arrival order decides nothing. A write under
`system/signature/` is governed by capability like any other path, and the one
way a party other than the peer stores a signature is
:func:`keep_signature` (§6.2, `system/signature:keep`).
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.entity_tree import EntityTree
from entity_core.utils.path import invariant_signature_path

logger = logging.getLogger(__name__)

#: The key types whose verification this specification states **exactly** —
#: C item 7's fourth sentence. A key type is verifiable only once that is
#: true, so an allocated one whose verification is not yet stated (ML-DSA-65)
#: addresses and is addressed and verifies nothing. One tuple, so a second
#: list cannot drift from the advertised set.
VERIFIABLE_KEY_TYPE_BYTES: tuple[int, ...] = (0x01, 0x02)

__all__ = [
    "VERIFIABLE_KEY_TYPE_BYTES",
    "key_type_unverifiable",
    "KeepOutcome",
    "keep_signature",
    "pointer_candidate",
    "signature_bytes_verify",
    "signature_entity_verifies",
    "signature_verifies",
    "signatures_over",
    "signed_by",
]


def signatures_over(
    target_hash: bytes,
    signer_hash: bytes,
    included: Any,
) -> list[dict[str, Any]]:
    """Every candidate in *included* — a `system/signature` whose `target` is
    *target_hash* and whose `signer` is *signer_hash*, **and nothing else**.

    Plural, and that is the whole point: a locator that returns **one**
    candidate cannot be used correctly, because the first match may be the one
    that does not verify (§5.2 `signature_verifies`, F159).

    ⚠ **`included` is where the fields ARE the locator** (C item 2), so the
    three tests here are not the field comparisons item 2 removes — they are
    what makes the candidate set bounded and makes two readers agree on what
    they found. The `type` test belongs to the same job.

    *included* is a hash→entity mapping or an iterable of entity dicts — both
    shapes are in use, and the keys are not read: a signature is located by its
    `data`, never by the key that labels it. (Every key is bound at the receive
    boundary, §1.8 item 1, so nothing is gained by reading one and a site that
    did would not work for a content-store lookup.)
    """
    entries = included.values() if isinstance(included, dict) else (included or [])
    target = _as_hash(target_hash)
    signer = _as_hash(signer_hash)
    if target is None or signer is None:
        return []
    out: list[dict[str, Any]] = []
    for entity in entries:
        if not isinstance(entity, dict) or entity.get("type") != "system/signature":
            continue
        data = entity.get("data")
        if not isinstance(data, dict):
            continue
        if _as_hash(data.get("target")) != target:
            continue
        if _as_hash(data.get("signer")) != signer:
            continue
        out.append(entity)
    return out


def pointer_candidate(
    target_hash: bytes,
    signer_peer_id: str,
    entity_tree: EntityTree,
    content_store: ContentStore,
) -> dict[str, Any] | None:
    """Whatever sits at `/{signer_peer_id}/system/signature/{hex(target)}`.

    ⛔ **NO FIELD IS COMPARED, the `type` included** (C item 2). The path
    already names the signer and the target; the only question left is whether
    the `signature` bytes verify, and that is :func:`signature_bytes_verify`'s.

    Returning the entity rather than a verdict is deliberate: *not found here*
    and *does not verify* are the same outcome for a reader, and neither is a
    finding about the signer.
    """
    if not signer_peer_id:
        return None
    bound = entity_tree.get(
        entity_tree.normalize_uri(
            invariant_signature_path(signer_peer_id, bytes(target_hash)),
        ),
    )
    if not isinstance(bound, (bytes, bytearray)) or not bound:
        return None
    stored = content_store.get(bytes(bound))
    if stored is None:
        return None
    return stored.to_dict()


def signature_bytes_verify(
    candidate: dict[str, Any] | Entity | None,
    target_hash: bytes,
    public_key: bytes,
    key_type_byte: int,
) -> bool:
    """Do *candidate*'s `signature` bytes verify over *target_hash* under this key?

    **The math, and nothing else.** The key is the EXPECTED signer's (C item
    2a): *"a verifier verifies a signature under the key of the identity it
    expects — the EXECUTE's `author`, a capability's `granter`, the signer an
    extension names — never under a key a signature entity names or carries."*
    The hash is the one the reader is asking about, never the candidate's own
    `target`.

    ``candidate`` may be an entity with no `signature` bytes at all, which is
    *not found here* and answers ``False`` like any other non-verification.
    """
    from entity_core.crypto.signing import verify_for_key_type

    if candidate is None:
        return False
    raw = candidate.to_dict() if isinstance(candidate, Entity) else candidate
    if not isinstance(raw, dict):
        return False
    data = raw.get("data")
    if not isinstance(data, dict):
        return False
    signature_bytes = data.get("signature")
    if not isinstance(signature_bytes, (bytes, bytearray)) or not signature_bytes:
        return False
    try:
        return verify_for_key_type(
            key_type_byte,
            bytes(public_key),
            bytes(target_hash),
            bytes(signature_bytes),
        )
    except Exception:
        # An unverifiable key type, or a key the primitive will not load. Both
        # are *not verified*, and a read recipe raising would make every
        # caller's refusal depend on which arm it caught.
        return False


def _key_of(identity: Any) -> tuple[bytes, int] | None:
    """``(public_key, key_type_byte)`` from a `system/peer`, or ``None``.

    Accepts the two shapes in use: a full entity dict (`{"type":…, "data":…}`)
    and a bare `data` map.
    """
    from entity_core.crypto.identity import key_type_byte_from_entity_data

    if not isinstance(identity, dict):
        return None
    data = identity.get("data") if "data" in identity else identity
    if not isinstance(data, dict):
        return None
    public_key = data.get("public_key")
    if not isinstance(public_key, (bytes, bytearray)) or not public_key:
        return None
    try:
        key_type_byte = key_type_byte_from_entity_data(
            data.get("key_type", "ed25519"),
        )
    except ValueError:
        return None
    return bytes(public_key), key_type_byte


def key_type_unverifiable(identity: Any) -> bool:
    """Does this `system/peer` name a key type this peer cannot verify?

    §7.3: a peer *"refuses one wherever it must verify with `400
    unsupported_key_type` (§1.5)"* — a key type outside
    :data:`VERIFIABLE_KEY_TYPE_BYTES`, allocated or not. ``False`` for an
    identity whose key type is verifiable, and for one too malformed to name a
    key type at all (no `key_type` member, or one that is not a string): that
    is a missing identity, not a key-type fact.
    """
    from entity_core.crypto.identity import key_type_byte_from_entity_data

    if not isinstance(identity, dict):
        return False
    data = identity.get("data") if "data" in identity else identity
    if not isinstance(data, dict) or "key_type" not in data:
        return False
    # Core `-C` Am. 9 row 69: an identity that names no `key_type` STRING
    # names no algorithm, so it is not refused for its key type. It verifies
    # nothing — `401` as an `author`, `403 capability_denied` as a granter —
    # and `400 unsupported_key_type` (*"I do not verify your algorithm"*) is
    # kept for a string §1.5 lists or does not.
    if not isinstance(data["key_type"], str):
        return False
    try:
        key_type_byte = key_type_byte_from_entity_data(data["key_type"])
    except Exception:  # noqa: BLE001 — an unknown key type is unverifiable
        return True
    return key_type_byte not in VERIFIABLE_KEY_TYPE_BYTES


def signed_by(
    target_hash: bytes,
    signer_hash: bytes,
    identity_for: Any,
    *,
    included: Any = None,
    entity_tree: EntityTree | None = None,
    content_store: ContentStore | None = None,
) -> bool:
    """Core §3.5's read recipe, whole: did *signer_hash* sign *target_hash*?

    The two places a candidate can be, each with its own locator:

    1. **`included`** — every `system/signature` whose `target` and `signer`
       name what is asked, and nothing else carried.
    2. **The invariant pointer** — whatever is bound there, with no field
       compared.

    Every candidate is verified the same way: its bytes, over the hash asked
    about, under the key of the signer asked about. ``False`` means **not
    found**, which is not a finding that the signer did not sign; what a
    caller does next is its own operation's business.

    The tree and store are optional because several callers have only an
    envelope (a pre-establishment check, a locator injected for a chain walk).
    A missing one narrows where it looks and changes nothing about what counts.
    """
    identity = identity_for(bytes(signer_hash))
    key = _key_of(identity)
    if key is None:
        return False
    public_key, key_type_byte = key

    for candidate in signatures_over(target_hash, signer_hash, included):
        if signature_bytes_verify(candidate, target_hash, public_key, key_type_byte):
            return True

    if entity_tree is not None and content_store is not None:
        from entity_core.crypto.identity import peer_id_from_identity_entity

        identity_data = identity.get("data") if "data" in identity else identity
        signer_peer_id = peer_id_from_identity_entity({"data": identity_data})
        candidate = pointer_candidate(
            target_hash, signer_peer_id, entity_tree, content_store,
        )
        if signature_bytes_verify(candidate, target_hash, public_key, key_type_byte):
            return True
    return False


def signature_verifies(
    target_hash: bytes,
    signer_hash: bytes,
    included: Any,
    identity_for: Any,
) -> bool:
    """§5.2 `signature_verifies` — the `included`-only half of the recipe.

    > *"True when ANY signature in `included` with this target AND this signer
    > verifies; signatures by other signers, and ones by this signer that do
    > not verify, are ignored."* (0.8.3.29)

    ⛔ **The defect this exists to make unrepresentable is a lookup that takes
    the first signature it finds and then verifies only that one.** `included`
    is outside the signed root, so anyone who can add to it — a carrier of a
    carried request, anyone on the path over a binding that is not secure —
    plants a signature that is found first. If it names another signer, a
    by-target lookup fails the signer test; if it names the right signer and
    does not verify, a by-signer lookup fails the verify. **Either way an
    honest request is denied.**

    ⚠ **At THIS seat the planted signature wins every time, not half the
    time.** The reference implementation reads `included` in a randomized map
    order, so its decoys denied an honest chain about half the time and every
    honest test still passed. Python preserves the wire map's order, which is
    ECF §1.3 key order — so an attacker who grinds a decoy whose `content_hash`
    sorts below the real signature's is **deterministic**. A single decoy is a
    reliable remote denial, not a coin.

    Order-independent and fail-closed: no verifying signature is ``False``.
    """
    return signed_by(target_hash, signer_hash, identity_for, included=included)


def _as_hash(value: Any) -> bytes | None:
    """A hash-shaped value as bytes, or ``None`` — never raising."""
    from entity_core.utils.ecf import normalize_hash

    try:
        normalized = normalize_hash(value)
    except Exception:
        return None
    return bytes(normalized) if normalized else None


def signature_entity_verifies(
    signature: dict[str, Any] | Entity,
    identity_for: Any,
) -> bool:
    """Does this one `system/signature` verify under the key its OWN `signer` names?

    ⚠ **This is the `keep` form, and it is the ONE place reading the entity's
    own fields is the rule rather than the defect.** C item 3c: *"the fields
    locate: the pointer and the key are the ones `signer` and `target` name"*,
    and §6's row says so in terms — a relabel presented to `keep` answers `400
    signature_unverified`, *"because `keep` locates by the fields, so it
    verifies against the signer and target they name."* A caller asking the
    peer to store a signature is naming which signature; a reader asking
    whether B signed H is not.

    ⛔ **Every OTHER caller wants :func:`signed_by`**, which verifies under the
    key of the signer it expects (C item 2a). Reading the entity's `signer` to
    choose the key is how a relabel picks the verifier.
    """
    sig_dict = signature.to_dict() if isinstance(signature, Entity) else signature
    if not isinstance(sig_dict, dict) or sig_dict.get("type") != "system/signature":
        return False
    sig_data = sig_dict.get("data") or {}

    target = sig_data.get("target")
    signer = sig_data.get("signer")
    if not isinstance(target, (bytes, bytearray)) or not target:
        return False
    if not isinstance(signer, (bytes, bytearray)) or not signer:
        return False

    key = _key_of(identity_for(bytes(signer)))
    if key is None:
        return False
    public_key, key_type_byte = key
    return signature_bytes_verify(
        sig_dict, bytes(target), public_key, key_type_byte,
    )


@dataclass(frozen=True)
class KeepOutcome:
    """What `system/signature:keep` did — C item 3c's `keep-result`, plus why.

    ``stored`` is ``False`` both when a verifying signature was already at the
    pointer (the operation succeeded and changed nothing) and when the request
    was refused; ``code`` is what separates them. A refusal carries the §3.3
    code the ordered check list reached, and nothing else: a caller that
    learns *which* of its forgeries was closer has been told something.
    """

    stored: bool
    path: str | None = None
    code: str | None = None
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.code is None


def keep_request_defect(
    signature: dict[str, Any] | Entity, identity: Any,
) -> KeepOutcome | None:
    """Check (1) of `keep` alone: the request against `keep-request`, and
    `identity` against `system/peer` → ``invalid_params``; ``None`` if sound.

    Split out because a **remote** caller's `keep` interleaves its own checks
    between this one and the rest (``POST-0.8.3.31-A`` §2.4): the resource,
    then `signer` = `author`, come after it and before `signature_unverified`.
    """
    sig_dict = signature.to_dict() if isinstance(signature, Entity) else signature
    if not isinstance(sig_dict, dict):
        return KeepOutcome(False, None, "invalid_params", "`signature` is not an entity")
    sig_data = sig_dict.get("data")
    if not isinstance(sig_data, dict):
        return KeepOutcome(False, None, "invalid_params", "`signature` has no `data`")

    target = sig_data.get("target")
    signer = sig_data.get("signer")
    if not isinstance(target, (bytes, bytearray)) or not target:
        return KeepOutcome(
            False, None, "invalid_params", "`signature.target` is not a hash",
        )
    if not isinstance(signer, (bytes, bytearray)) or not signer:
        return KeepOutcome(
            False, None, "invalid_params", "`signature.signer` is not a hash",
        )
    if not isinstance(sig_data.get("signature"), (bytes, bytearray)):
        return KeepOutcome(
            False, None, "invalid_params", "`signature.signature` is not bytes",
        )

    # (1) `identity` against `system/peer`: both members, of the right kinds.
    # A missing `key_type` is a structural failure of the request, not a
    # verification failure — §6's own row says `invalid_params` for it.
    if not isinstance(identity, dict):
        return KeepOutcome(
            False, None, "invalid_params", "`identity` is required",
        )
    if not isinstance(identity.get("public_key"), (bytes, bytearray)):
        return KeepOutcome(
            False, None, "invalid_params", "`identity.public_key` is not bytes",
        )
    if not isinstance(identity.get("key_type"), str):
        return KeepOutcome(
            False, None, "invalid_params", "`identity.key_type` is not a string",
        )

    return None


def keep_signature(
    signature: dict[str, Any] | Entity,
    identity: dict[str, Any],
    entity_tree: EntityTree,
    content_store: ContentStore,
    *,
    is_held: Any,
    may_reach: Callable[[], bool] | None = None,
) -> KeepOutcome:
    """`system/signature:keep` — C item 3c. The one way a signature is stored.

    > *"`keep` stores a signature at its invariant pointer, and stores nothing
    > that does not verify `[MUST]`."*

    **It checks in this order, and answers the first that fails**, which is
    itself a rule and not an implementation detail:

    1. the request against `keep-request`, `identity` against `system/peer`
       → ``invalid_params``;
    2. `identity` is the identity `signer` names, in the floor shape
       → ``signature_unverified``;
    3. its `key_type` is one the peer verifies → ``unsupported_key_type``;
    4. the bytes verify → ``signature_unverified``;
    5. the peer holds the entity `target` names → ``target_not_held``.

    ⚠ **Every check that reads only the request comes before the one that reads
    the peer's state.** The order is right; the security claim that used to
    sit here — *only a caller holding a genuine signature over T learns whether
    the peer holds T* — **protects nothing**, because any key makes a genuine
    signature over any hash (``POST-0.8.3.31-A`` §2.1). So for a REMOTE caller
    the handler passes ``may_reach`` (step 4a: may this caller `get` P?) and an
    ``is_held`` that answers only *bound at P*, and a 404 then tells the caller
    only what `get P` already would. The peer's own `keep` passes neither.

    ⛔ **`identity` is judged AS CARRIED** — its members as received, and the
    `content_hash` of the `system/peer` entity whose `data` is that map. A
    handler that decodes it into a fixed shape, drops a member it does not
    model, rebuilds the two-member identity and hashes *that* gets `signer`,
    and so accepts what a handler reading the map refuses. The identity it
    would then store is not the one that arrived.

    ``is_held(hash) -> bool`` answers *is this target held* — bound at a path,
    or retained by an effect a specification declares. It is injected because
    *held* is the peer's state and this function is the rule; and it must never
    consult the `keep` request's own `included`, nor content-store presence,
    whose collection timing is implementation-defined (§6.3) and would make two
    conformant peers answer one request `200` and `404`.
    """
    from entity_core.crypto.identity import peer_id_from_identity_entity

    sig_dict = signature.to_dict() if isinstance(signature, Entity) else signature
    defect = keep_request_defect(signature, identity)
    if defect is not None:
        return defect
    sig_data = sig_dict["data"]
    target = sig_data["target"]
    signer = sig_data["signer"]

    # (2) `identity` is the identity `signer` names, judged AS CARRIED: the
    # hash of the `system/peer` entity whose `data` is this map, and exactly
    # the two floor members. A third member fails both halves.
    carried_hash = Entity(type="system/peer", data=dict(identity)).compute_hash()
    if carried_hash != bytes(signer):
        return KeepOutcome(
            False, None, "signature_unverified",
            "`identity` as carried does not hash to `signature.signer`",
        )
    if set(identity) != {"public_key", "key_type"}:
        return KeepOutcome(
            False, None, "signature_unverified",
            "`identity` is not exactly `{public_key, key_type}` (§3.5)",
        )

    # (3) a key type this peer verifies — §1.5's code, not a verification
    # failure. ML-DSA-65 is allocated and its verification is not stated.
    key = _key_of(identity)
    if key is None:
        return KeepOutcome(
            False, None, "unsupported_key_type",
            f"this peer states no verification for {identity.get('key_type')!r}",
        )
    public_key, key_type_byte = key
    if key_type_byte not in VERIFIABLE_KEY_TYPE_BYTES:
        return KeepOutcome(
            False, None, "unsupported_key_type",
            f"this peer states no verification for {identity.get('key_type')!r}",
        )

    # (4) the bytes verify, strictly, over the target the fields name.
    if not signature_bytes_verify(
        sig_dict, bytes(target), public_key, key_type_byte,
    ):
        return KeepOutcome(
            False, None, "signature_unverified",
            "the signature does not verify over `target` under `identity`'s key",
        )

    # (4a) A REMOTE caller only (``POST-0.8.3.31-A`` §2.4, X-2): would a
    # `system/tree:get` of P by this caller pass? It reads the capability, the
    # tree's serve bound and P — never the peer's state — so it still comes
    # before (5), and a 404 then tells the caller only what `get P` would.
    if may_reach is not None and not may_reach():
        return KeepOutcome(
            False, None, "capability_denied",
            "this caller may not `system/tree:get` the path it named",
        )

    # (5) and only now, the peer's own state.
    if not is_held(bytes(target)):
        return KeepOutcome(
            False, None, "target_not_held",
            "this peer does not hold the entity `target` names",
        )

    signer_peer_id = peer_id_from_identity_entity({"data": dict(identity)})
    if not signer_peer_id:
        return KeepOutcome(
            False, None, "signature_unverified",
            "`identity` derives no peer_id",
        )
    # ⚠ **`keep-result.path` is the ABSOLUTE form**, which is what C item 3c
    # writes — *"stores the entity at `/{signer_peer_id}/system/signature/
    # {hex(target)}`"* — and the cohort's row compares it literally. Returning
    # the peer-relative spelling answered `200 stored:true` at the right place
    # with the wrong name, which is the one failure mode a success can have.
    full = entity_tree.normalize_uri(
        invariant_signature_path(signer_peer_id, bytes(target)),
    )
    path = full

    # ⚠ **The identity is stored whether or not the signature is**, because a
    # reader at the pointer verifies under the key of the identity the pointer
    # names, and for a SHA-256-form key type the identity is the only source of
    # that key. A signature kept without it passes `keep` and fails at every
    # later reader that has not met the signer.
    identity_entity = Entity(type="system/peer", data=dict(identity))
    if not content_store.has(identity_entity.compute_hash()):
        content_store.put(identity_entity)

    existing = entity_tree.get(full)
    if isinstance(existing, (bytes, bytearray)) and existing:
        incumbent = content_store.get(bytes(existing))
        if signature_bytes_verify(
            incumbent, bytes(target), public_key, key_type_byte,
        ):
            # A verifying signature is already there. Nothing in this protocol
            # reads a difference between two signatures at a pointer that both
            # verify, so the operation succeeded and changed nothing.
            return KeepOutcome(False, path)

    sig_entity = (
        signature if isinstance(signature, Entity) else Entity.from_dict(sig_dict)
    )
    sig_hash = sig_entity.compute_hash()
    if not content_store.has(sig_hash):
        content_store.put(sig_entity)
    entity_tree.set(full, sig_hash)
    return KeepOutcome(True, path)
