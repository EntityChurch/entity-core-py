"""Temporal validity of a capability token — representability, then bounds.

One predicate, because there were five copies of the bounds check and none of
them checked representability (`checking.py` ×4, `delegation.py` ×2 counting the
chain walk). `GUIDE-CAPABILITIES` §6.2 splits the question in two, and the order
matters:

1. **Representable?** `expires_at`, `not_before` and `created_at` are `uint64`
   milliseconds. A value that does not fit — a bignum above 2^64, a negative, a
   non-integer — makes the token **malformed**. CAP-6a (ingest) requires refusal
   via the §5.2 `capability_denied` disposition: not "treat the field as
   absent", and not a decode-layer silent drop.
2. **In bounds?** Only then does `expires_at < now` / `not_before > now` mean
   anything.

.. rubric:: Why this is a Python-shaped bug

In Go and Rust the CBOR decode into a `u64` fails and a hostile token never
reaches step 2. `cbor2` hands back an arbitrary-precision `int`, so
``2**64 + 1000 < now`` is a perfectly well-formed comparison that evaluates to
``False`` — the token is not rejected and not truncated, it is compared,
correctly, and found to expire after the heat death of the universe. Four of the
six field×shape variants `entity-core-go`'s CAP-6a probe sends were honored
here; the other two (`expires_at=-1`, `not_before=2**64+1000`) were refused by
**accident**, as ordinary expiry verdicts, which is why a narrower probe would
have called this clean.

.. rubric:: The mint side is not this

`capability/grant.py` and `entity_handlers/capability.py::_mint_token` already
refuse to *emit* an unrepresentable expiry (CAP-6, fixed at `70493c9`): there,
an unrepresentable `now + ttl` is **absent**, per §5.6, because a token we mint
with no expiry is a token we chose to make non-expiring. On **ingest** absence
is not available as an answer — the sender chose the value, and "absent" would
hand a hostile token exactly the never-expiring reading it was reaching for.
Same three fields, opposite dispositions, and the asymmetry is the point.
"""

from __future__ import annotations

from typing import Any

__all__ = [
    "UINT64_MAX",
    "TEMPORAL_FIELDS",
    "is_representable_timestamp",
    "unrepresentable_temporal_field",
    "temporal_validity",
]

#: The largest value a `uint64` millisecond timestamp can carry.
UINT64_MAX = 2**64 - 1

#: The three fields §6.2 names. `created_at` is included even though nothing in
#: this implementation compares it: a token carrying a value no conformant peer
#: could have encoded is malformed whether or not *our* logic depends on it, and
#: two peers disagreeing about whether a token is well-formed is worse than
#: either verdict alone.
TEMPORAL_FIELDS = ("expires_at", "not_before", "created_at")


def is_representable_timestamp(value: Any) -> bool:
    """Whether ``value`` is a `uint64` millisecond timestamp.

    ``bool`` is excluded deliberately: it is an `int` subclass in Python, so
    ``True`` would otherwise read as the timestamp 1.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        return False
    return 0 <= value <= UINT64_MAX


def unrepresentable_temporal_field(capability_data: dict[str, Any]) -> str | None:
    """The first §6.2 temporal field that is present and not `uint64`, if any.

    Fields are checked in :data:`TEMPORAL_FIELDS` order so the reported field is
    the same on every peer that adopts this order — a caller debugging a
    rejection should not get a different field name depending on dict ordering.
    """
    if not isinstance(capability_data, dict):
        return None
    for field in TEMPORAL_FIELDS:
        value = capability_data.get(field)
        if value is None:
            continue
        if not is_representable_timestamp(value):
            return field
    return None


#: `S_MAX`, a **protocol constant** (S-5, rev 5): 300 s in milliseconds. The
#: declared skew `S` is bounded by it, and every **discard** is keyed on
#: `S_MAX` rather than on the declared `S` — so a later increase of `S`
#: reopens nothing that was already given up.
S_MAX_MS = 300_000

#: This peer's declared skew `S` (S-5: finite, stated in the documentation and
#: in `hello`'s `freshness`). RECOMMENDED 30 s.
DEFAULT_SKEW_MS = 30_000


def temporal_validity(
    capability_data: dict[str, Any],
    now: int,
    *,
    skew_ms: int = DEFAULT_SKEW_MS,
    discard_record_ms: int = 0,
) -> tuple[bool, str | None]:
    """S-8's **one** validity predicate, plus representability.

    > *"A time-bounded statement with interval `[start, end)` on its issuer's
    > clock is valid at a verifier iff `start < end ∧ start − S ≤ F ∧ max(F, R)
    > < end + S`, with `F` the validity clock, `R` the discard record and `S`
    > the verifier's declared skew."*

    Returns ``(ok, reason)`` with ``reason`` one of ``"malformed:<field>"``,
    ``"expired"``, ``"not_yet_valid"``, ``"empty_interval"``.

    .. rubric:: What changed, and why each term is load-bearing

    This computed ``expires_at < now`` and ``not_before > now`` — two of the
    **four** expiry rules S-8 collapses (§5.5's `expires_at < t`, §5.6's
    `now_ms() >= expires_at`, §6.2 W7 Knob 3's `expires_at + δ < t` with a
    deployment `δ`, and S-5's request deadline). *"Two verifiers that apply
    different inequalities to the same instant disagree on whether a request
    is authorized"*, and the four were in one code base.

    * **`S`, the declared skew**, replaces W7 Knob 3's `δ`. It is declared
      once and bounded by `S_MAX`, and it widens validity at **both** ends,
      which the old pair did at neither. A token *"expired 1 s ago"* is still
      valid under one skew-aware predicate — which is why go had to move its
      expiry vectors ten minutes back (go `-06-g` §2.6), and why any local
      test minting a near-boundary expiry flips here too.
    * **`max(F, R)` on the upper side**, not `F` and **not `D`. `R` is the
      highest `end + S_MAX` of everything this peer has **actually
      discarded**, and it never decreases — so anything discarded is expired
      at every later instant whatever the wall clock does, and *"revocation
      never depends on the clock"* follows. Revision 4 put the *discard
      guard* `D` here instead, and `D` advances toward the wall clock whether
      or not anything was discarded: after a forward step it overshoots true
      time and refuses every request for the overshoot even once the clock is
      corrected (keystone's Q-3/Q-4; K-21 asserted the opposite, so a correct
      implementation failed it). **The value in the predicate is the smallest
      one that is safe.**
    * **`start < end`** keeps CAP-6 rule 2: `ttl_ms: 0` is an empty interval,
      valid at no instant. Without the term, an empty interval is merely
      *"expired"*, and a caller told to wait would wait forever.

    ``discard_record_ms`` is `R`. It defaults to 0 so that a caller which has
    no discard record behaves as `max(F, 0) = F` — correct, because a peer
    that has discarded nothing has nothing `R` protects.
    """
    bad_field = unrepresentable_temporal_field(capability_data)
    if bad_field is not None:
        return False, f"malformed:{bad_field}"

    if not isinstance(capability_data, dict):
        return True, None

    expires_at = capability_data.get("expires_at")
    not_before = capability_data.get("not_before")
    created_at = capability_data.get("created_at")

    # `start` is `not_before` if present, else `created_at` (S-8). `end` is
    # `expires_at`; absent means no end.
    start = not_before if not_before is not None else created_at

    # `start < end` — an empty or inverted interval is valid at no instant,
    # and it is neither expired nor not-yet-valid.
    if start is not None and expires_at is not None and not start < expires_at:
        return False, "empty_interval"

    # Expired: `max(F, R) ≥ end + S`.
    if expires_at is not None:
        if max(now, discard_record_ms) >= expires_at + skew_ms:
            return False, "expired"

    # Not yet valid: `F < start − S`. Judged on `F` alone — `R` says what was
    # discarded, which has nothing to do with whether a statement has begun.
    if not_before is not None and now < not_before - skew_ms:
        return False, "not_yet_valid"

    return True, None
