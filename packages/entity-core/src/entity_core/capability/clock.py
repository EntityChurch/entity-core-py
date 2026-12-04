"""The three clocks S-5 names — `F`, `R`, `D` — as one object.

> *"`F` the validity clock, `R` the discard record and `S` the verifier's
> declared skew"* … *"a corrected clock serves at once"*.

.. rubric:: Why this exists, and what it deliberately does not do yet

Before this, every site that needed *"now"* called ``time.time()``. That is
correct and unobservable: **a conformance check set cannot drive a wall
clock**, so K-21 and K-24's boundary arms were satisfied by unit tests at this
seat and by nothing on the wire. Revision 6 rules that unacceptable — *"until
a seat builds them, its K-17, K-21 and K-24 are **not driven**: unit tests are
evidence for the seat, and never satisfaction for the row"* — and names the
remedy: a **declared seam**, `system/validate/clock`, off by default and
loaded only in conformance mode.

So the clock becomes a thing with state, and the seam moves it.

* **`F`** — the validity clock. Wall time plus a **seam offset** that is zero
  in every build the seam is not loaded in. This is what `step` moves and
  what `temporal_validity` judges a capability against.
* **`D`** — the discard guard: it advances with **monotonic** time, never
  with `F`, which is the whole point of keystone's Q-3/Q-4. Revision 4 put
  `D` in the validity predicate and a forward clock step then overshot true
  time and refused every request for the overshoot *even after the clock was
  corrected*. Revision 5 moved the predicate to `max(F, R)`.
* **`R`** — the discard record: the highest `end + S_MAX` of everything this
  peer has **actually discarded**, and it never decreases.

⛔ **`R` is 0 here and will stay 0 until there is something to discard.** `R`
rises only when state is *given up* — a request record evicted, a marker
discarded past its `expires_at + S_MAX` — and this seat implements neither
(S-5's `(author, request_id)` records belong to the session work, which is
step 2 and unbuilt). Stating that is the point: a seam that reported a moving
`R` with nothing discarded would be a seam that lies, and K-21's discard arms
are **undriven here**, not passing.
"""

from __future__ import annotations

import time

__all__ = ["ValidityClock"]


class ValidityClock:
    """`F`, `R` and `D` for one peer, with the rev-6 seam's four operations.

    The seam operations are **not** guarded here: this class is the state,
    and whether a caller may reach it is the dispatcher's question (rev 7
    R-3 — an operation that moves `F` from the wire is a remote clock
    attack, so the handler is registered only in conformance mode and
    authorized by a capability neither the floor nor the `default` entry may
    confer).
    """

    def __init__(self) -> None:
        #: `step`'s accumulated offset, in milliseconds. Signed: a clock can
        #: be set back as well as forward, and *"set back past a request's
        #: issue"* is one of K-21's arms.
        self._offset_ms = 0
        #: The monotonic origin `D` advances from.
        self._mono_origin = time.monotonic()
        #: `elapse`'s contribution — it advances the monotonic clock **and**
        #: `F` together, which is time passing rather than a clock step.
        self._elapsed_ms = 0
        self._discard_record_ms = 0

    # ----- the three values -------------------------------------------------

    def f(self) -> int:
        """`F`, the validity clock, in milliseconds since the Unix epoch."""
        return int(time.time() * 1000) + self._offset_ms + self._elapsed_ms

    def r(self) -> int:
        """`R`, the discard record. Never decreases; 0 until something is
        actually discarded."""
        return self._discard_record_ms

    def d(self) -> int:
        """`D`, the discard guard — monotonic, and **never** `F`.

        It is reported in the seam's `read` so a check set can assert the
        property that matters: `D` does not follow a clock step. `elapse`
        moves it because elapsing is time passing; `step` does not.
        """
        mono = int((time.monotonic() - self._mono_origin) * 1000)
        return mono + self._elapsed_ms

    # ----- the seam's four operations ---------------------------------------

    def step(self, delta_ms: int) -> None:
        """Move `F` by a signed amount, leaving the monotonic clock alone.

        *"That models a clock step and a suspend alike, which a peer cannot
        tell apart."*
        """
        self._offset_ms += int(delta_ms)

    def elapse(self, ms: int) -> None:
        """Advance the monotonic clock and `F` together — time passing."""
        if ms < 0:
            raise ValueError("elapse takes an unsigned millisecond count")
        self._elapsed_ms += int(ms)

    def discard(self) -> tuple[int, int]:
        """Run one discard pass now, under the current `D`; `(discarded, R)`.

        Nothing is discarded at this seat yet — there are no request records
        and no marker-discard pass — so this is honestly `(0, R)` rather than
        a number invented to make a row green. When the discard pass lands it
        raises `R` here and nowhere else.
        """
        return 0, self._discard_record_ms

    def note_discard(self, end_plus_s_max_ms: int) -> None:
        """Record that state valid until ``end_plus_s_max_ms`` was given up.

        `R` is a high-water mark: it never decreases, which is what makes
        *"anything discarded is expired at every later instant whatever the
        wall clock does"* true, and `"revocation never depends on the
        clock"`* follow from it.
        """
        if end_plus_s_max_ms > self._discard_record_ms:
            self._discard_record_ms = end_plus_s_max_ms
