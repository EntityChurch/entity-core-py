"""The shared temporal predicate — `entity_core.capability.temporal`.

The integration counterpart (`test_capability_ingest_temporal_cap6a.py`) proves
the ingest path refuses a hostile token. This file pins the predicate itself,
because it is now the single definition behind seven call sites and the way a
shared predicate fails is by being subtly wrong in a case only one caller hits.
"""

from __future__ import annotations

import pytest

from entity_core.capability.temporal import (
    DEFAULT_SKEW_MS,
    TEMPORAL_FIELDS,
    UINT64_MAX,
    is_representable_timestamp,
    temporal_validity,
    unrepresentable_temporal_field,
)

NOW = 1_700_000_000_000


class TestRepresentability:
    @pytest.mark.parametrize("value", [0, 1, NOW, UINT64_MAX])
    def test_uint64_range_is_representable(self, value):
        assert is_representable_timestamp(value) is True

    @pytest.mark.parametrize("value", [-1, -NOW, UINT64_MAX + 1, 2**128])
    def test_out_of_range_is_not(self, value):
        assert is_representable_timestamp(value) is False

    @pytest.mark.parametrize("value", ["0", 1.5, float(NOW), b"\x00", None, [], {}])
    def test_non_integers_are_not(self, value):
        assert is_representable_timestamp(value) is False

    def test_bool_is_not_a_timestamp(self):
        """`bool` is an `int` subclass — without the explicit exclusion,
        ``True`` would read as the epoch millisecond 1 and ``False`` as 0,
        which is a token that expired in 1970 rather than a malformed one."""
        assert is_representable_timestamp(True) is False
        assert is_representable_timestamp(False) is False


class TestFieldDetection:
    def test_all_three_fields_are_checked(self):
        for field in TEMPORAL_FIELDS:
            assert unrepresentable_temporal_field({field: -1}) == field

    def test_absent_and_none_are_fine(self):
        assert unrepresentable_temporal_field({}) is None
        assert unrepresentable_temporal_field({"expires_at": None}) is None

    def test_the_reported_field_does_not_depend_on_dict_order(self):
        """Two peers reporting different field names for the same token would
        make a rejection un-reproducible from the message alone."""
        forward = {"expires_at": -1, "not_before": -1, "created_at": -1}
        reverse = dict(reversed(list(forward.items())))
        assert unrepresentable_temporal_field(forward) == TEMPORAL_FIELDS[0]
        assert unrepresentable_temporal_field(reverse) == TEMPORAL_FIELDS[0]


class TestValidity:
    def test_a_normal_token_is_valid(self):
        assert temporal_validity(
            {"not_before": NOW - 1000, "expires_at": NOW + 1000}, NOW
        ) == (True, None)

    def test_no_bounds_at_all_is_valid(self):
        assert temporal_validity({}, NOW) == (True, None)

    def test_expired_and_not_yet_valid_are_distinguished(self):
        """⚠ These vectors moved **past the declared skew**, and that is S-8.

        They were `NOW - 1` and `NOW + 1`. Under one skew-aware predicate a
        token *"expired 1 millisecond ago"* is still **valid**: expiry is
        `max(F, R) ≥ end + S`, with `S` the receiver's declared skew (default
        30 s). go moved its own expiry vectors ten minutes back for the same
        reason and warned the cohort (`-06-g` §2.6: *"if your own tests mint
        near-boundary expiries, they will flip"*).

        The boundary itself is `test_the_declared_skew_is_the_boundary`.
        """
        assert temporal_validity(
            {"expires_at": NOW - DEFAULT_SKEW_MS - 1}, NOW,
        ) == (False, "expired")
        assert temporal_validity(
            {"not_before": NOW + DEFAULT_SKEW_MS + 1}, NOW,
        ) == (False, "not_yet_valid")

    def test_the_declared_skew_is_the_boundary(self):
        """K-24's three rows: `F = end + S − 1` valid, `F = end + S` expired,
        `F = start − S − 1` not yet valid."""
        end = NOW
        assert temporal_validity(
            {"expires_at": end}, end + DEFAULT_SKEW_MS - 1,
        ) == (True, None)
        assert temporal_validity(
            {"expires_at": end}, end + DEFAULT_SKEW_MS,
        ) == (False, "expired")
        start = NOW
        assert temporal_validity(
            {"not_before": start}, start - DEFAULT_SKEW_MS - 1,
        ) == (False, "not_yet_valid")
        assert temporal_validity(
            {"not_before": start}, start - DEFAULT_SKEW_MS,
        ) == (True, None)

    def test_the_skew_widens_validity_at_both_ends(self):
        """The old pair widened it at neither, which is why four expiry rules
        could coexist: each was exact, and each was exact about a different
        inequality."""
        assert temporal_validity({"expires_at": NOW - 1}, NOW) == (True, None)
        assert temporal_validity({"not_before": NOW + 1}, NOW) == (True, None)

    def test_an_empty_interval_is_neither_expired_nor_not_yet_valid(self):
        """S-8's `start < end` term, and CAP-6 rule 2.

        `ttl_ms: 0` is an interval valid at no instant. Reporting it as
        *"expired"* tells a caller to renew and reporting it as *"not yet
        valid"* tells it to wait; both are wrong, and the two-way mapping
        this replaced reported an **inverted** interval as *not yet valid*.
        """
        assert temporal_validity(
            {"created_at": NOW, "expires_at": NOW}, NOW,
        ) == (False, "empty_interval")
        assert temporal_validity(
            {"created_at": NOW, "expires_at": NOW - 60_000}, NOW,
        ) == (False, "empty_interval")

    def test_the_discard_record_expires_what_the_wall_clock_would_not(self):
        """`max(F, R)` on the upper side — the term that makes revocation and
        at-most-once independent of the clock.

        `R` is the highest `end + S_MAX` of everything actually discarded and
        never decreases, so a token whose state was given up stays expired
        even after the wall clock is set back behind it. Revision 4 put the
        *discard guard* `D` here instead and the predicate then refused live
        requests after any forward step, discard or no discard (keystone's
        Q-3/Q-4).
        """
        end = NOW
        clock_set_back = end - 10 * DEFAULT_SKEW_MS
        # On the wall clock alone it is live again.
        assert temporal_validity({"expires_at": end}, clock_set_back) == (True, None)
        # With a discard record past its end, it stays expired.
        assert temporal_validity(
            {"expires_at": end}, clock_set_back,
            discard_record_ms=end + DEFAULT_SKEW_MS,
        ) == (False, "expired")

    def test_malformed_wins_over_bounds(self):
        """Order matters: a token with a bignum `expires_at` and a stale
        `not_before` is malformed, not expired. The two get different
        dispositions and different messages — one says the sender built a bad
        token, the other says time passed."""
        ok, reason = temporal_validity(
            {"expires_at": UINT64_MAX + 1, "not_before": NOW - 1}, NOW
        )
        assert (ok, reason) == (False, "malformed:expires_at")

    def test_the_boundary_value_is_a_bound_not_a_malformation(self):
        assert temporal_validity({"expires_at": UINT64_MAX}, NOW) == (True, None)
        assert temporal_validity({"not_before": UINT64_MAX}, NOW) == (
            False, "not_yet_valid",
        )

    def test_created_at_is_checked_but_never_compared(self):
        """It has no bound semantics — only representability (§6.2)."""
        assert temporal_validity({"created_at": NOW + 10**6}, NOW) == (True, None)
        assert temporal_validity({"created_at": -1}, NOW) == (
            False, "malformed:created_at",
        )
