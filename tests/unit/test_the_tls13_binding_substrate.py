"""What this stack can and cannot do for `ENTITY-CHANNEL-TLS13` 1.1.

The binding has exactly two hard substrate requirements, and §4 says what
happens when a stack misses either:

> *"**The binding value is the exporter, and only the exporter.** A stack
> that cannot produce it does not implement this binding; a different way to
> derive the binding value is a different binding, never a second method
> under this name."*

> *"The key exchange group is a hybrid post-quantum group, `X25519MLKEM768`,
> and no classical-only group is offered. After the handshake each end reads
> the negotiated group and **ends the connection if it is not the hybrid
> group**: a configured preference is not a verified outcome."*

So three capabilities decide whether `tls13` is buildable here, and all
three are properties of the **substrate**, not of this repo:

1. an **RFC 9266 exporter** (`EXPORTER-Channel-Binding`, empty context, 32
   bytes) reachable from the TLS object;
2. **`X25519MLKEM768`** offerable as a group;
3. the **negotiated group readable after the handshake**, because the MUST
   is to verify the outcome rather than to configure a preference.

.. rubric:: Why this is a test and not a note

`AGENTS.md`: *"If a fact is worth checking, it's worth a pytest
assertion."* This is the same shape as S-12, where *"no ML-KEM-768 is
reachable from this stack"* was the finding that turned the session into a
schedule risk — and the answer there was a pure-Python library
(`kyber-py`), chosen and recorded rather than assumed. A capability claim
about a substrate is exactly the kind that rots silently: the host's
OpenSSL moves, and nothing tells us.

**These rows do not fail when a capability is missing.** They record what
is and is not there, and the one row that *does* assert is the gate: it
fails the day the stack gains what the binding needs, so the next session
is told rather than having to re-measure.
"""

from __future__ import annotations

import ssl

#: RFC 9266's name for the TLS 1.3 channel binding, as a stack would expose
#: it through `SSLSocket.get_channel_binding`.
EXPORTER_CB_TYPE = "tls-exporter"

#: The one group §2 allows. OpenSSL 3.5 names it this.
HYBRID_GROUP = "X25519MLKEM768"


def _channel_binding_types() -> tuple[str, ...]:
    return tuple(getattr(ssl, "CHANNEL_BINDING_TYPES", ()))


def test_what_this_stacks_openssl_is() -> None:
    """Recorded so a later session can tell whether the substrate moved.

    ⚠ **The OpenSSL beneath is not the question.** This host carries
    **3.5.4**, which has `X25519MLKEM768`, `SSL_export_keying_material` and
    `SSL_get0_group_name` — so every capability the binding needs exists in
    the library and **none of it is reachable from Python's `ssl`**. That
    gap, and not a missing primitive, is what blocks `tls13` here. It is
    the same shape as S-12, where OpenSSL had ML-KEM-768 and
    `cryptography` 46.0.3 exposed none of it.
    """
    assert ssl.OPENSSL_VERSION_INFO >= (3, 0), ssl.OPENSSL_VERSION
    assert ssl.HAS_TLSv1_3, (
        "this stack has no TLS 1.3 at all, so `tls13` is not reachable "
        "from it on any reading"
    )


def test_the_three_capabilities_the_binding_needs_are_recorded() -> None:
    """One row carrying the whole verdict, so the filing cites a measurement.

    Each entry is a capability `ENTITY-CHANNEL-TLS13` states as a `[MUST]`,
    and the expected value is **what this stack has today**. A change in
    any direction fails this row, which is the point: the filing it backs
    (`SA-PY-97`) rests on these four booleans and must not outlive them.
    """
    measured = {
        "rfc_9266_exporter": EXPORTER_CB_TYPE in _channel_binding_types(),
        "channel_binding_types": _channel_binding_types(),
        "can_constrain_groups": hasattr(ssl.SSLContext, "set_groups"),
        "can_read_negotiated_group": (
            hasattr(ssl.SSLObject, "group") or hasattr(ssl.SSLSocket, "group")
        ),
        "alpn": hasattr(ssl.SSLContext, "set_alpn_protocols"),
    }
    assert measured == {
        # §4 — the binding value. **Absent**, and it is the binding's
        # whole value: *"a stack that cannot produce it does not implement
        # this binding."*
        "rfc_9266_exporter": False,
        # The stdlib's only binding is RFC 5929's, which TLS 1.3 does not
        # define at all.
        "channel_binding_types": ("tls-unique",),
        # §2 — *"no classical-only group is offered."* Absent, so the offer
        # cannot be constrained from Python.
        "can_constrain_groups": False,
        # §2 — *"each end reads the negotiated group and ends the
        # connection if it is not the hybrid group; a configured preference
        # is not a verified outcome."* Absent, and this is the harder
        # blocker: a third-party stack can give the exporter, and none that
        # this seat knows of reports the group.
        "can_read_negotiated_group": False,
        # §2's ALPN requirement is the one thing that IS reachable.
        "alpn": True,
    }, (
        f"the `tls13` substrate changed: {measured!r}. `SA-PY-97` rests on "
        f"these values — re-measure, re-file, and build whatever is now "
        f"reachable"
    )


def test_whether_the_rfc_9266_exporter_is_reachable() -> None:
    """⛔ **The gate on §4, and it is the binding's whole value.**

    `SSLSocket.get_channel_binding` is the stdlib's only door to a channel
    binding, and CPython has long exposed **`tls-unique` alone** — which is
    RFC 5929's TLS 1.2 binding and is **not defined for TLS 1.3** at all.
    RFC 9266's `tls-exporter` is the TLS 1.3 replacement, and it is the one
    §4 names.

    ⚠ **This row is written as an ASSERTION OF ABSENCE on purpose**, which
    is the only form that reports a change. If the stdlib gains
    `tls-exporter`, this fails — and that failure is the signal that
    `tls13`'s binding value can be built here without a third-party stack.
    The alternative (`skipif`) would go green the day the capability
    arrived and tell nobody.
    """
    available = _channel_binding_types()
    assert EXPORTER_CB_TYPE not in available, (
        f"⭐ THE SUBSTRATE MOVED: `ssl.CHANNEL_BINDING_TYPES` now offers "
        f"{available!r}, which includes {EXPORTER_CB_TYPE!r}. "
        f"`ENTITY-CHANNEL-TLS13` §4's binding value is reachable from the "
        f"standard library — build it through "
        f"`SSLObject.get_channel_binding('tls-exporter')` and delete this "
        f"row. Until this failed, the only routes were a third-party TLS "
        f"stack or an `SSL_export_keying_material` binding of our own."
    )


def test_whether_the_hybrid_group_is_offerable() -> None:
    """§2's group, and whether this stack can be made to offer only it.

    `SSLContext.set_groups` is OpenSSL 3.5-era and is how the *"no
    classical-only group is offered"* half would be built. Absent it, the
    offer cannot be constrained from Python at all, and a stack with a
    looser default policy *"would otherwise land a classical group
    silently"* — which is the failure §2 names in terms.
    """
    has_setter = hasattr(ssl.SSLContext, "set_groups")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if not has_setter:
        # Recorded, not asserted away: `set_ecdh_curve` is the older door
        # and names a single curve, not a hybrid group.
        assert hasattr(ctx, "set_ecdh_curve"), (
            "neither `set_groups` nor `set_ecdh_curve` exists, so this "
            "stack exposes no group control whatsoever"
        )
        return
    try:
        ctx.set_groups(HYBRID_GROUP)
    except (ssl.SSLError, ValueError, OSError) as exc:  # pragma: no cover
        raise AssertionError(
            f"`set_groups({HYBRID_GROUP!r})` is refused by this stack "
            f"({exc}), so §2's offer constraint cannot be built here"
        ) from exc


def test_whether_the_negotiated_group_is_readable_after_the_handshake() -> None:
    """§2's *verified outcome*, which is a second capability from the first.

    > *"After the handshake each end reads the negotiated group and ends the
    > connection if it is not the hybrid group: a configured preference is
    > not a verified outcome."*

    Offering only the hybrid group is **not** compliance — the MUST is to
    read what was negotiated. A stack that can constrain the offer but not
    report the outcome cannot discharge it, and the distinction is the
    reason this is its own row.
    """
    readable = hasattr(ssl.SSLObject, "group") or hasattr(
        ssl.SSLSocket, "group",
    )
    assert not readable, (
        "⭐ THE SUBSTRATE MOVED: this stack exposes the negotiated group, "
        "so §2's *verified outcome* half is buildable from the standard "
        "library. Build it and delete this row."
    )
