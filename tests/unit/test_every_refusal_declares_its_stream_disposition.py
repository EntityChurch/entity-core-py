"""Every refusal reachable at the pre-admission seam declares its stream disposition.

⛔ **THE GATE EXISTS BECAUSE A DEFAULT WAS THE DEFECT, AND IT COST A COHORT ROUND.**

§4.11 makes the coded frame an obligation of the **class** and the code an obligation of the
**cause**, and 0.8.2.25 put the triple on the exception for a stated reason: *"so a fourth
cause added to `recv_envelope` cannot inherit a third cause's remedy by falling through to an
`else`."* `FramingError` got the triple. **`HashValidationError` did not** — it is not a
`FramingError` — so the serve loop's

    if getattr(e, "stream_synchronized", False):

read **False** for arm **(d)**, the mis-keyed or mis-stamped `included` entry, and the peer
**closed the connection** after emitting the coded frame. §9's arm **(f)** forbids exactly
that: *"a pre-admission refusal on a MULTIPLEXED connection MUST NOT cost an admitted
in-flight request its response."*

⚠ **The `getattr` default is the whole shape.** It is a reasonable fail-safe for an
*unforeseen* exception and a silent wrong answer for a *foreseen* one, and nothing told the
two apart. `entity-core-go` found it on 2026-10-16 with a row that pipelines frames behind the
refusal; this seat's suite was **5,540 green** through it.

.. rubric:: Why a gate and not an entry in the memory file

`AGENTS.md`: *"an entry that could become a check SHOULD become one, and is then deleted from
memory."* The behavioural half is driven by
`tests/integration/test_preadmission_refusal_4_11.py`'s arm-(f) row, now parametrized over
all five causes. **But a behavioural row can only cover the causes someone thought to list** —
which is the defect it is fixing, one level up. This gate is the structural half: it reads the
**class hierarchy** and requires every refusal type to answer the question explicitly, so a
sixth cause fails here the moment it is defined, before anyone has to think of a frame that
drives it.
"""

from __future__ import annotations

import inspect

import pytest

from entity_core.protocol import framing

#: The attributes §4.11 requires a pre-admission refusal to carry: the code that
#: selects the caller's remedy, the status it rides on, and — the one that was
#: missing — whether the stream is left on a frame boundary.
REQUIRED = ("status", "code", "stream_synchronized")


def _refusal_classes() -> list[type]:
    """Every exception class in `framing` that the refusal seam can raise.

    ⚠ **Discovered, never listed.** A hand-maintained list is the same artifact
    as the hand-maintained cause list that let arm (f) fail: it covers what
    someone remembered. This reads the module, so defining a new refusal class
    enrolls it.
    """
    out = []
    for _name, obj in inspect.getmembers(framing, inspect.isclass):
        if not issubclass(obj, BaseException):
            continue
        if obj.__module__ != framing.__name__:
            continue
        out.append(obj)
    return out


def test_the_module_defines_refusal_classes_at_all() -> None:
    """The control. Without it every row below passes on an empty list — which
    is how a census gate reports clean while switched off."""
    found = _refusal_classes()
    assert len(found) >= 6, (
        f"only {len(found)} refusal classes discovered: {found}. The seam has "
        f"at least the framing family plus `HashValidationError`, so a short "
        f"list means the discovery broke rather than the tree shrinking"
    )
    names = {c.__name__ for c in found}
    # The two that bracket the finding: the class that always had the triple,
    # and the class that did not.
    assert "FramingError" in names
    assert "HashValidationError" in names


@pytest.mark.parametrize(
    "refusal", _refusal_classes(), ids=lambda c: c.__name__,
)
@pytest.mark.parametrize("attribute", REQUIRED)
def test_every_refusal_class_declares_it(refusal: type, attribute: str) -> None:
    """⭐ The gate. A refusal that does not answer this reaches a default.

    `getattr(e, "stream_synchronized", False)` at the serve loop means an
    undeclared class **closes the connection**, which is arm (f)'s failure and
    is invisible to every other arm — arms (a)-(e) all pass on a peer that
    emits the frame and then closes.
    """
    assert hasattr(refusal, attribute), (
        f"`{refusal.__name__}` does not declare `{attribute}`. §4.11: the code "
        f"belongs to the CAUSE and travels on the exception, *'so a fourth "
        f"cause cannot inherit a third cause's remedy by falling through to an "
        f"else'*. The serve loop reads `{attribute}` with a DEFAULT, so an "
        f"undeclared class gets a silently wrong answer rather than an error — "
        f"which is exactly how arm (f) came to fail on arm (d) while a "
        f"5,540-green suite said nothing."
    )


@pytest.mark.parametrize(
    "refusal", _refusal_classes(), ids=lambda c: c.__name__,
)
def test_a_whole_frame_refusal_leaves_the_stream_synchronized(
    refusal: type,
) -> None:
    """The two classes that may say ``False``, and only those two.

    §9: arm (f) binds *"the members whose frame was consumed whole"*, and
    `0.8.2.26` **exempts (a2) structurally, not as a concession** — a
    desynchronized stream has no next frame boundary, so the admitted request's
    response has no frame to travel in. Oversize is raised at its prefix with
    the body still unread, so it too is ``False`` when raised; the serving
    loop then skips the body (``skip_frame_body``) and stays, which is §9 (f)'s
    member (c) and is driven in ``test_preadmission_refusal_4_11.py``.

    ⚠ So ``stream_synchronized = False`` is a claim that the frame was **not**
    consumed whole, and exactly two causes can make it. Listing them here
    inverts the gate: a third class claiming `False` has to argue for itself.
    """
    may_desynchronize = {"PayloadTooLargeError", "FrameTruncatedError"}
    if refusal.__name__ in may_desynchronize:
        assert refusal.stream_synchronized is False, (
            f"`{refusal.__name__}` claims the stream is synchronized. Its "
            f"frame was NOT consumed whole, so there is no next boundary and "
            f"the close is forced rather than chosen"
        )
    else:
        assert refusal.stream_synchronized is True, (
            f"`{refusal.__name__}` claims the stream is desynchronized, so the "
            f"serve loop will CLOSE on it. That is arm (f)'s failure unless the "
            f"frame really was not consumed whole — and only "
            f"{sorted(may_desynchronize)} are in that case. If this is a "
            f"genuinely new truncation-shaped cause, add it to the set above "
            f"with the argument; if it is not, the frame was consumed whole and "
            f"the connection must survive it."
        )
