"""The SHA-384 home: what the first-ever gate run found, and the two facts it rules out.

⛔ **The first `HASH_TYPE=sha384 validate-complete.sh python` run this peer has
ever had reports 45 unique failures**, and both halves of that sentence matter.

**The number is bisected, not asserted.** Run at `dev` @ `0c94117` (this
session's work) and at `79883d5` (its starting commit):

| | baseline `79883d5` | head `0c94117` |
|---|---|---|
| unique FAILs (pass 1) | 49 | **45** |
| `continuations` | 25 P · 1 W · **35 F** | 25 P · 1 W · **35 F** |
| pass 1b (core profile) | 3 F | **1 F** |

`comm` on the two failure sets: **4 fixed, 0 new.** The four are the three
`policy_dual_form.poldf_configure_*` rows and
`tree_operations.merge_p6_invalid_utf8_refused` — this session's P-8 and P-6.
So the SHA-384 surface is **pre-existing**, and the session improved it.

**35 of the 45 are one root.** Each `continuations` sub-family opens with
*"failed to install continuation: install returned status 403"* and every later
row reads *"blocked: depends on …"*. A detail block is not run order — this
repo's own standing lesson, learned twice on the `extract`/`merge` pair — so
the 403 is the finding and the 34 are cascade. The other distinct roots are
`authz_revoked_1` / `authz_revoked_core_1` (`401 unresolvable_grantee`, where
RULING-CLASS-C blesses only `(403, capability_revoked)`,
`(403, capability_denied)` or `(401, capability_revoked)`) and two
`peer_issued` registry-resolve rows answering `chain_exhausted`.

.. rubric:: Why nobody had measured it, which is the process half

`entity-core-go` found and fixed, **today**, a defect that made this
unmeasurable from their side: go authored its outbound `hello` at the *process
default* format, so a go peer started `--hash-type sha384` was refused by every
`0.8.3.14` responder — *"and the validator's own custom `hello` probes went
through it too"*. Their packet states the consequence: **"go's gate could not
measure your SHA-384 handshake before `a977b8f`."**

So this surface is not newly broken, it is newly *visible*. go promoted the
SHA-384 run to a gate on 2026-08-10 and against py it had never run — which is
go's own lesson about their own SHA-384 row, arriving at this seat two months
later: ⚠ **a gate whose number no tracker carries is indistinguishable from one
nobody runs.** `TRACKER-entity-core-go.md` now carries the row.

.. rubric:: ⚠ What this file does NOT contain, and why

It does **not** reproduce the install 403 in-process. Two attempts were made
and **both failed their own SHA-256 control** — `400 path_required`, then `400
invalid_params` — i.e. the fixture was wrong about the install's parameter
shape, not the peer wrong about the format. A defect row whose control also
fails measures the fixture, so neither was kept: shipping an
`assert status == 403` that passes for the wrong reason would hand the next
session a false starting point, which is worse than handing it none.

What survives is the pair of **preconditions** below, which are cheap, pass,
and between them eliminate the most attractive hypothesis — so the next session
does not spend the time this one did. Closing the install path is the next unit,
and it starts from `continuations.forward_write_continuation` in the gate log
plus `tests/integration/test_continuation_join_completion.py` for the
parameter shape the handler actually accepts.
"""

from __future__ import annotations

import pytest

from entity_core.crypto.identity import Keypair
from entity_core.utils import ecf
from entity_core.utils.ecf import ALG_ECFV1_SHA256


@pytest.fixture
def sha384_home():
    """A process-wide SHA-384 home format, restored afterwards.

    §1.2: the home format is *"a deployment property"*, and this is the knob
    `entity-core start --hash-type sha384` turns.
    """
    original = ecf._DEFAULT_HASH_ALGORITHM
    ecf.set_default_hash_algorithm(0x01)
    try:
        yield 0x01
    finally:
        ecf._DEFAULT_HASH_ALGORITHM = original


class TestWhatTheSHA384SurfaceIsNOT:
    """Two preconditions, kept because each kills a plausible explanation.

    Neither is a test of the 403. They are the cheap eliminations a root-cause
    pass would start with, run once and recorded so it does not have to be
    done again.
    """

    def test_the_home_format_really_reaches_authoring(self, sha384_home) -> None:
        """The knob is not a no-op.

        If it were, every "SHA-384" row anywhere in this suite would be a
        second SHA-256 row passing for the wrong reason — and the gate's 45
        failures would have no in-tree counterpart at all.
        """
        from entity_core.protocol.entity import Entity

        authored = Entity(type="test/x", data={"v": 1}).compute_hash()
        assert authored[0] == 0x01, "the home format did not reach authoring"
        assert len(authored) == 49, "SHA-384 is a 48-byte digest plus the code"

    def test_the_identity_entity_stays_at_the_FLOOR(self, sha384_home) -> None:
        """⭐ **This is the hypothesis it rules out, and it was the likely one.**

        §4.5a **item 1a**: the `system/peer` identity entity is authored *"under
        ECFv1-SHA-256 (`0x00`) unconditionally — on every connection, whatever
        the active format, and whatever the peer's home format"*. It is the one
        exception to §1.2's uniform-home rule.

        A peer that derived identity hashes under its **home** format on a
        SHA-384 home would produce a `grantee` nothing could resolve — which is
        exactly the shape of the other distinct root in the same run
        (`401 unresolvable_grantee`) **and** exactly the defect go hit in its
        own SHA-384 run: *"the validator deriving the publisher's identity under
        its own home format while the publisher authored it at the §4.5a item 1a
        floor."*

        **It is not that here.** `create_identity_entity` takes no format
        parameter, and the repo's own note says the parameter *"was deleted
        rather than defaulted so that every caller that used to thread an active
        format is a hard failure, not a silent no-op."* So the identity hash is
        floor-authored and the `unresolvable_grantee` root is something else.
        """
        from entity_core.protocol.auth import create_identity_entity

        identity_hash = create_identity_entity(Keypair.generate()).compute_hash()
        assert identity_hash[0] == ALG_ECFV1_SHA256, (
            "§4.5a item 1a pins the identity entity to the floor on every home"
        )
        assert len(identity_hash) == 33

    def test_the_floor_constant_is_zero(self) -> None:
        """Pinned against the spec's literal, not our name for it: §4.5a item
        1a says *"ECFv1-SHA-256 (`0x00`)"*."""
        assert ALG_ECFV1_SHA256 == 0x00
