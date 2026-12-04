"""S-10 — a signature is bound only after it verifies.

> *"A signature is bound at its invariant pointer only after it verifies. A
> slot holding a signature that does not verify is reclaimed by one that does;
> a verified binding is never displaced."*

K-28, and `security.signature_junk_does_not_suppress_genuine`, which go
measured red here: *"junk bound, genuine bound, then junk displaced the
verified one (`200`)"*.

.. rubric:: The attack in four lines

1. A `system/peer` is public, so `/{signer}/system/signature/{target}` is
   **constructible by anyone** who knows a target hash.
2. Envelope ingest bound first-writer-wins and verified nothing.
3. An attacker plants junk in the genuine signer's slot.
4. The genuine signature arrives, the slot is occupied, and ingest logged
   `signature_path_conflict` and **kept the junk**.

Once statements count only when signed (S-10's other half), step 4 applied to
a signed **revocation** revives what it revoked. That is why this sits beside
S-7 and not under storage hygiene.

.. rubric:: Why first-seen and last-seen are both wrong

The conflict arm needs a decision procedure, and arrival order cannot be it:
first-writer is the defect, last-writer hands the slot to whoever speaks
last. *Verified beats unverified* makes the slot a function of the signatures
themselves — the same property S-10's equivocation rule buys for `seq` by
ordering an equal `seq` on the lower content hash rather than on first-seen,
*"which would leave consumers that saw them in different orders
disagreeing"*.
"""

from __future__ import annotations

import inspect

from entity_core.crypto.identity import Keypair
from entity_core.protocol.auth import (
    create_identity_entity,
    create_signature_entity,
)
from entity_core.protocol.entity import Entity
from entity_core.protocol.signature_binding import (
    bind_verified_signature,
    signature_entity_verifies,
)
from entity_core.storage.content_store import ContentStore
from entity_core.storage.entity_tree import EntityTree
from entity_core.utils.path import invariant_signature_path

TARGET = bytes([0x00]) + b"\xab" * 32


def _setup():
    genuine = Keypair.from_seed(b"g" * 32)
    identity = create_identity_entity(genuine)
    store = ContentStore()
    tree = EntityTree(genuine.peer_id)
    store.put(identity)

    def identity_for(h: bytes):
        stored = store.get(h)
        return stored.to_dict() if stored is not None else None

    return genuine, identity, store, tree, identity_for


def _genuine_signature(keypair, identity):
    return create_signature_entity(
        keypair, target_hash=TARGET, signer_identity_hash=identity.compute_hash(),
    )


def _junk_signature(identity):
    """A signature entity claiming the genuine signer, with garbage bytes.

    The `signer` is the real identity's hash — that is the point. An attacker
    does not need the key to *name* it, and the path is derived from the name.
    """
    return Entity(
        type="system/signature",
        data={
            "target": TARGET,
            "signer": identity.compute_hash(),
            "signature": b"\x00" * 64,
            "algorithm": "ed25519",
        },
    )


def test_a_junk_signature_is_never_bound():
    genuine, identity, store, tree, identity_for = _setup()
    junk = _junk_signature(identity)
    store.put(junk)

    outcome = bind_verified_signature(
        junk, genuine.peer_id, TARGET, tree, store, identity_for,
    )
    assert not outcome.bound
    assert "does not verify" in outcome.reason
    assert tree.get(invariant_signature_path(genuine.peer_id, TARGET)) is None


def test_junk_delivered_first_does_not_suppress_the_genuine_signature():
    """⛔ The row, in its measured order: junk first, genuine second.

    The order is the whole test. Verifying only **on conflict** would bind the
    junk into an empty slot and pass a test that delivers the genuine one
    first — and the attacker chooses when to send.
    """
    genuine, identity, store, tree, identity_for = _setup()
    junk = _junk_signature(identity)
    store.put(junk)
    real = _genuine_signature(genuine, identity)
    store.put(real)

    bind_verified_signature(junk, genuine.peer_id, TARGET, tree, store, identity_for)
    outcome = bind_verified_signature(
        real, genuine.peer_id, TARGET, tree, store, identity_for,
    )
    assert outcome.bound, outcome.reason
    bound = tree.get(invariant_signature_path(genuine.peer_id, TARGET))
    assert bound == real.compute_hash()


def test_a_verified_binding_is_never_displaced():
    """The other half of the pair. Genuine first, then a different signature
    by the same signer over the same target — which is only producible by the
    key itself, and even then does not get the slot."""
    genuine, identity, store, tree, identity_for = _setup()
    real = _genuine_signature(genuine, identity)
    store.put(real)
    bind_verified_signature(real, genuine.peer_id, TARGET, tree, store, identity_for)

    junk = _junk_signature(identity)
    store.put(junk)
    outcome = bind_verified_signature(
        junk, genuine.peer_id, TARGET, tree, store, identity_for,
    )
    assert not outcome.bound
    assert tree.get(invariant_signature_path(genuine.peer_id, TARGET)) == real.compute_hash()


def test_an_unverified_incumbent_is_reclaimed_even_when_it_cannot_be_read():
    """A slot bound to a hash the content store does not hold.

    The conflict arm re-verifies the incumbent, and an incumbent it cannot
    resolve has not verified — so the slot is reclaimable. Failing closed here
    instead would let an attacker **permanently** squat a slot by binding a
    hash nobody can produce.
    """
    genuine, identity, store, tree, identity_for = _setup()
    tree.set_reclaiming_reserved(
        invariant_signature_path(genuine.peer_id, TARGET),
        bytes([0x00]) + b"\xff" * 32,
    )
    real = _genuine_signature(genuine, identity)
    store.put(real)
    outcome = bind_verified_signature(
        real, genuine.peer_id, TARGET, tree, store, identity_for,
    )
    assert outcome.bound, outcome.reason
    assert "reclaimed" in outcome.reason


def test_the_identical_signature_twice_is_idempotent():
    """A revocation can arrive in two envelopes' `included`. A second
    delivery must not be an error, and must not count as a displacement."""
    genuine, identity, store, tree, identity_for = _setup()
    real = _genuine_signature(genuine, identity)
    store.put(real)
    first = bind_verified_signature(
        real, genuine.peer_id, TARGET, tree, store, identity_for,
    )
    second = bind_verified_signature(
        real, genuine.peer_id, TARGET, tree, store, identity_for,
    )
    assert first.bound and second.bound
    assert second.reason == "idempotent"


def test_the_key_type_comes_from_the_key_and_not_from_the_signature():
    """go wrote the identity entity's *type* (`"system/peer"`) into a
    signature's `algorithm` at seven sites, including a fixture generator
    (`-06-g` §2.4). A verifier that dispatches on that field trusts a value
    the signer chose; dispatching on the resolved identity's `key_type`
    removes the field from the trust path entirely.
    """
    genuine, identity, store, tree, identity_for = _setup()
    real = _genuine_signature(genuine, identity)
    lying = real.to_dict()
    lying["data"] = dict(lying["data"])
    lying["data"]["algorithm"] = "system/peer"
    # Still verifies: `algorithm` is not read.
    assert signature_entity_verifies(lying, identity_for) is True


def test_set_reclaiming_reserved_has_exactly_the_s10_callers():
    """The reservation's escape hatch, counted.

    `EntityTree.set_reclaiming_reserved` bypasses the S-7 grow-only check. Two
    uses are legitimate (S-10's first binding and its reclaim), and a third
    is how the reservation stops meaning anything — so the caller list is a
    gate rather than a comment.
    """
    from entity_core.protocol import signature_binding
    from entity_core.storage import entity_tree as tree_module

    hits: dict[str, int] = {}
    for name, module in (
        ("signature_binding", signature_binding),
        ("entity_tree", tree_module),
    ):
        hits[name] = inspect.getsource(module).count("set_reclaiming_reserved")

    # `entity_tree` holds the definition (1) plus the docstring mention (1).
    assert hits["signature_binding"] == 2, (
        "S-10's bind path is the only sanctioned caller, and it has exactly "
        f"two uses (first binding, reclaim); found {hits['signature_binding']}"
    )

    # And nowhere else in `packages/` — the whole production surface, not
    # just the two modules above. Scoped to `packages/` deliberately: a test
    # that fabricates a hostile store state is a declared, visible use (see
    # `test_http_poll_outbound.test_unsigned_root_rejected`), and sweeping
    # `tests/` would make this gate fire on itself.
    import pathlib

    packages = pathlib.Path(signature_binding.__file__).parents[4]
    assert packages.name == "packages", packages
    offenders = sorted(
        str(f.relative_to(packages))
        for f in packages.rglob("*.py")
        if "set_reclaiming_reserved" in f.read_text()
        and f.name not in ("signature_binding.py", "entity_tree.py")
    )
    assert not offenders, (
        "every use of the reservation's escape hatch outside S-10's bind "
        f"path is a hole in the grow-only set: {offenders}"
    )
