"""M6's live signature count — the two rows that survive revisions 11 to 14.

What was `test_rev6_rev7_the_rest.py` asserted five mechanisms, and the
proposal has withdrawn four: the **held group** (found from a root by hashing
`{signers, threshold}`), **withdrawals** (a constituent taking its signature
off a count), the **clock seam**'s `F`/`R`/`D`, `stale_request`'s published
fields, and `revoke-result`/`revoked_by`. §5: *"a removal deletes its tests in
the same unit."*

**What is left is landed M6**, and it is here because a cohort probe cannot
reach it: the count reads the signatures *this request carried*, located as
`find_signature_by_signer` locates them in `included`. A count that reads
only signatures already bound in the store refuses a valid root **on its
first use**, because an envelope's signatures are bound after
`verify_request` and not before. rust reported that shape; the second row
below is the one that holds it.

⚠ **`MultiGranter` no longer takes `audience`.** Revision 4 added it so a
K-of-N root was valid at exactly one peer, closing a real exposure — landed
§5.5 accepts such a root at *every* constituent that signed it, including one
who never agreed to serve it. Revision 12 withdraws the field and **landed M6
stands**, so these rows build roots without it. The exposure is the text's,
not a seat's to patch.
"""

from __future__ import annotations

from entity_core.capability.token import MultiGranter
from entity_core.crypto.identity import Keypair
from entity_core.protocol.entity import Entity
from entity_core.storage.content_store import ContentStore
from entity_core.storage.emit import EmitPathway
from entity_core.storage.entity_tree import EntityTree


def _world():
    kp = Keypair.generate()
    store = ContentStore()
    tree = EntityTree(kp.peer_id)
    return kp, store, tree, EmitPathway(store, tree)


def test_a_root_signed_by_one_never_meets_the_count():
    """The other arm, measured at the same predicate.

    A root signed by one of three never reached `threshold`, so the live
    count is unmet for a reason that has nothing to do with revocation —
    which is why the chain walk's M4 must refuse it first and the dispatcher
    must answer `capability_denied`.
    """
    from entity_core.capability.multi_granter import root_signature_count_is_met
    from entity_core.protocol.auth import (
        create_identity_entity,
        create_signature_entity,
    )

    a, store, tree, _ = _world()
    b, c = Keypair.generate(), Keypair.generate()
    ids = {}
    for name, kp in (("a", a), ("b", b), ("c", c)):
        identity = create_identity_entity(kp)
        ids[name] = identity.compute_hash()
        store.put(identity)
    root = Entity(
        type="system/capability/token",
        data={
            "grants": [],
            "granter": MultiGranter(
                signers=sorted([ids["a"], ids["b"], ids["c"]]),
                threshold=2,
            ).to_dict(),
            "grantee": ids["c"],
            "created_at": 1_700_000_000_000,
        },
    )
    sig = create_signature_entity(
        a, target_hash=root.compute_hash(), signer_identity_hash=ids["a"],
    )
    included = {sig.compute_hash(): sig.to_dict(include_hash=True)}
    assert not root_signature_count_is_met(
        root.to_dict(include_hash=True), tree, store, None, included,
    )


def test_the_count_reads_the_signatures_this_request_carried():
    """Rev 6, rust's §2.1 — and it is why the old reading was a liveness bug.

    > *"The signatures counted are the ones §5.5 M4 verified for this
    > request, located as `find_signature_by_signer` locates them, in
    > `included`: a count that reads only signatures already bound in the
    > store refuses a valid root on its first use, because the envelope's
    > signatures are bound after `verify_request`, not before."*

    Revision 7's R-1 makes it unconditional: for a caller the operator did
    not choose nothing is **ever** bound, so a pointer-only count is
    permanently zero. Here nothing is bound at all and the count is still
    met, which is the whole of the change.
    """
    from entity_core.capability.multi_granter import root_signature_count_is_met
    from entity_core.protocol.auth import (
        create_identity_entity,
        create_signature_entity,
    )

    a, store, tree, _ = _world()
    b = Keypair.generate()
    ids = {}
    for name, kp in (("a", a), ("b", b)):
        identity = create_identity_entity(kp)
        ids[name] = identity.compute_hash()
        store.put(identity)
    root = Entity(
        type="system/capability/token",
        data={
            "grants": [],
            "granter": MultiGranter(
                signers=sorted([ids["a"], ids["b"]]), threshold=2,
            ).to_dict(),
            "grantee": ids["b"],
            "created_at": 1_700_000_000_000,
        },
    )
    root_hash = root.compute_hash()
    included = {}
    for name, kp in (("a", a), ("b", b)):
        sig = create_signature_entity(
            kp, target_hash=root_hash, signer_identity_hash=ids[name],
        )
        included[sig.compute_hash()] = sig.to_dict(include_hash=True)

    assert len(tree) == 0, "nothing is bound: this is the root's FIRST use"
    assert root_signature_count_is_met(
        root.to_dict(include_hash=True), tree, store, None, included,
    ), (
        "a valid root was refused on its first use — the defect rust "
        "reported, and the one R-1 makes permanent if it is not fixed"
    )
    # And with nothing carried, nothing counts: the widening is about where
    # the signatures are *found*, never about trusting them unverified.
    assert not root_signature_count_is_met(
        root.to_dict(include_hash=True), tree, store, None, {},
    )
